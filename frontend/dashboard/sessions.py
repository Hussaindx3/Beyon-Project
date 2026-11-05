"""Staying signed in when the page is refreshed (DC-44), one sign-in per tab (DC-54), without the token ever
reaching the browser.

A refresh starts a new Streamlit session, which used to mean signing in again. Now Nginx gives each browser a
random identifier in a cookie, `__Host-ran-browser` (default.conf): 128 random bits, HttpOnly (no script can read
it), Secure, SameSite=Strict, and gone when the browser closes. At sign-in the dashboard gives the tab a random
identifier of its own, kept in the tab's address (`?tab=`), and keeps in its own memory which token belongs to
that browser and that tab; after a refresh it finds the token again and asks the API whether it is still good
(GET /auth/me), so a revoked or expired token, a disabled account or a changed role all count.

One sign-in per tab (DC-54, 5 Nov): with one sign-in per browser, two tabs signed in as two people (an Admin and
an engineer, to test both) both became the last one after a refresh, and actions could then be made, and logged,
as someone the person did not mean to be. Now each tab finds only its own sign-in again. A new tab has none, so it
shows the sign-in page: a tab only ever holds a sign-in made in it (a duplicated tab keeps its address, and so
shares the sign-in of the tab it copies).

What the browser holds means nothing anywhere but here: neither identifier is the token, the API never accepts
either, the tab identifier leads to nothing without the HttpOnly cookie of the same browser, and the pair leads to
a token only while that token is valid (one hour at most) and the dashboard has not been restarted. A tab
identifier in a link or a screenshot is useless to anyone else. Sign out forgets that tab and revokes its token.
This is the dashboard's one store shared between sessions, and it is keyed only by those random identifiers; it
holds no data, only who is signed in where.

No Streamlit here, so it can be tested anywhere.
"""
import re
import secrets
import threading
import time
from typing import NamedTuple

COOKIE = "__Host-ran-browser"                     # the __Host- prefix: set by this site only, over HTTPS, path /
BROWSER_ID = re.compile(r"^[0-9a-f]{32}$")        # Nginx's $request_id: 16 random bytes in hexadecimal
TAB = "tab"                                       # the query parameter that holds this tab's identifier
TAB_ID = re.compile(r"^[0-9a-f]{32}$")            # 16 random bytes in hexadecimal, made here
MAX_SESSIONS = 500                                # far more than the lab's tabs; the oldest go first
MARGIN_SECONDS = 30                               # stop offering a token a little before the API refuses it


class Remembered(NamedTuple):
    token: str
    me: dict
    until: float                                  # time.monotonic() after which it is forgotten


def browser_id(cookies) -> str | None:
    """This browser's identifier, only when it has exactly the shape Nginx gives it."""
    value = (cookies or {}).get(COOKIE)
    return value if isinstance(value, str) and BROWSER_ID.match(value) else None


def tab_id(value) -> str | None:
    """A tab identifier from the address, only when it has exactly the shape made here."""
    return value if isinstance(value, str) and TAB_ID.match(value) else None


def new_tab_id() -> str:
    return secrets.token_hex(16)


class SessionStore:
    """Which token goes with which browser and tab, in this process's memory only (lost when the dashboard
    restarts)."""

    def __init__(self, clock=time.monotonic, limit: int = MAX_SESSIONS):
        self._clock, self._limit = clock, limit
        self._saved: dict[tuple[str, str], Remembered] = {}
        self._lock = threading.Lock()                # each Streamlit session runs in its own thread

    def remember(self, browser: str | None, tab: str | None, token: str, me: dict, seconds: int) -> bool:
        if not browser or not BROWSER_ID.match(browser) or not tab_id(tab) or not token \
                or seconds <= MARGIN_SECONDS:
            return False
        now = self._clock()
        with self._lock:
            self._drop_expired(now)
            self._saved.pop((browser, tab), None)
            while len(self._saved) >= self._limit:
                self._saved.pop(next(iter(self._saved)))       # the oldest sign-in
            self._saved[(browser, tab)] = Remembered(token, dict(me), now + seconds - MARGIN_SECONDS)
        return True

    def recall(self, browser: str | None, tab: str | None) -> Remembered | None:
        """This tab's own sign-in, or None: never another tab's."""
        if not browser or not tab:
            return None
        with self._lock:
            saved = self._saved.get((browser, tab))
            if saved and saved.until <= self._clock():
                del self._saved[(browser, tab)]
                return None
            return saved

    def forget(self, browser: str | None, tab: str | None) -> None:
        with self._lock:
            self._saved.pop((browser or "", tab or ""), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._saved)

    def _drop_expired(self, now: float) -> None:
        for key in [k for k, v in self._saved.items() if v.until <= now]:
            del self._saved[key]


STORE = SessionStore()


def resume(cookies, tab, store: SessionStore, make_api):
    """The signed-in API client for this tab after a refresh, or None (then the sign-in page shows).

    Only the tab's own sign-in, never another tab's: a new tab, a tab after Sign out, or an identifier from
    another browser gets the sign-in page. make_api() builds a client for the current request (with its client
    address); the API is asked once whether the token is still good: if it refuses it (expired, revoked,
    account disabled), the sign-in is forgotten; if it cannot answer just now, the sign-in page shows and the
    sign-in is kept."""
    from dashboard.client import ApiError, NotAllowed, SessionExpired

    browser, tab = browser_id(cookies), tab_id(tab)
    saved = store.recall(browser, tab)
    if saved is None:
        return None
    api = make_api()
    api.token = saved.token
    try:
        api.me = api.get("/auth/me")
    except (SessionExpired, NotAllowed):
        store.forget(browser, tab)
        return None
    except ApiError:
        return None
    return api
