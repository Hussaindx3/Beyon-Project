"""Staying signed in when the page is refreshed (DC-44), without the token ever reaching the browser.

A refresh starts a new Streamlit session, which used to mean signing in again. Now Nginx gives each browser a
random identifier in a cookie, `__Host-ran-browser` (default.conf): 128 random bits, HttpOnly (no script can read
it), Secure, SameSite=Strict, and gone when the browser closes. At sign-in the dashboard keeps, in its own memory,
which token belongs to that identifier; after a refresh it finds the token again and asks the API whether it is
still good (GET /auth/me), so a revoked or expired token, a disabled account or a changed role all count.

What the browser holds means nothing anywhere but here: it is not the token, the API never accepts it, and it
leads to a token only while that token is valid (one hour at most) and the dashboard has not been restarted.
Sign out forgets it and revokes the token. This is the dashboard's one store shared between sessions, and it is
keyed only by that secret identifier; it holds no data, only who is signed in where.

No Streamlit here, so it can be tested anywhere.
"""
import re
import threading
import time
from typing import NamedTuple

COOKIE = "__Host-ran-browser"                     # the __Host- prefix: set by this site only, over HTTPS, path /
BROWSER_ID = re.compile(r"^[0-9a-f]{32}$")        # Nginx's $request_id: 16 random bytes in hexadecimal
MAX_SESSIONS = 500                                # far more than the lab's users; the oldest go first
MARGIN_SECONDS = 30                               # stop offering a token a little before the API refuses it


class Remembered(NamedTuple):
    token: str
    me: dict
    until: float                                  # time.monotonic() after which it is forgotten


def browser_id(cookies) -> str | None:
    """This browser's identifier, only when it has exactly the shape Nginx gives it."""
    value = (cookies or {}).get(COOKIE)
    return value if isinstance(value, str) and BROWSER_ID.match(value) else None


class SessionStore:
    """Which token goes with which browser, in this process's memory only (lost when the dashboard restarts)."""

    def __init__(self, clock=time.monotonic, limit: int = MAX_SESSIONS):
        self._clock, self._limit = clock, limit
        self._saved: dict[str, Remembered] = {}
        self._lock = threading.Lock()                # each Streamlit session runs in its own thread

    def remember(self, browser: str | None, token: str, me: dict, seconds: int) -> bool:
        if not browser or not BROWSER_ID.match(browser) or not token or seconds <= MARGIN_SECONDS:
            return False
        now = self._clock()
        with self._lock:
            self._drop_expired(now)
            self._saved.pop(browser, None)
            while len(self._saved) >= self._limit:
                self._saved.pop(next(iter(self._saved)))       # the oldest sign-in
            self._saved[browser] = Remembered(token, dict(me), now + seconds - MARGIN_SECONDS)
        return True

    def recall(self, browser: str | None) -> Remembered | None:
        if not browser:
            return None
        with self._lock:
            saved = self._saved.get(browser)
            if saved and saved.until <= self._clock():
                del self._saved[browser]
                return None
            return saved

    def forget(self, browser: str | None) -> None:
        with self._lock:
            self._saved.pop(browser or "", None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._saved)

    def _drop_expired(self, now: float) -> None:
        for key in [k for k, v in self._saved.items() if v.until <= now]:
            del self._saved[key]


STORE = SessionStore()


def resume(cookies, store: SessionStore, make_api):
    """The signed-in API client for this browser after a refresh, or None (then the sign-in page shows).
    make_api() builds a client for the current request (with its client address); the API is asked once
    whether the token is still good: if it refuses it (expired, revoked, account disabled), the browser is
    forgotten; if it cannot answer just now, the sign-in page shows and the browser is kept."""
    from dashboard.client import ApiError, NotAllowed, SessionExpired

    browser = browser_id(cookies)
    saved = store.recall(browser)
    if saved is None:
        return None
    api = make_api()
    api.token = saved.token
    try:
        api.me = api.get("/auth/me")
    except (SessionExpired, NotAllowed):
        store.forget(browser)
        return None
    except ApiError:
        return None
    return api
