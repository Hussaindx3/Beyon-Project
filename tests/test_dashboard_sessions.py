"""Staying signed in when the page is refreshed (DC-44): dashboard/sessions.py and the one-hour sign-in.

The browser holds only Nginx's random identifier (tests/test_proxy.py); the token stays in the dashboard's memory and
is used again only while the API still accepts it."""
from pathlib import Path

from app.config import Settings
from dashboard import sessions
from dashboard.client import Api, ApiError, SessionExpired
from dashboard.sessions import COOKIE, SessionStore, browser_id, resume
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import signed_in
from tests.test_rbac import people  # noqa: F401

BROWSER = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"
ROOT = Path(__file__).resolve().parent.parent


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Answering:
    """A stand-in API client: /auth/me answers, or fails the way it is told to."""

    def __init__(self, failure=None):
        self.failure, self.token, self.me, self.asked = failure, None, {}, []

    def get(self, path, **params):
        self.asked.append((path, self.token))
        if self.failure:
            raise self.failure
        return {"username": "auditor1", "role": "Auditor", "permissions": ["audit:read"]}


# --------------------------------------------------------------------------- the identifier

def test_only_nginx_identifiers_of_the_right_shape_are_used():
    assert browser_id({COOKIE: BROWSER, "theme": "dark"}) == BROWSER
    for wrong in ("", "evil", BROWSER.upper(), BROWSER + "0", BROWSER[:-1] + "g", "../" + BROWSER, None, 5):
        assert browser_id({COOKIE: wrong}) is None
    assert browser_id({}) is None and browser_id(None) is None
    assert browser_id({"ran-browser": BROWSER}) is None                  # only the __Host- cookie


# --------------------------------------------------------------------------- the store

def test_a_sign_in_is_found_again_until_shortly_before_its_token_expires():
    clock = Clock()
    store = SessionStore(clock=clock)
    assert store.remember(BROWSER, "token-a", {"username": "auditor1"}, 3600)
    saved = store.recall(BROWSER)
    assert (saved.token, saved.me["username"]) == ("token-a", "auditor1")
    assert store.recall(OTHER) is None and store.recall(None) is None
    clock.now += 3600 - sessions.MARGIN_SECONDS - 1
    assert store.recall(BROWSER) is not None
    clock.now += 1
    assert store.recall(BROWSER) is None and len(store) == 0             # gone, never offered expired


def test_signing_in_again_replaces_the_browsers_sign_in_and_forget_removes_it():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, "token-a", {"username": "eng1"}, 3600)
    store.remember(BROWSER, "token-b", {"username": "auditor1"}, 3600)
    assert store.recall(BROWSER).token == "token-b" and len(store) == 1
    store.forget(BROWSER)
    store.forget(BROWSER)                                                 # twice is harmless
    store.forget(None)
    assert store.recall(BROWSER) is None


def test_nothing_is_kept_for_a_bad_identifier_an_empty_token_or_a_token_about_to_expire():
    store = SessionStore(clock=Clock())
    assert not store.remember(None, "token", {}, 3600)
    assert not store.remember("evil", "token", {}, 3600)
    assert not store.remember(BROWSER, "", {}, 3600)
    assert not store.remember(BROWSER, "token", {}, sessions.MARGIN_SECONDS)
    assert len(store) == 0


def test_the_store_has_a_limit_and_drops_the_oldest_and_the_expired_first():
    clock = Clock()
    store = SessionStore(clock=clock, limit=3)
    ids = [f"{i:032x}" for i in range(5)]
    store.remember(ids[0], "t0", {}, 100)                                 # expires first
    store.remember(ids[1], "t1", {}, 3600)
    store.remember(ids[2], "t2", {}, 3600)
    clock.now += 100
    store.remember(ids[3], "t3", {}, 3600)                                # t0 expired: dropped, no one else
    assert [store.recall(i) is not None for i in ids[:4]] == [False, True, True, True]
    store.remember(ids[4], "t4", {}, 3600)                                # full: the oldest (t1) goes
    assert [store.recall(i) is not None for i in ids] == [False, False, True, True, True]


# --------------------------------------------------------------------------- after a refresh

def test_a_refresh_asks_the_api_again_and_forgets_a_refused_token():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, "token-a", {"username": "auditor1"}, 3600)
    made = []
    api = resume({COOKIE: BROWSER}, store, lambda: made.append(Answering()) or made[-1])
    assert api is made[0] and api.token == "token-a" and api.asked == [("/auth/me", "token-a")]
    assert api.me["role"] == "Auditor"                                   # role and permissions as they are now
    assert resume({}, store, Answering) is None                           # no cookie: sign in
    assert resume({COOKIE: OTHER}, store, Answering) is None              # someone else's browser: sign in
    refused = Answering(SessionExpired(401, "Session expired"))           # revoked, expired, account disabled
    assert resume({COOKIE: BROWSER}, store, lambda: refused) is None and store.recall(BROWSER) is None


def test_an_api_that_cannot_answer_just_now_does_not_forget_the_browser():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, "token-a", {}, 3600)
    down = Answering(ApiError(503, "The API cannot be reached"))
    assert resume({COOKIE: BROWSER}, store, lambda: down) is None
    assert store.recall(BROWSER) is not None


def test_a_real_sign_in_survives_a_refresh_until_sign_out(client, db, people):
    """Through the real API: the token found again works, and after Sign out it is refused and forgotten."""
    store = SessionStore()
    first = signed_in(db, "auditor1")
    assert store.remember(BROWSER, first.token, first.me, 3600)
    def new_page():                                                       # a refresh: a new client, same browser
        return Api(base_url="", http=first.http, client_ip="203.0.113.7", timeout=None)

    again = resume({COOKIE: BROWSER}, store, new_page)
    assert again is not None and again.me["username"] == "auditor1" and again.get("/audit/events", limit=1)
    first.logout()                                                        # Sign out revokes the token
    assert resume({COOKIE: BROWSER}, store, new_page) is None and store.recall(BROWSER) is None


# --------------------------------------------------------------------------- the one-hour sign-in and the app

def test_a_sign_in_lasts_one_hour_and_can_never_be_set_beyond_eight():
    assert Settings.model_fields["jwt_expire_minutes"].default == 60
    bounds = {type(m).__name__: m for m in Settings.model_fields["jwt_expire_minutes"].metadata}
    assert bounds["Ge"].ge == 5 and bounds["Le"].le == 480


def test_the_dashboard_remembers_only_full_sign_ins_and_forgets_at_sign_out():
    code = (ROOT / "frontend" / "dashboard" / "app.py").read_text(encoding="utf-8")
    remember = code.split("sessions.STORE.remember(", 1)[0].rsplit("\n", 3)[-3:]
    assert any('if not st.session_state["must_change"]' in line for line in remember)   # never a temporary one
    sign_out = code.split("def sign_out()", 1)[1].split("\ndef ", 1)[0]
    assert sign_out.index("sessions.STORE.forget") < sign_out.index(".logout()")
    assert "sessions.STORE.forget(this_browser())" in code.split("def change_password()", 1)[1].split("\ndef ", 1)[0]
    assert "sessions.resume(cookies(), sessions.STORE" in code


def test_the_dashboard_image_holds_every_module_of_the_dashboard():
    """28 Oct: sessions.py was missing from the image's file list, so the dashboard stopped at start in Docker while
    every test passed on the laptop. Each module the dashboard imports must be copied into the image."""
    folder = ROOT / "frontend" / "dashboard"
    copied = next(line for line in (folder / "Dockerfile").read_text(encoding="utf-8").splitlines()
                  if line.startswith("COPY __init__.py"))
    modules = {path.name for path in folder.glob("*.py")}
    assert modules <= set(copied.split()[1:-1])

