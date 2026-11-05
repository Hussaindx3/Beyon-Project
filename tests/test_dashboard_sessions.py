"""Staying signed in when the page is refreshed (DC-44), one sign-in per tab (DC-54, TC-62): dashboard/sessions.py and
the one-hour sign-in.

The browser holds only Nginx's random identifier (tests/test_proxy.py) and each tab its own in its address; the token
stays in the dashboard's memory and is used again only while the API still accepts it."""
from pathlib import Path

import pytest

from app.config import Settings
from dashboard import sessions
from dashboard.client import Api, ApiError, SessionExpired
from dashboard.sessions import COOKIE, SessionStore, browser_id, resume, tab_id
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import signed_in
from tests.test_rbac import people  # noqa: F401

BROWSER = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"
TAB_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
TAB_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
ROOT = Path(__file__).resolve().parent.parent


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Answering:
    """A stand-in API client: /auth/me answers for the token's owner, or fails the way it is told to."""
    OWNERS = {"token-a": ("auditor1", "Auditor"), "token-b": ("eng4", "RAN Engineer")}

    def __init__(self, failure=None):
        self.failure, self.token, self.me, self.asked = failure, None, {}, []

    def get(self, path, **params):
        self.asked.append((path, self.token))
        if self.failure:
            raise self.failure
        username, role = self.OWNERS.get(self.token, ("auditor1", "Auditor"))
        return {"username": username, "role": role, "permissions": ["audit:read"]}


# --------------------------------------------------------------------------- the identifier

def test_only_nginx_identifiers_of_the_right_shape_are_used():
    assert browser_id({COOKIE: BROWSER, "theme": "dark"}) == BROWSER
    for wrong in ("", "evil", BROWSER.upper(), BROWSER + "0", BROWSER[:-1] + "g", "../" + BROWSER, None, 5):
        assert browser_id({COOKIE: wrong}) is None
    assert browser_id({}) is None and browser_id(None) is None
    assert browser_id({"ran-browser": BROWSER}) is None                  # only the __Host- cookie


def test_tab_identifiers_are_random_and_only_of_their_own_shape_are_used():
    made = {sessions.new_tab_id() for _ in range(50)}
    assert len(made) == 50 and all(tab_id(t) == t for t in made)
    for wrong in ("", "evil", TAB_A.upper(), TAB_A + "a", TAB_A[:-1] + "g", "../" + TAB_A, None, 5, [TAB_A]):
        assert tab_id(wrong) is None


# --------------------------------------------------------------------------- the store

def test_a_sign_in_is_found_again_until_shortly_before_its_token_expires():
    clock = Clock()
    store = SessionStore(clock=clock)
    assert store.remember(BROWSER, TAB_A, "token-a", {"username": "auditor1"}, 3600)
    saved = store.recall(BROWSER, TAB_A)
    assert (saved.token, saved.me["username"]) == ("token-a", "auditor1")
    assert store.recall(OTHER, TAB_A) is None and store.recall(None, TAB_A) is None    # another browser
    assert store.recall(BROWSER, TAB_B) is None and store.recall(BROWSER, None) is None  # another tab
    clock.now += 3600 - sessions.MARGIN_SECONDS - 1
    assert store.recall(BROWSER, TAB_A) is not None
    clock.now += 1
    assert store.recall(BROWSER, TAB_A) is None and len(store) == 0      # gone, never offered expired


def test_two_tabs_signed_in_as_two_people_stay_two_people():
    """5 Nov, on the laptop: an Admin in one tab and eng4 in another; after a refresh both were eng4 (DC-54)."""
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, TAB_A, "token-a", {"username": "admin1"}, 3600)
    store.remember(BROWSER, TAB_B, "token-b", {"username": "eng4"}, 3600)
    assert store.recall(BROWSER, TAB_A).me["username"] == "admin1"
    assert store.recall(BROWSER, TAB_B).me["username"] == "eng4" and len(store) == 2
    store.forget(BROWSER, TAB_B)                                             # eng4 signs out in their tab
    assert store.recall(BROWSER, TAB_A).me["username"] == "admin1"          # the Admin's tab is untouched
    assert store.recall(BROWSER, TAB_B) is None
    store.forget(BROWSER, TAB_B)                                             # twice is harmless
    store.forget(None, None)


def test_signing_in_again_in_a_tab_replaces_that_tabs_sign_in_only():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, TAB_A, "token-a", {"username": "eng1"}, 3600)
    store.remember(BROWSER, TAB_A, "token-b", {"username": "auditor1"}, 3600)
    assert store.recall(BROWSER, TAB_A).token == "token-b" and len(store) == 1


def test_nothing_is_kept_for_a_bad_identifier_an_empty_token_or_a_token_about_to_expire():
    store = SessionStore(clock=Clock())
    assert not store.remember(None, TAB_A, "token", {}, 3600)
    assert not store.remember("evil", TAB_A, "token", {}, 3600)
    assert not store.remember(BROWSER, None, "token", {}, 3600)
    assert not store.remember(BROWSER, "evil", "token", {}, 3600)
    assert not store.remember(BROWSER, TAB_A, "", {}, 3600)
    assert not store.remember(BROWSER, TAB_A, "token", {}, sessions.MARGIN_SECONDS)
    assert len(store) == 0


def test_the_store_has_a_limit_and_drops_the_oldest_and_the_expired_first():
    clock = Clock()
    store = SessionStore(clock=clock, limit=3)
    ids = [f"{i:032x}" for i in range(5)]
    store.remember(ids[0], TAB_A, "t0", {}, 100)                          # expires first
    store.remember(ids[1], TAB_A, "t1", {}, 3600)
    store.remember(ids[2], TAB_A, "t2", {}, 3600)
    clock.now += 100
    store.remember(ids[3], TAB_A, "t3", {}, 3600)                         # t0 expired: dropped, no one else
    assert [store.recall(i, TAB_A) is not None for i in ids[:4]] == [False, True, True, True]
    store.remember(ids[4], TAB_A, "t4", {}, 3600)                         # full: the oldest (t1) goes
    assert [store.recall(i, TAB_A) is not None for i in ids] == [False, False, True, True, True]


# --------------------------------------------------------------------------- after a refresh

def test_a_refresh_asks_the_api_again_and_forgets_a_refused_token():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, TAB_A, "token-a", {"username": "auditor1"}, 3600)
    made = []
    api = resume({COOKIE: BROWSER}, TAB_A, store, lambda: made.append(Answering()) or made[-1])
    assert api is made[0] and api.token == "token-a" and api.asked == [("/auth/me", "token-a")]
    assert api.me["role"] == "Auditor"                                   # role and permissions as they are now
    assert resume({}, TAB_A, store, Answering) is None                    # no cookie: sign in
    assert resume({COOKIE: OTHER}, TAB_A, store, Answering) is None       # someone else's browser, even with the tab
    refused = Answering(SessionExpired(401, "Session expired"))           # revoked, expired, account disabled
    assert resume({COOKIE: BROWSER}, TAB_A, store, lambda: refused) is None
    assert store.recall(BROWSER, TAB_A) is None


def test_after_a_refresh_each_tab_gets_its_own_sign_in_and_a_new_tab_none():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, TAB_A, "token-a", {"username": "auditor1"}, 3600)
    store.remember(BROWSER, TAB_B, "token-b", {"username": "eng4"}, 3600)
    assert resume({COOKIE: BROWSER}, TAB_A, store, Answering).me["username"] == "auditor1"   # not the last one
    assert resume({COOKIE: BROWSER}, TAB_B, store, Answering).me["username"] == "eng4"
    assert resume({COOKIE: BROWSER}, None, store, Answering) is None      # a new tab: the sign-in page
    assert resume({COOKIE: BROWSER}, "not-a-tab", store, Answering) is None
    assert resume({COOKIE: BROWSER}, TAB_A.upper(), store, Answering) is None


def test_a_tab_that_signed_out_never_takes_another_tabs_sign_in():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, TAB_A, "token-a", {"username": "auditor1"}, 3600)
    store.remember(BROWSER, TAB_B, "token-b", {"username": "eng4"}, 3600)
    store.forget(BROWSER, TAB_A)                                         # Sign out in tab A
    assert resume({COOKIE: BROWSER}, TAB_A, store, Answering) is None    # its refresh: the sign-in page
    assert resume({COOKIE: BROWSER}, TAB_B, store, Answering).me["username"] == "eng4"


def test_an_api_that_cannot_answer_just_now_does_not_forget_the_tab():
    store = SessionStore(clock=Clock())
    store.remember(BROWSER, TAB_A, "token-a", {}, 3600)
    down = Answering(ApiError(503, "The API cannot be reached"))
    assert resume({COOKIE: BROWSER}, TAB_A, store, lambda: down) is None
    assert store.recall(BROWSER, TAB_A) is not None and len(store) == 1


def test_a_real_sign_in_survives_a_refresh_until_sign_out(client, db, people):
    """Through the real API: the token found again works, and after Sign out it is refused and forgotten."""
    store = SessionStore()
    first, second = signed_in(db, "auditor1"), signed_in(db, "eng1")      # two tabs, two people
    assert store.remember(BROWSER, TAB_A, first.token, first.me, 3600)
    assert store.remember(BROWSER, TAB_B, second.token, second.me, 3600)
    def new_page():                                                       # a refresh: a new client, same browser
        return Api(base_url="", http=first.http, client_ip="203.0.113.7", timeout=None)

    again = resume({COOKIE: BROWSER}, TAB_A, store, new_page)
    assert again.me["username"] == "auditor1" and again.get("/audit/events", limit=1)
    assert resume({COOKIE: BROWSER}, TAB_B, store, new_page).me["username"] == "eng1"
    first.logout()                                                        # Sign out revokes the token
    assert resume({COOKIE: BROWSER}, TAB_A, store, new_page) is None and store.recall(BROWSER, TAB_A) is None
    assert resume({COOKIE: BROWSER}, TAB_B, store, new_page).me["username"] == "eng1"   # the other person stays


# --------------------------------------------------------------------------- the one-hour sign-in and the app

def test_a_sign_in_lasts_one_hour_and_can_never_be_set_beyond_eight():
    assert Settings.model_fields["jwt_expire_minutes"].default == 60
    bounds = {type(m).__name__: m for m in Settings.model_fields["jwt_expire_minutes"].metadata}
    assert bounds["Ge"].ge == 5 and bounds["Le"].le == 480


def test_the_dashboard_remembers_only_full_sign_ins_and_forgets_at_sign_out():
    code = (ROOT / "frontend" / "dashboard" / "app.py").read_text(encoding="utf-8")
    remember = code.split("sessions.STORE.remember(", 1)[0].rsplit("\n", 3)[-3:]
    assert any('if not st.session_state["must_change"]' in line for line in remember)   # never a temporary one
    sign_in = code.split("def sign_in()", 1)[1].split("\ndef ", 1)[0]
    assert 'st.session_state["tab"] = tab = sessions.new_tab_id()' in sign_in        # never a tab from a link
    forget = 'sessions.STORE.forget(this_browser(), st.session_state.get("tab"))'
    sign_out = code.split("def sign_out()", 1)[1].split("\ndef ", 1)[0]
    assert sign_out.index(forget) < sign_out.index(".logout()")
    assert forget in code.split("def change_password()", 1)[1].split("\ndef ", 1)[0]
    assert "sessions.resume(cookies(), tab, sessions.STORE" in code and "tab = address_tab()" in code


def app_with(state: dict, params: dict | None = None):
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard import DASHBOARD
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    for key, value in state.items():
        page.session_state[key] = value
    page.query_params.update(params or {})
    return page


def test_a_signed_in_tab_keeps_its_identifier_in_its_address():
    from tests.test_dashboard import FakeApi
    page = app_with({"api": FakeApi("Intern"), "tab": TAB_A}, {"site": "BH-001"})
    page.run()
    assert not page.exception and page.query_params.get("tab") in (TAB_A, [TAB_A])  # put back after a menu move
    assert page.query_params.get("site") in ("BH-001", ["BH-001"])                    # other parameters kept


def test_sign_out_takes_the_tab_out_of_the_address():
    from tests.test_dashboard import FakeApi

    class Leaving(FakeApi):
        def logout(self):
            self.left = True

    api = Leaving("Intern")
    page = app_with({"api": api, "tab": TAB_A}, {"tab": TAB_A})
    page.run()
    next(b for b in page.button if b.label == "Sign out").click().run()
    assert not page.exception and api.left and "api" not in page.session_state
    assert "tab" not in page.query_params and [t.value for t in page.title] == ["RAN Data Security"]


def test_the_dashboard_image_holds_every_module_of_the_dashboard():
    """28 Oct: sessions.py was missing from the image's file list, so the dashboard stopped at start in Docker while
    every test passed on the laptop. Each module the dashboard imports must be copied into the image."""
    folder = ROOT / "frontend" / "dashboard"
    copied = next(line for line in (folder / "Dockerfile").read_text(encoding="utf-8").splitlines()
                  if line.startswith("COPY __init__.py"))
    modules = {path.name for path in folder.glob("*.py")}
    assert modules <= set(copied.split()[1:-1])

