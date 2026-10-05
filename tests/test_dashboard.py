"""The dashboard (W6, DF-10, TC-25): role-based pages that read only through the API with the user's token."""
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import app
from app.permissions import PERMISSIONS
from dashboard import logic
from dashboard.client import Api, ApiError, NotAllowed, SessionExpired
from tests.test_auth import PASSWORD, client, db  # noqa: F401  (shared fixtures)
from tests.test_rbac import ROLE_USERS, people  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "dashboard"


def permissions_of(role: str) -> list:
    return [name for name, roles in PERMISSIONS.items() if role in roles]


def signed_in(db, username: str) -> Api:
    api = Api(base_url="", http=TestClient(app), client_ip="203.0.113.7", timeout=None)
    api.login(username, PASSWORD)
    return api


# --------------------------------------------------------------------------- what each role is offered

@pytest.mark.parametrize("role, pages", [
    ("Admin", ["quality", "security"]), ("RAN Engineer", ["quality", "anomalies"]),
    ("Data Analyst", ["quality", "anomalies"]), ("Auditor", ["quality", "anomalies", "security"]),
    ("Intern", ["quality"]),
])
def test_pages_follow_the_permission_matrix(role, pages):
    assert logic.pages_for(permissions_of(role)) == pages


def test_formula_text_is_neutralised_and_times_are_local():
    rows = logic.rows([{"name": "=HYPERLINK(\"http://x\")", "note": "+1", "plain": "Seef 1", "count": 3,
                        "occurred_at": "2026-10-05T06:17:57.466703Z"}],
                      ["name", "note", "plain", "count", "occurred_at"])
    assert rows == [{"name": "'=HYPERLINK(\"http://x\")", "note": "'+1", "plain": "Seef 1", "count": 3,
                     "occurred_at": "2026-10-05 09:17"}]
    shown = logic.rows([{"triaged_by": None, "score": None}, {"triaged_by": "eng1", "score": 90}],
                       ["triaged_by", "score"])
    assert shown == [{"triaged_by": "", "score": None}, {"triaged_by": "eng1", "score": 90}]   # no "None" text


# --------------------------------------------------------------------------- through the real API

def test_every_page_reads_the_api_as_the_user_and_the_api_decides(client, db, people):
    intern = signed_in(db, "intern1")
    overview = logic.quality_overview(intern)
    assert overview["sites_total"] == 0 and "runs" not in overview         # no validation:read for interns
    with pytest.raises(NotAllowed):
        logic.security_view(intern)                                          # hidden page or not, the API refuses
    with pytest.raises(NotAllowed):
        intern.get("/anomalies/runs")

    auditor = signed_in(db, "auditor1")
    assert "runs" in logic.quality_overview(auditor)
    view = logic.security_view(auditor)
    assert {"risks", "findings", "events", "checks"} <= set(view)
    assert auditor.me["role"] == "Auditor" and auditor.can("security_findings:triage")


def test_files_come_from_the_api_export_as_the_user(client, db, people):
    data = signed_in(db, "eng1").download("/exports/sites", region="Capital")
    assert data.startswith("\ufeff".encode()) and data.decode("utf-8").splitlines()[0].startswith("\ufeffsite_id,")
    with pytest.raises(NotAllowed):
        signed_in(db, "intern1").download("/exports/sites")                  # no data:export for interns


def test_sign_in_errors_are_generic_and_a_revoked_session_ends(client, db, people):
    api = Api(base_url="", http=TestClient(app), timeout=None)
    with pytest.raises(ApiError) as refused:
        api.login("eng1", "not-the-password-at-all")
    assert refused.value.status == 401 and refused.value.detail == "Invalid username or password"   # same for any cause
    with pytest.raises(ApiError) as unknown:
        api.login("nobody-like-this", "not-the-password-at-all")
    assert (unknown.value.status, unknown.value.detail) == (401, refused.value.detail)          # no user enumeration
    api = signed_in(db, "eng1")
    token = api.token
    api.logout()
    assert api.token is None
    stale = Api(base_url="", http=TestClient(app), timeout=None)
    stale.token = token
    with pytest.raises(SessionExpired):
        stale.get("/auth/me")                                                # the token was revoked


# --------------------------------------------------------------------------- deployment and configuration

def test_the_dashboard_container_holds_nothing_secret_and_is_reached_only_through_nginx():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    dash = services["dashboard"]
    assert "secrets" not in dash and "volumes" not in dash and "ports" not in dash
    assert dash["networks"] == ["edge"] and dash["restart"] == "unless-stopped"
    assert dash["environment"] == {"DASHBOARD_API_URL": "http://api:8000"}
    assert "dashboard" in services["proxy"]["depends_on"]
    image = (DASHBOARD / "Dockerfile").read_text(encoding="utf-8")
    assert "USER dashuser" in image and "psycopg" not in (DASHBOARD / "requirements.txt").read_text()


def test_streamlit_runs_with_the_safe_settings():
    config = tomllib.loads((DASHBOARD / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert config["server"]["baseUrlPath"] == "dashboard"
    assert config["server"]["enableXsrfProtection"] is True and config["server"]["maxUploadSize"] == 1
    assert config["browser"]["gatherUsageStats"] is False                    # nothing leaves the lab
    assert config["client"]["showErrorDetails"] == "none"                    # no stack traces for users
    assert config["client"]["disableDataExport"] is True                     # exports come from the API
    assert config["runner"]["magicEnabled"] is False


def test_the_dashboard_policy_allows_no_inline_or_foreign_script():
    policy = (ROOT / "nginx" / "snippets" / "dashboard_headers.conf").read_text(encoding="utf-8")
    script_src = re.search(r"script-src ([^;]+);", policy).group(1)
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src and "http" not in script_src
    assert "frame-ancestors 'none'" in policy and "object-src 'none'" in policy and "no-store" in policy
    nginx = (ROOT / "nginx" / "default.conf").read_text(encoding="utf-8")
    block = nginx.split("location ^~ /dashboard/", 1)[1].split("}", 1)[0]
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in block and "dashboard_headers.conf" in block


def test_no_user_data_is_cached_across_sessions_and_no_raw_html_is_rendered():
    code = "\n".join(path.read_text(encoding="utf-8") for path in DASHBOARD.glob("*.py"))
    assert "st.cache_data" not in code and "st.cache_resource" not in code
    assert "unsafe_allow_html" not in code and "st.html(" not in code and "components.html" not in code
    assert "set_cookie" not in code and "localStorage" not in code               # the token stays server-side


# --------------------------------------------------------------------------- the app itself (Streamlit installed)

class FakeApi:
    def __init__(self, role: str):
        self.me = {"username": "someone", "role": role, "permissions": permissions_of(role)}
        self.downloads = []

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        if path == "/sites":
            return {"total": 7, "items": []}
        if path in ("/validation/runs", "/publications") and self.can("validation:read"):
            return []
        raise NotAllowed(403, "Not allowed")

    def download(self, path: str, **params) -> bytes:
        self.downloads.append(path)
        return "\ufeffsite_id\r\n".encode()


def test_sign_in_page_and_an_interns_view():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.run()
    assert [t.value for t in page.title] == ["RAN Data Security"]
    assert [i.label for i in page.text_input] == ["Username", "Password"]

    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.session_state["api"] = FakeApi("Intern")
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Data quality"]
    assert page.metric[0].value == "28"                                        # 7 sites in each of 4 regions
    assert any("shown to engineers, analysts and auditors" in c.value for c in page.caption)
    assert not [b for b in page.button if b.label.startswith("Prepare")]           # interns export nothing


def test_an_engineer_prepares_an_export_from_the_api():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    fake = FakeApi("RAN Engineer")
    page.session_state["api"] = fake
    page.run()
    labels = [b.label for b in page.button]
    assert "Prepare published sites" in labels and "Prepare equipment" in labels
    page.button(key="export-sites").click().run()
    assert not page.exception and fake.downloads == ["/exports/sites"]           # the file came from the API
