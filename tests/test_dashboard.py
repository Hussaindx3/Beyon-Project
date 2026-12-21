"""The dashboard (W6, DF-10, TC-25): role-based pages that read only through the API with the user's token."""
import re
import tomllib
from datetime import datetime, timezone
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
DASHBOARD = ROOT / "frontend" / "dashboard"


def permissions_of(role: str) -> list:
    return [name for name, roles in PERMISSIONS.items() if role in roles]


def signed_in(db, username: str) -> Api:
    api = Api(base_url="", http=TestClient(app), client_ip="203.0.113.7", timeout=None)
    api.login(username, PASSWORD)
    return api


# --------------------------------------------------------------------------- what each role is offered

@pytest.mark.parametrize("role, pages", [
    ("Admin", ["home", "quality", "site", "map", "security", "sitesheets", "files", "guard", "audit", "admin",
               "deletions"]),
    ("RAN Engineer", ["home", "quality", "site", "map", "workflow", "anomalies", "sheets", "sitesheets", "files",
                      "deletions"]),                                   # two engineers approve a deletion (DC-63)
    ("Data Analyst", ["home", "quality", "site", "map", "workflow", "anomalies", "sheets", "sitesheets", "files"]),
    ("Auditor", ["home", "quality", "site", "map", "workflow", "anomalies", "security", "sitesheets", "files", "guard",
                 "audit", "deletions"]),
    ("Intern", ["home", "quality", "site", "map", "files"]),           # "Check a file" (DC-51), the map (DC-70)
])
def test_pages_follow_the_permission_matrix(role, pages):
    assert logic.pages_for(permissions_of(role)) == pages              # Home first: the page after sign-in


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


def test_a_sheet_goes_to_the_api_as_it_is_and_the_api_decides(client, db, people, tmp_path):
    from tests.test_check_site_sheet import clean_rows, save
    rows = clean_rows(12)
    rows[3][7] = None                                                        # Excel row 4: no latitude
    data = save(tmp_path / "any name.xlsx", rows).read_bytes()
    result = signed_in(db, "eng1").post_file("/sheets/check", "Northern sites (v3).xlsx", data)
    assert (result["rows"], result["by_severity"]["High"]) == (12, 1)
    assert [(p["rule_id"], p["row"]) for p in result["issues"]] == [("SH-01", 4)]
    view = logic.sheet_view(result)
    assert view["per_rule"] == [{"label": "SH-01 Mandatory fields present", "rule_id": "SH-01", "severity": "High",
                                 "problems": 1}]
    assert view["severities"] == ["High"] and view["not_shown"] == 0 and view["skipped"] == []
    with pytest.raises(ApiError) as refused:
        signed_in(db, "analyst1").post_file("/sheets/check", "report.pdf", b"%PDF-1.7")
    assert refused.value.status == 415                                       # the API checks the type, not the page
    with pytest.raises(NotAllowed):
        signed_in(db, "intern1").post_file("/sheets/check", "sites.xlsx", data)


def test_blocked_files_come_from_the_audit_chain_and_only_admins_and_auditors_read_them(client, db, people):
    from tests.test_guard_reports import REPORT, SHA, enrol
    token = enrol(client, "admin1", device="BTC-LT-0412")["token"]
    warning = {**REPORT, "extension": ".exe", "verdict": "WARNING", "reasons": ["program"]}
    blocked = {**REPORT, "kind": "zip", "extension": ".docm", "reasons": ["macros", "damaged_office"]}
    for body in (REPORT, warning, blocked):
        assert client.post("/guard/reports", json=body, headers={"Authorization": f"Bearer {token}"}).status_code == 202
    for username in ("auditor1", "admin1"):
        view = logic.guard_view(signed_in(db, username))
        assert [r["verdict"] for r in view["reports"]] == ["BLOCKED", "WARNING", "BLOCKED"]          # newest first
        assert view["reports"][0] | {"event_id": 0, "occurred_at": ""} == {
            "event_id": 0, "occurred_at": "", "computer": "BTC-LT-0412", "verdict": "BLOCKED", "real_type": "zip",
            "extension": ".docm", "reasons": "Damaged Office file; Macros (not allowed)", "fingerprint": SHA}
        assert (view["blocked_today"], view["blocked_week"], view["computers"]) == (2, 2, 1)
    for username in ("eng1", "analyst1", "intern1"):
        with pytest.raises(NotAllowed):
            logic.guard_view(signed_in(db, username))                       # the API refuses, not the menu


def test_a_guard_report_is_read_in_plain_english_and_counted_in_bahrain_days():
    def event(event_id, event_type, at, message):
        return {"event_id": event_id, "event_type": event_type, "occurred_at": at, "message": message}

    message = "guard_file_blocked device=PC-{} kind=exe ext={} reasons={} sha256=" + "a" * 64 + " username=guard:PC-{}"
    events = {"guard_file_blocked": [
        event(4, "guard_file_blocked", "2026-10-20T07:00:00Z", message.format(1, ".pdf", "disguised_program", 1)),
        event(3, "guard_file_blocked", "2026-10-19T21:30:00Z", message.format(2, "-", "malware,newcode", 2)),  # 00:30
        event(2, "guard_file_blocked", "2026-10-19T20:30:00Z", message.format(1, ".xlsm", "antivirus_unavailable", 1)),
        event(1, "guard_file_blocked", "2026-10-10T08:00:00Z", message.format(1, ".exe", "program", 1))],
        "guard_file_warning": [
        event(5, "guard_file_warning", "2026-10-20T08:00:00Z", message.format(3, ".exe", "program", 3))]}

    class Audit:
        def get(self, path, event_type, **page):
            assert path == "/audit/events"
            return {"total": len(events[event_type]), "items": events[event_type]}

    view = logic.guard_view(Audit(), now=datetime(2026, 10, 20, 9, 0, tzinfo=timezone.utc))
    assert [r["event_id"] for r in view["reports"]] == [5, 4, 3, 2, 1]
    assert [r["reasons"] for r in view["reports"]][1:4] == [
        "Program disguised as a document", "Malware (Windows Defender); newcode", "Antivirus could not scan"]
    assert view["reports"][2]["extension"] == "" and view["reports"][0]["verdict"] == "WARNING"
    assert (view["blocked_today"], view["blocked_week"], view["computers"]) == (2, 3, 3)   # 20 Oct starts 21:00 UTC
    assert logic.short_fingerprint("a" * 64) == "a" * 12 + "…" and logic.short_fingerprint("") == ""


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
    assert config["server"]["enableXsrfProtection"] is True and config["server"]["maxUploadSize"] == 20   # one sheet
    assert config["browser"]["gatherUsageStats"] is False                    # nothing leaves the lab
    assert config["client"]["showErrorDetails"] == "none"                    # no stack traces for users
    assert config["client"]["disableDataExport"] is True                     # exports come from the API
    assert config["runner"]["magicEnabled"] is False


def test_the_dashboard_policy_allows_no_inline_or_foreign_script():
    policy = (ROOT / "infra" / "nginx" / "snippets" / "dashboard_headers.conf").read_text(encoding="utf-8")
    script_src = re.search(r"script-src ([^;]+);", policy).group(1)
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src and "http" not in script_src
    assert "frame-ancestors 'none'" in policy and "object-src 'none'" in policy
    assert "add_header Cache-Control $dashboard_cache_control always;" in policy      # no-store, pages no-transform
    nginx = (ROOT / "infra" / "nginx" / "default.conf").read_text(encoding="utf-8")
    block = nginx.split("location ^~ /dashboard/", 1)[1].split("}", 1)[0]
    assert "proxy_set_header X-Forwarded-For $visitor;" in block and "dashboard_headers.conf" in block


def test_no_user_data_is_cached_across_sessions_and_no_raw_html_is_rendered():
    code = "\n".join(path.read_text(encoding="utf-8") for path in DASHBOARD.glob("*.py"))
    assert "st.cache_data" not in code and "st.cache_resource" not in code
    assert "unsafe_allow_html" not in code and "st.html(" not in code and "components.html" not in code
    assert "set_cookie" not in code and "localStorage" not in code               # the token stays server-side


# --------------------------------------------------------------------------- the app itself (Streamlit installed)

def quality_page():
    from dashboard import views
    views.quality_page()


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
        if path == "/sheets/checks" and self.can("validation:read"):
            return getattr(self, "sheet_checks", [])
        raise NotAllowed(403, "Not allowed")

    def download(self, path: str, **params) -> bytes:
        self.downloads.append(path)
        return "\ufeffsite_id\r\n".encode()


def test_sign_in_page_and_an_interns_view():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.run()
    assert [t.value for t in page.title] == ["RAN Data Security"]
    assert [i.label for i in page.text_input] == ["Username", "Password", "Username"]     # the last: DC-68
    assert [e.label for e in page.expander] == ["Forgot your password?"]

    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.session_state["api"] = FakeApi("Intern")
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Home"]          # the first page after sign-in

    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    page.session_state["api"] = FakeApi("Intern")
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Data quality"]
    assert page.metric[0].value == "28"                                        # 7 sites in each of 4 regions
    assert any("shown to engineers, analysts and auditors" in c.value for c in page.caption)
    assert not [b for b in page.button if b.label.startswith("Prepare")]           # interns export nothing


# --------------------------------------------------------------------------- the company's logo (DC-67)

def logos(element) -> list:
    """The alt texts of every picture in a part of a page (Streamlit's testing tool has no list of pictures)."""
    found = [image.alt for image in element.proto.imgs] if getattr(element, "type", None) == "image" else []
    children = getattr(element, "children", None)
    for child in (children.values() if isinstance(children, dict) else []):
        found += logos(child)
    return found


def test_the_company_logo_is_at_the_top_right_of_every_page():
    """DC-67: Batelco by Beyon's logo at the top right of the sign-in page, of Home and of every page's title row."""
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.run()                                                           # the sign-in page
    top = next(iter(page.main.children.values()))
    assert not page.exception and "JUSTIFY_END" in str(top.proto) and logos(top) == ["Batelco by Beyon"]

    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.session_state["api"] = FakeApi("Intern")
    page.run()                                                           # Home: the logo above Refresh, on the right
    assert not page.exception and [t.value for t in page.title] == ["Home"]
    assert logos(page.main).count("Batelco by Beyon") == 1

    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    page.session_state["api"] = FakeApi("Intern")
    page.run()                                                           # a page with header(): title, then logo
    row = next(iter(page.main.children.values()))
    words, logo = row.children.values()
    assert not page.exception and "direction: HORIZONTAL" in str(row.proto)
    assert [t.value for t in words.children.values() if t.type == "title"] == ["Data quality"]
    assert logos(logo) == ["Batelco by Beyon"] and logos(page.main) == ["Batelco by Beyon"]
    assert page.caption[0].value.startswith("The trusted RAN data")      # the sentence under the row, full width


def test_the_company_logo_is_a_small_picture_copied_into_the_image():
    """The picture is served by the dashboard itself (the page asks nothing from outside the lab for it), and every
    file the code opens next to itself is in the image's file list: a missing one stops the page in Docker while every
    test passes on the laptop, as sessions.py did on 28 Oct."""
    data = (DASHBOARD / "batelco_by_beyon.png").read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) < 100_000
    assert int.from_bytes(data[16:20], "big") >= 300                   # sharp at 150 px on a high-density screen
    copied = next(line for line in (DASHBOARD / "Dockerfile").read_text(encoding="utf-8").splitlines()
                  if line.startswith("COPY __init__.py")).split()[1:-1]
    named = {name for module in ("app.py", "views.py")
             for name in re.findall(r'with_name\("([^"]+)"\)', (DASHBOARD / module).read_text(encoding="utf-8"))}
    assert "batelco_by_beyon.png" in named and named <= set(copied)


PUBLICATION = {"publication_id": 4, "records_published": 17312, "records_held_back": 34,
               "metrics": {"completeness_before_pct": 99.92, "completeness_after_pct": 100.0,
                           "duplicate_sites_before": 3, "duplicate_sites_after": 0,
                           "issues_before": 15, "issues_after_corrections": 14}}


def test_the_latest_publication_shows_before_and_after():
    """Every kind of tile at once: with a change, with a change and its colour, and without a change."""
    testing = pytest.importorskip("streamlit.testing.v1")

    class WithPublication(FakeApi):
        def get(self, path: str, **params):
            return [PUBLICATION] if path == "/publications" else super().get(path, **params)

    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    page.session_state["api"] = WithPublication("RAN Engineer")
    page.run()
    assert not page.exception
    shown = {m.label: m.value for m in page.metric}
    assert shown["Completeness"] == "100.00%" and shown["Records published"] == "17,312"
    assert shown["Duplicate sites"] == "0" and shown["Issues left after corrections"] == "14"


def test_an_engineer_prepares_an_export_from_the_api():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    fake = FakeApi("RAN Engineer")
    page.session_state["api"] = fake
    page.run()
    labels = [b.label for b in page.button]
    assert "Prepare published sites" in labels and "Prepare equipment" in labels
    page.button(key="export-sites").click().run()
    assert not page.exception and fake.downloads == ["/exports/sites"]           # the file came from the API


DEPARTMENT_CHECKS = [
    {"event_id": 812, "checked_at": "2026-11-08T11:30:00Z", "checked_by": "eng4", "department": "OSS",
     "rows": 1063, "issues": 5237, "high": 4432, "medium": 348, "low": 55, "review": 402, "score": 65.9,
     "grade": "Poor", "parts": [{"name": "completeness", "weight": 0.35, "value": 78.6},
                                {"name": "validity", "weight": 0.35, "value": 27.5},
                                {"name": "uniqueness", "weight": 0.15, "value": 93.4},
                                {"name": "plausibility", "weight": 0.15, "value": 98.1}]},
    {"event_id": 790, "checked_at": "2026-11-07T08:05:00Z", "checked_by": "=cmd", "department": "RNP",
     "rows": 993, "issues": 459, "high": 0, "medium": 0, "low": 0, "review": 459, "score": 98.8,
     "grade": "Good", "parts": [{"name": "completeness", "weight": 0.35, "value": 96.8},
                                {"name": "validity", "weight": 0.35, "value": 100.0},
                                {"name": "uniqueness", "weight": 0.15, "value": 100.0},
                                {"name": "plausibility", "weight": 0.15, "value": 100.0}]}]


def test_each_department_file_shows_its_own_score_on_data_quality():
    """DC-55, TC-63: not the monthly upload's 99.8 for everyone, but each department's file with its score."""
    testing = pytest.importorskip("streamlit.testing.v1")
    fake = FakeApi("Data Analyst")
    fake.sheet_checks = DEPARTMENT_CHECKS
    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    page.session_state["api"] = fake
    page.run()
    assert not page.exception and "Department files" in [h.value for h in page.subheader]
    frame = page.dataframe[0].value
    assert list(frame["department"]) == ["OSS", "RNP"] and list(frame["grade"]) == ["Poor", "Good"]
    assert list(frame["checked_by"]) == ["eng4", "'=cmd"]                       # formula text neutralised
    assert list(frame["checked_at"]) == ["2026-11-08 14:30", "2026-11-07 11:05"]   # Bahrain time
    assert "OSS: 1,063 rows, 5,237 problems (4,432 High, 348 Medium, 55 Low, 402 Review)" in [t.value for t in page.text]
    assert [bar.proto.text.split("  ")[0] for bar in page.get("progress")] == [
        "Completeness: 78.6%", "Validity: 27.5%", "Uniqueness: 93.4%", "Plausibility: 98.1%"]   # its own parts
    assert page.selectbox(key="files-check").value == 812                      # the newest file first
    page.selectbox(key="files-department").set_value("RNP").run()
    assert not page.exception and list(page.dataframe[0].value["department"]) == ["RNP"]
    assert any(t.value.startswith("RNP: 993 rows") for t in page.text)
    assert page.get("progress")[1].proto.text.startswith("Validity: 100.0%")


def test_data_quality_says_how_to_add_a_department_file_when_there_is_none():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    page.session_state["api"] = FakeApi("Auditor")
    page.run()
    assert not page.exception and "Department files" in [h.value for h in page.subheader]
    assert any(i.value.startswith("No department sheet checked yet") for i in page.info)


def test_a_sheet_and_its_department_go_to_the_api_and_come_back_on_data_quality(client, db, people, tmp_path):
    from tests.test_check_site_sheet import clean_rows, save
    data = save(tmp_path / "sheet.xlsx", clean_rows(12)).read_bytes()
    engineer = signed_in(db, "eng1")
    engineer.post_file("/sheets/check", "Voice core sites.xlsx", data, department="VOICE_CORE")
    checks = logic.quality_overview(signed_in(db, "auditor1"))["sheet_checks"]
    assert [(c["department"], c["checked_by"], c["rows"]) for c in checks] == [("Voice Core", "eng1", 12)]
    with pytest.raises(ApiError) as refused:
        engineer.post_file("/sheets/check", "sites.xlsx", data, department="Voice core sites")    # typed text
    assert refused.value.status == 422


SHEET_RESULT = {
    "rows": 993, "columns": 21, "recognised": 20, "rules_version": "1.0", "rules_sha256": "ab" * 32,
    "by_severity": {"High": 1, "Medium": 0, "Low": 0, "Review": 2}, "issues_total": 1003,
    "rules": [{"rule_id": "SG-01", "name": "Text that a spreadsheet would run as a formula", "dimension": "Security",
               "severity": "High", "issues": 1, "action": "Remove the leading character."},
              {"rule_id": "SH-15", "name": "Two sites less than 10 m apart", "dimension": "Accuracy",
               "severity": "Review", "issues": 2, "action": "Confirm the position."}],
    "skipped": [{"rule_id": "SH-04", "name": "3G, 4G and 5G IDs belong to the same site",
                 "missing_columns": ["site id (4g)", "site id (5g)"]}],
    "issues": [{"row": 6, "site": "XAB0004", "rule_id": "SG-01", "severity": "High", "column": "Site Name",
                "value": '=HYPERLINK("http://x","Saar")', "problem": "Site Name would run as a formula"},
               {"row": 188, "site": "XAB0186", "rule_id": "SH-15", "severity": "Review", "column": "Lat",
                "value": "26.2", "problem": "Lat 4 m from row 157"},
               {"row": 482, "site": "XAB0480", "rule_id": "SH-15", "severity": "Review", "column": "Lat",
                "value": "26.1", "problem": "Lat 6 m from row 247"}],
}

COLUMN = {"filled": 3, "empty": 0, "empty_pct": 0.0, "unique": False, "top_values": [], "stats": None,
          "histogram": [], "timeline": [], "earliest": None, "latest": None, "outliers": 0}
ANALYSIS = {
    "quality": {"score": 96.2, "grade": "Fair", "capped": True,
                "parts": [{"name": "completeness", "weight": 0.35, "value": 98.8},
                          {"name": "validity", "weight": 0.35, "value": 89.6},
                          {"name": "uniqueness", "weight": 0.15, "value": 99.4},
                          {"name": "plausibility", "weight": 0.15, "value": 99.8}]},
    "kinds": {"text": 2, "number": 1},
    "columns": [{**COLUMN, "name": "=Site Name", "kind": "text", "distinct": 3},
                {**COLUMN, "name": "Owner", "kind": "text", "distinct": 2,
                 "top_values": [{"value": "Rented", "count": 2}, {"value": "@Owned", "count": 1}]},
                {**COLUMN, "name": "Height", "kind": "number", "distinct": 3, "outliers": 1,
                 "stats": {"min": 24.0, "max": 310.0, "mean": 120.0, "median": 26.0, "std": 134.4},
                 "histogram": [{"start": 24.0, "end": 167.0, "count": 2}, {"start": 167.0, "end": 310.0, "count": 1}]}],
    "duplicate_rows": 1, "duplicate_examples": [{"row": 162, "same_as": 31}],
    "repeated_identifiers": [{"column": "3G ID", "values": 1, "examples": [{"value": "XAB0030", "rows": [31, 162]}]}],
    "outliers_total": 1, "outliers": [{"row": 43, "column": "Height", "value": 310.0, "side": "high", "limit": 59.0}],
}


def sheet_result_page():
    import streamlit as st

    from dashboard import views
    views.sheet_result(st.session_state["result"])


def test_a_sheet_result_is_shown_in_tables_with_formula_text_neutralised():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(sheet_result_page, default_timeout=30)
    page.session_state["result"] = SHEET_RESULT
    page.run()
    assert not page.exception
    assert [(m.label, m.value) for m in page.metric] == [("Problems", "1,003"), ("High", "1"), ("Medium", "0"),
                                                         ("Low", "0"), ("Review", "2")]
    problems = problems_table(page)
    assert list(problems["row"]) == [6, 188, 482]
    assert problems["value"][0] == "'" + SHEET_RESULT["issues"][0]["value"]          # shown as text, never run
    assert any("1,000 more are counted above" in c.value for c in page.caption)
    page.multiselect[0].set_value(["Review"]).run()
    assert list(problems_table(page)["rule_id"]) == ["SH-15", "SH-15"]


def problems_table(page):
    return next(d.value for d in page.dataframe if "problem" in d.value.columns)


def test_a_sheet_result_with_its_analysis_shows_the_score_columns_and_repeats():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(sheet_result_page, default_timeout=30)
    page.session_state["result"] = {**SHEET_RESULT, "analysis": ANALYSIS}
    page.run()
    assert not page.exception
    assert [m.label for m in page.metric][:7] == ["Problems", "High", "Medium", "Low", "Review", "Far-out values",
                                                  "Repeated rows"]
    assert [t.label for t in page.tabs] == ["Problems", "Columns", "Distributions", "Repeats and outliers", "Rules"]
    assert any("Graded Fair, not Good" in w.value for w in page.warning)              # a High problem caps the grade
    columns = next(d.value for d in page.dataframe if "holds" in d.value.columns)
    assert list(columns["column"]) == ["'=Site Name", "Owner", "Height"]              # names from the file, neutralised
    assert list(problems_table(page)["row"]) == [6, 188, 482]
    page.multiselect[0].set_value(["High"]).run()
    assert list(problems_table(page)["rule_id"]) == ["SG-01"]
    outliers = next(d.value for d in page.dataframe if "side" in d.value.columns)
    assert list(outliers["row"]) == [43]


def test_a_columns_spread_is_shaped_for_its_chart():
    owner, height = ANALYSIS["columns"][1], ANALYSIS["columns"][2]
    assert logic.distribution(owner)["rows"] == [{"value": "Rented", "count": 2}, {"value": "'@Owned", "count": 1}]
    assert [r["range"] for r in logic.distribution(height)["rows"]] == ["24 to 167", "167 to 310"]
    assert logic.distribution(ANALYSIS["columns"][0])["rows"] == []                  # every value different: an ID
    assert logic.repeated_identifier_rows(ANALYSIS) == [{"column": "3G ID", "value": "XAB0030", "rows": "31, 162"}]


def sheet_page():
    from dashboard import views
    views.sheet_page()


class GuardApi(FakeApi):
    def __init__(self, items: list):
        super().__init__("Auditor")
        self.items = items

    def get(self, path: str, **params):
        if path == "/audit/events":
            found = [e for e in self.items if e["event_type"] == params["event_type"]]
            return {"total": len(found), "items": found}
        return super().get(path, **params)


def guard_page():
    from dashboard import views
    views.guard_page()


def test_the_blocked_files_page_shows_counts_a_table_and_the_pdpl_note():
    testing = pytest.importorskip("streamlit.testing.v1")
    sha = "468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e"
    page = testing.AppTest.from_function(guard_page, default_timeout=30)
    page.session_state["api"] = GuardApi([{
        "event_id": 9, "event_type": "guard_file_blocked", "occurred_at": "2026-10-10T06:17:57Z",
        "message": f"guard_file_blocked device=BTC-LT-0412 kind=exe ext=.xlsx reasons=disguised_program sha256={sha}"}])
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Blocked files"]
    assert [m.label for m in page.metric] == ["Blocked today", "Blocked in the last 7 days", "Computers reporting"]
    assert page.metric[2].value == "1"
    assert any("File names are never collected (PDPL)" in c.value for c in page.caption)
    [shown] = page.dataframe
    assert list(shown.value.columns) == ["occurred_at", "computer", "verdict", "real_type", "extension", "reasons",
                                         "fingerprint"]
    assert shown.value.iloc[0].tolist() == ["2026-10-10 09:17", "BTC-LT-0412", "BLOCKED", "exe", ".xlsx",
                                            "Program disguised as a document", sha]   # shown shortened, kept whole


def test_the_blocked_files_page_says_so_when_nothing_was_reported():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(guard_page, default_timeout=30)
    page.session_state["api"] = GuardApi([])
    page.run()
    assert not page.exception and not page.dataframe
    assert [m.value for m in page.metric] == ["0", "0", "0"]
    assert any("No RAN Guard report yet" in i.value for i in page.info)
    assert any("File names are never collected (PDPL)" in c.value for c in page.caption)


def test_the_sheet_page_offers_an_upload_and_keeps_nothing_without_a_file():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(sheet_page, default_timeout=30)
    page.session_state["api"] = FakeApi("RAN Engineer")
    page.session_state["sheet_check"] = ("an-earlier-file", SHEET_RESULT)
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Check a sheet"]
    assert "sheet_check" not in page.session_state                           # no file chosen: no old result kept
    assert not page.metric and not page.button                                # nothing to check yet
    assert page.selectbox[0].label == "Department the sheet comes from" and page.selectbox[0].value is None
