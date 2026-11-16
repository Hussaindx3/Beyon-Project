"""Fixes from the page-by-page review of the dashboard (DC-58, TC-66): the review form lists the findings instead of
asking for a typed ID and is not offered when there is nothing to review; the Site risk tab says why it is empty;
the risk charts keep room for every row; and "Check a file" says "programs or scripts"."""
import pytest

from dashboard import logic
from tests.test_dashboard import permissions_of
from tests.test_ids_import import AUDIT, NETWORK, SecurityApi


# --------------------------------------------------------------------------- the choices, without Streamlit

def test_review_choices_read_like_the_table_and_never_offer_a_finding_about_the_reviewer():
    mine = {**AUDIT, "finding_id": 5, "subject": "auditor1", "status": "false_positive"}
    choices = logic.triage_choices([NETWORK, AUDIT, mine], "finding_id", "subject", "auditor1")
    assert choices == {7: "7: SB-11 Network alert (Suricata), system, open",
                       6: "6: SB-01 Failed sign-in burst, eng1, open"}           # 5 is about auditor1: the API refuses
    formula = {"anomaly_id": 3, "detector_id": "AN-01", "detector_name": "Site moved", "site_id": "=cmd|' /C calc'!A0",
               "status": "open"}
    no_site = {**formula, "anomaly_id": 4, "site_id": None}
    assert logic.triage_choices([formula, no_site], "anomaly_id", "site_id") == {
        3: "3: AN-01 Site moved, '=cmd|' /C calc'!A0, open",                   # neutralised like every table cell
        4: "4: AN-01 Site moved, no site, open"}
    assert logic.triage_choices([], "anomaly_id", "site_id") == {}


def test_an_empty_site_risk_tab_says_there_is_no_finding_not_that_a_permission_is_missing():
    assert logic.site_risk_empty_text(True) == "No site is at risk in this run: it has no open or confirmed finding."
    assert "engineers, analysts and auditors" in logic.site_risk_empty_text(False)


# --------------------------------------------------------------------------- the charts

# Measured with Streamlit 1.66's chart theme (autosize "fit", its paddings and fonts): the x axis takes 67 px of the
# height a chart asks for, and a legend 70 px with one row of entries, 86 px with two.
AXIS, LEGEND_1, LEGEND_2 = 67, 70, 86


@pytest.mark.parametrize("rows", [1, 2, 3, 12])
def test_every_chart_keeps_a_full_row_for_each_bar_once_streamlit_fits_its_axis_and_legend(rows):
    from dashboard import views
    assert views._height(rows) - AXIS >= views.ROW * rows                                 # no legend
    assert views._height(rows, legend_entries=2) - AXIS - LEGEND_1 >= views.ROW * rows    # High and Low
    assert views._height(rows, legend_entries=3) - AXIS - LEGEND_2 >= views.ROW * rows    # the risk charts


def test_the_risk_chart_of_two_users_asks_for_room_for_both():
    from dashboard import views
    two = [{"username": "hamed", "risk": 20, "level": "Low", "findings": 1, "detectors": ["SB-07"]},
           {"username": "admin1", "risk": 20, "level": "Low", "findings": 1, "detectors": ["SB-07"]}]
    height = views.risk_chart(two, "username").to_dict()["height"]
    assert height - AXIS - LEGEND_2 >= 2 * views.ROW                     # was 168: a 15 px plot, names on top of each other


# --------------------------------------------------------------------------- RAN Guard's wording

def test_a_package_with_programs_says_programs_or_scripts():
    from guard.scan import plural
    assert plural(1, "program or script", "programs or scripts") == "1 program or script"
    assert plural(8, "program or script", "programs or scripts") == "8 programs or scripts"
    assert (plural(1, "link"), plural(3, "link")) == ("1 link", "3 links")


def test_check_a_file_says_programs_or_scripts_for_a_package_with_two(tmp_path):
    pytest.importorskip("yara")
    pytest.importorskip("oletools")
    from guard import scan
    from tools.make_guard_samples import FAKE_PROGRAM, package
    path = tmp_path / "two programs.zip"
    path.write_bytes(package(("a.exe", FAKE_PROGRAM), ("b.ps1", b"# nothing runs")))
    report = scan.scan_file(path, antivirus=False, report_to_framework=False)
    detail = next(c.detail for c in report.checks if c.code == "program_inside")
    assert detail.startswith("Holds 2 programs or scripts (")


# --------------------------------------------------------------------------- the pages (Streamlit installed)

class ReviewingAuditor(SecurityApi):
    """The Security page's findings, one of them about the signed-in Auditor; records what the page posts."""

    def __init__(self):
        super().__init__()
        self.posts = []

    def get(self, path: str, **params):
        if path == "/security/findings":
            mine = {**AUDIT, "finding_id": 5, "subject": "auditor1"}
            return {"total": 3, "items": [NETWORK, AUDIT, mine]}
        return super().get(path, **params)

    def post(self, path: str, body=None, timeout=None):
        self.posts.append((path, body))
        return {}


class AnomalyApi:
    def __init__(self, findings: list):
        self.me = {"username": "eng1", "role": "RAN Engineer", "permissions": permissions_of("RAN Engineer")}
        self.findings, self.posts = findings, []

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        run = {"run_id": 57, "batch_id": 68, "anomaly_count": len(self.findings), "started_at": "2026-11-12T07:00:00Z",
               "sites_high": 0, "sites_medium": 0, "sites_low": 0, "batch_flags": 0}
        risks = [{"site_id": f["site_id"], "risk": 80, "level": "High", "findings": 1, "detectors": [f["detector_id"]]}
                 for f in self.findings]
        return {"/anomalies/runs": [run], "/anomalies/runs/57": run,
                "/anomalies": {"total": len(self.findings), "items": self.findings},
                "/risk/scores": {"total": len(risks), "items": risks}}[path]

    def post(self, path: str, body=None, timeout=None):
        self.posts.append((path, body))
        return {}


def security_page_alone():
    from dashboard import views
    views.security_page()


def anomalies_page_alone():
    from dashboard import views
    views.anomalies_page()


def test_an_auditor_chooses_a_finding_from_the_list_and_never_one_about_themselves():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(security_page_alone, default_timeout=30)
    api = page.session_state["api"] = ReviewingAuditor()
    page.run()
    assert not page.exception and not page.number_input                     # no typed ID any more
    finding = next(s for s in page.selectbox if s.label == "Finding")
    assert finding.options == ["7: SB-11 Network alert (Suricata), system, open",
                               "6: SB-01 Failed sign-in burst, eng1, open"] and finding.value is None
    assert any("Findings about you are not listed" in c.value for c in page.caption)
    finding.select(7)
    next(s for s in page.selectbox if s.label == "Decision").select("confirmed")
    page.text_area[0].input("Scripted lab scenario of 4 November")
    next(b for b in page.button if b.label == "Save decision").click().run()
    assert api.posts == [("/security/findings/7/triage",
                          {"status": "confirmed", "note": "Scripted lab scenario of 4 November"})]


def test_saving_without_a_finding_posts_nothing():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(security_page_alone, default_timeout=30)
    api = page.session_state["api"] = ReviewingAuditor()
    page.run()
    next(b for b in page.button if b.label == "Save decision").click().run()
    assert not page.exception and api.posts == []
    assert any("Choose a finding first" in w.value for w in page.warning)


def test_a_run_with_no_finding_offers_no_review_and_says_why_site_risk_is_empty():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(anomalies_page_alone, default_timeout=30)
    page.session_state["api"] = AnomalyApi([])
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Anomalies and site risk"]
    assert not [e for e in page.expander if e.label.startswith("Review")]          # nothing to review: no form
    assert "No site is at risk in this run: it has no open or confirmed finding." in [c.value for c in page.caption]
    assert not any("roles that may read it" in c.value for c in page.caption)


def test_an_engineer_reviews_an_anomaly_chosen_from_the_run():
    testing = pytest.importorskip("streamlit.testing.v1")
    finding = {"anomaly_id": 12, "run_id": 57, "detector_id": "AN-01", "detector_name": "Site moved", "score": 80,
               "table_name": "sites", "record_id": "BH-CAP-7005", "site_id": "BH-CAP-7005", "related_id": "",
               "message": "Moved about 2.5 km", "status": "open", "triaged_by": None}
    page = testing.AppTest.from_function(anomalies_page_alone, default_timeout=30)
    api = page.session_state["api"] = AnomalyApi([finding])
    page.run()
    assert not page.exception
    choice = next(s for s in page.selectbox if s.label == "Finding")
    assert choice.options == ["12: AN-01 Site moved, BH-CAP-7005, open"]
    choice.select(12)
    next(s for s in page.selectbox if s.label == "Decision").select("false_positive")
    page.text_area[0].input("Planned move, work order checked")
    next(b for b in page.button if b.label == "Save decision").click().run()
    assert api.posts == [("/anomalies/12/triage", {"status": "false_positive", "note": "Planned move, work order checked"})]
