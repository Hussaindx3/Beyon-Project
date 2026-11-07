"""The dashboard's "Check a file" page (DC-51, DC-53, TC-58, TC-61): any file, every role, the name never sent, and
whether the antivirus (ClamAV) scanned it, never claimed when it did not."""
import pytest

from dashboard import logic
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import FakeApi, signed_in
from tests.test_rbac import people  # noqa: F401

SHA = "468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e"
BLOCKED = {"verdict": "BLOCKED", "kind": "zip", "type_name": "ZIP package (Office file or archive)",
           "extension": ".xlsm", "size": 23_456, "sha256": SHA, "antivirus": False, "seconds": 0.42,
           "checks": [{"name": "Real type", "status": "ok", "detail": "ZIP package (Office file or archive)", "code": ""},
                      {"name": "Links", "status": "warn", "detail": "=HYPERLINK(\"http://x\") came from the file",
                       "code": "link_to_check"},
                      {"name": "Macros", "status": "block", "detail": "Contains macros, not allowed by company policy.",
                       "code": "macros"}]}
CLEAN = {**BLOCKED, "verdict": "CLEAN", "kind": "text", "type_name": "Text", "extension": "", "size": 10,
         "checks": [{"name": "Real type", "status": "ok", "detail": "Text", "code": ""}]}
VERSION = "ClamAV 1.5.4, signatures 27812 of Tue Nov  3 08:21:04 2026"
SCANNED = {**CLEAN, "antivirus": True, "antivirus_version": VERSION,
           "checks": CLEAN["checks"] + [{"name": "Antivirus", "status": "ok", "detail": "No known malware (ClamAV)",
                                         "code": ""}]}


@pytest.mark.parametrize("name, sent", [
    ("Ahmed salary 2026.PDF", "upload.pdf"), ("run.js. ", "upload.js"), ("report.pdf.exe", "upload.exe"),
    ("archive.tar.gz", "upload.gz"), ("no extension", "upload"), (".bashrc", "upload"), ("odd.<script>", "upload"),
    ("C:\\Users\\x\\Desktop\\plan.docx", "upload.docx"), ("", "upload"),
])
def test_only_the_extension_leaves_the_browser(name, sent):
    assert logic.upload_name(name) == sent


def test_a_file_goes_to_the_api_as_upload_and_the_api_decides(client, db, people):
    from tools.make_guard_samples import file_samples
    intern = signed_in(db, "intern1")                                       # an Intern too: every role
    result = intern.post_file("/files/scan", logic.upload_name("Ahmed CV.pdf"), file_samples()["pdf_launch.pdf"])
    view = logic.file_view(result)
    assert (view["verdict"], view["meaning"], view["type"], view["extension"]) == \
        ("BLOCKED", "Do not open this file.", "PDF document", ".pdf")
    assert view["checks"][0] == {"check": "Active content", "result": "Blocked",
                                 "detail": "Can start a program or open another file on the computer (a Launch action)"}


def test_the_view_puts_the_reasons_first_and_writes_each_result():
    view = logic.file_view(BLOCKED)
    assert [c["result"] for c in view["checks"]] == ["Blocked", "Warning", "OK"]     # never colour alone
    assert (view["found"], view["size"], view["extension"]) == (2, "22.9 KB", ".xlsm")
    assert logic.file_view(CLEAN)["extension"] == "none"


def test_a_clean_file_says_whether_the_antivirus_scanned_it():
    """CLEAN never claims an antivirus scan that did not run (ClamAV not set, or not reachable)."""
    scanned, not_scanned = logic.file_view(SCANNED), logic.file_view(CLEAN)
    assert "scanned by the ClamAV antivirus" in scanned["next_step"] and scanned["antivirus"] == VERSION
    assert scanned["not_checked"] == logic.NOT_CHECKED
    assert "No antivirus scanned it" in not_scanned["next_step"] and not_scanned["antivirus"] == ""
    assert not_scanned["not_checked"].startswith("The antivirus did not scan this file")
    blocked = logic.file_view(BLOCKED)                                    # the other verdicts keep their own words
    assert blocked["next_step"] == logic.FILE_VERDICTS["BLOCKED"][1] and "antivirus did not" in blocked["not_checked"]


def test_the_antivirus_version_is_shown_as_text():
    view = logic.file_view({**SCANNED, "antivirus_version": "=HYPERLINK(\"http://x\")"})
    assert view["antivirus"].startswith("'=")                           # like every text that comes from outside


def file_page():
    from dashboard import views
    views.file_page()


def file_result_page():
    import streamlit as st

    from dashboard import views
    views.file_result(st.session_state["result"])


def test_the_page_says_what_is_checked_and_keeps_nothing_without_a_file():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(file_page, default_timeout=30)
    page.session_state["api"] = FakeApi("Intern")
    page.session_state["file_check"] = ("an-earlier-file", BLOCKED)
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Check a file"]
    assert "file_check" not in page.session_state and not page.button          # nothing to check yet
    assert not page.dataframe and all(f"**{name}**" in page.markdown[0].value for name, _, _ in logic.FILE_CHECKS)
    assert "**Antivirus** (Every file)" in page.markdown[0].value and "ClamAV" in page.markdown[0].value
    assert any(c.value == logic.NOT_CHECKED for c in page.caption)


def test_a_blocked_file_is_shown_with_its_reasons_first_and_text_from_the_file_neutralised():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(file_result_page, default_timeout=30)
    page.session_state["result"] = BLOCKED
    page.run()
    assert not page.exception
    assert page.error[0].value.startswith("BLOCKED: Do not open this file.")
    assert [(m.label, m.value) for m in page.metric] == [("Verdict", "BLOCKED"), ("Points found", "2"),
                                                         ("Real type", "ZIP package (Office file or archive)"),
                                                         ("Size", "22.9 KB")]
    [checks] = page.dataframe
    assert list(checks.value["result"]) == ["Blocked", "Warning", "OK"]
    assert checks.value["detail"][1].startswith("'=HYPERLINK")                 # shown as text, never run
    assert [c.value for c in page.code] == [SHA]


def test_a_clean_file_scanned_by_the_antivirus_shows_its_signatures():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(file_result_page, default_timeout=30)
    page.session_state["result"] = SCANNED
    page.run()
    assert not page.exception and not page.error and not page.warning
    assert "scanned by the ClamAV antivirus" in page.success[0].value
    assert f"Antivirus: {VERSION}." in [c.value for c in page.caption]
    [checks] = page.dataframe
    assert list(checks.value["check"]) == ["Real type", "Antivirus"]


def test_a_clean_file_without_the_antivirus_says_so():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(file_result_page, default_timeout=30)
    page.session_state["result"] = CLEAN
    page.run()
    assert not page.exception and "No antivirus scanned it" in page.success[0].value
    assert not any(c.value.startswith("Antivirus:") for c in page.caption)
    assert any(c.value.startswith("The antivirus did not scan this file") for c in page.caption)
