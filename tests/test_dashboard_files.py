"""The dashboard's "Check a file" page (DC-51, TC-58): any file, every role, the name never sent."""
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
    assert "not an antivirus scan" in logic.file_view(CLEAN)["next_step"]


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
    assert any("no antivirus on the server" in c.value for c in page.caption)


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


def test_a_clean_file_says_it_was_not_an_antivirus_scan():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(file_result_page, default_timeout=30)
    page.session_state["result"] = CLEAN
    page.run()
    assert not page.exception and not page.error and not page.warning
    assert "not an antivirus scan" in page.success[0].value
