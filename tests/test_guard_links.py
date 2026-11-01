"""RAN Guard's link step (backend/guard/officelinks.py with quality/links.py; phase 4, step 4.3; T-45, SR-18)."""
import socket

import pytest

from guard.officelinks import OfficeLink, internet_shortcut, links_in_part
from tools.make_link_samples import office_samples, one_link_workbook, word_document

OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("RAN Guard tried to use the network to check a link")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def rels(*relationships: str) -> bytes:
    return (f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'{"".join(relationships)}</Relationships>').encode()


def test_links_are_read_from_relationships_formulas_and_fields():
    found = links_in_part("word/_rels/document.xml.rels", rels(
        f'<Relationship Id="r1" Type="{OFFICE}/hyperlink" Target="https://www.example.com/" TargetMode="External"/>',
        f'<Relationship Id="r2" Type="{OFFICE}/attachedTemplate" Target="https://t.lab.invalid/x.dotm" '
        'TargetMode="External"/>',
        f'<Relationship Id="r3" Type="{OFFICE}/styles" Target="styles.xml"/>',                       # inside the file
        f'<Relationship Id="r4" Type="{OFFICE}/externalLinkPath" Target="Book2.xlsx" TargetMode="External"/>'))
    assert found == [OfficeLink("https://www.example.com/", "hyperlink"),
                     OfficeLink("https://t.lab.invalid/x.dotm", "loads")]       # the workbook link: content rule
    sheet = b'<c><f>HYPERLINK("http://192.0.2.10/a","Open")</f></c><c><f>HYPERLINK(&quot;https://ok.example&quot;)</f></c>'
    assert links_in_part("xl/worksheets/sheet1.xml", sheet) == [OfficeLink("http://192.0.2.10/a", "formula"),
                                                                 OfficeLink("https://ok.example", "formula")]
    field = b'<w:instrText> HYPERLINK "javascript:alert(1)" </w:instrText>'
    assert links_in_part("word/document.xml", field) == [OfficeLink("javascript:alert(1)", "field")]
    assert links_in_part("word/_rels/document.xml.rels", b"<not xml") == []          # damaged: nothing, no crash


def test_the_target_of_an_internet_shortcut_is_read():
    assert internet_shortcut("[InternetShortcut]\r\nIconIndex=0\r\nURL=https://www.example.com/\r\n") == \
        "https://www.example.com/"
    assert internet_shortcut("[Other]\r\nName=x\r\n") is None


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    pytest.importorskip("yara")
    pytest.importorskip("oletools")
    from guard import scan
    from guard.antivirus import AvResult
    monkeypatch.setattr(scan, "scan_with_defender", lambda path: AvResult("clean", "No threat found"))
    monkeypatch.setattr(scan, "report_async", lambda report: None)

    def run(name: str, content: bytes):
        path = tmp_path / name
        path.write_bytes(content)
        return scan.scan_file(path)
    return run


@pytest.mark.parametrize("name", sorted(office_samples()))
def test_each_sample_gets_its_verdict_for_the_right_reason(scanned, name):
    content, verdict = office_samples()[name]
    report = scanned(name, content)
    assert report.verdict == verdict
    codes = {check.code for check in report.checks if check.status != "ok"}
    assert codes == {"BLOCKED": {"dangerous_link"}, "WARNING": {"link_to_check"}, "CLEAN": set()}[verdict]
    links = next(check for check in report.checks if check.name == "Links")
    assert links.status == {"BLOCKED": "block", "WARNING": "warn", "CLEAN": "ok"}[verdict]


def test_a_remote_template_is_blocked_because_it_loads_without_a_click(scanned):
    report = scanned("remote_template.docx", office_samples()["remote_template.docx"][0])
    links = next(check for check in report.checks if check.name == "Links")
    assert "templates.lab.invalid" in links.detail and "as soon as it opens" in links.detail


def test_a_network_share_link_is_reported_once_by_the_content_rule(scanned):
    from tools.make_guard_samples import LAB_SHARE
    report = scanned("share.xlsx", one_link_workbook(LAB_SHARE))
    assert [check.code for check in report.checks if check.status == "block"] == ["unc_link"]


def test_a_file_without_links_says_so_and_a_damaged_package_stays_blocked(scanned):
    report = scanned("plain.docx", word_document())
    assert next(check for check in report.checks if check.name == "Links").detail == "No link found"
    broken = scanned("broken.docx", word_document()[:300])
    assert broken.verdict == "BLOCKED"


def test_the_reasons_reach_the_framework_as_codes_only():
    from app.guard_reports import Reason
    from dashboard.logic import GUARD_REASONS
    import typing
    assert {"dangerous_link", "link_to_check"} <= set(typing.get_args(Reason)) & set(GUARD_REASONS)


def test_the_installer_offers_check_a_link_and_the_build_packs_the_block_list():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    iss = (root / "packaging" / "ran_guard.iss").read_text(encoding="utf-8")
    assert '#define AppVersion "1.4.0"' in iss and 'Parameters: "--link"' in iss
    prepare = iss.split("function PrepareToInstall", 1)[1].split("end;", 1)[0]    # F-21: the watcher is stopped
    assert "taskkill.exe" in prepare and '/IM "{#AppExe}"' in prepare and "--watch" in iss.split("[Run]")[1]
    build = (root / "packaging" / "build_exe.bat").read_text(encoding="utf-8")
    assert "link_blocklist.txt;quality" in build
    assert "1, 4, 0, 0" in (root / "packaging" / "version_info.txt").read_text(encoding="utf-8")
