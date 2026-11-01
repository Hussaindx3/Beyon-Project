"""Check a file: RAN Guard's checks on any file type, on a computer and on the server (DC-51, T-59, T-60, TC-58).

1. The new checks of backend/guard: PDF and RTF documents (guard/documents.py), types that run code, and what a
   ZIP holds (guard/content.py), with the harmless samples of tools/make_guard_samples.py.
2. POST /files/scan: every role, the checks in their own process, nothing kept, the name never kept or logged.
"""
import io
import re
import subprocess
import threading
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import select

yara = pytest.importorskip("yara")
pytest.importorskip("oletools")

from app import file_scan  # noqa: E402
from app.schema import audit_event  # noqa: E402
from guard import documents, scan  # noqa: E402
from guard.identify import type_of  # noqa: E402
from tests.test_auth import bearer, client, db  # noqa: E402,F401  (shared fixtures)
from tests.test_rbac import ROLE_USERS, people, token_for  # noqa: E402,F401
from tools.make_guard_samples import SCRIPT, file_samples, package, pdf, stream  # noqa: E402

EXPECTED = {   # sample -> (verdict, reason codes)
    "clean.pdf": ("CLEAN", set()),
    "pdf_javascript.pdf": ("WARNING", {"pdf_javascript"}),
    "pdf_hidden_script.pdf": ("WARNING", {"pdf_javascript"}),          # #61 inside a compressed object stream
    "pdf_launch.pdf": ("BLOCKED", {"pdf_launch"}),
    "pdf_embedded_file.pdf": ("WARNING", {"embedded_object"}),
    "rtf_object.rtf": ("WARNING", {"embedded_object"}),
    "script.ps1": ("WARNING", {"runs_code"}),
    "disguised_program.pdf": ("BLOCKED", {"disguised_program"}),
    "program_inside.zip": ("WARNING", {"program_inside"}),
    "disguised_inside.zip": ("BLOCKED", {"disguised_program"}),
    "archive_inside.zip": ("WARNING", {"archive_unchecked"}),
    "archive.7z": ("WARNING", {"archive_unchecked"}),
    "photo.jpg": ("CLEAN", set()),
    "notes.txt": ("CLEAN", set()),
}
CATALOGUE = b"<< /Type /Catalog >>"


def scanned(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return scan.scan_file(path, antivirus=False, report_to_framework=False)


def codes(report) -> set:
    return {check.code for check in report.checks if check.status != "ok"}


# --------------------------------------------------------------------------- the checks, on any computer

def test_every_sample_has_its_expected_verdict():
    assert set(file_samples()) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_sample_gets_its_verdict_for_the_right_reason(tmp_path, name):
    report = scanned(tmp_path, name, file_samples()[name])
    assert (report.verdict, codes(report)) == EXPECTED[name]
    assert all(check.name != "Antivirus" for check in report.checks)         # the server has none


def test_on_a_computer_the_antivirus_and_the_report_still_run(tmp_path, monkeypatch):
    from guard.antivirus import AvResult
    sent = []
    monkeypatch.setattr(scan, "scan_with_defender", lambda path: AvResult("threat", "Found Trojan:Test"))
    monkeypatch.setattr(scan, "report_async", sent.append)
    path = tmp_path / "notes.txt"
    path.write_bytes(b"plain text")
    report = scan.scan_file(path)
    assert report.verdict == "BLOCKED" and codes(report) == {"malware"} and sent == [report]


@pytest.mark.parametrize("name", ["tool.vbs", "Setup.MSI", "link.lnk", "image.iso", "page.hta", "run.bat"])
def test_types_that_run_code_are_warned_about_by_their_name(tmp_path, name):
    report = scanned(tmp_path, name, b"RAN Guard test")
    assert report.verdict == "WARNING" and codes(report) == {"runs_code"}


def test_a_real_program_is_still_a_program_and_a_shortcut_is_judged_by_its_link(tmp_path):
    assert codes(scanned(tmp_path, "tool.exe", b"MZ test")) == {"program"}
    assert codes(scanned(tmp_path, "tool.scr", b"MZ test")) == {"disguised_program"}     # a screensaver is a program
    shortcut = scanned(tmp_path, "site.url", b"[InternetShortcut]\r\nURL=https://www.example.com/\r\n")
    assert shortcut.verdict == "CLEAN" and [c.name for c in shortcut.checks] == ["Real type", "Links"]


@pytest.mark.parametrize("head, kind", [
    (b"PK\x05\x06" + b"\x00" * 18, "zip"), (b"{\\rtf1 x}", "rtf"), (b"\xff\xd8\xff\xe0", "jpeg"), (b"GIF89a", "gif"),
    (b"Rar!\x1a\x07\x00", "archive"), (b"\x1f\x8b\x08", "archive"), (b"\xfd7zXZ\x00", "archive"),
    (b"MSCF\x00\x00\x00\x00", "archive"), (b"MSCF is a word", "text"), (b"BZh91AY", "text"),
])
def test_the_real_type_of_more_files(head, kind):
    assert type_of(head) == kind


def test_an_office_file_with_an_embedded_workbook_is_not_an_archive_inside(tmp_path):
    from tools.make_guard_samples import with_part
    report = scanned(tmp_path, "chart.xlsx", with_part("xl/embeddings/Microsoft_Excel_Worksheet.xlsx",
                                                       package(("a.txt", b"x"))))
    assert codes(report) == {"embedded_object"}                               # the content rule, once
    hidden = scanned(tmp_path, "trick.xlsx", with_part("xl/media/image1.png", package(("a.txt", b"x"))))
    assert codes(hidden) == {"archive_unchecked"}                             # an archive anywhere else is counted


def test_names_of_parts_are_never_in_the_result(tmp_path):
    data = package(("Ahmed salary 2026.exe", b"MZ test"), ("Fatima ID.pdf", b"MZ test"))
    report = scanned(tmp_path, "upload.zip", data)
    text = " ".join(check.detail for check in report.checks)
    assert "Ahmed" not in text and "Fatima" not in text and "'.pdf'" in text and "(.exe)" in text


# --------------------------------------------------------------------------- PDF and RTF, closer

def check(tmp_path, data: bytes, rtf: bool = False):
    path = tmp_path / ("x.rtf" if rtf else "x.pdf")
    path.write_bytes(data)
    return (documents.check_rtf if rtf else documents.check_pdf)(path)


def test_a_bare_name_in_a_photo_is_not_a_script(tmp_path):
    photo = stream(b"/Type /XObject /Subtype /Image", b"\x00/JS\x00/Launch\x00/EmbeddedFile\x00" * 50, compress=False)
    found = check(tmp_path, pdf(CATALOGUE, photo))
    assert not (found.javascript or found.launch or found.embedded or found.encrypted or found.unchecked)


def test_a_script_hidden_by_compression_or_by_hex_codes_is_found(tmp_path):
    hidden = stream(b"/Type /ObjStm /N 1 /First 4", b"2 0 << /S /JavaScript /JS 3 0 R >>")
    assert check(tmp_path, pdf(CATALOGUE, hidden)).javascript
    assert check(tmp_path, pdf(CATALOGUE, b"<< /S /#4A#61vaScript /J#53 " + SCRIPT + b" >>")).javascript
    named = b"<< /Names << /JavaScript 3 0 R >> >>"                     # document scripts, run when it opens
    assert check(tmp_path, pdf(CATALOGUE, named)).javascript


def test_a_stream_that_unpacks_beyond_the_limit_is_not_fully_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(documents, "MAX_STREAM", 1000)
    bomb = stream(b"", b"0" * 100_000)                               # 100 kB from about 100 bytes
    assert check(tmp_path, pdf(CATALOGUE, bomb)).unchecked
    monkeypatch.setattr(documents, "MAX_STREAMS", 1)
    assert check(tmp_path, pdf(CATALOGUE, stream(b"", b"a"), stream(b"", b"b"))).unchecked


def test_links_in_a_pdf_are_read_from_literal_and_hex_strings(tmp_path):
    literal = b"<< /S /URI /URI (http://198.51.100.7/a\\(1\\)) >>"
    hexed = b"<< /S /URI /URI <" + b"https://bit.ly/x".hex().encode() + b"> >>"
    found = check(tmp_path, pdf(CATALOGUE, literal, hexed))
    assert [link.target for link in found.links] == ["http://198.51.100.7/a(1)", "https://bit.ly/x"]
    report = scanned(tmp_path, "links.pdf", pdf(CATALOGUE, literal, hexed))
    assert report.verdict == "WARNING" and codes(report) == {"link_to_check"}


def test_a_link_to_a_network_share_in_a_pdf_blocks_it(tmp_path):
    share = b"<< /S /URI /URI (file://fileserver.lab.invalid/share/report.xlsx) >>"
    report = scanned(tmp_path, "share.pdf", pdf(CATALOGUE, share))
    assert report.verdict == "BLOCKED" and codes(report) == {"dangerous_link"}


def test_an_encrypted_pdf_says_what_could_not_be_read(tmp_path):
    data = pdf(CATALOGUE, b"<< /S /URI /URI (\x8f\x01garbled) >>").replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 3 0 R")
    report = scanned(tmp_path, "locked.pdf", data)
    assert report.verdict == "WARNING" and codes(report) == {"pdf_encrypted"}
    assert all(check.name != "Links" for check in report.checks)            # encrypted strings would be noise


def test_rtf_objects_and_links(tmp_path):
    assert not check(tmp_path, b"{\\rtf1 \\objectives are text}", rtf=True).embedded   # a word, not \\object
    found = check(tmp_path, b'{\\rtf1{\\field{\\*\\fldinst HYPERLINK "http://198.51.100.7/"}}}', rtf=True)
    assert [link.target for link in found.links] == ["http://198.51.100.7/"]


# --------------------------------------------------------------------------- POST /files/scan

def post(client, user, name, data):
    headers = bearer(token_for(client, user)) if user else {}
    return client.post("/files/scan", files={"file": (name, data, "application/octet-stream")}, headers=headers)


def logged(db) -> list:
    with db.connect() as conn:
        return [m for (m,) in conn.execute(select(audit_event.c.message)) if m.startswith("file_check")]


@pytest.mark.parametrize("role", sorted(ROLE_USERS))
def test_every_role_may_check_a_file(client, people, role):
    response = post(client, ROLE_USERS[role], "notes.txt", b"plain text")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["verdict"], body["kind"], body["type_name"], body["extension"]) == ("CLEAN", "text", "Text", ".txt")
    assert body["antivirus"] is False and body["size"] == 10 and re.fullmatch(r"[0-9a-f]{64}", body["sha256"])


def test_signed_out_is_refused(client, people):
    assert post(client, None, "notes.txt", b"x").status_code == 401


def test_the_server_gives_the_same_verdicts_and_logs_without_the_name(client, db, people):
    samples = file_samples()
    for sample in ("disguised_program.pdf", "pdf_javascript.pdf", "archive.7z"):
        response = post(client, "intern1", f"Ahmed salary 2026 {sample}", samples[sample])
        assert response.status_code == 200, response.text
        assert (response.json()["verdict"], {c["code"] for c in response.json()["checks"] if c["status"] != "ok"}) \
            == EXPECTED[sample]
    lines = logged(db)
    assert len(lines) == 3 and not any("Ahmed" in line or "salary" in line for line in lines)
    assert re.fullmatch(r"file_checked verdict=BLOCKED kind=exe ext=\.pdf reasons=disguised_program bytes=\d+ "
                        r"sha256=[0-9a-f]{64} seconds=[0-9.]+ username=intern1", lines[0])
    assert "reasons=pdf_javascript" in lines[1] and "kind=archive ext=.7z" in lines[2]


def test_the_file_is_written_as_upload_plus_its_extension_and_deleted_after(client, people, monkeypatch):
    seen = {}

    def worker(target: Path, kind: str):
        seen.update(name=target.name, existed=target.exists(), folder=target.parent, mode=target.stat().st_mode)
        return file_scan.WorkerOut(kind=kind, checks=[file_scan.FileCheck(name="Real type", status="ok", detail="x")])
    monkeypatch.setattr(file_scan, "run_worker", worker)
    assert post(client, "eng1", "My CV (final).DOCX. ", b"PK\x03\x04").status_code == 200
    assert seen["name"] == "upload.docx" and seen["existed"] and not seen["folder"].exists()
    assert post(client, "eng1", "weird.<script>", b"x").status_code == 200
    assert seen["name"] == "upload"                                           # an odd extension is not used


def test_too_large_is_refused_before_the_check(client, people, monkeypatch):
    monkeypatch.setattr(file_scan, "MAX_BYTES", 10)
    response = post(client, "eng1", "big.bin", b"x" * 11)
    assert response.status_code == 413
    from app.datasets import UploadSizeLimit
    assert UploadSizeLimit.limit_mb("/files/scan") == 21                       # and the request, before its body


@pytest.mark.parametrize("problem", ["timeout", "crash", "garbage"])
def test_a_check_that_cannot_finish_blocks_the_file(client, db, people, monkeypatch, problem):
    def run(*args, **kwargs):
        if problem == "timeout":
            raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])
        return subprocess.CompletedProcess(args[0], -9 if problem == "crash" else 0, b"not json", b"")
    monkeypatch.setattr(file_scan.subprocess, "run", run)
    body = post(client, "analyst1", "report.pdf", b"%PDF-1.7").json()
    assert body["verdict"] == "BLOCKED" and [c["code"] for c in body["checks"]] == ["scan_failed"]
    assert body["kind"] == "pdf" and "reasons=scan_failed" in logged(db)[0]


@pytest.mark.parametrize("answer", [
    '{"kind": "pdf\\nfile_checked verdict=CLEAN", "checks": [{"name": "x", "status": "ok", "detail": "x"}]}',
    '{"kind": "pdf", "checks": [{"name": "x", "status": "warn", "detail": "x", "code": "a b=c\\nforged"}]}',
    '{"kind": "pdf", "checks": []}',
])
def test_a_worker_answer_of_the_wrong_shape_is_never_logged(client, db, people, monkeypatch, answer):
    """Even a worker taken over through a parser flaw cannot write free text into the audit chain."""
    monkeypatch.setattr(file_scan.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, answer.encode(), b""))
    body = post(client, "eng1", "report.pdf", b"%PDF-1.7").json()
    assert body["verdict"] == "BLOCKED" and [c["code"] for c in body["checks"]] == ["scan_failed"]
    [line] = logged(db)
    assert "forged" not in line and line.count("verdict=") == 1 and "kind=pdf ext=.pdf reasons=scan_failed" in line


def test_the_real_worker_is_stopped_after_its_time(client, people, monkeypatch):
    monkeypatch.setattr(file_scan, "TIMEOUT", 0.001)                           # too short for any start-up
    body = post(client, "eng1", "notes.txt", b"plain text").json()
    assert body["verdict"] == "BLOCKED" and "stopped after" in body["checks"][0]["detail"]


def test_the_worker_limits_itself_before_reading(monkeypatch):
    from app import file_worker
    if file_worker.resource is None:
        pytest.skip("no resource limits on Windows")
    applied = {}
    monkeypatch.setattr(file_worker.resource, "setrlimit", lambda limit, values: applied.update({limit: values}))
    file_worker.limit_myself()
    resource = file_worker.resource
    assert applied[resource.RLIMIT_CPU][0] <= file_worker.CPU_SECONDS
    assert applied[resource.RLIMIT_AS][0] <= file_worker.MEMORY_BYTES and applied[resource.RLIMIT_CORE] == (0, 0)


def test_only_two_checks_at_a_time_then_busy(client, people, monkeypatch):
    monkeypatch.setattr(file_scan, "SLOTS", threading.BoundedSemaphore(1))
    monkeypatch.setattr(file_scan, "WAIT", 0)
    file_scan.SLOTS.acquire()                                                  # one check already running
    try:
        response = post(client, "eng1", "notes.txt", b"x")
    finally:
        file_scan.SLOTS.release()
    assert response.status_code == 503 and "try again" in response.json()["detail"]


def test_checks_are_counted_per_session(client, people, monkeypatch):
    monkeypatch.setattr(file_scan, "run_worker", lambda target, kind: file_scan.WorkerOut(kind=kind, checks=[]))
    token = token_for(client, "eng1")
    answers = [client.post("/files/scan", files={"file": ("a.txt", b"x")}, headers=bearer(token)).status_code
               for _ in range(11)]
    assert answers == [200] * 10 + [429]
    assert post(client, "analyst1", "a.txt", b"x").status_code == 200        # another session is not stopped


def test_long_details_are_cut(client, people, monkeypatch):
    long = file_scan.FileCheck(name="Macros", status="block", detail="x" * 5000, code="macros")
    monkeypatch.setattr(file_scan, "run_worker", lambda target, kind: file_scan.WorkerOut(kind="zip", checks=[long]))
    body = post(client, "eng1", "a.xlsm", b"PK\x03\x04").json()
    assert len(body["checks"][0]["detail"]) == file_scan.DETAIL_MAX


def test_a_zip_bomb_through_the_server_is_blocked_not_run_out_of_memory(client, people, monkeypatch):
    big = io.BytesIO()
    with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("a.txt", b"0" * (60 * 1024 ** 2))                    # 60 MB unpacked, more than one part may
    body = post(client, "eng1", "bomb.zip", big.getvalue()).json()
    assert body["verdict"] == "BLOCKED" and "content_unchecked" in {c["code"] for c in body["checks"]}
    assert len(big.getvalue()) < 100_000                                      # about 60 kB sent
