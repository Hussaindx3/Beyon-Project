"""The antivirus of "Check a file": ClamAV in its own container (DC-53, T-62, TC-61).

1. app/antivirus.py speaks clamd's protocol (INSTREAM, VERSION) to a small fake clamd on this computer, and reads
   its answers strictly: "OK", "<signature> FOUND", or anything else as "could not scan".
2. Through POST /files/scan: found blocks (malware), not reachable warns (antivirus_unavailable), never CLEAN, and
   the answer says whether the antivirus scanned the file.
3. The antivirus container in docker-compose.yml: no secret, no port, no lab data, a pinned image.

No test writes the EICAR test string to disk or sends it anywhere: Windows Defender on the laptop would remove the
file (and stop the test). The fake clamd reports a harmless marker instead.
"""
import hashlib
import socketserver
import struct
import threading
from pathlib import Path

import pytest
from sqlalchemy import select

from app import antivirus, file_scan
from app.config import settings
from app.schema import audit_event
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_hardening import compose
from tests.test_rbac import people, token_for  # noqa: F401

MARKER = b"harmless test marker that the fake antivirus reports"
SIGNATURE = "Lab.Test.Marker_UNOFFICIAL-1"
VERSION_LINE = "ClamAV 1.5.4/27812/Tue Nov  3 08:21:04 2026"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"   # eicar.org, the 68-byte file


class FakeClamd(socketserver.BaseRequestHandler):
    """Enough of clamd for the tests: z-commands, INSTREAM chunks ended by a zero length, one answer."""
    answers: dict = {}
    received: list = []

    def read(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            piece = self.request.recv(size - len(data))
            if not piece:
                break
            data += piece
        return data

    def handle(self):
        command = b""
        while not command.endswith(b"\0"):
            command += self.request.recv(1)
        if command == b"zVERSION\0":
            self.request.sendall(self.answers.get("version", VERSION_LINE).encode() + b"\0")
            return
        stream = b""
        while True:
            (length,) = struct.unpack("!L", self.read(4))
            if length == 0:
                break
            stream += self.read(length)
        self.received.append((command, stream))
        if "scan" in self.answers:
            answer = self.answers["scan"]
        else:
            answer = f"stream: {SIGNATURE} FOUND" if stream == MARKER else "stream: OK"
        self.request.sendall(answer.encode() + b"\0")


@pytest.fixture
def clamd(monkeypatch):
    FakeClamd.answers, FakeClamd.received = {}, []
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeClamd)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(settings, "antivirus_host", "127.0.0.1")
    monkeypatch.setattr(settings, "antivirus_port", server.server_address[1])
    yield FakeClamd
    server.shutdown()
    server.server_close()


@pytest.fixture
def nobody_listening(monkeypatch):
    """A port on this computer where nothing listens: as ClamAV still starting, or stopped."""
    server = socketserver.TCPServer(("127.0.0.1", 0), socketserver.BaseRequestHandler)
    port = server.server_address[1]
    server.server_close()
    monkeypatch.setattr(settings, "antivirus_host", "127.0.0.1")
    monkeypatch.setattr(settings, "antivirus_port", port)


# --------------------------------------------------------------------------- 1. the client

def test_the_eicar_test_string_is_made_only_in_memory():
    assert hashlib.sha256(antivirus.eicar()).hexdigest() == EICAR_SHA256 and len(antivirus.eicar()) == 68
    source = Path(antivirus.__file__).read_text(encoding="utf-8")
    assert antivirus.eicar().decode() not in source                     # never written as such in a file


def test_not_set_means_not_used(monkeypatch):
    monkeypatch.setattr(settings, "antivirus_host", "")
    assert not antivirus.configured()
    assert antivirus.main() == 2


def test_a_clean_file_and_a_known_one(clamd):
    assert antivirus.scan(b"plain text") == antivirus.AvAnswer("clean", "No known malware (ClamAV)")
    found = antivirus.scan(MARKER)
    assert (found.status, found.signature) == ("threat", SIGNATURE)
    assert found.detail == f"Known malware: {SIGNATURE} (ClamAV)"


def test_large_files_go_in_chunks_and_only_their_bytes_are_sent(clamd):
    data = bytes(range(256)) * 1000                                      # 256 000 bytes: four chunks
    assert antivirus.scan(data).status == "clean"
    [(command, stream)] = clamd.received
    assert command == b"zINSTREAM\0" and stream == data                 # no name, nothing but the bytes


def test_the_version_names_the_signatures(clamd):
    assert antivirus.version() == "ClamAV 1.5.4, signatures 27812 of Tue Nov  3 08:21:04 2026"


@pytest.mark.parametrize("answer", [
    "INSTREAM size limit exceeded. ERROR",                               # larger than clamd accepts
    "stream: Lab.Test FOUND\nfile_checked verdict=CLEAN",               # two lines: never read as a finding
    "stream: two words FOUND",
    "stream: OK FOUND?",
    "",
])
def test_any_other_answer_is_could_not_scan_never_clean(clamd, answer):
    clamd.answers["scan"] = answer
    result = antivirus.scan(b"plain text")
    assert result.status == "unavailable" and "not known to be clean" in result.detail and not result.signature


@pytest.mark.parametrize("line", ["ClamAV 1.5.4/27812/<script>alert(1)</script>", "Something else", ""])
def test_an_odd_version_line_is_not_shown(clamd, line):
    clamd.answers["version"] = line
    assert antivirus.version() == ""


def test_not_reachable_is_unavailable(nobody_listening):
    result = antivirus.scan(b"plain text")
    assert result.status == "unavailable" and "could not be reached" in result.detail
    assert antivirus.version() == ""


def test_the_self_test_command(clamd, monkeypatch, capsys):
    monkeypatch.setattr(antivirus, "eicar", lambda: MARKER)               # the marker stands for EICAR here
    assert antivirus.main() == 0
    out = capsys.readouterr().out
    assert "ClamAV 1.5.4, signatures 27812" in out and f"EICAR test file: threat (Known malware: {SIGNATURE}" in out
    clamd.answers["scan"] = "stream: OK"
    assert antivirus.main() == 1                                         # an antivirus that misses EICAR fails


# --------------------------------------------------------------------------- 2. through POST /files/scan

def post(client, user, name, data):
    return client.post("/files/scan", files={"file": (name, data, "application/octet-stream")},
                       headers=bearer(token_for(client, user)))


def logged(db) -> list:
    with db.connect() as conn:
        return [m for (m,) in conn.execute(select(audit_event.c.message)) if m.startswith("file_checked")]


def test_a_clean_file_is_scanned_and_the_answer_says_so(client, db, people, clamd):
    body = post(client, "intern1", "notes.txt", b"plain text").json()
    assert (body["verdict"], body["antivirus"]) == ("CLEAN", True)
    assert body["antivirus_version"] == "ClamAV 1.5.4, signatures 27812 of Tue Nov  3 08:21:04 2026"
    assert body["checks"][-1] == {"name": "Antivirus", "status": "ok", "detail": "No known malware (ClamAV)",
                                  "code": ""}
    assert clamd.received == [(b"zINSTREAM\0", b"plain text")]


def test_known_malware_is_blocked_and_logged_without_the_name(client, db, people, clamd):
    body = post(client, "eng1", "Ahmed invoice.txt", MARKER).json()
    assert (body["verdict"], body["antivirus"]) == ("BLOCKED", True)
    assert {c["code"] for c in body["checks"] if c["status"] == "block"} == {"malware"}
    [line] = logged(db)
    assert "verdict=BLOCKED kind=text ext=.txt reasons=malware" in line and "Ahmed" not in line
    assert SIGNATURE not in line                                         # the log keeps codes, never free text


def test_an_antivirus_that_cannot_be_reached_is_a_warning_never_clean(client, db, people, nobody_listening):
    body = post(client, "intern1", "notes.txt", b"plain text").json()
    assert (body["verdict"], body["antivirus"], body["antivirus_version"]) == ("WARNING", False, "")
    assert body["checks"][-1]["code"] == "antivirus_unavailable"
    assert "reasons=antivirus_unavailable" in logged(db)[0]


def test_without_an_antivirus_set_nothing_changes(client, people, monkeypatch):
    monkeypatch.setattr(settings, "antivirus_host", "")
    body = post(client, "intern1", "notes.txt", b"plain text").json()
    assert (body["verdict"], body["antivirus"]) == ("CLEAN", False)
    assert [c["name"] for c in body["checks"]] == ["Real type"]


def test_a_failed_check_is_still_scanned_and_stays_blocked(client, people, clamd, monkeypatch):
    monkeypatch.setattr(file_scan, "run_worker", lambda target, kind: file_scan.failed(kind, "test"))
    body = post(client, "eng1", "report.pdf", b"%PDF-1.7").json()
    assert body["verdict"] == "BLOCKED" and [c["code"] for c in body["checks"]] == ["scan_failed", ""]


# --------------------------------------------------------------------------- 3. the container (T-62)

def test_the_antivirus_container_holds_nothing_of_the_lab():
    service = compose()["services"]["antivirus"]
    image, tag = service["image"].rsplit(":", 1)
    assert image == "clamav/clamav" and tag[0].isdigit() and tag.count(".") == 2   # a release, never "latest"
    assert "secrets" not in service and "ports" not in service and "env_file" not in service
    assert service["volumes"] == ["clamav_db:/var/lib/clamav"]                # its signatures only, no ./data
    assert set(service["environment"]) == {"FRESHCLAM_CHECKS", "TZ"}
    assert service["networks"] == ["scanning", "updates"]


def test_the_api_reaches_the_antivirus_by_its_name_only():
    api = compose()["services"]["api"]
    assert api["environment"]["ANTIVIRUS_HOST"] == "antivirus" and "scanning" in api["networks"]
    assert "antivirus" not in api.get("depends_on", {})                      # the API starts without it: it warns
