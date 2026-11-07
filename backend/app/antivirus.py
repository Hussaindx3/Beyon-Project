"""The antivirus of "Check a file": ClamAV in its own container (DC-53).

    docker compose exec api python -m app.antivirus     the antivirus's version, and a test with EICAR

The API sends the file's bytes to clamd over its own protocol (INSTREAM, on the backend network) and reads one
answer: "stream: OK", "stream: <signature> FOUND" or an error. Nothing is written to disk for it, and the file name
is never sent. ClamAV holds no key, no database account and no lab data; it reaches the internet only to update its
signatures, which Cisco Talos signs.

* found: the check blocks the file (reason code malware, as Windows Defender's finding on a computer);
* not reachable, or an error (still starting, too large, busy): the check warns that the antivirus could not scan
  it (antivirus_unavailable), never that the file is clean.

The EICAR test file is the antivirus industry's harmless test: every antivirus reports it as a virus. It is kept
here reversed and turned round only in memory, so that no file of this project is itself reported by Windows
Defender on the laptop.
"""
import re
import socket
import struct
import sys
from dataclasses import dataclass

from app.config import settings

CHUNK = 64 * 1024
CONNECT_SECONDS = 5
# ClamAV's answers, read strictly: a signature name (Win.Test.EICAR_HDB-1) and a version line
# (ClamAV 1.5.4/27812/Tue Nov  3 08:21:04 2026). Anything else is treated as "could not scan".
SIGNATURE = re.compile(r"^stream: ([A-Za-z0-9._:/+-]{1,120}) FOUND$")
VERSION = re.compile(r"^ClamAV ([0-9][0-9A-Za-z.-]{0,20})/([0-9]{1,9})/([A-Za-z0-9 :]{10,40})$")
_EICAR_REVERSED = "*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\\4[PA@%P!O5X"


def eicar() -> bytes:
    """The EICAR test string, made in memory (harmless; see the module's docstring)."""
    return _EICAR_REVERSED[::-1].encode("ascii")


@dataclass
class AvAnswer:
    status: str              # "clean", "threat" or "unavailable"
    detail: str              # in plain words, for the page
    signature: str = ""      # ClamAV's name for what it found


def configured() -> bool:
    return bool(settings.antivirus_host)


def _ask(command: bytes, data: bytes | None = None) -> str:
    """One command to clamd (z: answers end with a zero byte); INSTREAM sends the data in chunks."""
    with socket.create_connection((settings.antivirus_host, settings.antivirus_port),
                                  timeout=CONNECT_SECONDS) as conn:
        conn.settimeout(settings.antivirus_timeout_seconds)
        conn.sendall(b"z" + command + b"\0")
        if data is not None:
            for start in range(0, len(data), CHUNK):
                piece = data[start:start + CHUNK]
                conn.sendall(struct.pack("!L", len(piece)) + piece)
            conn.sendall(struct.pack("!L", 0))                       # the end of the stream
        answer = bytearray()
        while not answer.endswith(b"\0") and len(answer) < 4096:
            piece = conn.recv(4096)
            if not piece:
                break
            answer += piece
    return answer.rstrip(b"\0").decode("utf-8", errors="replace").strip()


def version() -> str:
    """'ClamAV 1.5.4, signatures 27812 of Tue Nov  3 08:21:04 2026', or '' when it cannot be read."""
    try:
        found = VERSION.fullmatch(_ask(b"VERSION"))
    except OSError:
        return ""
    return f"ClamAV {found.group(1)}, signatures {found.group(2)} of {found.group(3).strip()}" if found else ""


def scan(data: bytes) -> AvAnswer:
    try:
        answer = _ask(b"INSTREAM", data)
    except OSError:
        return AvAnswer("unavailable", "The antivirus (ClamAV) could not be reached: it may still be starting. "
                                       "Check the file again in a minute")
    if answer == "stream: OK":
        return AvAnswer("clean", "No known malware (ClamAV)")
    found = SIGNATURE.fullmatch(answer)
    if found:
        return AvAnswer("threat", f"Known malware: {found.group(1)} (ClamAV)", found.group(1))
    return AvAnswer("unavailable", "The antivirus (ClamAV) could not scan it (too large, or busy): it is not "
                                   "known to be clean")


def main() -> int:
    if not configured():
        print("No antivirus is set for this API (ANTIVIRUS_HOST).")
        return 2
    print(version() or "ClamAV could not be reached.")
    test = scan(eicar())
    print(f"EICAR test file: {test.status} ({test.detail})")
    return 0 if test.status == "threat" else 1


if __name__ == "__main__":
    sys.exit(main())
