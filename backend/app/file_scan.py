"""Check any file before opening it: POST /files/scan, the dashboard's "Check a file" page (DC-51).

Every role may use it (permission files:scan): a file is checked with RAN Guard's own checks
(backend/guard/scan.py), the same as on a computer with RAN Guard, so an Intern without RAN Guard can check
an attachment too. Before this, the dashboard could only check sheets (.xlsx and .csv, POST /sheets/check).

What is checked: the real type against the name (a disguised program is blocked), types that run code
(scripts, installers, shortcuts), macros in Office files, the content rules and the links inside Office
files, the programs, scripts and archives inside a ZIP, and the scripts, launch actions, embedded files and
links of a PDF or an RTF document. Known viruses: by ClamAV, the lab's antivirus in its own container (DC-53,
app/antivirus.py), when it is set (ANTIVIRUS_HOST); the answer says whether it ran (antivirus) and which
signatures it used. ClamAV not reachable gives WARNING, never CLEAN.

Trust boundary TB-2: the file is untrusted, and parsing it is the risk (threat model T-59).
* at most 20 MB: the request size is checked before the body is read (UploadSizeLimit), then the bytes;
* the file is written to a private temporary folder in the container's memory (tmpfs /tmp) under the
  name "upload" plus its extension, never its own name, and the folder is deleted as soon as the check ends;
* the checks run in a separate process (app/file_worker.py) with limits on CPU time, memory and file size,
  stopped after TIMEOUT seconds; a process that crashes or is stopped gives BLOCKED (scan_failed), never CLEAN;
* at most SLOTS checks at the same time (others wait WAIT seconds, then 503), and LIMIT per session;
* the log (and so the audit chain) records who checked a file, its fingerprint (SHA-256), real type,
  extension, verdict and reason codes; never the file name (it can be personal data, Bahrain PDPL) and
  never anything from inside the file.
"""
import hashlib
import json
import logging
import os
# Only this Python, with fixed arguments, is started; never a shell (Bandit B404 reviewed 1 Nov)
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field, ValidationError

from app import antivirus
from app.auth import AuthContext
from app.authz import require
from app.ratelimit import limiter
from app.responses import FORBIDDEN, INVALID, RATE_LIMITED, UNAUTHORIZED, ErrorMessage
from guard.identify import EXTENSION, TYPE_NAMES, type_of

router = APIRouter(prefix="/files", tags=["File check"],
                   responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID, **RATE_LIMITED})
security_log = logging.getLogger("ran_security")

MAX_BYTES = 20 * 1024 * 1024
TIMEOUT = 60                          # seconds for one check; a normal file takes about one
SLOTS = threading.BoundedSemaphore(2)
WAIT = 30                             # seconds a check waits for a free slot
LIMIT = "10/minute"
DETAIL_MAX = 500
BACKEND = Path(__file__).resolve().parents[1]       # where "app" and "guard" are (/app in the container)
REFUSED = {413: {"model": ErrorMessage, "description": "File larger than 20 MB"},
           503: {"model": ErrorMessage, "description": "Other files are being checked; try again in a minute"}}


def session_key(request: Request) -> str:
    """Count checks per signed-in session, not per address: through the web address every request comes
    from the same tunnel. Only a digest of the token is kept, in memory."""
    return hashlib.sha256(request.headers.get("authorization", "").encode()).hexdigest()


class FileCheck(BaseModel):
    name: str = Field(max_length=40)
    status: Literal["ok", "warn", "block"]
    detail: str
    code: str = Field("", pattern=r"^[a-z0-9_]{0,40}$")     # logged: a fixed shape, never free text


class WorkerOut(BaseModel):
    """What the worker printed. Checked strictly, so that even a worker taken over through a parser flaw cannot
    write free text into the log (kind and codes are logged); anything else is a failed check."""
    kind: Literal[tuple(TYPE_NAMES)]
    checks: list[FileCheck] = Field(max_length=50)


class FileScanOut(BaseModel):
    verdict: Literal["BLOCKED", "WARNING", "CLEAN"]
    kind: str                         # what the file really is, from its first bytes
    type_name: str
    extension: str                    # from the name the browser sent; the name itself is not kept
    size: int
    sha256: str
    checks: list[FileCheck]
    antivirus: bool = False           # ClamAV scanned it (clean or found); false when it is not set or not reachable
    antivirus_version: str = ""       # ClamAV's version and the date of its signatures
    seconds: float


def verdict_of(checks: list[FileCheck]) -> str:
    statuses = {check.status for check in checks}
    return "BLOCKED" if "block" in statuses else "WARNING" if "warn" in statuses else "CLEAN"


def failed(kind: str, why: str) -> WorkerOut:
    return WorkerOut(kind=kind, checks=[FileCheck(
        name="Checks", status="block", code="scan_failed",
        detail=f"The checks could not finish on this file ({why}). A file built to stop scanners looks like this: "
               "do not open it, and ask IT Security to look at it")])


def run_worker(target: Path, kind: str) -> WorkerOut:
    """RAN Guard's checks in their own process; anything but a clean finish is BLOCKED."""
    try:
        # A fixed command, no shell: this Python and the worker module; the only argument is the path made
        # above from "upload" and a checked extension (Bandit B603 reviewed 1 Nov)
        done = subprocess.run([sys.executable, "-m", "app.file_worker", str(target)],  # nosec B603
                              cwd=BACKEND, capture_output=True, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return failed(kind, f"stopped after {TIMEOUT} seconds")
    if done.returncode != 0:
        return failed(kind, "the checking process stopped")
    try:
        result = WorkerOut(**json.loads(done.stdout.decode("utf-8").strip().splitlines()[-1]))
    except (ValueError, IndexError, TypeError, ValidationError):
        return failed(kind, "no readable result")
    return result if result.checks else failed(kind, "no check ran")


def antivirus_check(data: bytes, result: WorkerOut) -> tuple[bool, str]:
    """ClamAV's answer as one more check (in memory: the bytes, never the name). (scanned, version)."""
    if not antivirus.configured():
        return False, ""
    answer = antivirus.scan(data)
    status, code = {"clean": ("ok", ""), "threat": ("block", "malware")}.get(answer.status,
                                                                            ("warn", "antivirus_unavailable"))
    result.checks.append(FileCheck(name="Antivirus", status=status, detail=answer.detail, code=code))
    scanned = answer.status in ("clean", "threat")
    return scanned, antivirus.version() if scanned else ""


@router.post("/scan", response_model=FileScanOut, responses=REFUSED)
@limiter.limit(LIMIT, key_func=session_key)
def scan_file(request: Request,
              file: UploadFile = File(description="Any file, up to 20 MB. Its name is not kept."),
              current: AuthContext = Depends(require("files:scan"))) -> FileScanOut:
    """Check one file with RAN Guard's checks, without opening it. The file is not stored."""
    data = file.file.read(MAX_BYTES + 1)                       # never more than the limit
    if len(data) > MAX_BYTES:
        security_log.warning("file_check_rejected reason=too_large username=%s", current.username)
        raise HTTPException(413, "File larger than 20 MB")
    suffix = Path((file.filename or "").rstrip(". ")).suffix.lower()   # "a.js. " opens as "a.js" on Windows
    extension = suffix if EXTENSION.match(suffix) else ""
    sha256, kind = hashlib.sha256(data).hexdigest(), type_of(data)
    if not SLOTS.acquire(timeout=WAIT):
        security_log.warning("file_check_rejected reason=busy username=%s", current.username)
        raise HTTPException(503, "Other files are being checked; try again in a minute")
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="ran-check-") as folder:     # private (0700), deleted after
            target = Path(folder) / f"upload{extension}"
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as copy:
                copy.write(data)
            result = run_worker(target, kind)
        scanned, av_version = antivirus_check(data, result)
    finally:
        SLOTS.release()
    seconds = round(time.monotonic() - started, 2)
    checks = [check.model_copy(update={"detail": check.detail[:DETAIL_MAX]}) for check in result.checks]
    verdict = verdict_of(checks)
    reasons = sorted({check.code for check in checks if check.status != "ok" and check.code})
    security_log.log(logging.WARNING if verdict == "BLOCKED" else logging.INFO,
                     "file_checked verdict=%s kind=%s ext=%s reasons=%s bytes=%s sha256=%s seconds=%s username=%s",
                     verdict, result.kind, extension or "-", ",".join(reasons) or "-", len(data), sha256, seconds,
                     current.username)
    return FileScanOut(verdict=verdict, kind=result.kind, type_name=TYPE_NAMES.get(result.kind, result.kind),
                       extension=extension, size=len(data), sha256=sha256, checks=checks, antivirus=scanned,
                       antivirus_version=av_version, seconds=seconds)
