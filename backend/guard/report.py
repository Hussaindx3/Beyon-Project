"""Send blocked and suspicious files to the RAN Data Security Framework (POST /guard/reports).

    python -m guard.report enrol <server> <certificate-file>     (an Admin, at the computer)
        e.g. python -m guard.report enrol https://127.0.0.1:8443 secrets\\tls_cert
    RAN Guard.exe --connect <server> <token-file> <certificate-file> [<access-file>]
        (when the Admin enrolled the computer elsewhere, with POST /guard/devices)
    RAN Guard.exe --connect https://lab.ranguard.tech <token-file> system <access-file>
        (a tester's own computer, through the web address: DC-50)

"enrol" signs the Admin in, enrols this computer and keeps its device token, so the token is never
shown, copied or saved in a file. The Admin's password is only typed, never stored, and the Admin's
session is closed at once. Security behaviour:
* the token is kept encrypted with Windows DPAPI (only this Windows user on this computer can read
  it), never in plain text; delete the token file after connecting;
* the server's certificate is the ONLY one trusted for these reports (certificate pinning): a fake
  server with another certificate gets nothing. Through the web address (DC-50) the certificate is
  Cloudflare's, from a public authority: "system" trusts Windows' own list instead, and the reports pass
  Cloudflare's gate with a service token (the access file), kept encrypted like the device token;
* redirects are never followed: Cloudflare's gate answering with its sign-in page means "not now",
  and the report waits in the outbox;
* a report holds the fingerprint, the real type, the extension, the verdict and reason codes, never
  the file name or its content;
* when the server cannot be reached, reports wait in an outbox and are sent with the next report;
  reporting never delays or blocks the scan window;
* a report the server refuses for good (400 or 422: not valid for this server version) is dropped
  and counted in the log, so it cannot block every later report in the outbox ("poison message").
"""
import ctypes
import getpass
import json
import os
import platform
import re
import ssl
import sys
import threading
import urllib.error
import urllib.request
from ctypes import wintypes
from pathlib import Path

HOME = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "RANGuard"
SERVER_FILE, TOKEN_FILE, CERT_FILE, OUTBOX = (HOME / "server.json", HOME / "device.token",
                                              HOME / "server.pem", HOME / "outbox.jsonl")
ACCESS_FILE = HOME / "access.key"            # Cloudflare's service token, encrypted (web address only)
SYSTEM = "system"                            # trust Windows' own certificate authorities (a public name)
VERSION = "1.5.0"
ACCESS_ID = re.compile(r"^[A-Za-z0-9]{16,64}\.access$")         # Cloudflare's Client ID
ACCESS_SECRET = re.compile(r"^[A-Za-z0-9]{32,128}$")            # Cloudflare's Client Secret
TIMEOUT = 5                     # seconds per request
OUTBOX_MAX = 500                # oldest reports are dropped beyond this
REFUSED_FOR_GOOD = {400, 422}   # the request itself is wrong: sending it again cannot succeed
EXTENSION = re.compile(r"^\.[a-z0-9]{1,10}$")
TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")      # a signed token (JWT)


# --------------------------------------------------------------------------- Windows DPAPI

class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    """Encrypt or decrypt with the Windows user's own key (CryptProtectData / CryptUnprotectData)."""
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buffer = ctypes.create_string_buffer(data, len(data))
    source, result = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), _Blob()
    call = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not call(ctypes.byref(source), None, None, None, None, 0, ctypes.byref(result)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


# --------------------------------------------------------------------------- set-up

def _context(cert_file) -> ssl.SSLContext:
    """Trust the framework's own certificate and nothing else (certificate pinning); or, for the web
    address, the authorities Windows itself trusts ("system")."""
    if str(cert_file) == SYSTEM:
        return ssl.create_default_context()
    context = ssl.create_default_context(cafile=str(cert_file))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, not a new address to go to: Cloudflare's gate sends a refused program to its
    sign-in page, which must not be read as the framework's answer."""

    def redirect_request(self, *args, **kwargs):
        return None


# An empty default means "no token yet" (the sign-in call), not a password (Bandit B107 reviewed 20 Oct)
def _call(url: str, body: dict | None, context: ssl.SSLContext, token: str = "",  # nosec B107
          access: dict | None = None) -> dict:
    headers = {"Content-Type": "application/json", "User-Agent": f"RAN-Guard/{VERSION}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if access:                                        # Cloudflare's gate, for the web address only
        headers["CF-Access-Client-Id"], headers["CF-Access-Client-Secret"] = access["id"], access["secret"]
    request = urllib.request.Request(url, data=json.dumps(body or {}).encode(), method="POST", headers=headers)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())
    # Only https:// addresses get here (check_server), and only to the trusted server (Bandit B310 reviewed 20 Oct)
    with opener.open(request, timeout=TIMEOUT) as response:  # nosec B310
        raw = response.read()
    return json.loads(raw) if raw else {}


def _check_server(server: str) -> str:
    if not re.match(r"^https://[A-Za-z0-9.-]+(:\d{1,5})?$", server):
        raise ValueError("The server must look like https://name:port (HTTPS only).")
    return server.rstrip("/")


def _save(server: str, token: str, cert_file, access: dict | None = None) -> None:
    HOME.mkdir(parents=True, exist_ok=True)
    TOKEN_FILE.write_bytes(_dpapi(token.encode(), protect=True))
    if str(cert_file) == SYSTEM:
        CERT_FILE.unlink(missing_ok=True)
    else:
        CERT_FILE.write_bytes(Path(cert_file).read_bytes())
    if access:
        ACCESS_FILE.write_bytes(_dpapi(json.dumps(access).encode(), protect=True))
    else:
        ACCESS_FILE.unlink(missing_ok=True)
    trust = SYSTEM if str(cert_file) == SYSTEM else "pinned"
    SERVER_FILE.write_text(json.dumps({"server": server, "trust": trust}), encoding="utf-8")


def read_access(access_file: Path) -> dict:
    """Cloudflare's service token from the file the Admin saved: the two lines Cloudflare shows,
    "CF-Access-Client-Id: ..." and "CF-Access-Client-Secret: ..." (or "Client ID:" / "Client Secret:").
    Neither value is ever repeated in a message."""
    found = {}
    for line in Path(access_file).read_text(encoding="utf-8-sig").splitlines():
        name, _, value = line.partition(":")
        name = re.sub(r"[^a-z]", "", name.lower())
        if name in ("cfaccessclientid", "clientid"):
            found["id"] = value.strip()
        elif name in ("cfaccessclientsecret", "clientsecret"):
            found["secret"] = value.strip()
    if not ACCESS_ID.match(found.get("id", "")) or not ACCESS_SECRET.match(found.get("secret", "")):
        raise ValueError("That file does not hold Cloudflare's service token: it needs the two lines "
                         "CF-Access-Client-Id: ... and CF-Access-Client-Secret: ... as Cloudflare shows them.")
    return found


def device_name() -> str:
    """This computer's name, reduced to what the API accepts."""
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", platform.node()).strip("-.")[:40]
    return name or "computer"


def enrol(server: str, cert_file: Path, username: str, password: str) -> str:
    """Sign the Admin in, enrol this computer, keep its token, sign the Admin out. Returns the name."""
    server, context, device = _check_server(server), _context(cert_file), device_name()
    try:
        session = _call(f"{server}/auth/login", {"username": username, "password": password}, context)
        admin_token = session["access_token"]
        try:
            answer = _call(f"{server}/guard/devices", {"device": device}, context, admin_token)
        finally:
            _call(f"{server}/auth/logout", None, context, admin_token)
    except urllib.error.HTTPError as error:
        reasons = {401: "Wrong user name or password.",
                   403: "This account may not enrol computers (Admins only), or its temporary password "
                        "must be changed first.",
                   429: "Too many attempts: wait a minute and try again."}
        raise ValueError(reasons.get(error.code, f"The server answered {error.code}.")) from None
    _save(server, answer["token"], cert_file)
    return device


def connect(server: str, token_file: Path, cert_file, access_file: Path | None = None) -> None:
    server = _check_server(server)
    access = read_access(access_file) if access_file else None
    # The file may hold just the token, the token in quotes, or the whole answer of POST /guard/devices
    text = Path(token_file).read_text(encoding="utf-8-sig")
    found = TOKEN.search(text)
    if not found:
        raise ValueError("That file does not hold a device token. Copy the token from POST /guard/devices.")
    _save(server, found.group(0), cert_file, access)


def _settings() -> dict:
    return json.loads(SERVER_FILE.read_text(encoding="utf-8"))


def configured() -> bool:
    if not (SERVER_FILE.exists() and TOKEN_FILE.exists()):
        return False
    return _settings().get("trust") == SYSTEM or CERT_FILE.exists()


# --------------------------------------------------------------------------- sending

OPENED_ANYWAY = "user_override"              # the user opened a blocked file after confirming (DC-52)


def payload(report, opened_anyway: bool = False) -> dict:
    """The report the API accepts: codes and fingerprints only (see app/guard_reports.py)."""
    extension = report.path.suffix.lower()
    reasons = sorted({check.code for check in report.checks if check.status != "ok" and check.code}) or ["other"]
    if opened_anyway:
        reasons = sorted(set(reasons) | {OPENED_ANYWAY})
    return {"sha256": report.sha256, "kind": report.kind,
            "extension": extension if EXTENSION.match(extension) else "",
            "verdict": report.verdict, "reasons": reasons}


def _post(body: dict) -> None:
    settings = _settings()
    token = _dpapi(TOKEN_FILE.read_bytes(), protect=False).decode()
    access = json.loads(_dpapi(ACCESS_FILE.read_bytes(), protect=False)) if ACCESS_FILE.exists() else None
    trust = SYSTEM if settings.get("trust") == SYSTEM else CERT_FILE
    answer = _call(f"{settings['server']}/guard/reports", body, _context(trust), token, access)
    if answer.get("recorded") is not True:
        raise OSError("the server did not record the report")


def _send_all(new: dict) -> None:
    waiting = []
    if OUTBOX.exists():
        waiting = [json.loads(line) for line in OUTBOX.read_text(encoding="utf-8").splitlines() if line.strip()]
    queue, unsent, dropped = waiting + [new], [], 0
    for index, body in enumerate(queue):
        try:
            _post(body)
        except urllib.error.HTTPError as error:
            if error.code in REFUSED_FOR_GOOD:
                dropped += 1                   # sending it again would fail again: drop it, keep going
                continue
            unsent = queue[index:]             # signed out, rate limit, server error: try again later
            break
        except Exception:                      # offline or server down: keep it for next time
            unsent = queue[index:]
            break
    OUTBOX.write_text("".join(json.dumps(b) + "\n" for b in unsent[-OUTBOX_MAX:]), encoding="utf-8")
    from guard.app import log                  # late import: app imports this module indirectly
    log(f"report sent={len(queue) - len(unsent) - dropped} waiting={len(unsent)} dropped={dropped}")


def report_async(report, opened_anyway: bool = False) -> None:
    """Send a BLOCKED or WARNING result in the background; clean files are never reported. A blocked file the
    user opened anyway is reported again, with the reason user_override."""
    if report.verdict == "CLEAN" or not configured() or sys.platform != "win32":
        return
    # Not a daemon thread: closing the window still lets the report finish (at most a few seconds)
    threading.Thread(target=_send_all, args=(payload(report, opened_anyway),), name="guard-report").start()


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "enrol":
        print("Usage: python -m guard.report enrol <https://server:port> <certificate-file>")
        sys.exit(2)
    print(f"Enrolling this computer ({device_name()}) with {sys.argv[2]}. An Admin signs in:")
    user = input("Admin user name: ").strip()
    secret = getpass.getpass("Password (not shown): ")
    try:
        name = enrol(sys.argv[2], Path(sys.argv[3]), user, secret)
    except (ValueError, OSError) as problem:
        print(f"Not enrolled: {problem}")
        sys.exit(1)
    finally:
        # Forgets the typed password, it is not a password itself (Bandit B105 reviewed 20 Oct)
        secret = ""  # nosec B105
    print(f"Enrolled as {name}. Blocked and suspicious files are now reported to {sys.argv[2]}.")
