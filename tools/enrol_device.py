"""Enrol an invited person's computer for RAN Guard reports, from the lab laptop (docs/handover/remote_access.md).

    python -m tools.enrol_device <computer-name>          an Admin, on the lab laptop
    python -m tools.enrol_device --revoke <token-id>      stop that computer's reports at once

The Admin signs in to the lab (the password is typed, never shown or stored), the API makes a device token for
that computer name (POST /guard/devices: it may only send RAN Guard reports, for 180 days, and can be revoked),
and the Admin's session is closed at once. The token goes into one file, data\\devices\\<name>.token (outside
Git), never on the screen. Take the file to that computer in person (a USB stick), run the command printed at
the end there, then delete the file everywhere: RAN Guard keeps the token encrypted with that Windows user's
own key (DPAPI). Never send the file by e-mail or chat.

The lab is reached at https://127.0.0.1:8443 and only its own certificate (secrets\\tls_cert) is trusted.
"""
import getpass
import json
import re
import shutil
# Tailscale only, to print the tailnet name; fixed arguments, no shell (Bandit B404 reviewed 25 Oct)
import subprocess  # nosec B404
import sys
import urllib.error
from pathlib import Path

from guard.report import _call, _context

ROOT = Path(__file__).resolve().parent.parent
LAB = "https://127.0.0.1:8443"
LAB_CERT = ROOT / "secrets" / "tls_cert"
OUT = ROOT / "data" / "devices"
ROOTS = r"packaging\letsencrypt_roots.pem"
DEVICE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")         # the API's own rule for a computer name
TOKEN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
REASONS = {401: "Wrong user name or password, or the account is locked.",
           403: "Only an Admin enrols computers (or the temporary password must be changed first).",
           429: "Too many attempts: wait a minute and try again."}


def tailnet_url() -> str:
    """https://<laptop>.<tailnet>.ts.net:8443 when Tailscale runs here, else a placeholder to fill in."""
    cli = shutil.which("tailscale") or r"C:\Program Files\Tailscale\tailscale.exe"
    try:
        # A fixed command (Bandit B603 reviewed 25 Oct)
        proc = subprocess.run([cli, "status", "--json"], capture_output=True, text=True, timeout=20,  # nosec B603
                              check=False)
        name = (json.loads(proc.stdout).get("Self") or {}).get("DNSName", "").rstrip(".")
    except (OSError, ValueError, subprocess.SubprocessError):
        name = ""
    return f"https://{name}:8443" if name.endswith(".ts.net") else "https://<laptop>.<tailnet>.ts.net:8443"


def as_admin(path: str, body: dict, username: str, password: str, call=_call) -> dict:
    """One Admin request: sign in, ask, sign out again whatever happened."""
    context = _context(LAB_CERT)
    try:
        session = call(f"{LAB}/auth/login", {"username": username, "password": password}, context)
        admin = session["access_token"]
        try:
            return call(f"{LAB}{path}", body, context, admin)
        finally:
            call(f"{LAB}/auth/logout", None, context, admin)
    except urllib.error.HTTPError as error:
        raise ValueError(REASONS.get(error.code, f"The lab answered {error.code}.")) from None


def revoke(token_id: str, username: str, password: str, call=_call) -> None:
    if not TOKEN_ID.match(token_id):
        raise ValueError("A token ID looks like 1b4e28ba-2fa1-11d2-883f-0016d3cca427 (shown when it was enrolled).")
    as_admin("/guard/devices/revoke", {"token_id": token_id}, username, password, call)


def enrol(device: str, username: str, password: str, call=_call, out: Path = OUT) -> dict:
    """Signs the Admin in, enrols the computer, signs out; writes the token to a file. Returns what to show."""
    if not DEVICE.match(device):
        raise ValueError("A computer name has 1 to 40 letters, digits, '-', '_' or '.'.")
    answer = as_admin("/guard/devices", {"device": device}, username, password, call)
    out.mkdir(parents=True, exist_ok=True)
    token_file = out / f"{device}.token"
    token_file.write_text(answer["token"], encoding="ascii")
    return {"device": answer["device"], "token_id": answer["token_id"], "expires_at": answer["expires_at"],
            "file": token_file}


def main() -> int:
    args = sys.argv[1:]
    if not (len(args) == 1 and not args[0].startswith("-") or len(args) == 2 and args[0] == "--revoke"):
        print("Usage: python -m tools.enrol_device <computer-name>      (the invited person's computer)\n"
              "       python -m tools.enrol_device --revoke <token-id>  (stop its reports)")
        return 2
    if not LAB_CERT.is_file():
        print(f"The lab's certificate is missing ({LAB_CERT}): run this on the lab laptop, in the project folder.")
        return 2
    what = f"Revoking the RAN Guard token {args[1]}" if len(args) == 2 else \
        f"Enrolling the computer {args[0]} for RAN Guard reports"
    print(f"{what}. An Admin signs in to the lab:")
    user = input("Admin user name: ").strip()
    secret = getpass.getpass("Password (not shown): ")
    try:
        if len(args) == 2:
            revoke(args[1], user, secret)
            print("Revoked: that computer's reports are refused from now on.")
            return 0
        done = enrol(args[0], user, secret)
    except (ValueError, OSError) as problem:
        print(f"Not done: {problem}")
        return 1
    print(f"Enrolled {done['device']}. Token in {done['file'].relative_to(ROOT)} (never shown); token ID "
          f"{done['token_id']} (to revoke it later); valid until {str(done['expires_at'])[:10]}.")
    print("On that computer, with RAN Guard installed, copy the token file and the trust file there and run:")
    print(f'  "%LOCALAPPDATA%\\Programs\\RAN Guard\\RAN Guard.exe" --connect {tailnet_url()} '
          f"{done['device']}.token letsencrypt_roots.pem")
    print(f"The trust file is {ROOTS} (public). Then delete the token file on that computer, on the USB stick and "
          "here. Never send it by e-mail or chat.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
