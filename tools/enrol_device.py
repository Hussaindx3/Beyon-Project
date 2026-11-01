"""Enrol a tester's computer for RAN Guard reports, from the lab laptop (docs/handover/web_access.md, DC-50).

    python -m tools.enrol_device <computer-name>          an Admin, on the lab laptop
    python -m tools.enrol_device --revoke <token-id>      stop that computer's reports at once

The Admin signs in to the lab (the password is typed, never shown or stored), the API makes a device token for
that computer name (POST /guard/devices: it may only send RAN Guard reports, for 180 days, and can be revoked),
and the Admin's session is closed at once. The token goes into one file, data\\devices\\<name>.token (outside
Git), never on the screen. Take the file to that computer in person (a USB stick), run the command printed at
the end there, then delete the file everywhere: RAN Guard keeps the token encrypted with that Windows user's
own key (DPAPI). Never send the file by e-mail or chat.

The lab is reached at https://127.0.0.1:8443 and only its own certificate (secrets\\tls_cert) is trusted. The tester's
computer sends its reports through the web address (https://lab.ranguard.tech) with Cloudflare's service token for
RAN Guard: the Admin keeps it in secrets\\cloudflare_access.txt (outside Git) and takes a copy on the same USB stick.
"""
import getpass
import re
import sys
import urllib.error
from pathlib import Path

from guard.report import _call, _context

ROOT = Path(__file__).resolve().parent.parent
LAB = "https://127.0.0.1:8443"
LAB_CERT = ROOT / "secrets" / "tls_cert"
OUT = ROOT / "data" / "devices"
WEB = "https://lab.ranguard.tech"
ACCESS = ROOT / "secrets" / "cloudflare_access.txt"
DEVICE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")         # the API's own rule for a computer name
TOKEN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
REASONS = {401: "Wrong user name or password, or the account is locked.",
           403: "Only an Admin enrols computers (or the temporary password must be changed first).",
           429: "Too many attempts: wait a minute and try again."}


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
    print("\n".join(next_steps(done["device"])))
    return 0


def next_steps(device: str) -> list[str]:
    """What the Admin does at the tester's computer, with RAN Guard 1.4.0 or later installed there."""
    have = "" if ACCESS.is_file() else (f" (not found: save Cloudflare's service token for RAN Guard in "
                                        f"{ACCESS.relative_to(ROOT)} first)")
    return ["On that computer, copy the token file and cloudflare_access.txt from the USB stick, then run:",
            f'  "%LOCALAPPDATA%\\Programs\\RAN Guard\\RAN Guard.exe" --connect {WEB} {device}.token system '
            "cloudflare_access.txt",
            f"cloudflare_access.txt is {ACCESS.relative_to(ROOT)}{have}. Then delete both files on that computer, on "
            "the USB stick, and the token file here. Never send them by e-mail or chat."]


if __name__ == "__main__":
    sys.exit(main())
