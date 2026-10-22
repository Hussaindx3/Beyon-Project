"""Three lab scenarios for the intrusion detection test (phase 3, step 3.3; EM-14, T-47).

    python -m tools.lab_scenarios          run them against this laptop's lab, through Nginx

Each scenario is something the lab already refuses or logs; the point is to see whether the network
sensor (python -m tools.ids_scan --live) raises its alert as well:

    1. password guessing   6 sign-ins with a wrong password            -> RAN-LAB rule 9100003
    2. API map             /docs and /openapi.json                     -> RAN-LAB rule 9100004
    3. path guessing       25 paths that do not exist                  -> RAN-LAB rule 9100005

Rules of engagement: the target is fixed to https://127.0.0.1:8443 (this laptop's lab only, never
another computer), the user name does not exist, so no real account is locked, and the password is
an obvious invented value. Only the lab's own certificate is trusted, as RAN Guard does. The
application sees these requests too: the failed sign-ins appear in the audit chain and its behaviour
analysis (SB-01), which is the comparison the dashboard shows.
"""
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

TARGET = "https://127.0.0.1:8443"                       # the lab only (rules of engagement)
CERT = Path("secrets/tls_cert")
LAB_USER = "lab-scenario-nobody"                        # no such account: nothing gets locked
# An invented wrong password for the test, never a real one; gitleaks allows it as a "wrong-password"
# value (.gitleaks.toml) (Bandit B105 reviewed 22 Oct)
LAB_PASSWORD = "wrong-password-for-the-ids-test"  # nosec B105
SIGN_INS, PROBES = 6, 25


def context() -> ssl.SSLContext:
    """Trust the lab's own certificate and nothing else."""
    if not CERT.exists():
        raise FileNotFoundError(f"{CERT} not found: run this from the project folder")
    lab = ssl.create_default_context(cafile=str(CERT))
    lab.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return lab


def plan() -> list[tuple[str, str, dict | None]]:
    """(method, path, JSON body) of every request, in order."""
    login = {"username": LAB_USER, "password": LAB_PASSWORD}
    requests = [("POST", "/auth/login", login)] * SIGN_INS
    requests += [("GET", "/docs", None), ("GET", "/openapi.json", None)]
    requests += [("GET", f"/lab-scenario-probe-{n}", None) for n in range(1, PROBES + 1)]
    return requests


def send(method: str, path: str, body: dict | None, lab: ssl.SSLContext) -> int:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(TARGET + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"} if data else {})
    try:
        # Only the fixed lab address, with its pinned certificate (Bandit B310 reviewed 22 Oct)
        with urllib.request.urlopen(request, timeout=10, context=lab) as answer:  # nosec B310
            return answer.status
    except urllib.error.HTTPError as refused:
        return refused.code


def main() -> int:
    try:
        lab = context()
    except FileNotFoundError as problem:
        print(problem)
        return 2
    answers: dict[str, list[int]] = {}
    for method, path, body in plan():
        name = ("1. password guessing" if path == "/auth/login" else
                "2. API map" if path in ("/docs", "/openapi.json") else "3. path guessing")
        try:
            answers.setdefault(name, []).append(send(method, path, body, lab))
        except (urllib.error.URLError, OSError) as problem:
            print(f"The lab did not answer ({type(problem).__name__}). Is it running? docker compose ps")
            return 2
    for name, codes in answers.items():
        counts = ", ".join(f"{code} x{codes.count(code)}" for code in sorted(set(codes)))
        print(f"{name:<22} {len(codes):>3} requests, answers: {counts}")
    print("Done. Now press Enter in the window where Suricata is watching.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
