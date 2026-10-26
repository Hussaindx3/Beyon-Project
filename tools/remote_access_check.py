"""Checks the lab's access for invited devices through the private tailnet (docs/handover/remote_access.md).

    python -m tools.remote_access_check        on the lab laptop, with the lab and Tailscale running

Invited people reach the dashboard and the API at https://<laptop>.<tailnet>.ts.net:8443 through Tailscale:
`tailscale serve` (tailnet only, never Funnel) passes HTTPS to Nginx on 127.0.0.1:8443, so Docker stays
bound to the laptop itself, as designed (SR-08). This tool checks, and reports PASS or FAIL for each:

1. Tailscale is running and the laptop has its tailnet name;
2. exactly one port is served, 8443, to the lab's own Nginx on this laptop, and Funnel (the public
   internet) is off for every port;
3. Docker still publishes the proxy on 127.0.0.1 only;
4. the tailnet name answers /health with a certificate this computer trusts, as a browser would;
5. it answers with RAN Guard's trust file too (packaging/letsencrypt_roots.pem), as an invited RAN Guard will;
6. the answer has the lab's security headers (it really went through Nginx), and the dashboard answers.

What it cannot see is the access policy of the tailnet (in the admin console): that invited people reach
port 8443 and nothing else on the laptop. The tool ends with the test to run on an invited device.
Nothing is changed by this tool; it reads the configuration and makes three HTTPS requests to the lab.
"""
import json
import shutil
import ssl
# Tailscale and Docker only, with fixed arguments and no shell (Bandit B404 reviewed 25 Oct)
import subprocess  # nosec B404
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 8443
BACKENDS = {f"https+insecure://localhost:{PORT}", f"https+insecure://127.0.0.1:{PORT}"}
ROOTS = ROOT / "packaging" / "letsencrypt_roots.pem"
WINDOWS_CLI = Path(r"C:\Program Files\Tailscale\tailscale.exe")
TIMEOUT = 10


class Failed(Exception):
    pass


def tailscale() -> str:
    found = shutil.which("tailscale") or (str(WINDOWS_CLI) if WINDOWS_CLI.exists() else None)
    if not found:
        raise Failed("Tailscale is not installed on this computer (docs/handover/remote_access.md, step 1).")
    return found


def run(command: list[str]) -> subprocess.CompletedProcess:
    # Fixed commands built here (Bandit B603 reviewed 25 Oct)
    return subprocess.run(command, capture_output=True, text=True, timeout=60, check=False, cwd=ROOT)  # nosec B603


def read_json(command: list[str]) -> dict:
    proc = run(command)
    if proc.returncode != 0:
        raise Failed(f"{' '.join(command[1:])} failed: {(proc.stderr or proc.stdout).strip()[-300:]}")
    try:
        return json.loads(proc.stdout or "{}")
    except ValueError:
        raise Failed(f"{' '.join(command[1:])} did not answer in JSON") from None


def tailnet_name(status: dict) -> str:
    if status.get("BackendState") != "Running":
        raise Failed(f"Tailscale is not connected (state {status.get('BackendState')}): open Tailscale and sign in.")
    name = ((status.get("Self") or {}).get("DNSName") or "").rstrip(".")
    if not name.endswith(".ts.net"):
        raise Failed("This laptop has no tailnet name: turn on MagicDNS in the admin console (DNS page).")
    return name


def serve_problems(config: dict, name: str) -> list[str]:
    """Everything in the serve configuration that differs from: port 8443 only, to the lab, tailnet only."""
    problems = [f"Funnel is ON for {where}: the lab would be open to the whole internet. "
                "Turn it off now: tailscale funnel reset" for where, on in (config.get("AllowFunnel") or {}).items()
                if on]
    ports = {int(port) for port in (config.get("TCP") or {})}
    if PORT not in ports:
        problems.append(f"Port {PORT} is not served: tailscale serve --bg --https={PORT} "
                        f"https+insecure://localhost:{PORT}")
    extra = sorted(ports - {PORT})
    if extra:
        problems.append(f"Other ports are served too ({', '.join(map(str, extra))}): only {PORT} should be. "
                        "Remove them with: tailscale serve --https=<port> off")
    if PORT in ports and not (config["TCP"].get(str(PORT)) or config["TCP"].get(PORT) or {}).get("HTTPS"):
        problems.append(f"Port {PORT} is forwarded as raw TCP, not served as HTTPS with the tailnet certificate.")
    handlers = ((config.get("Web") or {}).get(f"{name}:{PORT}") or {}).get("Handlers") or {}
    if PORT in ports and set(handlers) != {"/"}:
        problems.append(f"Port {PORT} must serve the whole site (/) and nothing else; found {sorted(handlers)}.")
    elif PORT in ports and handlers["/"].get("Proxy") not in BACKENDS:
        problems.append(f"Port {PORT} goes to {handlers['/'].get('Proxy') or handlers['/']}, not to the lab's "
                        f"Nginx (https+insecure://localhost:{PORT}).")
    return problems


def docker_binding() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise Failed("Docker was not found. Start Docker Desktop.")
    proc = run([docker, "compose", "port", "proxy", "443"])
    if proc.returncode != 0:
        raise Failed(f"The lab's proxy is not running: {proc.stderr.strip()[-200:]}")
    return proc.stdout.strip()


def fetch(url: str, context: ssl.SSLContext) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, headers={"Accept": "application/json, text/html"})
    # An https:// address made here from the tailnet name (Bandit B310 reviewed 25 Oct)
    with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as response:  # nosec B310
        return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read(4096)


def report(ok: bool, passed: str, failed: str) -> bool:
    print(f"[{'PASS' if ok else 'FAIL'}] {passed if ok else failed}")
    return ok


def https_checks(name: str) -> list[bool]:
    base = f"https://{name}:{PORT}"
    results, headers = [], {}
    for label, context in (("this computer's trusted certificates (as a browser)", ssl.create_default_context()),
                           ("RAN Guard's trust file (packaging/letsencrypt_roots.pem)",
                            ssl.create_default_context(cafile=str(ROOTS)))):
        try:
            status, answered, body = fetch(f"{base}/health", context)
            healthy = status == 200 and json.loads(body or b"{}").get("status") == "ok"
            headers = headers or answered
            results.append(report(healthy, f"{base}/health answers with {label}",
                                  f"{base}/health answered {status} with {label}"))
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError) as problem:
            results.append(report(False, "", f"{base}/health with {label}: {getattr(problem, 'reason', problem)}"))
    secured = "strict-transport-security" in headers and "content-security-policy" in headers
    results.append(report(secured, "the answer carries the lab's security headers (it went through Nginx)",
                          "the answer has no security headers: is something other than the lab's Nginx answering?"))
    try:
        status, _, _ = fetch(f"{base}/dashboard/", ssl.create_default_context())
        results.append(report(status == 200, f"the dashboard answers at {base}/dashboard/",
                              f"the dashboard answered {status}"))
    except (urllib.error.URLError, ssl.SSLError, OSError) as problem:
        results.append(report(False, "", f"the dashboard: {getattr(problem, 'reason', problem)}"))
    return results


def check() -> int:
    cli = tailscale()
    name = tailnet_name(read_json([cli, "status", "--json"]))
    print(f"Tailnet name of this laptop: {name}")
    problems = serve_problems(read_json([cli, "serve", "status", "--json"]), name)
    results = [report(not problems, f"only port {PORT} is served, to the lab's Nginx, inside the tailnet "
                                     "(Funnel off)", "; ".join(problems))]
    binding = docker_binding()
    results.append(report(binding == f"127.0.0.1:{PORT}", f"Docker publishes the proxy on {binding} only",
                          f"Docker publishes the proxy on {binding}: it must be 127.0.0.1:{PORT} "
                          "(docker-compose.yml, ports)"))
    results += https_checks(name)
    ok = all(results)
    print(f"Remote access: {'PASS' if ok else 'FAIL'}")
    print(f"Then, on an invited device (PowerShell): Test-NetConnection {name} -Port {PORT} must say "
          "TcpTestSucceeded True, and -Port 445 and -Port 3389 False (the tailnet policy lets invited people "
          f"reach {PORT} only).")
    return 0 if ok else 1


def main() -> int:
    try:
        return check()
    except Failed as problem:
        print(f"[FAIL] {problem}")
        print("Remote access: FAIL")
        return 1


if __name__ == "__main__":
    sys.exit(main())
