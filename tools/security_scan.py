"""One command for the automated security checks (W7; SR-11, SR-14, SR-15; TC-27).

    python -m tools.security_scan                    # all checks
    python -m tools.security_scan --skip gitleaks    # leave one out (bandit, packages, containers, gitleaks)

1. Bandit      static analysis of our own Python code. Every finding must be fixed, or reviewed:
               the line is marked with "nosec" and the test id, and a comment just above says why.
2. pip-audit   known vulnerabilities (PyPI advisory data) in every pinned requirement file ...
3.             ... and in the packages actually installed in the running api and dashboard containers,
               which include the dependencies that the requirement files do not pin.
4. hardening   every container of the lab as Docker actually runs it: read-only files, capabilities
               dropped, no-new-privileges, memory and process limits, ports only on 127.0.0.1.
5. gitleaks    secrets anywhere in the Git history, run in Docker with no network and a read-only
               copy of the repository; findings are printed redacted (.gitleaks.toml).
6. ZAP         only with --zap (about 10 minutes, asks for a lab account): OWASP ZAP attacks every
               read endpoint that account may call, signed in, through Nginx (TC-12). Read endpoints
               only, so the scan never changes lab data. Report: reports/zap_report.html.

The exit code is 0 only when every check that ran passed. Only package names and versions leave
this computer (pip-audit asks PyPI about them); no code, data or secret does.
"""
import argparse
import getpass
import inspect
import json
import os
import ssl
import re
import shutil
# Fixed commands only, never a shell or user text (Bandit B404 and B603 reviewed 5 Oct)
import subprocess  # nosec B404
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
BANDIT_TARGETS = ["backend", "frontend", "tools", "infra/render"]   # infra/render: the cloud host's process starter
REQUIREMENT_FILES = ["backend/requirements.txt", "frontend/dashboard/requirements.txt", "requirements-dev.txt"]
SERVICES = ["api", "dashboard"]                         # jobs and migrate run the api image
GITLEAKS_IMAGE = "zricethezav/gitleaks:v8.18.4"
ZAP_IMAGE = "zaproxy/zap-stable:2.16.1"
LAB_URL = "https://127.0.0.1:8443"
ZAP_MINUTES = 10                                    # the active scan stops in time for the 15-minute token
RISKS = {0: "info", 1: "low", 2: "medium", 3: "high"}
# ZAP alerts reviewed and accepted, by plugin id, each with its reason (first scan, 5 Oct)
ZAP_ACCEPTED: dict = {
    "100001": "the /exports endpoints return CSV files on purpose (text/csv, step 29), not JSON",
    "10024": "?username= on GET /audit/events and /security/events (Admins and Auditors) names an account, which is "
             "not a secret; no password or token is ever sent in a URL (reviewed 25 Oct)",
    "10015": "every API and dashboard answer carries Cache-Control: no-store (set at Nginx), which forbids storing "
             "it at all (reviewed 25 Oct)",
}
CHECKS = ["bandit", "packages", "containers", "hardening", "gitleaks"]
# Capabilities a service may keep: the official database, Nginx and ClamAV images start as root, prepare their
# folders and then switch to their own user. Every other service keeps none.
ALLOWED_CAPABILITIES = {"db": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
                        "proxy": {"CHOWN", "SETGID", "SETUID", "NET_BIND_SERVICE"},
                        "antivirus": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"}}   # DC-53
STARTS_AS_ROOT = {"db", "proxy", "antivirus"}
PUBLISHED = {"proxy"}
STARTING = {"bandit": "Bandit on our code (a few seconds)",
            "packages": "pip-audit on the requirement files (about a minute: it resolves every package)",
            "containers": "pip-audit on the running containers",
            "hardening": "how Docker runs each container",
            "gitleaks": "gitleaks on the Git history (the first run downloads its image)"}


@dataclass
class Result:
    name: str
    passed: bool | None                                  # None = skipped
    summary: str
    details: list = field(default_factory=list)


def run(command: list) -> subprocess.CompletedProcess:
    # A fixed list of arguments, no shell: nothing here can be injected (Bandit B603 reviewed 5 Oct)
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True,  # nosec B603
                          encoding="utf-8", errors="replace")


# --------------------------------------------------------------------------- 1. Bandit

def summarise_bandit(data: dict) -> Result:
    findings = data.get("results", [])
    totals = data.get("metrics", {}).get("_totals", {})
    serious = sum(1 for f in findings if f["issue_severity"] in ("MEDIUM", "HIGH"))
    details = [f"{f['issue_severity'].lower()} {f['test_id']} {f['filename']}:{f['line_number']} {f['issue_text']}"
               for f in findings]
    details += [f"could not scan {e.get('filename', '?')}: {e.get('reason', '?')}" for e in data.get("errors", [])]
    summary = (f"{int(totals.get('loc', 0)):,} lines of code: {serious} medium/high, {len(findings) - serious} low "
               f"({int(totals.get('skipped_tests', 0))} reviewed findings)")
    return Result("Bandit", not findings and not data.get("errors"), summary, details)


def bandit() -> Result:
    proc = run([sys.executable, "-m", "bandit", "-r", *BANDIT_TARGETS, "-c", "bandit.yaml", "-f", "json", "-q"])
    try:
        return summarise_bandit(json.loads(proc.stdout))
    except ValueError:
        return Result("Bandit", False, "did not run (pip install -r requirements-dev.txt)", [proc.stderr[-400:]])


# --------------------------------------------------------------------------- 2-3. pip-audit

def vulnerabilities(data: dict, source: str) -> list:
    """One line per package and advisory (pip-audit can list the same advisory twice)."""
    seen, lines = set(), []
    for package in data.get("dependencies", []):
        for vuln in package.get("vulns", []):
            key = (package["name"], package.get("version"), vuln["id"])
            if key in seen:
                continue
            seen.add(key)
            aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
            fixed = ", ".join(vuln.get("fix_versions", [])) or "no fix yet"
            lines.append(f"{package['name']} {package.get('version')}: {vuln['id']}"
                         f"{' (' + ', '.join(aliases) + ')' if aliases else ''}, fixed in {fixed} [{source}]")
    return lines


def audit(requirements: Path, source: str, pinned_only: bool = False) -> tuple:
    command = [sys.executable, "-m", "pip_audit", "-r", str(requirements), "--progress-spinner", "off", "-f", "json"]
    if pinned_only:
        command += ["--no-deps", "--disable-pip"]           # exactly these versions, nothing resolved
    proc = run(command)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None, [f"{source}: pip-audit did not run (internet needed for PyPI): {proc.stderr.strip()[-300:]}"]
    return len(data.get("dependencies", [])), vulnerabilities(data, source)


def packages() -> Result:
    counted, findings, errors = [], [], []
    for name in REQUIREMENT_FILES:
        count, lines = audit(ROOT / name, name)
        if count is None:
            errors += lines
            continue
        counted.append(f"{name} ({count})")
        findings += lines
    checked = f"{', '.join(counted)} packages" if counted else "no requirement file checked"
    summary = f"{checked}: {len(findings)} known vulnerabilit{'y' if len(findings) == 1 else 'ies'}"
    if errors:
        summary += f" ({len(errors)} not checked: see below)"
    return Result("pip-audit, files", not findings and not errors, summary, findings + errors)


def frozen(text: str) -> list:
    return [line for line in text.splitlines() if re.fullmatch(r"[A-Za-z0-9_.\-\[\],]+==[A-Za-z0-9_.+!\-]+", line.strip())]


def containers() -> Result:
    if shutil.which("docker") is None:
        return Result("pip-audit, running", None, "skipped: Docker not found")
    counted, findings, errors, missing = [], [], [], []
    with tempfile.TemporaryDirectory() as folder:
        for service in SERVICES:
            proc = run(["docker", "compose", "exec", "-T", service, "python", "-m", "pip", "freeze"])
            pins = frozen(proc.stdout) if proc.returncode == 0 else []
            if not pins:
                missing.append(service)
                continue
            path = Path(folder) / f"{service}.txt"
            path.write_text("\n".join(pins) + "\n", encoding="utf-8")
            count, lines = audit(path, f"{service} container", pinned_only=True)
            if count is None:                     # pip-audit did not run: not a vulnerability (3 Nov)
                errors += lines
                continue
            counted.append(f"{service} ({count})")
            findings += lines
    if not counted and not errors and missing:
        return Result("pip-audit, running", None, "skipped: start the lab first (docker compose up -d)")
    checked = f"{', '.join(counted)} installed packages" if counted else "no installed package checked"
    summary = f"{checked}: {len(findings)} known vulnerabilit{'y' if len(findings) == 1 else 'ies'}"
    if errors:
        summary += f" ({len(errors)} not checked: see below)"
    if missing:
        summary += f" (not running: {', '.join(missing)})"
    return Result("pip-audit, running", not findings and not errors, summary, findings + errors)


# --------------------------------------------------------------------------- 4. hardening

def container_problems(container: dict) -> tuple:
    """(service, problems) for one container as `docker inspect` describes it."""
    service = container.get("Config", {}).get("Labels", {}).get("com.docker.compose.service") or container.get("Name", "?")
    host = container.get("HostConfig", {})
    problems = []
    if not host.get("ReadonlyRootfs"):
        problems.append("its files are writable")
    if "ALL" not in [c.upper().removeprefix("CAP_") for c in host.get("CapDrop") or []]:
        problems.append("capabilities not dropped")
    extra = {c.upper().removeprefix("CAP_") for c in host.get("CapAdd") or []} - ALLOWED_CAPABILITIES.get(service, set())
    if extra:
        problems.append(f"unexpected capabilities {sorted(extra)}")
    if not any(o.replace("=", ":").startswith("no-new-privileges") for o in host.get("SecurityOpt") or []):
        problems.append("no-new-privileges missing")
    if host.get("Privileged"):
        problems.append("privileged")
    if not host.get("Memory"):
        problems.append("no memory limit")
    if not (host.get("PidsLimit") or 0) > 0:
        problems.append("no process limit")
    user = container.get("Config", {}).get("User", "")
    if service not in STARTS_AS_ROOT and user in ("", "0", "root"):
        problems.append("runs as root")
    for bindings in (host.get("PortBindings") or {}).values():
        for binding in bindings or []:
            if service not in PUBLISHED or binding.get("HostIp") != "127.0.0.1":
                problems.append(f"port published on {binding.get('HostIp') or 'every address'}")
    return service, problems


def summarise_hardening(containers: list) -> Result:
    found = [container_problems(c) for c in containers]
    bad = [f"{service}: {', '.join(problems)}" for service, problems in found if problems]
    names = ", ".join(sorted(service for service, _ in found))
    if bad:
        return Result("hardening", False, f"{len(bad)} of {len(found)} containers need attention", bad)
    return Result("hardening", True, f"{len(found)} containers ({names}): read-only, capabilities dropped, "
                                     f"no-new-privileges, memory and process limits, ports only on 127.0.0.1")


def hardening() -> Result:
    if shutil.which("docker") is None:
        return Result("hardening", None, "skipped: Docker not found")
    ids = run(["docker", "compose", "ps", "--all", "--quiet"]).stdout.split()
    if not ids:
        return Result("hardening", None, "skipped: start the lab first (docker compose up -d)")
    proc = run(["docker", "inspect", *ids])
    try:
        return summarise_hardening(json.loads(proc.stdout))
    except ValueError:
        return Result("hardening", False, "docker inspect did not answer", [proc.stderr.strip()[-300:]])


# --------------------------------------------------------------------------- 5. gitleaks

def gitleaks_command(root: Path) -> list:
    return ["docker", "run", "--rm", "--network", "none",
            "--mount", f"type=bind,source={root},target=/repo,readonly",
            # let git read a folder owned by another user (the mount), for this command only
            "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
            GITLEAKS_IMAGE, "detect", "--source", "/repo", "--config", "/repo/.gitleaks.toml",
            "--redact", "--no-banner", "--verbose"]


def summarise_gitleaks(returncode: int, output: str) -> Result:
    commits = re.search(r"(\d+) commits scanned", output)
    scanned = f"{commits.group(1)} commits scanned" if commits else "history scanned"
    if returncode == 0 and "no leaks found" in output:
        return Result("gitleaks", True, f"{scanned}, no secrets found")
    leaks = re.search(r"leaks found: (\d+)", output)
    if leaks:
        keep = ("Finding:", "Secret:", "RuleID:", "File:", "Line:", "Commit:", "Date:")
        lines = [line.strip() for line in output.splitlines() if line.strip().startswith(keep)]
        return Result("gitleaks", False, f"{scanned}, {leaks.group(1)} possible secret(s), shown redacted", lines)
    return Result("gitleaks", False, "did not run", [line for line in output.strip().splitlines()[-5:]])


def gitleaks() -> Result:
    if shutil.which("docker") is None:
        return Result("gitleaks", None, "skipped: Docker not found")
    proc = run(gitleaks_command(ROOT))
    return summarise_gitleaks(proc.returncode, proc.stdout + proc.stderr)


# --------------------------------------------------------------------------- 6. ZAP (--zap)

def restricted_spec(role: str) -> dict:
    """The API's OpenAPI description cut down to the GET endpoints `role` may call, aimed at Nginx.
    Runs inside the api container (its source is sent there), so it sees the deployed code."""
    import copy

    from fastapi.routing import APIRoute

    from app.main import app
    from app.permissions import is_allowed

    def calls(dependant):
        for dependency in dependant.dependencies:
            yield dependency.call
            yield from calls(dependency)

    def routes(items):
        for route in items:
            if isinstance(route, APIRoute):
                yield route
            elif hasattr(route, "original_router"):
                yield from routes(route.original_router.routes)

    allowed = set()
    for route in routes(app.routes):
        permissions = [c.permission for c in calls(route.dependant) if hasattr(c, "permission")]
        if "GET" in route.methods and permissions and is_allowed(role, permissions[0]):
            allowed.add(route.path)
    spec = copy.deepcopy(app.openapi())                 # FastAPI caches its description: never change it
    spec["paths"] = {path: {"get": ops["get"]} for path, ops in spec["paths"].items() if path in allowed and "get" in ops}
    spec["servers"] = [{"url": "https://proxy"}]
    return spec


def lab_request(method: str, path: str, token: str | None = None, body: dict | None = None) -> dict:
    """Call the lab through Nginx, checking its certificate against our own lab certificate."""
    context = ssl.create_default_context(cafile=str(ROOT / "secrets" / "tls_cert"))
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    data = json.dumps(body).encode() if body is not None else None
    # A fixed https:// address of our own lab, never a URL from input (Bandit B310 reviewed 5 Oct)
    with urlopen(Request(LAB_URL + path, data=data, headers=headers, method=method),  # nosec B310
                 context=context, timeout=15) as response:
        text = response.read().decode()
    return json.loads(text) if text else {}


def summarise_zap(report: dict, endpoints: int) -> Result:
    found, reviewed, other = [], [], []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            risk, plugin = int(alert.get("riskcode", 0)), str(alert.get("pluginid", "?"))
            urls = alert.get("count") or len(alert.get("instances", []))
            line = f"{RISKS.get(risk, risk)} {plugin} {alert.get('alert') or alert.get('name')} ({urls} URLs)"
            if plugin in ZAP_ACCEPTED:
                reviewed.append(f"{line} - reviewed: {ZAP_ACCEPTED[plugin]}")
            elif risk >= 2:
                found.append(line)
            else:
                other.append(line)
    summary = (f"{endpoints} read endpoints attacked: {len(found)} medium/high, {len(other)} low/info, "
               f"{len(reviewed)} reviewed")
    return Result("ZAP", not found, summary, found + other + reviewed)


def zap() -> Result:
    if shutil.which("docker") is None:
        return Result("ZAP", None, "skipped: Docker not found")
    print("    Sign in with a lab account (an Auditor sees the most read endpoints). The password is not shown.")
    username = input("    Username: ").strip()
    password = getpass.getpass("    Password: ")
    try:
        token = lab_request("POST", "/auth/login", body={"username": username, "password": password})["access_token"]
        me = lab_request("GET", "/auth/me", token=token)
    except (HTTPError, URLError, KeyError, ValueError, OSError) as error:
        return Result("ZAP", False, "could not sign in to the lab", [type(error).__name__])
    try:
        if me.get("must_change_password"):
            return Result("ZAP", False, "choose your own password first (temporary password)")
        code = f"import json, sys\n{inspect.getsource(restricted_spec)}\nprint(json.dumps(restricted_spec(sys.argv[1])))"
        proc = run(["docker", "compose", "exec", "-T", "api", "python", "-c", code, me["role"]])
        spec = json.loads(proc.stdout)
        network = edge_network()
        if not network:
            return Result("ZAP", None, "skipped: start the lab first (docker compose up -d)")
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            work.chmod(0o777)                            # ZAP runs as its own user inside its container
            (work / "openapi.json").write_text(json.dumps(spec), encoding="utf-8")
            command = ["docker", "run", "--rm", "--network", network, "-e", "ZAP_AUTH_HEADER_VALUE",
                       "--mount", f"type=bind,source={work},target=/zap/wrk", ZAP_IMAGE,
                       "zap-api-scan.py", "-t", "/zap/wrk/openapi.json", "-f", "openapi", "-I",
                       "-J", "zap.json", "-r", "zap.html", "-z", f"-config scanner.maxScanDurationInMins={ZAP_MINUTES}"]
            # The token goes in through the environment, never on the command line; a fixed list of
            # arguments without a shell (Bandit B603 reviewed 5 Oct)
            proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, encoding="utf-8",  # nosec B603
                                  errors="replace", env={**os.environ, "ZAP_AUTH_HEADER_VALUE": f"Bearer {token}"})
            if not (work / "zap.json").exists():
                return Result("ZAP", False, "did not run", (proc.stdout + proc.stderr).strip().splitlines()[-5:])
            (ROOT / "reports").mkdir(exist_ok=True)
            shutil.copy(work / "zap.html", ROOT / "reports" / "zap_report.html")
            return summarise_zap(json.loads((work / "zap.json").read_text(encoding="utf-8")), len(spec["paths"]))
    finally:
        try:
            lab_request("POST", "/auth/logout", token=token)   # the scan's token is revoked at once
        except (HTTPError, URLError, OSError):
            pass


def edge_network() -> str | None:
    ids = run(["docker", "compose", "ps", "--quiet", "proxy"]).stdout.split()
    if not ids:
        return None
    try:
        networks = json.loads(run(["docker", "inspect", ids[0]]).stdout)[0]["NetworkSettings"]["Networks"]
    except (ValueError, IndexError, KeyError):
        return None
    return next((name for name in networks if name.endswith("_edge")), None)


# --------------------------------------------------------------------------- report

def report(results: list) -> int:
    print(f"Security scan, {datetime.now():%Y-%m-%d %H:%M}")
    for result in results:
        mark = {True: "PASS", False: "FAIL", None: "SKIP"}[result.passed]
        print(f"[{mark}] {result.name:<18} {result.summary}")
        for line in result.details:
            print(f"       {line}")
    failed = [r.name for r in results if r.passed is False]
    print(f"Overall: {'FAIL (' + ', '.join(failed) + ')' if failed else 'PASS'}")
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--skip", nargs="*", choices=CHECKS, default=[], help="checks to leave out")
    parser.add_argument("--zap", action="store_true", help="also run the OWASP ZAP scan (about 10 minutes)")
    args = parser.parse_args(argv)
    steps = {"bandit": bandit, "packages": packages, "containers": containers, "hardening": hardening,
             "gitleaks": gitleaks}
    results = []
    for name in CHECKS:
        if name not in args.skip:
            print(f"... {STARTING[name]}", flush=True)       # long steps must not look stuck
            results.append(steps[name]())
    if args.zap:
        print(f"... OWASP ZAP against the read endpoints (about {ZAP_MINUTES} minutes)", flush=True)
        results.append(zap())
    print()
    return report(results)


if __name__ == "__main__":
    sys.exit(main())
