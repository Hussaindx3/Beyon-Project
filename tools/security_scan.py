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

The exit code is 0 only when every check that ran passed. Only package names and versions leave
this computer (pip-audit asks PyPI about them); no code, data or secret does.
"""
import argparse
import json
import re
import shutil
# Fixed commands only, never a shell or user text (Bandit B404 and B603 reviewed 5 Oct)
import subprocess  # nosec B404
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BANDIT_TARGETS = ["app", "quality", "data_generator", "dashboard", "migrations", "tools"]
REQUIREMENT_FILES = ["requirements.txt", "dashboard/requirements.txt", "requirements-dev.txt"]
SERVICES = ["api", "dashboard"]                         # jobs and migrate run the api image
GITLEAKS_IMAGE = "zricethezav/gitleaks:v8.18.4"
CHECKS = ["bandit", "packages", "containers", "hardening", "gitleaks"]
# Capabilities a service may keep: the official database and Nginx images start as root, prepare their
# folders and then switch to their own user. Every other service keeps none.
ALLOWED_CAPABILITIES = {"db": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
                        "proxy": {"CHOWN", "SETGID", "SETUID", "NET_BIND_SERVICE"}}
STARTS_AS_ROOT = {"db", "proxy"}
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
    summary = f"{', '.join(counted) or 'nothing'} packages: {len(findings)} known vulnerabilit{'y' if len(findings) == 1 else 'ies'}"
    return Result("pip-audit, files", not findings and not errors, summary, findings + errors)


def frozen(text: str) -> list:
    return [line for line in text.splitlines() if re.fullmatch(r"[A-Za-z0-9_.\-\[\],]+==[A-Za-z0-9_.+!\-]+", line.strip())]


def containers() -> Result:
    if shutil.which("docker") is None:
        return Result("pip-audit, running", None, "skipped: Docker not found")
    counted, findings, missing = [], [], []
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
            if count is None:
                findings += lines
                continue
            counted.append(f"{service} ({count})")
            findings += lines
    if not counted and missing:
        return Result("pip-audit, running", None, "skipped: start the lab first (docker compose up -d)")
    summary = f"{', '.join(counted)} installed packages: {len(findings)} known vulnerabilit{'y' if len(findings) == 1 else 'ies'}"
    if missing:
        summary += f" (not running: {', '.join(missing)})"
    return Result("pip-audit, running", not findings, summary, findings)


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
    args = parser.parse_args(argv)
    steps = {"bandit": bandit, "packages": packages, "containers": containers, "hardening": hardening,
             "gitleaks": gitleaks}
    results = []
    for name in CHECKS:
        if name not in args.skip:
            print(f"... {STARTING[name]}", flush=True)       # long steps must not look stuck
            results.append(steps[name]())
    print()
    return report(results)


if __name__ == "__main__":
    sys.exit(main())
