"""The automated security checks (W7, SR-11, SR-14, SR-15, TC-27): python -m tools.security_scan."""
import re
import tomllib
from pathlib import Path

import pytest

from tools import security_scan as scan

ROOT = Path(__file__).resolve().parent.parent


def test_our_code_has_no_unreviewed_bandit_finding():
    pytest.importorskip("bandit")
    result = scan.bandit()
    assert result.passed, "\n".join(result.details)              # fix it, or review it (see bandit.yaml)
    assert " 0 medium/high, 0 low" in result.summary


def test_every_reviewed_finding_names_its_test_and_gives_a_reason():
    marked = []
    for folder in scan.BANDIT_TARGETS:
        for path in (ROOT / folder).rglob("*.py"):
            lines = path.read_text(encoding="utf-8").splitlines()
            for number, line in enumerate(lines):
                if re.search(r"#\s*nosec", line):
                    marked.append(f"{path.name}:{number + 1}")
                    test = re.search(r"#\s*nosec (B\d{3})\s*$", line)
                    assert test, f"{path}:{number + 1}: name the Bandit test, and nothing else, after nosec"
                    above = " ".join(lines[max(0, number - 4):number])
                    assert re.search(rf"\(Bandit [B0-9 and]*{test.group(1)}[B0-9 and]* reviewed \d+ \w+\)", above), \
                        f"{path}:{number + 1}: say why just above, ending with (Bandit {test.group(1)} reviewed <date>)"
    assert len(marked) >= 8                                       # the reviews of 5 Oct are still there


def test_every_requirement_is_pinned_to_one_version():
    for name in scan.REQUIREMENT_FILES:
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line and not line.startswith("-r "):
                assert re.fullmatch(r"[A-Za-z0-9_.\-\[\]]+==[0-9][A-Za-z0-9.]*", line), f"{name}: {line} is not pinned"


def test_known_vulnerabilities_are_listed_once_with_the_fix():
    data = {"dependencies": [
        {"name": "cryptography", "version": "46.0.7", "vulns": [
            {"id": "PYSEC-2026-3552", "aliases": ["CVE-2026-69247", "GHSA-g6cj-pr64-35w5"], "fix_versions": ["50.0.0"]},
            {"id": "PYSEC-2026-3552", "aliases": ["CVE-2026-69247"], "fix_versions": ["50.0.0"]}]},
        {"name": "fastapi", "version": "0.141.1", "vulns": []}]}
    assert scan.vulnerabilities(data, "requirements.txt") == [
        "cryptography 46.0.7: PYSEC-2026-3552 (CVE-2026-69247), fixed in 50.0.0 [requirements.txt]"]
    assert scan.frozen("fastapi==0.141.1\npsycopg-binary==3.3.6\nlocal @ file:///x\n-e .\n") == \
        ["fastapi==0.141.1", "psycopg-binary==3.3.6"]


def test_gitleaks_runs_offline_on_a_read_only_copy_of_a_pinned_image():
    root = Path("C:/Projects/Beyon-Project-")                      # printed with backslashes on Windows
    command = scan.gitleaks_command(root)
    assert command[:5] == ["docker", "run", "--rm", "--network", "none"]
    assert f"type=bind,source={root},target=/repo,readonly" in command
    assert "--redact" in command and "--config" in command
    assert re.fullmatch(r"zricethezav/gitleaks:v\d+\.\d+\.\d+", scan.GITLEAKS_IMAGE)      # never :latest


@pytest.mark.parametrize("code, output, passed, summary", [
    (0, "INF 85 commits scanned.\nINF no leaks found", True, "85 commits scanned, no secrets found"),
    (1, "Finding: KEY=REDACTED\nSecret: REDACTED\nRuleID: generic-api-key\nFile: app/x.py\nLine: 3\n"
        "INF 85 commits scanned.\nWRN leaks found: 1", False, "85 commits scanned, 1 possible secret(s), shown redacted"),
    (125, "Unable to find image 'zricethezav/gitleaks:v8.18.4' locally\nmanifest unknown", False, "did not run"),
])
def test_gitleaks_output_is_read_correctly(code, output, passed, summary):
    result = scan.summarise_gitleaks(code, output)
    assert (result.passed, result.summary) == (passed, summary)
    if code == 1:
        assert "RuleID: generic-api-key" in result.details and all("REDACTED" in d for d in result.details[:2])


def test_the_secret_allowlist_names_only_invented_values_that_exist():
    config = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    assert config["extend"]["useDefault"] is True
    allow = config["allowlist"]
    assert "paths" not in allow and "commits" not in allow          # no folder or commit is skipped whole
    known = "\n".join(p.read_text(encoding="utf-8") for p in [*(ROOT / "tests").glob("*.py"), ROOT / ".env.example"])
    for pattern in allow["regexes"]:
        assert re.search(pattern, known), f"stale allowlist entry: {pattern}"
    conftest = (ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
    for value in re.findall(r'"(test-only-[^"]+)"', conftest):
        assert any(re.fullmatch(p, value) for p in allow["regexes"])


def test_bandit_results_are_summarised():
    data = {"results": [{"issue_severity": "MEDIUM", "test_id": "B108", "filename": "app/config.py", "line_number": 77,
                         "issue_text": "Probable insecure usage of temp file/directory."}],
            "metrics": {"_totals": {"loc": 7000, "skipped_tests": 8}}, "errors": []}
    result = scan.summarise_bandit(data)
    assert not result.passed and result.summary == "7,000 lines of code: 1 medium/high, 0 low (8 reviewed findings)"
    assert result.details == ["medium B108 app/config.py:77 Probable insecure usage of temp file/directory."]


def test_the_command_says_what_it_is_doing_and_passes_when_nothing_fails(capsys):
    assert scan.main(["--skip", *scan.CHECKS]) == 0
    assert capsys.readouterr().out.strip().endswith("Overall: PASS")
    assert set(scan.STARTING) == set(scan.CHECKS)


def container(service, **host):
    hardened = {"ReadonlyRootfs": True, "CapDrop": ["ALL"], "CapAdd": None, "SecurityOpt": ["no-new-privileges:true"],
                "Memory": 536870912, "PidsLimit": 200, "PortBindings": {}}
    return {"Name": f"/lab-{service}-1", "Config": {"User": "" if service in ("db", "proxy") else "appuser",
                                                    "Labels": {"com.docker.compose.service": service}},
            "HostConfig": {**hardened, **host}}


def test_the_hardening_check_reads_docker_inspect():
    good = [container("api"), container("db", CapAdd=["CAP_CHOWN", "CAP_SETUID"]),
            container("proxy", CapAdd=["NET_BIND_SERVICE"], PortBindings={"443/tcp": [{"HostIp": "127.0.0.1"}]})]
    result = scan.summarise_hardening(good)
    assert result.passed and result.summary.startswith("3 containers (api, db, proxy): read-only")

    bad = [container("api", ReadonlyRootfs=False, CapAdd=["NET_RAW"], Memory=0),
           container("dashboard", PortBindings={"8501/tcp": [{"HostIp": "0.0.0.0"}]}, SecurityOpt=[]),
           {**container("jobs"), "Config": {"User": "root", "Labels": {"com.docker.compose.service": "jobs"}}}]
    result = scan.summarise_hardening(bad)
    assert not result.passed and result.summary == "3 of 3 containers need attention"
    assert result.details == [
        "api: its files are writable, unexpected capabilities ['NET_RAW'], no memory limit",
        "dashboard: no-new-privileges missing, port published on 0.0.0.0",
        "jobs: runs as root"]


def test_the_zap_scan_only_attacks_read_endpoints_the_account_may_call():
    auditor, intern = scan.restricted_spec("Auditor"), scan.restricted_spec("Intern")
    assert auditor["servers"] == [{"url": "https://proxy"}]                      # through Nginx, inside Docker
    assert all(list(operations) == ["get"] for operations in auditor["paths"].values())   # never changes data
    assert "/audit/events" in auditor["paths"] and "/admin/users" not in auditor["paths"]
    assert set(intern["paths"]) == {"/sites", "/sites/{site_id}", "/sites/{site_id}/equipment",
                                    "/sites/{site_id}/network", "/sites/{site_id}/history"}   # DC-38 included
    code = f"{scan.inspect.getsource(scan.restricted_spec)}"
    assert code.startswith("def restricted_spec(role: str) -> dict:")             # sent whole to the container


def test_zap_alerts_are_summarised_by_risk():
    report = {"site": [{"@name": "https://proxy", "alerts": [
        {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3", "count": "2"},
        {"pluginid": "10049", "alert": "Storable and Cacheable Content", "riskcode": "0", "count": "5"},
        {"pluginid": "90004", "alert": "Insufficient Site Isolation Against Spectre Vulnerability", "riskcode": "1",
         "instances": [{"uri": "https://proxy/sites"}]}]}]}
    result = scan.summarise_zap(report, endpoints=27)
    assert not result.passed and result.summary == "27 read endpoints attacked: 1 medium/high, 2 low/info, 0 reviewed"
    assert result.details[0] == "high 40018 SQL Injection (2 URLs)"
    assert scan.summarise_zap({"site": [{"alerts": report["site"][0]["alerts"][1:]}]}, endpoints=27).passed


def test_a_package_audit_that_could_not_run_is_not_counted_as_a_vulnerability(monkeypatch):
    """3 Nov: with no internet for PyPI, the scan said '2 known vulnerabilities' when there were none: it had
    counted the two audits that did not run. They are listed as not checked, and the check still fails."""
    from types import SimpleNamespace
    monkeypatch.setattr(scan.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(scan, "run", lambda command: SimpleNamespace(returncode=0, stdout="fastapi==0.141.1\n",
                                                                     stderr=""))
    offline = "pip-audit did not run (internet needed for PyPI): Failed to resolve 'pypi.org'"
    monkeypatch.setattr(scan, "audit", lambda path, source, pinned_only=False: (None, [f"{source}: {offline}"]))
    result = scan.containers()
    assert result.passed is False
    assert result.summary == "no installed package checked: 0 known vulnerabilities (2 not checked: see below)"
    assert result.details == [f"api container: {offline}", f"dashboard container: {offline}"]
    files = scan.packages()
    assert files.passed is False
    assert files.summary == "no requirement file checked: 0 known vulnerabilities (3 not checked: see below)"
