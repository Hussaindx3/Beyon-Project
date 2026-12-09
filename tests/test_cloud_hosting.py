"""Cloud server scripts (DEPLOYMENT.md, infra/cloud/): set-up, automatic deployment and backups.

The first tests read the scripts. The deployment tests run deploy.sh for real against a local Git
repository, with stand-ins for docker, curl and sleep; they need bash, git and flock, so they run on Linux
(the server, or a container) and are skipped on Windows.
"""
import configparser
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CLOUD = ROOT / "infra" / "cloud"
DEPLOY = CLOUD / "deploy.sh"
BACKUP = CLOUD / "backup.sh"
SETUP = CLOUD / "setup_server.sh"
WATCHDOG = CLOUD / "watchdog.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def commands(path: Path) -> str:
    """The script without its comment lines."""
    return "\n".join(line for line in text(path).splitlines() if not line.lstrip().startswith("#"))


def test_files_use_unix_line_endings():
    for path in CLOUD.iterdir():
        assert b"\r\n" not in path.read_bytes(), f"{path.name} has Windows line endings: bash and systemd refuse them"


@pytest.mark.parametrize("script", [DEPLOY, BACKUP, SETUP, WATCHDOG])
def test_scripts_stop_on_errors_and_are_read_whole(script):
    body = text(script)
    assert "set -euo pipefail" in body
    # deploy.sh replaces itself with "git checkout": bash must have read the whole file first
    assert body.rstrip().endswith('main "$@"\nexit $?')


def test_deploy_builds_before_it_replaces_containers_and_never_deletes_volumes():
    body = commands(DEPLOY)
    assert body.index("docker compose build") < body.index("docker compose up -d")
    assert body.index("backup.sh") < body.index("docker compose up -d")
    assert "down" not in body


def image_steps(dockerfile: Path) -> list:
    """The Dockerfile's instructions, one a line: comments left out, continuation lines joined."""
    return [step for step in re.sub(r"\\\n\s*", " ", commands(dockerfile)).splitlines() if step.strip()]


@pytest.mark.parametrize("dockerfile", [ROOT / "backend" / "Dockerfile", ROOT / "frontend" / "dashboard" / "Dockerfile"],
                         ids=["api", "dashboard"])
def test_pip_downloads_with_the_classic_key_exchanges_only_while_building(dockerfile):
    # DC-69: from the Azure server, OpenSSL 3.5's larger post-quantum first message did not reach PyPI
    steps = image_steps(dockerfile)
    [step] = [step for step in steps if step.startswith("RUN ") and "pip install" in step]
    written = re.search(r"printf '([^']*)' > /tmp/pip-tls\.cnf", step)
    assert written, "the OpenSSL setting for pip is written in the same step"
    settings = configparser.ConfigParser(delimiters=("=",))                       # OpenSSL's own file format
    settings.read_string("[top]\n" + written.group(1).replace("\\n", "\n"))
    tls = settings[settings[settings[settings["top"]["openssl_conf"]]["ssl_conf"]]["system_default"]]
    assert tls["Groups"] == "X25519:P-256"
    assert "&& OPENSSL_CONF=/tmp/pip-tls.cnf pip install --no-cache-dir -r " in step   # for pip only
    assert step.rstrip().endswith("&& rm /tmp/pip-tls.cnf")                       # gone before the image is saved
    assert not [other for other in steps if "OPENSSL_CONF" in other and other != step]   # the running image keeps the defaults


def test_backup_copies_anchors_before_the_database_and_keeps_files_private():
    body = commands(BACKUP)
    assert body.index("chain_anchors.jsonl") < body.index("pg_dump")
    assert "umask 077" in body


def test_server_opens_ssh_only_and_refuses_passwords():
    body = commands(SETUP)
    assert re.findall(r"ufw (?:allow|limit) \S+", body) == ["ufw limit OpenSSH"]
    assert "ufw default deny incoming" in body
    assert "PasswordAuthentication no" in body
    assert "0.0.0.0" not in body
    assert "iptables" not in body                                       # the firewall is UFW's alone
    # automatic deployment starts only after the data was moved and checked (DEPLOYMENT.md section 6)
    assert not re.search(r"^\s*systemctl enable --now ran-", body, re.MULTILINE)


def function(body: str, name: str) -> str:
    """The body of one shell function of the script."""
    return re.search(rf"^{name}\(\) \{{\n(.*?)^\}}", body, re.MULTILINE | re.DOTALL).group(1)


def test_server_may_be_x86_or_arm_and_docker_matches_it():
    body = commands(SETUP)
    assert "amd64|arm64)" in body
    assert "deb [arch=$arch " in body and "arch=amd64" not in body


LOGIN_AS_UBUNTU_ROOT_KEY = ('no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo \'Please login as the '
                   'user \\"ubuntu\\" rather than the user \\"root\\".\';echo;sleep 10;exit 142" ssh-rsa AAAAB3Nza root')


def test_only_plain_admin_keys_are_given_to_the_lab_account():
    keys = re.search(r"grep -E '([^']+)'", function(commands(SETUP), "admin_keys")).group(1)
    kept = [line for line in (LOGIN_AS_UBUNTU_ROOT_KEY, "ssh-ed25519 AAAAC3NzaC1 student@laptop",
                              "ecdsa-sha2-nistp256 AAAAE2Vj student", "# a comment", "")
            if re.search(keys, line)]
    assert kept == ["ssh-ed25519 AAAAC3NzaC1 student@laptop", "ecdsa-sha2-nistp256 AAAAE2Vj student"]
    assert "/root/.ssh/authorized_keys \"/home" not in commands(SETUP)  # no longer copied as it is


def test_github_host_key_is_checked_not_trusted_blindly():
    body = commands(SETUP)
    assert "GITHUB_ED25519_FINGERPRINT" in body and "ssh-keygen -lf" in body


def test_lab_services_run_as_the_lab_account_not_root():
    for name in ("ran-deploy.service", "ran-backup.service", "ran-watchdog.service"):
        units = text(CLOUD / name)
        assert "User=ranlab" in units and "User=root" not in units


# --- deploy.sh, run for real -------------------------------------------------------------------------

needs_linux = pytest.mark.skipif(not all(shutil.which(tool) for tool in ("bash", "git", "flock")) or os.name == "nt",
                                 reason="needs bash, git and flock (Linux)")

FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *"compose build"*) [ -z "$FAKE_BUILD_FAILS" ] ;;
  *"compose ps"*) exit 0 ;;
  *) exit 0 ;;
esac
"""


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def server(tmp_path):
    """A GitHub stand-in (bare repository), the server's checkout, and fake docker, curl and sleep."""
    origin, work, lab, bin_dir, state = (tmp_path / n for n in ("origin.git", "work", "lab", "bin", "state"))
    git(tmp_path, "init", "--quiet", "--bare", "--initial-branch=main", str(origin))
    work.mkdir()
    git(work, "init", "--quiet", "--initial-branch=main")
    git(work, "config", "user.email", "test@example.invalid")
    git(work, "config", "user.name", "test")
    (work / "app.txt").write_text("v1\n")
    git(work, "add", ".")
    git(work, "commit", "--quiet", "-m", "v1")
    git(work, "remote", "add", "origin", str(origin))
    git(work, "push", "--quiet", "origin", "main")
    git(tmp_path, "clone", "--quiet", str(origin), str(lab))
    (lab / ".env").write_text("POSTGRES_DB=test\n")
    (lab / "secrets").mkdir()
    (lab / "secrets" / "jwt_secret").write_text("x" * 48)
    (lab / ".git" / "info" / "exclude").write_text(".env\nsecrets/\n")

    bin_dir.mkdir()
    for name, body in {"docker": FAKE_DOCKER, "curl": '#!/bin/sh\n[ -z "$FAKE_UNHEALTHY" ]\n',
                       "sleep": "#!/bin/sh\nexit 0\n"}.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    log = tmp_path / "docker.log"

    def run(**extra):
        log.write_text("")
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "LAB_DIR": str(lab),
               "DEPLOY_STATE_DIR": str(state), "FAKE_LOG": str(log), **extra}
        result = subprocess.run(["bash", str(DEPLOY)], env=env, capture_output=True, text=True)
        return result, log.read_text()

    def push(content: str) -> str:
        (work / "app.txt").write_text(content)
        git(work, "commit", "--quiet", "-am", content)
        git(work, "push", "--quiet", "origin", "main")
        return git(work, "rev-parse", "HEAD")

    return {"run": run, "push": push, "lab": lab, "state": state, "work": work}


@needs_linux
def test_a_new_commit_is_built_then_started(server):
    result, calls = server["run"]()
    assert result.returncode == 0, result.stdout + result.stderr
    assert calls.index("compose build") < calls.index("compose up -d")
    head = git(server["work"], "rev-parse", "HEAD")
    assert (server["state"] / "deployed").read_text().strip() == head
    assert "healthy" in result.stdout


@needs_linux
def test_the_proxy_is_recreated_when_and_only_when_its_settings_changed(server):
    """F-41 (8 Dec): DC-71 changed only infra/nginx; the server said "deployed cfcad03: healthy" while Nginx still ran
    the old settings, since "up -d" restarts it only with a new API or dashboard. Now deploy.sh recreates it."""
    recreate = "compose up -d --force-recreate --no-deps proxy"
    result, calls = server["run"]()                                     # the first deployment: nothing ran before
    assert result.returncode == 0 and recreate in calls
    server["push"]("v2, code only")
    result, calls = server["run"]()
    assert result.returncode == 0 and "compose up -d --remove-orphans" in calls and recreate not in calls
    work = server["work"]
    (work / "infra" / "nginx").mkdir(parents=True)
    (work / "infra" / "nginx" / "default.conf").write_text("# new settings\n")
    git(work, "add", ".")
    git(work, "commit", "--quiet", "-m", "nginx only")
    git(work, "push", "--quiet", "origin", "main")
    result, calls = server["run"]()
    assert result.returncode == 0 and "Nginx settings changed" in result.stdout
    lines = calls.splitlines()
    assert lines.index(recreate) > lines.index("compose up -d --remove-orphans")       # after the others
    assert "healthy" in result.stdout                                   # and the lab is checked after it


@needs_linux
def test_nothing_happens_when_main_has_not_changed(server):
    server["run"]()
    result, calls = server["run"]()
    assert result.returncode == 0 and calls == ""


@needs_linux
def test_a_failed_build_leaves_the_running_lab_alone(server):
    server["run"]()
    first = (server["state"] / "deployed").read_text().strip()
    broken = server["push"]("v2 broken")
    result, calls = server["run"](FAKE_BUILD_FAILS="1")
    assert result.returncode == 1 and "BUILD FAILED" in result.stdout
    assert "compose up" not in calls                                    # running containers untouched
    assert git(server["lab"], "rev-parse", "HEAD") == first             # code back to the running commit
    assert (server["state"] / "failed").read_text().strip() == broken
    # the broken commit is not built again every 5 minutes...
    _, calls = server["run"]()
    assert calls == ""
    # ...but a fix is
    fixed = server["push"]("v3 fixed")
    result, calls = server["run"]()
    assert result.returncode == 0 and "compose up -d" in calls
    assert (server["state"] / "deployed").read_text().strip() == fixed


@needs_linux
def test_an_unhealthy_lab_is_reported(server):
    result, _ = server["run"](FAKE_UNHEALTHY="1")
    assert result.returncode == 1 and "NOT HEALTHY" in result.stdout
    assert not (server["state"] / "deployed").exists()


@needs_linux
def test_code_changed_by_hand_on_the_server_stops_the_deployment(server):
    server["run"]()
    server["push"]("v2")
    (server["lab"] / "app.txt").write_text("edited on the server\n")
    result, calls = server["run"]()
    assert result.returncode == 1 and "changed by hand" in result.stdout
    assert calls == ""


@needs_linux
def test_the_lab_is_not_started_before_its_secrets_are_there(server):
    (server["lab"] / "secrets" / "jwt_secret").unlink()
    result, calls = server["run"]()
    assert result.returncode == 1 and "no secrets yet" in result.stdout
    assert calls == ""


# --- setup_server.sh's firewall step, run for real with stand-in commands ---------------------------------------

def run_firewall(tmp_path: Path) -> tuple[subprocess.CompletedProcess, str]:
    """setup_server.sh's functions loaded without running main(), then firewall() with fake commands."""
    bin_dir, log = tmp_path / "bin", tmp_path / "calls.log"
    bin_dir.mkdir()
    stubs = {"ufw": f'echo "ufw $*" >> {log}; [ "$1" = status ] && echo "Status: inactive"; true',
             "apt-get": f'echo "apt-get $*" >> {log}'}
    for name, body in stubs.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    functions = SETUP.read_text(encoding="utf-8").replace('main "$@"\nexit $?', "")
    script = functions + "\nfirewall\n"
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                            env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"})
    return result, log.read_text() if log.exists() else ""


@needs_linux
def test_ufw_allows_ssh_only(tmp_path):
    result, calls = run_firewall(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ufw limit OpenSSH" in calls and "ufw --force enable" in calls and "ufw default deny incoming" in calls


# --- CI and the production branch ------------------------------------------------------------------------------

def test_the_server_deploys_only_what_ci_promoted():
    unit = text(CLOUD / "ran-deploy.service")
    assert "Environment=DEPLOY_BRANCH=production" in unit
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    promote = workflow["jobs"]["promote"]
    assert set(promote["needs"]) == {"test", "images"}                      # only after every check passed
    assert "refs/heads/main" in promote["if"] and "push" in promote["if"]   # never from a pull request
    push = " ".join(step.get("run", "") for step in promote["steps"])
    assert "refs/heads/production" in push and "--force" not in push and " -f " not in push


def test_ci_runs_the_tests_and_the_security_scan_with_least_privilege():
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert workflow["permissions"] == {"contents": "read"}
    runs = " ".join(step.get("run", "") for step in workflow["jobs"]["test"]["steps"])
    assert "pytest" in runs and "tools.security_scan" in runs
    writers = [name for name, job in workflow["jobs"].items() if job.get("permissions", {}).get("contents") == "write"]
    assert writers == ["promote"]
    assert "secrets." not in WORKFLOW.read_text(encoding="utf-8")         # no repository secret is used


def test_every_unit_is_installed_by_the_setup():
    body = commands(SETUP)
    for unit in sorted(p.name for p in CLOUD.glob("ran-*.*")):
        assert unit in body, f"{unit} is not installed by setup_server.sh"


# --- watchdog.sh, run for real with stand-ins for docker and curl ----------------------------------------------

WATCHDOG_DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *"compose ps"*) printf '%s\n' "$FAKE_PS" ;;
esac
exit 0
"""


@pytest.fixture
def watchdog(tmp_path):
    lab, bin_dir, state = tmp_path / "lab", tmp_path / "bin", tmp_path / "state"
    lab.mkdir()
    (lab / ".env").write_text("POSTGRES_DB=test\n")
    bin_dir.mkdir()
    for name, body in {"docker": WATCHDOG_DOCKER, "curl": '#!/bin/sh\n[ -z "$FAKE_DOWN" ]\n'}.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    log = tmp_path / "docker.log"

    def run(ps="db healthy\napi \nproxy ", down=False):
        log.write_text("")
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "LAB_DIR": str(lab),
               "WATCHDOG_STATE_DIR": str(state), "DEPLOY_STATE_DIR": str(tmp_path / "deploy"),
               "FAKE_LOG": str(log), "FAKE_PS": ps, "FAKE_DOWN": "1" if down else ""}
        result = subprocess.run(["bash", str(WATCHDOG)], env=env, capture_output=True, text=True)
        restarts = [line for line in log.read_text().splitlines() if "restart" in line]
        return result, restarts

    return {"run": run, "lab": lab, "tmp": tmp_path}


@needs_linux
def test_a_healthy_lab_is_left_alone(watchdog):
    result, restarts = watchdog["run"]()
    assert result.returncode == 0, result.stderr
    assert restarts == []


@needs_linux
def test_an_unhealthy_service_is_restarted(watchdog):
    result, restarts = watchdog["run"](ps="db healthy\nantivirus unhealthy\napi ")
    assert result.returncode == 0, result.stderr
    assert restarts == ["compose restart antivirus"]
    assert "restarting antivirus (Docker health check: unhealthy)" in result.stdout


@needs_linux
def test_the_api_is_restarted_after_three_failed_health_checks_in_a_row(watchdog):
    for _ in range(2):
        _, restarts = watchdog["run"](down=True)
        assert restarts == []
    result, restarts = watchdog["run"](down=True)
    assert restarts == ["compose restart api", "compose restart proxy"]
    _, restarts = watchdog["run"]()                                        # healthy again: the count starts over
    assert restarts == []


@needs_linux
def test_a_service_that_keeps_failing_is_not_restarted_forever(watchdog):
    for _ in range(3):
        _, restarts = watchdog["run"](ps="dashboard unhealthy")
        assert restarts == ["compose restart dashboard"]
    result, restarts = watchdog["run"](ps="dashboard unhealthy")
    assert restarts == [] and "WATCHDOG GIVES UP on dashboard" in result.stdout


@needs_linux
def test_nothing_is_restarted_while_a_deployment_runs(watchdog):
    lock = watchdog["tmp"] / "deploy" / "lock"
    lock.parent.mkdir()
    lock.write_text("")
    holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
    try:
        time.sleep(0.5)
        result, restarts = watchdog["run"](ps="api unhealthy", down=True)
    finally:
        holder.kill()
    assert restarts == [] and "a deployment is running" in result.stdout


@needs_linux
def test_before_the_lab_is_set_up_the_watchdog_does_nothing(watchdog):
    (watchdog["lab"] / ".env").unlink()
    result, restarts = watchdog["run"](ps="api unhealthy", down=True)
    assert result.returncode == 0 and restarts == []


# --- verify_live.sh, run for real with stand-ins for the server's commands --------------------------------------

LIVE = CLOUD / "verify_live.sh"
GOOD_PS = "db running healthy 0\napi running  0\njobs running healthy 0\ndashboard running healthy 0\n" \
          "proxy running  0\nantivirus running healthy 0\nmigrate exited  0"
GOOD_SS = "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 4096 [::]:22 [::]:*\n" \
          "LISTEN 0 4096 127.0.0.1:8443 0.0.0.0:*\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n" \
          "LISTEN 0 4096 127.0.0.1:20241 0.0.0.0:*"


@pytest.fixture
def live(tmp_path):
    lab, bin_dir, backups, state = (tmp_path / n for n in ("lab", "bin", "backups", "state"))
    for folder in (lab, bin_dir, backups, state):
        folder.mkdir()
    (state / "deployed").write_text("e95ce25aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")
    (backups / "randb_2026-11-08_230000_daily.dump").write_text("x")
    stubs = {
        "docker": '''case "$*" in
  *"compose ps"*) printf '%s\n' "$FAKE_PS" ;;
  *app.antivirus*) echo "EICAR test file: threat (Known malware: Eicar-Test-Signature (ClamAV))" ;;
  *app.db_checks*) echo "47/47 checks passed" ;;
esac''',
        "curl": 'case "$*" in *health/db*) echo \'{"database":"ok"}\' ;; *) echo \'{"status":"ok"}\' ;; esac',
        "ss": 'printf "%b\n" "$FAKE_SS"',
        "systemctl": "exit 0",
        "git": 'case "$*" in *rev-parse*) echo e95ce25 ;; esac',
    }
    for name, body in stubs.items():
        (bin_dir / name).write_text(f"#!/bin/bash\n{body}\n")
        (bin_dir / name).chmod(0o755)

    def run(ps=GOOD_PS, ss=GOOD_SS):
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "LAB_DIR": str(lab),
               "BACKUP_DIR": str(backups), "DEPLOY_STATE_DIR": str(state), "FAKE_PS": ps, "FAKE_SS": ss}
        return subprocess.run(["bash", str(LIVE)], env=env, capture_output=True, text=True)

    return run


@needs_linux
def test_a_healthy_server_passes_every_live_check(live):
    result = live()
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.count("[PASS]") == 8 and "Live check: PASS" in result.stdout


@needs_linux
def test_a_public_port_other_than_ssh_fails_the_live_check(live):
    result = live(ss=GOOD_SS + "\nLISTEN 0 4096 0.0.0.0:5432 0.0.0.0:*")
    assert result.returncode == 1 and "[FAIL] ports" in result.stdout and "0.0.0.0:5432" in result.stdout


@needs_linux
def test_an_unhealthy_service_fails_the_live_check(live):
    result = live(ps=GOOD_PS.replace("antivirus running healthy", "antivirus running unhealthy"))
    assert result.returncode == 1 and "[FAIL] services" in result.stdout and "antivirus" in result.stdout


def test_the_server_settings_template_holds_no_secret_and_every_setting_compose_needs():
    template = text(CLOUD / "server.env.example")
    names = {line.split("=", 1)[0] for line in template.splitlines() if re.match(r"^[A-Z_]+=", line)}
    assert not {n for n in names if re.search(r"PASSWORD|SECRET|_KEY$", n)}       # secrets are files, never here
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    needed = set(re.findall(r"\$\{([A-Z_]+)(?::-[^}]*)?\}", compose))
    assert needed <= names, f"missing from server.env.example: {sorted(needed - names)}"
    assert "ENABLE_DOCS=false" in template
