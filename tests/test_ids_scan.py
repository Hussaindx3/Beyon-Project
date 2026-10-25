"""Suricata on saved captures (tools/ids_scan.py) and the lab's own rules (infra/suricata/ran-lab.rules)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tools import ids_scan

RULES = Path(ids_scan.RULES) / "ran-lab.rules"
EVE = [
    json.dumps({"timestamp": "2026-10-22T09:27:01.5+0300", "event_type": "alert", "src_ip": "127.0.0.1",
                "src_port": 5509, "dest_ip": "127.0.0.1", "dest_port": 8080,
                "alert": {"signature_id": 9100002, "signature": "RAN-LAB cookie sent over plain HTTP"},
                "payload_printable": "GET /dashboard/ HTTP/1.1\r\nCookie: _streamlit_xsrf=SECRET-VALUE"}),
    json.dumps({"timestamp": "2026-10-22T09:27:01.6+0300", "event_type": "http",
                "http": {"url": "/dashboard/", "status": 301}}),
    json.dumps({"timestamp": "2026-10-22T09:03:10.1+0300", "event_type": "tls", "tls": {"version": "TLS 1.3"}}),
    "",
]


def rules():
    return [line for line in RULES.read_text(encoding="utf-8").splitlines() if line.startswith("alert ")]


def test_every_lab_rule_has_its_own_local_sid_a_message_and_a_class():
    sids = [int(re.search(r"\bsid:(\d+);", rule).group(1)) for rule in rules()]
    assert len(sids) == 6 and len(set(sids)) == len(sids)
    assert all(9100000 < sid < 9200000 for sid in sids)               # the range kept for local rules
    for rule in rules():
        assert 'msg:"RAN-LAB ' in rule and "classtype:" in rule and "rev:" in rule


def test_the_summary_counts_alerts_and_never_shows_what_was_captured():
    result = ids_scan.summary(EVE)
    assert [a["sid"] for a in result["alerts"]] == [9100002]
    assert result["kinds"] == {"alert": 1, "http": 1, "tls": 1} and result["tls_versions"] == {"TLS 1.3": 1}
    text = ids_scan.report("redirect_8080_before.pcapng", result)
    assert "9100002" in text and "127.0.0.1:5509 -> 127.0.0.1:8080" in text
    assert "SECRET-VALUE" not in text and "Cookie" not in text and "payload" not in text


def test_the_analysis_has_no_network_and_reads_its_inputs_read_only(tmp_path, monkeypatch):
    monkeypatch.setattr(ids_scan, "docker", lambda: "docker")
    capture = tmp_path / "scan.pcapng"
    command = ids_scan.scan_command(capture, tmp_path / "out")
    assert command[command.index("--network") + 1] == "none"
    assert f"{tmp_path}:/pcaps:ro" in command and any(v.endswith(":/rules:ro") for v in command)
    assert ids_scan.IMAGE in command and ids_scan.IMAGE.split(":")[1][0].isdigit()   # a pinned version
    assert command[command.index("-k") + 1] == "none" and "/pcaps/scan.pcapng" in command
    assert command[command.index("-l") + 1] == "/var/log/suricata"    # not the container's current folder
    assert "--network" not in ids_scan.update_command()                 # only the rule download goes online


@pytest.mark.skipif(shutil.which("suricata") is None, reason="Suricata is not installed on this machine")
def test_suricata_accepts_the_lab_rules(tmp_path):
    result = subprocess.run(["suricata", "-T", "-S", str(RULES), "-l", str(tmp_path)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[-500:]


def test_the_live_sensor_sits_in_the_proxys_network_with_only_the_rights_it_needs(tmp_path, monkeypatch):
    monkeypatch.setattr(ids_scan, "docker", lambda: "docker")
    command = ids_scan.live_command("abc123", tmp_path)
    assert command[command.index("--network") + 1] == "container:abc123"     # Nginx's own network
    added = [command[i + 1] for i, part in enumerate(command) if part == "--cap-add"]
    assert sorted(added) == ["NET_ADMIN", "NET_RAW"]                        # to read the interface, nothing else
    assert "no-new-privileges:true" in command and "--memory" in command and "--pids-limit" in command
    assert any(v.endswith(":/rules:ro") for v in command) and "-p" not in command and "--privileged" not in command
    assert command[command.index("-i") + 1] == "eth0" and command[command.index("-l") + 1] == "/var/log/suricata"


def test_lab_scenarios_target_only_this_laptops_lab_and_no_real_account():
    from tools import lab_scenarios as lab
    assert lab.TARGET == "https://127.0.0.1:8443"
    requests = lab.plan()
    logins = [r for r in requests if r[1] == "/auth/login"]
    assert len(logins) == 6 and all(body["username"] == lab.LAB_USER for _, _, body in logins)
    assert {r[1] for r in requests} >= {"/docs", "/openapi.json"}
    assert sum(r[1].startswith("/lab-scenario-probe-") for r in requests) == 25    # rule 9100005 needs 20


class FakeSensor:
    """What subprocess.Popen returns for the sensor: its output lines and its exit code."""
    def __init__(self, lines, code=0):
        self.stdout, self.returncode, self.code = iter(lines), None, code

    def wait(self, timeout=None):
        self.returncode = self.code
        return self.code

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


def test_a_sensor_that_ends_before_its_engine_starts_is_reported(capsys):
    failed = FakeSensor(["docker: Error response from daemon: name ran-ids-live is already in use\n"], code=125)
    assert ids_scan.started(failed) is False
    said = capsys.readouterr().out
    assert "stopped before it started (code 125)" in said and "already in use" in said
    assert ids_scan.started(FakeSensor(["Notice: suricata: This is Suricata version 8.0.7\n",
                                        "Notice: threads: Threads created -> W: 4 FM: 1 FR: 1   Engine started.\n"]))


def test_no_docker_command_takes_the_keyboard_and_ctrl_c_still_gives_the_report(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(ids_scan, "docker", lambda: "docker")
    monkeypatch.setattr(ids_scan, "LOGS", tmp_path)
    monkeypatch.setattr(ids_scan, "LIB", tmp_path / "lib")

    def fake_run(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(command, 0, stdout="proxy123\n", stderr="")

    def fake_popen(command, **options):
        calls.append((command, options))
        (tmp_path / "live" / "eve.json").write_text(EVE[0] + "\n", encoding="utf-8")
        return FakeSensor(["Engine started.\n"])

    def ctrl_c(prompt):
        raise KeyboardInterrupt

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr("builtins.input", ctrl_c)
    assert ids_scan.watch_live() == 0
    assert calls and all(options.get("stdin") is subprocess.DEVNULL for _, options in calls)
    steps = [command[1:3] for command, _ in calls]
    assert ["rm", "--force"] in steps and ["stop", "--time"] in steps      # leftover removed, sensor stopped
    assert steps.index(["rm", "--force"]) < steps.index(["stop", "--time"])
    assert calls[-1][0][-3:] == ["-m", "app.ids_import", "live"]                # then into the dashboard
    said = capsys.readouterr().out
    assert "9100002" in said and "Sending the alerts to the framework" in said


def test_the_alerts_go_to_the_dashboard_through_the_api_container_by_name(monkeypatch):
    monkeypatch.setattr(ids_scan, "docker", lambda: "docker")
    command = ids_scan.import_command("live")
    assert command[:5] == ["docker", "compose", "exec", "-T", "api"]           # inside the lab, no new endpoint
    assert command[-3:] == ["-m", "app.ids_import", "live"]                     # a name, never a path
