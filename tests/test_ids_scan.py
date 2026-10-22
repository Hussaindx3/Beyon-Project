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
