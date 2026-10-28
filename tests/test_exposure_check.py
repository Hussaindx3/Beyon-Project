"""The network exposure check (tools/exposure_check.py): which open ports pass and which fail."""
import subprocess

from tools import exposure_check as check
from tools.exposure_check import Port, classify, open_ports

XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
  <port protocol="tcp" portid="135"><state state="open"/><service name="msrpc"/></port>
  <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
  <port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port>
  <port protocol="tcp" portid="8444"><state state="open"/><service name="pcsync-https"/></port>
  <port protocol="tcp" portid="49668"><state state="open"/><service name="unknown"/></port>
  <port protocol="tcp" portid="5432"><state state="closed"/><service name="postgresql"/></port>
  <port protocol="udp" portid="53"><state state="open"/></port>
</ports></host></nmaprun>"""


def ports(*numbers):
    return [Port(n, "") for n in numbers]


def test_only_open_tcp_ports_are_read():
    assert [p.number for p in open_ports(XML)] == [135, 8080, 8443, 8444, 49668]
    assert open_ports(XML)[0].service == "msrpc"


def test_the_designed_exposure_passes():
    result = classify(ports(135, 8080, 8443, 8444, 49668), baseline={135})
    assert result.passed and [p.number for p in result.known] == [135]
    assert [p.number for p in result.dynamic] == [49668]                 # listed, not failed


def test_a_closed_project_port_fails():
    result = classify(ports(8443), baseline=set())
    assert not result.passed and result.project_closed == [8080, 8444]


def test_the_tunnel_door_is_a_project_port_never_a_new_one():
    """DC-42: Docker publishes 8444 on 127.0.0.1 for cloudflared; it is part of the design, explained once here."""
    assert "Cloudflare" in check.PROJECT[8444]
    result = classify(ports(8080, 8443, 8444), baseline=set())
    assert result.passed and result.new == []


def test_a_published_database_fails_even_if_saved_as_known():
    result = classify(ports(5432, 8080, 8443, 8444), baseline={5432})
    assert not result.passed and [p.number for p in result.forbidden_open] == [5432]


def test_an_unexplained_port_fails():
    result = classify(ports(3389, 8080, 8443, 8444), baseline={135})
    assert not result.passed and [p.number for p in result.new] == [3389]


def test_strict_mode_fails_on_short_lived_ports_too():
    assert not classify(ports(8080, 8443, 8444, 49668), baseline=set(), strict=True).passed


def test_the_baseline_never_holds_project_forbidden_or_short_lived_ports(tmp_path, monkeypatch):
    monkeypatch.setattr(check, "BASELINE", tmp_path / "baseline.json")
    assert check.save_baseline(ports(135, 445, 2375, 5432, 8080, 8443, 8444, 49668)) == [135, 445]
    assert check.load_baseline() == {135, 445}


def test_only_this_laptop_is_ever_scanned(monkeypatch):
    seen = []

    def run(command, **kwargs):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=XML, stderr="")
    monkeypatch.setattr(check, "nmap_path", lambda: "nmap")
    monkeypatch.setattr(check.subprocess, "run", run)
    check.scan()
    assert seen[0][-1] == "127.0.0.1" and seen[0].count("127.0.0.1") == 1 and "-sT" in seen[0]
