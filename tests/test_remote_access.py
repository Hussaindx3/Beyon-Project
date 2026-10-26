"""Access for invited devices through the private tailnet (tools/remote_access_check.py, tools/enrol_device.py,
packaging/letsencrypt_roots.pem; docs/handover/remote_access.md)."""
import base64
import hashlib
import io
import re
import ssl
import urllib.error
from pathlib import Path

import pytest

from tools import enrol_device
from tools import remote_access_check as remote

ROOT = Path(__file__).resolve().parent.parent
NAME = "ran-lab.tail1234.ts.net"
GOOD = {"TCP": {"8443": {"HTTPS": True}},
        "Web": {f"{NAME}:8443": {"Handlers": {"/": {"Proxy": "https+insecure://localhost:8443"}}}}}


# --------------------------------------------------------------------------- RAN Guard's trust file

def test_the_trust_file_holds_exactly_the_two_lets_encrypt_roots_and_reaches_git():
    text = (ROOT / "packaging" / "letsencrypt_roots.pem").read_text(encoding="ascii")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----\n(.*?)\n-----END CERTIFICATE-----", text, re.S)
    fingerprints = sorted(hashlib.sha256(base64.b64decode("".join(b.split()))).hexdigest() for b in blocks)
    assert fingerprints == ["69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470",    # ISRG Root X2
                            "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"]    # ISRG Root X1
    context = ssl.create_default_context(cafile=str(ROOT / "packaging" / "letsencrypt_roots.pem"))
    assert context.check_hostname and len(context.get_ca_certs()) == 2       # the name is still checked
    assert "PRIVATE KEY" not in text
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "*.pem" in lines and "!packaging/letsencrypt_roots.pem" in lines   # every other .pem stays out


# --------------------------------------------------------------------------- the check

def test_the_tailnet_name_comes_from_a_running_tailscale():
    assert remote.tailnet_name({"BackendState": "Running", "Self": {"DNSName": f"{NAME}."}}) == NAME
    with pytest.raises(remote.Failed, match="not connected"):
        remote.tailnet_name({"BackendState": "NeedsLogin"})
    with pytest.raises(remote.Failed, match="MagicDNS"):
        remote.tailnet_name({"BackendState": "Running", "Self": {"DNSName": ""}})


def test_only_8443_to_the_lab_inside_the_tailnet_passes():
    assert remote.serve_problems(GOOD, NAME) == []
    assert remote.serve_problems({**GOOD, "Web": {f"{NAME}:8443": {"Handlers": {"/": {
        "Proxy": "https+insecure://127.0.0.1:8443"}}}}}, NAME) == []
    public = remote.serve_problems({**GOOD, "AllowFunnel": {f"{NAME}:8443": True}}, NAME)
    assert len(public) == 1 and "whole internet" in public[0] and "tailscale funnel reset" in public[0]
    extra = remote.serve_problems({**GOOD, "TCP": {"8443": {"HTTPS": True}, "22": {"TCPForward": "127.0.0.1:22"}}},
                                  NAME)
    assert extra == ["Other ports are served too (22): only 8443 should be. Remove them with: "
                     "tailscale serve --https=<port> off"]
    assert "raw TCP" in remote.serve_problems({"TCP": {"8443": {"TCPForward": "127.0.0.1:8443"}}, "Web": GOOD["Web"]},
                                              NAME)[0]
    elsewhere = remote.serve_problems({**GOOD, "Web": {f"{NAME}:8443": {"Handlers": {"/": {
        "Proxy": "http://127.0.0.1:8501"}}}}}, NAME)
    assert "not to the lab's Nginx" in elsewhere[0]
    assert "not served" in remote.serve_problems({}, NAME)[0]


@pytest.fixture
def lab(monkeypatch):
    answers = {"status": {"BackendState": "Running", "Self": {"DNSName": f"{NAME}."}}, "serve": GOOD,
               "binding": "127.0.0.1:8443", "fetched": []}
    monkeypatch.setattr(remote, "tailscale", lambda: "tailscale")
    monkeypatch.setattr(remote, "read_json", lambda command: answers["status" if command[1] == "status" else "serve"])
    monkeypatch.setattr(remote, "docker_binding", lambda: answers["binding"])

    def fetch(url, context):
        answers["fetched"].append(url)
        headers = {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'none'"}
        return 200, headers, b'{"status":"ok"}' if url.endswith("/health") else b"<html>"
    monkeypatch.setattr(remote, "fetch", fetch)
    return answers


def test_a_lab_reached_only_through_the_tailnet_passes(lab, capsys):
    assert remote.main() == 0
    out = capsys.readouterr().out
    assert "Remote access: PASS" in out and "[FAIL]" not in out
    assert lab["fetched"] == [f"https://{NAME}:8443/health"] * 2 + [f"https://{NAME}:8443/dashboard/"]
    assert f"Test-NetConnection {NAME} -Port 8443" in out and "-Port 445" in out


def test_docker_open_to_the_network_or_funnel_on_fails(lab, capsys):
    lab["binding"] = "0.0.0.0:8443"
    lab["serve"] = {**GOOD, "AllowFunnel": {f"{NAME}:8443": True}}
    assert remote.main() == 1
    out = capsys.readouterr().out
    assert "Funnel is ON" in out and "Docker publishes the proxy on 0.0.0.0:8443" in out and "Remote access: FAIL" in out


def test_an_untrusted_certificate_or_a_missing_tailscale_fails(lab, monkeypatch, capsys):
    def refuse(url, context):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
    monkeypatch.setattr(remote, "fetch", refuse)
    assert remote.main() == 1
    out = capsys.readouterr().out
    assert out.count("[FAIL]") == 4 and "certificate verify failed" in out
    monkeypatch.undo()                                       # the real tailscale() again, on a computer without it
    monkeypatch.setattr(remote.shutil, "which", lambda name: None)
    monkeypatch.setattr(remote, "WINDOWS_CLI", Path("/no/tailscale.exe"))
    assert remote.main() == 1 and "Tailscale is not installed" in capsys.readouterr().out


# --------------------------------------------------------------------------- enrolling an invited computer

class FakeLab:
    def __init__(self, fail_devices: int | None = None):
        self.calls, self.fail_devices = [], fail_devices

    def __call__(self, url, body, context, token=""):
        self.calls.append((url.removeprefix(enrol_device.LAB), token))
        if url.endswith("/auth/login"):
            return {"access_token": "admin-session"}
        if url.endswith("/guard/devices"):
            if self.fail_devices:
                raise urllib.error.HTTPError(url, self.fail_devices, "refused", {}, io.BytesIO())
            return {"device": body["device"], "token": "eyJdevice.token.value", "token_id": "1" * 36,
                    "expires_at": "2027-04-23T10:00:00Z"}
        return {}


def test_a_computer_is_enrolled_its_token_goes_to_a_file_and_the_admin_signs_out(tmp_path, monkeypatch):
    monkeypatch.setattr(enrol_device, "_context", lambda path: None)
    fake = FakeLab()
    done = enrol_device.enrol("BTC-LT-0999", "admin1", "typed-only", call=fake, out=tmp_path)
    assert [c[0] for c in fake.calls] == ["/auth/login", "/guard/devices", "/auth/logout"]
    assert fake.calls[1][1] == fake.calls[2][1] == "admin-session"
    assert (tmp_path / "BTC-LT-0999.token").read_text(encoding="ascii") == "eyJdevice.token.value"
    assert "token" not in done and done["device"] == "BTC-LT-0999"           # the token is never handed back


def test_a_refused_enrolment_still_signs_out_and_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(enrol_device, "_context", lambda path: None)
    fake = FakeLab(fail_devices=403)
    with pytest.raises(ValueError, match="Only an Admin enrols computers"):
        enrol_device.enrol("BTC-LT-0999", "eng1", "typed-only", call=fake, out=tmp_path)
    assert fake.calls[-1][0] == "/auth/logout" and not list(tmp_path.iterdir())
    with pytest.raises(ValueError, match="computer name"):
        enrol_device.enrol("..\\..\\x", "admin1", "typed-only", call=fake, out=tmp_path)


def test_device_tokens_are_kept_out_of_git():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "data/" in lines and enrol_device.OUT == ROOT / "data" / "devices"


def test_a_token_is_revoked_by_its_id_and_the_admin_signs_out(monkeypatch):
    monkeypatch.setattr(enrol_device, "_context", lambda path: None)
    fake = FakeLab()
    enrol_device.revoke("1b4e28ba-2fa1-11d2-883f-0016d3cca427", "admin1", "typed-only", call=fake)
    assert [c[0] for c in fake.calls] == ["/auth/login", "/guard/devices/revoke", "/auth/logout"]
    with pytest.raises(ValueError, match="token ID"):
        enrol_device.revoke("not-an-id", "admin1", "typed-only", call=fake)


def test_the_dashboard_gets_the_host_with_its_port_so_the_tailnet_name_works():
    """Streamlit accepts the WebSocket when its Origin matches the Host; $host would drop the port (403, 25 Oct)."""
    conf = (ROOT / "infra" / "nginx" / "default.conf").read_text(encoding="utf-8")
    dashboard = conf.split("location ^~ /dashboard/ {", 1)[1].split("}", 1)[0]
    assert "proxy_set_header Host $http_host;" in dashboard and "Host $host;" not in dashboard
