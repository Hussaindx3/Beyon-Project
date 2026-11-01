"""RAN Guard on a tester's own computer, reporting through the web address (DC-50, threat model T-58).

The report passes Cloudflare's gate with a service token (CF-Access-Client-Id and -Secret), then the API wants the
computer's own device token; the tunnel's door lets through POST /guard/reports and nothing else of the API
(tests/test_proxy.py). The certificate there is Cloudflare's, from a public authority, so RAN Guard trusts Windows'
own list for it ("system") instead of the lab's own certificate."""
import http.server
import json
import ssl
import threading
from urllib.error import HTTPError

import pytest

from guard import report
from tools import enrol_device

ACCESS_ID = "0123456789abcdef0123456789abcdef.access"
ACCESS_SECRET = "0123456789abcdef" * 3 + "fedcba9876543210"      # not the same read backwards


@pytest.fixture
def home(tmp_path, monkeypatch):
    """RAN Guard's folder in a temporary place, and a reversible stand-in for Windows DPAPI."""
    folder = tmp_path / "RANGuard"
    for name, file in (("HOME", ""), ("SERVER_FILE", "server.json"), ("TOKEN_FILE", "device.token"),
                       ("CERT_FILE", "server.pem"), ("OUTBOX", "outbox.jsonl"), ("ACCESS_FILE", "access.key")):
        monkeypatch.setattr(report, name, folder / file if file else folder)
    monkeypatch.setattr(report, "_dpapi", lambda data, protect: bytes(reversed(data)))
    return tmp_path


def access_file(folder, text=None):
    path = folder / "cloudflare_access.txt"
    path.write_text(text or f"CF-Access-Client-Id: {ACCESS_ID}\nCF-Access-Client-Secret: {ACCESS_SECRET}\n",
                    encoding="utf-8")
    return path


def token_file(folder):
    path = folder / "BTC-PC-01.token"
    path.write_text("eyJdevice.token.value", encoding="ascii")
    return path


# --------------------------------------------------------------------------- the access file

def test_the_service_token_is_read_as_cloudflare_shows_it(tmp_path):
    assert report.read_access(access_file(tmp_path)) == {"id": ACCESS_ID, "secret": ACCESS_SECRET}
    labels = access_file(tmp_path, f"Client ID: {ACCESS_ID}\r\nClient Secret: {ACCESS_SECRET}\r\n")
    assert report.read_access(labels) == {"id": ACCESS_ID, "secret": ACCESS_SECRET}


@pytest.mark.parametrize("text", [
    f"CF-Access-Client-Id: {ACCESS_ID}\n",                                      # no secret
    f"CF-Access-Client-Id: 1234\nCF-Access-Client-Secret: {ACCESS_SECRET}\n",   # not a Client ID
    f"CF-Access-Client-Id: {ACCESS_ID}\nCF-Access-Client-Secret: short-secret\n",
    "eyJdevice.token.value",                                                    # the device token by mistake
])
def test_a_wrong_access_file_is_refused_without_repeating_it(tmp_path, text):
    with pytest.raises(ValueError, match="service token") as refused:
        report.read_access(access_file(tmp_path, text))
    assert "short-secret" not in str(refused.value) and ACCESS_SECRET not in str(refused.value)


# --------------------------------------------------------------------------- connecting

def test_connecting_through_the_web_address_keeps_both_tokens_encrypted(home):
    report.connect("https://lab.ranguard.tech", token_file(home), report.SYSTEM, access_file(home))
    assert json.loads(report.SERVER_FILE.read_text()) == {"server": "https://lab.ranguard.tech", "trust": "system"}
    assert not report.CERT_FILE.exists() and report.configured()
    assert ACCESS_SECRET.encode() not in report.ACCESS_FILE.read_bytes()            # never kept in plain text
    assert b"eyJdevice" not in report.TOKEN_FILE.read_bytes()
    report.connect("https://127.0.0.1:8443", token_file(home), access_file(home, "pinned lab certificate"))
    assert json.loads(report.SERVER_FILE.read_text())["trust"] == "pinned"
    assert report.CERT_FILE.exists() and not report.ACCESS_FILE.exists()            # the old service token is gone


def test_a_computer_connected_before_1_4_0_keeps_its_pinned_certificate(home, monkeypatch):
    report.HOME.mkdir()
    report.SERVER_FILE.write_text(json.dumps({"server": "https://ran-lab.example:8443"}))   # no "trust" yet
    report.TOKEN_FILE.write_bytes(b"x")
    assert not report.configured()
    report.CERT_FILE.write_text("lab certificate")
    assert report.configured()
    sent = []
    monkeypatch.setattr(report, "_context", lambda trust: trust)
    monkeypatch.setattr(report, "_call", lambda url, body, context, token, access: sent.append((context, access))
                        or {"recorded": True})
    report._post({"verdict": "BLOCKED"})
    assert sent == [(report.CERT_FILE, None)]


def test_a_report_through_the_web_address_carries_the_service_token(home, monkeypatch):
    report.connect("https://lab.ranguard.tech", token_file(home), report.SYSTEM, access_file(home))
    sent = []
    monkeypatch.setattr(report, "_context", lambda trust: trust)
    monkeypatch.setattr(report, "_call", lambda url, body, context, token, access: sent.append(
        (url, context, token, access)) or {"recorded": True})
    report._post({"verdict": "BLOCKED"})
    assert sent == [("https://lab.ranguard.tech/guard/reports", report.SYSTEM, "eyJdevice.token.value",
                     {"id": ACCESS_ID, "secret": ACCESS_SECRET})]


def test_windows_own_authorities_are_trusted_only_for_system():
    context = report._context(report.SYSTEM)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_cloudflare_answering_with_its_sign_in_page_keeps_the_report_waiting(home, monkeypatch):
    def post(body):
        raise HTTPError("https://lab.ranguard.tech/guard/reports", 302, "Found", None, None)
    monkeypatch.setattr(report, "_post", post)
    monkeypatch.setattr("guard.app.log", lambda line: None)
    report.HOME.mkdir()
    report._send_all({"n": 1})
    assert report.OUTBOX.read_text().strip() == '{"n": 1}'


# --------------------------------------------------------------------------- on the wire

class Server(http.server.BaseHTTPRequestHandler):
    seen, answer = [], 200

    def do_POST(self):
        Server.seen.append({name: self.headers.get(name) for name in
                            ("CF-Access-Client-Id", "CF-Access-Client-Secret", "Authorization", "User-Agent")})
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = b'{"recorded": true}'
        self.send_response(Server.answer)
        if Server.answer == 302:
            self.send_header("Location", "/cdn-cgi/access/login")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_the_headers_go_out_and_a_redirect_is_never_followed(tmp_path):
    from app.make_cert import main as make_cert
    make_cert(["--folder", str(tmp_path / "tls")])
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "tls" / "tls_cert", tmp_path / "tls" / "tls_key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"https://127.0.0.1:{server.server_address[1]}/guard/reports"
    trusted = report._context(tmp_path / "tls" / "tls_cert")
    try:
        Server.seen, Server.answer = [], 200
        access = {"id": ACCESS_ID, "secret": ACCESS_SECRET}
        assert report._call(url, {"verdict": "BLOCKED"}, trusted, "eyJdevice", access) == {"recorded": True}
        assert Server.seen == [{"CF-Access-Client-Id": ACCESS_ID, "CF-Access-Client-Secret": ACCESS_SECRET,
                                "Authorization": "Bearer eyJdevice", "User-Agent": f"RAN-Guard/{report.VERSION}"}]
        Server.seen, Server.answer = [], 302
        with pytest.raises(HTTPError) as refused:
            report._call(url, {"verdict": "BLOCKED"}, trusted, "eyJdevice", access)
        assert refused.value.code == 302 and len(Server.seen) == 1                    # the sign-in page not fetched
        Server.seen, Server.answer = [], 200
        report._call(url, {}, trusted, "eyJdevice")
        assert Server.seen[0]["CF-Access-Client-Id"] is None                         # the lab's own door: none sent
    finally:
        server.shutdown()


# --------------------------------------------------------------------------- the Admin's steps

def test_the_enrol_tool_prints_the_web_address_command(tmp_path, monkeypatch):
    monkeypatch.setattr(enrol_device, "ACCESS", enrol_device.ROOT / "secrets" / "missing-for-the-test.txt")
    steps = "\n".join(enrol_device.next_steps("BTC-PC-01"))
    assert ('"%LOCALAPPDATA%\\Programs\\RAN Guard\\RAN Guard.exe" --connect https://lab.ranguard.tech '
            "BTC-PC-01.token system cloudflare_access.txt") in steps
    assert "not found" in steps and "Never send them by e-mail or chat" in steps
