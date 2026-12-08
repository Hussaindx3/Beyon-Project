"""Nginx in front of the API: HTTPS only, security headers, network split (SR-08, SR-13; T-18, T-21)."""
import http.client
import http.server
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from app.make_cert import build_certificate, main as make_cert

ROOT = Path(__file__).resolve().parent.parent
NGINX = (ROOT / "infra" / "nginx" / "default.conf").read_text(encoding="utf-8")
SNIPPETS = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "infra" / "nginx" / "snippets").glob("*.conf")}


def services() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]


# --------------------------------------------------------------------------- what is reachable

def test_only_the_proxy_is_published_and_only_on_this_laptop():
    published = {name for name, svc in services().items() if svc.get("ports")}
    assert published == {"proxy"}
    assert all(str(port).startswith("127.0.0.1:") for port in services()["proxy"]["ports"])


def test_networks_keep_the_proxy_away_from_the_database():
    nets = {name: set(svc.get("networks", [])) for name, svc in services().items()}
    assert nets == {"db": {"backend"}, "migrate": {"backend"}, "jobs": {"backend"},
                    "api": {"edge", "backend", "scanning"}, "proxy": {"edge"}, "dashboard": {"edge"},
                    "antivirus": {"scanning", "updates"}}                  # ClamAV never reaches the database (DC-53)
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["networks"]["backend"]["internal"] is True          # no internet for the database
    assert compose["networks"]["scanning"]["internal"] is True         # the API and ClamAV only
    assert {name for name, n in nets.items() if "updates" in n} == {"antivirus"}   # the one way out: signatures


def test_tls_key_goes_only_to_the_proxy():
    holders = {name for name, svc in services().items() if "tls_key" in svc.get("secrets", [])}
    assert holders == {"proxy"}


def test_api_trusts_the_client_address_only_as_set_by_the_proxy():
    dockerfile = (ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert '"--proxy-headers"' in dockerfile
    proxy = SNIPPETS["proxy.conf"]
    assert "proxy_set_header X-Forwarded-For $visitor;" in proxy          # overwritten, not appended
    assert "$proxy_add_x_forwarded_for" not in proxy and "$proxy_add_x_forwarded_for" not in NGINX


# --------------------------------------------------------------------------- the Cloudflare tunnel's door (DC-42)

def test_the_tunnel_door_is_published_on_this_laptop_only():
    assert "127.0.0.1:8444:444" in services()["proxy"]["ports"]
    https_server = NGINX.split("listen 443 ssl;", 1)[1]
    assert https_server.lstrip().startswith("listen 444 ssl;")           # the same site, its own port


def test_the_visitor_address_comes_from_cloudflare_on_the_tunnel_door_only():
    """T-54: CF-Connecting-IP is read only on 444 (cloudflared) and only when it looks like an address; on 443
    (this laptop, Tailscale) the address Nginx sees is kept, so nobody can choose their own."""
    visitor_map = NGINX.split('map "$server_port|$http_cf_connecting_ip" $visitor {', 1)[1].split("\n}", 1)[0]
    rules = [line.split() for line in visitor_map.strip().splitlines()]
    assert rules == [['"~^444\\|(?<cloudflare_visitor>[0-9A-Fa-f:.]{2,45})$"', "$cloudflare_visitor;"],
                     ["default", "$remote_addr;"]]
    assert NGINX.count("$http_cf_connecting_ip") == 1                     # read nowhere else
    assert "limit_req_zone $visitor zone=login" in NGINX                  # each visitor has their own login limit
    every_header = NGINX + "".join(SNIPPETS.values())
    assert not re.search(r"proxy_set_header \S+ \$remote_addr", every_header)
    assert "set_real_ip_from" not in every_header and "real_ip_header" not in every_header


def test_the_dashboard_redirect_keeps_the_browser_on_its_own_address():
    """27 Oct: "https://$host:8443/dashboard/" sent a visitor of lab.ranguard.tech to a port that does not exist."""
    block = NGINX.split("location = /dashboard {", 1)[1].split("}", 1)[0]
    assert "absolute_redirect off;" in block and "return 301 /dashboard/;" in block
    rules = [line.split("#", 1)[0] for line in NGINX.split("listen 443 ssl;", 1)[1].splitlines()]
    assert not any(":8443" in rule for rule in rules)                     # only the plain-HTTP redirect names it


# --------------------------------------------------------------------------- TLS and headers

def test_only_tls_1_2_and_1_3_and_http_only_redirects():
    assert re.search(r"ssl_protocols\s+TLSv1\.2 TLSv1\.3;", NGINX)
    assert "TLSv1.1" not in NGINX and "TLSv1 " not in NGINX and "SSLv3" not in NGINX
    http_server = NGINX.split("listen 80;", 1)[1].split("}", 1)[0]
    assert "return 301 https://" in http_server and "proxy_pass" not in http_server
    assert "server_tokens off;" in NGINX


def test_cookies_from_the_services_travel_over_https_only():
    """F-18 (22 Oct): without the Secure flag the browser also sent the dashboard's cookie to http:// 8080."""
    https_server = NGINX.split("listen 443 ssl;", 1)[1]
    assert re.search(r"^    proxy_cookie_flags ~ secure samesite=strict;$", https_server, re.M)
    assert NGINX.count("proxy_cookie_flags") == 1                    # no location switches it off again
    flags = re.search(r"proxy_cookie_flags ([^;]+);", NGINX).group(1)
    assert "httponly" not in flags.lower()     # Streamlit's own page reads its XSRF cookie, so not HttpOnly


def test_every_answer_carries_the_security_headers():
    headers = SNIPPETS["security_headers.conf"]
    for name in ("Strict-Transport-Security", "X-Content-Type-Options \"nosniff\"", "X-Frame-Options \"DENY\"",
                 "Referrer-Policy", "Permissions-Policy"):
        assert name in headers and "always" in headers
    locations = re.findall(r"location [^{]+\{(.*?)\n    \}", NGINX, re.S)
    assert locations and all("security_headers.conf" in body for body in locations)
    assert "default-src 'none'" in SNIPPETS["api_headers.conf"] and "no-store" in SNIPPETS["api_headers.conf"]


def test_login_is_limited_and_uploads_are_capped_by_the_proxy_too():
    login = NGINX.split("location = /auth/login", 1)[1].split("}", 1)[0]
    assert "limit_req zone=login" in login and "rate=10r/m" in NGINX
    forgot = NGINX.split("location = /auth/forgot-password", 1)[1].split("}", 1)[0]       # DC-68
    assert "limit_req zone=login" in forgot
    assert "client_max_body_size 101m;" in NGINX
    assert "return 429 '{\"detail\":\"Too many requests\"}'" in NGINX          # same generic answer as the API


def test_a_restarting_api_gets_a_short_json_answer_and_the_proxy_follows_a_rebuild():
    assert "error_page 502 503 504 = @unavailable;" in NGINX                     # no Nginx HTML error page
    assert "return 503 '{\"detail\":\"Service unavailable, try again shortly\"}'" in NGINX
    # Nginx resolves the containers' addresses at start; a rebuilt api or dashboard must restart it (11 Oct)
    needs = services()["proxy"]["depends_on"]
    assert needs["api"].get("restart") is True and needs["dashboard"].get("restart") is True


@pytest.mark.skipif(shutil.which("nginx") is None, reason="nginx is not installed on this machine")
def test_nginx_accepts_the_configuration(tmp_path):
    """Run the real `nginx -t` against the configuration (paths moved into a temporary folder). `nginx -t` also
    checks it could open the ports it listens on, and only root may open 80, 443 and 444, so they move to free
    ports, as in RealNginx below (CI runs as a normal user; found on GitHub Actions, 7 Nov); the rules stay as written."""
    make_cert(["--folder", str(tmp_path / "tls")])
    (tmp_path / "snippets").mkdir()
    for name, text in SNIPPETS.items():
        (tmp_path / "snippets" / name).write_text(text)
    lab, door, plain = _free_port(), _free_port(), _free_port()
    conf = (NGINX.replace("server api:8000;", "server 127.0.0.1:8000;")
            .replace("server dashboard:8501;", "server 127.0.0.1:8501;")
            .replace("listen 443 ssl;", f"listen 127.0.0.1:{lab} ssl;")
            .replace("listen 444 ssl;", f"listen 127.0.0.1:{door} ssl;").replace('"~^444', f'"~^{door}')
            .replace("listen 80;", f"listen 127.0.0.1:{plain};")
            .replace("/run/secrets/", f"{tmp_path}/tls/").replace("/etc/nginx/snippets", f"{tmp_path}/snippets"))
    (tmp_path / "default.conf").write_text(conf)
    (tmp_path / "nginx.conf").write_text(main_conf(tmp_path))
    result = subprocess.run(["nginx", "-t", "-c", str(tmp_path / "nginx.conf"), "-p", str(tmp_path)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def main_conf(tmp_path) -> str:
    """Nginx's main file for a test: its process ID, log and temporary folders in the test's own folder, so it runs
    as a normal user (CI) whatever folders the system's Nginx package expects (/var/lib/nginx is root's)."""
    (tmp_path / "temp").mkdir(exist_ok=True)                  # Nginx makes the folders inside it
    temp = "".join(f"{kind}_temp_path {tmp_path}/temp/{kind}; " for kind in
                   ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    return (f"pid {tmp_path}/nginx.pid; error_log {tmp_path}/error.log;\n"
            f"events {{}}\nhttp {{ access_log off; {temp}include {tmp_path}/default.conf; }}\n")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class RealNginx:
    """The real Nginx in front of a stand-in API and dashboard that answer with the address they were given. Ports
    are moved to free ones (the lab's own 443 and 444 become `lab` and `door`); the rules stay as written."""

    def __init__(self, tmp_path):
        self.seen = []
        seen = self.seen

        class StandIn(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("X-Forwarded-For"))
                self.send_response(200)
                kind = {".js": "application/javascript", ".json": "application/json"}.get(Path(self.path).suffix)
                self.send_header("Content-Type", kind or "text/html; charset=utf-8")    # pages by default
                if kind == "application/javascript":                                    # as Streamlit does
                    self.send_header("Cache-Control", "public, immutable, max-age=31536000")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET

            def log_message(self, *args):
                pass

        self.backend = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=self.backend.serve_forever, daemon=True).start()
        self.lab, self.door, plain = _free_port(), _free_port(), _free_port()
        make_cert(["--folder", str(tmp_path / "tls")])
        (tmp_path / "snippets").mkdir()
        for name, text in SNIPPETS.items():
            (tmp_path / "snippets" / name).write_text(text)
        backend = f"server 127.0.0.1:{self.backend.server_address[1]};"
        conf = (NGINX.replace("server api:8000;", backend).replace("server dashboard:8501;", backend)
                .replace("listen 443 ssl;", f"listen 127.0.0.1:{self.lab} ssl;")
                .replace("listen 444 ssl;", f"listen 127.0.0.1:{self.door} ssl;").replace('"~^444', f'"~^{self.door}')
                .replace("listen 80;", f"listen 127.0.0.1:{plain};")
                .replace("/run/secrets/", f"{tmp_path}/tls/").replace("/etc/nginx/snippets", f"{tmp_path}/snippets"))
        (tmp_path / "default.conf").write_text(conf)
        (tmp_path / "nginx.conf").write_text(main_conf(tmp_path))
        self.command = ["nginx", "-c", str(tmp_path / "nginx.conf"), "-p", str(tmp_path)]
        subprocess.run(self.command, check=True, capture_output=True)
        self.context = ssl.create_default_context()
        self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE   # the lab's test certificate
        for _ in range(50):                                                   # Nginx needs a moment to start
            try:
                self.ask(self.lab)
                break
            except OSError:
                time.sleep(0.1)
        self.seen.clear()

    def ask(self, port: int, path: str = "/health", method: str = "GET", **headers):
        """(status, Location, Set-Cookie) of one request."""
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=self.context, timeout=5)
        connection.request(method, path, headers=headers)
        answer = connection.getresponse()
        answer.read()
        connection.close()
        return answer.status, answer.getheader("Location"), answer.getheader("Set-Cookie")

    def stop(self):
        subprocess.run([*self.command, "-s", "stop"], capture_output=True)
        self.backend.shutdown()


@pytest.fixture
def real_nginx(tmp_path):
    if shutil.which("nginx") is None:
        pytest.skip("nginx is not installed on this machine")
    running = RealNginx(tmp_path)
    yield running
    running.stop()


def test_nginx_passes_on_the_visitor_address_and_limits_logins(real_nginx):
    lab, door, ask = real_nginx.lab, real_nginx.door, real_nginx.ask
    ask(lab, "/dashboard/", **{"CF-Connecting-IP": "203.0.113.9"})            # forged on the laptop's door: ignored
    ask(door, "/dashboard/", **{"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "9.9.9.9"})
    ask(door, "/dashboard/", **{"CF-Connecting-IP": "2001:db8::7"})
    ask(door, "/dashboard/", **{"CF-Connecting-IP": "1.2.3.4, evil"})         # not an address: ignored
    assert real_nginx.seen == ["127.0.0.1", "203.0.113.9", "2001:db8::7", "127.0.0.1"]
    assert ask(door, "/dashboard")[:2] == (301, "/dashboard/")                # no host, no port
    first = [ask(lab, "/auth/login", "POST")[0] for _ in range(8)]
    assert first[:6] == [200] * 6 and first[-1] == 429                        # 1 + a burst of 5, then refused


def test_the_tunnel_door_serves_the_dashboard_and_ran_guard_reports_only(real_nginx):
    """DC-48 (29 Oct, before the gate opened to any e-mail): a web visitor reaches the dashboard and nothing else. The
    API and its interactive documentation stay on the laptop's own door. DC-50 (31 Oct): RAN Guard's reports from
    testers' computers come in too, on their one path (Cloudflare's service token, then the device token)."""
    lab, door, ask = real_nginx.lab, real_nginx.door, real_nginx.ask
    for path in ("/docs", "/openapi.json", "/health", "/admin/users", "/audit/events", "/guard/devices",
                 "/guard/reports/x", "/guard/reportsx", "/guard/../docs", "/dashboard/../docs",
                 "/dashboard/%2e%2e/docs", "/dashboardx", "/favicon.ico"):
        assert ask(door, path)[0] == 404, path
    assert ask(door, "/auth/login", "POST")[0] == 404 and ask(door, "/guard/devices", "POST")[0] == 404
    assert real_nginx.seen == []                                              # none of them reached the lab
    assert ask(door, "/guard/reports", "POST")[0] == 200 and len(real_nginx.seen) == 1     # RAN Guard's reports
    real_nginx.seen.clear()
    assert ask(door, "/")[:2] == (301, "/dashboard/")                         # the bare address: to the dashboard
    for path in ("/dashboard/", "/dashboard/_stcore/health", "/dashboard/static/app.js"):
        assert ask(door, path)[0] == 200, path
    for path in ("/docs", "/openapi.json", "/health", "/"):                   # the laptop keeps every door
        assert ask(lab, path)[0] == 200, path


def test_the_tunnel_door_rule_is_checked_before_any_location():
    door_map = NGINX.split('map "$server_port|$uri" $tunnel_door {', 1)[1].split("\n}", 1)[0]
    rules = [line.split() for line in door_map.strip().splitlines()]
    assert rules == [['"~^444\\|/dashboard(/.*)?$"', "0;"], ['"~^444\\|/guard/reports$"', "0;"],
                     ['"~^444\\|/$"', "2;"], ['"~^444\\|"', "1;"], ["default", "0;"]]
    server = NGINX.split("listen 444 ssl;", 1)[1].split("\n    location", 1)[0]          # before the first location
    assert "if ($tunnel_door = 1) {\n        return 404;" in server
    assert "if ($tunnel_door = 2) {\n        return 301 /dashboard/;" in server
    assert "return 404 '{\"detail\":\"Not Found\"}'" in NGINX                       # the API's own answer


def test_nginx_gives_each_browser_one_random_identifier_for_the_dashboard(real_nginx):
    """DC-44: set once, HttpOnly, Secure, SameSite=Strict, __Host-, no expiry date (gone with the browser)."""
    ask = real_nginx.ask
    first, second = ask(real_nginx.lab, "/dashboard/")[2], ask(real_nginx.lab, "/dashboard/")[2]
    pattern = r"^__Host-ran-browser=([0-9a-f]{32}); Path=/; Secure; HttpOnly; SameSite=Strict$"
    assert re.match(pattern, first) and re.match(pattern, second)
    assert re.match(pattern, first).group(1) != re.match(pattern, second).group(1)      # random, never reused
    held = "__Host-ran-browser=" + re.match(pattern, first).group(1)
    assert ask(real_nginx.lab, "/dashboard/", Cookie=f"theme=dark; {held}")[2] is None   # kept, not replaced
    assert ask(real_nginx.lab, "/dashboard/", Cookie="__Host-ran-browser=evil")[2] is not None   # a wrong shape
    assert ask(real_nginx.door, "/dashboard/")[2] is not None                 # through the tunnel too
    assert ask(real_nginx.lab, "/health")[2] is None                          # the API's answers carry none


def test_only_the_dashboard_names_the_site_to_another_site_and_never_the_page(real_nginx):
    """DC-70: OpenStreetMap refuses street tiles asked for without a Referer, so the dashboard's pages send the
    site's own address (strict-origin), never the page, a site ID or the tab; every other answer sends nothing."""
    def policy(port: int, path: str) -> str | None:
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=real_nginx.context, timeout=5)
        connection.request("GET", path)
        answer = connection.getresponse()
        answer.read()
        connection.close()
        return answer.getheader("Referrer-Policy")
    lab, door = real_nginx.lab, real_nginx.door
    for port, path in ((lab, "/dashboard/"), (lab, "/dashboard/map?site=BH-CAP-0001"),
                       (lab, "/dashboard/app/static/osm-style.json"), (door, "/dashboard/map")):
        assert policy(port, path) == "strict-origin", path
    for path in ("/health", "/docs", "/dashboard", "/dashboardx", "/auth/login"):
        assert policy(lab, path) == "no-referrer", path


def test_no_proxy_on_the_way_may_change_the_dashboards_pages(real_nginx):
    """DC-71, F-40: Cloudflare added its Web Analytics script to the dashboard's pages (8 Dec, blocked by the policy).
    The pages say "no-transform", so a proxy on the way must not change them; the scripts do not, so Cloudflare still
    compresses them; the API's answers stay as they were."""
    def caching(port: int, path: str) -> str | None:
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=real_nginx.context, timeout=5)
        connection.request("GET", path)
        answer = connection.getresponse()
        answer.read()
        connection.close()
        return answer.getheader("Cache-Control")
    lab, door = real_nginx.lab, real_nginx.door
    for port, path in ((lab, "/dashboard/"), (lab, "/dashboard/map?site=BH-CAP-0001"), (door, "/dashboard/map")):
        assert caching(port, path) == "no-store, no-transform", path
    for path in ("/dashboard/static/js/index.js", "/dashboard/app/static/osm-style.json"):
        assert caching(lab, path) == "no-store", path                            # one header: Streamlit's is hidden
    assert caching(lab, "/health") == "no-store"                                 # the API's own rule (api_headers)


def test_the_dashboard_sets_its_caching_once_and_only_pages_say_no_transform():
    rules = NGINX.split("map $sent_http_content_type $dashboard_cache_control {", 1)[1].split("\n}", 1)[0]
    assert [line.split(None, 1) for line in rules.strip().splitlines()] == [
        ['"~^text/html"', '"no-store, no-transform";'], ["default", '"no-store";']]
    policy = SNIPPETS["dashboard_headers.conf"]
    assert re.search(r"^add_header Cache-Control \$dashboard_cache_control always;", policy, re.M)
    assert re.search(r"^proxy_hide_header Cache-Control;", policy, re.M)              # Streamlit's own is hidden
    assert policy.count("add_header Cache-Control") == 1 and NGINX.count("$dashboard_cache_control") == 1
    assert not any("dashboard_cache_control" in text for name, text in SNIPPETS.items() if name != "dashboard_headers.conf")


def test_the_browser_identifier_is_set_only_on_the_dashboard_and_only_when_missing():
    cookie_map = NGINX.split("map $http_cookie $ran_browser_cookie {", 1)[1].split("\n}", 1)[0]
    assert '"~(?:^|;\\s*)__Host-ran-browser=[0-9a-f]{32}(?:;|$)"  "";' in cookie_map
    assert 'default  "__Host-ran-browser=$request_id; Path=/; Secure; HttpOnly; SameSite=Strict";' in cookie_map
    dashboard = NGINX.split("location ^~ /dashboard/ {", 1)[1].split("\n    }", 1)[0]
    assert "add_header Set-Cookie $ran_browser_cookie always;" in dashboard
    assert NGINX.count("$ran_browser_cookie") == 2                            # defined once, used once
    assert "Max-Age" not in NGINX and "Expires" not in NGINX                  # a session cookie only


# --------------------------------------------------------------------------- the lab certificate

def test_lab_certificate_is_a_short_lived_server_certificate_for_this_laptop_only():
    key, cert = build_certificate()
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["localhost"]
    assert [str(ip) for ip in names.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert ExtendedKeyUsageOID.SERVER_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert isinstance(key.curve, ec.SECP256R1) and cert.public_key() == key.public_key()
    assert cert.not_valid_after_utc - cert.not_valid_before_utc <= timedelta(days=398)


def test_certificate_files_are_not_overwritten_by_accident(tmp_path):
    make_cert(["--folder", str(tmp_path)])
    with pytest.raises(SystemExit, match="already exists"):
        make_cert(["--folder", str(tmp_path)])
    assert b"PRIVATE KEY" in (tmp_path / "tls_key").read_bytes()
    assert oct((tmp_path / "tls_key").stat().st_mode & 0o777) in ("0o600", "0o666", "0o644")   # Windows ignores modes
