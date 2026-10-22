"""Nginx in front of the API: HTTPS only, security headers, network split (SR-08, SR-13; T-18, T-21)."""
import re
import shutil
import subprocess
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
    assert nets == {"db": {"backend"}, "migrate": {"backend"}, "jobs": {"backend"}, "api": {"edge", "backend"},
                    "proxy": {"edge"}, "dashboard": {"edge"}}
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["networks"]["backend"]["internal"] is True          # no internet for the database


def test_tls_key_goes_only_to_the_proxy():
    holders = {name for name, svc in services().items() if "tls_key" in svc.get("secrets", [])}
    assert holders == {"proxy"}


def test_api_trusts_the_client_address_only_as_set_by_the_proxy():
    dockerfile = (ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert '"--proxy-headers"' in dockerfile
    proxy = SNIPPETS["proxy.conf"]
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in proxy      # overwritten, not appended
    assert "$proxy_add_x_forwarded_for" not in proxy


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
    assert "httponly" not in NGINX.lower()     # Streamlit's own page reads its XSRF cookie, so not HttpOnly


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
    """Run the real `nginx -t` against the configuration (paths moved into a temporary folder)."""
    make_cert(["--folder", str(tmp_path / "tls")])
    (tmp_path / "snippets").mkdir()
    for name, text in SNIPPETS.items():
        (tmp_path / "snippets" / name).write_text(text)
    conf = (NGINX.replace("server api:8000;", "server 127.0.0.1:8000;")
            .replace("server dashboard:8501;", "server 127.0.0.1:8501;")
            .replace("/run/secrets/", f"{tmp_path}/tls/").replace("/etc/nginx/snippets", f"{tmp_path}/snippets"))
    (tmp_path / "default.conf").write_text(conf)
    (tmp_path / "nginx.conf").write_text(f"pid {tmp_path}/nginx.pid; error_log {tmp_path}/error.log;\n"
                                         f"events {{}}\nhttp {{ access_log off; include {tmp_path}/default.conf; }}\n")
    result = subprocess.run(["nginx", "-t", "-c", str(tmp_path / "nginx.conf"), "-p", str(tmp_path)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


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
