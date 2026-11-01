"""RAN Guard for the browser (DC-49, threat model T-57): the Chrome and Edge extension in extension/.

Shahzad's point at the meeting of 29 Oct: a site should be checked before it opens, as a file is. The extension
judges every page's address with the rules of quality/links.py, written again in JavaScript; these tests keep both
the same. The JavaScript tests need Node.js and the browser test needs Playwright's Chromium: where they are not
installed (the lab laptop, usually) they are skipped, like the tests that need Nginx."""
import http.server
import json
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from quality import links
from tools import build_extension

ROOT = Path(__file__).resolve().parent.parent
EXTENSION = ROOT / "extension"
SCRIPTS = sorted(EXTENSION.glob("*.js"))

# Links of tests/test_links.py, and more: every reason, each kind of address, the lab's own addresses
CASES = [
    "javascript:alert(1)", "java\tscript:alert(1)", "  JavaScript:alert(1)", "vbscript:msgbox(1)",
    "data:text/html,<script>x</script>", "ms-msdt:/id PCWDiagnostic", "search-ms:query=report",
    "ftp://files.example/report.xlsx", "file:///C:/Windows/System32/cmd.exe", "file://fileserver.lab.invalid/share/a.xlsx",
    r"\\fileserver.lab.invalid\share\a.xlsx", "//fileserver.lab.invalid/share", "smb://fileserver.lab.invalid/share",
    "http://www.example.com/", "https://192.0.2.10/admin", "https://2130706433/", "https://0x7f.1/",
    "https://[2001:db8::1]/", "https://xn--btelco-6ya.example/login", "https://\u0430pple.example/",
    "https://www.example.com@evil.example/login", "https://bit.ly/lab-sample", "https://www.example.com:8443/",
    "https://www.example.com/" + "a" * 2000, "https://www.example.com:port/", "example.com/no-scheme",
    "https://www.example.com/sites/seef", "www.example.com", "mailto:noc@example.com", "HTTPS://WWW.EXAMPLE.COM/A?b=1#c",
    r"https:\\www.example.com\path", "https://login.phishing-test.example/", "https://notphishing-test.example/",
    "https://admin:Secret123@evil.example/", "http://127.0.0.1:8443/dashboard/", "https://lab.ranguard.tech/dashboard/",
    "https://sub.bit.ly/x", "localhost:8080/x", "https://[::1]:8443/", "http://user@1.2.3.4:81/", "https://example.com:80/",
    "https://xn--80ak6aa92e.com/", "https://a.b.xn--p1ai/", "https://198.51.100.7:8080/x?y=1",
    "https://testsafebrowsing.appspot.com/s/phishing.html", "https://appspot.com/", "https://other.appspot.com/",
    "http://www.example.com:443/", "https://www.example.com:8/", "https://www.example.com:79/", "https://www.example.com:81/",
    "https://www.example.com:442/", "https://www.example.com:444/", "https://www.example.com:4430/", "https://[2001:db8::1]:80/",
]
BROWSER_REWRITES = {"https://2130706433/", "https://0x7f.1/", "https://\u0430pple.example/"}   # a browser shows the real host


# --------------------------------------------------------------------------- the extension as written

def test_the_rule_lists_are_the_python_ones():
    """The shorteners, schemes, limits and block list come from Python (tools/build_extension.py), never typed twice."""
    assert (EXTENSION / "rules.js").read_text(encoding="utf-8") == build_extension.text()
    assert build_extension.main(["--check"]) == 0
    rules = build_extension.rules()
    assert rules["shorteners"] == sorted(links.SHORTENERS) and "phishing-test.example" in rules["blocklist"]
    assert "testsafebrowsing.appspot.com" in rules["blocklist"] and "appspot.com" not in rules["blocklist"]


def test_the_extension_asks_for_the_least_it_needs():
    manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3 and manifest["background"] == {"service_worker": "background.js",
                                                                            "type": "module"}
    assert manifest["permissions"] == ["declarativeNetRequestWithHostAccess"]        # no history, tabs, cookies
    assert manifest["host_permissions"] == ["http://*/*", "https://*/*"]
    assert "content_scripts" not in manifest                                        # it never reads a page
    assert manifest["web_accessible_resources"] == [{"resources": ["warning.html"],
                                                     "matches": ["http://*/*", "https://*/*"]}]
    policy = manifest["content_security_policy"]["extension_pages"]
    assert "script-src 'self'" in policy and "frame-ancestors 'none'" in policy and "unsafe" not in policy
    for size in ("16", "32", "48", "128"):
        assert (EXTENSION / manifest["icons"][size]).is_file()


def test_no_address_leaves_the_browser_and_nothing_is_written_as_html():
    """No network call, no message to a program, no page reading; text from an address goes in as text only."""
    assert SCRIPTS
    for script in SCRIPTS:
        code = script.read_text(encoding="utf-8")
        for forbidden in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "connectNative", "sendNativeMessage",
                          "chrome.storage", "chrome.history", "chrome.cookies", "importScripts", "innerHTML",
                          "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            assert forbidden not in code, f"{script.name}: {forbidden}"
        assert not re.search(r"""import[^;]*from\s+["']https?:""", code), script.name   # no code from elsewhere
    page = (EXTENSION / "warning.html").read_text(encoding="utf-8")
    assert '<script type="module" src="warning.js"></script>' in page
    assert len(re.findall(r"<script", page)) == 1                                    # no inline script


# --------------------------------------------------------------------------- the same verdicts as Python

def run_node(source: str, data):
    if shutil.which("node") is None:
        pytest.skip("Node.js is not installed on this machine")
    folder = Path(tempfile.mkdtemp())
    for script in SCRIPTS:                          # the modules as .mjs, so Node reads them as the browser does
        code = re.sub(r'from "\./(\w+)\.js"', r'from "./\1.mjs"', script.read_text(encoding="utf-8"))
        (folder / f"{script.stem}.mjs").write_text(code, encoding="utf-8")
    (folder / "run.mjs").write_text(source, encoding="utf-8")
    done = subprocess.run(["node", str(folder / "run.mjs")], input=json.dumps(data), capture_output=True,
                          text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_javascript_and_python_judge_every_link_alike():
    names = links._blocklist(links.BLOCKLIST_FILE)
    judged = run_node("""import { checkLink } from "./links.mjs";
import fs from "fs";
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map((c) => { const r = checkLink(c);
  return { verdict: r.verdict, host: r.host, codes: r.reasons.map((x) => x.code), text: r.reasons.map((x) => x.message) }; })));
""", CASES)
    for link, js in zip(CASES, judged):
        python = links.check_link(link, names)
        assert (js["verdict"], js["codes"]) == (python.verdict, [r.code for r in python.reasons]), link
        if link not in BROWSER_REWRITES:
            assert js["host"] == python.host and js["text"] == [r.message for r in python.reasons], link


def test_the_network_rules_send_every_web_address_not_allowed_to_the_warning():
    """What the browser stops before the request (dnr.js) is exactly what links.js would not allow, apart from an
    address that is only very long, and the computer itself."""
    judged = run_node("""import { checkLink } from "./links.mjs";
import { picked } from "./dnr.mjs";
import { RULES } from "./rules.mjs";
import fs from "fs";
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
const out = [];
for (const c of cases) {
  let href; try { href = new URL(c).href; } catch (e) { continue; }       // as the browser asks: written out in full
  if (!/^https?:/.test(href)) continue;
  const r = checkLink(href);
  out.push({ href, verdict: r.verdict, codes: r.reasons.map((x) => x.code), picked: picked(href, RULES) });
}
console.log(JSON.stringify(out));
""", CASES)
    assert len(judged) > 20
    for page in judged:
        this_computer = re.match(r"https?://(localhost|127\.|\[::1\])", page["href"])
        expected = page["verdict"] != "ALLOW" and page["codes"] != ["very_long"] and not this_computer
        assert page["picked"] == expected, page


# --------------------------------------------------------------------------- in a real browser

class Site(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        if self.path != "/favicon.ico":                                       # the browser asks for it by itself
            Site.seen.append(self.headers.get("Host", "").split(":")[0] + self.path)
        body = f"<title>SITE {self.headers.get('Host', '').split(':')[0]}</title><a href='https://bit.ly/x'>go</a>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def browser(tmp_path):
    if sys.platform == "win32":
        pytest.skip("the browser test runs in the development sandbox (Linux)")
    playwright = pytest.importorskip("playwright.sync_api")
    from app.make_cert import main as make_cert
    make_cert(["--folder", str(tmp_path / "tls")])
    plain = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    secure = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "tls" / "tls_cert", tmp_path / "tls" / "tls_key")
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    for server in (plain, secure):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    rules = (f"MAP plain.example 127.0.0.1:{plain.server_address[1]}, "
             f"MAP *.example 127.0.0.1:{secure.server_address[1]}, MAP bit.ly 127.0.0.1:{secure.server_address[1]}")
    Site.seen = []
    with playwright.sync_playwright() as run:
        try:
            browser = run.chromium.launch_persistent_context(
                str(tmp_path / "profile"), channel="chromium", headless=True,
                args=[f"--disable-extensions-except={EXTENSION}", f"--load-extension={EXTENSION}",
                      f"--host-resolver-rules={rules}", "--ignore-certificate-errors", "--no-proxy-server"])
        except Exception as error:                                             # no Chromium for Playwright here
            pytest.skip(f"Chromium cannot start here: {error}")
        worker = browser.service_workers[0] if browser.service_workers else browser.wait_for_event("serviceworker")
        for _ in range(50):                                                     # the rules are installed at start
            if len(worker.evaluate("chrome.declarativeNetRequest.getDynamicRules()")) >= 9:
                break
            time.sleep(0.1)
        yield browser, plain.server_address[1]
        browser.close()
    plain.shutdown()
    secure.shutdown()


def opened(page, address):
    page.goto(address, wait_until="load")
    page.wait_for_function("document.title !== 'RAN Guard: check this site'", timeout=10000)
    return page.title()


def test_in_chrome_a_site_is_stopped_before_it_is_contacted(browser):
    context, port = browser
    page = context.new_page()
    dialogs = []
    page.on("dialog", lambda dialog: dialogs.append(dialog.message) or dialog.dismiss())

    assert opened(page, "https://clean.example/") == "SITE clean.example"                 # CLEAN: no interruption
    assert opened(page, f"http://127.0.0.1:{port}/") == "SITE 127.0.0.1"                  # this computer

    for address, badge, reason in [
        ("https://login.phishing-test.example/", "BLOCKED", "is on the block list"),
        ("https://bit.ly/abc", "WARNING", "link shortener"),
        ("https://xn--btelco-6ya.example/login", "WARNING", "look-alike"),
        ("https://user@clean.example/", "WARNING", "user name before '@'"),
        ("https://192.0.2.10/", "WARNING", "IP address"),
        ("https://clean.example:8443/", "WARNING", "unusual port"),
        ("http://plain.example/start", "WARNING", "not encrypted"),
    ]:
        assert opened(page, address).startswith("RAN Guard"), address
        assert page.locator("#badge").inner_text() == badge, address
        assert reason in page.locator("#reasons").inner_text(), address
        assert page.locator("#continue").is_visible() == (badge == "WARNING"), address   # never past a BLOCK
    assert Site.seen == ["clean.example/", "127.0.0.1/"]                                 # none of them was contacted

    page.locator("#continue").click()                                                    # http://plain.example
    page.wait_for_function("document.title === 'SITE plain.example'", timeout=10000)
    assert opened(page, "http://plain.example/next") == "SITE plain.example"             # not asked again in this tab
    other = context.new_page()
    assert opened(other, "http://plain.example/next").startswith("RAN Guard")            # another tab asks again

    page.goto("https://clean.example/")
    page.click("a")                                                                       # a link on a page
    page.wait_for_function("document.title.startsWith('RAN Guard')", timeout=10000)
    page.locator("#back").click()
    page.wait_for_function("document.title === 'SITE clean.example'", timeout=10000)      # Go back: where it was

    opened(page, "https://bit.ly/<img src=x onerror=alert(1)>")
    assert page.locator("#address img").count() == 0 and dialogs == []                   # shown as text only
    opened(page, "https://admin:Secret123@clean.example/")
    assert "Secret123" not in page.content() and "***@clean.example" in page.locator("#address").inner_text()
