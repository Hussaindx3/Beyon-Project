"""The link check (backend/quality/links.py) and the sheet rules SG-04 and SG-05 (phase 4; T-45, SR-18)."""
import io
import socket
import zipfile

import pytest
from sqlalchemy import select

from app.schema import audit_event
from quality import links, sheets
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_rbac import people, token_for  # noqa: F401
from tools import make_link_samples

NO_LIST = frozenset()


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """The check is on the text alone: any attempt to reach the network fails the test."""
    def refuse(*args, **kwargs):
        raise AssertionError("the link check tried to use the network")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.mark.parametrize("link, code", [
    ("javascript:alert(1)", "dangerous_scheme"),
    ("java\tscript:alert(1)", "dangerous_scheme"),                 # a browser removes the tab
    ("  JavaScript:alert(1)", "dangerous_scheme"),
    ("vbscript:msgbox(1)", "dangerous_scheme"),
    ("data:text/html,<script>x</script>", "dangerous_scheme"),
    ("ms-msdt:/id PCWDiagnostic", "dangerous_scheme"),              # the "Follina" handler (CVE-2022-30190)
    ("search-ms:query=report", "dangerous_scheme"),
    ("ftp://files.example/report.xlsx", "dangerous_scheme"),        # not in the allowed list: deny by default
    ("file:///C:/Windows/System32/cmd.exe", "local_file"),
    ("file://fileserver.lab.invalid/share/a.xlsx", "network_share"),
    (r"\\fileserver.lab.invalid\share\a.xlsx", "network_share"),
    ("//fileserver.lab.invalid/share", "network_share"),
    ("smb://fileserver.lab.invalid/share", "network_share"),
])
def test_links_that_run_something_or_reach_a_share_are_blocked(link, code):
    result = links.check_link(link, NO_LIST)
    assert result.verdict == "BLOCK" and [r.code for r in result.reasons] == [code]


@pytest.mark.parametrize("link, code", [
    ("http://www.example.com/", "not_encrypted"),
    ("https://192.0.2.10/admin", "ip_address"),
    ("https://2130706433/", "ip_address"),                         # 127.0.0.1 written as one number
    ("https://0x7f.1/", "ip_address"),
    ("https://[2001:db8::1]/", "ip_address"),
    ("https://xn--btelco-6ya.example/login", "look_alike"),
    ("https://аpple.example/", "look_alike"),                     # a Cyrillic "а"
    ("https://www.example.com@evil.example/login", "user_before_at"),
    ("https://bit.ly/lab-sample", "shortener"),
    ("https://www.example.com:8443/", "unusual_port"),
    ("https://www.example.com/" + "a" * 2000, "very_long"),
    ("https://www.example.com:port/", "unreadable"),
    ("example.com/no-scheme", "unreadable"),
])
def test_links_to_check_before_opening_are_warned(link, code):
    result = links.check_link(link, NO_LIST)
    assert result.verdict == "WARN" and code in [r.code for r in result.reasons]


@pytest.mark.parametrize("link", ["https://www.example.com/sites/seef", "www.example.com", "mailto:noc@example.com",
                                  "HTTPS://WWW.EXAMPLE.COM/A?b=1#c", r"https:\\www.example.com\path"])
def test_ordinary_links_are_allowed(link):
    assert links.check_link(link, NO_LIST).verdict == "ALLOW"


def test_a_backslash_is_read_as_a_browser_reads_it():
    result = links.check_link(r"https:\\evil.example\login", NO_LIST)
    assert result.host == "evil.example"                         # judged as what it really opens


def test_a_password_in_a_link_is_never_repeated():
    result = links.check_link("https://admin:Secret123@evil.example/", NO_LIST)
    assert result.verdict == "WARN" and "Secret123" not in result.text and "admin" not in result.text
    assert sheets._shown("https://admin:Secret123@evil.example/x") == "https://***@evil.example/x"


def test_the_block_list_covers_subdomains_and_ignores_comments(tmp_path):
    names = links._blocklist(links.BLOCKLIST_FILE)
    assert "phishing-test.example" in names and not any(n.startswith("#") or not n for n in names)
    result = links.check_link("https://login.phishing-test.example/", names)
    assert result.verdict == "BLOCK" and result.reasons[0].code == "blocklisted"
    assert links.check_link("https://notphishing-test.example/", names).verdict == "ALLOW"   # not a subdomain
    google_test = links.check_link("https://testsafebrowsing.appspot.com/s/phishing.html", names)
    assert google_test.verdict == "BLOCK" and links.check_link("https://example.appspot.com/", names).verdict == "ALLOW"
    assert links._blocklist(tmp_path / "missing.txt") == frozenset()


def test_links_are_found_in_text_but_labels_are_not_links():
    text = (r"Photos in \\srv.lab.invalid\share\f.jpg, see www.example.com/x. Owner:Batelco data:2025 "
            "file:report and https://ok.example/a).")
    assert links.find_links(text) == [r"\\srv.lab.invalid\share\f.jpg", "www.example.com/x", "https://ok.example/a"]
    assert links.find_links(None) == [] and links.find_links(12) == []


def test_the_target_of_a_hyperlink_formula_is_read_and_never_run():
    assert links.hyperlink_target('=HYPERLINK("http://x.example/a""b","Saar")') == 'http://x.example/a"b'
    assert links.hyperlink_target('= hyperlink( "https://ok.example" )') == "https://ok.example"
    assert links.hyperlink_target('=HYPERLINK(A1,"Open")') == ""             # built by the formula
    assert links.hyperlink_target('=HYPERLINK("a" & A1)') == ""
    assert links.hyperlink_target("=SUM(A1:A3)") is None and links.hyperlink_target("Seef") is None


def test_the_command_line_shows_the_verdicts(capsys):
    assert links.main(["https://www.example.com", "http://www.example.com", "javascript:alert(1)"]) == 2
    out = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in out] == ["ALLOW", "WARN", "BLOCK"]


# --------------------------------------------------------------------------- in a sheet

def sample_bytes() -> bytes:
    buffer = io.BytesIO()
    make_link_samples.workbook().save(buffer)
    return buffer.getvalue()


def test_every_kind_of_link_in_a_sheet_is_found_once_at_its_excel_row():
    rows = sheets.read_bytes(sample_bytes(), ".xlsx", keep_formulas=True)
    assert [(r, c) for r, c, _ in rows.hyperlinks] == [(5, 2), (6, 2)]           # the two links attached to cells
    result = sheets.check_rows(rows, "site_links.xlsx")
    found = {(i.rule_id, i.row) for i in result["issues"] if i.rule_id in ("SG-04", "SG-05")}
    expected = {(rule, n + 1) for n, (*_, rule) in enumerate(make_link_samples.SITES, start=1) if rule}
    assert found == expected                                                    # 4 x SG-04, 5 x SG-05, row 2 clean
    attached = next(i for i in result["issues"] if i.row == 6 and i.rule_id == "SG-04")
    assert attached.value == "file://fileserver.lab.invalid/share/report.xlsx" and attached.site == "LAB0005"
    assert attached.column == "Link" and "network share" in attached.message


def test_a_csv_and_a_damaged_link_part_still_get_their_cells_checked():
    rows = sheets.read_bytes(b"Site name,Link\nSeef,javascript:alert(1)\n", ".csv")
    assert [i.rule_id for i in sheets.check_rows(rows, "x.csv")["issues"]] == ["SG-04"]
    damaged = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(sample_bytes())) as source, zipfile.ZipFile(damaged, "w") as target:
        for item in source.infolist():
            data = source.read(item)
            target.writestr(item, b"<not xml" if item.filename.endswith("sheet1.xml.rels") else data)
    assert sheets.cell_hyperlinks(damaged.getvalue()) == []                    # no crash, nothing extra


def test_the_api_reports_the_links_and_logs_only_their_counts(client, db, people):
    response = client.post("/sheets/check", files={"file": ("any name.xlsx", sample_bytes(), "application/octet-stream")},
                           headers=bearer(token_for(client, "eng1")))
    assert response.status_code == 200, response.text
    per_rule = {r["rule_id"]: r["issues"] for r in response.json()["rules"]}
    assert (per_rule["SG-04"], per_rule["SG-05"]) == (4, 5)
    with db.connect() as conn:
        logged = [m for (m,) in conn.execute(select(audit_event.c.message)) if m.startswith("sheet_checked")]
    assert logged == ["sheet_checked rows=10 issues=11 high=6 links_blocked=4 links_to_check=5 department=none "
                      "medium=5 low=0 review=0 score=68.5 grade=Poor completeness=100.0 validity=10.0 "
                      "uniqueness=100.0 plausibility=100.0 username=eng1"]
    assert "fileserver" not in logged[0] and "javascript" not in logged[0]       # no link in the chain
