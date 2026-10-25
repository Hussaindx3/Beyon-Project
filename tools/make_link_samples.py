"""A harmless test sheet for the link check (backend/quality/links.py, sheet rules SG-04 and SG-05).

    python -m tools.make_link_samples      writes data/samples/links/site_links.xlsx (outside Git)

Ten invented sites, each with one kind of link: written in a cell, as a HYPERLINK formula, or attached
to a cell (Insert > Link). Every name is reserved and can never belong to anyone (".example",
".invalid", the documentation address 192.0.2.10), except the shortener, and the system never opens a
link anyway: it only reads the text. Check it with python -m tools.check_site_sheet or on the
dashboard's "Check a sheet" page.
"""
import sys
from pathlib import Path

from openpyxl import Workbook

OUT = Path("data/samples/links")

# (site name, what is in the "Link" cell, a link attached to that cell or None, the rule it must raise)
SITES = [
    ("Lab Seef", "https://www.example.com/sites/seef", None, None),
    ("Lab Riffa", r"Photos in \\fileserver.lab.invalid\ran\photos", None, "SG-04"),
    ("Lab Muharraq", '=HYPERLINK("javascript:alert(1)","Open the report")', None, "SG-04"),
    ("Lab Sitra", "Site report", "https://bit.ly/lab-sample", "SG-05"),
    ("Lab Hamad Town", "Monthly sheet", "file://fileserver.lab.invalid/share/report.xlsx", "SG-04"),
    ("Lab Isa Town", "https://xn--btelco-6ya.example/login", None, "SG-05"),
    ("Lab Budaiya", "http://192.0.2.10/admin", None, "SG-05"),
    ("Lab Zallaq", "Sign in at https://login.phishing-test.example/", None, "SG-04"),
    ("Lab Jidhafs", '=HYPERLINK(B2&"/details","Details")', None, "SG-05"),
    ("Lab Hidd", "https://www.example.com@evil.example/login", None, "SG-05"),
]


def workbook() -> Workbook:
    book = Workbook()
    sheet = book.active
    sheet.title = "Sites"
    sheet.append(["Site ID (3G)", "Site Name", "Link"])
    for n, (name, cell, attached, _) in enumerate(SITES, start=1):
        sheet.append([f"LAB{n:04d}", name, cell])
        if attached:
            sheet.cell(row=n + 1, column=3).hyperlink = attached
    return book


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / "site_links.xlsx"
    workbook().save(path)
    expected = [rule for *_, rule in SITES]
    print(f"Wrote {path}: {len(SITES)} sites; expected SG-04 x{expected.count('SG-04')}, "
          f"SG-05 x{expected.count('SG-05')}, and SG-01 for the two formulas")
    return 0


if __name__ == "__main__":
    sys.exit(main())
