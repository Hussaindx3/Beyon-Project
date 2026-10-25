"""Harmless test files for the link check (backend/quality/links.py): a sheet for the sheet rules SG-04
and SG-05, and files for RAN Guard's link step (backend/guard/officelinks.py).

    python -m tools.make_link_samples      writes them to data/samples/links/ (outside Git)

Ten invented sites, each with one kind of link: written in a cell, as a HYPERLINK formula, or attached
to a cell (Insert > Link). Every name is reserved and can never belong to anyone (".example",
".invalid", the documentation address 192.0.2.10), except the shortener, and the system never opens a
link anyway: it only reads the text. Check it with python -m tools.check_site_sheet or on the
dashboard's "Check a sheet" page.
"""
import io
import sys
import zipfile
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


def one_link_workbook(target: str) -> bytes:
    """A normal workbook with one link attached to a cell."""
    book = Workbook()
    book.active.append(["Site ID", "Report"])
    book.active.append(["LAB-0001", "Open the report"])
    book.active["B2"].hyperlink = target
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def word_document(relationships: str = "", settings_rels: str = "") -> bytes:
    """A minimal Word document; `relationships` go into its document part, `settings_rels` into the
    settings part (where Word keeps the template it loads when the file opens)."""
    rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    word = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    parts = {
        "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                               '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.'
                               'relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>',
        "_rels/.rels": f'<Relationships xmlns="{rel_ns}"><Relationship Id="rId1" Type="{office}/officeDocument" '
                       'Target="word/document.xml"/></Relationships>',
        "word/document.xml": f'<w:document xmlns:w="{word}"><w:body><w:p><w:r><w:t>Monthly site report '
                             '(test file)</w:t></w:r></w:p></w:body></w:document>',
        "word/_rels/document.xml.rels": f'<Relationships xmlns="{rel_ns}">{relationships}</Relationships>',
        "word/settings.xml": f'<w:settings xmlns:w="{word}"/>',
        "word/_rels/settings.xml.rels": f'<Relationships xmlns="{rel_ns}">{settings_rels}</Relationships>',
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as package:
        for name, text in parts.items():
            package.writestr(name, text)
    return buffer.getvalue()


def office_samples() -> dict[str, tuple[bytes, str]]:
    """File name -> (content, the verdict RAN Guard must give)."""
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    return {
        "link_clean.xlsx": (one_link_workbook("https://www.example.com/reports/seef"), "CLEAN"),
        "link_script.xlsx": (one_link_workbook("javascript:alert(1)"), "BLOCKED"),
        "link_shortener.xlsx": (one_link_workbook("https://bit.ly/lab-sample"), "WARNING"),
        "remote_template.docx": (word_document(settings_rels=(
            f'<Relationship Id="rId1" Type="{office}/attachedTemplate" '
            'Target="https://templates.lab.invalid/report.dotm" TargetMode="External"/>')), "BLOCKED"),
        "invoice.url": (b"[InternetShortcut]\r\nURL=search-ms:query=invoice&crumb=location:\\\\fileserver.lab.invalid\\share\r\n",
                        "BLOCKED"),
        "intranet.url": (b"[InternetShortcut]\r\nURL=https://www.example.com/\r\n", "CLEAN"),
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / "site_links.xlsx"
    workbook().save(path)
    expected = [rule for *_, rule in SITES]
    print(f"Wrote {path}: {len(SITES)} sites; expected SG-04 x{expected.count('SG-04')}, "
          f"SG-05 x{expected.count('SG-05')}, and SG-01 for the two formulas")
    for name, (content, verdict) in office_samples().items():
        (OUT / name).write_bytes(content)
        print(f"Wrote {OUT / name}: RAN Guard must say {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
