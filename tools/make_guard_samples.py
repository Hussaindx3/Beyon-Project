"""Harmless test workbooks for RAN Guard's content rules (backend/guard/rules/workbook.yar).

    python -m tools.make_guard_samples              writes them to data/samples/guard/ (outside Git)

Each sample holds exactly one of the risky parts a rule looks for, and nothing that runs: the DDE
link names Excel itself and a workbook, the network link points to a ".invalid" name (reserved, it
can never exist), the macro sheet is empty, and the "embedded object" is a line of text. They are
for the scanner only: there is no reason to open them in Excel.
"""
import io
import sys
import zipfile
from pathlib import Path

from openpyxl import Workbook

OUT = Path("data/samples/guard")
LAB_SHARE = r"\\fileserver.lab.invalid\share\regional_report.xlsx"       # .invalid never resolves
SHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def clean_workbook(link: str | None = None) -> bytes:
    """A normal one-sheet workbook of invented site data, optionally with one hyperlink."""
    book = Workbook()
    sheet = book.active
    sheet.title = "Sites"
    sheet.append(["Site ID", "Region", "Technology"])
    sheet.append(["LAB-0001", "North", "4G"])
    if link:
        sheet["D1"] = "Regional report"
        sheet["D1"].hyperlink = link
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def with_part(name: str, content: bytes) -> bytes:
    """The clean workbook with one more part added to the package."""
    buffer = io.BytesIO(clean_workbook())
    with zipfile.ZipFile(buffer, "a", zipfile.ZIP_DEFLATED) as package:
        package.writestr(name, content)
    return buffer.getvalue()


def samples() -> dict[str, bytes]:
    """File name -> content. The name says which rule must match (clean: none)."""
    return {
        "clean.xlsx": clean_workbook(),
        "external_link.xlsx": with_part(
            "xl/externalLinks/externalLink1.xml",
            f'<externalLink xmlns="{SHEET_NS}"><externalBook/></externalLink>'.encode()),
        "dde_link.xlsx": with_part(
            "xl/externalLinks/externalLink1.xml",
            f'<externalLink xmlns="{SHEET_NS}"><ddeLink ddeService="Excel" ddeTopic="Book1.xlsx"/>'
            f'</externalLink>'.encode()),
        "unc_link.xlsx": clean_workbook(link=LAB_SHARE),
        "excel4_macros.xlsx": with_part(
            "xl/macrosheets/sheet1.xml", f'<xm:macrosheet xmlns:xm="{SHEET_NS}"/>'.encode()),
        "embedded_object.xlsx": with_part(
            "xl/embeddings/oleObject1.bin", b"RAN Guard test object: plain text, nothing to run"),
        "activex.xlsx": with_part(
            "xl/activeX/activeX1.xml", b'<ax:ocx xmlns:ax="http://schemas.microsoft.com/office/2006/activeX"/>'),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, content in samples().items():
        (OUT / name).write_bytes(content)
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    sys.exit(main())
