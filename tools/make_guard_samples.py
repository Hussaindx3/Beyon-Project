"""Harmless test files for RAN Guard's checks: workbooks for the content rules
(backend/guard/rules/workbook.yar) and files of other types for "Check a file" (DC-51).

    python -m tools.make_guard_samples              writes them to data/samples/guard/ (outside Git)

Each sample holds exactly one of the risky parts a check looks for, and nothing that runs: the DDE
link names Excel itself and a workbook, the network link points to a ".invalid" name (reserved, it
can never exist), the macro sheet is empty, and the "embedded object" is a line of text. The other
files are the same: the PDF "scripts" are one comment line, the launch action names a ".invalid" file,
the "programs" are the two letters MZ and a sentence (Windows cannot run them), the PowerShell script
is a comment. They are for the scanner only: there is no reason to open them.
"""
import io
import sys
import zipfile
import zlib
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


FAKE_PROGRAM = b"MZ RAN Guard test: the two letters of a Windows program, and nothing that can run"
SCRIPT = b"(// RAN Guard test: a comment, nothing runs)"


def pdf(*objects: bytes) -> bytes:
    """A small PDF of the given objects (1 is the catalogue), with its cross-reference table."""
    out, offsets = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    table = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, table)
    return bytes(out)


def stream(dictionary: bytes, content: bytes, compress: bool = True) -> bytes:
    data = zlib.compress(content) if compress else content
    extra = b" /Filter /FlateDecode" if compress else b""
    return b"<< %s /Length %d%s >>\nstream\n%s\nendstream" % (dictionary, len(data), extra, data)


PAGES = (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
         b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>",
         stream(b"", b"BT /F1 12 Tf 72 770 Td (RAN Guard test document) Tj ET"))


def package(*parts: tuple[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts:
            archive.writestr(name, content)
    return buffer.getvalue()


def file_samples() -> dict[str, bytes]:
    """File name -> content, for "Check a file" (tests/test_file_scan.py has the expected verdicts)."""
    catalogue = b"<< /Type /Catalog /Pages 2 0 R%s >>"
    return {
        "clean.pdf": pdf(catalogue % b"", *PAGES),
        "pdf_javascript.pdf": pdf(catalogue % b" /OpenAction 5 0 R", *PAGES, b"<< /S /JavaScript /JS " + SCRIPT + b" >>"),
        "pdf_hidden_script.pdf": pdf(catalogue % b" /OpenAction 6 0 R", *PAGES,       # inside a compressed object stream
                                     stream(b"/Type /ObjStm /N 1 /First 4",
                                            b"6 0 << /S /J#61vaScript /JS " + SCRIPT + b" >>")),
        "pdf_launch.pdf": pdf(catalogue % b" /OpenAction 5 0 R", *PAGES,
                              b"<< /S /Launch /F (ran-guard-test.invalid) >>"),
        "pdf_embedded_file.pdf": pdf(catalogue % b" /Names << /EmbeddedFiles << /Names [(note.txt) 5 0 R] >> >>",
                                     *PAGES, b"<< /Type /Filespec /F (note.txt) /EF << /F 6 0 R >> >>",
                                     stream(b"/Type /EmbeddedFile", b"RAN Guard test: plain text")),
        "rtf_object.rtf": b"{\\rtf1\\ansi RAN Guard test document{\\object\\objemb{\\*\\objdata 52414e}}}",
        "script.ps1": b"# RAN Guard test: a PowerShell comment, nothing runs\r\n",
        "disguised_program.pdf": FAKE_PROGRAM,
        "program_inside.zip": package(("readme.txt", b"RAN Guard test"), ("tool.exe", FAKE_PROGRAM)),
        "disguised_inside.zip": package(("invoice.pdf", FAKE_PROGRAM)),
        "archive_inside.zip": package(("inner.zip", package(("note.txt", b"RAN Guard test")))),
        "archive.7z": b"7z\xbc\xaf\x27\x1c" + b"RAN Guard test: the first bytes of a 7-Zip archive",
        "photo.jpg": b"\xff\xd8\xff\xe0" + b"RAN Guard test: the first bytes of a JPEG photo",
        "notes.txt": b"RAN Guard test: plain text\r\n",
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, content in {**samples(), **file_samples()}.items():
        (OUT / name).write_bytes(content)
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    sys.exit(main())
