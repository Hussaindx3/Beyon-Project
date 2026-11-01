"""What a PDF or a Rich Text (RTF) document could do when it is opened, read from its bytes without
opening, rendering or running anything (DC-51, threat model T-60).

    python -m guard.documents <file>       what is found, in the lab

PDF. A PDF is a set of numbered objects; most of them are compressed (FlateDecode), and since PDF 1.5
whole groups of objects are packed into one compressed "object stream". So the file is read as it is
AND every compressed stream is unpacked, within hard limits (a stream can be a "zip bomb", as in
guard/content.py), and the names below are looked for in both:
* /S /JavaScript, /JS     code the PDF reader runs; it can run as soon as the file opens;
* /S /Launch              an action that starts a program or opens another file on the computer;
* /EmbeddedFile, /EF      another file carried inside the PDF;
* /URI                    a web link, judged on its text like any other link (quality/links.py);
* /Encrypt                an encrypted PDF: its strings and streams cannot be read here.
Each is looked for with its value (/JS followed by its script or a reference), never as a bare word,
so the bytes of a photo cannot match by chance. Every stream is unpacked, pictures too: a stream of
objects can call itself a picture, and the reader may not care. A name can
be written with #xx codes (/J#61vaScript is /JavaScript): it is decoded before it is compared, as the
reader would.

RTF. Word opens Rich Text under a .doc name too. An embedded object (\\object, \\objdata) is how
RTF documents have carried programs and exploits (CVE-2017-11882, for example); HYPERLINK fields
are its links.

What this cannot see: a PDF's own encryption (reported, not broken), and what a script would do.
It finds where code or a program can be, not whether that code is harmful.
"""
import re
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from guard.officelinks import FIELD, MAX_LINKS, OfficeLink

MAX_FILE = 200 * 1024 ** 2         # bytes of the file read
MAX_STREAM = 50 * 1024 ** 2        # bytes unpacked from one stream
MAX_TOTAL = 200 * 1024 ** 2        # bytes unpacked from the whole file
MAX_STREAMS = 20000                # streams unpacked from one file
DELIMITER = rb"\s()<>\[\]{}/%"
ESCAPED_NAME = re.compile(rb"/[^" + DELIMITER + rb"]*#[0-9A-Fa-f]{2}[^" + DELIMITER + rb"]*")
REFERENCE = rb"(?:<<|[0-9]+\s+[0-9]+\s+R)"                 # a dictionary, or "12 0 R" (object 12)
FOUND = {
    "javascript": re.compile(rb"/S\s*/JavaScript\b|/JS\s*[(<0-9]|/JavaScript\s*" + REFERENCE),
    "launch": re.compile(rb"/S\s*/Launch\b"),
    "embedded": re.compile(rb"/Type\s*/EmbeddedFile\b|/EmbeddedFiles\s*" + REFERENCE + rb"|/EF\s*<<"),
    "encrypted": re.compile(rb"/Encrypt\s*" + REFERENCE),
}
URI = re.compile(rb"/URI\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)", re.DOTALL)
STREAM = re.compile(rb"(?<!end)stream\r?\n")
ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\"}
RTF_OBJECT = re.compile(rb"\\obj(?:ect|data|emb|link|autlink)(?![a-z])")


@dataclass
class DocumentResult:
    javascript: bool = False
    launch: bool = False
    embedded: bool = False
    encrypted: bool = False
    unchecked: bool = False            # not fully read: too large, or beyond the unpacking limits
    links: list = field(default_factory=list)       # OfficeLink, as for Office files


def _decode_names(data: bytes) -> bytes:
    """/J#61vaScript -> /JavaScript (only names that hold a #xx code are rewritten)."""
    return ESCAPED_NAME.sub(lambda m: re.sub(rb"#([0-9A-Fa-f]{2})", lambda h: bytes([int(h.group(1), 16)]),
                                             m.group(0)), data)


def _pdf_string(token: bytes) -> str:
    """A PDF string, (literal) or <hex>, as text."""
    if token.startswith(b"<"):
        digits = re.sub(rb"\s", b"", token[1:-1])
        raw = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
    else:
        raw = re.sub(rb"\\([0-7]{1,3}|.)",
                     lambda m: bytes([int(m.group(1), 8) & 0xFF]) if m.group(1)[:1].isdigit()
                     else ESCAPES.get(m.group(1), m.group(1)), token[1:-1], flags=re.DOTALL)
    if raw.startswith(b"\xfe\xff"):                                 # UTF-16 text, as PDFs write it
        return raw[2:].decode("utf-16-be", errors="replace")
    return raw.decode("latin-1")


def _look(data: bytes, result: DocumentResult) -> None:
    data = _decode_names(data)
    for name, pattern in FOUND.items():
        if not getattr(result, name) and pattern.search(data):
            setattr(result, name, True)
    for found in URI.finditer(data):
        if len(result.links) >= MAX_LINKS:
            break
        target = _pdf_string(found.group(1)).strip()
        if target:
            result.links.append(OfficeLink(target, "hyperlink"))


def check_pdf(path: Path) -> DocumentResult:
    result = DocumentResult()
    with open(path, "rb") as pdf:
        data = pdf.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        result.unchecked, data = True, data[:MAX_FILE]
    _look(data, result)                                              # 1. the file as it is
    budget, streams = MAX_TOTAL, 0                                   # 2. every compressed stream, unpacked
    for start in STREAM.finditer(data):
        end = data.find(b"endstream", start.end())
        if end < 0:
            break
        streams += 1
        if streams > MAX_STREAMS or budget <= 0:
            result.unchecked = True
            break
        unpack = zlib.decompressobj()
        try:
            unpacked = unpack.decompress(data[start.end():end], min(MAX_STREAM, budget))
        except zlib.error:
            continue                                                 # not compressed this way (an image, say)
        if unpack.unconsumed_tail:                                   # more than the limit would come out
            result.unchecked = True
        budget -= len(unpacked)
        _look(unpacked, result)
    if result.encrypted:
        result.links = []                                            # encrypted strings would be noise
    return result


def check_rtf(path: Path) -> DocumentResult:
    result = DocumentResult()
    with open(path, "rb") as rtf:
        data = rtf.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        result.unchecked, data = True, data[:MAX_FILE]
    result.embedded = bool(RTF_OBJECT.search(data))
    text = data.decode("latin-1")
    result.links = [OfficeLink(m.group(1), "field") for m in FIELD.finditer(text)][:MAX_LINKS]
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m guard.documents <file>")
        sys.exit(2)
    target = Path(sys.argv[1])
    with open(target, "rb") as head:
        rich_text = head.read(5) == b"{\\rtf"
    print((check_rtf if rich_text else check_pdf)(target))
