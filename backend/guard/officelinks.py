"""Links inside an Office file, found in its parts and judged without being opened (phase 4, step 4.3;
T-45, SR-18). Called by guard/content.py for every part it unpacks, so the file is unpacked once and
within the same limits.

Where a link can be in an Office file (.docx, .xlsx, .pptx):
* relationships with TargetMode="External" in the package's .rels parts: a hyperlink (opened on a
  click), or a part the program loads by itself when the file opens (a template, a frame, an object,
  a picture): a remote template is how a document fetches code without any macro (template
  injection, MITRE ATT&CK T1221);
* a HYPERLINK formula in a worksheet, and a HYPERLINK field in a Word document.

Links to another workbook (externalLinkPath) are left to the content rule RAN_External_Workbook_Link,
and links to network shares are also found by RAN_Network_Share_Link.
"""
import html
import re
from dataclasses import dataclass

from defusedxml.ElementTree import fromstring

PKG = "{http://schemas.openxmlformats.org/package/2006/relationships}"
LOADED = {"attachedTemplate", "frame", "oleObject", "image", "subDocument", "audio", "video", "package"}
MAX_LINKS = 2000
FORMULA = re.compile(r'HYPERLINK\(\s*(?:"|&quot;)((?:(?!&quot;)[^"<])*)(?:"|&quot;)', re.IGNORECASE)
FIELD = re.compile(r'HYPERLINK\s+(?:"|&quot;)((?:(?!&quot;)[^"<])*)(?:"|&quot;)', re.IGNORECASE)


@dataclass(frozen=True)
class OfficeLink:
    target: str
    kind: str          # "hyperlink", "formula", "field", or "loads" (fetched when the file opens)


def links_in_part(name: str, data: bytes) -> list[OfficeLink]:
    lower = name.lower()
    if lower.endswith(".rels"):
        try:
            tree = fromstring(data)
        except Exception:                 # a damaged or hostile part: its links cannot be read
            return []
        found = []
        for rel in tree.iter(PKG + "Relationship"):
            if rel.get("TargetMode") != "External" or not rel.get("Target"):
                continue
            kind = rel.get("Type", "").rsplit("/", 1)[-1]
            if kind == "hyperlink":
                found.append(OfficeLink(rel.get("Target"), "hyperlink"))
            elif kind in LOADED:
                found.append(OfficeLink(rel.get("Target"), "loads"))
        return found[:MAX_LINKS]
    if lower.endswith(".xml") and ("/worksheets/" in lower or lower.startswith("word/")):
        text = data.decode("utf-8", errors="replace")
        pattern, kind = (FORMULA, "formula") if "/worksheets/" in lower else (FIELD, "field")
        return [OfficeLink(html.unescape(m.group(1)), kind) for m in pattern.finditer(text)][:MAX_LINKS]
    return []


def internet_shortcut(text: str) -> str | None:
    """The target of a Windows Internet shortcut (.url file): the URL= line of [InternetShortcut]."""
    found = re.search(r"^\s*URL\s*=\s*(.+?)\s*$", text, re.IGNORECASE | re.MULTILINE)
    return found.group(1) if found else None
