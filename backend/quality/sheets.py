"""Reading a department's spreadsheet safely, and checking it as it is (quality/sheet_rules.yaml).

Used by the command-line tools (tools/import_site_list.py, tools/check_site_sheet.py) and by the API
(POST /sheets/check). A spreadsheet that comes from outside the project is untrusted input:
* only .xlsx (a format that cannot hold macros) or .csv, and the content must match the name: an
  .xlsx is a ZIP package with a workbook and no macro part, a .csv is UTF-8 text;
* at most 20 MB, 50,000 rows, 1,000,000 cells and 200 MB once unpacked (a "zip bomb" is refused
  before parsing; a workbook's own claim about its size is ignored);
* a workbook is parsed only with defusedxml (no XML entity expansion, no external entities),
  read-only, and a formula is never evaluated: its text, or its last saved value, is read;
* control characters are removed from values used by the rules; the original text is kept only to
  report it (a formula hidden in a data cell is a finding, SG-01);
* the work is bounded whatever the content: each row is reported at most once per distance rule,
  at most MAX_PAIRS distances are measured per rule, and a sheet with more than MAX_PROBLEMS
  problems is refused (thousands of rows at one spot cannot keep the server busy or fill its memory);
* every link in the sheet is checked without being opened (quality/links.py): links written in a
  cell, the target of a HYPERLINK formula and the links attached to cells (Insert > Link), read from
  the workbook's own parts with defusedxml. A dangerous link is SG-04, a link to check first SG-05.
"""
import csv
import hashlib
import io
import math
import posixpath
import re
import statistics
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

from quality.links import check_link, find_links, hyperlink_target

MAX_BYTES = 20 * 1024 * 1024
MAX_ROWS = 50_000
MAX_CELLS = 1_000_000           # rows x columns read (a 1,000-site sheet of 21 columns has about 21,000)
MAX_UNZIPPED = 200 * 1024 * 1024
MAX_PAIRS = 1_000_000           # distances measured per rule (a real sheet of 1,000 sites needs a few thousand)
MAX_PROBLEMS = 200_000          # more than this and the sheet is not in this layout at all
MAX_HYPERLINKS = 10_000         # links attached to cells that are read from one workbook
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class SheetError(ValueError):
    """The file cannot be read as a sheet; the message is safe to show (no value from the file).
    `status` is the HTTP answer the API gives: 415 wrong type, 413 too large, 422 unreadable."""

    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


def clean(value, limit: int = 200) -> str:
    """A value as safe text: no control characters, trimmed, at most `limit` characters."""
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return CONTROL.sub(" ", str(value)).strip()[:limit]


def read_rows(path: Path, keep_formulas: bool = False) -> list:
    """The sheet's rows as lists of cell values, header rows included. A formula is never evaluated:
    by default its last saved value is read, with keep_formulas its text (to report it)."""
    if path.stat().st_size > MAX_BYTES:
        raise SheetError(f"{path.name} is larger than {MAX_BYTES // 2**20} MB", 413)
    return read_bytes(path.read_bytes(), path.suffix, keep_formulas)


def kind_of(data: bytes, suffix: str) -> str:
    """'xlsx' or 'csv' when the name and the content agree, else SheetError."""
    suffix = suffix.lower()
    if suffix not in (".xlsx", ".csv"):
        raise SheetError("Only Excel (.xlsx) or CSV (.csv) files are accepted", 415)
    if len(data) > MAX_BYTES:
        raise SheetError(f"The file is larger than {MAX_BYTES // 2**20} MB", 413)
    if suffix == ".xlsx":
        if not data.startswith(b"PK\x03\x04"):
            raise SheetError("The file is named .xlsx but is not an Excel workbook", 415)
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as package:
                parts = package.infolist()
        except zipfile.BadZipFile:
            raise SheetError("The Excel workbook is damaged") from None
        names = {p.filename.lower() for p in parts}
        if "xl/workbook.xml" not in names:
            raise SheetError("The file is not an Excel workbook", 415)
        if any(name.endswith("vbaproject.bin") for name in names):
            raise SheetError("Workbooks with macros are not accepted", 415)
        if len(parts) > 10_000 or sum(p.file_size for p in parts) > MAX_UNZIPPED:
            raise SheetError("The workbook unpacks to more than 200 MB", 413)           # a zip bomb
        return "xlsx"
    if data.startswith(b"PK\x03\x04") or b"\x00" in data[:4096]:
        raise SheetError("The file is named .csv but is not text", 415)
    return "csv"


class Rows(list):
    """The rows of a sheet, and the links attached to its cells: (Excel row, column number from 0, target)."""
    hyperlinks: list = []


def read_bytes(data: bytes, suffix: str, keep_formulas: bool = False) -> list:
    if kind_of(data, suffix) == "csv":
        try:
            text_data = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise SheetError("The CSV file is not UTF-8 text (save it as CSV UTF-8)") from None
        rows = within_limits(csv.reader(io.StringIO(text_data, newline="")))
    else:
        try:
            import openpyxl
            from openpyxl.xml import DEFUSEDXML
        except ImportError:
            raise SheetError("Reading .xlsx needs openpyxl: pip install -r requirements.txt") from None
        if not DEFUSEDXML:              # fail closed: never parse an outside workbook without the XML guard
            raise SheetError("defusedxml is not installed: pip install -r requirements.txt")
        try:
            book = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=not keep_formulas)
        except Exception:                                   # any parser error: a damaged or hostile file
            raise SheetError("The Excel workbook cannot be read") from None
        try:
            sheet = book.worksheets[0]
            sheet.reset_dimensions()        # a forged size ("A1:XFD1048576") must not pad every row to 16,384 cells
            rows = within_limits(sheet.iter_rows(values_only=True))
        except SheetError:
            raise
        except Exception:
            raise SheetError("The Excel workbook cannot be read") from None
        finally:
            book.close()
        rows = Rows(rows)
        rows.hyperlinks = cell_hyperlinks(data)
    return rows


# --------------------------------------------------------------------------- links attached to cells

_MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_PKG = "{http://schemas.openxmlformats.org/package/2006/relationships}"


def _cell(ref: str) -> tuple[int, int] | None:
    """'B6' (or the first cell of 'B6:C7') as (row 6, column 1)."""
    found = re.match(r"([A-Za-z]{1,3})(\d{1,7})", ref or "")
    if not found:
        return None
    column = 0
    for letter in found.group(1).upper():
        column = column * 26 + ord(letter) - 64
    return int(found.group(2)), column - 1


def _relationships(package: zipfile.ZipFile, part: str) -> dict:
    """Id -> (target, external) of a part's relationships."""
    from defusedxml.ElementTree import fromstring
    folder, name = posixpath.split(part)
    rels = posixpath.join(folder, "_rels", name + ".rels")
    if rels not in package.namelist():
        return {}
    tree = fromstring(package.read(rels))
    return {r.get("Id"): (r.get("Target", ""), r.get("TargetMode") == "External") for r in tree.iter(_PKG + "Relationship")}


def cell_hyperlinks(data: bytes) -> list:
    """The links attached to the cells of the first worksheet (Insert > Link). Openpyxl does not read
    them in read-only mode, so they come from the workbook's own parts, parsed with defusedxml. A
    workbook that cannot be read this way gives no links here; its cells are still checked."""
    from defusedxml.ElementTree import fromstring, iterparse
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            workbook = fromstring(package.read("xl/workbook.xml"))
            first = next(workbook.iter(_MAIN + "sheet"), None)
            target, _ = _relationships(package, "xl/workbook.xml").get(first.get(_REL + "id") if first is not None
                                                                         else None, ("", False))
            if not target:
                return []
            part = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join("xl", target))
            links = _relationships(package, part)
            found = []
            with package.open(part) as sheet_xml:
                for _, element in iterparse(sheet_xml, events=("end",)):
                    if element.tag == _MAIN + "hyperlink":
                        where, (target, external) = _cell(element.get("ref")), links.get(element.get(_REL + "id"),
                                                                                           ("", False))
                        if where and external and target:
                            found.append((where[0], where[1], target))
                            if len(found) >= MAX_HYPERLINKS:
                                break
                    elif element.tag == _MAIN + "row":
                        element.clear()                       # keep memory flat on a large sheet
            return found
    except Exception:                                           # damaged or hostile parts: nothing extra to report
        return []


def within_limits(rows) -> list:
    """The rows, read one at a time and refused as soon as the sheet has too many rows or cells."""
    out, cells = [], 0
    for row in rows:
        row = list(row)
        while row and row[-1] in (None, ""):        # nothing after the last value
            row.pop()
        cells += len(row)
        if len(out) >= MAX_ROWS + 2:
            raise SheetError(f"More than {MAX_ROWS:,} rows: split the file")
        if cells > MAX_CELLS:
            raise SheetError(f"More than {MAX_CELLS:,} cells: split the file", 413)
        out.append(row)
    return out


def split_header(rows: list) -> tuple:
    """(headings, data rows, number of heading rows). A heading may continue on a second row whose
    first cell is empty (" site?" under "Is it a shared")."""
    if not rows:
        raise SheetError("The sheet is empty")
    headings = [clean(h) for h in rows[0]]
    body, header_rows = rows[1:], 1
    if body and not clean(body[0][0] if body[0] else ""):
        headings = [f"{h} {clean(c)}".strip() for h, c in zip(headings, list(body[0]) + [""] * len(headings))]
        body, header_rows = body[1:], 2
    return headings, body, header_rows



RULES_FILE = Path(__file__).resolve().parent / "sheet_rules.yaml"
SEVERITIES = ("High", "Medium", "Low", "Review")
NUMBER = re.compile(r"^[+-]?[0-9][0-9 .]*$")         # a signed number or a phone number, not a formula


@dataclass
class Issue:
    rule_id: str
    severity: str
    row: int            # the row number Excel shows
    site: str
    column: str
    value: str
    message: str


# --------------------------------------------------------------------------- rules

def load_rules(path: Path = RULES_FILE) -> dict:
    raw = path.read_bytes()
    rules = yaml.safe_load(raw)
    if not isinstance(rules, dict) or not isinstance(rules.get("columns"), dict):
        raise SheetError(f"{path.name}: no column list")
    for rule in rules.get("rules", []) + rules.get("generic", []):
        if not {"id", "name", "severity", "action"} <= set(rule) or rule["severity"] not in SEVERITIES:
            raise SheetError(f"{path.name}: rule {rule.get('id', '?')} is incomplete or has an unknown severity")
    for rule in rules.get("rules", []):
        if rule.get("check") not in CHECKS:
            raise SheetError(f"{path.name}: rule {rule['id']} has an unknown check '{rule.get('check')}'")
    rules["sha256"] = hashlib.sha256(raw).hexdigest()
    return rules


def text(value) -> str:
    return clean(value, 500)


def number(value):
    try:
        result = float(text(value))
        return result if math.isfinite(result) else None
    except ValueError:
        return None


def metres(lat1, lon1, lat2, lon2) -> float:
    """Distance on the earth's surface (haversine)."""
    r = 6_371_000
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


# Every check takes (sheet, params) and yields (row index, column key, message)

def check_required(sheet, p):
    for i, row in enumerate(sheet.rows):
        for key in p["fields"]:
            if key in sheet.col and not text(row[sheet.col[key]]):
                yield i, key, "is empty"


def check_unique(sheet, p):
    for key in p["fields"]:
        if key not in sheet.col:
            continue
        first = {}
        for i, row in enumerate(sheet.rows):
            value = text(row[sheet.col[key]])
            if not value:
                continue
            if value in first:
                yield i, key, f"same value as row {sheet.excel_row(first[value])}"
            else:
                first[value] = i


def check_pattern(sheet, p):
    regex = re.compile(p["regex"])
    for i, row in enumerate(sheet.rows):
        value = text(row[sheet.col[p["field"]]])
        if value and not regex.fullmatch(value):
            yield i, p["field"], f"does not follow the format {p['example']}"


def check_id_family(sheet, p):
    for i, row in enumerate(sheet.rows):
        found = re.fullmatch(r"([A-Za-z]+)([0-9]+)", text(row[sheet.col[p["base"]]]))
        if not found:
            continue
        for key, digit in p["derived"].items():
            if key not in sheet.col:
                continue
            expected = f"{found.group(1)}{digit}{found.group(2)}"
            value = text(row[sheet.col[key]])
            if value and value != expected:
                yield i, key, f"expected {expected} (from the 3G ID)"


def check_in_box(sheet, p):
    for i, row in enumerate(sheet.rows):
        lat, lon = row[sheet.col[p["lat"]]], row[sheet.col[p["lon"]]]
        if not text(lat) or not text(lon):
            continue                                      # an empty value is SH-01's
        la, lo = number(lat), number(lon)
        if la is None or lo is None:
            yield i, p["lat"] if la is None else p["lon"], "is not a number"
        elif not (p["min_lat"] <= la <= p["max_lat"] and p["min_lon"] <= lo <= p["max_lon"]):
            yield i, p["lat"], f"position {la:.6f}, {lo:.6f} is outside Bahrain"


def positions(sheet, p) -> list:
    out = []
    for i, row in enumerate(sheet.rows):
        la, lo = number(row[sheet.col[p["lat"]]]), number(row[sheet.col[p["lon"]]])
        if la is not None and lo is not None:
            out.append((i, la, lo))
    return out


def normalise(value) -> str:
    """'Saar Test Site 001' and 'SAAR-TEST-SITE-1' both become 'saartestsite1' (as VR-07)."""
    value = text(value)
    return "".join(ch for ch in value.lower() if ch.isalpha()) + "".join(ch for ch in value if ch.isdigit()).lstrip("0")


def check_nearby(sheet, p):
    """Each row within max_distance_m of an earlier row, reported once (with the closest such row);
    with same_any, only when one of those columns also matches once normalised (two different sites
    may well stand 50 m apart in a town). Rows are only compared with rows in the 3x3 grid cells
    around them that share the value, and at most MAX_PAIRS distances are measured."""
    limit, cell = p["max_distance_m"], 0.002          # about 200 m: neighbours are in the 3x3 cells around
    same = [k for k in p.get("same_any", []) if k in sheet.col]
    if p.get("same_any") and not same:
        return
    points = positions(sheet, p)
    keys = {i: [(k, normalise(sheet.rows[i][sheet.col[k]])) for k in same] for i, _, _ in points}
    grid = defaultdict(list)                          # (cell, column, value) -> rows; (cell,) without same_any
    for i, la, lo in points:
        gx, gy = int(la / cell), int(lo / cell)
        for key in ([(gx, gy, k, v) for k, v in keys[i] if v] if same else [(gx, gy)]):
            grid[key].append((i, la, lo))
    measured = 0
    for i, la, lo in points:
        gx, gy, closest = int(la / cell), int(lo / cell), None
        wanted = [(k, v) for k, v in keys[i] if v] if same else [None]
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for want in wanted:
                    for j, lb, lob in grid.get((gx + dx, gy + dy, *want) if want else (gx + dx, gy + dy), []):
                        if j >= i:
                            break                     # each cell lists rows in sheet order
                        measured += 1
                        if measured > MAX_PAIRS:
                            raise SheetError(f"Too many sites close together to compare (more than {MAX_PAIRS:,} "
                                             "pairs): check the coordinates, or split the file")
                        distance = metres(la, lo, lb, lob)
                        if distance <= limit and (closest is None or distance < closest[0]):
                            closest = (distance, j, want[0] if want else None)
        if closest:
            distance, j, column = closest
            why = f", same {sheet.heading(column)}" if column else ""
            yield i, p["lat"], f"{distance:.0f} m from row {sheet.excel_row(j)}{why}"


def check_town_outlier(sheet, p):
    towns = defaultdict(list)
    for i, la, lo in positions(sheet, p):
        parts = [part.strip() for part in text(sheet.rows[i][sheet.col[p["town_from"]]]).split(",")]
        if len(parts) >= abs(p["town_part"]):
            towns[parts[p["town_part"]]].append((i, la, lo))
    for town, members in towns.items():
        if len(members) < p["min_sites"]:
            continue
        mid_la, mid_lo = statistics.median(m[1] for m in members), statistics.median(m[2] for m in members)
        for i, la, lo in members:
            km = metres(la, lo, mid_la, mid_lo) / 1000
            if km > p["max_distance_km"]:
                yield i, p["lat"], f"{km:.1f} km from the other sites of {town}"


def check_allowed(sheet, p):
    for key, values in p["lists"].items():
        if key not in sheet.col:
            continue
        allowed = {str(v) for v in values}
        for i, row in enumerate(sheet.rows):
            value = text(row[sheet.col[key]])
            if value and value not in allowed:
                yield i, key, "is not in the agreed list"


def check_height(sheet, p):
    for i, row in enumerate(sheet.rows):
        value, structure = text(row[sheet.col[p["field"]]]), text(row[sheet.col[p["structure"]]])
        if not value:
            continue
        if value.upper() == p["none_value"].upper():
            if structure not in p["none_allowed_for"]:
                yield i, p["field"], f"N/A on a {structure or 'missing'} structure: a height is expected"
            continue
        metres_high = number(value)
        if metres_high is None:
            yield i, p["field"], "is not a number"
        elif not p["min_m"] <= metres_high <= p["max_m"]:
            yield i, p["field"], f"{metres_high:g} m is outside {p['min_m']}-{p['max_m']} m"


def check_conditional(sheet, p):
    when, then = p["when"], p["then"]
    for i, row in enumerate(sheet.rows):
        value = text(row[sheet.col[then["field"]]])
        if text(row[sheet.col[when["field"]]]) in when["in"] and value not in then["in"]:
            yield i, then["field"], (f"is '{value or 'empty'}' while {sheet.heading(when['field'])} is "
                                     f"'{text(row[sheet.col[when['field']]])}'")


def check_filled_when(sheet, p):
    when = p["when"]
    for i, row in enumerate(sheet.rows):
        other = text(row[sheet.col[when["field"]]])
        condition, filled = other in when["in"], bool(text(row[sheet.col[p["field"]]]))
        if condition != filled:
            state = "empty" if condition else "filled"
            yield i, p["field"], f"is {state} although {sheet.heading(when['field'])} is '{other}'"


def check_pairs(sheet, p):
    first, second = p["fields"]
    banned = {tuple(str(v) for v in pair) for pair in p["not_together"]}
    for i, row in enumerate(sheet.rows):
        pair = (text(row[sheet.col[first]]), text(row[sheet.col[second]]))
        if pair in banned:
            yield i, first, f"'{pair[0]}' together with {sheet.heading(second)} = '{pair[1]}'"


CHECKS = {"required": check_required, "unique": check_unique, "pattern": check_pattern,
          "id_family": check_id_family, "in_box": check_in_box, "nearby": check_nearby,
          "town_outlier": check_town_outlier, "allowed": check_allowed, "height": check_height,
          "conditional": check_conditional, "filled_when": check_filled_when, "pairs": check_pairs}


def needed_columns(rule: dict) -> set:
    """The column keys a rule reads (all must be in the sheet, except for the list-type checks)."""
    p, check = rule.get("params", {}), rule["check"]
    if check in ("required", "unique", "allowed"):
        return set()                                     # these check whichever of their columns exist
    keys = {p.get(k) for k in ("field", "base", "lat", "lon", "structure", "town_from")} | set(p.get("fields", []))
    for part in ("when", "then"):
        if part in p:
            keys.add(p[part]["field"])
    return {k for k in keys if k}


# --------------------------------------------------------------------------- the sheet

class Sheet:
    def __init__(self, rows: list, columns: dict):
        self.headings, body, self.header_rows = split_header(rows)
        width = len(self.headings)
        self.first_row = self.header_rows + 1
        self.rows, self.numbers = [], []
        for n, row in enumerate(body):
            row = list(row)[:width] + [None] * (width - len(row))
            if any(text(v) for v in row):                  # an empty row is not data
                self.rows.append(row)
                self.numbers.append(self.first_row + n)
        lowered = [h.lower() for h in self.headings]
        self.col = {}
        for key, start in columns.items():
            found = [i for i, h in enumerate(lowered) if h.startswith(start.lower())]
            if found:
                self.col[key] = found[0]

    def excel_row(self, index: int) -> int:
        return self.numbers[index]

    def heading(self, key: str) -> str:
        return self.headings[self.col[key]] if key in self.col else key


def generic_issues(sheet: Sheet):
    """(rule id, row index, column index, message) for the checks that need no column names, one at a time."""
    seen = {}
    for i, row in enumerate(sheet.rows):
        for c, value in enumerate(row):
            if not isinstance(value, str) or not value:
                continue
            stripped = value.lstrip(" ")
            if stripped[:1] in ("=", "@", "\t", "\r") or (stripped[:1] in ("+", "-") and not NUMBER.match(stripped)):
                yield "SG-01", i, c, "would run as a formula in a spreadsheet"
            elif value != value.strip() or CONTROL.search(value):
                yield "SG-02", i, c, "has spaces at the start or end, or invisible characters"
        key = tuple(text(v) for v in row)
        if key in seen:
            yield "SG-03", i, 0, f"repeats row {sheet.excel_row(seen[key])}"
        else:
            seen[key] = i


def _shown(link: str) -> str:
    """A link as it is shown in the report: without the user name and password it may carry."""
    return clean(re.sub(r"(?i)^([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1***@", link))


def link_issues(sheet: Sheet, hyperlinks: list):
    """(rule id, Excel row, column number, the link as shown, message) for every cell with a dangerous
    link (SG-04) or a link to check before opening it (SG-05); one issue per cell, the worst link."""
    def judged(excel_row, c, links, built=False):
        results = [(link, check_link(link)) for link in links]
        worst = next((x for x in results if x[1].verdict == "BLOCK"), None) or \
            next((x for x in results if x[1].verdict == "WARN"), None)
        if worst:
            link, result = worst
            rule = "SG-04" if result.verdict == "BLOCK" else "SG-05"
            what = "has a link that must not be opened" if rule == "SG-04" else "has a link to check before opening"
            return rule, excel_row, c, _shown(link), f"{what}: {result.text}"
        if built:
            return ("SG-05", excel_row, c, "", "has a link built by a formula: it cannot be checked without running "
                                               "the formula, which is never done")
        return None

    for i, row in enumerate(sheet.rows):
        for c, value in enumerate(row):
            if not isinstance(value, str) or not value:
                continue
            target = hyperlink_target(value)
            found = judged(sheet.excel_row(i), c, [target] if target else find_links(value), built=target == "")
            if found:
                yield found
    for excel_row, c, target in hyperlinks:
        found = judged(excel_row, c, [target])
        if found:
            yield found


def check_rows(raw: list, name: str, rules: dict | None = None) -> dict:
    """Run every rule on the rows of one sheet (header rows included)."""
    rules = rules or load_rules()
    sheet = Sheet(raw, rules["columns"])
    site_key = next((k for k in ("id_3g", "name") if k in sheet.col), None)

    def site(i):
        return text(sheet.rows[i][sheet.col[site_key]]) if site_key else ""

    issues, skipped, ran = [], [], []

    def add(issue: Issue) -> None:
        if len(issues) >= MAX_PROBLEMS:
            raise SheetError(f"More than {MAX_PROBLEMS:,} problems: this sheet is probably not in the agreed "
                             "layout (check its headings), or split it")
        issues.append(issue)

    for rule in rules.get("rules", []):
        missing = sorted(needed_columns(rule) - set(sheet.col))
        if missing:
            skipped.append((rule["id"], rule["name"], [rules["columns"][k] for k in missing]))
            continue
        ran.append(rule)
        for i, key, message in CHECKS[rule["check"]](sheet, rule.get("params", {})):
            value = text(sheet.rows[i][sheet.col[key]]) if key in sheet.col else ""
            add(Issue(rule["id"], rule["severity"], sheet.excel_row(i), site(i), sheet.heading(key), value,
                      f"{sheet.heading(key)} {message}"))
    generic = {g["id"]: g for g in rules.get("generic", [])}
    for rule_id, i, c, message in generic_issues(sheet):
        if rule_id in generic:
            add(Issue(rule_id, generic[rule_id]["severity"], sheet.excel_row(i), site(i),
                      sheet.headings[c], text(sheet.rows[i][c]), f"{sheet.headings[c]} {message}"))
    rows_at = {row: i for i, row in enumerate(sheet.numbers)}
    for rule_id, excel_row, c, shown, message in link_issues(sheet, getattr(raw, "hyperlinks", [])):
        if rule_id in generic:
            heading = sheet.headings[c] if c < len(sheet.headings) else f"Column {c + 1}"
            add(Issue(rule_id, generic[rule_id]["severity"], excel_row,
                      site(rows_at[excel_row]) if excel_row in rows_at else "", heading, shown, f"{heading} {message}"))
    ran += list(generic.values())
    return {"file": name, "rows": len(sheet.rows), "columns": len(sheet.headings),
            "matched": len(sheet.col), "rules": rules, "ran": ran, "skipped": skipped, "issues": issues,
            "sheet": sheet}


# --------------------------------------------------------------------------- output

def summary_text(result: dict, examples: int = 2) -> str:
    rules, issues = result["rules"], result["issues"]
    by_rule = defaultdict(list)
    for issue in issues:
        by_rule[issue.rule_id].append(issue)
    severity = Counter(i.severity for i in issues)
    lines = [f"Sheet check of {result['file']}: {result['rows']:,} rows, {result['columns']} columns "
             f"({result['matched']} recognised)",
             f"Rules: sheet_rules.yaml version {rules['version']} (sha256 {rules['sha256'][:12]})", "",
             "Result: " + ", ".join(f"{severity.get(s, 0)} {s}" for s in SEVERITIES)
             + "   (Review = two fields disagree; confirm their meaning with the data owner)", ""]
    for rule in result["ran"]:
        found = by_rule.get(rule["id"], [])
        lines.append(f"  {rule['id']}  {rule['name']:<62} {rule['severity']:<7} {len(found):>5}")
        for issue in found[:examples]:
            lines.append(f"          row {issue.row}  {issue.site}: {issue.message}"
                         + (f" ('{issue.value}')" if issue.value and issue.value not in issue.message else ""))
    for rule_id, name, columns in result["skipped"]:
        lines.append(f"  {rule_id}  {name:<62} skipped: no column {', '.join(columns)}")
    return "\n".join(lines)
