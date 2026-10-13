"""Check a department's site sheet as it is: the problems it reports are the sheet's own.

    python -m tools.check_site_sheet "C:\\Users\\me\\Documents\\Bahrain_Dummy_Site_Database.xlsx"

No conversion and nothing invented: the rules in quality/sheet_rules.yaml name the sheet's own
columns (Site ID (3G), Lat, Province, Owned/Rented/OLO ...) and every problem is reported with the
row number Excel shows, so it can be found and fixed in the file. A rule whose columns are not in
the sheet is skipped; three generic checks (SG-) run on any sheet. The report is printed and also
written as an Excel workbook (Summary and Issues) to data/sheet_check/.

Security behaviour (the workbook comes from outside the project, so it is untrusted input):
* read with the importer's guards: .xlsx or .csv only, at most 20 MB and 100,000 rows, parsed only
  with defusedxml; formulas are read as their text and never evaluated, so a formula hidden in a
  data cell is reported (SG-01, CSV/formula injection) instead of being run;
* the rule file is loaded with yaml.safe_load and refused if a rule is incomplete or unknown;
* the Excel report never contains a live formula: text that a spreadsheet would run is written with
  a leading apostrophe; nothing leaves this computer.
"""
import argparse
import hashlib
import math
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

from tools.import_site_list import CONTROL, clean, read_rows, split_header

RULES_FILE = Path(__file__).resolve().parent.parent / "quality" / "sheet_rules.yaml"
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
        raise SystemExit(f"{path.name}: no column list")
    for rule in rules.get("rules", []) + rules.get("generic", []):
        if not {"id", "name", "severity", "action"} <= set(rule) or rule["severity"] not in SEVERITIES:
            raise SystemExit(f"{path.name}: rule {rule.get('id', '?')} is incomplete or has an unknown severity")
    for rule in rules.get("rules", []):
        if rule.get("check") not in CHECKS:
            raise SystemExit(f"{path.name}: rule {rule['id']} has an unknown check '{rule.get('check')}'")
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
    """Rows within max_distance_m of an earlier row; with same_any, only when one of those columns
    also matches once normalised (two different sites may well stand 50 m apart in a town)."""
    limit, cell = p["max_distance_m"], 0.002          # about 200 m: neighbours are in the 3x3 cells around
    same = [k for k in p.get("same_any", []) if k in sheet.col]
    if p.get("same_any") and not same:
        return
    grid = defaultdict(list)
    for i, la, lo in positions(sheet, p):
        grid[(int(la / cell), int(lo / cell))].append((i, la, lo))
    for (gx, gy), members in grid.items():
        for i, la, lo in members:
            for dx in (-1, 0, 1):
                for dy in (-1, 0, 1):
                    for j, lb, lob in grid.get((gx + dx, gy + dy), []):
                        if j >= i or metres(la, lo, lb, lob) > limit:
                            continue
                        matching = [k for k in same
                                    if normalise(sheet.rows[i][sheet.col[k]])
                                    == normalise(sheet.rows[j][sheet.col[k]]) != ""]
                        if same and not matching:
                            continue
                        why = f", same {sheet.heading(matching[0])}" if matching else ""
                        yield i, p["lat"], f"{metres(la, lo, lb, lob):.0f} m from row {sheet.excel_row(j)}{why}"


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


def generic_issues(sheet: Sheet) -> list:
    """(rule id, row index, column index, message) for the checks that need no column names."""
    found, seen = [], {}
    for i, row in enumerate(sheet.rows):
        for c, value in enumerate(row):
            if not isinstance(value, str) or not value:
                continue
            stripped = value.lstrip(" ")
            if stripped[:1] in ("=", "@", "\t", "\r") or (stripped[:1] in ("+", "-") and not NUMBER.match(stripped)):
                found.append(("SG-01", i, c, "would run as a formula in a spreadsheet"))
            elif value != value.strip() or CONTROL.search(value):
                found.append(("SG-02", i, c, "has spaces at the start or end, or invisible characters"))
        key = tuple(text(v) for v in row)
        if key in seen:
            found.append(("SG-03", i, 0, f"repeats row {sheet.excel_row(seen[key])}"))
        else:
            seen[key] = i
    return found


def check(path: Path, rules: dict | None = None) -> dict:
    rules = rules or load_rules()
    raw = read_rows(path, keep_formulas=True)
    sheet = Sheet(raw, rules["columns"])
    site_key = next((k for k in ("id_3g", "name") if k in sheet.col), None)

    def site(i):
        return text(sheet.rows[i][sheet.col[site_key]]) if site_key else ""

    issues, skipped, ran = [], [], []
    for rule in rules.get("rules", []):
        missing = sorted(needed_columns(rule) - set(sheet.col))
        if missing:
            skipped.append((rule["id"], rule["name"], [rules["columns"][k] for k in missing]))
            continue
        ran.append(rule)
        for i, key, message in CHECKS[rule["check"]](sheet, rule.get("params", {})):
            issues.append(Issue(rule["id"], rule["severity"], sheet.excel_row(i), site(i), sheet.heading(key),
                                text(sheet.rows[i][sheet.col[key]]) if key in sheet.col else "",
                                f"{sheet.heading(key)} {message}"))
    generic = {g["id"]: g for g in rules.get("generic", [])}
    for rule_id, i, c, message in generic_issues(sheet):
        if rule_id in generic:
            issues.append(Issue(rule_id, generic[rule_id]["severity"], sheet.excel_row(i), site(i),
                                sheet.headings[c], text(sheet.rows[i][c]), f"{sheet.headings[c]} {message}"))
    ran += list(generic.values())
    return {"file": path.name, "rows": len(sheet.rows), "columns": len(sheet.headings),
            "matched": len(sheet.col), "rules": rules, "ran": ran, "skipped": skipped, "issues": issues}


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


def safe_cell(value):
    """Text a spreadsheet would run as a formula is written as text (leading apostrophe)."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_report(result: dict, out: Path) -> Path:
    import openpyxl
    from openpyxl.styles import Font
    book = openpyxl.Workbook()
    summary = book.active
    summary.title = "Summary"
    counts = Counter(i.rule_id for i in result["issues"])
    summary.append(["Rule", "Name", "Dimension", "Severity", "Issues", "What to do"])
    for rule in result["ran"]:
        summary.append([rule["id"], rule["name"], rule.get("dimension", ""), rule["severity"],
                        counts.get(rule["id"], 0), rule["action"]])
    for rule_id, name, columns in result["skipped"]:
        summary.append([rule_id, name, "", "skipped", "", f"column not in the sheet: {', '.join(columns)}"])
    detail = book.create_sheet("Issues")
    detail.append(["Excel row", "Site", "Rule", "Severity", "Column", "Value", "Problem"])
    order = {s: n for n, s in enumerate(SEVERITIES)}
    for issue in sorted(result["issues"], key=lambda x: (order[x.severity], x.rule_id, x.row)):
        detail.append([issue.row, safe_cell(issue.site), issue.rule_id, issue.severity, safe_cell(issue.column),
                       safe_cell(issue.value), safe_cell(issue.message)])
    for ws, widths in ((summary, [8, 62, 14, 10, 8, 90]), (detail, [10, 12, 8, 10, 28, 24, 90])):
        for cell in ws[1]:
            cell.font = Font(bold=True)
        for n, width in enumerate(widths):
            ws.column_dimensions[chr(65 + n)].width = width
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{Path(result['file']).stem}_check.xlsx"
    book.save(path)
    return path


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Check a department's site sheet as it is.")
    parser.add_argument("source", help="the sheet (.xlsx or .csv)")
    parser.add_argument("--out", default="data/sheet_check",
                        help="folder for the Excel report (default: data/sheet_check)")
    args = parser.parse_args(argv)
    result = check(Path(args.source))
    print(summary_text(result))
    print(f"\nReport written to {write_report(result, Path(args.out))}")


if __name__ == "__main__":
    main()
