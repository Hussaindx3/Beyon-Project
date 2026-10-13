"""Check a department's site sheet as it is: the problems it reports are the sheet's own.

    python -m tools.check_site_sheet "C:\\Users\\me\\Documents\\Bahrain_Dummy_Site_Database.xlsx"

No conversion and nothing invented: the rules in quality/sheet_rules.yaml name the sheet's own
columns (Site ID (3G), Lat, Province, Owned/Rented/OLO ...) and every problem is reported with the
row number Excel shows, so it can be found and fixed in the file. A rule whose columns are not in
the sheet is skipped; three generic checks (SG-) run on any sheet. The report is printed and also
written as an Excel workbook (Summary and Issues) to data/sheet_check/.

The reading and the rules live in quality/sheets.py, shared with the API (POST /sheets/check)
and the dashboard's "Check a sheet" page. Security behaviour: the reading guards listed there
(.xlsx or .csv only, size, macros, zip bombs, defusedxml, formulas never evaluated); the rule file
is loaded with yaml.safe_load and refused if a rule is incomplete or unknown; the Excel report never
contains a live formula (text a spreadsheet would run gets a leading apostrophe); nothing leaves
this computer.
"""
import argparse
from collections import Counter
from pathlib import Path

from quality.sheets import SEVERITIES, SheetError, check_rows, load_rules, read_rows, summary_text  # noqa: F401


def check(path: Path, rules: dict | None = None) -> dict:
    return check_rows(read_rows(path, keep_formulas=True), path.name, rules)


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
    try:
        result = check(Path(args.source))
    except SheetError as error:
        raise SystemExit(str(error)) from None
    print(summary_text(result))
    print(f"\nReport written to {write_report(result, Path(args.out))}")


if __name__ == "__main__":
    main()
