"""The files for the session with RAN engineers (docs/uat_plan.md, EM-11).

    python -m tools.make_uat_files "C:\\Users\\me\\Documents\\Bahrain_Dummy_Site_Database.xlsx"

Writes to data/uat/ (outside Git):

* uat_edited_copy.xlsx: the department's dummy sheet with six cells changed, each giving one known
  problem (task T2): an empty province, a site name used twice, a position outside Bahrain, a formula
  in a text cell, a link to a network share and a link to an IP address without encryption;
* answer_key.md: for the student only, never shown to a participant: for each change the Excel row, the
  column, what was changed, the rule the check must report and the fix a participant should name.

The original file is only read. The tool checks its own result with the same sheet check as the
dashboard: the edited copy must show the original problems, the six planted ones and nothing else, or no
file is kept. Every change is harmless: the links point at a name that can never exist (.invalid) and
at the address reserved for documentation (192.0.2.10), and the formula is a sum. Rows are chosen among
those without a problem of their own, the same ones every time.
"""
import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

from openpyxl import load_workbook

from tools.check_site_sheet import check

OUT = Path("data/uat")
SHARE_LINK = "file://fileserver.lab.invalid/ran/site_photos.xlsx"
HTTP_LINK = "http://192.0.2.10/site-photos"


@dataclass(frozen=True)
class Plant:
    rule: str             # what the sheet check must report
    column: str           # start of the column heading, as in quality/sheet_rules.yaml
    change: str           # what is done to the cell (shown in the answer key)
    fix: str              # what a participant should say
    also: tuple = ()      # further rules the same change may raise on the same row


PLANTS = [
    Plant("SH-01", "province", "emptied", "Fill in the province from the site file"),
    Plant("SH-02", "site name", "given the name of an earlier site", "Give this site its own name, or keep one row",
          also=("SH-06",)),
    Plant("SH-05", "lat", "first two digits swapped (26.x became 62.x)", "Correct the latitude: the digits were swapped",
          also=("SH-07",)),
    Plant("SG-01", "tag no", "replaced by the formula =1+2", "Remove the formula and enter the tag number as text"),
    Plant("SG-04", "site name", f"a link attached to the cell: {SHARE_LINK}",
          "Remove the link (it opens a network share); do not click it; tell IT security"),
    Plant("SG-05", "tag no", f"a link attached to the cell: {HTTP_LINK}",
          "Check where it leads before anyone opens it (not encrypted, an IP address)"),
]


class Problem(Exception):
    pass


def headings(sheet) -> tuple[dict, int]:
    """{lower-case heading: column number} and the first data row (after the two header rows)."""
    names = {str(cell.value).strip().lower(): cell.column for cell in sheet[1] if cell.value}
    first = 2
    while first <= sheet.max_row and sheet.cell(first, 1).value in (None, ""):
        first += 1                                       # the heading continues on the next row
    return names, first


def column(names: dict, start: str) -> int:
    found = [c for name, c in names.items() if name.startswith(start)]
    if not found:
        raise Problem(f"No column starting with '{start}': is this the department's dummy sheet?")
    return found[0]


def choose_rows(first: int, last: int, busy: set, count: int) -> list:
    """`count` rows without a problem of their own, spread over the sheet."""
    free = [r for r in range(first, last + 1) if r not in busy]
    if len(free) < count * 2:
        raise Problem("Not enough rows without a problem of their own")
    step = len(free) // (count + 1)
    return [free[step * (n + 1)] for n in range(count)]


def plant(sheet, names: dict, plants: list, rows: list, source_row: int) -> list:
    """Makes each change; returns (plant, Excel row) pairs."""
    done = []
    for item, row in zip(plants, rows):
        cell = sheet.cell(row, column(names, item.column))
        if item.rule == "SH-01":
            cell.value = None
        elif item.rule == "SH-02":
            cell.value = sheet.cell(source_row, cell.column).value
        elif item.rule == "SH-05":
            value = f"{float(cell.value):.6f}"
            cell.value = float(value[1] + value[0] + value[2:])
        elif item.rule == "SG-01":
            cell.value = "=1+2"
        elif item.rule == "SG-04":
            cell.hyperlink = SHARE_LINK
        elif item.rule == "SG-05":
            cell.hyperlink = HTTP_LINK
        done.append((item, row))
    return done


def verify(before: list, after: list, planted: list) -> list:
    """The new problems must be exactly the planted ones (and what each may also raise on its row)."""
    old = {(i.rule_id, i.row, i.column) for i in before}
    new = [i for i in after if (i.rule_id, i.row, i.column) not in old]
    allowed = {(item.rule, row) for item, row in planted} | {(rule, row) for item, row in planted for rule in item.also}
    unexpected = [f"{i.rule_id} row {i.row}" for i in new if (i.rule_id, i.row) not in allowed]
    missing = [f"{item.rule} row {row}" for item, row in planted
               if not any(i.rule_id == item.rule and i.row == row for i in new)]
    if unexpected or missing:
        raise Problem(f"The edited copy does not give the expected problems: missing {missing}, "
                      f"unexpected {unexpected}")
    return new


def answer_key(source: Path, planted: list, new: list) -> str:
    lines = ["# Answer key: task T2 (for the student only; never shown to a participant)", "",
             f"Made from `{source.name}` by `python -m tools.make_uat_files`. The edited copy shows the "
             f"original problems and these {len(planted)} more ({len(new)} lines in the report):", "",
             "| Excel row | Column | What was changed | Rule | Severity | The fix a participant should name |",
             "|---|---|---|---|---|---|"]
    for item, row in planted:
        found = next(i for i in new if i.rule_id == item.rule and i.row == row)
        extra = [i.rule_id for i in new if i.row == row and i.rule_id in item.also]
        rule = item.rule + (f" (and {', '.join(extra)})" if extra else "")
        lines.append(f"| {row} | {found.column} | {item.change} | {rule} | {found.severity} | {item.fix} |")
    lines += ["", "A participant who names the problem and a reasonable fix for a row counts as found it. Note "
              "anything they could not find or did not understand; that is the result, not a mistake of theirs.", ""]
    return "\n".join(lines)


def make(source: Path, out: Path = OUT) -> tuple[Path, Path, list]:
    before = check(source)["issues"]
    book = load_workbook(source)
    sheet = book.worksheets[0]
    names, first = headings(sheet)
    busy = {i.row for i in before}
    rows = choose_rows(first, sheet.max_row, busy, len(PLANTS) + 1)
    source_row, rows = rows[0], rows[1:]             # SH-02 copies the name of an earlier, clean row
    planted = plant(sheet, names, PLANTS, rows, source_row)
    out.mkdir(parents=True, exist_ok=True)
    edited, key = out / "uat_edited_copy.xlsx", out / "answer_key.md"
    book.save(edited)
    try:
        new = verify(before, check(edited)["issues"], planted)
    except Problem:
        edited.unlink(missing_ok=True)
        raise
    key.write_text(answer_key(source, planted, new), encoding="utf-8")
    return edited, key, planted


def main() -> int:
    parser = argparse.ArgumentParser(description="Make the edited copy and the answer key for the UAT session")
    parser.add_argument("sheet", type=Path, help="the department's dummy sheet (.xlsx), only read")
    args = parser.parse_args()
    if not args.sheet.is_file():
        print(f"Not found: {args.sheet}")
        return 2
    try:
        edited, key, planted = make(args.sheet)
    except Problem as problem:
        print(f"Nothing kept: {problem}")
        return 1
    print(f"Wrote {edited} ({len(planted)} cells changed, checked with the sheet check)")
    print(f"Wrote {key} (for you only: do not show it to a participant)")
    for item, row in planted:
        print(f"  row {row}: {item.rule} ({item.change.split(':')[0]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
