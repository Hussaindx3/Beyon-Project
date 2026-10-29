"""Analysis of one uploaded sheet, next to its rule check (POST /sheets/check).

For any sheet, whatever its layout, it measures:
* each column: what it holds (numbers, dates or text), how full it is, how many different values,
  the most frequent values, and for numbers min / max / mean / median / spread;
* how the values are spread: equal-width bins for numbers, a count per month for dates;
* repeated rows, and values repeated in a column that is otherwise unique (an identifier);
* values far from the rest of their column (Tukey's far-out fences: below Q1 - 3 IQR or above
  Q3 + 3 IQR), which are leads to check, not errors;
* one quality score out of 100, with the parts it is made of (see SCORE_WEIGHTS); a sheet with a
  High problem is graded Fair at best, whatever its score.

The work is linear in the size of the sheet, which quality.sheets already limits (50,000 rows,
1,000,000 cells), and every list it returns is capped. Values come back only to the person who
uploaded the file, cleaned (no control characters, at most VALUE_LIMIT characters), never evaluated.
"""
import math
import re
import statistics
from collections import Counter
from datetime import date, datetime

from quality.score import floor_to
from quality.sheets import clean, number, text

TOP_VALUES = 5            # most frequent values listed per column
BINS = 10                 # bins of a number histogram
MONTHS = 36               # most recent months of a date timeline
MAX_EXAMPLES = 50         # outliers, repeated rows and repeated identifiers listed (counts cover all)
KIND_SHARE = 0.9          # a column holds numbers (or dates) when 90% of its filled cells are
FAR_OUT = 3.0             # Tukey's far-out fence; 1.5 flags too much in skewed RAN data (heights, counts)
MIN_FOR_OUTLIERS = 8      # fewer values than this and quartiles mean little
KEY_SHARE = 0.95          # a column whose values are 95% different is treated as an identifier
VALUE_LIMIT = 60
SCORE_WEIGHTS = {"completeness": 0.35, "validity": 0.35, "uniqueness": 0.15, "plausibility": 0.15}
GRADES = ((90, "Good"), (75, "Fair"), (0, "Poor"))
SERIOUS = ("High", "Medium")      # problems that make a row invalid for the score

ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?$")
DMY_DATE = re.compile(r"^\d{1,2}/\d{1,2}/\d{4}$")


def as_date(value):
    """A date from a workbook date cell or from text such as 2026-10-14 or 14/10/2026; else None."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str):
        return None
    value = value.strip()
    try:
        if ISO_DATE.match(value):
            return date.fromisoformat(value[:10])
        if DMY_DATE.match(value):
            return datetime.strptime(value, "%d/%m/%Y").date()
    except ValueError:
        return None
    return None


def as_number(value):
    """A number from a numeric cell or numeric text; None for anything else (True/False are not numbers)."""
    if isinstance(value, bool) or isinstance(value, (datetime, date)):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else None
    return number(value)


def rounded(value: float) -> float:
    return round(value, 6)


def histogram(values: list) -> list:
    low, high = min(values), max(values)
    if low == high:
        return [{"start": rounded(low), "end": rounded(high), "count": len(values)}]
    width = (high - low) / BINS
    counts = [0] * BINS
    for v in values:
        counts[min(int((v - low) / width), BINS - 1)] += 1
    return [{"start": rounded(low + n * width), "end": rounded(low + (n + 1) * width), "count": c}
            for n, c in enumerate(counts)]


def fences(values: list):
    """(low, high) far-out fences, or None when the column is too short or has no spread."""
    if len(values) < MIN_FOR_OUTLIERS:
        return None
    q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
    spread = q3 - q1
    if spread == 0:
        return None
    return q1 - FAR_OUT * spread, q3 + FAR_OUT * spread


def profile_column(name: str, cells: list, row_numbers: list) -> tuple:
    """(profile, outliers) of one column; `cells` are its raw values, one per data row."""
    filled = [(row, value) for row, value in zip(row_numbers, cells) if text(value)]
    shown = Counter(clean(value, VALUE_LIMIT) for _, value in filled)
    column = {"name": name, "kind": "empty", "filled": len(filled), "empty": len(cells) - len(filled),
              "empty_pct": round(100 * (len(cells) - len(filled)) / len(cells), 2) if cells else 0.0,
              "distinct": len(shown), "unique": bool(filled) and len(shown) == len(filled) == len(cells),
              "top_values": [{"value": v, "count": n} for v, n in shown.most_common(TOP_VALUES)],
              "stats": None, "histogram": [], "timeline": [], "earliest": None, "latest": None, "outliers": 0}
    outliers = []
    if not filled:
        return column, outliers
    numbers = [(row, n) for row, n in ((row, as_number(v)) for row, v in filled) if n is not None]
    dates = [(row, d) for row, d in ((row, as_date(v)) for row, v in filled) if d is not None]
    if len(numbers) >= KIND_SHARE * len(filled):
        values = [n for _, n in numbers]
        column["kind"] = "number"
        column["stats"] = {"min": rounded(min(values)), "max": rounded(max(values)),
                           "mean": rounded(statistics.fmean(values)), "median": rounded(statistics.median(values)),
                           "std": rounded(statistics.pstdev(values))}
        column["histogram"] = histogram(values)
        limits = fences(values)
        if limits:
            outliers = [{"row": row, "column": name, "value": rounded(n), "side": "low" if n < limits[0] else "high",
                         "limit": rounded(limits[0] if n < limits[0] else limits[1])}
                        for row, n in numbers if not limits[0] <= n <= limits[1]]
    elif len(dates) >= KIND_SHARE * len(filled):
        values = sorted(d for _, d in dates)
        column["kind"] = "date"
        column["earliest"], column["latest"] = values[0].isoformat(), values[-1].isoformat()
        months = Counter(d.strftime("%Y-%m") for d in values)
        column["timeline"] = [{"period": p, "count": months[p]} for p in sorted(months)[-MONTHS:]]
    else:
        column["kind"] = "text"
    column["outliers"] = len(outliers)
    return column, outliers


def repeated_rows(rows: list, row_numbers: list) -> tuple:
    """(how many rows repeat an earlier row, first examples)."""
    first, examples, count = {}, [], 0
    for row, values in zip(row_numbers, rows):
        key = tuple(text(v) for v in values)
        if key in first:
            count += 1
            if len(examples) < MAX_EXAMPLES:
                examples.append({"row": row, "same_as": first[key]})
        else:
            first[key] = row
    return count, examples


def repeated_identifiers(columns: list, rows: list, row_numbers: list) -> list:
    """Values repeated in a column that is otherwise unique, which is how an identifier column looks."""
    found = []
    for c, column in enumerate(columns):
        if column["kind"] == "empty" or column["filled"] < 2 or column["distinct"] == column["filled"]:
            continue
        if column["distinct"] < KEY_SHARE * column["filled"]:
            continue
        where = {}
        for row, values in zip(row_numbers, rows):
            value = clean(values[c], VALUE_LIMIT)
            if value:
                where.setdefault(value, []).append(row)
        repeats = [(v, r) for v, r in where.items() if len(r) > 1]
        found.append({"column": column["name"], "values": len(repeats),
                      "examples": [{"value": v, "rows": r[:10]} for v, r in repeats[:MAX_EXAMPLES]]})
    return found


def score(parts: dict, high_problems: int) -> dict:
    """The weighted score and its grade. A sheet with a High problem is never Good, however few rows it
    touches: one wrong coordinate or a live formula is enough to stop it going on."""
    total = floor_to(100 * sum(SCORE_WEIGHTS[k] * parts[k] for k in SCORE_WEIGHTS), 1,
                     perfect=all(parts[k] >= 1 for k in SCORE_WEIGHTS))      # never rounded up to 100 (score.py)
    grade = next(label for floor, label in GRADES if total >= floor)
    capped = grade == "Good" and high_problems > 0
    return {"score": total, "grade": "Fair" if capped else grade, "capped": capped,
            "parts": [{"name": k, "weight": SCORE_WEIGHTS[k], "value": floor_to(100 * parts[k], 1, parts[k] >= 1)}
                      for k in SCORE_WEIGHTS]}


def analyse(result: dict) -> dict:
    """The analysis of a sheet already checked by quality.sheets.check_rows (its result dict)."""
    sheet, issues = result["sheet"], result["issues"]
    rows, row_numbers, width = sheet.rows, sheet.numbers, len(sheet.headings)
    columns, outliers = [], []
    for c, name in enumerate(sheet.headings):
        column, found = profile_column(name or f"Column {c + 1}", [r[c] for r in rows], row_numbers)
        columns.append(column)
        outliers += found
    duplicates, duplicate_examples = repeated_rows(rows, row_numbers)
    numeric_cells = sum(col["filled"] for col in columns if col["kind"] == "number")
    invalid_rows = {i.row for i in issues if i.severity in SERIOUS}
    cells = len(rows) * width
    parts = {"completeness": sum(col["filled"] for col in columns) / cells if cells else 0.0,
             "validity": 1 - len(invalid_rows) / len(rows) if rows else 0.0,
             "uniqueness": 1 - duplicates / len(rows) if rows else 0.0,
             "plausibility": 1 - len(outliers) / numeric_cells if numeric_cells else 1.0}
    outliers.sort(key=lambda o: abs(o["value"] - o["limit"]), reverse=True)
    return {"quality": score(parts, sum(1 for i in issues if i.severity == "High")),
            "kinds": dict(Counter(col["kind"] for col in columns)),
            "columns": columns,
            "duplicate_rows": duplicates,
            "duplicate_examples": duplicate_examples,
            "repeated_identifiers": repeated_identifiers(columns, rows, row_numbers),
            "outliers_total": len(outliers),
            "outliers": outliers[:MAX_EXAMPLES]}
