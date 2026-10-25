"""Check one department sheet as it is: POST /sheets/check (any file name, any layout).

The upload of the six RAN files (POST /datasets/upload) is strict on purpose: that data goes on
towards the trusted tables. This endpoint only checks a sheet against quality/sheet_rules.yaml and
answers with every problem and the row number Excel shows. Nothing is stored and nothing goes on.

Trust boundary TB-2: the file is untrusted.
* one file, .xlsx or .csv, whose content must match its name (an .xlsx is a ZIP package with a
  workbook and no macro part); anything else is refused with 415;
* at most 20 MB: the request size is checked before the body is read (UploadSizeLimit), and the
  workbook may not unpack to more than 200 MB (a zip bomb is refused before parsing, 413);
* parsed only with defusedxml, read-only, formulas read as text and never evaluated: a formula
  hidden in a data cell is reported (SG-01), not run;
* every link in it is checked without being opened (quality/links.py; SG-04 must not be opened,
  SG-05 check before opening), and the counts of both go into the audit chain;
* never written to disk; the log records who checked a sheet and the counts, never a value from
  it, and never the file name (text the uploader chose).
"""
import logging
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel

from app.auth import AuthContext
from app.authz import require
from app.responses import FORBIDDEN, INVALID, UNAUTHORIZED, ErrorMessage
from quality.analysis import analyse
from quality.sheets import MAX_BYTES, SEVERITIES, SheetError, check_rows, load_rules, read_bytes

router = APIRouter(prefix="/sheets", tags=["Sheet check"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

MAX_ISSUES = 1000                     # a page of problems; the counts always cover all of them
REFUSED = {413: {"model": ErrorMessage, "description": "File larger than 20 MB, or a workbook that unpacks too large"},
           415: {"model": ErrorMessage, "description": "Not an Excel (.xlsx) or CSV file, or a workbook with macros"}}


class RuleResult(BaseModel):
    rule_id: str
    name: str
    dimension: str
    severity: str
    issues: int
    action: str


class SkippedRule(BaseModel):
    rule_id: str
    name: str
    missing_columns: list[str]


class Problem(BaseModel):
    row: int                          # the row number Excel shows
    site: str
    rule_id: str
    severity: str
    column: str
    value: str
    problem: str


class ValueCount(BaseModel):
    value: str
    count: int


class NumberStats(BaseModel):
    min: float
    max: float
    mean: float
    median: float
    std: float


class Bin(BaseModel):
    start: float
    end: float
    count: int


class Period(BaseModel):
    period: str                       # YYYY-MM
    count: int


class ColumnProfile(BaseModel):
    name: str
    kind: str                         # number, date, text or empty
    filled: int
    empty: int
    empty_pct: float
    distinct: int
    unique: bool
    top_values: list[ValueCount]
    stats: NumberStats | None
    histogram: list[Bin]
    timeline: list[Period]
    earliest: str | None
    latest: str | None
    outliers: int


class ScorePart(BaseModel):
    name: str
    weight: float
    value: float                      # 0-100


class QualityScore(BaseModel):
    score: float                      # 0-100
    grade: str                        # Good, Fair or Poor
    capped: bool                      # the score says Good, but a High problem keeps it at Fair
    parts: list[ScorePart]


class RepeatedRow(BaseModel):
    row: int
    same_as: int


class RepeatedValue(BaseModel):
    value: str
    rows: list[int]


class RepeatedIdentifier(BaseModel):
    column: str
    values: int
    examples: list[RepeatedValue]


class Outlier(BaseModel):
    row: int
    column: str
    value: float
    side: str                         # low or high
    limit: float


class SheetAnalysis(BaseModel):
    quality: QualityScore
    kinds: dict[str, int]
    columns: list[ColumnProfile]
    duplicate_rows: int
    duplicate_examples: list[RepeatedRow]
    repeated_identifiers: list[RepeatedIdentifier]
    outliers_total: int
    outliers: list[Outlier]           # the furthest out first


class SheetCheckOut(BaseModel):
    rows: int
    columns: int
    recognised: int                   # columns the rules know by their heading
    rules_version: str
    rules_sha256: str
    by_severity: dict[str, int]
    issues_total: int
    rules: list[RuleResult]
    skipped: list[SkippedRule]
    issues: list[Problem]             # the first MAX_ISSUES, most severe first
    analysis: SheetAnalysis           # quality/analysis.py: columns, spread, score, repeats, outliers


@router.post("/check", response_model=SheetCheckOut, responses=REFUSED)
def check_sheet(file: UploadFile = File(description="One Excel (.xlsx) or CSV file, any name or layout, up to 20 MB"),
                current: AuthContext = Depends(require("datasets:upload"))) -> SheetCheckOut:
    """Check one sheet as it is with the sheet rules. The file is not stored."""
    data = file.file.read(MAX_BYTES + 1)                       # never more than the limit
    try:
        rules = load_rules()
        result = check_rows(read_bytes(data, Path(file.filename or "").suffix, keep_formulas=True), "", rules)
    except SheetError as error:
        security_log.warning("sheet_rejected status=%s username=%s", error.status, current.username)
        raise HTTPException(error.status, str(error)) from None
    issues = result["issues"]
    order = {s: n for n, s in enumerate(SEVERITIES)}
    counts = {s: sum(1 for i in issues if i.severity == s) for s in SEVERITIES}
    per_rule = {}
    for issue in issues:
        per_rule[issue.rule_id] = per_rule.get(issue.rule_id, 0) + 1
    security_log.info("sheet_checked rows=%s issues=%s high=%s links_blocked=%s links_to_check=%s username=%s",
                      result["rows"], len(issues), counts["High"], per_rule.get("SG-04", 0), per_rule.get("SG-05", 0),
                      current.username)
    return SheetCheckOut(
        rows=result["rows"], columns=result["columns"], recognised=result["matched"],
        rules_version=str(rules["version"]), rules_sha256=rules["sha256"], by_severity=counts,
        issues_total=len(issues),
        rules=[RuleResult(rule_id=r["id"], name=r["name"], dimension=r.get("dimension", ""), severity=r["severity"],
                          issues=per_rule.get(r["id"], 0), action=r["action"]) for r in result["ran"]],
        skipped=[SkippedRule(rule_id=rule_id, name=name, missing_columns=columns)
                 for rule_id, name, columns in result["skipped"]],
        issues=[Problem(row=i.row, site=i.site, rule_id=i.rule_id, severity=i.severity, column=i.column,
                        value=i.value, problem=i.message)
                for i in sorted(issues, key=lambda x: (order[x.severity], x.rule_id, x.row))[:MAX_ISSUES]],
        analysis=SheetAnalysis(**analyse(result)))
