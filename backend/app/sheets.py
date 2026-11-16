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

Department files (DC-55): the person names the department the sheet came from, chosen from a fixed list
(never typed, so no file or person name can reach the log), and the audit chain keeps that check's
summary: the department, the counts by severity and the quality score with its parts. GET /sheets/checks
lists those summaries for the Data quality page, so each department's file is seen with its own score,
not the monthly upload's. It reads only `sheet_checked` events and returns only their numbers.

A sheet with headings and no data rows is refused (422, DC-58): it has nothing to score, and listing it
would give its department a "Poor" score for a file with no data.
"""
import logging
import re
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.responses import FORBIDDEN, INVALID, UNAUTHORIZED, ErrorMessage
from app.schema import audit_event
from quality.analysis import SCORE_WEIGHTS, analyse
from quality.sheets import MAX_BYTES, SEVERITIES, SheetError, check_rows, load_rules, read_bytes

router = APIRouter(prefix="/sheets", tags=["Sheet check"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

MAX_ISSUES = 1000                     # a page of problems; the counts always cover all of them
# The sections of Beyon a sheet can come from (code in the log -> name on the page). A fixed list, so the log
# never holds text a person typed. The dashboard keeps the same list (dashboard/logic.py; a test compares them).
DEPARTMENTS = {"BSSCORE": "BSSCore", "RADIO_OM": "Radio O&M", "RNP": "RNP", "RAN_DEVELOPMENT": "RAN Development",
               "TMC": "TMC", "MPLS": "MPLS", "MOBILE_DATA": "Mobile Data", "VOICE_CORE": "Voice Core", "OSS": "OSS",
               "POWER_BUILDING": "Power and Building Services"}
DEPARTMENT_CODE = f"^({'|'.join(DEPARTMENTS)})$"
NO_DEPARTMENT = "none"                # a sheet checked without a department is logged, but not listed
NO_DATA_ROWS = "The sheet has headings but no data rows: there is nothing to check"
CHECKED = "sheet_checked"
FIELD = re.compile(r"(?:^| )([a-z_]+)=([^ ]*)")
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


class SheetCheckSummary(BaseModel):
    """One department's sheet as it was checked: numbers only, never the file, its name or a value from it."""
    event_id: int                     # the audit event that holds it
    checked_at: datetime
    checked_by: str
    department: str                   # the section's name
    rows: int
    issues: int
    high: int
    medium: int
    low: int
    review: int
    score: float                      # 0-100
    grade: str                        # Good, Fair or Poor
    parts: list[ScorePart]


@router.post("/check", response_model=SheetCheckOut, responses=REFUSED)
def check_sheet(file: UploadFile = File(description="One Excel (.xlsx) or CSV file, any name or layout, up to 20 MB"),
                department: str | None = Query(None, pattern=DEPARTMENT_CODE,
                                               description="The section the sheet comes from (one code of the list); "
                                                           "its score is then listed by GET /sheets/checks"),
                current: AuthContext = Depends(require("datasets:upload"))) -> SheetCheckOut:
    """Check one sheet as it is with the sheet rules. The file is not stored; with a department, the check's
    counts and score are listed under it on the Data quality page."""
    data = file.file.read(MAX_BYTES + 1)                       # never more than the limit
    try:
        rules = load_rules()
        result = check_rows(read_bytes(data, Path(file.filename or "").suffix, keep_formulas=True), "", rules)
        if not result["rows"]:                  # headings only: nothing to score, nothing to list under a department
            raise SheetError(NO_DATA_ROWS)
    except SheetError as error:
        security_log.warning("sheet_rejected status=%s username=%s", error.status, current.username)
        raise HTTPException(error.status, str(error)) from None
    issues = result["issues"]
    order = {s: n for n, s in enumerate(SEVERITIES)}
    counts = {s: sum(1 for i in issues if i.severity == s) for s in SEVERITIES}
    per_rule = {}
    for issue in issues:
        per_rule[issue.rule_id] = per_rule.get(issue.rule_id, 0) + 1
    analysis = analyse(result)
    quality = analysis["quality"]
    parts = {part["name"]: part["value"] for part in quality["parts"]}
    security_log.info("sheet_checked rows=%s issues=%s high=%s links_blocked=%s links_to_check=%s department=%s "
                      "medium=%s low=%s review=%s score=%.1f grade=%s completeness=%.1f validity=%.1f "
                      "uniqueness=%.1f plausibility=%.1f username=%s",
                      result["rows"], len(issues), counts["High"], per_rule.get("SG-04", 0), per_rule.get("SG-05", 0),
                      department or NO_DEPARTMENT, counts["Medium"], counts["Low"], counts["Review"], quality["score"],
                      quality["grade"], parts["completeness"], parts["validity"], parts["uniqueness"],
                      parts["plausibility"], current.username)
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
        analysis=SheetAnalysis(**analysis))


def summary_of(event_id: int, checked_at: datetime, username: str, message: str) -> SheetCheckSummary | None:
    """A department check from its audit event, or None (checked without a department, or before DC-55)."""
    fields = dict(FIELD.findall(message))
    if fields.get("department") not in DEPARTMENTS:
        return None
    try:
        return SheetCheckSummary(
            event_id=event_id, checked_at=checked_at, checked_by=username,
            department=DEPARTMENTS[fields["department"]], rows=int(fields["rows"]), issues=int(fields["issues"]),
            high=int(fields["high"]), medium=int(fields["medium"]), low=int(fields["low"]),
            review=int(fields["review"]), score=float(fields["score"]), grade=fields["grade"],
            parts=[ScorePart(name=name, weight=weight, value=float(fields[name]))
                   for name, weight in SCORE_WEIGHTS.items()])
    except (KeyError, ValueError):
        return None


@router.get("/checks", response_model=list[SheetCheckSummary])
def list_sheet_checks(department: str | None = Query(None, pattern=DEPARTMENT_CODE,
                                                     description="Only this section's sheets (one code of the list)"),
                      limit: int = Query(50, ge=1, le=200),
                      current: AuthContext = Depends(require("validation:read")),
                      conn: Connection = Depends(get_connection)) -> list[SheetCheckSummary]:
    """Department sheets checked on Check a sheet, newest first: each with its own score (Engineers, Analysts and
    Auditors, like validation results). Read from the audit chain's `sheet_checked` events; numbers only."""
    query = (select(audit_event.c.event_id, audit_event.c.occurred_at, audit_event.c.username, audit_event.c.message)
             .where(audit_event.c.event_type == CHECKED)
             .where(audit_event.c.message.contains(f" department={department} " if department else " department=",
                                                    autoescape=True))
             .where(~audit_event.c.message.contains(f" department={NO_DEPARTMENT} ", autoescape=True))
             .order_by(audit_event.c.event_id.desc()).limit(limit))
    found = (summary_of(*row) for row in conn.execute(query))
    return [summary for summary in found if summary is not None]
