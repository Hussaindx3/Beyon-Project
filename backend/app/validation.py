"""Validation runs (FR-02, FR-03): check a stored batch with the rule catalogue.

A run reads one batch from the staging area, applies every enabled rule from
quality/rule_catalogue.yaml and stores each issue. The run records who started
it, the reference date, and the catalogue version and SHA-256 fingerprint, so
every result can be traced to the exact rules that produced it.

With "apply_corrections": true, the approved corrections for the batch are laid
over the raw data first (staging itself never changes), so the run shows what
is left after cleaning: the "after" figures for EM-01 to EM-03. With "if_any"
(the dashboard's Deep check), the API itself decides: corrected when the batch
has approved corrections, raw when it has none, whoever asks (DC-46).

Runs are append-only for the API (INSERT and SELECT only). Issues can later
change only their status, through the correction workflow.
"""
import logging
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, insert, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.field_crypto import DecryptionError, decrypt_correction, decrypt_row
from app.integrity import Status, statuses_on_read
from app.masking import mask
from app.params import Id, MAX_ID, MAX_OFFSET
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, TAMPERED, UNAUTHORIZED, UNAVAILABLE
from app.permissions import ANALYST
from app.schema import (RAN_COLUMNS, core_tables, correction_request, load_batch, staging_tables, validation_issue,
                        validation_run)
from quality.corrections import apply_corrections

apply_corrections_to = apply_corrections        # create_run's parameter has the same name
from quality.publish import plan_publication
from quality.engine import PRIMARY_KEY, CatalogueError, load_catalogue, validate
from quality.score import by_region, clean_pct, run_score

router = APIRouter(prefix="/validation", tags=["Validation"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")
logger = logging.getLogger("ran_api")


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batch_id: int = Field(gt=0, le=MAX_ID)
    apply_corrections: bool | Literal["if_any"] = Field(
        False, description='true: check the data with its approved corrections applied. "if_any": with them only when '
                           'the batch has some, decided here, the same for every role (the Deep check; DC-46)')


class RunSummary(BaseModel):
    run_id: int
    batch_id: int
    started_by: str
    as_of: str
    catalogue_version: str
    catalogue_sha256: str
    issue_count: int
    kind: str = "raw"
    corrections_applied: int = 0
    by_rule: dict[str, int] = {}
    by_severity: dict[str, int] = {}


class IssueOut(BaseModel):
    issue_id: int
    rule_id: str
    rule_name: str
    severity: str
    dimension: str
    table_name: str
    record_id: str
    field: str
    message: str
    action: str
    related_id: str
    status: str
    blocks_publication: bool | None = None   # does its rule hold the record back at publication (catalogue in use
                                             # now)? None if the rule is no longer in it. Severity does not say this.


ISSUE_COLUMNS = [k for k in IssueOut.model_fields if k != "blocks_publication"]     # what the table holds


def _rule_blocks(catalogue=None) -> dict:
    """{rule ID: blocks publication} from the catalogue in use now; empty if it cannot be read."""
    try:
        catalogue = catalogue or load_catalogue()
    except CatalogueError:
        return {}
    return {rule.id: rule.blocks_publication for rule in catalogue.rules}


def _issue_out(row, blocks: dict) -> IssueOut:
    return IssueOut(**{k: row[k] for k in ISSUE_COLUMNS}, blocks_publication=blocks.get(row["rule_id"]))


class IssuePage(BaseModel):
    run_id: int
    total: int
    limit: int
    offset: int
    items: list[IssueOut]


class IssueRule(BaseModel):
    rule_id: str
    name: str
    dimension: str
    severity: str
    blocks_publication: bool | None     # from the catalogue in use now; None if the rule is no longer in it
    action: str
    catalogue_version: str | None


class IssueCorrection(BaseModel):
    request_id: int
    status: str
    action: str
    field: str
    proposed_by: str
    decided_by: str | None


class IssueDetail(BaseModel):
    run_id: int
    batch_id: int
    run_kind: str
    issue: IssueOut
    rule: IssueRule
    record: dict[str, str | None] | None      # as uploaded in this batch, sensitive fields masked for the role
    copies: int                               # records with this ID in the upload (more than 1: a duplicate)
    trusted: dict[str, str | None] | None     # the same ID in the trusted data now, masked; None: not published
    trusted_integrity: Status | None          # that record checked against its seal
    same_record: list[IssueOut]               # the other issues on this record in this run
    corrections: list[IssueCorrection]        # corrections of this record in this upload (an Analyst: own only)


def _summary(conn: Connection, run) -> RunSummary:
    counts = conn.execute(select(validation_issue.c.rule_id, validation_issue.c.severity, func.count())
                          .where(validation_issue.c.run_id == run["run_id"])
                          .group_by(validation_issue.c.rule_id, validation_issue.c.severity)).all()
    by_rule, by_severity = Counter(), Counter()
    for rule_id, severity, count in counts:
        by_rule[rule_id] += count
        by_severity[severity] += count
    return RunSummary(run_id=run["run_id"], batch_id=run["batch_id"], started_by=run["started_by"],
                      as_of=str(run["as_of"]), catalogue_version=run["catalogue_version"],
                      catalogue_sha256=run["catalogue_sha256"], issue_count=run["issue_count"],
                      kind=run["kind"], corrections_applied=run["corrections_applied"],
                      by_rule=dict(sorted(by_rule.items())), by_severity=dict(by_severity))


def _get_run(conn: Connection, run_id: int):
    run = conn.execute(select(validation_run).where(validation_run.c.run_id == run_id)).mappings().first()
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Validation run not found")
    return run


STORED_DATA_REJECTED = "Stored data of this dataset failed an integrity check; nothing was processed"


def unreadable(source: str, table: str, record_id, batch_id) -> HTTPException:
    """An encrypted value was changed, moved or replaced with clear text in the database (log it, stop)."""
    security_log.warning("encrypted_value_rejected source=%s table=%s record=%s batch=%s",
                         source, table, record_id, batch_id)
    return HTTPException(status.HTTP_409_CONFLICT, STORED_DATA_REJECTED)


def read_batch(conn: Connection, batch_id: int) -> dict:
    """All rows of one batch, per table, in load order (text or None; sensitive fields decrypted)."""
    tables = {}
    for name, columns in RAN_COLUMNS.items():
        table = staging_tables[name]
        rows = conn.execute(select(*[table.c[col] for col in columns])
                            .where(table.c.batch_id == batch_id).order_by(table.c.row_id)).mappings()
        tables[name] = []
        for row in rows:
            try:
                tables[name].append(decrypt_row(name, dict(row), "staging", batch_id))
            except DecryptionError:
                raise unreadable("staging", name, row[columns[0]], batch_id) from None
    return tables


def approved_corrections(conn: Connection, batch_id: int) -> list:
    """Approved corrections of a batch, in the order they were approved (sensitive values decrypted)."""
    rows = conn.execute(select(correction_request)
                        .where(correction_request.c.batch_id == batch_id, correction_request.c.status == "approved")
                        .order_by(correction_request.c.decided_at, correction_request.c.request_id)).mappings()
    found = []
    for row in rows:
        try:
            found.append(decrypt_correction(row))
        except DecryptionError:
            raise unreadable("correction", row["table_name"], row["request_id"], batch_id) from None
    return found


class QuickCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batch_id: int = Field(gt=0, le=MAX_ID, description="The upload to check quickly")


class QuickTable(BaseModel):
    table: str
    would_publish: int
    would_hold_back: int


class QuickCheck(BaseModel):
    batch_id: int
    corrections_applied: int
    rules: list[str]                 # the rules that ran: only those that block publication
    blocking_issues: int
    by_rule: dict[str, int]
    would_publish: int
    would_hold_back: int
    tables: list[QuickTable]
    reasons: dict[str, int]          # why records would be held back (a record may have several reasons)
    seconds: float


@router.post("/quick-check", response_model=QuickCheck, responses={**NOT_FOUND, **TAMPERED, **UNAVAILABLE})
def quick_check(body: QuickCheckRequest, current: AuthContext = Depends(require("validation:run")),
                conn: Connection = Depends(get_connection)) -> QuickCheck:
    """A quick answer, nothing stored (DC-39): with the approved corrections applied, only the rules that block
    publication run, and the quality gate says how many records would be published and held back now, and why.
    The same gate as publishing (quality/publish.py), so the answer is what publishing would do with that data."""
    started = time.perf_counter()
    if conn.execute(select(load_batch.c.batch_id).where(load_batch.c.batch_id == body.batch_id)).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dataset not found")
    try:
        catalogue = load_catalogue()
    except CatalogueError:
        logger.exception("Rule catalogue could not be loaded")          # details in the server log only
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Rule catalogue unavailable")
    blocking = catalogue.model_copy(update={"rules": [r for r in catalogue.rules
                                                      if r.enabled and r.blocks_publication]})
    tables, applied = apply_corrections(read_batch(conn, body.batch_id), approved_corrections(conn, body.batch_id))
    issues = validate(tables, blocking, datetime.now(timezone.utc).date())
    existing = {name: set(conn.execute(select(core_tables[name].c[PRIMARY_KEY[name]])).scalars())
                for name in ("controllers", "sites", "sectors")}
    plan = plan_publication(tables, issues, {r.id for r in blocking.rules}, existing)
    counts = plan.counts()
    result = QuickCheck(
        batch_id=body.batch_id, corrections_applied=applied, rules=[r.id for r in blocking.rules],
        blocking_issues=len(issues), by_rule=dict(sorted(Counter(i.rule_id for i in issues).items())),
        would_publish=sum(c["published"] for c in counts.values()), would_hold_back=len(plan.held_back),
        tables=[QuickTable(table=t, would_publish=c["published"], would_hold_back=c["held_back"])
                for t, c in counts.items()],
        reasons=plan.reasons(), seconds=round(time.perf_counter() - started, 2))
    security_log.info("quick_check batch=%s username=%s blocking_issues=%s would_hold_back=%s",
                      body.batch_id, current.username, result.blocking_issues, result.would_hold_back)
    return result


@router.post("/runs", response_model=RunSummary, status_code=status.HTTP_201_CREATED,
             responses={**NOT_FOUND, **TAMPERED, **UNAVAILABLE})
def start_run(body: RunRequest, current: AuthContext = Depends(require("validation:run")),
              conn: Connection = Depends(get_connection)) -> RunSummary:
    """Check one uploaded batch with every enabled rule and store the issues."""
    if conn.execute(select(load_batch.c.batch_id).where(load_batch.c.batch_id == body.batch_id)).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dataset not found")
    run_id = create_run(conn, body.batch_id, current.username, body.apply_corrections)
    conn.commit()
    return _summary(conn, _get_run(conn, run_id))


def create_run(conn: Connection, batch_id: int, username: str, apply_corrections: bool | str = False) -> int:
    """Check a batch with every enabled rule and store the run and its issues; the caller commits. Also used when
    a site sheet is uploaded (app/site_sheets.py, DC-61)."""
    try:
        catalogue = load_catalogue()
    except CatalogueError:
        logger.exception("Rule catalogue could not be loaded")          # details in the server log only
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Rule catalogue unavailable")

    tables, applied, corrected = read_batch(conn, batch_id), 0, False
    if apply_corrections:                            # true, or "if_any": an Analyst sees only their own requests
        approved = approved_corrections(conn, batch_id)
        corrected = apply_corrections is True or bool(approved)
        if corrected:
            tables, applied = apply_corrections_to(tables, approved)
    as_of = datetime.now(timezone.utc).date()
    issues = validate(tables, catalogue, as_of)

    run_id = conn.execute(insert(validation_run).values(
        batch_id=batch_id, started_by=username, as_of=as_of,
        catalogue_version=catalogue.version, catalogue_sha256=catalogue.sha256, issue_count=len(issues),
        kind="corrected" if corrected else "raw", corrections_applied=applied,
    ).returning(validation_run.c.run_id)).scalar_one()
    if issues:
        conn.execute(insert(validation_issue), [{
            "run_id": run_id, "rule_id": i.rule_id, "rule_name": i.rule_name, "dimension": i.dimension,
            "severity": i.severity, "table_name": i.table, "record_id": i.record_id, "field": i.field,
            "message": i.message, "action": i.action, "related_id": i.related_id,
        } for i in issues])
    security_log.info("validation_run run=%s batch=%s kind=%s corrections=%s username=%s issues=%s catalogue=%s",
                      run_id, batch_id, "corrected" if corrected else "raw", applied,
                      username, len(issues), catalogue.sha256[:12])
    return run_id


@router.get("/runs", response_model=list[RunSummary])
def list_runs(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
              current: AuthContext = Depends(require("validation:read")),
              conn: Connection = Depends(get_connection)) -> list[RunSummary]:
    """Validation runs, newest first (totals only; open a run for the breakdown)."""
    rows = conn.execute(select(validation_run).order_by(validation_run.c.run_id.desc())
                        .limit(limit).offset(offset)).mappings().all()
    return [RunSummary(run_id=r["run_id"], batch_id=r["batch_id"], started_by=r["started_by"],
                       as_of=str(r["as_of"]), catalogue_version=r["catalogue_version"],
                       catalogue_sha256=r["catalogue_sha256"], issue_count=r["issue_count"],
                       kind=r["kind"], corrections_applied=r["corrections_applied"]) for r in rows]


@router.get("/runs/{run_id}", response_model=RunSummary, responses=NOT_FOUND)
def get_run(run_id: Id, current: AuthContext = Depends(require("validation:read")),
            conn: Connection = Depends(get_connection)) -> RunSummary:
    return _summary(conn, _get_run(conn, run_id))


@router.get("/issues", response_model=IssuePage, responses=NOT_FOUND)
def list_issues(run_id: int = Query(gt=0, le=MAX_ID),
                rule_id: str | None = Query(None, pattern=r"^VR-\d{2}$"),
                severity: Literal["High", "Medium", "Low"] | None = None,
                table: Literal[tuple(RAN_COLUMNS)] | None = None,
                limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                current: AuthContext = Depends(require("validation:read")),
                conn: Connection = Depends(get_connection)) -> IssuePage:
    """Issues of one run, filtered and paged (at most 100 per page); each says whether its rule blocks
    publication (DC-58), because severity alone does not: VR-08 (Low) blocks, VR-09 (Medium) does not."""
    _get_run(conn, run_id)
    query = select(validation_issue).where(validation_issue.c.run_id == run_id)
    if rule_id:
        query = query.where(validation_issue.c.rule_id == rule_id)
    if severity:
        query = query.where(validation_issue.c.severity == severity)
    if table:
        query = query.where(validation_issue.c.table_name == table)
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(validation_issue.c.issue_id).limit(limit).offset(offset)).mappings().all()
    blocks = _rule_blocks()
    items = [_issue_out(row, blocks) for row in rows]
    return IssuePage(run_id=run_id, total=total, limit=limit, offset=offset, items=items)


class DimensionPart(BaseModel):
    name: str
    weight: float
    value: float                 # share of the upload's records with no issue of this dimension, in %
    records_affected: int
    issues: int


class TableQuality(BaseModel):
    table: str
    records: int
    issues: int
    records_affected: int
    clean_pct: float


class RegionQuality(BaseModel):
    region: str
    sites: int                   # sites of the upload in that region
    sites_affected: int          # of them, with an issue on the site or on its sectors, cells, equipment or links
    issues: int
    high: int
    clean_pct: float


class RunScore(BaseModel):
    run_id: int
    batch_id: int
    kind: str
    as_of: str
    issues: int
    score: float
    grade: str


class RunQuality(BaseModel):
    run_id: int
    batch_id: int
    kind: str
    as_of: str
    records: int
    issues: int
    high: int
    score: float                 # out of 100 (quality/score.py)
    grade: str                   # Good | Fair | Poor; never Good while a High issue is left
    capped: bool
    records_affected: int
    clean_pct: float             # records with no issue at all, in %
    parts: list[DimensionPart]
    tables: list[TableQuality]
    regions: list[RegionQuality]
    history: list[RunScore]      # this run and up to 11 runs before it, oldest first


HISTORY = 12
PARENTS = {"sectors": "site_id", "cells": "sector_id", "equipment": "site_id", "transmission": "site_id"}


def _issues_of(conn: Connection, run_ids: list) -> dict:
    """(table, record, dimension, severity) of every issue of these runs."""
    found = {run_id: [] for run_id in run_ids}
    rows = conn.execute(select(validation_issue.c.run_id, validation_issue.c.table_name, validation_issue.c.record_id,
                               validation_issue.c.dimension, validation_issue.c.severity)
                        .where(validation_issue.c.run_id.in_(run_ids)))
    for run_id, table, record_id, dimension, severity in rows:
        found[run_id].append((table, record_id, dimension, severity))
    return found


def _pairs(conn: Connection, table: str, batch_id: int, key: str, value: str) -> dict:
    t = staging_tables[table]
    return dict(conn.execute(select(t.c[key], t.c[value]).where(t.c.batch_id == batch_id)).all())


@router.get("/runs/{run_id}/quality", response_model=RunQuality, responses=NOT_FOUND)
def run_quality(run_id: Id, current: AuthContext = Depends(require("validation:read")),
                conn: Connection = Depends(get_connection)) -> RunQuality:
    """How clean the checked upload is: a score out of 100 from the quality dimensions, the share of clean records
    by table and of clean sites by region, and the score of the runs before it. Counts only: no record values."""
    run = _get_run(conn, run_id)
    batch_id = run["batch_id"]
    counts = {name: conn.execute(select(func.count()).select_from(t).where(t.c.batch_id == batch_id)).scalar_one()
              for name, t in staging_tables.items()}
    earlier = conn.execute(select(validation_run).where(validation_run.c.run_id <= run_id)
                           .order_by(validation_run.c.run_id.desc()).limit(HISTORY)).mappings().all()
    issues = _issues_of(conn, [r["run_id"] for r in earlier])
    mine, records = issues[run_id], sum(counts.values())
    result = run_score(records, mine)

    tables = []
    for name in RAN_COLUMNS:
        here = [i for i in mine if i[0] == name]
        affected = len({i[1] for i in here})
        tables.append(TableQuality(table=name, records=counts[name], issues=len(here), records_affected=affected,
                                   clean_pct=clean_pct(affected, counts[name])))
    links = {table: _pairs(conn, table, batch_id, PRIMARY_KEY[table], parent) for table, parent in PARENTS.items()}
    regions = by_region(mine, links, _pairs(conn, "sites", batch_id, "site_id", "region"),
                        _pairs(conn, "controllers", batch_id, "controller_id", "region"))

    sizes = dict(conn.execute(select(load_batch.c.batch_id, load_batch.c.row_count).where(
        load_batch.c.batch_id.in_({r["batch_id"] for r in earlier}))).all())
    history = []
    for r in reversed(earlier):                                # oldest first
        scored = run_score(sizes.get(r["batch_id"], 0), issues[r["run_id"]])
        history.append(RunScore(run_id=r["run_id"], batch_id=r["batch_id"], kind=r["kind"], as_of=str(r["as_of"]),
                                issues=len(issues[r["run_id"]]), score=scored["score"], grade=scored["grade"]))
    return RunQuality(run_id=run_id, batch_id=batch_id, kind=run["kind"], as_of=str(run["as_of"]), records=records,
                      issues=len(mine), high=result["high"], score=result["score"], grade=result["grade"],
                      capped=result["capped"], records_affected=result["records_affected"],
                      clean_pct=result["clean_pct"], parts=[DimensionPart(**p) for p in result["parts"]],
                      tables=tables, regions=[RegionQuality(**r) for r in regions], history=history)


def _shown(table: str, row, role: str) -> dict:
    """A record as this role may see it: every field as text, sensitive ones masked (app/masking.py)."""
    return {field: (None if row[field] is None else str(mask(table, field, row[field], role)))
            for field in RAN_COLUMNS[table]}


@router.get("/issues/{issue_id}", response_model=IssueDetail, responses={**NOT_FOUND, **TAMPERED})
def issue_detail(issue_id: Id, request: Request, current: AuthContext = Depends(require("validation:read")),
                 conn: Connection = Depends(get_connection)) -> IssueDetail:
    """One issue in full: its rule, the record as uploaded and as it is in the trusted data now (both masked for
    your role), the other issues on that record in the run, and the corrections proposed for it."""
    row = conn.execute(select(validation_issue).where(validation_issue.c.issue_id == issue_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Issue not found")
    try:
        catalogue = load_catalogue()
        rule = next((r for r in catalogue.rules if r.id == row["rule_id"]), None)
        version = catalogue.version
        blocks = _rule_blocks(catalogue)
    except CatalogueError:
        rule, version, blocks = None, None, {}
    issue = _issue_out(row, blocks)
    run = _get_run(conn, row["run_id"])
    batch_id, table, record_id = run["batch_id"], issue.table_name, issue.record_id
    rule_out = IssueRule(rule_id=issue.rule_id, name=issue.rule_name, dimension=issue.dimension,
                         severity=issue.severity, blocks_publication=rule.blocks_publication if rule else None,
                         action=issue.action, catalogue_version=version)

    record, copies, trusted, integrity = None, 0, None, None
    if table in staging_tables and record_id:
        t = staging_tables[table]
        found = conn.execute(select(t).where(t.c.batch_id == batch_id, t.c[PRIMARY_KEY[table]] == record_id)
                             .order_by(t.c.row_id)).mappings().all()
        copies = len(found)
        if found:
            try:
                record = _shown(table, decrypt_row(table, found[0], "staging", batch_id), current.role)
            except DecryptionError:
                raise unreadable("staging", table, record_id, batch_id) from None
        c = core_tables[table]
        published = conn.execute(select(c).where(c.c[PRIMARY_KEY[table]] == record_id)).mappings().first()
        if published is not None:
            integrity = statuses_on_read(conn, table, [published], current, request)[record_id]
            try:
                trusted = _shown(table, decrypt_row(table, published, "core"), current.role)
            except DecryptionError:
                trusted = {field: "(unreadable)" for field in RAN_COLUMNS[table]}   # integrity says mismatch

    others = conn.execute(select(validation_issue).where(
        validation_issue.c.run_id == run["run_id"], validation_issue.c.table_name == table,
        validation_issue.c.record_id == record_id, validation_issue.c.issue_id != issue_id)
        .order_by(validation_issue.c.issue_id).limit(50)).mappings().all() if record_id else []
    query = select(correction_request).where(correction_request.c.batch_id == batch_id,
                                             correction_request.c.table_name == table,
                                             correction_request.c.record_id == record_id)
    if current.role == ANALYST:
        query = query.where(correction_request.c.proposed_by == current.username)   # own requests only
    corrections = conn.execute(query.order_by(correction_request.c.request_id)).mappings().all()
    return IssueDetail(
        run_id=run["run_id"], batch_id=batch_id, run_kind=run["kind"], issue=issue, rule=rule_out,
        record=record, copies=copies, trusted=trusted, trusted_integrity=integrity,
        same_record=[_issue_out(o, blocks) for o in others],
        corrections=[IssueCorrection(request_id=c["request_id"], status=c["status"], action=c["action"],
                                     field=c["field"] or "", proposed_by=c["proposed_by"],
                                     decided_by=c["decided_by"]) for c in corrections])
