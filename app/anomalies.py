"""Anomaly detection and risk scores through the API (W6).

Flow: upload -> POST /anomalies/runs {"batch_id": ...} compares the upload (with its
approved corrections, i.e. what would be published) with the trusted data in core,
using the detectors in quality/anomaly_catalogue.yaml. Then:

* GET /anomalies       - the findings of a run, filtered and paged;
* GET /risk/scores     - every site with a finding, ranked by risk (0-100, High/Medium/Low);
* POST /anomalies/{id}/triage - an engineer or analyst marks a finding as confirmed or as a
  false positive (a note is required); false positives no longer count towards risk.

Security behaviour:
* a finding is a lead for review, never proof of misconduct (threat model R-S10): it can
  be triaged, and every triage decision is logged and therefore chained;
* runs and findings are insert-only for the API; only the triage columns of a finding
  can change (database grants), so the original finding is never rewritten;
* serial numbers are decrypted in memory only to compare them, and messages never contain
  coordinates or serial numbers, so findings can be shown to every role allowed to read them;
* the catalogue version and SHA-256 fingerprint are stored with every run;
* runs with high-risk sites or findings about the whole upload are logged as warnings, so
  they appear in GET /security/events.
"""
import logging
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, insert, select, update
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.field_crypto import DecryptionError, decrypt_row
from app.params import Id, MAX_ID, MAX_OFFSET
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, TAMPERED, UNAUTHORIZED, UNAVAILABLE
from app.schema import ENCRYPTED_FIELDS, RAN_COLUMNS, anomaly, anomaly_run, core_tables, load_batch
from app.validation import approved_corrections, read_batch
from quality.anomalies import AnomalyCatalogue, detect, load_anomaly_catalogue, site_risks
from quality.corrections import apply_corrections
from quality.engine import CatalogueError

router = APIRouter(tags=["Anomalies"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")
logger = logging.getLogger("ran_api")

Level = Literal["High", "Medium", "Low"]


class AnomalyRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batch_id: int = Field(gt=0, le=MAX_ID, description="The upload to compare with the trusted data")


class AnomalyRunOut(BaseModel):
    run_id: int
    batch_id: int
    started_by: str
    started_at: datetime
    catalogue_version: str
    catalogue_sha256: str
    corrections_applied: int
    records_compared: int
    anomaly_count: int
    by_detector: dict[str, int]
    sites_high: int
    sites_medium: int
    sites_low: int
    batch_flags: int


class AnomalyOut(BaseModel):
    anomaly_id: int
    run_id: int
    detector_id: str
    detector_name: str
    score: int
    table_name: str
    record_id: str
    site_id: str | None
    related_id: str
    message: str
    status: str
    triaged_by: str | None
    triaged_at: datetime | None
    triage_note: str | None


class AnomalyPage(BaseModel):
    run_id: int
    total: int
    limit: int
    offset: int
    items: list[AnomalyOut]


class Triage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["confirmed", "false_positive", "open"]
    note: str = Field(min_length=5, max_length=1000, description="Why: what was checked, and against what")


class SiteRisk(BaseModel):
    site_id: str
    risk: int
    level: Level
    findings: int
    detectors: list[str]


class RiskPage(BaseModel):
    run_id: int
    total: int
    limit: int
    offset: int
    items: list[SiteRisk]


# --------------------------------------------------------------------------- helpers

def _as_text(value):
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, Decimal):
        return f"{value:.6f}"
    if isinstance(value, date):
        return value.isoformat()
    return str(value)


def read_trusted(conn: Connection) -> dict:
    """Every trusted record as text, sensitive fields decrypted in memory only."""
    tables = {}
    for name, table in core_tables.items():
        rows = []
        for row in conn.execute(select(table)).mappings():
            try:
                row = decrypt_row(name, row, "core")
            except DecryptionError:                 # the integrity check reports it; never guess a value
                row = {**dict(row), **{field: None for field in ENCRYPTED_FIELDS.get(name, ())}}
            rows.append({key: _as_text(value) for key, value in row.items()})
        tables[name] = rows
    return tables


def _catalogue() -> AnomalyCatalogue:
    try:
        return load_anomaly_catalogue()
    except CatalogueError:
        logger.exception("Anomaly catalogue could not be loaded")      # details in the server log only
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Anomaly catalogue unavailable")


def _run(conn: Connection, run_id: int):
    row = conn.execute(select(anomaly_run).where(anomaly_run.c.run_id == run_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Anomaly run not found")
    return row


def _run_out(row) -> AnomalyRunOut:
    return AnomalyRunOut(**{key: row[key] for key in AnomalyRunOut.model_fields})


# --------------------------------------------------------------------------- endpoints

@router.post("/anomalies/runs", response_model=AnomalyRunOut, status_code=status.HTTP_201_CREATED,
             responses={**NOT_FOUND, **TAMPERED, **UNAVAILABLE})
def start_run(body: AnomalyRunRequest, current: AuthContext = Depends(require("anomalies:run")),
              conn: Connection = Depends(get_connection)) -> AnomalyRunOut:
    """Compare an upload (with its approved corrections) with the trusted data and store every finding."""
    if conn.execute(select(load_batch.c.batch_id).where(load_batch.c.batch_id == body.batch_id)).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dataset not found")
    catalogue = _catalogue()
    batch, applied = apply_corrections(read_batch(conn, body.batch_id), approved_corrections(conn, body.batch_id))
    findings = detect(batch, read_trusted(conn), catalogue)
    risks = site_risks(findings, catalogue)
    levels = {level: sum(1 for r in risks if r["level"] == level) for level in ("High", "Medium", "Low")}
    by_detector = {}
    for finding in findings:
        by_detector[finding.detector_id] = by_detector.get(finding.detector_id, 0) + 1
    batch_flags = sum(1 for f in findings if f.site_id is None)

    run_id = conn.execute(insert(anomaly_run).values(
        batch_id=body.batch_id, started_by=current.username, catalogue_version=catalogue.version,
        catalogue_sha256=catalogue.sha256, corrections_applied=applied,
        records_compared=sum(len(batch.get(name, [])) for name in RAN_COLUMNS),
        anomaly_count=len(findings), by_detector=dict(sorted(by_detector.items())),
        sites_high=levels["High"], sites_medium=levels["Medium"], sites_low=levels["Low"], batch_flags=batch_flags,
    ).returning(anomaly_run.c.run_id)).scalar_one()
    if findings:
        conn.execute(insert(anomaly), [{
            "run_id": run_id, "detector_id": f.detector_id, "detector_name": f.detector_name, "score": f.score,
            "table_name": f.table, "record_id": f.record_id, "site_id": f.site_id, "related_id": f.related_id,
            "message": f.message} for f in findings])
    conn.commit()

    security_log.info("anomaly_run run=%s batch=%s findings=%s sites_high=%s sites_medium=%s batch_flags=%s "
                      "username=%s catalogue=%s", run_id, body.batch_id, len(findings), levels["High"],
                      levels["Medium"], batch_flags, current.username, catalogue.sha256[:12])
    if levels["High"] or batch_flags:
        summary = ",".join(f"{k}:{v}" for k, v in sorted(by_detector.items()))
        security_log.warning("anomaly_alert run=%s batch=%s sites_high=%s batch_flags=%s detectors=%s username=%s",
                             run_id, body.batch_id, levels["High"], batch_flags, summary, current.username)
    return _run_out(_run(conn, run_id))


@router.get("/anomalies/runs", response_model=list[AnomalyRunOut])
def list_runs(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
              current: AuthContext = Depends(require("anomalies:read")),
              conn: Connection = Depends(get_connection)) -> list[AnomalyRunOut]:
    """Anomaly runs, newest first."""
    rows = conn.execute(select(anomaly_run).order_by(anomaly_run.c.run_id.desc()).limit(limit).offset(offset))
    return [_run_out(row) for row in rows.mappings()]


@router.get("/anomalies/runs/{run_id}", response_model=AnomalyRunOut, responses=NOT_FOUND)
def get_run(run_id: Id, current: AuthContext = Depends(require("anomalies:read")),
            conn: Connection = Depends(get_connection)) -> AnomalyRunOut:
    return _run_out(_run(conn, run_id))


@router.get("/anomalies", response_model=AnomalyPage, responses=NOT_FOUND)
def list_anomalies(run_id: int = Query(gt=0, le=MAX_ID),
                   detector: str | None = Query(None, pattern=r"^AN-\d{2}$"),
                   anomaly_status: Literal["open", "confirmed", "false_positive"] | None = Query(None, alias="status"),
                   site_id: str | None = Query(None, max_length=20, pattern=r"^[A-Za-z0-9_-]+$"),
                   limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                   current: AuthContext = Depends(require("anomalies:read")),
                   conn: Connection = Depends(get_connection)) -> AnomalyPage:
    """Findings of one run, highest score first (filters: detector, status, site; 100 per page)."""
    _run(conn, run_id)
    query = select(anomaly).where(anomaly.c.run_id == run_id)
    if detector:
        query = query.where(anomaly.c.detector_id == detector)
    if anomaly_status:
        query = query.where(anomaly.c.status == anomaly_status)
    if site_id:
        query = query.where(anomaly.c.site_id == site_id)
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(anomaly.c.score.desc(), anomaly.c.anomaly_id).limit(limit).offset(offset))
    items = [AnomalyOut(**{k: row[k] for k in AnomalyOut.model_fields}) for row in rows.mappings()]
    return AnomalyPage(run_id=run_id, total=total, limit=limit, offset=offset, items=items)


@router.post("/anomalies/{anomaly_id}/triage", response_model=AnomalyOut, responses=NOT_FOUND)
def triage(anomaly_id: Id, body: Triage, current: AuthContext = Depends(require("anomalies:run")),
           conn: Connection = Depends(get_connection)) -> AnomalyOut:
    """Mark a finding as confirmed or as a false positive (or open it again). A note is required."""
    row = conn.execute(select(anomaly).where(anomaly.c.anomaly_id == anomaly_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Anomaly not found")
    conn.execute(update(anomaly).where(anomaly.c.anomaly_id == anomaly_id).values(
        status=body.status, triaged_by=current.username, triaged_at=datetime.now(timezone.utc),
        triage_note=body.note.strip()))
    conn.commit()
    security_log.info("anomaly_triaged id=%s run=%s detector=%s from=%s to=%s username=%s",
                      anomaly_id, row["run_id"], row["detector_id"], row["status"], body.status, current.username)
    updated = conn.execute(select(anomaly).where(anomaly.c.anomaly_id == anomaly_id)).mappings().one()
    return AnomalyOut(**{k: updated[k] for k in AnomalyOut.model_fields})


@router.get("/risk/scores", response_model=RiskPage, responses={**NOT_FOUND, **UNAVAILABLE})
def risk_scores(run_id: int = Query(gt=0, le=MAX_ID), level: Level | None = None,
                limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                current: AuthContext = Depends(require("risk:read")),
                conn: Connection = Depends(get_connection)) -> RiskPage:
    """Sites with findings in a run, highest risk first. False positives do not count."""
    _run(conn, run_id)
    rows = conn.execute(select(anomaly.c.site_id, anomaly.c.score, anomaly.c.detector_id, anomaly.c.status)
                        .where(anomaly.c.run_id == run_id)).mappings().all()
    ranked = site_risks([dict(row) for row in rows], _catalogue())
    if level:
        ranked = [r for r in ranked if r["level"] == level]
    page = ranked[offset:offset + limit]
    return RiskPage(run_id=run_id, total=len(ranked), limit=limit, offset=offset,
                    items=[SiteRisk(**item) for item in page])
