"""Security behaviour findings and user risk through the API (W6).

* POST /security/analyse - read the whole audit log and store any new finding (Admin, Auditor;
  the scheduled job also runs it every hour);
* GET /security/findings - the findings, newest first (filters: status, detector, subject);
* GET /security/risk     - every user with findings, ranked by risk (0-100, High/Medium/Low);
* POST /security/findings/{id}/triage - an Auditor confirms or dismisses a finding (note required).

Security behaviour:
* a finding is a lead for an Auditor, never proof of misconduct (threat model R-S10);
* only Auditors triage, and never a finding about themselves (separation of duties: checked here
  and by a database constraint); every triage decision is logged and therefore chained;
* findings are insert-only for the API, only the triage columns can change, and the same finding is
  never stored twice (unique fingerprint);
* user risk is visible only to Admins and Auditors;
* new findings with a high score are logged as warnings, so they appear in GET /security/events.
"""
import logging
from collections import Counter
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import NOT_ALLOWED, require, route_template
from app.behaviour import SYSTEM, Rules, RulesError, analyse, load_rules, to_events, user_risks
from app.db import get_connection
from app.params import Id, MAX_OFFSET
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED, UNAVAILABLE
from app.schema import audit_event, security_finding

router = APIRouter(prefix="/security", tags=["Security monitoring"],
                   responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")
logger = logging.getLogger("ran_api")

ALERT_SCORE = 60                     # new findings at or above this score are logged as warnings


class AnalysisOut(BaseModel):
    events_analysed: int
    findings_total: int
    new_findings: int
    new_by_detector: dict[str, int]
    rules_version: str
    rules_sha256: str


class FindingOut(BaseModel):
    finding_id: int
    detector_id: str
    detector_name: str
    score: int
    subject: str
    first_event_id: int
    last_event_id: int
    occurred_at: datetime
    message: str
    found_by: str
    found_at: datetime
    status: str
    triaged_by: str | None
    triaged_at: datetime | None
    triage_note: str | None


class FindingPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[FindingOut]


class Triage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["confirmed", "false_positive", "open"]
    note: str = Field(min_length=5, max_length=1000, description="What was checked, and the outcome")


class UserRisk(BaseModel):
    username: str
    risk: int
    level: Literal["High", "Medium", "Low"]
    findings: int
    detectors: list[str]


def _rules() -> Rules:
    try:
        return load_rules()
    except RulesError:
        logger.exception("Behaviour rules could not be loaded")          # details in the server log only
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Behaviour rules unavailable")


def run_analysis(conn: Connection, actor: str, rules: Rules | None = None) -> dict:
    """Analyse the whole audit log and store new findings. Used by the endpoint and the scheduled job."""
    rules = rules or load_rules()
    rows = conn.execute(select(audit_event.c.event_id, audit_event.c.occurred_at, audit_event.c.event_type,
                               audit_event.c.username, audit_event.c.message)).mappings().all()
    findings = analyse(to_events(rows), rules)
    known = set(conn.execute(select(security_finding.c.fingerprint)).scalars())
    new = [f for f in findings if f.fingerprint not in known]
    if new:
        dialect = postgresql if conn.dialect.name == "postgresql" else sqlite
        conn.execute(dialect.insert(security_finding).on_conflict_do_nothing(index_elements=["fingerprint"]), [{
            "fingerprint": f.fingerprint, "detector_id": f.detector_id, "detector_name": f.detector_name,
            "score": f.score, "subject": f.subject, "first_event_id": f.first_event_id,
            "last_event_id": f.last_event_id, "occurred_at": f.occurred_at, "message": f.message,
            "found_by": actor} for f in new])
    conn.commit()
    by_detector = dict(sorted(Counter(f.detector_id for f in new).items()))
    security_log.info("behaviour_analysis events=%s findings=%s new=%s username=%s rules=%s",
                      len(rows), len(findings), len(new), actor, rules.sha256[:12])
    serious = [f for f in new if f.score >= ALERT_SCORE]
    if serious:
        subjects = ",".join(sorted({f.subject for f in serious}))[:200]
        security_log.warning("security_finding_alert new=%s detectors=%s subjects=%s username=%s", len(serious),
                             ",".join(sorted({f.detector_id for f in serious})), subjects, actor)
    return {"events_analysed": len(rows), "findings_total": len(findings), "new_findings": len(new),
            "new_by_detector": by_detector, "rules_version": rules.version, "rules_sha256": rules.sha256}


@router.post("/analyse", response_model=AnalysisOut, status_code=status.HTTP_201_CREATED, responses=UNAVAILABLE)
def start_analysis(current: AuthContext = Depends(require("security_events:read")),
                   conn: Connection = Depends(get_connection)) -> AnalysisOut:
    """Read the whole audit log and store any new behaviour finding (running it twice adds nothing)."""
    return AnalysisOut(**run_analysis(conn, current.username, _rules()))


@router.get("/findings", response_model=FindingPage)
def list_findings(finding_status: Literal["open", "confirmed", "false_positive"] | None = Query(None, alias="status"),
                  detector: str | None = Query(None, pattern=r"^SB-\d{2}$"),
                  subject: str | None = Query(None, pattern=r"^[A-Za-z0-9_.:-]{1,50}$"),
                  limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                  current: AuthContext = Depends(require("security_events:read")),
                  conn: Connection = Depends(get_connection)) -> FindingPage:
    """Behaviour findings, newest first."""
    query = select(security_finding)
    if finding_status:
        query = query.where(security_finding.c.status == finding_status)
    if detector:
        query = query.where(security_finding.c.detector_id == detector)
    if subject:
        query = query.where(security_finding.c.subject == subject)
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(security_finding.c.occurred_at.desc(), security_finding.c.finding_id.desc())
                        .limit(limit).offset(offset)).mappings()
    return FindingPage(total=total, limit=limit, offset=offset,
                       items=[FindingOut(**{k: r[k] for k in FindingOut.model_fields}) for r in rows])


@router.post("/findings/{finding_id}/triage", response_model=FindingOut, responses=NOT_FOUND)
def triage(finding_id: Id, body: Triage, request: Request,
           current: AuthContext = Depends(require("security_findings:triage")),
           conn: Connection = Depends(get_connection)) -> FindingOut:
    """Confirm or dismiss a finding (or open it again). Never a finding about yourself."""
    row = conn.execute(select(security_finding).where(security_finding.c.finding_id == finding_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    if row["subject"] == current.username:
        security_log.warning("sod_violation rule=SoD-6 action=triage_own_finding username=%s route=%s",
                             current.username, route_template(request))
        raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)
    conn.execute(update(security_finding).where(security_finding.c.finding_id == finding_id).values(
        status=body.status, triaged_by=current.username, triaged_at=datetime.now(timezone.utc),
        triage_note=body.note.strip()))
    conn.commit()
    security_log.info("security_finding_triaged id=%s detector=%s subject=%s from=%s to=%s username=%s",
                      finding_id, row["detector_id"], row["subject"], row["status"], body.status, current.username)
    updated = conn.execute(select(security_finding).where(security_finding.c.finding_id == finding_id)).mappings().one()
    return FindingOut(**{k: updated[k] for k in FindingOut.model_fields})


@router.get("/risk", response_model=list[UserRisk], responses=UNAVAILABLE)
def user_risk(level: Literal["High", "Medium", "Low"] | None = None,
              current: AuthContext = Depends(require("security_events:read")),
              conn: Connection = Depends(get_connection)) -> list[UserRisk]:
    """Users with behaviour findings, highest risk first (false positives and old findings do not count)."""
    rows = conn.execute(select(security_finding.c.subject, security_finding.c.score, security_finding.c.detector_id,
                               security_finding.c.occurred_at, security_finding.c.status)
                        .where(security_finding.c.subject != SYSTEM)).mappings().all()
    ranked = user_risks([dict(r) for r in rows], _rules())
    return [UserRisk(**r) for r in ranked if level is None or r["level"] == level]
