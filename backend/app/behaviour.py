"""Security behaviour analysis: suspicious patterns in the audit log (W6, threat model R-S10).

The hash-chained audit log (app/audit.py) records every sign-in, refusal,
approval and alarm. The detectors here read it and report patterns that
deserve a look: bursts of failed sign-ins, password spraying, repeated
lockouts, permission probing, attempts to break separation of duties, people
approving each other's corrections a lot, sensitive actions at night,
anomaly findings dismissed in bulk, integrity or audit alarms, and the
alerts of the network sensor (Suricata) imported into the log.

The detectors and thresholds come from a versioned catalogue
(app/behaviour_rules.yaml), checked strictly before use. The analysis always
reads the whole log from the start, so it is deterministic: the same finding
always gets the same fingerprint (detector, subject and the event that
completed the pattern), and running it again never duplicates a finding.

A user's risk is the sum of the scores of their open and confirmed findings of
the last risk_days days, at most 100. A finding is a lead, never proof.
"""
import hashlib
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

DEFAULT_RULES = Path(__file__).with_name("behaviour_rules.yaml")
SYSTEM = "system"                      # subject of findings that are not about one person
_FIELD = re.compile(r"(?:^| )([a-z_]+)=(\S+)")


class RulesError(ValueError):
    """The behaviour catalogue is missing, unreadable or invalid."""


@dataclass(frozen=True)
class Finding:
    fingerprint: str
    detector_id: str
    detector_name: str
    score: int
    subject: str                       # a username, or "system"
    first_event_id: int
    last_event_id: int
    occurred_at: datetime              # when the pattern was completed (UTC)
    message: str


# --------------------------------------------------------------------------- catalogue

class Detector(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^SB-\d{2}$")
    name: str = Field(min_length=3, max_length=60)
    kind: str
    score: int = Field(ge=1, le=100)
    enabled: bool = True
    action: str = Field(min_length=10, max_length=300)
    params: dict = {}

    @field_validator("kind")
    @classmethod
    def known_kind(cls, value: str) -> str:
        if value not in DETECTORS:
            raise ValueError(f"unknown detector kind '{value}'")
        return value


class Levels(BaseModel):
    model_config = ConfigDict(extra="forbid")
    high: int = Field(ge=1, le=100)
    medium: int = Field(ge=1, le=100)


class Rules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str
    updated: date
    utc_offset_hours: int = Field(ge=-12, le=14)
    risk_days: int = Field(ge=1, le=365)
    risk_levels: Levels
    detectors: list[Detector] = Field(min_length=1)
    sha256: str = ""

    @field_validator("detectors")
    @classmethod
    def unique_ids(cls, detectors: list) -> list:
        ids = [d.id for d in detectors]
        if len(ids) != len(set(ids)):
            raise ValueError("detector ids must be unique")
        return detectors

    def level(self, risk: int) -> Literal["High", "Medium", "Low"]:
        if risk >= self.risk_levels.high:
            return "High"
        return "Medium" if risk >= self.risk_levels.medium else "Low"


def load_rules(path: Path = DEFAULT_RULES) -> Rules:
    """Read and strictly check the catalogue. Raises RulesError on any problem."""
    try:
        raw = Path(path).read_bytes()
        data = yaml.safe_load(raw)                       # never yaml.load: no Python objects
    except (OSError, yaml.YAMLError) as error:
        raise RulesError(f"cannot read behaviour rules: {error}") from None
    if not isinstance(data, dict):
        raise RulesError("behaviour rules must be a mapping")
    data.pop("sha256", None)
    try:
        rules = Rules(**data)
    except ValidationError as error:
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "rules"
        raise RulesError(f"invalid behaviour rules at {where}: {first['msg']}") from None
    if rules.risk_levels.medium >= rules.risk_levels.high:
        raise RulesError("risk_levels: medium must be lower than high")
    for det in rules.detectors:
        expected = PARAMS[det.kind]
        if set(det.params) != expected:
            raise RulesError(f"{det.id}: settings must be exactly {sorted(expected)}")
    rules.sha256 = hashlib.sha256(raw).hexdigest()
    return rules


# --------------------------------------------------------------------------- events

@dataclass(frozen=True)
class Event:
    event_id: int
    at: datetime
    type: str
    username: str
    fields: dict


def to_events(rows) -> list:
    """Audit rows (event_id, occurred_at, event_type, username, message) as Events, oldest first."""
    events = []
    for row in rows:
        at = row["occurred_at"]
        at = at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc)
        events.append(Event(int(row["event_id"]), at, row["event_type"], row["username"] or "",
                            dict(_FIELD.findall(row["message"] or ""))))
    return sorted(events, key=lambda e: e.event_id)


def _plural(number: int, word: str) -> str:
    return f"{number} {word}" + ("" if number == 1 else "s")


def _minutes(first, last) -> str:
    return _plural(int((last.at - first.at).total_seconds() // 60) + 1, "minute")


def _people(events, *types):
    """Events of the given types, per real user (never the system's own account)."""
    found = defaultdict(list)
    for event in events:
        if event.type in types and event.username and not event.username.startswith("system:"):
            found[event.username].append(event)
    return found


def _bursts(events, count: int, span: timedelta):
    """(first, last) for every `count` events within `span`; after a burst, counting starts again."""
    window = deque()
    for event in events:
        window.append(event)
        while event.at - window[0].at > span:
            window.popleft()
        if len(window) >= count:
            yield window[0], event
            window.clear()


# --------------------------------------------------------------------------- detectors

def failed_login_burst(det, events, rules, report):
    failures = [e for e in events if e.type == "login_failed" and e.fields.get("reason") != "unknown_user"]
    for user, own in _people(failures, "login_failed").items():
        for first, last in _bursts(own, det.params["count"], timedelta(minutes=det.params["minutes"])):
            report(det, user, first, last, f"{det.params['count']} failed sign-ins within {_minutes(first, last)}")


def password_spraying(det, events, rules, report):
    span, needed = timedelta(minutes=det.params["minutes"]), det.params["accounts"]
    window = deque()
    for event in (e for e in events if e.type == "login_failed"):
        window.append(event)
        while event.at - window[0].at > span:
            window.popleft()
        accounts = {e.username for e in window}
        if len(accounts) >= needed:
            report(det, SYSTEM, window[0], event, f"Failed sign-ins on {len(accounts)} different accounts "
                                                  f"within {det.params['minutes']} minutes")
            window.clear()


def repeated_lockouts(det, events, rules, report):
    for user, own in _people(events, "account_locked").items():
        for first, last in _bursts(own, det.params["count"], timedelta(hours=det.params["hours"])):
            report(det, user, first, last, f"Account locked {det.params['count']} times within "
                                           f"{det.params['hours']} hours")


def permission_probing(det, events, rules, report):
    refused = [e for e in events if e.type == "access_denied" and e.fields.get("reason") != "password_change_required"]
    for user, own in _people(refused, "access_denied").items():
        span = timedelta(minutes=det.params["minutes"])
        window = deque()
        for event in own:
            window.append(event)
            while event.at - window[0].at > span:
                window.popleft()
            if len(window) >= det.params["count"]:
                routes = {e.fields.get("route", "?") for e in window}
                report(det, user, window[0], event, f"{len(window)} refused requests to "
                                                    f"{_plural(len(routes), 'endpoint')} within "
                                                    f"{_minutes(window[0], event)}")
                window.clear()


def sod_violation(det, events, rules, report):
    for user, own in _people(events, "sod_violation").items():
        for event in own:
            report(det, user, event, event, f"Refused by separation-of-duties rule {event.fields.get('rule', '?')} "
                                            f"({event.fields.get('action', '?')})")


def mutual_approvals(det, events, rules, report):
    span, needed = timedelta(hours=det.params["hours"]), det.params["each_way"]
    given = defaultdict(deque)                      # (approver, proposer) -> approval events
    for event in events:
        if event.type != "correction_approved":
            continue
        approver, proposer = event.fields.get("approver", ""), event.fields.get("proposer", "")
        if not approver or not proposer or approver == proposer:
            continue
        for pair in ((approver, proposer), (proposer, approver)):
            while given[pair] and event.at - given[pair][0].at > span:
                given[pair].popleft()
        given[(approver, proposer)].append(event)
        there, back = given[(approver, proposer)], given[(proposer, approver)]
        if len(there) >= needed and len(back) >= needed:
            first = min(there[0], back[0], key=lambda e: e.event_id)
            for user, other in ((approver, proposer), (proposer, approver)):
                report(det, user, first, event, f"Approved {len(given[(user, other)])} corrections by {other}, "
                                                f"who approved {len(given[(other, user)])} of theirs, within "
                                                f"{det.params['hours']} hours")
            there.clear()
            back.clear()


def off_hours(det, events, rules, report):
    offset = timedelta(hours=rules.utc_offset_hours)
    for user, own in _people(events, *det.params["events"]).items():
        for event in own:
            local = event.at + offset
            if not det.params["start_hour"] <= local.hour < det.params["end_hour"]:
                report(det, user, event, event, f"{event.type.replace('_', ' ').capitalize()} at "
                                                f"{local:%H:%M} local time (outside {det.params['start_hour']:02d}:00-"
                                                f"{det.params['end_hour']:02d}:00)")


def bulk_dismissal(det, events, rules, report):
    dismissed = [e for e in events if e.type == "anomaly_triaged" and e.fields.get("to") == "false_positive"]
    for user, own in _people(dismissed, "anomaly_triaged").items():
        for first, last in _bursts(own, det.params["count"], timedelta(minutes=det.params["minutes"])):
            report(det, user, first, last, f"{det.params['count']} anomaly findings marked false positive "
                                           f"within {det.params['minutes']} minutes")


def bulk_export(det, events, rules, report):
    for user, own in _people(events, "data_exported").items():
        for first, last in _bursts(own, det.params["count"], timedelta(minutes=det.params["minutes"])):
            rows = sum(int(e.fields.get("rows", "0")) for e in own
                       if first.event_id <= e.event_id <= last.event_id and e.fields.get("rows", "").isdigit())
            report(det, user, first, last, f"{det.params['count']} data exports ({rows:,} row"
                                           f"{'' if rows == 1 else 's'}) within {_minutes(first, last)}")


def integrity_alarm(det, events, rules, report):
    seen = set()
    for event in events:
        f = event.fields
        # One finding per problem, not per repetition: the hourly job reports an unresolved problem again
        if event.type == "integrity_alert":
            key = (("read", f.get("table"), f.get("record")) if f.get("source") == "read" else
                   ("check", f.get("kind"), f.get("first"), f.get("count")))
            text = (f"Integrity alert ({f.get('kind', '?')}) on {f.get('table')}:{f.get('record')} seen on read"
                    if f.get("source") == "read" else
                    f"Integrity check {f.get('check', '?')}: {f.get('count', '?')} record(s) {f.get('kind', '?')}, "
                    f"first {f.get('first', '?')}")
        elif event.type == "audit_chain_broken":
            key = ("chain", f.get("problem"), f.get("first_bad_event"), f.get("anchor_file_line"))
            text = (f"Audit chain anchor file damaged at line {f.get('anchor_file_line', '?')}"
                    if f.get("problem") == "anchor_file_damaged" else
                    f"Audit chain broken ({f.get('problem', '?')}) at event {f.get('first_bad_event', '?')}")
        elif event.type == "encrypted_value_rejected":
            key = ("encrypted", f.get("source"), f.get("table"), f.get("record"), f.get("batch"))
            text = f"Encrypted value rejected in {f.get('source', '?')} {f.get('table', '?')}:{f.get('record', '?')}"
        else:
            continue
        if key not in seen:
            seen.add(key)
            report(det, SYSTEM, event, event, text)


def network_alert(det, events, rules, report):
    """Alerts of the network sensor (Suricata), written to the chain by app/ids_import.py: one finding
    for each group. Only events written by that import count (its own account, "system:ids")."""
    for event in events:
        if event.type != "ids_alert" or event.username != "system:ids":
            continue
        f = event.fields
        alerts = f.get("alerts", "?")
        count = _plural(int(alerts), "alert") if alerts.isdigit() else f"{alerts} alerts"
        report(det, SYSTEM, event, event, f"Suricata rule {f.get('sid', '?')} "
                                          f"\"{f.get('rule', '?').replace('_', ' ')}\": {count} between "
                                          f"{f.get('src', '?')} and {f.get('dst', '?')}, first at "
                                          f"{f.get('first', '?')} ({f.get('sensor', '?')})")


DETECTORS = {"failed_login_burst": failed_login_burst, "password_spraying": password_spraying,
             "repeated_lockouts": repeated_lockouts, "permission_probing": permission_probing,
             "sod_violation": sod_violation, "mutual_approvals": mutual_approvals, "off_hours": off_hours,
             "bulk_dismissal": bulk_dismissal, "bulk_export": bulk_export, "integrity_alarm": integrity_alarm,
             "network_alert": network_alert}

PARAMS = {"failed_login_burst": {"count", "minutes"}, "password_spraying": {"accounts", "minutes"},
          "repeated_lockouts": {"count", "hours"}, "permission_probing": {"count", "minutes"},
          "sod_violation": set(), "mutual_approvals": {"each_way", "hours"},
          "off_hours": {"start_hour", "end_hour", "events"}, "bulk_dismissal": {"count", "minutes"},
          "bulk_export": {"count", "minutes"}, "integrity_alarm": set(), "network_alert": set()}


# --------------------------------------------------------------------------- running and scoring

def analyse(events: list, rules: Rules) -> list:
    """Every finding in the log, oldest first. The same log always gives the same findings."""
    findings = {}

    def report(det, subject, first, last, message):
        fingerprint = hashlib.sha256(f"{det.id}|{subject}|{last.event_id}".encode()).hexdigest()[:32]
        findings[fingerprint] = Finding(fingerprint, det.id, det.name, det.score, subject, first.event_id,
                                        last.event_id, last.at, message[:300])

    for det in rules.detectors:
        if det.enabled:
            DETECTORS[det.kind](det, events, rules, report)
    return sorted(findings.values(), key=lambda f: (f.last_event_id, f.detector_id, f.subject))


def user_risks(findings: list, rules: Rules, now: datetime | None = None) -> list:
    """[{username, risk, level, findings, detectors}] for every person with a finding, highest risk first.

    `findings` are dicts with subject, score, detector_id, occurred_at and status; false positives
    and findings older than risk_days do not count; "system" findings are not about a person."""
    since = (now or datetime.now(timezone.utc)) - timedelta(days=rules.risk_days)
    totals = defaultdict(lambda: {"risk": 0, "findings": 0, "detectors": set()})
    for item in findings:
        at = item["occurred_at"]
        at = at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at
        if item["subject"] == SYSTEM or item.get("status") == "false_positive" or at < since:
            continue
        entry = totals[item["subject"]]
        entry["risk"] += item["score"]
        entry["findings"] += 1
        entry["detectors"].add(item["detector_id"])
    result = [{"username": user, "risk": min(100, e["risk"]), "level": rules.level(min(100, e["risk"])),
               "findings": e["findings"], "detectors": sorted(e["detectors"])} for user, e in totals.items()]
    return sorted(result, key=lambda r: (-r["risk"], r["username"]))
