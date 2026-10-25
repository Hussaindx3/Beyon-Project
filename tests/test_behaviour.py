"""Security behaviour analysis of the audit log, user risk and triage (W6, R-S10, TC-24)."""
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.behaviour import SYSTEM, RulesError, analyse, load_rules, to_events, user_risks
from app.schema import security_finding
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401  (shared fixtures)
from tests.test_rbac import people, token_for  # noqa: F401

RULES = load_rules()
START = datetime(2026, 10, 4, 6, 0, tzinfo=timezone.utc)          # 09:00 in Bahrain


class Log:
    """A synthetic audit log, built event by event."""

    def __init__(self):
        self.rows = []

    def add(self, at_minute: float, event_type: str, username: str, **fields):
        text = " ".join([event_type] + [f"{k}={v}" for k, v in fields.items()] + [f"username={username}"])
        self.rows.append({"event_id": len(self.rows) + 1, "occurred_at": START + timedelta(minutes=at_minute),
                          "event_type": event_type, "username": username, "message": text})

    def found(self):
        return {(f.detector_id, f.subject) for f in analyse(to_events(self.rows), RULES)}


# --------------------------------------------------------------------------- the catalogue

def test_rules_are_strict_and_fingerprinted(tmp_path):
    assert len(RULES.sha256) == 64 and [d.id for d in RULES.detectors] == [f"SB-{i:02d}" for i in range(1, 12)]
    original = yaml.safe_load(Path("backend/app/behaviour_rules.yaml").read_text(encoding="utf-8"))
    for change, message in [(lambda r: r["detectors"][0].update(kind="guess"), "unknown detector kind"),
                            (lambda r: r["detectors"][0]["params"].pop("count"), "settings must be exactly"),
                            (lambda r: r["risk_levels"].update(medium=95), "medium must be lower")]:
        broken = yaml.safe_load(yaml.safe_dump(original))
        change(broken)
        (tmp_path / "rules.yaml").write_text(yaml.safe_dump(broken), encoding="utf-8")
        with pytest.raises(RulesError, match=message):
            load_rules(tmp_path / "rules.yaml")


# --------------------------------------------------------------------------- each detector

def test_failed_sign_in_burst_but_not_spread_out_failures():
    log = Log()
    for i in range(5):
        log.add(i, "login_failed", "eng1", reason="wrong_password", attempt=i + 1)
    for i in range(5):
        log.add(100 + i * 30, "login_failed", "eng2", reason="wrong_password", attempt=1)   # every 30 minutes
    assert log.found() == {("SB-01", "eng1")}


def test_password_spraying_over_many_accounts():
    log = Log()
    for i, name in enumerate(["eng1", "eng2", "admin1", "ghost", "auditor1"]):
        log.add(i, "login_failed", name, reason="unknown_user" if name == "ghost" else "wrong_password", attempt=1)
    assert ("SB-02", SYSTEM) in log.found()


def test_repeated_lockouts_and_probing():
    log = Log()
    log.add(0, "account_locked", "eng2", minutes=15)
    log.add(300, "account_locked", "eng2", minutes=15)
    for i in range(5):
        log.add(400 + i, "access_denied", "intern1", role="Intern", permission="core:publish", route=f"/r{i % 3}")
    log.add(500, "access_denied", "eng1", reason="password_change_required", route="/sites")   # not probing
    assert log.found() == {("SB-03", "eng2"), ("SB-04", "intern1")}


def test_separation_of_duties_attempts_and_mutual_approvals():
    log = Log()
    log.add(0, "sod_violation", "eng1", rule="SoD-1", action="approved_own_correction", route="/x")
    for i in range(5):
        log.add(10 + i, "correction_approved", "eng2", id=i, proposer="eng3", approver="eng2")
        log.add(20 + i, "correction_approved", "eng3", id=10 + i, proposer="eng2", approver="eng3")
    for i in range(4):                                                       # 4 each way: normal teamwork
        log.add(60 + i, "correction_approved", "eng1", id=20 + i, proposer="eng4", approver="eng1")
        log.add(70 + i, "correction_approved", "eng4", id=30 + i, proposer="eng1", approver="eng4")
    assert log.found() == {("SB-05", "eng1"), ("SB-06", "eng2"), ("SB-06", "eng3")}


def test_sensitive_actions_at_night_and_bulk_dismissal():
    log = Log()
    log.add(20 * 60, "publication", "eng1", id=1, run=2)                     # 23:00 in Bahrain
    log.add(4 * 60, "publication", "eng2", id=2, run=3)                      # 13:00 in Bahrain
    log.add(20 * 60, "login_success", "eng3")                                # not a sensitive action
    for i in range(10):
        log.add(30 + i * 0.5, "anomaly_triaged", "analyst1", id=i, to="false_positive", run=1)
    for i in range(9):
        log.add(30 + i * 0.5, "anomaly_triaged", "eng2", id=100 + i, to="false_positive", run=1)
    assert log.found() == {("SB-07", "eng1"), ("SB-08", "analyst1")}


def test_many_exports_in_a_short_time_and_exports_at_night():
    log = Log()
    for i in range(5):
        log.add(10 + i * 5, "data_exported", "auditor1", export="sites", rows=200, region="all")
    for i in range(4):
        log.add(10 + i * 5, "data_exported", "eng1", export="equipment", rows=900, region="all")   # 4: normal
    for i in range(5):
        log.add(100 + i * 40, "data_exported", "analyst1", export="anomalies", rows=82, run=2)      # spread out
    log.add(16 * 60, "data_exported", "eng2", export="sites", rows=920, region="all")             # 01:00 local
    assert log.found() == {("SB-10", "auditor1"), ("SB-07", "eng2")}
    finding = next(f for f in analyse(to_events(log.rows), RULES) if f.detector_id == "SB-10")
    assert finding.message == "5 data exports (1,000 rows) within 21 minutes"


def test_integrity_alarms_are_system_findings_reported_once_per_record():
    log = Log()
    for _ in range(3):
        log.add(1, "integrity_alert", "eng1", source="read", kind="mismatch", table="sites", record="BH-CAP-0004")
    log.add(2, "integrity_alert", "system:jobs", source="check", check=7, kind="mismatch", count=1,
            first="sites:BH-CAP-0004")
    log.add(3, "audit_chain_broken", "system:jobs", problem="hash_mismatch", first_bad_event=1, events=40)
    log.add(63, "integrity_alert", "system:jobs", source="check", check=8, kind="mismatch", count=1,
            first="sites:BH-CAP-0004")                                       # the same problem an hour later
    log.add(63, "audit_chain_broken", "system:jobs", problem="hash_mismatch", first_bad_event=1, events=45)
    findings = [f for f in analyse(to_events(log.rows), RULES) if f.detector_id == "SB-09"]
    assert len(findings) == 3 and {f.subject for f in findings} == {SYSTEM}


def test_a_damaged_anchor_file_is_one_finding_that_names_the_line():
    log = Log()
    for hour in range(3):                                    # the hourly job finds the same damaged line
        log.add(hour * 60, "audit_chain_broken", "system:jobs", problem="anchor_file_damaged",
                first_bad_event="None", anchor_file_line=18, events=4943 + hour)
    findings = [f for f in analyse(to_events(log.rows), RULES) if f.detector_id == "SB-09"]
    assert [f.message for f in findings] == ["Audit chain anchor file damaged at line 18"]


def test_the_systems_own_account_is_never_a_suspect():
    log = Log()
    for i in range(12):
        log.add(20 * 60 + i, "anomaly_triaged", "system:jobs", id=i, to="false_positive", run=1)
    assert log.found() == set()


def test_analysis_is_deterministic_and_later_events_do_not_change_earlier_findings():
    log = Log()
    for i in range(5):
        log.add(i, "login_failed", "eng1", reason="wrong_password", attempt=i + 1)
    before = analyse(to_events(log.rows), RULES)
    log.add(200, "sod_violation", "eng2", rule="SoD-1", action="approved_own_correction", route="/x")
    after = analyse(to_events(log.rows), RULES)
    assert before == analyse(to_events(log.rows[:5]), RULES)
    assert set(before) < set(after) and len(after) == 2                       # same fingerprint, one more finding


def test_user_risk_adds_up_is_capped_and_forgets_false_positives_and_old_findings():
    now = START + timedelta(days=1)
    rows = [{"subject": "eng1", "score": 60, "detector_id": "SB-05", "occurred_at": START, "status": "open"},
            {"subject": "eng1", "score": 50, "detector_id": "SB-04", "occurred_at": START, "status": "confirmed"},
            {"subject": "eng2", "score": 40, "detector_id": "SB-01", "occurred_at": START, "status": "open"},
            {"subject": "eng3", "score": 60, "detector_id": "SB-05", "occurred_at": START, "status": "false_positive"},
            {"subject": "eng4", "score": 60, "detector_id": "SB-05", "occurred_at": START - timedelta(days=40),
             "status": "open"},
            {"subject": SYSTEM, "score": 80, "detector_id": "SB-09", "occurred_at": START, "status": "open"}]
    assert user_risks(rows, RULES, now) == [
        {"username": "eng1", "risk": 100, "level": "High", "findings": 2, "detectors": ["SB-04", "SB-05"]},
        {"username": "eng2", "risk": 40, "level": "Medium", "findings": 1, "detectors": ["SB-01"]}]


def test_a_month_of_normal_work_with_attacks_mixed_in():
    """Evaluation: every injected pattern is found and normal work raises nothing."""
    rng, log = random.Random(11), Log()
    people = ["eng1", "eng2", "eng3", "analyst1", "auditor1", "admin1"]
    for day in range(30):
        base = day * 24 * 60
        for person in people:                                                 # office hours, 09:00-17:00 local
            log.add(base + rng.uniform(0, 480), "login_success", person, role="x", password_change_required="false")
            if rng.random() < 0.2:
                log.add(base + rng.uniform(0, 480), "login_failed", person, reason="wrong_password", attempt=1)
            if rng.random() < 0.1:
                log.add(base + rng.uniform(0, 480), "access_denied", person, role="x", permission="p", route="/a")
        for i in range(rng.randint(0, 2)):                                    # approvals, a few a day
            a, b = rng.sample(["eng1", "eng2", "eng3"], 2)
            log.add(base + rng.uniform(0, 480), "correction_approved", a, id=day * 10 + i, proposer=b, approver=a)
        log.add(base + rng.uniform(60, 420), "publication", "eng1", id=day, run=day)
        for person in ("eng1", "eng2", "analyst1", "auditor1"):              # an export now and then
            if rng.random() < 0.3:
                log.add(base + rng.uniform(0, 480), "data_exported", person, export="sites", rows=920, region="all")
    expected = set()
    attack = 12 * 24 * 60 + 600                                               # day 12, 19:00 local
    for i in range(6):
        log.add(attack + i, "login_failed", "eng3", reason="wrong_password", attempt=i + 1)
    expected.add(("SB-01", "eng3"))
    for i in range(6):
        log.add(attack + 60 + i, "access_denied", "analyst1", role="Data Analyst", permission="core:publish", route="/p")
    expected.add(("SB-04", "analyst1"))
    log.add(20 * 24 * 60 + 18 * 60, "admin_action", "admin1", action="change_role", target="eng2")   # 03:00 local
    expected.add(("SB-07", "admin1"))
    for i in range(6):                                                        # day 25, 14:00 local
        log.add(25 * 24 * 60 + 300 + i * 3, "data_exported", "eng2", export="equipment", rows=4000, region="all")
    expected.add(("SB-10", "eng2"))
    log.rows.sort(key=lambda r: r["occurred_at"])
    for number, row in enumerate(log.rows, start=1):
        row["event_id"] = number
    assert log.found() == expected


# --------------------------------------------------------------------------- through the API

def analyse_now(client, token):
    response = client.post("/security/analyse", headers=token)
    assert response.status_code == 201, response.text
    return response.json()


def test_findings_from_real_events_risk_and_auditor_only_triage(client, db, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    for _ in range(5):
        login(client, "eng1", "wrong-password-for-the-test")                 # burst, and the account locks
    intern = bearer(token_for(client, "intern1"))
    for _ in range(5):
        client.get("/integrity/alerts", headers=intern)                       # probing
    auditor, admin = bearer(token_for(client, "auditor1")), bearer(token_for(client, "admin1"))

    first = analyse_now(client, auditor)
    assert first["new_findings"] >= 2 and analyse_now(client, auditor)["new_findings"] == 0   # never twice
    findings = client.get("/security/findings", headers=admin).json()["items"]
    found = {(f["detector_id"], f["subject"]) for f in findings}
    assert {("SB-01", "eng1"), ("SB-04", "intern1")} <= found
    risk = client.get("/security/risk", headers=auditor).json()
    assert {r["username"] for r in risk} >= {"eng1", "intern1"}
    assert client.get("/security/risk", headers=bearer(token_for(client, "analyst1"))).status_code == 403

    probing = next(f for f in findings if f["detector_id"] == "SB-04")
    url = f"/security/findings/{probing['finding_id']}/triage"
    body = {"status": "false_positive", "note": "Intern was testing the training material."}
    assert client.post(url, json=body, headers=admin).status_code == 403          # only Auditors triage
    decided = client.post(url, json=body, headers=auditor)
    assert decided.status_code == 200 and decided.json()["triaged_by"] == "auditor1"
    assert "intern1" not in {r["username"] for r in client.get("/security/risk", headers=auditor).json()}
    messages = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("behaviour_analysis events=") for m in messages)
    assert any(m.startswith(f"security_finding_triaged id={probing['finding_id']}") for m in messages)


def test_nobody_triages_a_finding_about_themselves(client, db, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    auditor = bearer(token_for(client, "auditor1"))
    for _ in range(5):
        client.get("/admin/users", headers=auditor)                           # the auditor probes
    analyse_now(client, auditor)
    own = client.get("/security/findings?subject=auditor1&detector=SB-04", headers=auditor).json()["items"][0]
    refused = client.post(f"/security/findings/{own['finding_id']}/triage",
                          json={"status": "false_positive", "note": "It was only me."}, headers=auditor)
    assert refused.status_code == 403
    assert any("sod_violation rule=SoD-6 action=triage_own_finding username=auditor1" in r.getMessage()
               for r in caplog.records)
    with db.connect() as conn, pytest.raises(IntegrityError, match="CHECK constraint failed"):
        conn.execute(update(security_finding).where(security_finding.c.finding_id == own["finding_id"])
                     .values(triaged_by="auditor1", status="false_positive"))   # the database refuses it too
    with db.connect() as conn:
        assert conn.execute(select(security_finding.c.status)
                            .where(security_finding.c.finding_id == own["finding_id"])).scalar_one() == "open"
