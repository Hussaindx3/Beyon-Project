"""Scheduled jobs and clean-up of expired revocations (finding F-08, SR-06, SR-07, TC-22)."""
import threading
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
import yaml
from sqlalchemy import insert, select, update

from app import jobs
from app.auth import purge_expired_revocations
from app.config import Settings, settings
from app.jobs import ACTOR, Job, Scheduler, default_jobs, run_forever
from app.schema import audit_event, chain_anchor, integrity_alert, integrity_check, revoked_tokens, sites
from app.users import create_user
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import NEW_USER, people, token_for  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def heartbeat_in_tmp(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "jobs_heartbeat_file", str(tmp_path / "heartbeat"))


# --------------------------------------------------------------------------- the scheduler

def test_each_job_runs_at_start_and_then_at_its_own_interval(db):
    ran, clock = [], Clock()
    scheduler = Scheduler(db, [Job("every_minute", 1, lambda conn: ran.append("a") or "ok"),
                               Job("every_hour", 60, lambda conn: ran.append("b") or "ok")], clock)
    assert scheduler.tick() == ["every_minute", "every_hour"]               # both run at start-up
    clock.now += 30
    assert scheduler.tick() == []
    clock.now += 31
    assert scheduler.tick() == ["every_minute"]
    clock.now += 60 * 60
    assert scheduler.tick() == ["every_minute", "every_hour"]
    assert ran == ["a", "b", "a", "a", "b"]


def test_a_failing_job_is_logged_without_details_and_does_not_stop_the_others(db, caplog):
    caplog.set_level("INFO", logger="ran_security")

    def broken(conn):
        raise RuntimeError("secret detail that must stay out of the evidence")

    clock = Clock()
    scheduler = Scheduler(db, [Job("broken", 1, broken), Job("fine", 1, lambda conn: "done")], clock)
    assert scheduler.tick() == ["broken", "fine"]
    evidence = [r for r in caplog.records if r.name == "ran_security"]
    assert any(r.levelname == "ERROR" and r.getMessage() == f"job_failed job=broken username={ACTOR}"
               for r in evidence)
    assert any(r.getMessage().startswith("job_finished job=fine done") for r in evidence)
    assert not any("secret detail" in r.getMessage() for r in evidence)
    clock.now += 61
    assert "broken" in scheduler.tick()                                       # tried again at its next turn


def test_the_heartbeat_is_touched_on_every_tick(db):
    beat = Path(settings.jobs_heartbeat_file)
    clock = Clock()
    scheduler = Scheduler(db, [], clock)
    scheduler.tick()
    first = beat.stat().st_mtime_ns
    clock.now += 30
    scheduler.tick()
    assert beat.exists() and beat.stat().st_mtime_ns >= first


def test_the_loop_stops_when_docker_asks(db):
    stop = threading.Event()
    scheduler = Scheduler(db, [Job("last", 1, lambda conn: stop.set() or "ok")])
    worker = threading.Thread(target=run_forever, args=(scheduler, stop, 60))
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive()


def test_schedule_comes_from_the_settings(monkeypatch):
    monkeypatch.setattr(settings, "integrity_check_minutes", 5)
    found = {job.name: job.minutes for job in default_jobs()}
    assert found == {"revoked_token_cleanup": 60, "integrity_check": 5, "behaviour_analysis": 60,
                     "audit_chain_anchor": 60}
    assert list(found)[-1] == "audit_chain_anchor"                           # anchors the other jobs' events too


# --------------------------------------------------------------------------- F-08: expired revocations

def test_only_revocations_of_expired_tokens_are_forgotten(client, db):
    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        user_id = conn.execute(select(revoked_tokens.c.user_id).limit(1)).scalar()   # none yet
        assert user_id is None
    token = login(client).json()["access_token"]
    assert client.post("/auth/logout", headers=bearer(token)).status_code == 204
    with db.connect() as conn:
        user_id = conn.execute(select(revoked_tokens.c.user_id)).scalar_one()
        conn.execute(insert(revoked_tokens), [
            {"jti": "old", "user_id": user_id, "expires_at": now - timedelta(days=1)},
            {"jti": "just-expired", "user_id": user_id, "expires_at": now - timedelta(minutes=1)},
        ])
        conn.commit()
        assert purge_expired_revocations(conn) == 1                         # only the old one
        left = set(conn.execute(select(revoked_tokens.c.jti)).scalars())
    assert "old" not in left and "just-expired" in left and len(left) == 2   # the 5-minute grace keeps the other
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401  # the logged-out token stays dead


# --------------------------------------------------------------------------- the real jobs (TC-22)

def test_a_direct_change_is_found_by_the_scheduled_check_without_anyone_starting_it(client, lab, db, caplog):
    caplog.set_level("INFO", logger="ran_security")
    publish(client, lab, corrected_run(client, lab)["run_id"])
    with db.connect() as conn:
        target = conn.execute(select(sites.c.site_id).order_by(sites.c.site_id)).scalars().first()
        conn.execute(update(sites).where(sites.c.site_id == target).values(latitude=Decimal("26.000000")))
        conn.commit()

    assert Scheduler(db, default_jobs()).tick() == ["revoked_token_cleanup", "integrity_check", "behaviour_analysis",
                                                    "audit_chain_anchor"]

    with db.connect() as conn:
        check = conn.execute(select(integrity_check).order_by(integrity_check.c.check_id.desc())).mappings().first()
        alerts = conn.execute(select(integrity_alert).where(integrity_alert.c.check_id == check["check_id"])).mappings().all()
        anchor = conn.execute(select(chain_anchor).order_by(chain_anchor.c.anchor_id.desc())).mappings().first()
        by_jobs = set(conn.execute(select(audit_event.c.event_type).where(audit_event.c.username == ACTOR)).scalars())
    assert check["started_by"] == ACTOR and check["mismatched"] == 1
    assert [(a["record_id"], a["kind"], a["detected_by"]) for a in alerts] == [(target, "mismatch", ACTOR)]
    assert anchor["anchored_by"] == ACTOR                                    # the chain was intact and anchored
    assert {"integrity_check", "integrity_alert", "job_finished", "audit_chain_verified"} <= by_jobs
    warnings = client.get("/security/events", headers=bearer(token_for(client, "auditor1"))).json()["items"]
    assert any(e["event_type"] == "integrity_alert" and e["username"] == ACTOR for e in warnings)


def test_a_broken_audit_chain_is_reported_by_the_scheduled_job(client, db, caplog):
    caplog.set_level("INFO", logger="ran_security")
    login(client, password="wrong-password-for-the-chain")                   # puts events in the chain
    with db.connect() as conn:
        first = conn.execute(select(audit_event.c.event_id).order_by(audit_event.c.event_id)).scalars().first()
        conn.execute(update(audit_event).where(audit_event.c.event_id == first).values(message="edited"))
        conn.commit()
    assert "audit_chain_anchor" in Scheduler(db, default_jobs()).tick()
    assert any(r.levelname == "ERROR" and r.getMessage().startswith("audit_chain_broken problem=hash_mismatch")
               and f"username={ACTOR}" in r.getMessage() for r in caplog.records)
    with db.connect() as conn:
        assert conn.execute(select(chain_anchor)).first() is None             # a broken chain is never anchored


def test_no_account_can_be_named_like_the_scheduler(client, db, people):
    with db.connect() as conn, pytest.raises(ValueError, match="Username must be"):
        create_user(conn, ACTOR, "Auditor", PASSWORD)
    admin = bearer(token_for(client, "admin1"))
    assert client.post("/admin/users", json={**NEW_USER, "username": ACTOR}, headers=admin).status_code == 422


# --------------------------------------------------------------------------- the container

def test_the_jobs_container_is_unreachable_and_holds_only_what_it_needs():
    service = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["jobs"]
    assert service["command"] == ["python", "-m", "app.jobs"]
    assert "BEHAVIOUR_ANALYSIS_MINUTES" in service["environment"]
    assert "ports" not in service and service["networks"] == ["backend"]     # no port, not on the proxy network
    assert set(service["secrets"]) == {"app_db_password", "record_hmac_key", "audit_chain_key", "data_encryption_key"}
    heartbeat = Settings.model_fields["jobs_heartbeat_file"].default
    assert heartbeat in " ".join(service["healthcheck"]["test"]) and service["restart"] == "unless-stopped"
    assert not heartbeat.startswith("/tmp/")                    # not the shared temporary folder (Bandit B108)
    assert jobs.TICK_SECONDS * 4 <= 120                                       # the health check allows missed ticks
