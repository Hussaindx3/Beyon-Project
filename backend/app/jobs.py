"""Scheduled jobs: checks and clean-up that happen even when nobody starts them (F-08, SR-06, SR-07).

Runs in its own container ("jobs" in docker-compose.yml) with `python -m app.jobs`:

    job                     every (default)                what it does
    revoked_token_cleanup   TOKEN_CLEANUP_MINUTES (60)     forget revocations of tokens that expired anyway (F-08)
    integrity_check         INTEGRITY_CHECK_MINUTES (60)   the same check as POST /integrity/verify, so a record
                                                           changed directly in the database is reported within
                                                           the hour even if nobody runs a check
    behaviour_analysis      BEHAVIOUR_ANALYSIS_MINUTES (60) look for suspicious patterns in the audit log
                                                           (failed sign-in bursts, probing, ...) and store findings
    audit_chain_anchor      AUDIT_ANCHOR_MINUTES (60)      verify the audit chain; if intact, anchor its head
                                                           (database and anchors volume); if broken, log an ERROR

Every job runs once at start-up, then at its interval.

Security behaviour:
* the container publishes no port and is not on the proxy network; it holds
  neither the token signing key nor the database administrator password;
* it connects as the limited ran_app account; the database itself refuses to
  delete the revocation of a token that is still valid (migration 0011);
* jobs act as "system:jobs", a name no account can have (":" is not allowed in
  user names), so the audit log always tells scheduled actions from people's;
* every run is logged (job_finished or job_failed) and therefore chained; a
  failing job never stops the others and is tried again at its next turn;
* a heartbeat file is touched on every loop, so Docker marks the container
  unhealthy if the loop ever stops.
"""
import logging
import signal
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from app import audit
from app.auth import purge_expired_revocations
from app.config import settings
from app.integrity import run_check
from app.security_monitor import run_analysis

ACTOR = "system:jobs"
TICK_SECONDS = 30

security_log = logging.getLogger("ran_security")
logger = logging.getLogger("ran_jobs")              # error details (never "ran_security": no stack traces in evidence)


# --------------------------------------------------------------------------- the jobs

def revoked_token_cleanup(conn) -> str:
    return f"removed={purge_expired_revocations(conn)}"


def integrity_check(conn) -> str:
    check = run_check(conn, ACTOR)
    problems = check["mismatched"] + check["unsealed"] + check["missing"] + check["unknown_key"]
    return f"check={check['check_id']} checked={check['records_checked']} problems={problems}"


def behaviour_analysis(conn) -> str:
    result = run_analysis(conn, ACTOR)
    return f"events={result['events_analysed']} new_findings={result['new_findings']}"


def audit_chain_anchor(conn) -> str:
    result, anchored = audit.verify_and_anchor(conn, ACTOR)
    return f"valid={result['valid']} events={result['events_checked']} anchored={anchored}"


@dataclass
class Job:
    name: str
    minutes: int
    action: Callable
    next_run: float = 0.0                            # monotonic seconds; 0 means "at the first tick"


def default_jobs() -> list:
    """Clean-up first and anchoring last, so the anchor also covers the events of the other jobs."""
    return [Job("revoked_token_cleanup", settings.token_cleanup_minutes, revoked_token_cleanup),
            Job("integrity_check", settings.integrity_check_minutes, integrity_check),
            Job("behaviour_analysis", settings.behaviour_analysis_minutes, behaviour_analysis),
            Job("audit_chain_anchor", settings.audit_anchor_minutes, audit_chain_anchor)]


# --------------------------------------------------------------------------- the scheduler

class Scheduler:
    def __init__(self, engine, jobs: list, clock: Callable[[], float] = time.monotonic):
        self.engine, self.jobs, self.clock = engine, jobs, clock

    def tick(self) -> list:
        """Run every job that is due and touch the heartbeat. Returns the names of the jobs that ran."""
        now, ran = self.clock(), []
        for job in self.jobs:
            if now >= job.next_run:
                self.run(job)
                job.next_run = now + job.minutes * 60
                ran.append(job.name)
        self.heartbeat()
        return ran

    def run(self, job: Job) -> bool:
        started = time.monotonic()
        try:
            with self.engine.connect() as conn:
                detail = job.action(conn)
        except Exception:
            logger.exception("Job %s failed", job.name)              # details in the container log only
            security_log.error("job_failed job=%s username=%s", job.name, ACTOR)
            return False
        security_log.info("job_finished job=%s %s seconds=%.1f username=%s",
                          job.name, detail, time.monotonic() - started, ACTOR)
        return True

    @staticmethod
    def heartbeat() -> None:
        path = Path(settings.jobs_heartbeat_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()


def run_forever(scheduler: Scheduler, stop: threading.Event, tick_seconds: float = TICK_SECONDS) -> None:
    while not stop.is_set():
        scheduler.tick()
        stop.wait(tick_seconds)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # Fail fast: without these keys the checks cannot run (the token key is deliberately absent)
    settings.record_signing_key()
    settings.audit_signing_key()
    settings.data_encryption_secret()

    from app.db import audit_engine, engine                     # imported here so the module can be tested without a database
    security_log.setLevel(logging.INFO)
    audit.target_engine = audit_engine                # its own connections (F-36)
    security_log.addHandler(audit.AuditChainHandler())

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):   # "docker compose stop" sends SIGTERM to process 1
        signal.signal(sig, lambda *_: stop.set())
    security_log.info("jobs_started integrity_check=%smin behaviour_analysis=%smin audit_chain_anchor=%smin "
                      "revoked_token_cleanup=%smin username=%s", settings.integrity_check_minutes,
                      settings.behaviour_analysis_minutes, settings.audit_anchor_minutes,
                      settings.token_cleanup_minutes, ACTOR)
    run_forever(Scheduler(engine, default_jobs()), stop)
    security_log.info("jobs_stopped username=%s", ACTOR)


if __name__ == "__main__":
    main()
