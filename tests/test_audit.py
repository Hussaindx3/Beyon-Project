"""Tamper-evident audit log (SR-07, TC-08, finding F-04): every security event in a hash chain."""
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, delete, select, update

from app import audit
from app.audit import GENESIS, chain_hash
from app.config import settings
from app.schema import audit_event
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401  (shared fixtures)
from tests.test_rbac import people, token_for  # noqa: F401


def auditor(client):
    return bearer(token_for(client, "auditor1"))


def events(db) -> list:
    with db.connect() as conn:
        return [dict(r) for r in conn.execute(select(audit_event).order_by(audit_event.c.event_id)).mappings()]


def check(client, headers):
    response = client.post("/audit/verify-chain", headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def history(client, people):
    """Some real activity: a failed login, successful logins and a refused request."""
    login(client, username="eng1", password="not-the-right-password")
    intern = bearer(token_for(client, "intern1"))
    client.get("/admin/users", headers=intern)                                  # access denied
    return auditor(client)


def test_security_events_are_recorded_in_order_and_chained(client, db, history):
    stored = events(db)
    types = [e["event_type"] for e in stored]
    assert {"login_failed", "login_success", "access_denied"} <= set(types)
    assert stored[0]["prev_hash"] == GENESIS
    assert all(later["prev_hash"] == earlier["event_hash"] for earlier, later in zip(stored, stored[1:]))
    denied = next(e for e in stored if e["event_type"] == "access_denied")
    assert denied["username"] == "intern1" and denied["severity"] == "WARNING"
    assert not any(PASSWORD in e["message"] or "not-the-right-password" in e["message"] for e in stored)


def test_auditors_read_events_and_security_events(client, history):
    page = client.get("/audit/events?event_type=login_failed", headers=history).json()
    assert page["total"] == 1 and page["items"][0]["username"] == "eng1"
    warnings = client.get("/security/events", headers=history).json()["items"]
    assert warnings and all(e["severity"] in ("WARNING", "ERROR") for e in warnings)
    assert "login_success" not in {e["event_type"] for e in warnings}
    engineer = bearer(token_for(client, "eng1"))
    assert client.get("/audit/events", headers=engineer).status_code == 403


def test_intact_chain_verifies_and_is_anchored(client, db, history):
    result = check(client, history)
    assert result["valid"] and result["problem"] is None and result["events_checked"] >= 4
    anchors = Path(settings.audit_anchor_file).read_text().splitlines()
    assert json.loads(anchors[-1])["last_event_id"] == result["anchored_event_id"]
    assert any(e["event_type"] == "audit_chain_verified" for e in events(db))     # the check is itself audited


def test_an_edited_event_is_detected(client, db, history, caplog):
    caplog.set_level("INFO", logger="ran_security")
    target = next(e for e in events(db) if e["event_type"] == "login_failed")
    with db.connect() as conn:                               # someone with database access hides the attempt
        conn.execute(update(audit_event).where(audit_event.c.event_id == target["event_id"])
                     .values(message="login_success username=eng1"))
        conn.commit()
    result = check(client, history)
    assert (result["valid"], result["problem"], result["first_bad_event_id"]) == \
        (False, "hash_mismatch", target["event_id"])
    assert result["anchored_event_id"] is None
    assert any("audit_chain_broken problem=hash_mismatch" in r.getMessage() for r in caplog.records)


def test_a_deleted_event_breaks_the_chain(client, db, history):
    stored = events(db)
    victim, following = stored[1], stored[2]
    with db.connect() as conn:
        conn.execute(delete(audit_event).where(audit_event.c.event_id == victim["event_id"]))
        conn.commit()
    result = check(client, history)
    assert (result["problem"], result["first_bad_event_id"]) == ("link_broken", following["event_id"])


def test_rebuilding_the_chain_without_the_key_does_not_help(client, db, history):
    """Delete an event, then recompute every later hash with a guessed key: still detected."""
    stored = events(db)
    with db.connect() as conn:
        conn.execute(delete(audit_event).where(audit_event.c.event_id == stored[1]["event_id"]))
        prev = stored[0]["event_hash"]
        for event in stored[2:]:
            forged = chain_hash(b"guessed-key-" * 4, prev, event["occurred_at"], event["severity"],
                                event["event_type"], event["username"], event["message"])
            conn.execute(update(audit_event).where(audit_event.c.event_id == event["event_id"])
                         .values(prev_hash=prev, event_hash=forged))
            prev = forged
        conn.commit()
    assert check(client, history)["problem"] == "hash_mismatch"


def test_cutting_events_off_the_end_is_caught_by_the_anchor(client, db, history):
    anchored = check(client, history)["anchored_event_id"]
    with db.connect() as conn:                               # remove the anchored event and everything after it
        conn.execute(delete(audit_event).where(audit_event.c.event_id >= anchored))
        conn.commit()
    result = check(client, history)
    assert (result["valid"], result["problem"], result["first_bad_event_id"]) == (False, "truncated", anchored)


def test_the_anchor_file_still_catches_it_if_the_anchor_table_is_emptied(client, db, history):
    from app.schema import chain_anchor
    anchored = check(client, history)["anchored_event_id"]
    with db.connect() as conn:
        conn.execute(delete(audit_event).where(audit_event.c.event_id >= anchored))
        conn.execute(delete(chain_anchor))                    # the attacker also clears the copy in the database
        conn.commit()
    assert check(client, history)["problem"] == "truncated"  # the copy on the other volume remains


def test_a_damaged_line_in_the_anchor_file_is_named_and_can_be_removed(client, db, history, caplog):
    """F-13: a power cut left an anchor line as zero bytes; every check then failed as "truncated at -1"."""
    caplog.set_level("INFO", logger="ran_security")
    check(client, history)                                   # line 1: a good anchor
    path = Path(settings.audit_anchor_file)
    with path.open("ab") as handle:                          # line 2: what the power cut left behind
        handle.write(b"\x00" * 198 + b"\n")
    result = check(client, history)
    assert (result["valid"], result["problem"], result["anchor_file_line"]) == (False, "anchor_file_damaged", 2)
    assert result["first_bad_event_id"] is None and result["anchored_event_id"] is None
    assert any("audit_chain_broken problem=anchor_file_damaged first_bad_event=None anchor_file_line=2"
               in r.getMessage() for r in caplog.records)
    # The repair: keep a copy as evidence, remove only the damaged line; the next check anchors again
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("".join(line + "\n" for line in lines if line.strip("\x00 ")), encoding="utf-8")
    repaired = check(client, history)
    assert repaired["valid"] and repaired["anchored_event_id"] is not None


def test_bytes_that_are_not_text_are_a_damaged_line_not_a_server_error(client, history):
    path = Path(settings.audit_anchor_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\xff\xfe garbage\n")
    result = check(client, history)
    assert (result["problem"], result["anchor_file_line"]) == ("anchor_file_damaged", 1)


def test_each_anchor_is_forced_to_disk(client, history, monkeypatch):
    synced = []
    monkeypatch.setattr(audit.os, "fsync", lambda fd: synced.append(fd))
    assert check(client, history)["valid"]
    assert len(synced) == 1


def test_a_failing_audit_database_does_not_block_the_request(client, people, monkeypatch, caplog):
    monkeypatch.setattr(audit, "target_engine", create_engine("sqlite://"))   # no audit tables there
    caplog.set_level("INFO")
    assert login(client, username="eng1", password="not-the-right-password").status_code == 401
    assert any("audit_write_failed event=login_failed" in r.getMessage() for r in caplog.records)
