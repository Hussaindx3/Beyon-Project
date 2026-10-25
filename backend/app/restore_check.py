"""Checks a RESTORED copy of the database with the lab's own keys (runbook section 7, TC-40).

    docker compose exec -T -e POSTGRES_DB=<scratch database> api python -m app.restore_check < <anchor file>

tools/restore_drill.py runs it inside the API container, pointed at the scratch database the backup was
restored into: POSTGRES_DB is changed for this one command only, so the live database is never touched.
It only reads:

* the audit chain, walked from its first event and compared with the anchors saved WITH the backup (read
  from standard input) and those in the restored database, as POST /audit/verify-chain does;
* every trusted record: its seal recomputed with the record key and its encrypted fields decrypted with
  the data key, as POST /integrity/verify does, but without storing a check or an alert.

A backup is only worth something if it can be read back with the keys kept in the secrets folder; this is
what it proves. It prints one line of JSON with counts only: no record value, no hash, no key.
"""
import json
import sys
from collections import Counter

from sqlalchemy import select

from app.audit import parse_anchor_lines, verify_chain
from app.config import settings
from app.integrity import latest_seals, record_status
from app.schema import core_tables
from quality.engine import PRIMARY_KEY

PROBLEMS = ("mismatch", "unsealed", "missing", "unknown_key")


def seal_counts(conn) -> Counter:
    """How many trusted records verify, and how many do not and why (nothing is written)."""
    counts = Counter()
    for name, table in core_tables.items():
        seals = latest_seals(conn, name)
        seen = set()
        for row in conn.execute(select(table)).mappings():
            record_id = str(row[PRIMARY_KEY[name]])
            seen.add(record_id)
            counts[record_status(name, row, seals.get(record_id))] += 1
        counts["missing"] += len(seals.keys() - seen)          # sealed once, not in the copy
    return counts


def check(conn, anchor_lines) -> dict:
    file_anchors = parse_anchor_lines(anchor_lines)
    chain = verify_chain(conn, file_anchors)
    seals = seal_counts(conn)
    return {"database": settings.postgres_db,
            "events_checked": chain["events_checked"], "anchors_checked": chain["anchors_checked"],
            "file_anchors": len(file_anchors), "chain_valid": chain["valid"], "chain_problem": chain["problem"],
            "first_bad_event_id": chain["first_bad_event_id"],
            "records_checked": sum(seals[s] for s in ("verified", "mismatch", "unsealed", "unknown_key")),
            "verified": seals["verified"], **{p: seals[p] for p in PROBLEMS},
            "ok": chain["valid"] and not any(seals[p] for p in PROBLEMS)}


def main() -> int:
    lines = [] if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read().splitlines()
    from app.db import engine
    with engine.connect() as conn:
        result = check(conn, lines)
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
