"""Network alerts from Suricata into the audit chain and the security findings (phase 3, step 3.4).

    docker compose exec api python -m app.ids_import live        the last live run (tools/ids_scan.py --live)
    docker compose exec api python -m app.ids_import <capture>   the results of one saved capture

Suricata writes its alerts to data/suricata/<name>/eve.json on the laptop; the API container sees that
folder read-only as /data/suricata/<name>/eve.json. Each group of alerts (one rule between the same two
addresses) becomes one "ids_alert" warning in the hash-chained audit log, the same evidence as every
sign-in and refusal. The behaviour analysis then turns each one into a finding of detector SB-11
("Network alert (Suricata)"), next to the findings from the audit log on the dashboard's Security page:
one page shows what the network saw and what the application saw (a small SIEM view).

Security behaviour:
* it runs inside the API container with the limited database account and needs no password and
  no new endpoint: the import adds no new door into the lab;
* it is given a name, never a path: the file is always /data/suricata/<name>/eve.json, so it cannot
  be pointed at the secrets or anywhere else; the folder is read-only and large files are refused;
* an alert keeps only its rule number and name, the two addresses and the time, never the payload,
  a cookie or a header, so the audit log stays free of data values and passwords;
* importing the same file again adds nothing: every group has a key, and keys already in the chain
  are skipped;
* Suricata's own decoder and stream events (rules 2200000 to 2299999) are counted but not imported:
  on the loopback adapter they were noise (22 Oct), and alert fatigue hides the alerts that matter;
  one import adds at most MAX_GROUPS events, so a flood of alerts cannot flood the audit log;
* it acts as "system:ids", a name no account can have (":" is not allowed in user names).
"""
import hashlib
import ipaddress
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.engine import Connection

from app.schema import audit_event

ACTOR = "system:ids"
EVENT = "ids_alert"
RESULTS = Path("/data/suricata")                 # ./data/suricata on the laptop, mounted read-only
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
ENGINE_EVENTS = range(2200000, 2300000)          # Suricata's decoder and stream events
MAX_BYTES = 200 * 1024 ** 2
MAX_GROUPS = 200
_KEY = re.compile(r"(?:^| )key=([0-9a-f]{16})(?: |$)")

security_log = logging.getLogger("ran_security")


class ImportProblem(ValueError):
    """The results cannot be imported (no such name, no file, too large)."""


@dataclass
class AlertGroup:
    sid: int
    rule: str              # the rule's name, spaces as "_" (audit fields are key=value without spaces)
    src: str
    dst: str
    first: datetime        # UTC, whole seconds
    count: int

    @property
    def key(self) -> str:
        text = f"{self.sid}|{self.src}|{self.dst}|{self.first.isoformat()}"
        return hashlib.sha256(text.encode()).hexdigest()[:16]


def eve_file(name: str, results: Path = RESULTS) -> Path:
    if not NAME.fullmatch(name) or name == "lib":
        raise ImportProblem("Give the name of a Suricata result folder, for example: live")
    path = results / name / "eve.json"
    if not path.is_file():
        raise ImportProblem(f"No Suricata results named '{name}'. Run python -m tools.ids_scan first.")
    if path.stat().st_size > MAX_BYTES:
        raise ImportProblem(f"The results of '{name}' are larger than {MAX_BYTES // 1024 ** 2} MB; not imported.")
    return path


def _rule_name(signature) -> str:
    return re.sub(r"[^A-Za-z0-9.,:()/+-]+", "_", str(signature or ""))[:100].strip("_") or "unnamed"


def read_alerts(lines) -> tuple[list[AlertGroup], Counter]:
    """The alerts of eve.json lines, grouped by rule and addresses, oldest first, and what was counted."""
    groups: dict[tuple, AlertGroup] = {}
    counted: Counter = Counter()
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            counted["unreadable"] += 1
            continue
        if not isinstance(event, dict) or event.get("event_type") != "alert":
            continue
        try:
            sid = int(event["alert"]["signature_id"])
            src = str(ipaddress.ip_address(event["src_ip"]))
            dst = str(ipaddress.ip_address(event["dest_ip"]))
            at = datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
        except (KeyError, TypeError, ValueError):
            counted["unreadable"] += 1
            continue
        if sid in ENGINE_EVENTS:
            counted["engine_events"] += 1
            continue
        counted["alerts"] += 1
        at = at.astimezone(timezone.utc).replace(microsecond=0)
        group = groups.get((sid, src, dst))
        if group is None:
            groups[(sid, src, dst)] = AlertGroup(sid, _rule_name(event["alert"].get("signature")), src, dst, at, 1)
        else:
            group.count += 1
            group.first = min(group.first, at)
    return sorted(groups.values(), key=lambda g: (g.first, g.sid, g.src, g.dst)), counted


def known_keys(conn: Connection) -> set:
    messages = conn.execute(select(audit_event.c.message).where(audit_event.c.event_type == EVENT)).scalars()
    return {found.group(1) for message in messages if (found := _KEY.search(message or ""))}


def import_alerts(conn: Connection, groups: list[AlertGroup], counted: Counter, sensor: str) -> dict:
    """Write the new groups to the audit chain, then run the behaviour analysis so they become findings."""
    from app.security_monitor import run_analysis      # here, so reading eve.json needs no rules or database

    known = known_keys(conn)
    new = [g for g in groups if g.key not in known]
    imported = new[:MAX_GROUPS]
    for g in imported:
        security_log.warning("%s sid=%s rule=%s alerts=%s src=%s dst=%s first=%s sensor=%s key=%s username=%s",
                             EVENT, g.sid, g.rule, g.count, g.src, g.dst, g.first.strftime("%Y-%m-%dT%H:%M:%SZ"),
                             sensor, g.key, ACTOR)
    security_log.info("ids_import sensor=%s alerts=%s groups=%s imported=%s already_imported=%s over_limit=%s "
                      "engine_events=%s unreadable=%s username=%s", sensor, counted["alerts"], len(groups),
                      len(imported), len(groups) - len(new), len(new) - len(imported), counted["engine_events"],
                      counted["unreadable"], ACTOR)
    analysis = run_analysis(conn, ACTOR)
    return {"alerts": counted["alerts"], "groups": len(groups), "imported": len(imported),
            "already_imported": len(groups) - len(new), "over_limit": len(new) - len(imported),
            "engine_events": counted["engine_events"], "unreadable": counted["unreadable"],
            "new_findings": analysis["new_by_detector"].get("SB-11", 0)}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: python -m app.ids_import <name>    for example: python -m app.ids_import live")
        return 2
    try:
        path = eve_file(args[0])
    except ImportProblem as problem:
        print(problem)
        return 2
    with path.open(encoding="utf-8", errors="replace") as lines:
        groups, counted = read_alerts(lines)

    from app import audit
    from app.config import settings
    from app.db import audit_engine, engine                          # imported here so the module can be tested without a database
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings.audit_signing_key()                      # fail fast: without the chain key no evidence can be written
    security_log.setLevel(logging.INFO)
    audit.target_engine = audit_engine                # its own connections (F-36)
    security_log.addHandler(audit.AuditChainHandler())
    with engine.connect() as conn:
        result = import_alerts(conn, groups, counted, args[0])
    print(f"Alerts in {args[0]}: {result['alerts']} in {result['groups']} group(s); "
          f"Suricata's own stream events left out: {result['engine_events']}")
    print(f"Imported into the audit chain: {result['imported']} new, {result['already_imported']} already there"
          + (f", {result['over_limit']} over the limit of {MAX_GROUPS}" if result["over_limit"] else ""))
    print(f"New network findings (SB-11) on the dashboard's Security page: {result['new_findings']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
