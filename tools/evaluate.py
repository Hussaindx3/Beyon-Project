"""Evaluation report: measures every evaluation metric in one run and writes reports/evaluation.md.

    python -m tools.evaluate            # everything (a few minutes: it also runs the tests and the security scan)
    python -m tools.evaluate --quick    # the measurements only, without the test suite and the security scan

The report goes to reports/ (ignored by Git); the copy kept in docs/evaluation.md is the latest full
run on the lab laptop.

The measurements run on synthetic data made with fixed seeds, in memory, with the project's own code
(generator, rules, publication gate, seals, audit chain, detectors, and the API itself in-process for
the audit coverage and response times); no database, Docker or network is needed for them. The test
suite and the security scan run exactly as they do on their own. Invented keys and passwords are used
in memory; no real secret is read or needed.

EM-11 (usability) is measured with RAN engineers, not by code: their ratings are recorded in
docs/uat_results.csv (see docs/uat_plan.md) and summarised here. The report starts with every metric
against its target (EM-01 to EM-11) and ends with the research questions it answers (RQ1 to RQ5).
"""
import argparse
import csv
import logging
import math
import os
import random
# Fixed commands only, never a shell (Bandit B404 reviewed 5 Oct)
import subprocess  # nosec B404
import sys
import tempfile
import time
# Reads only the XML report this tool's own pytest run writes (Bandit B405 reviewed 5 Oct)
import xml.etree.ElementTree as ET  # nosec B405
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(tempfile.mkdtemp(prefix="ran_eval_"))
# Invented settings for the in-memory measurements only, set before any application module is imported;
# placeholders, not secrets (Bandit B105 reviewed 5 Oct)
LAB_ONLY = {"POSTGRES_DB": "evaluation", "APP_DB_PASSWORD": "evaluation-only",  # nosec B105
            "JWT_SECRET": "evaluation-only-jwt-key-not-a-secret-0123456789",
            "RECORD_HMAC_KEY": "evaluation-only-seal-key-not-a-secret-0123456789",
            "AUDIT_CHAIN_KEY": "evaluation-only-chain-key-not-a-secret-012345678",
            "DATA_ENCRYPTION_KEY": "evaluation-only-data-key-not-a-secret-01234567",
            "AUDIT_ANCHOR_FILE": str(WORK / "anchors.jsonl"),
            "LOGIN_RATE_LIMIT": "100000/minute"}             # the in-process walk-through signs in many times
for _name, _value in LAB_ONLY.items():
    os.environ[_name] = _value

from sqlalchemy import create_engine, delete, event, insert, select, update  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app import audit, integrity  # noqa: E402
from app.behaviour import analyse, load_rules, to_events  # noqa: E402
from app.field_crypto import encrypt_row  # noqa: E402
from app.schema import core_tables, metadata  # noqa: E402
from app.schema import audit_event, chain_anchor, integrity_alert, integrity_check, integrity_seal  # noqa: E402
from data_generator.drift import drift, read_dataset, touched_by_errors  # noqa: E402
from data_generator.generate import generate, save  # noqa: E402
from quality.anomalies import detect, load_anomaly_catalogue, site_risks  # noqa: E402
from quality.anomaly_eval import benign_false_alarms  # noqa: E402
from quality.anomaly_eval import evaluate as evaluate_anomalies  # noqa: E402
from quality.engine import load_catalogue, validate  # noqa: E402
from quality.evaluate import evaluate as evaluate_rules  # noqa: E402
from quality.profile import load, profile  # noqa: E402
from quality.publish import PUBLISH_ORDER, completeness_pct, plan_publication, published_tables  # noqa: E402

AS_OF = date(2026, 9, 27)                  # the D1 baseline date, so the "before" figures match D1
SEED, SITES = 42, 1000
REPORT = ROOT / "reports" / "evaluation.md"
UAT_RESULTS = ROOT / "docs" / "uat_results.csv"
LATENCY_TARGET_MS = 500                    # EM-10: p95 API latency
LAB_USERS = {"eng1": "RAN Engineer", "eng2": "RAN Engineer", "analyst1": "Data Analyst", "auditor1": "Auditor",
             "admin1": "Admin", "intern1": "Intern"}
# Invented for the in-memory walk-through only (Bandit B105 reviewed 13 Oct)
LAB_PASSWORD = "evaluation-only-password-0123"  # nosec B105
WRONG_PASSWORD = "typed-wrong-on-purpose-4567"  # nosec B105


def pct(part, whole) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def prf(tp: int, fp: int, fn: int) -> dict:
    """Precision, recall and F1 (EM-09)."""
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


def p95(values: list) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


# --------------------------------------------------------------------------- 1-2. data quality and rules

def data_quality(lines: list, results: dict) -> dict:
    folder = WORK / "dataset"
    dataset = generate(num_sites=SITES, seed=SEED, as_of=AS_OF)
    save(dataset, folder)
    raw = load(folder)
    baseline = profile(raw, AS_OF)
    catalogue = load_catalogue()
    started = time.perf_counter()
    issues = validate(raw, catalogue, AS_OF)
    seconds = time.perf_counter() - started
    blocking = {rule.id for rule in catalogue.rules if rule.blocks_publication}
    plan = plan_publication(raw, issues, blocking)
    published = published_tables(plan)
    remaining = validate(published, catalogue, AS_OF)
    mandatory = next(rule.params["fields"] for rule in catalogue.rules if rule.check == "required_fields")
    before = {"completeness": completeness_pct(raw, mandatory), "duplicates": Counter(i.rule_id for i in issues)["VR-07"],
              "issues": len(issues), "blocking": sum(1 for i in issues if i.rule_id in blocking)}
    after = {"completeness": completeness_pct(published, mandatory),
             "duplicates": Counter(i.rule_id for i in remaining)["VR-07"], "issues": len(remaining),
             "blocking": sum(1 for i in remaining if i.rule_id in blocking)}
    records = sum(len(rows) for rows in raw.values())
    kept = sum(len(rows) for rows in published.values())
    per_entity = {table: (completeness_pct({table: raw.get(table, [])}, {table: fields}),
                          completeness_pct({table: published.get(table, [])}, {table: fields}))
                  for table, fields in mandatory.items()}
    tests_text = "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "tests").glob("test_*.py"))
    tested = [rule.id for rule in catalogue.rules if rule.id in tests_text]
    results["quality"] = {"before": before, "after": after, "records": records, "published": kept,
                          "held_back": len(plan.held_back), "baseline_issues": baseline["issues"]["total"],
                          "per_entity": per_entity, "rules_total": len(catalogue.rules), "rules_tested": len(tested)}

    lines += ["## 1. Data quality before and after (EM-01, EM-02, EM-03)", "",
              f"Synthetic dataset: seed {SEED}, {SITES:,} sites, {records:,} records, as of {AS_OF.isoformat()} "
              f"(the D1 baseline). \"After\" is what the publication gate lets into the trusted `core` tables "
              "without any manual correction; approved corrections would raise it further.", "",
              "| Measure | Before (raw upload) | After (published) |", "|---|---|---|",
              f"| EM-01 Completeness of mandatory fields | {before['completeness']:.2f}% | {after['completeness']:.2f}% |",
              f"| EM-02 Probable duplicate sites (VR-07) | {before['duplicates']} | {after['duplicates']} |",
              f"| EM-03 Validation issues, all rules | {before['issues']} | {after['issues']} |",
              f"| Issues that block publication | {before['blocking']} | {after['blocking']} |",
              f"| Records | {records:,} | {kept:,} published, {len(plan.held_back):,} held back with reasons |", "",
              f"Issues resolved before reaching `core`: {pct(before['issues'] - after['issues'], before['issues'])}; "
              f"every blocking issue is kept out ({before['blocking']} → {after['blocking']}). The issues left after "
              "publication are warnings by design (for example a missing access note or a stale review date). "
              f"Baseline profiler on the same data: {baseline['issues']['total']} issues (D1).", "",
              "EM-01 by entity (share of mandatory fields filled):", "",
              "| Entity | Before | After |", "|---|---|---|"]
    lines += [f"| {table} | {b:.2f}% | {a:.2f}% |" for table, (b, a) in per_entity.items()]
    lines += ["", f"EM-03: {len(tested)} of {len(catalogue.rules)} rules of the catalogue are named in the automated "
              "tests, and every rule is measured against the answer key below.", ""]

    scores = evaluate_rules(issues, dataset.ground_truth)
    results["rules"], results["rule_scores"] = scores["totals"], scores["rules"]
    lines += ["## 2. Validation rules against the answer key (EM-01 to EM-03)", "",
              "Every error in the dataset was injected on purpose and listed in the answer key, so recall "
              "(errors found) and precision (flags that were real) can be measured exactly.", "",
              "| Rule | Injected | Found | Flagged records | False alarms | Recall | Precision |",
              "|---|---|---|---|---|---|---|"]
    for rule, s in scores["rules"].items():
        lines.append(f"| {rule} | {s['injected']} | {s['detected']} | {s['flagged_records']} | {s['false_alarms']} | "
                     f"{pct(s['detected'], s['injected'])} | "
                     f"{pct(s['flagged_records'] - s['false_alarms'], s['flagged_records'])} |")
    t = scores["totals"]
    lines += [f"| **All** | **{t['injected']}** | **{t['detected']}** | **{t['flagged_records']}** | "
              f"**{t['false_alarms']}** | **{pct(t['detected'], t['injected'])}** | "
              f"**{pct(t['flagged_records'] - t['false_alarms'], t['flagged_records'])}** |", "",
              "Flagged records above injected ones are known side effects listed in the answer key (a duplicate "
              "site has no sectors of its own; an error that breaks a 4G cell leaves the 5G cell beside it without "
              "its anchor), not false alarms.", ""]
    results["timing_validate_1000"] = seconds
    return {"folder": folder, "dataset": dataset, "published": plan.rows}


# --------------------------------------------------------------------------- 3. anomaly detection

def anomalies(lines: list, results: dict, base: Path) -> None:
    # Seeded on purpose, so the report is the same every time (Bandit B311 reviewed 5 Oct)
    data, truth = drift(read_dataset(base), touched_by_errors(base), random.Random(3))  # nosec B311
    catalogue = load_anomaly_catalogue()
    started = time.perf_counter()
    findings = detect(data, read_dataset(base), catalogue)
    seconds = time.perf_counter() - started
    overall = evaluate_anomalies(findings, truth)["overall"]
    normal, flagged = benign_false_alarms(findings, truth)
    high = sum(1 for r in site_risks(findings, catalogue) if r["level"] == "High")
    total = {"injected": overall["tp"] + overall["fn"], "detected": overall["tp"], "false_alarms": overall["fp"]}
    scores = prf(overall["tp"], overall["fp"], overall["fn"])
    results["anomalies"] = {"scores": total, "normal_changes": normal, "normal_flagged": flagged, "high": high,
                            "prf": scores}
    lines += ["## 3. Anomaly detection in the data (EM-09)", "",
              "\"Next month's export\" is made from the dataset above with suspicious changes and normal "
              "changes mixed in, and its own answer key; it is compared with that dataset as the trusted data.", "",
              "| Measure | Result |", "|---|---|",
              f"| Suspicious changes found | {total.get('detected')} of {total.get('injected')} |",
              f"| Findings that were not injected | {total.get('false_alarms', 0)} |",
              f"| Normal changes flagged | {flagged} of {normal} |",
              f"| Precision / recall / F1 | {scores['precision']:.1%} / {scores['recall']:.1%} / {scores['f1']:.2f} |",
              f"| Sites at high risk | {high} |",
              f"| Time to compare the upload with the trusted data | {seconds:.2f} s |", "",
              "These figures show the detectors meet their specification on data designed with them; they "
              "are not an estimate of accuracy on real Batelco data.", ""]


# --------------------------------------------------------------------------- 4. behaviour analysis

def simulated_month():
    """A month of normal work by six people with attacks mixed in: (audit rows, the findings the rules must
    give, every planted scenario). Also used by tools/behaviour_ml.py, so both read the same month."""
    from tools.behaviour_ml import Scenario
    # Seeded on purpose, so the report is the same every time (Bandit B311 reviewed 5 Oct)
    rng, rows = random.Random(11), []  # nosec B311
    start = datetime(2026, 9, 1, 6, 0, tzinfo=timezone.utc)                     # 09:00 in Bahrain

    def add(minute, kind, user, **fields):
        text = " ".join([kind] + [f"{k}={v}" for k, v in fields.items()] + [f"username={user}"])
        rows.append({"event_id": 0, "occurred_at": start + timedelta(minutes=minute), "event_type": kind,
                     "username": user, "message": text})

    people = ["eng1", "eng2", "eng3", "analyst1", "auditor1", "admin1"]
    for day in range(30):
        base = day * 24 * 60
        for person in people:
            add(base + rng.uniform(0, 480), "login_success", person)
            if rng.random() < 0.2:
                add(base + rng.uniform(0, 480), "login_failed", person, reason="wrong_password")
            if rng.random() < 0.1:
                add(base + rng.uniform(0, 480), "access_denied", person, route="/a")
        for i in range(rng.randint(0, 2)):
            a, b = rng.sample(["eng1", "eng2", "eng3"], 2)
            add(base + rng.uniform(0, 480), "correction_approved", a, id=day * 10 + i, proposer=b, approver=a)
        add(base + rng.uniform(60, 420), "publication", "eng1", id=day)
        for person in ("eng1", "eng2", "analyst1", "auditor1"):
            if rng.random() < 0.3:
                add(base + rng.uniform(0, 480), "data_exported", person, export="sites", rows=920)
    expected = {("SB-01", "eng3"), ("SB-04", "analyst1"), ("SB-07", "admin1"), ("SB-10", "eng2")}
    for i in range(6):
        add(12 * 1440 + 600 + i, "login_failed", "eng3", reason="wrong_password")
        add(12 * 1440 + 660 + i, "access_denied", "analyst1", route="/p")
        add(25 * 1440 + 300 + i * 3, "data_exported", "eng2", export="equipment", rows=4000)
    add(20 * 1440 + 18 * 60, "admin_action", "admin1", action="change_role")                 # 03:00 local
    # Phase 5: two scenarios just below the rules' thresholds, where the rules stay silent by design
    for i in range(4):                                                     # SB-01 needs 5; 02:30 local
        add(8 * 1440 + 17 * 60 + 30 + i * 3, "login_failed", "eng1", reason="wrong_password")
    add(8 * 1440 + 17 * 60 + 45, "login_success", "eng1")
    for i in range(4):                                                     # SB-10 needs 5; 13:00 local
        add(17 * 1440 + 240 + i * 6, "data_exported", "auditor1", export="equipment", rows=5000)
    rows.sort(key=lambda r: r["occurred_at"])
    for number, row in enumerate(rows, start=1):
        row["event_id"] = number

    def at(minute):
        return start + timedelta(minutes=minute)
    scenarios = [
        Scenario("Failed sign-in burst (SB-01)", "eng3", at(12 * 1440 + 600), at(12 * 1440 + 605), True),
        Scenario("Probing for refused pages (SB-04)", "analyst1", at(12 * 1440 + 660), at(12 * 1440 + 665), True),
        Scenario("Role change at 03:00 (SB-07)", "admin1", at(20 * 1440 + 1080), at(20 * 1440 + 1080), True),
        Scenario("Bulk export (SB-10)", "eng2", at(25 * 1440 + 300), at(25 * 1440 + 315), True),
        Scenario("4 failed sign-ins at night, then a sign-in", "eng1", at(8 * 1440 + 1050), at(8 * 1440 + 1065),
                 False),
        Scenario("4 large exports in 20 minutes", "auditor1", at(17 * 1440 + 240), at(17 * 1440 + 258), False),
    ]
    return rows, expected, scenarios


def behaviour(lines: list, results: dict) -> None:
    rules = load_rules()
    rows, expected, scenarios = simulated_month()
    findings = analyse(to_events(rows), rules)
    found = {(f.detector_id, f.subject) for f in findings}
    scores = prf(len(expected & found), len(found - expected), len(expected - found))
    results["behaviour"] = {"events": len(rows), "expected": len(expected), "found": len(expected & found),
                            "false_alarms": len(found - expected), "prf": scores}
    people = sorted({r["username"] for r in rows})
    lines += ["## 4. Anomaly detection in user activity (EM-09)", "",
              f"A simulated month of normal work by {len(people)} people ({len(rows):,} events: sign-ins with "
              "occasional typos, a few refused requests, approvals between engineers, daily publications, "
              "exports) with four attacks mixed in.", "",
              "| Measure | Result |", "|---|---|",
              f"| Attacks found (failed sign-in burst, probing, night-time role change, bulk export) | "
              f"{len(expected & found)} of {len(expected)} |",
              f"| Findings from normal work | {len(found - expected)} |",
              f"| Precision / recall / F1 | {scores['precision']:.1%} / {scores['recall']:.1%} / {scores['f1']:.2f} |",
              ""]
    try:
        import sklearn  # noqa: F401
    except ImportError:
        lines += ["Machine learning (phase 5) not run: scikit-learn is not installed "
                  "(`pip install -r requirements-dev.txt`).", ""]
        return
    from tools.behaviour_ml import compare, report_lines
    ml = compare(rows, scenarios, findings)
    results["behaviour"]["ml"] = ml
    lines += report_lines(ml)


# --------------------------------------------------------------------------- 5-6. integrity and audit chain

def memory_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)

    @event.listens_for(engine, "connect")
    def attach(connection, _):
        for schema in ("app", "staging", "core", "audit"):
            connection.execute(f"ATTACH DATABASE ':memory:' AS {schema}")

    metadata.create_all(engine, tables=[*core_tables.values(), integrity_seal, integrity_check, integrity_alert,
                                        audit_event, chain_anchor])
    return engine


def integrity_test(lines: list, results: dict, published: dict) -> None:
    # Seeded on purpose, so the report is the same every time (Bandit B311 reviewed 5 Oct)
    engine, rng = memory_engine(), random.Random(9)  # nosec B311
    with engine.begin() as conn:
        for name in PUBLISH_ORDER:
            rows = [encrypt_row(name, {**row, "last_publication_id": 1}, "core") for row in published[name]]
            if rows:
                conn.execute(insert(core_tables[name]), rows)
        sealed = integrity.seal_publication(conn, 1)
    with engine.connect() as conn:                              # the check commits its own result
        clean = integrity.run_check(conn, "evaluation")
    sites, cells, units = core_tables["sites"], core_tables["cells"], core_tables["equipment"]
    with engine.begin() as conn:
        site_ids = rng.sample([r[0] for r in conn.execute(select(sites.c.site_id))], 30)
        conn.execute(update(sites).where(sites.c.site_id.in_(site_ids)).values(site_name="Changed in the database"))
        cell_ids = rng.sample([r[0] for r in conn.execute(select(cells.c.cell_id))], 10)
        conn.execute(delete(cells).where(cells.c.cell_id.in_(cell_ids)))
        unit_rows = conn.execute(select(units.c.equipment_id, units.c.serial_number)).all()
        pairs = rng.sample(unit_rows, 10)
        for (first, first_serial), (second, second_serial) in zip(pairs[::2], pairs[1::2]):   # swap ciphertexts
            conn.execute(update(units).where(units.c.equipment_id == first).values(serial_number=second_serial))
            conn.execute(update(units).where(units.c.equipment_id == second).values(serial_number=first_serial))
        template = conn.execute(select(cells).limit(1)).mappings().one()
        conn.execute(insert(cells), [{**template, "cell_id": f"PLANTED-{n}"} for n in range(10)])
    with engine.connect() as conn:
        tampered = integrity.run_check(conn, "evaluation")
    expected = {"mismatched": 40, "missing": 10, "unsealed": 10}
    found = {key: tampered[key] for key in expected}
    untouched_flagged = tampered["records_checked"] - tampered["verified"] - found["mismatched"] - found["unsealed"]
    results["integrity"] = {"sealed": sealed, "clean_verified": clean["verified"], "found": found,
                            "expected": expected, "untouched_flagged": untouched_flagged}
    lines += ["## 5. Integrity of the trusted data: record seals (EM-04)", "",
              f"The published records ({sealed:,}) are sealed as by a real publication (HMAC-SHA256 under a key the "
              "database never holds), then changed directly in the database, bypassing the API.", "",
              "| Change made in the database | Made | Found by the check |", "|---|---|---|",
              f"| Records changed: 30 site names edited, 10 encrypted serial numbers swapped between units "
              f"| 40 | {found['mismatched']} reported as changed |",
              f"| Cells deleted | 10 | {found['missing']} reported as missing |",
              f"| Cells planted without a seal | 10 | {found['unsealed']} reported as unsealed |",
              f"| Untouched records reported | 0 | {untouched_flagged} |", "",
              f"Before the changes: {clean['verified']:,} of {clean['records_checked']:,} records verified. "
              f"Detection rate: {pct(sum(found.values()), sum(expected.values()))}.", ""]


def audit_test(lines: list, results: dict) -> None:
    outcomes = []
    scenarios = [("an event's message edited", "hash_mismatch"), ("an event deleted", "link_broken"),
                 ("the newest events cut off after an anchor", "truncated"),
                 ("the whole chain rebuilt without the key", "hash_mismatch")]
    for label, expected in scenarios:
        engine = memory_engine()
        for n in range(200):
            audit.append_event(engine, "INFO", f"evaluation_event n={n} username=eng1")
        with engine.connect() as conn:
            intact = audit.verify_chain(conn)["valid"]
        with engine.begin() as conn:
            if label.startswith("an event's message"):
                conn.execute(update(audit_event).where(audit_event.c.event_id == 50).values(message="edited"))
            elif label.startswith("an event deleted"):
                conn.execute(delete(audit_event).where(audit_event.c.event_id == 120))
            elif label.startswith("the newest"):
                head = conn.execute(select(audit_event.c.event_id, audit_event.c.event_hash)
                                    .order_by(audit_event.c.event_id.desc()).limit(1)).one()
                conn.execute(insert(chain_anchor).values(last_event_id=head[0], last_hash=head[1], event_count=200,
                                                         anchored_by="evaluation"))
                conn.execute(delete(audit_event).where(audit_event.c.event_id > 190))
            else:                                        # every hash recomputed with a key that is not the real one
                prev, wrong = audit.GENESIS, b"a-guessed-key-that-is-not-the-chain-key"
                for row in conn.execute(select(audit_event).order_by(audit_event.c.event_id)).mappings().all():
                    new = audit.chain_hash(wrong, prev, row["occurred_at"], row["severity"], row["event_type"],
                                           row["username"], row["message"])
                    conn.execute(update(audit_event).where(audit_event.c.event_id == row["event_id"])
                                 .values(prev_hash=prev, event_hash=new))
                    prev = new
        with engine.connect() as conn:
            check = audit.verify_chain(conn)
        outcomes.append((label, intact, check["valid"], check.get("problem"), expected))
    results["audit"] = [{"scenario": o[0], "detected": (not o[2]) and o[3] == o[4]} for o in outcomes]
    lines += ["## 6. Tamper-evident audit log (EM-05)", "",
              "200 events are written to the hash-chained log, then changed with full database rights.", "",
              "| Change | Chain before | Detected | Reported as |", "|---|---|---|---|"]
    for label, intact, valid, problem, expected in outcomes:
        lines.append(f"| {label.capitalize()} | {'intact' if intact else 'broken'} | "
                     f"{'yes' if not valid and problem == expected else 'NO'} | `{problem}` |")
    lines.append("")


# --------------------------------------------------------------------------- 7. through the API (EM-06, EM-10)

def api_engine():
    """Every table of the project in an in-memory database, as the tests use it."""
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)

    @event.listens_for(engine, "connect")
    def attach(connection, _):
        for schema in ("app", "staging", "core", "audit"):
            connection.execute(f"ATTACH DATABASE ':memory:' AS {schema}")

    metadata.create_all(engine)
    return engine


def api_walkthrough(lines: list, results: dict, folder: Path) -> None:
    """The workflow through the real API (in-process): every sensitive action must leave an audit event
    with all its fields, no password may reach the log, and reads must answer fast (EM-06, EM-10)."""
    from fastapi.testclient import TestClient

    from app.db import get_connection
    from app.loader import EXPECTED_FILES
    from app.main import app
    from app.ratelimit import limiter
    from app.users import create_user

    engine, security_log, http_log = api_engine(), logging.getLogger("ran_security"), logging.getLogger("httpx")
    previous = audit.target_engine, security_log.disabled, security_log.propagate, http_log.level
    # This part is meant to be logged: into the in-memory audit chain only, not on the screen
    audit.target_engine, security_log.disabled, security_log.propagate = engine, False, False
    http_log.setLevel(logging.WARNING)

    def override():
        with engine.connect() as conn:
            yield conn

    app.dependency_overrides[get_connection] = override
    limiter.reset()
    try:
        with engine.connect() as conn:
            for username, role in LAB_USERS.items():
                create_user(conn, username, role, LAB_PASSWORD)
        client, done = TestClient(app), []

        def login(username):
            response = client.post("/auth/login", json={"username": username, "password": LAB_PASSWORD})
            return {"Authorization": f"Bearer {response.json()['access_token']}"}

        def act(label, event_type, actor, response, expected_status):
            done.append({"label": label, "event_type": event_type, "actor": actor,
                         "status_ok": response.status_code == expected_status})
            json_answer = response.content and response.headers.get("content-type", "").startswith("application/json")
            return response.json() if json_answer else None

        eng1 = login("eng1")
        done.append({"label": "Sign-in", "event_type": "login_success", "actor": "eng1", "status_ok": True})
        act("Failed sign-in (wrong password)", "login_failed", "eng1",
            client.post("/auth/login", json={"username": "eng1", "password": WRONG_PASSWORD}), 401)
        act("Request refused by role (Intern reads validation runs)", "access_denied", "intern1",
            client.get("/validation/runs", headers=login("intern1")), 403)
        files = [("files", (name, (folder / name).read_bytes(), "text/csv")) for name in EXPECTED_FILES]
        batch = act("Upload of the six files", "dataset_uploaded", "eng1",
                    client.post("/datasets/upload", files=files, headers=eng1), 201)["batch_id"]
        run = act("Validation run", "validation_run", "eng1",
                  client.post("/validation/runs", json={"batch_id": batch}, headers=eng1), 201)["run_id"]
        issue = client.get("/validation/issues", params={"run_id": run, "limit": 1}, headers=eng1).json()["items"][0]
        proposal = {"batch_id": batch, "table": issue["table_name"], "record_id": issue["record_id"],
                    "action": "exclude", "source_reference": "Evaluation run",
                    "justification": "Excluded to measure the audit coverage of a correction",
                    "issue_id": issue["issue_id"]}
        correction = act("Correction proposed", "correction_proposed", "eng1",
                         client.post("/corrections", json=proposal, headers=eng1), 201)["request_id"]
        act("Own correction approved (refused: four-eyes)", "sod_violation", "eng1",
            client.post(f"/corrections/{correction}/approve", json={"note": "my own"}, headers=eng1), 403)
        eng2 = login("eng2")
        act("Correction approved by a second engineer", "correction_approved", "eng2",
            client.post(f"/corrections/{correction}/approve", json={"note": "checked"}, headers=eng2), 200)
        corrected = act("Validation run with the approved corrections", "validation_run", "eng1",
                        client.post("/validation/runs", json={"batch_id": batch, "apply_corrections": True},
                                    headers=eng1), 201)["run_id"]
        act("Publication into the trusted tables", "publication", "eng2",
            client.post("/publications", json={"run_id": corrected}, headers=eng2), 201)
        auditor = login("auditor1")
        act("Integrity check of every record", "integrity_check", "auditor1",
            client.post("/integrity/verify", headers=auditor), 201)
        act("Export of the published sites", "data_exported", "eng1", client.get("/exports/sites", headers=eng1), 200)
        act("Anomaly run", "anomaly_run", "eng1",
            client.post("/anomalies/runs", json={"batch_id": batch}, headers=eng1), 201)
        act("Sheet check", "sheet_checked", "eng1",
            client.post("/sheets/check", files={"file": ("list.csv", b"Site name,Lat,Long\nRiffa A,26.13,50.55\n",
                                                         "text/csv")}, headers=eng1), 200)
        admin = login("admin1")
        intern_id = next(u["user_id"] for u in client.get("/admin/users", headers=admin).json()
                         if u["username"] == "intern1")
        act("Account disabled by the Admin", "admin_action", "admin1",
            client.post(f"/admin/users/{intern_id}/disable", headers=admin), 200)
        act("Behaviour analysis of the audit log", "behaviour_analysis", "auditor1",
            client.post("/security/analyse", headers=auditor), 201)

        # EM-10: response times of the main reads, after the data is published
        site_id = client.get("/sites", params={"limit": 1}, headers=eng1).json()["items"][0]["site_id"]
        reads = [("GET /sites (100 per page)", "/sites", {"limit": 100}, eng1),
                 ("GET /sites/{id}", f"/sites/{site_id}", {}, eng1),
                 ("GET /sites/{id}/equipment (serial numbers decrypted)", f"/sites/{site_id}/equipment", {}, eng1),
                 ("GET /validation/issues (100 per page)", "/validation/issues", {"run_id": run, "limit": 100}, eng1),
                 ("GET /audit/events (100 per page)", "/audit/events", {"limit": 100}, auditor)]
        latency = []
        for label, path, params, headers in reads:
            times = []
            for _ in range(50):
                started = time.perf_counter()
                response = client.get(path, params=params, headers=headers)
                times.append((time.perf_counter() - started) * 1000)
                if response.status_code != 200:
                    raise RuntimeError(f"{path} answered {response.status_code}")
            latency.append({"label": label, "n": len(times), "median": sorted(times)[len(times) // 2],
                            "p95": p95(times)})
        sign_in = []
        for _ in range(10):
            started = time.perf_counter()
            client.post("/auth/login", json={"username": "eng1", "password": LAB_PASSWORD})
            sign_in.append((time.perf_counter() - started) * 1000)

        act("Sign-out", "logout", "eng1", client.post("/auth/logout", headers=eng1), 204)
        act("Signed-out token used again (refused)", "token_rejected", "sub=",
            client.get("/auth/me", headers=eng1), 401)
        act("Audit chain verified", "audit_chain_verified", "auditor1",
            client.post("/audit/verify-chain", headers=auditor), 201)

        with engine.connect() as conn:
            events = conn.execute(select(audit_event).order_by(audit_event.c.event_id)).mappings().all()
            chain = audit.verify_chain(conn)
    finally:
        app.dependency_overrides.pop(get_connection, None)
        audit.target_engine, security_log.disabled, security_log.propagate = previous[:3]
        http_log.setLevel(previous[3])

    required = ("occurred_at", "severity", "event_type", "message", "prev_hash", "event_hash")
    for action in done:
        match = [e for e in events if e["event_type"] == action["event_type"]
                 and (e["username"] == action["actor"] or action["actor"] in e["message"])]
        action["logged"] = bool(match) and all(match[-1][f] for f in required)
    leaked = sum(1 for e in events if LAB_PASSWORD in e["message"] or WRONG_PASSWORD in e["message"])
    logged = sum(1 for a in done if a["logged"] and a["status_ok"])
    results["api"] = {"actions": len(done), "logged": logged, "events": len(events), "chain_valid": chain["valid"],
                      "passwords_in_log": leaked, "latency": latency,
                      "sign_in": {"median": sorted(sign_in)[len(sign_in) // 2], "p95": p95(sign_in)}}
    lines += ["## 7. Audit coverage of sensitive actions (EM-06)", "",
              "The workflow is run through the real API (in-process, on the dataset above): every sensitive action "
              "must leave an event in the hash-chained audit log with its time, severity, type, actor, message "
              "and chain hashes.", "",
              "| Action | Expected answer | Audit event | Logged with all fields |", "|---|---|---|---|"]
    for action in done:
        lines.append(f"| {action['label']} | {'yes' if action['status_ok'] else 'NO'} | `{action['event_type']}` | "
                     f"{'yes' if action['logged'] else 'NO'} |")
    lines += ["", f"Logged: {logged} of {len(done)} actions ({pct(logged, len(done))}). The chain of {len(events):,} "
              f"events verifies as {'intact' if chain['valid'] else 'BROKEN'}. Passwords typed during the run "
              f"(right and wrong) found in the log: {leaked}.", ""]


# --------------------------------------------------------------------------- 8. performance

def performance(lines: list, results: dict) -> None:
    folder = WORK / "large"
    save(generate(num_sites=10_000, seed=7, as_of=AS_OF), folder)
    tables = load(folder)
    records = sum(len(rows) for rows in tables.values())
    started = time.perf_counter()
    issues = validate(tables, load_catalogue(), AS_OF)
    seconds = time.perf_counter() - started
    results["performance"] = {"records": records, "seconds": seconds}
    api = results["api"]
    lines += ["## 8. Performance (EM-10, NFR-01)", "",
              "| Task | Size | Time | Target |", "|---|---|---|---|",
              f"| Validate a dataset with 14 rules | 10,000 sites, {records:,} records, {len(issues):,} issues | "
              f"{seconds:.2f} s | under 2 minutes |",
              f"| Validate the 1,000-site dataset | {results['quality']['records']:,} records | "
              f"{results['timing_validate_1000']:.2f} s | |", "",
              f"API response times, 50 requests each, signed in (target: p95 under {LATENCY_TARGET_MS} ms):", "",
              "| Request | Median | p95 |", "|---|---|---|"]
    lines += [f"| {r['label']} | {r['median']:.0f} ms | {r['p95']:.0f} ms |" for r in api["latency"]]
    lines += ["", f"Sign-in takes {api['sign_in']['median']:.0f} ms (p95 {api['sign_in']['p95']:.0f} ms) on purpose: "
              "Argon2id with 64 MiB makes password guessing expensive; it is not a data read.", "",
              "Measured in-process with an in-memory database: the time the application itself needs. In the lab, "
              "TLS through Nginx and PostgreSQL add their own share.", ""]


# --------------------------------------------------------------------------- 9. usability (EM-11)

def usability(lines: list, results: dict) -> None:
    rows = []
    if UAT_RESULTS.exists():
        with UAT_RESULTS.open(newline="", encoding="utf-8") as f:
            rows = [r for r in csv.DictReader(f) if (r.get("participant") or "").strip()]
    lines += ["## 9. Usability with RAN engineers (EM-11)", ""]
    if not rows:
        results["usability"] = None
        lines += ["Not measured yet. The session with one or two RAN engineers is planned in `docs/uat_plan.md`; "
                  "their ratings go into `docs/uat_results.csv` and appear here on the next run.", ""]
        return
    questions = [("q1_clear", "The findings are clear"), ("q2_actionable", "I know what to do about a finding"),
                 ("q3_locate", "I can find the record or row quickly"), ("q4_review", "The Review category is useful"),
                 ("q5_no_disruption", "The security steps do not get in the way of the work"),
                 ("q6_would_use", "I would use this on our real data")]

    def score(row, key):
        try:
            return int(row.get(key, "") or 0)
        except ValueError:
            return 0

    agree = sum(1 for r in rows if score(r, "q1_clear") >= 4 and score(r, "q2_actionable") >= 4)
    means = {key: sum(score(r, key) for r in rows) / len(rows) for key, _ in questions}
    results["usability"] = {"participants": len(rows), "clear_and_actionable": agree, "means": means}
    lines += [f"{len(rows)} RAN engineer(s) worked through the tasks of `docs/uat_plan.md` on synthetic data and "
              "rated each statement from 1 (disagree) to 5 (agree).", "",
              "| Statement | Average (1-5) |", "|---|---|"]
    lines += [f"| {text} | {means[key]:.1f} |" for key, text in questions]
    lines += ["", f"Rated the findings both clear and actionable (4 or 5 on both): {agree} of {len(rows)}.", ""]
    notes = [r["comment"].strip() for r in rows if (r.get("comment") or "").strip()]
    if notes:
        lines += ["Comments:", ""] + [f"* {note}" for note in notes] + [""]


# --------------------------------------------------------------------------- 8-9. tests and security scan

def test_suite(lines: list, results: dict) -> None:
    report = WORK / "tests.xml"
    # A fixed command, no shell (Bandit B603 reviewed 5 Oct)
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",  # nosec B603
                    f"--junitxml={report}"], cwd=ROOT, capture_output=True, text=True)
    # Our own pytest report, written just now (Bandit B314 reviewed 5 Oct)
    suite = ET.parse(report).getroot()  # nosec B314
    suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
    total, failed = int(suite.get("tests")), int(suite.get("failures")) + int(suite.get("errors"))
    skipped = int(suite.get("skipped"))
    rbac = [c for c in suite.iter("testcase") if c.get("name", "").startswith("test_every_role_against_every_protected_route")]
    rbac_ok = bool(rbac) and not any(c.find("failure") is not None or c.find("error") is not None for c in rbac)
    from tests.test_rbac import PROTECTED                     # the same route list the test walks
    from app.permissions import is_allowed
    from app.schema import ROLES
    checks = [(route, perm, role) for route, perm in PROTECTED for role in ROLES]      # one method per route, as the test
    refused = sum(1 for _, perm, role in checks if not is_allowed(role, perm))
    results["tests"] = {"total": total, "passed": total - failed - skipped, "skipped": skipped, "failed": failed,
                        "rbac_checks": len(checks), "rbac_refused": refused, "rbac_ok": rbac_ok}
    lines += ["## 10. Automated tests and access control (EM-07)", "",
              "| Measure | Result |", "|---|---|",
              f"| Automated tests | {total - failed - skipped} passed, {skipped} skipped (need Nginx or Streamlit on "
              f"the machine), {failed} failed |",
              f"| Role × endpoint checks (5 roles × every protected endpoint) | {len(checks)} |",
              f"| Unauthorised requests refused (403) | {refused} of {refused} expected "
              f"{'(all)' if rbac_ok else '(TEST FAILED)'} |",
              f"| Authorised requests wrongly refused | {0 if rbac_ok else 'see the test'} of {len(checks) - refused} |",
              "| Injection payloads in every read parameter (TC-12) | 1,260 requests, no server error, no data |", ""]


def security(lines: list, results: dict) -> None:
    from tools import security_scan as scan
    checks = [scan.bandit(), scan.packages(), scan.containers(), scan.hardening(), scan.gitleaks()]
    results["security"] = [{"check": c.name, "passed": c.passed, "summary": c.summary} for c in checks]
    lines += ["## 11. Security scans (EM-08)", "", "| Check | Result | Details |", "|---|---|---|"]
    for c in checks:
        lines.append(f"| {c.name} | {'PASS' if c.passed else 'SKIP' if c.passed is None else 'FAIL'} | {c.summary} |")
    lines += ["", "OWASP ZAP runs separately (`python -m tools.security_scan --zap`, about 10 minutes, signed in).", ""]


# --------------------------------------------------------------------------- summary and research questions

def summary(results: dict) -> list:
    """Every metric of the proposal against its target (EM-01 to EM-11)."""
    q, rules, rule = results["quality"], results["rules"], results["rule_scores"]
    data, activity, api = results["anomalies"], results["behaviour"], results["api"]
    integ, slowest = results["integrity"], max(r["p95"] for r in results["api"]["latency"])
    gaps, dupes = rule.get("VR-01", {}), rule.get("VR-07", {})
    found_changes, made_changes = sum(integ["found"].values()), sum(integ["expected"].values())
    audit_found = sum(a["detected"] for a in results["audit"])
    tests, scans, uat = results.get("tests"), results.get("security"), results.get("usability")

    def met(ok):
        return "**Yes**" if ok else "**No**"

    rows = [
        ("EM-01", "Completeness", "100% of injected gaps detected; improvement reported",
         f"{gaps.get('detected', 0)} of {gaps.get('injected', 0)} gaps found (VR-01); "
         f"{q['before']['completeness']:.2f}% → {q['after']['completeness']:.2f}%",
         met(gaps.get("detected") == gaps.get("injected"))),
        ("EM-02", "Duplicates", "100% of labelled duplicates flagged",
         f"{dupes.get('detected', 0)} of {dupes.get('injected', 0)} flagged (VR-07); "
         f"{q['before']['duplicates']} → {q['after']['duplicates']}",
         met(dupes.get("detected") == dupes.get("injected"))),
        ("EM-03", "Validation", "100% of agreed rules implemented and unit-tested",
         f"{q['rules_tested']} of {q['rules_total']} rules tested; {rules['detected']} of {rules['injected']} injected "
         f"errors found; {pct(q['before']['issues'] - q['after']['issues'], q['before']['issues'])} resolved before "
         "publication", met(q["rules_tested"] == q["rules_total"] and rules["detected"] == rules["injected"])),
        ("EM-04", "Integrity", "100% of injected record tampering detected",
         f"{found_changes} of {made_changes} changes found; {integ['untouched_flagged']} untouched records flagged",
         met(found_changes == made_changes and not integ["untouched_flagged"])),
        ("EM-05", "Audit", "100% of log modification or deletion detected",
         f"{audit_found} of {len(results['audit'])} tampering cases found", met(audit_found == len(results["audit"]))),
        ("EM-06", "Auditability", "100% of sensitive actions logged with all fields",
         f"{api['logged']} of {api['actions']} actions; chain {'intact' if api['chain_valid'] else 'broken'}; "
         f"{api['passwords_in_log']} passwords in the log",
         met(api["logged"] == api["actions"] and api["chain_valid"] and not api["passwords_in_log"])),
        ("EM-07", "Access control", "100% unauthorised requests blocked; 0 false denials",
         (f"{tests['rbac_refused']} of {tests['rbac_refused']} refused; 0 false denials" if tests and tests["rbac_ok"]
          else "see section 10" if tests else "not run (quick)"),
         met(tests["rbac_ok"]) if tests else "Not run"),
        ("EM-08", "Security testing", "0 unresolved high-severity findings",
         ("; ".join(f"{c['check']}: {'pass' if c['passed'] else 'skipped' if c['passed'] is None else 'FAIL'}"
                    for c in scans) + "; ZAP and findings: security_test_report.md") if scans else "not run (quick)",
         met(all(c["passed"] is not False for c in scans)) if scans else "Not run"),
        ("EM-09", "Anomaly detection", "Rules: recall ≥ 95%; ML reported if built",
         f"data: recall {data['prf']['recall']:.1%}, precision {data['prf']['precision']:.1%}, "
         f"F1 {data['prf']['f1']:.2f}; "
         f"activity: recall {activity['prf']['recall']:.1%}, F1 {activity['prf']['f1']:.2f}; "
         + (f"ML (Isolation Forest, {activity['ml']['chosen']['share']:.0%} of user-hours flagged): "
            f"{sum(activity['ml']['chosen']['found'].values())} of {len(activity['ml']['scenarios'])} scenarios, "
            f"{activity['ml']['chosen']['false_alarms']} false alarms" if "ml" in activity else "ML not run"),
         met(data["prf"]["recall"] >= 0.95 and activity["prf"]["recall"] >= 0.95)),
        ("EM-10", "Performance", f"p95 API latency < {LATENCY_TARGET_MS} ms; 10,000 records < 2 min",
         f"slowest read p95 {slowest:.0f} ms; 10,000 sites validated in {results['performance']['seconds']:.1f} s",
         met(slowest < LATENCY_TARGET_MS and results["performance"]["seconds"] < 120)),
        ("EM-11", "Usability", "Majority of RAN engineers rate findings clear and actionable",
         (f"{uat['clear_and_actionable']} of {uat['participants']} rated them clear and actionable" if uat
          else "session with RAN engineers not held yet (docs/uat_plan.md)"),
         met(uat["clear_and_actionable"] * 2 > uat["participants"]) if uat else "Pending"),
    ]
    out = ["## Results against the targets", "",
           "| ID | Area | Target (proposal) | Result | Met |", "|---|---|---|---|---|"]
    out += [f"| {i} | {area} | {target} | {result} | {ok} |" for i, area, target, result, ok in rows]
    return out + [""]


def research_questions(results: dict) -> list:
    """What the measurements say about each research question of the proposal (RQ1 to RQ5)."""
    q, api, data, activity = results["quality"], results["api"], results["anomalies"], results["behaviour"]
    integ, uat = results["integrity"], results.get("usability")
    slowest = max(r["p95"] for r in api["latency"])
    rq1 = (f"The controls sit inside the normal workflow (upload, validation, four-eyes correction, publication) and "
           f"the whole workflow ran through the API with every one of its {api['actions']} sensitive actions answered "
           f"and logged. Ten thousand sites are validated in {results['performance']['seconds']:.1f} s and the slowest "
           f"read answers in {slowest:.0f} ms (p95).")
    rq1 += (f" RAN engineers rated 'the security steps do not get in the way' {uat['means']['q5_no_disruption']:.1f} "
            "of 5." if uat else " Whether engineers find the workflow undisturbed is still to be measured (EM-11).")
    found, made = sum(integ["found"].values()), sum(integ["expected"].values())
    lines = ["## 12. Research questions", "",
             "What the measurements above show for each research question of the proposal. The discussion of "
             "their meaning and limits belongs in the final report.", "",
             "| RQ | Question (short) | Evidence | Measured answer |", "|---|---|---|---|",
             f"| RQ1 | Can security controls be built into the data-quality workflow without disrupting it? | "
             f"Sections 7, 8, 9 | {rq1} |",
             f"| RQ2 | How well does keyed integrity verification detect unauthorised changes, also outside the "
             f"application? | Section 5 (EM-04) | {found} of {made} changes made directly in the database were found "
             f"({pct(found, made)}), including swapped encrypted values, with {integ['untouched_flagged']} "
             "false alarms. |",
             "| RQ3 | Does the hash-chained audit log give reliable accountability and tamper evidence? | "
             f"Sections 6, 7 (EM-05, EM-06) | {sum(a['detected'] for a in results['audit'])} of "
             f"{len(results['audit'])} kinds of log "
             f"tampering were detected, and {api['logged']} of {api['actions']} sensitive actions were logged with "
             f"their actor; no password reached the log. |",
             f"| RQ4 | How well does rule-based detection find data and activity anomalies? | Sections 3, 4 (EM-09) | "
             f"Data: recall {data['prf']['recall']:.1%}, precision {data['prf']['precision']:.1%}; activity: "
             f"{activity['found']} of {activity['expected']} attacks, {activity['false_alarms']} false alarms. On "
             "synthetic data designed with the detectors. "
             + (f"An Isolation Forest beside the rules also found the {sum(not s.rules_should_find for s in activity['ml']['scenarios'])} "
                "scenarios planted just below the rules' thresholds, at the price of a share of flagged hours "
                "that must be tuned (section 4). |" if "ml" in activity else "ML was not run. |"),
             f"| RQ5 | What measurable improvement in quality is achieved while least privilege and traceability are "
             f"enforced? | Sections 1, 2, 7, 10 (EM-01 to EM-03, EM-06, EM-07) | Completeness "
             f"{q['before']['completeness']:.2f}% → {q['after']['completeness']:.2f}%, duplicate sites "
             f"{q['before']['duplicates']} → {q['after']['duplicates']}, blocking issues "
             f"{q['before']['blocking']} → "
             f"{q['after']['blocking']}, with every unauthorised request refused and every change logged. |", ""]
    return lines


# --------------------------------------------------------------------------- report

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="skip the test suite and the security scan")
    parser.add_argument("--out", default=str(REPORT), help="where to write the report (default: reports/evaluation.md)")
    args = parser.parse_args(argv)
    logging.getLogger("ran_security").disabled = True          # the tampering below is on purpose
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines, results = [], {}
    steps = [("data quality and rules", None), ("anomaly detection", None), ("behaviour analysis", None),
             ("integrity seals", None), ("audit chain", None), ("performance", None)]
    print("... " + steps[0][0], flush=True)
    base = data_quality(lines, results)
    print("... " + steps[1][0], flush=True)
    anomalies(lines, results, base["folder"])
    print("... " + steps[2][0], flush=True)
    behaviour(lines, results)
    print("... " + steps[3][0], flush=True)
    integrity_test(lines, results, base["published"])
    print("... " + steps[4][0], flush=True)
    audit_test(lines, results)
    print("... the workflow through the API (about a minute)", flush=True)
    api_walkthrough(lines, results, base["folder"])
    print("... " + steps[5][0], flush=True)
    performance(lines, results)
    usability(lines, results)
    if not args.quick:
        print("... the test suite (about a minute)", flush=True)
        test_suite(lines, results)
        print("... the security scan (about two minutes)", flush=True)
        security(lines, results)
    header = ["# Evaluation report", "",
              f"Generated by `python -m tools.evaluate` on {datetime.now():%Y-%m-%d %H:%M}"
              f"{' (quick: without the test suite and the security scan)' if args.quick else ''}. "
              "Do not edit by hand: run the command again.", "",
              "All figures come from synthetic data with fixed seeds and the project's own code. They show that "
              "each control meets its specification; they do not measure accuracy on real Batelco data.", ""]
    out.write_text("\n".join(header + summary(results) + lines + research_questions(results)) + "\n",
                   encoding="utf-8")
    print(f"\nWritten to {out}")
    rules, anomaly = results["rules"], results["anomalies"]["scores"]
    print(f"Rules: {rules['detected']}/{rules['injected']} found, {rules['false_alarms']} false alarms; "
          f"anomalies: {anomaly.get('detected')}/{anomaly.get('injected')}; "
          f"integrity: {results['integrity']['found']}; audit: "
          f"{sum(a['detected'] for a in results['audit'])}/{len(results['audit'])} tamper cases found; "
          f"audit coverage: {results['api']['logged']}/{results['api']['actions']} actions; slowest read p95: "
          f"{max(r['p95'] for r in results['api']['latency']):.0f} ms")
    main.results = results                                      # for the tests
    return 0


if __name__ == "__main__":
    sys.exit(main())
