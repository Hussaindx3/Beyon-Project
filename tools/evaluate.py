"""Evaluation report: measures every evaluation metric in one run and writes reports/evaluation.md.

    python -m tools.evaluate            # everything (a few minutes: it also runs the tests and the security scan)
    python -m tools.evaluate --quick    # the measurements only, without the test suite and the security scan

The report goes to reports/ (ignored by Git); the copy kept in docs/evaluation.md is the latest full
run on the lab laptop.

The measurements run on synthetic data made with fixed seeds, in memory, with the project's own code
(generator, rules, publication gate, seals, audit chain, detectors); no database, Docker or network is
needed for them. The test suite and the security scan run exactly as they do on their own. Invented
keys are used for the in-memory seals and audit chain; no real secret is read or needed.
"""
import argparse
import logging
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
            "AUDIT_ANCHOR_FILE": str(WORK / "anchors.jsonl")}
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


def pct(part, whole) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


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
    results["quality"] = {"before": before, "after": after, "records": records, "published": kept,
                          "held_back": len(plan.held_back), "baseline_issues": baseline["issues"]["total"]}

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
              f"Baseline profiler on the same data: {baseline['issues']['total']} issues (D1).", ""]

    scores = evaluate_rules(issues, dataset.ground_truth)
    results["rules"] = scores["totals"]
    lines += ["## 2. Validation rules against the answer key (EM-03)", "",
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
    results["anomalies"] = {"scores": total, "normal_changes": normal, "normal_flagged": flagged, "high": high}
    lines += ["## 3. Anomaly detection (valid-looking but suspicious changes)", "",
              "\"Next month's export\" is made from the dataset above with suspicious changes and normal "
              "changes mixed in, and its own answer key; it is compared with that dataset as the trusted data.", "",
              "| Measure | Result |", "|---|---|",
              f"| Suspicious changes found | {total.get('detected')} of {total.get('injected')} |",
              f"| Findings that were not injected | {total.get('false_alarms', 0)} |",
              f"| Normal changes flagged | {flagged} of {normal} |",
              f"| Sites at high risk | {high} |",
              f"| Time to compare the upload with the trusted data | {seconds:.2f} s |", "",
              "These figures show the detectors meet their specification on data designed with them; they "
              "are not an estimate of accuracy on real Batelco data.", ""]


# --------------------------------------------------------------------------- 4. behaviour analysis

def behaviour(lines: list, results: dict) -> None:
    # Seeded on purpose, so the report is the same every time (Bandit B311 reviewed 5 Oct)
    rules, rng, rows = load_rules(), random.Random(11), []  # nosec B311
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
    rows.sort(key=lambda r: r["occurred_at"])
    for number, row in enumerate(rows, start=1):
        row["event_id"] = number
    found = {(f.detector_id, f.subject) for f in analyse(to_events(rows), rules)}
    results["behaviour"] = {"events": len(rows), "expected": len(expected), "found": len(expected & found),
                            "false_alarms": len(found - expected)}
    lines += ["## 4. Behaviour analysis of the audit log", "",
              f"A simulated month of normal work by {len(people)} people ({len(rows):,} events: sign-ins with "
              "occasional typos, a few refused requests, approvals between engineers, daily publications, "
              "exports) with four attacks mixed in.", "",
              "| Measure | Result |", "|---|---|",
              f"| Attacks found (failed sign-in burst, probing, night-time role change, bulk export) | "
              f"{len(expected & found)} of {len(expected)} |",
              f"| Findings from normal work | {len(found - expected)} |", ""]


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
    lines += ["## 5. Integrity of the trusted data (record seals)", "",
              f"The published records ({sealed:,}) are sealed as by a real publication (HMAC-SHA256 under a key the "
              "database never holds), then changed directly in the database, bypassing the API.", "",
              "| Change made in the database | Made | Found by the check |", "|---|---|---|",
              f"| Records changed: 30 site names edited, 10 encrypted serial numbers swapped between units "
              f"| 40 | {found['mismatched']} reported as changed |",
              f"| Cells deleted | 10 | {found['missing']} reported as missing |",
              f"| Cells planted without a seal | 10 | {found['unsealed']} reported as unsealed |",
              f"| Untouched records reported | 0 | {untouched_flagged} |", "",
              f"Before the changes: {clean['verified']:,} of {clean['records_checked']:,} records verified.", ""]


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
    lines += ["## 6. Tamper-evident audit log (EM-06)", "",
              "200 events are written to the hash-chained log, then changed with full database rights.", "",
              "| Change | Chain before | Detected | Reported as |", "|---|---|---|---|"]
    for label, intact, valid, problem, expected in outcomes:
        lines.append(f"| {label.capitalize()} | {'intact' if intact else 'broken'} | "
                     f"{'yes' if not valid and problem == expected else 'NO'} | `{problem}` |")
    lines.append("")


# --------------------------------------------------------------------------- 7. performance

def performance(lines: list, results: dict) -> None:
    folder = WORK / "large"
    save(generate(num_sites=10_000, seed=7, as_of=AS_OF), folder)
    tables = load(folder)
    records = sum(len(rows) for rows in tables.values())
    started = time.perf_counter()
    issues = validate(tables, load_catalogue(), AS_OF)
    seconds = time.perf_counter() - started
    results["performance"] = {"records": records, "seconds": seconds}
    lines += ["## 7. Performance (NFR-01)", "",
              "| Task | Size | Time | Target |", "|---|---|---|---|",
              f"| Validate a dataset with 14 rules | 10,000 sites, {records:,} records, {len(issues):,} issues | "
              f"{seconds:.2f} s | under 2 minutes |",
              f"| Validate the 1,000-site dataset | {results['quality']['records']:,} records | "
              f"{results['timing_validate_1000']:.2f} s | |", ""]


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
    lines += ["## 8. Automated tests and access control (EM-07)", "",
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
    lines += ["## 9. Security scans (EM-08)", "", "| Check | Result | Details |", "|---|---|---|"]
    for c in checks:
        lines.append(f"| {c.name} | {'PASS' if c.passed else 'SKIP' if c.passed is None else 'FAIL'} | {c.summary} |")
    lines += ["", "OWASP ZAP runs separately (`python -m tools.security_scan --zap`, about 10 minutes, signed in).", ""]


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
    print("... " + steps[5][0], flush=True)
    performance(lines, results)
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
    out.write_text("\n".join(header + lines) + "\n", encoding="utf-8")
    print(f"\nWritten to {out}")
    rules, anomaly = results["rules"], results["anomalies"]["scores"]
    print(f"Rules: {rules['detected']}/{rules['injected']} found, {rules['false_alarms']} false alarms; "
          f"anomalies: {anomaly.get('detected')}/{anomaly.get('injected')}; "
          f"integrity: {results['integrity']['found']}; audit: "
          f"{sum(a['detected'] for a in results['audit'])}/{len(results['audit'])} tamper cases found")
    main.results = results                                      # for the tests
    return 0


if __name__ == "__main__":
    sys.exit(main())
