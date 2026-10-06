"""The demo dataset: a small dataset to learn the tools (python -m data_generator.generate --demo).

It holds exactly one error of each type and, in next month's export, one anomaly and one normal
change of each kind, so every result of the walkthrough can be checked by eye. These tests keep
the figures in the walkthrough true, also in a lab that already holds the main dataset.
"""
import csv
import random
from collections import Counter
from datetime import date

from app.users import create_user
from data_generator import reference as ref
from data_generator.drift import TABLES, drift, read_dataset, read_header, touched_by_errors
from data_generator.generate import generate, save, write_csv
from quality.anomalies import detect, load_anomaly_catalogue
from quality.anomaly_eval import benign_false_alarms
from quality.anomaly_eval import evaluate as evaluate_anomalies
from quality.engine import load_catalogue, validate
from quality.evaluate import evaluate as evaluate_rules
from tests.test_auth import PASSWORD, bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_rbac import people, token_for  # noqa: F401
from tests.test_site_details import as_strings

TODAY = date.today()


def files(folder):
    return [("files", (f"{name}.csv", (folder / f"{name}.csv").read_bytes(), "text/csv")) for name in TABLES]


def test_one_error_of_each_type_and_nothing_shared_with_the_main_dataset():
    demo = generate(ref.DEMO_SITES, 42, TODAY, demo=True)
    assert Counter(row["error_type"] for row in demo.ground_truth) == \
        Counter({**ref.ERROR_RATES, **ref.DETAIL_ERROR_RATES}.keys())             # each type exactly once
    main = generate(200, 42, TODAY)
    for table, key in (("sites", "site_id"), ("equipment", "equipment_id"), ("transmission", "link_id")):
        assert not {row[key] for row in getattr(demo, table)} & {row[key] for row in getattr(main, table)}
    # Same seed, own random stream: no serial number of the main dataset comes back (AN-03 would flag it)
    assert not {e["serial_number"] for e in demo.equipment} & {e["serial_number"] for e in main.equipment}

    scores = evaluate_rules(validate(as_strings(demo), load_catalogue(), TODAY), demo.ground_truth)["totals"]
    assert (scores["injected"], scores["detected"], scores["false_alarms"]) == (14, 14, 0)


def test_next_month_has_one_anomaly_and_one_normal_change_of_each_kind(tmp_path):
    save(generate(ref.DEMO_SITES, 42, TODAY, demo=True), tmp_path)
    data, truth = drift(read_dataset(tmp_path), touched_by_errors(tmp_path), random.Random(7), each=1)
    assert Counter(row["anomaly_type"] for row in truth).most_common(1)[0][1] == 1
    assert len(truth) == 11 and "X5_site_missing" not in {row["anomaly_type"] for row in truth}
    findings = detect(data, read_dataset(tmp_path), load_anomaly_catalogue())
    overall = evaluate_anomalies(findings, truth)["overall"]
    assert (overall["tp"], overall["fp"], overall["fn"]) == (6, 0, 0)
    assert benign_false_alarms(findings, truth) == (5, 0)


def test_the_walkthrough_gives_the_same_results_in_a_lab_that_holds_the_main_dataset(client, db, people, tmp_path):
    main, demo = tmp_path / "main", tmp_path / "demo"
    save(generate(200, 42, TODAY), main)
    save(generate(ref.DEMO_SITES, 42, TODAY, demo=True), demo)
    data, truth = drift(read_dataset(demo), touched_by_errors(demo), random.Random(7), each=1)
    following = demo / "next"
    following.mkdir()
    for name in TABLES:
        write_csv(following / f"{name}.csv", data[name], read_header(demo / f"{name}.csv"))
    with db.connect() as conn:
        create_user(conn, "eng2", "RAN Engineer", PASSWORD)
    t = {name: bearer(token_for(client, name)) for name in ("eng1", "eng2", "analyst1", "auditor1")}

    def post(path, who, **body):
        return client.post(path, json=body, headers=t[who])

    # The main dataset is already trusted, as in a lab that was used before
    batch = client.post("/datasets/upload", files=files(main), headers=t["eng1"]).json()["batch_id"]
    assert post("/publications", "eng1", run_id=post("/validation/runs", "eng1", batch_id=batch,
                                                      apply_corrections=True).json()["run_id"]).status_code == 201

    # 1. Upload and validate: 15 issues (the duplicate also declares sectors it does not have)
    batch = client.post("/datasets/upload", files=files(demo), headers=t["eng1"]).json()["batch_id"]
    raw = post("/validation/runs", "eng1", batch_id=batch).json()
    assert raw["issue_count"] == 15 and raw["by_severity"] == {"High": 5, "Medium": 7, "Low": 3}

    # 2. Corrections: an Analyst proposes, an engineer cannot approve their own, another engineer approves
    duplicate = next(g["record_id"] for g in demo_truth(demo) if g["error_type"] == "E7_duplicate_site")
    mismatch = next(g for g in demo_truth(demo) if g["error_type"] == "E5_sector_mismatch")
    common = {"batch_id": batch, "source_reference": "Site survey 2026-10", "justification": "Checked on site."}
    first = post("/corrections", "analyst1", **common, table="sites", action="update", record_id=mismatch["record_id"],
                 field="num_sectors", proposed_value=mismatch["original_value"]).json()
    second = post("/corrections", "eng1", **common, table="sites", action="exclude", record_id=duplicate).json()
    assert post(f"/corrections/{second['request_id']}/approve", "eng1", note="").status_code == 403
    for request in (first, second):
        assert post(f"/corrections/{request['request_id']}/approve", "eng2", note="").status_code == 200

    # 3. Publish: only from the corrected run; blocked records are held back with their children
    assert post("/publications", "eng1", run_id=raw["run_id"]).status_code == 422
    corrected = post("/validation/runs", "eng1", batch_id=batch, apply_corrections=True).json()
    assert (corrected["issue_count"], corrected["corrections_applied"]) == (12, 2)
    published = post("/publications", "eng1", run_id=corrected["run_id"]).json()
    assert published["by_table"]["sites"] == {"published": ref.DEMO_SITES - 3, "held_back": 3}
    assert published["metrics"]["duplicate_sites_after"] == 0 and published["metrics"]["completeness_after_pct"] == 100

    # 4. Next month's export: the six anomalies, nothing else
    batch = client.post("/datasets/upload", files=files(following), headers=t["eng1"]).json()["batch_id"]
    run = post("/anomalies/runs", "analyst1", batch_id=batch).json()
    assert run["by_detector"] == {"AN-01": 1, "AN-02": 1, "AN-03": 1, "AN-04": 1, "AN-06": 1, "AN-07": 1}
    assert (run["sites_high"], run["sites_medium"], run["sites_low"], run["batch_flags"]) == (3, 2, 1, 0)


def demo_truth(folder):
    with (folder / "ground_truth.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))
