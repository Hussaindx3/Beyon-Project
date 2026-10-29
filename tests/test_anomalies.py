"""Anomaly detection, risk scores and triage (W6, threat model R-S10, TC-23)."""
import random
from datetime import date
from pathlib import Path

import pytest
import yaml

from data_generator.drift import TABLES, drift, read_dataset, touched_by_errors
from data_generator.generate import generate, save, write_csv
from quality.anomalies import BATCH, detect, distance_m, load_anomaly_catalogue, site_risks
from quality.anomaly_eval import benign_false_alarms, evaluate
from quality.engine import CatalogueError
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401

CATALOGUE = load_anomaly_catalogue()


def site(site_id="BH-CAP-0001", **extra):
    return {"site_id": site_id, "latitude": "26.200000", "longitude": "50.600000", "status": "Active",
            "site_type": "Macro", "region": "Capital", "num_sectors": "3", "last_updated": "2026-09-01", **extra}


def found(batch, trusted, detector):
    return [(f.table, f.record_id) for f in detect(batch, trusted, CATALOGUE) if f.detector_id == detector]


# --------------------------------------------------------------------------- the catalogue

def test_catalogue_is_strict_and_fingerprinted(tmp_path):
    assert len(CATALOGUE.sha256) == 64 and [d.id for d in CATALOGUE.detectors] == [f"AN-0{i}" for i in range(1, 9)]
    original = yaml.safe_load(Path("backend/quality/anomaly_catalogue.yaml").read_text(encoding="utf-8"))
    for change, message in [
        (lambda c: c["detectors"][0].update(kind="guess"), "unknown detector kind"),
        (lambda c: c["detectors"][0]["params"].pop("min_distance_m"), "missing settings"),
        (lambda c: c["detectors"][0]["params"].update(extra=1), "unknown settings"),
        (lambda c: c["risk_levels"].update(medium=90), "medium must be lower"),
        (lambda c: c["detectors"][1].update(id="AN-01"), "unique"),
    ]:
        broken = yaml.safe_load(yaml.safe_dump(original))
        change(broken)
        path = tmp_path / "catalogue.yaml"
        path.write_text(yaml.safe_dump(broken), encoding="utf-8")
        with pytest.raises(CatalogueError, match=message):
            load_anomaly_catalogue(path)


# --------------------------------------------------------------------------- each detector

def test_a_site_that_moved_is_found_but_a_survey_correction_is_not():
    trusted = {"sites": [site()]}
    nearby = f"{26.2 + 150 / 111_000:.6f}"                                   # 150 m: a survey correction
    far = f"{26.2 + 900 / 111_000:.6f}"                                      # 900 m: a mast does not move
    assert found({"sites": [site(latitude=nearby)]}, trusted, "AN-01") == []
    assert found({"sites": [site(latitude=far)]}, trusted, "AN-01") == [("sites", "BH-CAP-0001")]
    assert 890 < distance_m(26.2, 50.6, float(far), 50.6) < 910


@pytest.mark.parametrize("before, after, flagged", [
    ("Decommissioned", "Active", True), ("Active", "Planned", True),
    ("Planned", "Active", False), ("Active", "Decommissioned", False),
])
def test_status_may_only_move_forward(before, after, flagged):
    assert bool(found({"sites": [site(status=after)]}, {"sites": [site(status=before)]}, "AN-02")) is flagged


def test_a_cloned_serial_flags_the_copy_not_the_original():
    unit = {"equipment_id": "EQ-1", "site_id": "BH-CAP-0001", "serial_number": "SN111"}
    other = {"equipment_id": "EQ-2", "site_id": "BH-CAP-0002", "serial_number": "SN222"}
    trusted = {"equipment": [unit, other]}
    cloned = {**other, "serial_number": "SN111"}
    findings = [f for f in detect({"equipment": [unit, cloned]}, trusted, CATALOGUE) if f.detector_id == "AN-03"]
    assert [(f.record_id, f.related_id, f.site_id) for f in findings] == [("EQ-2", "EQ-1", "BH-CAP-0002")]
    assert "SN111" not in findings[0].message                                # never the serial itself


def test_an_older_version_of_a_record_is_found():
    trusted = {"sites": [site(last_updated="2026-09-01")]}
    assert found({"sites": [site(last_updated="2026-05-01")]}, trusted, "AN-04") == [("sites", "BH-CAP-0001")]
    assert found({"sites": [site(last_updated="2026-09-20")]}, trusted, "AN-04") == []


def test_missing_sites_are_found_only_in_a_full_export():
    trusted = {"sites": [site(f"BH-CAP-{i:04d}") for i in range(1, 11)]}
    almost_all = {"sites": trusted["sites"][:9]}
    assert found(almost_all, trusted, "AN-05") == [("sites", "BH-CAP-0010")]
    assert found({"sites": trusted["sites"][:2]}, trusted, "AN-05") == []      # a partial upload says nothing


def test_an_upload_of_half_the_trusted_sites_is_not_a_full_export():
    """26 Oct: the lab's trusted data holds two datasets; an upload of one of them (exactly half) reported every
    site of the other as missing, 997 findings. A full export holds at least 90% of the trusted sites."""
    trusted = {"sites": [site(f"BH-CAP-{i:04d}") for i in range(1, 21)]}
    assert found({"sites": trusted["sites"][:10]}, trusted, "AN-05") == []      # half: one dataset of two
    assert found({"sites": trusted["sites"][:17]}, trusted, "AN-05") == []      # 85%: partial, says nothing
    assert len(found({"sites": trusted["sites"][:18]}, trusted, "AN-05")) == 2  # 90%: a full export, 2 missing


def test_capacity_jump_and_sector_overlap():
    link = {"link_id": "TX-1", "site_id": "BH-CAP-0001", "capacity_mbps": "1000"}
    assert found({"transmission": [{**link, "capacity_mbps": "10000"}]}, {"transmission": [link]}, "AN-06")
    assert not found({"transmission": [{**link, "capacity_mbps": "2500"}]}, {"transmission": [link]}, "AN-06")
    sectors = [{"sector_id": f"BH-CAP-0001-S{n}", "site_id": "BH-CAP-0001", "azimuth": a}
               for n, a in ((1, "355"), (2, "5"), (3, "120"))]
    assert found({"sectors": sectors}, {}, "AN-07") == [("sectors", "BH-CAP-0001-S2")]   # 10 degrees across north


def test_a_mass_change_is_one_finding_about_the_whole_upload():
    trusted = {"sites": [site(f"BH-CAP-{i:04d}") for i in range(1, 21)]}
    few = {"sites": [dict(s, status="Decommissioned") if i < 2 else s for i, s in enumerate(trusted["sites"])]}
    many = {"sites": [dict(s, status="Decommissioned") if i < 5 else s for i, s in enumerate(trusted["sites"])]}
    assert found(few, trusted, "AN-08") == []                                # 10% is still normal
    assert found(many, trusted, "AN-08") == [(BATCH, BATCH)]                 # 25% in one upload is not


def test_site_risk_adds_up_is_capped_and_ignores_false_positives():
    rows = [{"site_id": "A", "score": 80, "detector_id": "AN-01", "status": "open"},
            {"site_id": "A", "score": 90, "detector_id": "AN-03", "status": "confirmed"},
            {"site_id": "B", "score": 40, "detector_id": "AN-06", "status": "open"},
            {"site_id": "C", "score": 80, "detector_id": "AN-01", "status": "false_positive"},
            {"site_id": None, "score": 90, "detector_id": "AN-08", "status": "open"}]
    assert site_risks(rows, CATALOGUE) == [
        {"site_id": "A", "risk": 100, "level": "High", "findings": 2, "detectors": ["AN-01", "AN-03"]},
        {"site_id": "B", "risk": 40, "level": "Medium", "findings": 1, "detectors": ["AN-06"]}]


# --------------------------------------------------------------------------- labelled data and evaluation

@pytest.fixture(scope="module")
def base(tmp_path_factory):
    folder = tmp_path_factory.mktemp("anomaly_base")
    save(generate(num_sites=400, seed=5, as_of=date(2026, 9, 27)), folder)
    return folder


def test_injected_anomalies_are_all_found_and_normal_changes_are_not(base):
    data, truth = drift(read_dataset(base), touched_by_errors(base), random.Random(7))
    findings = detect(data, read_dataset(base), CATALOGUE)
    scores = evaluate(findings, truth)
    assert {row["anomaly_type"][:2] for row in truth} >= {"X1", "X2", "X3", "X4", "X5", "X6", "X7", "B1", "B3"}
    assert scores["overall"]["recall"] == 1.0 and scores["overall"]["precision"] == 1.0
    benign, flagged = benign_false_alarms(findings, truth)
    assert benign > 0 and flagged == 0
    errors = touched_by_errors(base)
    assert not any(row["record_id"] in errors or row["site_id"] in errors for row in truth)   # only clean records
    assert len({(row["table"], row["record_id"]) for row in truth}) == len(truth)            # one change per record
    again, _ = drift(read_dataset(base), errors, random.Random(7))
    assert again == data                                                                      # reproducible


def test_a_bulk_decommissioning_is_a_mass_change_and_nothing_else(base):
    data, truth = drift(read_dataset(base), touched_by_errors(base), random.Random(7), mass_change=True)
    findings = detect(data, read_dataset(base), CATALOGUE)
    assert [f.detector_id for f in findings] == ["AN-08"] and evaluate(findings, truth)["overall"]["f1"] == 1.0


# --------------------------------------------------------------------------- through the API

def upload(client, folder, token):
    files = [("files", (f"{n}.csv", (folder / f"{n}.csv").read_bytes(), "text/csv")) for n in TABLES]
    response = client.post("/datasets/upload", files=files, headers=token)
    assert response.status_code == 201, response.text
    return response.json()["batch_id"]


@pytest.fixture
def next_month(client, lab, dataset, tmp_path):
    """The lab's upload is published; then next month's export (with anomalies) is uploaded."""
    assert publish(client, lab, corrected_run(client, lab)["run_id"]).status_code == 201
    data, truth = drift(read_dataset(dataset), touched_by_errors(dataset), random.Random(3))
    for name in TABLES:
        write_csv(tmp_path / f"{name}.csv", data[name], list(read_dataset(dataset)[name][0]))
    return {"batch_id": upload(client, tmp_path, lab["tokens"]["eng1"]), "truth": truth, "data": data}


def test_an_anomaly_run_compares_the_upload_with_the_trusted_data(client, lab, next_month, caplog):
    caplog.set_level("INFO", logger="ran_security")
    run = client.post("/anomalies/runs", json={"batch_id": next_month["batch_id"]}, headers=lab["tokens"]["analyst1"])
    assert run.status_code == 201, run.text
    run = run.json()
    expected = {(t["expected_detector"], t["table"], t["record_id"]) for t in next_month["truth"]
                if t["expected_detector"] != "none"}
    page = client.get(f"/anomalies?run_id={run['run_id']}&limit=100", headers=lab["tokens"]["auditor1"]).json()
    items = page["items"]
    while len(items) < page["total"]:
        items += client.get(f"/anomalies?run_id={run['run_id']}&limit=100&offset={len(items)}",
                            headers=lab["tokens"]["auditor1"]).json()["items"]
    assert {(i["detector_id"], i["table_name"], i["record_id"]) for i in items} == expected
    assert run["anomaly_count"] == len(expected) and run["catalogue_sha256"] == CATALOGUE.sha256
    assert run["sites_high"] > 0 and sum(run["by_detector"].values()) == len(expected)

    # Findings never repeat coordinates or serial numbers, so every reader may see them
    secrets = {row["serial_number"] for row in next_month["data"]["equipment"]}
    secrets |= {row[c] for row in next_month["data"]["sites"] for c in ("latitude", "longitude") if row[c]}
    assert not any(value in item["message"] for item in items for value in secrets if value)
    messages = [r.getMessage() for r in caplog.records]
    assert any(m.startswith(f"anomaly_run run={run['run_id']}") for m in messages)
    assert any(m.startswith(f"anomaly_alert run={run['run_id']}") for m in messages)


def test_risk_scores_rank_sites_and_triage_removes_false_positives(client, lab, next_month, caplog):
    caplog.set_level("INFO", logger="ran_security")
    run_id = client.post("/anomalies/runs", json={"batch_id": next_month["batch_id"]},
                         headers=lab["tokens"]["eng1"]).json()["run_id"]
    risks = client.get(f"/risk/scores?run_id={run_id}&limit=100", headers=lab["tokens"]["auditor1"]).json()
    top = risks["items"][0]
    assert top["level"] == "High" and [r["risk"] for r in risks["items"]] == sorted(
        (r["risk"] for r in risks["items"]), reverse=True)

    finding = client.get(f"/anomalies?run_id={run_id}&site_id={top['site_id']}", headers=lab["tokens"]["eng1"]).json()
    first = finding["items"][0]
    url = f"/anomalies/{first['anomaly_id']}/triage"
    assert client.post(url, json={"status": "false_positive", "note": ""}, headers=lab["tokens"]["eng1"]).status_code == 422
    assert client.post(url, json={"status": "false_positive", "note": "x"}, headers=lab["tokens"]["auditor1"]).status_code == 403
    for item in finding["items"]:
        decided = client.post(f"/anomalies/{item['anomaly_id']}/triage",
                              json={"status": "false_positive", "note": "Checked against the survey: correct."},
                              headers=lab["tokens"]["eng2"])
        assert decided.status_code == 200 and decided.json()["triaged_by"] == "eng2"
    after = client.get(f"/risk/scores?run_id={run_id}&limit=100", headers=lab["tokens"]["eng1"]).json()
    assert top["site_id"] not in {r["site_id"] for r in after["items"]} and after["total"] == risks["total"] - 1
    assert any(f"anomaly_triaged id={first['anomaly_id']}" in r.getMessage() and "to=false_positive" in r.getMessage()
               for r in caplog.records)


def test_only_the_right_roles_run_and_read_anomalies(client, lab, next_month):
    body = {"batch_id": next_month["batch_id"]}
    assert client.post("/anomalies/runs", json=body, headers=lab["tokens"]["auditor1"]).status_code == 403
    intern = bearer(token_for(client, "intern1"))
    assert client.get("/anomalies/runs", headers=intern).status_code == 403
    assert client.post("/anomalies/runs", json={"batch_id": 999}, headers=lab["tokens"]["eng1"]).status_code == 404
    assert client.get("/anomalies?run_id=999", headers=lab["tokens"]["eng1"]).status_code == 404
