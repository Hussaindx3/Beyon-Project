"""Correction workflow tests (FR-05, SR-05 four-eyes, TC-04, TC-05 BOLA, TC-14 masking, EM-01 to EM-03)."""
from datetime import date

import pytest
from sqlalchemy import insert
from sqlalchemy.exc import IntegrityError

from app.schema import correction_request
from app.users import create_user
from data_generator.generate import generate, save
from quality.corrections import apply_corrections
from quality.engine import load_catalogue
from tests.test_auth import PASSWORD, bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_rbac import people, token_for  # noqa: F401

NAMES = ("sites", "sectors", "cells", "equipment", "controllers", "transmission")


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    folder = tmp_path_factory.mktemp("corrections")
    save(generate(num_sites=200, seed=11, as_of=date.today()), folder)
    return folder


@pytest.fixture
def lab(client, people, db, dataset):
    """Two engineers, an uploaded batch and its raw validation run."""
    with db.connect() as conn:
        create_user(conn, "eng2", "RAN Engineer", PASSWORD)
    files = [("files", (f"{n}.csv", (dataset / f"{n}.csv").read_bytes(), "text/csv")) for n in NAMES]
    tokens = {name: bearer(token_for(client, name)) for name in ("eng1", "eng2", "analyst1", "auditor1")}
    batch_id = client.post("/datasets/upload", files=files, headers=tokens["eng1"]).json()["batch_id"]
    run = client.post("/validation/runs", json={"batch_id": batch_id}, headers=tokens["eng1"]).json()
    return {"tokens": tokens, "batch_id": batch_id, "run": run}


def issues(client, lab, rule_id):
    url = f"/validation/issues?run_id={lab['run']['run_id']}&rule_id={rule_id}&limit=100"
    return client.get(url, headers=lab["tokens"]["auditor1"]).json()["items"]


def propose(client, lab, who, **fields):
    body = {"batch_id": lab["batch_id"], "source_reference": "Site survey 2026-09",
            "justification": "Value checked against the site survey record.", **fields}
    return client.post("/corrections", json=body, headers=lab["tokens"][who])


def decide(client, lab, who, request_id, decision="approve", note=""):
    return client.post(f"/corrections/{request_id}/{decision}", json={"note": note}, headers=lab["tokens"][who])


# --------------------------------------------------------------------------- four-eyes rule

def test_analyst_proposes_and_engineer_approves(client, lab):
    issue = issues(client, lab, "VR-10")[0]
    response = propose(client, lab, "analyst1", table="sites", record_id=issue["record_id"], action="update",
                       field="last_updated", proposed_value=date.today().isoformat(), issue_id=issue["issue_id"])
    assert response.status_code == 201, response.text
    request = response.json()
    assert request["status"] == "pending" and request["old_value"] and request["proposed_by"] == "analyst1"

    approved = decide(client, lab, "eng1", request["request_id"]).json()
    assert approved["status"] == "approved" and approved["decided_by"] == "eng1"
    resolved = [i for i in issues(client, lab, "VR-10") if i["issue_id"] == issue["issue_id"]][0]
    assert resolved["status"] == "Resolved"


def test_nobody_approves_their_own_correction(client, lab, caplog):
    caplog.set_level("INFO", logger="ran_security")
    issue = issues(client, lab, "VR-10")[0]
    request_id = propose(client, lab, "eng1", table="sites", record_id=issue["record_id"], action="update",
                         field="last_updated", proposed_value=date.today().isoformat()).json()["request_id"]
    assert decide(client, lab, "eng1", request_id).status_code == 403
    assert any("sod_violation rule=SoD-1" in r.getMessage() for r in caplog.records)
    assert decide(client, lab, "eng2", request_id).status_code == 200


def test_database_itself_refuses_self_approval(db, lab):
    """Defence in depth: even a bug in the API could not store a self-approved correction."""
    with db.connect() as conn, pytest.raises(IntegrityError):
        conn.execute(insert(correction_request).values(
            batch_id=lab["batch_id"], table_name="sites", record_id="X", action="exclude",
            source_reference="x", justification="x", proposed_by="eng1", status="approved", decided_by="eng1"))


def test_a_decision_cannot_be_changed_and_rejection_needs_a_reason(client, lab):
    issue = issues(client, lab, "VR-10")[0]
    request_id = propose(client, lab, "eng1", table="sites", record_id=issue["record_id"], action="update",
                         field="last_updated", proposed_value=date.today().isoformat()).json()["request_id"]
    assert decide(client, lab, "eng2", request_id, "reject").status_code == 422          # no note
    assert decide(client, lab, "eng2", request_id, "reject", "Survey date is wrong").status_code == 200
    assert decide(client, lab, "eng2", request_id).status_code == 409                     # already decided


# --------------------------------------------------------------------------- object- and property-level access

def test_analyst_sees_only_own_requests(client, lab):
    site = issues(client, lab, "VR-10")[0]["record_id"]
    mine = propose(client, lab, "analyst1", table="sites", record_id=site, action="update",
                   field="site_type", proposed_value="Macro").json()["request_id"]
    theirs = propose(client, lab, "eng1", table="sites", record_id=site, action="update",
                     field="status", proposed_value="Active").json()["request_id"]
    visible = [c["request_id"] for c in client.get("/corrections", headers=lab["tokens"]["analyst1"]).json()]
    assert mine in visible and theirs not in visible
    assert client.get(f"/corrections/{theirs}", headers=lab["tokens"]["analyst1"]).status_code == 404   # BOLA
    everything = [c["request_id"] for c in client.get("/corrections", headers=lab["tokens"]["auditor1"]).json()]
    assert {mine, theirs} <= set(everything)


def test_sensitive_fields_are_engineer_only_and_masked(client, lab):
    site = issues(client, lab, "VR-02")[0]["record_id"]
    refused = propose(client, lab, "analyst1", table="sites", record_id=site, action="update",
                      field="latitude", proposed_value="26.123456")
    assert refused.status_code == 403                    # cannot see precise coordinates, so cannot set them
    request_id = propose(client, lab, "eng1", table="sites", record_id=site, action="update",
                         field="latitude", proposed_value="26.123456").json()["request_id"]
    as_auditor = client.get(f"/corrections/{request_id}", headers=lab["tokens"]["auditor1"]).json()
    as_engineer = client.get(f"/corrections/{request_id}", headers=lab["tokens"]["eng2"]).json()
    assert as_auditor["proposed_value"] == "26.12" and as_engineer["proposed_value"] == "26.123456"


@pytest.mark.parametrize("fields, code", [
    ({"table": "sites", "record_id": "NOPE", "action": "exclude"}, 404),
    ({"table": "sites", "action": "update", "field": "password", "proposed_value": "x"}, 422),
    ({"table": "sites", "action": "update", "field": "site_id", "proposed_value": "x"}, 422),
    ({"table": "sites", "action": "update", "field": "num_sectors", "proposed_value": "three"}, 422),
    ({"table": "sites", "action": "update", "field": "last_updated", "proposed_value": "yesterday"}, 422),
    ({"table": "sites", "action": "exclude", "field": "status"}, 422),
    ({"table": "cells", "action": "rename", "proposed_value": "X"}, 422),
    ({"table": "sites", "action": "update", "field": "status", "proposed_value": "x", "justification": "short"}, 422),
])
def test_proposals_are_checked(client, lab, fields, code):
    record = issues(client, lab, "VR-10")[0]["record_id"]
    fields = {"record_id": record if fields["table"] == "sites" else "cell-x", **fields}
    assert propose(client, lab, "eng1", **fields).status_code == code


def test_a_second_pending_request_for_the_same_field_is_refused(client, lab):
    site = issues(client, lab, "VR-10")[0]["record_id"]
    first = propose(client, lab, "eng1", table="sites", record_id=site, action="update", field="status",
                    proposed_value="Active")
    assert first.status_code == 201
    assert propose(client, lab, "eng2", table="sites", record_id=site, action="update", field="status",
                   proposed_value="Planned").status_code == 409


# --------------------------------------------------------------------------- before and after

def test_approved_corrections_reduce_the_issues(client, lab, dataset):
    raw = lab["run"]["by_rule"]
    coord = issues(client, lab, "VR-02")[0]
    duplicate = issues(client, lab, "VR-07")[0]
    bad_name = issues(client, lab, "VR-08")[0]
    bad_band = [i for i in issues(client, lab, "VR-03") if i["field"] == "band"][0]
    region, number = bad_name["record_id"].split("_")[1:]
    technology = next(line.split(",")[2] for line in (dataset / "cells.csv").read_text().splitlines()
                      if line.startswith(bad_band["record_id"] + ","))
    allowed_band = load_catalogue().rules[2].params["allowed_by_value"][technology][0]

    proposals = [
        ("eng1", dict(table="sites", record_id=coord["record_id"], action="update", field="latitude",
                      proposed_value="26.200000")),
        ("analyst1", dict(table="sites", record_id=duplicate["record_id"], action="exclude")),
        ("analyst1", dict(table="sites", record_id=bad_name["record_id"], action="rename",
                          proposed_value=f"BH-{region.upper()}-{int(number):04d}")),
        ("analyst1", dict(table="cells", record_id=bad_band["record_id"], action="update", field="band",
                          proposed_value=allowed_band)),
    ]
    for who, fields in proposals:
        request_id = propose(client, lab, who, **fields).json()["request_id"]
        assert decide(client, lab, "eng2", request_id).status_code == 200

    after = client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": True},
                        headers=lab["tokens"]["eng1"]).json()
    assert after["kind"] == "corrected" and after["corrections_applied"] == 4
    fixed = after["by_rule"]
    assert fixed.get("VR-02", 0) == raw["VR-02"] - 1
    assert fixed.get("VR-07", 0) == raw["VR-07"] - 1
    assert fixed.get("VR-08", 0) == raw["VR-08"] - 1
    assert fixed.get("VR-03", 0) == raw["VR-03"] - 1
    assert fixed.get("VR-05", 0) == raw["VR-05"] - 1          # the excluded duplicate had no sectors
    assert fixed.get("VR-06", 0) == raw.get("VR-06", 0)       # the rename left no orphans behind
    assert after["issue_count"] == lab["run"]["issue_count"] - 5


def test_pending_and_rejected_corrections_change_nothing(client, lab):
    site = issues(client, lab, "VR-07")[0]["record_id"]
    pending = propose(client, lab, "eng1", table="sites", record_id=site, action="exclude").json()["request_id"]
    other = issues(client, lab, "VR-07")[1]["record_id"]
    rejected = propose(client, lab, "eng1", table="sites", record_id=other, action="exclude").json()["request_id"]
    decide(client, lab, "eng2", rejected, "reject", "Not a duplicate after all")
    after = client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": True},
                        headers=lab["tokens"]["eng1"]).json()
    assert pending and after["corrections_applied"] == 0 and after["issue_count"] == lab["run"]["issue_count"]


def test_raw_data_is_never_changed_by_corrections():
    raw = {"sites": [{"site_id": "bh_cap_7"}], "sectors": [{"sector_id": "S1", "site_id": "bh_cap_7"}],
           "equipment": [], "transmission": []}
    corrected, applied = apply_corrections(raw, [{"table_name": "sites", "record_id": "bh_cap_7",
                                                   "action": "rename", "field": "site_id",
                                                   "proposed_value": "BH-CAP-0007"}])
    assert applied == 1 and corrected["sectors"][0]["site_id"] == "BH-CAP-0007"
    assert raw["sites"][0]["site_id"] == "bh_cap_7" and raw["sectors"][0]["site_id"] == "bh_cap_7"
