"""Publication into core (quality gate, TC-19 and TC-20) and reading published sites (TC-06, TC-14)."""
from datetime import date

import pytest
from sqlalchemy import func, select

from app import publications
from app.schema import cells, publication, sectors, sites, staging_tables
from quality.engine import load_catalogue
from quality.publish import Plan, plan_publication
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, decide, issues, lab, propose  # noqa: F401
from tests.test_rbac import people, token_for  # noqa: F401

BLOCKING = {"VR-01", "VR-02", "VR-03", "VR-04", "VR-06", "VR-07", "VR-08"}


def corrected_run(client, lab) -> dict:
    return client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": True},
                       headers=lab["tokens"]["eng1"]).json()


def publish(client, lab, run_id, who="eng1"):
    return client.post("/publications", json={"run_id": run_id}, headers=lab["tokens"][who])


def ids_in(db, table, column) -> set:
    with db.connect() as conn:
        return set(conn.execute(select(table.c[column])).scalars())


# --------------------------------------------------------------------------- the gate (TC-19)

def test_blocked_records_and_their_children_are_held_back(client, lab, db, caplog):
    caplog.set_level("INFO", logger="ran_security")
    run = corrected_run(client, lab)
    response = publish(client, lab, run["run_id"])
    assert response.status_code == 201, response.text
    result = response.json()

    with db.connect() as conn:
        uploaded = sum(conn.execute(select(func.count()).select_from(t).where(t.c.batch_id == lab["batch_id"]))
                       .scalar_one() for t in staging_tables.values())
    assert result["records_published"] + result["records_held_back"] == uploaded
    assert result["records_held_back"] > 0 and result["catalogue_sha256"] == run["catalogue_sha256"]

    blocked_sites = {i["record_id"] for rule in BLOCKING for i in issues(client, lab, rule) if i["table_name"] == "sites"}
    warned_only = {i["record_id"] for i in issues(client, lab, "VR-10")} - blocked_sites
    core_sites = ids_in(db, sites, "site_id")
    assert blocked_sites and not blocked_sites & core_sites          # nothing with a blocking issue
    assert warned_only <= core_sites                                  # warnings do not stop a record
    # Nothing is orphaned: every published child has a published parent
    with db.connect() as conn:
        assert set(conn.execute(select(sectors.c.site_id)).scalars()) <= core_sites
        assert set(conn.execute(select(cells.c.sector_id)).scalars()) <= ids_in(db, sectors, "sector_id")

    out_of_bahrain = client.get(f"/publications/{result['publication_id']}/held-back?reason=VR-02",
                                headers=lab["tokens"]["auditor1"]).json()
    assert out_of_bahrain["total"] == len(issues(client, lab, "VR-02")) > 0
    children = client.get(f"/publications/{result['publication_id']}/held-back?table=sectors&reason=parent:sites",
                          headers=lab["tokens"]["auditor1"]).json()
    assert children["total"] > 0 and all("parent:sites" in i["reasons"] for i in children["items"])

    metrics = result["metrics"]
    assert metrics["completeness_after_pct"] == 100.0 > metrics["completeness_before_pct"]
    assert metrics["duplicate_sites_after"] == 0 < metrics["duplicate_sites_before"]
    assert metrics["issues_before"] == lab["run"]["issue_count"]
    assert any(f"publication id={result['publication_id']} run={run['run_id']}" in r.getMessage()
               for r in caplog.records)


def test_approved_corrections_reach_core_and_raw_data_stays(client, lab, db):
    bad_name = issues(client, lab, "VR-08")[0]["record_id"]                 # e.g. bh_cap_7
    region, number = bad_name.split("_")[1:]
    new_id = f"BH-{region.upper()}-{int(number):04d}"
    request_id = propose(client, lab, "eng1", table="sites", record_id=bad_name, action="rename",
                         proposed_value=new_id).json()["request_id"]
    assert decide(client, lab, "eng2", request_id).status_code == 200

    result = publish(client, lab, corrected_run(client, lab)["run_id"]).json()
    assert result["corrections_applied"] == 1 and result["metrics"]["resolution_rate_pct"] > 0
    core_sites = ids_in(db, sites, "site_id")
    assert new_id in core_sites and bad_name not in core_sites
    with db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(sectors).where(sectors.c.site_id == new_id)).scalar_one()
        raw = staging_tables["sites"]
        assert conn.execute(select(func.count()).select_from(raw).where(raw.c.site_id == bad_name)).scalar_one() == 1


# --------------------------------------------------------------------------- what you reviewed is what you publish (TC-20)

def test_only_a_reviewed_up_to_date_run_can_be_published(client, lab, monkeypatch, caplog):
    caplog.set_level("INFO", logger="ran_security")
    assert publish(client, lab, lab["run"]["run_id"]).status_code == 422             # raw run
    assert publish(client, lab, 999999).status_code == 404

    reviewed = corrected_run(client, lab)
    duplicate = issues(client, lab, "VR-07")[0]["record_id"]
    request_id = propose(client, lab, "eng1", table="sites", record_id=duplicate, action="exclude").json()["request_id"]
    decide(client, lab, "eng2", request_id)                                          # changes after the review
    stale = publish(client, lab, reviewed["run_id"])
    assert stale.status_code == 409 and "changed since this run" in stale.text
    assert any(f"publication_refused reason=data_changed run={reviewed['run_id']} username=eng1" in r.getMessage()
               for r in caplog.records)

    fresh = corrected_run(client, lab)
    changed = load_catalogue()
    changed.sha256 = "0" * 64
    monkeypatch.setattr(publications, "load_catalogue", lambda: changed)             # someone edited the rules
    assert "rule catalogue changed" in publish(client, lab, fresh["run_id"]).text
    monkeypatch.undo()

    assert publish(client, lab, fresh["run_id"]).status_code == 201
    again = publish(client, lab, fresh["run_id"])
    assert again.status_code == 409 and "already published" in again.text


def test_only_engineers_publish(client, lab):
    run_id = corrected_run(client, lab)["run_id"]
    assert publish(client, lab, run_id, who="analyst1").status_code == 403
    assert publish(client, lab, run_id, who="auditor1").status_code == 403
    assert client.get("/publications", headers=lab["tokens"]["auditor1"]).status_code == 200


def test_a_database_refusal_publishes_nothing(client, lab, db, monkeypatch):
    """All or nothing: one record the database refuses stops the whole publication."""
    good = {"site_id": "BH-CAP-0001", "site_name": "Test 1", "region": "Capital", "latitude": 26.2,
            "longitude": 50.6, "site_type": "Macro", "status": "Active", "num_sectors": 3,
            "on_air_date": None, "last_updated": date(2026, 1, 1)}
    bad = {**good, "site_id": "BH-CAP-0002", "site_type": "Tower"}                  # breaks ck_site_type
    monkeypatch.setattr(publications, "plan_publication",
                        lambda *args: Plan(rows={"sites": [good, bad]}, held_back=[]))
    response = publish(client, lab, corrected_run(client, lab)["run_id"])
    assert response.status_code == 409 and "nothing was changed" in response.text
    assert "Tower" not in response.text
    assert not ids_in(db, sites, "site_id") and not ids_in(db, publication, "publication_id")


# --------------------------------------------------------------------------- reading published sites (TC-06, TC-14)

def test_published_coordinates_are_masked_by_role(client, lab, people):
    publish(client, lab, corrected_run(client, lab)["run_id"])
    site_id = client.get("/sites?limit=1", headers=lab["tokens"]["eng1"]).json()["items"][0]["site_id"]
    views = {who: client.get(f"/sites/{site_id}", headers=bearer(token_for(client, who))).json()
             for who in ("eng1", "analyst1", "auditor1", "intern1", "admin1")}
    assert len(views["eng1"]["latitude"].split(".")[1]) == 6                       # precise for engineers
    for who in ("analyst1", "auditor1", "intern1", "admin1"):
        assert len(views[who]["latitude"].split(".")[1]) == 2                      # about 1 km for others
        assert views[who]["latitude"] == f"{float(views['eng1']['latitude']):.2f}"

    page = client.get("/sites?region=Capital&status=Active&limit=5", headers=lab["tokens"]["auditor1"]).json()
    assert len(page["items"]) <= 5 and all(s["region"] == "Capital" for s in page["items"])
    assert client.get("/sites/BH-CAP-9999", headers=lab["tokens"]["eng1"]).status_code == 404
    assert client.get("/sites/x'or'1'='1", headers=lab["tokens"]["eng1"]).status_code == 422
    assert client.get("/sites?region=Atlantis", headers=lab["tokens"]["eng1"]).status_code == 422


# --------------------------------------------------------------------------- the gate on its own

def site(site_id, **extra):
    return {"site_id": site_id, "site_name": "Seef 1", "region": "Capital", "latitude": "26.2",
            "longitude": "50.6", "site_type": "Macro", "status": "Active", "num_sectors": "1",
            "on_air_date": "", "last_updated": "2026-01-01", **extra}


def sector(sector_id, site_id, **extra):
    return {"sector_id": sector_id, "site_id": site_id, "sector_number": "1", "azimuth": "120", **extra}


def test_gate_reasons():
    tables = {
        "sites": [site("BH-CAP-0001"), site("BH-CAP-0002"), site("BH-CAP-0002"), site("BH-CAP-0003", num_sectors="9")],
        "sectors": [sector("S1", "BH-CAP-0001"), sector("S2", "BH-CAP-0003"), sector("S3", "BH-CAP-0001", azimuth="400"),
                    sector("S4", "BH-NOR-0010")],
        "cells": [{"cell_id": "C1", "sector_id": "S1", "technology": "2G", "band": "900", "controller_id": "",
                   "status": "Active"}],
    }
    plan = plan_publication(tables, [], BLOCKING, existing={"sites": {"BH-NOR-0010"}})
    held = {(table, rid): reasons for table, rid, reasons in plan.held_back}
    assert [s["site_id"] for s in plan.rows["sites"]] == ["BH-CAP-0001"]
    assert held[("sites", "BH-CAP-0002")] == "duplicate-id"                     # both copies held back
    assert held[("sites", "BH-CAP-0003")] == "core:num_sectors"                 # the database would refuse it
    assert held[("sectors", "S2")] == "parent:sites"                            # its site was held back
    assert held[("sectors", "S3")] == "core:azimuth"
    assert held[("cells", "C1")] == "core:controller_id"                       # 2G needs a controller
    assert {s["sector_id"] for s in plan.rows["sectors"]} == {"S1", "S4"}       # S4: parent already in core
    assert plan.reasons() == {"core": 3, "duplicate-id": 2, "parent:sites": 1}
    assert plan.counts()["sites"] == {"published": 1, "held_back": 3}


def test_gate_follows_the_catalogue_flags():
    from quality.engine import Issue
    tables = {"sites": [site("BH-CAP-0001"), site("BH-CAP-0002")], "sectors": [sector("S1", "BH-CAP-0002")]}
    warning = Issue("VR-10", "Record reviewed recently", "Currentness", "Low", "sites", "BH-CAP-0001", "", "", "")
    blocker = Issue("VR-02", "Coordinates inside Bahrain", "Validity", "High", "sites", "BH-CAP-0002", "", "", "")
    plan = plan_publication(tables, [warning, blocker], BLOCKING)
    assert [s["site_id"] for s in plan.rows["sites"]] == ["BH-CAP-0001"]
    assert plan.held_back == [("sites", "BH-CAP-0002", "VR-02"), ("sectors", "S1", "parent:sites")]
