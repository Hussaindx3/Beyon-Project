"""Site access information and landlord details (mentor review of 4 Oct; DC-20, TC-29).

The fields are invented, checked by VR-11 to VR-13, encrypted at rest like serial numbers,
shown in full only to RAN Engineers, and never repeated in a validation message.
"""
import re
from datetime import date

from sqlalchemy import select

from app.sealing import canonical
from app.schema import correction_request, sites
from data_generator import reference as ref
from data_generator.generate import generate
from quality.engine import load_catalogue, validate
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab, propose  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401

AS_OF = date(2026, 9, 27)
DETAILS = ("access_info", "landlord_name", "landlord_phone")


def as_strings(ds) -> dict:
    names = ("controllers", "sites", "sectors", "cells", "equipment", "transmission")
    return {t: [{k: "" if v is None else str(v) for k, v in row.items()} for row in getattr(ds, t)] for t in names}


def test_the_details_are_invented_and_the_older_fields_did_not_change():
    clean = generate(num_sites=300, seed=5, as_of=AS_OF, with_errors=False)
    assert all(all(site[f] for f in DETAILS) for site in clean.sites)
    assert all(re.fullmatch(r"Landlord \d{4}", s["landlord_name"]) for s in clean.sites)       # placeholders, not names
    assert all(re.fullmatch(ref.LANDLORD_PHONE_FORMAT, s["landlord_phone"]) for s in clean.sites)
    assert all(s["landlord_phone"].startswith("+973 0") for s in clean.sites)                # no real number starts so
    # The details have their own random stream: every older field is exactly as before (D1 baseline)
    dirty = generate(num_sites=1000, seed=42, as_of=AS_OF)
    older = [g for g in dirty.ground_truth if int(g["error_type"].split("_")[0][1:]) <= 10]
    assert len(dirty.sites) == 1020 and len(older) == 361


def test_new_rules_find_the_gaps_but_never_repeat_the_values():
    ds = generate(num_sites=1000, seed=42, as_of=AS_OF)
    issues = [i for i in validate(as_strings(ds), load_catalogue(), AS_OF) if i.rule_id in ("VR-11", "VR-12", "VR-13")]
    assert {i.rule_id for i in issues} == {"VR-11", "VR-12", "VR-13"}
    values = {site[f] for site in ds.sites for f in DETAILS if site[f]}
    assert not any(value in issue.message for issue in issues for value in values)
    clean = generate(num_sites=300, seed=5, as_of=AS_OF, with_errors=False)
    assert validate(as_strings(clean), load_catalogue(), AS_OF) == []                      # no false alarm


def test_details_are_encrypted_at_rest_and_shown_by_role(client, db, lab, people):
    assert publish(client, lab, corrected_run(client, lab)["run_id"]).status_code == 201
    with db.connect() as conn:
        stored = conn.execute(select(sites.c.site_id, *[sites.c[f] for f in DETAILS])
                              .where(sites.c.access_info.is_not(None)).limit(1)).one()
    assert all(value.startswith("enc:v1:") for value in stored[1:])                       # only ciphertext in core
    views = {who: client.get(f"/sites/{stored.site_id}", headers=bearer(token_for(client, who))).json()
             for who in ("eng1", "analyst1", "auditor1", "admin1", "intern1")}
    full = views["eng1"]
    assert full["landlord_phone"].startswith("+973 0") and full["landlord_name"].startswith("Landlord ")
    for who in ("analyst1", "auditor1", "admin1"):
        assert views[who]["access_info"] == views[who]["landlord_name"] == "(provided)"
        assert views[who]["landlord_phone"] == "****" + full["landlord_phone"][-4:]
    assert {views["intern1"][f] for f in DETAILS} == {"(hidden)"}
    exported = client.get("/exports/sites", headers=lab["tokens"]["eng1"]).content.decode("utf-8")
    assert full["landlord_phone"] not in exported and "(provided)" in exported             # files are masked too


def test_only_engineers_correct_the_details_and_corrections_stay_encrypted(client, db, lab):
    site_id = client.get(f"/validation/issues?run_id={lab['run']['run_id']}&rule_id=VR-12&limit=1",
                         headers=lab["tokens"]["auditor1"]).json()["items"][0]["record_id"]
    refused = propose(client, lab, "analyst1", table="sites", action="update", record_id=site_id,
                      field="landlord_phone", proposed_value="+973 0123 4567")
    assert refused.status_code == 403                                                        # sensitive: engineers only
    accepted = propose(client, lab, "eng1", table="sites", action="update", record_id=site_id,
                       field="landlord_phone", proposed_value="+973 0123 4567")
    assert accepted.status_code == 201, accepted.text
    with db.connect() as conn:
        row = conn.execute(select(correction_request.c.proposed_value)
                           .where(correction_request.c.request_id == accepted.json()["request_id"])).one()
    assert row.proposed_value.startswith("enc:v1:")
    shown = client.get(f"/corrections/{accepted.json()['request_id']}", headers=lab["tokens"]["auditor1"]).json()
    assert shown["proposed_value"] == "****4567"


def test_seals_made_before_the_new_columns_still_match():
    before = {"site_id": "BH-CAP-0001", "site_name": "Seef 001", "region": "Capital", "latitude": 26.2,
              "longitude": 50.6, "site_type": "Macro", "status": "Active", "num_sectors": 3,
              "on_air_date": None, "last_updated": date(2026, 1, 1), "last_publication_id": 1}
    after = {**before, "access_info": None, "landlord_name": None, "landlord_phone": None}
    assert canonical("sites", before) == canonical("sites", after)                         # empty: same bytes
    filled = {**after, "landlord_phone": "+973 0123 4567"}
    assert canonical("sites", filled) != canonical("sites", after)                         # filled: sealed too
