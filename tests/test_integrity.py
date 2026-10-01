"""Integrity seals (SR-06, TC-07): tampering with trusted records is detected."""
from datetime import date
from decimal import Decimal

import pytest
from sqlalchemy import delete, func, insert, select, update

from app.config import settings
from app.schema import integrity_seal, sites
from app.sealing import canonical, matches, seal
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401

KEY = b"k" * 40
SITE = {"site_id": "BH-CAP-0001", "site_name": "Seef 1", "region": "Capital", "latitude": Decimal("26.200000"),
        "longitude": Decimal("50.600000"), "site_type": "Macro", "status": "Active", "num_sectors": 3,
        "on_air_date": None, "last_updated": date(2026, 1, 1), "last_publication_id": 1}


# --------------------------------------------------------------------------- the seal itself

def test_seal_covers_every_field_and_depends_on_the_key():
    original = seal(KEY, "sites", SITE)
    assert matches(KEY, "sites", SITE, original)
    for field, value in [("latitude", Decimal("26.200001")), ("status", "Decommissioned"),
                         ("num_sectors", 2), ("last_publication_id", 2), ("on_air_date", date(2020, 1, 1))]:
        assert not matches(KEY, "sites", {**SITE, field: value}, original), field
    assert seal(b"x" * 40, "sites", SITE) != original                     # another key: another seal
    assert seal(KEY, "sites", {**SITE, "latitude": 26.2}) == original     # same value read by another driver


def test_canonical_form_is_stable_and_holds_no_secret():
    text = canonical("sites", SITE).decode()
    assert text.startswith('{"data":') and '"latitude":"26.200000"' in text and " " not in text.replace("Seef 1", "")
    assert canonical("sites", dict(reversed(list(SITE.items())))) == canonical("sites", SITE)   # key order irrelevant


# --------------------------------------------------------------------------- sealing on publication, checking (TC-07)

@pytest.fixture
def published(client, lab):
    result = publish(client, lab, corrected_run(client, lab)["run_id"]).json()
    lab["auditor"] = lab["tokens"]["auditor1"]
    return result


def verify(client, lab):
    response = client.post("/integrity/verify", headers=lab["auditor"])
    assert response.status_code == 201, response.text
    return response.json()


def test_every_published_record_is_sealed_and_verifies(client, lab, db, published):
    with db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(integrity_seal)).scalar_one() \
            == published["records_published"]
    check = verify(client, lab)
    assert check["clean"] and check["verified"] == check["records_checked"] == published["records_published"]
    site = client.get("/sites?limit=1", headers=lab["tokens"]["eng1"]).json()["items"][0]
    assert site["integrity"] == "verified"


def test_direct_database_change_is_detected(client, lab, db, published, caplog):
    """Someone with database access changes a record, bypassing the API: the seal no longer matches."""
    caplog.set_level("INFO", logger="ran_security")
    target = client.get("/sites?limit=2", headers=lab["tokens"]["eng1"]).json()["items"]
    with db.connect() as conn:
        conn.execute(update(sites).where(sites.c.site_id == target[0]["site_id"]).values(latitude=Decimal("26.000000")))
        conn.commit()

    check = verify(client, lab)
    assert not check["clean"] and check["mismatched"] == 1 and check["verified"] == check["records_checked"] - 1
    alerts = client.get(f"/integrity/alerts?check_id={check['check_id']}", headers=lab["auditor"]).json()
    assert [(a["table_name"], a["record_id"], a["kind"]) for a in alerts["items"]] == \
        [("sites", target[0]["site_id"], "mismatch")]
    assert "26.0" not in str(alerts)                                     # alerts never show values

    seen = client.get(f"/sites/{target[0]['site_id']}", headers=lab["tokens"]["eng1"]).json()
    untouched = client.get(f"/sites/{target[1]['site_id']}", headers=lab["tokens"]["eng1"]).json()
    assert seen["integrity"] == "mismatch" and untouched["integrity"] == "verified"
    messages = [r.getMessage() for r in caplog.records]
    assert any(f"integrity_alert source=check check={check['check_id']} kind=mismatch count=1" in m for m in messages)
    assert any(f"integrity_alert source=read kind=mismatch table=sites record={target[0]['site_id']}" in m
               for m in messages)


def test_a_forged_seal_without_the_key_does_not_help(client, lab, db, published):
    """Changing the record AND adding a new seal fails unless the attacker holds the API's key."""
    site_id = client.get("/sites?limit=1", headers=lab["tokens"]["eng1"]).json()["items"][0]["site_id"]
    with db.connect() as conn:
        conn.execute(update(sites).where(sites.c.site_id == site_id).values(status="Decommissioned"))
        row = conn.execute(select(sites).where(sites.c.site_id == site_id)).mappings().one()
        conn.execute(insert(integrity_seal).values(table_name="sites", record_id=site_id, key_id=settings.record_hmac_key_id,
                                                   digest=seal(b"guessed-key-" * 4, "sites", row)))
        conn.commit()
    assert verify(client, lab)["mismatched"] == 1


def test_records_added_or_removed_outside_publication_are_detected(client, lab, db, published):
    first, second = [s["site_id"] for s in client.get("/sites?limit=2", headers=lab["tokens"]["eng1"]).json()["items"]]
    with db.connect() as conn:
        conn.execute(insert(sites).values({**SITE, "site_id": "BH-SOU-9999", "last_publication_id": None}))
        conn.execute(delete(integrity_seal).where(integrity_seal.c.record_id == first))     # seal removed
        conn.execute(delete(sites).where(sites.c.site_id == second))                         # record removed
        conn.commit()
    check = verify(client, lab)
    assert (check["unsealed"], check["missing"], check["mismatched"]) == (2, 1, 0)
    kinds = client.get("/integrity/alerts?kind=missing", headers=lab["auditor"]).json()["items"]
    assert [a["record_id"] for a in kinds] == [second]


def test_seals_from_another_key_are_reported(client, lab, published, monkeypatch):
    monkeypatch.setattr(settings, "record_hmac_key_id", "k2")                             # key rotated
    check = verify(client, lab)
    assert check["unknown_key"] == check["records_checked"] and check["verified"] == 0


def test_only_admins_and_auditors_check_integrity(client, lab, people):
    assert client.post("/integrity/verify", headers=lab["tokens"]["eng1"]).status_code == 403
    assert client.get("/integrity/alerts", headers=lab["tokens"]["analyst1"]).status_code == 403
    admin = bearer(token_for(client, "admin1"))
    assert client.post("/integrity/verify", headers=admin).status_code == 201
    assert client.get("/integrity/checks", headers=admin).json()[0]["clean"] is True
