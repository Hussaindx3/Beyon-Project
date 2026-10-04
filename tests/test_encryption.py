"""Encryption at rest of serial numbers (SR-09, threat model T-20 and T-34, TC-14, TC-21)."""
import csv

import pytest
from pydantic import ValidationError
from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError

from app.config import Settings
from app.field_crypto import (DecryptionError, FieldCipher, cipher, convert_existing, decrypt_correction,
                              decrypt_row)
from app.integrity import latest_seals, record_status
from app.schema import correction_request, equipment, staging_tables
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, decide, lab, propose  # noqa: F401
from tests.test_integrity import verify
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401

PLACE = ("core", "equipment", "serial_number", "EQ-000001")


def serials_in(dataset) -> dict:
    """{equipment_id: serial_number} from the uploaded CSV file."""
    with (dataset / "equipment.csv").open(newline="", encoding="utf-8") as f:
        return {row["equipment_id"]: row["serial_number"] for row in csv.DictReader(f)}


# --------------------------------------------------------------------------- the cipher

def test_values_are_encrypted_with_a_fresh_nonce_and_a_key_id():
    c = cipher()
    first, second = c.encrypt("SN1234567890", *PLACE), c.encrypt("SN1234567890", *PLACE)
    assert first.startswith("enc:v1:e1:") and first != second            # equal serials never look alike
    assert "SN1234567890" not in first
    assert c.decrypt(first, *PLACE) == c.decrypt(second, *PLACE) == "SN1234567890"
    assert c.encrypt(None, *PLACE) is None and c.decrypt(None, *PLACE) is None


@pytest.mark.parametrize("place", [
    ("core", "equipment", "serial_number", "EQ-000002"),                  # copied to another record
    ("staging", 1, "equipment", "serial_number", "EQ-000001"),            # copied to another area
    ("correction", 1, "equipment", "serial_number", "EQ-000001", "old"),
])
def test_a_ciphertext_only_opens_in_its_own_place(place):
    value = cipher().encrypt("SN1234567890", *PLACE)
    with pytest.raises(DecryptionError, match="cannot be decrypted"):
        cipher().decrypt(value, *place)


def test_changed_clear_text_and_foreign_values_are_refused():
    c = cipher()
    value = c.encrypt("SN1234567890", *PLACE)
    body = value[len("enc:v1:e1:"):]
    flipped = value[:-6] + ("A" if value[-6] != "A" else "B") + value[-5:]
    cases = {
        "SN1234567890": "not encrypted",                                       # clear text (downgrade)
        flipped: "cannot be decrypted",                                        # one character changed
        "enc:v1:e1:" + body[:20]: "cannot be decrypted",                       # cut short
        "enc:v1:e1:!!not-base64!!": "cannot be decrypted",
        "enc:v1:e9:" + body: "another key",                                    # unknown key ID
        FieldCipher(b"another-secret-of-at-least-32-chars!", "e1").encrypt("SN1", *PLACE): "cannot be decrypted",
    }
    for stored, reason in cases.items():
        with pytest.raises(DecryptionError, match=reason):
            c.decrypt(stored, *PLACE)


def test_data_key_must_be_long_and_separate(monkeypatch):
    base = dict(_env_file=None, postgres_db="randb", app_db_password="x" * 20, jwt_secret="j" * 40)
    with pytest.raises(ValidationError, match="DATA_ENCRYPTION_KEY must be at least 32"):
        Settings(**base, data_encryption_key="short")
    with pytest.raises(ValidationError, match="DATA_ENCRYPTION_KEY must be different from JWT_SECRET"):
        Settings(**base, data_encryption_key="j" * 40)
    monkeypatch.delenv("DATA_ENCRYPTION_KEY", raising=False)
    with pytest.raises(RuntimeError, match="DATA_ENCRYPTION_KEY is not set"):
        Settings(**base).data_encryption_secret()


# --------------------------------------------------------------------------- raw uploads

def test_uploaded_serial_numbers_are_stored_encrypted(lab, db, dataset):
    originals = serials_in(dataset)
    raw = staging_tables["equipment"]
    with db.connect() as conn:
        rows = conn.execute(select(raw).where(raw.c.batch_id == lab["batch_id"])).mappings().all()
    stored = [row["serial_number"] for row in rows if row["serial_number"] is not None]
    assert stored and all(value.startswith("enc:v1:e1:") for value in stored)
    everything = " ".join(str(value) for row in rows for value in row.values())
    assert not any(serial and serial in everything for serial in originals.values())   # no clear text anywhere
    first = next(row for row in rows if row["serial_number"] is not None)
    assert decrypt_row("equipment", first, "staging", lab["batch_id"])["serial_number"] == \
        originals[first["equipment_id"]]
    assert lab["run"]["issue_count"] > 0                                   # the rules still see the real values


def test_the_database_refuses_clear_text_serial_numbers(lab, db):
    attempts = [
        insert(staging_tables["equipment"]).values(batch_id=lab["batch_id"], serial_number="SN0000000000"),
        insert(equipment).values(equipment_id="EQ-X", site_id="BH-CAP-0001", equipment_type="Antenna", vendor="x",
                                 model="x", serial_number="SN0000000000", supported_technologies="4G", status="Active"),
        insert(correction_request).values(batch_id=lab["batch_id"], table_name="equipment", record_id="EQ-X",
                                          action="update", field="serial_number", proposed_value="SN0000000000",
                                          source_reference="x", justification="x", proposed_by="x"),
    ]
    for statement in attempts:
        with db.connect() as conn, pytest.raises(IntegrityError, match="CHECK constraint failed"):
            conn.execute(statement)


# --------------------------------------------------------------------------- corrections

def test_serial_number_corrections_are_encrypted_masked_and_cannot_be_swapped(client, lab, db, dataset, caplog):
    caplog.set_level("INFO", logger="ran_security")
    record = next(eid for eid, serial in serials_in(dataset).items() if serial)
    fields = dict(table="equipment", record_id=record, action="update", field="serial_number",
                  proposed_value="SN9999912345")
    assert propose(client, lab, "analyst1", **fields).status_code == 403          # cannot see it, cannot set it
    request = propose(client, lab, "eng1", **fields).json()
    assert request["proposed_value"] == "SN9999912345" and request["old_value"] == serials_in(dataset)[record]

    with db.connect() as conn:
        stored = conn.execute(select(correction_request).where(
            correction_request.c.request_id == request["request_id"])).mappings().one()
    assert stored["old_value"].startswith("enc:v1:") and stored["proposed_value"].startswith("enc:v1:")
    assert decrypt_correction(stored)["proposed_value"] == "SN9999912345"
    as_auditor = client.get(f"/corrections/{request['request_id']}", headers=lab["tokens"]["auditor1"]).json()
    assert as_auditor["proposed_value"] == "****2345"

    # Someone with database access swaps the old and the proposed value to undo the correction unnoticed
    with db.connect() as conn:
        conn.execute(update(correction_request).where(correction_request.c.request_id == request["request_id"])
                     .values(old_value=stored["proposed_value"], proposed_value=stored["old_value"]))
        conn.commit()
    seen = client.get(f"/corrections/{request['request_id']}", headers=lab["tokens"]["eng2"]).json()
    assert seen["old_value"] == seen["proposed_value"] == "(unreadable)"
    assert decide(client, lab, "eng2", request["request_id"]).status_code == 200
    run = client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": True},
                      headers=lab["tokens"]["eng1"])
    assert run.status_code == 409 and "integrity check" in run.json()["detail"]
    assert any("encrypted_value_rejected source=correction table=equipment" in r.getMessage()
               for r in caplog.records)


# --------------------------------------------------------------------------- trusted records (core)

@pytest.fixture
def published(client, lab):
    result = publish(client, lab, corrected_run(client, lab)["run_id"]).json()
    lab["auditor"] = lab["tokens"]["auditor1"]
    return result


def site_with_equipment(db) -> str:
    with db.connect() as conn:
        return conn.execute(select(equipment.c.site_id).order_by(equipment.c.equipment_id)).scalars().first()


def test_published_serials_are_encrypted_and_shown_by_role(client, lab, db, dataset, published):
    with db.connect() as conn:
        stored = conn.execute(select(equipment.c.serial_number)).scalars().all()
    assert stored and all(value.startswith("enc:v1:e1:") for value in stored)
    assert verify(client, lab)["clean"]                                     # seals still verify

    site, originals = site_with_equipment(db), serials_in(dataset)
    url = f"/sites/{site}/equipment"
    as_engineer = client.get(url, headers=lab["tokens"]["eng1"]).json()
    assert as_engineer and all(item["serial_number"] == originals[item["equipment_id"]] for item in as_engineer)
    assert all(item["integrity"] == "verified" for item in as_engineer)
    as_analyst = client.get(url, headers=lab["tokens"]["analyst1"]).json()
    assert all(item["serial_number"] == "****" + originals[item["equipment_id"]][-4:] for item in as_analyst)
    as_intern = client.get(url, headers=bearer(token_for(client, "intern1"))).json()
    assert all(item["serial_number"] == "(hidden)" for item in as_intern)
    assert client.get("/sites/BH-CAP-9999/equipment", headers=lab["tokens"]["eng1"]).status_code == 404


def test_a_moved_or_downgraded_serial_is_detected(client, lab, db, published, caplog):
    """T-34: copying another record's ciphertext, or writing the clear value back, does not go unnoticed."""
    caplog.set_level("INFO", logger="ran_security")
    with db.connect() as conn:
        first, second = conn.execute(select(equipment).order_by(equipment.c.equipment_id).limit(2)).mappings().all()
        conn.execute(update(equipment).where(equipment.c.equipment_id == second["equipment_id"])
                     .values(serial_number=first["serial_number"]))          # a valid ciphertext, wrong record
        conn.commit()

    check = verify(client, lab)
    assert check["mismatched"] == 1 and check["verified"] == check["records_checked"] - 1
    items = client.get(f"/sites/{second['site_id']}/equipment", headers=lab["tokens"]["eng1"]).json()
    moved = next(item for item in items if item["equipment_id"] == second["equipment_id"])
    assert moved["serial_number"] == "(unreadable)" and moved["integrity"] == "mismatch"
    assert any(f"integrity_alert source=read kind=mismatch table=equipment record={second['equipment_id']}"
               in r.getMessage() for r in caplog.records)

    # Clear text where a ciphertext belongs (the database CHECK must first be removed by a superuser)
    with db.connect() as conn:
        seals = latest_seals(conn, "equipment", [first["equipment_id"]])
    clear = decrypt_row("equipment", first, "core")
    assert record_status("equipment", first, seals[first["equipment_id"]]) == "verified"
    assert record_status("equipment", clear, seals[first["equipment_id"]]) == "mismatch"


# --------------------------------------------------------------------------- migration 0010

def test_existing_clear_text_rows_are_encrypted_in_place_and_seals_stay_valid(client, lab, db, published):
    """Before 0010 serial numbers were stored in clear text; the migration encrypts them where they are."""
    record = client.get(f"/sites/{site_with_equipment(db)}/equipment", headers=lab["tokens"]["eng1"]).json()[0]
    with db.connect() as conn:
        conn.exec_driver_sql("PRAGMA ignore_check_constraints = ON")         # rebuild the state before 0010
        convert_existing(conn, encrypt=False)
        conn.commit()
        conn.exec_driver_sql("PRAGMA ignore_check_constraints = OFF")
        clear = conn.execute(select(equipment.c.serial_number)
                             .where(equipment.c.equipment_id == record["equipment_id"])).scalar_one()
        assert clear == record["serial_number"]                             # clear text again, as before 0010

        counts = convert_existing(conn, encrypt=True)
        conn.commit()
        assert counts["core.equipment.serial_number"] == published["by_table"]["equipment"]["published"]
        assert counts["staging.equipment.serial_number"] > 0
        assert set(convert_existing(conn, encrypt=True).values()) == {0}     # running it again changes nothing
        raw = staging_tables["equipment"]
        left = conn.execute(select(func.count()).select_from(raw)
                            .where(raw.c.serial_number.not_like("enc:v1:%"))).scalar_one()
        assert left == 0
    assert verify(client, lab)["clean"]                                     # seals made before still verify
