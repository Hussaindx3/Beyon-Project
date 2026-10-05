"""Safe CSV exports (W6, SR-12, TC-11, TC-26): masked for every role, formula text neutralised, logged."""
import csv
import io
import shutil

import pytest
from sqlalchemy import update

from app import exports
from app.exports import safe_cell, to_csv
from app.schema import sites
from dashboard.logic import neutralise
from data_generator.drift import TABLES
from tests.test_anomalies import next_month, upload  # noqa: F401  (shared fixtures)
from tests.test_auth import bearer, client, db  # noqa: F401
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401

PAYLOADS = ['=HYPERLINK("http://evil.example","Click")', "+cmd|' /C calc'!A0", "-2+3+cmd|' /C calc'!A0",
            "@SUM(1+1)*cmd|' /C calc'!A0", "  =1+1", "＝1+1"]


def read(response) -> list:
    text = response.content.decode("utf-8")
    assert text.startswith("﻿")                                            # Excel reads UTF-8 correctly
    return list(csv.DictReader(io.StringIO(text[1:])))


def published(client, lab):
    assert publish(client, lab, corrected_run(client, lab)["run_id"]).status_code == 201


# --------------------------------------------------------------------------- the cell rule

@pytest.mark.parametrize("value", PAYLOADS + ["\t=1+1", "\r=1+1", "\n=1+1"])
def test_formula_text_gets_an_apostrophe_and_the_dashboard_uses_the_same_rule(value):
    assert safe_cell(value) == "'" + value
    assert neutralise(value) == safe_cell(value)                               # screen and file agree


def test_numbers_dates_and_plain_text_are_unchanged():
    assert [safe_cell(v) for v in (-3, 26.12, None, True, "Seef 1", "AN-03", "50% done")] == \
           [-3, 26.12, "", "true", "Seef 1", "AN-03", "50% done"]
    data = to_csv(["a", "b"], [{"a": 'say "hi", then\nleave', "b": -1}]).decode("utf-8")
    assert list(csv.reader(io.StringIO(data[1:]))) == [["a", "b"], ['say "hi", then\nleave', "-1"]]


# --------------------------------------------------------------------------- through the API

def test_sites_and_equipment_are_masked_even_for_engineers(client, lab):
    published(client, lab)
    engineer = lab["tokens"]["eng1"]
    response = client.get("/exports/sites", headers=engineer)
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/csv; charset=utf-8"
    assert response.headers["cache-control"] == "no-store"
    disposition = response.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="sites_') and disposition.endswith('.csv"')
    rows = read(response)
    precise = client.get(f"/sites/{rows[0]['site_id']}", headers=engineer).json()     # engineers read 6 decimals
    assert len(precise["latitude"].split(".")[1]) == 6
    assert all(len(r["latitude"].split(".")[1]) <= 2 and len(r["longitude"].split(".")[1]) <= 2 for r in rows)
    assert {r["integrity"] for r in rows} == {"verified"}

    capital = read(client.get("/exports/sites?region=Capital&status=Active", headers=engineer))
    assert capital and all(r["region"] == "Capital" and r["status"] == "Active" for r in capital)

    units = read(client.get("/exports/equipment", headers=engineer))
    full = client.get(f"/sites/{units[0]['site_id']}/equipment", headers=engineer).json()[0]["serial_number"]
    assert not full.startswith("****")                                           # the API shows engineers more
    assert all(u["serial_number"].startswith("****") and len(u["serial_number"]) == 8 for u in units)
    assert all(full not in u["serial_number"] for u in units)


def test_formula_text_from_an_upload_is_neutralised_in_the_export(client, lab, dataset, tmp_path):
    """TC-11: a formula typed into a site name in the uploaded file is only text in the exported file."""
    for name in TABLES:
        shutil.copy(dataset / f"{name}.csv", tmp_path / f"{name}.csv")
    with (tmp_path / "sites.csv").open(encoding="utf-8", newline="") as f:
        table = list(csv.DictReader(f))
    payloads = [p for p in PAYLOADS if not p.startswith(" ")]                   # the loader trims spaces
    for row, payload in zip(table, payloads):
        row["site_name"] = payload
    with (tmp_path / "sites.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(table[0]))
        writer.writeheader()
        writer.writerows(table)
    engineer = lab["tokens"]["eng1"]
    batch_id = upload(client, tmp_path, engineer)
    run = client.post("/validation/runs", json={"batch_id": batch_id, "apply_corrections": True}, headers=engineer)
    assert publish(client, lab, run.json()["run_id"]).status_code == 201
    names = {r["site_id"]: r["site_name"] for r in read(client.get("/exports/sites", headers=engineer))}
    checked = [(names[row["site_id"]], payload) for row, payload in zip(table, payloads)
               if row["site_id"] in names]                                       # held back if it had a blocking issue
    assert len(checked) >= 3 and all(name == "'" + payload for name, payload in checked)


def test_issues_and_anomalies_with_their_triage_notes(client, lab, next_month, caplog):
    caplog.set_level("INFO", logger="ran_security")
    analyst = lab["tokens"]["analyst1"]
    issues = read(client.get(f"/exports/validation-issues?run_id={lab['run']['run_id']}", headers=analyst))
    assert len(issues) == lab["run"]["issue_count"] and {"rule_id", "message", "severity"} <= set(issues[0])
    high = read(client.get(f"/exports/validation-issues?run_id={lab['run']['run_id']}&severity=High",
                           headers=analyst))
    assert high and all(i["severity"] == "High" for i in high)

    run_id = client.post("/anomalies/runs", json={"batch_id": next_month["batch_id"]}, headers=analyst).json()["run_id"]
    first = client.get(f"/anomalies?run_id={run_id}&limit=1", headers=analyst).json()["items"][0]
    note = '=HYPERLINK("http://evil.example","checked")'
    assert client.post(f"/anomalies/{first['anomaly_id']}/triage", json={"status": "false_positive", "note": note},
                       headers=lab["tokens"]["eng1"]).status_code == 200
    findings = read(client.get(f"/exports/anomalies?run_id={run_id}", headers=lab["tokens"]["auditor1"]))
    triaged = next(f for f in findings if f["anomaly_id"] == str(first["anomaly_id"]))
    assert triaged["triage_note"] == "'" + note and triaged["triaged_by"] == "eng1"
    assert triaged["triaged_at_utc"].endswith("Z") and int(findings[0]["score"]) >= int(findings[-1]["score"])

    logged = [r.getMessage() for r in caplog.records if r.getMessage().startswith("data_exported")]
    assert f"data_exported export=anomalies rows={len(findings)} run={run_id} username=auditor1" in logged
    assert not any("evil" in line or "HYPERLINK" in line for line in logged)       # never the data itself


def test_only_export_roles_and_only_what_they_may_read(client, lab, people):
    published(client, lab)
    for who in ("intern1", "admin1"):
        token = bearer(token_for(client, who))
        assert client.get("/exports/sites", headers=token).status_code == 403
    token = lab["tokens"]["auditor1"]
    assert client.get("/exports/anomalies?run_id=999999", headers=token).status_code == 404
    assert client.get("/exports/validation-issues?run_id=999999", headers=token).status_code == 404
    assert client.get("/exports/sites?region=Atlantis", headers=token).status_code == 422
    assert client.get("/exports/validation-issues", headers=token).status_code == 422


def test_the_row_limit_asks_for_a_filter(client, lab, monkeypatch):
    published(client, lab)
    monkeypatch.setattr(exports, "MAX_ROWS", 5)
    response = client.get("/exports/sites", headers=lab["tokens"]["eng1"])
    assert response.status_code == 400 and response.json()["detail"] == exports.TOO_MANY_ROWS


def test_a_record_changed_in_the_database_is_marked_and_logged(client, lab, db, caplog):
    published(client, lab)
    caplog.set_level("INFO", logger="ran_security")
    first = read(client.get("/exports/sites", headers=lab["tokens"]["eng1"]))[0]["site_id"]
    with db.begin() as conn:
        conn.execute(update(sites).where(sites.c.site_id == first).values(site_name="Changed outside"))
    rows = {r["site_id"]: r for r in read(client.get("/exports/sites", headers=lab["tokens"]["eng1"]))}
    assert rows[first]["integrity"] == "mismatch"
    assert any(r.getMessage().startswith(f"integrity_alert source=read kind=mismatch table=sites record={first}")
               for r in caplog.records)
