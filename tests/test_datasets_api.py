"""Dataset upload and validation runs through the API (FR-01 to FR-03, SR-10, TC-10, TC-12).

The whole path is tested: upload six CSV files -> stored as a staging batch ->
validation run -> issues stored -> issues read back with filters.
"""
from datetime import date

import pytest

from app.config import settings
from data_generator.generate import generate, save
from quality.engine import load_catalogue, validate
from quality.profile import load
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_rbac import people, token_for  # noqa: F401

NAMES = ("sites", "sectors", "cells", "equipment", "controllers", "transmission")


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    folder = tmp_path_factory.mktemp("upload")
    save(generate(num_sites=40, seed=5, as_of=date.today()), folder)
    return folder


def files_from(folder, **replace):
    """Multipart file list; replace={'cells': b'...'} swaps one file's content."""
    return [("files", (f"{n}.csv", replace.get(n, (folder / f"{n}.csv").read_bytes()), "text/csv")) for n in NAMES]


def upload(client, token, files):
    return client.post("/datasets/upload", files=files, headers=bearer(token))


# --------------------------------------------------------------------------- upload

def test_engineer_uploads_a_dataset(client, people, dataset, caplog):
    caplog.set_level("INFO", logger="ran_security")
    response = upload(client, token_for(client, "eng1"), files_from(dataset))
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["loaded_by"] == "eng1" and body["rows"]["sites"] > 0
    assert body["row_count"] == sum(body["rows"].values())
    assert any("dataset_uploaded" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("username", ["intern1", "auditor1", "admin1"])
def test_roles_without_upload_permission_are_refused(client, people, dataset, username):
    assert upload(client, token_for(client, username), files_from(dataset)).status_code == 403


@pytest.mark.parametrize("change, expected", [
    (lambda f: f[:-1], "Missing the transmission table: no file starts with its columns (link_id, site_id,"),
    (lambda f: f + [("files", ("sites.csv", b"x", "text/csv"))], "Send exactly 6 files, one per table"),
    (lambda f: [("files", ("../../etc/" + f[0][1][0], f[0][1][1], "text/csv"))] + f[1:], None),
    (lambda f: [("files", ("evil.exe", f[0][1][1], "text/csv"))] + f[1:], "File 1 of 6 is not a CSV file (.csv)"),
    (lambda f: f[:1] + [("files", ("copy of sites.csv", f[0][1][1], "text/csv"))] + f[2:],
     "File 1 and file 2 of 6 both hold the sites table"),
])
def test_file_set_is_checked(client, people, dataset, change, expected):
    response = upload(client, token_for(client, "eng1"), change(files_from(dataset)))
    if expected is None:        # a path in the name is ignored: only "sites.csv" counts, nothing is saved to disk
        assert response.status_code == 201
    else:
        assert response.status_code == 422 and expected in response.json()["detail"]


@pytest.mark.parametrize("content, expected", [
    (b"site_id,password\nBH-CAP-0001,x\n", "unexpected columns"),
    ("site_id,site_name\n".encode("utf-16"), "binary data"),
    (b"\xff\xfe\xfa not utf-8", "not valid UTF-8"),
])
def test_bad_file_content_is_rejected_without_echo(client, people, dataset, content, expected):
    response = upload(client, token_for(client, "eng1"), files_from(dataset, sites=content))
    assert response.status_code == 422
    assert expected in response.json()["detail"] and "password" not in response.json()["detail"]


def test_the_six_files_may_have_any_names_and_order_each_table_is_known_by_its_columns(client, people, dataset):
    """26 Oct: people keep a month's files under their own names. The name is never the check: the first row is."""
    files = [("files", (f"October 2026 - {n.upper()} export (final).CSV", (dataset / f"{n}.csv").read_bytes(),
                        "text/csv")) for n in reversed(NAMES)]
    token = token_for(client, "eng1")
    response = upload(client, token, files)
    assert response.status_code == 201, response.text
    as_named = upload(client, token, files_from(dataset)).json()["rows"]
    assert response.json()["rows"] == as_named and all(as_named.values())   # every table found, whatever its name


def test_rejected_upload_stores_nothing(client, people, dataset):
    token = token_for(client, "eng1")
    upload(client, token, files_from(dataset, cells=b"cell_id\nX\n"))
    assert client.get("/datasets", headers=bearer(token_for(client, "auditor1"))).json() == []


def test_oversized_upload_is_refused_before_reading(client, people, dataset, monkeypatch, caplog):
    monkeypatch.setattr(settings, "upload_max_mb", 0)                    # any upload is now "too large"
    caplog.set_level("INFO", logger="ran_security")
    response = upload(client, token_for(client, "eng1"), files_from(dataset))
    assert response.status_code == 413
    assert any("upload_rejected reason=too_large" in r.getMessage() for r in caplog.records)


def test_excel_byte_order_mark_is_accepted(client, people, dataset):
    with_bom = b"\xef\xbb\xbf" + (dataset / "controllers.csv").read_bytes()
    assert upload(client, token_for(client, "eng1"), files_from(dataset, controllers=with_bom)).status_code == 201


# --------------------------------------------------------------------------- validation runs

@pytest.fixture
def run(client, people, dataset):
    batch_id = upload(client, token_for(client, "eng1"), files_from(dataset)).json()["batch_id"]
    response = client.post("/validation/runs", json={"batch_id": batch_id}, headers=bearer(token_for(client, "analyst1")))
    assert response.status_code == 201, response.text
    return response.json()


def test_run_finds_the_same_issues_as_the_engine(run, dataset):
    expected = validate(load(dataset), load_catalogue(), date.today())
    assert run["issue_count"] == len(expected) > 0
    assert run["started_by"] == "analyst1"
    assert run["catalogue_sha256"] == load_catalogue().sha256
    assert sum(run["by_rule"].values()) == run["issue_count"]


def test_issues_can_be_filtered_and_paged(client, people, run):
    token = bearer(token_for(client, "auditor1"))            # the Auditor may read results
    page = client.get(f"/validation/issues?run_id={run['run_id']}&limit=5", headers=token).json()
    assert page["total"] == run["issue_count"] and len(page["items"]) == 5
    high = client.get(f"/validation/issues?run_id={run['run_id']}&severity=High&limit=100", headers=token).json()
    assert high["items"] and all(item["severity"] == "High" for item in high["items"])
    assert all(item["action"] and item["status"] == "Open" for item in high["items"])


@pytest.mark.parametrize("query", [
    "rule_id=VR-01'%20OR%201=1--",              # SQL injection attempt (TC-12): refused by the pattern
    "severity=Critical",
    "limit=1000",
    "table=users",
])
def test_issue_filters_are_validated(client, people, run, query):
    response = client.get(f"/validation/issues?run_id={run['run_id']}&{query}",
                          headers=bearer(token_for(client, "auditor1")))
    assert response.status_code == 422


def test_auditor_cannot_start_a_run(client, people, run):
    token = bearer(token_for(client, "auditor1"))
    assert client.post("/validation/runs", json={"batch_id": run["batch_id"]}, headers=token).status_code == 403


def test_unknown_batch_and_run_give_404(client, people):
    token = bearer(token_for(client, "eng1"))
    assert client.post("/validation/runs", json={"batch_id": 999999}, headers=token).status_code == 404
    assert client.get("/validation/runs/999999", headers=token).status_code == 404


def test_reports_never_show_precise_coordinates():
    """VR-02 messages round coordinates to 2 decimals (about 1 km), so reports reveal no precise location."""
    tables = {"sites": [{"site_id": "BH-CAP-0001", "latitude": "27.123456", "longitude": "50.654321"}]}
    message = [i for i in validate(tables, load_catalogue(), date.today()) if i.rule_id == "VR-02"][0].message
    assert "27.12" in message and "27.1234" not in message


def test_docs_page_offers_file_pickers():
    """/docs shows a "Choose File" button only for fields marked format: binary (regression test)."""
    from app.main import app
    spec = app.openapi()
    body = spec["paths"]["/datasets/upload"]["post"]["requestBody"]["content"]["multipart/form-data"]["schema"]
    component = spec["components"]["schemas"][body["$ref"].split("/")[-1]]
    assert component["properties"]["files"]["items"] == {"type": "string", "format": "binary"}
