"""Site sheets (DC-61, TC-69): new sites from one file, added after a second engineer approves; every row kept
out says why, in words."""
import csv
import io
from datetime import date, datetime

import pytest
from sqlalchemy import func, select

from app.schema import RAN_COLUMNS, core_tables, load_batch
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_rbac import people, token_for  # noqa: F401

COLUMNS = RAN_COLUMNS["sites"]


def site(site_id, name, lat="26.2110", lon="50.5860", region="Capital"):
    return {"site_id": site_id, "site_name": name, "region": region, "latitude": lat, "longitude": lon,
            "site_type": "Macro", "status": "Planned", "num_sectors": "1", "on_air_date": "",
            "last_updated": date.today().isoformat(), "access_info": "Key at the gate office",
            "landlord_name": "Demo landlord", "landlord_phone": "+973 0412 7781"}


def as_csv(rows, columns=COLUMNS) -> bytes:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode("utf-8")


def upload(client, token, data: bytes, name="new sites.csv"):
    return client.post("/site-sheets", files={"file": (name, data, "text/csv")}, headers=token)


@pytest.fixture
def official(client, db, lab):
    """The lab's batch published by eng1: the official data the sheets are compared with."""
    eng1 = lab["tokens"]["eng1"]
    run = client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": True},
                      headers=eng1).json()
    assert client.post("/publications", json={"run_id": run["run_id"]}, headers=eng1).status_code == 201
    sites = core_tables["sites"]
    with db.connect() as conn:
        first = conn.execute(select(sites.c.site_id, sites.c.site_name, sites.c.latitude, sites.c.longitude)
                             .order_by(sites.c.site_id)).mappings().first()
        total = conn.execute(select(func.count()).select_from(sites)).scalar_one()
    return {"first": dict(first), "total": total}


def count_sites(db) -> int:
    with db.connect() as conn:
        return conn.execute(select(func.count()).select_from(core_tables["sites"])).scalar_one()


def test_a_sheet_adds_its_new_sites_after_another_engineer_approves_and_says_why_the_others_are_kept_out(
        client, db, lab, official):
    eng1, eng2, analyst = lab["tokens"]["eng1"], lab["tokens"]["eng2"], lab["tokens"]["analyst1"]
    first = official["first"]
    rows = [site("BH-CAP-8901", "Demo New Site 8901"),
            site("BH-NOR-8902", "Demo New Site 8902", "26.1650", "50.4520", "Northern"),
            site("BH-SOU-8903", "Demo New Site 8903", "26.0350", "50.5480", "Southern"),
            site(first["site_id"], first["site_name"]),                                # in the official data
            site("BH-CAP-8904", "Demo Far Away 8904", "27.7646", "50.5977"),            # outside Bahrain (VR-02)
            site("BH-CAP-8905", first["site_name"], str(first["latitude"]), str(first["longitude"]))]  # a twin
    answer = upload(client, analyst, as_csv(rows))                  # an Analyst may upload a sheet too
    assert answer.status_code == 201, answer.text
    sheet = answer.json()
    assert (sheet["status"], sheet["rows"], sheet["to_add"], sheet["kept_out"]) == ("Waits for approval", 6, 3, 3)
    items = {item["site_id"]: item for item in sheet["items"]}
    assert [items[s]["outcome"] for s in ("BH-CAP-8901", "BH-NOR-8902", "BH-SOU-8903")] == ["To add"] * 3
    assert items["BH-CAP-8901"]["row"] == 2 and items["BH-CAP-8901"]["reason"] == ""
    assert items["BH-CAP-8901"]["warnings"] == ("Its sectors are not linked yet: they come with the monthly upload "
                                                "(VR-05).")
    assert items[first["site_id"]]["reason"].startswith("Already in the official data: a site sheet adds new sites")
    assert items["BH-CAP-8904"]["reason"] == ("Coordinates (about 27.76, 50.60) are outside the national boundary. "
                                              "(VR-02)")
    assert items["BH-CAP-8905"]["reason"] == (f"Probably the same site as {first['site_id']}, already in the "
                                              "official data (similar name, close by).")
    assert "landlord" not in str(sheet["items"]).lower() and "0412" not in str(sheet["items"])   # no personal data

    sheet_id, before = sheet["sheet_id"], count_sites(db)
    assert client.post(f"/site-sheets/{sheet_id}/approve", headers=analyst).status_code == 403   # not an engineer
    publish_alone = client.post("/publications", json={"run_id": sheet["run_id"]}, headers=eng1)
    assert publish_alone.status_code == 409 and "approval by another engineer" in publish_alone.json()["detail"]
    approved = client.post(f"/site-sheets/{sheet_id}/approve", headers=eng2)
    assert approved.status_code == 200, approved.text
    done = approved.json()
    assert (done["status"], done["to_add"], done["decided_by"]) == ("Added", 3, "eng2")
    assert count_sites(db) == before + 3 == official["total"] + 3
    assert {i["site_id"]: i["outcome"] for i in done["items"]}["BH-NOR-8902"] == "Added"
    assert {i["site_id"]: i["reason"] for i in done["items"]}["BH-CAP-8904"].endswith("(VR-02)")   # kept as said
    metrics = client.get(f"/publications/{done['publication_id']}", headers=eng1).json()["metrics"]
    assert (metrics["sites_added"], metrics["sites_updated"]) == (3, 0)            # Home: "+3 new"
    assert client.post(f"/site-sheets/{sheet_id}/approve", headers=eng2).status_code == 409    # only once
    listed = client.get("/site-sheets", headers=lab["tokens"]["auditor1"]).json()
    assert [(s["sheet_id"], s["status"], s["items"]) for s in listed] == [(sheet_id, "Added", [])]


def test_the_uploader_may_neither_approve_nor_refuse_and_a_refused_sheet_adds_nothing(client, db, lab, official):
    eng1, eng2 = lab["tokens"]["eng1"], lab["tokens"]["eng2"]
    sheet = upload(client, eng1, as_csv([site("BH-CAP-8911", "Demo New Site 8911")])).json()
    for action in ("approve", "reject"):
        own = client.post(f"/site-sheets/{sheet['sheet_id']}/{action}", json={}, headers=eng1)
        assert own.status_code == 403 and "Another engineer" in own.json()["detail"]
    refused = client.post(f"/site-sheets/{sheet['sheet_id']}/reject", json={"note": "Not surveyed yet"},
                          headers=eng2).json()
    assert (refused["status"], refused["decided_by"], refused["note"]) == ("Refused", "eng2", "Not surveyed yet")
    assert client.post(f"/site-sheets/{sheet['sheet_id']}/approve", headers=eng2).status_code == 409
    assert count_sites(db) == official["total"]


def test_a_sheet_with_nothing_new_cannot_be_approved(client, lab, official):
    first = official["first"]
    sheet = upload(client, lab["tokens"]["eng1"], as_csv([site(first["site_id"], first["site_name"])])).json()
    assert (sheet["status"], sheet["to_add"]) == ("Nothing to add", 0)
    refused = client.post(f"/site-sheets/{sheet['sheet_id']}/approve", headers=lab["tokens"]["eng2"])
    assert refused.status_code == 409 and refused.json()["detail"] == "This sheet cannot be approved: nothing to add"


def test_an_excel_sheet_is_read_with_its_dates_and_numbers(client, lab, official):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.Workbook()
    page = book.active
    page.append(COLUMNS)
    row = site("BH-NOR-8921", "Demo New Site 8921", region="Northern")
    page.append([float(row[c]) if c in ("latitude", "longitude") else int(row[c]) if c == "num_sectors" else
                 datetime(2026, 11, 1) if c == "last_updated" else row[c] for c in COLUMNS])
    data = io.BytesIO()
    book.save(data)
    answer = client.post("/site-sheets", headers=lab["tokens"]["eng1"],
                         files={"file": ("sites.xlsx", data.getvalue(),
                                         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")})
    assert answer.status_code == 201, answer.text
    assert (answer.json()["to_add"], answer.json()["items"][0]["outcome"]) == (1, "To add")


@pytest.mark.parametrize("name, data, code, says", [
    ("sites.csv", as_csv([site("BH-CAP-8931", "X")], COLUMNS[:5]), 422, "The first row must be the site columns"),
    ("sites.csv", as_csv([]), 422, "no site under them"),
    ("sites.txt", as_csv([site("BH-CAP-8931", "X")]), 415, "Only Excel (.xlsx) or CSV (.csv)"),
    ("sites.csv", as_csv([site("BH-CAP-8931", "X")]) + b"a,b,c,d,e,f,g,h,i,j,k,l,m,n,o\r\n", 422,
     "Row 3 has more values than there are columns"),
])
def test_a_file_that_is_not_a_site_sheet_is_refused_without_quoting_it(client, db, lab, name, data, code, says):
    answer = upload(client, lab["tokens"]["eng1"], data, name)
    assert answer.status_code == code and says in answer.json()["detail"]
    assert "BH-CAP-8931" not in answer.json()["detail"]
    with db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(load_batch)
                            .where(load_batch.c.source == "site-sheet")).scalar_one() == 0   # nothing stored


def test_who_may_do_what_with_site_sheets(client, lab):
    intern = bearer(token_for(client, "intern1"))
    data = as_csv([site("BH-CAP-8941", "Demo New Site 8941")])
    assert upload(client, intern, data).status_code == 403
    assert client.get("/site-sheets", headers=intern).status_code == 403
    sheet = upload(client, lab["tokens"]["eng1"], data).json()
    auditor = lab["tokens"]["auditor1"]
    assert client.get(f"/site-sheets/{sheet['sheet_id']}", headers=auditor).status_code == 200
    assert client.post(f"/site-sheets/{sheet['sheet_id']}/approve", headers=auditor).status_code == 403
    assert client.get(f"/site-sheets/{lab['batch_id']}", headers=auditor).status_code == 404   # a monthly upload


def test_every_reason_is_said_in_words():
    from app.site_sheets import in_words
    assert in_words("core:num_sectors", {}) == "A value the official data cannot take: num_sectors."
    assert in_words("duplicate-id", {}) == "The same site ID is in the sheet more than once."
    assert in_words("VR-08;core:site_id", {"VR-08": ["'x' does not follow the naming convention."]}) == (
        "'x' does not follow the naming convention. (VR-08)")                  # the rule only, said once
    assert in_words("VR-01", {}) == "Rule VR-01."


# --------------------------------------------------------------------------- the dashboard (Add sites, Home)

def sheets_page():
    from dashboard import views
    views.site_sheet_page()


def test_home_gives_the_other_engineer_the_approval_and_everyone_the_activity(client, db, lab, official):
    from dashboard import logic
    from tests.test_dashboard import signed_in
    sheet = upload(client, lab["tokens"]["eng1"], as_csv([site("BH-CAP-8951", "Demo New Site 8951")])).json()
    other = logic.home_view(signed_in(db, "eng2"))
    task = {"text": f"Site sheet {sheet['sheet_id']} of eng1 waits for your approval: 1 new site to add.",
            "page": "sitesheets"}
    assert task in other["tasks"]
    mine = logic.home_view(signed_in(db, "eng1"))
    assert task not in mine["tasks"] and not any("Site sheet" in t["text"] for t in mine["tasks"])
    assert mine["upload"]["batch_id"] == sheet["sheet_id"] and mine["month"] == lab["batch_id"]   # DC-62
    assert any(e["what"] == f"Uploaded site sheet {sheet['sheet_id']}: 1 site, 1 new to add" for e in mine["activity"])
    client.post(f"/site-sheets/{sheet['sheet_id']}/approve", headers=lab["tokens"]["eng2"])
    after = logic.home_view(signed_in(db, "eng1"))
    assert any(e["what"] == f"Approved site sheet {sheet['sheet_id']} of eng1: 1 new site added" and e["who"] == "eng2"
               for e in after["activity"])
    sites = next(g for g in logic.home_rows(after, True) if g["title"] == "Official site data")["items"][0]
    assert sites == ("Sites", f"{official['total'] + 1:,}", "+1 new")          # Home's "Sites" goes up


def latest(view: dict) -> tuple:
    """Home's "Latest upload" group: {label: value} and {label: note}."""
    from dashboard import logic
    group = next(g for g in logic.home_rows(view, True) if g["title"] == "Latest upload")
    return {label: value for label, value, *_ in group["items"]}, group["notes"]


def test_home_shows_a_sheet_of_new_sites_as_the_latest_upload_until_the_next_one(client, db, lab, official, dataset):
    """DC-62 (21 Nov): one file of new sites changes Home's upload number, as the month's six files do; the month's
    own tasks stay. TC-70."""
    from dashboard import logic
    from tests.test_corrections import NAMES
    from tests.test_dashboard import signed_in
    eng1, eng2 = lab["tokens"]["eng1"], lab["tokens"]["eng2"]
    files = [("files", (f"{n}.csv", (dataset / f"{n}.csv").read_bytes(), "text/csv")) for n in NAMES]
    month = client.post("/datasets/upload", files=files, headers=eng1).json()["batch_id"]   # not checked yet
    sheet = upload(client, eng1, as_csv([site("BH-MUH-8905", "Demo New Site 8905", "26.2550", "50.6200", "Muharraq"),
                                         site("BH-CAP-8906", "Demo New Site 8906", "26.2300", "50.5700"),
                                         site(official["first"]["site_id"], official["first"]["site_name"])])).json()
    assert sheet["sheet_id"] == month + 1                     # one numbering for every upload, whatever its kind

    view = logic.home_view(signed_in(db, "eng2"))
    shown, notes = latest(view)
    assert shown == {"Upload": f"#{sheet['sheet_id']}", "Next step": "Approval", "New sites": "2", "Rows kept out": "1"}
    assert notes["Upload"].startswith("A sheet of new sites, uploaded ") and notes["Upload"].endswith(
        "by eng1: 3 records.")
    assert notes["Next step"] == "Step 2 of 2: a second engineer approves it on Add sites."
    assert notes["New sites"] == "Added once a second engineer approves the sheet."
    assert notes["Rows kept out"] == "Each with its reason, on Add sites."
    assert "Serious problems" not in shown and "Problems found" not in shown     # the sheet's rows say it instead
    assert logic.step_progress(view["steps"], logic.upload_end(view)) == (0.5, "1 of 2 steps done; next, step 2: "
                                                                                "Approval")
    assert f"The latest upload ({sheet['sheet_id']}) is a sheet of new sites: it waits for a second engineer's " \
           "approval." in logic.home_summary(view)[1]
    texts = [t["text"] for t in view["tasks"]]
    assert f"Upload {month} is at step 2, Check: Check the upload against the rules." in texts   # the month's task
    assert any(t.startswith(f"Site sheet {sheet['sheet_id']} of eng1 waits") for t in texts)

    client.post(f"/site-sheets/{sheet['sheet_id']}/approve", headers=eng2)
    after = logic.home_view(signed_in(db, "eng1"))
    shown, notes = latest(after)
    assert (shown["Next step"], notes["Next step"]) == ("Done", "Added to the official data.")
    assert notes["New sites"] == "Added to the official data."
    assert logic.step_progress(after["steps"], logic.upload_end(after)) == (1.0, "2 of 2 steps done: added to the "
                                                                                 "official data")
    assert after["steps"][1]["detail"] == "Approved by eng2: 2 new sites added"

    again = client.post("/datasets/upload", files=files, headers=eng1).json()["batch_id"]   # the next month's files
    shown, notes = latest(logic.home_view(signed_in(db, "eng1")))
    assert shown["Upload"] == f"#{again}" and shown["Next step"] == "Check" and "New sites" not in shown
    assert notes["Upload"].startswith("The month's six files, uploaded ")


def test_a_refused_sheet_or_one_with_nothing_new_says_so_on_home():
    from dashboard import logic
    base = {"sheet_id": 79, "rows": 2, "to_add": 2, "kept_out": 0, "decided_by": "eng3"}
    upload_79 = {"batch_id": 79, "loaded_by": "eng2", "loaded_at": "2026-11-21T16:20:00Z", "row_count": 2}
    for status, step, note, words in (
            ("Refused", "Refused by eng3: nothing added", "Not added: the sheet was refused.",
             "refused: nothing was added"),
            ("Nothing to add", "Not needed: nothing new to add", "None: every row is kept out.", "nothing new to add")):
        sheet = {**base, "status": status}
        data = {"sites_total": 1993, "tasks": [], "upload": upload_79, "sheet": sheet,
                "steps": logic.sheet_steps(sheet)}
        shown, notes = latest(data)
        assert shown["Next step"] == "Done" and notes["New sites"] == note
        assert data["steps"][1]["detail"] == step and notes["Next step"] == f"{words.capitalize()}."
        assert logic.home_summary(data)[1].endswith(f"is a sheet of new sites: {words}. Nothing waits for you.")
        assert logic.step_progress(data["steps"], logic.upload_end(data))[1] == f"2 of 2 steps done: {words}"
    hostile = logic.sheet_steps({**base, "status": "Added", "decided_by": "=cmd"})
    assert hostile[1]["detail"] == "Approved by '=cmd: 2 new sites added"             # a name is never a formula


def test_the_page_lets_another_engineer_approve_and_says_why_rows_are_kept_out(client, db, lab, official):
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard import signed_in
    first = official["first"]
    sheet = upload(client, lab["tokens"]["eng1"], as_csv([site("BH-CAP-8961", "Demo New Site 8961"),
                                                          site(first["site_id"], first["site_name"])])).json()
    page = testing.AppTest.from_function(sheets_page, default_timeout=30)
    page.session_state["api"] = signed_in(db, "eng1")                              # the uploader
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Add sites"]
    assert page.info[0].value.startswith("Waits for another engineer's approval: 1 new site to add. 1 row is kept")
    assert "Approve and add the new sites" not in [b.label for b in page.button]   # never one's own sheet
    assert page.get("download_button")                                            # the empty sheet to fill
    rows = page.dataframe[0].value
    assert list(rows["outcome"]) == ["To add", "Kept out"] and rows["reason"].iloc[1].startswith("Already in the")

    page = testing.AppTest.from_function(sheets_page, default_timeout=30)
    page.session_state["api"] = signed_in(db, "eng2")
    page.run()
    assert page.info[0].value == ("Waits for your approval: approving adds 1 new site to the official data. 1 row "
                                  "is kept out: the reason is on each row.")
    next(b for b in page.button if b.label == "Approve and add the new sites").click().run()
    assert not page.exception and page.success[0].value.startswith("Added: 1 new site joined the official data")
    assert {m.label: m.value for m in page.metric}["Added"] == "1"
    assert count_sites(db) == official["total"] + 1
    assert client.get(f"/site-sheets/{sheet['sheet_id']}", headers=lab["tokens"]["eng1"]).json()["status"] == "Added"


def test_each_state_of_a_sheet_is_said_in_one_sentence():
    from dashboard import logic
    base = {"sheet_id": 9, "rows": 4, "to_add": 3, "kept_out": 1, "uploaded_by": "eng1", "publication_id": 7,
            "decided_by": "eng2", "decided_at": "2026-11-19T07:00:00Z", "note": "=not surveyed"}
    assert logic.sheet_state({**base, "status": "Added"}, "eng1", False) == (
        "success", "Added: 3 new sites joined the official data (publication 7), approved by eng2 on 2026-11-19 "
                   "10:00. 1 row is kept out: the reason is on each row.")
    assert logic.sheet_state({**base, "status": "Refused"}, "eng1", False) == (
        "error", "Refused by eng2 on 2026-11-19 10:00: nothing was added. Why: '=not surveyed")   # neutralised
    assert logic.sheet_state({**base, "status": "Nothing to add", "to_add": 0}, "eng2", True)[0] == "warning"
    assert logic.sheet_state({**base, "status": "Waits for approval"}, "analyst1", False) == (
        "info", "Waits for an engineer's approval: 3 new sites to add. 1 row is kept out: the reason is on each row.")


def test_the_admin_decides_as_the_manager_but_never_a_sheet_from_a_new_account(client, db, lab, official):
    """19 Nov, the student: "the Admin is like the manager: if no engineer can, the manager approves". An Admin
    also creates accounts, so a made-up account must not let them add sites alone at once."""
    from sqlalchemy import update
    from app.schema import users
    admin = bearer(token_for(client, "admin1"))
    first = upload(client, lab["tokens"]["eng1"], as_csv([site("BH-CAP-8971", "Demo New Site 8971")])).json()
    refused = client.post(f"/site-sheets/{first['sheet_id']}/approve", headers=admin)
    assert refused.status_code == 403 and "less than 7 days old" in refused.json()["detail"]   # eng1 is new here
    with db.begin() as conn:                                                # eng1's account is a month old
        conn.execute(update(users).where(users.c.username == "eng1")
                     .values(created_at=datetime(2026, 10, 1)))
    assert client.get("/site-sheets", headers=admin).status_code == 200    # the Admin reads the sheets
    from dashboard import logic
    from tests.test_dashboard import signed_in
    home = logic.home_view(signed_in(db, "admin1"))
    assert f"Site sheet {first['sheet_id']} of eng1 waits for your approval: 1 new site to add." in [
        t["text"] for t in home["tasks"]]
    assert [e["what"] for e in home["activity"]] == [f"Uploaded site sheet {first['sheet_id']}: 1 site, 1 new to add"]
    done = client.post(f"/site-sheets/{first['sheet_id']}/approve", headers=admin).json()
    assert (done["status"], done["decided_by"]) == ("Added", "admin1")
    assert count_sites(db) == official["total"] + 1
    assert upload(client, admin, as_csv([site("BH-CAP-8972", "X 8972")])).status_code == 403   # never uploads
    log = client.get("/audit/events", headers=admin, params={"limit": 50}).json()["items"]
    assert any(e["event_type"] == "site_sheet_approved" and e["severity"] == "WARNING"     # high risk for the Auditor
               and "role=Admin" in e["message"] for e in log)
