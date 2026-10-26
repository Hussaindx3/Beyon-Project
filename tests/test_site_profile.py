"""One site in full (GET /sites/{id}/network and /history; page "Site profile"; DC-38): its trusted record, its
sectors, cells, links and equipment, each checked against its seal, and its history as far as the role may read it."""
import pytest

from dashboard import logic
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab, propose  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401


@pytest.fixture
def published(client, lab):
    """The lab's upload checked with its corrections and published: sites in the trusted data."""
    run = corrected_run(client, lab)
    assert publish(client, lab, run["run_id"]).status_code == 201
    lab["tokens"].update({name: bearer(token_for(client, name)) for name in ("intern1", "admin1")})
    return lab


def get(client, lab, who, path):
    return client.get(path, headers=lab["tokens"][who])


def site_with_history(client, lab) -> str:
    """A published site with an issue found on it or on one of its parts (a warning that does not block)."""
    sites = get(client, lab, "eng1", "/sites?limit=100").json()["items"]
    for site in sites:
        if get(client, lab, "eng1", f"/sites/{site['site_id']}/history").json()["issues"]:
            return site["site_id"]
    raise AssertionError("no published site with an issue")


# --------------------------------------------------------------------------- through the API

def test_a_sites_network_comes_with_every_record_checked_against_its_seal(client, published):
    site_id = get(client, published, "eng1", "/sites?limit=1").json()["items"][0]["site_id"]
    response = get(client, published, "intern1", f"/sites/{site_id}/network")      # every role reads the network
    assert response.status_code == 200, response.text
    network = response.json()
    assert network["site_id"] == site_id and network["sectors"]
    assert all(c["sector_id"] == s["sector_id"] for s in network["sectors"] for c in s["cells"])
    every = [*network["sectors"], *(c for s in network["sectors"] for c in s["cells"]), *network["links"]]
    assert every and {r["integrity"] for r in every} == {"verified"}
    assert get(client, published, "eng1", "/sites/BH-XXX-9999/network").status_code == 404


def test_a_sites_history_holds_its_issues_corrections_and_findings_each_for_the_roles_that_may_read_them(
        client, published):
    site_id = site_with_history(client, published)
    network = get(client, published, "eng1", f"/sites/{site_id}/network").json()
    parts = {site_id, *(s["sector_id"] for s in network["sectors"]), *(l["link_id"] for l in network["links"]),
             *(c["cell_id"] for s in network["sectors"] for c in s["cells"]),
             *(e["equipment_id"] for e in get(client, published, "eng1", f"/sites/{site_id}/equipment").json())}
    engineer = get(client, published, "eng1", f"/sites/{site_id}/history").json()
    assert engineer["records"] == len(parts) and engineer["issues"]
    assert all(i["record_id"] in parts for i in engineer["issues"])                   # only this site's records
    assert [i["issue_id"] for i in engineer["issues"]] == sorted((i["issue_id"] for i in engineer["issues"]),
                                                                  reverse=True)       # newest first
    assert engineer["corrections"] is not None and engineer["findings"] is not None
    intern = get(client, published, "intern1", f"/sites/{site_id}/history").json()
    assert (intern["issues"], intern["corrections"], intern["findings"]) == (None, None, None)
    admin = get(client, published, "admin1", f"/sites/{site_id}/history").json()
    assert (admin["issues"], admin["corrections"], admin["findings"]) == (None, None, None)   # SoD: no data work


def test_an_analyst_sees_only_their_own_corrections_in_a_sites_history(client, published):
    site_id = site_with_history(client, published)
    mine = propose(client, published, "analyst1", table="sites", record_id=site_id, action="update",
                   field="site_name", proposed_value="Saar Test Site")
    theirs = propose(client, published, "eng2", table="sites", record_id=site_id, action="update",
                     field="status", proposed_value="Active")
    if mine.status_code != 201 or theirs.status_code != 201:
        pytest.skip("the site is not in this upload's staging data")
    seen = {who: [c["request_id"] for c in get(client, published, who, f"/sites/{site_id}/history").json()[
        "corrections"]] for who in ("analyst1", "eng1")}
    assert seen["analyst1"] == [mine.json()["request_id"]]
    assert seen["eng1"] == [theirs.json()["request_id"], mine.json()["request_id"]]   # newest first


# --------------------------------------------------------------------------- the page

SITE = {"site_id": "BH-CAP-0001", "site_name": "=Saar", "region": "Capital", "latitude": "26.21",
        "longitude": "50.55", "site_type": "Macro", "status": "Active", "num_sectors": 3, "on_air_date": "2018-05-08",
        "last_updated": "2026-10-01", "access_info": "(provided)", "landlord_name": "(provided)",
        "landlord_phone": "****1234", "last_publication_id": 4, "integrity": "verified"}
NETWORK = {"site_id": "BH-CAP-0001", "links": [{"link_id": "TX-1", "far_end_id": "BH-CAP-0002", "medium": "Fibre",
                                               "capacity_mbps": 1000, "status": "Active", "integrity": "verified"}],
           "sectors": [{"sector_id": "BH-CAP-0001-S1", "sector_number": 1, "azimuth": 0, "integrity": "verified",
                        "cells": [{"cell_id": "BH-CAP-0001-S1-4G-1800", "sector_id": "BH-CAP-0001-S1",
                                   "technology": "4G", "band": "1800", "controller_id": None, "status": "Active",
                                   "integrity": "mismatch"}]}]}
EQUIPMENT = [{"equipment_id": "EQ-1", "site_id": "BH-CAP-0001", "equipment_type": "BBU", "vendor": "Nokia",
              "model": "AirScale", "serial_number": "****5678", "supported_technologies": "4G", "status": "Active",
              "last_publication_id": 4, "integrity": "verified"}]
HISTORY = {"site_id": "BH-CAP-0001", "records": 5, "corrections": None, "findings": None,
           "issues": [{"issue_id": 9, "run_id": 2, "batch_id": 1, "rule_id": "VR-10", "rule_name": "Up to date",
                       "severity": "Low", "table_name": "sites", "record_id": "BH-CAP-0001", "field": "last_updated",
                       "message": "Not updated for 400 days", "status": "Open"}]}


class SiteApi:
    def __init__(self, role: str = "Data Analyst"):
        from tests.test_dashboard import permissions_of
        self.me = {"username": "someone", "role": role, "permissions": permissions_of(role)}
        self.asked = []

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        self.asked.append(path)
        return {"/sites": {"total": 1, "items": [SITE]}, "/sites/BH-CAP-0001": SITE,
                "/sites/BH-CAP-0001/equipment": EQUIPMENT, "/sites/BH-CAP-0001/network": NETWORK,
                "/sites/BH-CAP-0001/history": HISTORY}[path]


def test_the_profile_is_shaped_without_streamlit_and_the_worst_seal_wins():
    data = logic.site_profile(SiteApi(), "BH-CAP-0001")
    assert data["seal"] == "Changed outside publication" and data["changed"] == 1
    assert data["sectors"] == [{"sector_id": "BH-CAP-0001-S1", "sector_number": 1, "azimuth": 0,
                                "integrity": "verified", "cells": 1}]
    assert [r["field"] for r in data["record"]][:2] == ["Site ID", "Site name"]
    assert logic.seal_of(["verified", "unsealed"]) == "Not sealed" and logic.seal_of([]) == "Verified"
    assert logic.site_options(SiteApi()) == {"BH-CAP-0001": "BH-CAP-0001 · '=Saar"}     # a name is only text


def site_page():
    from dashboard import views
    views.site_page()


def test_the_page_shows_the_record_network_equipment_history_and_a_changed_record_plainly():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(site_page, default_timeout=30)
    page.session_state["api"] = SiteApi()
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Site profile"]
    shown = {m.label: m.value for m in page.metric}
    assert (shown["Sectors"], shown["Cells"], shown["Links"], shown["Equipment"]) == ("1", "1", "1", "1")
    assert shown["Seal"] == "Changed outside publication" and "do not match their seal" in page.error[0].value
    record = page.dataframe[0].value
    assert record.iloc[1].tolist() == ["Site name", "'=Saar"] and "****1234" in record["value"].tolist()
    assert [s.value for s in page.subheader][-1] == "Issues found in uploads"           # no corrections part:
    assert page.query_params["site"] == ["BH-CAP-0001"] or page.query_params["site"] == "BH-CAP-0001"


def test_an_intern_sees_the_site_but_not_its_history():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(site_page, default_timeout=30)
    api = SiteApi("Intern")
    api.get = lambda path, **p: {**{"/sites/BH-CAP-0001/history": {**HISTORY, "issues": None}}}.get(
        path) or SiteApi.get(api, path, **p)
    page.session_state["api"] = api
    page.run()
    assert not page.exception
    assert any("shown to engineers, analysts and auditors" in c.value for c in page.caption)
