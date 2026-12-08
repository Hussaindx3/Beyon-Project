"""Site map (DC-70, asked for by the RAN team on 8 Dec; TC-76): the published sites on a street map.

The points are the API's coordinates, masked for the role as everywhere else (exact for RAN Engineers, about
1 km for every other role); only what the map shows goes to the browser; the street tiles come from
OpenStreetMap, the one outside address the dashboard's security policy allows, and the dashboard's pages
tell it the site's address only (Referrer-Policy: strict-origin), never a page, a site or a tab.
"""
import json
import math
import re
from datetime import date
from pathlib import Path

import pytest

from dashboard import logic
from data_generator import reference
from data_generator.generate import generate
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_dashboard import FakeApi, signed_in
from tests.test_rbac import people  # noqa: F401
from tests.test_site_profile import published  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "frontend" / "dashboard"
STYLE = DASHBOARD / "static" / "osm-style.json"
POLICY = (ROOT / "infra" / "nginx" / "snippets" / "dashboard_headers.conf").read_text(encoding="utf-8")
NGINX = (ROOT / "infra" / "nginx" / "default.conf").read_text(encoding="utf-8")
SHOWN = {"site_id", "site_name", "region", "site_type", "status", "seal", "latitude", "longitude", "lat", "lon",
         "colour"}                                                   # everything a point may hold, nothing else


# --------------------------------------------------------------------------- through the real API

def test_every_role_sees_the_same_sites_and_only_engineers_see_exact_positions(client, db, published):
    maps = {who: logic.site_map(signed_in(db, who)) for who in ("eng1", "analyst1", "intern1")}
    total = signed_in(db, "eng1").get("/sites", limit=1)["total"]
    exact = {p["site_id"]: p for p in maps["eng1"]["points"]}
    assert total > 100 and len(exact) == total and maps["eng1"]["unplaced"] == 0     # every page of GET /sites
    assert all(re.fullmatch(r"-?\d+\.\d{6}", p[f]) for p in exact.values() for f in ("latitude", "longitude"))
    for who in ("analyst1", "intern1"):                                     # interns too: the same rounding
        rounded = {p["site_id"]: p for p in maps[who]["points"]}
        assert rounded.keys() == exact.keys()
        for site_id, point in rounded.items():
            for field in ("latitude", "longitude"):
                assert re.fullmatch(r"-?\d+\.\d{2}", point[field])          # about 1 km, as the API masks it
                assert point[field] == f"{float(exact[site_id][field]):.2f}"
    assert all(set(p) == SHOWN for m in maps.values() for p in m["points"])  # never the access or landlord details


def test_the_region_and_status_filters_ask_the_api_and_keep_what_was_chosen(client, db, published):
    engineer = signed_in(db, "eng1")
    capital = logic.site_map(engineer, "Capital", ("Active",))
    assert capital["points"] and {p["region"] for p in capital["points"]} == {"Capital"}
    assert {p["status"] for p in capital["points"]} == {"Active"} and set(capital["counts"]) == {"Active"}
    assert capital["counts"]["Active"] == len(capital["points"])


# --------------------------------------------------------------------------- what the page is given

def answer(items: list):
    """A stand-in for GET /sites that pages like the API (limit, offset, region)."""
    def get(path, **params):
        assert path == "/sites"
        chosen = [i for i in items if not params.get("region") or i["region"] == params["region"]]
        return {"total": len(chosen), "items": chosen[params["offset"]:params["offset"] + params["limit"]]}
    return get


def site(number: int, **values) -> dict:
    return {"site_id": f"BH-CAP-{number:04d}", "site_name": f"Seef {number}", "region": "Capital",
            "site_type": "Macro", "status": "Active", "latitude": "26.23", "longitude": "50.54",
            "integrity": "verified", "access_info": "(provided)", "landlord_name": "(provided)",
            "landlord_phone": "****1234", **values}


class MapApi(FakeApi):
    def __init__(self, role: str, items: list):
        super().__init__(role)
        self.get = answer(items)


SITES = [site(1, site_name="=HYPERLINK(\"http://x\")"), site(2, status="Planned", integrity="mismatch"),
         site(3, status="Decommissioned", latitude="(hidden)"), site(4, latitude="nan"), site(5, longitude="inf"),
         *(site(n) for n in range(6, 236))]


def test_points_keep_only_what_the_map_shows_and_a_position_that_is_no_number_is_counted():
    data = logic.site_map(MapApi("Data Analyst", SITES))                        # 235 sites: three pages
    assert data["unplaced"] == 3 and len(data["points"]) == 232
    assert data["counts"] == {"Active": 231, "Planned": 1, "Decommissioned": 0} and data["changed"] == 1
    first, second = data["points"][:2]
    assert set(first) == SHOWN and first["site_name"] == "'=HYPERLINK(\"http://x\")"    # neutralised
    assert (first["lat"], first["lon"], first["colour"]) == (26.23, 50.54, [11, 122, 140])
    assert second["seal"] == "Changed outside publication" and second["colour"] == [107, 95, 181]
    assert all(math.isfinite(p["lat"]) and math.isfinite(p["lon"]) for p in data["points"])
    only_planned = logic.site_map(MapApi("Data Analyst", SITES), statuses=("Planned",))
    assert [p["site_id"] for p in only_planned["points"]] == ["BH-CAP-0002"]


def test_the_figures_keep_one_order_whatever_order_the_statuses_were_chosen_in():
    data = logic.site_map(MapApi("Data Analyst", SITES), statuses=("Decommissioned", "Active"))
    assert list(data["counts"]) == ["Active", "Decommissioned"]


def test_a_site_is_found_among_the_points_drawn_and_the_map_opens_on_it():
    points = logic.site_map(MapApi("Auditor", SITES[:3]))["points"]
    choices = logic.site_choices(points)
    assert choices == {"BH-CAP-0001": "BH-CAP-0001 · '=HYPERLINK(\"http://x\")", "BH-CAP-0002": "BH-CAP-0002 · Seef 2"}
    found = logic.found_site(points, "BH-CAP-0002")
    assert found["site_id"] == "BH-CAP-0002" and logic.found_site(points, "BH-CAP-0003") is None   # not drawn
    assert logic.found_site(points, None) is None
    assert logic.focus_view(found) == {"latitude": 26.23, "longitude": 50.54, "zoom": logic.FOUND_ZOOM}
    assert logic.found_line(found) == "BH-CAP-0002 · Seef 2: Planned Macro site, Capital. Seal: Changed outside publication."


def test_a_site_chosen_on_the_map_must_be_one_of_the_points_drawn():
    points = logic.site_map(MapApi("Intern", SITES[:2]))["points"]
    assert logic.chosen_site({"objects": {"sites": [{"site_id": "BH-CAP-0002"}]}}, points) == "BH-CAP-0002"
    for selection in (None, {}, {"objects": {}}, {"objects": {"sites": []}}, {"objects": {"other": [{}]}},
                      {"objects": {"sites": [{"site_id": "BH-CAP-9999"}]}},            # not drawn: ignored
                      {"objects": {"sites": [{"site_id": "../admin"}]}}):
        assert logic.chosen_site(selection, points) is None


def test_the_map_opens_around_the_sites_in_bahrain_and_fits_them_all():
    assert logic.BAHRAIN_BOX == reference.BAHRAIN_BOX                       # the box of VR-02, copied for the dashboard
    synthetic = generate(num_sites=1000, seed=42, as_of=date(2026, 12, 8), with_errors=False).sites
    points = [{"lat": float(s["latitude"]), "lon": float(s["longitude"])} for s in synthetic]
    view = logic.map_view(points)
    south, north, west, east = logic.BAHRAIN_BOX
    assert south < view["latitude"] < north and west < view["longitude"] < east and 8 <= view["zoom"] <= 13
    for point in points:                                                # every site inside the opening view
        per_pixel = 360 / (512 * 2 ** view["zoom"])
        assert abs(point["lon"] - view["longitude"]) / per_pixel < logic.MAP_WIDTH / 2
        lat_per_pixel = per_pixel * math.cos(math.radians(view["latitude"]))
        assert abs(point["lat"] - view["latitude"]) / lat_per_pixel < logic.MAP_HEIGHT / 2
    assert logic.map_view(points + [{"lat": 0.0, "lon": 0.0}]) == view   # a position outside Bahrain: not followed
    assert logic.map_view(points[:1])["zoom"] == 13                     # one site: close, not the whole country
    assert logic.map_view([{"lat": 51.5, "lon": -0.1}]) == logic.MAP_VIEW


def test_the_style_is_read_from_the_sites_root_and_the_note_follows_the_role():
    assert logic.map_style_url("dashboard") == "/dashboard/app/static/osm-style.json"      # the lab
    assert logic.map_style_url("/dashboard/") == "/dashboard/app/static/osm-style.json"
    assert logic.map_style_url("") == "/app/static/osm-style.json"
    assert "about 1 km" in logic.position_note(False) and "exact" in logic.position_note(True)


# --------------------------------------------------------------------------- the page (Streamlit installed)

def map_page():
    from dashboard import views
    views.map_page()


def open_map(role: str, items: list):
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(map_page, default_timeout=30)
    page.session_state["api"] = MapApi(role, items)
    page.run()
    assert not page.exception
    return page


def test_the_page_draws_the_points_with_plain_text_labels_and_lists_them_in_a_table():
    page = open_map("Data Analyst", SITES)
    assert [t.value for t in page.title] == ["Site map"]
    assert [(m.label, m.value) for m in page.metric][:4] == [("Sites on the map", "232"), ("Active", "231"),
                                                             ("Planned", "1"), ("Decommissioned", "0")]
    assert "changed outside publication" in page.error[0].value and "3 site(s)" in page.warning[0].value
    chart = page.get("deck_gl_json_chart")[0].proto
    deck = json.loads(chart.json)
    assert json.loads(chart.tooltip) == {"text": logic.MAP_TOOLTIP}                # "text": shown as plain text
    assert "html" not in chart.tooltip
    assert deck["mapProvider"] == "carto" and deck["mapStyle"].endswith("/app/static/osm-style.json")
    assert deck["initialViewState"] == logic.map_view(logic.site_map(MapApi("Data Analyst", SITES))["points"])
    (layer,) = deck["layers"]
    assert layer["id"] == "sites" and len(layer["data"]) == 232
    assert all(set(point) == SHOWN for point in layer["data"])                  # nothing else reaches the browser
    assert "landlord" not in chart.json and "access_info" not in chart.json
    assert chart.alt.startswith("Street map of 232 published sites")
    assert any(logic.ROUNDED_NOTE in c.value and "OpenStreetMap" in c.value for c in page.caption)
    shown = page.dataframe[0].value
    assert list(shown.columns) == logic.MAP_COLUMNS and len(shown) == 232
    assert shown.iloc[0]["site_name"] == "'=HYPERLINK(\"http://x\")"


def test_finding_a_site_moves_the_map_to_it_and_rings_it():
    page = open_map("Data Analyst", SITES)
    (find,) = [box for box in page.selectbox if box.label == "Find a site"]
    assert find.value is None and len(find.options) == 232                      # the sites on the map only
    page = find.select("BH-CAP-0002").run()
    assert not page.exception
    deck = json.loads(page.get("deck_gl_json_chart")[0].proto.json)
    sites, ring = deck["layers"]
    assert sites["id"] == "sites" and len(sites["data"]) == 232
    assert ring["id"] == "found" and ring["pickable"] is False and [p["site_id"] for p in ring["data"]] == ["BH-CAP-0002"]
    assert deck["initialViewState"] == {"latitude": 26.23, "longitude": 50.54, "zoom": logic.FOUND_ZOOM}
    assert any(c.value.startswith("BH-CAP-0002 · Seef 2: Planned") for c in page.caption)


def test_an_engineer_is_told_the_positions_are_exact_and_no_site_says_so():
    page = open_map("RAN Engineer", SITES[:1])
    assert any(logic.PRECISE_NOTE in c.value for c in page.caption)
    page = open_map("Intern", [])
    assert not page.get("deck_gl_json_chart") and "No published site" in page.info[0].value


def test_every_role_finds_the_map_under_data_after_the_site_profile():
    assert logic.PAGES["map"] == ("Site map", "sites:read")
    keys = list(logic.PAGES)
    assert keys.index("map") == keys.index("site") + 1
    app = (DASHBOARD / "app.py").read_text(encoding="utf-8")
    assert '"map": views.map_page' in app and '"map": ":material/map:"' in app and '"map": "Data"' in app


# --------------------------------------------------------------------------- the one outside address

def directive(name: str) -> list:
    return re.search(rf"{name} ([^;]+);", POLICY).group(1).split()


def test_the_street_map_comes_from_openstreetmap_only_and_runs_nothing_from_there():
    style = json.loads(STYLE.read_text(encoding="utf-8"))
    (source,) = style["sources"].values()
    assert source["type"] == "raster" and source["tiles"] == ["https://tile.openstreetmap.org/{z}/{x}/{y}.png"]
    assert source["attribution"] == "© OpenStreetMap contributors"                # their licence asks for it
    assert "glyphs" not in style and "sprite" not in style                        # no other outside file
    addresses = set(re.findall(r"https?://[^/\"]+", STYLE.read_text(encoding="utf-8")))
    assert addresses == {"https://tile.openstreetmap.org"}
    assert directive("connect-src") == ["'self'", "https://tile.openstreetmap.org"]      # that one address
    for name in ("default-src", "script-src", "style-src", "img-src", "font-src", "worker-src"):
        assert not any(part.startswith("http") for part in directive(name)), name
    assert sorted(p.name for p in STYLE.parent.iterdir() if p.suffix != ".ttf") == ["README.md", "osm-style.json"]


def test_only_the_dashboards_pages_name_the_site_to_openstreetmap_and_never_a_page():
    rules = NGINX.split("map $uri $referrer_policy {", 1)[1].split("\n}", 1)[0]
    assert [line.split() for line in rules.strip().splitlines()] == [['"~^/dashboard/"', '"strict-origin";'],
                                                                     ["default", '"no-referrer";']]
    headers = (ROOT / "infra" / "nginx" / "snippets" / "security_headers.conf").read_text(encoding="utf-8")
    assert re.search(r"^add_header Referrer-Policy \$referrer_policy always;", headers, re.M)
    assert headers.count("Referrer-Policy") == 1 and "Referrer-Policy" not in POLICY      # set once per answer
