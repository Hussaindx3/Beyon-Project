"""What each dashboard page shows, without any Streamlit code (so it can be tested anywhere).

Which pages a user sees follows the permissions the API reports for them; this is
only about not showing empty pages. The API itself refuses anything the role may
not read, so hiding a page is never the protection.
"""
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath

REGIONS = ("Capital", "Muharraq", "Northern", "Southern")
SITE_STATUSES = ("Active", "Planned", "Decommissioned")
# The sections a checked sheet can come from (code sent to the API -> name shown); the same list as the API's
# (app/sheets.py DEPARTMENTS, a test compares them). Chosen, never typed: no file or person name reaches the log.
DEPARTMENTS = {"BSSCORE": "BSSCore", "RADIO_OM": "Radio O&M", "RNP": "RNP", "RAN_DEVELOPMENT": "RAN Development",
               "TMC": "TMC", "MPLS": "MPLS", "MOBILE_DATA": "Mobile Data", "VOICE_CORE": "Voice Core", "OSS": "OSS",
               "POWER_BUILDING": "Power and Building Services"}
LEVELS = ("High", "Medium", "Low")
# What each severity means. Severity says how serious an issue is; whether it holds its record back at publication
# is set per rule in the catalogue (VR-08, Low, blocks; VR-09, Medium, does not), so no severity says "blocking".
SEVERITY_HELP = {"High": "The most serious problems, such as a missing mandatory value or a position outside Bahrain.",
                 "Medium": "Problems to correct, such as a value outside the allowed list or missing landlord details.",
                 "Low": "Minor problems, such as an identifier not written the agreed way or an old review date."}
BLOCKING_NOTE = ("Severity says how serious an issue is; its rule decides whether the record is held back at "
                 "publication until it is corrected. The Blocks publication column says which.")
FORMULA_START = ("=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20")   # also full-width
CONTROL_START = ("\t", "\r", "\n")
TIME_COLUMNS = {"occurred_at", "checked_at", "started_at", "triaged_at", "found_at", "published_at", "detected_at",
                "proposed_at", "decided_at", "asked_at"}     # table() turns these into Bahrain time, once
BAHRAIN = timezone(timedelta(hours=3))

# page key -> (title, permission needed); the first is the default page after sign-in
PAGES = {
    "home": ("Home", "dashboard:quality"),
    "quality": ("Data quality", "dashboard:quality"),
    "site": ("Site profile", "sites:read"),
    "map": ("Site map", "sites:read"),                      # DC-70
    "workflow": ("Monthly data", "validation:read"),
    "anomalies": ("Anomalies and site risk", "anomalies:read"),
    "security": ("Security", "dashboard:security"),
    "sheets": ("Check a sheet", "datasets:upload"),
    "sitesheets": ("Add sites", "site_sheets:read"),
    "files": ("Check a file", "files:scan"),
    "guard": ("Blocked files", "audit:read"),
    "audit": ("Audit log", "audit:read"),
    "admin": ("Accounts and devices", "users:manage"),
    "deletions": ("Account deletions", "account_deletions:read"),
}
ROLES = ("Admin", "RAN Engineer", "Data Analyst", "Auditor", "Intern")      # app/schema.py ROLES
SEVERITIES = ("High", "Medium", "Low", "Review")            # of the sheet rules (quality/sheet_rules.yaml)


def pages_for(permissions) -> list:
    """Page keys this user may open, in menu order."""
    held = set(permissions or [])
    return [key for key, (_, permission) in PAGES.items() if permission in held]


def neutralise(value):
    """Text that a spreadsheet would run as a formula is shown with a leading apostrophe (CSV injection).
    The same rule as the API's exports (app/exports.py), so what is on screen matches the file."""
    if isinstance(value, str) and (value.startswith(CONTROL_START) or value.lstrip().startswith(FORMULA_START)):
        return "'" + value
    return value


def local_time(value) -> str:
    """An ISO time from the API (UTC) as Bahrain time, to the minute."""
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(BAHRAIN).strftime("%Y-%m-%d %H:%M")


def rows(items: list, columns: list) -> list:
    """Table rows with only the chosen columns: times in Bahrain time, every text value neutralised,
    and an empty cell (not "None") where a text column has no value."""
    textual = {column for column in columns
               if all(item.get(column) is None or isinstance(item.get(column), str) for item in items)}

    def cell(item, column):
        value = item.get(column)
        if value is None:
            return "" if column in textual else None
        return local_time(value) if column in TIME_COLUMNS else neutralise(value)

    return [{column: cell(item, column) for column in columns} for item in items]


def with_blocking(issues: list) -> list:
    """Issues with "Blocks publication" written out (Yes, No, or Unknown when the rule is no longer in the
    catalogue, or the API is older than DC-58), so it reads as text, not a tick box."""
    words = {True: "Yes", False: "No"}
    return [{**i, "blocks_publication": words.get(i.get("blocks_publication"), "Unknown")} for i in issues]


def triage_choices(findings: list, id_key: str, where_key: str, me: str | None = None) -> dict:
    """{ID: label} of the findings a reviewer may decide on, for the review form (DC-58): chosen from a list, not
    typed. A finding about the reviewer is left out, as the API refuses it (SoD-6). The label is built from the
    API's values, each neutralised, so it reads like the table: "7: SB-11 Network alert, system, open"."""
    def label(f):
        parts = (f[id_key], f["detector_id"], f["detector_name"], f.get(where_key) or "no site",
                 f["status"].replace("_", " "))
        number, detector, name, where, status = (neutralise(str(v)) for v in parts)
        return f"{number}: {detector} {name}, {where}, {status}"
    return {f[id_key]: label(f) for f in findings if not (me and f.get(where_key) == me)}


def site_risk_empty_text(can_read_risk: bool) -> str:
    """What the Site risk tab says when it has no row: a run with no open or confirmed finding, not a permission."""
    return ("No site is at risk in this run: it has no open or confirmed finding." if can_read_risk
            else "Site risk is shown to engineers, analysts and auditors.")


def all_pages(api, path: str, limit: int = 100, maximum: int = 1000, **params) -> list:
    """Every item of a paged list endpoint (up to `maximum`)."""
    items, offset = [], 0
    while offset < maximum:
        page = api.get(path, limit=limit, offset=offset, **params)
        items += page["items"]
        offset += limit
        if offset >= page["total"]:
            break
    return items


# --------------------------------------------------------------------------- page data

def quality_overview(api) -> dict:
    """Published sites by region and status; latest runs and publication if the role may read them."""
    data = {"sites_by_region": {r: api.get("/sites", region=r, limit=1)["total"] for r in REGIONS},
            "sites_by_status": {s: api.get("/sites", status=s, limit=1)["total"] for s in SITE_STATUSES}}
    data["sites_total"] = sum(data["sites_by_region"].values())
    if api.can("validation:read"):
        data["runs"] = api.get("/validation/runs", limit=10)
        publications = api.get("/publications", limit=1)
        data["publication"] = publications[0] if publications else None
        data["sheet_checks"] = api.get("/sheets/checks", limit=50)          # each department's own file (DC-55)
    return data


def sheet_check_label(check: dict) -> str:
    """One department file in a list: department, when (Bahrain time), who, and its score in words."""
    return (f"{neutralise(check['department'])}, {local_time(check['checked_at'])}, by "
            f"{neutralise(check['checked_by'])}: {check['score']:.1f} {check['grade']}")


def history_rows(quality: dict) -> list:
    """The score of each check up to this one, oldest first, for a line chart (GET /validation/runs/{id}/quality).
    Only the newest point carries its number on the chart; every point has it on hover."""
    rows = [{"check": f"Run {h['run_id']}", "score": h["score"], "grade": h["grade"],
             "kind": "with corrections" if h["kind"] == "corrected" else "as uploaded", "issues": h["issues"],
             "upload": h["batch_id"], "as_of": h["as_of"], "label": ""} for h in quality["history"]]
    if rows:
        rows[-1]["label"] = f"{rows[-1]['score']:.1f}"
    return rows


def score_text(score: float, decimals: int = 0) -> str:
    """The number in the score ring, cut down rather than rounded up: only 100 reads 100 (a sheet's 99.9 was
    shown as "100" beside the grade Fair; 28 Oct, before the UAT)."""
    if score >= 100:
        return f"{100:.{decimals}f}"
    step = 10 ** decimals
    return f"{min(math.floor(score * step + 1e-6) / step, 100 - 1 / step):.{decimals}f}"


def score_floor(rows: list) -> int:
    """Where the score axis starts: just under the lowest score, so small changes near 100 can be seen."""
    lowest = min((r["score"] for r in rows), default=100.0)
    return max(0, min(99, int(lowest) - 1))


def part_line(part: dict) -> str:
    """One quality dimension in words: how much is clean, how many records have such an issue, its weight."""
    affected = part["records_affected"]
    return (f"{part['name']}: {part['value']:.2f}% clean ({affected:,} record{'' if affected == 1 else 's'} with "
            f"such an issue; weight {part['weight']:.0%})")


# --------------------------------------------------------------------------- quick and deep check (DC-39)

DEEP_TIMEOUT_SECONDS = 300                      # each long step of a deep check (as client.WORK_TIMEOUT_SECONDS)
HOLD_REASONS = {"duplicate-id": "The same ID appears more than once in the upload",
                "core": "A value the trusted tables cannot take (its type, length or list)",
                "parent:controllers": "Its controller is held back or not in the trusted data",
                "parent:sites": "Its site is held back or not in the trusted data",
                "parent:sectors": "Its sector is held back or not in the trusted data"}


REASONS_NOTE = ("A record may have more than one reason, so the reasons can add up to more than the records held "
                "back.")                     # the reasons of 39 records added up to 43 on 17 Nov (TC-50, DC-59)


def hold_reasons(quick: dict) -> list:
    """Why records would be held back, in words, most frequent first (a record may have several reasons)."""
    rows = [{"reason": HOLD_REASONS.get(k, f"Rule {k} (it blocks publication)"), "records": n}
            for k, n in quick["reasons"].items()]
    return sorted(rows, key=lambda r: (-r["records"], r["reason"]))


def deep_check(api, batch_id: int, step=lambda text: None) -> dict:
    """Every rule (a stored run, with the approved corrections applied when there are any), then anomalies against
    the trusted data, then the run's quality score: three steps, each the API's own, as the user. `step` is told
    what is being done, so the page can show the progress.
    Whether there are approved corrections is the API's to say ("if_any"), not the page's: an Analyst's list of
    corrections holds only their own, so the page once ran an Analyst's deep check without them (F-32, DC-46)."""
    step("Checking every rule, with the approved corrections when there are any…")
    run = api.post("/validation/runs", {"batch_id": batch_id, "apply_corrections": "if_any"},
                   timeout=DEEP_TIMEOUT_SECONDS)
    used = (f"with {_count(run['corrections_applied'], 'approved correction', 'approved corrections')}"
            if run["kind"] == "corrected" else "as uploaded: no approved correction")
    step(f"Run {run['run_id']} ({used}): {run['issue_count']:,} issues. Comparing the upload with the trusted data…")
    anomalies = api.post("/anomalies/runs", {"batch_id": batch_id}, timeout=DEEP_TIMEOUT_SECONDS)
    step(f"Anomaly run {anomalies['run_id']}: {anomalies['anomaly_count']:,} findings. Scoring the check…")
    quality = api.get(f"/validation/runs/{run['run_id']}/quality")
    step(f"Score {quality['score']:.1f} ({quality['grade']}).")
    return {"batch_id": batch_id, "run": run, "anomalies": anomalies, "quality": quality}


# --------------------------------------------------------------------------- site profile

SITE_FIELDS = ("site_id", "site_name", "region", "site_type", "status", "num_sectors", "latitude", "longitude",
               "on_air_date", "last_updated", "access_info", "landlord_name", "landlord_phone", "last_publication_id")
SEALS = {"verified": "Verified", "mismatch": "Changed outside publication", "unsealed": "Not sealed",
         "unknown_key": "Sealed with an unknown key"}


def site_options(api, region: str | None = None) -> dict:
    """Published sites to choose from (all pages of GET /sites), as {site ID: "ID · name"}."""
    items = all_pages(api, "/sites", maximum=5000, **({"region": region} if region else {}))
    return {s["site_id"]: f"{s['site_id']} · {neutralise(s['site_name'])}" for s in items}


def seal_of(states: list) -> str:
    """One word for many records' seals: the worst one wins."""
    for state in ("mismatch", "unknown_key", "unsealed"):
        if state in states:
            return SEALS[state]
    return SEALS["verified"]


def site_profile(api, site_id: str) -> dict:
    """Everything the trusted data holds about one site, read as the user (four requests): the record, its
    equipment, its sectors, cells and links, and its history as far as the role may read it."""
    site = api.get(f"/sites/{site_id}")
    units = api.get(f"/sites/{site_id}/equipment")
    network = api.get(f"/sites/{site_id}/network")
    history = api.get(f"/sites/{site_id}/history")
    found_cells = [c for sector in network["sectors"] for c in sector["cells"]]
    states = [site["integrity"]] + [r["integrity"] for r in [*units, *network["sectors"], *found_cells,
                                                             *network["links"]]]
    return {"site": site, "equipment": units, "sectors": [{**{k: v for k, v in s.items() if k != "cells"},
                                                            "cells": len(s["cells"])} for s in network["sectors"]],
            "cells": found_cells, "links": network["links"], "history": history, "seal": seal_of(states),
            "changed": sum(1 for state in states if state == "mismatch"),
            "record": [{"field": f.replace("_", " ").capitalize().replace(" id", " ID"), "value": site.get(f)}
                       for f in SITE_FIELDS]}


# --------------------------------------------------------------------------- site map (DC-70)

MAP_STYLE = "app/static/osm-style.json"     # the street map (OpenStreetMap tiles), served from dashboard/static/
BAHRAIN_BOX = (25.55, 26.35, 50.35, 50.85)  # south, north, west, east: VR-02's box (data_generator.reference)
MAP_VIEW = {"latitude": 25.95, "longitude": 50.6, "zoom": 8.8}      # all of Bahrain, when no point is inside it
MAP_HEIGHT = 560                            # pixels
MAP_WIDTH = 700                             # the narrowest the map is on a laptop, for the zoom
STATUS_COLOURS = {"Active": (11, 122, 140), "Planned": (107, 95, 181), "Decommissioned": (123, 136, 148)}
#   teal, violet and grey of the dashboard's palette (config.toml); the status is always written next to them
MAP_COLUMNS = ["site_id", "site_name", "region", "site_type", "status", "latitude", "longitude", "seal"]
MAP_TOOLTIP = "{site_id} · {site_name}\n{status} {site_type} site, {region}\nSeal: {seal}"
ROUNDED_NOTE = ("Positions are rounded to about 1 km for your role, as in every export, so sites close together "
                "can share one point. RAN Engineers see them exactly.")
PRECISE_NOTE = "Positions are exact: your role may see them. Other roles see them rounded to about 1 km."


def map_style_url(base_path: str) -> str:
    """The street map style's address from the site's root (in the lab /dashboard/app/static/osm-style.json):
    every page has its own address (/dashboard/map), so a relative one would point to the wrong folder."""
    base = base_path.strip("/")
    return f"/{base}/{MAP_STYLE}" if base else f"/{MAP_STYLE}"


def map_view(points: list, height: int = MAP_HEIGHT, width: int = MAP_WIDTH) -> dict:
    """Where the map opens: around the points inside Bahrain (a point outside it is still drawn, but does not pull
    the view away), zoomed so they all fit. deck.gl's world is 512 pixels wide at zoom 0, and a degree of latitude
    is taller than a degree of longitude by 1/cos(latitude) (Web Mercator)."""
    south, north, west, east = BAHRAIN_BOX
    inside = [(p["lat"], p["lon"]) for p in points if south <= p["lat"] <= north and west <= p["lon"] <= east]
    if not inside:
        return dict(MAP_VIEW)
    lats, lons = [lat for lat, _ in inside], [lon for _, lon in inside]
    centre = (min(lats) + max(lats)) / 2
    lat_span, lon_span = max(max(lats) - min(lats), 0.01), max(max(lons) - min(lons), 0.01)
    fit = min(math.log2(height * 360 * math.cos(math.radians(centre)) / (512 * lat_span)),
              math.log2(width * 360 / (512 * lon_span)))
    return {"latitude": round(centre, 4), "longitude": round((min(lons) + max(lons)) / 2, 4),
            "zoom": round(min(max(fit - 0.3, 8.0), 13.0), 2)}                  # a little room around the points


def position_note(precise: bool) -> str:
    return PRECISE_NOTE if precise else ROUNDED_NOTE


def site_map(api, region: str | None = None, statuses=SITE_STATUSES) -> dict:
    """The published sites as points, read as the user (all pages of GET /sites). The coordinates are the API's,
    already masked for the role (exact for engineers, about 1 km for everyone else), and each point keeps only
    what the map and its table show: the map's data goes to the browser, so the access details and landlord
    of a site never do. A position that is not a number (never expected) is counted, not drawn."""
    items = all_pages(api, "/sites", maximum=5000, **({"region": region} if region else {}))
    points, unplaced = [], 0
    for site in items:
        if site["status"] not in statuses:
            continue
        try:
            lat, lon = float(site["latitude"]), float(site["longitude"])
        except (TypeError, ValueError):
            lat = lon = math.nan
        if not (math.isfinite(lat) and math.isfinite(lon)):
            unplaced += 1
            continue
        points.append({"site_id": site["site_id"], "site_name": neutralise(site["site_name"]),   # the ID: the key
                       "region": site["region"], "site_type": neutralise(site["site_type"]),
                       "status": site["status"], "seal": SEALS.get(site["integrity"], site["integrity"]),
                       "latitude": site["latitude"], "longitude": site["longitude"], "lat": lat, "lon": lon,
                       "colour": list(STATUS_COLOURS.get(site["status"], STATUS_COLOURS["Decommissioned"]))})
    return {"points": points, "unplaced": unplaced,             # the figures in one order, whatever the choice
            "counts": {status: sum(1 for p in points if p["status"] == status)
                       for status in SITE_STATUSES if status in statuses},
            "changed": sum(1 for p in points if p["seal"] == SEALS["mismatch"])}


FOUND_ZOOM = 14                             # a found site: a few streets around it


def site_choices(points: list) -> dict:
    """The sites on the map to find by typing part of an ID or a name, as {site ID: "ID · name"}: chosen from this
    list, never typed into a request."""
    return {p["site_id"]: f"{p['site_id']} · {p['site_name']}" for p in points}


def found_site(points: list, site_id: str | None) -> dict | None:
    return next((p for p in points if p["site_id"] == site_id), None) if site_id else None


def focus_view(point: dict) -> dict:
    """The map opened on one site, close enough to see the streets around it."""
    return {"latitude": point["lat"], "longitude": point["lon"], "zoom": FOUND_ZOOM}


def found_line(point: dict) -> str:
    return (f"{point['site_id']} · {point['site_name']}: {point['status']} {point['site_type']} site, "
            f"{point['region']}. Seal: {point['seal']}.")


def chosen_site(selection, points: list) -> str | None:
    """The site ID of the point chosen on the map, if it is one of the points drawn (never a value from the
    browser that the page did not send)."""
    try:
        picked = selection["objects"]["sites"][0]["site_id"]
    except (KeyError, IndexError, TypeError):
        return None
    return picked if any(p["site_id"] == picked for p in points) else None


def anomaly_view(api, run_id: int) -> dict:
    run = api.get(f"/anomalies/runs/{run_id}")
    findings = all_pages(api, "/anomalies", run_id=run_id)
    names = {f["detector_id"]: f["detector_name"] for f in findings}
    by_detector = [{"detector": d, "name": names.get(d, d), "findings": n}
                   for d, n in sorted(Counter(f["detector_id"] for f in findings).items())]
    risks = all_pages(api, "/risk/scores", run_id=run_id) if api.can("risk:read") else []
    return {"run": run, "findings": findings, "by_detector": by_detector, "risks": risks}


# Where a security finding comes from: the network sensor (Suricata alerts imported by app/ids_import.py,
# phase 3 step 3.4) or the application's own audit log (every other detector)
NETWORK_DETECTOR = "SB-11"
SOURCES = {"network": "Network (Suricata)", "audit": "Audit log"}


def source_of(finding: dict) -> str:
    return SOURCES["network" if finding["detector_id"] == NETWORK_DETECTOR else "audit"]


def security_view(api) -> dict:
    risks = api.get("/security/risk")
    findings = [{**f, "source": source_of(f)} for f in all_pages(api, "/security/findings", maximum=500)]
    counted = [f for f in findings if f["status"] != "false_positive"]
    names = {f["detector_id"]: f["detector_name"] for f in counted}
    by_detector = Counter(f["detector_id"] for f in counted)
    data = {"risks": risks, "findings": findings,
            "open": sum(1 for f in findings if f["status"] == "open"),
            "network_open": sum(1 for f in findings if f["status"] == "open" and f["source"] == SOURCES["network"]),
            "by_detector": [{"detector": d, "name": names[d], "findings": n} for d, n in sorted(by_detector.items())],
            "events": api.get("/security/events", limit=20)["items"]}
    if api.can("integrity:read_alerts"):
        data["checks"] = api.get("/integrity/checks", limit=10)
    return data


# RAN Guard reports (DC-26): the API stores each one as an audit event whose message is key=value pairs
GUARD_EVENTS = {"guard_file_blocked": "BLOCKED", "guard_file_warning": "WARNING"}
GUARD_REASONS = {"macros": "Macros (not allowed)", "disguised_program": "Program disguised as a document",
                 "damaged_office": "Damaged Office file", "malware": "Malware (Windows Defender)",
                 "antivirus_unavailable": "Antivirus could not scan", "program": "Windows program", "other": "Other",
                 # content rules (backend/guard/rules/workbook.yar)
                 "excel4_macros": "Excel 4.0 macro sheet", "dde_link": "DDE link",
                 "unc_link": "Link to a network share", "external_link": "Link to another workbook",
                 "embedded_object": "Embedded object", "activex": "ActiveX control",
                 "content_unchecked": "Could not be fully checked",
                 # links inside the file (phase 4)
                 "dangerous_link": "Link that must not be opened", "link_to_check": "Link to check before opening",
                 # any file type (DC-51, RAN Guard 1.5.0)
                 "runs_code": "Runs code when opened (script, installer, shortcut)",
                 "program_inside": "Program or script inside", "archive_unchecked": "Archive not opened",
                 "pdf_launch": "PDF that can start a program", "pdf_javascript": "PDF with JavaScript",
                 "pdf_encrypted": "Encrypted PDF", "pdf_unchecked": "PDF not fully checked",
                 "user_override": "Opened anyway by the user"}                    # DC-52
FINGERPRINT_SHOWN = 12                                      # characters of the SHA-256 shown in the table
FIELD = re.compile(r"(?:^| )([a-z0-9_]+)=(\S*)")


def message_fields(message: str) -> dict:
    """The key=value pairs of an audit message (the first word is the event type, not a field)."""
    return dict(FIELD.findall(message or ""))


def guard_report(event: dict) -> dict:
    """One table row from a guard_file_blocked or guard_file_warning event. Unknown reason codes are shown
    as they are (still neutralised by rows()); the file name is never in the message, so it cannot be shown."""
    fields = message_fields(event["message"])
    reasons = [code for code in fields.get("reasons", "").split(",") if code]
    return {"event_id": event["event_id"], "occurred_at": event["occurred_at"], "computer": fields.get("device", ""),
            "verdict": GUARD_EVENTS.get(event["event_type"], ""), "real_type": fields.get("kind", ""),
            "extension": "" if fields.get("ext") in (None, "-") else fields["ext"],
            "reasons": "; ".join(GUARD_REASONS.get(code, code) for code in reasons),
            "fingerprint": fields.get("sha256", "")}


# --------------------------------------------------------------------------- check a file (DC-51)

EXTENSION = re.compile(r"^\.[a-z0-9][a-z0-9-]{0,19}$")             # guard/identify.py EXTENSION
FILE_VERDICTS = {   # verdict: (what it means, what to do next)
    "BLOCKED": ("Do not open this file.",
                "Delete it. If you need what it holds, ask IT Security to look at it; do not forward it."),
    "WARNING": ("Open it only if you expected it.",
                "Check each point marked Warning with the person who sent it before you open the file."),
    "CLEAN": ("No risk found by these checks.",
              "Also scanned by the ClamAV antivirus. Still, open it only if you expected it."),
}
CLEAN_WITHOUT_ANTIVIRUS = ("No antivirus scanned it this time: known viruses are found by Windows Defender on your "
                           "computer.")
CHECK_STATUS = {"ok": "OK", "warn": "Warning", "block": "Blocked"}       # always written, never colour alone
FILE_CHECKS = [   # what "Check a file" looks at, for the page's "What is checked" list
    ("Real type", "Every file", "What the file really is, from its first bytes, against its name. A program "
                                "under another name is blocked; programs, scripts, installers, shortcuts and "
                                "disk images are warned about."),
    ("Macros", "Office files", "Macros (VBA and Excel 4.0), read without running them: any macro blocks the file."),
    ("Content rules", "Office files and ZIP", "DDE links, links to network shares, ActiveX controls, embedded "
                                              "objects and links to other workbooks, in every part."),
    ("Inside the package", "ZIP", "Programs, scripts and archives packed inside, by their type."),
    ("Active content", "PDF and RTF", "JavaScript, launch actions and embedded files, compressed parts too."),
    ("Links", "Office, PDF, RTF and .url", "Every link, judged on its text without being opened."),
    ("Antivirus", "Every file", "Known viruses, worms and trojans, with ClamAV, the lab's antivirus; it also looks "
                                "inside archives such as RAR and 7-Zip. Its signatures are updated four times a day."),
]
NOT_CHECKED = ("Not checked here: what a script would do, a virus too new to have a signature yet, files protected "
               "by a password, and in archives other than ZIP (RAR, 7-Zip) anything but known viruses.")
NO_ANTIVIRUS = ("The antivirus did not scan this file: known viruses are found by Windows Defender on your computer. "
                "Check the file again in a minute.")


def upload_name(name: str) -> str:
    """The name sent with the file: "upload" and the file's extension only, so the API never even receives its
    name (it may be personal data, Bahrain PDPL). Trailing dots and spaces go, as Windows drops them."""
    suffix = PurePosixPath(str(name or "").rstrip(". ").replace("\\", "/")).suffix.lower()
    return "upload" + (suffix if EXTENSION.match(suffix) else "")


def readable_size(size: int) -> str:
    for unit in ("bytes", "KB", "MB"):
        if size < 1024 or unit == "MB":
            return f"{size:,} {unit}" if unit == "bytes" else f"{size:,.1f} {unit}"
        size /= 1024


def file_view(result: dict) -> dict:
    """The answer of POST /files/scan as the page shows it: the verdict in words, what to do, and one row per
    check with its result written out. Text that came from inside the file (a link, a macro keyword) is
    neutralised by table() like every cell."""
    meaning, next_step = FILE_VERDICTS[result["verdict"]]
    scanned = bool(result.get("antivirus"))
    if result["verdict"] == "CLEAN" and not scanned:
        next_step = CLEAN_WITHOUT_ANTIVIRUS                              # never claim a scan that did not run
    checks = [{"check": c["name"], "result": CHECK_STATUS.get(c["status"], c["status"]), "detail": c["detail"]}
              for c in result["checks"]]
    order = {"Blocked": 0, "Warning": 1, "OK": 2}
    return {"verdict": result["verdict"], "meaning": meaning, "next_step": next_step,
            "antivirus": neutralise(result.get("antivirus_version") or "ClamAV") if scanned else "",
            "not_checked": NOT_CHECKED if scanned else NO_ANTIVIRUS + " " + NOT_CHECKED,
            "checks": sorted(checks, key=lambda c: order.get(c["result"], 3)),       # the reasons first
            "found": sum(1 for c in checks if c["result"] != "OK"),
            "type": result["type_name"], "extension": result["extension"] or "none",
            "size": readable_size(result["size"]), "sha256": result["sha256"], "seconds": result["seconds"]}


# --------------------------------------------------------------------------- audit log explorer (DC-41)

# Live panels (DC-43): while their switch is on, the newest events are read again every LIVE_SECONDS seconds and
# only that panel is drawn again. Off by default, so an open page reads nothing in the background unasked.
LIVE_SECONDS = 15
LIVE_ROWS = 10
LIVE_SOURCES = {"security": "/security/events", "audit": "/audit/events"}


def live_view(api, source: str, seen_up_to: int | None = None, now: datetime | None = None) -> dict:
    """The newest events of a live panel (warnings on the Security page, every event on the Audit log page), when
    they were read (Bahrain time, to the second) and how many arrived after event `seen_up_to`, the newest one
    when the switch was turned on. At most LIVE_ROWS are read, so "new" stops counting there ("10 or more")."""
    items = api.get(LIVE_SOURCES[source], limit=LIVE_ROWS)["items"]
    newest = max((e["event_id"] for e in items), default=None)
    fresh = 0 if seen_up_to is None else sum(1 for e in items if e["event_id"] > seen_up_to)
    return {"events": items, "newest_id": newest, "new": f"{fresh} or more" if fresh >= LIVE_ROWS else str(fresh),
            "read_at": (now or datetime.now(timezone.utc)).astimezone(BAHRAIN).strftime("%H:%M:%S")}


PERIODS = {"Last 24 hours": 1, "Last 7 days": 7, "Last 30 days": 30, "Last 90 days": 90}
SEVERITY_LEVELS = ("INFO", "WARNING", "ERROR", "CRITICAL")
AUDIT_SHOWN = 500                                    # events listed on the page (the newest)
SEARCH = re.compile(r"^[A-Za-z0-9_.:=/ -]{2,60}$")   # the API's own rule for words to look for
USER = re.compile(r"^[A-Za-z0-9_.:-]{1,50}$")


def audit_filter_problem(username: str, words: str) -> str | None:
    """A first look at what was typed; the API checks it again (and refuses anything else)."""
    if username and not USER.match(username):
        return "A user name has only letters, digits, '.', '_', '-' or ':' (for example eng1 or guard:BTC-LT-0412)."
    if words and not SEARCH.match(words):
        return "Look for 2 to 60 letters, digits, spaces or . _ : = / - (no other signs)."
    return None


def chain_state(verified: list, broken: list) -> dict:
    """The newest result of a whole-chain check, from audit_chain_verified and audit_chain_broken events."""
    newest = max([*verified, *broken], key=lambda e: e["event_id"], default=None)
    if newest is None:
        return {"state": "Not checked yet", "at": None}
    return {"state": "Intact" if newest["event_type"] == "audit_chain_verified" else "Broken",
            "at": newest["occurred_at"], "by": newest["username"]}


def audit_view(api, days: int, severity: str | None = None, event_type: str | None = None,
               username: str | None = None, words: str | None = None, now: datetime | None = None,
               summary: dict | None = None) -> dict:
    """The "Audit log" page: the period in counts (GET /audit/summary), its events newest first (at most 500, with
    the filters), and the newest result of a whole-chain check."""
    now = now or datetime.now(timezone.utc)
    filters = {k: v for k, v in {"severity": severity, "event_type": event_type, "username": username,
                                 "contains": words}.items() if v}
    first = api.get("/audit/events", since=(now - timedelta(days=days)).isoformat(), limit=100, offset=0, **filters)
    events, offset = list(first["items"]), 100
    while offset < min(first["total"], AUDIT_SHOWN):
        events += api.get("/audit/events", since=(now - timedelta(days=days)).isoformat(), limit=100,
                          offset=offset, **filters)["items"]
        offset += 100
    chain = chain_state(api.get("/audit/events", event_type="audit_chain_verified", limit=1)["items"],
                        api.get("/audit/events", event_type="audit_chain_broken", limit=1)["items"])
    return {"summary": summary or api.get("/audit/summary", days=days), "events": events, "total": first["total"],
            "chain": chain}


def type_rows(summary: dict, top: int = 10) -> list:
    return [{"event_type": t, "events": n} for t, n in list(summary["by_type"].items())[:top]]


# --------------------------------------------------------------------------- accounts and devices (DC-40)

def account_status(account: dict) -> str:
    if account.get("deletion_waiting"):
        return "Deletion waits for approval"              # disabled until two RAN Engineers decide (DC-63)
    return "Active" if account["is_active"] else "Disabled"


def living(accounts: list) -> list:
    """The accounts that are not deleted: a deleted one stays in the API's list for the history only (DC-63)."""
    return [a for a in accounts if not a.get("deleted")]


def account_rows(accounts: list, me: str) -> list:
    """GET /admin/users as table rows: every state written in words (never a password: the API has none to give).
    Deleted accounts are not listed (DC-63)."""
    return [{"user_id": a["user_id"], "username": neutralise(a["username"]), "role": a["role"],
             "status": account_status(a), "locked": "Locked" if a["locked"] else "",
             "password": "Temporary" if a["must_change_password"] else "", "note": "You" if a["username"] == me else ""}
            for a in living(accounts)]


def account_figures(accounts: list) -> list:
    alive = living(accounts)
    return [("Accounts", f"{len(alive):,}"), ("Active", f"{sum(a['is_active'] for a in alive):,}"),
            ("Disabled", f"{sum(not a['is_active'] for a in alive):,}"),
            ("Locked", f"{sum(a['locked'] for a in alive):,}"),
            ("Temporary password", f"{sum(a['must_change_password'] for a in alive):,}"),
            ("Deleted", f"{len(accounts) - len(alive):,}")]


# --------------------------------------------------------------------------- deleting an account (DC-63)

DELETION_APPROVALS = 2          # app/account_deletions.py APPROVALS
DELETION_COLUMNS = ["request", "account", "asked_by", "asked_at", "status", "approvals", "approved_by",
                    "refused_by", "decided_at"]


def deletion_rows(requests: list) -> list:
    """GET /account-deletions as table rows, every state in words. The times stay as the API gives them (UTC):
    table() shows them in Bahrain time, once (converting them here too showed 09:33 as 12:33, DC-65)."""
    return [{"request": r["request_id"], "account": neutralise(r["username"]),
             "asked_by": neutralise(r["requested_by"]), "asked_at": r["requested_at"],
             "status": r["status"], "approvals": f"{r['approvals']} of {DELETION_APPROVALS}",
             "approved_by": ", ".join(neutralise(n) for n in r["approved_by"]),
             "refused_by": neutralise(r["refused_by"] or ""), "decided_at": r["decided_at"]}
            for r in requests]


def can_decide_deletion(request: dict, me: str) -> bool:
    """A request this engineer may still approve or refuse: waiting, not asked by them, not their own account,
    and not approved by them already (the API checks again, with the age of the account)."""
    return (request["status"] == "Waits for approval" and me not in request["approved_by"]
            and me not in (request["requested_by"], request["username"]))


WAITING_COLUMNS = ["request", "account", "asked_by", "asked_at", "approvals"]      # what an engineer decides on


def deletions_view(api) -> dict:
    """The "Account deletions" page, newest first. The Admin and the Auditor see every request with the figures; a
    RAN Engineer gets from the API only the requests that wait for their own decision (DC-64), and no figures."""
    requests = api.get("/account-deletions")
    everything = not api.can("account_deletions:approve")
    return {"requests": requests, "everything": everything,
            "waiting": sum(r["status"] == "Waits for approval" for r in requests),
            "deleted": sum(r["status"] == "Deleted" for r in requests),
            "refused": sum(r["status"] == "Refused" for r in requests)}


def device_rows(enrolled: list, revoked: list, today=None) -> list:
    """RAN Guard computers from the audit chain: each enrolment (guard_device_enrolled), revoked when a
    guard_device_revoked event names its token, expired after its date. Newest first."""
    today = today or datetime.now(BAHRAIN).date()
    gone = {message_fields(e["message"]).get("token_id") for e in revoked}
    rows = []
    for event in sorted(enrolled, key=lambda e: e["event_id"], reverse=True):
        fields = message_fields(event["message"])
        expires = fields.get("expires", "")
        status = ("Revoked" if fields.get("token_id") in gone else
                  "Expired" if expires and expires < today.isoformat() else "Active")
        rows.append({"computer": fields.get("device", ""), "status": status, "enrolled_at": event["occurred_at"],
                     "enrolled_by": event["username"], "expires": expires, "token_id": fields.get("token_id", "")})
    return rows


ACCOUNT_NAME = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")               # the API's rule for a username


def valid_username(name: str) -> bool:
    return bool(ACCOUNT_NAME.fullmatch(name or ""))


RESET_COLUMNS = ["request", "account", "asked_at", "status", "closed_by", "closed_at"]


def reset_rows(requests: list) -> list:
    """GET /admin/password-resets as table rows (DC-68), the waiting ones first, then the newest. The times stay
    as the API gives them (UTC): table() shows them in Bahrain time."""
    ordered = sorted(requests, key=lambda r: (r["status"] != "Waiting", -r["request_id"]))
    return [{"request": r["request_id"], "account": neutralise(r["username"]), "asked_at": r["requested_at"],
             "status": r["status"], "closed_by": neutralise(r["closed_by"] or ""), "closed_at": r["closed_at"]}
            for r in ordered]


def waiting_resets(requests: list, me: str) -> list:
    """The requests this Admin may act on: waiting, and not about their own account (SoD-4)."""
    return [r for r in requests if r["status"] == "Waiting" and r["username"] != me]


def reset_command(username: str) -> str:
    """The lab server's command that gives this account a new temporary password and closes its request."""
    return f"docker compose exec api python -m app.users reset --username {username}"


def admin_view(api, today=None) -> dict:
    """The "Accounts and devices" page: the accounts (GET /admin/users), the "Forgot your password?" requests
    (DC-68) and the RAN Guard computers enrolled, from the audit chain (the token itself is never stored or shown,
    only its ID)."""
    return {"accounts": api.get("/admin/users"), "resets": api.get("/admin/password-resets"),
            "devices": device_rows(all_pages(api, "/audit/events", event_type="guard_device_enrolled"),
                                   all_pages(api, "/audit/events", event_type="guard_device_revoked"), today)}


def short_fingerprint(value) -> str:
    text = str(value or "")
    return text if len(text) <= FINGERPRINT_SHOWN else text[:FINGERPRINT_SHOWN] + "…"


def guard_view(api, now: datetime | None = None) -> dict:
    """The "Blocked files" page: every RAN Guard report, newest first, and three counts. "Today" is the Bahrain
    calendar day; the 7 days end now; "computers" counts every computer that sent a report of either kind."""
    events = [e for event_type in GUARD_EVENTS for e in all_pages(api, "/audit/events", event_type=event_type)]
    reports = sorted((guard_report(e) for e in events), key=lambda r: r["event_id"], reverse=True)
    now = (now or datetime.now(timezone.utc)).astimezone(BAHRAIN)

    def moment(report):
        value = datetime.fromisoformat(str(report["occurred_at"]).replace("Z", "+00:00"))
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(BAHRAIN)

    blocked = [moment(r) for r in reports if r["verdict"] == "BLOCKED"]
    return {"reports": reports,
            "blocked_today": sum(1 for m in blocked if m.date() == now.date()),
            "blocked_week": sum(1 for m in blocked if m > now - timedelta(days=7)),
            "computers": len({r["computer"] for r in reports if r["computer"]})}


def sheet_view(result: dict) -> dict:
    """What the "Check a sheet" page shows, from the answer of POST /sheets/check."""
    return {"per_rule": [{"label": f"{r['rule_id']} {r['name']}", "rule_id": r["rule_id"], "severity": r["severity"],
                          "problems": r["issues"]} for r in result["rules"] if r["issues"]],
            "skipped": [{**s, "missing_columns": ", ".join(s["missing_columns"])} for s in result["skipped"]],
            "severities": [s for s in SEVERITIES if result["by_severity"].get(s)],
            "not_shown": result["issues_total"] - len(result["issues"])}


# --------------------------------------------------------------------------- monthly data: upload to publication

# The month's six tables, in the order the API reads them (app/schema.py, RAN_COLUMNS). Uploaded as CSV files under
# any names: the API recognises each table by its first row, the table's exact columns (app/loader.py)
MONTH_TABLES = ("controllers", "sites", "sectors", "cells", "equipment", "transmission")
ISSUES_SHOWN = 2000                              # issues of one run read for the page (100 per request)
CHECKED_TYPES = (".xlsx", ".csv")                # what the API checks as one sheet (POST /sheets/check)
MACROS = "an Excel file with macros: macros are never accepted; save it as an Excel Workbook (.xlsx)"
REFUSED_TYPES = {".xlsm": MACROS, ".xltm": MACROS, ".xlam": MACROS,
                 ".xls": "the old Excel format: open it in Excel and save it as an Excel Workbook (.xlsx)",
                 ".xlsb": "a binary Excel workbook: save it as an Excel Workbook (.xlsx)"}
NOT_A_SHEET = "not an Excel (.xlsx) or CSV file: choose it on its own to check it for safety"


def file_type(name: str) -> str:
    """The extension of a chosen file's name, in lower case ('' when it has none)."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return "." + base.rsplit(".", 1)[1].lower() if "." in base.strip(".") else ""


def upload_plan(names: list) -> dict:
    """What the chosen files can be used for, from their names only: the page never opens a file, and the API
    checks every one's content (type, size, columns, macros) whatever the page decided.
    * "month": six CSV files, uploaded together as the month's data (the API finds which table each one is);
    * "check": one Excel (.xlsx) or CSV file, checked as a sheet and kept nowhere;
    * "scan": one file of any other type (a PDF, a Word file, a program...), checked for safety with RAN Guard's
      checks (POST /files/scan, DC-51) and kept nowhere; "note" says why its data cannot be checked, if it looks
      like a sheet;
    * "problem": what to change; files that cannot go with the others are listed in "refused" with the reason."""
    plan = {"mode": "none", "problem": None, "refused": [], "note": None}
    if not names:
        return plan
    if len(names) == 1 and file_type(names[0]) not in CHECKED_TYPES:
        return {**plan, "mode": "scan", "note": REFUSED_TYPES.get(file_type(names[0]))}
    plan["refused"] = [(n, REFUSED_TYPES.get(file_type(n), NOT_A_SHEET)) for n in names
                       if file_type(n) not in CHECKED_TYPES]
    if plan["refused"]:
        return {**plan, "mode": "problem",
                "problem": "Only Excel (.xlsx) and CSV files go together. Choose any other file on its own to check "
                           "it for safety, or remove the files listed below."}
    if len(set(names)) != len(names):
        return {**plan, "mode": "problem", "problem": "The same file was chosen twice."}
    if len(names) == 1:
        return {**plan, "mode": "check"}
    if len(names) == len(MONTH_TABLES) and all(file_type(n) == ".csv" for n in names):
        return {**plan, "mode": "month"}
    if len(names) == len(MONTH_TABLES):
        return {**plan, "mode": "problem",
                "problem": "The month's data is six CSV files, one per table. An Excel file is checked on its own: "
                           "choose just that file."}
    return {**plan, "mode": "problem",
            "problem": f"{len(names)} files chosen. Choose one file to check it, or the month's six CSV files (one per "
                       f"table: {', '.join(MONTH_TABLES)}; any names) to upload them."}


def batch_label(batch: dict) -> str:
    return f"Upload {batch['batch_id']}: {batch['row_count']:,} records, by {batch['loaded_by']} ({batch['source']})"


def workflow_view(api, batch_id: int) -> dict:
    """Everything the "Monthly data" page shows for one upload: its validation runs, its corrections, its
    anomaly runs and its publication, and where it stands in the six steps."""
    runs = [r for r in api.get("/validation/runs", limit=100) if r["batch_id"] == batch_id]
    corrections = api.get("/corrections", batch_id=batch_id, limit=100) if api.can("corrections:read") else []
    anomaly_runs = [r for r in api.get("/anomalies/runs", limit=100) if r["batch_id"] == batch_id] \
        if api.can("anomalies:read") else []
    publications = [p for p in api.get("/publications", limit=100) if p["batch_id"] == batch_id]
    return {"runs": runs, "raw_runs": [r for r in runs if r["kind"] == "raw"],
            "corrected_runs": [r for r in runs if r["kind"] == "corrected"],
            "corrections": corrections, "anomaly_runs": anomaly_runs, "publications": publications,
            "steps": workflow_steps(runs, step_corrections(api, batch_id), anomaly_runs, publications)}


def step_corrections(api, batch_id: int) -> list:
    """The upload's corrections as the workflow steps need them: one status each, whoever proposed them. A Data
    Analyst reads only their own requests, so the steps are counted from GET /corrections/counts (numbers only, the
    same for every role): before DC-59 an Analyst saw "4. Correct" where an engineer saw "5. Check again"."""
    if not api.can("corrections:read"):
        return []
    counts = api.get("/corrections/counts", batch_id=batch_id)
    return [{"status": status} for status in ("pending", "approved", "rejected") for _ in range(counts[status])]


def workflow_steps(runs: list, corrections: list, anomaly_runs: list, publications: list) -> list:
    """The six steps of the monthly workflow for one upload (newest first in every list): what is done, and the
    first one still to do. A corrected run that applied fewer corrections than are approved now is out of date:
    the API would refuse to publish it."""
    raw = [r for r in runs if r["kind"] == "raw"]
    corrected = [r for r in runs if r["kind"] == "corrected"]
    pending = sum(1 for c in corrections if c["status"] == "pending")
    approved = sum(1 for c in corrections if c["status"] == "approved")
    current = bool(corrected) and corrected[0]["corrections_applied"] >= approved
    published = publications[0] if publications else None
    steps = [
        ("Upload", True, "The six files are stored as they came, in staging."),
        ("Check", bool(raw), f"Run {raw[0]['run_id']}: {raw[0]['issue_count']:,} issues" if raw
         else "Check the upload against the rules."),
        ("Anomalies", bool(anomaly_runs), f"Run {anomaly_runs[0]['run_id']}: {anomaly_runs[0]['anomaly_count']:,} "
         "findings" if anomaly_runs else "Compare the upload with the trusted data."),
        ("Correct", bool(corrections) and not pending,
         f"{approved} approved, {pending} waiting for a second engineer" if corrections
         else "Propose corrections for the issues; another engineer approves them."),
        ("Check again", current, f"Run {corrected[0]['run_id']}: {corrected[0]['issue_count']:,} issues left"
         if current else "Check again with the approved corrections applied."),
        ("Publish", published is not None, f"Publication {published['publication_id']}: "
         f"{published['records_published']:,} records" if published else "Publish the checked records into the "
                                                                         "trusted data; they are sealed."),
    ]
    if published:                                    # the workflow is over: nothing is next, what was left is skipped
        return [{"step": name, "done": done, "next": False, "skipped": not done,
                 "detail": detail if done else SKIPPED} for name, done, detail in steps]
    first_open = next((i for i, (_, done, _) in enumerate(steps) if not done), None)
    return [{"step": name, "done": done, "next": i == first_open, "skipped": False, "detail": detail}
            for i, (name, done, detail) in enumerate(steps)]


SKIPPED = "Skipped: not done before publication"

# How a sheet of new sites ended (DC-61), in words for Home (DC-62)
SHEET_ENDS = {"Added": "added to the official data", "Refused": "refused: nothing was added",
              "Nothing to add": "nothing new to add"}


def sheet_steps(sheet: dict) -> list:
    """The two steps of a sheet of new sites (DC-61), as workflow_steps gives the month's six: the upload, then the
    approval of a second engineer on Add sites. A sheet with nothing new to add needs no approval."""
    decided = sheet["status"] != "Waits for approval"
    who = neutralise(sheet.get("decided_by") or "")
    approval = {"Added": f"Approved by {who}: {_count(sheet['to_add'], 'new site', 'new sites')} added",
                "Refused": f"Refused by {who}: nothing added",
                "Nothing to add": "Not needed: nothing new to add"}.get(sheet["status"],
                                                                         "A second engineer approves it on Add sites.")
    return [{"step": "Upload", "done": True, "next": False, "skipped": False,
             "detail": f"Sheet {sheet['sheet_id']}: {_count(sheet['rows'], 'row', 'rows')}"},
            {"step": "Approval", "done": decided, "next": not decided, "skipped": False, "detail": approval}]


def step_state(step: dict) -> str:
    """One step in words, for a tile (the state is written, never only coloured)."""
    return "Done" if step["done"] else "Skipped" if step["skipped"] else "Next" if step["next"] else "To do"


# --------------------------------------------------------------------------- home: the lab at a glance

# who may do the next step of an upload (the API checks it again when the step is done)
STEP_PERMISSIONS = {"Check": "validation:run", "Anomalies": "anomalies:run", "Correct": "corrections:propose",
                    "Check again": "validation:run", "Publish": "core:publish"}


def home_view(api, now: datetime | None = None) -> dict:
    """The Home page: the state of the lab and the user's tasks. Each endpoint is asked only if the role may read it
    (api.can first, so no refusal), about ten requests in all. A task is one sentence and the page that does it."""
    me = api.me.get("username", "")
    data = {"sites_total": api.get("/sites", limit=1)["total"], "tasks": []}
    tasks = data["tasks"]
    site_sheets = api.get("/site-sheets", limit=10) if api.can("site_sheets:read") else []      # DC-61
    anomaly_runs = api.get("/anomalies/runs", limit=100) if api.can("anomalies:read") else []
    if api.can("validation:read"):
        publications = api.get("/publications", limit=100)
        data["publication"] = publications[0] if publications else None
        everything = api.get("/datasets", limit=20)                    # the newest first; also for the activity
        batches = monthly(everything)                                 # a sheet of new sites is not the month (DC-61)
        runs = api.get("/validation/runs", limit=100)
        data["upload"] = batches[0] if batches else None
        data["month"] = data["upload"]["batch_id"] if batches else None      # the month's files: tasks, corrections
        data["latest_run"] = None
        data["sheet_checks"] = api.get("/sheets/checks", limit=50)            # department sheets (DC-55, DC-59)
        if batches:
            batch_id = batches[0]["batch_id"]
            mine = [r for r in runs if r["batch_id"] == batch_id]               # the newest upload's own runs
            # the issues shown are those of the newest upload's latest check, never of an older upload (DC-59)
            data["latest_run"] = api.get(f"/validation/runs/{mine[0]['run_id']}") if mine else None
            steps = workflow_steps(mine, step_corrections(api, batch_id),
                                   [r for r in anomaly_runs if r["batch_id"] == batch_id],
                                   [p for p in publications if p["batch_id"] == batch_id])
            data["steps"] = steps
            upcoming = next((n for n, s in enumerate(steps, start=1) if s["next"]), None)
            if upcoming and api.can(STEP_PERMISSIONS.get(steps[upcoming - 1]["step"], "")):
                step = steps[upcoming - 1]
                tasks.append({"text": f"Upload {batch_id} is at step {upcoming}, {step['step']}: {step['detail']}",
                              "page": "workflow"})
        # Home shows the latest upload, whatever its size: a sheet of new sites (one file) too (DC-62, 21 Nov: "the
        # upload number must change", the department). The month's tasks above stay those of the month's files.
        newest = everything[0]["batch_id"] if everything else None
        sheet = next((s for s in site_sheets if s["sheet_id"] == newest), None)
        if sheet:
            data.update(upload=everything[0], sheet=sheet, steps=sheet_steps(sheet), latest_run=None)
    if api.can("corrections:approve"):
        waiting = [c for c in api.get("/corrections", status="pending", limit=100) if c["proposed_by"] != me]
        data["to_approve"] = len(waiting)                                   # never the user's own (SoD-1)
        if waiting:
            tasks.append({"text": f"{_count(len(waiting), 'correction waits', 'corrections wait')} for your approval.",
                          "page": "workflow"})
    elif api.can("corrections:propose"):
        mine = [c for c in api.get("/corrections", limit=100) if c["proposed_by"] == me]
        newest = data.get("month")
        data["my_pending"] = sum(1 for c in mine if c["status"] == "pending")
        data["my_rejected"] = sum(1 for c in mine if c["status"] == "rejected" and c["batch_id"] == newest)  # this month
        if data["my_pending"]:
            tasks.append({"text": f"{_count(data['my_pending'], 'correction of yours waits', 'corrections of yours wait')}"
                                  " for an engineer's approval.", "page": "workflow"})
        if data["my_rejected"]:
            tasks.append({"text": f"{_count(data['my_rejected'], 'correction of yours was', 'corrections of yours were')}"
                                  " rejected: read the engineer's note.", "page": "workflow"})
    if anomaly_runs:
        run = anomaly_runs[0]
        data["anomaly_run"] = run
        if api.can("anomalies:run"):
            still_open = api.get("/anomalies", run_id=run["run_id"], status="open", limit=1)["total"]
            if still_open:
                tasks.append({"text": f"Anomaly run {run['run_id']} has {_count(still_open, 'finding', 'findings')} "
                                      "still open to review.", "page": "anomalies"})
    if api.can("security_events:read"):
        data["security_open"] = api.get("/security/findings", status="open", limit=1)["total"]
        if api.can("security_findings:triage") and data["security_open"]:
            about_me = api.get("/security/findings", status="open", subject=me, limit=1)["total"] if me else 0
            waiting = data["security_open"] - about_me                        # never a finding about the user
            if waiting:
                tasks.append({"text": f"{_count(waiting, 'security finding waits', 'security findings wait')} "
                                      "for your review.", "page": "security"})
    if api.can("integrity:read_alerts"):
        checks = api.get("/integrity/checks", limit=1)
        data["integrity"] = checks[0] if checks else None
        if checks and not checks[0]["clean"]:
            tasks.append({"text": f"The integrity check of {local_time(checks[0]['checked_at'])} found records that "
                                  "do not match their seal.", "page": "security"})
    if api.can("audit:read"):
        guard = guard_view(api, now)
        data["blocked_today"], data["blocked_week"] = guard["blocked_today"], guard["blocked_week"]
        if guard["blocked_today"]:
            tasks.append({"text": f"RAN Guard blocked {_count(guard['blocked_today'], 'file', 'files')} today.",
                          "page": "guard"})
    corrections = api.get("/corrections", limit=30) if api.can("corrections:read") else []
    if api.can("site_sheets:decide"):                       # another person's sheet of new sites (DC-61)
        for sheet in site_sheets:
            if sheet["status"] == "Waits for approval" and sheet["uploaded_by"] != me:
                tasks.append({"text": f"Site sheet {sheet['sheet_id']} of {sheet['uploaded_by']} waits for your "
                                      f"approval: {_count(sheet['to_add'], 'new site', 'new sites')} to add.",
                              "page": "sitesheets"})
    if api.can("users:manage"):                             # "Forgot your password?" (DC-68)
        waiting = waiting_resets(api.get("/admin/password-resets"), me)
        if waiting:
            tasks.append({"text": f"{_count(len(waiting), 'person forgot their password', 'people forgot their password')}"
                                  ": check it is them, then give a temporary password in person.", "page": "admin"})
    if api.can("account_deletions:approve"):                # deleting an account needs two engineers (DC-63)
        for request in api.get("/account-deletions"):
            if can_decide_deletion(request, me):
                tasks.append({"text": f"Deleting the account {request['username']}, asked by "
                                      f"{request['requested_by']}, waits for your approval: {request['approvals']} "
                                      f"of {DELETION_APPROVALS} so far.", "page": "deletions"})
    if api.can("validation:read"):
        data["activity"] = activity(batches, data.get("sheet_checks", []), publications, corrections, site_sheets)
    elif site_sheets:                                       # the Admin: the sheets only (DC-61)
        data["activity"] = activity([], [], [], [], site_sheets)
    return data


ACTIVITY_SIZE = 10


def monthly(batches: list) -> list:
    """The month's uploads only: a sheet of new sites (source "site-sheet", DC-61) is not one."""
    return [b for b in batches if b.get("source") != "site-sheet"]


def activity(batches: list, sheet_checks: list, publications: list, corrections: list,
             site_sheets: list = ()) -> list:
    """Latest activity on Home (DC-60): who did what and when, newest first, from what the role may read. Uploads of
    the month's files, department sheets checked, publications, and corrections proposed and decided (an Analyst's
    own only, as the API gives them). Nothing here is a data value: numbers, IDs, departments and usernames."""
    events = []
    for b in batches:
        if b.get("loaded_at"):
            events.append((b["loaded_at"], b["loaded_by"], f"Uploaded this month's files (upload {b['batch_id']}): "
                                                           f"{b['row_count']:,} records"))
    for c in sheet_checks:
        events.append((c["checked_at"], c["checked_by"], f"Checked a {c['department']} sheet: {c['score']:.1f} "
                                                         f"({c['grade']}), {c['rows']:,} rows"))
    sheets = {s["sheet_id"]: s for s in site_sheets}
    for s in site_sheets:
        events.append((s["uploaded_at"], s["uploaded_by"],
                       f"Uploaded site sheet {s['sheet_id']}: {_count(s['rows'], 'site', 'sites')}, "
                       f"{s['to_add']:,} new to add"))
        if s["status"] == "Refused":
            events.append((s["decided_at"], s["decided_by"], f"Refused site sheet {s['sheet_id']} of "
                                                             f"{s['uploaded_by']}"))
        if s["status"] == "Added":
            events.append((s["decided_at"], s["decided_by"],
                           f"Approved site sheet {s['sheet_id']} of {s['uploaded_by']}: "
                           f"{_count(s['to_add'], 'new site', 'new sites')} added"))
    for p in publications:
        if p["batch_id"] in sheets:                         # said above, from the sheet itself
            continue
        added = p["metrics"].get("sites_added")
        new = f", {_count(added, 'new site', 'new sites')}" if added else ""
        events.append((p["published_at"], p["published_by"],
                       f"Published upload {p['batch_id']} into the official data: {p['records_published']:,} "
                       f"records{new}, {p['records_held_back']:,} kept out"))
    for c in corrections:
        record = f"{c['table_name']} {c['record_id']}" + (f", {c['field']}" if c.get("field") else "")
        events.append((c["proposed_at"], c["proposed_by"], f"Proposed correction {c['request_id']} ({record})"))
        if c.get("decided_at") and c["status"] in ("approved", "rejected"):
            events.append((c["decided_at"], c["decided_by"],
                           f"{c['status'].capitalize()} correction {c['request_id']} of {c['proposed_by']}"))
    events.sort(key=lambda e: str(e[0]), reverse=True)
    return [{"when": local_time(when), "who": neutralise(who), "what": neutralise(what)}
            for when, who, what in events[:ACTIVITY_SIZE]]


SHEET_COLUMNS = ["row", "site_id", "site_name", "region", "outcome", "reason", "warnings"]
SITE_COLUMNS = ("site_id", "site_name", "region", "latitude", "longitude", "site_type", "status", "num_sectors",
                "on_air_date", "last_updated", "access_info", "landlord_name", "landlord_phone")  # data dictionary


def site_sheets_view(api, sheet_id: int | None = None) -> dict:
    """The Add sites page (DC-61): the latest sheets, and one sheet row by row."""
    sheets = api.get("/site-sheets", limit=20)
    chosen = sheet_id if sheet_id in {s["sheet_id"] for s in sheets} else (sheets[0]["sheet_id"] if sheets else None)
    return {"sheets": sheets, "sheet": api.get(f"/site-sheets/{chosen}") if chosen else None}


def sheet_label(sheet: dict) -> str:
    return (f"Sheet {sheet['sheet_id']}: {_count(sheet['rows'], 'site', 'sites')}, {sheet['to_add']:,} to add, by "
            f"{neutralise(sheet['uploaded_by'])}, {local_time(sheet['uploaded_at'])} ({sheet['status'].lower()})")


def sheet_state(sheet: dict, me: str, can_decide: bool) -> tuple:
    """What the sheet waits for and who may do it, in one sentence: (kind, text). The words say it all."""
    adds = _count(sheet["to_add"], "new site", "new sites")
    kept = f" {_count(sheet['kept_out'], 'row is', 'rows are')} kept out: the reason is on each row." \
        if sheet["kept_out"] else ""
    if sheet["status"] == "Added":
        return "success", (f"Added: {adds} joined the official data (publication {sheet['publication_id']}), "
                           f"approved by {neutralise(sheet['decided_by'])} on {local_time(sheet['decided_at'])}."
                           + kept)
    if sheet["status"] == "Refused":
        why = f" Why: {neutralise(sheet['note'])}" if sheet.get("note") else ""
        return "error", (f"Refused by {neutralise(sheet['decided_by'])} on {local_time(sheet['decided_at'])}: "
                         f"nothing was added.{why}")
    if sheet["status"] == "Nothing to add":
        return "warning", "Nothing to add: every row is kept out, and the reason is on each row."
    if sheet["uploaded_by"] == me:
        return "info", (f"Waits for another engineer's approval: {adds} to add.{kept} You uploaded it, so someone "
                        "else approves it.")
    if can_decide:
        return "info", f"Waits for your approval: approving adds {adds} to the official data.{kept}"
    return "info", f"Waits for an engineer's approval: {adds} to add.{kept}"


def home_summary(data: dict) -> tuple:
    """Home in one or two plain sentences, for anyone (DC-60): (kind, text). The kind picks the box's colour and
    icon; the words say the same, so colour is never alone."""
    parts = [f"The official data holds {_count(data['sites_total'], 'site', 'sites')}"]
    publication = data.get("publication")
    if publication:
        parts[0] += (f", last updated {day(publication['published_at'])} at "
                     f"{local_time(publication['published_at'])[11:]}")
    upload, steps = data.get("upload"), data.get("steps") or []
    upcoming = next((s["step"] for s in steps if s["next"]), None)
    sheet = data.get("sheet")
    if sheet:                                                          # one file of new sites (DC-62)
        parts.append(f"The latest upload ({upload['batch_id']}) is a sheet of new sites: " +
                     ("it waits for a second engineer's approval" if upcoming else SHEET_ENDS[sheet["status"]]))
    elif upload:
        parts.append(f"The latest upload ({upload['batch_id']}) is the month's files: " +
                     ("published" if not upcoming else f"at the step {upcoming}"))
    waiting = len(data["tasks"])
    parts.append("Nothing waits for you" if not waiting else f"{_count(waiting, 'thing waits', 'things wait')} for you "
                                                             "below")
    return ("success" if not waiting else "info"), ". ".join(parts) + "."


def _count(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


# Home in plain words (DC-60, 19 Nov: "an employee must understand what he sees", the industry mentor). Every figure
# has a short plain label, one visible sentence under its number (its note), and its "?" with where the number comes
# from, for the expert (DC-59).
HOME_GROUPS = {
    "official": ("Official site data", "Network data that has been checked, approved and sealed: what every team can "
                                       "rely on. It changes only when an upload is published."),
    "month": ("Latest upload", "The newest files on their way to the official data: the month's six files in six "
                               "steps on Monthly data, or one sheet of new sites in two steps on Add sites."),
    "sheets": ("Department sheets", "Sheets that departments checked against their own rules. Each gets a score; "
                                    "the sheet itself is never stored."),
    "risk": ("Risk and security", "Unusual changes in the data, sites at risk, and the safety of the lab itself."),
}
HOME_HELP = {
    "Sites": "From the official data (GET /sites): every site published and sealed so far.",
    "Last updated": "Only a publication changes the official data: an upload or a check alone never does "
                    "(GET /publications).",
    "Required fields filled": "Share of the required fields filled in, in the records the latest publication put "
                              "into the official data.",
    "Records kept out": "Records the latest publication kept out of the official data: a blocking problem, or linked "
                        "to a record that had one. They wait for a correction.",
    "Upload": "The newest upload (GET /datasets): the month's six files, or a sheet of new sites. Every upload has "
              "the next number, whatever its kind. Its records stay in staging, apart from the official data, until "
              "they are published.",
    "Next step": "Where the newest upload stands. The month's files: the six steps of Monthly data (upload, check, "
                 "unusual changes, correct, check again, publish). A sheet of new sites: upload, then the approval "
                 "of a second engineer on Add sites.",
    "New sites": "Rows of the sheet that are not in the official data yet and have no blocking problem "
                 "(GET /site-sheets).",
    "Rows kept out": "Rows of the sheet that are not added: already in the official data, probably the same site "
                     "under another ID, or a problem to fix first such as a position outside Bahrain.",
    "Problems found": "The newest upload has not been checked yet: run a Quick or Deep check on Monthly data.",
    "Sites at high risk": "Sites whose risk score (their problems and unusual changes together) is High, in the "
                          "latest anomaly run.",
    "Security alerts to review": "Unusual patterns in the tamper-evident audit log and alerts of the network sensor "
                                 "(Suricata), waiting for an Auditor on the Security page.",
    "Official data intact": "Whether every official record still matches its seal (hash chain) at the latest "
                            "integrity check.",
    "Files blocked today": "Files RAN Guard blocked today on the staff computers and in the browser (audit log).",
    "Files blocked this week": "Files RAN Guard blocked in the last seven days.",
    "Sheets checked today": "Department sheets checked on Check a sheet today (Bahrain time); listed with their "
                            "scores on Data quality (GET /sheets/checks).",
}
LEVEL_WORDS = {"High": "Serious problems", "Medium": "Moderate problems", "Low": "Minor problems"}


def home_rows(data: dict, can_read_risk: bool, now: datetime | None = None) -> list:
    """The figures of Home, group by group: {"title", "note", "items": [(label, value[, delta])], "helps", "notes"}.
    Every figure has a plain note under its number and a "?" with its source; a group the role cannot read is left
    out."""
    helps, notes = dict(HOME_HELP), {}
    groups = {key: [] for key in HOME_GROUPS}
    publication = data.get("publication")
    added = (publication or {}).get("metrics", {}).get("sites_added")
    groups["official"].append(("Sites", f"{data['sites_total']:,}", f"+{added:,} new") if added else
                              ("Sites", f"{data['sites_total']:,}"))
    notes["Sites"] = "Network sites checked, approved and sealed."
    if added is not None:                         # counted since DC-60; earlier publications say nothing here
        notes["Sites"] += (f" The last update added {_count(added, 'new site', 'new sites') if added else 'no new site'}"
                           f" and updated {publication['metrics'].get('sites_updated') or 0:,} already there.")
    if publication:
        groups["official"] += [("Last updated", day(publication["published_at"])),
                               ("Required fields filled", f"{publication['metrics']['completeness_after_pct']:.2f}%"),
                               ("Records kept out", f"{publication['records_held_back']:,}")]
        notes["Last updated"] = (f"Publication {publication['publication_id']} at "
                                 f"{local_time(publication['published_at'])[11:]}: "
                                 f"{publication['records_published']:,} records added or updated.")
        notes["Required fields filled"] = "In the official data, after the checks and corrections."
        notes["Records kept out"] = "Not added at the last update: each has a problem to fix first."
    upload = data.get("upload")
    if upload:
        steps = data["steps"]
        upcoming = next(((n, s["step"]) for n, s in enumerate(steps, start=1) if s["next"]), None)
        groups["month"] += [("Upload", f"#{upload['batch_id']}"),
                            ("Next step", upcoming[1] if upcoming else "Done")]
        when = f" {day(upload['loaded_at'])}" if upload.get("loaded_at") else ""
        sheet = data.get("sheet")
        what = "A sheet of new sites" if sheet else "The month's six files"
        notes["Upload"] = (f"{what}, uploaded{when} by {neutralise(upload['loaded_by'])}: "
                           f"{_count(upload['row_count'], 'record', 'records')}.")
        if sheet:                                                       # one file of new sites (DC-62)
            notes["Next step"] = (f"Step {upcoming[0]} of {len(steps)}: a second engineer approves it on Add sites."
                                  if upcoming else f"{SHEET_ENDS[sheet['status']].capitalize()}.")
        else:
            notes["Next step"] = (f"Step {upcoming[0]} of {len(steps)}." if upcoming else
                                  "Published into the official data.")
        skipped = [s["step"] for s in steps if s["skipped"]]
        if skipped:
            helps["Next step"] = f"{SKIPPED}: {', '.join(skipped)}."
        run = data.get("latest_run")
        if sheet:
            groups["month"] += [("New sites", f"{sheet['to_add']:,}"), ("Rows kept out", f"{sheet['kept_out']:,}")]
            notes["New sites"] = {"Waits for approval": "Added once a second engineer approves the sheet.",
                                  "Added": "Added to the official data.",
                                  "Refused": "Not added: the sheet was refused."}.get(sheet["status"],
                                                                                      "None: every row is kept out.")
            notes["Rows kept out"] = "Each with its reason, on Add sites." if sheet["kept_out"] else (
                "Every row of the sheet can be added.")
            helps["New sites"] = f"{HOME_HELP['New sites']} Sheet {sheet['sheet_id']}."
        elif run:
            kind = "with corrections" if run.get("kind") == "corrected" else "as uploaded"
            for level in LEVELS:
                label = LEVEL_WORDS[level]
                groups["month"].append((label, f"{run['by_severity'].get(level, 0):,}"))
                notes[label] = f"Severity {level}, in check {run['run_id']} ({kind})."
                helps[label] = f"{SEVERITY_HELP[level]} From run {run['run_id']} of upload {upload['batch_id']}."
        else:
            groups["month"].append(("Problems found", "Not checked yet"))
            notes["Problems found"] = "Run a check on Monthly data."
    if "sheet_checks" in data:
        today = (now or datetime.now(timezone.utc)).astimezone(BAHRAIN).date().isoformat()
        checks = data["sheet_checks"]
        groups["sheets"].append(("Sheets checked today",
                                 f"{sum(1 for c in checks if local_time(c['checked_at'])[:10] == today):,}"))
        notes["Sheets checked today"] = "From every department, on Check a sheet."
        if checks:
            newest = checks[0]
            groups["sheets"].append(("Latest sheet's score", f"{newest['score']:.1f} · {newest['grade']}"))
            notes["Latest sheet's score"] = (f"{neutralise(newest['department'])}, "
                                             f"{local_time(newest['checked_at'])}, by {neutralise(newest['checked_by'])}.")
            helps["Latest sheet's score"] = (f"{newest['rows']:,} rows, {newest['issues']:,} problems. The sheet's own "
                                             "score out of 100 (Good 90 or more, Fair 75 or more), not the monthly "
                                             "upload's; every department's sheets are on Data quality.")
    anomaly_run = data.get("anomaly_run")
    if anomaly_run:
        groups["risk"].append(("Unusual changes", f"{anomaly_run['anomaly_count']:,}"))
        notes["Unusual changes"] = (f"In upload {anomaly_run['batch_id']} compared with the official data; to "
                                    "review.")
        helps["Unusual changes"] = (f"Anomaly run {anomaly_run['run_id']}: a site gone, a value that jumped, and "
                                    "the like; reviewed on Anomalies and site risk.")
        if can_read_risk:
            groups["risk"].append(("Sites at high risk", f"{anomaly_run['sites_high']:,}"))
            notes["Sites at high risk"] = "Several problems or unusual changes at once."
    if "security_open" in data:
        groups["risk"].append(("Security alerts to review", f"{data['security_open']:,}"))
        notes["Security alerts to review"] = "Suspicious activity in the lab's log or network."
    if "integrity" in data:
        check = data["integrity"]
        groups["risk"].append(("Official data intact", "Not checked yet" if check is None else
                               "Yes" if check["clean"] else "No"))
        notes["Official data intact"] = ("No integrity check has run yet." if check is None else
                                         f"Every record matches its seal (checked {local_time(check['checked_at'])})."
                                         if check["clean"] else
                                         f"A record no longer matches its seal (checked "
                                         f"{local_time(check['checked_at'])}): see Security.")
    if "blocked_today" in data:
        groups["risk"] += [("Files blocked today", f"{data['blocked_today']:,}"),
                           ("Files blocked this week", f"{data['blocked_week']:,}")]
        notes["Files blocked today"] = "Unsafe files RAN Guard stopped on staff computers."
        notes["Files blocked this week"] = "In the last seven days."
    rows = []
    for key, items in groups.items():
        if items:
            labels = [label for label, *_ in items]
            rows.append({"title": HOME_GROUPS[key][0], "note": HOME_GROUPS[key][1], "items": items,
                         "helps": {label: helps[label] for label in labels if label in helps},
                         "notes": {label: notes[label] for label in labels if label in notes}})
    return rows


def day(value) -> str:
    """A date as people say it, in Bahrain time: "18 Nov 2026" (Home, DC-60)."""
    return datetime.strptime(local_time(value)[:10], "%Y-%m-%d").strftime("%d %b %Y").lstrip("0")


def greeting(username: str, now: datetime | None = None) -> str:
    """One short line under Home's title: the time of day in Bahrain, the person and the date."""
    local = (now or datetime.now(timezone.utc)).astimezone(BAHRAIN)
    part = "morning" if local.hour < 12 else "afternoon" if local.hour < 18 else "evening"
    return f"Good {part}, {neutralise(username)}. {local.strftime('%A %d %B %Y').replace(' 0', ' ')}."


def step_progress(steps: list, end: str = "published") -> tuple:
    """How far the newest upload is, for a progress bar: (share done, words). The words say it, not the bar alone;
    end says how it finished (a sheet of new sites may be refused, DC-62)."""
    done = sum(1 for s in steps if s["done"] or s["skipped"])
    upcoming = next(((n, s["step"]) for n, s in enumerate(steps, start=1) if s["next"]), None)
    text = (f"{done} of {len(steps)} steps done: {end}" if not upcoming else
            f"{done} of {len(steps)} steps done; next, step {upcoming[0]}: {upcoming[1]}")
    return (done / len(steps) if steps else 0.0), text


def upload_end(data: dict) -> str:
    """How Home's latest upload finished, for its progress bar: published, or how a sheet of new sites ended."""
    sheet = data.get("sheet")
    return SHEET_ENDS.get(sheet["status"], "published") if sheet else "published"


def run_label(run: dict) -> str:
    kind = "with corrections" if run["kind"] == "corrected" else "as uploaded"
    return f"Run {run['run_id']} ({kind}): {run['issue_count']:,} issues, {run['as_of']}"


def correction_body(batch_id: int, issue: dict | None, table: str, record_id: str, action: str, field: str,
                    value: str, source: str, justification: str) -> dict:
    """The body of POST /corrections. The API checks every part (fields, values, the four-eyes rule)."""
    body = {"batch_id": batch_id, "table": table, "record_id": record_id.strip(), "action": action,
            "source_reference": source.strip(), "justification": justification.strip()}
    if action == "update":
        body.update(field=field.strip(), proposed_value=value.strip())
    elif action == "rename":
        body["proposed_value"] = value.strip()
    if issue is not None:
        body["issue_id"] = issue["issue_id"]
    return body


def issue_fields(issue: dict) -> list:
    """The fields an issue names ("latitude,longitude" names two); a correction changes one at a time."""
    return [f.strip() for f in (issue.get("field") or "").split(",") if f.strip()]


# The quality dimensions of the rule catalogue (ISO/IEC 25012), in one sentence each
DIMENSIONS = {"Completeness": "A value that must be there is missing.",
              "Validity": "A value is outside what is allowed: its range, format or list.",
              "Consistency": "Two values that must agree do not.",
              "Uniqueness": "A record or an ID appears more than once.",
              "Referential integrity": "A record points to another record that does not exist.",
              "Currentness": "A value is out of date.",
              "Standardisation": "A value is not written the agreed way."}


def issue_summary(detail: dict) -> dict:
    """The figures and sentences of one issue's detail (GET /validation/issues/{id}), with no Streamlit here."""
    issue, rule = detail["issue"], detail["rule"]
    blocks = rule["blocks_publication"]
    if blocks is None:
        held = "This rule is no longer in the catalogue in use."
    elif blocks:
        held = ("Blocks publication: until it is corrected, this record and every record that depends on it are "
                "held back from the trusted data.")
    else:
        held = "Does not block publication: the record is published with this warning."
    return {"figures": [("Severity", issue["severity"]), ("Dimension", issue["dimension"]),
                        ("Blocks publication", "Unknown" if blocks is None else "Yes" if blocks else "No"),
                        ("Status", issue["status"])],
            "helps": {"Dimension": DIMENSIONS.get(issue["dimension"], ""), "Blocks publication": held},
            "held": held,
            "copies": (f"This ID appears {detail['copies']:,} times in the upload; the first is shown."
                       if detail["copies"] > 1 else None),
            "trusted_note": None if detail["trusted"] is not None else
            "Not in the trusted data yet: a new record, or one not published so far."}


def issue_record_rows(detail: dict) -> list:
    """The record field by field: as uploaded and as it is in the trusted data now (both as the API masked them
    for the role), with the fields this issue names, and where the upload differs from the trusted data."""
    record, trusted = detail["record"] or {}, detail["trusted"]
    named = set(issue_fields(detail["issue"]))
    rows = []
    for field in record or (trusted or {}):
        uploaded, now = record.get(field), (trusted or {}).get(field)
        notes = (["this issue"] if field in named else []) + (
            ["changed"] if trusted is not None and record and (uploaded or "") != (now or "") else [])
        rows.append({"field": field, "as_uploaded": uploaded, "trusted_now": now if trusted is not None else "",
                     "note": ", ".join(notes)})
    return sorted(rows, key=lambda r: r["note"] == "")               # the issue's fields and changes first


def may_decide(correction: dict, username: str) -> bool:
    """Shown only for a pending correction proposed by someone else; the API refuses the rest anyway (SoD-1)."""
    return correction["status"] == "pending" and correction["proposed_by"] != username


# --------------------------------------------------------------------------- analysis of a sheet

KINDS = {"number": "Numbers", "date": "Dates", "text": "Text", "empty": "Empty"}
SCORE_PARTS = {"completeness": "Cells that have a value",
               "validity": "Rows with no High or Medium problem",
               "uniqueness": "Rows that do not repeat another row",
               "plausibility": "Numbers inside the usual range of their column"}
IDENTIFIER_SHARE = 0.9          # a text column this varied is a name or an ID: its "top values" mean little


def column_table(analysis: dict) -> list:
    """One row per column of the sheet: what it holds, how full, how varied, its range. Column names and
    values come from the uploaded file, so they are neutralised like every other text from data."""
    def shown(value) -> str:                     # numbers and dates in one column: as text, nothing when absent
        return "" if value is None else f"{value:,.6g}" if isinstance(value, float) else str(value)

    out = []
    for c in analysis["columns"]:
        stats = c["stats"] or {}
        out.append({"column": neutralise(c["name"]), "holds": KINDS[c["kind"]], "filled_pct": 100 - c["empty_pct"],
                    "different_values": c["distinct"], "empty": c["empty"],
                    "lowest": shown(stats.get("min", c["earliest"])), "median": shown(stats.get("median")),
                    "highest": shown(stats.get("max", c["latest"])),
                    "far_out": str(c["outliers"]) if c["kind"] == "number" else ""})
    return out


def distribution(column: dict) -> dict:
    """The spread of one column, ready for a chart: number bins, months, or the most frequent values."""
    if column["kind"] == "number":
        return {"kind": "number", "rows": [{"range": f"{b['start']:g} to {b['end']:g}", "start": b["start"],
                                            "count": b["count"]} for b in column["histogram"]]}
    if column["kind"] == "date":
        return {"kind": "date", "rows": column["timeline"]}
    if column["kind"] == "text" and column["distinct"] <= IDENTIFIER_SHARE * column["filled"]:
        return {"kind": "text", "rows": [{"value": neutralise(v["value"]), "count": v["count"]}
                                         for v in column["top_values"]]}
    return {"kind": column["kind"], "rows": []}


def repeated_identifier_rows(analysis: dict) -> list:
    return [{"column": neutralise(r["column"]), "value": neutralise(e["value"]),
             "rows": ", ".join(str(n) for n in e["rows"])}
            for r in analysis["repeated_identifiers"] for e in r["examples"]]
