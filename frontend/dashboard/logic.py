"""What each dashboard page shows, without any Streamlit code (so it can be tested anywhere).

Which pages a user sees follows the permissions the API reports for them; this is
only about not showing empty pages. The API itself refuses anything the role may
not read, so hiding a page is never the protection.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone

REGIONS = ("Capital", "Muharraq", "Northern", "Southern")
SITE_STATUSES = ("Active", "Planned", "Decommissioned")
LEVELS = ("High", "Medium", "Low")
FORMULA_START = ("=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20")   # also full-width
CONTROL_START = ("\t", "\r", "\n")
TIME_COLUMNS = {"occurred_at", "checked_at", "started_at", "triaged_at", "found_at", "published_at", "detected_at"}
BAHRAIN = timezone(timedelta(hours=3))

# page key -> (title, permission needed)
PAGES = {
    "quality": ("Data quality", "dashboard:quality"),
    "anomalies": ("Anomalies and site risk", "anomalies:read"),
    "security": ("Security", "dashboard:security"),
    "sheets": ("Check a sheet", "datasets:upload"),
}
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
    return data


def anomaly_view(api, run_id: int) -> dict:
    run = api.get(f"/anomalies/runs/{run_id}")
    findings = all_pages(api, "/anomalies", run_id=run_id)
    names = {f["detector_id"]: f["detector_name"] for f in findings}
    by_detector = [{"detector": d, "name": names.get(d, d), "findings": n}
                   for d, n in sorted(Counter(f["detector_id"] for f in findings).items())]
    risks = all_pages(api, "/risk/scores", run_id=run_id) if api.can("risk:read") else []
    return {"run": run, "findings": findings, "by_detector": by_detector, "risks": risks}


def security_view(api) -> dict:
    risks = api.get("/security/risk")
    findings = all_pages(api, "/security/findings", maximum=500)
    counted = [f for f in findings if f["status"] != "false_positive"]
    names = {f["detector_id"]: f["detector_name"] for f in counted}
    by_detector = Counter(f["detector_id"] for f in counted)
    data = {"risks": risks, "findings": findings,
            "open": sum(1 for f in findings if f["status"] == "open"),
            "by_detector": [{"detector": d, "name": names[d], "findings": n} for d, n in sorted(by_detector.items())],
            "events": api.get("/security/events", limit=20)["items"]}
    if api.can("integrity:read_alerts"):
        data["checks"] = api.get("/integrity/checks", limit=10)
    return data


def sheet_view(result: dict) -> dict:
    """What the "Check a sheet" page shows, from the answer of POST /sheets/check."""
    return {"per_rule": [{"label": f"{r['rule_id']} {r['name']}", "rule_id": r["rule_id"], "severity": r["severity"],
                          "problems": r["issues"]} for r in result["rules"] if r["issues"]],
            "skipped": [{**s, "missing_columns": ", ".join(s["missing_columns"])} for s in result["skipped"]],
            "severities": [s for s in SEVERITIES if result["by_severity"].get(s)],
            "not_shown": result["issues_total"] - len(result["issues"])}
