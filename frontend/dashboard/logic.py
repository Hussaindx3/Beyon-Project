"""What each dashboard page shows, without any Streamlit code (so it can be tested anywhere).

Which pages a user sees follows the permissions the API reports for them; this is
only about not showing empty pages. The API itself refuses anything the role may
not read, so hiding a page is never the protection.
"""
import re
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
    "guard": ("Blocked files", "audit:read"),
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
                 "dangerous_link": "Link that must not be opened", "link_to_check": "Link to check before opening"}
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
