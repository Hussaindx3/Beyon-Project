"""Dashboard pages (Streamlit). Data comes from dashboard.logic, which calls the API as the user.

Display rules:
* everything is shown with st.metric, st.dataframe, st.progress or Altair charts, never as raw HTML, so
  text from the data (site names, notes, messages, column names of an uploaded sheet) cannot inject
  markup or scripts; the look comes from the design tokens in .streamlit/config.toml only;
* text that a spreadsheet would treat as a formula is neutralised before it is shown, and
  table downloads are switched off (client.disableDataExport): files come only from the API's
  exports, which are masked for every role, neutralised and logged;
* charts: one series in one colour; levels and severities in the fixed status colours, always with
  the level written next to the bar or in the cell (colour never carries meaning alone).

Shared components (one look everywhere): header() for every page title, figures() for every row of
numbers, panel() for every chart, table() for every table, empty() for every "nothing yet" message.
Buttons: one primary action per page (type="primary"), the others secondary, Sign out tertiary.
"""
from datetime import date

import altair as alt
import pandas as pd
import streamlit as st

from dashboard import logic
from dashboard.client import ApiError, NotAllowed, SessionExpired

SERIES = "#0b7a8c"                                                  # categorical slot 1 (teal)
INK = "#12293b"
INK_SECONDARY = "#4a5a68"
TRACK = "#e3e8eb"
FONT = "'Source Sans', 'Source Sans Pro', sans-serif"                # the dashboard's text font, in charts too
LEVEL_COLOURS = {"High": "#c2362b", "Medium": "#c98a04", "Low": "#2f8a4c", "Review": "#6b5fb5"}
LEVEL_CELLS = {"High": ("#fbeceb", "#9b2a21"), "Medium": ("#fdf4df", "#7a5300"), "Low": ("#e8f4ec", "#1f6236"),
               "Review": ("#efedf8", "#51468f")}                    # cell background and text, 6:1 or more
VERDICT_LEVELS = {"BLOCKED": "High", "WARNING": "Medium"}           # RAN Guard verdicts in the same colours
GRADE_COLOURS = {"Good": "#2f8a4c", "Fair": "#c98a04", "Poor": "#c2362b"}
EXPORT_NOTE = ("Files are made by the API: always masked (coordinates to about 1 km, serial numbers as ****1234), "
               "formula text neutralised, and every export is logged.")


def api():
    return st.session_state["api"]


def handle(error: ApiError) -> None:
    """Show an API refusal; an expired session sends the user back to sign in."""
    if isinstance(error, SessionExpired):
        st.session_state.pop("api", None)
        st.warning("Your session has ended (sign-ins last 15 minutes). Sign in again to continue.",
                   icon=":material/schedule:")
        st.stop()
    if isinstance(error, NotAllowed):
        st.error("Your role may not see or do this.", icon=":material/block:")
    else:
        st.error(error.detail, icon=":material/error:")


# --------------------------------------------------------------------------- shared components

def header(title: str, about: str) -> None:
    st.title(title)
    st.caption(about)


def figures(items: list, helps: dict | None = None) -> None:
    """A row of figures in bordered tiles that wraps on narrow screens.
    Each item is (label, value) or (label, value, delta) or (label, value, delta, delta colour)."""
    row = st.container(horizontal=True, wrap=True, gap="small")
    for item in items:
        label, value, *rest = item
        delta = rest[0] if rest else None
        colour = rest[1] if len(rest) > 1 else "normal"     # a 3-item tile once got None here (21 Oct)
        row.metric(label, value, delta, delta_color=colour, border=True, help=(helps or {}).get(label),
                   width="stretch")


metrics = figures                                                    # the earlier name, kept for callers


def panel(title: str, note: str | None = None):
    """A bordered block with a heading: the frame for every chart and every group of actions."""
    box = st.container(border=True)
    box.subheader(title)
    if note:
        box.caption(note)
    return box


def empty(message: str) -> None:
    """Nothing to show yet, and what makes it appear."""
    st.info(message, icon=":material/info:")


def _level_cell(value) -> str:
    background, colour = LEVEL_CELLS.get(VERDICT_LEVELS.get(value, value), ("", ""))
    return f"background-color: {background}; color: {colour}; font-weight: 600" if background else ""


def table(items: list, columns: list, empty_text: str = "Nothing to show.", **options):
    """Every table: chosen columns only, formula text neutralised, Bahrain time, readable headings, and the
    level, severity or verdict cells in their status colour (the level stays written in the cell).
    A "fingerprint" column is shown shortened; the full value stays in the data (a selected row has it).
    Returns what st.dataframe returns (the selection, when the table has on_select)."""
    if not items:
        st.caption(empty_text)
        return None
    frame = pd.DataFrame(logic.rows(items, columns), columns=columns)
    levels = [c for c in ("severity", "level", "verdict") if c in columns]
    data = frame.style.map(_level_cell, subset=levels) if levels else frame
    if "fingerprint" in columns:
        data = data.format(logic.short_fingerprint, subset=["fingerprint"])
    headings = {c: c.replace("_", " ").capitalize().replace(" id", " ID") for c in columns}   # run_id -> Run ID
    shown = st.dataframe(data, hide_index=True, width="stretch",
                         column_config={**headings, **options.pop("column_config", {})}, **options)
    if any(column in logic.TIME_COLUMNS for column in columns):
        st.caption("Times are Bahrain time.")
    return shown


# --------------------------------------------------------------------------- charts

def _height(count: int, legend: bool = False) -> int:
    """Room for every label plus the axis, and for a legend under the chart when there is one."""
    return 34 * count + 40 + (60 if legend else 0)


def _order(frame: pd.DataFrame, label: str, value: str) -> list:
    """One explicit order for both layers (largest first), so bars and labels share one axis."""
    return list(frame.sort_values([value, label], ascending=[False, True])[label])


def _style(chart: alt.Chart) -> alt.Chart:
    """The same quiet axes everywhere: the text font, soft grid, no frame."""
    return chart.configure_axis(labelFont=FONT, titleFont=FONT, labelColor=INK_SECONDARY, titleColor=INK_SECONDARY,
                                gridColor="#eef2f4", domainColor="#dce3e7", tickColor="#dce3e7") \
        .configure_legend(labelFont=FONT, titleFont=FONT, labelColor=INK_SECONDARY, titleColor=INK_SECONDARY) \
        .configure_view(strokeWidth=0)


def bar_chart(data: list, label: str, value: str, axis_title: str, tooltip: list, colour_by: str | None = None) -> alt.Chart:
    frame = pd.DataFrame(data)
    base = alt.Chart(frame).encode(
        y=alt.Y(f"{label}:N", sort=_order(frame, label, value), title=None, axis=alt.Axis(labelLimit=190)),
        x=alt.X(f"{value}:Q", title=axis_title, axis=alt.Axis(tickMinStep=1, tickCount=6, grid=True)),
        tooltip=tooltip)
    bars = base.mark_bar(color=SERIES, cornerRadiusEnd=4, height={"band": 0.62})
    if colour_by:
        present = [k for k in LEVEL_COLOURS if k in set(frame[colour_by])]
        bars = bars.encode(color=alt.Color(f"{colour_by}:N", title=colour_by.capitalize(), legend=alt.Legend(orient="bottom", columns=2),
                                           scale=alt.Scale(domain=present, range=[LEVEL_COLOURS[k] for k in present])))
    labels = base.mark_text(align="left", dx=4, color=INK_SECONDARY, font=FONT).encode(text=f"{value}:Q")
    return _style((bars + labels).properties(height=_height(len(frame), legend=bool(colour_by))))


def risk_chart(data: list, label: str) -> alt.Chart:
    frame = pd.DataFrame(data)
    frame["text"] = frame["level"] + " " + frame["risk"].astype(str)
    base = alt.Chart(frame).encode(
        y=alt.Y(f"{label}:N", sort=_order(frame, label, "risk"), title=None),
        x=alt.X("risk:Q", title="Risk (0-100)", scale=alt.Scale(domain=[0, 100]),
                axis=alt.Axis(values=[0, 20, 40, 60, 80, 100])),
        tooltip=[label, "risk", "level", "findings"])
    bars = base.mark_bar(cornerRadiusEnd=4, height={"band": 0.62}).encode(
        color=alt.Color("level:N", title="Level", legend=alt.Legend(orient="bottom", columns=2), scale=alt.Scale(domain=["High", "Medium", "Low"],
                                                                    range=[LEVEL_COLOURS[k] for k in ("High", "Medium", "Low")])))
    labels = base.mark_text(align="left", dx=4, color=INK_SECONDARY, font=FONT).encode(text="text:N")
    return _style((bars + labels).properties(height=_height(len(frame), legend=True)))


def score_chart(score: float, grade: str) -> alt.Chart:
    """The quality score as a ring: the coloured part is the score out of 100, the grade under the number."""
    ring = pd.DataFrame({"part": ["score", "rest"], "value": [score, max(0.0, 100 - score)], "order": [0, 1]})
    arc = alt.Chart(ring).mark_arc(innerRadius=68, outerRadius=88, cornerRadius=4).encode(
        theta=alt.Theta("value:Q", stack=True), order=alt.Order("order:Q"),
        color=alt.Color("part:N", legend=None, scale=alt.Scale(domain=["score", "rest"],
                                                               range=[GRADE_COLOURS.get(grade, SERIES), TRACK])),
        tooltip=alt.value(None))
    number = alt.Chart(pd.DataFrame({"t": [f"{score:.0f}"]})).mark_text(
        fontSize=44, fontWeight=700, color=INK, dy=-8, font=FONT).encode(text="t:N")
    word = alt.Chart(pd.DataFrame({"t": [grade]})).mark_text(
        fontSize=15, fontWeight=600, color=GRADE_COLOURS.get(grade, INK_SECONDARY), dy=26, font=FONT).encode(text="t:N")
    return _style((arc + number + word).properties(width=200, height=200))


def spread_chart(rows: list, label: str, title: str, sort=None) -> alt.Chart:
    frame = pd.DataFrame(rows)
    return _style(alt.Chart(frame).mark_bar(color=SERIES, cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
        x=alt.X(f"{label}:N", title=title, sort=sort, axis=alt.Axis(labelAngle=-35, labelLimit=120)),
        y=alt.Y("count:Q", title="Rows", axis=alt.Axis(tickMinStep=1)),
        tooltip=[label, "count"]).properties(height=260))


# --------------------------------------------------------------------------- pages

def quality_page() -> None:
    header("Data quality", "The trusted RAN data as it is published: how many sites, where, and how much cleaning "
                           "the latest upload needed.")
    try:
        with st.spinner("Loading the published data…"):
            data = logic.quality_overview(api())
    except ApiError as error:
        return handle(error)
    figures([("Published sites", f"{data['sites_total']:,}")]
            + [(status, f"{data['sites_by_status'][status]:,}") for status in logic.SITE_STATUSES])
    with panel("Published sites by region"):
        if data["sites_total"]:
            st.altair_chart(bar_chart([{"region": r, "sites": n} for r, n in data["sites_by_region"].items()],
                                      "region", "sites", "Sites", ["region", "sites"]), width="stretch")
        else:
            empty("No site is published yet. Sites appear here after an upload is checked, corrected and published.")
    if "runs" not in data:
        st.caption("Validation runs and publications are shown to engineers, analysts and auditors.")
        return
    publication = data["publication"]
    if publication:
        st.subheader(f"Latest publication (#{publication['publication_id']}): before and after cleaning")
        m = publication["metrics"]
        figures([("Completeness", f"{m['completeness_after_pct']:.2f}%",
                  f"{m['completeness_after_pct'] - m['completeness_before_pct']:+.2f} pts"),
                 ("Duplicate sites", m["duplicate_sites_after"],
                  m["duplicate_sites_after"] - m["duplicate_sites_before"], "inverse"),
                 ("Issues left after corrections", m["issues_after_corrections"],
                  m["issues_after_corrections"] - m["issues_before"], "inverse"),
                 ("Records published", f"{publication['records_published']:,}")],
                helps={"Completeness": "Share of mandatory fields filled; the change is against the upload before cleaning.",
                       "Records published": "Records that passed the quality gate and were sealed."})
        st.caption(f"{publication['records_held_back']:,} records held back: a blocking issue, or linked to a "
                   "record that had one.")
    st.subheader("Latest validation runs")
    table(data["runs"], ["run_id", "batch_id", "kind", "issue_count", "corrections_applied", "started_by", "as_of"],
          empty_text="No validation run yet. An engineer starts one after an upload.")
    if api().can("data:export"):
        with panel("Exports (CSV)", EXPORT_NOTE):
            row = st.container(horizontal=True, wrap=True, gap="small")
            with row:
                export_button("published sites", "/exports/sites", "sites")
                export_button("equipment", "/exports/equipment", "equipment")
                if data["runs"]:
                    run_id = data["runs"][0]["run_id"]
                    export_button(f"issues of run {run_id}", "/exports/validation-issues",
                                  f"validation_issues_run{run_id}", run_id=run_id)


def anomalies_page() -> None:
    header("Anomalies and site risk", "Valid-looking but suspicious changes between an upload and the trusted data. "
                                      "A finding is a lead to check, not proof of a mistake or of misconduct.")
    try:
        with st.spinner("Loading the anomaly runs…"):
            runs = api().get("/anomalies/runs", limit=50)
    except ApiError as error:
        return handle(error)
    if not runs:
        empty("No anomaly run yet. An engineer starts one after an upload (POST /anomalies/runs).")
        return
    labels = {r["run_id"]: f"Run {r['run_id']}, upload {r['batch_id']}: {r['anomaly_count']} findings, "
                           f"{logic.local_time(r['started_at'])}" for r in runs}
    run_id = st.selectbox("Run", list(labels), format_func=labels.get, help="The newest run is first.")
    try:
        with st.spinner("Loading the run's findings…"):
            data = logic.anomaly_view(api(), run_id)
    except ApiError as error:
        return handle(error)
    run = data["run"]
    figures([("Findings", run["anomaly_count"]), ("Sites at high risk", run["sites_high"]),
             ("Medium", run["sites_medium"]), ("Low", run["sites_low"]), ("Whole-upload alerts", run["batch_flags"])],
            helps={"Whole-upload alerts": "Patterns across the whole upload rather than one site, such as many sites "
                                          "changing at once."})
    left, right = st.columns(2)
    if data["by_detector"]:
        with left, panel("Findings by detector"):
            st.altair_chart(bar_chart([{**d, "label": f"{d['detector']} {d['name']}"} for d in data["by_detector"]],
                                      "label", "findings", "Findings", ["detector", "name", "findings"]),
                            width="stretch")
    if data["risks"]:
        with right, panel("Sites with the highest risk", "Risk from 0 to 100, from every finding on the site."):
            st.altair_chart(risk_chart(data["risks"][:12], "site_id"), width="stretch")
    risk_tab, findings_tab = st.tabs([f"Site risk ({len(data['risks'])})", f"Findings ({len(data['findings'])})"])
    with risk_tab:
        table(data["risks"], ["site_id", "risk", "level", "findings", "detectors"],
              empty_text="Site risk is shown to roles that may read it.")
    with findings_tab:
        detectors = sorted({f["detector_id"] for f in data["findings"]})
        chosen = st.multiselect("Detectors", detectors, default=detectors)
        shown = [f for f in data["findings"] if f["detector_id"] in chosen]
        table(shown, ["anomaly_id", "detector_id", "detector_name", "score", "site_id", "table_name", "record_id",
                      "message", "status", "triaged_by"], empty_text="No finding for the chosen detectors.")
    if api().can("data:export"):
        with panel("Export (CSV)", EXPORT_NOTE):
            export_button(f"findings of run {run_id}", "/exports/anomalies", f"anomalies_run{run_id}", run_id=run_id)
    if api().can("anomalies:run"):
        triage_form("an anomaly", "/anomalies/{}/triage")


def security_page() -> None:
    header("Security", "Patterns in the tamper-evident audit log, next to the alerts of the network sensor (Suricata). "
                       "Visible to Admins and Auditors only; only an Auditor may confirm or dismiss a finding, and "
                       "never one about themselves.")
    actions = st.container(horizontal=True, wrap=True, gap="small")
    if actions.button("Analyse the audit log now", icon=":material/manage_search:",
                      help="Looks for the security patterns in the events since the last analysis."):
        try:
            with st.spinner("Analysing the audit log…"):
                result = api().post("/security/analyse")
            st.success(f"{result['events_analysed']:,} events analysed, {result['new_findings']} new finding(s).",
                       icon=":material/check_circle:")
        except ApiError as error:
            handle(error)
    if api().can("audit:verify_chain") and actions.button(
            "Verify the audit chain now", icon=":material/verified:",
            help="Recomputes every link of the audit chain and compares it with the anchor kept outside the database."):
        verify_chain()
    try:
        with st.spinner("Loading the security findings…"):
            data = logic.security_view(api())
    except ApiError as error:
        return handle(error)
    figures([("Open findings", data["open"]),
             ("Open network alerts", data["network_open"]),
             ("Users at high risk", sum(1 for r in data["risks"] if r["level"] == "High")),
             ("Users with findings", len(data["risks"]))])
    left, right = st.columns(2)
    if data["risks"]:
        with left, panel("User risk (last 30 days)"):
            st.altair_chart(risk_chart(data["risks"], "username"), width="stretch")
    if data["by_detector"]:
        with right, panel("Findings by detector", "False positives are left out."):
            st.altair_chart(bar_chart([{**d, "label": f"{d['detector']} {d['name']}"} for d in data["by_detector"]],
                                      "label", "findings", "Findings", ["detector", "name", "findings"]),
                            width="stretch")
    names = [f"Findings ({len(data['findings'])})", "Recent warnings"] + (["Integrity checks"] if "checks" in data else [])
    tabs = st.tabs(names)
    with tabs[0]:
        left, right = st.columns(2)
        status = left.selectbox("Status", ["all", "open", "confirmed", "false_positive"],
                                format_func=lambda s: s.replace("_", " ").capitalize())
        source = right.selectbox("Source", ["all", *logic.SOURCES.values()],
                                 format_func=lambda s: "Network and audit log" if s == "all" else s)
        shown = [f for f in data["findings"] if (status == "all" or f["status"] == status)
                 and (source == "all" or f["source"] == source)]
        table(shown, ["finding_id", "source", "detector_id", "detector_name", "subject", "score", "occurred_at",
                      "message", "status", "triaged_by"], empty_text="No finding with this status and source.")
    with tabs[1]:
        table(data["events"], ["event_id", "occurred_at", "severity", "event_type", "username", "message"],
              empty_text="No warning in the audit log.")
    if "checks" in data:
        with tabs[2]:
            st.caption("Every published record against its seal, every hour.")
            table(data["checks"], ["check_id", "checked_at", "started_by", "records_checked", "verified", "mismatched",
                                   "unsealed", "missing", "clean"], empty_text="No integrity check has run yet.")
    if api().can("security_findings:triage"):
        triage_form("a security finding", "/security/findings/{}/triage")


def guard_page() -> None:
    header("Blocked files", "Files that RAN Guard blocked or warned about on the company's computers, as each computer "
                            "reported them to the audit chain. Visible to Admins and Auditors only.")
    try:
        with st.spinner("Loading the RAN Guard reports…"):
            data = logic.guard_view(api())
    except ApiError as error:
        return handle(error)
    figures([("Blocked today", data["blocked_today"]), ("Blocked in the last 7 days", data["blocked_week"]),
             ("Computers reporting", data["computers"])],
            {"Blocked today": "Bahrain calendar day. Warnings are not counted.",
             "Computers reporting": "Every computer that sent at least one report, blocked or warning."})
    st.caption("File names are never collected (PDPL): a report holds only the file's fingerprint (SHA-256), its real "
               "type, its extension, the verdict and the reasons.")
    if not data["reports"]:
        empty("No RAN Guard report yet. Reports appear here when an enrolled computer blocks or warns about a file.")
        return
    columns = ["occurred_at", "computer", "verdict", "real_type", "extension", "reasons", "fingerprint"]
    shown = table(data["reports"], columns, key="guard-reports", on_select="rerun", selection_mode="single-row",
                  column_config={"occurred_at": "Time", "fingerprint": st.column_config.TextColumn(
                      "Fingerprint", help="The first 12 characters of the SHA-256. Select a row for the full value.")})
    selected = shown.selection.rows if shown else []
    if selected:
        report = data["reports"][selected[0]]
        st.caption(f"Full SHA-256 fingerprint of the file reported by {logic.neutralise(report['computer'])}:")
        st.code(report["fingerprint"], language=None)


def verify_chain() -> None:
    try:
        with st.spinner("Verifying the audit chain…"):
            result = api().post("/audit/verify-chain")
    except ApiError as error:
        return handle(error)
    if result["valid"]:
        st.success(f"Chain intact: {result['events_checked']:,} events, anchored at event "
                   f"{result['anchored_event_id']}.", icon=":material/verified:")
    elif result["problem"] == "anchor_file_damaged":
        st.error(f"The anchor file has an unreadable line (line {result['anchor_file_line']}). The events "
                 f"themselves are intact; keep a copy of the file as evidence, then remove that line.",
                 icon=":material/error:")
    else:
        st.error(f"Chain broken ({result['problem']}) at event {result['first_bad_event_id']}.", icon=":material/error:")


# --------------------------------------------------------------------------- check a sheet

def sheet_page() -> None:
    header("Check a sheet", "Any site sheet, as it is. The file goes only to the API, which checks it against the "
                            "sheet rules, analyses every column and keeps nothing: no copy, and no value from it in "
                            "the log.")
    with st.container(border=True):
        upload = st.file_uploader("Sheet to check", type=["xlsx", "csv"],
                                  help="One Excel (.xlsx) or CSV file, any name and layout, at most 20 MB. Macros, "
                                       "oversized files and other file types are refused.")
        if upload is not None and st.button("Check the sheet", type="primary", icon=":material/fact_check:"):
            try:
                with st.spinner("Checking and analysing the sheet…"):
                    result = api().post_file("/sheets/check", upload.name, upload.getvalue())
            except ApiError as error:
                return handle(error)
            st.session_state["sheet_check"] = (upload.file_id, result)
    if upload is None:
        st.session_state.pop("sheet_check", None)          # the result goes when the file is removed
        return
    saved = st.session_state.get("sheet_check")
    if saved and saved[0] == upload.file_id:                # never the result of another file
        sheet_result(saved[1])


def score_panel(result: dict, analysis: dict) -> None:
    quality = analysis["quality"]
    with st.container(border=True):
        st.subheader("Quality score")
        ring, parts = st.columns([1, 2], vertical_alignment="center")
        ring.altair_chart(score_chart(quality["score"], quality["grade"]), width="content")
        with parts:
            st.text(f"{result['rows']:,} rows, {result['columns']} columns ({result['recognised']} recognised by the "
                    "sheet rules)")
            for part in quality["parts"]:
                st.progress(min(1.0, part["value"] / 100),
                            text=f"{part['name'].capitalize()}: {part['value']:.1f}%  ({logic.SCORE_PARTS[part['name']]})")
            st.caption("Weights: " + ", ".join(f"{p['name']} {p['weight']:.0%}" for p in quality["parts"])
                       + ". Good is 90 or more, Fair 75 or more.")
        if quality.get("capped"):
            st.warning(f"Graded Fair, not Good: the sheet has {result['by_severity']['High']:,} High problem(s). "
                       "Fix those before the data goes on.", icon=":material/warning:")


def problems_tab(result: dict, view: dict) -> None:
    if not result["issues_total"]:
        st.success(f"No problem found by the {len(result['rules'])} rules that ran.", icon=":material/check_circle:")
        return
    with panel("Problems by rule"):
        st.altair_chart(bar_chart(view["per_rule"], "label", "problems", "Problems",
                                  ["label", "severity", "problems"], colour_by="severity"), width="stretch")
    st.caption("Row = the row number Excel shows. Review = two fields disagree; confirm what they mean with the data "
               "owner before calling it an error.")
    chosen = st.multiselect("Severity", view["severities"], default=view["severities"])
    table([i for i in result["issues"] if i["severity"] in chosen],
          ["row", "site", "rule_id", "severity", "column", "value", "problem"],
          empty_text="No problem with the chosen severities.")
    if view["not_shown"]:
        st.caption(f"The first {len(result['issues']):,} problems are listed (most severe first); "
                   f"{view['not_shown']:,} more are counted above. For the full list as an Excel report, run "
                   "`python -m tools.check_site_sheet` on the file.")


def columns_tab(analysis: dict) -> None:
    kinds = ", ".join(f"{n} {logic.KINDS[k].lower()}" for k, n in analysis["kinds"].items())
    st.caption(f"What each column holds, how full it is and its range. Columns: {kinds}.")
    st.dataframe(logic.column_table(analysis), hide_index=True, width="stretch", column_config={
        "column": "Column", "holds": "Holds", "empty": "Empty", "lowest": "Lowest", "median": "Median",
        "highest": "Highest", "far_out": "Far-out values",
        "filled_pct": st.column_config.ProgressColumn("Filled", min_value=0, max_value=100, format="%.1f%%"),
        "different_values": st.column_config.NumberColumn("Different values")})


def distributions_tab(analysis: dict) -> None:
    columns = [c for c in analysis["columns"] if c["kind"] != "empty"]
    if not columns:
        st.caption("Every column is empty.")
        return
    names = {i: f"{logic.neutralise(c['name'])} ({logic.KINDS[c['kind']].lower()})" for i, c in enumerate(columns)}
    first_number = next((i for i, c in enumerate(columns) if c["kind"] == "number"), 0)   # open on a chart
    column = columns[st.selectbox("Column", list(names), index=first_number, format_func=names.get)]
    spread = logic.distribution(column)
    if column["kind"] == "number":
        s = column["stats"]
        figures([("Lowest", f"{s['min']:,.4g}"), ("Median", f"{s['median']:,.4g}"), ("Highest", f"{s['max']:,.4g}"),
                 ("Mean", f"{s['mean']:,.4g}"), ("Spread (sd)", f"{s['std']:,.4g}"), ("Far-out values", column["outliers"])],
                helps={"Spread (sd)": "Standard deviation: how far values usually are from the mean.",
                       "Far-out values": "Below Q1 - 3 IQR or above Q3 + 3 IQR (Tukey's far-out fences)."})
        st.altair_chart(spread_chart(spread["rows"], "range", "Value range", sort=None), width="stretch")
    elif column["kind"] == "date":
        figures([("Earliest", column["earliest"]), ("Latest", column["latest"]), ("Months", len(column["timeline"]))])
        st.altair_chart(spread_chart(spread["rows"], "period", "Month"), width="stretch")
    elif spread["rows"]:
        figures([("Filled", f"{column['filled']:,}"), ("Different values", f"{column['distinct']:,}")])
        st.altair_chart(bar_chart(spread["rows"], "value", "count", "Rows", ["value", "count"]), width="stretch")
    else:
        figures([("Filled", f"{column['filled']:,}"), ("Different values", f"{column['distinct']:,}")])
        st.caption("Nearly every value is different, as in a name or ID column, so there are no frequent values to show.")


def repeats_tab(analysis: dict) -> None:
    with panel("Values far from the rest", "Below the lower quartile, or above the upper one, by more than three "
                                           "times the spread of the middle half. Leads to check, not errors."):
        table(analysis["outliers"], ["row", "column", "value", "side", "limit"],
              empty_text="No value is far from the rest of its column.")
        if analysis["outliers_total"] > len(analysis["outliers"]):
            st.caption(f"The {len(analysis['outliers'])} furthest out of {analysis['outliers_total']:,} are listed.")
    with panel("Repeated rows", "A row with the same value in every cell as an earlier row."):
        table(analysis["duplicate_examples"], ["row", "same_as"], empty_text="No row repeats another.")
        if analysis["duplicate_rows"] > len(analysis["duplicate_examples"]):
            st.caption(f"{analysis['duplicate_rows']:,} repeated rows in all; the first "
                       f"{len(analysis['duplicate_examples'])} are listed.")
    with panel("Repeated identifiers", "A column where nearly every value is different, as an ID column is, but a "
                                       "few values appear more than once."):
        table(logic.repeated_identifier_rows(analysis), ["column", "value", "rows"],
              empty_text="No identifier column has a repeated value.")


def rules_tab(result: dict, view: dict) -> None:
    st.caption(f"Rules: `sheet_rules.yaml` version {result['rules_version']} (SHA-256 {result['rules_sha256'][:12]}).")
    table(result["rules"], ["rule_id", "name", "dimension", "severity", "issues", "action"])
    if view["skipped"]:
        st.subheader("Rules skipped (their columns are not in this sheet)")
        table(view["skipped"], ["rule_id", "name", "missing_columns"])


def sheet_result(result: dict) -> None:
    view = logic.sheet_view(result)
    analysis = result.get("analysis")
    if analysis:
        score_panel(result, analysis)
    else:
        st.text(f"{result['rows']:,} rows, {result['columns']} columns ({result['recognised']} recognised by the rules)")
    items = [("Problems", f"{result['issues_total']:,}")] + [
        (severity, f"{result['by_severity'].get(severity, 0):,}") for severity in logic.SEVERITIES]
    if analysis:
        items += [("Far-out values", f"{analysis['outliers_total']:,}"),
                  ("Repeated rows", f"{analysis['duplicate_rows']:,}")]
    figures(items, helps={"Review": "Two fields disagree: confirm what they mean with the data owner.",
                          "Far-out values": "Numbers far outside the usual range of their column.",
                          "Repeated rows": "Rows with the same value in every cell as an earlier row."})
    names = ["Problems", "Columns", "Distributions", "Repeats and outliers", "Rules"] if analysis else ["Problems", "Rules"]
    tabs = dict(zip(names, st.tabs(names)))
    with tabs["Problems"]:
        problems_tab(result, view)
    if analysis:
        with tabs["Columns"]:
            columns_tab(analysis)
        with tabs["Distributions"]:
            distributions_tab(analysis)
        with tabs["Repeats and outliers"]:
            repeats_tab(analysis)
    with tabs["Rules"]:
        rules_tab(result, view)


# --------------------------------------------------------------------------- actions

def export_button(label: str, path: str, name: str, **params) -> None:
    """Ask the API for a CSV, then offer it once. The file is not kept: any other click removes it."""
    key = "export-" + name
    if not st.button(f"Prepare {label}", key=key, icon=":material/description:",
                     help="The API makes the file (masked and logged); then a download button appears."):
        return
    try:
        with st.spinner("Preparing the file…"):
            data = api().download(path, **params)
    except ApiError as error:
        return handle(error)
    st.download_button(f"Download {label}", data, file_name=f"{name}_{date.today().isoformat()}.csv",
                       mime="text/csv", on_click="ignore", key=key + "-file", type="primary",
                       icon=":material/download:")


def triage_form(kind: str, path: str) -> None:
    with st.expander(f"Review {kind}", icon=":material/rate_review:"):
        with st.form(f"triage-{kind}", clear_on_submit=True, border=False):
            item_id = st.number_input("ID", min_value=1, step=1, help="The ID from the first column of the table above.")
            decision = st.selectbox("Decision", ["confirmed", "false_positive", "open"],
                                    format_func=lambda s: s.replace("_", " ").capitalize())
            note = st.text_area("Note (what you checked)", max_chars=1000,
                                placeholder="What you compared, and with which source.")
            if st.form_submit_button("Save decision", type="primary", icon=":material/save:"):
                try:
                    api().post(path.format(int(item_id)), {"status": decision, "note": note})
                    st.success("Decision saved and logged.", icon=":material/check_circle:")
                except ApiError as error:
                    handle(error)
