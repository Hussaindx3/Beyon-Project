"""Dashboard pages (Streamlit). Data comes from dashboard.logic, which calls the API as the user.

Display rules:
* everything is shown with st.metric, st.dataframe or Altair charts, never as raw HTML, so
  text from the data (site names, notes, messages) cannot inject markup or scripts;
* text that a spreadsheet would treat as a formula is neutralised before it is shown, and
  table downloads are switched off (client.disableDataExport): files come only from the API's
  exports, which are masked for every role, neutralised and logged;
* charts: one series in one colour; risk levels in the fixed status colours, always with the
  level written next to the bar (colour never carries meaning alone).
"""
from datetime import date

import altair as alt
import pandas as pd
import streamlit as st

from dashboard import logic
from dashboard.client import ApiError, NotAllowed, SessionExpired

SERIES = "#2a78d6"                                                  # categorical slot 1 (blue)
INK_SECONDARY = "#52514e"
LEVEL_COLOURS = {"High": "#d03b3b", "Medium": "#fab219", "Low": "#0ca30c"}   # status: critical, warning, good
EXPORT_NOTE = ("Files are made by the API: always masked (coordinates to about 1 km, serial numbers as ****1234), "
               "formula text neutralised, and every export is logged.")


def api():
    return st.session_state["api"]


def handle(error: ApiError) -> None:
    """Show an API refusal; an expired session sends the user back to sign in."""
    if isinstance(error, SessionExpired):
        st.session_state.pop("api", None)
        st.warning("Your session has ended (tokens last 15 minutes). Please sign in again.")
        st.stop()
    if isinstance(error, NotAllowed):
        st.error("Your role may not see this.")
    else:
        st.error(error.detail)


# --------------------------------------------------------------------------- charts

def _height(count: int) -> int:
    return 36 * count + 40                          # room for every label plus the axis


def _order(frame: pd.DataFrame, label: str, value: str) -> list:
    """One explicit order for both layers (largest first), so bars and labels share one axis."""
    return list(frame.sort_values([value, label], ascending=[False, True])[label])


def bar_chart(data: list, label: str, value: str, axis_title: str, tooltip: list) -> alt.Chart:
    frame = pd.DataFrame(data)
    base = alt.Chart(frame).encode(
        y=alt.Y(f"{label}:N", sort=_order(frame, label, value), title=None, axis=alt.Axis(labelLimit=260)),
        x=alt.X(f"{value}:Q", title=axis_title, axis=alt.Axis(tickMinStep=1, tickCount=6, grid=True)),
        tooltip=tooltip)
    bars = base.mark_bar(color=SERIES, cornerRadiusEnd=4, height={"band": 0.6})
    labels = base.mark_text(align="left", dx=4, color=INK_SECONDARY).encode(text=f"{value}:Q")
    return (bars + labels).properties(height=_height(len(frame)))


def risk_chart(data: list, label: str) -> alt.Chart:
    frame = pd.DataFrame(data)
    frame["text"] = frame["level"] + " " + frame["risk"].astype(str)
    base = alt.Chart(frame).encode(
        y=alt.Y(f"{label}:N", sort=_order(frame, label, "risk"), title=None),
        x=alt.X("risk:Q", title="Risk (0-100)", scale=alt.Scale(domain=[0, 100]),
                axis=alt.Axis(values=[0, 20, 40, 60, 80, 100])),
        tooltip=[label, "risk", "level", "findings"])
    bars = base.mark_bar(cornerRadiusEnd=4, height={"band": 0.6}).encode(
        color=alt.Color("level:N", title="Level", scale=alt.Scale(domain=list(LEVEL_COLOURS),
                                                                    range=list(LEVEL_COLOURS.values()))))
    labels = base.mark_text(align="left", dx=4, color=INK_SECONDARY).encode(text="text:N")
    return (bars + labels).properties(height=_height(len(frame)))


def table(items: list, columns: list) -> None:
    if items:
        st.dataframe(logic.rows(items, columns), hide_index=True, width="stretch")
        if any(column in logic.TIME_COLUMNS for column in columns):
            st.caption("Times are Bahrain time.")
    else:
        st.caption("Nothing to show.")


# --------------------------------------------------------------------------- pages

def quality_page() -> None:
    st.title("Data quality")
    try:
        data = logic.quality_overview(api())
    except ApiError as error:
        return handle(error)
    cols = st.columns(4)
    cols[0].metric("Published sites", f"{data['sites_total']:,}")
    for column, status in zip(cols[1:], logic.SITE_STATUSES):
        column.metric(status, f"{data['sites_by_status'][status]:,}")
    if data["sites_total"]:
        st.subheader("Published sites by region")
        st.altair_chart(bar_chart([{"region": r, "sites": n} for r, n in data["sites_by_region"].items()],
                                  "region", "sites", "Sites", ["region", "sites"]), width="stretch")
    if "runs" not in data:
        st.caption("Validation runs and publications are shown to engineers, analysts and auditors.")
        return
    publication = data["publication"]
    if publication:
        st.subheader(f"Latest publication (#{publication['publication_id']}): before and after cleaning")
        m = publication["metrics"]
        cols = st.columns(4)
        cols[0].metric("Completeness", f"{m['completeness_after_pct']:.2f}%",
                       f"{m['completeness_after_pct'] - m['completeness_before_pct']:+.2f} pts")
        cols[1].metric("Duplicate sites", m["duplicate_sites_after"],
                       m["duplicate_sites_after"] - m["duplicate_sites_before"], delta_color="inverse")
        cols[2].metric("Issues left after corrections", m["issues_after_corrections"],
                       m["issues_after_corrections"] - m["issues_before"], delta_color="inverse")
        cols[3].metric("Records published", f"{publication['records_published']:,}")
        cols[3].caption(f"{publication['records_held_back']:,} held back (a blocking issue, or linked to a record "
                        "that had one)")
    st.subheader("Latest validation runs")
    table(data["runs"], ["run_id", "batch_id", "kind", "issue_count", "corrections_applied", "started_by", "as_of"])
    if api().can("data:export"):
        st.subheader("Exports (CSV)")
        st.caption(EXPORT_NOTE)
        cols = st.columns(3)
        with cols[0]:
            export_button("published sites", "/exports/sites", "sites")
        with cols[1]:
            export_button("equipment", "/exports/equipment", "equipment")
        if data["runs"]:
            run_id = data["runs"][0]["run_id"]
            with cols[2]:
                export_button(f"issues of run {run_id}", "/exports/validation-issues", f"validation_issues_run{run_id}",
                              run_id=run_id)


def anomalies_page() -> None:
    st.title("Anomalies and site risk")
    st.caption("Valid-looking but suspicious changes between an upload and the trusted data. A finding is a lead "
               "to check, not proof of a mistake or of misconduct.")
    try:
        runs = api().get("/anomalies/runs", limit=50)
    except ApiError as error:
        return handle(error)
    if not runs:
        st.info("No anomaly run yet. Start one with POST /anomalies/runs.")
        return
    labels = {r["run_id"]: f"Run {r['run_id']} · upload {r['batch_id']} · {r['anomaly_count']} findings · "
                           f"{logic.local_time(r['started_at'])}" for r in runs}
    run_id = st.selectbox("Run", list(labels), format_func=labels.get)
    try:
        data = logic.anomaly_view(api(), run_id)
    except ApiError as error:
        return handle(error)
    run = data["run"]
    cols = st.columns(5)
    cols[0].metric("Findings", run["anomaly_count"])
    cols[1].metric("Sites at high risk", run["sites_high"])
    cols[2].metric("Medium", run["sites_medium"])
    cols[3].metric("Low", run["sites_low"])
    cols[4].metric("Whole-upload alerts", run["batch_flags"])
    if data["by_detector"]:
        st.subheader("Findings by detector")
        st.altair_chart(bar_chart([{**d, "label": f"{d['detector']} {d['name']}"} for d in data["by_detector"]],
                                  "label", "findings", "Findings", ["detector", "name", "findings"]), width="stretch")
    if data["risks"]:
        st.subheader("Sites with the highest risk")
        top = data["risks"][:15]
        st.altair_chart(risk_chart(top, "site_id"), width="stretch")
        table(data["risks"], ["site_id", "risk", "level", "findings", "detectors"])
    st.subheader("Findings")
    detectors = sorted({f["detector_id"] for f in data["findings"]})
    chosen = st.multiselect("Detectors", detectors, default=detectors)
    shown = [f for f in data["findings"] if f["detector_id"] in chosen]
    table(shown, ["anomaly_id", "detector_id", "detector_name", "score", "site_id", "table_name", "record_id",
                  "message", "status", "triaged_by"])
    if api().can("data:export"):
        st.caption(EXPORT_NOTE)
        export_button(f"findings of run {run_id}", "/exports/anomalies", f"anomalies_run{run_id}", run_id=run_id)
    if api().can("anomalies:run"):
        triage_form("an anomaly", "/anomalies/{}/triage")


def security_page() -> None:
    st.title("Security")
    st.caption("Patterns in the tamper-evident audit log. Visible to Admins and Auditors only; only an Auditor "
               "may confirm or dismiss a finding, and never one about themselves.")
    if st.button("Analyse the audit log now"):
        try:
            result = api().post("/security/analyse")
            st.success(f"{result['events_analysed']:,} events analysed, {result['new_findings']} new finding(s).")
        except ApiError as error:
            handle(error)
    try:
        data = logic.security_view(api())
    except ApiError as error:
        return handle(error)
    cols = st.columns(3)
    cols[0].metric("Open findings", data["open"])
    cols[1].metric("Users at high risk", sum(1 for r in data["risks"] if r["level"] == "High"))
    cols[2].metric("Users with findings", len(data["risks"]))
    if data["risks"]:
        st.subheader("User risk (last 30 days)")
        st.altair_chart(risk_chart(data["risks"], "username"), width="stretch")
    if data["by_detector"]:
        st.subheader("Findings by detector")
        st.altair_chart(bar_chart([{**d, "label": f"{d['detector']} {d['name']}"} for d in data["by_detector"]],
                                  "label", "findings", "Findings", ["detector", "name", "findings"]), width="stretch")
    st.subheader("Findings")
    status = st.selectbox("Status", ["all", "open", "confirmed", "false_positive"])
    shown = [f for f in data["findings"] if status == "all" or f["status"] == status]
    table(shown, ["finding_id", "detector_id", "detector_name", "subject", "score", "occurred_at", "message",
                  "status", "triaged_by"])
    if api().can("security_findings:triage"):
        triage_form("a security finding", "/security/findings/{}/triage")
    if "checks" in data:
        st.subheader("Integrity checks")
        table(data["checks"], ["check_id", "checked_at", "started_by", "records_checked", "verified", "mismatched",
                               "unsealed", "missing", "clean"])
    st.subheader("Recent warnings")
    table(data["events"], ["event_id", "occurred_at", "severity", "event_type", "username", "message"])
    if api().can("audit:verify_chain") and st.button("Verify the audit chain now"):
        try:
            result = api().post("/audit/verify-chain")
            if result["valid"]:
                st.success(f"Chain intact: {result['events_checked']:,} events, anchored at event "
                           f"{result['anchored_event_id']}.")
            elif result["problem"] == "anchor_file_damaged":
                st.error(f"The anchor file has an unreadable line (line {result['anchor_file_line']}). The events "
                         f"themselves are intact; keep a copy of the file as evidence, then remove that line.")
            else:
                st.error(f"Chain broken ({result['problem']}) at event {result['first_bad_event_id']}.")
        except ApiError as error:
            handle(error)


def sheet_page() -> None:
    st.title("Check a sheet")
    st.caption("Any site sheet, as it is: one Excel (.xlsx) or CSV file, any name and layout, at most 20 MB. "
               "The file goes only to the API, which checks it against the sheet rules and keeps nothing "
               "(no copy, and no value from it in the log). Macros, oversized files and other file types are refused.")
    upload = st.file_uploader("Sheet to check", type=["xlsx", "csv"])
    if upload is None:
        st.session_state.pop("sheet_check", None)          # the result goes when the file is removed
        return
    if st.button("Check the sheet", type="primary"):
        try:
            result = api().post_file("/sheets/check", upload.name, upload.getvalue())
        except ApiError as error:
            return handle(error)
        st.session_state["sheet_check"] = (upload.file_id, result)
    saved = st.session_state.get("sheet_check")
    if saved and saved[0] == upload.file_id:                # never the result of another file
        sheet_result(saved[1])


def sheet_result(result: dict) -> None:
    view = logic.sheet_view(result)
    st.text(f"{result['rows']:,} rows, {result['columns']} columns ({result['recognised']} recognised by the rules)")
    cols = st.columns(5)
    cols[0].metric("Problems", f"{result['issues_total']:,}")
    for column, severity in zip(cols[1:], logic.SEVERITIES):
        column.metric(severity, f"{result['by_severity'].get(severity, 0):,}")
    st.caption("Review = two fields disagree; confirm what they mean with the data owner before calling it an error. "
               f"Rules: `sheet_rules.yaml` version {result['rules_version']} (SHA-256 {result['rules_sha256'][:12]}).")
    if not result["issues_total"]:
        st.success(f"No problem found by the {len(result['rules'])} rules that ran.")
    if view["per_rule"]:
        st.subheader("Problems by rule")
        st.altair_chart(bar_chart(view["per_rule"], "label", "problems", "Problems",
                                  ["rule_id", "severity", "problems"]), width="stretch")
    st.subheader("Rules")
    table(result["rules"], ["rule_id", "name", "dimension", "severity", "issues", "action"])
    if view["skipped"]:
        st.subheader("Rules skipped (their columns are not in this sheet)")
        table(view["skipped"], ["rule_id", "name", "missing_columns"])
    if not result["issues"]:
        return
    st.subheader("Problems (row = the row number Excel shows)")
    chosen = st.multiselect("Severity", view["severities"], default=view["severities"])
    table([i for i in result["issues"] if i["severity"] in chosen],
          ["row", "site", "rule_id", "severity", "column", "value", "problem"])
    if view["not_shown"]:
        st.caption(f"The first {len(result['issues']):,} problems are listed (most severe first); "
                   f"{view['not_shown']:,} more are counted above. For the full list as an Excel report, run "
                   "`python -m tools.check_site_sheet` on the file.")


def export_button(label: str, path: str, name: str, **params) -> None:
    """Ask the API for a CSV, then offer it once. The file is not kept: any other click removes it."""
    key = "export-" + name
    if not st.button(f"Prepare {label}", key=key):
        return
    try:
        data = api().download(path, **params)
    except ApiError as error:
        return handle(error)
    st.download_button(f"Download {label}", data, file_name=f"{name}_{date.today().isoformat()}.csv",
                       mime="text/csv", on_click="ignore", key=key + "-file", type="primary")


def triage_form(kind: str, path: str) -> None:
    with st.expander(f"Review {kind}"):
        with st.form(f"triage-{kind}", clear_on_submit=True):
            item_id = st.number_input("ID", min_value=1, step=1)
            decision = st.selectbox("Decision", ["confirmed", "false_positive", "open"])
            note = st.text_area("Note (what you checked)", max_chars=1000)
            if st.form_submit_button("Save decision"):
                try:
                    api().post(path.format(int(item_id)), {"status": decision, "note": note})
                    st.success("Saved and logged.")
                except ApiError as error:
                    handle(error)
