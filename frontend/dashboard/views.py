"""Dashboard pages (Streamlit). Data comes from dashboard.logic, which calls the API as the user.

Display rules:
* everything is shown with st.metric, st.dataframe, st.progress, Altair charts or the site map (pydeck),
  never as raw HTML, so text from the data (site names, notes, messages, column names of an uploaded
  sheet) cannot inject markup or scripts; the map's labels are plain text ("text", never "html"); the
  look comes from the design tokens in .streamlit/config.toml only;
* text that a spreadsheet would treat as a formula is neutralised before it is shown, and
  table downloads are switched off (client.disableDataExport): files come only from the API's
  exports, which are masked for every role, neutralised and logged;
* charts: one series in one colour; levels and severities in the fixed status colours, always with
  the level written next to the bar or in the cell (colour never carries meaning alone).

Shared components (one look everywhere): header() for every page title (with the company's logo at the top
right, DC-67), figures() for every row of numbers, panel() for every chart, table() for every table, empty() for
every "nothing yet" message.
Buttons: one primary action per panel or form (type="primary"), the others secondary, Sign out tertiary.
"""
from datetime import date, datetime, timezone
from pathlib import Path

import altair as alt
import pandas as pd
import pydeck as pdk
import streamlit as st

from dashboard import logic
from dashboard.client import WORK_TIMEOUT_SECONDS, ApiError, NotAllowed, SessionExpired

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
COMPANY = "Batelco by Beyon"
COMPANY_LOGO = str(Path(__file__).with_name("batelco_by_beyon.png"))   # the company's logo as the student received it,
#                                                                       cropped, with rounded corners (DC-67)
EXPORT_NOTE = ("Files are made by the API: always masked (coordinates to about 1 km, serial numbers as ****1234), "
               "formula text neutralised, and every export is logged.")


def api():
    return st.session_state["api"]


def handle(error: ApiError) -> None:
    """Show an API refusal; an expired session sends the user back to sign in."""
    if isinstance(error, SessionExpired):
        st.session_state.pop("api", None)
        st.warning("Your session has ended (a sign-in lasts one hour). Sign in again to continue.",
                   icon=":material/schedule:")
        st.stop()
    if isinstance(error, NotAllowed):
        st.error("Your role may not see or do this.", icon=":material/block:")
    else:
        st.error(error.detail, icon=":material/error:")


# --------------------------------------------------------------------------- shared components

def company_logo(where=st) -> None:
    """The company's logo, a picture served by the dashboard itself (no address outside the lab)."""
    where.image(COMPANY_LOGO, width=150, alt=COMPANY)


def header(title: str, about: str) -> None:
    """The page's title with the company's logo at the top right (DC-67), then one plain sentence. The title row does
    not wrap, so the logo stays at the top right on a phone too, and the sentence keeps the page's full width."""
    row = st.container(horizontal=True, wrap=False, vertical_alignment="center", gap="medium")
    row.container(width="stretch").title(title)
    company_logo(row)
    st.caption(about)


def figures(items: list, helps: dict | None = None, notes: dict | None = None) -> None:
    """A row of figures in bordered tiles that wraps on narrow screens.
    Each item is (label, value) or (label, value, delta) or (label, value, delta, delta colour). A note is one plain
    sentence shown under the figure's number, in the same tile (Home, DC-60)."""
    row = st.container(horizontal=True, wrap=True, gap="small")
    for item in items:
        label, value, *rest = item
        delta = rest[0] if rest else None
        colour = rest[1] if len(rest) > 1 else "normal"     # a 3-item tile once got None here (21 Oct)
        note = (notes or {}).get(label)
        tile = row.container(border=True, width="stretch") if note else row
        tile.metric(label, value, delta, delta_color=colour, border=not note, help=(helps or {}).get(label),
                    width="stretch")
        if note:
            tile.caption(note)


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


LIVE_TITLES = {"security": "Newest warnings, live", "audit": "Newest events, live"}
LIVE_COLUMNS = ["event_id", "occurred_at", "severity", "event_type", "username", "message"]


def live_switch(source: str, label: str) -> None:
    """A switch that keeps a panel of the newest events up to date (DC-43). Off by default: an open page reads
    nothing in the background unless someone turns it on, and turning it off forgets what was seen."""
    key = f"live-{source}"
    if st.toggle(label, key=key, help=f"Reads the newest events again every {logic.LIVE_SECONDS} seconds while it "
                                      "is on; only this panel changes, the rest of the page stays as it is."):
        live_panel(source)
    else:
        st.session_state.pop(f"{key}-seen", None)


@st.fragment(run_every=logic.LIVE_SECONDS)
def live_panel(source: str) -> None:
    """Drawn again on its own every LIVE_SECONDS seconds (a Streamlit fragment), as the signed-in user."""
    if "api" not in st.session_state:                       # signed out meanwhile: back to the sign-in form
        st.rerun()
    seen = f"live-{source}-seen"
    try:
        live = logic.live_view(api(), source, st.session_state.get(seen))
    except SessionExpired:
        st.session_state.pop("api", None)
        st.rerun()                                          # the whole page, which then asks to sign in again
    except ApiError as error:
        return handle(error)
    if seen not in st.session_state:
        st.session_state[seen] = live["newest_id"]
    with panel(LIVE_TITLES[source], f"Read at {live['read_at']} (Bahrain time), again every "
                                    f"{logic.LIVE_SECONDS} seconds."):
        figures([("New since switched on", live["new"])])
        table(live["events"], LIVE_COLUMNS, empty_text="No event yet.")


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

ROW = 34                  # height of one bar and its label
AXIS_ROOM = 72            # the x axis, its labels and title, with Streamlit's paddings
LEGEND_ROOM = 56          # a legend under the chart: its title and padding ...
LEGEND_ROW = 17           # ... and each row of two entries


def _height(count: int, legend_entries: int = 0) -> int:
    """The chart's whole height. Streamlit fits the axis and the legend inside the height a chart asks for
    (its theme's autosize "fit"), so they are added here: with 34 px for the axis and a legend, two users got
    a plot 15 px high and their names were drawn on top of each other (DC-58)."""
    rows = -(-legend_entries // 2)                       # the legends are two entries wide
    return ROW * count + AXIS_ROOM + (LEGEND_ROOM + LEGEND_ROW * rows if legend_entries else 0)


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
    entries = len(set(frame[colour_by])) if colour_by else 0
    return _style((bars + labels).properties(height=_height(len(frame), legend_entries=entries)))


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
    return _style((bars + labels).properties(height=_height(len(frame), legend_entries=3)))   # High, Medium, Low


def score_chart(score: float, grade: str, decimals: int = 0) -> alt.Chart:
    """The quality score as a ring: the coloured part is the score out of 100, the grade under the number.
    A run's score is shown with one decimal, and every score is cut down, never rounded up (logic.score_text):
    99.6 must not read as 100 next to a "Fair" grade."""
    ring = pd.DataFrame({"part": ["score", "rest"], "value": [score, max(0.0, 100 - score)], "order": [0, 1]})
    arc = alt.Chart(ring).mark_arc(innerRadius=68, outerRadius=88, cornerRadius=4).encode(
        theta=alt.Theta("value:Q", stack=True), order=alt.Order("order:Q"),
        color=alt.Color("part:N", legend=None, scale=alt.Scale(domain=["score", "rest"],
                                                               range=[GRADE_COLOURS.get(grade, SERIES), TRACK])),
        tooltip=alt.value(None))
    number = alt.Chart(pd.DataFrame({"t": [logic.score_text(score, decimals)]})).mark_text(
        fontSize=44 if decimals == 0 else 38, fontWeight=700, color=INK, dy=-8, font=FONT).encode(text="t:N")
    word = alt.Chart(pd.DataFrame({"t": [grade]})).mark_text(
        fontSize=15, fontWeight=600, color=GRADE_COLOURS.get(grade, INK_SECONDARY), dy=26, font=FONT).encode(text="t:N")
    return _style((arc + number + word).properties(width=200, height=200))


def line_chart(rows: list, x: str, y: str, axis_title: str, floor: int, tooltip: list) -> alt.Chart:
    """One series over time: a 2 px line, a point per value (hover for the details), the newest value written."""
    frame = pd.DataFrame(rows)
    base = alt.Chart(frame).encode(
        x=alt.X(f"{x}:N", sort=None, title=None, axis=alt.Axis(labelAngle=0, labelLimit=90)),
        y=alt.Y(f"{y}:Q", title=axis_title, scale=alt.Scale(domain=[floor, 100]), axis=alt.Axis(tickCount=5)),
        tooltip=tooltip)
    line = base.mark_line(color=SERIES, strokeWidth=2)
    points = base.mark_point(color=SERIES, filled=True, size=80, opacity=1)
    labels = base.mark_text(dy=-14, color=INK, fontWeight=600, font=FONT).encode(text="label:N")
    return _style((line + points + labels).properties(height=260))


def spread_chart(rows: list, label: str, title: str, sort=None, counted: str = "Rows") -> alt.Chart:
    frame = pd.DataFrame(rows)
    return _style(alt.Chart(frame).mark_bar(color=SERIES, cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
        x=alt.X(f"{label}:N", title=title, sort=sort, axis=alt.Axis(labelAngle=-35, labelLimit=120)),
        y=alt.Y("count:Q", title=counted, axis=alt.Axis(tickMinStep=1)),
        tooltip=[label, "count"]).properties(height=260))


# --------------------------------------------------------------------------- pages

MENU = "menu"                    # this session's menu pages (set by app.py), so a task can link to its page


def home_page() -> None:
    title, refresh = st.columns([5, 1], vertical_alignment="bottom")
    title.title("Home")
    title.caption(logic.greeting(api().me.get("username", "")))
    company_logo(refresh.container(horizontal=True, horizontal_alignment="right"))    # top right, as on every page
    refresh.button("Refresh", icon=":material/refresh:", key="home-refresh", width="stretch",
                   help=f"Read every figure again (read at {logic.local_time(datetime.now(timezone.utc))[11:]}, "
                        "Bahrain time). Each figure comes from the API, as you: each role sees only what it may "
                        "read.")
    try:
        with st.spinner("Loading the state of the lab…"):
            data = logic.home_view(api())
    except ApiError as error:
        return handle(error)
    kind, summary = logic.home_summary(data)
    (st.success if kind == "success" else st.info)(summary, icon=":material/check_circle:" if kind == "success"
                                                   else ":material/info:")
    for group in logic.home_rows(data, api().can("risk:read")):
        with panel(group["title"], group["note"]):            # only the groups the role can see
            figures(group["items"], group["helps"], group["notes"])
            if group["title"] == logic.HOME_GROUPS["month"][0] and data.get("steps"):
                share, words = logic.step_progress(data["steps"], logic.upload_end(data))
                st.progress(share, text=words)
    if "activity" in data:
        tasks, latest = st.columns([1, 2], gap="medium")
    else:
        tasks, latest = st.container(), None
    with tasks, panel("Your tasks", "What waits for you, each a link to the page that does it."):
        if not data["tasks"]:
            st.text("Nothing waits for you.")
        menu = st.session_state.get(MENU, {})
        for task in data["tasks"]:
            text = logic.neutralise(task["text"])
            if task["page"] in menu:
                st.page_link(menu[task["page"]], label=text, help=f"Open {logic.PAGES[task['page']][0]}")
            else:
                st.text(text)
    if latest is not None:
        with latest, panel("Latest activity", "Who did what, newest first: uploads, department sheets, corrections "
                                              "and publications, as far as your role may read them."):
            table(data["activity"], ["when", "who", "what"], empty_text="No activity yet.")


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
        publication_figures(publication)
    if data["runs"]:
        run_quality_section(data["runs"])
    department_files_section(data.get("sheet_checks", []))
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


def run_quality_section(runs: list) -> None:
    """How clean a checked upload is (GET /validation/runs/{id}/quality): the score and its parts, the score over
    time, issues by region and clean records by table. Counts only."""
    st.subheader("Quality of a check")
    labels = {r["run_id"]: logic.run_label(r) for r in runs}
    run_id = st.selectbox("Check", list(labels), format_func=labels.get, key="quality-run",
                          help="A validation run: the newest is first.")
    try:
        with st.spinner("Scoring the check…"):
            quality = api().get(f"/validation/runs/{run_id}/quality")
    except ApiError as error:
        return handle(error)
    run_score_panel(quality)
    figures([("Records checked", f"{quality['records']:,}"), ("Issues", f"{quality['issues']:,}"),
             ("Records with no issue", f"{quality['clean_pct']:.2f}%"), ("High issues", f"{quality['high']:,}")],
            helps={"Records checked": "Rows of the six tables in this upload.",
                   "Records with no issue": "Rows that no rule found anything wrong with."})
    left, right = st.columns(2)
    with left, panel("Quality over time", "The score of each check up to this one, oldest first. Hover a point "
                                          "for its upload, its kind (as uploaded or with corrections) and grade."):
        rows = logic.history_rows(quality)
        st.altair_chart(line_chart(rows, "check", "score", "Score", logic.score_floor(rows),
                                   ["check", "upload", "kind", "score", "grade", "issues", "as_of"]), width="stretch")
    with right, panel("Issues by region", "Each issue placed at its site (cells, sectors, equipment and links "
                                          "through their site). Hover for the sites with an issue."):
        st.altair_chart(bar_chart(quality["regions"], "region", "issues", "Issues",
                                  ["region", "issues", "high", "sites_affected", "sites", "clean_pct"]),
                        width="stretch")
    with panel("Clean records by table"):
        table(quality["tables"], ["table", "records", "issues", "records_affected", "clean_pct"],
              column_config={"records_affected": "Records with an issue", "clean_pct": st.column_config.ProgressColumn(
                  "Clean", min_value=0, max_value=100, format="%.2f%%")})


def department_files_section(checks: list) -> None:
    """Each department's own sheet, as checked on Check a sheet (GET /sheets/checks, DC-55): its score, not the
    monthly upload's. Numbers only: the file, its name and its values are never kept."""
    st.subheader("Department files")
    st.caption("Every sheet checked on Check a sheet, under the department it came from, with that file's own "
               "score (not the monthly upload's above). Only its counts and score are kept, in the audit chain: "
               "never the file, its name or a value from it.")
    if not checks:
        empty("No department sheet checked yet. On Check a sheet, choose the department, then check its sheet.")
        return
    departments = ["All", *dict.fromkeys(c["department"] for c in checks)]
    chosen = st.selectbox("Department", departments, key="files-department",
                          format_func=lambda d: "Every department" if d == "All" else logic.neutralise(d))
    shown = [c for c in checks if chosen == "All" or c["department"] == chosen]
    table(shown, ["department", "checked_at", "checked_by", "rows", "issues", "high", "score", "grade"],
          column_config={"checked_at": "Checked", "issues": "Problems", "high": "High problems",
                         "score": st.column_config.NumberColumn("Score", format="%.1f")})
    labels = {c["event_id"]: logic.sheet_check_label(c) for c in shown}
    event_id = st.selectbox("File", list(labels), format_func=labels.get, key="files-check",
                            help="The newest is first. Its score and the parts it is made of are shown below.")
    check = next(c for c in shown if c["event_id"] == event_id)
    with st.container(border=True):
        st.subheader("Quality score of this file")
        ring, parts = st.columns([1, 2], vertical_alignment="center")
        ring.altair_chart(score_chart(check["score"], check["grade"], decimals=1), width="content")
        with parts:
            st.text(f"{logic.neutralise(check['department'])}: {check['rows']:,} rows, {check['issues']:,} problems "
                    f"({check['high']:,} High, {check['medium']:,} Medium, {check['low']:,} Low, "
                    f"{check['review']:,} Review)")
            for part in check["parts"]:
                st.progress(min(1.0, part["value"] / 100),
                            text=f"{part['name'].capitalize()}: {part['value']:.1f}%  ({logic.SCORE_PARTS[part['name']]})")
            st.caption("Weights: " + ", ".join(f"{p['name']} {p['weight']:.0%}" for p in check["parts"])
                       + ". Good is 90 or more, Fair 75 or more; never Good while a High problem is left.")


def run_score_panel(quality: dict) -> None:
    kind = "with corrections" if quality["kind"] == "corrected" else "as uploaded"
    with st.container(border=True):
        st.subheader("Quality score")
        ring, parts = st.columns([1, 2], vertical_alignment="center")
        ring.altair_chart(score_chart(quality["score"], quality["grade"], decimals=1), width="content")
        with parts:
            st.text(f"Run {quality['run_id']} ({kind}) of upload {quality['batch_id']}: "
                    f"{quality['records']:,} records, {quality['issues']:,} issues")
            for part in quality["parts"]:
                st.progress(min(1.0, part["value"] / 100), text=logic.part_line(part))
            st.caption("Each part is the share of records with no issue of that kind (ISO/IEC 25012 dimensions). "
                       "Good is 90 or more, Fair 75 or more; never Good while a High issue is left.")
        if quality["capped"]:
            st.warning(f"Graded Fair, not Good: {quality['high']:,} High issue(s) left. Correct them, then check "
                       "again.", icon=":material/warning:")


def publication_figures(publication: dict) -> None:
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


def audit_page() -> None:
    header("Audit log", "Every security and data event, written as it happens into a chain where each event seals "
                        "the one before it, so a change or a removal shows. Messages never hold a password, a token "
                        "or a data value.")
    live_switch("audit", "Live: show the newest events as they arrive")
    left, middle, right = st.columns(3)
    period = left.selectbox("Period", list(logic.PERIODS), index=1, key="audit-period")
    severity = middle.selectbox("Severity", ["All", *logic.SEVERITY_LEVELS], key="audit-severity",
                                format_func=lambda s: "Every severity" if s == "All" else s)
    username = right.text_input("User", max_chars=50, key="audit-user", placeholder="for example eng1").strip()
    words = st.text_input("Words in the message", max_chars=60, key="audit-words",
                          placeholder="for example sites or device=BTC-LT-0412").strip()
    problem = logic.audit_filter_problem(username, words)
    if problem:
        st.warning(problem, icon=":material/warning:")
        return
    days = logic.PERIODS[period]
    try:
        with st.spinner("Reading the audit log…"):
            summary = api().get("/audit/summary", days=days)
    except ApiError as error:
        return handle(error)
    event_type = st.selectbox("Event type", ["All", *summary["by_type"]], key="audit-type",
                              format_func=lambda t: "Every type" if t == "All" else t)
    try:
        with st.spinner("Reading the audit log…"):
            data = logic.audit_view(api(), days, None if severity == "All" else severity,
                                    None if event_type == "All" else event_type, username or None, words or None,
                                    summary=summary)
    except ApiError as error:
        return handle(error)
    summary, chain = data["summary"], data["chain"]
    figures([("Events", f"{summary['total']:,}"), ("Warnings and errors", f"{summary['warnings']:,}"),
             ("Users", f"{summary['users']:,}"), ("Event types", f"{len(summary['by_type']):,}"),
             ("Chain", chain["state"])],
            helps={"Events": f"{period}, every type.",
                   "Chain": ("The newest check of the whole chain: " + (f"{logic.local_time(chain['at'])} "
                             f"(Bahrain time), by {chain['by']}." if chain["at"] else "none yet.")
                             + " Run one on the Security page.")})
    if chain["state"] == "Broken":
        st.error("The newest check found the chain broken: an event was changed or removed. This is an incident "
                 "(runbook, section 11).", icon=":material/gpp_bad:")
    days_col, types_col = st.columns([3, 2])
    with days_col, panel("Events per day", "Bahrain days; hover a bar for its count."):
        st.altair_chart(spread_chart([{"day": d["day"][5:], "count": d["events"]} for d in summary["by_day"]],
                                     "day", "Day", counted="Events"), width="stretch")
    with types_col, panel("Most frequent events"):
        table(logic.type_rows(summary), ["event_type", "events"], empty_text="No event in this period.")
    shown = data["events"]
    st.subheader(f"Events ({data['total']:,} match)" if data["total"] <= len(shown) else
                 f"The newest {len(shown):,} of {data['total']:,} events that match")
    picked = table(shown, ["event_id", "occurred_at", "severity", "event_type", "username", "message"],
                   empty_text="No event matches.", key="audit-events", on_select="rerun",
                   selection_mode="single-row")
    chosen = picked.selection.rows if picked else []
    if not chosen:
        st.caption("Select an event to see its place in the chain.")
        return
    try:
        link = api().get(f"/audit/events/{shown[chosen[0]]['event_id']}")
    except ApiError as error:
        return handle(error)
    event_link(link)


LINKS = {"intact": "Intact", "broken": "Broken", "unknown_key": "Unknown key"}


def event_link(link: dict) -> None:
    """One event and its link in the chain (GET /audit/events/{id}), the hashes shortened."""
    with panel(f"Event {link['event_id']}: {logic.neutralise(link['event_type'])}"):
        figures([("Link", LINKS[link["link"]]), ("Severity", link["severity"]),
                 ("Previous event", f"#{link['previous_event_id']}" if link["previous_event_id"] else "None (first)"),
                 ("Key", link["key_id"])],
                helps={"Link": "Its hash recomputed with the chain key, and its link to the hash of the event before."})
        st.text("Message: " + logic.neutralise(link["message"]))
        st.text(f"Hash of the event before: {logic.short_fingerprint(link['prev_hash'])}")
        st.text(f"This event's hash: {logic.short_fingerprint(link['event_hash'])}")
        if link["link"] == "broken":
            st.error("This event or its link was changed after it was written. Check the whole chain on the "
                     "Security page and follow the runbook, section 11.", icon=":material/gpp_bad:")
        elif link["link"] == "unknown_key":
            st.warning("Sealed with a key this lab does not have: it cannot be checked here.",
                       icon=":material/key_off:")


CREATE_COMMAND = 'docker compose exec api python -m app.users create --username <name> --role "<role>" --temporary'
RESET_COMMAND = "docker compose exec api python -m app.users reset --username <name>"


def admin_page() -> None:
    header("Accounts and devices", "Who may sign in, and which computers may send RAN Guard reports. An Admin "
                                   "manages access and does not work on the data; an Admin never changes their "
                                   "own account (SoD-4). An account is deleted only when two RAN Engineers "
                                   "approve; it stays in the history with its ID, and its name may be given to a new "
                                   "account (DC-66).")
    show_notice()
    try:
        with st.spinner("Loading the accounts…"):
            data = logic.admin_view(api())
    except ApiError as error:
        return handle(error)
    figures(logic.account_figures(data["accounts"]))
    with panel("Accounts", "A new account or a new password is made on the lab laptop, never here, so no password "
                           "is ever on a screen: the password is typed in hidden (pasted from the clipboard) and is "
                           "temporary, so the person chooses their own at first sign-in."):
        st.code(f"{CREATE_COMMAND}\n{RESET_COMMAND}", language="text")
        me = api().me.get("username", "")
        rows = logic.account_rows(data["accounts"], me)
        picked = table(rows, ["user_id", "username", "role", "status", "locked", "password", "note"],
                       key="accounts", on_select="rerun", selection_mode="single-row")
        chosen = picked.selection.rows if picked else []
        if chosen:
            account_actions(logic.living(data["accounts"])[chosen[0]], me)
        else:
            st.caption("Select an account to change its role, disable or enable it, unlock it, or ask to delete it.")
    with panel("Forgot password requests", "People who asked on the sign-in page (DC-68). Check it is really them, "
                                           "face to face or on a phone number you already know, then give a "
                                           "temporary password with the command below on the lab server: it closes "
                                           "the request. Dismiss a request the person did not make."):
        rows = logic.reset_rows(data["resets"])
        picked = table(rows, logic.RESET_COLUMNS, empty_text="Nobody has asked.", key="resets", on_select="rerun",
                       selection_mode="single-row")
        chosen = picked.selection.rows if picked else []
        if chosen:
            reset_actions(next(r for r in data["resets"] if r["request_id"] == rows[chosen[0]]["request"]), me)
        else:
            st.caption("Select a waiting request to see its command or to dismiss it.")
    with panel("RAN Guard computers", "Enrolled on the lab laptop with python -m tools.enrol_device: the token goes "
                                      "on a USB stick, in person, and never through a browser. Revoking stops that "
                                      "computer's reports at once."):
        picked = table(data["devices"], ["computer", "status", "enrolled_at", "enrolled_by", "expires", "token_id"],
                       empty_text="No computer is enrolled yet.", key="devices", on_select="rerun",
                       selection_mode="single-row")
        chosen = picked.selection.rows if picked else []
        if chosen and data["devices"][chosen[0]]["status"] == "Active":
            revoke_form(data["devices"][chosen[0]])


def reset_actions(request: dict, me: str) -> None:
    """One "Forgot your password?" request (DC-68): the command that answers it, or Dismiss. The API checks again
    (users:manage, SoD-4)."""
    name = logic.neutralise(request["username"])
    if request["status"] != "Waiting":
        st.caption(f"This request is closed: {request['status']}.")
        return
    if request["username"] == me:
        st.info("This is your own request: another Admin answers it (SoD-4).", icon=":material/group:")
        return
    st.code(logic.reset_command(request["username"]), language="text")
    st.caption("Paste the generated password when asked, as for a new account. The person chooses their own at "
               "first sign-in, within 24 hours.")
    with st.form(f"reset-{request['request_id']}", border=False):
        sure = st.checkbox(f"{name} did not ask: dismiss this request without a new password.")
        dismiss = st.form_submit_button("Dismiss", icon=":material/close:")
    if dismiss:
        if not sure:
            st.warning("Tick the box first.", icon=":material/warning:")
            return
        try:
            api().post(f"/admin/password-resets/{request['request_id']}/dismiss", None)
        except ApiError as error:
            return handle(error)
        notice("success", f"The request of {name} is dismissed.")


def account_actions(account: dict, me: str) -> None:
    """What an Admin may do to one account; the API checks every action again (users:manage, SoD-4)."""
    name = logic.neutralise(account["username"])
    if account["username"] == me:
        st.info("This is your own account: another Admin must change it (SoD-4).", icon=":material/group:")
        return
    if account.get("deletion_waiting"):
        st.info(f"A deletion of {name} waits for two RAN Engineers on Account deletions. The account stays disabled "
                "until they decide; if one refuses, you may enable it again.", icon=":material/hourglass_top:")
        return
    row = st.container(horizontal=True, wrap=True, gap="small")
    if account["locked"] and row.button("Unlock", icon=":material/lock_open:", key=f"unlock-{account['user_id']}"):
        account_action(account, "unlock", f"{name} is unlocked.")
    if not account["is_active"] and row.button("Enable", icon=":material/person_check:",
                                               key=f"enable-{account['user_id']}"):
        account_action(account, "enable", f"{name} is enabled again.")
    with st.form(f"account-{account['user_id']}", border=False):
        role = st.selectbox("Role", logic.ROLES, index=logic.ROLES.index(account["role"])
                            if account["role"] in logic.ROLES else 0)
        sure = st.checkbox("To disable: I understand that every session of this account ends at once.",
                           disabled=not account["is_active"])
        buttons = st.container(horizontal=True, gap="small")
        change = buttons.form_submit_button("Change role", type="primary", icon=":material/badge:")
        disable = buttons.form_submit_button("Disable", icon=":material/person_off:", disabled=not account["is_active"])
    if change and role != account["role"]:
        try:
            api().patch(f"/admin/users/{account['user_id']}/role", {"role": role})
        except ApiError as error:
            return handle(error)
        notice("success", f"{name} is now {role}.")
    if disable:
        if not sure:
            st.warning("Tick the box first: disabling ends every session of the account at once.",
                       icon=":material/warning:")
            return
        account_action(account, "disable", f"{name} is disabled: every session ended. The account is kept.")
    delete_form(account, name)


def delete_form(account: dict, name: str) -> None:
    """Ask to delete an account (DC-63): two RAN Engineers approve it on "Account deletions"."""
    if account.get("deletion_waiting"):
        st.info(f"A deletion of {name} waits for two RAN Engineers on Account deletions.",
                icon=":material/hourglass_top:")
        return
    with st.form(f"delete-{account['user_id']}", border=False):
        sure = st.checkbox(f"Delete {name}: the account is disabled now and deleted for good when two RAN Engineers "
                           "approve. It stays in the history with its ID.")
        ask = st.form_submit_button("Ask to delete", icon=":material/person_remove:")
    if ask:
        if not sure:
            st.warning("Tick the box first.", icon=":material/warning:")
            return
        try:
            api().post(f"/admin/users/{account['user_id']}/delete-request", None)
        except ApiError as error:
            return handle(error)
        notice("success", f"{name} is disabled. The deletion waits for two RAN Engineers on Account deletions.")


def account_action(account: dict, action: str, done: str) -> None:
    try:
        api().post(f"/admin/users/{account['user_id']}/{action}", None)
    except ApiError as error:
        return handle(error)
    notice("success", done)


def deletions_page() -> None:
    engineer = api().can("account_deletions:approve")
    header("Account deletions", "Requests to delete an account that wait for your approval. An account is deleted "
                                "when two RAN Engineers approve; one refusal ends the request. You never decide a "
                                "request about your own account." if engineer else
                                "An Admin asks to delete an account, and the account is disabled at once. Two RAN "
                                "Engineers approve it, never the Admin who asked nor the account itself; the second "
                                "approval deletes it for good. One refusal ends the request. A deleted account's name "
                                "stays in the history with its ID (DC-63); a new account may later take the name, with an ID "
                                "of its own (DC-66).")
    show_notice()
    try:
        with st.spinner("Loading the requests…"):
            data = logic.deletions_view(api())
    except ApiError as error:
        return handle(error)
    me = api().me.get("username", "")
    if not data["everything"]:                       # a RAN Engineer: only what waits for them (DC-64)
        with panel("Waiting for you", "Select a request to approve or refuse it."):
            picked = table(logic.deletion_rows(data["requests"]), logic.WAITING_COLUMNS,
                           empty_text="Nothing waits for your approval.", key="deletions",
                           on_select="rerun", selection_mode="single-row")
            chosen = picked.selection.rows if picked else []
            if chosen:
                decide_deletion(data["requests"][chosen[0]], me)
        return
    figures([("Waiting", f"{data['waiting']:,}"), ("Deleted", f"{data['deleted']:,}"),
             ("Refused", f"{data['refused']:,}")])
    with panel("Requests", "Newest first."):
        table(logic.deletion_rows(data["requests"]), logic.DELETION_COLUMNS,
              empty_text="No account has been asked to be deleted.", key="deletions")


def decide_deletion(request: dict, me: str) -> None:
    """Approve or refuse one request; the API checks every rule again (two people, age of the account)."""
    name = logic.neutralise(request["username"])
    if not logic.can_decide_deletion(request, me):
        st.info("You cannot decide this request: it is decided already, you asked for it, it is your own account, "
                "or you have approved it already.", icon=":material/info:")
        return
    with st.form(f"deletion-{request['request_id']}", border=False):
        sure = st.checkbox(f"I checked with my team that {name} is no longer needed. Approving is final once two "
                           "RAN Engineers have approved.")
        buttons = st.container(horizontal=True, gap="small")
        approve = buttons.form_submit_button("Approve", type="primary", icon=":material/check:")
        refuse = buttons.form_submit_button("Refuse", icon=":material/close:")
    if not (approve or refuse):
        return
    if approve and not sure:
        st.warning("Tick the box first.", icon=":material/warning:")
        return
    try:
        result = api().post(f"/account-deletions/{request['request_id']}/{'approve' if approve else 'refuse'}",
                            None)
    except ApiError as error:
        return handle(error)
    if result["status"] == "Deleted":
        notice("success", f"{name} is deleted: you gave the second approval.")
    elif result["status"] == "Refused":
        notice("success", f"The deletion of {name} is refused. The account stays disabled; the Admin may enable it.")
    else:
        notice("success", f"Approved: {result['approvals']} of {logic.DELETION_APPROVALS}. Another RAN Engineer "
                          "gives the second approval.")


def revoke_form(device: dict) -> None:
    with st.form(f"revoke-{device['token_id']}", border=False):
        sure = st.checkbox(f"Stop {logic.neutralise(device['computer'])}'s reports now (its token can never be "
                           "used again; a new one needs the USB step).")
        revoke = st.form_submit_button("Revoke the token", icon=":material/key_off:")
    if revoke:
        if not sure:
            st.warning("Tick the box first.", icon=":material/warning:")
            return
        try:
            api().post("/guard/devices/revoke", {"token_id": device["token_id"]})
        except ApiError as error:
            return handle(error)
        notice("success", f"The token of {logic.neutralise(device['computer'])} is revoked: its reports are "
                          "refused from now on.")


def site_page() -> None:
    header("Site profile", "Everything the trusted data holds about one site: its record, its network and equipment, "
                           "and what happened to it. Read through the API as you: sensitive values are masked for "
                           "your role, and every record is checked against its seal.")
    left, right = st.columns([1, 3])
    region = left.selectbox("Region", ["All", *logic.REGIONS], key="site-region",
                            format_func=lambda r: "Every region" if r == "All" else r)
    try:
        with st.spinner("Loading the published sites…"):
            options = logic.site_options(api(), None if region == "All" else region)
    except ApiError as error:
        return handle(error)
    if not options:
        empty("No site is published in this region yet. Sites appear after an upload is checked and published.")
        return
    ids = list(options)
    wanted = st.query_params.get("site")                     # a link to one site: ?site=<site ID>
    site_id = right.selectbox("Site", ids, index=ids.index(wanted) if wanted in options else 0,
                              format_func=options.get, key=f"site-of-{region}",
                              help="Type part of the site ID or name to find it.")
    st.query_params["site"] = site_id
    try:
        with st.spinner("Loading the site…"):
            data = logic.site_profile(api(), site_id)
    except ApiError as error:
        return handle(error)
    site = data["site"]
    figures([("Status", site["status"]), ("Region", site["region"]), ("Type", site["site_type"]),
             ("Sectors", f"{len(data['sectors']):,}"), ("Cells", f"{len(data['cells']):,}"),
             ("Links", f"{len(data['links']):,}"), ("Equipment", f"{len(data['equipment']):,}"),
             ("Seal", data["seal"])],
            helps={"Seal": "Every record shown here is checked against the seal it got when it was published."})
    if data["changed"]:
        st.error(f"{data['changed']:,} record(s) of this site do not match their seal: they were changed outside "
                 "publication. Tell the auditor.", icon=":material/gpp_bad:")
    with panel("The trusted record", f"As published (publication #{site['last_publication_id']})."
                                     if site["last_publication_id"] else None):
        table(data["record"], ["field", "value"])
    with panel("Network", "Sectors with their cells, and transmission links."):
        table(data["sectors"], ["sector_id", "sector_number", "azimuth", "cells", "integrity"],
              empty_text="No sector published for this site.")
        table(data["cells"], ["cell_id", "sector_id", "technology", "band", "controller_id", "status", "integrity"],
              empty_text="No cell published for this site.")
        table(data["links"], ["link_id", "far_end_id", "medium", "capacity_mbps", "status", "integrity"],
              empty_text="No transmission link published for this site.")
    with panel("Equipment"):
        table(data["equipment"], ["equipment_id", "equipment_type", "vendor", "model", "serial_number",
                                  "supported_technologies", "status", "integrity"],
              empty_text="No equipment published for this site.")
    site_history(data["history"])


def site_history(history: dict) -> None:
    """The site's history, each part only if the API gave it to this role (None: not for the role)."""
    if history["issues"] is None and history["corrections"] is None and history["findings"] is None:
        st.caption("The site's history (issues, corrections, anomalies) is shown to engineers, analysts and auditors.")
        return
    note = (f"Newest first, on the site and its {history['records'] - 1:,} sectors, cells, equipment and links "
            "(at most 100 of each).")
    with panel("History", note):
        if history["issues"] is not None:
            st.subheader("Issues found in uploads")
            table(history["issues"], ["issue_id", "run_id", "batch_id", "severity", "rule_id", "table_name",
                                      "record_id", "field", "message", "status"],
                  empty_text="No issue was ever found on this site.")
        if history["corrections"] is not None:
            st.subheader("Corrections")
            table(history["corrections"], ["request_id", "batch_id", "status", "action", "table_name", "record_id",
                                           "field", "proposed_by", "proposed_at", "decided_by"],
                  empty_text="No correction was proposed for this site" + (
                      " by you." if api().me.get("role") == "Data Analyst" else "."))
        if history["findings"] is not None:
            st.subheader("Anomaly findings")
            table(history["findings"], ["anomaly_id", "run_id", "score", "detector_id", "detector_name",
                                        "record_id", "message", "status"],
                  empty_text="No anomaly was ever found on this site.")


def map_page() -> None:
    """The published sites on a street map (DC-70, asked for by the RAN team on 8 Dec). The points are the API's
    coordinates, masked for the role; the browser draws them over OpenStreetMap's street tiles (the only outside
    address the page may reach), and every point is also in the table under the map."""
    header("Site map", "Where the published sites are, on a street map. Read through the API as you: positions are "
                       "masked for your role, and every record is checked against its seal.")
    left, right = st.columns([1, 2])
    region = left.selectbox("Region", ["All", *logic.REGIONS], key="map-region",
                            format_func=lambda r: "Every region" if r == "All" else r)
    statuses = right.multiselect("Status", logic.SITE_STATUSES, default=list(logic.SITE_STATUSES), key="map-status",
                                 help="The colour of a point is its status, and the status is written in its label "
                                      "and in the table.")
    try:
        with st.spinner("Loading the published sites…"):
            data = logic.site_map(api(), None if region == "All" else region, statuses)
    except ApiError as error:
        return handle(error)
    points = data["points"]
    if not points:
        empty("No published site matches these filters. Sites appear after an upload is checked and published.")
        return
    figures([("Sites on the map", f"{len(points):,}"), *((s, f"{n:,}") for s, n in data["counts"].items()),
             ("Changed outside publication", f"{data['changed']:,}")],
            helps={"Changed outside publication": "Sites whose record does not match the seal it got when it was "
                                                  "published."})
    if data["changed"]:
        st.error(f"{data['changed']:,} site record(s) on the map do not match their seal: they were changed outside "
                 "publication. Tell the auditor.", icon=":material/gpp_bad:")
    if data["unplaced"]:
        st.warning(f"{data['unplaced']:,} site(s) have no position that can be drawn; they are left off the map.",
                   icon=":material/wrong_location:")
    legend = " · ".join(f"{status}: {name}" for status, name in
                        (("Active", "teal"), ("Planned", "violet"), ("Decommissioned", "grey")) if status in statuses)
    with panel("Street map", f"Colours: {legend}. Point to a site for its name, status and seal; choose it to open "
                             "its profile."):
        choices = logic.site_choices(points)
        found = logic.found_site(points, st.selectbox(
            "Find a site", list(choices), index=None, format_func=choices.get, key=f"map-find-{region}-{'-'.join(sorted(statuses))}",
            placeholder="Type part of a site ID or name", help="Only the sites on the map, with the filters above. The "
                                                                "map moves to the site and rings it."))
        layers = [pdk.Layer("ScatterplotLayer", id="sites", data=points, get_position=["lon", "lat"],
                            get_fill_color="colour", get_line_color=[255, 255, 255], stroked=True,
                            line_width_min_pixels=1.5, get_radius=180, radius_min_pixels=4, radius_max_pixels=12,
                            pickable=True, auto_highlight=True)]
        if found:                       # a dark ring around the site found; a click still picks the site under it
            layers.append(pdk.Layer("ScatterplotLayer", id="found", data=[found], get_position=["lon", "lat"],
                                    get_fill_color=[0, 0, 0, 0], get_line_color=[18, 41, 59], stroked=True,
                                    filled=False, line_width_min_pixels=3, get_radius=180, radius_min_pixels=11,
                                    radius_max_pixels=20, pickable=False))
            st.caption(logic.found_line(found))
        view = logic.focus_view(found) if found else logic.map_view(points)
        deck = pdk.Deck(layers=layers, initial_view_state=pdk.ViewState(**view),
                        map_provider="carto", map_style=logic.map_style_url(st.get_option("server.baseUrlPath")),
                        tooltip={"text": logic.MAP_TOOLTIP})       # "text", never "html": names stay plain text
        event = st.pydeck_chart(deck, height=logic.MAP_HEIGHT, on_select="rerun", selection_mode="single-object",
                                key="site-map", alt=f"Street map of {len(points):,} published sites; the table "
                                                    "below lists them.")
        st.caption(logic.position_note(api().can("sites:read_sensitive")) + " Street map © OpenStreetMap "
                   "contributors: your browser asks OpenStreetMap for the map pictures of the area on screen; the "
                   "sites themselves never leave the lab.")
        chosen = logic.chosen_site(getattr(event, "selection", None), points) or (found and found["site_id"])
        menu = st.session_state.get(MENU, {})
        if chosen and "site" in menu:
            st.page_link(menu["site"], label=f"Open the profile of {chosen}", icon=":material/cell_tower:",
                         query_params={"site": chosen})
    with panel("The sites on the map", "The same sites as the points, with their positions as your role sees "
                                       "them."):
        table(points, logic.MAP_COLUMNS)


def anomalies_page() -> None:
    header("Anomalies and site risk", "Valid-looking but suspicious changes between an upload and the trusted data. "
                                      "A finding is a lead to check, not proof of a mistake or of misconduct.")
    try:
        with st.spinner("Loading the anomaly runs…"):
            runs = api().get("/anomalies/runs", limit=50)
    except ApiError as error:
        return handle(error)
    if not runs:
        empty("No anomaly run yet. An engineer or analyst starts one on the Monthly data page (Look for anomalies).")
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
              empty_text=logic.site_risk_empty_text(api().can("risk:read")))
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
        triage_form("an anomaly", "/anomalies/{}/triage",
                    logic.triage_choices(data["findings"], "anomaly_id", "site_id"))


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
    live_switch("security", "Live: show new warnings as they arrive")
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
        triage_form("a security finding", "/security/findings/{}/triage",
                    logic.triage_choices(data["findings"], "finding_id", "subject", api().me.get("username")),
                    "Findings about you are not listed: another Auditor reviews them.")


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


# --------------------------------------------------------------------------- monthly data

NOTICE = "workflow-notice"
ACTIONS = {"update": "Change a value", "exclude": "Leave the record out", "rename": "Give the site a new ID"}


def notice(kind: str, text: str) -> None:
    """Keep a message across the reload that follows an action, so the page shows the new state from the API."""
    st.session_state[NOTICE] = (kind, text)
    st.rerun()


def show_notice() -> None:
    saved = st.session_state.pop(NOTICE, None)
    if saved:
        kind, text = saved
        if kind == "success":
            st.success(text, icon=":material/check_circle:")
        else:
            st.warning(text, icon=":material/warning:")


def workflow_page() -> None:
    header("Monthly data", "The month's six RAN files from upload to the trusted data: check them against the rules, "
                           "correct them with a second engineer's approval, and publish. Every step is done by the "
                           "API, as you, and logged.")
    show_notice()
    if api().can("datasets:upload"):
        upload_panel()
    try:
        batches = logic.monthly(api().get("/datasets", limit=50))     # sheets of new sites are on Add sites
    except ApiError as error:
        return handle(error)
    if not batches:
        empty("No upload yet. An engineer or analyst uploads the month's six files above.")
        return
    labels = {b["batch_id"]: logic.batch_label(b) for b in batches}
    batch_id = st.selectbox("Upload", list(labels), format_func=labels.get, help="The newest upload is first.")
    try:
        with st.spinner("Loading the upload's runs and corrections…"):
            data = logic.workflow_view(api(), batch_id)
    except ApiError as error:
        return handle(error)
    figures([(f"{n}. {s['step']}", logic.step_state(s))
             for n, s in enumerate(data["steps"], start=1)],
            helps={f"{n}. {s['step']}": s["detail"] for n, s in enumerate(data["steps"], start=1)})
    upcoming = next((s for s in data["steps"] if s["next"]), None)
    if upcoming:
        st.info(f"Next: {upcoming['step']}. {upcoming['detail']}", icon=":material/arrow_forward:")
    check, corrections, publish = st.tabs(["Check", f"Corrections ({len(data['corrections'])})", "Publish"])
    with check:
        check_tab(batch_id, data)
    with corrections:
        corrections_tab(data)
    with publish:
        publish_tab(data)


MONTH_CHECK = "month-check"      # the check of one file chosen here: (its file id, "check" or "scan", the API's answer)
UPLOAD_ROUND = "month-files-round"   # a new, empty file picker after each upload, so a month is not sent twice


def upload_panel() -> None:
    with st.expander("Add files: the month's data, or one file to check", icon=":material/upload_file:"):
        st.caption("Choose any file on this computer, at most 20 MB each. The month's six RAN tables as CSV files, "
                   "under any names (" + ", ".join(logic.MONTH_TABLES) + "), are uploaded together: the API "
                   "recognises each table by its columns and stores all six or none. One Excel (.xlsx) or CSV file "
                   "on its own is checked here and kept nowhere. Any other file on its own (PDF, Word, PowerPoint, a "
                   "program...) is checked for safety with RAN Guard's checks, and kept nowhere either.")
        files = st.file_uploader("Files", accept_multiple_files=True,
                                 key=f"month-files-{st.session_state.get(UPLOAD_ROUND, 0)}",
                                 help="Any file can be chosen; the API checks its real type and content.")
        upload_actions(files or [])


def upload_actions(files: list) -> None:
    """What the chosen files can be used for (logic.upload_plan, from their names), and the one action that fits."""
    plan = logic.upload_plan([f.name for f in files])
    if plan["problem"]:                                     # our own words: never a file name (markdown)
        st.warning(plan["problem"], icon=":material/warning:")
    if plan["refused"]:                                     # the chosen names only in a table, neutralised
        table([{"file": n, "refused_because": r} for n, r in plan["refused"]], ["file", "refused_because"])
    if plan["mode"] not in ("check", "scan"):
        st.session_state.pop(MONTH_CHECK, None)              # a check goes when its file is removed
    if plan["mode"] == "check":
        check_one_file(files[0])
    elif plan["mode"] == "scan":
        scan_one_file(files[0], plan["note"])
    elif plan["mode"] == "month" and st.button("Upload as the month's data", type="primary",
                                               icon=":material/upload:"):
        try:
            with st.spinner("Sending and checking the six files…"):
                result = api().post_files("/datasets/upload", [(f.name, f.getvalue()) for f in files])
        except ApiError as error:
            return handle(error)
        st.session_state[UPLOAD_ROUND] = st.session_state.get(UPLOAD_ROUND, 0) + 1
        notice("success", f"Upload {result['batch_id']} stored: {result['row_count']:,} records. Check it next.")


def check_one_file(upload) -> None:
    """One file chosen on its own: the API checks it as a sheet (POST /sheets/check); the file is not stored,
    only its counts and score under the department chosen (DC-55)."""
    department = department_choice("month-department")
    if st.button("Check this file", type="primary", icon=":material/fact_check:", disabled=department is None):
        try:
            with st.spinner("Checking and analysing the file…"):
                result = api().post_file("/sheets/check", upload.name, upload.getvalue(), department=department)
        except ApiError as error:
            return handle(error)
        st.session_state[MONTH_CHECK] = (upload.file_id, "check", result)
    saved = st.session_state.get(MONTH_CHECK)
    if saved and saved[:2] == (upload.file_id, "check"):    # never the result of another file
        st.caption("Checked only: this file was not stored and goes no further. To upload the month's data, "
                   "choose its six CSV files together.")
        sheet_result(saved[2])


def scan_one_file(upload, note: str | None) -> None:
    """One file of another type chosen on its own: the API checks it for safety (POST /files/scan, the same checks
    as the Check a file page); its name never leaves the browser and nothing is stored."""
    if note:                                                 # our own words, from the extension only
        st.info(f"Its data cannot be checked as a sheet: {note}. It can still be checked for safety.",
                icon=":material/info:")
    if st.button("Check this file for safety", type="primary", icon=":material/policy:"):
        try:
            with st.spinner("Checking the file…"):
                result = api().post_file("/files/scan", logic.upload_name(upload.name), upload.getvalue())
        except ApiError as error:
            return handle(error)
        st.session_state[MONTH_CHECK] = (upload.file_id, "scan", result)
    saved = st.session_state.get(MONTH_CHECK)
    if saved and saved[:2] == (upload.file_id, "scan"):     # never the result of another file
        file_result(saved[2])


def start_run(batch_id: int, corrected: bool) -> None:
    try:
        with st.spinner("Checking the upload against every rule…"):
            run = api().post("/validation/runs", {"batch_id": batch_id, "apply_corrections": corrected},
                             timeout=WORK_TIMEOUT_SECONDS)
    except ApiError as error:
        return handle(error)
    notice("success", f"Run {run['run_id']}: {run['issue_count']:,} issues found.")


def start_anomaly_run(batch_id: int) -> None:
    try:
        with st.spinner("Comparing the upload with the trusted data…"):
            run = api().post("/anomalies/runs", {"batch_id": batch_id}, timeout=WORK_TIMEOUT_SECONDS)
    except ApiError as error:
        return handle(error)
    notice("success", f"Anomaly run {run['run_id']}: {run['anomaly_count']:,} findings. Review them on the "
                      "Anomalies and site risk page.")


QUICK, DEEP = "quick-check", "deep-check"        # the last quick and deep check of this session: (upload, answer)


def quick_and_deep(batch_id: int) -> None:
    """Two ways to check an upload (DC-39): quick (seconds, nothing stored) and deep (every rule and anomalies)."""
    row = st.container(horizontal=True, wrap=True, gap="small")
    if row.button("Quick check", type="primary", icon=":material/bolt:", key=f"quick-{batch_id}",
                  help="Seconds: only the rules that block publication, with the approved corrections applied. Says "
                       "what publishing would hold back now. Nothing is stored."):
        try:
            with st.spinner("Checking the rules that block publication…"):
                st.session_state[QUICK] = (batch_id, api().post("/validation/quick-check", {"batch_id": batch_id},
                                                                timeout=WORK_TIMEOUT_SECONDS))
        except ApiError as error:
            return handle(error)
    if api().can("anomalies:run") and row.button(
            "Deep check", icon=":material/biotech:", key=f"deep-{batch_id}",
            help="Takes longer: every rule (a stored run, with the approved corrections when there are any), "
                 "anomalies against the trusted data, and the quality score."):
        try:
            with st.status(f"Deep check of upload {batch_id}…", expanded=True) as progress:
                summary = logic.deep_check(api(), batch_id, step=st.text)      # the API says if corrections apply
                progress.update(label=f"Deep check of upload {batch_id}: done", state="complete")
        except ApiError as error:
            return handle(error)
        st.session_state[DEEP] = (batch_id, summary)
        # The run list below opens on the new run. It is set, not removed: removed, the page used the newest run
        # while the browser still showed the old one's name, and went back to it at the next click (F-31).
        st.session_state[f"run-of-{batch_id}"] = summary["run"]["run_id"]
        st.rerun()
    quick = st.session_state.get(QUICK)
    if quick and quick[0] == batch_id:
        quick_result(quick[1])
    deep = st.session_state.get(DEEP)
    if deep and deep[0] == batch_id:
        deep_result(deep[1])


def quick_result(quick: dict) -> None:
    with panel(f"Quick check of upload {quick['batch_id']}",
               f"Done in {quick['seconds']:.1f} s. Nothing was stored. Only the {len(quick['rules'])} rules that "
               f"block publication ran, with {quick['corrections_applied']:,} approved correction(s) applied: this "
               "is what publishing would do with the upload now."):
        figures([("Would be published", f"{quick['would_publish']:,}"),
                 ("Would be held back", f"{quick['would_hold_back']:,}"),
                 ("Blocking issues", f"{quick['blocking_issues']:,}")],
                helps={"Would be held back": "Records with a blocking issue, a repeated ID, a value the trusted "
                                             "tables cannot take, or a parent that is held back."})
        table(quick["tables"], ["table", "would_publish", "would_hold_back"])
        if quick["reasons"]:
            table(logic.hold_reasons(quick), ["reason", "records"])
            st.caption(logic.REASONS_NOTE)


def deep_result(deep: dict) -> None:
    run, found, quality = deep["run"], deep["anomalies"], deep["quality"]
    kind = "with corrections" if run["kind"] == "corrected" else "as uploaded"
    with panel(f"Deep check of upload {deep['batch_id']}",
               f"Run {run['run_id']} ({kind}) and anomaly run {found['run_id']} are stored: the issues are below, "
               "the findings on the Anomalies and site risk page, the score's parts on the Data quality page."):
        figures([("Score", f"{quality['score']:.1f} ({quality['grade']})"), ("Issues", f"{run['issue_count']:,}"),
                 ("High issues", f"{quality['high']:,}"), ("Anomaly findings", f"{found['anomaly_count']:,}"),
                 ("Sites at high risk", f"{found['sites_high']:,}")])


def one_step_at_a_time(batch_id: int) -> None:
    actions = st.expander("One step at a time", icon=":material/format_list_numbered:").container(
        horizontal=True, wrap=True, gap="small")
    if api().can("validation:run"):
        if actions.button("Check the upload", icon=":material/fact_check:", key="run-raw",
                          help="Every rule on the upload as it came (a raw run)."):
            start_run(batch_id, corrected=False)
        if actions.button("Check again with the approved corrections", icon=":material/published_with_changes:",
                          key="run-corrected", help="Every rule on the upload with its approved corrections applied. "
                                                    "Publication starts from this run."):
            start_run(batch_id, corrected=True)
    if api().can("anomalies:run") and actions.button(
            "Look for anomalies", icon=":material/troubleshoot:", key="run-anomalies",
            help="Compares the upload with the trusted data; review the findings on the Anomalies page."):
        start_anomaly_run(batch_id)


def check_tab(batch_id: int, data: dict) -> None:
    if api().can("validation:run"):
        quick_and_deep(batch_id)
    if api().can("validation:run") or api().can("anomalies:run"):
        one_step_at_a_time(batch_id)
    if not data["runs"]:
        empty("This upload has not been checked yet.")
        return
    labels = {r["run_id"]: logic.run_label(r) for r in data["runs"]}
    run_id = st.selectbox("Run", list(labels), format_func=labels.get, key=f"run-of-{batch_id}",
                          help="The newest run is first.")
    try:
        with st.spinner("Loading the run's issues…"):
            run = api().get(f"/validation/runs/{run_id}")
            issues = logic.all_pages(api(), "/validation/issues", maximum=logic.ISSUES_SHOWN, run_id=run_id)
    except ApiError as error:
        return handle(error)
    figures([("Issues", f"{run['issue_count']:,}")]
            + [(level, f"{run['by_severity'].get(level, 0):,}") for level in logic.LEVELS],
            helps=logic.SEVERITY_HELP)
    st.caption(logic.BLOCKING_NOTE)
    left, right = st.columns(2)
    levels = [level for level in logic.LEVELS if run["by_severity"].get(level)]
    chosen = left.multiselect("Severity", levels, default=levels, key=f"levels-{run_id}")
    tables = sorted({i["table_name"] for i in issues})
    where = right.selectbox("Table", ["all", *tables], key=f"table-{run_id}",
                            format_func=lambda t: "Every table" if t == "all" else t)
    shown = [i for i in issues if i["severity"] in chosen and where in ("all", i["table_name"])]
    columns = ["issue_id", "severity", "blocks_publication", "rule_id", "table_name", "record_id", "field", "message",
               "status"]
    picked = table(logic.with_blocking(shown), columns,
                   empty_text="No issue with these filters.", key=f"issues-{run_id}", on_select="rerun",
                   selection_mode="single-row")
    if run["issue_count"] > len(issues):
        st.caption(f"The first {len(issues):,} of {run['issue_count']:,} issues are listed; the export on the Data "
                   "quality page has them all.")
    rows = picked.selection.rows if picked else []
    if not rows:
        st.caption("Select an issue to see it in full: its rule, the record as uploaded beside the trusted data, "
                   "what else is wrong with it" + (", and to propose a correction." if
                                                   api().can("corrections:propose") else "."))
        return
    issue = shown[rows[0]]
    try:
        detail = api().get(f"/validation/issues/{issue['issue_id']}")
    except ApiError as error:
        return handle(error)
    with panel(f"Issue {issue['issue_id']}: {issue['rule_id']} {issue['rule_name']}"):
        issue_detail(detail)
        if api().can("corrections:propose") and issue["status"] != "Resolved":
            proposal_form(batch_id, issue)


def issue_detail(detail: dict) -> None:
    """One issue in full (GET /validation/issues/{id}): what is wrong, what to do, the record as uploaded beside
    the trusted data now, the other issues on that record and the corrections already proposed for it."""
    issue, summary = detail["issue"], logic.issue_summary(detail)
    figures(summary["figures"], helps=summary["helps"])
    st.text("What is wrong: " + logic.neutralise(issue["message"]))
    st.text("What to do: " + logic.neutralise(issue["action"]))
    st.caption(summary["held"])
    if issue["related_id"]:
        st.text("Related record: " + logic.neutralise(issue["related_id"]))
    if detail["trusted_integrity"] == "mismatch":
        st.error("The trusted record does not match its seal: it was changed outside publication. Tell the "
                 "auditor.", icon=":material/gpp_bad:")
    if summary["copies"]:
        st.warning(summary["copies"], icon=":material/content_copy:")
    if detail["record"] or detail["trusted"]:
        st.subheader("The record")
        if summary["trusted_note"]:
            st.caption(summary["trusted_note"])
        columns = ["field", "as_uploaded", "trusted_now", "note"] if detail["trusted"] is not None else \
            ["field", "as_uploaded", "note"]                    # nothing to compare with yet
        table(logic.issue_record_rows(detail), columns,
              column_config={"as_uploaded": "As uploaded", "trusted_now": "Trusted data now"})
        st.caption("Values are shown as your role may see them (sensitive fields masked by the API).")
    if detail["same_record"]:
        st.subheader("Other issues on this record")
        table(logic.with_blocking(detail["same_record"]), ["issue_id", "severity", "blocks_publication", "rule_id",
                                                           "field", "message", "status"])
    if detail["corrections"]:
        st.subheader("Corrections for this record")
        table(detail["corrections"], ["request_id", "status", "action", "field", "proposed_by", "decided_by"])


def proposal_form(batch_id: int, issue: dict) -> None:
    with st.form(f"propose-{issue['issue_id']}", border=False):
        st.subheader("Propose a correction")
        st.caption(f"{issue['table_name']} record {logic.neutralise(issue['record_id'])}. Nothing changes until "
                   "another engineer approves it.")
        action = st.selectbox("Change", list(ACTIONS), format_func=ACTIONS.get)
        fields = logic.issue_fields(issue)
        if len(fields) > 1:                                  # "latitude,longitude": one correction per field
            field = st.selectbox("Field", fields, help="One correction changes one field: propose one for each.")
        else:
            field = st.text_input("Field", value=fields[0] if fields else "", max_chars=40,
                                  help="For a changed value: the field to change.")
        value = st.text_input("Correct value", max_chars=200,
                              help="For a changed value: the new value. For a new ID: the new site ID.")
        source = st.text_input("Where the correct value comes from", max_chars=200,
                               placeholder="for example Site survey, October 2026")
        why = st.text_area("Why", max_chars=1000, placeholder="What you checked (at least 10 characters).")
        if st.form_submit_button("Propose", type="primary", icon=":material/edit_note:"):
            body = logic.correction_body(batch_id, issue, issue["table_name"], issue["record_id"], action, field,
                                         value, source, why)
            try:
                result = api().post("/corrections", body)
            except ApiError as error:
                return handle(error)
            notice("success", f"Correction {result['request_id']} proposed. Another engineer must approve it.")


def corrections_tab(data: dict) -> None:
    if not api().can("corrections:read"):
        st.caption("Corrections are shown to engineers, analysts and auditors.")
        return
    if not data["corrections"]:
        empty("No correction for this upload yet. Select an issue on the Check tab to propose one.")
        return
    status = st.selectbox("Status", ["all", "pending", "approved", "rejected"],
                          format_func=lambda s: "Every status" if s == "all" else s.capitalize())
    shown = [c for c in data["corrections"] if status in ("all", c["status"])]
    picked = table(shown, ["request_id", "status", "table_name", "record_id", "action", "field", "old_value",
                           "proposed_value", "proposed_by", "proposed_at", "decided_by"],
                   empty_text="No correction with this status.", key="corrections", on_select="rerun",
                   selection_mode="single-row")
    rows = picked.selection.rows if picked else []
    if not rows:
        st.caption("Select a correction to see its source and reason" + (", and to approve or reject it."
                                                                          if api().can("corrections:approve") else "."))
        return
    correction = shown[rows[0]]
    with panel(f"Correction {correction['request_id']} ({correction['status']})"):
        st.text("Source: " + logic.neutralise(correction["source_reference"]))
        st.text("Why: " + logic.neutralise(correction["justification"]))
        if correction["decision_note"]:
            st.text("Decision note: " + logic.neutralise(correction["decision_note"]))
        if not api().can("corrections:approve") or correction["status"] != "pending":
            return
        if not logic.may_decide(correction, api().me.get("username", "")):
            st.info("You proposed this correction: another engineer must approve it (four-eyes rule).",
                    icon=":material/group:")
            return
        decision_form(correction)


def decision_form(correction: dict) -> None:
    with st.form(f"decide-{correction['request_id']}", border=False):
        note = st.text_area("Note", max_chars=1000, help="Required to reject: say why.",
                            placeholder="What you checked before deciding.")
        buttons = st.container(horizontal=True, gap="small")
        approve = buttons.form_submit_button("Approve", type="primary", icon=":material/check:")
        reject = buttons.form_submit_button("Reject", icon=":material/close:")
    if approve or reject:
        decision = "approve" if approve else "reject"
        try:
            api().post(f"/corrections/{correction['request_id']}/{decision}", {"note": note})
        except ApiError as error:
            return handle(error)
        notice("success", f"Correction {correction['request_id']} {decision}d. Check again with the approved "
                          "corrections before publishing.")


def publish_tab(data: dict) -> None:
    if data["publications"]:
        published = data["publications"][0]
        st.success(f"Published as publication {published['publication_id']}: "
                   f"{published['records_published']:,} records sealed in the trusted data.",
                   icon=":material/verified:")
        publication_figures(published)
        try:
            held = api().get(f"/publications/{published['publication_id']}/held-back", limit=100)
        except ApiError as error:
            return handle(error)
        if held["total"]:
            with panel("Held back", "Records with a blocking issue, and every record that depends on them."):
                table(held["items"], ["table_name", "record_id", "reasons"])
                if held["total"] > len(held["items"]):
                    st.caption(f"The first {len(held['items'])} of {held['total']:,} are listed.")
        return
    if not data["corrected_runs"]:
        empty("Publication starts from a run with the approved corrections applied: on the Check tab, choose "
              "Check again with the approved corrections.")
        return
    run = data["corrected_runs"][0]
    current = next(s for s in data["steps"] if s["step"] == "Check again")["done"]
    st.text(logic.run_label(run))
    if not current:
        st.warning("Corrections were approved after this run: check again first, or the API refuses to publish.",
                   icon=":material/warning:")
    if not api().can("core:publish"):
        st.caption("Only a RAN Engineer publishes.")
        return
    with st.form("publish", border=False):
        reviewed = st.checkbox(f"I reviewed the issues of run {run['run_id']}. Records with a blocking issue will be "
                               "held back, with every record that depends on them.")
        submitted = st.form_submit_button("Publish into the trusted data", type="primary", icon=":material/verified:")
    if submitted and not reviewed:
        st.warning("Tick the box first: publication cannot be undone.", icon=":material/warning:")
    elif submitted:
        try:
            with st.spinner("Publishing and sealing the records…"):
                result = api().post("/publications", {"run_id": run["run_id"]}, timeout=WORK_TIMEOUT_SECONDS)
        except ApiError as error:
            return handle(error)
        notice("success", f"Publication {result['publication_id']}: {result['records_published']:,} records "
                          f"published and sealed, {result['records_held_back']:,} held back.")


# --------------------------------------------------------------------------- check a sheet

DEPARTMENT_HELP = ("The section of Beyon the sheet comes from. Its score is listed under it on the Data quality page "
                   "(Department files). Only the counts and the score are kept, never the file, its name or a value.")


def department_choice(key: str) -> str | None:
    """The department a sheet comes from, chosen from the fixed list (never typed); None until one is chosen."""
    return st.selectbox("Department the sheet comes from", list(logic.DEPARTMENTS), index=None, key=key,
                        format_func=logic.DEPARTMENTS.get, placeholder="Choose a department", help=DEPARTMENT_HELP)


def sheet_page() -> None:
    header("Check a sheet", "Any site sheet, as it is. The file goes only to the API, which checks it against the "
                            "sheet rules and analyses every column. No copy is kept and no value from it is logged: "
                            "only its counts and score, under the department you choose, for the Data quality page.")
    with st.container(border=True):
        department = department_choice("sheet-department")
        upload = st.file_uploader("Sheet to check", type=["xlsx", "csv"],
                                  help="One Excel (.xlsx) or CSV file, any name and layout, at most 20 MB. Macros, "
                                       "oversized files and other file types are refused: check any other file for "
                                       "safety on the Check a file page.")
        if upload is not None and department is None:
            st.caption("Choose the department the sheet comes from, then check it.")
        if upload is not None and st.button("Check the sheet", type="primary", icon=":material/fact_check:",
                                            disabled=department is None):
            try:
                with st.spinner("Checking and analysing the sheet…"):
                    result = api().post_file("/sheets/check", upload.name, upload.getvalue(), department=department)
            except ApiError as error:
                return handle(error)
            st.session_state["sheet_check"] = (upload.file_id, result)
    if upload is None:
        st.session_state.pop("sheet_check", None)          # the result goes when the file is removed
        return
    saved = st.session_state.get("sheet_check")
    if saved and saved[0] == upload.file_id:                # never the result of another file
        sheet_result(saved[1])


def site_sheet_page() -> None:
    header("Add sites", "New sites from one sheet. Its sites are checked at once against the rules; another "
                        "engineer then approves, and only the new, correct sites join the official data. Every row "
                        "that is kept out says why.")
    me, can_upload, can_decide = (api().me.get("username", ""), api().can("datasets:upload"),
                                  api().can("site_sheets:decide"))
    if can_upload:
        with panel("Upload a sheet of new sites", "One Excel (.xlsx) or CSV file, at most 20 MB. Its first row must "
                                                  "be the site columns, in this order: "
                                                  f"{', '.join(logic.SITE_COLUMNS)}."):
            upload = st.file_uploader("Sheet of new sites", type=["xlsx", "csv"], key="site-sheet-file",
                                      help="Only its type is sent with it, never its name. A site already in the "
                                           "official data is not changed here: changes come with the monthly "
                                           "upload.")
            st.download_button("Empty sheet with the columns", ",".join(logic.SITE_COLUMNS) + "\r\n",
                               file_name="new_sites.csv", mime="text/csv", icon=":material/download:",
                               help="A CSV file with the site columns only: fill one row per new site.")
            if upload is not None and st.button("Check and upload", type="primary", icon=":material/upload_file:"):
                try:
                    with st.spinner("Checking the sites…"):
                        sheet = api().post_file("/site-sheets", logic.upload_name(upload.name), upload.getvalue())
                except ApiError as error:
                    return handle(error)
                st.session_state["site-sheet"] = sheet["sheet_id"]
    try:
        with st.spinner("Loading the sheets…"):
            data = logic.site_sheets_view(api(), st.session_state.get("site-sheet"))
    except ApiError as error:
        return handle(error)
    if not data["sheets"]:
        empty("No sheet of new sites yet." + (" Upload one above." if can_upload else ""))
        return
    labels = {s["sheet_id"]: logic.sheet_label(s) for s in data["sheets"]}
    chosen = st.selectbox("Sheet", list(labels), format_func=labels.get, key="site-sheet-choice",
                          index=list(labels).index(data["sheet"]["sheet_id"]), help="The newest sheet is first.")
    sheet = data["sheet"] if chosen == data["sheet"]["sheet_id"] else api().get(f"/site-sheets/{chosen}")
    kind, text = logic.sheet_state(sheet, me, can_decide)
    {"success": st.success, "error": st.error, "warning": st.warning}.get(kind, st.info)(
        text, icon={"success": ":material/check_circle:", "error": ":material/block:",
                    "warning": ":material/warning:"}.get(kind, ":material/info:"))
    figures([("Sites in the sheet", f"{sheet['rows']:,}"),
             ("Added" if sheet["status"] == "Added" else "To add", f"{sheet['to_add']:,}"),
             ("Kept out", f"{sheet['kept_out']:,}")],
            notes={"Sites in the sheet": f"Uploaded by {logic.neutralise(sheet['uploaded_by'])}.",
                   "To add": "New and correct: they join the official data when approved.",
                   "Added": "They are in the official data now, sealed.",
                   "Kept out": "Already official, a probable duplicate, or a problem to fix: see each row."})
    if sheet["status"] == "Waits for approval" and can_decide and sheet["uploaded_by"] != me:
        with st.container(horizontal=True, gap="small"):
            if st.button("Approve and add the new sites", type="primary", icon=":material/done_all:"):
                return decide_sheet(sheet["sheet_id"], "approve", {})
            note = st.text_input("Why it is refused (optional)", max_chars=500, key="site-sheet-note")
            if st.button("Refuse", icon=":material/block:"):
                return decide_sheet(sheet["sheet_id"], "reject", {"note": note or None})
    with panel("Row by row", "Each site of the sheet: to add (or added), or kept out and why."):
        table(sheet["items"], logic.SHEET_COLUMNS, empty_text="No site in this sheet.")


def decide_sheet(sheet_id: int, action: str, body: dict) -> None:
    try:
        with st.spinner("Adding the sites…" if action == "approve" else "Refusing the sheet…"):
            api().post(f"/site-sheets/{sheet_id}/{action}", body)
    except ApiError as error:
        return handle(error)
    st.session_state["site-sheet"] = sheet_id
    st.rerun()


def file_page() -> None:
    header("Check a file", "Any file, before you open it: an attachment, a download, a file from a USB stick. The "
                           "API checks it with RAN Guard's checks and the ClamAV antivirus without opening it, then "
                           "deletes it. Its name is never sent: only its type.")
    with st.container(border=True):
        upload = st.file_uploader("File to check", help="Any type, at most 20 MB. The dashboard sends the file as "
                                                        "\"upload\" plus its extension, so its name never leaves "
                                                        "your browser.")
        if upload is not None and st.button("Check the file", type="primary", icon=":material/policy:"):
            try:
                with st.spinner("Checking the file…"):
                    result = api().post_file("/files/scan", logic.upload_name(upload.name), upload.getvalue())
            except ApiError as error:
                return handle(error)
            st.session_state["file_check"] = (upload.file_id, result)
    if upload is None:
        st.session_state.pop("file_check", None)          # the result goes when the file is removed
        what_is_checked()
        return
    saved = st.session_state.get("file_check")
    if saved and saved[0] == upload.file_id:                # never the result of another file
        file_result(saved[1])


def file_result(result: dict) -> None:
    view = logic.file_view(result)
    show = {"BLOCKED": (st.error, ":material/block:"), "WARNING": (st.warning, ":material/warning:"),
            "CLEAN": (st.success, ":material/check_circle:")}[view["verdict"]]
    show[0](f"{view['verdict']}: {view['meaning']} {view['next_step']}", icon=show[1])
    figures([("Verdict", view["verdict"]), ("Points found", view["found"]), ("Real type", view["type"]),
             ("Size", view["size"])],
            {"Points found": "Checks that gave Blocked or Warning.",
             "Real type": "From the file's first bytes, not from its name. Extension sent: " + view["extension"]})
    with panel("Checks", "Blocked and Warning first. A link or a macro word shown here comes from inside the file: "
                         "do not open or copy it."):
        table(view["checks"], ["check", "result", "detail"], column_config={
            "check": st.column_config.TextColumn("Check", width="small"),
            "result": st.column_config.TextColumn("Result", width="small"),
            "detail": st.column_config.TextColumn("Detail", width="large", help="Select a cell to read all of it.")})
    if view["antivirus"]:
        st.caption(f"Antivirus: {view['antivirus']}.")                 # which signatures were used
    st.caption(view["not_checked"])
    st.caption(f"Checked in {view['seconds']:.1f} s. The file was deleted after the check. Its fingerprint (SHA-256), "
               "kept in the audit log with the verdict, for IT Security:")
    st.code(view["sha256"], language=None)


def what_is_checked() -> None:
    with panel("What is checked", "The same checks as RAN Guard on a computer; the antivirus is ClamAV here, "
                                  "Windows Defender there."):
        st.markdown("\n".join(f"* **{name}** ({kinds}): {what}" for name, kinds, what in logic.FILE_CHECKS))   # our text
        st.caption(logic.NOT_CHECKED)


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


def triage_form(kind: str, path: str, choices: dict, hint: str | None = None) -> None:
    """Confirm, dismiss or reopen one finding, chosen from a list (DC-58: it was a typed ID, offered even when the
    run had no finding). Nothing to review: no form."""
    if not choices:
        return
    with st.expander(f"Review {kind}", icon=":material/rate_review:"):
        if hint:
            st.caption(hint)
        with st.form(f"triage-{kind}", clear_on_submit=True, border=False):
            item_id = st.selectbox("Finding", list(choices), format_func=choices.get, index=None,
                                   placeholder="Choose a finding", help="The same findings as the table above.")
            decision = st.selectbox("Decision", ["confirmed", "false_positive", "open"],
                                    format_func=lambda s: s.replace("_", " ").capitalize())
            note = st.text_area("Note (what you checked)", max_chars=1000,
                                placeholder="What you compared, and with which source.")
            if st.form_submit_button("Save decision", type="primary", icon=":material/save:"):
                if item_id is None:
                    st.warning("Choose a finding first.", icon=":material/info:")
                    return
                try:
                    api().post(path.format(int(item_id)), {"status": decision, "note": note})
                    st.success("Decision saved and logged.", icon=":material/check_circle:")
                except ApiError as error:
                    handle(error)
