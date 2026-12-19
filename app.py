"""ChronoTrace - log timeline builder for digital investigations.

Reads multiple CSV and JSON log files, fixes mixed date/time formats and
timezones, sorts everything in order, highlights related events, and lets
you inspect the exact original row for any event.
"""

from __future__ import annotations

import html
from collections import Counter
from pathlib import Path
from zoneinfo import ZoneInfo

import altair as alt
import pandas as pd
import streamlit as st

from src.correlator import (
    CorrelationFinding,
    build_chronology,
    compute_source_overlap,
    compute_time_deltas,
    detect_patterns,
    find_duplicate_events,
    find_related_events,
    format_delta,
    summarize_entities,
)
from src.event_processor import (
    COMMON_TIMEZONES,
    SEVERITY_ORDER,
    ForensicEvent,
    friendly_parse_method,
    normalize_dataframe,
    suggest_field_mapping,
)
from src.file_loader import (
    LoadedFile,
    format_file_size,
    load_file_from_path,
    load_multiple_files,
)
from src.report_exporter import (
    export_html_report,
    export_timeline_csv,
    export_timeline_json,
)

SAMPLE_LOGS_DIR = Path(__file__).resolve().parent / "sample_logs"
SAMPLE_CASE_FILES = (
    "auth_events.csv",
    "firewall_logs.json",
    "endpoint_edr.json",
    "vpn_access.json",
    "browser_downloads.csv",
)

LEVEL_COLORS = {
    "Critical": "#DC2626",
    "High": "#EA580C",
    "Medium": "#CA8A04",
    "Low": "#2563EB",
    "Info": "#6B7280",
}

st.set_page_config(
    page_title="ChronoTrace",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Keep styling minimal so it feels like a straightforward working tool.
st.markdown(
    """
    <style>
        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2rem;
        }
        .col-tag {
            display: inline-block;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 0.8rem;
            background: #F3F4F6;
            color: #1F2937;
            border: 1px solid #D1D5DB;
            border-radius: 4px;
            padding: 0.16rem 0.45rem;
            margin: 0.15rem 0.25rem 0.15rem 0;
        }
        .detail-box {
            background: #F9FAFB;
            border: 1px solid #E5E7EB;
            border-left: 3px solid #2563EB;
            border-radius: 6px;
            padding: 0.85rem 1rem;
            margin-bottom: 0.75rem;
            font-size: 0.92rem;
            color: #1F2937;
        }
        .group-card {
            background: #F9FAFB;
            border: 1px solid #E5E7EB;
            border-radius: 6px;
            padding: 0.8rem 1rem;
            margin-bottom: 0.6rem;
        }
        .level-tag {
            display: inline-block;
            font-size: 0.72rem;
            font-weight: 600;
            color: #FFFFFF;
            border-radius: 4px;
            padding: 0.12rem 0.45rem;
            margin-right: 0.4rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


def build_status_table(results: list[LoadedFile]) -> pd.DataFrame:
    """Build the uploaded files table."""
    rows = []
    for item in results:
        rows.append(
            {
                "File": item.filename,
                "Type": item.extension,
                "Size": format_file_size(item.size_bytes),
                "Status": "Ready" if item.is_valid else "Problem",
                "Rows": item.row_count if item.is_valid else 0,
                "Columns": len(item.columns) if item.is_valid else 0,
                "Layout": item.format_note if item.is_valid else "-",
                "Fingerprint (SHA-256)": item.short_hash,
                "Note": (
                    "Loaded"
                    if item.is_valid
                    else (item.error_message or "Could not load file")
                ),
            }
        )
    return pd.DataFrame(rows)


def build_column_summary(df: pd.DataFrame) -> pd.DataFrame:
    """List each column, type, filled row count, and an example value."""
    summary_rows = []
    for col in df.columns:
        non_null_series = df[col].dropna()
        sample_value = str(non_null_series.iloc[0]) if not non_null_series.empty else "-"
        if len(sample_value) > 70:
            sample_value = sample_value[:67] + "..."
        summary_rows.append(
            {
                "Column": col,
                "Type": str(df[col].dtype),
                "Filled Rows": f"{len(non_null_series)} / {len(df)}",
                "Example Value": sample_value,
            }
        )
    return pd.DataFrame(summary_rows)


def build_chronology_dataframe(
    events: list[ForensicEvent],
    deltas: dict[str, str],
    display_tz: str,
) -> pd.DataFrame:
    """Build the sorted timeline table."""
    rows = []
    for ev in events:
        rows.append(
            {
                "ID": ev.event_id,
                "Time": ev.formatted_time(display_tz),
                "Gap": deltas.get(ev.event_id, ""),
                "File": ev.source_file,
                "Row #": ev.record_number,
                "Priority": ev.severity,
                "Type": ev.event_type,
                "What Happened": ev.description,
                "Shared Details": ", ".join(ev.all_entity_tags[:5]) or "-",
                "Original Date Text": ev.raw_timestamp or "-",
            }
        )
    return pd.DataFrame(rows)


def load_sample_case_files() -> list[LoadedFile]:
    """Load the sample logs folder for quick testing."""
    loaded: list[LoadedFile] = []
    for filename in SAMPLE_CASE_FILES:
        path = SAMPLE_LOGS_DIR / filename
        if path.exists():
            loaded.append(load_file_from_path(path))
    return loaded


def build_timeline_chart(events: list[ForensicEvent], display_tz: str) -> alt.Chart:
    """Build an interactive dot chart grouped by source file."""
    tz = ZoneInfo(display_tz)
    chart_rows = []
    for ev in events:
        if ev.parsed_timestamp is None:
            continue
        local_dt = ev.parsed_timestamp.astimezone(tz).replace(tzinfo=None)
        chart_rows.append(
            {
                "event_id": ev.event_id,
                "time": local_dt,
                "time_label": ev.formatted_time(display_tz),
                "source_file": ev.source_file,
                "record_number": ev.record_number,
                "severity": ev.severity,
                "event_type": ev.event_type,
                "description": ev.description[:140],
                "entities": ", ".join(ev.all_entity_tags[:5]) or "-",
            }
        )

    chart_df = pd.DataFrame(chart_rows)
    domain = list(LEVEL_COLORS.keys())
    color_range = [LEVEL_COLORS[k] for k in domain]

    return (
        alt.Chart(chart_df)
        .mark_circle(size=140, opacity=0.9, stroke="#FFFFFF", strokeWidth=1.0)
        .encode(
            x=alt.X("time:T", title=f"Time ({display_tz})"),
            y=alt.Y("source_file:N", title="Log File"),
            color=alt.Color(
                "severity:N",
                title="Priority",
                scale=alt.Scale(domain=domain, range=color_range),
            ),
            tooltip=[
                alt.Tooltip("event_id:N", title="ID"),
                alt.Tooltip("time_label:N", title="Time"),
                alt.Tooltip("source_file:N", title="File"),
                alt.Tooltip("record_number:Q", title="Row #"),
                alt.Tooltip("severity:N", title="Priority"),
                alt.Tooltip("event_type:N", title="Type"),
                alt.Tooltip("description:N", title="What Happened"),
                alt.Tooltip("entities:N", title="Details"),
            ],
        )
        .properties(height=max(240, 52 * max(1, chart_df["source_file"].nunique())))
        .interactive()
    )


def build_parse_method_chart(all_events: list[ForensicEvent]) -> alt.Chart:
    """Bar chart showing which date/time formats were found."""
    counts = Counter(friendly_parse_method(ev.parse_method) for ev in all_events)
    df = pd.DataFrame(
        [{"Format": label, "Rows": count} for label, count in counts.most_common()]
    )
    return (
        alt.Chart(df)
        .mark_bar(cornerRadiusEnd=3, color="#2563EB")
        .encode(
            x=alt.X("Rows:Q", title="Number of Rows"),
            y=alt.Y("Format:N", sort="-x", title="Date Format Found"),
            tooltip=["Format:N", "Rows:Q"],
        )
        .properties(height=max(160, 32 * len(df)))
    )


def render_sidebar() -> tuple[str, str, int, str, int]:
    if "use_sample_case" not in st.session_state:
        st.session_state["use_sample_case"] = False

    with st.sidebar:
        st.subheader("ChronoTrace")
        st.caption("Turn mixed log files into one clear timeline.")
        st.divider()

        st.markdown("**Try with sample files**")
        col_a, col_b = st.columns(2)
        if col_a.button("Load sample", width="stretch", type="primary"):
            st.session_state["use_sample_case"] = True
            st.rerun()
        if col_b.button("Clear", width="stretch"):
            st.session_state["use_sample_case"] = False
            st.rerun()

        if st.session_state["use_sample_case"]:
            st.caption("Using the 5 sample logs from `sample_logs/`.")

        st.divider()
        case_name = st.text_input("Case name", value="CASE-2026-041")
        display_tz = st.selectbox(
            "Show times in timezone",
            options=COMMON_TIMEZONES,
            index=0,
            help="Changes how every date and time is shown on screen and in downloads.",
        )
        window_minutes = st.slider(
            "Match events within (minutes)",
            min_value=5,
            max_value=180,
            value=30,
            step=5,
            help="How close in time two events need to be to count as related.",
        )
        preview_rows = st.slider(
            "Rows to preview per file",
            min_value=5,
            max_value=50,
            value=10,
            step=5,
        )

        st.divider()
        analyst_notes = st.text_area(
            "Notes (saved in report)",
            height=90,
            placeholder="Write down observations or questions about the case...",
        )

    return case_name, display_tz, window_minutes, analyst_notes, preview_rows


def render_evidence_tab(
    results: list[LoadedFile],
    valid_files: list[LoadedFile],
    invalid_files: list[LoadedFile],
    preview_rows: int,
) -> dict[str, dict]:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Files Added", len(results))
    c2.metric("Loaded OK", len(valid_files))
    c3.metric("Need Attention", len(invalid_files))
    c4.metric("Total Rows", f"{sum(r.row_count for r in valid_files):,}")

    st.markdown("#### Uploaded Files")
    st.caption(
        "Each file gets a SHA-256 fingerprint (a unique code) so you can confirm later that the original file was not changed."
    )
    st.dataframe(build_status_table(results), width="stretch", hide_index=True)

    if invalid_files:
        st.markdown("#### Files That Could Not Be Loaded")
        for item in invalid_files:
            st.error(f"{item.filename}: {item.error_message}")

    configs: dict[str, dict] = {}
    if not valid_files:
        return configs

    st.divider()
    st.markdown("#### Check Columns and Time Settings")
    st.caption(
        "ChronoTrace tries to pick the right columns automatically. Open any file below to change "
        "which column holds the date, text, user, IP, or device name."
    )

    none_opt = "(None)"
    for item in valid_files:
        df = item.dataframe
        if df is None:
            continue
        suggestions = suggest_field_mapping(item.columns)
        choices = [none_opt] + item.columns

        def _idx(col_name: str | None) -> int:
            return choices.index(col_name) if col_name and col_name in item.columns else 0

        with st.expander(
            f"{item.filename} ({item.row_count:,} rows, {len(item.columns)} columns)",
            expanded=(len(valid_files) == 1),
        ):
            st.caption(f"Full SHA-256 fingerprint: `{item.sha256}`")

            m1, m2, m3 = st.columns(3)
            ts_col = m1.selectbox("Date / time column", choices, index=_idx(suggestions["timestamp_col"]), key=f"ts_{item.filename}")
            desc_col = m2.selectbox("Description column", choices, index=_idx(suggestions["description_col"]), key=f"desc_{item.filename}")
            type_col = m3.selectbox("Event type column", choices, index=_idx(suggestions["event_type_col"]), key=f"type_{item.filename}")

            e1, e2, e3 = st.columns(3)
            user_col = e1.selectbox("User column (optional)", choices, index=_idx(suggestions["user_col"]), key=f"user_{item.filename}")
            ip_col = e2.selectbox("IP address column (optional)", choices, index=_idx(suggestions["ip_col"]), key=f"ip_{item.filename}")
            host_col = e3.selectbox("Device / computer column (optional)", choices, index=_idx(suggestions["host_col"]), key=f"host_{item.filename}")

            t1, t2, t3 = st.columns(3)
            default_tz = t1.selectbox(
                "Timezone if missing in file",
                options=COMMON_TIMEZONES,
                index=0,
                key=f"tz_{item.filename}",
            )
            day_first = t2.checkbox(
                "Day comes before month (DD/MM/YYYY)",
                value=True,
                key=f"df_{item.filename}",
                help="Helps with dates like 06/12/2026 where day and month could be swapped.",
            )
            clock_skew = t3.number_input(
                "Clock offset (seconds)",
                min_value=-86400,
                max_value=86400,
                value=0,
                step=10,
                key=f"skew_{item.filename}",
                help="Shift times forward or back if this computer's clock was slightly wrong.",
            )

            configs[item.filename] = {
                "timestamp_col": None if ts_col == none_opt else ts_col,
                "description_col": None if desc_col == none_opt else desc_col,
                "event_type_col": None if type_col == none_opt else type_col,
                "user_col": None if user_col == none_opt else user_col,
                "ip_col": None if ip_col == none_opt else ip_col,
                "host_col": None if host_col == none_opt else host_col,
                "default_tz": default_tz,
                "day_first": day_first,
                "clock_skew_seconds": int(clock_skew),
            }

            sub_cols, sub_rows = st.tabs(["Columns", "Sample rows"])
            with sub_cols:
                chips_html = "".join(
                    f'<span class="col-tag">{html.escape(col)}</span>' for col in item.columns
                )
                st.markdown(chips_html, unsafe_allow_html=True)
                st.write("")
                st.dataframe(build_column_summary(df), width="stretch", hide_index=True)
            with sub_rows:
                st.dataframe(df.head(preview_rows), width="stretch", hide_index=True)

    return configs


def render_record_inspector(
    selected_event: ForensicEvent,
    all_events: list[ForensicEvent],
    display_tz: str,
    window_minutes: int,
) -> None:
    st.markdown("#### Original Row Details")
    pill_color = LEVEL_COLORS.get(selected_event.severity, "#6B7280")
    offset_text = (
        f"{selected_event.clock_skew_seconds:+d}s"
        if selected_event.clock_skew_seconds
        else "None"
    )

    st.markdown(
        f"""
        <div class="detail-box">
            <span class="level-tag" style="background:{pill_color};">{html.escape(selected_event.severity)}</span>
            <strong>{html.escape(selected_event.event_id)}</strong> &nbsp;({html.escape(selected_event.event_type)})
            <div style="margin-top:0.4rem;">{html.escape(selected_event.description)}</div>
            <div style="margin-top:0.5rem; color:#4B5563; font-size:0.83rem;">
                <strong>File:</strong> {html.escape(selected_event.source_file)}, row <strong>#{selected_event.record_number}</strong> &nbsp;|&nbsp;
                <strong>Fingerprint:</strong> <code>{html.escape(selected_event.source_sha256[:12])}...</code><br>
                <strong>Normalized ({html.escape(display_tz)}):</strong> <code>{html.escape(selected_event.formatted_time(display_tz))}</code> &nbsp;|&nbsp;
                <strong>Original text:</strong> <code>{html.escape(selected_event.raw_timestamp or '-')}</code><br>
                <strong>Format read:</strong> {html.escape(friendly_parse_method(selected_event.parse_method))} &nbsp;|&nbsp;
                <strong>Default timezone:</strong> {html.escape(selected_event.assumed_tz)} &nbsp;|&nbsp;
                <strong>Clock offset:</strong> {html.escape(offset_text)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    left, right = st.columns([1, 1.15])
    with left:
        st.markdown("**Unchanged original row**")
        st.json(selected_event.raw_record)
        if selected_event.all_entity_tags:
            chips = "".join(
                f'<span class="col-tag">{html.escape(t)}</span>'
                for t in selected_event.all_entity_tags
            )
            st.markdown(f"**Details found in this row**<br>{chips}", unsafe_allow_html=True)

    with right:
        st.markdown(f"**Other events connected within {window_minutes} minutes**")
        related = find_related_events(selected_event, all_events, window_minutes=window_minutes)
        if not related:
            st.info("No other events share the same user, IP, device, or file in this time window.")
        else:
            rel_rows = [
                {
                    "ID": ev.event_id,
                    "Time": ev.formatted_time(display_tz),
                    "File & Row": f"{ev.source_file} #{ev.record_number}",
                    "Priority": ev.severity,
                    "In Common": ", ".join(shared),
                    "What Happened": ev.description,
                }
                for ev, shared in related
            ]
            st.dataframe(pd.DataFrame(rel_rows), width="stretch", hide_index=True)


def render_timeline_tab(
    events: list[ForensicEvent],
    unparsed: list[ForensicEvent],
    findings: list[CorrelationFinding],
    deltas: dict[str, str],
    display_tz: str,
    window_minutes: int,
) -> None:
    if not events:
        st.warning("No readable dates were found. Check the date column in tab 1.")
        return

    span_sec = (events[-1].parsed_timestamp - events[0].parsed_timestamp).total_seconds()  # type: ignore[operator]
    high_count = sum(1 for e in events if e.severity in {"Critical", "High"})
    sources_list = sorted({e.source_file for e in events})

    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Events", len(events))
    k2.metric("Files", len(sources_list))
    k3.metric("Time Span", format_delta(span_sec).lstrip("+") or "0s")
    k4.metric("Related Groups", len(findings))
    k5.metric("Important Events", high_count)
    k6.metric("Unreadable Dates", len(unparsed))

    all_entity_tags = sorted({tag for ev in events for tag in ev.all_entity_tags})
    f1, f2, f3, f4 = st.columns([1.4, 1.1, 1.0, 1.1])
    search_query = f1.text_input("Search text, user, IP, or file", placeholder="e.g. backup, 10.0.4.18, sudo")
    selected_sources = f2.multiselect("Files", options=sources_list, default=sources_list)
    selected_severities = f3.multiselect("Priority", options=list(SEVERITY_ORDER), default=list(SEVERITY_ORDER))
    entity_filter = f4.selectbox("Focus on one item", options=["(Show all)"] + all_entity_tags)

    filtered = [
        ev
        for ev in events
        if ev.source_file in selected_sources
        and ev.severity in selected_severities
        and (entity_filter == "(Show all)" or entity_filter in ev.all_entity_tags)
        and (
            not search_query.strip()
            or search_query.strip().lower()
            in f"{ev.event_id} {ev.event_type} {ev.description} {' '.join(ev.all_entity_tags)} {ev.source_file}".lower()
        )
    ]

    if not filtered:
        st.info("No events match those filters. Try clearing one.")
        return

    filtered_deltas = compute_time_deltas(filtered)

    st.markdown(f"#### Timeline Overview ({len(filtered)} events)")
    st.caption("Scroll or drag on the chart to zoom in on a specific time range. Hover over any dot for details.")
    st.altair_chart(build_timeline_chart(filtered, display_tz), width="stretch")

    st.markdown("#### Ordered Events")
    st.caption("Click a row or choose an event ID below to open the original record.")
    chron_df = build_chronology_dataframe(filtered, filtered_deltas, display_tz)
    selection_state = st.dataframe(
        chron_df,
        width="stretch",
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="chronology_table",
    )

    event_lookup = {ev.event_id: ev for ev in filtered}
    id_options = [ev.event_id for ev in filtered]
    default_idx = 0

    selected_rows = []
    if selection_state is not None and hasattr(selection_state, "selection"):
        selected_rows = selection_state.selection.get("rows", [])
    if selected_rows and 0 <= selected_rows[0] < len(id_options):
        default_idx = selected_rows[0]

    chosen_id = st.selectbox(
        "Open original row for event",
        options=id_options,
        index=default_idx,
        format_func=lambda eid: f"{eid} | {event_lookup[eid].formatted_time(display_tz)} | {event_lookup[eid].source_file} (row {event_lookup[eid].record_number})",
    )

    st.divider()
    render_record_inspector(event_lookup[chosen_id], events, display_tz, window_minutes)


def render_correlations_tab(
    events: list[ForensicEvent],
    findings: list[CorrelationFinding],
    display_tz: str,
    window_minutes: int,
) -> None:
    entities = summarize_entities(events)
    cross_source_entities = [e for e in entities if e.source_count >= 2]
    event_map = {e.event_id: e for e in events}

    c1, c2, c3 = st.columns(3)
    c1.metric("Related Event Groups", len(findings))
    c2.metric("Seen in 2+ Files", len(cross_source_entities))
    c3.metric("Total Users / IPs / Devices", len(entities))

    st.markdown(f"#### Notable Patterns (within {window_minutes} minutes)")
    st.caption(
        "These groups are flagged using simple, transparent rules such as repeated failed logins "
        "followed by a login, admin commands before sensitive actions, and downloads followed by outbound traffic."
    )

    if not findings:
        st.info("No patterns matched with the current time window. Try increasing the minutes slider in the sidebar.")
    else:
        for pat in findings:
            pill_color = LEVEL_COLORS.get(pat.severity, "#6B7280")
            st.markdown(
                f"""
                <div class="group-card">
                    <span class="level-tag" style="background:{pill_color};">{html.escape(pat.severity)}</span>
                    <strong>{html.escape(pat.finding_id)}: {html.escape(pat.rule_name)}</strong>
                    <div style="margin-top:0.35rem; color:#1F2937;">{html.escape(pat.summary)}</div>
                    <div style="margin-top:0.3rem; color:#4B5563; font-size:0.83rem;">
                        <strong>Files:</strong> {html.escape(', '.join(pat.sources_involved))} &nbsp;|&nbsp;
                        <strong>Common details:</strong> {html.escape(', '.join(pat.shared_entities))} &nbsp;|&nbsp;
                        <strong>Events:</strong> {html.escape(', '.join(pat.event_ids))}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            with st.expander(f"Show events in {pat.finding_id} ({len(pat.event_ids)} rows)"):
                chain_rows = [
                    {
                        "ID": eid,
                        "Time": event_map[eid].formatted_time(display_tz),
                        "File & Row": f"{event_map[eid].source_file} #{event_map[eid].record_number}",
                        "Type": event_map[eid].event_type,
                        "What Happened": event_map[eid].description,
                    }
                    for eid in pat.event_ids
                    if eid in event_map
                ]
                st.dataframe(pd.DataFrame(chain_rows), width="stretch", hide_index=True)

    st.divider()
    left, right = st.columns([1.2, 1])
    with left:
        st.markdown("#### People, IPs, Devices & Files")
        if entities:
            ent_df = pd.DataFrame(
                [
                    {
                        "Item": e.entity_tag,
                        "Kind": e.entity_type,
                        "Files": e.source_count,
                        "Count": e.event_count,
                        "Found In": ", ".join(e.sources),
                    }
                    for e in entities[:40]
                ]
            )
            st.dataframe(ent_df, width="stretch", hide_index=True)
        else:
            st.info("No usernames, IPs, or device names were found.")

    with right:
        st.markdown("#### Shared Details Between Files")
        overlap_rows = compute_source_overlap(events)
        if overlap_rows:
            st.dataframe(pd.DataFrame(overlap_rows), width="stretch", hide_index=True)
        else:
            st.info("Add at least two files that share a user, IP, or device.")


def render_quality_tab(
    all_events: list[ForensicEvent],
    unparsed: list[ForensicEvent],
    chronology: list[ForensicEvent],
    display_tz: str,
) -> None:
    st.markdown("#### Date Formats Found Across Your Files")
    if all_events:
        st.altair_chart(build_parse_method_chart(all_events), width="stretch")

    st.markdown(f"#### Rows With Unreadable Dates ({len(unparsed)})")
    st.caption(
        "These rows are kept here instead of being deleted so you don't miss anything. "
        "You can adjust the date column or day/month order in tab 1 if needed."
    )
    if not unparsed:
        st.success("Every row had a readable date.")
    else:
        unp_rows = [
            {
                "ID": ev.event_id,
                "File": ev.source_file,
                "Row #": ev.record_number,
                "Original Text": ev.raw_timestamp or "(blank)",
                "Reason": friendly_parse_method(ev.parse_method),
                "What Happened": ev.description,
            }
            for ev in unparsed
        ]
        st.dataframe(pd.DataFrame(unp_rows), width="stretch", hide_index=True)

    st.divider()
    duplicates = find_duplicate_events(chronology)
    st.markdown(f"#### Possible Duplicate Rows ({len(duplicates)})")
    if not duplicates:
        st.success("No duplicate events found.")
    else:
        dup_rows = [
            {
                "First Row": f"{a.event_id} ({a.source_file} #{a.record_number})",
                "Matching Row": f"{b.event_id} ({b.source_file} #{b.record_number})",
                "Time": a.formatted_time(display_tz),
                "What Happened": a.description,
            }
            for a, b in duplicates
        ]
        st.dataframe(pd.DataFrame(dup_rows), width="stretch", hide_index=True)


def render_export_tab(
    case_name: str,
    analyst_notes: str,
    loaded_files: list[LoadedFile],
    events: list[ForensicEvent],
    unparsed: list[ForensicEvent],
    findings: list[CorrelationFinding],
    deltas: dict[str, str],
    display_tz: str,
) -> None:
    st.markdown("#### Download Results")
    st.caption(
        "All downloads keep the original row numbers, raw date text, SHA-256 file fingerprints, and your notes."
    )

    safe_slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in case_name.strip()) or "chronotrace"
    csv_bytes = export_timeline_csv(events, deltas, display_tz=display_tz)
    json_bytes = export_timeline_json(
        case_name=case_name,
        analyst_notes=analyst_notes,
        loaded_files=loaded_files,
        events=events,
        unparsed_events=unparsed,
        findings=findings,
        display_tz=display_tz,
    )
    html_bytes = export_html_report(
        case_name=case_name,
        analyst_notes=analyst_notes,
        loaded_files=loaded_files,
        events=events,
        unparsed_events=unparsed,
        findings=findings,
        deltas=deltas,
        display_tz=display_tz,
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("**Spreadsheet (CSV)**")
        st.caption("Open in Excel, Google Sheets, or Python.")
        st.download_button(
            "Download CSV",
            data=csv_bytes,
            file_name=f"{safe_slug}_timeline.csv",
            mime="text/csv",
            width="stretch",
        )
    with c2:
        st.markdown("**Full Backup (JSON)**")
        st.caption("Includes every original row, unread rows, and file fingerprints.")
        st.download_button(
            "Download JSON",
            data=json_bytes,
            file_name=f"{safe_slug}_backup.json",
            mime="application/json",
            width="stretch",
        )
    with c3:
        st.markdown("**Printable Report (HTML)**")
        st.caption("Open in your browser to read or print to PDF.")
        st.download_button(
            "Download HTML Report",
            data=html_bytes,
            file_name=f"{safe_slug}_report.html",
            mime="text/html",
            width="stretch",
        )

    st.divider()
    st.write(
        f"**Summary:** {case_name} | Timezone: {display_tz} | "
        f"{sum(1 for f in loaded_files if f.is_valid)} files | "
        f"{len(events)} events | {len(unparsed)} unreadable rows | {len(findings)} related groups"
    )


def main() -> None:
    case_name, display_tz, window_minutes, analyst_notes, preview_rows = render_sidebar()

    st.title("ChronoTrace")
    st.caption(
        "Combine scattered CSV and JSON log files into one sorted timeline, "
        "spot related events, and check back to the original rows."
    )

    # Allow any extension through so unsupported files get a clear error message.
    uploaded_files = st.file_uploader(
        "Upload CSV or JSON log files (or click 'Load sample' in the sidebar)",
        accept_multiple_files=True,
    )

    results: list[LoadedFile] = []
    if uploaded_files:
        results.extend(load_multiple_files(uploaded_files))
    if st.session_state.get("use_sample_case"):
        existing_names = {r.filename for r in results}
        for sample in load_sample_case_files():
            if sample.filename not in existing_names:
                results.append(sample)

    if not results:
        st.info(
            "No files loaded yet. Upload your CSV or JSON logs above, or click "
            "'Load sample' in the sidebar to test with 5 mixed log files."
        )
        return

    valid_files = [item for item in results if item.is_valid]
    invalid_files = [item for item in results if not item.is_valid]

    tab_intake, tab_timeline, tab_corr, tab_quality, tab_export = st.tabs(
        [
            "1. Files & Columns",
            "2. Timeline",
            "3. Related Events",
            "4. Unread Rows & Checks",
            "5. Download",
        ]
    )

    with tab_intake:
        configs = render_evidence_tab(results, valid_files, invalid_files, preview_rows)

    if not valid_files:
        for tab in (tab_timeline, tab_corr, tab_quality, tab_export):
            with tab:
                st.warning("Add at least one valid CSV or JSON file first.")
        return

    all_events: list[ForensicEvent] = []
    for item in valid_files:
        if item.dataframe is None:
            continue
        cfg = configs.get(item.filename, {})
        all_events.extend(
            normalize_dataframe(
                df=item.dataframe,
                source_file=item.filename,
                timestamp_col=cfg.get("timestamp_col"),
                description_col=cfg.get("description_col"),
                event_type_col=cfg.get("event_type_col"),
                user_col=cfg.get("user_col"),
                ip_col=cfg.get("ip_col"),
                host_col=cfg.get("host_col"),
                source_sha256=item.sha256,
                default_tz=cfg.get("default_tz", "UTC"),
                day_first=cfg.get("day_first", True),
                clock_skew_seconds=cfg.get("clock_skew_seconds", 0),
            )
        )

    chronology, unparsed = build_chronology(all_events)
    deltas = compute_time_deltas(chronology)
    findings = detect_patterns(chronology, window_minutes=window_minutes)

    with tab_timeline:
        render_timeline_tab(chronology, unparsed, findings, deltas, display_tz, window_minutes)

    with tab_corr:
        render_correlations_tab(chronology, findings, display_tz, window_minutes)

    with tab_quality:
        render_quality_tab(all_events, unparsed, chronology, display_tz)

    with tab_export:
        render_export_tab(
            case_name=case_name,
            analyst_notes=analyst_notes,
            loaded_files=results,
            events=chronology,
            unparsed=unparsed,
            findings=findings,
            deltas=deltas,
            display_tz=display_tz,
        )


if __name__ == "__main__":
    main()
