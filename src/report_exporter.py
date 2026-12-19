"""Report and dataset exporters for ChronoTrace.

Generates CSV, JSON (with full chain-of-custody hashes and raw record provenance),
and a clean standalone printable HTML forensic timeline report.
"""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone

from src.correlator import CorrelationFinding
from src.event_processor import ForensicEvent, friendly_parse_method
from src.file_loader import LoadedFile, format_file_size


def export_timeline_csv(
    events: list[ForensicEvent],
    deltas: dict[str, str],
    display_tz: str = "UTC",
) -> bytes:
    """Export the reconstructed chronological timeline as UTF-8 CSV bytes."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "event_id",
            "normalized_utc_iso",
            f"display_time_{display_tz}",
            "delta_prev",
            "source_file",
            "source_sha256",
            "original_record_number",
            "raw_timestamp",
            "parse_method",
            "assumed_tz",
            "clock_skew_seconds",
            "severity",
            "event_type",
            "description",
            "entities",
        ]
    )
    for ev in events:
        writer.writerow(
            [
                ev.event_id,
                ev.timestamp_iso or "",
                ev.formatted_time(display_tz),
                deltas.get(ev.event_id, ""),
                ev.source_file,
                ev.source_sha256,
                ev.record_number,
                ev.raw_timestamp or "",
                ev.parse_method,
                ev.assumed_tz,
                ev.clock_skew_seconds,
                ev.severity,
                ev.event_type,
                ev.description,
                "; ".join(ev.all_entity_tags),
            ]
        )
    return buffer.getvalue().encode("utf-8")


def export_timeline_json(
    case_name: str,
    analyst_notes: str,
    loaded_files: list[LoadedFile],
    events: list[ForensicEvent],
    unparsed_events: list[ForensicEvent],
    findings: list[CorrelationFinding],
    display_tz: str = "UTC",
) -> bytes:
    """Export a structured JSON bundle containing provenance, findings, and raw links."""
    payload = {
        "report_metadata": {
            "tool": "ChronoTrace – Digital Crime Timeline Reconstructor",
            "case_name": case_name,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "display_timezone": display_tz,
            "analyst_notes": analyst_notes,
        },
        "evidence_sources": [
            {
                "filename": f.filename,
                "format": f.format_note,
                "size_bytes": f.size_bytes,
                "row_count": f.row_count,
                "sha256": f.sha256,
                "status": f.status,
            }
            for f in loaded_files
        ],
        "correlation_findings": [
            {
                "finding_id": pat.finding_id,
                "rule_name": pat.rule_name,
                "severity": pat.severity,
                "summary": pat.summary,
                "shared_entities": pat.shared_entities,
                "event_ids": pat.event_ids,
                "sources_involved": pat.sources_involved,
                "start_time_utc": pat.start_time.isoformat(),
                "end_time_utc": pat.end_time.isoformat(),
            }
            for pat in findings
        ],
        "timeline_events": [
            {
                "event_id": ev.event_id,
                "normalized_utc_iso": ev.timestamp_iso,
                "display_time": ev.formatted_time(display_tz),
                "source_file": ev.source_file,
                "source_sha256": ev.source_sha256,
                "original_record_number": ev.record_number,
                "raw_timestamp": ev.raw_timestamp,
                "parse_method": ev.parse_method,
                "assumed_tz": ev.assumed_tz,
                "clock_skew_seconds": ev.clock_skew_seconds,
                "severity": ev.severity,
                "event_type": ev.event_type,
                "description": ev.description,
                "entities": ev.entities,
                "original_record": ev.raw_record,
            }
            for ev in events
        ],
        "unparsed_events": [
            {
                "event_id": ev.event_id,
                "source_file": ev.source_file,
                "original_record_number": ev.record_number,
                "raw_timestamp": ev.raw_timestamp,
                "description": ev.description,
                "original_record": ev.raw_record,
            }
            for ev in unparsed_events
        ],
    }
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def export_html_report(
    case_name: str,
    analyst_notes: str,
    loaded_files: list[LoadedFile],
    events: list[ForensicEvent],
    unparsed_events: list[ForensicEvent],
    findings: list[CorrelationFinding],
    deltas: dict[str, str],
    display_tz: str = "UTC",
) -> bytes:
    """Generate a self-contained, printable HTML forensic investigation report."""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    sev_color = {
        "Critical": "#B91C1C",
        "High": "#C2410C",
        "Medium": "#A16207",
        "Low": "#0369A1",
        "Info": "#475569",
    }

    evidence_rows = "\n".join(
        f"<tr>"
        f"<td>{html.escape(f.filename)}</td>"
        f"<td>{html.escape(f.format_note)}</td>"
        f"<td>{format_file_size(f.size_bytes)}</td>"
        f"<td>{f.row_count}</td>"
        f"<td class='mono'>{html.escape(f.sha256)}</td>"
        f"</tr>"
        for f in loaded_files
        if f.is_valid
    )

    if findings:
        finding_cards = "\n".join(
            f"<div class='finding'>"
            f"<div class='finding-head'>"
            f"<span class='badge' style='background:{sev_color.get(pat.severity, '#475569')}'>{html.escape(pat.severity)}</span> "
            f"<strong>{html.escape(pat.finding_id)}: {html.escape(pat.rule_name)}</strong>"
            f"</div>"
            f"<p>{html.escape(pat.summary)}</p>"
            f"<p class='meta'><strong>Events:</strong> {html.escape(', '.join(pat.event_ids))} | "
            f"<strong>Files:</strong> {html.escape(', '.join(pat.sources_involved))} | "
            f"<strong>In common:</strong> {html.escape(', '.join(pat.shared_entities))}</p>"
            f"</div>"
            for pat in findings
        )
    else:
        finding_cards = "<p class='muted'>No related event groups matched the current time window.</p>"

    timeline_rows = "\n".join(
        f"<tr>"
        f"<td class='mono'>{html.escape(ev.event_id)}</td>"
        f"<td class='mono'>{html.escape(ev.formatted_time(display_tz))}</td>"
        f"<td class='mono'>{html.escape(deltas.get(ev.event_id, ''))}</td>"
        f"<td>{html.escape(ev.source_file)} <span class='muted'>row #{ev.record_number}</span></td>"
        f"<td><span class='badge' style='background:{sev_color.get(ev.severity, '#475569')}'>{html.escape(ev.severity)}</span></td>"
        f"<td>{html.escape(ev.event_type)}</td>"
        f"<td>{html.escape(ev.description)}"
        f"<div class='raw-ts'>Original date: {html.escape(ev.raw_timestamp or '-')} ({html.escape(friendly_parse_method(ev.parse_method))})</div></td>"
        f"</tr>"
        for ev in events
    )

    notes_html = html.escape(analyst_notes).replace("\n", "<br>") if analyst_notes.strip() else "<em>No notes added.</em>"

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ChronoTrace Report - {html.escape(case_name)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1F2937; margin: 28px; line-height: 1.45; }}
  h1 {{ margin-bottom: 4px; }}
  h2 {{ border-bottom: 1px solid #D1D5DB; padding-bottom: 4px; margin-top: 24px; font-size: 18px; }}
  .subtitle {{ color: #4B5563; margin-top: 0; font-size: 13px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0; }}
  .meta-card {{ background: #F9FAFB; border: 1px solid #E5E7EB; border-radius: 4px; padding: 10px 12px; }}
  .meta-label {{ font-size: 11px; color: #6B7280; }}
  .meta-val {{ font-size: 18px; font-weight: 600; margin-top: 2px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }}
  th, td {{ border: 1px solid #E5E7EB; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #F3F4F6; font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; }}
  .badge {{ color: #fff; padding: 2px 6px; border-radius: 3px; font-size: 10px; font-weight: 600; display: inline-block; }}
  .finding {{ background: #F9FAFB; border: 1px solid #E5E7EB; border-left: 3px solid #2563EB; padding: 10px 12px; margin: 8px 0; border-radius: 4px; }}
  .finding p {{ margin: 4px 0; font-size: 13px; }}
  .meta, .raw-ts, .muted {{ color: #6B7280; font-size: 11px; }}
  .notes {{ background: #F9FAFB; border: 1px solid #E5E7EB; padding: 12px; border-radius: 4px; font-size: 13px; }}
  @media print {{ body {{ margin: 14px; }} }}
</style>
</head>
<body>
  <h1>ChronoTrace Timeline Report</h1>
  <p class="subtitle">Case: <strong>{html.escape(case_name)}</strong> | Created: {html.escape(generated)} | Timezone: {html.escape(display_tz)}</p>

  <div class="meta-grid">
    <div class="meta-card"><div class="meta-label">Files Loaded</div><div class="meta-val">{sum(1 for f in loaded_files if f.is_valid)}</div></div>
    <div class="meta-card"><div class="meta-label">Timeline Events</div><div class="meta-val">{len(events)}</div></div>
    <div class="meta-card"><div class="meta-label">Unreadable Dates</div><div class="meta-val">{len(unparsed_events)}</div></div>
    <div class="meta-card"><div class="meta-label">Related Groups</div><div class="meta-val">{len(findings)}</div></div>
  </div>

  <h2>1. Files &amp; SHA-256 Fingerprints</h2>
  <table>
    <thead><tr><th>File</th><th>Format</th><th>Size</th><th>Rows</th><th>SHA-256 Fingerprint</th></tr></thead>
    <tbody>{evidence_rows}</tbody>
  </table>

  <h2>2. Related Event Groups</h2>
  {finding_cards}

  <h2>3. Sorted Timeline ({len(events)} events)</h2>
  <table>
    <thead><tr><th>ID</th><th>Time</th><th>Gap</th><th>File &amp; Row</th><th>Priority</th><th>Type</th><th>What Happened</th></tr></thead>
    <tbody>{timeline_rows}</tbody>
  </table>

  <h2>4. Notes</h2>
  <div class="notes">{notes_html}</div>
</body>
</html>
"""
    return doc.encode("utf-8")
