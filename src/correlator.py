"""Deterministic cross-source event correlation engine for ChronoTrace.

Builds a unified chronological sequence from parsed ForensicEvent objects,
calculates time deltas, links events sharing forensic entities (IPs, users,
hosts, files), and surfaces transparent, rule-based incident patterns.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from src.event_processor import ForensicEvent


@dataclass
class CorrelationFinding:
    """Represents a deterministic, multi-event forensic pattern finding."""

    finding_id: str
    rule_name: str
    severity: str
    summary: str
    shared_entities: list[str]
    event_ids: list[str]
    start_time: datetime
    end_time: datetime
    sources_involved: list[str] = field(default_factory=list)


@dataclass
class EntitySummary:
    """Aggregates appearances of a single entity across all log sources."""

    entity_tag: str
    entity_type: str
    value: str
    event_count: int
    source_count: int
    sources: list[str]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    event_ids: list[str]


def build_chronology(
    events: list[ForensicEvent],
) -> tuple[list[ForensicEvent], list[ForensicEvent]]:
    """Sort parsed events chronologically and assign stable EVT/UNP IDs.

    Returns (chronological_events, unparsed_events). Unparsed rows are preserved
    so analysts can audit them rather than silently dropping evidence.
    """
    parsed = [ev for ev in events if ev.parsed_timestamp is not None]
    unparsed = [ev for ev in events if ev.parsed_timestamp is None]

    parsed.sort(
        key=lambda ev: (
            ev.parsed_timestamp,  # type: ignore[arg-type]
            ev.source_file.lower(),
            ev.record_number,
        )
    )
    unparsed.sort(key=lambda ev: (ev.source_file.lower(), ev.record_number))

    for idx, ev in enumerate(parsed, start=1):
        ev.event_id = f"E-{idx:03d}"
    for idx, ev in enumerate(unparsed, start=1):
        ev.event_id = f"U-{idx:03d}"

    return parsed, unparsed


def format_delta(seconds: Optional[float]) -> str:
    """Format an elapsed duration in seconds for forensic chronology display."""
    if seconds is None:
        return "Start"
    total = int(round(abs(seconds)))
    if total == 0:
        return "+0s"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"+{days}d {hours}h"
    if hours > 0:
        return f"+{hours}h {minutes:02d}m"
    if minutes > 0:
        return f"+{minutes}m {secs:02d}s"
    return f"+{secs}s"


def compute_time_deltas(events: list[ForensicEvent]) -> dict[str, str]:
    """Compute Δt relative to the immediately preceding chronological event."""
    deltas: dict[str, str] = {}
    prev_ts: Optional[datetime] = None
    for ev in events:
        if ev.parsed_timestamp is None or prev_ts is None:
            deltas[ev.event_id] = "Start"
        else:
            diff = (ev.parsed_timestamp - prev_ts).total_seconds()
            deltas[ev.event_id] = format_delta(diff)
        prev_ts = ev.parsed_timestamp
    return deltas


def _event_text(ev: ForensicEvent) -> str:
    return f"{ev.event_type} {ev.description}".lower()


def _pivot_entities(ev: ForensicEvent) -> set[str]:
    """Entities used for linking (IPs, users, hosts, files)."""
    return set(ev.all_entity_tags)


def _core_pivot_entities(ev: ForensicEvent) -> set[str]:
    """Primary correlation pivots (IPs, users, hosts — excludes generic filenames)."""
    return {tag for tag in ev.all_entity_tags if not tag.startswith("file:")}


def find_related_events(
    target: ForensicEvent,
    all_events: list[ForensicEvent],
    window_minutes: int = 30,
) -> list[tuple[ForensicEvent, list[str]]]:
    """Find events sharing at least one entity with `target` within ±window_minutes."""
    target_tags = _pivot_entities(target)
    if not target_tags:
        return []

    window = timedelta(minutes=window_minutes)
    related: list[tuple[ForensicEvent, list[str]]] = []

    for candidate in all_events:
        if candidate.event_id == target.event_id:
            continue
        shared = sorted(target_tags & _pivot_entities(candidate))
        if not shared:
            continue
        if target.parsed_timestamp and candidate.parsed_timestamp:
            if abs(candidate.parsed_timestamp - target.parsed_timestamp) > window:
                continue
        related.append((candidate, shared))

    related.sort(
        key=lambda pair: (
            pair[0].parsed_timestamp or datetime.min.replace(tzinfo=timezone.utc),
            pair[0].event_id,
        )
    )
    return related


def summarize_entities(events: list[ForensicEvent]) -> list[EntitySummary]:
    """Summarize all extracted entities, prioritizing cross-source pivots."""
    buckets: dict[str, dict] = {}
    for ev in events:
        for tag in ev.all_entity_tags:
            entity_type, value = tag.split(":", 1)
            if tag not in buckets:
                buckets[tag] = {
                    "type": entity_type,
                    "value": value,
                    "sources": set(),
                    "event_ids": [],
                    "times": [],
                }
            bucket = buckets[tag]
            bucket["sources"].add(ev.source_file)
            bucket["event_ids"].append(ev.event_id)
            if ev.parsed_timestamp is not None:
                bucket["times"].append(ev.parsed_timestamp)

    summaries: list[EntitySummary] = []
    for tag, bucket in buckets.items():
        times = sorted(bucket["times"])
        summaries.append(
            EntitySummary(
                entity_tag=tag,
                entity_type=bucket["type"],
                value=bucket["value"],
                event_count=len(bucket["event_ids"]),
                source_count=len(bucket["sources"]),
                sources=sorted(bucket["sources"]),
                first_seen=times[0] if times else None,
                last_seen=times[-1] if times else None,
                event_ids=bucket["event_ids"],
            )
        )

    summaries.sort(
        key=lambda s: (-s.source_count, -s.event_count, s.entity_type, s.value)
    )
    return summaries


def compute_source_overlap(events: list[ForensicEvent]) -> list[dict[str, object]]:
    """Compute pairwise shared-entity overlap counts between distinct log sources."""
    source_entities: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        source_entities[ev.source_file].update(_core_pivot_entities(ev))

    sources = sorted(source_entities.keys())
    rows: list[dict[str, object]] = []
    for i, src_a in enumerate(sources):
        for src_b in sources[i + 1 :]:
            shared = sorted(source_entities[src_a] & source_entities[src_b])
            if shared:
                rows.append(
                    {
                        "First File": src_a,
                        "Second File": src_b,
                        "Shared Details": len(shared),
                        "Examples": ", ".join(shared[:6]),
                    }
                )
    rows.sort(key=lambda r: -int(r["Shared Details"]))  # type: ignore[arg-type]
    return rows


def detect_patterns(
    events: list[ForensicEvent],
    window_minutes: int = 30,
) -> list[CorrelationFinding]:
    """Run transparent, rule-based correlation checks on chronological events."""
    if not events:
        return []

    window = timedelta(minutes=window_minutes)
    findings: list[CorrelationFinding] = []
    seen_signatures: set[tuple[str, tuple[str, ...]]] = set()

    def _add_finding(
        rule_name: str,
        severity: str,
        summary: str,
        matched_events: list[ForensicEvent],
        shared_entities: list[str],
    ) -> None:
        ordered = sorted(
            {ev.event_id: ev for ev in matched_events}.values(),
            key=lambda e: e.parsed_timestamp,  # type: ignore[arg-type]
        )
        ev_ids = tuple(e.event_id for e in ordered)
        sig = (rule_name, ev_ids)
        if sig in seen_signatures or len(ordered) < 2:
            return
        seen_signatures.add(sig)
        findings.append(
            CorrelationFinding(
                finding_id="",
                rule_name=rule_name,
                severity=severity,
                summary=summary,
                shared_entities=sorted(set(shared_entities)),
                event_ids=list(ev_ids),
                start_time=ordered[0].parsed_timestamp,  # type: ignore[arg-type]
                end_time=ordered[-1].parsed_timestamp,  # type: ignore[arg-type]
                sources_involved=sorted({e.source_file for e in ordered}),
            )
        )

    # Rule 1: Brute Force (≥2 failed logins) → Successful Login
    fail_terms = ("login_failed", "failed password", "invalid password", "auth_fail")
    success_terms = ("login_success", "accepted password", "logged in", "auth_success")
    fails = [ev for ev in events if ev.parsed_timestamp and any(t in _event_text(ev) for t in fail_terms)]
    successes = [ev for ev in events if ev.parsed_timestamp and any(t in _event_text(ev) for t in success_terms)]

    for succ in successes:
        succ_pivots = {t for t in _core_pivot_entities(succ) if t.startswith(("ip:", "user:"))}
        if not succ_pivots:
            continue
        matching_fails: list[ForensicEvent] = []
        shared_all: set[str] = set()
        for fail in fails:
            if fail.parsed_timestamp > succ.parsed_timestamp:  # type: ignore[operator]
                continue
            if succ.parsed_timestamp - fail.parsed_timestamp > window:  # type: ignore[operator]
                continue
            overlap = succ_pivots & _core_pivot_entities(fail)
            if overlap:
                matching_fails.append(fail)
                shared_all.update(overlap)
        if len(matching_fails) >= 2:
            _add_finding(
                rule_name="Repeated failed logins, then a success",
                severity="High",
                summary=(
                    f"{len(matching_fails)} failed login attempts happened before a successful login "
                    f"for {', '.join(sorted(shared_all))} within {window_minutes} minutes."
                ),
                matched_events=matching_fails + [succ],
                shared_entities=list(shared_all),
            )

    # Rule 2: Privilege Escalation → Sensitive File / Process Activity
    priv_terms = ("privilege_escalation", "privilege escalation", "sudo", "admin_grant", "runas")
    sens_terms = ("audit", "archive", "backup", "dump", "encodedcommand", "powershell", "ssh.exe", "shadow", "secret", "payroll", "tar.gz", "zip", "download", "cleared")
    priv_events = [ev for ev in events if ev.parsed_timestamp and any(t in _event_text(ev) for t in priv_terms)]
    sens_events = [ev for ev in events if ev.parsed_timestamp and any(t in _event_text(ev) for t in sens_terms)]

    for priv in priv_events:
        priv_pivots = _core_pivot_entities(priv)
        if not priv_pivots:
            continue
        followups: list[ForensicEvent] = []
        shared_all = set()
        for cand in sens_events:
            if cand.event_id == priv.event_id:
                continue
            if not (priv.parsed_timestamp <= cand.parsed_timestamp <= priv.parsed_timestamp + window):  # type: ignore[operator]
                continue
            overlap = priv_pivots & _core_pivot_entities(cand)
            if overlap:
                followups.append(cand)
                shared_all.update(overlap)
        if followups:
            _add_finding(
                rule_name="Admin command followed by sensitive activity",
                severity="Critical",
                summary=(
                    f"An admin/sudo event ({priv.event_id}) was followed by {len(followups)} "
                    f"sensitive action(s) involving {', '.join(sorted(shared_all))}."
                ),
                matched_events=[priv] + followups,
                shared_entities=list(shared_all),
            )

    # Rule 3: Staging / Archive / Download → Outbound Transfer or External Block
    staging_terms = ("archive", "backup", "download", "tar.gz", "zip", "compress", "export", "payroll", "database")
    exfil_terms = ("smb", "transfer", "upload", "exfil", "flagged external", "outbound", "block", "curl", "rclone", "s3")
    staging_events = [ev for ev in events if ev.parsed_timestamp and any(t in _event_text(ev) for t in staging_terms)]
    exfil_events = [ev for ev in events if ev.parsed_timestamp and any(t in _event_text(ev) for t in exfil_terms)]

    consolidated_stage: list[ForensicEvent] = []
    consolidated_outbound: dict[str, ForensicEvent] = {}
    consolidated_pivots: set[str] = set()
    for stage in staging_events:
        stage_pivots = _core_pivot_entities(stage)
        if not stage_pivots:
            continue
        matched_here: list[ForensicEvent] = []
        pivots_here: set[str] = set()
        for cand in exfil_events:
            if cand.event_id == stage.event_id:
                continue
            if abs(cand.parsed_timestamp - stage.parsed_timestamp) > window:  # type: ignore[operator]
                continue
            overlap = stage_pivots & _core_pivot_entities(cand)
            if overlap and (cand.source_file != stage.source_file or cand.parsed_timestamp >= stage.parsed_timestamp):  # type: ignore[operator]
                matched_here.append(cand)
                pivots_here.update(overlap)
        if matched_here and len({stage.source_file, *(h.source_file for h in matched_here)}) >= 2:
            consolidated_stage.append(stage)
            consolidated_pivots.update(pivots_here)
            for hit in matched_here:
                consolidated_outbound[hit.event_id] = hit

    if consolidated_stage and consolidated_outbound:
        all_matched = consolidated_stage + list(consolidated_outbound.values())
        sources_count = len({e.source_file for e in all_matched})
        _add_finding(
            rule_name="File downloaded or saved, then sent out",
            severity="Critical",
            summary=(
                f"Connected {len(consolidated_stage)} file download/archive event(s) with "
                f"{len(consolidated_outbound)} network alert(s) across {sources_count} "
                f"files involving {', '.join(sorted(consolidated_pivots))}."
            ),
            matched_events=all_matched,
            shared_entities=list(consolidated_pivots),
        )

    # Rule 4: Multi-Source Activity Clusters (3+ events, ≥2 sources on one core entity)
    entity_events: dict[str, list[ForensicEvent]] = defaultdict(list)
    for ev in events:
        if ev.parsed_timestamp is None:
            continue
        for tag in _core_pivot_entities(ev):
            entity_events[tag].append(ev)

    for tag, ev_list in entity_events.items():
        if len({e.source_file for e in ev_list}) < 2 or len(ev_list) < 3:
            continue
        cluster: list[ForensicEvent] = []
        for ev in ev_list:
            if not cluster:
                cluster = [ev]
            elif ev.parsed_timestamp - cluster[-1].parsed_timestamp <= window:  # type: ignore[operator]
                cluster.append(ev)
            else:
                if len({e.source_file for e in cluster}) >= 2 and len(cluster) >= 3:
                    _add_finding(
                        rule_name="Same user, IP, or device in multiple files",
                        severity="Medium",
                        summary=(
                            f"{tag} showed up in {len({e.source_file for e in cluster})} "
                            f"different files ({len(cluster)} events) within {window_minutes}-minute gaps."
                        ),
                        matched_events=cluster,
                        shared_entities=[tag],
                    )
                cluster = [ev]
        if len({e.source_file for e in cluster}) >= 2 and len(cluster) >= 3:
            _add_finding(
                rule_name="Same user, IP, or device in multiple files",
                severity="Medium",
                summary=(
                    f"{tag} showed up in {len({e.source_file for e in cluster})} "
                    f"different files ({len(cluster)} events) within {window_minutes}-minute gaps."
                ),
                matched_events=cluster,
                shared_entities=[tag],
            )

    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.start_time))
    for idx, finding in enumerate(findings, start=1):
        finding.finding_id = f"Group-{idx}"

    return findings


def find_duplicate_events(
    events: list[ForensicEvent],
) -> list[tuple[ForensicEvent, ForensicEvent]]:
    """Identify potential duplicate events sharing timestamp and description."""
    seen: dict[tuple[str, str], ForensicEvent] = {}
    duplicates: list[tuple[ForensicEvent, ForensicEvent]] = []
    for ev in events:
        if ev.parsed_timestamp is None:
            continue
        key = (ev.parsed_timestamp.isoformat(), ev.description.strip().lower())
        if key in seen:
            duplicates.append((seen[key], ev))
        else:
            seen[key] = ev
    return duplicates
