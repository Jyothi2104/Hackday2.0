"""Flexible event-processing and timestamp normalization for ChronoTrace.

Handles:
- Automatic schema/column detection across CSV and flattened JSON logs
- Multi-format, timezone-aware timestamp parsing (ISO-8601, Unix epoch s/ms/us/ns,
  RFC-2822, DD/MM/YYYY, MM/DD/YYYY, 12-hour AM/PM, syslog)
- Per-source clock-skew adjustment without mutating original evidence records
- Deterministic entity/IOC extraction (IPs, users, hosts, file names)
- Transparent rule-based severity classification
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Optional
from zoneinfo import ZoneInfo

import pandas as pd
from dateutil import parser as dateutil_parser

COMMON_TIMEZONES = [
    "UTC",
    "Asia/Kolkata",
    "America/New_York",
    "America/Chicago",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Singapore",
    "Asia/Tokyo",
    "Australia/Sydney",
]

# Candidate column names for automatic mapping suggestions.
TIMESTAMP_CANDIDATES = (
    "timestamp",
    "event_time",
    "date_time",
    "datetime",
    "created_at",
    "logged_at",
    "occurred_at",
    "log_time",
    "visit_time",
    "time_utc",
    "ts_utc",
    "time",
    "date",
    "epoch",
    "ts",
)

DESCRIPTION_CANDIDATES = (
    "event_description",
    "description",
    "url_or_summary",
    "summary",
    "message",
    "details",
    "detail",
    "activity",
    "command",
    "msg",
    "title",
    "url",
    "event",
    "action",
)

EVENT_TYPE_CANDIDATES = (
    "event_type",
    "event_name",
    "category",
    "log_type",
    "action",
    "type",
    "severity",
    "level",
    "status",
    "source",
)

USER_CANDIDATES = (
    "username",
    "user_name",
    "user",
    "account",
    "actor",
    "email",
    "owner",
    "principal",
)

IP_CANDIDATES = (
    "source_ip",
    "src_ip",
    "client_ip",
    "remote_ip",
    "ip_address",
    "dst_ip",
    "dest_ip",
    "ip",
)

HOST_CANDIDATES = (
    "hostname",
    "host_name",
    "host",
    "device",
    "workstation",
    "computer",
    "endpoint",
    "machine",
    "server",
)

# Regex patterns for extracting forensic entities from free text.
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_REGEX = re.compile(r"\b(?:WS|PC|SRV|SVR|HOST|DC|DB|LAP|NODE|FW|GW)[-_.][A-Za-z0-9._-]{1,24}\b", re.IGNORECASE)
FILE_REGEX = re.compile(
    r"\b[\w.-]+\.(?:tar\.gz|tgz|zip|7z|rar|ps1|exe|dll|bat|sh|py|csv|xlsx|pdf|docx|sql|db|bak|log|pem|key)\b",
    re.IGNORECASE,
)

# Explicit formats tried before the flexible dateutil fallback.
# Split by day-first vs month-first so ambiguous dates follow analyst config.
COMMON_UNAMBIGUOUS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %I:%M:%S %p",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d",
    "%b %d %H:%M:%S",
    "%b %d, %Y %H:%M:%S",
    "%b %d, %Y %I:%M:%S %p",
)

DAY_FIRST_FORMATS = (
    "%d/%m/%Y %H:%M:%S.%f",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %I:%M:%S %p",
    "%d-%m-%Y %H:%M:%S",
    "%d-%m-%Y %I:%M:%S %p",
    "%d/%m/%Y",
)

MONTH_FIRST_FORMATS = (
    "%m/%d/%Y %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%m-%d-%Y %H:%M:%S",
    "%m-%d-%Y %I:%M:%S %p",
    "%m/%d/%Y",
)

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")


@dataclass
class SourceConfig:
    """Per-file analyst configuration for schema mapping and clock normalization."""

    timestamp_col: Optional[str] = None
    description_col: Optional[str] = None
    event_type_col: Optional[str] = None
    user_col: Optional[str] = None
    ip_col: Optional[str] = None
    host_col: Optional[str] = None
    default_tz: str = "UTC"
    day_first: bool = True
    clock_skew_seconds: int = 0


@dataclass
class ForensicEvent:
    """Standardized internal structure for a single forensic log event."""

    source_file: str
    raw_timestamp: Optional[str]
    parsed_timestamp: Optional[datetime]
    description: str
    event_type: str = "unspecified"
    raw_record: dict[str, Any] = field(default_factory=dict)
    event_id: str = ""
    source_sha256: str = ""
    record_number: int = 0
    parse_method: str = "unparsed"
    assumed_tz: str = "UTC"
    clock_skew_seconds: int = 0
    severity: str = "Info"
    entities: dict[str, list[str]] = field(
        default_factory=lambda: {"ips": [], "users": [], "hosts": [], "files": []}
    )

    @property
    def timestamp_iso(self) -> Optional[str]:
        """Return the normalized UTC timestamp as an ISO-8601 string."""
        if self.parsed_timestamp is None:
            return None
        return self.parsed_timestamp.isoformat()

    def formatted_time(self, display_tz: str = "UTC") -> str:
        """Format the normalized timestamp in the analyst's chosen display timezone."""
        if self.parsed_timestamp is None:
            return "Unparsed"
        tz = ZoneInfo(display_tz)
        local_dt = self.parsed_timestamp.astimezone(tz)
        return local_dt.strftime("%Y-%m-%d %H:%M:%S %Z")

    @property
    def all_entity_tags(self) -> list[str]:
        """Return compact prefixed entity tags (e.g., 'ip:10.0.4.18')."""
        tags: list[str] = []
        for ip in self.entities.get("ips", []):
            tags.append(f"ip:{ip}")
        for user in self.entities.get("users", []):
            tags.append(f"user:{user}")
        for host in self.entities.get("hosts", []):
            tags.append(f"host:{host}")
        for fname in self.entities.get("files", []):
            tags.append(f"file:{fname}")
        return tags


PARSE_METHOD_LABELS = {
    "iso8601_tz": "Standard date with timezone",
    "iso8601_assumed_tz": "Standard date (no timezone)",
    "epoch_s": "Unix number (seconds)",
    "epoch_ms": "Unix number (milliseconds)",
    "epoch_us": "Unix number (microseconds)",
    "epoch_ns": "Unix number (nanoseconds)",
    "rfc2822_tz": "Email-style date with timezone",
    "rfc2822_assumed_tz": "Email-style date (no timezone)",
    "explicit_format": "Day/month/year or AM/PM format",
    "syslog_assumed_year_tz": "Short month/day text (no year)",
    "dateutil_tz": "Flexible date with timezone",
    "dateutil_assumed_tz": "Flexible date (no timezone)",
    "datetime_tz": "Date object with timezone",
    "datetime_assumed_tz": "Date object (no timezone)",
    "empty": "Blank / missing date",
    "unparsed": "Couldn't read date",
    "no_column": "No time column selected",
}


def friendly_parse_method(method: str) -> str:
    """Turn internal timestamp format codes into plain English labels."""
    return PARSE_METHOD_LABELS.get(method, method)


def _normalize_col_name(name: str) -> str:
    """Lowercase and normalize separators for flexible column matching."""
    return re.sub(r"[\s\-.]+", "_", str(name).strip().lower())


def detect_column(columns: list[str], candidates: tuple[str, ...]) -> Optional[str]:
    """Find the best matching column name from candidate names."""
    normalized_map = [(col, _normalize_col_name(col)) for col in columns]

    # Exact match for strong candidates (before generic fallbacks like 'action'/'event').
    generic_fallbacks = {"action", "event", "url", "type", "source", "status"}
    strong_candidates = tuple(c for c in candidates if c not in generic_fallbacks)
    fallback_candidates = tuple(c for c in candidates if c in generic_fallbacks)

    for candidate in strong_candidates:
        for original, normalized in normalized_map:
            if normalized == candidate:
                return original

    for candidate in strong_candidates:
        if len(candidate) < 3:
            continue
        for original, normalized in normalized_map:
            if candidate in normalized:
                return original

    for candidate in fallback_candidates:
        for original, normalized in normalized_map:
            if normalized == candidate:
                return original

    for candidate in fallback_candidates:
        if len(candidate) < 3:
            continue
        for original, normalized in normalized_map:
            if candidate in normalized:
                return original

    return None


def suggest_field_mapping(columns: list[str]) -> dict[str, Optional[str]]:
    """Suggest likely timestamp, description, event-type, and entity columns."""
    return {
        "timestamp_col": detect_column(columns, TIMESTAMP_CANDIDATES),
        "description_col": detect_column(columns, DESCRIPTION_CANDIDATES),
        "event_type_col": detect_column(columns, EVENT_TYPE_CANDIDATES),
        "user_col": detect_column(columns, USER_CANDIDATES),
        "ip_col": detect_column(columns, IP_CANDIDATES),
        "host_col": detect_column(columns, HOST_CANDIDATES),
    }


def _safe_zoneinfo(tz_name: str) -> ZoneInfo:
    try:
        return ZoneInfo(tz_name)
    except Exception:
        return ZoneInfo("UTC")


def _parse_epoch_number(value: float) -> tuple[Optional[datetime], str]:
    """Convert Unix epoch (seconds, ms, us, or ns) into UTC datetime."""
    if math.isnan(value) or math.isinf(value):
        return None, "unparsed"
    abs_val = abs(value)
    if 1_000_000_000 <= abs_val < 10_000_000_000:
        seconds, method = value, "epoch_s"
    elif 1_000_000_000_000 <= abs_val < 10_000_000_000_000:
        seconds, method = value / 1_000.0, "epoch_ms"
    elif 1_000_000_000_000_000 <= abs_val < 10_000_000_000_000_000:
        seconds, method = value / 1_000_000.0, "epoch_us"
    elif 1_000_000_000_000_000_000 <= abs_val < 10_000_000_000_000_000_000:
        seconds, method = value / 1_000_000_000.0, "epoch_ns"
    else:
        return None, "unparsed"

    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc), method
    except (OverflowError, OSError, ValueError):
        return None, "unparsed"


def _to_utc(dt: datetime, default_tz: str) -> tuple[datetime, bool]:
    """Convert datetime to UTC, attaching default_tz if naive. Returns (dt, had_tz)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=_safe_zoneinfo(default_tz)).astimezone(timezone.utc), False
    return dt.astimezone(timezone.utc), True


def parse_timestamp_detailed(
    value: Any,
    default_tz: str = "UTC",
    day_first: bool = True,
) -> tuple[Optional[datetime], str]:
    """Parse a timestamp value into UTC datetime plus the method label."""
    if value is None:
        return None, "empty"
    if isinstance(value, float) and pd.isna(value):
        return None, "empty"
    if isinstance(value, datetime):
        utc_dt, had_tz = _to_utc(value, default_tz)
        return utc_dt, "datetime_tz" if had_tz else "datetime_assumed_tz"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _parse_epoch_number(float(value))

    text = str(value).strip()
    if not text or text.lower() in {"nan", "nat", "none", "null", "n/a", "-", "—"}:
        return None, "empty"

    # Unix epoch numeric string.
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return _parse_epoch_number(float(text))

    # ISO-8601 (handles 'Z', '+05:30', fractional seconds).
    try:
        iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = datetime.fromisoformat(iso_candidate)
        utc_dt, had_tz = _to_utc(parsed, default_tz)
        return utc_dt, "iso8601_tz" if had_tz else "iso8601_assumed_tz"
    except ValueError:
        pass

    # Explicit common formats honoring analyst's day-first preference.
    formats = (
        COMMON_UNAMBIGUOUS_FORMATS
        + (DAY_FIRST_FORMATS + MONTH_FIRST_FORMATS if day_first else MONTH_FIRST_FORMATS + DAY_FIRST_FORMATS)
    )
    for fmt in formats:
        try:
            if fmt.startswith("%b ") and "%Y" not in fmt:
                # Prepend current UTC year to avoid Python 3.15+ ambiguity warnings.
                current_year = datetime.now(timezone.utc).year
                parsed = datetime.strptime(f"{current_year} {text}", f"%Y {fmt}")
                utc_dt, _ = _to_utc(parsed, default_tz)
                return utc_dt, "syslog_assumed_year_tz"
            parsed = datetime.strptime(text, fmt)
            utc_dt, _ = _to_utc(parsed, default_tz)
            return utc_dt, "explicit_format"
        except ValueError:
            continue

    # RFC-2822 (e.g., "Fri, 18 Dec 2026 21:20:05 +0000").
    if re.search(r"^[A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}", text):
        try:
            parsed = parsedate_to_datetime(text)
            if parsed is not None:
                utc_dt, had_tz = _to_utc(parsed, default_tz)
                return utc_dt, "rfc2822_tz" if had_tz else "rfc2822_assumed_tz"
        except (TypeError, ValueError, IndexError):
            pass

    # Flexible fallback via python-dateutil.
    try:
        parsed = dateutil_parser.parse(text, fuzzy=False, dayfirst=day_first)
        utc_dt, had_tz = _to_utc(parsed, default_tz)
        return utc_dt, "dateutil_tz" if had_tz else "dateutil_assumed_tz"
    except (ValueError, OverflowError, TypeError):
        return None, "unparsed"


def parse_timestamp(
    value: Any,
    default_tz: str = "UTC",
    day_first: bool = True,
) -> Optional[datetime]:
    """Parse a timestamp and return a timezone-aware UTC datetime, or None."""
    dt, _ = parse_timestamp_detailed(value, default_tz=default_tz, day_first=day_first)
    return dt


def _sanitize_value(val: Any) -> Any:
    """Convert pandas/numpy values into JSON-safe Python primitives."""
    if val is None:
        return None
    if isinstance(val, (float,)) and (math.isnan(val) or math.isinf(val)):
        return None
    if isinstance(val, (str, int, float, bool)):
        return val
    try:
        if pd.isna(val):
            return None
    except (TypeError, ValueError):
        pass
    if hasattr(val, "item"):
        try:
            return val.item()
        except Exception:
            pass
    return str(val)


def _is_valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ipaddress.AddressValueError:
        return False


def _clean_entity(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, float) and math.isnan(value):
        return None
    text = str(value).strip()
    if not text or text.lower() in {"nan", "none", "null", "n/a", "-", "—", "unknown"}:
        return None
    return text


def extract_entities(
    record: dict[str, Any],
    description: str,
    user_col: Optional[str] = None,
    ip_col: Optional[str] = None,
    host_col: Optional[str] = None,
) -> dict[str, list[str]]:
    """Extract normalized forensic entities (IPs, users, hosts, filenames)."""
    ips: set[str] = set()
    users: set[str] = set()
    hosts: set[str] = set()
    files: set[str] = set()

    # Structured column extraction (user-selected or common IP/user/host keys).
    if ip_col:
        val = _clean_entity(record.get(ip_col))
        if val and _is_valid_ipv4(val):
            ips.add(val)

    for key, raw_val in record.items():
        norm_key = _normalize_col_name(key)
        val = _clean_entity(raw_val)
        if not val:
            continue
        if any(tok in norm_key for tok in ("ip", "addr")) and _is_valid_ipv4(val):
            ips.add(val)
        if user_col and key == user_col:
            users.add(val.lower())
        elif not user_col and norm_key in USER_CANDIDATES:
            users.add(val.lower())
        if host_col and key == host_col:
            hosts.add(val.upper())
        elif not host_col and norm_key in HOST_CANDIDATES:
            hosts.add(val.upper())

    # Free-text extraction across description and record string values.
    blob_parts = [description]
    for val in record.values():
        cleaned = _clean_entity(val)
        if cleaned:
            blob_parts.append(cleaned)
    text_blob = " ".join(blob_parts)

    for match in IPV4_REGEX.findall(text_blob):
        if _is_valid_ipv4(match):
            ips.add(match)
    for match in HOST_REGEX.findall(text_blob):
        hosts.add(match.upper())
    for match in FILE_REGEX.findall(text_blob):
        # Skip plain domain/extension false positives like '1.py' only? Keep realistic filenames.
        files.add(match)

    return {
        "ips": sorted(ips),
        "users": sorted(users),
        "hosts": sorted(hosts),
        "files": sorted(files),
    }


def classify_severity(event_type: str, description: str) -> str:
    """Assign a transparent, rule-based forensic severity level."""
    combined = f"{event_type} {description}".lower()

    critical_terms = (
        "exfil",
        "ransom",
        "malware",
        "mimikatz",
        "credential dump",
        "c2",
        "reverse shell",
        "backdoor",
        "data theft",
        "tamper",
        "log_clear",
        "cleared audit",
        "encodedcommand",
    )
    high_terms = (
        "privilege_escalation",
        "privilege escalation",
        "sudo",
        "brute",
        "flagged external",
        "unauthorized",
        "suspicious",
        "block",
        "alert",
        "powershell",
        "injected",
        "lateral",
        "archive",
        "backup",
        "dump",
        "deleted",
        "sensitive",
        "upload",
    )
    medium_terms = (
        "login_failed",
        "failed password",
        "invalid password",
        "auth_fail",
        "denied",
        "warning",
        "warn",
        "error",
        "file_download",
        "download",
        "transfer",
        "vpn",
        "ssh",
        "rdp",
        "smb",
    )
    low_terms = (
        "login_success",
        "accepted password",
        "logged in",
        "logout",
        "allow",
        "session_start",
        "session established",
        "connect",
    )

    if any(term in combined for term in critical_terms):
        return "Critical"
    if any(term in combined for term in high_terms):
        return "High"
    if any(term in combined for term in medium_terms):
        return "Medium"
    if any(term in combined for term in low_terms):
        return "Low"
    return "Info"


def _build_fallback_description(record: dict[str, Any], exclude_keys: set[str]) -> str:
    parts: list[str] = []
    for key, value in record.items():
        if key in exclude_keys:
            continue
        cleaned = _clean_entity(value)
        if cleaned:
            parts.append(f"{key}={cleaned}")
        if len(parts) >= 4:
            break
    return " | ".join(parts) if parts else "(no description available)"


def normalize_dataframe(
    df: pd.DataFrame,
    source_file: str,
    timestamp_col: Optional[str] = None,
    description_col: Optional[str] = None,
    event_type_col: Optional[str] = None,
    user_col: Optional[str] = None,
    ip_col: Optional[str] = None,
    host_col: Optional[str] = None,
    source_sha256: str = "",
    default_tz: str = "UTC",
    day_first: bool = True,
    clock_skew_seconds: int = 0,
    max_rows: Optional[int] = None,
) -> list[ForensicEvent]:
    """Convert a raw log DataFrame into standardized ForensicEvent objects."""
    if df.empty:
        return []

    subset = df.head(max_rows) if max_rows is not None else df
    events: list[ForensicEvent] = []
    exclude_keys = {c for c in (timestamp_col, description_col, event_type_col) if c}

    for idx, row_dict in enumerate(subset.to_dict(orient="records"), start=1):
        safe_record = {str(k): _sanitize_value(v) for k, v in row_dict.items()}

        raw_ts_val = safe_record.get(timestamp_col) if timestamp_col else None
        cleaned_ts = _clean_entity(raw_ts_val)
        parsed_ts: Optional[datetime] = None
        parse_method = "no_column"

        if timestamp_col:
            parsed_ts, parse_method = parse_timestamp_detailed(
                raw_ts_val,
                default_tz=default_tz,
                day_first=day_first,
            )
            if parsed_ts is not None and clock_skew_seconds:
                parsed_ts = parsed_ts + timedelta(seconds=clock_skew_seconds)

        desc_val = _clean_entity(safe_record.get(description_col)) if description_col else None
        description = desc_val if desc_val else _build_fallback_description(safe_record, exclude_keys)

        type_val = _clean_entity(safe_record.get(event_type_col)) if event_type_col else None
        event_type = type_val if type_val else "unspecified"

        entities = extract_entities(
            safe_record,
            description,
            user_col=user_col,
            ip_col=ip_col,
            host_col=host_col,
        )
        severity = classify_severity(event_type, description)

        events.append(
            ForensicEvent(
                source_file=source_file,
                raw_timestamp=cleaned_ts,
                parsed_timestamp=parsed_ts,
                description=description,
                event_type=event_type,
                raw_record=safe_record,
                source_sha256=source_sha256,
                record_number=idx,
                parse_method=parse_method,
                assumed_tz=default_tz,
                clock_skew_seconds=clock_skew_seconds,
                severity=severity,
                entities=entities,
            )
        )

    return events


def events_to_dataframe(
    events: list[ForensicEvent],
    display_tz: str = "UTC",
) -> pd.DataFrame:
    """Convert ForensicEvent objects into a previewable DataFrame."""
    rows = [
        {
            "event_id": ev.event_id or "—",
            "source_file": ev.source_file,
            "record_#": ev.record_number,
            "normalized_time": ev.formatted_time(display_tz),
            "raw_timestamp": ev.raw_timestamp or "—",
            "parse_method": ev.parse_method,
            "severity": ev.severity,
            "event_type": ev.event_type,
            "description": ev.description,
            "entities": ", ".join(ev.all_entity_tags[:6]) or "—",
        }
        for ev in events
    ]
    return pd.DataFrame(rows)
