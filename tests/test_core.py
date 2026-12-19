"""Unit tests for ChronoTrace ingestion, normalization, correlation, and exports."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path

from src.correlator import (
    build_chronology,
    compute_source_overlap,
    compute_time_deltas,
    detect_patterns,
    find_duplicate_events,
    find_related_events,
    summarize_entities,
)
from src.event_processor import (
    classify_severity,
    normalize_dataframe,
    parse_timestamp,
    parse_timestamp_detailed,
    suggest_field_mapping,
)
from src.file_loader import load_file_from_path, load_uploaded_file
from src.report_exporter import (
    export_html_report,
    export_timeline_csv,
    export_timeline_json,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_DIR = PROJECT_ROOT / "sample_logs"


class FakeUpload(io.BytesIO):
    """Minimal stand-in for Streamlit's UploadedFile."""

    def __init__(self, name: str, content: bytes) -> None:
        super().__init__(content)
        self.name = name


class FileLoaderTests(unittest.TestCase):
    def test_load_sample_csv_with_hash(self) -> None:
        path = SAMPLE_DIR / "auth_events.csv"
        result = load_file_from_path(path)
        self.assertTrue(result.is_valid)
        self.assertEqual(result.row_count, 7)
        self.assertEqual(len(result.sha256), 64)
        self.assertIn("timestamp", result.columns)

    def test_load_sample_wrapped_json(self) -> None:
        result = load_file_from_path(SAMPLE_DIR / "firewall_logs.json")
        self.assertTrue(result.is_valid)
        self.assertEqual(result.row_count, 4)
        self.assertIn("network.src_ip", result.columns)
        self.assertEqual(result.format_note, "JSON object (key: 'events')")

    def test_load_sample_ndjson(self) -> None:
        result = load_file_from_path(SAMPLE_DIR / "vpn_access.json")
        self.assertTrue(result.is_valid)
        self.assertEqual(result.row_count, 3)
        self.assertEqual(result.format_note, "JSON Lines (NDJSON)")

    def test_reject_unsupported_sample_txt(self) -> None:
        result = load_file_from_path(SAMPLE_DIR / "unsupported_notes.txt")
        self.assertFalse(result.is_valid)
        self.assertIn("Unsupported file type", result.error_message or "")

    def test_reject_empty_file(self) -> None:
        result = load_uploaded_file(FakeUpload("empty.csv", b""))
        self.assertFalse(result.is_valid)
        self.assertIn("empty", (result.error_message or "").lower())

    def test_reject_malformed_json(self) -> None:
        result = load_uploaded_file(FakeUpload("broken.json", b'{"events": [}'))
        self.assertFalse(result.is_valid)
        self.assertIn("Invalid JSON syntax", result.error_message or "")

    def test_reject_empty_json_array(self) -> None:
        result = load_uploaded_file(FakeUpload("empty.json", json.dumps([]).encode("utf-8")))
        self.assertFalse(result.is_valid)
        self.assertIn("empty", (result.error_message or "").lower())

    def test_reject_binary_disguised_as_csv(self) -> None:
        result = load_uploaded_file(FakeUpload("fake.csv", b"\x89PNG\r\n\x1a\n\x00\x00"))
        self.assertFalse(result.is_valid)
        self.assertIn("binary", (result.error_message or "").lower())


class EventProcessorTests(unittest.TestCase):
    def test_parse_all_real_world_formats(self) -> None:
        samples = [
            "2026-12-18T21:15:30Z",
            "2026-12-19T02:57:55+05:30",
            "2026-12-18 21:15:30",
            "18/12/2026 21:25:12",
            "12/18/2026 09:24:50 PM",
            "Fri, 18 Dec 2026 21:18:15 +0000",
            "Dec 18 21:21:18",
            "1797628998",
            1797628950000,
        ]
        for value in samples:
            parsed = parse_timestamp(value)
            self.assertIsNotNone(parsed, msg=f"Failed to parse: {value!r}")

    def test_ist_offset_matches_utc(self) -> None:
        dt_utc = parse_timestamp("2026-12-18T21:27:55Z")
        dt_ist = parse_timestamp("2026-12-19T02:57:55+05:30")
        self.assertEqual(dt_utc, dt_ist)

    def test_assumed_timezone_for_naive_timestamps(self) -> None:
        dt_utc, method = parse_timestamp_detailed("2026-12-19 02:57:55", default_tz="Asia/Kolkata")
        self.assertIsNotNone(dt_utc)
        self.assertEqual(dt_utc.hour, 21)
        self.assertEqual(dt_utc.minute, 27)
        self.assertEqual(method, "iso8601_assumed_tz")

    def test_reject_non_timestamp_values(self) -> None:
        for value in ["", "N/A", "not-a-date", 42, None]:
            self.assertIsNone(parse_timestamp(value), msg=f"Should not parse: {value!r}")

    def test_suggest_field_mapping(self) -> None:
        cols = ["event_time", "network.src_ip", "action", "message", "username", "hostname"]
        mapping = suggest_field_mapping(cols)
        self.assertEqual(mapping["timestamp_col"], "event_time")
        self.assertEqual(mapping["description_col"], "message")
        self.assertEqual(mapping["event_type_col"], "action")
        self.assertEqual(mapping["user_col"], "username")
        self.assertEqual(mapping["host_col"], "hostname")

    def test_severity_classification(self) -> None:
        self.assertEqual(classify_severity("LOG_CLEAR", "Cleared audit log"), "Critical")
        self.assertEqual(classify_severity("PRIVILEGE_ESCALATION", "sudo"), "High")
        self.assertEqual(classify_severity("LOGIN_FAILED", "Invalid password"), "Medium")
        self.assertEqual(classify_severity("LOGIN_SUCCESS", "Accepted password"), "Low")


class CorrelationAndExportTests(unittest.TestCase):
    def _load_full_sample_case(self):
        names = [
            "auth_events.csv",
            "firewall_logs.json",
            "endpoint_edr.json",
            "vpn_access.json",
            "browser_downloads.csv",
        ]
        loaded = [load_file_from_path(SAMPLE_DIR / name) for name in names]
        all_events = []
        for item in loaded:
            mapping = suggest_field_mapping(item.columns)
            all_events.extend(
                normalize_dataframe(
                    df=item.dataframe,
                    source_file=item.filename,
                    source_sha256=item.sha256,
                    timestamp_col=mapping["timestamp_col"],
                    description_col=mapping["description_col"],
                    event_type_col=mapping["event_type_col"],
                    user_col=mapping["user_col"],
                    ip_col=mapping["ip_col"],
                    host_col=mapping["host_col"],
                )
            )
        chronology, unparsed = build_chronology(all_events)
        return loaded, chronology, unparsed

    def test_end_to_end_sample_investigation(self) -> None:
        loaded, chronology, unparsed = self._load_full_sample_case()
        self.assertEqual(len(unparsed), 1)
        self.assertEqual(unparsed[0].source_file, "browser_downloads.csv")
        self.assertEqual(len(chronology), 19)

        # Confirm chronological ordering and stable EVT IDs.
        timestamps = [ev.parsed_timestamp for ev in chronology]
        self.assertEqual(timestamps, sorted(timestamps))
        self.assertEqual(chronology[0].event_id, "E-001")
        self.assertEqual(chronology[-1].event_id, "E-019")

        deltas = compute_time_deltas(chronology)
        self.assertEqual(deltas["E-001"], "Start")

        # Confirm correlation rules trigger on the planted attack chain.
        findings = detect_patterns(chronology, window_minutes=30)
        rule_names = {f.rule_name for f in findings}
        self.assertIn("Repeated failed logins, then a success", rule_names)
        self.assertIn("Admin command followed by sensitive activity", rule_names)
        self.assertIn("File downloaded or saved, then sent out", rule_names)

        # Confirm entity summary, source overlap, and linked events.
        entities = summarize_entities(chronology)
        self.assertTrue(any(e.entity_tag == "ip:10.0.4.18" and e.source_count >= 4 for e in entities))
        overlap = compute_source_overlap(chronology)
        self.assertTrue(len(overlap) > 0)
        related = find_related_events(chronology[0], chronology, window_minutes=30)
        self.assertTrue(len(related) > 0)
        self.assertEqual(len(find_duplicate_events(chronology)), 0)

        # Confirm all three export formats produce valid output with provenance.
        csv_out = export_timeline_csv(chronology, deltas, display_tz="Asia/Kolkata")
        self.assertIn(b"source_sha256", csv_out)
        self.assertIn(b"IST", csv_out)

        json_out = export_timeline_json(
            "CASE-2026-041", "Test note", loaded, chronology, unparsed, findings, "UTC"
        )
        parsed_bundle = json.loads(json_out.decode("utf-8"))
        self.assertEqual(len(parsed_bundle["timeline_events"]), 19)
        self.assertEqual(len(parsed_bundle["unparsed_events"]), 1)
        self.assertIn("original_record", parsed_bundle["timeline_events"][0])

        html_out = export_html_report(
            "CASE-2026-041", "Analyst note <verified>", loaded, chronology, unparsed, findings, deltas, "UTC"
        ).decode("utf-8")
        self.assertIn("SHA-256 Fingerprints", html_out)
        self.assertIn("Analyst note &lt;verified&gt;", html_out)


if __name__ == "__main__":
    unittest.main()
