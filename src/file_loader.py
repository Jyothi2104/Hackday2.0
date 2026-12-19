"""File loading, integrity hashing, and validation utilities for ChronoTrace.

Reads CSV, JSON (array, wrapped object, single object), and JSON Lines (NDJSON)
log files into pandas DataFrames, computes SHA-256 chain-of-custody hashes,
and returns clear error messages for unsupported or invalid files.
"""

from __future__ import annotations

import hashlib
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import pandas as pd

SUPPORTED_EXTENSIONS = (".csv", ".json")
COMMON_RECORD_KEYS = ("events", "logs", "records", "data", "items", "entries", "alerts")


@dataclass
class LoadedFile:
    """Represents the result of loading and hashing a single evidence file."""

    filename: str
    extension: str
    size_bytes: int
    status: str  # "Loaded" or "Error"
    sha256: str = ""
    row_count: int = 0
    columns: list[str] = field(default_factory=list)
    dataframe: Optional[pd.DataFrame] = None
    error_message: Optional[str] = None
    format_note: str = ""

    @property
    def is_valid(self) -> bool:
        return self.status == "Loaded" and self.dataframe is not None

    @property
    def short_hash(self) -> str:
        return f"{self.sha256[:12]}…" if self.sha256 else "—"


def format_file_size(num_bytes: int) -> str:
    """Return a human-readable file size string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def compute_sha256(raw_bytes: bytes) -> str:
    """Compute the SHA-256 hex digest of raw evidence bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def _read_raw_bytes(uploaded_file: Any) -> bytes:
    """Read raw bytes from a Streamlit UploadedFile or file-like object."""
    if hasattr(uploaded_file, "getvalue"):
        return uploaded_file.getvalue()
    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)
    return uploaded_file.read()


def _decode_text(raw_bytes: bytes) -> str:
    """Decode raw bytes as UTF-8 (stripping optional BOM), rejecting binary files."""
    if b"\x00" in raw_bytes[:4096]:
        raise ValueError("File appears to contain binary data instead of text logs.")
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            "File encoding is not valid UTF-8. Please save the file as UTF-8 and retry."
        ) from exc


def _parse_csv(text: str) -> tuple[pd.DataFrame, str]:
    """Parse CSV text into a DataFrame."""
    try:
        df = pd.read_csv(io.StringIO(text), dtype=object, keep_default_na=True)
    except pd.errors.EmptyDataError as exc:
        raise ValueError("CSV file contains no readable header or data.") from exc
    except pd.errors.ParserError as exc:
        raise ValueError(f"CSV formatting error: {exc}") from exc

    if df.columns.empty:
        raise ValueError("CSV file has no columns.")

    df.columns = [str(col).strip() for col in df.columns]

    if df.empty:
        raise ValueError("CSV file contains headers but no event rows.")

    return df, "CSV table"


def _extract_json_records(data: Any) -> tuple[list[dict[str, Any]], str]:
    """Extract a list of record dictionaries from parsed JSON data."""
    if isinstance(data, list):
        if len(data) == 0:
            raise ValueError("JSON array is empty (no log records found).")
        if not all(isinstance(item, dict) for item in data):
            raise ValueError(
                'JSON array must contain objects (e.g., [{"timestamp": ..., "message": ...}]).'
            )
        return data, "JSON array"

    if isinstance(data, dict):
        for key in COMMON_RECORD_KEYS:
            value = data.get(key)
            if isinstance(value, list) and len(value) > 0 and all(isinstance(i, dict) for i in value):
                return value, f"JSON object (key: '{key}')"

        list_keys = [
            key
            for key, value in data.items()
            if isinstance(value, list) and len(value) > 0 and all(isinstance(i, dict) for i in value)
        ]
        if len(list_keys) == 1:
            key = list_keys[0]
            return data[key], f"JSON object (key: '{key}')"

        if len(data) == 0:
            raise ValueError("JSON object is empty.")

        return [data], "Single JSON object"

    raise ValueError(
        "Unsupported JSON structure. Expected a JSON array of objects, a log object, or JSON Lines."
    )


def _try_parse_json_lines(text: str) -> Optional[list[dict[str, Any]]]:
    """Attempt to parse newline-delimited JSON (NDJSON) objects."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return None
    records: list[dict[str, Any]] = []
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(item, dict):
            return None
        records.append(item)
    return records


def _parse_json(text: str) -> tuple[pd.DataFrame, str]:
    """Parse JSON or JSON Lines text into a normalized DataFrame."""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        ndjson_records = _try_parse_json_lines(text)
        if ndjson_records is not None:
            df = pd.json_normalize(ndjson_records)
            df.columns = [str(col).strip() for col in df.columns]
            return df, "JSON Lines (NDJSON)"
        raise ValueError(
            f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}: {exc.msg}."
        ) from exc

    records, format_note = _extract_json_records(parsed)
    df = pd.json_normalize(records)
    if df.columns.empty or df.empty:
        raise ValueError("JSON file does not contain any usable columns or rows.")

    df.columns = [str(col).strip() for col in df.columns]
    return df, format_note


def _load_bytes(filename: str, raw_bytes: bytes) -> LoadedFile:
    """Validate, hash, and parse raw evidence bytes."""
    extension = Path(filename).suffix.lower()
    size_bytes = len(raw_bytes)
    sha256 = compute_sha256(raw_bytes) if raw_bytes else ""

    if extension not in SUPPORTED_EXTENSIONS:
        display_ext = extension if extension else "no extension"
        return LoadedFile(
            filename=filename,
            extension=display_ext,
            size_bytes=size_bytes,
            status="Error",
            sha256=sha256,
            error_message=(
                f"Unsupported file type '{display_ext}'. Only CSV (.csv) and JSON (.json) files are accepted."
            ),
        )

    if size_bytes == 0:
        return LoadedFile(
            filename=filename,
            extension=extension,
            size_bytes=0,
            status="Error",
            error_message="File is empty (0 bytes).",
        )

    try:
        text = _decode_text(raw_bytes)
        if not text.strip():
            raise ValueError("File contains only whitespace.")

        if extension == ".csv":
            df, format_note = _parse_csv(text)
        else:
            df, format_note = _parse_json(text)

    except ValueError as exc:
        return LoadedFile(
            filename=filename,
            extension=extension,
            size_bytes=size_bytes,
            status="Error",
            sha256=sha256,
            error_message=str(exc),
        )
    except Exception as exc:
        return LoadedFile(
            filename=filename,
            extension=extension,
            size_bytes=size_bytes,
            status="Error",
            sha256=sha256,
            error_message=f"Unexpected error while parsing file: {exc}",
        )

    return LoadedFile(
        filename=filename,
        extension=extension,
        size_bytes=size_bytes,
        status="Loaded",
        sha256=sha256,
        row_count=len(df),
        columns=list(df.columns),
        dataframe=df,
        format_note=format_note,
    )


def load_uploaded_file(uploaded_file: Any) -> LoadedFile:
    """Validate and load a single uploaded CSV or JSON file."""
    filename = getattr(uploaded_file, "name", "unknown")
    try:
        raw_bytes = _read_raw_bytes(uploaded_file)
    except Exception as exc:
        return LoadedFile(
            filename=filename,
            extension=Path(filename).suffix.lower() or "none",
            size_bytes=0,
            status="Error",
            error_message=f"Could not read file bytes: {exc}",
        )
    return _load_bytes(filename, raw_bytes)


def load_file_from_path(path: Path) -> LoadedFile:
    """Load an evidence file from a local filesystem path."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        return LoadedFile(
            filename=path.name,
            extension=path.suffix.lower() or "none",
            size_bytes=0,
            status="Error",
            error_message=f"Could not read file from disk: {exc}",
        )
    return _load_bytes(path.name, raw_bytes)


def load_multiple_files(uploaded_files: list[Any]) -> list[LoadedFile]:
    """Load a list of uploaded files and return results in upload order."""
    return [load_uploaded_file(file_obj) for file_obj in uploaded_files]
