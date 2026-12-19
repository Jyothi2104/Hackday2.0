# ChronoTrace

A Python + Streamlit tool that takes scattered CSV and JSON log files with different date/time formats and turns them into one sorted timeline.

## What it does

- **Upload multiple CSV and JSON files** (supports JSON arrays, objects like `{"events": [...]}`, single objects, and line-by-line JSON).
- **Handles messy date formats**: ISO dates, Unix numbers (seconds/milliseconds), email-style dates, `DD/MM/YYYY`, `MM/DD/YYYY hh:mm:ss AM/PM`, and short `Dec 18 21:21:18` text.
- **Timezone and clock offset controls**: pick a default timezone if a file leaves it out, swap the display timezone live, or shift times if a computer's clock was off.
- **Links back to original rows**: click any row in the timeline to view the exact unchanged row, file name, row number, and SHA-256 fingerprint.
- **Finds related events**: uses straightforward rules (repeated failed logins before a success, admin commands followed by sensitive actions, downloads followed by outbound traffic, and shared users/IPs/devices across files).
- **Keeps unreadable dates**: rows with missing or broken dates stay listed under **Unread Rows & Checks** instead of being dropped.
- **Downloads**: export the sorted timeline as CSV, full JSON backup, or a printable HTML report.

## Sample files included (`sample_logs/`)

Click **Load sample** in the sidebar, or upload these manually:

- `auth_events.csv` - login and sudo events (`YYYY-MM-DD HH:MM:SS`)
- `firewall_logs.json` - network events (ISO date, Unix seconds, `DD/MM/YYYY`)
- `endpoint_edr.json` - device activity (email-style date, Unix milliseconds, `+05:30` offset)
- `vpn_access.json` - line-by-line JSON VPN logs (ISO offset, short month/day, `+05:30`)
- `browser_downloads.csv` - US 12-hour AM/PM format plus one blank date row
- `unsupported_notes.txt` - plain text file to test error messages

## Folder layout

```text
decodep/
  app.py                 # Streamlit interface
  requirements.txt
  .streamlit/config.toml # Light theme settings
  src/
    file_loader.py       # Reads CSV/JSON, checks errors, computes SHA-256
    event_processor.py   # Date parsing, column matching, priority labels
    correlator.py        # Timeline sorting and related event rules
    report_exporter.py   # CSV, JSON, and HTML downloads
  sample_logs/           # Example log files for testing
  tests/test_core.py     # Unit tests
```

## Run it

```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

## Run tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
