# Submission Checklist — ChronoTrace (FOR02)

Everything in this folder is ready to push to GitHub, deploy live, and present.

## 1. Presentation (Ready)

- File: `ChronoTrace_Submission.pptx` (7 widescreen slides, editable text/shapes, speaker notes on every slide)
  1. Problem Statement
  2. Proposed Solution
  3. Target Users
  4. Technical Approach
  5. Market & Business Potential
  6. Scalability & Future Scope
  7. If We Had More Time
- Before submitting, open `ChronoTrace_Submission.pptx` in PowerPoint or Google Slides and replace `[add your repo URL]` and `[add Streamlit link or run locally]` on Slide 7 (and verify slide formatting visually).

## 2. Push to GitHub

Run these commands inside `e:\decodep` after creating an empty repo on GitHub:

```powershell
git init
git add .
git status
git commit -m "Initial ChronoTrace submission (FOR02)"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

> `.gitignore` already excludes `.venv/`, `__pycache__/`, `.log` files, and `.streamlit/secrets.toml`.
> If your repo is private, add the judges' GitHub accounts under **Settings → Collaborators**.

## 3. Deploy Live Link (Optional, Free on Streamlit Community Cloud)

1. Go to https://share.streamlit.io and sign in with GitHub.
2. Click **Create app**.
3. Pick your repository, branch `main`, and main file path `app.py`.
4. Click **Deploy**.
5. Once live, copy the URL into Slide 7 and your submission form.

*(Note: ChronoTrace uses `requirements.txt`, including `tzdata`, and has no API keys or secrets to configure.)*

## 4. Quick Demo Plan (2–3 minutes)

1. Open ChronoTrace and click **Load sample** in the left sidebar.
2. On **1. Files & Columns**, point out the SHA-256 fingerprints and drag in `sample_logs/unsupported_notes.txt` to show clear error handling.
3. On **2. Timeline**, switch **Show times in timezone** (`UTC` → `Asia/Kolkata`), zoom the chart, and click any row to show the exact original record link.
4. On **3. Related Events**, show the 3 key patterns flagged using simple rules.
5. On **4. Unread Rows & Checks**, show how the blank date row from `browser_downloads.csv` was kept instead of silently dropped.
6. On **5. Download**, briefly show CSV, JSON backup, and printable HTML report options.

## 5. Run Verification Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
