# SafeLink – Smart Phishing Detector

SafeLink is a zero-click phishing URL analyzer with a Python Flask REST API backend, SQLite scan-history persistence, and a dark-mode frontend integrated via `fetch()`.

## Key Capabilities & Security Design

- **Zero-Click Analysis**: Submitted URLs are **never opened, fetched, redirected, or resolved** by the server or browser. All inspection is purely lexical and structural.
- **12-Point Heuristic Engine**: Evaluates transport scheme, raw/obfuscated IP hosts, Punycode (`xn--`) and Unicode homographs, `@` userinfo traps, brand impersonation and Levenshtein typosquatting, high-risk TLDs, URL shorteners, subdomain/hyphen depth, urgency keywords, non-standard ports, domain Shannon entropy, and URL length/percent-encoding.
- **Heuristic vs. Verified Intelligence Distinction**: SafeLink explicitly tags every scan response and UI report with `"analysisType": "heuristic"` and `"verifiedIntelligence": false`. Its verdicts are **heuristic-based risk estimates**, not lookups against verified external phishing blocklists or threat-intelligence feeds.
- **Reused Client Logic**: `analyzer.js` powers pre-flight client validation, the Threat Lab Batch URL Inspector, and graceful offline fallback, while `scanner.py` enforces authoritative server-side validation and scoring for `POST /api/scan`.
- **Secure Defaults**: Parameterized SQLite queries, strict URL/length/control-character validation, 16 KB payload limits, restrictive security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), and allowlisted static asset serving (backend code and `safelink.db` are never exposed over HTTP).

## Project Structure

- `app.py` – Flask application, REST API endpoints, security headers, and static asset serving
- `scanner.py` – Server-side URL validation and 12-point heuristic analyzer
- `database.py` – SQLite schema initialization and parameterized scan-history queries
- `index.html`, `styles.css` – Frontend UI (design preserved unchanged)
- `analyzer.js` – Client-side heuristic engine (used for batch triage, pre-validation, and fallback)
- `app.js` – Frontend controller connected to the Flask REST API via `fetch()`
- `tests/test_api.py` – Automated API, validation, persistence, and zero-click tests
- `requirements.txt` – Python dependencies

## Installation & Running

### 1. Prerequisites

- Python 3.10+ (`python --version`)

### 2. Create a Virtual Environment & Install Dependencies

```powershell
cd C:\Users\padma\.gemini\antigravity\scratch\safelink
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(On macOS/Linux: `source .venv/bin/activate`)*

### 3. Start the Flask Server

```powershell
python app.py
```

By default, SafeLink serves both the frontend and REST API at:

- **Web UI**: `http://127.0.0.1:5000/`
- **API Base**: `http://127.0.0.1:5000/api`

Optional environment variables:
- `SAFELINK_HOST` (default `127.0.0.1`)
- `SAFELINK_PORT` (default `5000`)
- `SAFELINK_DB_PATH` (default `./safelink.db`)
- `FLASK_DEBUG` (`1` to enable debug mode, `0` by default)

### 4. Run Tests

```powershell
pytest -v
```

## REST API Reference

### `GET /api/health`
Returns server status, SQLite database connectivity, stored scan count, and explicit capability flags (`heuristicEngine: true`, `verifiedPhishingIntelligence: false`, `activeUrlFetching: false`).

### `POST /api/scan`
Analyzes a submitted URL without opening or fetching it, stores the report in SQLite, and returns the structured risk assessment.

Request body:
```json
{
  "url": "http://paypal.com.account-verify-urgent.tk/login?session=9a8f2c"
}
```

### `GET /api/history?limit=50`
Retrieves previous scan results from SQLite ordered newest-first (`limit` accepts `1`–`100`, default `50`).

### `DELETE /api/history`
Clears all stored scan history entries from SQLite and returns `{ "ok": true, "deletedCount": <n> }`.

## Windows Desktop Edition
See [README_DESKTOP.md](README_DESKTOP.md). Run `RUN_DESKTOP_WINDOWS.bat` for source mode or `build_windows.bat` to create a packaged Windows application in `dist\\SafeLink`.
