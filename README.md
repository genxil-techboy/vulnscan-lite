# VulnScan Lite

VulnScan Lite is a passive, non-destructive web security scanner (DAST) built with FastAPI, Python, and HTML/JS. It evaluates HTTP security headers, TLS/SSL configuration, and software/CMS banner hints while protecting against SSRF and unsafe redirects.

> **Disclaimer:** Only scan websites you own or have explicit permission to test. This tool performs passive analysis only.

## Project Structure
- `api/` — FastAPI server (`app.py`) with rate limiting (10 scans/min per IP) and in-memory async job queue (`job_store.py`)
- `scanner/` — Live HTTP/HTML scanner (`live_scanner.py`) and TLS inspector (`tls_inspector.py`)
- `starter/` — Offline fixture loader and deterministic scoring/validation core (`core.py`)
- `static/index.html` — Dashboard with gauge chart, letter grade, remediation snippets, 2s polling, and Print/PDF export
- `fixtures/` — Bundled offline evaluation fixtures (`http_observations.json`, `url_cases.json`)
- `tests/` — Unit tests covering fixtures, acceptance criteria, live scanner guards, and API endpoints

## Scanning Logic & Scoring
- **Security Headers (case-insensitive):** Checks `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, and `X-Content-Type-Options`.
- **TLS/SSL Inspection:** Uses Python's `ssl` module to verify certificate validity, expiration, and cipher strength. Plain HTTP never receives a TLS `pass`.
- **CMS / Software Banners:** Checks `<meta name="generator">` and `X-Powered-By`. Banners are reported as `unknown` (unverified hints), not proof of a vulnerable version.
- **Scoring:** Documented 0–100 score (`score_version: "1.0"`) with `coverage` reported separately. `unknown` is never counted as `pass`.

## Quick Start (Local)
```powershell
pip install -r requirements.txt
uvicorn api.app:app --reload