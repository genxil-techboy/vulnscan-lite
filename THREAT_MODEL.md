# Threat Model — VulnScan Lite

## Assets and Trust Boundaries
- **Scanner host & internal network:** Must not be reachable via user-submitted URLs (SSRF boundary).
- **Job store & API:** Handles untrusted URL inputs, scan reports, and per-IP rate limiting state.
- **External target websites:** Treated as untrusted sources returning arbitrary headers, redirects, and HTML bodies.

## Misuse and Failure Cases
- **SSRF / Internal Probing:** Submitting `http://127.0.0.1`, `http://169.254.169.254`, private RFC1918 ranges, or `file:///etc/passwd`.
- **Open Redirect Chaining:** A public URL redirecting to a loopback or link-local address.
- **Resource Exhaustion / Abuse:** Slow/hanging targets, infinite redirect loops, or flooding `POST /scans`.
- **False Confidence from Banners:** Treating `X-Powered-By` or `<meta name="generator">` as confirmed vulnerabilities.

## Controls and Evidence
- **URL & Scheme Validation:** Non-HTTP/HTTPS schemes, loopback, link-local, and private IPs rejected (`starter/core.py`, `api/app.py`).
- **Redirect Validation & Caps:** `follow_redirects=False`; every redirect hop is re-validated up to `MAX_REDIRECTS = 5` with bounded timeouts (`scanner/live_scanner.py`).
- **Rate Limiting:** In-memory sliding window limits `POST /scans` to 10 requests per 60 seconds per client IP (`429 Too Many Requests`).
- **Passive-Only Scanning:** No fuzzing, brute-forcing, or payload injection. Banners marked as `unknown` unverified hints.
- **Disclaimer:** Prominent banner on `static/index.html`.

## Data Retention and Deletion
- Scan jobs and results are stored in memory only (`api/job_store.py`) and are cleared automatically when the server restarts.
- No credentials, API keys, or secrets are stored or logged.

## Residual Limitations
- In-memory job store and rate limiter reset on restart and do not scale across multiple worker processes (Redis/Celery recommended for production).
- No user login/authentication layer.