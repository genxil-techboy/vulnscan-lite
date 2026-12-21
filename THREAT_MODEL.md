# Threat Model

Basic breakdown of what could go wrong with VulnScan Lite, how we handle it, and what's left out for now.

## What we're protecting
- The server hosting the scanner and its internal network (users shouldn't be able to reach them through a URL).
- The API and Redis queue handling untrusted URLs, scan reports, and rate-limit data.
- Keeping the scanner strictly passive against external sites, which are treated as untrusted (weird headers, redirects, or slow responses).

## Main risks
- **SSRF / internal probing:** Someone submits `http://127.0.0.1`, `http://169.254.169.254`, a private IP, or `file:///etc/passwd`.
- **Redirect tricks:** A public URL bounces the scanner to an internal or localhost address.
- **Abuse / hanging requests:** Very slow targets, endless redirect loops, or spamming `POST /scans`.
- **Misleading banners:** Treating `X-Powered-By` or `<meta name="generator">` as confirmed vulnerabilities instead of just hints.

## Safeguards in place
- **URL validation (`starter/core.py`, `api/app.py`):** Blocks non-HTTP/HTTPS schemes, localhost, link-local, and private IP ranges before queuing a job.
- **Safe redirects and timeouts (`scanner/live_scanner.py`):** Auto-redirects are disabled (`follow_redirects=False`). Every hop is re-validated, capped at 5 redirects, and bounded by timeouts.
- **Rate limiting (`api/app.py`):** Limits `POST /scans` to 10 requests per 60 seconds per IP (`429 Too Many Requests`).
- **Passive only:** No fuzzing, brute-forcing, or exploit payloads. Exposed banners are flagged as unverified hints (`unknown`).
- **Disclaimer:** Banner at the top of the UI reminding users to only scan sites they own or have permission to test.

## Data handling
- Scan jobs and results are stored temporarily in Redis to pass them between the API and Celery worker.
- No passwords, API keys, or user secrets are stored or logged.

## Known limitations
- No user login or authentication layer.
- Rate limiting is kept in memory inside the API process, so it resets on restart and doesn't share state across multiple API replicas.