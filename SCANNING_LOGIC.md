# Scanning Logic

VulnScan Lite only runs passive checks. It makes normal HTTP requests to the target URL and inspects the response headers and banners—no exploit payloads, fuzzing, or port scanning.

## Pre-scan checks (SSRF protection)

Before queueing a job, `validate_target_url()` in `starter/core.py` blocks unsafe targets:
- Only `http://` and `https://` URLs are allowed
- Blocks localhost (`127.0.0.1`, `localhost`, `::1`), private IP ranges (`10.x`, `172.16.x–172.31.x`, `192.168.x`), and link-local/metadata IPs (`169.254.x`)
- Resolves the hostname first so a domain can't sneak through pointing to an internal IP

On top of that, `api/app.py` limits each client IP to 10 scans per minute (returns HTTP `429` if exceeded).

## Headers and patterns checked

- **`hdr_csp` (`Content-Security-Policy`)** - Checks if a CSP header is present to restrict where scripts and resources can load from. Missing it leaves the site more open to XSS.
- **`hdr_hsts` (`Strict-Transport-Security`)** - Checks if HSTS is set (e.g., `max-age=31536000; includeSubDomains`) to force HTTPS and prevent downgrade attacks.
- **`hdr_xfo` (`X-Frame-Options`)** - Looks for `DENY` or `SAMEORIGIN` to stop the site from being embedded in an iframe (clickjacking).
- **`hdr_xcto` (`X-Content-Type-Options`)** - Looks for `nosniff` so browsers don't guess MIME types and execute unintended scripts.
- **`banner_disclosure` (`Server`, `X-Powered-By`)** - Flags exposed server or framework versions (like `nginx/1.18.0`, `PHP/8.1`, `Express`) that make fingerprinting easier. Fixed with `server_tokens off;` and `proxy_hide_header X-Powered-By;`.

## Scoring and grades

Each check returns `pass`, `fail`, or `warn` with evidence and a fix. The final score (0–100) maps to a letter grade:

- 90–100: A+
- 80–89: A
- 70–79: B+
- 60–69: B
- 50–59: C
- 40–49: D
- 0–39: F