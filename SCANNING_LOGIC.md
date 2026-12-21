## Scanning Logic Documentation

VulnScan Lite performs **passive, non-destructive HTTP analysis only** (no fuzzing, exploitation, or state-changing requests). Each target is validated against SSRF rules (blocking localhost, loopback, and private IP ranges) before a Celery worker runs the checks in `/scanner`:

1. **Content-Security-Policy (`hdr_csp`)**
   - **What it looks for:** Presence of the `Content-Security-Policy` response header.
   - **Why it matters:** Restricts allowed script, style, and resource origins to mitigate Cross-Site Scripting (XSS) and data injection attacks.

2. **HTTP Strict Transport Security (`hdr_hsts`)**
   - **What it looks for:** Presence of `Strict-Transport-Security` over HTTPS (e.g., `max-age=31536000; includeSubDomains`).
   - **Why it matters:** Forces browsers to use HTTPS, preventing protocol downgrade and man-in-the-middle attacks.

3. **Clickjacking Protection (`hdr_xfo`)**
   - **What it looks for:** Presence of `X-Frame-Options` (`DENY` or `SAMEORIGIN`).
   - **Why it matters:** Prevents the site from being embedded inside a malicious `<iframe>` for clickjacking attacks.

4. **MIME-Sniffing Protection (`hdr_xcto`)**
   - **What it looks for:** `X-Content-Type-Options: nosniff`.
   - **Why it matters:** Stops browsers from MIME-sniffing responses away from their declared `Content-Type`.

5. **Server Banner / Technology Disclosure (`banner_disclosure`)**
   - **What it looks for:** Verbose `Server` and `X-Powered-By` response headers revealing exact software names or version numbers (e.g., `nginx/1.18.0`, `PHP/8.1`).
   - **Why it matters:** Hiding version banners reduces reconnaissance value for attackers targeting known CVEs.