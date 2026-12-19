# VulnScan Lite — Acceptance Test Report

| Scenario | Input | Expected Result | Actual Result | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **Header names case-insensitive** | `Content-Security-Policy`, `strict-transport-security`, `x-frame-options` | Matched regardless of casing | Pass | `tests/test_acceptance.py` |
| **Timeout reports `unknown`** | Fixture `h3` (`fetch_error: "timeout"`) | Status is `unknown` (not `pass` or `fail`) | Pass | `tests/test_acceptance.py` |
| **HTTP does not get TLS `pass`** | Fixture `h2` (`http://demo.example.test`, `tls: null`) | TLS check does not return `pass` | Pass | `tests/test_acceptance.py` |
| **Loopback / link-local / private / non-HTTP rejected** | `http://127.0.0.1`, `http://169.254.169.254`, `file:///etc/passwd` | Rejected (`400 Bad Request` via API) | Pass | `tests/test_live_scanner.py`, `tests/test_api.py` |
| **DNS & redirect hop validation + caps** | Multi-hop redirect or timeout | Each hop validated; redirects capped at 5, timeout bounded | Pass | `scanner/live_scanner.py`, `tests/test_live_scanner.py` |
| **Fixture path escape rejected** | `../outside.txt` | Raises `ValueError` | Pass | `tests/test_fixture_loading.py` |
| **API async scan lifecycle** | `POST /scans` → `GET /api/scan/{id}/status` | Returns `202`, transitions `queued` → `running` → `completed` | Pass | `tests/test_api.py` |
| **Rate limiting** | >10 `POST /scans` requests in 60s from same IP | Returns `429 Too Many Requests` | Pass | `api/app.py` |