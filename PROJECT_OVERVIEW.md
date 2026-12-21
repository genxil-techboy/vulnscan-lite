# VulnScan Lite

VulnScan Lite is a passive web security scanner. You paste a URL, it checks the site's HTTP response headers and banners without sending any exploit payloads, and it gives you a score along with fixes for anything missing.

## How a scan works

1. The React frontend sends `POST /scans` with the target URL.
2. FastAPI (`api/app.py`) checks the rate limit (10 scans/min per IP) and validates the URL with `starter/core.py` to block localhost, private IPs, and non-HTTP schemes.
3. Instead of hanging while the target site responds, FastAPI drops the job into Redis and returns `202` with a `scan_id`.
4. A Celery worker (`api/celery_app.py`) picks up the job, runs `scanner/live_scanner.py`, scores the headers, and writes the report back to Redis.
5. The frontend polls `GET /scans/{scan_id}` every 2 seconds until it finishes, then shows the score gauge, passed/failed checks, and copy-paste Nginx snippets.

## Files

- `api/app.py` - FastAPI routes, CORS, and rate limiting
- `api/celery_app.py` - Celery worker setup and scan task
- `scanner/` - Passive scanning logic and check definitions
- `starter/core.py` - URL and SSRF validation helpers
- `frontend/` - React + Vite UI (reads `VITE_API_URL`)
- `tests/` - Unit tests for SSRF blocking and the scan API
- `SCANNING_LOGIC.md` - List of headers, patterns, and grading thresholds

## Live links

- App (Vercel): https://vulnscan-lite-psi.vercel.app/
- API (Render): https://vulnscan-lite-drre.onrender.com
- Health check: https://vulnscan-lite-drre.onrender.com/health
- Repo: https://github.com/genxil-techboy/vulnscan-lite