# Demo Evidence Checklist

- [x] Fixture import and provenance explained (`fixtures/http_observations.json`, `fixtures/url_cases.json`)
- [x] Main project workflow demonstrated (`POST /scans` → 2s polling on `GET /api/scan/{id}/status` → Gauge Chart, Grade, Remediation, Print/PDF)
- [x] Empty, invalid, duplicate, and error cases handled (SSRF rejections return `400`, rate limit returns `429`, timeouts report `unknown`)
- [x] Authorization and data isolation verified (passive-only disclaimer banner, no secrets logged, SSRF and redirect hop blocking)
- [x] Test results and remaining scope recorded (`TEST_REPORT.md` and `README.md`)
- [x] Optional provider configuration documented without secrets (no external paid keys required)