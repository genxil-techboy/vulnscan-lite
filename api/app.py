from collections import defaultdict, deque
import os
from pathlib import Path
from time import time
import uuid

from celery.result import AsyncResult
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from api.celery_app import celery_app, run_scan_task
from starter.core import validate_target_url

app = FastAPI(title="VulnScan Lite API", version="1.0.0")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

allowed_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
extra_origin = os.getenv("FRONTEND_URL")
if extra_origin:
    allowed_origins.append(extra_origin.rstrip("/"))

# Allow requests from the React dev server and deployed Vercel frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory rate limit: max 10 scans per 60 seconds per client IP
RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 60
_request_log: dict[str, deque[float]] = defaultdict(deque)

# Lightweight index of recent task IDs so GET /scans still populates the sidebar
_recent_tasks: deque[dict] = deque(maxlen=50)


class ScanRequest(BaseModel):
    url: str


def _check_rate_limit(client_ip: str) -> None:
    now = time()
    window = _request_log[client_ip]
    while window and now - window[0] > RATE_LIMIT_WINDOW:
        window.popleft()
    if len(window) >= RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Max 10 scans per minute."
        )
    window.append(now)


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "vulnscan-lite"}


@app.post("/scans", status_code=202)
def submit_scan(payload: ScanRequest, request: Request) -> dict:
    client_ip = request.client.host if request.client else "unknown"
    _check_rate_limit(client_ip)

    is_valid, reason = validate_target_url(payload.url, allow_mock_domains=False)
    if not is_valid:
        raise HTTPException(status_code=400, detail=f"Target URL rejected: {reason}")

    scan_id = f"scan_{uuid.uuid4().hex[:10]}"
    task = run_scan_task.delay(payload.url, scan_id)

    _recent_tasks.appendleft({
        "id": task.id,
        "scan_id": scan_id,
        "url": payload.url,
        "created_at": time(),
    })

    return {
        "id": task.id,
        "scan_id": task.id,
        "url": payload.url,
        "job_state": "queued",
    }


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str) -> dict:
    result = AsyncResult(scan_id, app=celery_app)

    if result.state == "PENDING":
        return {"id": scan_id, "job_state": "queued", "report": None}
    if result.state == "STARTED":
        return {"id": scan_id, "job_state": "running", "report": None}
    if result.state == "SUCCESS":
        return result.result

    return {
        "id": scan_id,
        "job_state": "failed",
        "error": str(result.info),
        "report": None,
    }


@app.get("/api/scan/{scan_id}/status")
def get_scan_status(scan_id: str) -> dict:
    return get_scan(scan_id)


@app.get("/scans")
def list_scans(limit: int = 20) -> dict:
    items = []
    for entry in list(_recent_tasks)[:limit]:
        result = AsyncResult(entry["id"], app=celery_app)
        score = None
        job_state = "queued"

        if result.state == "STARTED":
            job_state = "running"
        elif result.state == "SUCCESS":
            job_state = "completed"
            data = result.result or {}
            report = data.get("report") or {}
            score = report.get("score")
        elif result.state == "FAILURE":
            job_state = "failed"

        items.append({
            "id": entry["id"],
            "url": entry["url"],
            "job_state": job_state,
            "score": score,
            "created_at": entry["created_at"],
        })
    return {"scans": items}