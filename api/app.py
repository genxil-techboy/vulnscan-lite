from pathlib import Path
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from api.job_store import ScanJobStore
from starter.core import validate_target_url

app = FastAPI(title="VulnScan Lite API", version="1.0.0")
store = ScanJobStore()
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class ScanRequest(BaseModel):
    url: str


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "vulnscan-lite"}


@app.post("/scans", status_code=202)
def submit_scan(payload: ScanRequest, background_tasks: BackgroundTasks) -> dict:
    is_valid, reason = validate_target_url(payload.url, allow_mock_domains=False)
    if not is_valid:
        raise HTTPException(status_code=400, detail=f"Target URL rejected: {reason}")

    job = store.create_job(payload.url)
    background_tasks.add_task(store.run_job, job["id"])
    return {
        "scan_id": job["id"],
        "url": job["url"],
        "job_state": job["job_state"]
    }


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str) -> dict:
    job = store.get_job(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")

    if job["report"] is not None:
        return job["report"]

    return {
        "id": job["id"],
        "url": job["url"],
        "job_state": job["job_state"],
        "created_at": job["created_at"],
        "updated_at": job["updated_at"]
    }


@app.get("/scans")
def list_scans(limit: int = 20) -> dict:
    items = []
    for job in store.list_jobs(limit=limit):
        report = job.get("report") or {}
        items.append({
            "id": job["id"],
            "url": job["url"],
            "job_state": job["job_state"],
            "score": report.get("score"),
            "created_at": job["created_at"]
        })
    return {"scans": items}