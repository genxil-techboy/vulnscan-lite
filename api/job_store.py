from datetime import datetime, timezone
from threading import Lock
import uuid
from scanner.live_scanner import scan_live_url


class ScanJobStore:
    def __init__(self) -> None:
        self._jobs: dict[str, dict] = {}
        self._lock = Lock()

    def create_job(self, target_url: str) -> dict:
        scan_id = f"scan_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        job = {
            "id": scan_id,
            "url": target_url.strip(),
            "job_state": "queued",
            "created_at": now,
            "updated_at": now,
            "observed_at": None,
            "processed_at": None,
            "report": None
        }
        with self._lock:
            self._jobs[scan_id] = job
        return dict(job)

    def run_job(self, scan_id: str) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if not job:
                return
            now = datetime.now(timezone.utc).isoformat()
            job["job_state"] = "running"
            job["updated_at"] = now
            job["observed_at"] = now
            target_url = job["url"]

        report = scan_live_url(target_url, scan_id=scan_id)

        with self._lock:
            job = self._jobs.get(scan_id)
            if not job:
                return
            now = datetime.now(timezone.utc).isoformat()
            job["job_state"] = report.get("job_state", "completed")
            job["updated_at"] = now
            job["processed_at"] = now
            job["report"] = report

    def get_job(self, scan_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            return dict(job) if job else None

    def list_jobs(self, limit: int = 20) -> list[dict]:
        with self._lock:
            jobs = list(self._jobs.values())
        return list(reversed(jobs))[:limit]