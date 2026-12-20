from datetime import datetime, timezone
import os
from celery import Celery
from scanner.live_scanner import scan_live_url

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery(
    "vulnscan_lite",
    broker=REDIS_URL,
    backend=REDIS_URL,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
)


@celery_app.task(bind=True)
def run_scan_task(self, target_url: str, scan_id: str) -> dict:
    observed_at = datetime.now(timezone.utc).isoformat()
    report = scan_live_url(target_url, scan_id=scan_id)
    processed_at = datetime.now(timezone.utc).isoformat()

    report["observed_at"] = observed_at
    report["processed_at"] = processed_at
    return {
        "id": self.request.id,
        "scan_id": scan_id,
        "url": target_url,
        "job_state": report.get("job_state", "completed"),
        "observed_at": observed_at,
        "processed_at": processed_at,
        "report": report,
    }