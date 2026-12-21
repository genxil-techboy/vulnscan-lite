import unittest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient
from api.app import app


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_health(self) -> None:
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "ok")

    def test_reject_private_ip_scan(self) -> None:
        res = self.client.post("/scans", json={"url": "http://127.0.0.1:8000"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("Target URL rejected", res.json()["detail"])

    @patch("api.app.AsyncResult")
    @patch("api.app.run_scan_task")
    def test_submit_and_fetch_scan(self, mock_task, mock_async_result) -> None:
        fake_task = MagicMock()
        fake_task.id = "mock_id"
        mock_task.delay.return_value = fake_task

        fake_result = MagicMock()
        fake_result.state = "SUCCESS"
        fake_result.result = {
            "id": "mock_id",
            "url": "https://example.com",
            "job_state": "completed",
            "score_version": "1.0",
            "score": 80,
            "coverage": {"evaluated": 5, "total": 5},
            "findings": [],
        }
        mock_async_result.return_value = fake_result

        post_res = self.client.post("/scans", json={"url": "https://example.com"})
        self.assertEqual(post_res.status_code, 202)
        scan_id = post_res.json()["scan_id"]
        self.assertEqual(scan_id, "mock_id")

        get_res = self.client.get(f"/scans/{scan_id}")
        self.assertEqual(get_res.status_code, 200)
        self.assertEqual(get_res.json()["job_state"], "completed")
        self.assertEqual(get_res.json()["score"], 80)

    def test_unknown_scan_id_returns_queued(self) -> None:
        # Celery's AsyncResult returns PENDING for unknown task IDs instead of 404
        res = self.client.get("/scans/scan_doesnotexist")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["job_state"], "queued")