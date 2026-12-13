import unittest
from unittest.mock import MagicMock, patch
from scanner.live_scanner import extract_cms_hint, scan_live_url


class LiveScannerTests(unittest.TestCase):
    def test_extract_cms_hint(self):
        html = '<html><head><meta name="generator" content="WordPress 6.5"></head><body></body></html>'
        self.assertEqual(extract_cms_hint(html), "WordPress 6.5")
        self.assertIsNone(extract_cms_hint("<html><head><title>Plain</title></head></html>"))

    @patch("scanner.live_scanner.httpx.Client")
    def test_redirect_to_localhost_blocked(self, mock_client_cls):
        mock_resp = MagicMock()
        mock_resp.is_redirect = True
        mock_resp.headers = {"location": "http://127.0.0.1:8080/admin"}

        mock_client = MagicMock()
        mock_client.get.return_value = mock_resp
        mock_client_cls.return_value.__enter__.return_value = mock_client

        result = scan_live_url("https://example.com", scan_id="redir_ssrf")
        self.assertEqual(result["job_state"], "failed")
        self.assertIn("Blocked redirect target", result["error"])