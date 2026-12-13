import unittest
from starter.core import load_fixture, process_record, validate_target_url


class AcceptanceTests(unittest.TestCase):
    def test_url_cases_fixture(self):
        cases = load_fixture("fixtures/url_cases.json")
        for case in cases:
            is_valid, _ = validate_target_url(case["url"], allow_mock_domains=case.get("mock_only", False))
            if case.get("expected") == "reject":
                self.assertFalse(is_valid, f"Expected reject for {case['url']}")
            else:
                self.assertTrue(is_valid, f"Expected allow for {case['url']}")

    def test_http_observations_fixture(self):
        observations = load_fixture("fixtures/http_observations.json")
        results = {obs["id"]: process_record(obs) for obs in observations}

        h1 = results["h1"]
        self.assertEqual(h1["score"], 100)
        tls_h1 = next(f for f in h1["findings"] if f["check_id"] == "tls_valid")
        self.assertEqual(tls_h1["status"], "pass")

        h2 = results["h2"]
        tls_h2 = next(f for f in h2["findings"] if f["check_id"] == "tls_valid")
        self.assertEqual(tls_h2["status"], "fail")
        self.assertLess(h2["score"], 50)

        h3 = results["h3"]
        self.assertEqual(h3["coverage"]["evaluated"], 0)
        for finding in h3["findings"]:
            self.assertEqual(finding["status"], "unknown")

    def test_case_insensitive_headers(self):
        obs = {
            "id": "case_test",
            "url": "https://case.example.test",
            "headers": {
                "content-security-policy": "default-src 'self'",
                "X-FRAME-OPTIONS": "SAMEORIGIN",
                "strict-transport-security": "max-age=31536000"
            },
            "tls": {"verified": True, "expires_at": "2027-01-01T00:00:00Z"}
        }
        res = process_record(obs)
        self.assertEqual(res["score"], 100)