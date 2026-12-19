from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup
from starter.core import process_record, validate_target_url
from scanner.tls_inspector import inspect_tls

MAX_REDIRECTS = 5


def extract_cms_hint(html: str) -> str | None:
    soup = BeautifulSoup(html, "html.parser")
    meta = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "generator"})
    if meta and meta.get("content"):
        return meta["content"].strip()
    return None


def scan_live_url(target_url: str, scan_id: str = "live_scan", timeout: float = 8.0) -> dict:
    is_valid, _ = validate_target_url(target_url, allow_mock_domains=False)
    if not is_valid:
        return process_record({"id": scan_id, "url": target_url})

    current_url = target_url.strip()
    redirect_chain = []

    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, headers={"User-Agent": "VulnScanLite/1.0"}) as client:
            for _ in range(MAX_REDIRECTS + 1):
                response = client.get(current_url)

                # Validate every redirect hop against SSRF rules
                if response.is_redirect and "location" in response.headers:
                    next_url = urljoin(current_url, response.headers["location"])
                    hop_valid, hop_reason = validate_target_url(next_url, allow_mock_domains=False)
                    if not hop_valid:
                        return {
                            "id": scan_id,
                            "url": target_url,
                            "job_state": "failed",
                            "error": f"Blocked redirect target ({next_url}): {hop_reason}",
                            "score_version": "1.0",
                            "score": 0,
                            "coverage": {"evaluated": 0, "total": 5},
                            "findings": []
                        }
                    redirect_chain.append(next_url)
                    current_url = next_url
                    continue
                break
            else:
                return process_record({"id": scan_id, "url": current_url, "fetch_error": "Too many redirects"})

        parsed = urlparse(current_url)
        tls_data = None
        if parsed.scheme.lower() == "https" and parsed.hostname:
            tls_data = inspect_tls(parsed.hostname, parsed.port or 443, timeout=timeout)

        observation = {
            "id": scan_id,
            "url": current_url,
            "headers": dict(response.headers),
            "tls": tls_data
        }
        report = process_record(observation)
        report["redirects"] = redirect_chain

        # Check HTML body for CMS generator tag and X-Powered-By header (unverified hints)
        hints = []
        powered_by = response.headers.get("x-powered-by")
        if powered_by:
            hints.append(f"X-Powered-By: {powered_by}")

        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type.lower():
            cms = extract_cms_hint(response.text)
            if cms:
                hints.append(f"meta[generator]: {cms}")

        if hints:
            report["findings"].append({
                "check_id": "cms_generator_hint",
                "status": "unknown",
                "evidence": "Unverified software hint(s) detected: " + "; ".join(hints),
                "remediation": "Review and suppress version disclosures (remove X-Powered-By and <meta name='generator'> tags)."
            })
            report["coverage"]["evaluated"] += 1
            report["coverage"]["total"] += 1

        return report

    except httpx.TimeoutException:
        return process_record({"id": scan_id, "url": current_url, "fetch_error": "Request timed out"})
    except httpx.RequestError as exc:
        return process_record({"id": scan_id, "url": current_url, "fetch_error": str(exc)})