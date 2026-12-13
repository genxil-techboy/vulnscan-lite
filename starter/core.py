import ipaddress
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
SCORE_VERSION = "1.0"

SECURITY_HEADERS = {
    "content-security-policy": {
        "check_id": "hdr_csp",
        "name": "Content-Security-Policy",
        "remediation": "Add header: Content-Security-Policy: default-src 'self';"
    },
    "x-frame-options": {
        "check_id": "hdr_xfo",
        "name": "X-Frame-Options",
        "remediation": "Add header: X-Frame-Options: DENY"
    },
    "strict-transport-security": {
        "check_id": "hdr_hsts",
        "name": "Strict-Transport-Security",
        "remediation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    }
}


def load_fixture(relative_path: str):
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text


def is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return True


def validate_target_url(raw_url: str, allow_mock_domains: bool = False) -> tuple[bool, str]:
    if not raw_url or not isinstance(raw_url, str):
        return False, "Empty or invalid URL"

    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"Disallowed scheme: {parsed.scheme}"

    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname"

    if allow_mock_domains and hostname.endswith(".test"):
        return True, "Valid offline fixture domain"

    # Reject raw private/loopback IPs
    try:
        ipaddress.ip_address(hostname)
        if is_forbidden_ip(hostname):
            return False, f"Forbidden IP address: {hostname}"
        return True, "Valid public IP"
    except ValueError:
        pass

    # Resolve DNS and block internal IPs
    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        resolved_ips = {item[4][0] for item in addr_info}
        if not resolved_ips:
            return False, f"No DNS records found for {hostname}"
        for ip in resolved_ips:
            if is_forbidden_ip(ip):
                return False, f"DNS resolved to forbidden IP: {ip}"
    except socket.gaierror:
        return False, f"DNS resolution failed for {hostname}"

    return True, "Valid target URL"


def process_record(record: dict) -> dict:
    url = record.get("url", "")
    is_valid, reason = validate_target_url(url, allow_mock_domains=True)
    processed_at = datetime.now(timezone.utc).isoformat()

    if not is_valid:
        return {
            "id": record.get("id"),
            "url": url,
            "job_state": "failed",
            "error": reason,
            "score_version": SCORE_VERSION,
            "score": 0,
            "coverage": {"evaluated": 0, "total": 5},
            "findings": [],
            "processed_at": processed_at
        }

    findings = []
    raw_score = 50

    # Timeouts/fetch errors map all checks to unknown
    if record.get("fetch_error"):
        err = record["fetch_error"]
        for meta in SECURITY_HEADERS.values():
            findings.append({
                "check_id": meta["check_id"],
                "status": "unknown",
                "evidence": f"Fetch error: {err}",
                "remediation": meta["remediation"]
            })
        findings.append({
            "check_id": "tls_valid",
            "status": "unknown",
            "evidence": f"Fetch error: {err}",
            "remediation": "Ensure target is reachable over HTTPS."
        })
        findings.append({
            "check_id": "banner_disclosure",
            "status": "unknown",
            "evidence": f"Fetch error: {err}",
            "remediation": "Avoid exposing detailed software version banners."
        })
        return {
            "id": record.get("id"),
            "url": url,
            "job_state": "completed",
            "score_version": SCORE_VERSION,
            "score": 0,
            "coverage": {"evaluated": 0, "total": len(findings)},
            "findings": findings,
            "processed_at": processed_at
        }

    # Check security headers (+10 present, -10 missing)
    raw_headers = record.get("headers") or {}
    headers = {k.lower(): v for k, v in raw_headers.items()}

    for lower_name, meta in SECURITY_HEADERS.items():
        if lower_name in headers and headers[lower_name].strip():
            raw_score += 10
            findings.append({
                "check_id": meta["check_id"],
                "status": "pass",
                "evidence": f"{meta['name']}: {headers[lower_name]}",
                "remediation": "No action needed."
            })
        else:
            raw_score -= 10
            findings.append({
                "check_id": meta["check_id"],
                "status": "fail",
                "evidence": f"Missing {meta['name']} header",
                "remediation": meta["remediation"]
            })

    # Check TLS (plain HTTP always fails)
    parsed = urlparse(url)
    tls_info = record.get("tls")
    if parsed.scheme.lower() != "https" or not tls_info:
        raw_score -= 10
        findings.append({
            "check_id": "tls_valid",
            "status": "fail",
            "evidence": "Site is using plain HTTP or lacks valid TLS configuration.",
            "remediation": "Enable HTTPS with a valid TLS certificate and redirect HTTP to HTTPS."
        })
    elif tls_info.get("verified") is True:
        raw_score += 20
        findings.append({
            "check_id": "tls_valid",
            "status": "pass",
            "evidence": f"TLS verified; expires at {tls_info.get('expires_at', 'unknown')}",
            "remediation": "No action needed."
        })
    else:
        findings.append({
            "check_id": "tls_valid",
            "status": "unknown",
            "evidence": "TLS verification status indeterminate.",
            "remediation": "Verify certificate chain and expiration date."
        })

    # Check exposed server/framework banners
    banner_hints = []
    for banner_key in ("server", "x-powered-by"):
        if banner_key in headers:
            banner_hints.append(f"{banner_key}: {headers[banner_key]}")

    if banner_hints:
        findings.append({
            "check_id": "banner_disclosure",
            "status": "fail",
            "evidence": f"Unverified software banner exposed ({', '.join(banner_hints)})",
            "remediation": "Suppress version details in Server and X-Powered-By headers."
        })
    else:
        findings.append({
            "check_id": "banner_disclosure",
            "status": "pass",
            "evidence": "No verbose Server or X-Powered-By banners exposed.",
            "remediation": "No action needed."
        })

    evaluated_count = sum(1 for f in findings if f["status"] in {"pass", "fail"})
    bounded_score = max(0, min(100, raw_score))

    return {
        "id": record.get("id"),
        "url": url,
        "job_state": "completed",
        "score_version": SCORE_VERSION,
        "score": bounded_score,
        "coverage": {"evaluated": evaluated_count, "total": len(findings)},
        "findings": findings,
        "processed_at": processed_at
    }