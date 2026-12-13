import socket
import ssl
from datetime import datetime, timezone


def inspect_tls(hostname: str, port: int = 443, timeout: float = 5.0) -> dict | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                expires_at = None
                if not_after:
                    dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    expires_at = dt.isoformat()
                return {
                    "verified": True,
                    "expires_at": expires_at,
                    "protocol": ssock.version()
                }
    except (ssl.SSLError, socket.error, TimeoutError, ValueError):
        return {"verified": False, "expires_at": None}