"""Optional outbound integrations with environment-only credentials."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.request
from typing import Mapping
from urllib.parse import urlsplit

MAX_WEBHOOK_BYTES = 64 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_public_webhook(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return False
        if parsed.port not in (None, 443):
            return False
        addresses = {item[4][0].split("%", 1)[0] for item in socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)}
        return bool(addresses) and all(ipaddress.ip_address(address).is_global for address in addresses)
    except (OSError, ValueError):
        return False


def webhook_status(env: Mapping[str, str] | None = None) -> dict:
    values = os.environ if env is None else env
    has_url = bool(values.get("SENTINELSEC_WEBHOOK_URL"))
    has_secret = bool(values.get("SENTINELSEC_WEBHOOK_SECRET"))
    return {
        "configured": has_url and has_secret,
        "missing": [name for name, present in (("SENTINELSEC_WEBHOOK_URL", has_url), ("SENTINELSEC_WEBHOOK_SECRET", has_secret)) if not present],
    }


def send_webhook(event: str, data: dict, env: Mapping[str, str] | None = None, timeout: int = 8) -> dict:
    """Send a signed HTTPS event; returns sanitized status and never returns secrets."""
    values = os.environ if env is None else env
    status = webhook_status(values)
    if not status["configured"]:
        return {"status": "not_configured", "missing": status["missing"]}
    url = values["SENTINELSEC_WEBHOOK_URL"]
    secret = values["SENTINELSEC_WEBHOOK_SECRET"]
    if len(secret.encode("utf-8")) < 32:
        return {"status": "invalid_configuration", "reason": "webhook_secret_must_be_at_least_32_bytes"}
    if not _is_public_webhook(url):
        return {"status": "invalid_configuration", "reason": "webhook_url_must_be_public_https"}
    timestamp = str(int(time.time()))
    body = json.dumps({"event": event, "timestamp": int(timestamp), "data": data}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_WEBHOOK_BYTES:
        return {"status": "rejected", "reason": "payload_too_large"}
    signature = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "SentinelSec-AI/0.2",
            "X-SentinelSec-Timestamp": timestamp,
            "X-SentinelSec-Signature": "sha256=" + signature,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return {"status": "delivered" if 200 <= response.status < 300 else "rejected", "http_status": response.status}
    except urllib.error.HTTPError as exc:
        return {"status": "rejected", "http_status": exc.code}
    except (OSError, urllib.error.URLError, TimeoutError):
        return {"status": "delivery_failed"}
