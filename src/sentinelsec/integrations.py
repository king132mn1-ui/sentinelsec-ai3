"""Optional outbound integrations with environment-only credentials.

Webhook destinations are DNS-resolved once, validated, and pinned to the
validated socket address. TLS still verifies the original hostname (SNI and
certificate hostname checks), while redirects and ambient proxies are disabled.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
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
MAX_WEBHOOK_TIMEOUT = 60


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_public_webhook(url: str):
    """Return a validated getaddrinfo record, or None for unsafe URLs.

    Every DNS answer must be globally routable. The returned sockaddr is used
    for the actual TCP connection, so a second DNS lookup cannot rebind it.
    """
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return None
        if parsed.fragment or parsed.port not in (None, 443):
            return None
        hostname = parsed.hostname.rstrip(".").lower()
        if hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal")):
            return None
        answers = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
        if not answers:
            return None
        for family, socktype, proto, _canonname, sockaddr in answers:
            address = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
            if not address.is_global:
                return None
        # Keep the exact sockaddr/family returned by the one validation lookup.
        family, socktype, proto, _canonname, sockaddr = answers[0]
        return family, socktype, proto, sockaddr
    except (OSError, ValueError):
        return None


def _is_public_webhook(url: str) -> bool:
    """Compatibility predicate for callers/tests; sending uses the pinned result."""
    return _resolve_public_webhook(url) is not None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, address_info, **kwargs):
        self._validated_address_info = address_info
        super().__init__(host, **kwargs)

    def connect(self):
        family, socktype, proto, sockaddr = self._validated_address_info
        sock = socket.socket(family, socktype, proto)
        try:
            if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(self.timeout)
            if self.source_address:
                sock.bind(self.source_address)
            sock.connect(sockaddr)
            # self.host is the original URL hostname: preserve SNI and normal
            # certificate hostname verification despite connecting by IP.
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, address_info):
        super().__init__()
        self._address_info = address_info

    def https_open(self, req):
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(
                host,
                self._address_info,
                **{key: value for key, value in kwargs.items() if key != "check_hostname"},
            ),
            req,
            context=self._context,
            check_hostname=None,  # Let the supplied SSLContext control hostname verification.
        )


def webhook_status(env: Mapping[str, str] | None = None) -> dict:
    values = os.environ if env is None else env
    has_url = bool(values.get("SENTINELSEC_WEBHOOK_URL"))
    has_secret = bool(values.get("SENTINELSEC_WEBHOOK_SECRET"))
    return {
        "configured": has_url and has_secret,
        "missing": [
            name
            for name, present in (
                ("SENTINELSEC_WEBHOOK_URL", has_url),
                ("SENTINELSEC_WEBHOOK_SECRET", has_secret),
            )
            if not present
        ],
    }


def send_webhook(
    event: str,
    data: dict,
    env: Mapping[str, str] | None = None,
    timeout: int = 8,
) -> dict:
    """Send a signed HTTPS event to a DNS-pinned public destination."""
    values = os.environ if env is None else env
    status = webhook_status(values)
    if not status["configured"]:
        return {"status": "not_configured", "missing": status["missing"]}

    url = values["SENTINELSEC_WEBHOOK_URL"]
    secret = values["SENTINELSEC_WEBHOOK_SECRET"]
    if len(secret.encode("utf-8")) < 32:
        return {
            "status": "invalid_configuration",
            "reason": "webhook_secret_must_be_at_least_32_bytes",
        }

    # Resolve exactly once; pass the validated socket address to the connector.
    address_info = _resolve_public_webhook(url)
    if address_info is None:
        return {
            "status": "invalid_configuration",
            "reason": "webhook_url_must_be_public_https",
        }

    timeout = max(1, min(int(timeout), MAX_WEBHOOK_TIMEOUT))
    timestamp = str(int(time.time()))
    body = json.dumps(
        {"event": event, "timestamp": int(timestamp), "data": data},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if len(body) > MAX_WEBHOOK_BYTES:
        return {"status": "rejected", "reason": "payload_too_large"}

    signature = hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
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
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPSHandler(address_info),
        _NoRedirect(),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            return {
                "status": "delivered"
                if 200 <= response.status < 300
                else "rejected",
                "http_status": response.status,
            }
    except urllib.error.HTTPError as exc:
        return {"status": "rejected", "http_status": exc.code}
    except (OSError, urllib.error.URLError, TimeoutError, http.client.HTTPException):
        return {"status": "delivery_failed"}
