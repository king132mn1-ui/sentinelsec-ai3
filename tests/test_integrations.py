import hashlib
import hmac
import json
import socket
import ssl

from sentinelsec import integrations

# Regression coverage for pinned webhook destinations and SSRF protections.


def test_webhook_status_never_returns_secret_value():
    secret = "x" * 40
    result = integrations.webhook_status({
        "SENTINELSEC_WEBHOOK_URL": "https://hooks.example.test/events",
        "SENTINELSEC_WEBHOOK_SECRET": secret,
    })
    assert result == {"configured": True, "missing": []}
    assert secret not in repr(result)


def test_webhook_is_disabled_without_env_secrets():
    result = integrations.send_webhook("test.event", {"count": 1}, env={})
    assert result["status"] == "not_configured"
    assert "SENTINELSEC_WEBHOOK_SECRET" in result["missing"]


def test_webhook_signs_timestamp_and_exact_body(monkeypatch):
    class Response:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    class Opener:
        def open(self, request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return Response()

    captured = {}
    pinned = (socket.AF_INET, socket.SOCK_STREAM, 6, ("93.184.216.34", 443))
    monkeypatch.setattr(integrations, "_resolve_public_webhook", lambda url: pinned)
    monkeypatch.setattr(
        integrations.urllib.request,
        "build_opener",
        lambda *handlers: (captured.update(handlers=handlers) or Opener()),
    )
    monkeypatch.setattr(integrations.time, "time", lambda: 1_800_000_000)
    secret = "s" * 40
    result = integrations.send_webhook(
        "test.event",
        {"count": 2},
        env={
            "SENTINELSEC_WEBHOOK_URL": "https://hooks.example.test/events",
            "SENTINELSEC_WEBHOOK_SECRET": secret,
        },
        timeout=integrations.MAX_WEBHOOK_TIMEOUT + 100,
    )
    request = captured["request"]
    body = request.data
    timestamp = request.get_header("X-sentinelsec-timestamp")
    signature = request.get_header("X-sentinelsec-signature")
    expected = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert result == {"status": "delivered", "http_status": 204}
    assert captured["timeout"] == integrations.MAX_WEBHOOK_TIMEOUT
    assert signature == "sha256=" + expected
    assert json.loads(body)["event"] == "test.event"
    assert secret not in repr(result)
    pinned_handler = next(
        handler for handler in captured["handlers"]
        if isinstance(handler, integrations._PinnedHTTPSHandler)
    )
    assert pinned_handler._address_info == pinned


def test_dns_resolution_rejects_any_non_global_answer(monkeypatch):
    answers = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
    ]
    monkeypatch.setattr(integrations.socket, "getaddrinfo", lambda *args, **kwargs: answers)
    assert integrations._resolve_public_webhook("https://hooks.example.test/events") is None


def test_dns_resolution_failure_is_rejected(monkeypatch):
    monkeypatch.setattr(
        integrations.socket,
        "getaddrinfo",
        lambda *args, **kwargs: (_ for _ in ()).throw(socket.gaierror("no DNS")),
    )
    assert integrations._resolve_public_webhook("https://hooks.example.test/events") is None


def test_invalid_webhook_destinations_are_rejected(monkeypatch):
    monkeypatch.setattr(
        integrations.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    assert not integrations._is_public_webhook("http://hooks.example.test/events")
    assert not integrations._is_public_webhook("https://localhost/events")
    assert not integrations._is_public_webhook("https://service.local/events")
    assert not integrations._is_public_webhook("https://user:pass@example.com/events")
    assert not integrations._is_public_webhook("https://example.com:8443/events")
    assert not integrations._is_public_webhook("https://example.com/events#fragment")


def test_webhook_payload_limit_is_enforced(monkeypatch):
    pinned = (socket.AF_INET, socket.SOCK_STREAM, 6, ("93.184.216.34", 443))
    monkeypatch.setattr(integrations, "_resolve_public_webhook", lambda url: pinned)
    result = integrations.send_webhook(
        "test.event",
        {"payload": "x" * integrations.MAX_WEBHOOK_BYTES},
        env={
            "SENTINELSEC_WEBHOOK_URL": "https://hooks.example.test/events",
            "SENTINELSEC_WEBHOOK_SECRET": "s" * 40,
        },
    )
    assert result == {"status": "rejected", "reason": "payload_too_large"}


def test_redirects_are_never_followed():
    handler = integrations._NoRedirect()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://127.0.0.1/") is None


def test_pinned_https_connection_connects_to_validated_sockaddr(monkeypatch):
    calls = {}

    class FakeSocket:
        def settimeout(self, value):
            calls["timeout"] = value

        def connect(self, address):
            calls["address"] = address

        def close(self):
            calls["closed"] = True

    class FakeContext:
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED

        def wrap_socket(self, sock, server_hostname):
            calls["sni"] = server_hostname
            return "wrapped-socket"

    def fake_socket(family, socktype, proto):
        calls["socket_args"] = (family, socktype, proto)
        return FakeSocket()

    monkeypatch.setattr(integrations.socket, "socket", fake_socket)
    connection = integrations._PinnedHTTPSConnection(
        "hooks.example.test",
        (socket.AF_INET, socket.SOCK_STREAM, 6, ("93.184.216.34", 443)),
        timeout=3,
        context=FakeContext(),
    )
    connection.connect()
    assert calls["address"] == ("93.184.216.34", 443)
    assert calls["sni"] == "hooks.example.test"
    assert connection.sock == "wrapped-socket"


def test_pinned_https_handler_preserves_tls_hostname_verification(monkeypatch):
    address_info = (socket.AF_INET, socket.SOCK_STREAM, 6, ("93.184.216.34", 443))
    handler = integrations._PinnedHTTPSHandler(address_info)
    handler._context = ssl.create_default_context()
    captured = {}

    def fake_do_open(connection_factory, request, **kwargs):
        captured["check_hostname"] = kwargs["check_hostname"]
        captured["context"] = kwargs["context"]
        connection = connection_factory(
            request.host,
            timeout=3,
            context=kwargs["context"],
            check_hostname=kwargs["check_hostname"],
        )
        captured["connection_context"] = connection._context
        return "ok"

    monkeypatch.setattr(handler, "do_open", fake_do_open)
    request = integrations.urllib.request.Request(
        "https://hooks.example.test/events",
        data=b"{}",
        method="POST",
    )
    assert handler.https_open(request) == "ok"
    assert captured["check_hostname"] is None  # preserve SSLContext hostname verification
    assert captured["context"] is handler._context
    assert captured["context"].check_hostname is True
    assert captured["context"].verify_mode == ssl.CERT_REQUIRED
    assert captured["connection_context"].check_hostname is True
