import hashlib
import hmac
import json

from sentinelsec import integrations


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
    monkeypatch.setattr(integrations, "_is_public_webhook", lambda url: True)
    monkeypatch.setattr(integrations.urllib.request, "build_opener", lambda *_: Opener())
    monkeypatch.setattr(integrations.time, "time", lambda: 1_800_000_000)
    secret = "s" * 40
    result = integrations.send_webhook(
        "test.event",
        {"count": 2},
        env={"SENTINELSEC_WEBHOOK_URL": "https://hooks.example.test/events", "SENTINELSEC_WEBHOOK_SECRET": secret},
    )
    request = captured["request"]
    body = request.data
    timestamp = request.get_header("X-sentinelsec-timestamp")
    signature = request.get_header("X-sentinelsec-signature")
    expected = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert result == {"status": "delivered", "http_status": 204}
    assert signature == "sha256=" + expected
    assert json.loads(body)["event"] == "test.event"
    assert secret not in repr(result)
