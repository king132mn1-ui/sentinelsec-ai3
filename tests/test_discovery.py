import json
import math
import urllib.error
from datetime import datetime, timezone

import pytest

from sentinelsec.discovery import (
    _validate_feed_url,
    as_usd,
    date_value,
    deduplicate_programs,
    extract_entries,
    fetch_feed,
    filter_programs,
    normalize_entry,
)
from sentinelsec.state import mark_seen, unseen


def test_extract_payloads():
    assert len(extract_entries([{"id": "a"}])) == 1
    assert len(extract_entries({"data": {"bounties": [{"id": "b"}]}})) == 1


def test_normalize_and_record_source():
    p = normalize_entry(
        {"slug": "sample", "name": "Sample", "maxBounty": "$5,000", "launchDate": "2026-03-02T00:00:00Z", "kycRequired": False, "inviteOnly": False},
        source_url="https://immunefi.com/public-api/bounties.json",
    )
    assert p.program_id == "sample" and p.max_bounty_usd == 5000 and p.launch_date == "2026-03-02"
    assert p.source_name == "Immunefi"
    assert p.source_url == "https://immunefi.com/public-api/bounties.json"
    assert p.eligibility == "candidate_requires_official_verification"


def test_immunefi_fields_are_normalized():
    p = normalize_entry({"slug": "sbtc", "maxBounty": 250000, "launchDate": "2026-07-02T13:59:00Z", "kyc": True, "inviteOnly": False, "websiteUrl": "https://example.org"})
    assert p.kyc_required is True
    assert p.url == "https://example.org"


def test_filter_and_cross_run_deduplication():
    p = normalize_entry({"id": "x", "name": "X", "maxBounty": 3000, "launchDate": "2026-01-01", "kycRequired": False, "inviteOnly": False})
    chosen = filter_programs([p], {"minimum_bounty_usd": 1500, "launch_year": 2026})
    state = {"seen_program_ids": []}
    assert unseen(chosen, state) == chosen
    mark_seen(chosen, state)
    assert unseen(chosen, state) == []
    assert state["program_history"]["x"]["program_url"] == ""


def test_unknown_kyc_remains_unknown_and_year_filter_is_optional():
    p = normalize_entry({"id": "z", "maxBounty": 2000, "launchDate": "2026-02-01"})
    assert filter_programs([p], {"minimum_bounty_usd": 1000})[0].kyc_required is None
    assert filter_programs([p], {"minimum_bounty_usd": 1000, "launch_year": None}) == [p]


def test_invalid_dates_and_nonfinite_rewards_are_unknown():
    assert date_value("2026-not-a-date") == ""
    assert date_value("not-a-date") == ""
    assert date_value(1_800_000_000_000) == "2027-01-15"
    assert as_usd("NaN") is None
    assert as_usd("Infinity") is None
    assert math.isfinite(as_usd("5,000 USD"))


def test_ids_and_duplicate_feed_rows_are_normalized_and_merged():
    first = normalize_entry({"slug": "Sample / Program", "name": "Sample", "maxBounty": 3000, "chains": ["Ethereum"]})
    second = normalize_entry({"slug": "sample-program", "repository": "https://github.com/example/repo", "chains": ["Base"]})
    assert first.program_id == second.program_id == "sample-program"
    merged = deduplicate_programs([first, second])
    assert len(merged) == 1
    assert merged[0].max_bounty_usd == 3000
    assert merged[0].chains == ["Ethereum", "Base"]
    assert merged[0].repository_urls == ["https://github.com/example/repo"]


def test_feed_url_requires_public_https():
    with pytest.raises(ValueError, match="HTTPS"):
        _validate_feed_url("http://example.com/feed")
    with pytest.raises(ValueError, match="public"):
        _validate_feed_url("https://127.0.0.1/feed")
    with pytest.raises(ValueError, match="credentials"):
        _validate_feed_url("https://user:password@example.com/feed")


def _mock_feed_transport(monkeypatch, handler):
    monkeypatch.setattr("sentinelsec.discovery._validate_feed_url", lambda url: url)
    # fetch_feed now pins DNS resolution before opening; stub the resolver so
    # unit tests do not depend on real DNS for example.test.
    monkeypatch.setattr(
        "sentinelsec.discovery._resolve_public_host",
        lambda host, port=443: (2, 1, 0, ("93.184.216.34", 443)),
    )

    class Opener:
        def open(self, request, timeout):
            return handler(request, timeout)

    monkeypatch.setattr("urllib.request.build_opener", lambda *_args: Opener())


def test_fetch_feed_retries_transient_failure_and_uses_cache(monkeypatch, tmp_path):
    cache = tmp_path / "feed.json"
    payload = [{"id": "ok"}]
    calls = {"count": 0}

    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return json.dumps(payload).encode()

    def flaky(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise urllib.error.URLError("temporary")
        return Response()

    _mock_feed_transport(monkeypatch, flaky)
    assert fetch_feed("https://example.test/feed", retries=2, backoff_seconds=0, cache_path=str(cache)) == payload
    assert calls["count"] == 2

    def unavailable(*args, **kwargs):
        raise urllib.error.URLError("offline")

    _mock_feed_transport(monkeypatch, unavailable)
    assert fetch_feed("https://example.test/feed", retries=1, cache_path=str(cache), cache_ttl_seconds=900) == payload


def test_http_503_is_retried_and_falls_back_to_fresh_cache(monkeypatch, tmp_path):
    cache = tmp_path / "feed.json"
    fixed_now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed_now if tz is None else fixed_now.astimezone(tz)

    monkeypatch.setattr("sentinelsec.discovery.datetime", FrozenDateTime)
    # _read_cache compares datetime.now(timezone.utc) against fetched_at_epoch.
    # Pinning discovery.datetime makes the freshness check deterministic on
    # every platform; the Windows CI flake came from the real clock racing
    # the frozen cache timestamp.
    cache.write_text(
        json.dumps({"fetched_at_epoch": (fixed_now.timestamp() - 1), "payload": [{"id": "cached"}]}),
        encoding="utf-8",
    )
    calls = {"count": 0}

    class Response:
        status = 503
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return b"{}"

    def unavailable(*args, **kwargs):
        calls["count"] += 1
        return Response()

    _mock_feed_transport(monkeypatch, unavailable)
    assert fetch_feed("https://example.test/feed", retries=2, backoff_seconds=0, cache_path=str(cache)) == [{"id": "cached"}]
    assert calls["count"] == 2
