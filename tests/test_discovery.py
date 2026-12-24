from sentinelsec.discovery import extract_entries, filter_programs, normalize_entry
from sentinelsec.state import mark_seen, unseen


def test_extract_payloads():
    assert len(extract_entries([{"id": "a"}])) == 1
    assert len(extract_entries({"data": {"bounties": [{"id": "b"}]}})) == 1


def test_normalize():
    p = normalize_entry({"slug": "sample", "name": "Sample", "maxBounty": "$5,000", "launchDate": "2026-03-02T00:00:00Z", "kycRequired": False, "inviteOnly": False})
    assert p.program_id == "sample" and p.max_bounty_usd == 5000 and p.launch_date == "2026-03-02"


def test_immunefi_fields_are_normalized():
    p = normalize_entry({"slug": "sbtc", "maxBounty": 250000, "launchDate": "2026-07-02T13:59:00Z", "kyc": True, "inviteOnly": False, "websiteUrl": "https://example.org"})
    assert p.kyc_required is True
    assert p.url == "https://example.org"


def test_filter_and_dedupe():
    p = normalize_entry({"id": "x", "name": "X", "maxBounty": 3000, "launchDate": "2026-01-01", "kycRequired": False, "inviteOnly": False})
    chosen = filter_programs([p], {"minimum_bounty_usd": 1500, "launch_year": 2026}); state = {"seen_program_ids": []}
    assert unseen(chosen, state) == chosen; mark_seen(chosen, state); assert unseen(chosen, state) == []
    assert state["program_history"]["x"]["program_url"] == ""


def test_unknown_kyc_remains_unknown():
    p = normalize_entry({"id": "z", "maxBounty": 2000, "launchDate": "2026-02-01"})
    assert filter_programs([p], {"minimum_bounty_usd": 1000, "launch_year": 2026})[0].kyc_required is None
