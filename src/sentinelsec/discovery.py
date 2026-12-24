import json
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

from sentinelsec.models import Program


def first(obj: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = obj.get(key)
        if value not in (None, ""):
            return value
    return None


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower().replace("-", "_")
        if v in {"true", "yes", "required", "kyc_required", "kyc_required_true", "1"}:
            return True
        if v in {"false", "no", "not_required", "kyc_not_required", "kyc_free", "0"}:
            return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    return None


def as_usd(value: Any) -> float | None:
    if isinstance(value, dict):
        value = first(value, "amount", "value", "max", "maximum", "maxReward")
    if isinstance(value, list):
        values = [as_usd(item) for item in value]
        values = [item for item in values if item is not None]
        return max(values) if values else None
    if isinstance(value, str):
        value = value.replace("$", "").replace(",", "").replace(" USD", "").replace(" usd", "").strip()
    try:
        number = float(value)
        return number if number >= 0 else None
    except (TypeError, ValueError):
        return None


def date_value(value: Any) -> str:
    if not value:
        return ""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value / (1000 if value > 10**11 else 1)).date().isoformat()
        except (ValueError, OSError, OverflowError):
            return ""
    text = str(value).strip()
    return text[:10] if len(text) >= 10 else text


def strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                v = first(item, "url", "github", "repository", "name")
                if v:
                    out.append(str(v))
        return out
    if isinstance(value, dict):
        v = first(value, "url", "github", "repository")
        return [str(v)] if v else []
    return []


def extract_entries(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        raise ValueError("Feed returned unexpected JSON type")
    for key in ("bounties", "programs", "data", "results", "items"):
        value = payload.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
        if isinstance(value, dict):
            try:
                return extract_entries(value)
            except ValueError:
                pass
    raise ValueError("Could not locate program list in feed response")


def normalize_entry(item: dict[str, Any]) -> Program:
    project = item.get("project") if isinstance(item.get("project"), dict) else {}
    slug = first(item, "slug", "id", "programId", "program_id", "handle")
    name = first(item, "name", "title") or first(project, "name", "title") or slug or "Unknown program"
    pid = str(slug or name).strip().lower().replace(" ", "-")
    url = first(item, "url", "link", "website", "websiteUrl", "bountyUrl") or first(project, "url", "website") or ""
    maximum = first(item, "maxBounty", "max_bounty", "maximumBounty", "max_reward", "maxReward", "reward")
    launch = first(item, "launchDate", "launch_date", "createdAt", "created_at", "publishedAt", "published_at")
    return Program(
        program_id=pid,
        name=str(name),
        url=str(url),
        max_bounty_usd=as_usd(maximum),
        launch_date=date_value(launch),
        kyc_required=as_bool(first(item, "kycRequired", "kyc_required", "requiresKyc", "requires_kyc", "kyc")),
        invite_only=as_bool(first(item, "inviteOnly", "invite_only", "isPrivate", "private")),
        chains=strings(first(item, "chains", "blockchains", "networks")),
        repository_urls=strings(first(item, "repositories", "repository", "github", "githubUrl", "github_url")),
        raw=item,
    )


def _read_cache(path: Path, ttl_seconds: int) -> Any | None:
    if not path.exists():
        return None
    try:
        cached = json.loads(path.read_text(encoding="utf-8"))
        age = datetime.now().timestamp() - float(cached["fetched_at_epoch"])
        return cached["payload"] if age <= ttl_seconds else None
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def _write_cache(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps({"fetched_at_epoch": datetime.now().timestamp(), "payload": payload}), encoding="utf-8"
    )
    temporary.replace(path)


def fetch_feed(url: str, timeout: int = 30, user_agent: str = "SentinelSec-AI/0.2", *, retries: int = 3, backoff_seconds: float = 1.0, cache_path: str | None = None, cache_ttl_seconds: int = 900) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "application/json"})
    cache = Path(cache_path) if cache_path else None
    last_error: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError(f"Feed returned HTTP {response.status}")
                payload = json.loads(response.read().decode("utf-8"))
                if cache:
                    _write_cache(cache, payload)
                return payload
        except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt + 1 < max(1, retries):
                time.sleep(backoff_seconds * (2**attempt))
    if cache:
        fallback = _read_cache(cache, cache_ttl_seconds)
        if fallback is not None:
            return fallback
    raise RuntimeError(f"Unable to fetch discovery feed after {max(1, retries)} attempts: {last_error}") from last_error


def filter_programs(programs: list[Program], settings: dict[str, Any]) -> list[Program]:
    minimum = float(settings.get("minimum_bounty_usd", 0))
    year = str(settings.get("launch_year", ""))
    selected = []
    for program in programs:
        if program.max_bounty_usd is None or program.max_bounty_usd < minimum:
            continue
        if year and not program.launch_date.startswith(year):
            continue
        if settings.get("exclude_kyc_required", True) and program.kyc_required is True:
            continue
        if settings.get("exclude_invite_only", True) and program.invite_only is True:
            continue
        program.eligibility = "candidate_requires_official_verification"
        selected.append(program)
    return sorted(selected, key=lambda p: (p.max_bounty_usd or 0, p.name), reverse=True)


def discover(settings: dict[str, Any]) -> list[Program]:
    payload = fetch_feed(
        settings["feed_url"],
        int(settings.get("request_timeout_seconds", 30)),
        str(settings.get("user_agent", "SentinelSec-AI/0.2")),
        retries=int(settings.get("retry_attempts", 3)),
        backoff_seconds=float(settings.get("retry_backoff_seconds", 1.0)),
        cache_path=settings.get("cache_path"),
        cache_ttl_seconds=int(settings.get("cache_ttl_seconds", 900)),
    )
    return filter_programs([normalize_entry(x) for x in extract_entries(payload)], settings)
