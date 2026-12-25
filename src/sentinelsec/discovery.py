from __future__ import annotations

import ipaddress
import json
import math
import re
import socket
import time
import unicodedata
import http.client
import ssl
import urllib.error
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sentinelsec.models import Program

MAX_FEED_BYTES = 25 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_public_host(hostname: str, port: int = 443):
    """Resolve once and return (family, socktype, proto, sockaddr).

    Every answer must be globally routable. The validated sockaddr is then
    pinned for the actual connection so a second lookup cannot rebind DNS
    (TOCTOU), mirroring the webhook pinning in integrations.py.
    """
    host = hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Feed URL must use a public host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            raise ValueError("Feed URL must resolve only to public addresses")
        sockaddr = (host, port, 0, 0) if address.version == 6 else (host, port)
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        return family, socket.SOCK_STREAM, 0, sockaddr
    answers = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not answers:
        raise ValueError("Feed URL must resolve to a public HTTPS host")
    for _family, _socktype, _proto, _canon, sockaddr in answers:
        address = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        if not address.is_global:
            raise ValueError("Feed URL must resolve only to public addresses")
    family, socktype, proto, _canonname, sockaddr = answers[0]
    return family, socktype, proto, sockaddr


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
            check_hostname=None,
        )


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
        return number if math.isfinite(number) and number >= 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def date_value(value: Any) -> str:
    if not value:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            seconds = value / 1000 if abs(value) > 10**11 else value
            return datetime.fromtimestamp(seconds, tz=timezone.utc).date().isoformat()
        except (ValueError, OSError, OverflowError):
            return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).date().isoformat()
    except ValueError:
        try:
            return date.fromisoformat(text[:10]).isoformat()
        except ValueError:
            return ""


def strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list):
        values = []
        for item in value:
            if isinstance(item, str):
                values.append(item)
            elif isinstance(item, dict):
                v = first(item, "url", "github", "repository", "name")
                if v:
                    values.append(str(v))
    elif isinstance(value, dict):
        v = first(value, "url", "github", "repository")
        values = [str(v)] if v else []
    else:
        return []
    return list(dict.fromkeys(item.strip() for item in values if item.strip()))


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


def _program_id(value: Any) -> str:
    normalized = unicodedata.normalize("NFKC", str(value)).strip().casefold()
    slug = re.sub(r"[^a-z0-9]+", "-", normalized).strip("-")
    if slug:
        return slug[:160]
    import hashlib

    return "program-" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def normalize_github_repository_url(value: Any) -> str | None:
    """Return a canonical https://github.com/<owner>/<repo> URL or None.

    Organisation-root URLs such as https://github.com/SomeOrg/ have only one
    path segment and are deliberately rejected: they do not identify an exact
    repository that could be pinned to a deployed commit.
    """
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    if parsed.scheme != "https" or (parsed.hostname or "").casefold() != "github.com":
        return None
    if parsed.username or parsed.password:
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return None
    return f"https://github.com/{owner}/{repo}"


def exact_github_repository_urls(values: Any) -> list[str]:
    """Filter/normalise URLs down to exact GitHub repository URLs, preserving order."""
    result: list[str] = []
    for value in values or []:
        normalized = normalize_github_repository_url(value)
        if normalized and normalized not in result:
            result.append(normalized)
    return result


def extract_scope_assets(raw: Any) -> list[dict[str, str]]:
    """Return the feed's declared scope assets (type/url/title) without trusting them.

    These are leads for official verification only; listing an asset here does
    not prove it is in scope or that source matches a deployment.
    """
    if not isinstance(raw, dict):
        return []
    assets = raw.get("assets")
    result: list[dict[str, str]] = []
    if isinstance(assets, list):
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            url = str(first(asset, "url", "link") or "").strip()
            if not url:
                continue
            result.append(
                {
                    "type": str(asset.get("type") or "").strip(),
                    "url": url,
                    "title": str(first(asset, "title", "name") or "").strip(),
                }
            )
    return result


def _asset_repository_urls(item: dict[str, Any]) -> list[str]:
    """Exact GitHub repos declared in raw ``assets``, smart-contract assets first."""
    smart: list[str] = []
    other: list[str] = []
    for asset in extract_scope_assets(item):
        normalized = normalize_github_repository_url(asset["url"])
        if not normalized:
            continue
        if asset["type"].casefold() == "smart_contract":
            smart.append(normalized)
        else:
            other.append(normalized)
    return list(dict.fromkeys(smart + other))


def normalize_entry(item: dict[str, Any], *, source_url: str = "", source_name: str = "Immunefi") -> Program:
    project = item.get("project") if isinstance(item.get("project"), dict) else {}
    slug = first(item, "slug", "id", "programId", "program_id", "handle")
    name = first(item, "name", "title") or first(project, "name", "title") or slug or "Unknown program"
    pid = _program_id(slug or name)
    url = first(item, "url", "link", "website", "websiteUrl", "bountyUrl") or first(project, "url", "website") or ""
    maximum = first(item, "maxBounty", "max_bounty", "maximumBounty", "max_reward", "maxReward", "reward")
    launch = first(item, "launchDate", "launch_date", "createdAt", "created_at", "publishedAt", "published_at")
    # Top-level fields keep their raw values for transparency, while exact
    # repositories declared in the feed's assets are appended (normalised).
    # Queue eligibility (queue.eligible_for_queue) only accepts exact repos.
    repository_urls = list(
        dict.fromkeys(
            strings(first(item, "repositories", "repository", "github", "githubUrl", "github_url"))
            + _asset_repository_urls(item)
        )
    )
    return Program(
        program_id=pid,
        name=str(name).strip(),
        url=str(url).strip(),
        max_bounty_usd=as_usd(maximum),
        launch_date=date_value(launch),
        kyc_required=as_bool(first(item, "kycRequired", "kyc_required", "requiresKyc", "requires_kyc", "kyc")),
        invite_only=as_bool(first(item, "inviteOnly", "invite_only", "isPrivate", "private")),
        chains=strings(first(item, "chains", "blockchains", "networks")),
        repository_urls=repository_urls,
        eligibility="candidate_requires_official_verification",
        raw=item,
        source_name=source_name,
        source_url=source_url,
    )


def deduplicate_programs(programs: list[Program]) -> list[Program]:
    """Merge duplicate IDs without replacing known values with unknown feed fields."""
    result: dict[str, Program] = {}
    for program in programs:
        current = result.get(program.program_id)
        if current is None:
            result[program.program_id] = program
            continue
        for field in ("url", "launch_date"):
            if not getattr(current, field) and getattr(program, field):
                setattr(current, field, getattr(program, field))
        for field in ("max_bounty_usd", "kyc_required", "invite_only"):
            if getattr(current, field) is None and getattr(program, field) is not None:
                setattr(current, field, getattr(program, field))
        current.chains = list(dict.fromkeys(current.chains + program.chains))
        current.repository_urls = list(dict.fromkeys(current.repository_urls + program.repository_urls))
        if len(program.raw) > len(current.raw):
            current.raw = program.raw
    return list(result.values())


def _validate_feed_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Feed URL must be HTTPS and contain no embedded credentials")
        if parsed.port not in (None, 443) or parsed.fragment:
            raise ValueError("Feed URL must use HTTPS port 443 and must not contain a fragment")
        _resolve_public_host(parsed.hostname, 443)
        return url
    except (OSError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("Feed URL"):
            raise
        raise ValueError("Feed URL must resolve to a public HTTPS host") from exc


def _read_cache(path: Path, ttl_seconds: int) -> Any | None:
    if not path.exists():
        return None
    try:
        cached = json.loads(path.read_text(encoding="utf-8"))
        age = datetime.now(timezone.utc).timestamp() - float(cached["fetched_at_epoch"])
        if age < 0:
            return None
        return cached["payload"] if age <= ttl_seconds else None
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def _write_cache(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps({"fetched_at_epoch": datetime.now(timezone.utc).timestamp(), "payload": payload}), encoding="utf-8"
    )
    temporary.replace(path)


def fetch_feed(
    url: str,
    timeout: int = 30,
    user_agent: str = "SentinelSec-AI/0.2",
    *,
    retries: int = 3,
    backoff_seconds: float = 1.0,
    cache_path: str | None = None,
    cache_ttl_seconds: int = 900,
) -> Any:
    url = _validate_feed_url(url)
    if timeout <= 0:
        raise ValueError("Feed timeout must be positive")
    parsed = urlsplit(url)
    assert parsed.hostname is not None
    try:
        address_info = _resolve_public_host(parsed.hostname, 443)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    request = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "application/json"})
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPSHandler(address_info),
        _NoRedirect(),
    )
    cache = Path(cache_path) if cache_path else None
    attempts = max(1, int(retries))
    backoff = max(0.0, float(backoff_seconds))
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            with opener.open(request, timeout=timeout) as response:
                if response.status < 200 or response.status >= 300:
                    raise RuntimeError(f"Feed returned HTTP {response.status}")
                body = response.read(MAX_FEED_BYTES + 1)
                if len(body) > MAX_FEED_BYTES:
                    raise ValueError("Feed response exceeds the 25 MiB limit")
                payload = json.loads(body.decode("utf-8"))
                if cache:
                    _write_cache(cache, payload)
                return payload
        except (OSError, ValueError, RuntimeError, urllib.error.URLError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(backoff * (2**attempt))
    if cache:
        fallback = _read_cache(cache, cache_ttl_seconds)
        if fallback is not None:
            return fallback
    raise RuntimeError(f"Unable to fetch discovery feed after {attempts} attempts: {last_error}") from last_error


def filter_programs(programs: list[Program], settings: dict[str, Any]) -> list[Program]:
    minimum = float(settings.get("minimum_bounty_usd", 0) or 0)
    year_setting = settings.get("launch_year")
    year = str(year_setting) if year_setting not in (None, "", 0) else ""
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
    return sorted(selected, key=lambda p: (p.max_bounty_usd or 0, p.name.casefold()), reverse=True)


def discover(settings: dict[str, Any]) -> list[Program]:
    feed_url = settings.get("feed_url")
    if not isinstance(feed_url, str) or not feed_url.strip():
        raise ValueError("Discovery configuration must contain a feed_url")
    payload = fetch_feed(
        feed_url,
        int(settings.get("request_timeout_seconds", 30)),
        str(settings.get("user_agent", "SentinelSec-AI/0.2")),
        retries=int(settings.get("retry_attempts", 3)),
        backoff_seconds=float(settings.get("retry_backoff_seconds", 1.0)),
        cache_path=settings.get("cache_path"),
        cache_ttl_seconds=int(settings.get("cache_ttl_seconds", 900)),
    )
    programs = [
        normalize_entry(item, source_url=feed_url, source_name=str(settings.get("source_name", "Immunefi")))
        for item in extract_entries(payload)
    ]
    return filter_programs(deduplicate_programs(programs), settings)
