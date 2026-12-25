from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any


class SupabaseUnavailable(RuntimeError):
    """Raised when server-side Supabase credentials are not available or rejected."""


class SupabaseStore:
    """Small dependency-free PostgREST adapter for server-side operations.

    SUPABASE_SERVICE_ROLE_KEY is intentionally preferred. SUPABASE_KEY is only
    the publishable key and is never treated as privileged access.
    """

    def __init__(self, url: str | None = None, key: str | None = None) -> None:
        raw_url = (url or os.getenv("SUPABASE_URL", "")).strip().rstrip("/")
        self.base_url = raw_url[:-len("/rest/v1")] if raw_url.endswith("/rest/v1") else raw_url
        self.key = (key or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")).strip()
        self.publishable_configured = bool(os.getenv("SUPABASE_KEY", "").strip())

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.key)

    def status(self) -> dict[str, Any]:
        if not self.base_url:
            return {"configured": False, "status": "not_configured", "reason": "SUPABASE_URL_missing"}
        if not self.key:
            return {
                "configured": False,
                "status": "needs_server_key",
                "reason": "SUPABASE_SERVICE_ROLE_KEY_missing",
                "publishable_key_configured": self.publishable_configured,
            }
        try:
            self._request("GET", "sentinel_state", params={"select": "state_key", "limit": "1"})
            return {"configured": True, "status": "connected", "provider": "supabase"}
        except SupabaseUnavailable as exc:
            return {"configured": False, "status": "connection_failed", "reason": str(exc)[:200]}

    def upsert(self, table: str, row: dict[str, Any], conflict: str) -> dict[str, Any]:
        self._validate_table(table)
        return self._request("POST", table, params={"on_conflict": conflict}, body=row, prefer="resolution=merge-duplicates,return=representation")[0]

    def list_rows(self, table: str, *, select: str = "*", limit: int = 100, offset: int = 0, filters: dict[str, str] | None = None) -> list[dict[str, Any]]:
        self._validate_table(table)
        params = {"select": select, "limit": str(max(1, min(limit, 500))), "offset": str(max(0, offset))}
        params.update(filters or {})
        return self._request("GET", table, params=params)

    def delete(self, table: str, filters: dict[str, str]) -> None:
        self._validate_table(table)
        self._request("DELETE", table, params=filters, prefer="return=minimal")

    def save_state(self, state: dict[str, Any]) -> None:
        self.upsert("sentinel_state", {"state_key": "application", "payload": state, "updated_at": datetime.now(timezone.utc).isoformat()}, "state_key")

    def load_state(self) -> dict[str, Any] | None:
        rows = self.list_rows("sentinel_state", select="payload", limit=1, filters={"state_key": "eq.application"})
        return rows[0].get("payload") if rows and isinstance(rows[0].get("payload"), dict) else None

    def _request(self, method: str, table: str, *, params: dict[str, str] | None = None, body: Any = None, prefer: str | None = None) -> Any:
        if not self.configured:
            raise SupabaseUnavailable("server-side Supabase key is not configured")
        query = urllib.parse.urlencode(params or {})
        url = f"{self.base_url}/rest/v1/{table}" + (f"?{query}" if query else "")
        headers = {"apikey": self.key, "Authorization": f"Bearer {self.key}", "Accept": "application/json"}
        if prefer:
            headers["Prefer"] = prefer
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read()
                if not raw:
                    return []
                return json.loads(raw.decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                detail = exc.read(300).decode("utf-8", "replace")
                raise SupabaseUnavailable(f"HTTP {exc.code}: {detail}") from exc
            raise SupabaseUnavailable(type(exc).__name__) from exc

    @staticmethod
    def _validate_table(table: str) -> None:
        allowed = {"sentinel_programs", "sentinel_tasks", "sentinel_executions", "sentinel_findings", "sentinel_state", "sentinel_events"}
        if table not in allowed:
            raise ValueError("unsupported Supabase table")
