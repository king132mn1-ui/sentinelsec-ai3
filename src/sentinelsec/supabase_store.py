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
    """Dependency-free PostgREST adapter for server-side operations.

    SUPABASE_SERVICE_ROLE_KEY is required for the protected tables. The
    publishable SUPABASE_KEY is deliberately never treated as privileged.
    """

    TABLES = {
        "sentinel_programs",
        "sentinel_tasks",
        "sentinel_executions",
        "sentinel_findings",
        "sentinel_state",
        "sentinel_events",
    }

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
        rows = self._request(
            "POST",
            table,
            params={"on_conflict": conflict},
            body=row,
            prefer="resolution=merge-duplicates,return=representation",
        )
        return rows[0] if rows else row

    def list_rows(
        self,
        table: str,
        *,
        select: str = "*",
        limit: int = 100,
        offset: int = 0,
        filters: dict[str, str] | None = None,
        order: str | None = None,
    ) -> list[dict[str, Any]]:
        self._validate_table(table)
        params = {"select": select, "limit": str(max(1, min(int(limit), 500))), "offset": str(max(0, int(offset)))}
        if filters:
            params.update(filters)
        if order:
            params["order"] = order
        return self._request("GET", table, params=params)

    def delete(self, table: str, filters: dict[str, str]) -> None:
        self._validate_table(table)
        self._request("DELETE", table, params=filters, prefer="return=minimal")

    def save_state(self, state: dict[str, Any]) -> None:
        self.upsert(
            "sentinel_state",
            {"state_key": "application", "payload": state, "updated_at": datetime.now(timezone.utc).isoformat()},
            "state_key",
        )

    def load_state(self) -> dict[str, Any] | None:
        rows = self.list_rows("sentinel_state", select="payload", limit=1, filters={"state_key": "eq.application"})
        return rows[0].get("payload") if rows and isinstance(rows[0].get("payload"), dict) else None

    def list_programs(self, limit: int = 500, offset: int = 0) -> list[dict[str, Any]]:
        return [row["payload"] for row in self.list_rows("sentinel_programs", select="payload", limit=limit, offset=offset) if isinstance(row.get("payload"), dict)]

    def list_tasks(self, limit: int = 500, offset: int = 0) -> list[dict[str, Any]]:
        return [row["payload"] for row in self.list_rows("sentinel_tasks", select="payload", limit=limit, offset=offset, order="priority.desc,updated_at.asc") if isinstance(row.get("payload"), dict)]

    def list_findings(self, limit: int = 500, offset: int = 0) -> list[dict[str, Any]]:
        return [row["payload"] for row in self.list_rows("sentinel_findings", select="payload", limit=limit, offset=offset, order="updated_at.desc") if isinstance(row.get("payload"), dict)]

    def upsert_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        finding_id = str(finding.get("finding_id", "")).strip()
        if not finding_id:
            raise ValueError("finding_id is required")
        return self.upsert(
            "sentinel_findings",
            {
                "finding_id": finding_id,
                "status": str(finding.get("status", "detected")),
                "severity": str(finding.get("severity", "")) or None,
                "payload": finding,
            },
            "finding_id",
        )

    def list_executions(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        return self.list_rows("sentinel_executions", select="*", limit=limit, offset=offset, order="updated_at.desc")

    def list_events(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        return self.list_rows("sentinel_events", select="event_id,kind,payload,created_at", limit=limit, offset=offset, order="created_at.desc")

    def record_event(self, kind: str, payload: dict[str, Any]) -> None:
        if not kind.strip():
            raise ValueError("event kind is required")
        self._request("POST", "sentinel_events", body={"kind": kind, "payload": payload}, prefer="return=minimal")

    def persist_audit(self, summary: dict[str, Any], program_id: str = "") -> str:
        """Persist one authorized local review: execution, findings, task, state, event.

        Scanner detectors are stored with status ``detected`` (unconfirmed);
        they are never promoted to confirmed findings here. When the review
        names a program that has a queue task, that task is moved to
        ``review_completed`` (or ``review_completed_with_findings``) and its
        pinned commit/scope are recorded. Returns the execution ID.
        """
        finished_at = str(summary.get("created_at") or datetime.now(timezone.utc).isoformat())
        commit_hash = str(summary.get("commit_hash", "")).strip()
        repository_url = str(summary.get("repository_url", "")).strip()
        scope_url = str(summary.get("scope_url") or summary.get("program_url", "")).strip()
        results = summary.get("results") if isinstance(summary.get("results"), list) else []
        finding_count = 0
        for item in results:
            if isinstance(item, dict) and isinstance(item.get("finding_count"), int):
                finding_count += int(item["finding_count"])
        suffix = commit_hash[:12] if commit_hash else finished_at.replace(":", "").replace("-", "")
        execution_id = f"audit-{suffix}-{finished_at[:19].replace(':', '').replace('-', '')}"
        status = "completed_with_findings" if finding_count else "completed"
        execution_payload = {
            "kind": "authorized_source_review",
            "repository_url": repository_url,
            "commit_hash": commit_hash,
            "scope_url": scope_url,
            "program_id": program_id,
            "finding_count": finding_count,
            "solidity_file_count": summary.get("solidity_file_count"),
            "build_checks_enabled": bool(summary.get("build_checks_enabled")),
            "limitations": summary.get("limitations", []),
            "results": [
                {
                    "command": item.get("command"),
                    "status": item.get("status"),
                    "exit_code": item.get("exit_code"),
                    "finding_count": item.get("finding_count"),
                    "manifest": item.get("manifest"),
                }
                for item in results
                if isinstance(item, dict)
            ],
        }
        self.upsert(
            "sentinel_executions",
            {
                "execution_id": execution_id,
                "task_id": "",
                "status": status,
                "payload": execution_payload,
                "started_at": finished_at,
                "finished_at": finished_at,
            },
            "execution_id",
        )
        # Scanner output -> unconfirmed findings (one row per result entry that
        # reported detectors; full detector detail stays in the local report
        # artifact and its JSON is referenced by execution payload counts).
        for item in results:
            if not isinstance(item, dict) or not item.get("finding_count"):
                continue
            command = item.get("command") or []
            tool = str(command[0]) if isinstance(command, list) and command else "scanner"
            finding_id = f"{execution_id}-{tool}"
            self.upsert_finding(
                {
                    "finding_id": finding_id,
                    "status": "detected",
                    "confirmation_status": "scanner_output_unconfirmed",
                    "severity": "",
                    "tool": tool,
                    "finding_count": int(item["finding_count"]),
                    "repository_url": repository_url,
                    "commit_hash": commit_hash,
                    "scope_url": scope_url,
                    "program_id": program_id,
                    "execution_id": execution_id,
                    "updated_at": finished_at,
                }
            )
        # Update the queue task in shared state so the dashboard shows the
        # completed cycle, then persist state + task row together.
        if program_id:
            state = self.load_state() or {}
            queue = state.get("task_queue") if isinstance(state.get("task_queue"), list) else []
            task_status = "review_completed_with_findings" if finding_count else "review_completed"
            for task in queue:
                if isinstance(task, dict) and str(task.get("program_id")) == program_id:
                    task["status"] = task_status
                    task["source_commit_sha"] = commit_hash or str(task.get("source_commit_sha", ""))
                    task["official_scope_url"] = scope_url or str(task.get("official_scope_url", ""))
                    if repository_url:
                        task["repository_url"] = repository_url
                    task["authorization_confirmed"] = True
                    task["attempts"] = int(task.get("attempts", 0) or 0) + 1
                    task["last_execution_id"] = execution_id
                    task["last_finding_count"] = finding_count
                    task["updated_at"] = finished_at
                    self.upsert(
                        "sentinel_tasks",
                        {
                            "task_id": str(task.get("task_id", "")),
                            "status": task_status,
                            "priority": int(float(task.get("priority", 0) or 0)),
                            "payload": task,
                        },
                        "task_id",
                    )
                    break
            self.save_state(state)
        self.record_event(
            "audit.completed",
            {
                "execution_id": execution_id,
                "repository_url": repository_url,
                "commit_hash": commit_hash,
                "program_id": program_id,
                "finding_count": finding_count,
                "status": status,
            },
        )
        return execution_id

    def persist_discovery(self, programs: list[dict[str, Any]], state: dict[str, Any]) -> None:
        """Persist a completed discovery snapshot before local cache writes."""
        for program in programs:
            program_id = str(program.get("program_id", "")).strip()
            if program_id:
                self.upsert("sentinel_programs", {"program_id": program_id, "payload": program}, "program_id")
        tasks = state.get("task_queue", [])
        if isinstance(tasks, list):
            for task in tasks:
                if not isinstance(task, dict) or not task.get("task_id"):
                    continue
                priority = int(float(task.get("priority", 0) or 0))
                self.upsert(
                    "sentinel_tasks",
                    {
                        "task_id": str(task["task_id"]),
                        "status": str(task.get("status", "queued")),
                        "priority": priority,
                        "payload": task,
                    },
                    "task_id",
                )
        run_at = str(state.get("last_run_utc") or datetime.now(timezone.utc).isoformat())
        last_run = state.get("last_run") if isinstance(state.get("last_run"), dict) else {}
        execution = {
            "execution_id": f"discovery-{run_at}",
            "task_id": "discovery",
            "status": str(last_run.get("status", "success")),
            "payload": {"kind": "discovery", "last_run": last_run},
            "started_at": run_at,
            "finished_at": run_at,
        }
        self.upsert("sentinel_executions", execution, "execution_id")
        self.save_state(state)
        self.record_event(
            "discovery.completed",
            {
                "candidate_count": int(last_run.get("candidate_count", len(programs))),
                "new_count": int(last_run.get("new_count", 0)),
                "queue_added": int(last_run.get("queue_added", 0)),
                "run_at": run_at,
            },
        )

    def _request(
        self,
        method: str,
        table: str,
        *,
        params: dict[str, str] | None = None,
        body: Any = None,
        prefer: str | None = None,
    ) -> Any:
        if not self.configured:
            raise SupabaseUnavailable("server-side Supabase key is not configured")
        self._validate_table(table)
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
                result = json.loads(raw.decode("utf-8"))
                if result is None:
                    return []
                return result
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                detail = exc.read(300).decode("utf-8", "replace")
                raise SupabaseUnavailable(f"HTTP {exc.code}: {detail}") from exc
            raise SupabaseUnavailable(type(exc).__name__) from exc

    @classmethod
    def _validate_table(cls, table: str) -> None:
        if table not in cls.TABLES:
            raise ValueError("unsupported table")
