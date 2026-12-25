from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinelsec.state import _atomic_write

STATUSES = (
    "detected",
    "candidate",
    "under_review",
    "locally_reproduced",
    "validated",
    "rejected",
    "report_ready",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    project: str
    title: str
    description: str = ""
    files: list[str] = field(default_factory=list)
    vulnerability_type: str = ""
    severity: str = "informational"
    confidence: str = "low"
    detected_by: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    reproduction_steps: list[str] = field(default_factory=list)
    related_tests: list[str] = field(default_factory=list)
    program_url: str = ""
    scope_url: str = ""
    commit_hash: str = ""
    deployment: dict[str, Any] = field(default_factory=dict)
    analyst_notes: str = ""
    status: str = "detected"
    finding_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.project, str) or not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("Finding project and non-empty title must be strings")
        if self.status not in STATUSES:
            raise ValueError(f"Unsupported finding status: {self.status}")
        for field_name in ("files", "detected_by", "evidence", "reproduction_steps", "related_tests"):
            value = getattr(self, field_name)
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError(f"Finding {field_name} must be a list of strings")
        if not isinstance(self.deployment, dict) or not isinstance(self.extra, dict):
            raise ValueError("Finding deployment and extra must be objects")
        if not self.finding_id:
            material = "|".join((self.project, self.title, self.vulnerability_type, *sorted(self.files)))
            self.finding_id = "F-" + hashlib.sha256(material.encode()).hexdigest()[:12]
        now = _now()
        self.created_at = self.created_at or now
        self.updated_at = self.updated_at or self.created_at
        if not isinstance(self.created_at, str) or not isinstance(self.updated_at, str):
            raise ValueError("Finding timestamps must be strings")
        if not self.history:
            self.history = [{"status": self.status, "at": self.created_at, "reason": "created"}]
        if not isinstance(self.history, list) or any(not isinstance(event, dict) for event in self.history):
            raise ValueError("Finding history must be a list of event objects")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        if not isinstance(data, dict):
            raise ValueError("Finding record must be an object")
        allowed = set(cls.__dataclass_fields__)
        extra = data.get("extra", {})
        if not isinstance(extra, dict):
            raise ValueError("Finding extra must be an object")
        preserved = {**extra, **{key: value for key, value in data.items() if key not in allowed}}
        values = {key: value for key, value in data.items() if key in allowed and key != "extra"}
        values["extra"] = preserved
        return cls(**values)


class FindingStore:
    def __init__(self, path: str | Path = "data/findings.json") -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": 1, "findings": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("findings"), dict):
                raise ValueError("Unsupported findings file format")
            for key, item in data["findings"].items():
                if not isinstance(key, str):
                    raise ValueError("Finding IDs must be strings")
                finding = Finding.from_dict(item)
                if finding.finding_id and finding.finding_id != key:
                    raise ValueError(f"Finding key mismatch: {key}")
            return data
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            backup = self.path.with_suffix(self.path.suffix + ".bak")
            try:
                data = json.loads(backup.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("findings"), dict):
                    raise ValueError("Unsupported findings backup format")
                for item in data["findings"].values():
                    Finding.from_dict(item)
                return data
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as backup_error:
                raise ValueError(f"Findings file is invalid and backup recovery failed: {self.path}") from backup_error

    def _save(self, data: dict[str, Any]) -> None:
        content = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            backup = self.path.with_suffix(self.path.suffix + ".bak")
            _atomic_write(backup, self.path.read_bytes())
        _atomic_write(self.path, content)

    def list(self) -> list[Finding]:
        return [Finding.from_dict(item) for item in self._load()["findings"].values()]

    def upsert(self, finding: Finding) -> Finding:
        data = self._load()
        existing = data["findings"].get(finding.finding_id)
        if existing:
            previous = Finding.from_dict(existing)
            incoming = finding.to_dict()
            incoming["created_at"] = previous.created_at
            incoming["history"] = list(previous.history)
            changed_fields = {key for key in incoming if key not in {"updated_at", "history"} and incoming[key] != previous.to_dict().get(key)}
            incoming["updated_at"] = _now() if changed_fields or finding.status != previous.status else previous.updated_at
            if finding.status != previous.status:
                incoming["history"].append({"status": finding.status, "at": incoming["updated_at"], "reason": "updated"})
            finding = Finding.from_dict(incoming)
        data["findings"][finding.finding_id] = finding.to_dict()
        self._save(data)
        return finding

    def update_status(self, finding_id: str, status: str, reason: str = "") -> Finding:
        if status not in STATUSES:
            raise ValueError(f"Unsupported finding status: {status}")
        data = self._load()
        if finding_id not in data["findings"]:
            raise KeyError(finding_id)
        item = data["findings"][finding_id]
        if item["status"] != status:
            item["status"] = status
            item["updated_at"] = _now()
            item.setdefault("history", []).append({"status": status, "at": item["updated_at"], "reason": str(reason)[:2000]})
        self._save(data)
        return Finding.from_dict(item)
