import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"Unsupported finding status: {self.status}")
        if not self.finding_id:
            material = "|".join((self.project, self.title, self.vulnerability_type, *sorted(self.files)))
            self.finding_id = "F-" + hashlib.sha256(material.encode()).hexdigest()[:12]
        now = _now()
        self.created_at = self.created_at or now
        self.updated_at = self.updated_at or self.created_at
        if not self.history:
            self.history = [{"status": self.status, "at": self.created_at, "reason": "created"}]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(**{key: value for key, value in data.items() if key in cls.__dataclass_fields__})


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
            return data
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValueError(f"Findings file is invalid: {self.path}") from exc

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temp, self.path)

    def list(self) -> list[Finding]:
        return [Finding.from_dict(item) for item in self._load()["findings"].values()]

    def upsert(self, finding: Finding) -> Finding:
        data = self._load()
        existing = data["findings"].get(finding.finding_id)
        if existing:
            finding.created_at = existing.get("created_at", finding.created_at)
            finding.history = existing.get("history", finding.history)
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
        item["status"] = status
        item["updated_at"] = _now()
        item.setdefault("history", []).append({"status": status, "at": item["updated_at"], "reason": reason})
        self._save(data)
        return Finding.from_dict(item)
