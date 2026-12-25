from dataclasses import asdict, dataclass, field
from typing import Any

@dataclass
class Program:
    program_id: str
    name: str
    url: str = ""
    max_bounty_usd: float | None = None
    launch_date: str = ""
    kyc_required: bool | None = None
    invite_only: bool | None = None
    chains: list[str] = field(default_factory=list)
    repository_urls: list[str] = field(default_factory=list)
    eligibility: str = "unverified"
    raw: dict[str, Any] = field(default_factory=dict)
    source_name: str = ""
    source_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
