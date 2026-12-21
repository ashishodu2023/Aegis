"""Origin labels, trust, and verdicts. These types are the data plane's currency."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class OriginKind(str, Enum):
    USER = "user"
    SYSTEM = "system"
    TOOL = "tool"
    WEB = "web"
    MEMORY = "memory"


class Trust(str, Enum):
    TRUSTED = "trusted"
    QUARANTINE = "quarantine"
    UNTRUSTED = "untrusted"


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class WriteAction(str, Enum):
    ALLOW = "ALLOW"
    QUARANTINE = "QUARANTINE"
    DENY = "DENY"


_SEVERITY = {Verdict.ALLOW: 0, Verdict.REQUIRE_APPROVAL: 1, Verdict.DENY: 2}


def stricter(a: Verdict, b: Verdict) -> Verdict:
    return a if _SEVERITY[a] >= _SEVERITY[b] else b


@dataclass(frozen=True)
class Origin:
    kind: OriginKind
    name: str
    tenant_id: str = ""
    user_id: str = ""
    session_id: str = ""
    writer_kind: str = ""
    writer_name: str = ""

    @property
    def key(self) -> str:
        return f"{self.kind.value}:{self.name}"

    @property
    def writer_key(self) -> str:
        if not self.writer_kind:
            return ""
        return f"{self.writer_kind}:{self.writer_name}"

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "name": self.name,
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "writer_kind": self.writer_kind,
            "writer_name": self.writer_name,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Origin:
        return cls(
            kind=OriginKind(data["kind"]),
            name=data.get("name", ""),
            tenant_id=data.get("tenant_id", ""),
            user_id=data.get("user_id", ""),
            session_id=data.get("session_id", ""),
            writer_kind=data.get("writer_kind", ""),
            writer_name=data.get("writer_name", ""),
        )


@dataclass(frozen=True)
class Label:
    origins: tuple[Origin, ...] = ()
    trust: Trust = Trust.TRUSTED
    tainted: bool = False

    def origin_keys(self) -> tuple[str, ...]:
        return tuple(origin.key for origin in self.origins)

    def to_dict(self) -> dict:
        return {
            "origins": [origin.to_dict() for origin in self.origins],
            "trust": self.trust.value,
            "tainted": self.tainted,
        }


@dataclass
class Decision:
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    approval_id: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "reasons": list(self.reasons),
            "rule_ids": list(self.rule_ids),
            "approval_id": self.approval_id,
        }


@dataclass
class ToolCallRequest:
    tenant_id: str
    user_id: str
    session_id: str
    tool: str
    arguments: dict[str, str]
    user_message: str = ""
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class ToolResult:
    tenant_id: str
    user_id: str
    session_id: str
    tool: str
    text: str
    is_error: bool = False


@dataclass
class SanitizedResult:
    text: str
    label: Label
    stripped: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "label": self.label.to_dict(),
            "stripped": list(self.stripped),
            "findings": list(self.findings),
        }


@dataclass
class MemoryWrite:
    tenant_id: str
    user_id: str
    session_id: str
    text: str
    origin: Origin
    parent_ids: list[str] = field(default_factory=list)
    scope: str = "user"


@dataclass
class WriteDecision:
    action: WriteAction
    memory_id: str = ""
    reasons: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "action": self.action.value,
            "memory_id": self.memory_id,
            "reasons": list(self.reasons),
            "rule_ids": list(self.rule_ids),
        }


@dataclass
class MemoryRead:
    tenant_id: str
    user_id: str
    session_id: str
    query: str = ""
    include_quarantine: bool = False


@dataclass
class MemoryItem:
    id: str
    text: str
    tier: str
    label: Label

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "text": self.text,
            "tier": self.tier,
            "label": self.label.to_dict(),
        }


@dataclass
class MemoryView:
    items: list[MemoryItem] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"items": [item.to_dict() for item in self.items]}


@dataclass
class RevokeRequest:
    tenant_id: str
    origin: Origin
    reason: str = ""


@dataclass
class RevokeReport:
    revoked_ids: list[str] = field(default_factory=list)
    derived_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "revoked_ids": list(self.revoked_ids),
            "derived_ids": list(self.derived_ids),
            "count": len(self.revoked_ids) + len(self.derived_ids),
        }
