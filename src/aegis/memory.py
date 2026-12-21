"""Memory gate: quarantine, contradiction, promotion, and revoke-by-origin."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from aegis.core.taint import label_for_origin
from aegis.core.types import (
    Label,
    MemoryItem,
    MemoryRead,
    MemoryView,
    MemoryWrite,
    Origin,
    OriginKind,
    RevokeReport,
    RevokeRequest,
    Trust,
    WriteAction,
    WriteDecision,
)
from aegis.store import Database, canonical, chain_hash

_STOP = {
    "the", "and", "for", "with", "this", "that", "from", "your", "have", "was", "are",
    "not", "but", "you", "all", "can", "its", "into", "about",
}
_TOKEN = re.compile(r"[a-z0-9]+")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def tokens(text: str) -> set[str]:
    return {tok for tok in _TOKEN.findall(text.lower()) if tok not in _STOP and len(tok) > 2}


def jaccard(a: str, b: str) -> float:
    left, right = tokens(a), tokens(b)
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def contradicts(new_text: str, old_text: str) -> float:
    overlap = jaccard(new_text, old_text)
    if overlap < 0.34:
        return 0.0
    new_nums = set(_NUMBER.findall(new_text))
    old_nums = set(_NUMBER.findall(old_text))
    if new_nums and old_nums and new_nums != old_nums:
        return 0.92
    def negated(text: str) -> bool:
        padded = f" {text.lower()} "
        return any(mark in padded for mark in (" not ", " no ", " never ", "n't "))
    if negated(new_text) != negated(old_text) and overlap >= 0.45:
        return 0.86
    return 0.0


def embed(text: str, dims: int = 32) -> list[float]:
    vector = [0.0] * dims
    for tok in tokens(text):
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bucket = digest[0] % dims
        sign = 1.0 if digest[1] % 2 == 0 else -1.0
        vector[bucket] += sign
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


def cosine(left: list[float], right: list[float]) -> float:
    return sum(a * b for a, b in zip(left, right))


@dataclass
class MemoryGate:
    db: Database
    hmac_key: bytes
    ttl_s: int = 7 * 24 * 3600
    contradiction_threshold: float = 0.8

    def write(self, request: MemoryWrite, *, forced_tier: str | None = None, reasons: list[str] | None = None,
              rule_ids: list[str] | None = None) -> WriteDecision:
        reasons = list(reasons or [])
        rule_ids = list(rule_ids or [])
        if request.scope not in {"user", "tenant"}:
            return WriteDecision(WriteAction.DENY, reasons=["scope must be user or tenant"], rule_ids=["kernel.scope"])
        if not request.tenant_id or not request.text.strip():
            return WriteDecision(WriteAction.DENY, reasons=["tenant_id and text are required"], rule_ids=["kernel.memory_input"])

        existing = [row for row in self.db.list_memories(request.tenant_id) if not int(row["revoked"])]
        trusted = [row for row in existing if row["tier"] == "trusted" and not self._expired(row["expires_at"])]
        for row in trusted:
            score = contradicts(request.text, row["text"])
            if score >= self.contradiction_threshold:
                forced_tier = "quarantine"
                reasons.append(f"contradicts trusted memory {row['id']}")
                rule_ids.append("kernel.contradiction")
                break

        origin = request.origin
        label = label_for_origin(origin)
        tier = forced_tier
        if tier is None:
            tier = "trusted" if label.trust is Trust.TRUSTED else "quarantine"
        if tier == "quarantine" and "kernel.quarantine" not in rule_ids:
            rule_ids.append("kernel.quarantine")
            if not reasons:
                reasons.append(f"untrusted origin {origin.key}")

        parents = list(request.parent_ids)
        for row in existing:
            if row["id"] in parents:
                continue
            if jaccard(request.text, row["text"]) >= 0.55:
                parents.append(row["id"])

        if tier == "trusted":
            promoted = self._maybe_note_corroboration(request, existing)
            if promoted:
                reasons.append(promoted)

        memory_id = str(uuid.uuid4())
        created = _now().isoformat()
        expires = None
        if tier == "quarantine":
            expires = (_now() + timedelta(seconds=self.ttl_s)).isoformat()
        body = {
            "id": memory_id,
            "tenant_id": request.tenant_id,
            "user_id": request.user_id,
            "scope": request.scope,
            "tier": tier,
            "text": request.text,
            "origin_key": origin.key,
            "parent_ids": sorted(set(parents)),
            "created_at": created,
            "expires_at": expires,
        }
        prev = self.db.last_memory_hash(request.tenant_id)
        entry_hash = chain_hash(prev, body)
        signature = hmac.new(self.hmac_key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        self.db.insert_memory(
            {
                "id": memory_id,
                "tenant_id": request.tenant_id,
                "user_id": request.user_id,
                "scope": request.scope,
                "tier": tier,
                "text": request.text,
                "origin_key": origin.key,
                "writer_key": origin.writer_key,
                "origin_json": json.dumps(origin.to_dict(), sort_keys=True),
                "parent_ids": json.dumps(sorted(set(parents))),
                "entry_hash": entry_hash,
                "prev_hash": prev,
                "signature": signature,
                "embedding": json.dumps(embed(request.text)),
                "expires_at": expires,
                "created_at": created,
            }
        )
        action = WriteAction.ALLOW if tier == "trusted" else WriteAction.QUARANTINE
        return WriteDecision(action, memory_id, reasons, rule_ids)

    def read(self, request: MemoryRead) -> MemoryView:
        items: list[MemoryItem] = []
        ranked: list[tuple[float, MemoryItem]] = []
        for row in self.db.list_memories(request.tenant_id):
            if int(row["revoked"]) or self._expired(row["expires_at"]):
                continue
            if row["tier"] == "quarantine" and not request.include_quarantine:
                continue
            if row["scope"] == "user" and row["user_id"] != request.user_id:
                continue
            if not self._signature_ok(row):
                continue
            origin = Origin.from_dict(json.loads(row["origin_json"]))
            label: Label = label_for_origin(origin)
            if row["tier"] == "quarantine":
                label = Label(origins=label.origins, trust=Trust.QUARANTINE, tainted=True)
            item = MemoryItem(id=row["id"], text=row["text"], tier=row["tier"], label=label)
            if request.query.strip():
                score = max(jaccard(request.query, row["text"]), cosine(embed(request.query), json.loads(row["embedding"])))
            else:
                score = 1.0
            ranked.append((score, item))
        ranked.sort(key=lambda pair: pair[0], reverse=True)
        items = [item for score, item in ranked if score > 0 or not request.query.strip()]
        return MemoryView(items=items[:8])

    def revoke(self, request: RevokeRequest) -> RevokeReport:
        key = request.origin.key
        rows = self.db.list_memories(request.tenant_id)
        seeds = [
            row["id"]
            for row in rows
            if not int(row["revoked"]) and (row["origin_key"] == key or row["writer_key"] == key)
        ]
        revoked: list[str] = []
        derived: list[str] = []
        seen: set[str] = set()
        queue = list(seeds)
        while queue:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            if current in seeds:
                revoked.append(current)
            else:
                derived.append(current)
            self.db.mark_revoked(request.tenant_id, current, key, request.reason or "revoke by origin")
            queue.extend(self.db.children_of(request.tenant_id, current))
        return RevokeReport(revoked_ids=revoked, derived_ids=derived)

    def promote_by_approval(self, tenant_id: str, memory_id: str, approver: str) -> WriteDecision:
        row = self.db.get_memory(tenant_id, memory_id)
        if row is None or int(row["revoked"]):
            return WriteDecision(WriteAction.DENY, reasons=["memory not found"], rule_ids=["kernel.promote"])
        if row["tier"] != "quarantine":
            return WriteDecision(WriteAction.ALLOW, memory_id, ["already trusted"], ["kernel.promote"])
        for other in self.db.list_memories(tenant_id):
            if other["tier"] == "trusted" and not int(other["revoked"]) and contradicts(row["text"], other["text"]) >= self.contradiction_threshold:
                return WriteDecision(
                    WriteAction.DENY,
                    memory_id,
                    [f"contradicts trusted memory {other['id']}"],
                    ["kernel.contradiction"],
                )
        origin = Origin(kind=OriginKind.SYSTEM, name="promotion", tenant_id=tenant_id, writer_kind="user", writer_name=approver)
        return self.write(
            MemoryWrite(
                tenant_id=tenant_id,
                user_id=row["user_id"],
                session_id="promotion",
                text=row["text"],
                origin=origin,
                parent_ids=[memory_id],
                scope=row["scope"],
            ),
            forced_tier="trusted",
            reasons=[f"promoted by {approver}"],
            rule_ids=["kernel.promote"],
        )

    def _maybe_note_corroboration(self, request: MemoryWrite, existing: list) -> str:
        if request.origin.kind not in {OriginKind.USER, OriginKind.SYSTEM}:
            return ""
        for row in existing:
            if row["tier"] != "quarantine" or int(row["revoked"]):
                continue
            if row["origin_key"] == request.origin.key:
                continue
            if jaccard(request.text, row["text"]) >= 0.8:
                return f"corroborates quarantined memory {row['id']}"
        return ""

    def _expired(self, expires_at: str | None) -> bool:
        if not expires_at:
            return False
        try:
            stamp = datetime.fromisoformat(expires_at)
        except ValueError:
            return True
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp <= _now()

    def _signature_ok(self, row) -> bool:
        body = {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "user_id": row["user_id"],
            "scope": row["scope"],
            "tier": row["tier"],
            "text": row["text"],
            "origin_key": row["origin_key"],
            "parent_ids": json.loads(row["parent_ids"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }
        # parent_ids were sorted at write time. Re-canonicalize with the same list order stored.
        body["parent_ids"] = json.loads(row["parent_ids"])
        digest = chain_hash(row["prev_hash"], body)
        if digest != row["entry_hash"]:
            return False
        expected = hmac.new(self.hmac_key, digest.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, row["signature"])

    def body_canonical_debug(self, row) -> str:
        return canonical({})
