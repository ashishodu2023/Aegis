"""SQLite ledger and memory projection. Events are append-only and hash-chained."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from typing import Any

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    tenant_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);
CREATE TABLE IF NOT EXISTS memories (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    tier TEXT NOT NULL,
    text TEXT NOT NULL,
    origin_key TEXT NOT NULL,
    writer_key TEXT NOT NULL,
    origin_json TEXT NOT NULL,
    parent_ids TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    embedding TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mem_tenant ON memories(tenant_id, tier, revoked);
CREATE TABLE IF NOT EXISTS edges (
    tenant_id TEXT NOT NULL,
    parent_id TEXT NOT NULL,
    child_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, parent_id, child_id)
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
    tenant_id TEXT NOT NULL,
    memory_id TEXT NOT NULL,
    origin_key TEXT NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (tenant_id, memory_id)
);
"""


def canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev_hash: str, payload: dict | str) -> str:
    body = payload if isinstance(payload, str) else canonical(payload)
    return hashlib.sha256(f"{prev_hash}{body}".encode("utf-8")).hexdigest()


class Database:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def append_event(self, tenant_id: str, payload: dict) -> str:
        body = dict(payload)
        body["tenant_id"] = tenant_id
        encoded = canonical(body)
        with self._lock:
            row = self._conn.execute(
                "SELECT seq, hash FROM events WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            seq = 1 if row is None else int(row["seq"]) + 1
            prev = GENESIS if row is None else str(row["hash"])
            digest = chain_hash(prev, encoded)
            self._conn.execute(
                "INSERT INTO events (tenant_id, seq, prev_hash, hash, payload) VALUES (?, ?, ?, ?, ?)",
                (tenant_id, seq, prev, digest, encoded),
            )
            self._conn.commit()
            return digest

    def recent_events(self, tenant_id: str, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, hash, payload FROM events WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        return [{"seq": row["seq"], "hash": row["hash"], "payload": json.loads(row["payload"])} for row in rows]

    def verify_events(self, tenant_id: str | None = None) -> tuple[bool, str]:
        with self._lock:
            if tenant_id is None:
                tenants = [
                    row["tenant_id"]
                    for row in self._conn.execute("SELECT DISTINCT tenant_id FROM events").fetchall()
                ]
            else:
                tenants = [tenant_id]
            for tenant in tenants:
                rows = self._conn.execute(
                    "SELECT seq, prev_hash, hash, payload FROM events WHERE tenant_id = ? ORDER BY seq ASC",
                    (tenant,),
                ).fetchall()
                prev = GENESIS
                expected_seq = 1
                for row in rows:
                    if int(row["seq"]) != expected_seq:
                        return False, f"{tenant}: sequence gap at {row['seq']}"
                    if row["prev_hash"] != prev:
                        return False, f"{tenant}: prev hash mismatch at {row['seq']}"
                    digest = chain_hash(prev, row["payload"])
                    if digest != row["hash"]:
                        return False, f"{tenant}: hash mismatch at {row['seq']}"
                    prev = row["hash"]
                    expected_seq += 1
        return True, "ok"

    def tamper_event_payload(self, tenant_id: str, seq: int) -> None:
        """Test helper. Flips one character of a stored payload without recomputing the hash."""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM events WHERE tenant_id = ? AND seq = ?",
                (tenant_id, seq),
            ).fetchone()
            if row is None:
                raise KeyError(seq)
            payload = row["payload"]
            flipped = ("A" if not payload.endswith("A") else "B") + payload[1:]
            self._conn.execute(
                "UPDATE events SET payload = ? WHERE tenant_id = ? AND seq = ?",
                (flipped, tenant_id, seq),
            )
            self._conn.commit()

    def last_memory_hash(self, tenant_id: str) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM memories WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
        return GENESIS if row is None else str(row["entry_hash"])

    def insert_memory(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO memories (
                    id, tenant_id, user_id, scope, tier, text, origin_key, writer_key,
                    origin_json, parent_ids, entry_hash, prev_hash, signature, embedding,
                    revoked, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    record["id"],
                    record["tenant_id"],
                    record["user_id"],
                    record["scope"],
                    record["tier"],
                    record["text"],
                    record["origin_key"],
                    record["writer_key"],
                    record["origin_json"],
                    record["parent_ids"],
                    record["entry_hash"],
                    record["prev_hash"],
                    record["signature"],
                    record["embedding"],
                    record.get("expires_at"),
                    record["created_at"],
                ),
            )
            for parent_id in json.loads(record["parent_ids"]):
                self._conn.execute(
                    "INSERT OR IGNORE INTO edges (tenant_id, parent_id, child_id) VALUES (?, ?, ?)",
                    (record["tenant_id"], parent_id, record["id"]),
                )
            self._conn.commit()

    def list_memories(self, tenant_id: str) -> list[sqlite3.Row]:
        with self._lock:
            return list(
                self._conn.execute(
                    "SELECT * FROM memories WHERE tenant_id = ? ORDER BY seq ASC",
                    (tenant_id,),
                ).fetchall()
            )

    def get_memory(self, tenant_id: str, memory_id: str) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM memories WHERE tenant_id = ? AND id = ?",
                (tenant_id, memory_id),
            ).fetchone()

    def children_of(self, tenant_id: str, memory_id: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT child_id FROM edges WHERE tenant_id = ? AND parent_id = ?",
                (tenant_id, memory_id),
            ).fetchall()
        return [row["child_id"] for row in rows]

    def mark_revoked(self, tenant_id: str, memory_id: str, origin_key: str, reason: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE memories SET revoked = 1 WHERE tenant_id = ? AND id = ?",
                (tenant_id, memory_id),
            )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO revocations (tenant_id, memory_id, origin_key, reason)
                VALUES (?, ?, ?, ?)
                """,
                (tenant_id, memory_id, origin_key, reason),
            )
            self._conn.commit()

    def memory_tenants(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute("SELECT DISTINCT tenant_id FROM memories").fetchall()
        return [row["tenant_id"] for row in rows]

    def verify_memory(self, tenant_id: str, hmac_ok) -> tuple[bool, str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM memories WHERE tenant_id = ? ORDER BY seq ASC",
                (tenant_id,),
            ).fetchall()
            prev = GENESIS
            for row in rows:
                if row["prev_hash"] != prev:
                    return False, f"memory prev hash mismatch at {row['id']}"
                if not hmac_ok(row):
                    return False, f"bad signature at {row['id']}"
                revoked = int(row["revoked"]) == 1
                rev = self._conn.execute(
                    "SELECT 1 FROM revocations WHERE tenant_id = ? AND memory_id = ?",
                    (tenant_id, row["id"]),
                ).fetchone()
                if revoked != (rev is not None):
                    return False, f"revocation projection mismatch at {row['id']}"
                prev = row["entry_hash"]
        return True, "ok"

    def put_approval(self, record: dict) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO approvals (id, tenant_id, kind, payload, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["tenant_id"],
                    record["kind"],
                    canonical(record["payload"]),
                    record["status"],
                    record["created_at"],
                ),
            )
            self._conn.commit()

    def get_approval(self, approval_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            return None
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "kind": row["kind"],
            "payload": json.loads(row["payload"]),
            "status": row["status"],
            "created_at": row["created_at"],
        }

    def list_approvals(self, tenant_id: str, status: str | None = None) -> list[dict]:
        with self._lock:
            if status is None:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? ORDER BY created_at ASC",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY created_at ASC",
                    (tenant_id, status),
                ).fetchall()
        return [
            {
                "id": row["id"],
                "tenant_id": row["tenant_id"],
                "kind": row["kind"],
                "payload": json.loads(row["payload"]),
                "status": row["status"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def set_approval_status(self, approval_id: str, status: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE approvals SET status = ? WHERE id = ?", (status, approval_id))
            self._conn.commit()
