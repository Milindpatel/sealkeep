"""Tamper-evident, hash-chained audit log.

Each entry stores ``hash = SHA-256(prev_hash || canonical_json(entry))`` with
a contiguous sequence number, so deleting, reordering or editing any row
breaks verification from that point on. Appends are serialized with a
transaction-scoped advisory lock (the price of a single chain; see README).

Sensitive request values are replaced with HMAC-SHA256 digests keyed by the
barrier, so the log can be searched ("did this token make requests?") via
``sys/audit-hash`` without ever containing a secret. Requests fail closed: if
the request entry cannot be written, the request is rejected.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

from .barrier import Barrier
from .errors import AuditFailure, Sealed
from .storage import Database

GENESIS = b"\x00" * 32
_LOCK_KEY = 7316002
_NON_SECRET_KEYS = frozenset(
    {
        "version",
        "versions",
        "cas",
        "max_versions",
        "cas_required",
        "ttl",
        "increment",
        "type",
        "policies",
        "num_uses",
        "display_name",
        "secret_shares",
        "secret_threshold",
        "min_decryption_version",
        "deletion_allowed",
        "default_ttl",
        "max_ttl",
        "lease_id",
        "bits",
        "no_default_policy",
        "reset",
    }
)


def canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def chain_hash(prev: bytes, entry: dict[str, Any]) -> bytes:
    return hashlib.sha256(prev + canonical(entry)).digest()


class AuditLog:
    def __init__(self, db: Database, barrier: Barrier, clock: Callable[[], datetime]) -> None:
        self.db = db
        self.barrier = barrier
        self.clock = clock

    def hmac(self, value: str) -> str:
        try:
            return self.barrier.keyring().hmac(value)
        except Sealed:
            return "<redacted:sealed>"

    def redact(self, value: Any, key: str | None = None) -> Any:
        """HMAC every leaf value except a small allow-list of non-secret parameters."""
        if isinstance(value, dict):
            return {k: self.redact(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact(v, key) for v in value]
        if value is None or isinstance(value, bool):
            return value
        if key in _NON_SECRET_KEYS and isinstance(value, (int, str)):
            return value
        return self.hmac(str(value))

    def append(self, entry: dict[str, Any]) -> int:
        entry = {**entry, "time": self.clock().isoformat()}
        try:
            with self.db.tx() as conn:
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_KEY,))
                last = conn.execute(
                    "SELECT seq, hash FROM sk_audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                seq = (last["seq"] + 1) if last else 1
                prev = bytes(last["hash"]) if last else GENESIS
                entry["seq"] = seq
                conn.execute(
                    "INSERT INTO sk_audit_log (seq, entry, prev_hash, hash)"
                    " VALUES (%s, %s::jsonb, %s, %s)",
                    (seq, json.dumps(entry), prev, chain_hash(prev, entry)),
                )
                return seq
        except Exception as exc:
            raise AuditFailure(f"audit log unavailable: {exc}") from exc

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT entry FROM sk_audit_log ORDER BY seq DESC LIMIT %s", (limit,)
            ).fetchall()
        return [r["entry"] for r in rows]

    def verify(self, batch: int = 1000) -> dict[str, Any]:
        prev = GENESIS
        expected_seq = 1
        checked = 0
        while True:
            with self.db.tx() as conn:
                rows = conn.execute(
                    "SELECT seq, entry, prev_hash, hash FROM sk_audit_log"
                    " WHERE seq >= %s ORDER BY seq LIMIT %s",
                    (expected_seq, batch),
                ).fetchall()
            if not rows:
                return {"ok": True, "checked": checked, "head": prev.hex()}
            for row in rows:
                seq = row["seq"]
                problem = None
                if seq != expected_seq:
                    problem = f"gap: expected seq {expected_seq}, found {seq}"
                elif row["entry"].get("seq") != seq:
                    problem = "entry seq does not match row"
                elif bytes(row["prev_hash"]) != prev:
                    problem = "prev_hash does not link to previous entry"
                elif chain_hash(prev, row["entry"]) != bytes(row["hash"]):
                    problem = "entry content does not match its hash"
                if problem:
                    return {
                        "ok": False,
                        "checked": checked,
                        "first_bad_seq": expected_seq,
                        "reason": problem,
                    }
                prev = bytes(row["hash"])
                expected_seq += 1
                checked += 1
