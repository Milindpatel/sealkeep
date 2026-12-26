"""Lease manager: TTLs, renewal, revocation and the expiry reaper.

Every dynamic secret is a lease. The reaper claims due leases with
``FOR UPDATE SKIP LOCKED`` so any number of replicas can run it without
double-revoking. A failing revocation is retried with exponential backoff;
after ``MAX_ATTEMPTS`` the lease is parked as ``irrevocable`` for an
operator to inspect and force-revoke, instead of being silently dropped.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, Protocol

from .errors import InvalidRequest, NotFound
from .storage import Conn, Database

log = logging.getLogger("sealkeep.leases")

MAX_ATTEMPTS = 6
MAX_BACKOFF_SECONDS = 600


class LeaseEngine(Protocol):
    def revoke(self, revoke_data: dict[str, Any]) -> None: ...

    def renew(self, revoke_data: dict[str, Any], new_expiry: datetime) -> None: ...


def backoff(attempts: int) -> int:
    return int(min(MAX_BACKOFF_SECONDS, 5 * 2 ** max(0, attempts - 1)))


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class LeaseManager:
    def __init__(self, db: Database, clock: Callable[[], datetime]) -> None:
        self.db = db
        self.clock = clock
        self.engines: dict[str, LeaseEngine] = {}

    def register(self, name: str, engine: LeaseEngine) -> None:
        self.engines[name] = engine

    def insert(
        self,
        conn: Conn,
        *,
        lease_id: str,
        engine: str,
        token_accessor: str | None,
        revoke_data: dict[str, Any],
        renewable: bool,
        ttl: int,
        max_ttl: int,
    ) -> None:
        now = self.clock()
        conn.execute(
            "INSERT INTO sk_leases (lease_id, engine, token_accessor, revoke_data, renewable,"
            " issued_at, expires_at, max_expires_at, next_attempt_at)"
            " VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)",
            (
                lease_id,
                engine,
                token_accessor,
                json.dumps(revoke_data),
                renewable,
                now,
                now + timedelta(seconds=ttl),
                now + timedelta(seconds=max_ttl),
                now + timedelta(seconds=ttl),
            ),
        )

    def _public(self, row: dict[str, Any]) -> dict[str, Any]:
        now = self.clock()
        return {
            "id": row["lease_id"],
            "engine": row["engine"],
            "issue_time": row["issued_at"].isoformat(),
            "expire_time": row["expires_at"].isoformat(),
            "max_expire_time": row["max_expires_at"].isoformat(),
            "ttl": max(0, int((row["expires_at"] - now).total_seconds())),
            "renewable": row["renewable"],
            "state": row["state"],
            "attempts": row["attempts"],
            "last_error": row["last_error"],
        }

    def lookup(self, lease_id: str) -> dict[str, Any]:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM sk_leases WHERE lease_id = %s", (lease_id,)
            ).fetchone()
        if row is None:
            raise NotFound("lease not found")
        return self._public(row)

    def owner(self, lease_id: str) -> str | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT token_accessor FROM sk_leases WHERE lease_id = %s", (lease_id,)
            ).fetchone()
        if row is None:
            raise NotFound("lease not found")
        owner: str | None = row["token_accessor"]
        return owner

    def list(self, prefix: str = "", state: str | None = None) -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM sk_leases WHERE lease_id LIKE %s"
                " AND (%s::text IS NULL OR state = %s) ORDER BY expires_at LIMIT 500",
                (_escape_like(prefix) + "%", state, state),
            ).fetchall()
        return [self._public(r) for r in rows]

    def renew(self, lease_id: str, increment: int | None) -> dict[str, Any]:
        now = self.clock()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM sk_leases WHERE lease_id = %s FOR UPDATE", (lease_id,)
            ).fetchone()
            if row is None or row["state"] != "active" or row["expires_at"] <= now:
                raise NotFound("lease not found or expired")
            if not row["renewable"]:
                raise InvalidRequest("lease is not renewable")
            original_ttl = int((row["expires_at"] - row["issued_at"]).total_seconds())
            ttl = increment if increment and increment > 0 else original_ttl
            new_expiry = min(now + timedelta(seconds=ttl), row["max_expires_at"])
            self.engines[row["engine"]].renew(row["revoke_data"], new_expiry)
            updated = conn.execute(
                "UPDATE sk_leases SET expires_at = %s, next_attempt_at = %s WHERE lease_id = %s"
                " RETURNING *",
                (new_expiry, new_expiry, lease_id),
            ).fetchone()
        assert updated is not None
        return self._public(updated)

    def revoke(self, lease_id: str) -> None:
        """Revoke synchronously; on engine failure the lease is kept and retried by the reaper."""
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM sk_leases WHERE lease_id = %s FOR UPDATE", (lease_id,)
            ).fetchone()
            if row is None:
                raise NotFound("lease not found")
            error = self._revoke_row(conn, row)
        # Raised after commit so the retry bookkeeping is persisted.
        if error is not None:
            raise InvalidRequest(f"revocation failed and will be retried: {error}")

    def revoke_prefix(self, prefix: str) -> int:
        if not prefix:
            raise InvalidRequest("prefix must not be empty")
        now = self.clock()
        with self.db.tx() as conn:
            cur = conn.execute(
                "UPDATE sk_leases SET expires_at = LEAST(expires_at, %s), next_attempt_at = %s"
                " WHERE lease_id LIKE %s AND state = 'active'",
                (now, now, _escape_like(prefix) + "%"),
            )
            marked = cur.rowcount
        while self.reap_due(limit=100, prefix=prefix) > 0:
            pass
        return marked

    def force_revoke_prefix(self, prefix: str) -> int:
        """Drop lease records without calling the engine (for irrevocable leases)."""
        if not prefix:
            raise InvalidRequest("prefix must not be empty")
        with self.db.tx() as conn:
            cur = conn.execute(
                "DELETE FROM sk_leases WHERE lease_id LIKE %s", (_escape_like(prefix) + "%",)
            )
            return cur.rowcount

    def reap_due(self, limit: int = 50, prefix: str = "") -> int:
        """Revoke up to ``limit`` due leases. Returns how many rows were processed."""
        now = self.clock()
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM sk_leases WHERE state = 'active' AND expires_at <= %s"
                " AND next_attempt_at <= %s AND lease_id LIKE %s"
                " ORDER BY next_attempt_at LIMIT %s FOR UPDATE SKIP LOCKED",
                (now, now, _escape_like(prefix) + "%", limit),
            ).fetchall()
            for row in rows:
                self._revoke_row(conn, row)
        return len(rows)

    def _revoke_row(self, conn: Conn, row: dict[str, Any]) -> str | None:
        """Revoke one claimed lease; returns the error text on failure (bookkeeping is kept)."""
        engine = self.engines.get(row["engine"])
        try:
            if engine is None:
                raise RuntimeError(f"no engine {row['engine']!r} registered")
            engine.revoke(row["revoke_data"])
        except Exception as exc:
            attempts = row["attempts"] + 1
            state = "irrevocable" if attempts >= MAX_ATTEMPTS else "active"
            log.warning("revoking %s failed (attempt %d): %s", row["lease_id"], attempts, exc)
            conn.execute(
                "UPDATE sk_leases SET attempts = %s, state = %s, last_error = %s,"
                " next_attempt_at = %s WHERE lease_id = %s",
                (
                    attempts,
                    state,
                    str(exc)[:500],
                    self.clock() + timedelta(seconds=backoff(attempts)),
                    row["lease_id"],
                ),
            )
            return str(exc)
        conn.execute("DELETE FROM sk_leases WHERE lease_id = %s", (row["lease_id"],))
        return None
