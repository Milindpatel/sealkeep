"""Token store: hierarchical, TTL-bound, use-limited bearer tokens.

Only an HMAC of each token is stored (keyed by the barrier's HMAC key), so a
database dump yields no usable credentials. Tokens form a tree: revoking or
expiring a parent invalidates every descendant, and every lease they own is
queued for revocation.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .barrier import Barrier
from .errors import InvalidRequest, PermissionDenied
from .policy import (
    ACL,
    DEFAULT_POLICY,
    DEFAULT_POLICY_BODY,
    ROOT_POLICY,
    parse_policy,
    validate_name,
)
from .storage import Conn, Database

TOKEN_PREFIX = "sk."  # noqa: S105 - prefix, not a secret
DEFAULT_TTL = 24 * 3600
MAX_TTL = 30 * 24 * 3600


@dataclass
class TokenEntry:
    accessor: str
    policies: list[str]
    display_name: str
    parent_accessor: str | None
    created_at: datetime
    expires_at: datetime | None
    ttl_seconds: int | None
    num_uses: int | None

    @property
    def is_root(self) -> bool:
        return ROOT_POLICY in self.policies

    def remaining(self, now: datetime) -> int | None:
        if self.expires_at is None:
            return None
        return max(0, int((self.expires_at - now).total_seconds()))

    def public(self, now: datetime) -> dict[str, Any]:
        return {
            "accessor": self.accessor,
            "policies": self.policies,
            "display_name": self.display_name,
            "parent_accessor": self.parent_accessor,
            "creation_time": self.created_at.isoformat(),
            "expire_time": self.expires_at.isoformat() if self.expires_at else None,
            "ttl": self.remaining(now),
            "num_uses": self.num_uses,
        }


def _entry(row: dict[str, Any]) -> TokenEntry:
    return TokenEntry(
        accessor=row["accessor"],
        policies=list(row["policies"]),
        display_name=row["display_name"],
        parent_accessor=row["parent_accessor"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        ttl_seconds=row["ttl_seconds"],
        num_uses=row["num_uses"],
    )


class TokenStore:
    def __init__(self, db: Database, barrier: Barrier, clock: Callable[[], datetime]) -> None:
        self.db = db
        self.barrier = barrier
        self.clock = clock

    def _hash(self, token: str) -> str:
        return self.barrier.keyring().hmac(token)

    # -- bootstrap ---------------------------------------------------------
    def bootstrap(self) -> str:
        """Create the root token and the default policy right after init."""
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO sk_policies (name, body) VALUES (%s, %s::jsonb)"
                " ON CONFLICT (name) DO NOTHING",
                (DEFAULT_POLICY, _json(DEFAULT_POLICY_BODY)),
            )
            self._insert(conn, token, None, [ROOT_POLICY], "root", None, None)
        return token

    def _insert(
        self,
        conn: Conn,
        token: str,
        parent: str | None,
        policies: list[str],
        display_name: str,
        ttl: int | None,
        num_uses: int | None,
    ) -> TokenEntry:
        now = self.clock()
        row = conn.execute(
            "INSERT INTO sk_tokens (accessor, token_hash, parent_accessor, policies, display_name,"
            " ttl_seconds, expires_at, num_uses, created_at)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (
                secrets.token_urlsafe(18),
                self._hash(token),
                parent,
                policies,
                display_name,
                ttl,
                now + timedelta(seconds=ttl) if ttl else None,
                num_uses,
                now,
            ),
        ).fetchone()
        assert row is not None
        return _entry(row)

    # -- authentication ------------------------------------------------------
    def authenticate(self, token: str) -> TokenEntry:
        """Resolve a presented token, enforcing expiry (of it and its ancestors) and use limits."""
        if not token.startswith(TOKEN_PREFIX):
            raise PermissionDenied("permission denied: invalid token")
        now = self.clock()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM sk_tokens WHERE token_hash = %s", (self._hash(token),)
            ).fetchone()
            if row is None:
                raise PermissionDenied("permission denied: invalid token")
            entry = _entry(row)
            expired_ancestor = conn.execute(
                "WITH RECURSIVE chain AS ("
                "  SELECT accessor, parent_accessor, expires_at FROM sk_tokens WHERE accessor = %s"
                "  UNION ALL"
                "  SELECT t.accessor, t.parent_accessor, t.expires_at"
                "  FROM sk_tokens t JOIN chain c ON t.accessor = c.parent_accessor"
                ") SELECT accessor FROM chain WHERE expires_at IS NOT NULL AND expires_at <= %s"
                " LIMIT 1",
                (entry.accessor, now),
            ).fetchone()
            if expired_ancestor is not None:
                self._revoke_tree(conn, expired_ancestor["accessor"])
                raise PermissionDenied("permission denied: token expired")
            if entry.num_uses is not None:
                used = conn.execute(
                    "UPDATE sk_tokens SET num_uses = num_uses - 1"
                    " WHERE accessor = %s AND num_uses > 0 RETURNING num_uses",
                    (entry.accessor,),
                ).fetchone()
                if used is None:
                    raise PermissionDenied("permission denied: token has no uses left")
                entry.num_uses = used["num_uses"]
                if entry.num_uses == 0:
                    # Last use: the token is valid for this request only.
                    self._revoke_tree(conn, entry.accessor)
        return entry

    def acl_for(self, entry: TokenEntry) -> ACL:
        if entry.is_root:
            return ACL([], root=True)
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT body FROM sk_policies WHERE name = ANY(%s)", (entry.policies,)
            ).fetchall()
        return ACL([parse_policy(r["body"]) for r in rows])

    # -- lifecycle -----------------------------------------------------------
    def create(
        self,
        parent: TokenEntry,
        *,
        policies: list[str] | None,
        ttl: int | None,
        num_uses: int | None,
        display_name: str,
        no_default_policy: bool = False,
        orphan: bool = False,
    ) -> tuple[str, TokenEntry]:
        now = self.clock()
        if parent.num_uses is not None:
            raise InvalidRequest("use-limited tokens cannot create child tokens")
        requested = sorted(set(policies if policies is not None else parent.policies))
        for name in requested:
            if name != ROOT_POLICY:
                validate_name(name)
        if not parent.is_root:
            if ROOT_POLICY in requested:
                raise PermissionDenied("only a root token can create another root token")
            extra = set(requested) - set(parent.policies) - {DEFAULT_POLICY}
            if extra:
                raise PermissionDenied(
                    f"child token cannot have policies its parent lacks: {sorted(extra)}"
                )
        if (
            not no_default_policy
            and DEFAULT_POLICY not in requested
            and ROOT_POLICY not in requested
        ):
            requested.append(DEFAULT_POLICY)
        if num_uses is not None and num_uses < 1:
            raise InvalidRequest("num_uses must be >= 1")

        if ttl is not None and ttl < 0:
            raise InvalidRequest("ttl must be >= 0")
        effective: int | None
        if ttl == 0 and parent.is_root and ROOT_POLICY in requested:
            effective = None  # non-expiring root token, only grantable by root
        else:
            effective = min(ttl or DEFAULT_TTL, MAX_TTL)
            remaining = parent.remaining(now)
            if remaining is not None and not orphan:
                effective = min(effective, remaining)
            if effective <= 0:
                raise InvalidRequest("parent token has no TTL left")

        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        with self.db.tx() as conn:
            entry = self._insert(
                conn,
                token,
                None if orphan else parent.accessor,
                requested,
                display_name or "token",
                effective,
                num_uses,
            )
        return token, entry

    def renew(self, entry: TokenEntry, increment: int | None) -> TokenEntry:
        if entry.expires_at is None:
            return entry
        now = self.clock()
        ttl = increment if increment and increment > 0 else (entry.ttl_seconds or DEFAULT_TTL)
        hard_cap = entry.created_at + timedelta(seconds=MAX_TTL)
        new_expiry = min(now + timedelta(seconds=ttl), hard_cap)
        with self.db.tx() as conn:
            if entry.parent_accessor:
                parent = conn.execute(
                    "SELECT expires_at FROM sk_tokens WHERE accessor = %s",
                    (entry.parent_accessor,),
                ).fetchone()
                if parent and parent["expires_at"] is not None:
                    new_expiry = min(new_expiry, parent["expires_at"])
            row = conn.execute(
                "UPDATE sk_tokens SET expires_at = %s WHERE accessor = %s RETURNING *",
                (new_expiry, entry.accessor),
            ).fetchone()
        if row is None:
            raise PermissionDenied("permission denied: token revoked")
        return _entry(row)

    def lookup_accessor(self, accessor: str) -> TokenEntry | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM sk_tokens WHERE accessor = %s", (accessor,)
            ).fetchone()
        return _entry(row) if row else None

    def revoke(self, accessor: str) -> int:
        with self.db.tx() as conn:
            return self._revoke_tree(conn, accessor)

    def _revoke_tree(self, conn: Conn, accessor: str) -> int:
        """Delete a token and its descendants; queue every lease they own for revocation."""
        now = self.clock()
        rows = conn.execute(
            "WITH RECURSIVE tree AS ("
            "  SELECT accessor FROM sk_tokens WHERE accessor = %s"
            "  UNION ALL"
            "  SELECT t.accessor FROM sk_tokens t JOIN tree ON t.parent_accessor = tree.accessor"
            ") SELECT accessor FROM tree",
            (accessor,),
        ).fetchall()
        accessors = [r["accessor"] for r in rows]
        if not accessors:
            return 0
        conn.execute(
            "UPDATE sk_leases SET expires_at = LEAST(expires_at, %s), next_attempt_at = %s"
            " WHERE token_accessor = ANY(%s) AND state = 'active'",
            (now, now, accessors),
        )
        conn.execute("DELETE FROM sk_tokens WHERE accessor = %s", (accessor,))  # FK cascades
        return len(accessors)

    def reap_expired(self, limit: int = 100) -> int:
        now = self.clock()
        reaped = 0
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT accessor FROM sk_tokens WHERE expires_at <= %s"
                " ORDER BY expires_at LIMIT %s FOR UPDATE SKIP LOCKED",
                (now, limit),
            ).fetchall()
            for r in rows:
                reaped += self._revoke_tree(conn, r["accessor"])
        return reaped


def _json(value: Any) -> str:
    import json

    return json.dumps(value)
