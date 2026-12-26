"""Versioned key/value secrets engine (KV v2 semantics).

* Every write creates a new version; old versions are pruned past ``max_versions``.
* Check-and-set (``cas``) gives optimistic concurrency: ``cas=0`` means
  "only if absent", ``cas=n`` means "only if the current version is n".
  ``cas_required`` on the metadata forces every writer to pass it.
* Delete is a soft delete (undeletable); destroy erases the ciphertext.
* Each version's ciphertext is bound to ``kv/<path>/<version>`` through the
  barrier AAD, so rows cannot be swapped or replayed under another path.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

from .barrier import Barrier
from .errors import Conflict, InvalidRequest, NotFound
from .storage import Conn, Database

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.@=-]{1,128}$")
MAX_VALUE_BYTES = 512 * 1024


def normalize_path(path: str, *, allow_empty: bool = False) -> str:
    stripped = path.strip("/")
    if not stripped:
        if allow_empty:
            return ""
        raise InvalidRequest("secret path must not be empty")
    segments = stripped.split("/")
    for segment in segments:
        if segment in (".", "..") or not _SEGMENT_RE.match(segment):
            raise InvalidRequest(f"invalid path segment {segment!r}")
    if len(stripped) > 512:
        raise InvalidRequest("secret path too long")
    return stripped


class KVEngine:
    def __init__(self, db: Database, barrier: Barrier, clock: Callable[[], datetime]) -> None:
        self.db = db
        self.barrier = barrier
        self.clock = clock

    @staticmethod
    def _location(path: str, version: int) -> str:
        return f"kv/{path}/{version}"

    def exists(self, path: str) -> bool:
        path = normalize_path(path)
        with self.db.tx() as conn:
            return (
                conn.execute("SELECT 1 FROM sk_kv_meta WHERE path = %s", (path,)).fetchone()
                is not None
            )

    # -- data --------------------------------------------------------------
    def put(self, path: str, data: Any, cas: int | None = None) -> dict[str, Any]:
        path = normalize_path(path)
        if not isinstance(data, dict):
            raise InvalidRequest("data must be a JSON object")
        raw = json.dumps(data, separators=(",", ":")).encode()
        if len(raw) > MAX_VALUE_BYTES:
            raise InvalidRequest("secret value exceeds 512 KiB")
        if cas is not None and cas < 0:
            raise InvalidRequest("cas must be >= 0")
        keyring = self.barrier.keyring()
        now = self.clock()
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO sk_kv_meta (path, created_at, updated_at) VALUES (%s, %s, %s)"
                " ON CONFLICT (path) DO NOTHING",
                (path, now, now),
            )
            meta = conn.execute(
                "SELECT * FROM sk_kv_meta WHERE path = %s FOR UPDATE", (path,)
            ).fetchone()
            assert meta is not None
            if meta["cas_required"] and cas is None:
                raise InvalidRequest("check-and-set parameter required for this path")
            if cas is not None and cas != meta["current_version"]:
                raise Conflict(
                    f"check-and-set failed: expected version {cas},"
                    f" current is {meta['current_version']}"
                )
            version = meta["current_version"] + 1
            conn.execute(
                "INSERT INTO sk_kv_versions (path, version, ciphertext, created_at)"
                " VALUES (%s, %s, %s, %s)",
                (path, version, keyring.encrypt(self._location(path, version), raw), now),
            )
            conn.execute(
                "UPDATE sk_kv_meta SET current_version = %s, updated_at = %s WHERE path = %s",
                (version, now, path),
            )
            conn.execute(
                "DELETE FROM sk_kv_versions WHERE path = %s AND version <= %s",
                (path, version - meta["max_versions"]),
            )
        return {
            "version": version,
            "created_time": now.isoformat(),
            "deletion_time": None,
            "destroyed": False,
        }

    def get(self, path: str, version: int | None = None) -> dict[str, Any]:
        path = normalize_path(path)
        with self.db.tx() as conn:
            meta = conn.execute("SELECT * FROM sk_kv_meta WHERE path = %s", (path,)).fetchone()
            if meta is None or meta["current_version"] == 0:
                raise NotFound(f"no secret at {path!r}")
            wanted = version or meta["current_version"]
            row = conn.execute(
                "SELECT * FROM sk_kv_versions WHERE path = %s AND version = %s", (path, wanted)
            ).fetchone()
        if row is None:
            raise NotFound(f"version {wanted} of {path!r} does not exist or was pruned")
        metadata = _version_meta(row)
        if row["destroyed"]:
            raise NotFound(f"version {wanted} of {path!r} was destroyed")
        if row["deleted_at"] is not None:
            raise NotFound(f"version {wanted} of {path!r} is deleted")
        plaintext = self.barrier.keyring().decrypt(
            self._location(path, wanted), bytes(row["ciphertext"])
        )
        return {"data": json.loads(plaintext), "metadata": metadata}

    def delete_latest(self, path: str) -> None:
        path = normalize_path(path)
        with self.db.tx() as conn:
            meta = self._meta_for_update(conn, path)
            self._set_deleted(conn, path, [meta["current_version"]], True)

    def delete_versions(self, path: str, versions: list[int], deleted: bool) -> None:
        path = normalize_path(path)
        _check_versions(versions)
        with self.db.tx() as conn:
            self._meta_for_update(conn, path)
            self._set_deleted(conn, path, versions, deleted)

    def destroy_versions(self, path: str, versions: list[int]) -> None:
        path = normalize_path(path)
        _check_versions(versions)
        with self.db.tx() as conn:
            self._meta_for_update(conn, path)
            conn.execute(
                "UPDATE sk_kv_versions SET ciphertext = NULL, destroyed = true"
                " WHERE path = %s AND version = ANY(%s)",
                (path, versions),
            )

    def _set_deleted(self, conn: Conn, path: str, versions: list[int], deleted: bool) -> None:
        conn.execute(
            "UPDATE sk_kv_versions SET deleted_at = %s"
            " WHERE path = %s AND version = ANY(%s) AND NOT destroyed",
            (self.clock() if deleted else None, path, versions),
        )

    @staticmethod
    def _meta_for_update(conn: Conn, path: str) -> dict[str, Any]:
        meta = conn.execute(
            "SELECT * FROM sk_kv_meta WHERE path = %s FOR UPDATE", (path,)
        ).fetchone()
        if meta is None:
            raise NotFound(f"no secret at {path!r}")
        return meta

    # -- metadata ----------------------------------------------------------
    def read_metadata(self, path: str) -> dict[str, Any]:
        path = normalize_path(path)
        with self.db.tx() as conn:
            meta = conn.execute("SELECT * FROM sk_kv_meta WHERE path = %s", (path,)).fetchone()
            if meta is None:
                raise NotFound(f"no secret at {path!r}")
            rows = conn.execute(
                "SELECT version, created_at, deleted_at, destroyed FROM sk_kv_versions"
                " WHERE path = %s ORDER BY version",
                (path,),
            ).fetchall()
        return {
            "current_version": meta["current_version"],
            "oldest_version": rows[0]["version"] if rows else 0,
            "max_versions": meta["max_versions"],
            "cas_required": meta["cas_required"],
            "created_time": meta["created_at"].isoformat(),
            "updated_time": meta["updated_at"].isoformat(),
            "versions": {str(r["version"]): _version_meta(r) for r in rows},
        }

    def write_metadata(
        self, path: str, max_versions: int | None, cas_required: bool | None
    ) -> None:
        path = normalize_path(path)
        if max_versions is not None and not 1 <= max_versions <= 1000:
            raise InvalidRequest("max_versions must be between 1 and 1000")
        now = self.clock()
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO sk_kv_meta (path, created_at, updated_at) VALUES (%s, %s, %s)"
                " ON CONFLICT (path) DO NOTHING",
                (path, now, now),
            )
            meta = self._meta_for_update(conn, path)
            new_max = max_versions if max_versions is not None else meta["max_versions"]
            conn.execute(
                "UPDATE sk_kv_meta SET max_versions = %s, cas_required = %s, updated_at = %s"
                " WHERE path = %s",
                (
                    new_max,
                    cas_required if cas_required is not None else meta["cas_required"],
                    now,
                    path,
                ),
            )
            conn.execute(
                "DELETE FROM sk_kv_versions WHERE path = %s AND version <= %s",
                (path, meta["current_version"] - new_max),
            )

    def delete_metadata(self, path: str) -> None:
        path = normalize_path(path)
        with self.db.tx() as conn:
            conn.execute("DELETE FROM sk_kv_meta WHERE path = %s", (path,))

    def list(self, prefix: str) -> list[str]:
        prefix = normalize_path(prefix, allow_empty=True)
        like = (prefix + "/" if prefix else "").replace("\\", "\\\\").replace("%", "\\%")
        like = like.replace("_", "\\_")
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT path FROM sk_kv_meta WHERE path LIKE %s ORDER BY path", (like + "%",)
            ).fetchall()
        keys: list[str] = []
        offset = len(prefix) + 1 if prefix else 0
        for r in rows:
            rest = r["path"][offset:]
            head, sep, _ = rest.partition("/")
            key = head + ("/" if sep else "")
            if key and key not in keys:
                keys.append(key)
        if not keys:
            raise NotFound(f"nothing under {prefix or '/'!r}")
        return keys


def _check_versions(versions: list[int]) -> None:
    if not versions or any((not isinstance(v, int)) or v < 1 for v in versions):
        raise InvalidRequest("versions must be a non-empty list of positive integers")


def _version_meta(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": row["version"],
        "created_time": row["created_at"].isoformat(),
        "deletion_time": row["deleted_at"].isoformat() if row["deleted_at"] else None,
        "destroyed": row["destroyed"],
    }
