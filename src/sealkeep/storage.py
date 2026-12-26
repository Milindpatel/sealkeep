"""PostgreSQL access: connection pool, migrations and barrier persistence."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .barrier import Barrier, SealConfig, open_keyring

Conn = psycopg.Connection[dict[str, Any]]


class Database:
    def __init__(self, url: str, min_size: int = 1, max_size: int = 10) -> None:
        self.url = url
        self.pool = ConnectionPool(
            url,
            min_size=min_size,
            max_size=max_size,
            kwargs={"row_factory": dict_row, "autocommit": False},
            open=True,
        )

    def close(self) -> None:
        self.pool.close()

    @contextmanager
    def tx(self) -> Iterator[Conn]:
        """One transaction; commits on success, rolls back on any exception."""
        with self.pool.connection() as conn, conn.transaction():
            yield conn  # type: ignore[misc]

    def migrate(self) -> None:
        sql = resources.files("sealkeep").joinpath("schema.sql").read_text()
        with self.tx() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(7316001)")
            conn.execute(sql)  # type: ignore[call-overload]

    # -- barrier persistence ----------------------------------------------
    def load_seal_config(self) -> SealConfig | None:
        with self.tx() as conn:
            row = conn.execute(
                "SELECT shares, threshold, sealed_keyring FROM sk_seal_config WHERE id = 1"
            ).fetchone()
        if row is None:
            return None
        return SealConfig(row["shares"], row["threshold"], bytes(row["sealed_keyring"]))

    def store_new_seal_config(self, config: SealConfig) -> bool:
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT INTO sk_seal_config (id, shares, threshold, sealed_keyring)"
                " VALUES (1, %s, %s, %s) ON CONFLICT (id) DO NOTHING",
                (config.shares, config.threshold, config.sealed_keyring),
            )
            return cur.rowcount == 1

    def update_sealed_keyring(self, blob: bytes) -> None:
        with self.tx() as conn:
            conn.execute(
                "UPDATE sk_seal_config SET sealed_keyring = %s, updated_at = now() WHERE id = 1",
                (blob,),
            )

    def make_barrier(self, **kwargs: Any) -> Barrier:
        return Barrier(
            load=self.load_seal_config,
            store_new=self.store_new_seal_config,
            update_keyring=self.update_sealed_keyring,
            **kwargs,
        )


__all__ = ["Conn", "Database", "open_keyring"]
