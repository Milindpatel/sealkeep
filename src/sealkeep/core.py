"""Composition root: wires storage, barrier and engines together."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .audit import AuditLog
from .barrier import Barrier
from .database import DatabaseEngine
from .errors import Sealed
from .kv import KVEngine
from .leases import LeaseManager
from .policy_store import PolicyStore
from .storage import Database
from .tokens import TokenStore
from .transit import TransitEngine

log = logging.getLogger("sealkeep")


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class Settings:
    database_url: str
    worker_interval: float = 5.0
    worker_enabled: bool = True


class Core:
    def __init__(self, settings: Settings, clock: Callable[[], datetime] = utcnow) -> None:
        self.settings = settings
        self.clock = clock
        self.db = Database(settings.database_url)
        self.db.migrate()
        self.barrier: Barrier = self.db.make_barrier(clock=clock)
        self.tokens = TokenStore(self.db, self.barrier, clock)
        self.policies = PolicyStore(self.db)
        self.kv = KVEngine(self.db, self.barrier, clock)
        self.transit = TransitEngine(self.db, self.barrier, clock)
        self.leases = LeaseManager(self.db, clock)
        self.database = DatabaseEngine(self.db, self.barrier, clock)
        self.leases.register("database", self.database)
        self.audit = AuditLog(self.db, self.barrier, clock)
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None

    def initialize(self, shares: int, threshold: int) -> dict[str, Any]:
        result = self.barrier.initialize(shares, threshold)
        root_token = self.tokens.bootstrap()
        return {"keys": result.keys, "root_token": root_token}

    # -- background maintenance ---------------------------------------------
    def tick(self) -> dict[str, int]:
        """One maintenance pass: revoke due leases and expired tokens (no-op while sealed)."""
        if self.barrier.sealed:
            return {"leases": 0, "tokens": 0}
        try:
            tokens = self.tokens.reap_expired()
            leases = 0
            while True:
                n = self.leases.reap_due()
                leases += n
                if n == 0:
                    break
            return {"leases": leases, "tokens": tokens}
        except Sealed:
            return {"leases": 0, "tokens": 0}

    def start_worker(self) -> None:
        if not self.settings.worker_enabled or self._worker is not None:
            return

        def loop() -> None:
            while not self._stop.wait(self.settings.worker_interval):
                try:
                    done = self.tick()
                    if any(done.values()):
                        log.info("maintenance: %s", done)
                except Exception:
                    log.exception("maintenance pass failed")

        self._worker = threading.Thread(target=loop, name="sealkeep-maintenance", daemon=True)
        self._worker.start()

    def close(self) -> None:
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout=5)
        self.db.close()
