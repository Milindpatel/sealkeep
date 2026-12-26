from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient

TEST_DB = os.environ.get("SEALKEEP_TEST_DATABASE_URL")


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _reset_database(url: str) -> None:
    with psycopg.connect(url, autocommit=True) as conn:
        tables = conn.execute(
            "SELECT tablename FROM pg_tables"
            " WHERE schemaname = 'public' AND tablename LIKE 'sk\\_%'"
        ).fetchall()
        for (table,) in tables:
            conn.execute(f'DROP TABLE IF EXISTS "{table}" CASCADE')  # type: ignore[call-overload]
        roles = conn.execute("SELECT rolname FROM pg_roles WHERE rolname LIKE 'sk\\_%'").fetchall()
        for (role,) in roles:
            conn.execute(f'DROP OWNED BY "{role}"')  # type: ignore[call-overload]
            conn.execute(f'DROP ROLE "{role}"')  # type: ignore[call-overload]


@dataclass
class Harness:
    core: Any
    client: TestClient
    clock: FakeClock
    keys: list[str]
    root_token: str

    def as_token(self, token: str) -> dict[str, str]:
        return {"X-Sealkeep-Token": token}

    def call(self, method: str, path: str, token: str | None = None, **kwargs: Any) -> Any:
        headers = self.as_token(token if token is not None else self.root_token)
        return self.client.request(method, "/v1/" + path, headers=headers, **kwargs)

    def ok(self, method: str, path: str, token: str | None = None, **kwargs: Any) -> Any:
        response = self.call(method, path, token, **kwargs)
        assert response.status_code < 300, (response.status_code, response.text)
        return response.json() if response.status_code != 204 else None

    def token(self, policies: list[str], **extra: Any) -> str:
        body = {"policies": policies, **extra}
        token: str = self.ok("POST", "auth/token/create", json=body)["auth"]["client_token"]
        return token

    def policy(self, name: str, paths: dict[str, list[str]]) -> None:
        body = {"policy": {"path": {p: {"capabilities": c} for p, c in paths.items()}}}
        self.ok("PUT", f"sys/policies/acl/{name}", json=body)


@pytest.fixture
def db_url() -> str:
    if not TEST_DB:
        pytest.skip("SEALKEEP_TEST_DATABASE_URL not set")
    return TEST_DB


@pytest.fixture
def raw_core(db_url: str) -> Iterator[tuple[Any, FakeClock]]:
    from sealkeep.core import Core, Settings

    _reset_database(db_url)
    clock = FakeClock()
    core = Core(Settings(database_url=db_url, worker_enabled=False), clock=clock)
    try:
        yield core, clock
    finally:
        core.close()


@pytest.fixture
def uninitialized(raw_core: tuple[Any, FakeClock]) -> Iterator[tuple[Any, TestClient]]:
    from sealkeep.api import create_app

    core, _ = raw_core
    with TestClient(create_app(core)) as client:
        yield core, client


@pytest.fixture
def h(raw_core: tuple[Any, FakeClock]) -> Iterator[Harness]:
    from sealkeep.api import create_app

    core, clock = raw_core
    with TestClient(create_app(core)) as client:
        init = client.post("/v1/sys/init", json={"secret_shares": 3, "secret_threshold": 2})
        assert init.status_code == 200, init.text
        body = init.json()
        yield Harness(core, client, clock, body["keys"], body["root_token"])
