from __future__ import annotations

import threading
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.conftest import Harness

pytestmark = pytest.mark.integration


def test_health_reflects_lifecycle(uninitialized: tuple[Any, TestClient]) -> None:
    _, client = uninitialized
    assert client.get("/v1/sys/health").status_code == 501
    init = client.post("/v1/sys/init", json={"secret_shares": 5, "secret_threshold": 3}).json()
    assert len(init["keys"]) == 5 and init["root_token"].startswith("sk.")
    assert client.get("/v1/sys/health").status_code == 200

    headers = {"X-Sealkeep-Token": init["root_token"]}
    assert client.post("/v1/sys/seal", headers=headers).status_code == 204
    assert client.get("/v1/sys/health").status_code == 503
    sealed = client.get("/v1/secret/data/app", headers=headers)
    assert sealed.status_code == 503 and "sealed" in sealed.json()["errors"][0]

    for i, key in enumerate(init["keys"][2:]):
        status = client.post("/v1/sys/unseal", json={"key": key}).json()
        assert status["progress"] == (i + 1) % 3
    assert status["sealed"] is False
    assert client.get("/v1/auth/token/lookup-self", headers=headers).status_code == 200


def test_init_is_once_even_under_concurrency(uninitialized: tuple[Any, TestClient]) -> None:
    _, client = uninitialized
    codes: list[int] = []

    def attempt() -> None:
        codes.append(client.post("/v1/sys/init", json={}).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200] + [400] * 5


def test_state_survives_restart_with_new_process(h: Harness, db_url: str) -> None:
    from sealkeep.core import Core, Settings

    h.ok("POST", "secret/data/app/db", json={"data": {"password": "s3cret"}})
    other = Core(Settings(database_url=db_url, worker_enabled=False), clock=h.clock)
    try:
        assert other.barrier.sealed
        other.barrier.submit_share(h.keys[0])
        other.barrier.submit_share(h.keys[2])
        assert other.kv.get("app/db")["data"] == {"password": "s3cret"}
    finally:
        other.close()


def test_barrier_rotation_keeps_data_readable(h: Harness) -> None:
    h.ok("POST", "secret/data/a", json={"data": {"v": 1}})
    assert h.ok("POST", "sys/rotate")["term"] == 2
    h.ok("POST", "secret/data/b", json={"data": {"v": 2}})
    status = h.ok("GET", "sys/key-status")
    assert status["term"] == 2 and status["terms"] == [1, 2]
    h.ok("POST", "sys/seal")
    for key in h.keys[:2]:
        h.client.post("/v1/sys/unseal", json={"key": key})
    assert h.ok("GET", "secret/data/a")["data"]["data"] == {"v": 1}
    assert h.ok("GET", "secret/data/b")["data"]["data"] == {"v": 2}


def test_bad_unseal_key_is_rejected(h: Harness) -> None:
    h.ok("POST", "sys/seal")
    bad = h.client.post("/v1/sys/unseal", json={"key": "not base64!"})
    assert bad.status_code == 400
    assert h.client.post("/v1/sys/unseal", json={"key": h.keys[0]}).json()["progress"] == 1
    assert h.client.post("/v1/sys/unseal", json={"reset": True}).json()["progress"] == 0


def test_seal_requires_sudo(h: Harness) -> None:
    h.policy("ops", {"sys/seal": ["update"]})
    token = h.token(["ops"])
    assert h.call("POST", "sys/seal", token).status_code == 403
