from __future__ import annotations

import threading

import psycopg
import pytest

from tests.conftest import Harness

pytestmark = pytest.mark.integration


def test_versions_and_reads(h: Harness) -> None:
    assert h.ok("POST", "secret/data/app/db", json={"data": {"pw": "a"}})["data"]["version"] == 1
    assert h.ok("POST", "secret/data/app/db", json={"data": {"pw": "b"}})["data"]["version"] == 2
    latest = h.ok("GET", "secret/data/app/db")["data"]
    assert latest["data"] == {"pw": "b"} and latest["metadata"]["version"] == 2
    assert h.ok("GET", "secret/data/app/db", params={"version": 1})["data"]["data"] == {"pw": "a"}
    assert h.call("GET", "secret/data/app/missing").status_code == 404


def test_check_and_set(h: Harness) -> None:
    body = {"data": {"x": 1}, "options": {"cas": 0}}
    assert h.call("POST", "secret/data/cfg", json=body).status_code == 200
    again = h.call("POST", "secret/data/cfg", json=body)
    assert again.status_code == 409 and "check-and-set" in again.json()["errors"][0]
    ok = h.call("POST", "secret/data/cfg", json={"data": {"x": 2}, "options": {"cas": 1}})
    assert ok.status_code == 200

    h.ok("POST", "secret/metadata/cfg", json={"cas_required": True})
    assert h.call("POST", "secret/data/cfg", json={"data": {"x": 3}}).status_code == 400


def test_concurrent_cas_has_exactly_one_winner(h: Harness) -> None:
    h.ok("POST", "secret/data/race", json={"data": {"n": 0}})
    codes: list[int] = []

    def writer(i: int) -> None:
        body = {"data": {"n": i}, "options": {"cas": 1}}
        codes.append(h.call("POST", "secret/data/race", json=body).status_code)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200] + [409] * 7
    assert h.ok("GET", "secret/metadata/race")["data"]["current_version"] == 2


def test_soft_delete_undelete_destroy(h: Harness) -> None:
    for v in range(3):
        h.ok("POST", "secret/data/s", json={"data": {"v": v}})
    h.ok("DELETE", "secret/data/s")
    assert h.call("GET", "secret/data/s").status_code == 404
    h.ok("POST", "secret/undelete/s", json={"versions": [3]})
    assert h.ok("GET", "secret/data/s")["data"]["data"] == {"v": 2}
    h.ok("POST", "secret/destroy/s", json={"versions": [1]})
    gone = h.call("GET", "secret/data/s", params={"version": 1})
    assert gone.status_code == 404 and "destroyed" in gone.json()["errors"][0]
    h.ok("POST", "secret/undelete/s", json={"versions": [1]})  # destroyed stays destroyed
    assert h.call("GET", "secret/data/s", params={"version": 1}).status_code == 404
    meta = h.ok("GET", "secret/metadata/s")["data"]
    assert meta["versions"]["1"]["destroyed"] is True


def test_max_versions_prunes_oldest(h: Harness) -> None:
    h.ok("POST", "secret/metadata/p", json={"max_versions": 2})
    for v in range(5):
        h.ok("POST", "secret/data/p", json={"data": {"v": v}})
    meta = h.ok("GET", "secret/metadata/p")["data"]
    assert sorted(meta["versions"]) == ["4", "5"] and meta["oldest_version"] == 4


def test_list_returns_one_level(h: Harness) -> None:
    for path in ["app/db", "app/api/key", "app/api/cert", "web/tls", "app_x/y"]:
        h.ok("POST", f"secret/data/{path}", json={"data": {"k": "v"}})
    assert h.ok("GET", "secret/metadata")["data"]["keys"] == ["app/", "app_x/", "web/"]
    keys = h.ok("GET", "secret/metadata/app", params={"list": "true"})["data"]["keys"]
    assert keys == ["api/", "db"]  # app_x is not under app/ (LIKE wildcard escaped)


def test_row_swap_in_database_is_detected(h: Harness, db_url: str) -> None:
    h.ok("POST", "secret/data/a", json={"data": {"owner": "a"}})
    h.ok("POST", "secret/data/b", json={"data": {"owner": "b"}})
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute(
            "UPDATE sk_kv_versions SET ciphertext ="
            " (SELECT ciphertext FROM sk_kv_versions WHERE path = 'b') WHERE path = 'a'"
        )
    swapped = h.call("GET", "secret/data/a")
    assert swapped.status_code == 500 and "failed authentication" in swapped.json()["errors"][0]


def test_no_plaintext_at_rest(h: Harness, db_url: str) -> None:
    h.ok("POST", "secret/data/plain", json={"data": {"pw": "very-distinctive-value"}})
    with psycopg.connect(db_url) as conn:
        rows = conn.execute("SELECT ciphertext FROM sk_kv_versions").fetchall()
    assert all(b"very-distinctive-value" not in bytes(r[0]) for r in rows)


def test_validation_errors_are_400(h: Harness) -> None:
    assert h.call("POST", "secret/data/x", json={"nope": 1}).status_code == 400
    assert h.call("POST", "secret/data/a/%2e%2e/b", json={"data": {}}).status_code == 400
    assert h.call("POST", "secret/metadata/x", json={"max_versions": 0}).status_code == 400
