from __future__ import annotations

import json

import psycopg
import pytest

from tests.conftest import Harness

pytestmark = pytest.mark.integration


def test_requests_are_chained_and_secrets_hmacd(h: Harness, db_url: str) -> None:
    h.ok("POST", "secret/data/app", json={"data": {"password": "hunter2"}, "options": {"cas": 0}})
    verify = h.ok("GET", "sys/audit/verify")["data"]
    assert verify["ok"] is True and verify["checked"] >= 4

    with psycopg.connect(db_url) as conn:
        dump = json.dumps([r[0] for r in conn.execute("SELECT entry FROM sk_audit_log")])
    assert "hunter2" not in dump and h.root_token not in dump
    assert h.keys[0] not in dump

    entries = h.ok("GET", "sys/audit/tail", params={"limit": 20})["data"]["entries"]
    write = next(e for e in entries if e.get("path") == "/v1/secret/data/app")
    assert write["body"]["options"]["cas"] == 0  # allow-listed, non-secret
    assert write["body"]["data"]["password"].startswith("hmac-sha256:")
    token_hash = h.ok("POST", "sys/audit-hash", json={"input": h.root_token})["data"]["hash"]
    assert write["token"] == token_hash


def test_tampering_is_detected(h: Harness, db_url: str) -> None:
    for i in range(3):
        h.ok("POST", f"secret/data/t{i}", json={"data": {"i": i}})
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute(
            "UPDATE sk_audit_log SET entry = jsonb_set(entry, '{path}', '\"/v1/x\"') WHERE seq = 3"
        )
    result = h.ok("GET", "sys/audit/verify")["data"]
    assert result["ok"] is False and result["first_bad_seq"] == 3


def test_deleted_entry_is_detected(h: Harness, db_url: str) -> None:
    for i in range(3):
        h.ok("POST", f"secret/data/d{i}", json={"data": {"i": i}})
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("DELETE FROM sk_audit_log WHERE seq = 2")
    result = h.ok("GET", "sys/audit/verify")["data"]
    assert result["ok"] is False and result["first_bad_seq"] == 2 and "gap" in result["reason"]


def test_requests_fail_closed_when_audit_is_unwritable(h: Harness, db_url: str) -> None:
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("ALTER TABLE sk_audit_log ADD CONSTRAINT sk_block CHECK (seq < 0) NOT VALID")
    response = h.call("POST", "secret/data/blocked", json={"data": {"x": 1}})
    assert response.status_code == 503 and "audit" in response.json()["errors"][0]
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("ALTER TABLE sk_audit_log DROP CONSTRAINT sk_block")
    assert h.call("GET", "secret/data/blocked").status_code == 404  # write never happened


def test_audit_requires_sudo(h: Harness) -> None:
    h.policy("auditor", {"sys/audit/verify": ["read"]})
    assert h.call("GET", "sys/audit/verify", h.token(["auditor"])).status_code == 403
