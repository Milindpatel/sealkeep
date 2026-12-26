from __future__ import annotations

import psycopg
import pytest

from tests.conftest import Harness

pytestmark = pytest.mark.integration

CREATE = [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'",
    'GRANT pg_read_all_data TO "{{name}}"',
]


def role_exists(db_url: str, name: str) -> bool:
    with psycopg.connect(db_url) as conn:
        return (
            conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (name,)).fetchone()
            is not None
        )


@pytest.fixture
def dbh(h: Harness, db_url: str) -> Harness:
    h.ok("POST", "database/config", json={"connection_url": db_url})
    h.ok(
        "POST",
        "database/roles/readonly",
        json={"creation_statements": CREATE, "default_ttl": 300, "max_ttl": 900},
    )
    return h


def test_config_is_redacted(h: Harness) -> None:
    url = "postgresql://user:hunter2@localhost:5432/x"
    h.ok("POST", "database/config", json={"connection_url": url, "verify_connection": False})
    assert "hunter2" not in h.ok("GET", "database/config")["data"]["connection_url"]


def test_creds_create_real_role_and_revoke_drops_it(dbh: Harness, db_url: str) -> None:
    creds = dbh.ok("GET", "database/creds/readonly")
    username = creds["data"]["username"]
    assert creds["lease_duration"] == 300 and creds["lease_id"].startswith(
        "database/creds/readonly/"
    )
    assert role_exists(db_url, username)
    with psycopg.connect(db_url) as conn:
        valid_until = conn.execute(
            "SELECT rolvaliduntil FROM pg_roles WHERE rolname = %s", (username,)
        ).fetchone()
    assert valid_until is not None and valid_until[0] is not None

    dbh.ok("POST", "sys/leases/revoke", json={"lease_id": creds["lease_id"]})
    assert not role_exists(db_url, username)
    assert (
        dbh.call("POST", "sys/leases/lookup", json={"lease_id": creds["lease_id"]}).status_code
        == 404
    )


def test_expiry_worker_reaps_due_leases(dbh: Harness, db_url: str) -> None:
    a = dbh.ok("GET", "database/creds/readonly")
    dbh.clock.advance(301)
    b = dbh.ok("GET", "database/creds/readonly")  # issued later, not yet due
    done = dbh.core.tick()
    assert done["leases"] == 1
    assert not role_exists(db_url, a["data"]["username"])
    assert role_exists(db_url, b["data"]["username"])


def test_renew_is_capped_by_max_ttl(dbh: Harness) -> None:
    creds = dbh.ok("GET", "database/creds/readonly")
    dbh.clock.advance(200)
    renewed = dbh.ok(
        "POST", "sys/leases/renew", json={"lease_id": creds["lease_id"], "increment": 10_000}
    )
    assert renewed["lease_duration"] == 700  # 900 max_ttl - 200 elapsed


def test_revoking_token_revokes_its_leases(dbh: Harness, db_url: str) -> None:
    dbh.policy("dbuser", {"database/creds/readonly": ["read"]})
    token = dbh.token(["dbuser"])
    creds = dbh.ok("GET", "database/creds/readonly", token)
    dbh.ok("POST", "auth/token/revoke-self", token)
    dbh.core.tick()
    assert not role_exists(db_url, creds["data"]["username"])


def test_revoke_prefix_needs_sudo_and_revokes_all(dbh: Harness, db_url: str) -> None:
    users = [dbh.ok("GET", "database/creds/readonly")["data"]["username"] for _ in range(3)]
    dbh.policy("half", {"sys/leases/revoke-prefix/*": ["update"]})
    limited = dbh.token(["half"])
    assert (
        dbh.call("POST", "sys/leases/revoke-prefix/database/creds/readonly", limited).status_code
        == 403
    )
    out = dbh.ok("POST", "sys/leases/revoke-prefix/database/creds/readonly")
    assert out["data"]["revoked"] == 3
    assert not any(role_exists(db_url, u) for u in users)


def test_failing_revocation_backs_off_then_goes_irrevocable(dbh: Harness) -> None:
    from sealkeep.leases import MAX_ATTEMPTS

    dbh.ok(
        "POST",
        "database/roles/brittle",
        json={
            "creation_statements": CREATE,
            "revocation_statements": ['DROP ROLE "{{name}}_does_not_exist"'],
            "default_ttl": 60,
            "max_ttl": 60,
        },
    )
    creds = dbh.ok("GET", "database/creds/brittle")
    dbh.clock.advance(61)
    for attempt in range(1, MAX_ATTEMPTS + 1):
        assert dbh.core.tick()["leases"] == 1
        lease = dbh.ok("POST", "sys/leases/lookup", json={"lease_id": creds["lease_id"]})["data"]
        assert lease["attempts"] == attempt and lease["last_error"]
        assert dbh.core.tick()["leases"] == 0  # backoff: not retried immediately
        dbh.clock.advance(601)
    assert lease["state"] == "irrevocable"
    listed = dbh.ok("GET", "sys/leases", params={"state": "irrevocable"})["data"]["leases"]
    assert [x["id"] for x in listed] == [creds["lease_id"]]
    removed = dbh.ok("POST", "sys/leases/revoke-force/database/creds/brittle")["data"]
    assert removed["removed"] == 1


def test_unknown_placeholder_rejected_at_role_write(h: Harness) -> None:
    bad = h.call(
        "POST", "database/roles/bad", json={"creation_statements": ["CREATE ROLE {{username}}"]}
    )
    assert bad.status_code == 400
