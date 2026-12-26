from __future__ import annotations

import pytest

from tests.conftest import Harness

pytestmark = pytest.mark.integration


def test_policy_enforcement_end_to_end(h: Harness) -> None:
    h.policy(
        "app",
        {
            "secret/data/app/*": ["create", "read", "update"],
            "secret/data/app/admin": ["deny"],
        },
    )
    token = h.token(["app"])
    assert h.call("POST", "secret/data/app/db", token, json={"data": {"a": 1}}).status_code == 200
    assert h.call("GET", "secret/data/app/db", token).status_code == 200
    assert h.call("POST", "secret/data/app/admin", token, json={"data": {}}).status_code == 403
    assert h.call("GET", "secret/data/web/x", token).status_code == 403
    assert h.call("DELETE", "secret/data/app/db", token).status_code == 403
    caps = h.ok(
        "POST",
        "sys/capabilities-self",
        token,
        json={"paths": ["secret/data/app/db", "secret/data/app/admin"]},
    )["data"]
    assert caps == {
        "secret/data/app/db": ["create", "read", "update"],
        "secret/data/app/admin": ["deny"],
    }


def test_create_vs_update_capability(h: Harness) -> None:
    h.policy("writer", {"secret/data/w/*": ["create", "read"]})
    token = h.token(["writer"])
    assert h.call("POST", "secret/data/w/new", token, json={"data": {"v": 1}}).status_code == 200
    # Path now exists: overwriting needs "update".
    assert h.call("POST", "secret/data/w/new", token, json={"data": {"v": 2}}).status_code == 403


def test_missing_and_invalid_tokens(h: Harness) -> None:
    assert h.client.get("/v1/secret/data/x").status_code == 403
    assert h.call("GET", "secret/data/x", "sk.bogus").status_code == 403
    assert h.call("GET", "secret/data/x", "nope").status_code == 403


def test_child_token_policies_must_be_subset(h: Harness) -> None:
    h.policy("a", {"secret/data/a/*": ["read"]})
    h.policy("b", {"secret/data/b/*": ["read"]})
    h.policy("minter", {"auth/token/create": ["update"]})
    parent = h.token(["a", "minter"])
    ok = h.call("POST", "auth/token/create", parent, json={"policies": ["a"]})
    assert ok.status_code == 200 and ok.json()["auth"]["policies"] == ["a", "default"]
    denied = h.call("POST", "auth/token/create", parent, json={"policies": ["b"]})
    assert denied.status_code == 403
    root_attempt = h.call("POST", "auth/token/create", parent, json={"policies": ["root"]})
    assert root_attempt.status_code == 403


def test_ttl_expiry_cascades_to_children(h: Harness) -> None:
    h.policy("minter", {"auth/token/create": ["update"]})
    parent = h.token(["minter"], ttl=600)
    child = h.call("POST", "auth/token/create", parent, json={"ttl": 3600}).json()["auth"]
    assert child["lease_duration"] == 600  # capped by parent's remaining TTL
    h.clock.advance(300)
    assert h.call("GET", "auth/token/lookup-self", child["client_token"]).status_code == 200
    h.clock.advance(301)
    assert h.call("GET", "auth/token/lookup-self", child["client_token"]).status_code == 403
    assert h.call("GET", "auth/token/lookup-self", parent).status_code == 403


def test_renew_self_is_capped_by_parent(h: Harness) -> None:
    h.policy("minter", {"auth/token/create": ["update"]})
    parent = h.token(["minter"], ttl=1000)
    child = h.call("POST", "auth/token/create", parent, json={"ttl": 100}).json()["auth"]
    renewed = h.ok(
        "POST", "auth/token/renew-self", child["client_token"], json={"increment": 5000}
    )["data"]
    assert renewed["ttl"] == 1000


def test_num_uses_limits_requests(h: Harness) -> None:
    token = h.token(["default"], num_uses=2)
    assert h.call("GET", "auth/token/lookup-self", token).status_code == 200
    assert h.call("GET", "auth/token/lookup-self", token).status_code == 200
    assert h.call("GET", "auth/token/lookup-self", token).status_code == 403


def test_revoke_accessor_revokes_tree(h: Harness) -> None:
    h.policy("minter", {"auth/token/create": ["update"]})
    parent = h.ok("POST", "auth/token/create", json={"policies": ["minter"]})["auth"]
    child = h.call("POST", "auth/token/create", parent["client_token"], json={}).json()["auth"]
    h.ok("POST", "auth/token/revoke-accessor", json={"accessor": parent["accessor"]})
    assert h.call("GET", "auth/token/lookup-self", child["client_token"]).status_code == 403


def test_orphan_requires_sudo(h: Harness) -> None:
    h.policy("minter", {"auth/token/create": ["update"]})
    parent = h.token(["minter"])
    assert h.call("POST", "auth/token/create", parent, json={"no_parent": True}).status_code == 403


def test_policy_crud(h: Harness) -> None:
    h.policy("tmp", {"secret/data/*": ["read"]})
    assert "tmp" in h.ok("GET", "sys/policies/acl")["data"]["keys"]
    assert h.ok("GET", "sys/policies/acl/tmp")["data"]["policy"]["path"]
    bad = h.call(
        "PUT",
        "sys/policies/acl/bad",
        json={"policy": {"path": {"x/*/y": {"capabilities": ["read"]}}}},
    )
    assert bad.status_code == 400
    assert h.call("DELETE", "sys/policies/acl/default").status_code == 400
    h.ok("DELETE", "sys/policies/acl/tmp")
    assert h.call("GET", "sys/policies/acl/tmp").status_code == 404
