import pytest

from sealkeep.audit import GENESIS, canonical, chain_hash
from sealkeep.database import DEFAULT_REVOCATION, redact_url, render
from sealkeep.errors import InvalidRequest
from sealkeep.kv import normalize_path
from sealkeep.leases import MAX_BACKOFF_SECONDS, backoff
from sealkeep.transit import parse_versioned


def test_render_substitutes_known_placeholders() -> None:
    out = render(DEFAULT_REVOCATION[-1], {"name": "sk_app_abc"})
    assert out == 'DROP ROLE IF EXISTS "sk_app_abc"'
    assert render(
        "{{ name }}/{{expiration}}", {"name": "a", "expiration": "2026-01-01 00:00:00+00"}
    )


def test_render_rejects_unknown_placeholder_and_unsafe_values() -> None:
    with pytest.raises(InvalidRequest):
        render("{{nope}}", {"name": "x"})
    with pytest.raises(ValueError):
        render("{{name}}", {"name": "x'; DROP TABLE t; --"})


def test_redact_url() -> None:
    assert redact_url("postgresql://u:hunter2@db:5432/app") == "postgresql://u:*****@db:5432/app"
    assert redact_url("postgresql://db/app") == "postgresql://db/app"


def test_chain_hash_depends_on_prev_and_content() -> None:
    entry = {"seq": 1, "path": "/v1/x"}
    assert canonical({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    h1 = chain_hash(GENESIS, entry)
    assert h1 != chain_hash(b"\x01" * 32, entry)
    assert h1 != chain_hash(GENESIS, {**entry, "path": "/v1/y"})


def test_backoff_grows_and_caps() -> None:
    assert backoff(1) == 5 and backoff(2) == 10 and backoff(3) == 20
    assert backoff(30) == MAX_BACKOFF_SECONDS


@pytest.mark.parametrize("bad", ["", "/", "a/../b", "a//b", "a/b c", "x" * 600])
def test_normalize_path_rejects(bad: str) -> None:
    with pytest.raises(InvalidRequest):
        normalize_path(bad)


def test_normalize_path_strips_slashes() -> None:
    assert normalize_path("/app/db/") == "app/db"


def test_parse_versioned() -> None:
    assert parse_versioned("sealkeep:v3:AAAA") == (3, b"\x00\x00\x00")
    with pytest.raises(InvalidRequest):
        parse_versioned("vault:v1:AAAA")
