import pytest

from sealkeep.errors import InvalidRequest
from sealkeep.policy import ACL, compile_pattern, parse_policy


def acl(*docs: dict[str, list[str]]) -> ACL:
    return ACL(
        [parse_policy({"path": {p: {"capabilities": c} for p, c in d.items()}}) for d in docs]
    )


def test_exact_beats_glob_and_specific_deny_wins() -> None:
    a = acl({"secret/data/app/*": ["read", "list"], "secret/data/app/admin": ["deny"]})
    assert a.allowed("secret/data/app/db", "read")
    assert not a.allowed("secret/data/app/admin", "read")
    assert a.allowed("secret/data/app/admin/sub", "read")  # deny was exact, not a glob
    assert not a.allowed("secret/data/other", "read")


def test_more_specific_allow_overrides_broad_deny() -> None:
    a = acl({"secret/*": ["deny"], "secret/data/public/*": ["read"]})
    assert a.allowed("secret/data/public/x", "read")
    assert not a.allowed("secret/data/private/x", "read")


def test_plus_matches_exactly_one_segment() -> None:
    a = acl({"secret/data/+/shared": ["read"]})
    assert a.allowed("secret/data/team-a/shared", "read")
    assert not a.allowed("secret/data/a/b/shared", "read")
    assert not a.allowed("secret/data//shared", "read")


def test_later_wildcard_is_more_specific() -> None:
    a = acl({"secret/+/app/*": ["read"], "secret/data/*": ["deny"]})
    # "secret/data/*" has its first wildcard later than "secret/+/app/*".
    assert not a.allowed("secret/data/app/x", "read")


def test_policies_merge_with_deny_absorbing() -> None:
    a = acl({"transit/encrypt/k": ["update"]}, {"transit/encrypt/k": ["deny"]})
    assert not a.allowed("transit/encrypt/k", "update")
    b = acl({"kv/x": ["read"]}, {"kv/x": ["update"]})
    assert b.allowed("kv/x", "read") and b.allowed("kv/x", "update")


def test_sudo_is_required_separately() -> None:
    a = acl({"sys/seal": ["update"]}, {"sys/rotate": ["update", "sudo"]})
    assert not a.allowed("sys/seal", "update", sudo=True)
    assert a.allowed("sys/rotate", "update", sudo=True)


def test_root_allows_everything() -> None:
    assert ACL([], root=True).allowed("anything/at/all", "delete", sudo=True)


def test_capabilities_report() -> None:
    a = acl({"secret/data/*": ["read", "list"]})
    assert a.capabilities("secret/data/x") == ["list", "read"]
    assert a.capabilities("nope") == ["deny"]


@pytest.mark.parametrize("bad", ["secret/*/x", "secret/a+b", "/abs", ""])
def test_invalid_patterns(bad: str) -> None:
    with pytest.raises(InvalidRequest):
        compile_pattern(bad)


def test_unknown_capability_rejected() -> None:
    with pytest.raises(InvalidRequest, match="unknown capabilities"):
        parse_policy({"path": {"x": {"capabilities": ["write"]}}})
