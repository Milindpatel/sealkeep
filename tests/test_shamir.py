import itertools
import random
import secrets

import pytest

from sealkeep import shamir


def test_field_tables_are_a_bijection() -> None:
    for a in range(1, 256):
        assert shamir.gf_div(shamir.gf_mul(a, 7), 7) == a
        assert shamir.gf_mul(a, shamir.gf_div(1, a)) == 1


def test_known_multiplication() -> None:
    # Worked example from FIPS-197 §4.2: {57} • {83} = {c1}
    assert shamir.gf_mul(0x57, 0x83) == 0xC1


@pytest.mark.parametrize(("n", "k"), [(1, 1), (3, 2), (5, 3), (10, 10)])
def test_every_threshold_subset_recovers(n: int, k: int) -> None:
    secret = secrets.token_bytes(32)
    parts = shamir.split(secret, n, k)
    assert len(parts) == n and len({p[0] for p in parts}) == n
    for subset in itertools.combinations(parts, k):
        assert shamir.combine(list(subset)) == secret


def test_below_threshold_does_not_recover() -> None:
    secret = secrets.token_bytes(32)
    parts = shamir.split(secret, 5, 3)
    assert shamir.combine(parts[:2]) != secret


def test_randomized_roundtrip() -> None:
    rng = random.Random(7)
    for _ in range(50):
        n = rng.randint(1, 12)
        k = rng.randint(1, n)
        secret = secrets.token_bytes(rng.randint(1, 64))
        parts = shamir.split(secret, n, k)
        rng.shuffle(parts)
        assert shamir.combine(parts[:k]) == secret


def test_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        shamir.split(b"", 3, 2)
    with pytest.raises(ValueError):
        shamir.split(b"x", 2, 3)
    parts = shamir.split(b"secret", 3, 2)
    with pytest.raises(ValueError, match="duplicate"):
        shamir.combine([parts[0], parts[0]])
    with pytest.raises(ValueError, match="lengths"):
        shamir.combine([parts[0], parts[1][:-1]])
