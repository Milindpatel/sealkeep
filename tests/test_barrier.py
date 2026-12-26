"""Barrier tests against in-memory persistence (no database needed)."""

import pytest

from sealkeep.barrier import Barrier, BarrierCorruption, Keyring, SealConfig
from sealkeep.errors import InvalidRequest, NotInitialized, Sealed


class MemoryStore:
    def __init__(self) -> None:
        self.config: SealConfig | None = None

    def load(self) -> SealConfig | None:
        return self.config

    def store_new(self, config: SealConfig) -> bool:
        if self.config is not None:
            return False
        self.config = config
        return True

    def update(self, blob: bytes) -> None:
        assert self.config is not None
        self.config.sealed_keyring = blob


def make() -> tuple[Barrier, MemoryStore]:
    store = MemoryStore()
    return Barrier(store.load, store.store_new, store.update), store


def test_init_seal_unseal_cycle() -> None:
    barrier, _ = make()
    keys = barrier.initialize(5, 3).keys
    assert not barrier.sealed
    ciphertext = barrier.keyring().encrypt("kv/a/1", b"hello")
    barrier.seal()
    with pytest.raises(Sealed):
        barrier.keyring()
    assert barrier.submit_share(keys[4])["progress"] == 1
    assert barrier.submit_share(keys[4])["progress"] == 1  # duplicate share is idempotent
    assert barrier.submit_share(keys[0])["progress"] == 2
    status = barrier.submit_share(keys[2])
    assert status["sealed"] is False
    assert barrier.keyring().decrypt("kv/a/1", ciphertext) == b"hello"


def test_wrong_share_resets_progress() -> None:
    a, _ = make()
    b, _ = make()
    a_keys = a.initialize(3, 2).keys
    b_keys = b.initialize(3, 2).keys
    a.seal()
    a.submit_share(a_keys[0])
    # Either a conflicting share for the same x, or a combined key that cannot open the keyring.
    with pytest.raises(InvalidRequest):
        a.submit_share(b_keys[1])
    assert a.status()["progress"] == 0 and a.sealed


def test_double_init_and_uninitialized() -> None:
    barrier, _ = make()
    with pytest.raises(NotInitialized):
        barrier.submit_share("AA==")
    barrier.initialize(1, 1)
    with pytest.raises(InvalidRequest):
        barrier.initialize(1, 1)


def test_ciphertext_bound_to_location() -> None:
    keyring = Keyring.generate(__import__("datetime").datetime.now())
    blob = keyring.encrypt("kv/app/1", b"v1")
    with pytest.raises(BarrierCorruption, match="authentication"):
        keyring.decrypt("kv/other/1", blob)
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(BarrierCorruption):
        keyring.decrypt("kv/app/1", tampered)


def test_rotation_keeps_old_terms_readable() -> None:
    barrier, store = make()
    keys = barrier.initialize(1, 1).keys
    old = barrier.keyring().encrypt("x", b"old")
    term = barrier.rotate()
    assert term.term == 2
    new = barrier.keyring().encrypt("x", b"new")
    assert Keyring.term_of(old) == 1 and Keyring.term_of(new) == 2
    barrier.seal()
    barrier.submit_share(keys[0])  # persisted rotated keyring opens with the same key
    assert barrier.keyring().decrypt("x", old) == b"old"
    assert barrier.keyring().decrypt("x", new) == b"new"
    assert store.config is not None


def test_hmac_is_stable_and_keyed() -> None:
    barrier, _ = make()
    barrier.initialize(1, 1)
    k = barrier.keyring()
    assert k.hmac("token") == k.hmac("token")
    other, _ = make()
    other.initialize(1, 1)
    assert other.keyring().hmac("token") != k.hmac("token")
