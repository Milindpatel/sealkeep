"""The encryption barrier: everything persisted crosses it.

Key hierarchy::

    unseal key (32B, never stored)  --Shamir-->  N shares held by operators
        |
        | AES-256-GCM, AAD "sealkeep/keyring/v1"
        v
    keyring (stored encrypted)  = { terms: [{term, key}], active_term, hmac_key }
        |
        | AES-256-GCM, AAD = storage location of the value
        v
    barrier ciphertext = 0x01 | term (u32 BE) | nonce (12B) | ciphertext+tag

Binding every ciphertext to its storage location through the AAD means a
database administrator who swaps two rows (say, version 3 of one secret into
version 1 of another) gets an authentication failure instead of a silently
wrong secret. Rotating the barrier adds a new term; old terms stay readable
so rotation is O(1) and data is rewritten lazily.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import shamir
from .errors import InvalidRequest, NotInitialized, Sealed, SealkeepError

_FORMAT_VERSION = 1
_HEADER = struct.Struct(">BI")
_NONCE_LEN = 12
_KEYRING_AAD = b"sealkeep/keyring/v1"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode(), validate=True)


class BarrierCorruption(SealkeepError):
    """A ciphertext failed authentication: tampering, row swap or wrong key."""

    status = 500


@dataclass
class Term:
    term: int
    key: bytes
    installed_at: str


@dataclass
class Keyring:
    terms: dict[int, Term]
    active_term: int
    hmac_key: bytes

    @classmethod
    def generate(cls, now: datetime) -> Keyring:
        first = Term(term=1, key=AESGCM.generate_key(bit_length=256), installed_at=now.isoformat())
        return cls(terms={1: first}, active_term=1, hmac_key=secrets.token_bytes(32))

    def rotate(self, now: datetime) -> Term:
        new_term = max(self.terms) + 1
        term = Term(new_term, AESGCM.generate_key(bit_length=256), now.isoformat())
        self.terms[new_term] = term
        self.active_term = new_term
        return term

    def to_json(self) -> bytes:
        return json.dumps(
            {
                "terms": [
                    {"term": t.term, "key": _b64(t.key), "installed_at": t.installed_at}
                    for t in sorted(self.terms.values(), key=lambda t: t.term)
                ],
                "active_term": self.active_term,
                "hmac_key": _b64(self.hmac_key),
            },
            sort_keys=True,
        ).encode()

    @classmethod
    def from_json(cls, raw: bytes) -> Keyring:
        doc = json.loads(raw)
        terms = {
            t["term"]: Term(t["term"], _unb64(t["key"]), t["installed_at"]) for t in doc["terms"]
        }
        return cls(terms=terms, active_term=doc["active_term"], hmac_key=_unb64(doc["hmac_key"]))

    # -- value encryption -------------------------------------------------
    def encrypt(self, location: str, plaintext: bytes) -> bytes:
        term = self.terms[self.active_term]
        nonce = secrets.token_bytes(_NONCE_LEN)
        sealed = AESGCM(term.key).encrypt(nonce, plaintext, _aad(location))
        return _HEADER.pack(_FORMAT_VERSION, term.term) + nonce + sealed

    def decrypt(self, location: str, blob: bytes) -> bytes:
        if len(blob) < _HEADER.size + _NONCE_LEN + 16:
            raise BarrierCorruption(f"ciphertext at {location!r} is truncated")
        version, term_id = _HEADER.unpack_from(blob)
        if version != _FORMAT_VERSION:
            raise BarrierCorruption(f"unknown barrier format {version} at {location!r}")
        term = self.terms.get(term_id)
        if term is None:
            raise BarrierCorruption(f"ciphertext at {location!r} uses unknown key term {term_id}")
        nonce = blob[_HEADER.size : _HEADER.size + _NONCE_LEN]
        try:
            return AESGCM(term.key).decrypt(
                nonce, blob[_HEADER.size + _NONCE_LEN :], _aad(location)
            )
        except InvalidTag as exc:
            raise BarrierCorruption(
                f"ciphertext at {location!r} failed authentication (tampered or moved)"
            ) from exc

    @staticmethod
    def term_of(blob: bytes) -> int:
        return int(_HEADER.unpack_from(blob)[1])

    def hmac(self, value: str) -> str:
        digest = hmac.new(self.hmac_key, value.encode(), hashlib.sha256).hexdigest()
        return f"hmac-sha256:{digest}"


def _aad(location: str) -> bytes:
    return b"sealkeep:" + location.encode()


def seal_keyring(unseal_key: bytes, keyring: Keyring) -> bytes:
    nonce = secrets.token_bytes(_NONCE_LEN)
    return nonce + AESGCM(unseal_key).encrypt(nonce, keyring.to_json(), _KEYRING_AAD)


def open_keyring(unseal_key: bytes, blob: bytes) -> Keyring:
    if len(unseal_key) != 32:
        raise InvalidTag()
    plaintext = AESGCM(unseal_key).decrypt(blob[:_NONCE_LEN], blob[_NONCE_LEN:], _KEYRING_AAD)
    return Keyring.from_json(plaintext)


@dataclass
class SealConfig:
    shares: int
    threshold: int
    sealed_keyring: bytes


@dataclass
class InitResult:
    keys: list[str]
    root_token: str = ""


@dataclass
class _Progress:
    parts: dict[int, bytes] = field(default_factory=dict)


class Barrier:
    """Seal/unseal state machine around a :class:`Keyring`.

    Persistence is injected (``load``/``store``) so this class stays pure and
    unit-testable; :mod:`sealkeep.storage` wires it to PostgreSQL.
    """

    def __init__(
        self,
        load: Callable[[], SealConfig | None],
        store_new: Callable[[SealConfig], bool],
        update_keyring: Callable[[bytes], None],
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._load = load
        self._store_new = store_new
        self._update_keyring = update_keyring
        self._clock = clock
        self._lock = threading.RLock()
        self._keyring: Keyring | None = None
        self._unseal_key: bytes | None = None
        self._progress = _Progress()

    # -- state -----------------------------------------------------------
    @property
    def sealed(self) -> bool:
        return self._keyring is None

    def keyring(self) -> Keyring:
        keyring = self._keyring
        if keyring is None:
            raise Sealed()
        return keyring

    def status(self) -> dict[str, object]:
        config = self._load()
        with self._lock:
            return {
                "initialized": config is not None,
                "sealed": self._keyring is None,
                "t": config.threshold if config else 0,
                "n": config.shares if config else 0,
                "progress": len(self._progress.parts),
                "active_term": self._keyring.active_term if self._keyring else None,
            }

    # -- lifecycle -------------------------------------------------------
    def initialize(self, shares: int, threshold: int) -> InitResult:
        if not 1 <= threshold <= shares <= 32:
            raise InvalidRequest("require 1 <= secret_threshold <= secret_shares <= 32")
        with self._lock:
            if self._load() is not None:
                raise InvalidRequest("sealkeep is already initialized")
            unseal_key = AESGCM.generate_key(bit_length=256)
            keyring = Keyring.generate(self._clock())
            config = SealConfig(shares, threshold, seal_keyring(unseal_key, keyring))
            if not self._store_new(config):
                raise InvalidRequest("sealkeep is already initialized")
            parts = shamir.split(unseal_key, shares, threshold)
            # Initialization leaves the barrier unsealed so the caller can bootstrap.
            self._keyring = keyring
            self._unseal_key = unseal_key
            self._progress = _Progress()
            return InitResult(keys=[_b64(p) for p in parts])

    def submit_share(self, share_b64: str) -> dict[str, object]:
        config = self._load()
        if config is None:
            raise NotInitialized()
        try:
            share = _unb64(share_b64)
        except ValueError as exc:
            raise InvalidRequest("unseal key is not valid base64") from exc
        if len(share) != 33:
            raise InvalidRequest("unseal key has the wrong length")
        with self._lock:
            if self._keyring is not None:
                return self.status()
            existing = self._progress.parts.get(share[0])
            if existing is not None and existing != share:
                self._progress = _Progress()
                raise InvalidRequest("conflicting unseal key for the same share; progress reset")
            self._progress.parts[share[0]] = share
            if len(self._progress.parts) < config.threshold:
                return self.status()
            parts = list(self._progress.parts.values())
            self._progress = _Progress()
            candidate = shamir.combine(parts)
            try:
                keyring = open_keyring(candidate, config.sealed_keyring)
            except InvalidTag as exc:
                raise InvalidRequest(
                    "unseal failed: the combined key does not open the keyring; progress reset"
                ) from exc
            self._keyring = keyring
            self._unseal_key = candidate
        return self.status()

    def reset_progress(self) -> None:
        with self._lock:
            self._progress = _Progress()

    def seal(self) -> None:
        with self._lock:
            self._keyring = None
            self._unseal_key = None
            self._progress = _Progress()

    def rotate(self) -> Term:
        with self._lock:
            keyring = self.keyring()
            unseal_key = self._unseal_key
            assert unseal_key is not None
            rotated = Keyring.from_json(keyring.to_json())
            term = rotated.rotate(self._clock())
            self._update_keyring(seal_keyring(unseal_key, rotated))
            self._keyring = rotated
            return term

    def reload(self) -> None:
        """Pick up a keyring rotated by another replica (same unseal key)."""
        with self._lock:
            config = self._load()
            if config is None or self._unseal_key is None:
                return
            self._keyring = open_keyring(self._unseal_key, config.sealed_keyring)
