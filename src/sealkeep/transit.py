"""Transit: encryption, signing and envelope data keys as a service.

Applications never see key material. Keys are versioned; ``rotate`` adds a
version used for all new ciphertexts while older versions keep decrypting
until ``min_decryption_version`` retires them. ``rewrap`` upgrades a
ciphertext to the latest version without exposing the plaintext to the caller.

Ciphertext / signature format: ``sealkeep:v<version>:<base64>``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .barrier import Barrier
from .errors import Conflict, InvalidRequest, NotFound
from .storage import Conn, Database

KEY_TYPES = ("aes256-gcm96", "ed25519")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_CT_RE = re.compile(r"^sealkeep:v(\d+):([A-Za-z0-9+/=]+)$")


def _b64d(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidRequest(f"{field} must be base64") from exc


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def parse_versioned(value: str, kind: str = "ciphertext") -> tuple[int, bytes]:
    match = _CT_RE.match(value or "")
    if not match:
        raise InvalidRequest(f"invalid {kind} format; expected sealkeep:v<n>:<base64>")
    return int(match.group(1)), _b64d(match.group(2), kind)


@dataclass
class TransitKey:
    name: str
    key_type: str
    latest_version: int
    min_decryption_version: int
    deletion_allowed: bool
    versions: dict[int, bytes]
    created_at: datetime
    updated_at: datetime

    def public(self) -> dict[str, Any]:
        info: dict[str, Any] = {
            "name": self.name,
            "type": self.key_type,
            "latest_version": self.latest_version,
            "min_decryption_version": self.min_decryption_version,
            "deletion_allowed": self.deletion_allowed,
            "supports_encryption": self.key_type == "aes256-gcm96",
            "supports_signing": self.key_type == "ed25519",
            "created_time": self.created_at.isoformat(),
            "updated_time": self.updated_at.isoformat(),
        }
        if self.key_type == "ed25519":
            info["public_keys"] = {
                str(v): _b64e(
                    Ed25519PrivateKey.from_private_bytes(k)
                    .public_key()
                    .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                )
                for v, k in sorted(self.versions.items())
            }
        return info

    def key_for_decrypt(self, version: int) -> bytes:
        if version < self.min_decryption_version:
            raise InvalidRequest(
                f"key version {version} is below min_decryption_version"
                f" {self.min_decryption_version}"
            )
        key = self.versions.get(version)
        if key is None:
            raise InvalidRequest(f"key version {version} does not exist")
        return key


def _new_material(key_type: str) -> bytes:
    if key_type == "aes256-gcm96":
        return AESGCM.generate_key(bit_length=256)
    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )


class TransitEngine:
    def __init__(self, db: Database, barrier: Barrier, clock: Callable[[], datetime]) -> None:
        self.db = db
        self.barrier = barrier
        self.clock = clock

    # -- storage helpers -----------------------------------------------------
    @staticmethod
    def _location(name: str) -> str:
        return f"transit/{name}"

    def _seal_versions(self, name: str, versions: dict[int, bytes]) -> bytes:
        doc = json.dumps({str(v): _b64e(k) for v, k in versions.items()}).encode()
        return self.barrier.keyring().encrypt(self._location(name), doc)

    def _load(self, conn: Conn, name: str, *, for_update: bool = False) -> TransitKey:
        row = conn.execute(
            "SELECT * FROM sk_transit_keys WHERE name = %s" + (" FOR UPDATE" if for_update else ""),
            (name,),
        ).fetchone()
        if row is None:
            raise NotFound(f"no transit key named {name!r}")
        doc = json.loads(
            self.barrier.keyring().decrypt(self._location(name), bytes(row["material"]))
        )
        return TransitKey(
            name=name,
            key_type=row["key_type"],
            latest_version=row["latest_version"],
            min_decryption_version=row["min_decryption_version"],
            deletion_allowed=row["deletion_allowed"],
            versions={int(v): base64.b64decode(k) for v, k in doc.items()},
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def get(self, name: str) -> TransitKey:
        with self.db.tx() as conn:
            return self._load(conn, name)

    # -- key management --------------------------------------------------------
    def create(self, name: str, key_type: str = "aes256-gcm96") -> TransitKey:
        if not _NAME_RE.match(name):
            raise InvalidRequest("invalid key name")
        if key_type not in KEY_TYPES:
            raise InvalidRequest(f"type must be one of {', '.join(KEY_TYPES)}")
        now = self.clock()
        with self.db.tx() as conn:
            cur = conn.execute(
                "INSERT INTO sk_transit_keys (name, key_type, latest_version, material,"
                " created_at, updated_at) VALUES (%s, %s, 1, %s, %s, %s)"
                " ON CONFLICT (name) DO NOTHING",
                (name, key_type, self._seal_versions(name, {1: _new_material(key_type)}), now, now),
            )
            if cur.rowcount == 0:
                raise Conflict(f"transit key {name!r} already exists")
            return self._load(conn, name)

    def names(self) -> list[str]:
        with self.db.tx() as conn:
            rows = conn.execute("SELECT name FROM sk_transit_keys ORDER BY name").fetchall()
        return [r["name"] for r in rows]

    def rotate(self, name: str) -> TransitKey:
        with self.db.tx() as conn:
            key = self._load(conn, name, for_update=True)
            new_version = key.latest_version + 1
            key.versions[new_version] = _new_material(key.key_type)
            conn.execute(
                "UPDATE sk_transit_keys SET latest_version = %s, material = %s, updated_at = %s"
                " WHERE name = %s",
                (new_version, self._seal_versions(name, key.versions), self.clock(), name),
            )
            return self._load(conn, name)

    def configure(
        self, name: str, min_decryption_version: int | None, deletion_allowed: bool | None
    ) -> TransitKey:
        with self.db.tx() as conn:
            key = self._load(conn, name, for_update=True)
            mdv = key.min_decryption_version
            if min_decryption_version is not None:
                if not 1 <= min_decryption_version <= key.latest_version:
                    raise InvalidRequest("min_decryption_version must be in [1, latest_version]")
                mdv = min_decryption_version
            # Versions below the minimum can never be used again: drop their material.
            kept = {v: k for v, k in key.versions.items() if v >= mdv}
            conn.execute(
                "UPDATE sk_transit_keys SET min_decryption_version = %s, deletion_allowed = %s,"
                " material = %s, updated_at = %s WHERE name = %s",
                (
                    mdv,
                    key.deletion_allowed if deletion_allowed is None else deletion_allowed,
                    self._seal_versions(name, kept),
                    self.clock(),
                    name,
                ),
            )
            return self._load(conn, name)

    def delete(self, name: str) -> None:
        with self.db.tx() as conn:
            key = self._load(conn, name, for_update=True)
            if not key.deletion_allowed:
                raise InvalidRequest("deletion is not allowed for this key; set deletion_allowed")
            conn.execute("DELETE FROM sk_transit_keys WHERE name = %s", (name,))

    # -- cryptographic operations ---------------------------------------------
    @staticmethod
    def _require(key: TransitKey, key_type: str, op: str) -> None:
        if key.key_type != key_type:
            raise InvalidRequest(f"key type {key.key_type} does not support {op}")

    def _encrypt_one(self, key: TransitKey, plaintext_b64: str, context_b64: str | None) -> str:
        plaintext = _b64d(plaintext_b64, "plaintext")
        aad = _b64d(context_b64, "context") if context_b64 else None
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(key.versions[key.latest_version]).encrypt(nonce, plaintext, aad)
        return f"sealkeep:v{key.latest_version}:{_b64e(nonce + sealed)}"

    def _decrypt_one(self, key: TransitKey, ciphertext: str, context_b64: str | None) -> bytes:
        version, raw = parse_versioned(ciphertext)
        material = key.key_for_decrypt(version)
        aad = _b64d(context_b64, "context") if context_b64 else None
        if len(raw) < 12 + 16:
            raise InvalidRequest("ciphertext is truncated")
        try:
            return AESGCM(material).decrypt(raw[:12], raw[12:], aad)
        except InvalidTag as exc:
            raise InvalidRequest("decryption failed: wrong context or tampered ciphertext") from exc

    def encrypt(self, name: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        key = self.get(name)
        self._require(key, "aes256-gcm96", "encryption")

        def one(item: dict[str, Any]) -> dict[str, Any]:
            ciphertext = self._encrypt_one(key, item["plaintext"], item.get("context"))
            return {"ciphertext": ciphertext, "key_version": key.latest_version}

        return _batch(items, one)

    def decrypt(self, name: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        key = self.get(name)
        self._require(key, "aes256-gcm96", "decryption")

        def one(item: dict[str, Any]) -> dict[str, Any]:
            plaintext = self._decrypt_one(key, item["ciphertext"], item.get("context"))
            return {"plaintext": _b64e(plaintext)}

        return _batch(items, one)

    def rewrap(self, name: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        key = self.get(name)
        self._require(key, "aes256-gcm96", "rewrap")

        def one(item: dict[str, Any]) -> dict[str, Any]:
            plaintext = self._decrypt_one(key, item["ciphertext"], item.get("context"))
            return {
                "ciphertext": self._encrypt_one(key, _b64e(plaintext), item.get("context")),
                "key_version": key.latest_version,
            }

        return _batch(items, one)

    def datakey(self, name: str, include_plaintext: bool, bits: int = 256) -> dict[str, Any]:
        if bits not in (128, 256, 512):
            raise InvalidRequest("bits must be 128, 256 or 512")
        key = self.get(name)
        self._require(key, "aes256-gcm96", "data keys")
        data_key = secrets.token_bytes(bits // 8)
        result: dict[str, Any] = {
            "ciphertext": self._encrypt_one(key, _b64e(data_key), None),
            "key_version": key.latest_version,
        }
        if include_plaintext:
            result["plaintext"] = _b64e(data_key)
        return result

    def sign(self, name: str, input_b64: str) -> dict[str, Any]:
        key = self.get(name)
        self._require(key, "ed25519", "signing")
        signer = Ed25519PrivateKey.from_private_bytes(key.versions[key.latest_version])
        signature = signer.sign(_b64d(input_b64, "input"))
        return {
            "signature": f"sealkeep:v{key.latest_version}:{_b64e(signature)}",
            "key_version": key.latest_version,
        }

    def verify(self, name: str, input_b64: str, signature: str) -> bool:
        key = self.get(name)
        self._require(key, "ed25519", "verification")
        version, raw = parse_versioned(signature, "signature")
        private = Ed25519PrivateKey.from_private_bytes(key.key_for_decrypt(version))
        try:
            private.public_key().verify(raw, _b64d(input_b64, "input"))
        except InvalidSignature:
            return False
        return True


def _batch(
    items: list[dict[str, Any]], fn: Callable[[dict[str, Any]], dict[str, Any]]
) -> list[dict[str, Any]]:
    """Run ``fn`` per item; one bad item reports an error instead of failing the batch."""
    if not items:
        raise InvalidRequest("nothing to process")
    if len(items) > 1000:
        raise InvalidRequest("batch_input is limited to 1000 items")
    results: list[dict[str, Any]] = []
    single = len(items) == 1
    for item in items:
        try:
            if not isinstance(item, dict):
                raise InvalidRequest("batch item must be an object")
            results.append(fn(item))
        except KeyError as exc:
            if single:
                raise InvalidRequest(f"missing field {exc.args[0]!r}") from exc
            results.append({"error": f"missing field {exc.args[0]!r}"})
        except InvalidRequest as exc:
            if single:
                raise
            results.append({"error": exc.message})
    return results
