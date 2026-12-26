from __future__ import annotations

import base64

import pytest

from tests.conftest import Harness

pytestmark = pytest.mark.integration


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def test_encrypt_decrypt_with_context(h: Harness) -> None:
    h.ok("POST", "transit/keys/orders")
    ct = h.ok(
        "POST",
        "transit/encrypt/orders",
        json={"plaintext": b64("card"), "context": b64("tenant-1")},
    )["data"]["ciphertext"]
    assert ct.startswith("sealkeep:v1:")
    pt = h.ok(
        "POST", "transit/decrypt/orders", json={"ciphertext": ct, "context": b64("tenant-1")}
    )["data"]["plaintext"]
    assert base64.b64decode(pt) == b"card"
    wrong = h.call(
        "POST", "transit/decrypt/orders", json={"ciphertext": ct, "context": b64("tenant-2")}
    )
    assert wrong.status_code == 400


def test_rotate_rewrap_and_min_decryption_version(h: Harness) -> None:
    h.ok("POST", "transit/keys/k")
    v1 = h.ok("POST", "transit/encrypt/k", json={"plaintext": b64("x")})["data"]["ciphertext"]
    assert h.ok("POST", "transit/keys/k/rotate")["data"]["latest_version"] == 2
    v2 = h.ok("POST", "transit/encrypt/k", json={"plaintext": b64("y")})["data"]["ciphertext"]
    assert v2.startswith("sealkeep:v2:")
    rewrapped = h.ok("POST", "transit/rewrap/k", json={"ciphertext": v1})["data"]["ciphertext"]
    assert rewrapped.startswith("sealkeep:v2:")

    h.ok("POST", "transit/keys/k/config", json={"min_decryption_version": 2})
    retired = h.call("POST", "transit/decrypt/k", json={"ciphertext": v1})
    assert retired.status_code == 400 and "min_decryption_version" in retired.json()["errors"][0]
    out = h.ok("POST", "transit/decrypt/k", json={"ciphertext": rewrapped})["data"]["plaintext"]
    assert base64.b64decode(out) == b"x"


def test_batch_reports_per_item_errors(h: Harness) -> None:
    h.ok("POST", "transit/keys/b")
    batch = [{"plaintext": b64("one")}, {"plaintext": "!!notb64"}, {"plaintext": b64("three")}]
    results = h.ok("POST", "transit/encrypt/b", json={"batch_input": batch})["data"][
        "batch_results"
    ]
    assert "ciphertext" in results[0] and "error" in results[1] and "ciphertext" in results[2]
    decrypted = h.ok(
        "POST",
        "transit/decrypt/b",
        json={"batch_input": [{"ciphertext": results[0]["ciphertext"]}, {"ciphertext": "garbage"}]},
    )["data"]
    assert base64.b64decode(decrypted["batch_results"][0]["plaintext"]) == b"one"
    assert "error" in decrypted["batch_results"][1]


def test_sign_verify_ed25519(h: Harness) -> None:
    key = h.ok("POST", "transit/keys/signer", json={"type": "ed25519"})["data"]
    assert "1" in key["public_keys"]
    sig = h.ok("POST", "transit/sign/signer", json={"input": b64("release-1.0")})["data"]
    good = {"input": b64("release-1.0"), "signature": sig["signature"]}
    assert h.ok("POST", "transit/verify/signer", json=good)["data"]["valid"] is True
    bad = {"input": b64("release-1.1"), "signature": sig["signature"]}
    assert h.ok("POST", "transit/verify/signer", json=bad)["data"]["valid"] is False
    assert h.call("POST", "transit/encrypt/signer", json={"plaintext": b64("x")}).status_code == 400


def test_datakey_envelope(h: Harness) -> None:
    h.ok("POST", "transit/keys/env")
    dk = h.ok("POST", "transit/datakey/plaintext/env", json={"bits": 256})["data"]
    assert len(base64.b64decode(dk["plaintext"])) == 32
    unwrapped = h.ok("POST", "transit/decrypt/env", json={"ciphertext": dk["ciphertext"]})
    assert unwrapped["data"]["plaintext"] == dk["plaintext"]
    wrapped_only = h.ok("POST", "transit/datakey/wrapped/env", json={})["data"]
    assert "plaintext" not in wrapped_only


def test_key_lifecycle(h: Harness) -> None:
    h.ok("POST", "transit/keys/tmp")
    assert h.call("POST", "transit/keys/tmp").status_code == 409
    assert h.ok("GET", "transit/keys")["data"]["keys"] == ["tmp"]
    assert h.call("DELETE", "transit/keys/tmp").status_code == 400
    h.ok("POST", "transit/keys/tmp/config", json={"deletion_allowed": True})
    h.ok("DELETE", "transit/keys/tmp")
    assert h.call("GET", "transit/keys/tmp").status_code == 404
