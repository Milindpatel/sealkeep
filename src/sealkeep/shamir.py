"""Shamir's Secret Sharing over GF(2^8), written from scratch.

Every byte of the secret is the constant term of its own random polynomial of
degree ``threshold - 1``. A share is ``x || f_0(x) || f_1(x) || ...``: one
x-coordinate byte followed by one y byte per secret byte. Any ``threshold``
shares recover the secret by Lagrange interpolation at x = 0; fewer reveal
nothing about it (every candidate secret is equally likely).

Arithmetic uses the AES field polynomial x^8 + x^4 + x^3 + x + 1 (0x11B) with
log/antilog tables built from the generator 3.
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence

_EXP = [0] * 512
_LOG = [0] * 256


def _build_tables() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        # multiply x by the generator 3 = (x * 2) ^ x, reducing by 0x11B
        doubled = x << 1
        if doubled & 0x100:
            doubled ^= 0x11B
        x = doubled ^ x
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_build_tables()


def gf_add(a: int, b: int) -> int:
    return a ^ b


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("division by zero in GF(256)")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval_poly(coefficients: Sequence[int], x: int) -> int:
    """Horner's rule; coefficients[0] is the constant term."""
    result = 0
    for coefficient in reversed(coefficients):
        result = gf_add(gf_mul(result, x), coefficient)
    return result


def split(secret: bytes, shares: int, threshold: int) -> list[bytes]:
    """Split ``secret`` into ``shares`` shares, any ``threshold`` of which recover it."""
    if not secret:
        raise ValueError("secret must not be empty")
    if not 1 <= threshold <= shares <= 255:
        raise ValueError("require 1 <= threshold <= shares <= 255")
    # Distinct, non-zero x coordinates, shuffled so share order leaks nothing.
    xs = list(range(1, 256))
    for i in range(len(xs) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        xs[i], xs[j] = xs[j], xs[i]
    xs = xs[:shares]

    outputs = [bytearray([x]) for x in xs]
    for byte in secret:
        coefficients = [byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for out, x in zip(outputs, xs, strict=True):
            out.append(_eval_poly(coefficients, x))
    return [bytes(o) for o in outputs]


def combine(parts: Sequence[bytes]) -> bytes:
    """Recover the secret from at least ``threshold`` shares.

    With fewer than threshold shares this returns a value unrelated to the
    secret; callers detect that by authenticating the result (the barrier
    does so by decrypting its AES-GCM sealed keyring).
    """
    if not parts:
        raise ValueError("no shares supplied")
    length = len(parts[0])
    if length < 2:
        raise ValueError("share too short")
    if any(len(p) != length for p in parts):
        raise ValueError("shares have different lengths")
    xs = [p[0] for p in parts]
    if 0 in xs:
        raise ValueError("share has invalid x coordinate 0")
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate shares supplied")

    # Lagrange basis polynomials evaluated at x = 0 (they do not depend on y).
    basis: list[int] = []
    for i, xi in enumerate(xs):
        numerator, denominator = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                numerator = gf_mul(numerator, xj)
                denominator = gf_mul(denominator, gf_add(xi, xj))
        basis.append(gf_div(numerator, denominator))

    secret = bytearray()
    for position in range(1, length):
        value = 0
        for part, weight in zip(parts, basis, strict=True):
            value = gf_add(value, gf_mul(part[position], weight))
        secret.append(value)
    return bytes(secret)
