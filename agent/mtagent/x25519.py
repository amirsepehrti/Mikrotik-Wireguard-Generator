"""Pure-Python X25519 public key derivation (RFC 7748), stdlib only.

Used to compare a desired WireGuard private key with the public key the router reports,
which works even when the router masks private keys ("*****", user without the
`sensitive` policy) and regardless of key clamping.
"""
from __future__ import annotations

import base64
import binascii
from typing import Optional

_P = 2 ** 255 - 19
_A24 = 121665


def _scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")


def x25519_base(k: bytes) -> bytes:
    """Scalar multiplication of the base point u=9 (RFC 7748 §5)."""
    n = _scalar(k)
    x1 = 9
    x2, z2, x3, z3 = 1, 0, 9, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def public_from_private(private_b64: str) -> Optional[str]:
    """WireGuard public key (base64) for a base64 private key, or None if it is not a key."""
    try:
        raw = base64.b64decode(private_b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 32:
        return None
    return base64.b64encode(x25519_base(raw)).decode("ascii")
