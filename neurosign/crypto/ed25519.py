"""Ed25519 baseline (RFC 8032) — pure Python, ~120 lines.

Included *only* so the gate can report the honest cost delta between classical
and post-quantum signing on the same device profile. It is a baseline row in
the matrix and a soft deprecation warning under NIST IR 8547 — never a
recommended production choice by NeuroSign.
"""
from __future__ import annotations

import hashlib

p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * I) % p
    if x % 2 != 0:
        x = p - x
    return x


_By = 4 * pow(5, p - 2, p) % p
_Bx = _xrecover(_By)
_B = (_Bx % p, _By % p, 1, _Bx * _By % p)


def _edwards_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % p
    b = (y1 + x1) * (y2 + x2) % p
    c = t1 * 2 * d * t2 % p
    dd = z1 * 2 * z2 % p
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1, 1, 0)
    Q = _scalarmult(P, e // 2)
    Q = _edwards_add(Q, Q)
    if e & 1:
        Q = _edwards_add(Q, P)
    return Q


def _encode_point(P) -> bytes:
    x, y, z, _ = P
    zi = pow(z, p - 2, p)
    x, y = x * zi % p, y * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decode_point(s: bytes):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if (x & 1) != sign:
        x = p - x
    P = (x, y, 1, x * y % p)
    if (-x * x + y * y - 1 - d * x * x * y * y) % p != 0:
        raise ValueError("point not on curve")
    return P


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def _expand(sk: bytes) -> tuple[int, bytes]:
    h = _H(sk)
    a = _clamp(h)
    return a, h[32:]


def _dom2(prefix: bytes, m: bytes) -> bytes:
    return _H(prefix + m)


def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    import os

    sk = seed or os.urandom(32)
    if len(sk) != 32:
        raise ValueError("Ed25519 secret key seed must be 32 bytes")
    a, _ = _expand(sk)
    pk = _encode_point(_scalarmult(_B, a))
    return pk, sk


def sign(sk: bytes, message: bytes) -> bytes:
    a, prefix = _expand(sk)
    A = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(_dom2(prefix, message), "little") % q
    R = _encode_point(_scalarmult(_B, r))
    h = int.from_bytes(_H(R + A + message), "little") % q
    S = (r + h * a) % q
    return R + int.to_bytes(S, 32, "little")


def verify(pk: bytes, message: bytes, sig: bytes) -> bool:
    if len(sig) != 64 or len(pk) != 32:
        return False
    try:
        R = _decode_point(sig[:32])
        A = _decode_point(pk)
    except Exception:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= q:
        return False
    h = int.from_bytes(_H(sig[:32] + pk + message), "little") % q
    lhs = _scalarmult(_B, S)
    rhs = _edwards_add(R, _scalarmult(A, h))
    return _encode_point(lhs) == _encode_point(rhs)
