"""Vendored ML-DSA (FIPS 204) — NOT hand-written.

NeuroSign does not implement lattice crypto itself (implementation-plan RV-04:
"the highest-risk code is custom"). This package vendors `dilithium-py`
(MIT, v1.5.1, https://github.com/GiacomoPope/dilithium-py) and is the only
place in the tree that touches secret-key material in CI.

The MCU-side story is different: the on-device verify path is *counted*, not
executed here, by the RV32 tracer in ``neurosign/emulate``. See
``firmware/verify-mldsa44/`` for the C translation unit that is traced.
"""
from __future__ import annotations

from ._vendor.dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

_IMPLS = {
    "ML-DSA-44": ML_DSA_44,
    "ML-DSA-65": ML_DSA_65,
    "ML-DSA-87": ML_DSA_87,
}

SUPPORTED = tuple(_IMPLS)


def _impl(alg: str):
    try:
        return _IMPLS[alg]
    except KeyError:
        raise KeyError(
            f"{alg!r} is not a lattice algorithm; supported: {', '.join(SUPPORTED)}"
        ) from None


def keygen(alg: str) -> tuple[bytes, bytes]:
    """Return (public_key, secret_key)."""
    return _impl(alg).keygen()


def sign(alg: str, sk: bytes, message: bytes, ctx: bytes = b"") -> bytes:
    # deterministic=True gives reproducible signatures in CI (FIPS 204 Alg 2, rnd=0).
    return _impl(alg).sign(sk, message, ctx=ctx, deterministic=True)


def verify(alg: str, pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    try:
        return bool(_impl(alg).verify(pk, message, sig, ctx=ctx))
    except Exception:
        # A malformed signature/key must be a verification failure, never a crash:
        # on a device an unhandled exception in the loader is a brick.
        return False
