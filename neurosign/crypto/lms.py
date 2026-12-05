"""LMS / HSS signature verification (SP 800-208 / RFC 8554).

Why LMS is first-class here
---------------------------
The v1.1 review (RV-02) is right: LMS is named for firmware signing in the
CNSA 2.0 profile and its verification cost is a *hash-tree walk* — tunable,
simple, and cheap in working memory. On a 400 uW part that matters more than
lattice-verify speed.

LMS is **stateful**. Signing requires a monotone leaf counter that must never
be reused; reusing a leaf is a total break. NeuroSign therefore refuses
file-backed LMS signing and only allows it through a state-protecting backend
(``--lms-state`` with a lock + durable advance).

Wire formats (RFC 8554 §5.3, §5.4, §4.1)::

    LMS public key  = u32(lms_type) || u32(ots_type) || I[16] || T[1][32]    (56 B)
    LMS signature   = u32(q) || ots_sig || u32(lms_type) || path[h][32]
    ots_sig         = u32(ots_type) || C[32] || y[p][32]

Tree nodes use absolute node numbers: ``T[r] = H(I || u32(r) || D_LEAF || Kc)``
for ``r >= 2^h``, and ``H(I || u32(r) || D_INTR || T[2r] || T[2r+1])`` above.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

N = 32
D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"
D_LEAF = b"\x82\x82"
D_INTR = b"\x83\x83"

LMOTS_SHA256_N32_W8 = 4
LMOTS_W8 = (8, 34, 0)                      # (w, p, ls) — RFC 8554 Table 1
# RFC 8554 Section 5.1 typecodes. Deliberately NOT the heights: the typecodes
# are contiguous from 5, so H10 is type 6. Assuming H10 == 10 silently rejects
# every H10 signature.
LMS_HEIGHTS = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}
PK_LEN = 4 + 4 + 16 + N                    # 56
OTS_SIG_LEN = 4 + N * 35                   # 1124 for LMOTS_SHA256_N32_W8


def _u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def _H(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def coef(s: bytes, i: int, w: int) -> int:
    per = 8 // w
    if i % per == 0:
        return s[i // per] >> (8 - w)
    return s[i // per] & ((1 << w) - 1)


def cksm(s: bytes, w: int = 8, ls: int = 0) -> int:
    return (sum((2**w - 1) - coef(s, i, w) for i in range(N * 8 // w)) << ls) & 0xFFFF


def _chain(i: int, j: int, tmp: bytes, I: bytes, q: int) -> bytes:
    return _H(I, _u32(q), bytes([(i >> 8) & 0xFF, i & 0xFF]), bytes([j]), tmp)


def _Q(I: bytes, q: int, C: bytes, message: bytes) -> bytes:
    return _H(I, _u32(q), D_MESG, C, message)


# --------------------------------------------------------------------------- #
# verification
# --------------------------------------------------------------------------- #
def verify_detailed(pk_raw: bytes, message: bytes, sig: bytes) -> tuple[bool, str]:
    """Verify an LMS signature. Returns (ok, reason) — reason is audit-usable."""
    if len(pk_raw) != PK_LEN:
        return False, "malformed public key length"
    lms_type = int.from_bytes(pk_raw[:4], "big")
    if lms_type not in LMS_HEIGHTS:
        return False, f"unsupported LMS typecode {lms_type}"
    if int.from_bytes(pk_raw[4:8], "big") != LMOTS_SHA256_N32_W8:
        return False, "unsupported LM-OTS typecode in public key"
    h = LMS_HEIGHTS[lms_type]
    I = pk_raw[8:24]
    K = pk_raw[24:56]

    w, p, ls = LMOTS_W8
    expected = 4 + OTS_SIG_LEN + 4 + h * N
    if len(sig) != expected:
        return False, f"signature length {len(sig)} != {expected}"

    q = int.from_bytes(sig[:4], "big")
    ots = sig[4 : 4 + OTS_SIG_LEN]
    if int.from_bytes(ots[:4], "big") != LMOTS_SHA256_N32_W8:
        return False, "wrong LM-OTS typecode in signature"
    if int.from_bytes(sig[4 + OTS_SIG_LEN : 8 + OTS_SIG_LEN], "big") != lms_type:
        return False, "signature LMS typecode != public key typecode"
    if q >= 2**h:
        return False, f"leaf index {q} out of range for h={h}"

    C = ots[4 : 4 + N]
    ys = [ots[4 + N * (i + 1) : 4 + N * (i + 2)] for i in range(p)]
    path = [sig[8 + OTS_SIG_LEN + N * i : 8 + OTS_SIG_LEN + N * (i + 1)] for i in range(h)]

    # Algorithm 4b step 3: recover the OTS public key candidate
    Q = _Q(I, q, C, message)
    qc = Q + cksm(Q, w, ls).to_bytes(2, "big")
    zs = []
    for i in range(p):
        a = coef(qc, i, w)
        tmp = ys[i]
        for j in range(a, 2**w - 1):
            tmp = _chain(i, j, tmp, I, q)
        zs.append(tmp)
    Kc = _H(I, _u32(q), D_PBLC, b"".join(zs))

    # Walk the authentication path to the root
    node_num = 2**h + q
    tmp = _H(I, _u32(node_num), D_LEAF, Kc)
    for level in range(h):
        parent = node_num >> 1
        tmp = (
            _H(I, _u32(parent), D_INTR, path[level], tmp)
            if node_num & 1
            else _H(I, _u32(parent), D_INTR, tmp, path[level])
        )
        node_num = parent
    if tmp != K:
        return False, "root mismatch"
    return True, "ok"


def verify(pk_raw: bytes, message: bytes, sig: bytes) -> bool:
    return verify_detailed(pk_raw, message, sig)[0]


def verifier_hashes(h: int) -> float:
    """Expected SHA-256 compressions a verifier performs.

    Winternitz step count per chain is uniformly 0..255 for a random digest,
    so the expected number of forward hashes is p * 127.5. Plus one hash for
    the leaf, h-1 for interior nodes, and 2 for Q/Kc.
    """
    w, p, _ = LMOTS_W8
    return p * ((2**w - 1) / 2.0) + (h - 1) + 2


# --------------------------------------------------------------------------- #
# signing (state-protected)
# --------------------------------------------------------------------------- #
@dataclass
class PrivateKey:
    """Deterministic LM-OTS private key + LMS tree (RFC 8554 Appendix A style).

    ``x[q][i] = H(seed || u32(q) || u8(i))`` so the tree can be rebuilt from
    32 bytes of seed instead of 34 * 2^h secrets.
    """

    I: bytes
    seed: bytes
    h: int
    next_q: int = 0
    lms_type: int | None = None

    def __post_init__(self) -> None:
        if self.h not in LMS_HEIGHTS.values():
            raise ValueError(f"unsupported tree height {self.h}")
        if len(self.I) != 16 or len(self.seed) != 32:
            raise ValueError("I must be 16 bytes and seed 32 bytes")
        if self.lms_type is None:
            self.lms_type = next(k for k, v in LMS_HEIGHTS.items() if v == self.h)
        if LMS_HEIGHTS[self.lms_type] != self.h:
            raise ValueError("lms_type does not match h")

    @classmethod
    def generate(cls, h: int = 5) -> "PrivateKey":
        return cls(I=os.urandom(16), seed=os.urandom(32), h=h)

    def _x(self, q: int, i: int) -> bytes:
        return _H(self.seed, _u32(q), bytes([i]))

    def ots_public_key(self, q: int) -> bytes:
        w, p, _ = LMOTS_W8
        ys = []
        for i in range(p):
            tmp = self._x(q, i)
            for j in range(2**w - 1):
                tmp = _chain(i, j, tmp, self.I, q)
            ys.append(tmp)
        K = _H(self.I, _u32(q), D_PBLC, b"".join(ys))
        return _u32(LMOTS_SHA256_N32_W8) + self.I + _u32(q) + K

    def ots_sign(self, q: int, message: bytes) -> bytes:
        w, p, ls = LMOTS_W8
        C = os.urandom(N)
        Q = _Q(self.I, q, C, message)
        qc = Q + cksm(Q, w, ls).to_bytes(2, "big")
        ys = []
        for i in range(p):
            a = coef(qc, i, w)
            tmp = self._x(q, i)
            for j in range(a):
                tmp = _chain(i, j, tmp, self.I, q)
            ys.append(tmp)
        return _u32(LMOTS_SHA256_N32_W8) + C + b"".join(ys)

    def _Kc(self, q: int) -> bytes:
        return self.ots_public_key(q)[24:56]

    def _node(self, node_num: int, height: int) -> bytes:
        if height == 0:
            return _H(self.I, _u32(node_num), D_LEAF, self._Kc(node_num - 2**self.h))
        left = self._node(2 * node_num, height - 1)
        right = self._node(2 * node_num + 1, height - 1)
        return _H(self.I, _u32(node_num), D_INTR, left, right)

    def public_key(self) -> bytes:
        root = self._node(1, self.h)
        return _u32(self.lms_type) + _u32(LMOTS_SHA256_N32_W8) + self.I + root

    def auth_path(self, q: int) -> list[bytes]:
        path, node_num = [], 2**self.h + q
        for level in range(self.h):
            path.append(self._node(node_num ^ 1, level))
            node_num >>= 1
        return path

    def sign(self, message: bytes) -> tuple[bytes, int]:
        """Return (signature, leaf_index). The caller MUST durably advance state."""
        if self.next_q >= 2**self.h:
            raise RuntimeError(
                f"LMS key exhausted (q={self.next_q}, 2^h={2**self.h}). "
                "Rotate the key — leaf reuse is a total break."
            )
        q = self.next_q
        sig = (
            _u32(q)
            + self.ots_sign(q, message)
            + _u32(self.lms_type)
            + b"".join(self.auth_path(q))
        )
        self.next_q += 1
        return sig, q

    @property
    def sig_bytes(self) -> int:
        return 4 + OTS_SIG_LEN + 4 + self.h * N

    def reusable(self) -> int:
        return 2**self.h - self.next_q
