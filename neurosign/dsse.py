"""DSSE (Dead Simple Signing Envelope) attestations for gate results.

Why an envelope at all: a gate that prints PASS in CI logs proves nothing once
the logs rotate. The point of an attestation is that a *third party* can confirm
that this exact profile, checked against this exact cost matrix, produced this
exact verdict -- without trusting whoever ran it.

PAE (pre-authentication encoding) is the part people get wrong. Without it the
signature covers an attacker-chosen concatenation, so `(type="a", payload="bc")`
and `(type="ab", payload="c")` sign identically. DSSE avoids that by length-
prefixing:
    PAE(t, p) = "DSSEv1" SP LEN(t) SP t SP LEN(p) SP p
where LEN is the ASCII decimal byte length. This module implements exactly that.

Signatures are Ed25519 over the PAE bytes, in the JSON envelope DSSE specifies,
so `cosign verify-blob --bundle` and in-toto verifiers can consume the output.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

PAYLOAD_TYPE = "application/vnd.neurosign.gate+json"
_DSSE_PREFIX = b"DSSEv1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding.

    Must be computed over the *decoded* payload bytes and the exact type string.
    Any deviation (e.g. signing the JSON text instead) breaks interop with every
    other DSSE verifier.
    """
    t = payload_type.encode()
    return (_DSSE_PREFIX
            + b" " + str(len(t)).encode() + b" " + t
            + b" " + str(len(payload)).encode() + b" " + payload)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def wrap(subject: dict, *, key_path: str | Path,
         payload_type: str = PAYLOAD_TYPE) -> dict:
    """Build a signed DSSE envelope around `subject`."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    payload = json.dumps(subject, sort_keys=True, separators=(",", ":")).encode()
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("attestation key must be Ed25519")
    sig = key.sign(pae(payload_type, payload))
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keyid = hashlib.sha256(pub).hexdigest()[:16]
    return {
        "payloadType": payload_type,
        "payload": _b64(payload),
        "signatures": [{"keyid": keyid, "sig": _b64(sig)}],
    }


def verify(env: dict, *, pubkey_path: str | Path) -> tuple[bool, str]:
    """Verify a DSSE envelope. Returns (ok, human-readable reason)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature

    try:
        ptype = env["payloadType"]
        payload = base64.b64decode(env["payload"], validate=True)
        sigs = env["signatures"]
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"malformed envelope: {exc}"
    if not sigs:
        return False, "envelope has no signatures"

    pub = serialization.load_pem_public_key(Path(pubkey_path).read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        return False, "verification key must be Ed25519"
    expected_keyid = hashlib.sha256(pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()[:16]

    message = pae(ptype, payload)
    for s in sigs:
        if s.get("keyid") not in (None, expected_keyid):
            continue
        try:
            pub.verify(base64.b64decode(s["sig"]), message)
        except (InvalidSignature, ValueError):
            continue
        # Belt and braces: the payload must also *parse* and be the type we
        # issued, otherwise a valid signature over an empty payload would pass.
        try:
            body = json.loads(payload)
        except ValueError:
            return False, "signature valid but payload is not JSON"
        if "verdict" not in body:
            return False, "signature valid but payload has no verdict"
        return True, (f"signature valid, keyid {expected_keyid}, "
                      f"verdict={body['verdict']}, artifact={body.get('artifact')}")
    return False, f"no signature from key {expected_keyid} verified"


def generate_keypair(out_dir: str | Path) -> tuple[Path, Path]:
    """Create an Ed25519 keypair for attestations (dev/test helper)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    priv = out / "attest_key.pem"
    pub = out / "attest_key.pub.pem"
    priv.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    pub.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    priv.chmod(0o600)
    return priv, pub
