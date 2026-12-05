"""Algorithm registry + honest size/standard metadata.

Every number in this table is either:
  * ``vendor``  — published by the standard / the TLA+ spec (FIPS 204, SP 800-208, RFC 8032)
  * ``measured``— computed by neurosign at runtime (see ``sizes()``)
Nothing here is presented as an energy number; energy lives in ``energy/``.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Literal

Tag = Literal["measured", "modeled", "vendor"]

#: NIST IR 8547 deprecates classical signatures after 2030 and disallows after 2035.
CLASSICAL_SUNSET_YEAR = 2035
CLASSICAL_DEPRECATION_YEAR = 2030


@dataclass(frozen=True)
class Alg:
    name: str
    family: Literal["lattice", "hash", "classical"]
    sig_bytes: int
    pk_bytes: int
    standard: str
    nist_status: str
    stateful: bool = False
    supports_memory_limit: bool = False
    notes: str = ""
    tag: Tag = "vendor"

    @property
    def quantum_safe(self) -> bool:
        return self.family != "classical"

    @property
    def sunsets_under_ir8547(self) -> bool:
        return self.family == "classical"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["quantum_safe"] = self.quantum_safe
        d["sunsets_under_ir8547"] = self.sunsets_under_ir8547
        return d


# Signature / public-key sizes are fixed by the standards and are verified at
# runtime by the test-suite (tests/test_crypto.py::test_size_table).
REGISTRY: dict[str, Alg] = {
    "ML-DSA-44": Alg(
        name="ML-DSA-44", family="lattice", sig_bytes=2420, pk_bytes=1312,
        standard="FIPS 204", nist_status="final (2024-08-13)",
        notes="Default NIST baseline profile. Verify-only on MCU; sign in CI.",
    ),
    "ML-DSA-65": Alg(
        name="ML-DSA-65", family="lattice", sig_bytes=3309, pk_bytes=1952,
        standard="FIPS 204", nist_status="final (2024-08-13)",
        notes="Category 3. Middle ground; rarely worth it over 44 or 87.",
    ),
    "ML-DSA-87": Alg(
        name="ML-DSA-87", family="lattice", sig_bytes=4627, pk_bytes=2592,
        standard="FIPS 204", nist_status="final (2024-08-13)",
        notes="CNSA 2.0 firmware/software signing requirement. ~1.9x verify cost of 44.",
    ),
    "LMS-SHA256-M32-H5": Alg(
        name="LMS-SHA256-M32-H5", family="hash", sig_bytes=1124, pk_bytes=56,
        standard="SP 800-208 (LMS)", nist_status="final (2020-10)",
        stateful=True,
        notes="Small leaf count (32 signable messages). Dev/eval keys only.",
    ),
    "LMS-SHA256-M32-H10": Alg(
        name="LMS-SHA256-M32-H10", family="hash", sig_bytes=1252, pk_bytes=56,
        standard="SP 800-208 (LMS)", nist_status="final (2020-10)",
        stateful=True,
        notes="1024 signable messages. Minimum viable for firmware signing in CI.",
    ),
    "LMS-SHA256-M32-H15": Alg(
        name="LMS-SHA256-M32-H15", family="hash", sig_bytes=1412, pk_bytes=56,
        standard="SP 800-208 (LMS)", nist_status="final (2020-10)",
        stateful=True,
        notes="32768 signable messages. Production firmware-signing candidate.",
    ),
    "LMS-SHA256-M32-H20": Alg(
        name="LMS-SHA256-M32-H20", family="hash", sig_bytes=1572, pk_bytes=56,
        standard="SP 800-208 (LMS)", nist_status="final (2020-10)",
        stateful=True,
        notes="1M signable messages. Key state must live in HSM/KMS.",
    ),
    "LMS-SHA256-M32-H25": Alg(
        name="LMS-SHA256-M32-H25", family="hash", sig_bytes=1732, pk_bytes=56,
        standard="SP 800-208 (LMS)", nist_status="final (2020-10)",
        stateful=True,
        notes="33M signable messages. Long-lived fleet key; HSM mandatory.",
    ),
    "SLH-DSA-192s": Alg(
        name="SLH-DSA-192s", family="hash", sig_bytes=16224, pk_bytes=48,
        standard="FIPS 205", nist_status="final (2024-08-13)",
        notes="Offline root anchor only — signature size makes it unusable per-OTA.",
    ),
    "Ed25519": Alg(
        name="Ed25519", family="classical", sig_bytes=64, pk_bytes=32,
        standard="RFC 8032", nist_status="not approved for federal use after IR 8547",
        notes="Baseline only. Included so the gate can show the cost delta honestly.",
    ),
}

#: Profiles pin a *set* of artefacts to a *set* of algorithms (architecture §1.3 rule 4).
PROFILES: dict[str, dict] = {
    "nist-baseline": {
        "description": "NIST baseline. ML-DSA-44 everywhere; hash-based root anchor.",
        "ota_firmware": ["ML-DSA-44"],
        "model_graph": ["ML-DSA-44"],
        "root_anchor": ["SLH-DSA-192s"],
        "quantum_safe_required": True,
    },
    "cnsa2": {
        "description": "CNSA 2.0 track. ML-DSA-87 or LMS/SLH-DSA for firmware.",
        "ota_firmware": ["ML-DSA-87", "LMS-SHA256-M32-H20", "LMS-SHA256-M32-H25"],
        "model_graph": ["ML-DSA-87"],
        "root_anchor": ["SLH-DSA-192s"],
        "quantum_safe_required": True,
    },
    "constrained": {
        "description": (
            "Milliwatt edge default. ML-DSA-44 or a hash-based scheme where verify "
            "energy dominates; classical only to document the delta."
        ),
        "ota_firmware": ["ML-DSA-44", "LMS-SHA256-M32-H10", "LMS-SHA256-M32-H15"],
        "model_graph": ["ML-DSA-44"],
        "root_anchor": ["SLH-DSA-192s"],
        "quantum_safe_required": True,
    },
    "legacy-baseline": {
        "description": "Pre-transition image. Ed25519 only — exists to be measured, not shipped.",
        "ota_firmware": ["Ed25519"],
        "model_graph": ["Ed25519"],
        "root_anchor": ["SLH-DSA-192s"],
        "quantum_safe_required": False,
    },
}


def get(name: str) -> Alg:
    try:
        return REGISTRY[name]
    except KeyError:
        raise KeyError(
            f"unknown algorithm {name!r}; known: {', '.join(sorted(REGISTRY))}"
        ) from None


def is_known(name: str) -> bool:
    return name in REGISTRY


def hash_based(name: str) -> bool:
    return get(name).family == "hash"


def stateful(name: str) -> bool:
    return get(name).stateful


def for_profile(profile: str) -> dict:
    try:
        return PROFILES[profile]
    except KeyError:
        raise KeyError(
            f"unknown profile {profile!r}; known: {', '.join(sorted(PROFILES))}"
        ) from None


def table() -> list[dict]:
    return [a.to_dict() for a in REGISTRY.values()]
