#!/usr/bin/env python3
"""NeuroSign test runner.

Every check runs against the *real* C that ships to the device, either natively
(host harnesses) or through the RV32 tracer. Nothing here is a mock.

    python3 tests/run_tests.py            # everything
    python3 tests/run_tests.py --quick    # skip the slow emulated measurements
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = pathlib.Path(ROOT) / "tests"
sys.path.insert(0, ROOT)

COMMON = os.path.join(ROOT, "firmware", "common")
HARNESS = os.path.join(ROOT, "tests", "harness")
ZIG = "/usr/local/lib/python3.13/site-packages/ziglang/zig"

PASS, FAIL = [], []


def record(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build(out, sources, extra=(), defs=()):
    cmd = ["gcc", "-O2", "-I", COMMON, "-o", out, *sources, *extra]
    cmd += [f"-D{d}" for d in defs]
    r = run(cmd)
    if r.returncode != 0:
        raise RuntimeError(f"build failed: {' '.join(cmd)}\n{r.stderr[:2000]}")
    return out


# --------------------------------------------------------------------------- #
# 1. SHAKE / SHA-256 known-answer vectors
# --------------------------------------------------------------------------- #
def test_shake():
    exe = build("/tmp/ns_h_shake", [f"{HARNESS}/harness_shake.c", f"{COMMON}/ns_shake.c"])
    r = run([exe])
    record("SHAKE128/256 KATs incl. multi-block + incremental", r.returncode == 0,
           r.stdout.strip().splitlines()[-1] if r.stdout else "")


# --------------------------------------------------------------------------- #
# 2. ML-DSA-44/65/87 verify + tamper rejection
# --------------------------------------------------------------------------- #
# k l tau omega gamma1 gamma2 ct_bytes wide_z eta
PARAMS = {
    "44": ["4", "4", "39", "80", "131072", "95232", "32", "0", "2"],
    "65": ["6", "5", "49", "55", "524288", "261888", "48", "1", "4"],
    "87": ["8", "7", "60", "75", "524288", "261888", "64", "1", "2"],
}
SIGLEN = {"44": 2420, "65": 3309, "87": 4627}
PKLEN = {"44": 1312, "65": 1952, "87": 2592}


def make_vectors(tmp):
    from neurosign.crypto._vendor.dilithium_py.ml_dsa import (
        ML_DSA_44, ML_DSA_65, ML_DSA_87)
    msg = b"neurosign firmware manifest"
    out = {}
    for name, cls in (("44", ML_DSA_44), ("65", ML_DSA_65), ("87", ML_DSA_87)):
        pk, sk = cls.keygen()
        sig = cls.sign(sk, msg)
        paths = {k: os.path.join(tmp, f"{k}{name}.bin") for k in ("pk", "sig", "msg")}
        for k, v in (("pk", pk), ("sig", sig), ("msg", msg)):
            with open(paths[k], "wb") as fh:
                fh.write(v)
        out[name] = paths
    return out


def test_mldsa(tmp):
    exe = build("/tmp/ns_h_mldsa", [f"{HARNESS}/harness_mldsa.c",
                                    f"{COMMON}/ns_shake.c", f"{COMMON}/ns_mldsa.c"])
    vec = make_vectors(tmp)
    for name, p in PARAMS.items():
        v = vec[name]
        r = run([exe, v["pk"], v["sig"], v["msg"], *p])
        sizes_ok = (os.path.getsize(v["sig"]) == SIGLEN[name]
                    and os.path.getsize(v["pk"]) == PKLEN[name])
        record(f"ML-DSA-{name} verify accepts valid signature",
               r.returncode == 0 and sizes_ok,
               f"sig {os.path.getsize(v['sig'])}B pk {os.path.getsize(v['pk'])}B")

    # tamper matrix: every one of these must be rejected
    for name, p in PARAMS.items():
        v = vec[name]
        pk = bytearray(open(v["pk"], "rb").read())
        sig = bytearray(open(v["sig"], "rb").read())
        msg = open(v["msg"], "rb").read()
        ct = int(p[6])
        cases = {}
        s = bytearray(sig); s[0] ^= 1; cases["c_tilde"] = (pk, s, msg)
        s = bytearray(sig); s[-1] ^= 0x80; cases["hint"] = (pk, s, msg)
        s = bytearray(sig); s[ct + 40] ^= 0x01; cases["z"] = (pk, s, msg)
        p2 = bytearray(pk); p2[48] ^= 1; cases["pk/t1"] = (p2, sig, msg)
        cases["message"] = (pk, sig, msg + b"!")
        s = bytearray(sig); s.pop(); cases["truncated"] = (pk, s, msg)
        s = bytearray(sig); s[ct:ct + 6] = b"\xff" * 6; cases["z-norm-gate"] = (pk, s, msg)

        bad = []
        for label, (a, b, c) in cases.items():
            pa, ps, pm = (os.path.join(tmp, f"t_{k}{name}") for k in ("pk", "sig", "msg"))
            open(pa, "wb").write(a); open(ps, "wb").write(b); open(pm, "wb").write(c)
            r = run([exe, pa, ps, pm, *p])
            if r.returncode == 0:
                bad.append(label)
        record(f"ML-DSA-{name} rejects {len(cases)} tampered inputs", not bad,
               "" if not bad else "ACCEPTED: " + ", ".join(bad))

    test_mldsa_loopholes(tmp, exe, vec)



# --------------------------------------------------------------------------- #
# 2b. Loophole regression tests
#
# Each of these pins a bug that produced a *valid-looking* verifier. They are
# the cases a "does the happy path work" test misses.
# --------------------------------------------------------------------------- #
def test_mldsa_loopholes(tmp, exe, vec):
    from neurosign.crypto import mldsa
    for name, p in PARAMS.items():
        v = vec[name]
        ct = int(p[6])
        sig = bytearray(open(v["sig"], "rb").read())
        pk = bytearray(open(v["pk"], "rb").read())
        msg = open(v["msg"], "rb").read()
        eta = int(p[8])

        def run_with(mut_pk, mut_sig, mut_msg, params=None):
            pa, ps, pm = (os.path.join(tmp, f"l_{k}") for k in ("pk", "sig", "msg"))
            open(pa, "wb").write(mut_pk); open(ps, "wb").write(mut_sig)
            open(pm, "wb").write(mut_msg)
            return run([exe, pa, ps, pm, *(params or p)])

        # (1) eta must be the value the parameter set actually uses. Declaring
        #     eta=2 for ML-DSA-65 (which has eta=4) would make beta = tau*2
        #     instead of tau*4 and accept a band of z coefficients FIPS 204
        #     forbids. The exact signature must stop verifying.
        wrong_eta = list(p)
        wrong_eta[8] = "2" if eta == 4 else "4"
        r = run_with(pk, sig, msg, wrong_eta)
        record(f"ML-DSA-{name} rejects wrong eta ({eta} -> {wrong_eta[8]})",
               r.returncode != 0)

        # (2) non-canonical hint: duplicate an index inside a row. FIPS 204
        #     requires strictly increasing indices; a decoder without that check
        #     accepts a second encoding of the same hint (malleability).
        h = bytearray(sig)
        # find a row with >= 2 hints so we can duplicate one
        dup = bytearray(h)
        duped = False
        prev = 0
        for i in range(int(p[0])):
            end = h[ct + (len(sig) - ct - int(p[3]) - int(p[7])) + i]
            if end - prev >= 2:
                j = ct + (len(sig) - ct - int(p[3]) - int(p[7])) + prev
                dup[j + 1] = dup[j]        # duplicate an index in this row
                duped = True
                break
            prev = end
        if duped:
            r = run_with(pk, dup, msg)
            record(f"ML-DSA-{name} rejects duplicate hint index", r.returncode != 0)
        else:
            record(f"ML-DSA-{name} rejects duplicate hint index", True,
                   "skipped: no row with >=2 hints")

        # (3) trailing hint bytes must be zero (Alg 8 line 4).
        nz = bytearray(sig)
        base = ct + (len(sig) - ct - int(p[3]) - int(p[7]))
        last_off = nz[base + int(p[0]) - 1]
        # A fresh signature does not always leave a free hint slot, and the old
        # code simply skipped the check when it did not. That made the suite
        # report 38 or 39 tests depending on the randomly generated key, so the
        # published count was not reproducible. Re-sign until a slot is free;
        # if none ever is, fail loudly rather than let a rejection path go
        # untested while still being counted as covered.
        _free = last_off < int(p[3])
        for _attempt in range(40):
            if _free:
                break
            # mldsa.keygen/sign take the algorithm name, not the param list
            pk, sk = mldsa.keygen(f"ML-DSA-{name}")
            sig = mldsa.sign(f"ML-DSA-{name}", sk, msg)
            pk = bytearray(pk)
            nz = bytearray(sig)
            base = ct + (len(sig) - ct - int(p[3]) - int(p[7]))
            last_off = nz[base + int(p[0]) - 1]
            _free = last_off < int(p[3])
        if not _free:
            raise RuntimeError(f"ML-DSA-{name}: no free hint slot in 40 attempts")
        nz[base + last_off] = 0x7f      # park a nonzero in an unused slot
        r = run_with(pk, nz, msg)
        record(f"ML-DSA-{name} rejects nonzero trailing hint bytes",
               r.returncode != 0)

        # (4) an impossible gamma2 must not silently pick a bit width.
        bad_g = list(p); bad_g[5] = str(int(p[5]) + 2)
        r = run_with(pk, sig, msg, bad_g)
        record(f"ML-DSA-{name} rejects non-standard gamma2", r.returncode != 0)

        # (5) parameter confusion: k/l from another level must not verify.
        if name == "44":
            wrong = ["6", "5", "49", "55", "524288", "261888", "48", "1", "4"]
            r = run_with(pk, sig, msg, wrong)
            record("ML-DSA-44 signature does not verify under -65 params",
                   r.returncode != 0)

# --------------------------------------------------------------------------- #
# 3. LMS (RFC 8554)
# --------------------------------------------------------------------------- #
def test_lms(tmp):
    exe = build("/tmp/ns_h_lms", [f"{HARNESS}/harness_lms.c", f"{COMMON}/ns_lms.c"])

    # (a) RFC 8554 Appendix F TC1: assert the published Kc and tree root.
    # This signature is LMS level 0 of an HSS L=2 key, so the tree walk ends at
    # the level-1 key, which is deliberately NOT the HSS public key; comparing
    # intermediates against the RFC's printed values is the invariant to test.
    vpath = os.path.join(ROOT, "tests", "vectors", "rfc8554_tc1_lms.json")
    if os.path.exists(vpath):
        v = json.load(open(vpath))
        h = (len(v["sig"]) // 2 - 1132) // 32       # siglen = 1132 + 32*h
        r = run([exe, v["pk"], v["sig"], v["msg"], str(h),
                 v["expected_kc"], v["expected_tc_root"]])
        record(f"LMS RFC 8554 App-F TC1 Kc + root (h={h})", r.returncode == 0,
               r.stdout.strip())
    else:
        record("LMS RFC 8554 App-F TC1", False, "vector file missing")

    # (b) round-trip accept: a signature made by our own signer must verify.
    apath = os.path.join(ROOT, "tests", "vectors", "lms_h5_accept.json")
    if os.path.exists(apath):
        v = json.load(open(apath))
        r = run([exe, v["pk"], v["sig"], v["msg"], str(v["h"])])
        record("LMS round-trip accept (h=5)", r.returncode == 0)
        # tamper: flip a byte in C, in the OTS signature, and in the auth path
        sig = bytearray.fromhex(v["sig"])
        cases = {"C": 8, "OTS sig": 40, "auth path": len(sig) - 8}
        bad = []
        for label, off in cases.items():
            t = bytearray(sig); t[off] ^= 0x01
            r = run([exe, v["pk"], t.hex(), v["msg"], str(v["h"])])
            if r.returncode == 0:
                bad.append(label)
        r = run([exe, v["pk"], v["sig"], v["msg"][:-2] + "00", str(v["h"])])
        if r.returncode == 0:
            bad.append("message")
        record("LMS rejects tampered C / OTS / auth-path / message", not bad,
               "" if not bad else "ACCEPTED: " + ", ".join(bad))

        # typecode validation (RFC 8554 3.1): the typecodes select h/w/n and the
        # hash, so an unvalidated typecode means verifying under a parameter set
        # the build was not compiled for.
        bad = []
        # public-key LMS typecode: 5 (H5) -> 10 (H10) while h stays 5
        pk2 = bytearray.fromhex(v["pk"]); pk2[3] = 10
        r = run([exe, pk2.hex(), v["sig"], v["msg"], str(v["h"])])
        if r.returncode == 0: bad.append("pk LMS typecode")
        # public-key OTS typecode: 4 (W8) -> 3
        pk3 = bytearray.fromhex(v["pk"]); pk3[7] = 3
        r = run([exe, pk3.hex(), v["sig"], v["msg"], str(v["h"])])
        if r.returncode == 0: bad.append("pk OTS typecode")
        # signature OTS typecode
        sg = bytearray.fromhex(v["sig"]); sg[7] = 3
        r = run([exe, v["pk"], sg.hex(), v["msg"], str(v["h"])])
        if r.returncode == 0: bad.append("sig OTS typecode")
        # leaf index out of range for the declared height
        sg2 = bytearray.fromhex(v["sig"]); sg2[0:4] = (999).to_bytes(4, "big")
        r = run([exe, v["pk"], sg2.hex(), v["msg"], str(v["h"])])
        if r.returncode == 0: bad.append("q out of range")
        record("LMS rejects bad typecodes / out-of-range q", not bad,
               "" if not bad else "ACCEPTED: " + ", ".join(bad))
    else:
        record("LMS round-trip accept", False, "vector file missing")


# --------------------------------------------------------------------------- #
# 4. Emulated RV32 measurements (the numbers the gate consumes)
# --------------------------------------------------------------------------- #
def test_emulated(tmp):
    """Accept-path traces on the RV32 tracer, built from source right here.

    These deliberately do not read images out of /tmp: a stale .elf from an
    earlier session silently tests the previous revision of the firmware, which
    is exactly how a green suite can sit on top of broken code.

    Two assertions per image, and both are needed:
      a0 == 1        -- the verifier's return value. 0 is a REJECTION.
      a1 == 0xACCEC7 -- the firmware's own self-check word, proving the code
                        actually reached the accepted path rather than returning
                        early through a handler that happens to leave a0 == 1.
    """
    from neurosign.emulate import run_elf
    from neurosign import bench

    results = {}
    for name in PARAMS:
        elf = os.path.join(tmp, f"mldsa{name}.elf")
        bench.build_mldsa_image(name, elf)
        r = run_elf(elf, max_instr=500_000_000)
        results[name] = r
        record(f"RV32 accept-path trace ML-DSA-{name} (a0=1, aux ok)",
               r.reason == "ecall" and r.accepted_with_self_check,
               f"{r.instructions:,} instr, {r.peak_stack_bytes} B peak stack, "
               f"a1=0x{r.self_check_word:x}")
    for h in (5, 10):
        elf = os.path.join(tmp, f"lms{h}.elf")
        bench.build_lms_image(h, elf)
        r = run_elf(elf, max_instr=500_000_000)
        results[f"lms{h}"] = r
        record(f"RV32 accept-path trace LMS-H{h} (a0=1)",
               r.accepted,
               f"{r.instructions:,} instr, {r.peak_stack_bytes} B peak stack")
    return results



def test_dsse_attestation(tmp) -> None:
    """DSSE round-trip, PAE length-prefixing, and tamper rejection."""
    from neurosign import dsse
    priv, pub = dsse.generate_keypair(os.path.join(tmp, "attkeys"))
    subj = {"artifact": "ota_firmware", "verdict": "pass", "dimensions": []}
    env = dsse.wrap(subj, key_path=priv)
    ok, why = dsse.verify(env, pubkey_path=pub)
    record("DSSE attestation round-trip", ok, why)

    # PAE must be length-prefixed, or ("a","bc") and ("ab","c") sign alike.
    a = dsse.pae("a", b"bc")
    b = dsse.pae("ab", b"c")
    record("DSSE PAE is unambiguous", a != b, "length-prefixed")

    # Flipping one payload byte must fail.
    import base64, json as _json
    tampered = _json.loads(_json.dumps(env))
    p = _json.loads(base64.b64decode(tampered["payload"]))
    p["verdict"] = "fail"
    tampered["payload"] = base64.b64encode(
        _json.dumps(p, sort_keys=True, separators=(",", ":")).encode()).decode()
    ok, why = dsse.verify(tampered, pubkey_path=pub)
    record("DSSE rejects tampered payload", not ok, why)

    # A signature from a different key must not be accepted.
    other_priv, _ = dsse.generate_keypair(os.path.join(tmp, "otherkeys"))
    forked = dsse.wrap(subj, key_path=other_priv)
    ok, why = dsse.verify(forked, pubkey_path=pub)
    record("DSSE rejects wrong signer", not ok, why)


def test_ledger_chain(tmp) -> None:
    """The ledger must detect edited payloads and deleted entries."""
    from neurosign import ledger
    path = pathlib.Path(tmp) / "ledger.jsonl"
    for i in range(3):
        ledger.append(path, {"artifact": "ota_firmware", "verdict": "pass", "n": i})
    ok, why = ledger.verify_file(path)
    record("ledger chain verifies", ok, why)

    lines = path.read_text().splitlines()
    edited = json.loads(lines[1])
    edited["payload"]["verdict"] = "fail"
    path.write_text("\n".join([lines[0], json.dumps(edited, sort_keys=True),
                                lines[2]]) + "\n")
    ok, why = ledger.verify_file(path)
    record("ledger detects edited payload", not ok, why)

    path.write_text("\n".join(lines[1:]) + "\n")
    ok, why = ledger.verify_file(path)
    record("ledger detects deleted entry", not ok, why)


def test_sarif_shape(tmp) -> None:
    """SARIF must be 2.1.0 with one rule per breached dimension."""
    from neurosign import budget as gate, sarif
    matrix = gate.load_matrix(pathlib.Path(ROOT) / "docs" / "verify-cost-matrix.json")
    cfg = gate.load_config(pathlib.Path(ROOT) / "neurosign.yaml")
    em = gate.load_config(pathlib.Path(ROOT) / "energy" / "generic-rv32.yaml")
    cfg["budgets"]["verify_peak_ram_bytes"] = 1000      # force a breach
    res = gate.evaluate(matrix, cfg, alg="ML-DSA-44", artifact="ota_firmware",
                        energy_model=em)
    log = sarif.render([("ota_firmware", "ML-DSA-44", res)],
                       config_path=pathlib.Path(ROOT) / "neurosign.yaml")
    run = log["runs"][0]
    ok = (log["version"] == "2.1.0"
          and any(r["id"] == "NEUROSIGN_VERIFY_WORKING_RAM_TOTAL"
                  or r["id"] == "NEUROSIGN_VERIFY_PEAK_RAM" for r in run["tool"]["driver"]["rules"])
          and all(r["level"] in ("error", "warning", "note") for r in run["results"])
          and all("evidence_tag" in r["properties"] for r in run["results"]))
    record("SARIF 2.1.0 shape + per-dimension rules", ok,
           f"{len(run['results'])} results, {len(run['tool']['driver']['rules'])} rules")



def test_policy_layer() -> None:
    """Policy must be able to reject an algorithm that fits every budget.

    This is the whole reason policy is a separate layer from budget: ML-DSA-44
    is comfortably inside every resource budget for ota_firmware, and is still
    denied by a CNSA-2.0-style policy that requires a hash-based scheme for
    firmware. A single-layer gate would ship it.
    """
    from neurosign import budget as gate
    root = pathlib.Path(ROOT)
    matrix = gate.load_matrix(root / "docs" / "verify-cost-matrix.json")
    cfg = gate.load_config(root / "neurosign.yaml")
    em = gate.load_config(root / "energy" / "generic-rv32.yaml")
    pol = gate.load_config(root / "policies" / "ota-firmware.yaml")

    fitting = gate.evaluate(matrix, cfg, alg="ML-DSA-44", artifact="ota_firmware",
                            energy_model=em)
    policed = gate.evaluate(matrix, cfg, alg="ML-DSA-44", artifact="ota_firmware",
                            energy_model=em, policy=pol)
    record("policy denies an algorithm that fits every budget",
           fitting.ok and not policed.ok,
           "budget-only pass, policy-denied" if fitting.ok and not policed.ok
           else f"fitting={fitting.ok} policed={policed.ok}")

    lms = gate.evaluate(matrix, cfg, alg="LMS-SHA256-M32-H10",
                        artifact="ota_firmware", energy_model=em, policy=pol)
    record("policy accepts the hash-based firmware algorithm", lms.ok,
           "LMS-H10 permitted + within budget" if lms.ok else
           "; ".join(f.dimension for f in lms.failures))



def test_policy_hash_based_coverage() -> None:
    """A hash-based requirement must not delete the hash-based algorithm.

    `require_hash_based` once kept only names starting with "LMS". The
    root_anchor policy names SLH-DSA-192s as its sole permitted algorithm, so
    that filter emptied the allow-list and denied the algorithm the rule was
    written to select. The check is that an SLH-DSA policy admits SLH-DSA.
    """
    from neurosign import budget as gate
    root = pathlib.Path(ROOT)
    matrix = gate.load_matrix(root / "docs" / "verify-cost-matrix.json")
    cfg = gate.load_config(root / "neurosign.yaml")
    em = gate.load_config(root / "energy" / "generic-rv32.yaml")
    pol = gate.load_config(root / "policies" / "ota-firmware.yaml")

    res = gate.evaluate(matrix, cfg, alg="SLH-DSA-192s", artifact="root_anchor",
                        energy_model=em, policy=pol, provisioning=True)
    allow = [f for f in res.findings if f.dimension == "policy_allowlist"]
    ok = bool(allow) and allow[0].ok
    return ok, ("SLH-DSA-192s permitted for root_anchor" if ok
                else (allow[0].note if allow else "no allowlist finding"))


def test_alg_name_aliases() -> None:
    """A policy name and a matrix name for one algorithm must resolve together.

    Policies say "SLH-DSA-192s"; FIPS 205 and the cost matrix say
    "SLH-DSA-SHAKE-192s". The gate used to answer "no cost-matrix row for
    SLH-DSA-192s" while that row sat in the file, and a missing-row failure
    looks identical to a genuinely unmeasured algorithm.
    """
    from neurosign import budget as gate
    root = pathlib.Path(ROOT)
    matrix = gate.load_matrix(root / "docs" / "verify-cost-matrix.json")
    row = gate._row_for(matrix, "SLH-DSA-192s")
    ok = row is not None and row["algorithm"] == "SLH-DSA-SHAKE-192s"
    return ok, (f"SLH-DSA-192s -> {row['algorithm']}" if ok
                else "alias did not resolve")


def test_provisioning_is_advisory() -> None:
    """A provisioned anchor is reported, not skipped and not failed.

    Skipping it is how the root anchor stayed unmeasured: no row was ever asked
    for, so nothing ever failed. Failing it is wrong the other way, because a
    bench-provisioned key never consumes the device's radio or latency budget.
    The two device dimensions must come back advisory.
    """
    from neurosign import budget as gate
    root = pathlib.Path(ROOT)
    matrix = gate.load_matrix(root / "docs" / "verify-cost-matrix.json")
    cfg = gate.load_config(root / "neurosign.yaml")
    em = gate.load_config(root / "energy" / "generic-rv32.yaml")
    pol = gate.load_config(root / "policies" / "ota-firmware.yaml")

    res = gate.evaluate(matrix, cfg, alg="SLH-DSA-192s", artifact="root_anchor",
                        energy_model=em, policy=pol, provisioning=True)
    lat = [f for f in res.findings if f.dimension == "verify_latency_ms"]
    onair = [f for f in res.findings if f.dimension == "radio_bytes_per_update_extra"]
    ok = (res.ok and len(lat) == 1 and lat[0].advisory and not lat[0].ok
          and len(onair) == 1 and onair[0].advisory)
    return ok, ("gate passes, latency + radio n/a" if ok
                else f"ok={res.ok} latency={lat[0].advisory if lat else 'missing'}")


def test_public_api() -> None:
    """The facade must be usable without touching any internal module.

    This is the abstraction contract: a consumer imports `neurosign` and gets
    `RunResult.accepted`, not `exit_code == 1 and aux == ...`. Both mistakes
    that cost this project the most (inverted accept ABI, zeroed energy from a
    second uninitialised CPU) were only possible because callers reached past a
    facade into internals.
    """
    import neurosign as ns

    checks = []
    # RunResult speaks in verdicts, not exit codes.
    checks.append(("RunResult admits 'accepted'", hasattr(ns.RunResult, "accepted")))
    checks.append(("RunResult admits 'accepted_with_self_check'",
                   hasattr(ns.RunResult, "accepted_with_self_check")))

    # gate() must skip provisioning-only artifacts rather than failing them.
    g = ns.gate(config=pathlib.Path(ROOT) / "neurosign.yaml",
                matrix=pathlib.Path(ROOT) / "docs" / "verify-cost-matrix.json",
                energy=pathlib.Path(ROOT) / "energy" / "generic-rv32.yaml")
    checks.append(("gate() skips provisioning artifacts", g.ok))
    checks.append(("gate() reports what it skipped",
                   hasattr(g, "skipped") and "root_anchor" in g.skipped))

    # policy is reachable from the same entry point
    gp = ns.gate(config=pathlib.Path(ROOT) / "neurosign.yaml",
                 matrix=pathlib.Path(ROOT) / "docs" / "verify-cost-matrix.json",
                 energy=pathlib.Path(ROOT) / "energy" / "generic-rv32.yaml",
                 policy=pathlib.Path(ROOT) / "policies" / "ota-firmware.yaml")
    checks.append(("gate(policy=...) changes the verdict", not gp.ok))

    bad = [n for n, ok in checks if not ok]
    record("public API facade contract", not bad,
           f"{len(checks)} checks" + (f", failed: {bad}" if bad else ""))


def test_no_private_cross_imports() -> None:
    """No module may import another module's underscore-prefixed names.

    A private import means the two modules have to change together, which is
    exactly the coupling a facade exists to prevent.
    """
    import re
    offenders = []
    for path in sorted((pathlib.Path(ROOT) / "neurosign").rglob("*.py")):
        if "_vendor" in str(path) or path.name.startswith("__"):
            continue
        for line in path.read_text().splitlines():
            m = re.match(r"\s*from \.\w* import (.+)$", line)
            if not m:
                continue
            for part in m.group(1).split(","):
                # Only the imported NAME matters, not anything after `as`.
                name = part.strip().split(" as ")[0].strip()
                if re.fullmatch(r"_[a-z]\w*", name):
                    offenders.append(f"{path.name}: imports private {name}")
    record("no private cross-module imports", not offenders,
           "; ".join(offenders) if offenders else "clean")


def main():
    ap = argparse.ArgumentParser()
    # --quick is accepted for compatibility with older invocations. It no longer
    # skips the emulated traces: those are the only tests that prove the tracer
    # and the firmware agree, and a fast suite that skips them is how the
    # tracer's four decoder defects survived for as long as they did.
    ap.add_argument("--quick", action="store_true",
                    help="accepted for compatibility; all tests always run")
    ap.parse_args()

    # Order matters: the tracer gate runs first because every emulated result
    # downstream is meaningless if the decoder is wrong.
    for fn in (test_tracer_conformance, test_gate_fails_closed,
               test_gate_enforces_every_budget, test_cost_matrix_is_tagged,
               test_policy_hash_based_coverage, test_alg_name_aliases,
               test_provisioning_is_advisory):
        ok, detail = fn()
        record(fn.__name__.replace("test_", "").replace("_", " "), ok, detail)

    test_shake()
    with tempfile.TemporaryDirectory() as tmp:
        test_mldsa(tmp)
        test_lms(tmp)
        test_dsse_attestation(tmp)
        test_ledger_chain(tmp)
        test_sarif_shape(tmp)
        test_emulated(tmp)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("failed: " + ", ".join(FAIL))
    return 1 if FAIL else 0



# ---------------------------------------------------------------- tracer gate
# The tracer's decoder had four defects that produced wrong results *silently*
# (see tests/harness/tracer_conformance.py). Nothing that depends on emulation
# may run before this passes, so it is the first test in the suite.
def test_tracer_conformance() -> None:
    script = HERE / "harness" / "tracer_conformance.py"
    r = subprocess.run([sys.executable, str(script)], capture_output=True, text=True)
    detail = ""
    for line in r.stdout.splitlines():
        if "checks" in line or line.startswith("  FAIL"):
            detail = line.strip()
            break
    return r.returncode == 0, detail or r.stderr[-300:]


def test_gate_fails_closed() -> None:
    from neurosign import budget as gate
    matrix = gate.load_matrix(pathlib.Path(ROOT) / "docs" / "verify-cost-matrix.json")
    cfg = gate.load_config(pathlib.Path(ROOT) / "neurosign.yaml")
    res = gate.evaluate(matrix, cfg, alg="SLH-DSA-192f", artifact="ota_firmware")
    if res.ok:
        return False, "gate passed an algorithm with no measurement"
    dims = [f.dimension for f in res.failures]
    return "measurement_present" in dims, f"failed closed on {dims}"


def test_gate_enforces_every_budget() -> None:
    """Every budget key in neurosign.yaml must be checked by the gate.

    A budget nobody reads is documentation, not a gate.
    """
    from neurosign import budget as gate
    matrix = gate.load_matrix(pathlib.Path(ROOT) / "docs" / "verify-cost-matrix.json")
    cfg = gate.load_config(pathlib.Path(ROOT) / "neurosign.yaml")
    res = gate.evaluate(matrix, cfg, alg="ML-DSA-44", artifact="ota_firmware",
                        energy_model=gate.load_config(pathlib.Path(ROOT) / "energy" / "generic-rv32.yaml"))
    seen = {f.dimension for f in res.findings}
    expected = {"verify_peak_ram", "verify_working_ram_total", "signature_bytes",
                "code_bytes_emitted", "radio_bytes_per_update_extra",
                "verify_latency_ms", "battery_life_impact_pct"}
    missing = expected - seen
    return not missing, f"dimensions checked: {len(seen)}" + (f", MISSING {missing}" if missing else "")


def test_cost_matrix_is_tagged() -> None:
    """No emulated number may be reported without its provenance tag."""
    import json
    m = json.loads((pathlib.Path(ROOT) / "docs" / "verify-cost-matrix.json").read_text())
    bad = []
    for row in m["rows"]:
        for k, v in row.items():
            if isinstance(v, dict) and "value" in v and "tag" not in v:
                bad.append(f"{row['algorithm']}.{k}")
            if isinstance(v, dict) and v.get("tag") == "measured":
                bad.append(f"{row['algorithm']}.{k} claims `measured` but is emulated")
    return not bad, (f"{len(m['rows'])} rows all tagged" if not bad else str(bad))


if __name__ == "__main__":
    sys.exit(main())
