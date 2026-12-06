"""The one place that knows how to turn C into a RISC-V binary.

Three files previously each carried their own copy of the Zig invocation and the
`riscv32-freestanding-none` triple: `bench.py`, `tests/harness/harness` drivers,
and `tests/run_tests.py`. They could drift apart silently, and a measurement is
only comparable to another measurement if both were produced by the same flags.

Everything about the target lives here: the CPU string, the freestanding flags,
the entry symbol, the fact that there is no libc and no libcalls. Callers ask
for "the ML-DSA-44 verify image" or "the self-test image" and get a path back.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIRMWARE = ROOT / "firmware"
COMMON = FIRMWARE / "common"


class ToolchainError(RuntimeError):
    """The cross-compiler is missing or the build failed."""


def _find_zig() -> str:
    """Locate the Zig driver.

    Zig is used because it is the only riscv32 freestanding C compiler available
    without a full custom toolchain: clang has no riscv32 target on this image and
    there is no packaged riscv32 gcc. The lookup order is: PATH, then the
    pip-installed wheel.
    """
    exe = shutil.which("zig")
    if exe:
        return exe
    try:
        import ziglang
        cand = Path(ziglang.__file__).parent / "zig"
        if cand.exists():
            return str(cand)
    except ImportError:
        pass
    raise ToolchainError(
        "no zig found. Install it with `pip install ziglang`, or put `zig` on "
        "PATH. It supplies the riscv32 freestanding C compiler.")


@dataclass(frozen=True)
class Target:
    """The exact compiler configuration every measurement is taken with."""

    # RV32IMC, matching the CV32E40P control core used on parts like Innatera's
    # Pulsar. The A (atomic) extension is deliberately absent: our verifier is
    # single-threaded and CV32E40P does not implement it, so targeting M+A+C
    # would produce code the real core cannot execute.
    cpu: str = "baseline_rv32+m+c"
    triple: str = "riscv32-freestanding-none"
    # Soft-float ABI. The verifier uses no floating point, and the default
    # (double-float) will not link against freestanding firmware built for a
    # soft-float runtime. Confirmed to produce identical code size and identical
    # instruction count to the default build, so this costs nothing.
    abi: str = "ilp32"
    opt: str = "-O2"
    entry: str = "__start"

    def flags(self) -> list[str]:
        # Deliberately explicit: -nostdlib and -ffreestanding are what make the
        # resulting instruction count meaningful. -fno-builtin stops the compiler
        # from turning a loop into a memset call that does not exist here.
        return [
            # Zig 0.17's `cc` uses GNU-style `--target=`; the single-dash
            # spelling that older clang accepted is now rejected, and
            # `-target foo` is parsed as a stray input file. Kept as one
            # constant argument so this cannot rot in three places again.
            "cc", f"--target={self.triple}", f"-mcpu={self.cpu}",
            f"-mabi={self.abi}", self.opt,
            "-nostdlib", "-ffreestanding", "-fno-builtin",
            "-Wl,-e," + self.entry,
            "-I", str(COMMON),
        ]


DEFAULT_TARGET = Target()


@dataclass(frozen=True)
class ImageSpec:
    """A firmware image to build: sources plus the macros that select a variant."""

    name: str
    sources: tuple[Path, ...]
    includes: tuple[Path, ...] = ()
    defines: dict[str, str] = field(default_factory=dict)

    def compile(self, out: Path, target: Target = DEFAULT_TARGET) -> Path:
        cmd = [_find_zig()] + target.flags()
        for inc in self.includes:
            cmd += ["-I", str(inc)]
        for k, v in self.defines.items():
            cmd.append(f"-D{k}={v}")
        cmd += ["-o", str(out)]
        cmd += [str(s) for s in self.sources]

        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise ToolchainError(
                f"build failed for {self.name}:\n{proc.stderr[-3000:]}")
        if not Path(out).exists():
            raise ToolchainError(f"build produced no output for {self.name}")
        return Path(out)


# --------------------------------------------------------------------- images
def mldsa_image(level: str) -> ImageSpec:
    """The ML-DSA verify image for one FIPS 204 level ("44" / "65" / "87")."""
    return ImageSpec(
        name=f"verify-mldsa-{level}",
        sources=(FIRMWARE / "verify-mldsa" / "main.c",
                 COMMON / "ns_shake.c", COMMON / "ns_mldsa.c"),
        includes=(FIRMWARE / "verify-mldsa",),
        defines={"NS_MLDSA_LEVEL": level},
    )


def lms_image(height: int) -> ImageSpec:
    """The LMS verify image for a tree height (5 or 10)."""
    return ImageSpec(
        name=f"verify-lms-h{height}",
        sources=(FIRMWARE / "verify-lms" / "main.c", COMMON / "ns_lms.c"),
        includes=(FIRMWARE / "verify-lms",),
        defines={"NS_LMS_H": str(height)},
    )


#: SLH-DSA variants this build can measure, mapped to the vendored reference's
#: params header and the macro that selects the bundled vector.
#:
#: The hash family is a real choice and not a cosmetic one: SHAKE needs a 64-bit
#: permutation, and RV32 has no 64-bit rotate, so every Keccak lane operation
#: decomposes into shift-and-or pairs. SHA-2 is native 32-bit work. On this core
#: the SHA2 sets verify about 3x faster, which is why they are in the matrix
#: rather than being left as an untested footnote.
SLH_PARAMS = {
    "shake-128s": ("sphincs-shake-128s", "SLH_PARAM_128S"),
    "shake-128f": ("sphincs-shake-128f", "SLH_PARAM_128F"),
    "shake-192s": ("sphincs-shake-192s", None),
    "sha2-128s": ("sphincs-sha2-128s", "SLH_PARAM_128S_SHA2"),
    "sha2-128f": ("sphincs-sha2-128f", "SLH_PARAM_128F_SHA2"),
    "sha2-192s": ("sphincs-sha2-192s", "SLH_PARAM_192S_SHA2"),
}

#: Hash-family source files. Only one family is linked per image, so the two
#: implementations never collide on a symbol.
_SLH_HASH_SOURCES = {
    "shake": ("fips202.c", "hash_shake.c", "thash_shake_robust.c"),
    "sha2": ("sha2.c", "hash_sha2.c", "thash_sha2_robust.c"),
}
_SLH_CORE_SOURCES = ("address.c", "merkle.c", "fors.c", "wots.c", "utils.c",
                     "utilsx1.c", "wotsx1.c", "sign.c")


def slhdsa_image(param: str) -> ImageSpec:
    """The SLH-DSA verify image for one FIPS 205 parameter set.

    The sources are the vendored PySPX 0.5.0 reference, pruned to the SHAKE
    variant. `params.h` includes `params/params-<PARAMS>.h` by name, so PARAMS
    is not optional; the bit that selects which bundled vector header `main.c`
    compiles in is a separate macro.
    """
    ref = FIRMWARE / "verify-slhdsa" / "ref"
    params_name, param_macro = SLH_PARAMS[param]
    family = param.split("-")[0]
    defines = {"PARAMS": params_name}
    if param_macro:
        defines[param_macro] = "1"
    return ImageSpec(
        name=f"verify-slhdsa-{param}",
        sources=(
            FIRMWARE / "verify-slhdsa" / "main.c",
            FIRMWARE / "verify-slhdsa" / "sphincs_stub.c",
            FIRMWARE / "verify-slhdsa" / "ns_mem_impl.c",
        ) + tuple(ref / f for f in _SLH_HASH_SOURCES[family] + _SLH_CORE_SOURCES),
        includes=(FIRMWARE / "verify-slhdsa", ref),
        defines=defines,
    )


def selftest_image() -> ImageSpec:
    """The on-target self-test. This is the tracer's gate, not a demo."""
    return ImageSpec(
        name="selftest",
        sources=(FIRMWARE / "selftest" / "main.c",
                 COMMON / "ns_shake.c", COMMON / "ns_mldsa.c",
                 COMMON / "ns_lms.c"),
    )


ALL_MLDSA_LEVELS = ("44", "65", "87")
ALL_LMS_HEIGHTS = (5, 10)
ALL_SLH_PARAMS = tuple(SLH_PARAMS)
