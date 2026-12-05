"""Deterministic RV32IMAC instruction tracer.

Why this exists
---------------
Architecture §4.2C proposed QEMU ``rv32imac`` + ``-d plugin`` for dynamic
instruction counts. That is the right *idea* and the wrong *dependency*: QEMU
system-mode is a heavy install, TCG icount is not guaranteed identical across
host architectures, and the CV32E40P core that actually ships in Pulsar has no
mainline model.

This module is a small, self-contained RV32IMAC interpreter that:

  * executes *real* compiled RISC-V ELF binaries (zig cc / riscv64-gcc with
    ``-march=rv32imac``), so counts come from actual compiled crypto code,
  * counts every retired instruction exactly (compressed instructions count 1,
    matching ``mcycle`` on real hardware),
  * classifies instructions so the energy model can price them separately
    (integer ALU / 32x32 multiply / load / store / branch / jump),
  * measures peak stack via a canary-filled stack window,
  * is bit-for-bit deterministic across runs and hosts.

Fidelity statement (do not overclaim)
-------------------------------------
Instruction-accurate, not cycle-accurate. No pipeline stalls, flash wait
states, or I-cache misses. Those enter the energy model as separately tagged
``modeled`` terms. Figures from here are tagged ``measured`` for *instruction
count* and ``modeled`` for *energy*.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

try:
    from elftools.elf.elffile import ELFFile
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "pyelftools is required for the emulation harness (pip install pyelftools)"
    ) from exc


CLS_ALU = "alu"
CLS_MULDIV = "muldiv"
CLS_LOAD = "load"
CLS_STORE = "store"
CLS_BRANCH = "branch"
CLS_JUMP = "jump"
CLASSES = (CLS_ALU, CLS_MULDIV, CLS_LOAD, CLS_STORE, CLS_BRANCH, CLS_JUMP)


class Trap(Exception):
    """Architectural trap (fetch/load/store fault or illegal instruction)."""


@dataclass
class ExecResult:
    instructions: int = 0
    classes: dict[str, int] = field(default_factory=lambda: {c: 0 for c in CLASSES})
    compressed: int = 0
    peak_stack_bytes: int = 0
    exit_code: int = 0
    #: a1 at the ecall. The firmware images use this as a self-check word so a
    #: harness can distinguish "the program agrees this was an accept" from
    #: "the program returned something and we guessed at its meaning".
    aux: int = 0
    reason: str = "halt"  # halt | ecall | max_instr | crash
    traps: list[str] = field(default_factory=list)
    regions: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "instructions": self.instructions,
            "classes": dict(self.classes),
            "compressed": self.compressed,
            "peak_stack_bytes": self.peak_stack_bytes,
            "exit_code": self.exit_code,
            "aux": self.aux,
            "reason": self.reason,
            "traps": list(self.traps),
            "regions": dict(self.regions),
        }


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


class RV32:
    """RV32IMAC interpreter over a 4 MiB flat window."""

    WINDOW = 0x00400000  # 4 MiB
    DEFAULT_BASE = 0x10000  # zig freestanding linker default

    def __init__(self, base: int = DEFAULT_BASE) -> None:
        self.base = base
        self.mem = bytearray(self.WINDOW)
        self.x = [0] * 32
        self.pc = 0
        self.entry = 0
        self.res = ExecResult()
        self._cache: dict[int, tuple] = {}
        self.symbols: dict[str, int] = {}
        self.regions: dict[str, tuple[int, int]] = {}
        self.stack_top = 0
        self.stack_size = 0
        self._canary = 0xA5

    # ------------------------------------------------------------------ #
    # memory
    # ------------------------------------------------------------------ #
    def _in(self, addr: int, size: int) -> bool:
        return self.base <= addr and addr + size <= self.base + self.WINDOW

    def _load(self, addr: int, size: int, signed: bool) -> int:
        if not self._in(addr, size):
            raise Trap(f"load fault @0x{addr:08x}")
        off = addr - self.base
        v = int.from_bytes(self.mem[off : off + size], "little")
        return _sext(v, size * 8) if signed else v

    def _store(self, addr: int, size: int, value: int) -> None:
        if not self._in(addr, size):
            raise Trap(f"store fault @0x{addr:08x}")
        off = addr - self.base
        self.mem[off : off + size] = (value & ((1 << (size * 8)) - 1)).to_bytes(
            size, "little"
        )

    # ------------------------------------------------------------------ #
    # ELF loading
    # ------------------------------------------------------------------ #
    def load_elf(self, path: str) -> None:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            if elf["e_machine"] != "EM_RISCV":
                raise ValueError(f"{path}: not a RISC-V ELF")
            if elf.elfclass != 32:
                raise ValueError(f"{path}: expected ELF32, got ELF{elf.elfclass}")
            self.entry = self.pc = elf["e_entry"]
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD":
                    continue
                addr = seg["p_vaddr"]
                data = seg.data()
                span = max(len(data), seg["p_memsz"], 1)
                if not self._in(addr, span):
                    raise ValueError(f"{path}: segment 0x{addr:x} outside window")
                off = addr - self.base
                self.mem[off : off + len(data)] = data
                if seg["p_memsz"] > len(data):
                    self.mem[off + len(data) : off + seg["p_memsz"]] = bytes(
                        seg["p_memsz"] - len(data)
                    )
            symtab = elf.get_section_by_name(".symtab")
            if symtab is not None:
                for sym in symtab.iter_symbols():
                    if sym.name and sym["st_value"]:
                        self.symbols.setdefault(sym.name, sym["st_value"])
            for sh in elf.iter_sections():
                if (sh["sh_flags"] & 0x2) and sh["sh_size"]:
                    self.regions.setdefault(sh.name, (sh["sh_addr"], sh["sh_size"]))

    def stack_init(self, top: int, size: int, canary: int = 0xA5) -> None:
        if not self._in(top - size, size):
            raise ValueError("stack window outside emulated memory")
        self.stack_top, self.stack_size = top, size
        self.mem[top - size - self.base : top - self.base] = bytes([canary]) * size
        self._canary = canary
        self.x[2] = top
        self.x[8] = top
        self.x[3] = self.base + 0x1000

    def peak_stack(self) -> int:
        if not self.stack_size:
            return 0
        start = self.stack_top - self.stack_size - self.base
        end = self.stack_top - self.base
        mem, canary = self.mem, self._canary
        for i in range(start, end):
            if mem[i] != canary:
                return end - i
        return 0

    # ------------------------------------------------------------------ #
    # execution
    # ------------------------------------------------------------------ #
    def run(
        self,
        max_instr: int = 50_000_000,
        stop_at: set[str] | None = None,
        trace_hook: Callable[[int], None] | None = None,
    ) -> ExecResult:
        stop_addrs = {self.symbols[s] for s in (stop_at or ()) if s in self.symbols}
        res, x, cache = self.res, self.x, self._cache
        classes = res.classes
        pc, n = self.entry, 0
        muldiv = self._muldiv
        # Local binding + a wrapper that preserves x0. Every architectural
        # write goes through `wr`; x0 is hard-wired to zero in RISC-V, and
        # LLVM legitimately emits `lw zero, ...` to fault-probe a stack slot
        # (crt0-less images hit this on every `li` after it). Writing x0 there
        # made `li rd, K` -- which expands to `addi rd, x0, K` -- produce
        # garbage, and the resulting miscompilation was invisible on the host.
        x = self.x

        def wr(idx: int, val: int) -> None:
            if idx:
                x[idx] = val & 0xFFFFFFFF

        while n < max_instr:
            if stop_addrs and pc in stop_addrs:
                res.reason = "halt"
                break
            info = cache.get(pc)
            if info is None:
                try:
                    info = cache[pc] = self._decode(pc)
                except Trap as exc:
                    res.traps.append(str(exc))
                    res.reason = "crash"
                    break
            op = info[0]
            nxt = pc + info[1]
            try:
                if op == 1:  # LUI
                    wr(info[2], info[3])
                elif op == 2:  # AUIPC
                    wr(info[2], pc + info[3])
                elif op == 3:  # JAL
                    nxt = (pc + info[3]) & 0xFFFFFFFF
                    if info[2]:
                        wr(info[2], pc + info[1])
                    classes[CLS_JUMP] += 1
                elif op == 4:  # JALR
                    target = (x[info[3]] + info[4]) & 0xFFFFFFFE
                    if info[2]:
                        wr(info[2], pc + info[1])
                    nxt = target
                    classes[CLS_JUMP] += 1
                elif op == 5:  # BRANCH
                    a, b, k = x[info[2]], x[info[3]], info[4]
                    if k == 0:
                        take = a == b
                    elif k == 1:
                        take = a != b
                    elif k == 4:
                        take = _sext(a, 32) < _sext(b, 32)
                    elif k == 5:
                        take = _sext(a, 32) >= _sext(b, 32)
                    elif k == 6:
                        take = a < b
                    else:
                        take = a >= b
                    if take:
                        nxt = (pc + info[5]) & 0xFFFFFFFF
                    classes[CLS_BRANCH] += 1
                elif op == 6:  # LOAD
                    wr(info[2], self._load((x[info[3]] + info[4]) & 0xFFFFFFFF,
                                           info[5], info[6]))
                    classes[CLS_LOAD] += 1
                elif op == 7:  # STORE
                    self._store((x[info[2]] + info[4]) & 0xFFFFFFFF, info[5], x[info[3]])
                    classes[CLS_STORE] += 1
                elif op == 8:  # OP-IMM  (op, len, f3, rs1, imm, rd)
                    a, k, imm, rd = x[info[3]], info[2], info[4], info[5]
                    if k == 0:
                        v = a + imm
                    elif k == 1:
                        v = a << (imm & 31)
                    elif k == 2:
                        v = int(_sext(a, 32) < imm)
                    elif k == 3:
                        v = int(a < (imm & 0xFFFFFFFF))
                    elif k == 4:
                        v = a ^ imm
                    elif k == 5:
                        v = ((_sext(a, 32) >> (imm & 31)) if imm & 0x400
                             else (a >> (imm & 31)))
                    elif k == 6:
                        v = a | imm
                    else:
                        v = a & imm
                    wr(rd, v)
                elif op == 9:  # OP  (op, len, k, rs1, rs2, rd)
                    k, a, b, rd = info[2], x[info[3]], x[info[4]], info[5]
                    sh = b & 31
                    if k == 0:
                        v = a + b                       # ADD
                    elif k == 20:
                        v = a - b                       # SUB
                    elif k == 1:
                        v = a << sh                     # SLL
                    elif k == 2:
                        v = int(_sext(a, 32) < _sext(b, 32))   # SLT
                    elif k == 3:
                        v = int(a < b)                  # SLTU
                    elif k == 4:
                        v = a ^ b                       # XOR
                    elif k == 5:
                        v = a >> sh                     # SRL
                    elif k == 21:
                        v = _sext(a, 32) >> sh          # SRA
                    elif k == 6:
                        v = a | b                       # OR   (f3 = 6)
                    elif k == 7:
                        v = a & b                       # AND  (f3 = 7)
                    elif 32 <= k < 40:                  # M extension
                        v = muldiv(k - 32, a, b)
                        classes[CLS_MULDIV] += 1
                    else:
                        raise Trap(f"bad OP code {k}")
                    wr(rd, v)
                elif op == 10:  # FENCE
                    pass
                elif op == 11:  # ECALL / EBREAK — toy exit ABI: a0 = status
                    res.exit_code = x[10] & 0xFF
                    res.aux = x[11] & 0xFFFFFFFF
                    res.reason = "ecall"
                    n += 1
                    break
                elif op == 12:  # CSR read/write (rdcycle, rdinstret)
                    wr(info[2], 0)
                else:
                    raise Trap(f"unhandled op {op}")
            except Trap as exc:
                res.traps.append(str(exc))
                res.reason = "crash"
                break

            if op <= 2 or op >= 8:
                classes[CLS_ALU] += 1
            if info[1] == 2:
                res.compressed += 1
            n += 1
            pc = nxt
            if trace_hook is not None:
                trace_hook(pc)
        else:
            res.reason = "max_instr"

        res.instructions = n
        res.regions = {k: v[1] for k, v in self.regions.items()}
        res.peak_stack_bytes = self.peak_stack()
        return res

    # ------------------------------------------------------------------ #
    # M extension
    # ------------------------------------------------------------------ #
    @staticmethod
    def _muldiv(k: int, a: int, b: int) -> int:
        sa, sb = _sext(a, 32), _sext(b, 32)
        if k == 0:
            return (sa * sb) & 0xFFFFFFFF
        if k == 1:
            return ((sa * sb) >> 32) & 0xFFFFFFFF
        if k == 2:
            return ((sa * b) >> 32) & 0xFFFFFFFF
        if k == 3:
            return ((a * b) >> 32) & 0xFFFFFFFF
        if k == 4:
            if b == 0:
                return 0xFFFFFFFF
            if sa == -(2**31) and sb == -1:
                return a
            q = abs(sa) // abs(sb)
            return (-q if (sa < 0) != (sb < 0) else q) & 0xFFFFFFFF
        if k == 5:
            return 0xFFFFFFFF if b == 0 else a // b
        if k == 6:
            if b == 0:
                return a
            if sa == -(2**31) and sb == -1:
                return 0
            q = abs(sa) // abs(sb)
            q = -q if (sa < 0) != (sb < 0) else q
            return (sa - q * sb) & 0xFFFFFFFF
        return a if b == 0 else a % b

    # ------------------------------------------------------------------ #
    # decoders — return (op, length, ...)
    # ------------------------------------------------------------------ #
    def _decode(self, pc: int) -> tuple:
        if not self._in(pc, 4):
            raise Trap(f"fetch fault @0x{pc:08x}")
        off = pc - self.base
        hw = self.mem[off] | (self.mem[off + 1] << 8)
        if (hw & 0x3) != 0x3:
            return self._decode_c(hw)
        w = int.from_bytes(self.mem[off : off + 4], "little")
        opcode = w & 0x7F
        rd = (w >> 7) & 0x1F
        f3 = (w >> 12) & 0x7
        rs1 = (w >> 15) & 0x1F
        rs2 = (w >> 20) & 0x1F
        f7 = (w >> 25) & 0x7F

        if opcode == 0x37:  # LUI
            return (1, 4, rd, w & 0xFFFFF000)
        if opcode == 0x17:  # AUIPC
            return (2, 4, rd, w & 0xFFFFF000)
        if opcode == 0x6F:  # JAL
            imm = _sext(((((w >> 31) & 1) << 20) | (((w >> 12) & 0xFF) << 12)
                         | (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3FF) << 1)), 21)
            return (3, 4, rd, imm)
        if opcode == 0x67:  # JALR
            return (4, 4, rd, rs1, _sext(w >> 20, 12))
        if opcode == 0x63:  # BRANCH
            imm = _sext(((((w >> 31) & 1) << 12) | (((w >> 7) & 1) << 11)
                         | (((w >> 25) & 0x3F) << 5) | (((w >> 8) & 0xF) << 1)), 13)
            return (5, 4, rs1, rs2, f3, imm)
        if opcode == 0x03:  # LOAD
            return (6, 4, rd, rs1, _sext(w >> 20, 12), 1 << (f3 & 3), f3 in (0, 1, 2))
        if opcode == 0x23:  # STORE
            imm = _sext((((w >> 25) << 5) | ((w >> 7) & 0x1F)), 12)
            return (7, 4, rs1, rs2, imm, 1 << (f3 & 3))
        if opcode == 0x13:  # OP-IMM
            return (8, 4, f3, rs1, _sext(w >> 20, 12), rd)
        if opcode == 0x33:  # OP
            # Internal opcodes must be *distinct* per operation. The previous
            # version reused f3 as the internal code and then special-cased SUB
            # and SRA into codes 1 and 7, which collided with SLL and OR: every
            # base-ISA ALU op from XOR upward executed as the op one slot below
            # it (XOR as SLTU, SRL as XOR, ...). Keccak is almost entirely XOR,
            # so every hash in the firmware silently came out wrong while the
            # trace still looked plausible.
            #
            #   0 ADD  1 SLL  2 SLT  3 SLTU  4 XOR  5 SRL  6 OR  7 AND
            #   20 SUB  21 SRA
            #   32..39 M extension (mul, mulh, mulhsu, mulhu, div, divu, rem, remu)
            if f7 == 0x01:
                k = 32 + f3
            elif f7 == 0x20 and f3 == 0x0:
                k = 20                      # SUB
            elif f7 == 0x20 and f3 == 0x5:
                k = 21                      # SRA
            else:
                k = f3
            return (9, 4, k, rs1, rs2, rd)
        if opcode == 0x0F:  # FENCE
            return (10, 4)
        if opcode == 0x73:  # SYSTEM
            return (11, 4) if f3 == 0 else (12, 4, rd)
        raise Trap(f"illegal instruction 0x{w:08x} @0x{pc:08x}")

    def _decode_c(self, hw: int) -> tuple:
        q, f3 = hw & 0x3, (hw >> 13) & 0x7
        rd = (hw >> 7) & 0x1F
        rs2 = (hw >> 2) & 0x1F
        rdc = ((hw >> 2) & 0x7) + 8
        rs1c = ((hw >> 7) & 0x7) + 8

        if q == 0:
            if f3 == 0:  # C.ADDI4SPN
                imm = ((((hw >> 7) & 0xF) << 6) | (((hw >> 11) & 0x3) << 4)
                       | (((hw >> 5) & 0x1) << 3) | (((hw >> 6) & 0x1) << 2))
                if imm == 0:
                    raise Trap("reserved C.ADDI4SPN with zero immediate")
                return (8, 2, 0, 2, imm, rdc)
            if f3 == 2:  # C.LW
                imm = (((hw >> 10) & 0x7) << 3) | (((hw >> 6) & 0x1) << 2) | (
                    ((hw >> 5) & 0x1) << 6)
                return (6, 2, rdc, rs1c, imm, 4, False)
            if f3 == 6:  # C.SW
                imm = (((hw >> 10) & 0x7) << 3) | (((hw >> 6) & 0x1) << 2) | (
                    ((hw >> 5) & 0x1) << 6)
                return (7, 2, rs1c, rdc, imm, 4)
            raise Trap(f"illegal C 0x{hw:04x}")

        if q == 1:
            imm6 = _sext((((hw >> 12) & 1) << 5) | ((hw >> 2) & 0x1F), 6)
            if f3 == 0:  # C.ADDI / C.NOP
                return (8, 2, 0, rd, imm6, rd)
            if f3 == 1:  # C.JAL
                return (3, 2, 1, self._cj_imm(hw))
            if f3 == 2:  # C.LI
                return (8, 2, 0, 0, imm6, rd)
            if f3 == 3:
                if rd == 2:  # C.ADDI16SP
                    imm = _sext(((((hw >> 12) & 1) << 9) | (((hw >> 6) & 1) << 4)
                                 | (((hw >> 5) & 1) << 6) | (((hw >> 3) & 0x3) << 7)
                                 | (((hw >> 2) & 1) << 5)), 10)
                    return (8, 2, 0, 2, imm, 2)
                imm = _sext((((hw >> 12) & 1) << 17) | (((hw >> 2) & 0x1F) << 12), 18)
                return (1, 2, rd, imm & 0xFFFFF000)
            if f3 == 4:
                f2 = (hw >> 10) & 0x3
                sh = (((hw >> 12) & 1) << 5) | ((hw >> 2) & 0x1F)
                if f2 == 0:  # C.SRLI
                    return (8, 2, 5, rs1c, sh, rs1c)
                if f2 == 1:  # C.SRAI
                    return (8, 2, 5, rs1c, sh | 0x400, rs1c)
                if f2 == 2:  # C.ANDI
                    return (8, 2, 7, rs1c, imm6, rs1c)
                # C.SUB / C.XOR / C.OR / C.AND, in the CA-format bit order.
                # These must use the same internal OP codes as the 32-bit
                # decoder; reusing the pre-fix numbering here silently turned
                # C.OR into C.BEQZ's opcode and produced zeroed digests.
                k = {0: 20, 1: 4, 2: 6, 3: 7}[(hw >> 5) & 0x3]
                return (9, 2, k, rs1c, rdc, rs1c)
            if f3 == 5:  # C.J
                return (3, 2, 0, self._cj_imm(hw))
            if f3 == 6:  # C.BEQZ
                return (5, 2, rs1c, 0, 0, self._cb_imm(hw))
            return (5, 2, rs1c, 0, 1, self._cb_imm(hw))  # C.BNEZ

        if q == 2:
            # C.SLLI(000) C.LWSP(010) reg-group(100) C.SWSP(110)
            if f3 == 0:  # C.SLLI
                if (hw >> 12) & 1:
                    raise Trap(f"illegal C.SLLI shamt6 on RV32 0x{hw:04x}")
                return (8, 2, 1, rd, (hw >> 2) & 0x1F, rd)
            if f3 == 2:  # C.LWSP
                if rd == 0:
                    raise Trap("reserved C.LWSP")
                imm = ((((hw >> 12) & 1) << 5) | (((hw >> 4) & 0x7) << 2)
                       | (((hw >> 2) & 0x3) << 6))
                return (6, 2, rd, 2, imm, 4, False)
            if f3 == 6:  # C.SWSP
                imm = (((hw >> 9) & 0xF) << 2) | (((hw >> 7) & 0x3) << 6)
                return (7, 2, 2, rs2, imm, 4)
            if f3 == 4:  # C.JR / C.JALR / C.MV / C.ADD / C.EBREAK
                bit12 = (hw >> 12) & 1
                if rd == 0 and rs2 == 0:
                    return (11, 2) if bit12 else (4, 2, 0, 0, 0)   # C.EBREAK / reserved
                if rs2 == 0:
                    return (4, 2, 0, rd, 0)                        # C.JR
                if rd == 0:
                    return (4, 2, 1, rs2, 0)                       # C.JALR
                # bit12 == 0 -> C.MV (rs1 = x0); bit12 == 1 -> C.ADD (rs1 = rd)
                rs1 = rd if bit12 else 0
                return (9, 2, 0, rs1, rs2, rd)
            raise Trap(f"illegal C 0x{hw:04x}")

        raise Trap(f"illegal C 0x{hw:04x}")

    @staticmethod
    def _cj_imm(hw: int) -> int:
        return _sext(((((hw >> 12) & 1) << 11) | (((hw >> 11) & 1) << 4)
                      | (((hw >> 9) & 0x3) << 8) | (((hw >> 8) & 1) << 10)
                      | (((hw >> 7) & 1) << 6) | (((hw >> 6) & 1) << 7)
                      | (((hw >> 3) & 0x7) << 1) | (((hw >> 2) & 1) << 5)), 12)

    @staticmethod
    def _cb_imm(hw: int) -> int:
        return _sext(((((hw >> 12) & 1) << 8) | (((hw >> 10) & 0x3) << 3)
                      | (((hw >> 5) & 0x3) << 6) | (((hw >> 3) & 0x3) << 1)
                      | (((hw >> 2) & 1) << 5)), 9)


def run_elf(
    path: str,
    max_instr: int = 50_000_000,
    stack_top: int | None = None,
    stack_size: int = 0x10000,
    stop_at: set[str] | None = None,
    entry: int | None = None,
) -> ExecResult:
    """Load and execute an ELF, returning counts. Deterministic by construction."""
    cpu = RV32()
    cpu.load_elf(path)
    if entry is not None:
        cpu.entry = cpu.pc = entry
    top = stack_top or (cpu.base + cpu.WINDOW - 0x1000)
    cpu.stack_init(top, stack_size)
    # `run` populates res.classes but it was never handed back, so every caller
    # that needed per-class counts had to construct a second CPU and run the
    # image again -- and constructing one directly skips `stack_init` above,
    # which makes sp start at 0 and the first `sw ra, -4(sp)` fault. That path
    # silently returned zero counts for a crash, which is how a broken energy
    # model produced 0.0 uJ for every algorithm instead of raising.
    return cpu.run(max_instr=max_instr, stop_at=stop_at)
