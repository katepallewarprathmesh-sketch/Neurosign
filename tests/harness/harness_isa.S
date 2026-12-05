/* ISA-level conformance probes for the RV32 tracer.
 *
 * These exist because the tracer was found to accept a wrong answer silently:
 * it wrote x0 (violating the hard-wired-zero rule), after which LLVM's
 * `li rd, K` -> `addi rd, x0, K` produced garbage. Every test here fails loudly
 * if a decoded instruction does not match the ISA. They are deliberately
 * hand-written assembly so a compiler cannot mask a decoder bug.
 *
 * Each probe leaves its result in a0 and halts.
 */
    .text

/* 1: x0 is hard-wired zero; writes to it are discarded. */
    .globl probe_x0
probe_x0:
    addi zero, zero, 5
    addi a0, zero, 7
    lw   zero, 0(sp)
    addi a1, zero, 9
    add  a0, a0, a1
    ecall

/* 2: every shift opcode, including the ones LLVM picks for 64-bit rotates */
    .globl probe_shifts
probe_shifts:
    li   t0, 0x80000001
    srli t1, t0, 31          # -> 1
    srai t2, t0, 31          # -> 0xFFFFFFFF
    slli t3, t0, 1           # -> 0x00000002
    sll  t4, t0, t0          # shift by (0x80000001 & 31) = 1 -> 0x00000002
    srl  t5, t0, t0          # -> 0x40000000
    sra  t6, t0, t0          # -> 0xC0000000
    xor  a0, t1, t2          # 1 ^ 0xFFFFFFFF = 0xFFFFFFFE
    xor  a1, t3, t4          # 2 ^ 2 = 0
    xor  a2, t5, t6          # 0x40000000 ^ 0xC0000000 = 0x80000000
    ecall

/* 3: load/store widths and sign extension */
    .globl probe_mem
probe_mem:
    li   t0, 0x89ABCDEF
    sw   t0, -4(sp)
    lb   a0, -4(sp)          # 0xEF -> -17 sign-extended
    lbu  a1, -4(sp)          # 0xEF -> 239
    lh   a2, -2(sp)          # 0x89AB -> sign-extended
    lhu  a3, -2(sp)          # 0x89AB -> 35243
    lw   a4, -4(sp)          # 0x89ABCDEF
    ecall

/* 4: branch/jump semantics */
    .globl probe_branch
probe_branch:
    li   a0, 0
    li   t0, -1
    li   t1, 1
    blt  t0, t1, 1f          # signed: -1 < 1 -> taken
    addi a0, a0, 100         # must be skipped
1:  bltu t0, t1, 2f          # unsigned: 0xFFFFFFFF < 1 -> not taken
    addi a0, a0, 1           # a0 = 1
2:  bge  t1, t0, 3f          # taken
    addi a0, a0, 100
3:  jal  ra, 4f
    addi a0, a0, 100
4:  ecall

/* 5: mul/div/rem (M extension) */
    .globl probe_muldiv
probe_muldiv:
    li   t0, 7
    li   t1, -3
    mul   a0, t0, t1         # -21
    div   a1, t0, t1         # -2 (truncating toward zero)
    rem   a2, t0, t1         # 1
    mulhu a3, t0, t1
    divu  a4, t0, t1         # huge
    ecall
