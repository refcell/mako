/* Native differential + vector + seeded fuzz tests for ARMv8.2 SHA3 Keccak-f[1600]. */
#include "mako/abi.inc"

.text

/* Compare 200-byte Keccak states: returns 1 if equal, 0 otherwise. */
FN_BEGIN mako_keccak_sha3_eq200
    mov     x2, #25
    mov     x3, #0
.Lkseq_l:
    ldr     x4, [x0], #8
    ldr     x5, [x1], #8
    eor     x4, x4, x5
    orr     x3, x3, x4
    subs    x2, x2, #1
    b.ne    .Lkseq_l
    cmp     x3, #0
    cset    x0, eq
    ret
FN_END mako_keccak_sha3_eq200

/* Test: differential fuzz mako_keccak_round_sha3, mako_keccak_f1600_sha3, and
 * mako_keccak_f1600_2x_sha3 against scalar reference over 64 seeded random states. */
FN_BEGIN mako_test_keccak_sha3_differential
    sub     sp, sp, #912
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48(32), st_a=#80(200), st_b=#288(200), ref_a=#496(200), ref_b=#704(200) */

    add     x0, sp, #48
    mov     x1, #0x5348
    movk    x1, #0x4133, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #64
.Lks3_outer:
    /* Fill st_a & ref_a, st_b & ref_b with identical random lanes. */
    mov     x20, #0
.Lks3_fill:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #80
    str     x0, [x1, x20]
    add     x1, sp, #496
    str     x0, [x1, x20]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #288
    str     x0, [x1, x20]
    add     x1, sp, #704
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #200
    b.lo    .Lks3_fill

    /* 1. Single-round exact match: mako_keccak_round_sha3 vs mako_keccak_round */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x21, x0
    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_keccak_round_sha3)
    add     x0, sp, #496
    mov     x1, x21
    bl      SYM(mako_keccak_round)
    add     x0, sp, #80
    add     x1, sp, #496
    bl      SYM(mako_keccak_sha3_eq200)
    cbz     x0, .Lks3_fail

    /* 2. Full 24-round 1x match: mako_keccak_f1600_sha3 vs mako_keccak_f1600_scalar */
    add     x0, sp, #80
    bl      SYM(mako_keccak_f1600_sha3)
    add     x0, sp, #496
    bl      SYM(mako_keccak_f1600_scalar)
    add     x0, sp, #80
    add     x1, sp, #496
    bl      SYM(mako_keccak_sha3_eq200)
    cbz     x0, .Lks3_fail

    /* 3. Full 24-round 2x match: mako_keccak_f1600_2x_sha3 vs 2x scalar */
    add     x0, sp, #80
    add     x1, sp, #288
    bl      SYM(mako_keccak_f1600_2x_sha3)
    add     x0, sp, #496
    bl      SYM(mako_keccak_f1600_scalar)
    add     x0, sp, #704
    bl      SYM(mako_keccak_f1600_scalar)
    add     x0, sp, #80
    add     x1, sp, #496
    bl      SYM(mako_keccak_sha3_eq200)
    cbz     x0, .Lks3_fail
    add     x0, sp, #288
    add     x1, sp, #704
    bl      SYM(mako_keccak_sha3_eq200)
    cbz     x0, .Lks3_fail

    subs    x19, x19, #1
    b.ne    .Lks3_outer

    mov     x0, #0
    b       .Lks3_ret
.Lks3_fail:
    mov     x0, #1
.Lks3_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #912
    ret
FN_END mako_test_keccak_sha3_differential
