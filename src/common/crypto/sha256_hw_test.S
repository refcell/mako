/* Native differential + seeded fuzz tests for ARMv8 hardware SHA-256 compression. */
#include "mako/abi.inc"

.text

/* Compare 32-byte buffers: returns 1 if equal, 0 otherwise. */
FN_BEGIN mako_sha256_hw_eq32
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x1, #0]
    ldp     x8, x9, [x1, #16]
    eor     x2, x2, x6
    eor     x3, x3, x7
    eor     x4, x4, x8
    eor     x5, x5, x9
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_sha256_hw_eq32

/* Test: differential fuzz mako_sha256_rounds4_hw, mako_sha256_sched4_hw, and
 * mako_sha256_compress_hw against scalar reference over 128 seeded random inputs. */
FN_BEGIN mako_test_sha256_hw_differential
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32(32), st_hw=#64(32), st_sc=#96(32), blk=#128(64), w_hw=#192(64), w_sc=#256(128) */

    add     x0, sp, #32
    mov     x1, #0x5348
    movk    x1, #0x4132, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #128
.Ls2hw_outer:
    /* Fill st_hw == st_sc (32B) and blk (64B) with random bytes. */
    mov     x20, #0
.Ls2hw_fill_st:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20]
    add     x1, sp, #96
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #32
    b.lo    .Ls2hw_fill_st

    mov     x20, #0
.Ls2hw_fill_blk:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #128
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #64
    b.lo    .Ls2hw_fill_blk

    /* 1. Verify mako_sha256_rounds4_hw vs mako_sha256_rounds4. */
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_sha256_k))
    ADD_PAGEOFF(x1, SYM(mako_sha256_k))
    add     x2, sp, #128
    bl      SYM(mako_sha256_rounds4_hw)

    add     x0, sp, #96
    ADR_PAGE(x1, SYM(mako_sha256_k))
    ADD_PAGEOFF(x1, SYM(mako_sha256_k))
    add     x2, sp, #128
    bl      SYM(mako_sha256_rounds4)

    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_sha256_hw_eq32)
    cbz     x0, .Ls2hw_fail

    /* 2. Verify mako_sha256_sched4_hw vs mako_sha256_schedule_16 first 4 words. */
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_sha256_schedule_load)
    add     x0, sp, #256
    add     x1, sp, #128
    bl      SYM(mako_sha256_schedule_load)
    add     x0, sp, #192
    add     x1, sp, #208
    add     x2, sp, #224
    add     x3, sp, #240
    bl      SYM(mako_sha256_sched4_hw)
    add     x0, sp, #256
    bl      SYM(mako_sha256_schedule_16)
    ldp     x2, x3, [sp, #192]
    ldp     x4, x5, [sp, #320]
    cmp     x2, x4
    b.ne    .Ls2hw_fail
    cmp     x3, x5
    b.ne    .Ls2hw_fail

    /* 3. Verify full 64-round mako_sha256_compress_hw vs mako_sha256_compress_scalar. */
    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_sha256_compress_hw)
    add     x0, sp, #96
    add     x1, sp, #128
    bl      SYM(mako_sha256_compress_scalar)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_sha256_hw_eq32)
    cbz     x0, .Ls2hw_fail

    subs    x19, x19, #1
    b.ne    .Ls2hw_outer

    mov     x0, #0
    b       .Ls2hw_ret
.Ls2hw_fail:
    mov     x0, #1
.Ls2hw_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_test_sha256_hw_differential
