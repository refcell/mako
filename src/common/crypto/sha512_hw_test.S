/* Native differential + seeded fuzz tests for ARMv8.2 hardware SHA-512 compression. */
#include "mako/abi.inc"

.text

/* Compare 64-byte buffers: returns 1 if equal, 0 otherwise. */
FN_BEGIN mako_sha512_hw_eq64
    mov     x2, #0
    mov     x3, #0
.Ls5hw_eq_lp:
    ldr     x4, [x0, x2]
    ldr     x5, [x1, x2]
    eor     x4, x4, x5
    orr     x3, x3, x4
    add     x2, x2, #8
    cmp     x2, #64
    b.lo    .Ls5hw_eq_lp
    cmp     x3, #0
    cset    x0, eq
    ret
FN_END mako_sha512_hw_eq64

/* Test: differential fuzz mako_sha512_rounds2_hw, mako_sha512_sched2_hw, and
 * mako_sha512_compress_hw against scalar SHA-512 over 128 seeded random inputs. */
FN_BEGIN mako_test_sha512_hw_differential
    sub     sp, sp, #704
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32(32), st_hw=#64(64), st_sc=#128(64), blk=#192(128),
     * w_hw=#320(128), w_sc=#448(256) */

    add     x0, sp, #32
    mov     x1, #0x5348
    movk    x1, #0x4135, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #128
.Ls5hw_outer:
    mov     x20, #0
.Ls5hw_fill_st:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20]
    add     x1, sp, #128
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #64
    b.lo    .Ls5hw_fill_st

    mov     x20, #0
.Ls5hw_fill_blk:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #192
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #128
    b.lo    .Ls5hw_fill_blk

    /* 1. Verify mako_sha512_rounds2_hw vs two mako_sha512_round1 calls. */
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_sha512_k))
    ADD_PAGEOFF(x1, SYM(mako_sha512_k))
    add     x2, sp, #192
    bl      SYM(mako_sha512_rounds2_hw)

    ADR_PAGE(x20, SYM(mako_sha512_k))
    ADD_PAGEOFF(x20, SYM(mako_sha512_k))
    add     x0, sp, #128
    ldr     x1, [x20, #0]
    ldr     x2, [sp, #192]
    bl      SYM(mako_sha512_round1)
    add     x0, sp, #128
    ldr     x1, [x20, #8]
    ldr     x2, [sp, #200]
    bl      SYM(mako_sha512_round1)

    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_sha512_hw_eq64)
    cbz     x0, .Ls5hw_fail

    /* 2. Verify mako_sha512_sched2_hw vs mako_sha512_schedule_16 first 2 words. */
    add     x0, sp, #320
    add     x1, sp, #192
    bl      SYM(mako_sha512_schedule_load)
    add     x0, sp, #448
    add     x1, sp, #192
    bl      SYM(mako_sha512_schedule_load)
    add     x0, sp, #320
    add     x1, sp, #336
    add     x2, sp, #384
    add     x3, sp, #400
    add     x4, sp, #432
    bl      SYM(mako_sha512_sched2_hw)
    add     x0, sp, #448
    bl      SYM(mako_sha512_schedule_16)
    ldp     x2, x3, [sp, #320]
    add     x1, sp, #576
    ldp     x4, x5, [x1]
    cmp     x2, x4
    b.ne    .Ls5hw_fail
    cmp     x3, x5
    b.ne    .Ls5hw_fail

    /* 3. Verify full 80-round mako_sha512_compress_hw vs mako_sha512_compress_scalar. */
    add     x0, sp, #64
    add     x1, sp, #192
    bl      SYM(mako_sha512_compress_hw)
    add     x0, sp, #128
    add     x1, sp, #192
    bl      SYM(mako_sha512_compress_scalar)
    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_sha512_hw_eq64)
    cbz     x0, .Ls5hw_fail

    subs    x19, x19, #1
    b.ne    .Ls5hw_outer

    mov     x0, #0
    b       .Ls5hw_ret
.Ls5hw_fail:
    mov     x0, #1
.Ls5hw_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #704
    ret
FN_END mako_test_sha512_hw_differential
