/* Native AArch64 tests for EIP-4844 fake_exponential and Base BlobFeePolicy. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* Test exact EIP-4844 fake_exponential vectors & BlobFeePolicy escalation/decay/ceiling. */
FN_BEGIN mako_test_batcher_blob_fee_policy
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch (128B): policy[32] at sp+0, floor[24] at sp+32, fees[24] at sp+64 */
    sub     sp, sp, #128

    /* 1. Official EIP-4844 fake_exponential vectors (Cancun denom = 3338477 = 0x32f0ed) */
    movz    x19, #0xf0ed
    movk    x19, #0x0032, lsl #16       /* 3338477 */

    /* excess=0 -> 1 */
    mov     x0, #1
    mov     x1, #0
    mov     x2, x19
    bl      SYM(mako_bfp_fake_exp)
    cmp     x0, #1
    b.ne    .Lbfpt_fail

    /* excess=3338477 -> 2 */
    mov     x0, #1
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bfp_fake_exp)
    cmp     x0, #2
    b.ne    .Lbfpt_fail

    /* excess=10_000_000 (0x989680) -> 19 */
    mov     x0, #1
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16
    mov     x2, x19
    bl      SYM(mako_bfp_fake_exp)
    cmp     x0, #19
    b.ne    .Lbfpt_fail

    /* excess=20_000_000 (0x1312d00) -> 399 (exercises overflow-free q*N + rem*N/D!) */
    mov     x0, #1
    movz    x1, #0x2d00
    movk    x1, #0x0131, lsl #16
    mov     x2, x19
    bl      SYM(mako_bfp_fake_exp)
    cmp     x0, #399
    b.ne    .Lbfpt_fail

    /* 2. Init BlobFeePolicy: lower=100, upper=1000, decay=90% */
    mov     x0, sp
    mov     x1, #100
    mov     x2, #1000
    mov     x3, #90
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Lbfpt_fail

    /* 3. Initial fees for 3 blobs, base_fee=500, blob_fee=20, zero floor:
     *    tip = 100*3 = 300, max_fee = 2*500 + 300 = 1300, max_blob = 2*20 = 40 */
    stp     xzr, xzr, [sp, #32]
    str     xzr, [sp, #48]
    mov     x0, sp
    mov     x1, #3
    mov     x2, #500
    mov     x3, #20
    add     x4, sp, #32
    add     x5, sp, #64
    bl      SYM(mako_bfp_calc_fees)
    cbnz    x0, .Lbfpt_fail
    ldr     x0, [sp, #64]
    cmp     x0, #300
    b.ne    .Lbfpt_fail
    ldr     x0, [sp, #72]
    cmp     x0, #1300
    b.ne    .Lbfpt_fail
    ldr     x0, [sp, #80]
    cmp     x0, #40
    b.ne    .Lbfpt_fail

    /* 4. Replacement doubles all 3 -> floor=(600, 2600, 80); record_replacement raises p->200 */
    mov     x0, sp
    mov     x1, #300
    mov     x2, #1300
    mov     x3, #40
    mov     x4, #3
    add     x5, sp, #32
    bl      SYM(mako_bfp_replacement_floor)
    cbnz    x0, .Lbfpt_fail
    ldr     x0, [sp, #32]
    cmp     x0, #600
    b.ne    .Lbfpt_fail
    mov     x0, sp
    mov     x1, #600
    mov     x2, #3
    bl      SYM(mako_bfp_record_replacement)
    cmp     x0, #200
    b.ne    .Lbfpt_fail

    /* 5. Landed at tip=600 (3 blobs -> 200/blob): 90% decay -> p = 180 */
    mov     x0, sp
    mov     x1, #600
    mov     x2, #3
    bl      SYM(mako_bfp_record_landed)
    cmp     x0, #180
    b.ne    .Lbfpt_fail

    /* 6. Replacement exceeding upper_bound*nblobs (2*1600 = 3200 > 3000) rejected! */
    mov     x0, sp
    mov     x1, #1600
    mov     x2, #2000
    mov     x3, #100
    mov     x4, #3
    add     x5, sp, #32
    bl      SYM(mako_bfp_replacement_floor)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lbfpt_fail

    /* 7. Nonce resync: max(5, 8) == 8, max(12, 8) == 12 */
    mov     x0, #5
    mov     x1, #8
    bl      SYM(mako_bfp_resync_nonce)
    cmp     x0, #8
    b.ne    .Lbfpt_fail
    mov     x0, #12
    mov     x1, #8
    bl      SYM(mako_bfp_resync_nonce)
    cmp     x0, #12
    b.ne    .Lbfpt_fail

    mov     x0, #0
    b       .Lbfpt_end
.Lbfpt_fail:
    mov     x0, #1
.Lbfpt_end:
    add     sp, sp, #128
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_blob_fee_policy
