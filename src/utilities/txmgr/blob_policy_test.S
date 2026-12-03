/* Native AArch64 tests mirroring base/base/crates/utilities/tx-manager/src/blob_fee_policy.rs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "txmgr_defs.inc"

.text

/* Helper: load 1 GWEI = 1_000_000_000 (0x3B9ACA00) into reg */
.macro LOAD_GWEI reg
    movz    \reg, #0xCA00
    movk    \reg, #0x3B9A, lsl #16
.endm

FN_BEGIN mako_test_txmgr_blob_fee_policy
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..79]   = MakoBlobFeePolicy (32B)
     * [sp+80..103]  = MakoBlobFees tx/old (24B)
     * [sp+104..127] = MakoBlobFees floor/repl (24B)
     * [sp+128..151] = MakoBlobFees out (24B) */
    LOAD_GWEI x19                       /* 1 GWEI */
    movz    x20, #0x9680
    movk    x20, #0x0098, lsl #16       /* 0.01 GWEI = 10_000_000 */
    mov     x8, #10
    mul     x21, x19, x8                /* 10 GWEI */

    /* 1. Reject invalid init (lower > upper, decay > 100), then init batcher defaults */
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x20
    mov     x3, #90
    bl      SYM(mako_txm_bfp_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbt_fail
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    mov     x3, #101
    bl      SYM(mako_txm_bfp_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbt_fail
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    mov     x3, #90
    bl      SYM(mako_txm_bfp_init)
    cbnz    x0, .Lbt_fail

    /* 2. New 6-blob tx at base_fee=3 gwei, blob_base_fee=5 gwei:
     *    tip = 6 * 0.01 gwei = 60_000_000, fee = tip + 6 gwei, blob_cap = 10 gwei */
    add     x0, sp, #48
    mov     x1, #6
    mov     x8, #3
    mul     x2, x19, x8
    mov     x8, #5
    mul     x3, x19, x8
    mov     x4, #0
    add     x5, sp, #128
    bl      SYM(mako_txm_bfp_fees)
    cbnz    x0, .Lbt_fail
    ldr     x8, [sp, #(128 + TXM_BF_TIP_CAP)]
    mov     x9, #6
    mul     x10, x20, x9                /* 0.06 gwei */
    cmp     x8, x10
    b.ne    .Lbt_fail
    ldr     x8, [sp, #(128 + TXM_BF_FEE_CAP)]
    mov     x9, #6
    mul     x11, x19, x9
    add     x11, x11, x10
    cmp     x8, x11
    b.ne    .Lbt_fail
    ldr     x8, [sp, #(128 + TXM_BF_BLOB_CAP)]
    cmp     x8, x21                     /* 10 gwei */
    b.ne    .Lbt_fail

    /* 3. Fee override ceiling check: 60 gwei ok; 60 gwei + 1 -> MAKO_ERR_OVERFLOW */
    mov     x8, #60
    mul     x22, x19, x8                /* 60 gwei */
    add     x8, x22, #1
    stp     x8, xzr, [sp, #104]
    str     xzr, [sp, #120]
    add     x0, sp, #48
    mov     x1, #6
    mov     x2, x19
    mov     x3, x19
    add     x4, sp, #104
    add     x5, sp, #128
    bl      SYM(mako_txm_bfp_fees)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lbt_fail

    /* 4. Full congestion climb (9 doublings) then 90% decay twice (base-ref vector!) */
    add     x0, sp, #48
    mov     x1, #6
    mov     x2, x19
    mov     x3, x19
    mov     x4, #0
    add     x5, sp, #80
    bl      SYM(mako_txm_bfp_fees)
    cbnz    x0, .Lbt_fail
    mov     x22, #0
.Lbt_climb:
    cmp     x22, #9
    b.hs    .Lbt_after_climb
    add     x0, sp, #48
    add     x1, sp, #80
    mov     x2, #6
    add     x3, sp, #104
    bl      SYM(mako_txm_bfp_replacement)
    cbnz    x0, .Lbt_fail
    add     x0, sp, #48
    mov     x1, #6
    mov     x2, x19
    mov     x3, x19
    add     x4, sp, #104
    add     x5, sp, #80
    bl      SYM(mako_txm_bfp_fees)
    cbnz    x0, .Lbt_fail
    add     x0, sp, #48
    ldr     x1, [sp, #(80 + TXM_BF_TIP_CAP)]
    mov     x2, #6
    bl      SYM(mako_txm_bfp_record_replacement)
    cbnz    x0, .Lbt_fail
    add     x22, x22, #1
    b       .Lbt_climb

.Lbt_after_climb:
    /* tip == 6 * 512 * 0.01 gwei = 30.72 gwei = 30_720_000_000 */
    ldr     x8, [sp, #(80 + TXM_BF_TIP_CAP)]
    mov     x9, #3072
    mul     x9, x9, x20
    cmp     x8, x9
    b.ne    .Lbt_fail
    /* 10th doubling would reach 61.44 gwei > 60 gwei -> MAKO_ERR_OVERFLOW */
    add     x0, sp, #48
    add     x1, sp, #80
    mov     x2, #6
    add     x3, sp, #104
    bl      SYM(mako_txm_bfp_replacement)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lbt_fail
    /* Land tx -> p becomes 9 * 512 * GWEI / 1000 = 4_608_000_000 */
    add     x0, sp, #48
    ldr     x1, [sp, #(80 + TXM_BF_TIP_CAP)]
    mov     x2, #6
    bl      SYM(mako_txm_bfp_record_landed)
    cbnz    x0, .Lbt_fail
    add     x0, sp, #48
    bl      SYM(mako_txm_bfp_cur)
    movz    x9, #0xD400
    movk    x9, #0x12A7, lsl #16        /* 4_608_000_000? Let's compute 4608 * 1_000_000 */
    mov     x9, #4608
    movz    x10, #0x4240
    movk    x10, #0x000F, lsl #16       /* 1_000_000 */
    mul     x9, x9, x10
    cmp     x0, x9
    b.ne    .Lbt_fail

    mov     x0, #0
    b       .Lbt_ret
.Lbt_fail:
    mov     x0, #1
.Lbt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_txmgr_blob_fee_policy
