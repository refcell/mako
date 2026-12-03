/* Native AArch64 tests for Base L2 output-root proposer. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "proposer_defs.inc"

FN_BEGIN mako_test_proposer_vectors
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    /* [32..95]   MakoProposal (64B)
     * [96..127]  state[32]
     * [128..159] withdraw[32]
     * [160..191] bhash[32]
     * [192..255] claimed_roots[2] (64B)
     * [256..319] expected_roots[2] (64B)
     * [16..23]   out_u64 */

    /* 1. next_target: 1000 + 1800 = 2800 <= 3000 -> OK. */
    mov     x0, #1000
    mov     x1, #1800
    mov     x2, #3000
    add     x3, sp, #16
    bl      SYM(mako_proposer_next_target)
    cbnz    x0, .Ltpv_fail
    ldr     x0, [sp, #16]
    cmp     x0, #2800
    b.ne    .Ltpv_fail

    /* Not ready when target > finalized_head. */
    mov     x0, #1000
    mov     x1, #1800
    mov     x2, #2799
    add     x3, sp, #16
    bl      SYM(mako_proposer_next_target)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltpv_fail

    /* Overflow detection. */
    mov     x0, #-1
    mov     x1, #1
    mov     x2, #-1
    add     x3, sp, #16
    bl      SYM(mako_proposer_next_target)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltpv_fail

    /* Zero interval rejected. */
    mov     x0, #100
    mov     x1, #0
    mov     x2, #200
    add     x3, sp, #16
    bl      SYM(mako_proposer_next_target)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltpv_fail

    /* 2. checkpoint_count: [1000..2800] step 300 -> 6 checkpoints; step 700 -> invalid. */
    mov     x0, #1000
    mov     x1, #2800
    mov     x2, #300
    add     x3, sp, #16
    bl      SYM(mako_proposer_checkpoint_count)
    cbnz    x0, .Ltpv_fail
    ldr     x0, [sp, #16]
    cmp     x0, #6
    b.ne    .Ltpv_fail

    mov     x0, #1000
    mov     x1, #2800
    mov     x2, #700
    add     x3, sp, #16
    bl      SYM(mako_proposer_checkpoint_count)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltpv_fail

    /* 3. build_proposal computes real Keccak-256 OutputV0 root. */
    mov     x0, #0x42
    stp     x0, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     x0, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    stp     x0, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]

    mov     x0, #2800
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #160
    mov     x4, #17000
    add     x5, sp, #32
    bl      SYM(mako_proposer_build_proposal)
    ldr     x0, [sp, #32 + PROP_L2_BLOCK]
    cmp     x0, #2800
    b.ne    .Ltpv_fail
    ldr     x0, [sp, #32 + PROP_STATUS]
    cbnz    x0, .Ltpv_fail

    /* 4. validate_intermediates: matching passes, mismatch at index 1 reports 1. */
    add     x0, sp, #192
    add     x1, sp, #32
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    add     x0, sp, #224
    add     x1, sp, #32
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    add     x0, sp, #256
    add     x1, sp, #192
    mov     x2, #64
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)

    add     x0, sp, #192
    add     x1, sp, #256
    mov     x2, #2
    add     x3, sp, #16
    bl      SYM(mako_proposer_validate_intermediates)
    cbnz    x0, .Ltpv_fail

    ldrb    w0, [sp, #224]
    eor     w0, w0, #1
    strb    w0, [sp, #224]
    add     x0, sp, #192
    add     x1, sp, #256
    mov     x2, #2
    add     x3, sp, #16
    bl      SYM(mako_proposer_validate_intermediates)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltpv_fail
    ldr     x0, [sp, #16]
    cmp     x0, #1
    b.ne    .Ltpv_fail

    mov     x0, #0
    b       .Ltpv_done
.Ltpv_fail:
    mov     x0, #1
.Ltpv_done:
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_proposer_vectors
