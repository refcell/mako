/* Base L2 output-root proposer scheduling, checkpoint math, and validator in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "proposer_defs.inc"

/* i64 mako_proposer_next_target(cur_block, interval, finalized_head, *out_target) -> 0 / ERR.
 * Overflow-safe target block calculation matching base-proof-proposer IntervalResolver. */
FN_BEGIN mako_proposer_next_target
    cbz     x1, .Lpnt_invalid
    adds    x4, x0, x1
    b.cs    .Lpnt_ovf
    cmp     x4, x2
    b.hi    .Lpnt_not_ready
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lpnt_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lpnt_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lpnt_not_ready:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_proposer_next_target

/* i64 mako_proposer_checkpoint_count(start_blk, end_blk, interm_iv, *out_cnt) -> 0 / ERR.
 * Validates start < end, interm_iv != 0, and exact divisibility (end - start) % interm_iv == 0. */
FN_BEGIN mako_proposer_checkpoint_count
    cbz     x2, .Lpcc_invalid
    cmp     x0, x1
    b.hs    .Lpcc_invalid
    sub     x4, x1, x0          /* span >= 1 */
    udiv    x5, x4, x2          /* count */
    msub    x6, x5, x2, x4      /* rem = span - count * interm_iv */
    cbnz    x6, .Lpcc_invalid
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret
.Lpcc_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proposer_checkpoint_count

/* void mako_proposer_build_proposal(l2_block, state[32], withdraw[32], block_hash[32],
 *                                   timestamp, MakoProposal *out). */
FN_BEGIN mako_proposer_build_proposal
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0             /* l2_block */
    mov     x20, x4             /* timestamp */
    mov     x21, x5             /* out */
    add     x0, x21, #PROP_OUTPUT_ROOT
    /* x1=state, x2=withdraw, x3=block_hash already in place */
    bl      SYM(mako_proof_output_root_v0)
    str     x19, [x21, #PROP_L2_BLOCK]
    str     x20, [x21, #PROP_TIMESTAMP]
    str     xzr, [x21, #PROP_STATUS]
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_proposer_build_proposal

/* i64 mako_proposer_validate_intermediates(claimed, expected, count, *out_first_bad) -> 0 / -1.
 * Scans count 32-byte roots; on mismatch writes first bad index to *out_first_bad. */
FN_BEGIN mako_proposer_validate_intermediates
    mov     x4, #0              /* i = 0 */
.Lpvi_loop:
    cmp     x4, x2
    b.hs    .Lpvi_ok
    lsl     x5, x4, #5          /* i * 32 */
    add     x6, x0, x5
    add     x7, x1, x5
    ldp     x8, x9, [x6, #0]
    ldp     x10, x11, [x7, #0]
    eor     x8, x8, x10
    eor     x9, x9, x11
    orr     x12, x8, x9
    ldp     x8, x9, [x6, #16]
    ldp     x10, x11, [x7, #16]
    eor     x8, x8, x10
    eor     x9, x9, x11
    orr     x8, x8, x9
    orr     x12, x12, x8
    cbnz    x12, .Lpvi_bad
    add     x4, x4, #1
    b       .Lpvi_loop
.Lpvi_ok:
    mov     x0, #MAKO_OK
    ret
.Lpvi_bad:
    str     x4, [x3]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proposer_validate_intermediates
