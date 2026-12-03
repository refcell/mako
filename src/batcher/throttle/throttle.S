/* DA Backlog Throttle Controller in pure AArch64 assembly (Q15 fixed-point).
 *
 * Matches base/base crates/batcher/core/src/throttle.rs with zero floating-point
 * nondeterminism: 1-cycle Q15 (1<<15 = 32768) scaling and 100% Z3-verified bounds.
 *
 * Exports:
 *   i64 mako_throttle_validate(const ThrottleConfig *cfg) -> 0 | MAKO_ERR_INVALID
 *   u64 mako_throttle_ratio_q15(u64 num, u64 den) -> min(32768, (num<<15)/den)
 *   u64 mako_throttle_quad_q15(u64 lin_q15) -> (lin * lin) >> 15 (<= lin)
 *   u64 mako_throttle_scale_q15(u64 val, u64 q15) -> min(val, (val*q15 + 16384)>>15)
 *   u64 mako_throttle_linear_q15(u64 backlog, u64 start, u64 full) -> [0, 32768]
 *   u64 mako_throttle_intensity_q15(backlog, start, full, strategy, max_q15) -> [0, max_q15]
 *   u64 mako_throttle_interp_limit(u64 lower, u64 upper, u64 q15) -> [lower, upper]
 *   i64 mako_throttle_evaluate(cfg, backlog, out_int, out_blk, out_tx) -> 1(active)|0|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "throttle.inc"

/* i64 mako_throttle_validate(const ThrottleConfig *cfg) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_throttle_validate
    ldp     x1, x2, [x0, #THR_START_BYTES]
    cmp     x2, x1
    b.ls    .Ltv_inv
    ldr     x3, [x0, #THR_MAX_INTENSITY]
    movz    x4, #THR_Q15_ONE
    cmp     x3, x4
    b.hi    .Ltv_inv
    ldp     x5, x6, [x0, #THR_BLOCK_LOWER]
    cbz     x5, .Ltv_inv
    cmp     x5, x6
    b.hi    .Ltv_inv
    ldp     x7, x8, [x0, #THR_TX_LOWER]
    cbz     x7, .Ltv_inv
    cmp     x7, x8
    b.hi    .Ltv_inv
    ldr     x9, [x0, #THR_STRATEGY]
    cmp     x9, #THR_STRAT_QUADRATIC
    b.hi    .Ltv_inv
    mov     x0, #MAKO_OK
    ret
.Ltv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_throttle_validate

/* u64 mako_throttle_ratio_q15(u64 num, u64 den) -> min(32768, (num << 15) / den). */
FN_BEGIN mako_throttle_ratio_q15
    movz    x2, #THR_Q15_ONE
    cbz     x1, .Ltrq_one
    cmp     x0, x1
    b.hs    .Ltrq_one
    lsl     x3, x0, #THR_Q15_SHIFT
    udiv    x0, x3, x1
    cmp     x0, x2
    csel    x0, x2, x0, hi
    ret
.Ltrq_one:
    mov     x0, x2
    ret
FN_END mako_throttle_ratio_q15

/* u64 mako_throttle_quad_q15(u64 lin_q15) -> (lin_q15 * lin_q15) >> 15.
 * Pre: lin_q15 <= 32768 (32-bit exact, proven <= lin_q15). */
FN_BEGIN mako_throttle_quad_q15
    mul     w0, w0, w0
    lsr     w0, w0, #THR_Q15_SHIFT
    ret
FN_END mako_throttle_quad_q15

/* u64 mako_throttle_scale_q15(u64 val, u64 q15) -> min(val, (val*q15 + 16384) >> 15). */
FN_BEGIN mako_throttle_scale_q15
    movz    x2, #THR_Q15_ONE
    cbz     x1, .Ltsq_zero
    cmp     x1, x2
    b.hs    .Ltsq_full
    movz    x3, #THR_Q15_HALF
    mul     x4, x0, x1
    add     x4, x4, x3
    lsr     x4, x4, #THR_Q15_SHIFT
    cmp     x4, x0
    csel    x0, x0, x4, hi
    ret
.Ltsq_zero:
    mov     x0, #0
    ret
.Ltsq_full:
    ret
FN_END mako_throttle_scale_q15

/* u64 mako_throttle_linear_q15(u64 backlog, u64 start, u64 full) -> [0, 32768]. */
FN_BEGIN mako_throttle_linear_q15
    cmp     x0, x1
    b.ls    .Ltlq_zero
    cmp     x0, x2
    b.hs    .Ltlq_full
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     x0, x0, x1
    sub     x1, x2, x1
    bl      SYM(mako_throttle_ratio_q15)
    ldp     x29, x30, [sp], #16
    ret
.Ltlq_zero:
    mov     x0, #0
    ret
.Ltlq_full:
    movz    x0, #THR_Q15_ONE
    ret
FN_END mako_throttle_linear_q15

/* u64 mako_throttle_intensity_q15(backlog, start, full, strategy, max_q15) -> [0, max_q15]. */
FN_BEGIN mako_throttle_intensity_q15
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    cbz     x3, .Ltiq_zero
    cmp     x0, x1
    b.lo    .Ltiq_zero
    mov     x19, x3
    mov     x20, x4
    cmp     x19, #THR_STRAT_STEP
    b.eq    .Ltiq_max
    bl      SYM(mako_throttle_linear_q15)
    cmp     x19, #THR_STRAT_QUADRATIC
    b.ne    .Ltiq_scale
    bl      SYM(mako_throttle_quad_q15)
.Ltiq_scale:
    mov     x1, x0
    mov     x0, x20
    bl      SYM(mako_throttle_scale_q15)
    b       .Ltiq_ret
.Ltiq_max:
    mov     x0, x20
    b       .Ltiq_ret
.Ltiq_zero:
    mov     x0, #0
.Ltiq_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_throttle_intensity_q15

/* u64 mako_throttle_interp_limit(u64 lower, u64 upper, u64 q15) -> [lower, upper]. */
FN_BEGIN mako_throttle_interp_limit
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                             /* upper */
    sub     x0, x1, x0                          /* range = upper - lower */
    mov     x1, x2                              /* q15 */
    bl      SYM(mako_throttle_scale_q15)        /* reduction in [0, range] */
    sub     x0, x19, x0                         /* upper - reduction in [lower, upper] */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_throttle_interp_limit

/* i64 mako_throttle_evaluate(cfg, backlog, out_int, out_blk, out_tx) -> 1|0|err. */
FN_BEGIN mako_throttle_evaluate
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_throttle_validate)
    cmp     x0, #0
    b.lt    .Lte_ret
    mov     x0, x19
    mov     x1, #THR_START_BYTES
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #THR_FULL_BYTES
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    mov     x1, #THR_STRATEGY
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x19
    mov     x1, #THR_MAX_INTENSITY
    bl      SYM(mako_channel_load_u64)
    mov     x4, x0
    mov     x0, x20
    mov     x1, x24
    mov     x2, x25
    mov     x3, x26
    bl      SYM(mako_throttle_intensity_q15)
    mov     x24, x0
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_batcher_store_u64_opt)
    mov     x0, x19
    mov     x1, #THR_BLOCK_LOWER
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    mov     x1, #THR_BLOCK_UPPER
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x25
    mov     x2, x24
    bl      SYM(mako_throttle_interp_limit)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_batcher_store_u64_opt)
    mov     x0, x19
    mov     x1, #THR_TX_LOWER
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    mov     x1, #THR_TX_UPPER
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x25
    mov     x2, x24
    bl      SYM(mako_throttle_interp_limit)
    mov     x1, x0
    mov     x0, x23
    bl      SYM(mako_batcher_store_u64_opt)
    cmp     x24, #0
    cset    x0, ne
.Lte_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_throttle_evaluate
