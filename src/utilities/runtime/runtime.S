/* Cooperative cancellation tree, deterministic/IoVtable clock, deadlines & intervals in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "runtime_defs.inc"

.text

/* 1. void mako_rt_cancel_init(MakoCancelTree *t)
 * Initializes tree with root token 0 uncancelled. Pure leaf. */
FN_BEGIN mako_rt_cancel_init
    mov     x8, #1
    str     x8, [x0, #RT_CT_COUNT]
    str     xzr, [x0, #RT_CT_CANCEL_MASK]
    mov     w9, #RT_CANCEL_NONE
    strb    w9, [x0, #RT_CT_PARENT]
    ret
FN_END mako_rt_cancel_init

/* 2. i64 mako_rt_cancel_child(MakoCancelTree *t, u64 parent_id)
 *      -> child id in [1..63], MAKO_ERR_INVALID, or MAKO_ERR_FULL.
 * Child inherits parent's cancellation state immediately and preserves parent[id] < id. */
FN_BEGIN mako_rt_cancel_child
    ldr     x8, [x0, #RT_CT_COUNT]
    cmp     x8, #RT_CANCEL_MAX
    b.hs    .Lrcc_full
    cmp     x1, x8
    b.hs    .Lrcc_inv
    add     x9, x0, #RT_CT_PARENT
    strb    w1, [x9, x8]                /* parent[id] = parent_id < id */
    ldr     x10, [x0, #RT_CT_CANCEL_MASK]
    lsr     x11, x10, x1
    and     x11, x11, #1
    lsl     x11, x11, x8                /* propagate parent's cancel bit */
    orr     x10, x10, x11
    str     x10, [x0, #RT_CT_CANCEL_MASK]
    add     x12, x8, #1
    str     x12, [x0, #RT_CT_COUNT]
    mov     x0, x8
    ret
.Lrcc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lrcc_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_rt_cancel_child

/* 3. i64 mako_rt_cancel_signal(MakoCancelTree *t, u64 id) -> MAKO_OK or MAKO_ERR_INVALID.
 * Idempotently cancels `id` and all its descendants in one topological pass (<= 64 steps). */
FN_BEGIN mako_rt_cancel_signal
    ldr     x8, [x0, #RT_CT_COUNT]
    cmp     x8, #RT_CANCEL_MAX
    mov     x9, #RT_CANCEL_MAX
    csel    x8, x9, x8, hi              /* clamp count <= 64 */
    cmp     x1, x8
    b.hs    .Lrcs_inv
    ldr     x9, [x0, #RT_CT_CANCEL_MASK]
    mov     x10, #1
    lsl     x11, x10, x1
    orr     x9, x9, x11                 /* cancel_mask |= (1 << id) */
    add     x12, x1, #1                 /* k = id + 1 */
    add     x13, x0, #RT_CT_PARENT
.Lrcs_loop:
    cmp     x12, x8
    b.hs    .Lrcs_done
    ldrb    w14, [x13, x12]             /* p = parent[k] */
    cmp     w14, #RT_CANCEL_MAX
    b.hs    .Lrcs_next
    lsr     x15, x9, x14
    and     x15, x15, #1
    lsl     x15, x15, x12
    orr     x9, x9, x15                 /* if parent cancelled, cancel k */
.Lrcs_next:
    add     x12, x12, #1
    b       .Lrcs_loop
.Lrcs_done:
    str     x9, [x0, #RT_CT_CANCEL_MASK]
    mov     x0, #MAKO_OK
    ret
.Lrcs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rt_cancel_signal

/* 4. u64 mako_rt_is_cancelled(const MakoCancelTree *t, u64 id) -> 1 if cancelled, else 0. */
FN_BEGIN mako_rt_is_cancelled
    ldr     x8, [x0, #RT_CT_COUNT]
    cmp     x8, #RT_CANCEL_MAX
    mov     x9, #RT_CANCEL_MAX
    csel    x8, x9, x8, hi
    cmp     x1, x8
    b.hs    .Lric_no
    ldr     x9, [x0, #RT_CT_CANCEL_MASK]
    lsr     x9, x9, x1
    and     x0, x9, #1
    ret
.Lric_no:
    mov     x0, #0
    ret
FN_END mako_rt_is_cancelled

/* 5. void mako_rt_clock_init(MakoRuntimeClock *clk, const IoVtable *io,
 *                            u64 origin_ns, u64 epoch_offset_ns) */
FN_BEGIN mako_rt_clock_init
    str     x1, [x0, #RT_CLK_IO]
    str     x2, [x0, #RT_CLK_ORIGIN_NS]
    str     x2, [x0, #RT_CLK_VIRTUAL_NS]
    str     x3, [x0, #RT_CLK_EPOCH_OFFSET_NS]
    ret
FN_END mako_rt_clock_init

/* 6. u64 mako_rt_clock_advance(MakoRuntimeClock *clk, u64 delta_ns) -> new virtual_ns.
 * Saturating virtual-time advancement for deterministic execution. */
FN_BEGIN mako_rt_clock_advance
    ldr     x8, [x0, #RT_CLK_VIRTUAL_NS]
    adds    x8, x8, x1
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #RT_CLK_VIRTUAL_NS]
    mov     x0, x8
    ret
FN_END mako_rt_clock_advance

/* 7. u64 mako_rt_clock_now_ns(const MakoRuntimeClock *clk) -> current timestamp in ns.
 * Reads IoVtable clock if io != NULL, otherwise returns virtual_ns. */
FN_BEGIN mako_rt_clock_now_ns
    ldr     x8, [x0, #RT_CLK_IO]
    cbz     x8, .Lrcn_virt
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x8
    bl      SYM(mako_io_clock_ns)
    ldp     x29, x30, [sp], #16
    ret
.Lrcn_virt:
    ldr     x0, [x0, #RT_CLK_VIRTUAL_NS]
    ret
FN_END mako_rt_clock_now_ns

/* 8. u64 mako_rt_clock_elapsed_ns(const MakoRuntimeClock *clk, u64 now_ns)
 *      -> saturating (now_ns - origin_ns). */
FN_BEGIN mako_rt_clock_elapsed_ns
    ldr     x8, [x0, #RT_CLK_ORIGIN_NS]
    subs    x9, x1, x8
    csel    x0, x9, xzr, hs
    ret
FN_END mako_rt_clock_elapsed_ns

/* 9a. u64 mako_rt_ns_to_ms(u64 ns) -> floor(ns / 1_000_000). Pure leaf. */
FN_BEGIN mako_rt_ns_to_ms
    movz    x8, #0x4240                 /* 1_000_000 = 0x000F4240 */
    movk    x8, #0x000f, lsl #16
    udiv    x0, x0, x8
    ret
FN_END mako_rt_ns_to_ms

/* 9b. u64 mako_rt_clock_unix_ms(const MakoRuntimeClock *clk, u64 now_ns)
 *       -> floor(sat_add(epoch_offset_ns, now_ns) / 1_000_000). */
FN_BEGIN mako_rt_clock_unix_ms
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x8, [x0, #RT_CLK_EPOCH_OFFSET_NS]
    adds    x0, x8, x1
    csinv   x0, x0, xzr, cc
    bl      SYM(mako_rt_ns_to_ms)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rt_clock_unix_ms

/* 10. void mako_rt_deadline_arm(MakoDeadline *dl, u64 now_ns, u64 timeout_ns) */
FN_BEGIN mako_rt_deadline_arm
    adds    x8, x1, x2
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #RT_DL_EXPIRE_NS]
    mov     x9, #1
    str     x9, [x0, #RT_DL_ARMED]
    ret
FN_END mako_rt_deadline_arm

/* 11. u64 mako_rt_deadline_remaining_ns(const MakoDeadline *dl, u64 now_ns)
 *       -> 0 if disarmed or expired (now_ns >= expire_ns), else expire_ns - now_ns. */
FN_BEGIN mako_rt_deadline_remaining_ns
    ldr     x8, [x0, #RT_DL_ARMED]
    cbz     x8, .Lrdr_zero
    ldr     x9, [x0, #RT_DL_EXPIRE_NS]
    subs    x10, x9, x1
    csel    x0, x10, xzr, hi
    ret
.Lrdr_zero:
    mov     x0, #0
    ret
FN_END mako_rt_deadline_remaining_ns

/* 12. void mako_rt_interval_init(MakoInterval *iv, u64 period_ns)
 * Clamps period_ns >= 1; ticks = 0 so first poll fires immediately (Clock::interval). */
FN_BEGIN mako_rt_interval_init
    cmp     x1, #0
    mov     x8, #1
    csel    x1, x8, x1, eq
    str     x1, [x0, #RT_IV_PERIOD_NS]
    str     xzr, [x0, #RT_IV_NEXT_NS]
    str     xzr, [x0, #RT_IV_TICKS]
    ret
FN_END mako_rt_interval_init

/* 13. u64 mako_rt_interval_poll(MakoInterval *iv, u64 now_ns) -> 1 if tick fired else 0. */
FN_BEGIN mako_rt_interval_poll
    ldr     x8, [x0, #RT_IV_TICKS]
    cbz     x8, .Lrip_fire
    ldr     x9, [x0, #RT_IV_NEXT_NS]
    cmp     x1, x9
    b.lo    .Lrip_wait
.Lrip_fire:
    adds    x8, x8, #1
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #RT_IV_TICKS]
    ldr     x10, [x0, #RT_IV_PERIOD_NS]
    adds    x10, x1, x10
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #RT_IV_NEXT_NS]
    mov     x0, #1
    ret
.Lrip_wait:
    mov     x0, #0
    ret
FN_END mako_rt_interval_poll
