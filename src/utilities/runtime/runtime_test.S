/* Native AArch64 tests for cancellation tree, clock, deadlines & intervals. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "runtime_defs.inc"

.text

/* Mock IoVtable clock callback returning *(u64 *)ctx. */
.p2align 2
L_rt_test_mock_clk:
    ldr     x0, [x0]
    ret

FN_BEGIN mako_test_runtime_cancel_and_timers
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..127]  = MakoCancelTree (80B)
     * [sp+128..159] = MakoRuntimeClock (32B)
     * [sp+160..175] = MakoDeadline (16B)
     * [sp+176..199] = MakoInterval (24B)
     * [sp+208..271] = IoVtable (64B)
     * [sp+272..279] = mock clock value (8B) */

    /* 1. Cancellation tree: root(0) -> a(1) -> a1(3); root(0) -> b(2) */
    add     x0, sp, #48
    bl      SYM(mako_rt_cancel_init)
    add     x0, sp, #48
    mov     x1, #0
    bl      SYM(mako_rt_cancel_child)
    cmp     x0, #1
    b.ne    .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #0
    bl      SYM(mako_rt_cancel_child)
    cmp     x0, #2
    b.ne    .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #1
    bl      SYM(mako_rt_cancel_child)
    cmp     x0, #3
    b.ne    .Lrtt_fail

    /* Cancel a(1): cancels a(1) and grandchild a1(3), leaves root(0) and sibling b(2) active! */
    add     x0, sp, #48
    mov     x1, #1
    bl      SYM(mako_rt_cancel_signal)
    cbnz    x0, .Lrtt_fail

    add     x0, sp, #48
    mov     x1, #0
    bl      SYM(mako_rt_is_cancelled)
    cbnz    x0, .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #1
    bl      SYM(mako_rt_is_cancelled)
    cmp     x0, #1
    b.ne    .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #2
    bl      SYM(mako_rt_is_cancelled)
    cbnz    x0, .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #3
    bl      SYM(mako_rt_is_cancelled)
    cmp     x0, #1
    b.ne    .Lrtt_fail

    /* Child created under already-cancelled a(1) starts cancelled immediately */
    add     x0, sp, #48
    mov     x1, #1
    bl      SYM(mako_rt_cancel_child)
    cmp     x0, #4
    b.ne    .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #4
    bl      SYM(mako_rt_is_cancelled)
    cmp     x0, #1
    b.ne    .Lrtt_fail

    /* Cancel root(0): now sibling b(2) becomes cancelled too */
    add     x0, sp, #48
    mov     x1, #0
    bl      SYM(mako_rt_cancel_signal)
    cbnz    x0, .Lrtt_fail
    add     x0, sp, #48
    mov     x1, #2
    bl      SYM(mako_rt_is_cancelled)
    cmp     x0, #1
    b.ne    .Lrtt_fail

    /* Invalid parent / signal id rejected */
    add     x0, sp, #48
    mov     x1, #9
    bl      SYM(mako_rt_cancel_signal)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrtt_fail

    /* 2. Virtual clock: origin=1000, epoch_offset=5_000_000 -> advance +3_000_000 */
    add     x0, sp, #128
    mov     x1, #0
    mov     x2, #1000
    movz    x3, #0x4b40                 /* 5_000_000 = 0x004C4B40 */
    movk    x3, #0x004c, lsl #16
    bl      SYM(mako_rt_clock_init)
    add     x0, sp, #128
    movz    x1, #0xc6c0                 /* 3_000_000 = 0x002DC6C0 */
    movk    x1, #0x002d, lsl #16
    bl      SYM(mako_rt_clock_advance)
    mov     x19, x0                     /* 3_001_000 */
    add     x0, sp, #128
    bl      SYM(mako_rt_clock_now_ns)
    cmp     x0, x19
    b.ne    .Lrtt_fail
    add     x0, sp, #128
    mov     x1, x19
    bl      SYM(mako_rt_clock_elapsed_ns)
    movz    x8, #0xc6c0
    movk    x8, #0x002d, lsl #16
    cmp     x0, x8
    b.ne    .Lrtt_fail
    /* unix_ms = (5_000_000 + 3_001_000) / 1_000_000 = 8 */
    add     x0, sp, #128
    mov     x1, x19
    bl      SYM(mako_rt_clock_unix_ms)
    cmp     x0, #8
    b.ne    .Lrtt_fail

    /* 3. IoVtable-backed clock reads mock callback */
    mov     x8, #4000
    str     x8, [sp, #272]
    stp     xzr, xzr, [sp, #208]
    stp     xzr, xzr, [sp, #224]
    stp     xzr, xzr, [sp, #240]
    stp     xzr, xzr, [sp, #256]
    add     x8, sp, #272
    str     x8, [sp, #(208 + IO_VT_CTX)]
    ADR_PAGE(x9, L_rt_test_mock_clk)
    ADD_PAGEOFF(x9, L_rt_test_mock_clk)
    str     x9, [sp, #(208 + IO_VT_CLOCK_NS)]
    add     x0, sp, #128
    add     x1, sp, #208
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_rt_clock_init)
    add     x0, sp, #128
    bl      SYM(mako_rt_clock_now_ns)
    cmp     x0, #4000
    b.ne    .Lrtt_fail

    /* 4. Deadline arm + remaining_ns + expiry */
    add     x0, sp, #160
    mov     x1, #1000
    mov     x2, #500
    bl      SYM(mako_rt_deadline_arm)
    add     x0, sp, #160
    mov     x1, #1200
    bl      SYM(mako_rt_deadline_remaining_ns)
    cmp     x0, #300
    b.ne    .Lrtt_fail
    add     x0, sp, #160
    mov     x1, #1500
    bl      SYM(mako_rt_deadline_remaining_ns)
    cbnz    x0, .Lrtt_fail

    /* 5. Interval: immediate first tick at t=100, wait at t=299, fire again at t=300 */
    add     x0, sp, #176
    mov     x1, #200
    bl      SYM(mako_rt_interval_init)
    add     x0, sp, #176
    mov     x1, #100
    bl      SYM(mako_rt_interval_poll)
    cmp     x0, #1
    b.ne    .Lrtt_fail
    add     x0, sp, #176
    mov     x1, #299
    bl      SYM(mako_rt_interval_poll)
    cbnz    x0, .Lrtt_fail
    add     x0, sp, #176
    mov     x1, #300
    bl      SYM(mako_rt_interval_poll)
    cmp     x0, #1
    b.ne    .Lrtt_fail

    mov     x0, #0
    b       .Lrtt_ret
.Lrtt_fail:
    mov     x0, #1
.Lrtt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_runtime_cancel_and_timers
