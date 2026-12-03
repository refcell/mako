/* Native AArch64 tests for deterministic IoVtable timer-wheel + fd event loop (DST mode). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

.text

/* Mock IoVtable clock_ns: loads u64 timestamp from *(u64 *)ctx. */
L_evlt_clock:
    ldr     x0, [x0]
    ret

FN_BEGIN mako_test_io_event_loop
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* Layout:
     * [sp+16]=sim_now_ns (8B)
     * [sp+32..95]=IoVtable (64B)
     * [sp+96..159]=MakoEventLoop (64B)
     * [sp+160..415]=MakoTimerEntry[8] (256B)
     * [sp+416..607]=MakoFdEntry[8] (192B)
     * [sp+608..799]=MakoLoopAction[8] (192B) */

    /* Init mock IoVtable with deterministic clock starting at 1_000_000_000 ns (1.000s) */
    movz    x8, #0xCA00
    movk    x8, #0x3B9A, lsl #16        /* 1_000_000_000 */
    str     x8, [sp, #16]
    add     x8, sp, #16
    str     x8, [sp, #(32 + IO_VT_CTX)]
    ADR_PAGE(x8, L_evlt_clock)
    ADD_PAGEOFF(x8, L_evlt_clock)
    str     x8, [sp, #(32 + IO_VT_CLOCK_NS)]

    /* 1. Init event loop in pure DST mode (kq_fd = -1, 8 timers, 8 fds) */
    add     x0, sp, #96
    add     x1, sp, #32
    movn    x2, #0                      /* kq_fd = -1 (DST) */
    add     x3, sp, #160
    mov     x4, #8
    add     x5, sp, #416
    mov     x6, #8
    bl      SYM(mako_evl_init)
    cbnz    x0, .Levlt_fail

    /* 2. Arm periodic 200ms block timer (t=1.200s, tag=0xB200) & seal one-shot (1.150s, 0x5EA1) */
    add     x0, sp, #96
    movz    x1, #0x8C00
    movk    x1, #0x4786, lsl #16        /* 1_200_000_000 ns */
    movz    x2, #0xC200
    movk    x2, #0x0BEB, lsl #16        /* 200_000_000 ns */
    movz    x3, #0xB200
    bl      SYM(mako_evl_timer_arm)
    cmp     x0, #0
    b.ne    .Levlt_fail

    add     x0, sp, #96
    movz    x1, #0x9B80
    movk    x1, #0x448B, lsl #16        /* 1_150_000_000 ns (150ms seal deadline) */
    mov     x2, #0                      /* one-shot */
    movz    x3, #0x5EA1
    bl      SYM(mako_evl_timer_arm)
    cmp     x0, #1
    b.ne    .Levlt_fail

    /* 3. At t=1.000s, next_timeout_ms == 150ms and poll_once returns 0 */
    add     x0, sp, #96
    ldr     x1, [sp, #16]
    mov     x2, #500
    bl      SYM(mako_evl_next_timeout_ms)
    cmp     x0, #150
    b.ne    .Levlt_fail

    add     x0, sp, #96
    mov     x1, #500
    add     x2, sp, #608
    mov     x3, #8
    bl      SYM(mako_evl_poll_once)
    cbnz    x0, .Levlt_fail

    /* 4. Advance clock to 1.150s -> only seal one-shot (tag=0x5EA1) fires and disarms */
    movz    x8, #0x9B80
    movk    x8, #0x448B, lsl #16
    str     x8, [sp, #16]
    add     x0, sp, #96
    mov     x1, #500
    add     x2, sp, #608
    mov     x3, #8
    bl      SYM(mako_evl_poll_once)
    cmp     x0, #1
    b.ne    .Levlt_fail
    ldr     x8, [sp, #(608 + EVL_ACT_KIND)]
    cmp     x8, #EVL_KIND_TIMER
    b.ne    .Levlt_fail
    ldr     x8, [sp, #(608 + EVL_ACT_AUX)]
    movz    x9, #0x5EA1
    cmp     x8, x9
    b.ne    .Levlt_fail

    /* 5. Advance clock to 1.200s -> periodic 200ms timer fires & re-arms to 1.400s! */
    movz    x8, #0x8C00
    movk    x8, #0x4786, lsl #16
    str     x8, [sp, #16]
    add     x0, sp, #96
    mov     x1, #500
    add     x2, sp, #608
    mov     x3, #8
    bl      SYM(mako_evl_poll_once)
    cmp     x0, #1
    b.ne    .Levlt_fail
    ldr     x8, [sp, #(608 + EVL_ACT_AUX)]
    movz    x9, #0xB200
    cmp     x8, x9
    b.ne    .Levlt_fail
    /* Next timeout from 1.200s must now be 200ms (1.400s - 1.200s)! */
    add     x0, sp, #96
    ldr     x1, [sp, #16]
    mov     x2, #500
    bl      SYM(mako_evl_next_timeout_ms)
    cmp     x0, #200
    b.ne    .Levlt_fail

    /* 6. Cancel slot 0 -> no active timers -> next_timeout_ms returns max_ms (500) */
    add     x0, sp, #96
    mov     x1, #0
    bl      SYM(mako_evl_timer_cancel)
    cbnz    x0, .Levlt_fail
    add     x0, sp, #96
    ldr     x1, [sp, #16]
    mov     x2, #500
    bl      SYM(mako_evl_next_timeout_ms)
    cmp     x0, #500
    b.ne    .Levlt_fail

    /* 7. Register + unregister bounded fd entries */
    add     x0, sp, #96
    mov     x1, #42
    movz    x2, #0xCAFE
    bl      SYM(mako_evl_fd_register)
    cmp     x0, #0
    b.ne    .Levlt_fail
    add     x0, sp, #96
    mov     x1, #42
    bl      SYM(mako_evl_fd_unregister)
    cbnz    x0, .Levlt_fail
    add     x0, sp, #96
    mov     x1, #42
    bl      SYM(mako_evl_fd_unregister)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Levlt_fail

    mov     x0, #0
    b       .Levlt_ret
.Levlt_fail:
    mov     x0, #1
.Levlt_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_test_io_event_loop
