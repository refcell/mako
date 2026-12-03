/* Deterministic IoVtable timer-wheel + bounded fd event loop uniting kqueue and mako-sim DST. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

.text

/* 1. u64 mako_evl_ns_to_ms(u64 ns) -> ns / 1_000_000. Isolated udiv pure leaf. */
FN_BEGIN mako_evl_ns_to_ms
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16        /* 1_000_000 */
    udiv    x0, x0, x1
    ret
FN_END mako_evl_ns_to_ms

/* 2. void mako_evl_clear_tables(MakoTimerEntry *timers, u64 tcap, MakoFdEntry *fds, u64 fcap)
 * Clears active flags in bounded timer & fd arrays (tcap, fcap <= 32). Pure leaf. */
FN_BEGIN mako_evl_clear_tables
    mov     x4, #0
.Levl_ct_tl:
    cmp     x4, x1
    b.hs    .Levl_ct_f
    lsl     x5, x4, #5                  /* slot * 32 */
    str     xzr, [x0, x5]
    add     x4, x4, #1
    b       .Levl_ct_tl
.Levl_ct_f:
    mov     x4, #0
.Levl_ct_fl:
    cmp     x4, x3
    b.hs    .Levl_ct_done
    add     x5, x4, x4, lsl #1          /* slot * 3 */
    lsl     x5, x5, #3                  /* slot * 24 */
    str     xzr, [x2, x5]
    add     x4, x4, #1
    b       .Levl_ct_fl
.Levl_ct_done:
    ret
FN_END mako_evl_clear_tables

/* 3. i64 mako_evl_init(MakoEventLoop *el, const IoVtable *vt, i64 kq_fd,
 *                      MakoTimerEntry *timers, u64 tcap, MakoFdEntry *fds, u64 fcap)
 *      -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_evl_init
    cbz     x4, .Levl_in_inv
    cmp     x4, #EVL_MAX_TIMERS
    b.hi    .Levl_in_inv
    cbz     x6, .Levl_in_inv
    cmp     x6, #EVL_MAX_FDS
    b.hi    .Levl_in_inv
    stp     x1, x2, [x0, #EVL_VT_PTR]
    stp     x3, x4, [x0, #EVL_TIMERS_PTR]
    stp     x5, x6, [x0, #EVL_FDS_PTR]
    stp     xzr, xzr, [x0, #EVL_FIRED_TIMERS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x3
    mov     x1, x4
    mov     x2, x5
    mov     x3, x6
    bl      SYM(mako_evl_clear_tables)
    ldp     x29, x30, [sp], #16
    mov     x0, #MAKO_OK
    ret
.Levl_in_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evl_init

/* 4. i64 mako_evl_timer_arm(MakoEventLoop *el, u64 deadline_ns, u64 period_ns, u64 tag)
 *      -> slot index [0..tcap-1], MAKO_ERR_FULL, or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_evl_timer_arm
    ldr     x4, [x0, #EVL_TIMERS_PTR]
    ldr     x5, [x0, #EVL_TIMERS_CAP]
    cbz     x5, .Levl_ta_inv
    cmp     x5, #EVL_MAX_TIMERS
    b.hi    .Levl_ta_inv
    mov     x6, #0
.Levl_ta_loop:
    cmp     x6, x5
    b.hs    .Levl_ta_full
    add     x7, x4, x6, lsl #5
    ldr     x8, [x7, #EVL_TMR_ACTIVE]
    cbz     x8, .Levl_ta_set
    add     x6, x6, #1
    b       .Levl_ta_loop
.Levl_ta_set:
    mov     x8, #1
    stp     x8, x1, [x7, #EVL_TMR_ACTIVE]
    stp     x2, x3, [x7, #EVL_TMR_PERIOD_NS]
    mov     x0, x6
    ret
.Levl_ta_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Levl_ta_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evl_timer_arm

/* 5. i64 mako_evl_timer_cancel(MakoEventLoop *el, u64 slot) -> MAKO_OK or ERR_INVALID. Leaf. */
FN_BEGIN mako_evl_timer_cancel
    ldr     x2, [x0, #EVL_TIMERS_PTR]
    ldr     x3, [x0, #EVL_TIMERS_CAP]
    cmp     x3, #EVL_MAX_TIMERS
    b.hi    .Levl_tc_inv
    cmp     x1, x3
    b.hs    .Levl_tc_inv
    add     x4, x2, x1, lsl #5
    str     xzr, [x4, #EVL_TMR_ACTIVE]
    mov     x0, #MAKO_OK
    ret
.Levl_tc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evl_timer_cancel

/* 6a. u64 mako_evl_min_delta_ns(const MakoEventLoop *el, u64 now_ns, u64 *has_active_out)
 *      -> min(max(0, deadline - now_ns)) across active timers. Pure leaf. */
FN_BEGIN mako_evl_min_delta_ns
    ldr     x3, [x0, #EVL_TIMERS_PTR]
    ldr     x4, [x0, #EVL_TIMERS_CAP]
    cmp     x4, #EVL_MAX_TIMERS
    b.hi    .Levl_md_none
    mov     x5, #0                      /* found = 0 */
    movn    x6, #0                      /* best_delta = UINT64_MAX */
    mov     x7, #0                      /* i */
.Levl_md_loop:
    cmp     x7, x4
    b.hs    .Levl_md_done
    add     x8, x3, x7, lsl #5
    ldr     x9, [x8, #EVL_TMR_ACTIVE]
    cbz     x9, .Levl_md_nxt
    mov     x5, #1
    ldr     x10, [x8, #EVL_TMR_DEADLINE_NS]
    cmp     x10, x1
    b.ls    .Levl_md_zero               /* already due -> delta = 0 */
    sub     x11, x10, x1
    cmp     x11, x6
    csel    x6, x11, x6, lo
.Levl_md_nxt:
    add     x7, x7, #1
    b       .Levl_md_loop
.Levl_md_zero:
    mov     x5, #1
    mov     x6, #0
.Levl_md_done:
    str     x5, [x2]
    mov     x0, x6
    ret
.Levl_md_none:
    str     xzr, [x2]
    mov     x0, #0
    ret
FN_END mako_evl_min_delta_ns

/* 6b. u64 mako_evl_next_timeout_ms(const MakoEventLoop *el, u64 now_ns, u64 max_ms)
 *      -> clamped wait_ms in [0, max_ms]. */
FN_BEGIN mako_evl_next_timeout_ms
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x2                     /* max_ms */
    add     x2, sp, #32                 /* &has_active */
    bl      SYM(mako_evl_min_delta_ns)
    ldr     x8, [sp, #32]
    cbz     x8, .Levl_nt_max            /* no active timers -> wait max_ms */
    bl      SYM(mako_evl_ns_to_ms)      /* x0 = delta_ms */
    cmp     x0, x19
    csel    x0, x0, x19, ls
    b       .Levl_nt_ret
.Levl_nt_max:
    mov     x0, x19
.Levl_nt_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evl_next_timeout_ms

/* 7. i64 mako_evl_fire_timers(MakoEventLoop *el, u64 now_ns, MakoLoopAction *out, u64 cap)
 *      -> count of fired timers in [0, min(cap, EVL_MAX_TIMERS)] or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_evl_fire_timers
    ldr     x4, [x0, #EVL_TIMERS_PTR]
    ldr     x5, [x0, #EVL_TIMERS_CAP]
    cmp     x5, #EVL_MAX_TIMERS
    b.hi    .Levl_ft_inv
    mov     x6, #0                      /* emitted */
    mov     x7, #0                      /* slot */
.Levl_ft_loop:
    cmp     x7, x5
    b.hs    .Levl_ft_done
    cmp     x6, x3
    b.hs    .Levl_ft_done
    add     x8, x4, x7, lsl #5
    ldr     x9, [x8, #EVL_TMR_ACTIVE]
    cbz     x9, .Levl_ft_nxt
    ldr     x10, [x8, #EVL_TMR_DEADLINE_NS]
    cmp     x10, x1
    b.hi    .Levl_ft_nxt                /* not yet due */
    /* Fire timer: emit MakoLoopAction { EVL_KIND_TIMER, slot, tag } */
    ldr     x11, [x8, #EVL_TMR_PERIOD_NS]
    ldr     x12, [x8, #EVL_TMR_TAG]
    add     x13, x6, x6, lsl #1
    add     x13, x2, x13, lsl #3        /* &out[emitted] (24B stride) */
    mov     x14, #EVL_KIND_TIMER
    stp     x14, x7, [x13, #EVL_ACT_KIND]
    str     x12, [x13, #EVL_ACT_AUX]
    add     x6, x6, #1
    /* Re-arm periodic timer (saturating now_ns + period_ns) or disarm one-shot */
    cbz     x11, .Levl_ft_disarm
    adds    x14, x1, x11
    csinv   x14, x14, xzr, cc           /* sat_add(now_ns, period_ns) */
    str     x14, [x8, #EVL_TMR_DEADLINE_NS]
    b       .Levl_ft_nxt
.Levl_ft_disarm:
    str     xzr, [x8, #EVL_TMR_ACTIVE]
.Levl_ft_nxt:
    add     x7, x7, #1
    b       .Levl_ft_loop
.Levl_ft_done:
    ldr     x8, [x0, #EVL_FIRED_TIMERS]
    add     x8, x8, x6
    str     x8, [x0, #EVL_FIRED_TIMERS]
    mov     x0, x6
    ret
.Levl_ft_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evl_fire_timers

/* 8. i64 mako_evl_fd_register(MakoEventLoop *el, u64 fd, u64 tag)
 *      -> slot index [0..fcap-1], MAKO_ERR_FULL, or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_evl_fd_register
    ldr     x3, [x0, #EVL_FDS_PTR]
    ldr     x4, [x0, #EVL_FDS_CAP]
    cbz     x4, .Levl_fr_inv
    cmp     x4, #EVL_MAX_FDS
    b.hi    .Levl_fr_inv
    mov     x5, #0
.Levl_fr_loop:
    cmp     x5, x4
    b.hs    .Levl_fr_full
    add     x6, x5, x5, lsl #1
    add     x6, x3, x6, lsl #3          /* &fds[slot] (24B stride) */
    ldr     x7, [x6, #EVL_FD_ACTIVE]
    cbz     x7, .Levl_fr_set
    add     x5, x5, #1
    b       .Levl_fr_loop
.Levl_fr_set:
    mov     x7, #1
    stp     x7, x1, [x6, #EVL_FD_ACTIVE]
    str     x2, [x6, #EVL_FD_TAG]
    mov     x0, x5
    ret
.Levl_fr_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Levl_fr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evl_fd_register

/* 9. i64 mako_evl_fd_unregister(MakoEventLoop *el, u64 fd)
 *      -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_evl_fd_unregister
    ldr     x2, [x0, #EVL_FDS_PTR]
    ldr     x3, [x0, #EVL_FDS_CAP]
    cmp     x3, #EVL_MAX_FDS
    b.hi    .Levl_fu_inv
    mov     x4, #0
.Levl_fu_loop:
    cmp     x4, x3
    b.hs    .Levl_fu_nf
    add     x5, x4, x4, lsl #1
    add     x5, x2, x5, lsl #3
    ldr     x6, [x5, #EVL_FD_ACTIVE]
    cbz     x6, .Levl_fu_nxt
    ldr     x7, [x5, #EVL_FD_FD]
    cmp     x7, x1
    b.ne    .Levl_fu_nxt
    str     xzr, [x5, #EVL_FD_ACTIVE]
    mov     x0, #MAKO_OK
    ret
.Levl_fu_nxt:
    add     x4, x4, #1
    b       .Levl_fu_loop
.Levl_fu_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Levl_fu_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evl_fd_unregister

/* 10a. void mako_evl_pack_fd_events(const MakoReactorEvent *revs, u64 n, MakoLoopAction *dst)
 * Converts n <= 16 MakoReactorEvent entries into MakoLoopAction { EVL_KIND_FD, fd, fl }. Leaf. */
FN_BEGIN mako_evl_pack_fd_events
    mov     x3, #0
    mov     x4, #EVL_KIND_FD
.Levl_pk_loop:
    cmp     x3, x1
    b.hs    .Levl_pk_done
    add     x5, x3, x3, lsl #1
    lsl     x5, x5, #3                  /* i * 24 */
    add     x6, x0, x5                  /* &revs[i] */
    add     x7, x2, x5                  /* &dst[i] */
    ldr     x8, [x6, #REV_FD]
    ldr     x9, [x6, #REV_FLAGS]
    stp     x4, x8, [x7, #EVL_ACT_KIND]
    str     x9, [x7, #EVL_ACT_AUX]
    add     x3, x3, #1
    b       .Levl_pk_loop
.Levl_pk_done:
    ret
FN_END mako_evl_pack_fd_events

/* 10b. i64 mako_evl_poll_once(MakoEventLoop *el, u64 max_wait_ms, MakoLoopAction *out, u64 cap)
 *      -> total actions emitted in [0, cap], MAKO_ERR_INVALID, or MAKO_ERR_IO.
 * Frame (448B): [0..63] saves, [64..447] MakoReactorEvent[16] (384B). */
FN_BEGIN mako_evl_poll_once
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #384
    cbz     x3, .Levl_po_inv
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* max_wait_ms */
    mov     x21, x2                     /* out */
    mov     x22, x3                     /* cap */
    /* Read monotonic clock via injected IoVtable (live OS or mako-sim DST clock) */
    ldr     x0, [x19, #EVL_VT_PTR]
    bl      SYM(mako_io_clock_ns)
    mov     x23, x0                     /* now_ns */
    /* 1. Fire all due timers first */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_evl_fire_timers)
    cmp     x0, #0
    b.lt    .Levl_po_ret
    mov     x24, x0                     /* emitted */
    /* 2. In DST mode (kq_fd < 0) or if out buffer is full, return timer actions immediately */
    ldr     x8, [x19, #EVL_KQ_FD]
    cmp     x8, #0
    b.lt    .Levl_po_done
    cmp     x24, x22
    b.hs    .Levl_po_done
    /* Compute wait_ms = (emitted > 0) ? 0 : next_timeout_ms(el, now_ns, max_wait_ms) */
    mov     x3, #0
    cbnz    x24, .Levl_po_kq
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    bl      SYM(mako_evl_next_timeout_ms)
    mov     x3, x0
.Levl_po_kq:
    ldr     x0, [x19, #EVL_KQ_FD]
    mov     x1, sp                      /* &revs[0] */
    sub     x2, x22, x24                /* rem_cap */
    mov     x9, #MAKO_REACTOR_BATCH
    cmp     x2, x9
    csel    x2, x2, x9, ls
    bl      SYM(mako_kqueue_poll)
    cmp     x0, #0
    b.lt    .Levl_po_ret
    mov     x20, x0                     /* nfd in [0, min(rem_cap, 16)] */
    cbz     x20, .Levl_po_done
    /* Pack MakoReactorEvent[nfd] -> out[emitted..] */
    mov     x0, sp
    mov     x1, x20
    add     x2, x24, x24, lsl #1
    add     x2, x21, x2, lsl #3
    bl      SYM(mako_evl_pack_fd_events)
    ldr     x8, [x19, #EVL_DISPATCHED_FDS]
    add     x8, x8, x20
    str     x8, [x19, #EVL_DISPATCHED_FDS]
    add     x24, x24, x20
.Levl_po_done:
    mov     x0, x24
    b       .Levl_po_ret
.Levl_po_inv:
    mov     x0, #MAKO_ERR_INVALID
.Levl_po_ret:
    add     sp, sp, #384
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evl_poll_once
