/* RPC/Engine 3-state circuit breaker & bounded 32-slot in-flight deadline scheduler. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"

.text

/* 1. i64 mako_rcb_init(MakoRpcBreaker *cb, u64 fail_thresh, u64 success_thresh,
 *                     u64 cooldown_ns, u64 half_open_max) -> MAKO_OK | MAKO_ERR_INVALID. Leaf. */
FN_BEGIN mako_rcb_init
    cbz     x1, .Lcbi_inv
    cbz     x2, .Lcbi_inv
    cbz     x4, .Lcbi_inv
    movz    x5, #0x914f, lsl #16        /* 86400_000_000_000 = 0x4E94_914F_0000 */
    movk    x5, #0x4e94, lsl #32
    cmp     x3, x5
    b.hi    .Lcbi_inv
    stp     xzr, x1, [x0, #RCB_STATE]
    stp     x2, x3, [x0, #RCB_SUCCESS_THRESH]
    stp     x4, xzr, [x0, #RCB_HALF_OPEN_MAX]
    stp     xzr, xzr, [x0, #RCB_SUCCESS_CNT]
    stp     xzr, xzr, [x0, #RCB_OPENED_AT_NS]
    mov     x0, #MAKO_OK
    ret
.Lcbi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rcb_init

/* 2. u64 mako_rcb_allow(MakoRpcBreaker *cb, u64 now_ns) -> 1 (allow) | 0 (reject).
 * Transitions OPEN -> HALF_OPEN when cooldown elapsed; caps HALF_OPEN probes. Leaf. */
FN_BEGIN mako_rcb_allow
    ldr     x2, [x0, #RCB_STATE]
    cbz     x2, .Lcba_yes               /* CLOSED -> allow */
    cmp     x2, #RCB_STATE_OPEN
    b.eq    .Lcba_open
    cmp     x2, #RCB_STATE_HALF_OPEN
    b.ne    .Lcba_no                    /* unknown state -> fail closed */
    ldr     x3, [x0, #RCB_HALF_INFLIGHT]
    ldr     x4, [x0, #RCB_HALF_OPEN_MAX]
    cmp     x3, x4
    b.hs    .Lcba_no
    add     x3, x3, #1
    str     x3, [x0, #RCB_HALF_INFLIGHT]
    mov     x0, #1
    ret
.Lcba_open:
    ldr     x3, [x0, #RCB_OPENED_AT_NS]
    ldr     x4, [x0, #RCB_COOLDOWN_NS]
    cmp     x1, x3
    b.lo    .Lcba_no                    /* monotonic guard */
    sub     x5, x1, x3
    cmp     x5, x4
    b.lo    .Lcba_no
    /* Cooldown elapsed: transition OPEN -> HALF_OPEN with 1 in-flight probe. */
    mov     x6, #RCB_STATE_HALF_OPEN
    str     x6, [x0, #RCB_STATE]
    mov     x7, #1
    stp     xzr, x7, [x0, #RCB_SUCCESS_CNT]
.Lcba_yes:
    mov     x0, #1
    ret
.Lcba_no:
    mov     x0, #0
    ret
FN_END mako_rcb_allow

/* 3. u64 mako_rcb_record_success(MakoRpcBreaker *cb) -> new state. Leaf. */
FN_BEGIN mako_rcb_record_success
    ldr     x1, [x0, #RCB_STATE]
    cbz     x1, .Lcbs_closed
    cmp     x1, #RCB_STATE_HALF_OPEN
    b.ne    .Lcbs_ret
    ldp     x2, x3, [x0, #RCB_SUCCESS_CNT] /* x2=success_cnt, x3=half_inflight */
    subs    x4, x3, #1
    csel    x3, x4, xzr, hs
    adds    x5, x2, #1
    csinv   x2, x5, xzr, cc             /* saturating success_cnt */
    ldr     x6, [x0, #RCB_SUCCESS_THRESH]
    cmp     x2, x6
    b.hs    .Lcbs_close_now
    stp     x2, x3, [x0, #RCB_SUCCESS_CNT]
    mov     x0, #RCB_STATE_HALF_OPEN
    ret
.Lcbs_close_now:
    str     xzr, [x0, #RCB_STATE]
    str     xzr, [x0, #RCB_FAIL_CNT]
    stp     xzr, xzr, [x0, #RCB_SUCCESS_CNT]
    mov     x0, #RCB_STATE_CLOSED
    ret
.Lcbs_closed:
    str     xzr, [x0, #RCB_FAIL_CNT]
.Lcbs_ret:
    mov     x0, x1
    ret
FN_END mako_rcb_record_success

/* 4. u64 mako_rcb_record_failure(MakoRpcBreaker *cb, u64 now_ns) -> new state. Leaf. */
FN_BEGIN mako_rcb_record_failure
    ldr     x2, [x0, #RCB_STATE]
    cbz     x2, .Lcbf_closed
    cmp     x2, #RCB_STATE_HALF_OPEN
    b.eq    .Lcbf_trip
    cmp     x2, #RCB_STATE_OPEN
    b.ne    .Lcbf_trip
    str     x1, [x0, #RCB_OPENED_AT_NS]  /* refresh cooldown on open failure */
    mov     x0, #RCB_STATE_OPEN
    ret
.Lcbf_closed:
    ldr     x3, [x0, #RCB_FAIL_CNT]
    adds    x4, x3, #1
    csinv   x3, x4, xzr, cc
    str     x3, [x0, #RCB_FAIL_CNT]
    ldr     x5, [x0, #RCB_FAIL_THRESH]
    cmp     x3, x5
    b.hs    .Lcbf_trip
    mov     x0, #RCB_STATE_CLOSED
    ret
.Lcbf_trip:
    mov     x6, #RCB_STATE_OPEN
    str     x6, [x0, #RCB_STATE]
    stp     xzr, xzr, [x0, #RCB_SUCCESS_CNT]
    ldr     x7, [x0, #RCB_TRIP_COUNT]
    adds    x8, x7, #1
    csinv   x7, x8, xzr, cc
    stp     x1, x7, [x0, #RCB_OPENED_AT_NS]
    mov     x0, #RCB_STATE_OPEN
    ret
FN_END mako_rcb_record_failure

/* 5. void mako_rcb_reset(MakoRpcBreaker *cb). Resets state, preserves config & trips. Leaf. */
FN_BEGIN mako_rcb_reset
    str     xzr, [x0, #RCB_STATE]
    str     xzr, [x0, #RCB_FAIL_CNT]
    stp     xzr, xzr, [x0, #RCB_SUCCESS_CNT]
    str     xzr, [x0, #RCB_OPENED_AT_NS]
    ret
FN_END mako_rcb_reset

/* 6. u64 mako_rcb_allow_vt(MakoRpcBreaker *cb, const IoVtable *vt) -> 0 | 1. */
FN_BEGIN mako_rcb_allow_vt
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_io_clock_ns)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_rcb_allow)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rcb_allow_vt

/* 7. u64 mako_rcb_record_failure_vt(MakoRpcBreaker *cb, const IoVtable *vt) -> new state. */
FN_BEGIN mako_rcb_record_failure_vt
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_io_clock_ns)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_rcb_record_failure)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rcb_record_failure_vt

/* 8. i64 mako_rsch_init(MakoRpcSched *sch, u64 default_timeout_ns) -> MAKO_OK|ERR_INVALID. Leaf. */
FN_BEGIN mako_rsch_init
    cbz     x1, .Lrsi_inv
    movz    x2, #0x914f, lsl #16        /* 86400_000_000_000 = 0x4E94_914F_0000 */
    movk    x2, #0x4e94, lsl #32
    cmp     x1, x2
    b.hi    .Lrsi_inv
    mov     x3, #1
    stp     x3, xzr, [x0, #RSCH_NEXT_ID]
    stp     x1, xzr, [x0, #RSCH_DEFAULT_TO_NS]
    stp     xzr, xzr, [x0, #RSCH_TIMED_OUT]
    stp     xzr, xzr, [x0, #RSCH_LAST_RTT_NS]
    add     x4, x0, #RSCH_SLOTS
    mov     x5, #0
.Lrsi_loop:
    cmp     x5, #RSCH_MAX_SLOTS
    b.hs    .Lrsi_ok
    stp     xzr, xzr, [x4, #RSCH_ENT_ACTIVE]
    stp     xzr, xzr, [x4, #RSCH_ENT_DEADLINE]
    str     xzr, [x4, #RSCH_ENT_PRIO]
    add     x4, x4, #RSCH_ENT_SIZE
    add     x5, x5, #1
    b       .Lrsi_loop
.Lrsi_ok:
    mov     x0, #MAKO_OK
    ret
.Lrsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rsch_init

/* 9. i64 mako_rsch_submit(MakoRpcSched *sch, u64 now_ns, u64 timeout_ns,
 *                         u64 prio, u64 *req_id_out) -> MAKO_OK|ERR_INVALID|ERR_FULL. Leaf. */
FN_BEGIN mako_rsch_submit
    cmp     x3, #RSCH_PRIO_HIGH
    b.hi    .Lrss_inv
    ldr     x6, [x0, #RSCH_DEFAULT_TO_NS]
    cmp     x2, #0
    csel    x6, x6, x2, eq              /* effective timeout_ns */
    adds    x7, x1, x6
    csinv   x7, x7, xzr, cc             /* saturating deadline */
    add     x8, x0, #RSCH_SLOTS
    mov     x9, #0
.Lrss_loop:
    cmp     x9, #RSCH_MAX_SLOTS
    b.hs    .Lrss_full
    ldr     x10, [x8, #RSCH_ENT_ACTIVE]
    cbz     x10, .Lrss_claim
    add     x8, x8, #RSCH_ENT_SIZE
    add     x9, x9, #1
    b       .Lrss_loop
.Lrss_claim:
    ldr     x11, [x0, #RSCH_NEXT_ID]
    adds    x12, x11, #1
    mov     x13, #1
    csel    x12, x13, x12, eq           /* skip 0 on 64-bit wrap */
    str     x12, [x0, #RSCH_NEXT_ID]
    mov     x14, #1
    stp     x14, x11, [x8, #RSCH_ENT_ACTIVE]
    stp     x7, x1, [x8, #RSCH_ENT_DEADLINE]
    str     x3, [x8, #RSCH_ENT_PRIO]
    ldr     x15, [x0, #RSCH_ACTIVE_CNT]
    add     x15, x15, #1
    str     x15, [x0, #RSCH_ACTIVE_CNT]
    str     x11, [x4]
    mov     x0, #MAKO_OK
    ret
.Lrss_full:
    ldr     x15, [x0, #RSCH_REJECTED]
    adds    x16, x15, #1
    csinv   x15, x16, xzr, cc
    str     x15, [x0, #RSCH_REJECTED]
    mov     x0, #MAKO_ERR_FULL
    ret
.Lrss_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rsch_submit

/* 10. i64 mako_rsch_complete(MakoRpcSched *sch, u64 req_id, u64 now_ns, u64 *rtt_ns_out)
 *   -> MAKO_OK | MAKO_ERR_INVALID | MAKO_ERR_NOT_FOUND. Pure leaf. */
FN_BEGIN mako_rsch_complete
    cbz     x1, .Lrsc_inv
    add     x4, x0, #RSCH_SLOTS
    mov     x5, #0
.Lrsc_loop:
    cmp     x5, #RSCH_MAX_SLOTS
    b.hs    .Lrsc_nf
    ldp     x6, x7, [x4, #RSCH_ENT_ACTIVE] /* x6=active, x7=req_id */
    cbz     x6, .Lrsc_next
    cmp     x7, x1
    b.eq    .Lrsc_hit
.Lrsc_next:
    add     x4, x4, #RSCH_ENT_SIZE
    add     x5, x5, #1
    b       .Lrsc_loop
.Lrsc_hit:
    ldr     x8, [x4, #RSCH_ENT_STARTED]
    subs    x9, x2, x8
    csel    x9, x9, xzr, hs             /* rtt = now >= started ? now - started : 0 */
    stp     xzr, xzr, [x4, #RSCH_ENT_ACTIVE]
    stp     xzr, xzr, [x4, #RSCH_ENT_DEADLINE]
    str     xzr, [x4, #RSCH_ENT_PRIO]
    ldr     x10, [x0, #RSCH_ACTIVE_CNT]
    subs    x11, x10, #1
    csel    x10, x11, xzr, hs
    str     x10, [x0, #RSCH_ACTIVE_CNT]
    ldr     x10, [x0, #RSCH_COMPLETED]
    adds    x11, x10, #1
    csinv   x10, x11, xzr, cc
    str     x10, [x0, #RSCH_COMPLETED]
    str     x9, [x0, #RSCH_LAST_RTT_NS]
    str     x9, [x3]
    mov     x0, #MAKO_OK
    ret
.Lrsc_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lrsc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rsch_complete

/* 11. u64 mako_rsch_sweep_expired(MakoRpcSched *sch, u64 now_ns,
 *                                 u64 *expired_ids_out, u64 cap) -> count (0..=32). Leaf. */
FN_BEGIN mako_rsch_sweep_expired
    add     x4, x0, #RSCH_SLOTS
    mov     x5, #0                      /* i = 0..32 */
    mov     x6, #0                      /* expired = 0 */
.Lrse_loop:
    cmp     x5, #RSCH_MAX_SLOTS
    b.hs    .Lrse_done
    ldp     x7, x8, [x4, #RSCH_ENT_ACTIVE] /* x7=active, x8=req_id */
    cbz     x7, .Lrse_next
    ldr     x9, [x4, #RSCH_ENT_DEADLINE]
    cmp     x1, x9
    b.lo    .Lrse_next                  /* now < deadline -> still live */
    cmp     x6, x3
    b.hs    .Lrse_clr
    str     x8, [x2, x6, lsl #3]
.Lrse_clr:
    stp     xzr, xzr, [x4, #RSCH_ENT_ACTIVE]
    stp     xzr, xzr, [x4, #RSCH_ENT_DEADLINE]
    str     xzr, [x4, #RSCH_ENT_PRIO]
    ldr     x10, [x0, #RSCH_ACTIVE_CNT]
    subs    x11, x10, #1
    csel    x10, x11, xzr, hs
    str     x10, [x0, #RSCH_ACTIVE_CNT]
    ldr     x10, [x0, #RSCH_TIMED_OUT]
    adds    x11, x10, #1
    csinv   x10, x11, xzr, cc
    str     x10, [x0, #RSCH_TIMED_OUT]
    add     x6, x6, #1
.Lrse_next:
    add     x4, x4, #RSCH_ENT_SIZE
    add     x5, x5, #1
    b       .Lrse_loop
.Lrse_done:
    mov     x0, x6
    ret
FN_END mako_rsch_sweep_expired

/* 12. u64 mako_rsch_next_deadline_ns(const MakoRpcSched *sch, u64 now_ns)
 *   -> ns until earliest active deadline (0 if overdue, UINT64_MAX if none). Leaf. */
FN_BEGIN mako_rsch_next_deadline_ns
    add     x2, x0, #RSCH_SLOTS
    mov     x3, #0                      /* i = 0..32 */
    mov     x4, #0                      /* found = 0 */
    mov     x5, #-1                     /* min_dl = UINT64_MAX */
.Lrsd_loop:
    cmp     x3, #RSCH_MAX_SLOTS
    b.hs    .Lrsd_after
    ldr     x6, [x2, #RSCH_ENT_ACTIVE]
    cbz     x6, .Lrsd_next
    ldr     x7, [x2, #RSCH_ENT_DEADLINE]
    cbz     x4, .Lrsd_take
    cmp     x7, x5
    b.hs    .Lrsd_next
.Lrsd_take:
    mov     x4, #1
    mov     x5, x7
.Lrsd_next:
    add     x2, x2, #RSCH_ENT_SIZE
    add     x3, x3, #1
    b       .Lrsd_loop
.Lrsd_after:
    cbz     x4, .Lrsd_none
    subs    x8, x5, x1
    csel    x0, x8, xzr, hs             /* min_dl >= now ? min_dl - now : 0 */
    ret
.Lrsd_none:
    mov     x0, #-1
    ret
FN_END mako_rsch_next_deadline_ns

/* 13. i64 mako_rsch_pick_urgent(const MakoRpcSched *sch, u64 *req_id_out)
 *   -> MAKO_OK (highest prio, earliest deadline tie-break) | MAKO_ERR_NOT_FOUND. Leaf. */
FN_BEGIN mako_rsch_pick_urgent
    add     x2, x0, #RSCH_SLOTS
    mov     x3, #0                      /* i = 0..32 */
    mov     x4, #0                      /* found = 0 */
    mov     x5, #0                      /* best_id */
    mov     x6, #0                      /* best_prio */
    mov     x7, #-1                     /* best_dl */
.Lrsp_loop:
    cmp     x3, #RSCH_MAX_SLOTS
    b.hs    .Lrsp_after
    ldp     x8, x9, [x2, #RSCH_ENT_ACTIVE] /* x8=active, x9=req_id */
    cbz     x8, .Lrsp_next
    ldr     x10, [x2, #RSCH_ENT_DEADLINE]
    ldr     x11, [x2, #RSCH_ENT_PRIO]
    cbz     x4, .Lrsp_take
    cmp     x11, x6
    b.hi    .Lrsp_take                  /* strictly higher priority wins */
    b.lo    .Lrsp_next
    cmp     x10, x7
    b.hs    .Lrsp_next                  /* earlier deadline breaks tie */
.Lrsp_take:
    mov     x4, #1
    mov     x5, x9
    mov     x6, x11
    mov     x7, x10
.Lrsp_next:
    add     x2, x2, #RSCH_ENT_SIZE
    add     x3, x3, #1
    b       .Lrsp_loop
.Lrsp_after:
    cbz     x4, .Lrsp_nf
    str     x5, [x1]
    mov     x0, #MAKO_OK
    ret
.Lrsp_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_rsch_pick_urgent

/* 14. i64 mako_rsch_dispatch_guarded(MakoRpcSched *sch, MakoRpcBreaker *cb,
 *                                    const IoVtable *vt, u64 timeout_ns,
 *                                    u64 prio, u64 *req_id_out) -> MAKO_OK|ERR.
 * Checks priority & scheduler capacity before consuming a HALF_OPEN breaker probe. */
FN_BEGIN mako_rsch_dispatch_guarded
    cmp     x4, #RSCH_PRIO_HIGH
    b.hi    .Lrsg_inv
    ldr     x9, [x0, #RSCH_ACTIVE_CNT]
    cmp     x9, #RSCH_MAX_SLOTS
    b.hs    .Lrsg_full_pre
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* sch */
    mov     x20, x1                     /* cb */
    mov     x21, x3                     /* timeout_ns */
    mov     x22, x4                     /* prio */
    mov     x23, x5                     /* req_id_out */
    mov     x0, x2                      /* vt */
    bl      SYM(mako_io_clock_ns)
    mov     x24, x0                     /* now_ns */
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_rcb_allow)
    cbz     x0, .Lrsg_open
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_rsch_submit)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrsg_open:
    mov     x9, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldr     x10, [x9, #RSCH_REJECTED]
    adds    x11, x10, #1
    csinv   x10, x11, xzr, cc
    str     x10, [x9, #RSCH_REJECTED]
    mov     x0, #MAKO_ERR_IO
    ret
.Lrsg_full_pre:
    ldr     x10, [x0, #RSCH_REJECTED]
    adds    x11, x10, #1
    csinv   x10, x11, xzr, cc
    str     x10, [x0, #RSCH_REJECTED]
    mov     x0, #MAKO_ERR_FULL
    ret
.Lrsg_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rsch_dispatch_guarded
