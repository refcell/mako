/* Tests for src/utilities/rpc/batch_sched.S:
 * 3-state circuit breaker (CLOSED/OPEN/HALF_OPEN, probe cap, re-trip, reset, IoVtable clock),
 * 32-slot in-flight deadline tracker (EDF + priority picker, RTT measurement, timeout sweep),
 * integrated breaker-guarded dispatch, and 64-iter PRNG shadow fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "rpc_defs.inc"

.text

.Ltrbs_mock_clock:
    ldr     x0, [x0]
    ret

/* Stack layout for mako_test_rpc_batch_sched:
 *   [sp+0..79]:     saved regs (x29..x30, x19..x26)
 *   [sp+80..159]:   MakoRpcBreaker (80B)
 *   [sp+160..1503]: MakoRpcSched (1344B)
 *   [sp+1504..1567]: IoVtable (64B)
 *   [sp+1568..1575]: mock_now_ns (8B)
 *   [sp+1576..1583]: req_id_out (8B)
 *   [sp+1584..1591]: rtt_out (8B)
 *   [sp+1592..1847]: expired_ids[32] (256B)
 *   [sp+1848..1879]: MakoPrng (32B)
 *   [sp+1880..2135]: live_ids[32] (256B)
 *   Total = 2144 bytes (16B aligned). */
#define TRBS_CB       80
#define TRBS_SCH      160
#define TRBS_VT       1504
#define TRBS_NOW      1568
#define TRBS_REQID    1576
#define TRBS_RTT      1584
#define TRBS_EXPIRED  1592
#define TRBS_PRNG     1848
#define TRBS_LIVEIDS  1880
#define TRBS_FRAME    2144

FN_BEGIN mako_test_rpc_batch_sched
    sub     sp, sp, #TRBS_FRAME
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    add     x19, sp, #TRBS_CB
    add     x20, sp, #TRBS_SCH
    add     x21, sp, #TRBS_VT

    /* Wire deterministic IoVtable clock. */
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    stp     xzr, xzr, [x21, #32]
    stp     xzr, xzr, [x21, #48]
    add     x9, sp, #TRBS_NOW
    str     x9, [x21, #IO_VT_CTX]
    ADR_PAGE(x10, .Ltrbs_mock_clock)
    ADD_PAGEOFF(x10, .Ltrbs_mock_clock)
    str     x10, [x21, #IO_VT_CLOCK_NS]
    mov     x11, #1000
    str     x11, [sp, #TRBS_NOW]

    /* 1. Breaker init validation & happy path (fth=3, sth=2, cool=500, ho_max=2). */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    mov     x3, #500
    mov     x4, #2
    bl      SYM(mako_rcb_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltrbs_fail

    mov     x0, x19
    mov     x1, #3
    mov     x2, #2
    mov     x3, #500
    mov     x4, #2
    bl      SYM(mako_rcb_init)
    cbnz    x0, .Ltrbs_fail

    /* 2 failures stay CLOSED; 1 success resets fail_cnt; 3 consecutive failures trip OPEN! */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_record_failure_vt)
    cbnz    x0, .Ltrbs_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_record_failure_vt)
    cbnz    x0, .Ltrbs_fail
    mov     x0, x19
    bl      SYM(mako_rcb_record_success)
    cbnz    x0, .Ltrbs_fail

    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_record_failure_vt)
    cbnz    x0, .Ltrbs_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_record_failure_vt)
    cbnz    x0, .Ltrbs_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_record_failure_vt)
    cmp     x0, #RCB_STATE_OPEN
    b.ne    .Ltrbs_fail

    /* Before cooldown (t=1499): allow returns 0 (fast-fail). */
    mov     x11, #1499
    str     x11, [sp, #TRBS_NOW]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_allow_vt)
    cbnz    x0, .Ltrbs_fail

    /* At cooldown (t=1500): OPEN -> HALF_OPEN (probes 1 & 2 allowed, 3rd blocked). */
    mov     x11, #1500
    str     x11, [sp, #TRBS_NOW]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_allow_vt)
    cmp     x0, #1
    b.ne    .Ltrbs_fail
    ldr     x9, [x19, #RCB_STATE]
    cmp     x9, #RCB_STATE_HALF_OPEN
    b.ne    .Ltrbs_fail

    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_allow_vt)
    cmp     x0, #1
    b.ne    .Ltrbs_fail

    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_allow_vt)
    cbnz    x0, .Ltrbs_fail             /* capped at half_open_max=2 */

    /* Failure in HALF_OPEN immediately re-trips to OPEN (trip_count=2)! */
    mov     x11, #1600
    str     x11, [sp, #TRBS_NOW]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_record_failure_vt)
    cmp     x0, #RCB_STATE_OPEN
    b.ne    .Ltrbs_fail
    ldr     x9, [x19, #RCB_TRIP_COUNT]
    cmp     x9, #2
    b.ne    .Ltrbs_fail

    /* After second cooldown (t=2100): 2 probe successes recover HALF_OPEN -> CLOSED! */
    mov     x11, #2100
    str     x11, [sp, #TRBS_NOW]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_allow_vt)
    cmp     x0, #1
    b.ne    .Ltrbs_fail
    mov     x0, x19
    bl      SYM(mako_rcb_record_success)
    cmp     x0, #RCB_STATE_HALF_OPEN
    b.ne    .Ltrbs_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcb_allow_vt)
    cmp     x0, #1
    b.ne    .Ltrbs_fail
    mov     x0, x19
    bl      SYM(mako_rcb_record_success)
    cmp     x0, #RCB_STATE_CLOSED
    b.ne    .Ltrbs_fail

    /* 2. Scheduler init & priority + EDF urgent picking & RTT completion. */
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_rsch_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltrbs_fail

    mov     x0, x20
    mov     x1, #200                    /* default_timeout = 200 ns */
    bl      SYM(mako_rsch_init)
    cbnz    x0, .Ltrbs_fail

    /* Empty scheduler next_deadline = UINT64_MAX, pick_urgent = NOT_FOUND. */
    mov     x0, x20
    mov     x1, #2100
    bl      SYM(mako_rsch_next_deadline_ns)
    cmn     x0, #1
    b.ne    .Ltrbs_fail
    mov     x0, x20
    add     x1, sp, #TRBS_REQID
    bl      SYM(mako_rsch_pick_urgent)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltrbs_fail

    /* Submit 3 requests via guarded dispatch:
     *   id1: prio=LOW,    timeout=100 (dl=2200)
     *   id2: prio=HIGH,   timeout=300 (dl=2400)
     *   id3: prio=HIGH,   timeout=150 (dl=2250) -> MUST be picked first (HIGH + earliest dl)! */
    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    mov     x3, #100
    mov     x4, #RSCH_PRIO_LOW
    add     x5, sp, #TRBS_REQID
    bl      SYM(mako_rsch_dispatch_guarded)
    cbnz    x0, .Ltrbs_fail
    ldr     x22, [sp, #TRBS_REQID]      /* id1 */

    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    mov     x3, #300
    mov     x4, #RSCH_PRIO_HIGH
    add     x5, sp, #TRBS_REQID
    bl      SYM(mako_rsch_dispatch_guarded)
    cbnz    x0, .Ltrbs_fail
    ldr     x23, [sp, #TRBS_REQID]      /* id2 */

    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    mov     x3, #150
    mov     x4, #RSCH_PRIO_HIGH
    add     x5, sp, #TRBS_REQID
    bl      SYM(mako_rsch_dispatch_guarded)
    cbnz    x0, .Ltrbs_fail
    ldr     x24, [sp, #TRBS_REQID]      /* id3 */

    /* pick_urgent must select id3 (HIGH, dl=2250 < 2400). */
    mov     x0, x20
    add     x1, sp, #TRBS_REQID
    bl      SYM(mako_rsch_pick_urgent)
    cbnz    x0, .Ltrbs_fail
    ldr     x9, [sp, #TRBS_REQID]
    cmp     x9, x24
    b.ne    .Ltrbs_fail

    /* next_deadline_ns at t=2130 must be 2200 - 2130 = 70 ns! */
    mov     x0, x20
    mov     x1, #2130
    bl      SYM(mako_rsch_next_deadline_ns)
    cmp     x0, #70
    b.ne    .Ltrbs_fail

    /* Complete id3 at t=2180 => rtt = 80 ns! */
    mov     x0, x20
    mov     x1, x24
    mov     x2, #2180
    add     x3, sp, #TRBS_RTT
    bl      SYM(mako_rsch_complete)
    cbnz    x0, .Ltrbs_fail
    ldr     x9, [sp, #TRBS_RTT]
    cmp     x9, #80
    b.ne    .Ltrbs_fail

    /* Double-complete id3 => NOT_FOUND. */
    mov     x0, x20
    mov     x1, x24
    mov     x2, #2190
    add     x3, sp, #TRBS_RTT
    bl      SYM(mako_rsch_complete)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltrbs_fail

    /* Sweep at t=2200 => id1 (dl=2200) expires, id2 (dl=2400) stays live! */
    mov     x0, x20
    mov     x1, #2200
    add     x2, sp, #TRBS_EXPIRED
    mov     x3, #32
    bl      SYM(mako_rsch_sweep_expired)
    cmp     x0, #1
    b.ne    .Ltrbs_fail
    ldr     x9, [sp, #TRBS_EXPIRED]
    cmp     x9, x22
    b.ne    .Ltrbs_fail

    /* Force breaker OPEN via 3 failures; guarded dispatch must return MAKO_ERR_IO! */
    mov     x0, x19
    mov     x1, #2200
    bl      SYM(mako_rcb_record_failure)
    mov     x0, x19
    mov     x1, #2200
    bl      SYM(mako_rcb_record_failure)
    mov     x0, x19
    mov     x1, #2200
    bl      SYM(mako_rcb_record_failure)
    cmp     x0, #RCB_STATE_OPEN
    b.ne    .Ltrbs_fail

    mov     x11, #2250
    str     x11, [sp, #TRBS_NOW]
    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    mov     x3, #100
    mov     x4, #RSCH_PRIO_NORMAL
    add     x5, sp, #TRBS_REQID
    bl      SYM(mako_rsch_dispatch_guarded)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Ltrbs_fail

    /* Reset breaker -> CLOSED (preserves trip_count == 3). */
    mov     x0, x19
    bl      SYM(mako_rcb_reset)
    ldr     x9, [x19, #RCB_STATE]
    cbnz    x9, .Ltrbs_fail
    ldr     x9, [x19, #RCB_TRIP_COUNT]
    cmp     x9, #3
    b.ne    .Ltrbs_fail

    /* 3. 64-iteration deterministic PRNG fuzz over breaker + 32-slot scheduler. */
    add     x0, sp, #TRBS_PRNG
    movz    x1, #0x4242
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x0, x20
    mov     x1, #250
    bl      SYM(mako_rsch_init)
    cbnz    x0, .Ltrbs_fail

    mov     x22, #0                     /* iter = 0..63 */
    mov     x23, #5000                  /* monotonic now_ns */
    mov     x24, #0                     /* live_cnt in TRBS_LIVEIDS[0..live_cnt) */
.Ltrbs_fuzz:
    cmp     x22, #64
    b.hs    .Ltrbs_ok
    add     x0, sp, #TRBS_PRNG
    bl      SYM(mako_prng_next)
    mov     x25, x0
    and     x9, x25, #0x3f
    add     x23, x23, x9
    str     x23, [sp, #TRBS_NOW]
    lsr     x10, x25, #6
    and     x10, x10, #3
    cbz     x10, .Ltrbs_fz_sub
    cmp     x10, #1
    b.eq    .Ltrbs_fz_comp
    cmp     x10, #2
    b.eq    .Ltrbs_fz_sweep
    /* op 3: breaker failure or success */
    tst     x25, #0x100
    b.eq    .Ltrbs_fz_fail
    mov     x0, x19
    bl      SYM(mako_rcb_record_success)
    b       .Ltrbs_fz_chk
.Ltrbs_fz_fail:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_rcb_record_failure)
    b       .Ltrbs_fz_chk
.Ltrbs_fz_sub:
    lsr     x4, x25, #10
    and     x4, x4, #3
    cmp     x4, #RSCH_PRIO_HIGH
    b.ls    .Ltrbs_fz_sub2
    mov     x4, #RSCH_PRIO_NORMAL
.Ltrbs_fz_sub2:
    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    and     x3, x25, #0xff
    add     x3, x3, #50
    add     x5, sp, #TRBS_REQID
    bl      SYM(mako_rsch_dispatch_guarded)
    cbnz    x0, .Ltrbs_fz_chk
    ldr     x9, [sp, #TRBS_REQID]
    cmp     x24, #32
    b.hs    .Ltrbs_fz_chk
    add     x10, sp, #TRBS_LIVEIDS
    str     x9, [x10, x24, lsl #3]
    add     x24, x24, #1
    b       .Ltrbs_fz_chk
.Ltrbs_fz_comp:
    cbz     x24, .Ltrbs_fz_chk
    sub     x24, x24, #1
    add     x10, sp, #TRBS_LIVEIDS
    ldr     x1, [x10, x24, lsl #3]
    mov     x0, x20
    mov     x2, x23
    add     x3, sp, #TRBS_RTT
    bl      SYM(mako_rsch_complete)
    /* Could have been expired by a prior sweep -> OK or NOT_FOUND both valid. */
    cbz     x0, .Ltrbs_fz_chk
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltrbs_fail
    b       .Ltrbs_fz_chk
.Ltrbs_fz_sweep:
    mov     x0, x20
    mov     x1, x23
    add     x2, sp, #TRBS_EXPIRED
    mov     x3, #32
    bl      SYM(mako_rsch_sweep_expired)
    cmp     x0, #32
    b.hi    .Ltrbs_fail
.Ltrbs_fz_chk:
    /* Invariants: active_cnt <= 32, cb.state <= 2. */
    ldr     x9, [x20, #RSCH_ACTIVE_CNT]
    cmp     x9, #32
    b.hi    .Ltrbs_fail
    ldr     x10, [x19, #RCB_STATE]
    cmp     x10, #RCB_STATE_HALF_OPEN
    b.hi    .Ltrbs_fail
    add     x22, x22, #1
    b       .Ltrbs_fuzz

.Ltrbs_ok:
    mov     x0, #0
    b       .Ltrbs_exit
.Ltrbs_fail:
    mov     x0, #1
.Ltrbs_exit:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #TRBS_FRAME
    ret
FN_END mako_test_rpc_batch_sched
