/* Native 200 ms Base L2 subsecond sequencer (150 ms seal deadline, full L2 blocks).
 * Pulls monotonic time from injected IoVtable (DST-compatible), enforces OP Stack
 * max_sequencer_drift & Denim same-second L1 origin pinning, and hands off to EngineDriver. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

/* u64 mako_seq_init(Sequencer *seq, const BlockInfo *init_l1, u64 genesis_ns) -> 0. */
FN_BEGIN mako_seq_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     xzr, x4, [x3, #SEQ_HAS_NEXT_L1]
    stp     xzr, xzr, [x3, #SEQ_ACTIVE_SLOT]
    mov     x5, #MAKO_SEQ_IDLE
    stp     x5, xzr, [x3, #SEQ_STATE]
    stp     xzr, xzr, [x3, #SEQ_RECOVERY_MODE]
    stp     xzr, xzr, [x3, #SEQ_LAST_PUBLISHED_NUM]
    str     xzr, [x3, #SEQ_NEXT_NO_TX_POOL]
    mov     x0, #MAKO_OK
    ret
FN_END mako_seq_init

/* u64 mako_seq_start(Sequencer *seq) -> 0 (transitions STOPPED -> IDLE). */
FN_BEGIN mako_seq_start
    ldr     x1, [x0, #SEQ_STATE]
    cbnz    x1, .Lsqs_done
    mov     x2, #MAKO_SEQ_IDLE
    str     x2, [x0, #SEQ_STATE]
.Lsqs_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_seq_start

/* u64 mako_seq_stop(Sequencer *seq) -> 0 (transitions any state -> STOPPED, clears payload). */
FN_BEGIN mako_seq_stop
    stp     xzr, xzr, [x0, #SEQ_STATE]
    mov     x0, #MAKO_OK
    ret
FN_END mako_seq_stop

/* i64 mako_seq_set_next_l1(Sequencer *seq, const BlockInfo *next_l1) -> MAKO_OK or -1.
 * Accepts prefetched L1 successor iff it directly extends cur_l1 (reorg guard). */
FN_BEGIN mako_seq_set_next_l1
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_binfo_is_parent_of)
    cbz     x0, .Lsqnl_err
    add     x0, x19, #SEQ_NEXT_L1
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, #1
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x4, [x3, #SEQ_HAS_NEXT_L1]
    mov     x0, #MAKO_OK
    ret
.Lsqnl_err:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_seq_set_next_l1

/* i64 mako_seq_select_l1_origin(Sequencer *seq, u64 next_ts_sec, u64 parent_ts_sec,
 *                               const RollupConfig *cfg, u64 *out_no_tx_pool).
 * Enforces Denim same-second origin pinning & max_sequencer_drift bounds.
 * Returns 0 (CURRENT), 1 (ADVANCED), or MAKO_ERR_NOT_FOUND (-13, awaiting next L1). */
FN_BEGIN mako_seq_select_l1_origin
    /* Hoist key scalars before spilling. */
    ldr     x5, [x0, #SEQ_RECOVERY_MODE]
    ldr     x6, [x0, #SEQ_HAS_NEXT_L1]
    ldr     x7, [x0, #(SEQ_CUR_L1 + BINFO_TIMESTAMP)]
    ldr     x8, [x0, #(SEQ_NEXT_L1 + BINFO_TIMESTAMP)]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* seq */
    mov     x20, x1                     /* next_ts_sec */
    mov     x21, x2                     /* parent_ts_sec */
    mov     x22, x3                     /* cfg */
    mov     x23, x4                     /* out_no_tx_pool */
    mov     x24, x5                     /* recovery_mode */
    mov     x25, x6                     /* has_next_l1 */
    mov     x26, x7                     /* cur_l1_ts */
    cmp     x20, x21
    b.ne    .Lsqo_check_adv
    mov     x0, x22
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lsqo_cur_ok            /* Denim same-second pinning */
.Lsqo_check_adv:
    cbz     x25, .Lsqo_drift
    ldr     x8, [x19, #(SEQ_NEXT_L1 + BINFO_TIMESTAMP)]
    cmp     x20, x8
    b.lo    .Lsqo_drift
    /* Adopt next_l1 as cur_l1. */
    mov     x0, x19
    add     x1, x19, #SEQ_NEXT_L1
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, x23
    mov     x5, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     xzr, [x3, #SEQ_HAS_NEXT_L1]
    str     x5, [x4, #0]
    mov     x0, #MAKO_SEQ_ORIGIN_ADVANCED
    ret
.Lsqo_drift:
    mov     x0, x22
    mov     x1, x26
    bl      SYM(mako_rollup_max_seq_drift)
    adds    x1, x26, x0
    b.cs    .Lsqo_cur_ok                /* drift sum saturates -> within drift */
    cmp     x20, x1
    b.ls    .Lsqo_cur_ok
    /* Drift exceeded! Need next L1 (if unknown -> await; if ahead of L2 ts -> force empty). */
    cbz     x25, .Lsqo_await
    mov     x24, #1                     /* force no_tx_pool = 1 */
.Lsqo_cur_ok:
    mov     x4, x23
    mov     x5, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x5, [x4, #0]
    mov     x0, #MAKO_SEQ_ORIGIN_CURRENT
    ret
.Lsqo_await:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_seq_select_l1_origin

/* u64 mako_seq_should_seal(const Sequencer *seq, const IoVtable *vt) -> 0 or 1.
 * Returns 1 iff state == BUILDING and monotonic IoVtable clock >= 150 ms seal_deadline_ns. */
FN_BEGIN mako_seq_should_seal
    ldr     x2, [x0, #SEQ_STATE]
    cmp     x2, #MAKO_SEQ_BUILDING
    b.ne    .Lsqss_no
    ldr     x3, [x0, #SEQ_SEAL_DEADLINE_NS]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x3
    mov     x0, x1
    bl      SYM(mako_slot_now_ns)
    cmp     x0, x19
    cset    x0, hs
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lsqss_no:
    mov     x0, #0
    ret
FN_END mako_seq_should_seal

/* i64 mako_seq_tick_build(Sequencer *seq, EngineDriver *eng, const IoVtable *vt,
 *                         const RollupConfig *cfg, u64 payload_id) -> MAKO_OK or < 0.
 * Initiates a 200 ms L2 block build during BUILD phase (<150 ms) with 150 ms seal timer. */
FN_BEGIN mako_seq_tick_build
    ldr     x5, [x0, #SEQ_STATE]
    cmp     x5, #MAKO_SEQ_IDLE
    b.ne    .Lsqtb_invalid
    ldr     x6, [x0, #SEQ_GENESIS_NS]
    ldr     x7, [x1, #(ENG_UNSAFE_HEAD + L2BINFO_TIMESTAMP)]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* locals: slot_idx=[sp,#80], slot_off_ns=[sp,#88], seal_ns=[sp,#96], no_tx_pool=[sp,#104] */
    mov     x19, x0                     /* seq */
    mov     x20, x1                     /* eng */
    mov     x21, x3                     /* cfg */
    mov     x22, x4                     /* payload_id */
    mov     x23, x6                     /* genesis_ns */
    mov     x24, x7                     /* parent_ts_sec */
    mov     x0, x2                      /* vt */
    bl      SYM(mako_slot_now_ns)
    mov     x1, x0
    mov     x0, x23
    add     x2, sp, #80
    bl      SYM(mako_slot_phase)
    tbnz    x0, #63, .Lsqtb_err
    cbnz    x0, .Lsqtb_not_build        /* phase == 1 (SEAL): wait for next 200 ms slot */
    ldr     x25, [sp, #80]              /* slot_idx */
    mov     x0, x25
    add     x1, sp, #88
    bl      SYM(mako_slot_to_ns)
    tbnz    x0, #63, .Lsqtb_err
    ldr     x4, [sp, #88]
    adds    x26, x23, x4                /* slot_start_ns */
    b.cs    .Lsqtb_ovf
    mov     x0, x26
    add     x1, sp, #96
    bl      SYM(mako_seal_deadline)
    tbnz    x0, #63, .Lsqtb_err
    /* next_l2_ts_sec = slot_start_ns / 1_000_000_000, next_l2_ts_ms = slot_start_ns / 1_000_000. */
    mov     x0, x26
    bl      SYM(mako_time_ns_to_ms)
    mov     x26, x0                     /* next_l2_ts_ms */
    mov     x1, #1000
    udiv    x1, x26, x1                 /* next_l2_ts_sec */
    mov     x0, x19
    mov     x2, x24
    mov     x3, x21
    add     x4, sp, #104
    bl      SYM(mako_seq_select_l1_origin)
    tbnz    x0, #63, .Lsqtb_err
    mov     x0, x20
    mov     x1, x22
    mov     x2, #MAKO_ENG_STATUS_VALID
    mov     x3, #0                      /* unsafe sequencer build */
    bl      SYM(mako_engine_begin_build)
    tbnz    x0, #63, .Lsqtb_err
    mov     x3, x19
    mov     x4, x25                     /* active_slot */
    ldp     x5, x6, [sp, #96]           /* x5 = seal_deadline_ns, x6 = no_tx_pool */
    mov     x7, #MAKO_SEQ_BUILDING
    mov     x8, x22                     /* payload_id */
    mov     x9, x26                     /* next_l2_ts_ms */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x4, x5, [x3, #SEQ_ACTIVE_SLOT]
    stp     x7, x8, [x3, #SEQ_STATE]
    stp     x9, x6, [x3, #SEQ_NEXT_L2_TS_MS]
    mov     x0, #MAKO_OK
    ret
.Lsqtb_not_build:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lsqtb_err
.Lsqtb_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lsqtb_err:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lsqtb_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_seq_tick_build

/* i64 mako_seq_seal_and_handover(Sequencer *seq, EngineDriver *eng, const L2BlockInfo *blk).
 * Seals the active 200 ms block, hands it off to EngineDriver, updates published unsafe head. */
FN_BEGIN mako_seq_seal_and_handover
    ldr     x3, [x0, #SEQ_STATE]
    cmp     x3, #MAKO_SEQ_BUILDING
    b.ne    .Lsqsh_invalid
    ldr     x4, [x2, #L2BINFO_NUMBER]
    ldr     x5, [x0, #SEQ_BLOCKS_PRODUCED]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x4                     /* blk_num */
    mov     x21, x5                     /* old blocks_produced */
    mov     x0, x1                      /* eng */
    mov     x1, #MAKO_ENG_STATUS_VALID
    bl      SYM(mako_engine_finish_payload)
    mov     x3, x19
    mov     x4, x20
    add     x5, x21, #1
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x6, #MAKO_SEQ_IDLE
    stp     x6, xzr, [x3, #SEQ_STATE]   /* return cleanly to IDLE, clear payload_id */
    tbnz    x0, #63, .Lsqsh_ret
    stp     x5, x4, [x3, #SEQ_BLOCKS_PRODUCED]
.Lsqsh_ret:
    ret
.Lsqsh_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_seq_seal_and_handover
