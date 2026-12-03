/* Pure-AArch64 L2BlockParity monitor and multi-sequencer leader failover selector.
 * Matches base/base crates/batcher/service/src/{l2_block_parity.rs,sequencers.rs}.
 *
 * Exports:
 *   u64 mako_bpar_hash32_eq(const u8 *a, const u8 *b) -> 1|0
 *   u64 mako_bpar_first_tx_mismatch(a_txs, a_cnt, b_txs, b_cnt) -> idx|UINT64_MAX
 *   u64 mako_bpar_diff_fields(seq, val, *first_tx_out) -> flags
 *   u64 mako_bpar_compare_snaps(seq, val, number, *out) -> kind
 *   i64 mako_bpar_init(mon, start_block, max_per_tick) -> 0|MAKO_ERR_INVALID
 *   u64 mako_bpar_backlog(mon, seq_unsafe, val_safe) -> u64
 *   u64 mako_bpar_plan_tick(mon, su, ss, vu, vs, *first_out, *last_out) -> count
 *   u64 mako_bpar_record_result(mon, res) -> next_block
 *   u64 mako_bpar_record_fetch_err(mon) -> fetch_errors
 *   i64 mako_bseq_init(set, count) -> 0|MAKO_ERR_INVALID
 *   u64 mako_bseq_leader(set) -> leader_idx
 *   u64 mako_bseq_endpoint_state(set, idx) -> state
 *   i64 mako_bseq_refresh_leader(set, probe_states, probe_cnt) -> leader_idx|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "service.inc"

/* u64 mako_bpar_hash32_eq(const u8 *a, const u8 *b) -> 1 if equal else 0. */
FN_BEGIN mako_bpar_hash32_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x6, x2, x4
    eor     x7, x3, x5
    orr     x6, x6, x7
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x7, x2, x4
    orr     x6, x6, x7
    eor     x7, x3, x5
    orr     x6, x6, x7
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_bpar_hash32_eq

/* u64 mako_bpar_first_tx_mismatch(a_txs, a_cnt, b_txs, b_cnt) -> idx | UINT64_MAX. */
FN_BEGIN mako_bpar_first_tx_mismatch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* a_txs */
    mov     x20, x1                     /* a_cnt */
    mov     x21, x2                     /* b_txs */
    mov     x22, x3                     /* b_cnt */
    cmp     x20, x22
    csel    x23, x20, x22, lo           /* min_cnt = min(a_cnt, b_cnt) */
    mov     x24, #0                     /* i = 0 */
.Lbpf_loop:
    cmp     x24, x23
    b.hs    .Lbpf_tail
    lsl     x25, x24, #5                /* i * 32 */
    add     x0, x19, x25
    add     x1, x21, x25
    bl      SYM(mako_bpar_hash32_eq)
    cbz     x0, .Lbpf_diff
    add     x24, x24, #1
    b       .Lbpf_loop
.Lbpf_tail:
    cmp     x20, x22
    b.ne    .Lbpf_diff
    mov     x0, #-1                     /* UINT64_MAX: all equal */
    b       .Lbpf_ret
.Lbpf_diff:
    mov     x0, x24
.Lbpf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpar_first_tx_mismatch

/* u64 mako_bpar_diff_fields(seq, val, *first_tx_out) -> flags (bit 0 always set). */
FN_BEGIN mako_bpar_diff_fields
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* seq */
    mov     x20, x1                     /* val */
    mov     x21, x2                     /* first_tx_out */
    mov     x22, #PCO_DIFF_HASH         /* flags = 1 */
    add     x0, x19, #BSNP_PARENT_HASH
    add     x1, x20, #BSNP_PARENT_HASH
    bl      SYM(mako_bpar_hash32_eq)
    cbnz    x0, .Lbpd_ts
    orr     x22, x22, #PCO_DIFF_PARENT
.Lbpd_ts:
    mov     x0, x19
    mov     x1, #BSNP_TIMESTAMP
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x20
    mov     x1, #BSNP_TIMESTAMP
    bl      SYM(mako_channel_load_u64)
    cmp     x23, x0
    b.eq    .Lbpd_txc
    orr     x22, x22, #PCO_DIFF_TS
.Lbpd_txc:
    mov     x0, x19
    mov     x1, #BSNP_TX_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* seq_tx_cnt */
    mov     x0, x20
    mov     x1, #BSNP_TX_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* val_tx_cnt */
    cmp     x23, x24
    b.eq    .Lbpd_txh
    orr     x22, x22, #PCO_DIFF_TX_CNT
.Lbpd_txh:
    mov     x0, x19
    mov     x1, #BSNP_TX_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* seq_tx_ptr */
    mov     x0, x20
    mov     x1, #BSNP_TX_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0                      /* val_tx_ptr */
    mov     x0, x25
    mov     x1, x23
    mov     x3, x24
    bl      SYM(mako_bpar_first_tx_mismatch)
    mov     x26, x0
    mov     x0, x21
    mov     x1, #0
    mov     x2, x26
    bl      SYM(mako_channel_store_u64)
    cmn     x26, #1                     /* first_tx == UINT64_MAX? */
    b.eq    .Lbpd_done
    orr     x22, x22, #PCO_DIFF_TX_HASH
.Lbpd_done:
    mov     x0, x22
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpar_diff_fields

/* u64 mako_bpar_compare_snaps(seq, val, number, *out) -> PCO_* kind. */
FN_BEGIN mako_bpar_compare_snaps
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* seq */
    mov     x20, x1                     /* val */
    mov     x21, x2                     /* number */
    mov     x22, x3                     /* out */
    mov     x0, x22
    mov     x1, #PCO_NUMBER
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #PCO_MISMATCH_FLAGS
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #PCO_FIRST_TX_IDX
    mov     x2, #-1
    bl      SYM(mako_channel_store_u64)
    cbnz    x19, .Lbpc_has_seq
    cbz     x20, .Lbpc_miss_both
    mov     x23, #PCO_MISSING_SEQ
    b       .Lbpc_store_kind
.Lbpc_miss_both:
    mov     x23, #PCO_MISSING_BOTH
    b       .Lbpc_store_kind
.Lbpc_has_seq:
    cbnz    x20, .Lbpc_both
    mov     x23, #PCO_MISSING_VAL
    b       .Lbpc_store_kind
.Lbpc_both:
    add     x0, x19, #BSNP_HASH
    add     x1, x20, #BSNP_HASH
    bl      SYM(mako_bpar_hash32_eq)
    cbz     x0, .Lbpc_mismatch
    mov     x23, #PCO_MATCH
    b       .Lbpc_store_kind
.Lbpc_mismatch:
    mov     x0, x19
    mov     x1, x20
    add     x2, x22, #PCO_FIRST_TX_IDX
    bl      SYM(mako_bpar_diff_fields)
    mov     x2, x0
    mov     x0, x22
    mov     x1, #PCO_MISMATCH_FLAGS
    bl      SYM(mako_channel_store_u64)
    mov     x23, #PCO_MISMATCH
.Lbpc_store_kind:
    mov     x0, x22
    mov     x1, #PCO_KIND
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bpar_compare_snaps

/* i64 mako_bpar_init(mon, start_block, max_per_tick) -> 0 | MAKO_ERR_INVALID. */
FN_BEGIN mako_bpar_init
    cbz     x0, .Lbpi_inv
    cbz     x2, .Lbpi_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #PMON_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     x0, x19
    mov     x1, #PMON_START_BLOCK
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #PMON_NEXT_BLOCK
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #PMON_MAX_PER_TICK
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbpi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bpar_init

/* u64 mako_bpar_backlog(mon, seq_unsafe, val_safe) -> sat_sub(sat_add(min(su,vs),1), next). */
FN_BEGIN mako_bpar_backlog
    cmp     x1, x2
    csel    x3, x1, x2, lo              /* comparable = min(seq_unsafe, val_safe) */
    ldr     x4, [x0, #PMON_NEXT_BLOCK]
    adds    x5, x3, #1
    mov     x6, #-1
    csel    x5, x6, x5, cs              /* sat_add(comparable, 1) */
    subs    x0, x5, x4
    csel    x0, xzr, x0, lo             /* sat_sub(..., next_block) */
    ret
FN_END mako_bpar_backlog

/* u64 mako_bpar_plan_tick(mon, su, ss, vu, vs, *first_out, *last_out) -> count. */
FN_BEGIN mako_bpar_plan_tick
    stp     x1, x2, [x0, #PMON_SEQ_UNSAFE]
    stp     x3, x4, [x0, #PMON_VAL_UNSAFE]
    cmp     x1, x4
    csel    x7, x1, x4, lo              /* comparable = min(seq_unsafe, val_safe) */
    ldp     x8, x9, [x0, #PMON_NEXT_BLOCK]  /* x8=next_block, x9=max_per_tick */
    cbz     x9, .Lbpt_zero
    cmp     x7, x8
    b.lo    .Lbpt_zero
    sub     x10, x9, #1                 /* max_per_tick - 1 */
    adds    x11, x8, x10
    mov     x12, #-1
    csel    x11, x12, x11, cs           /* limit = sat_add(next, max_per_tick - 1) */
    cmp     x7, x11
    csel    x11, x7, x11, lo            /* last = min(comparable, limit) */
    str     x8, [x5, #0]
    str     x11, [x6, #0]
    sub     x0, x11, x8
    add     x0, x0, #1
    ret
.Lbpt_zero:
    str     x8, [x5, #0]
    str     xzr, [x6, #0]
    mov     x0, #0
    ret
FN_END mako_bpar_plan_tick

/* u64 mako_bpar_record_result(mon, res) -> new next_block.
 * Latches PMON_DIVERGENCE permanently on MISMATCH (never clears). */
FN_BEGIN mako_bpar_record_result
    ldr     x2, [x1, #PCO_KIND]
    ldr     x3, [x1, #PCO_NUMBER]
    mov     x7, #-1
    adds    x4, x3, #1
    csel    x4, x7, x4, cs              /* next = sat_add(number, 1) */
    str     x4, [x0, #PMON_NEXT_BLOCK]
    cbnz    x2, .Lbpr_not_match
    ldr     x5, [x0, #PMON_CHECKED]
    adds    x6, x5, #1
    csel    x6, x7, x6, cs
    str     x6, [x0, #PMON_CHECKED]
    ldr     x5, [x0, #PMON_MATCHES]
    adds    x6, x5, #1
    csel    x6, x7, x6, cs
    str     x6, [x0, #PMON_MATCHES]
    str     x3, [x0, #PMON_LAST_CHECKED]
    str     x3, [x0, #PMON_LAST_MATCH]
    mov     x0, x4
    ret
.Lbpr_not_match:
    cmp     x2, #PCO_MISMATCH
    b.ne    .Lbpr_missing
    ldr     x5, [x0, #PMON_CHECKED]
    adds    x6, x5, #1
    csel    x6, x7, x6, cs
    str     x6, [x0, #PMON_CHECKED]
    ldr     x5, [x0, #PMON_MISMATCHES]
    adds    x6, x5, #1
    csel    x6, x7, x6, cs
    str     x6, [x0, #PMON_MISMATCHES]
    mov     x6, #1
    str     x6, [x0, #PMON_DIVERGENCE]  /* latch divergence */
    str     x3, [x0, #PMON_LAST_CHECKED]
    str     x3, [x0, #PMON_LAST_MISMATCH]
    mov     x0, x4
    ret
.Lbpr_missing:
    ldr     x5, [x0, #PMON_MISSING]
    adds    x6, x5, #1
    csel    x6, x7, x6, cs
    str     x6, [x0, #PMON_MISSING]
    mov     x0, x4
    ret
FN_END mako_bpar_record_result

/* u64 mako_bpar_record_fetch_err(mon) -> new fetch_errors (next_block unchanged). */
FN_BEGIN mako_bpar_record_fetch_err
    ldr     x1, [x0, #PMON_FETCH_ERRORS]
    mov     x2, #-1
    adds    x3, x1, #1
    csel    x3, x2, x3, cs
    str     x3, [x0, #PMON_FETCH_ERRORS]
    mov     x0, x3
    ret
FN_END mako_bpar_record_fetch_err

/* i64 mako_bseq_init(set, count) -> 0 | MAKO_ERR_INVALID (requires 1 <= count <= 16). */
FN_BEGIN mako_bseq_init
    cbz     x0, .Lbsi_inv
    cbz     x1, .Lbsi_inv
    cmp     x1, #BSEQ_MAX
    b.hi    .Lbsi_inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #BSEQ_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     x0, x19
    mov     x1, #BSEQ_COUNT
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bseq_init

/* u64 mako_bseq_leader(set) -> current leader index. */
FN_BEGIN mako_bseq_leader
    ldr     x0, [x0, #BSEQ_LEADER]
    ret
FN_END mako_bseq_leader

/* u64 mako_bseq_endpoint_state(set, idx) -> health state or BSEQ_ST_UNKNOWN if OOB. */
FN_BEGIN mako_bseq_endpoint_state
    ldr     x2, [x0, #BSEQ_COUNT]
    cmp     x2, #BSEQ_MAX
    b.hi    .Lbse_unk
    cmp     x1, x2
    b.hs    .Lbse_unk
    add     x3, x0, #BSEQ_HEALTH_STATES
    ldr     x0, [x3, x1, lsl #3]
    ret
.Lbse_unk:
    mov     x0, #BSEQ_ST_UNKNOWN
    ret
FN_END mako_bseq_endpoint_state

/* i64 mako_bseq_refresh_leader(set, probe_states, probe_cnt) -> leader_idx | err.
 * Picks lowest-index ACTIVE sequencer; tracks split-brain (>1 active) & failover;
 * preserves existing leader and returns MAKO_ERR_NOT_FOUND when none are active. */
FN_BEGIN mako_bseq_refresh_leader
    ldr     x3, [x0, #BSEQ_COUNT]
    cbz     x3, .Lbsr_inv
    cmp     x3, #BSEQ_MAX
    b.hi    .Lbsr_inv
    cmp     x2, x3
    b.ne    .Lbsr_inv
    mov     x4, #0                      /* i = 0 */
    mov     x5, #0                      /* active_mask = 0 */
    mov     x6, #0                      /* active_cnt = 0 */
    mov     x7, #-1                     /* first_active = UINT64_MAX */
    mov     x9, #1
    add     x11, x0, #BSEQ_HEALTH_STATES
.Lbsr_loop:
    cmp     x4, x3
    b.hs    .Lbsr_after
    ldr     x8, [x1, x4, lsl #3]
    str     x8, [x11, x4, lsl #3]
    cmp     x8, #BSEQ_ST_ACTIVE
    b.ne    .Lbsr_next
    lsl     x10, x9, x4
    orr     x5, x5, x10
    cbnz    x6, .Lbsr_inc_act
    mov     x7, x4
.Lbsr_inc_act:
    add     x6, x6, #1
.Lbsr_next:
    add     x4, x4, #1
    b       .Lbsr_loop
.Lbsr_after:
    mov     x13, #-1
    ldr     x12, [x0, #BSEQ_REFRESH_CNT]
    adds    x14, x12, #1
    csel    x14, x13, x14, cs
    str     x14, [x0, #BSEQ_REFRESH_CNT]
    str     x5, [x0, #BSEQ_ACTIVE_MASK]
    cmp     x6, #1
    b.ls    .Lbsr_chk_zero
    ldr     x12, [x0, #BSEQ_SPLIT_BRAIN_CNT]
    adds    x14, x12, #1
    csel    x14, x13, x14, cs
    str     x14, [x0, #BSEQ_SPLIT_BRAIN_CNT]
.Lbsr_chk_zero:
    cbnz    x6, .Lbsr_have_leader
    ldr     x12, [x0, #BSEQ_NO_LEADER_CNT]
    adds    x14, x12, #1
    csel    x14, x13, x14, cs
    str     x14, [x0, #BSEQ_NO_LEADER_CNT]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lbsr_have_leader:
    ldr     x12, [x0, #BSEQ_LEADER]
    cmp     x7, x12
    b.eq    .Lbsr_ret_ok
    str     x7, [x0, #BSEQ_LEADER]
    ldr     x12, [x0, #BSEQ_FAILOVER_CNT]
    adds    x14, x12, #1
    csel    x14, x13, x14, cs
    str     x14, [x0, #BSEQ_FAILOVER_CNT]
.Lbsr_ret_ok:
    mov     x0, x7
    ret
.Lbsr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bseq_refresh_leader
