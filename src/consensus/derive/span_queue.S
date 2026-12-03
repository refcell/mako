/* OP Stack Delta+ SpanBatch derivation validation and SingleBatch expansion in pure AArch64.
 * Implements SpanBatch::check_batch_prefix, check_batch (per-block & per-tx), and
 * get_singular_batches matching base/base/crates/consensus/protocol/src/batch/span.rs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_span_check_hash20(const u8 check20[20], const u8 hash32[32]) -> 0 or 1.
 * Constant-time branchless comparison of 20-byte span check against hash[0..20]. */
FN_BEGIN mako_span_check_hash20
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    ldp     x5, x6, [x1, #0]
    ldr     w7, [x1, #16]
    eor     x2, x2, x5
    eor     x3, x3, x6
    eor     w4, w4, w7
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_span_check_hash20

/* u64 mako_span_origin_ts(const BlockInfo *l1s, u64 idx) -> l1s[idx].timestamp. */
FN_BEGIN mako_span_origin_ts
    lsl     x2, x1, #6
    add     x2, x2, x1, lsl #4
    add     x0, x0, x2
    ldr     x0, [x0, #BINFO_TIMESTAMP]
    ret
FN_END mako_span_origin_ts

/* u64 mako_span_check_origin_hash20(const u8 check20[20], const BlockInfo *l1s, u64 idx) -> 0|1.
 * Leaf helper: compares check20 against l1s[idx].hash[0..20] without stack traffic. */
FN_BEGIN mako_span_check_origin_hash20
    lsl     x8, x2, #6
    add     x8, x8, x2, lsl #4
    add     x1, x1, x8
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    ldp     x5, x6, [x1, #BINFO_HASH]
    ldr     w7, [x1, #(BINFO_HASH + 16)]
    eor     x2, x2, x5
    eor     x3, x3, x6
    eor     w4, w4, w7
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_span_check_origin_hash20

/* void mako_span_copy_origin_sb(SingleBatchView *out_sb, const BlockInfo *l1s, u64 idx,
 *                               u64 epoch_num, u64 block_ts).
 * Leaf helper: populates all 96 bytes of out_sb with l1s[idx].hash and zeroed parent/txs. */
FN_BEGIN mako_span_copy_origin_sb
    lsl     x5, x2, #6
    add     x5, x5, x2, lsl #4
    add     x1, x1, x5
    ldp     x6, x7, [x1, #BINFO_HASH]
    ldp     x8, x9, [x1, #(BINFO_HASH + 16)]
    stp     xzr, xzr, [x0, #SBATCH_PARENT_HASH]
    stp     xzr, xzr, [x0, #(SBATCH_PARENT_HASH + 16)]
    stp     x6, x7, [x0, #SBATCH_EPOCH_HASH]
    stp     x8, x9, [x0, #(SBATCH_EPOCH_HASH + 16)]
    stp     x3, x4, [x0, #SBATCH_EPOCH_NUM]
    stp     xzr, xzr, [x0, #SBATCH_TXS_PTR]
    ret
FN_END mako_span_copy_origin_sb

/* i64 mako_span_find_origin_idx(const BlockInfo *l1s, u64 l1_count, u64 start_idx,
 *                               u64 target_num) -> idx (>=0) or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_span_find_origin_idx
    mov     x4, x2
.Lsfo_loop:
    cmp     x4, x1
    b.hs    .Lsfo_nf
    add     x5, x0, x4, lsl #6
    add     x5, x5, x4, lsl #4          /* &l1s[i] (stride BINFO_SIZE = 80 = 64 + 16) */
    ldr     x6, [x5, #BINFO_NUMBER]
    cmp     x6, x3
    b.eq    .Lsfo_found
    add     x4, x4, #1
    b       .Lsfo_loop
.Lsfo_found:
    mov     x0, x4
    ret
.Lsfo_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_span_find_origin_idx

/* (i64 err, u64 ts) mako_span_checked_ts(u64 base_ts, u64 count, u64 block_time).
 * Pure-register checked base_ts + count * block_time: x0=MAKO_OK/ERR_OVERFLOW, x1=result. */
FN_BEGIN mako_span_checked_ts
    umulh   x4, x1, x2
    cbnz    x4, .Lsct_ovf
    mul     x5, x1, x2
    adds    x1, x0, x5
    b.cs    .Lsct_ovf
    mov     x0, #MAKO_OK
    ret
.Lsct_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    mov     x1, #0
    ret
FN_END mako_span_checked_ts

/* (i64 err, u64 parent_num) mako_span_calc_parent_num(u64 start_ts, u64 safe_num,
 *                                                     u64 safe_ts, u64 block_time).
 * Pure-register parent L2 block number for non-overlapping or overlapping span batches. */
FN_BEGIN mako_span_calc_parent_num
    cbz     x3, .Lscp_inv
    adds    x6, x2, x3                      /* x6=next_ts = safe_ts + block_time */
    b.cs    .Lscp_inv
    cmp     x0, x6
    b.eq    .Lscp_direct
    cmp     x0, x2
    b.hi    .Lscp_inv                       /* misaligned between safe_ts and next_ts, or future */
    sub     x7, x2, x0                      /* diff = safe_ts - start_ts */
    udiv    x8, x7, x3                      /* q = diff / block_time */
    msub    x9, x8, x3, x7                  /* rem = diff - q * block_time */
    cbnz    x9, .Lscp_inv
    adds    x8, x8, #1                      /* overlap = q + 1 */
    b.cs    .Lscp_udf
    cmp     x1, x8
    b.lo    .Lscp_udf
    sub     x1, x1, x8
.Lscp_direct:
    mov     x0, #MAKO_OK
    ret
.Lscp_inv:
    mov     x0, #MAKO_ERR_INVALID
    mov     x1, #0
    ret
.Lscp_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    mov     x1, #0
    ret
FN_END mako_span_calc_parent_num

/* (u64 validity, u64 start_ts) mako_span_check_timing(const SpanBatchView *span,
 *                                                     const RollupConfig *cfg,
 *                                                     const L2BlockInfo *safe_head,
 *                                                     const BlockInfo *incl_block).
 * Checks non-empty span, Denim SingularBatchesOnly, start/final timestamps, Holocene
 * future/past semantics, and overlap block-time alignment. Returns (validity, start_ts). */
FN_BEGIN mako_span_check_timing
    ldr     x4, [x0, #SPAN_BLOCK_COUNT]
    cbz     x4, .Lst_undecided_leaf
    ldr     x5, [x1, #RCFG_BLOCK_TIME]
    cbz     x5, .Lst_drop_leaf
    ldp     x6, x7, [x2, #L2BINFO_NUMBER]   /* x6=safe_num, x7=safe_ts */
    adds    x8, x7, x5                      /* x8=next_ts */
    b.cs    .Lst_drop_leaf
    ldr     x9, [x1, #RCFG_GENESIS_L2_TIME]
    ldr     x10, [x0, #(SPAN_PREFIX + SPFX_REL_TIMESTAMP)]
    adds    x11, x9, x10                    /* x11=start_ts */
    b.cs    .Lst_drop_leaf
    ldr     x12, [x3, #BINFO_TIMESTAMP]     /* x12=incl_ts */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                         /* cfg */
    mov     x20, x4                         /* bc */
    mov     x21, x5                         /* bt */
    mov     x22, x6                         /* safe_num */
    mov     x23, x7                         /* safe_ts */
    mov     x24, x8                         /* next_ts */
    mov     x25, x11                        /* start_ts */
    mov     x26, x12                        /* incl_ts */
    mov     x0, x19
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lst_drop                   /* Denim forbids SpanBatch */
    mov     x0, x25
    sub     x1, x20, #1
    mov     x2, x21
    bl      SYM(mako_span_checked_ts)
    tbnz    x0, #63, .Lst_drop
    cmp     x25, x24
    b.hi    .Lst_future
    cmp     x1, x24                         /* x1 = final_ts */
    b.lo    .Lst_past
    cmp     x25, x24
    b.eq    .Lst_ok
    mov     x0, x25
    mov     x1, x22
    mov     x2, x23
    mov     x3, x21
    bl      SYM(mako_span_calc_parent_num)
    tbnz    x0, #63, .Lst_drop
.Lst_ok:
    mov     x0, #MAKO_BATCH_ACCEPT
    mov     x1, x25
    b       .Lst_ret
.Lst_future:
    mov     x24, #MAKO_BATCH_DROP
    mov     x25, #MAKO_BATCH_FUTURE
    b       .Lst_hol
.Lst_past:
    mov     x24, #MAKO_BATCH_PAST
    mov     x25, #MAKO_BATCH_DROP
.Lst_hol:
    mov     x0, x19
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x26
    bl      SYM(mako_rollup_fork_active)
    cmp     x0, #0
    csel    x0, x24, x25, ne
    mov     x1, #0
    b       .Lst_ret
.Lst_drop:
    mov     x0, #MAKO_BATCH_DROP
    mov     x1, #0
.Lst_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lst_undecided_leaf:
    mov     x0, #MAKO_BATCH_UNDECIDED
    mov     x1, #0
    ret
.Lst_drop_leaf:
    mov     x0, #MAKO_BATCH_DROP
    mov     x1, #0
    ret
FN_END mako_span_check_timing

/* u64 mako_span_validate_prefix(const SpanBatchView *span, const RollupConfig *cfg,
 *                               const BlockInfo *l1s, u64 l1_count,
 *                               const L2BlockInfo *safe_head, const BlockInfo *incl_block,
 *                               u64 start_epoch_num, const L2BlockInfo *parent_block)
 *   -> BatchValidity (Drop/Accept/Undecided/Future/Past). */
/* (x0=0 ok | MAKO_BATCH_UNDECIDED, x1=batch_origin_timestamp)
 * mako_span_batch_origin_ts(const BlockInfo *l1s, u64 l1_count, u64 start_epoch) */
FN_BEGIN mako_span_batch_origin_ts
    cbz     x1, .Lsbo_und
    ldr     x3, [x0, #BINFO_NUMBER]
    cmn     x3, #1
    b.eq    .Lsbo_org0
    add     x3, x3, #1
    cmp     x2, x3
    b.ne    .Lsbo_org0
    cmp     x1, #2
    b.lo    .Lsbo_und
    add     x0, x0, #BINFO_SIZE
    ldr     x1, [x0, #BINFO_TIMESTAMP]
    mov     x0, #0
    ret
.Lsbo_org0:
    ldr     x1, [x0, #BINFO_TIMESTAMP]
    mov     x0, #0
    ret
.Lsbo_und:
    mov     x0, #MAKO_BATCH_UNDECIDED
    mov     x1, #0
    ret
FN_END mako_span_batch_origin_ts

/* u64 mako_span_check_window(u64 start_epoch, u64 seq_window, u64 incl_num, u64 par_l1) -> 0|1 */
FN_BEGIN mako_span_check_window
    adds    x4, x0, x1
    b.cs    .Lscw_win_ok
    cmp     x4, x2
    b.lo    .Lscw_bad
.Lscw_win_ok:
    cmn     x3, #1
    b.eq    .Lscw_ok
    add     x5, x3, #1
    cmp     x0, x5
    b.hi    .Lscw_bad
.Lscw_ok:
    mov     x0, #1
    ret
.Lscw_bad:
    mov     x0, #0
    ret
FN_END mako_span_check_window

FN_BEGIN mako_span_validate_prefix
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* span */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* l1s */
    mov     x22, x3                         /* l1_count */
    mov     x23, x4                         /* safe_head */
    mov     x24, x5                         /* incl_block */
    mov     x25, x6                         /* start_epoch_num */
    mov     x26, x7                         /* parent_block */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x25
    bl      SYM(mako_span_batch_origin_ts)
    cbnz    x0, .Lsvp_ret
    mov     x2, x1
    mov     x0, x20
    mov     x1, #MAKO_FORK_DELTA
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lsvp_drop
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_span_check_timing)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lsvp_ret
    add     x0, x19, #(SPAN_PREFIX + SPFX_PARENT_CHECK)
    add     x1, x26, #L2BINFO_HASH
    bl      SYM(mako_span_check_hash20)
    cbz     x0, .Lsvp_drop
    mov     x0, x25
    ldr     x1, [x20, #RCFG_SEQ_WINDOW_SIZE]
    ldr     x2, [x24, #BINFO_NUMBER]
    ldr     x3, [x26, #L2BINFO_L1_NUMBER]
    bl      SYM(mako_span_check_window)
    cbz     x0, .Lsvp_drop
    mov     x0, x21
    mov     x1, x22
    mov     x2, #0
    ldr     x3, [x19, #(SPAN_PREFIX + SPFX_L1_ORIGIN_NUM)]
    bl      SYM(mako_span_find_origin_idx)
    tbnz    x0, #63, .Lsvp_undecided
    mov     x2, x0                          /* end_idx */
    add     x0, x19, #(SPAN_PREFIX + SPFX_L1_ORIGIN_CHECK)
    mov     x1, x21
    bl      SYM(mako_span_check_origin_hash20)
    cbz     x0, .Lsvp_drop
    ldr     x8, [x26, #L2BINFO_L1_NUMBER]
    cmp     x25, x8
    b.lo    .Lsvp_drop                      /* epoch too old */
    mov     x0, #MAKO_BATCH_ACCEPT
    b       .Lsvp_ret
.Lsvp_undecided:
    mov     x0, #MAKO_BATCH_UNDECIDED
    b       .Lsvp_ret
.Lsvp_drop:
    mov     x0, #MAKO_BATCH_DROP
.Lsvp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_span_validate_prefix

/* u64 mako_span_validate_block(u64 block_ts, u64 block_epoch_num, u64 tx_count,
 *                              u64 origin_advanced, const RollupConfig *cfg,
 *                              const BlockInfo *l1s, u64 l1_count, u64 *io_origin_idx)
 *   -> BatchValidity (Drop / Accept / Undecided). */
FN_BEGIN mako_span_validate_block
    ldr     x8, [x7, #0]
    cmp     x8, x6
    b.hs    .Lsvb_drop_leaf
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                         /* block_ts */
    mov     x20, x1                         /* block_epoch_num */
    mov     x21, x2                         /* tx_count */
    mov     x22, x3                         /* origin_advanced */
    mov     x23, x4                         /* cfg */
    mov     x24, x5                         /* l1s */
    mov     x25, x6                         /* l1_count */
    mov     x26, x7                         /* io_origin_idx */
    mov     x0, x24
    mov     x1, x25
    mov     x2, x8
    mov     x3, x20
    bl      SYM(mako_span_find_origin_idx)
    tbnz    x0, #63, .Lsvb_drop
    mov     x27, x0                         /* matched origin index */
    mov     x0, x24
    mov     x1, x27
    bl      SYM(mako_span_origin_ts)
    mov     x1, x0                          /* l1s[idx].timestamp */
    mov     x0, x23
    bl      SYM(mako_rollup_max_seq_drift)
    mov     x6, x0                          /* max_drift */
    lsl     x8, x27, #6
    add     x8, x8, x27, lsl #4
    add     x3, x24, x8                     /* org_ptr = &l1s[idx] */
    sub     x5, x25, x27                    /* rem_cnt = l1_count - idx */
    mov     x0, x19                         /* block_ts */
    mov     x1, x21                         /* tx_count */
    cmp     x22, #0
    cset    x2, eq                          /* same_epoch = (origin_advanced == 0) */
    mov     x4, x3                          /* &l1s[idx] */
    bl      SYM(mako_batch_check_drift)
    mov     x4, x26
    mov     x5, x27
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x5, [x4, #0]
    ret
.Lsvb_drop:
    mov     x0, #MAKO_BATCH_DROP
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lsvb_drop_leaf:
    mov     x0, #MAKO_BATCH_DROP
    ret
FN_END mako_span_validate_block

/* u64 mako_span_validate_tx_byte(u8 first_byte, u64 tx_len,
 *                                const RollupConfig *cfg, u64 block_ts) -> BatchValidity.
 * Rejects empty txs, deposit txs (0x7e), and pre-Isthmus EIP-7702 (0x04) txs. */
FN_BEGIN mako_span_validate_tx_byte
    cbz     x1, .Lsvt_drop
    and     x4, x0, #0xff
    cmp     x4, #MAKO_DEPOSIT_TX_TYPE
    b.eq    .Lsvt_drop
    cmp     x4, #MAKO_TX_TYPE_EIP7702
    b.ne    .Lsvt_accept
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x3
    bl      SYM(mako_rollup_fork_active)
    cmp     x0, #0
    cset    x0, ne                          /* ACCEPT=1 if Isthmus active, else DROP=0 */
    ldp     x29, x30, [sp], #16
    ret
.Lsvt_accept:
    mov     x0, #MAKO_BATCH_ACCEPT
    ret
.Lsvt_drop:
    mov     x0, #MAKO_BATCH_DROP
    ret
FN_END mako_span_validate_tx_byte

/* i64 mako_span_expand_block(SingleBatchView *out_sb, u64 block_idx, u64 start_ts,
 *                            u64 block_time, const u64 *origins, const BlockInfo *l1s,
 *                            u64 l1_count, const L2BlockInfo *safe_head)
 *   -> 1 (emitted), 0 (skipped <= safe_head.timestamp), or < 0 (error). */
FN_BEGIN mako_span_expand_block
    ldr     x8, [x7, #L2BINFO_TIMESTAMP]    /* safe_ts (hoisted before stack frame) */
    ldr     x9, [x7, #L2BINFO_L1_NUMBER]    /* safe_l1 */
    ldr     x10, [x4, x1, lsl #3]           /* epoch_num = origins[block_idx] */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* out_sb */
    mov     x20, x5                         /* l1s */
    mov     x21, x6                         /* l1_count */
    mov     x22, x8                         /* safe_ts */
    mov     x23, x9                         /* safe_l1 */
    mov     x24, x10                        /* epoch_num */
    mov     x0, x2                          /* start_ts */
    mov     x2, x3                          /* block_time */
    bl      SYM(mako_span_checked_ts)       /* (x0=err, x1=block_ts) */
    tbnz    x0, #63, .Lseb_ret
    cmp     x1, x22
    b.ls    .Lseb_skip
    cmp     x24, x23
    b.lo    .Lseb_inv
    mov     x22, x1                         /* block_ts */
    mov     x0, x20
    mov     x1, x21
    mov     x2, #0
    mov     x3, x24
    bl      SYM(mako_span_find_origin_idx)
    tbnz    x0, #63, .Lseb_ret
    mov     x2, x0                          /* idx */
    mov     x0, x19                         /* out_sb */
    mov     x1, x20                         /* l1s */
    mov     x3, x24                         /* epoch_num */
    mov     x4, x22                         /* block_ts */
    bl      SYM(mako_span_copy_origin_sb)
    mov     x0, #1
    b       .Lseb_ret
.Lseb_skip:
    mov     x0, #0
    b       .Lseb_ret
.Lseb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lseb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_span_expand_block
