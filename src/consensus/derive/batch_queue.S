/* Stateful OP Stack BatchQueue / BatchMux ring buffer in pure AArch64 assembly.
 * Supports FUTURE buffering, Holocene strict in-order discard + flush signaling,
 * L1 origin window tracking/pruning, and sequencing-window empty-block auto-generation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

/* 2. void mako_bq_entry_copy176(BatchEntry *dst, const BatchEntry *src)
 * Copies 176 bytes (11 x 16B pairs) in forward order (safe for disjoint or dst <= src). */
FN_BEGIN mako_bq_entry_copy176
    mov     x2, #0
.Lbec_loop:
    cmp     x2, #BQE_SIZE
    b.hs    .Lbec_done
    add     x5, x1, x2
    add     x6, x0, x2
    ldp     x3, x4, [x5]
    stp     x3, x4, [x6]
    add     x2, x2, #16
    b       .Lbec_loop
.Lbec_done:
    ret
FN_END mako_bq_entry_copy176

/* 3. void mako_bq_init(BatchQueue *bq) */
FN_BEGIN mako_bq_init
    stp     xzr, xzr, [x0, #BQ_L1_COUNT]
    stp     xzr, xzr, [x0, #BQ_HOLOCENE_STRICT]
    str     xzr, [x0, #BQ_HAS_ORIGIN]
    ret
FN_END mako_bq_init

/* 4. void mako_bq_reset(BatchQueue *bq, const BlockInfo *origin)
 * Clears buffered batches/flush flag, sets origin and seeds l1_blocks[0] = origin. */
FN_BEGIN mako_bq_reset
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, x19, #BQ_ORIGIN
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    add     x0, x19, #BQ_L1_BLOCKS
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x2, #1
    str     x2, [x19, #BQ_L1_COUNT]
    str     xzr, [x19, #BQ_BATCH_COUNT]
    str     xzr, [x19, #BQ_NEED_FLUSH]
    str     x2, [x19, #BQ_HAS_ORIGIN]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bq_reset

/* 5. void mako_bq_l1_drop_prefix(BatchQueue *bq, u64 drop_cnt)
 * Shifts l1_blocks[drop_cnt..l1_count) down to index 0 and updates l1_count. */
FN_BEGIN mako_bq_l1_drop_prefix
    ldr     x2, [x0, #BQ_L1_COUNT]
    cbz     x1, .Lbld_leaf_ret
    cmp     x1, x2
    b.hs    .Lbld_clear
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #BQ_L1_BLOCKS          /* base */
    sub     x20, x2, x1                     /* rem = l1_count - drop_cnt */
    str     x20, [x0, #BQ_L1_COUNT]
    lsl     x21, x1, #6
    add     x21, x21, x1, lsl #4            /* src_off = drop_cnt * 80 */
    mov     x22, #0                         /* i = 0 */
.Lbld_loop:
    cmp     x22, x20
    b.hs    .Lbld_done
    lsl     x3, x22, #6
    add     x3, x3, x22, lsl #4             /* dst_off = i * 80 */
    add     x0, x19, x3
    add     x1, x0, x21                     /* src = dst + drop_cnt * 80 */
    bl      SYM(mako_binfo_copy80)
    add     x22, x22, #1
    b       .Lbld_loop
.Lbld_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbld_clear:
    str     xzr, [x0, #BQ_L1_COUNT]
.Lbld_leaf_ret:
    ret
FN_END mako_bq_l1_drop_prefix

/* 6. i64 mako_bq_l1_append(BatchQueue *bq, const BlockInfo *block) -> MAKO_OK | MAKO_ERR_FULL.
 * Idempotently appends block to l1_blocks (no-op if tail already has the same block number). */
FN_BEGIN mako_bq_l1_append
    ldr     x2, [x0, #BQ_L1_COUNT]
    cmp     x2, #MAKO_BQ_L1_CAP
    b.hi    .Lbla_full
    cbz     x2, .Lbla_do
    sub     x3, x2, #1
    lsl     x4, x3, #6
    add     x4, x4, x3, lsl #4
    add     x4, x4, #BQ_L1_BLOCKS
    add     x4, x0, x4
    ldr     x5, [x4, #BINFO_NUMBER]
    ldr     x6, [x1, #BINFO_NUMBER]
    cmp     x5, x6
    b.eq    .Lbla_ok_leaf
    cmp     x2, #MAKO_BQ_L1_CAP
    b.hs    .Lbla_full
.Lbla_do:
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldp     x8, x9, [x1, #32]
    ldp     x10, x11, [x1, #48]
    ldp     x12, x13, [x1, #64]
    lsl     x3, x2, #6
    add     x3, x3, x2, lsl #4
    add     x3, x3, #BQ_L1_BLOCKS
    add     x3, x0, x3
    stp     x4, x5, [x3, #0]
    stp     x6, x7, [x3, #16]
    stp     x8, x9, [x3, #32]
    stp     x10, x11, [x3, #48]
    stp     x12, x13, [x3, #64]
    add     x2, x2, #1
    str     x2, [x0, #BQ_L1_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lbla_ok_leaf:
    mov     x0, #MAKO_OK
    ret
.Lbla_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_bq_l1_append

/* 7. void mako_bq_apply_mask(BatchQueue *bq, u64 keep_mask)
 * Compacts bq->entries[0..batch_count) keeping entry i iff (keep_mask >> i) & 1. */
FN_BEGIN mako_bq_apply_mask
    ldr     x2, [x0, #BQ_BATCH_COUNT]
    cbz     x2, .Lbam_leaf_ret
    cmp     x2, #MAKO_BQ_BATCH_CAP
    b.hi    .Lbam_leaf_ret
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* bq */
    mov     x20, x1                         /* keep_mask */
    mov     x21, x2                         /* count */
    mov     x22, #0                         /* read_i */
    mov     x23, #0                         /* write_i */
    add     x24, x19, #BQ_ENTRIES           /* entries base */
.Lbam_loop:
    cmp     x22, x21
    b.hs    .Lbam_done
    lsr     x3, x20, x22
    tbz     x3, #0, .Lbam_next
    cmp     x23, x22
    b.eq    .Lbam_kept
    lsl     x4, x23, #7
    add     x4, x4, x23, lsl #5
    add     x4, x4, x23, lsl #4             /* write_i * 176 */
    lsl     x5, x22, #7
    add     x5, x5, x22, lsl #5
    add     x5, x5, x22, lsl #4             /* read_i * 176 */
    add     x0, x24, x4
    add     x1, x24, x5
    bl      SYM(mako_bq_entry_copy176)
.Lbam_kept:
    add     x23, x23, #1
.Lbam_next:
    add     x22, x22, #1
    b       .Lbam_loop
.Lbam_done:
    mov     x0, x19
    mov     x1, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x0, #BQ_BATCH_COUNT]
.Lbam_leaf_ret:
    ret
FN_END mako_bq_apply_mask

/* 8. i64 mako_bq_mux_update(BatchQueue *bq, const RollupConfig *cfg) -> 0|1 | MAKO_ERR_NOT_FOUND
 * Exact OP Stack BatchProvider::attempt_update: switches BatchQueue <-> Holocene BatchValidator
 * on origin.timestamp, clearing buffered batches on transition while retaining l1_blocks. */
FN_BEGIN mako_bq_mux_update
    ldr     x2, [x0, #BQ_HAS_ORIGIN]
    cbz     x2, .Lbmu_no_org
    ldr     x3, [x0, #(BQ_ORIGIN + BINFO_TIMESTAMP)]
    ldr     x4, [x0, #BQ_HOLOCENE_STRICT]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x4
    mov     x0, x1
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x3
    bl      SYM(mako_rollup_fork_active)
    cmp     x0, x20
    b.eq    .Lbmu_done
    str     x0, [x19, #BQ_HOLOCENE_STRICT]
    str     xzr, [x19, #BQ_BATCH_COUNT]
.Lbmu_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbmu_no_org:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_bq_mux_update

/* 9. i64 mako_bq_advance_origin(BatchQueue *bq, const BlockInfo *new_origin, u64 parent_l1_num)
 * -> MAKO_BQ_ORIGIN_READY (0) | MAKO_BQ_ORIGIN_BEHIND (1) | MAKO_ERR_FULL (-14). */
FN_BEGIN mako_bq_advance_origin
    ldr     x3, [x1, #BINFO_NUMBER]         /* new_origin.number */
    ldr     x4, [x0, #BQ_L1_COUNT]
    ldr     x5, [x0, #(BQ_L1_BLOCKS + BINFO_NUMBER)]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* bq */
    mov     x20, x1                         /* new_origin */
    mov     x21, x2                         /* parent_l1_num */
    mov     x22, x3                         /* new_origin.number */
    cmp     x22, x21
    b.lo    .Lbao_behind
    /* Prune l1_blocks prefix if l1_count > 0 && parent_l1_num > l1_blocks[0].number */
    cbz     x4, .Lbao_set_org
    cmp     x21, x5
    b.ls    .Lbao_set_org
    add     x0, x19, #BQ_L1_BLOCKS
    mov     x1, x4
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_span_find_origin_idx)
    tbnz    x0, #63, .Lbao_set_org
    cbz     x0, .Lbao_set_org
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_bq_l1_drop_prefix)
.Lbao_set_org:
    add     x0, x19, #BQ_ORIGIN
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bq_l1_append)
    mov     x4, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x5, #1
    str     x5, [x4, #BQ_HAS_ORIGIN]
    ret
.Lbao_behind:
    add     x0, x19, #BQ_ORIGIN
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x4, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x5, #1
    str     x5, [x4, #BQ_HAS_ORIGIN]
    str     xzr, [x4, #BQ_L1_COUNT]
    mov     x0, #MAKO_BQ_ORIGIN_BEHIND
    ret
FN_END mako_bq_advance_origin

/* 10a. void mako_bq_copy_batch96(SingleBatchView *dst, const SingleBatchView *src)
 * Zero-stack leaf: loads all 12 words before storing all 12 words. */
FN_BEGIN mako_bq_copy_batch96
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldp     x8, x9, [x1, #32]
    ldp     x10, x11, [x1, #48]
    ldp     x12, x13, [x1, #64]
    ldp     x14, x15, [x1, #80]
    stp     x4, x5, [x0, #0]
    stp     x6, x7, [x0, #16]
    stp     x8, x9, [x0, #32]
    stp     x10, x11, [x0, #48]
    stp     x12, x13, [x0, #64]
    stp     x14, x15, [x0, #80]
    ret
FN_END mako_bq_copy_batch96

/* 10b. void mako_bq_store_slot(BatchQueue *bq, u64 idx, const SingleBatchView *batch)
 * Writes (batch, bq->origin) into bq->entries[idx] (idx < MAKO_BQ_BATCH_CAP). */
FN_BEGIN mako_bq_store_slot
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* bq */
    lsl     x3, x1, #7
    add     x3, x3, x1, lsl #5
    add     x3, x3, x1, lsl #4              /* idx * 176 */
    add     x3, x3, #BQ_ENTRIES
    add     x20, x0, x3                     /* dst = &bq->entries[idx] */
    mov     x0, x20
    mov     x1, x2
    bl      SYM(mako_bq_copy_batch96)
    add     x0, x20, #BQE_INCL
    add     x1, x19, #BQ_ORIGIN
    bl      SYM(mako_binfo_copy80)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bq_store_slot

/* 11. i64 mako_bq_add_batch(BatchQueue *bq, const SingleBatchView *batch,
 *                           const RollupConfig *cfg, const L2BlockInfo *parent)
 * -> BatchValidity (0..4) | MAKO_ERR_INVALID | MAKO_ERR_FULL. */
FN_BEGIN mako_bq_add_batch
    ldr     x4, [x0, #BQ_HAS_ORIGIN]
    cbz     x4, .Lba_inv_leaf
    ldr     x5, [x0, #BQ_L1_COUNT]
    cbz     x5, .Lba_inv_leaf
    ldr     x6, [x0, #BQ_HOLOCENE_STRICT]
    ldr     x7, [x0, #BQ_BATCH_COUNT]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* bq */
    mov     x20, x1                         /* batch */
    mov     x21, x6                         /* holocene_strict */
    mov     x22, x7                         /* bcnt */
    /* Validate: mako_batch_validate_single(batch, cfg, l1s, l1_cnt, parent, &bq->origin) */
    mov     x0, x1
    mov     x1, x2
    add     x2, x19, #BQ_L1_BLOCKS
    mov     x4, x3                          /* parent */
    mov     x3, x5                          /* l1_cnt */
    add     x5, x19, #BQ_ORIGIN
    bl      SYM(mako_batch_validate_single)
    mov     x23, x0                         /* validity */
    cbz     x23, .Lba_drop
    cmp     x23, #MAKO_BATCH_PAST
    b.eq    .Lba_ret                        /* outdated: drop without flush */
    cmp     x23, #MAKO_BATCH_FUTURE
    b.ne    .Lba_push
    cbnz    x21, .Lba_drop                  /* Holocene strict: drop future & flush */
.Lba_push:
    cmp     x22, #MAKO_BQ_BATCH_CAP
    b.hs    .Lba_full
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_bq_store_slot)
    mov     x4, x19
    add     x5, x22, #1
    mov     x0, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x5, [x4, #BQ_BATCH_COUNT]
    ret
.Lba_drop:
    mov     x4, x19
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x5, #1
    str     x5, [x4, #BQ_NEED_FLUSH]
    mov     x0, #MAKO_BATCH_DROP
    ret
.Lba_full:
    mov     x0, #MAKO_ERR_FULL
.Lba_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lba_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bq_add_batch

/* 12. u64 mako_bq_check_empty_cond(u64 epoch_num, u64 seq_win, u64 origin_num, u64 is_empty,
 *                                  u64 parent_l1_num, u64 next_ts, u64 next_epoch_ts,
 *                                  u64 same_second)
 * -> MAKO_BQ_EMPTY_WAIT (0) | MAKO_BQ_EMPTY_GEN (1) | MAKO_BQ_EMPTY_ADVANCE (2). */
FN_BEGIN mako_bq_check_empty_cond
    adds    x8, x0, x1                      /* expiry = epoch_num + seq_win */
    b.cs    .Lbce_wait
    cmp     x8, x2
    b.hi    .Lbce_wait
    b.lo    .Lbce_forced
    cbz     x3, .Lbce_wait                  /* expiry == origin_num requires empty == 1 */
.Lbce_forced:
    cmp     x5, x6
    b.lo    .Lbce_gen                       /* next_ts < next_epoch_ts */
    cbnz    x7, .Lbce_gen                   /* Denim same_second */
    cmn     x4, #1
    b.eq    .Lbce_adv
    add     x9, x4, #1
    cmp     x0, x9
    b.eq    .Lbce_gen                       /* first_of_epoch */
.Lbce_adv:
    mov     x0, #MAKO_BQ_EMPTY_ADVANCE
    ret
.Lbce_gen:
    mov     x0, #MAKO_BQ_EMPTY_GEN
    ret
.Lbce_wait:
    mov     x0, #MAKO_BQ_EMPTY_WAIT
    ret
FN_END mako_bq_check_empty_cond

/* 13. void mako_bq_write_empty_sb(SingleBatchView *out_sb, const L2BlockInfo *parent,
 *                                 const BlockInfo *epoch, u64 next_ts) */
FN_BEGIN mako_bq_write_empty_sb
    ldp     x4, x5, [x1, #L2BINFO_HASH]
    ldp     x6, x7, [x1, #(L2BINFO_HASH + 16)]
    ldp     x8, x9, [x2, #BINFO_HASH]
    ldp     x10, x11, [x2, #(BINFO_HASH + 16)]
    ldr     x12, [x2, #BINFO_NUMBER]
    stp     x4, x5, [x0, #SBATCH_PARENT_HASH]
    stp     x6, x7, [x0, #(SBATCH_PARENT_HASH + 16)]
    stp     x8, x9, [x0, #SBATCH_EPOCH_HASH]
    stp     x10, x11, [x0, #(SBATCH_EPOCH_HASH + 16)]
    stp     x12, x3, [x0, #SBATCH_EPOCH_NUM]
    stp     xzr, xzr, [x0, #SBATCH_TXS_PTR]
    ret
FN_END mako_bq_write_empty_sb

/* 14a. u64 mako_bq_eval_empty(const BatchQueue *bq, const RollupConfig *cfg,
 *                             const L2BlockInfo *parent, u64 empty_flag,
 *                             u64 next_ts, u64 parent_ts) -> 0|1|2.
 * Hoists all struct loads before stack spills and evaluates Denim + empty condition. */
FN_BEGIN mako_bq_eval_empty
    ldr     x6, [x0, #(BQ_L1_BLOCKS + BINFO_NUMBER)]
    ldr     x7, [x1, #RCFG_SEQ_WINDOW_SIZE]
    ldr     x8, [x0, #(BQ_ORIGIN + BINFO_NUMBER)]
    ldr     x9, [x2, #L2BINFO_L1_NUMBER]
    ldr     x10, [x0, #(BQ_L1_BLOCKS + BINFO_SIZE + BINFO_TIMESTAMP)]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x6                         /* epoch_num */
    mov     x20, x7                         /* seq_win */
    mov     x21, x8                         /* origin_num */
    mov     x22, x3                         /* empty_flag */
    mov     x23, x9                         /* parent_l1_num */
    mov     x24, x4                         /* next_ts */
    mov     x25, x10                        /* next_epoch_ts */
    mov     x26, x5                         /* parent_ts */
    mov     x0, x1
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cmp     x24, x26
    csel    x7, x0, xzr, eq                 /* same_second */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_bq_check_empty_cond)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bq_eval_empty

/* 14b. i64 mako_bq_try_empty_batch(BatchQueue *bq, const RollupConfig *cfg,
 *                                  const L2BlockInfo *parent, u64 empty_flag,
 *                                  SingleBatchView *out_sb)
 * -> MAKO_OK (0) | MAKO_ERR_NOT_FOUND (-13) | MAKO_ERR_INVALID (-1) | MAKO_ERR_OVERFLOW (-2). */
FN_BEGIN mako_bq_try_empty_batch
    ldr     x5, [x0, #BQ_HAS_ORIGIN]
    cbz     x5, .Lbte_eof_leaf
    ldr     x6, [x0, #BQ_L1_COUNT]
    cbz     x6, .Lbte_eof_leaf
    ldr     x7, [x0, #(BQ_L1_BLOCKS + BINFO_NUMBER)]
    ldr     x8, [x2, #L2BINFO_L1_NUMBER]
    cmp     x8, x7
    b.eq    .Lbte_ep_ok
    cbz     x7, .Lbte_inv_leaf
    sub     x9, x7, #1
    cmp     x8, x9
    b.ne    .Lbte_inv_leaf
.Lbte_ep_ok:
    ldr     x9, [x2, #L2BINFO_TIMESTAMP]
    ldr     x10, [x1, #RCFG_BLOCK_TIME]
    adds    x10, x9, x10                    /* next_ts */
    b.cs    .Lbte_ovf_leaf
    cmp     x6, #2
    b.lo    .Lbte_eof_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* bq */
    mov     x20, x2                         /* parent */
    mov     x21, x4                         /* out_sb */
    mov     x22, x10                        /* next_ts */
    mov     x4, x10                         /* next_ts */
    mov     x5, x9                          /* parent_ts */
    bl      SYM(mako_bq_eval_empty)
    cmp     x0, #MAKO_BQ_EMPTY_GEN
    b.eq    .Lbte_gen
    cmp     x0, #MAKO_BQ_EMPTY_ADVANCE
    b.ne    .Lbte_eof
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bq_l1_drop_prefix)
.Lbte_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lbte_ret
.Lbte_gen:
    mov     x0, x21
    mov     x1, x20
    add     x2, x19, #BQ_L1_BLOCKS
    mov     x3, x22
    bl      SYM(mako_bq_write_empty_sb)
    mov     x0, #MAKO_OK
.Lbte_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbte_eof_leaf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lbte_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lbte_ovf_leaf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_bq_try_empty_batch

/* 15. u64 mako_bq_validate_slot(const BatchQueue *bq, u64 idx,
 *                               const RollupConfig *cfg, const L2BlockInfo *parent)
 * -> BatchValidity (0..4). */
FN_BEGIN mako_bq_validate_slot
    lsl     x4, x1, #7
    add     x4, x4, x1, lsl #5
    add     x4, x4, x1, lsl #4              /* idx * 176 */
    add     x4, x4, #BQ_ENTRIES
    add     x4, x0, x4                      /* entry = &bq->entries[idx] */
    mov     x5, x3                          /* parent */
    mov     x1, x2                          /* cfg */
    add     x2, x0, #BQ_L1_BLOCKS           /* l1s */
    ldr     x3, [x0, #BQ_L1_COUNT]          /* l1_count */
    mov     x0, x4                          /* batch = &entry->batch */
    mov     x4, x5                          /* safe = parent */
    add     x5, x0, #BQE_INCL               /* incl = &entry->incl */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_batch_validate_single)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bq_validate_slot

/* 16. void mako_bq_read_slot_batch(const BatchQueue *bq, u64 idx, SingleBatchView *out_sb) */
FN_BEGIN mako_bq_read_slot_batch
    lsl     x3, x1, #7
    add     x3, x3, x1, lsl #5
    add     x3, x3, x1, lsl #4
    add     x3, x3, #BQ_ENTRIES
    add     x3, x0, x3
    ldp     x4, x5, [x3, #0]
    ldp     x6, x7, [x3, #16]
    ldp     x8, x9, [x3, #32]
    ldp     x10, x11, [x3, #48]
    ldp     x12, x13, [x3, #64]
    ldp     x14, x15, [x3, #80]
    stp     x4, x5, [x2, #0]
    stp     x6, x7, [x2, #16]
    stp     x8, x9, [x2, #32]
    stp     x10, x11, [x2, #48]
    stp     x12, x13, [x2, #64]
    stp     x14, x15, [x2, #80]
    ret
FN_END mako_bq_read_slot_batch

/* 17a. void mako_bq_commit_mask(BatchQueue *bq, u64 keep_mask, u64 count,
 *                               u64 tail_start, u64 saw_flush)
 * Merges unexamined tail [tail_start..count), records need_flush if set, and compacts bq. */
FN_BEGIN mako_bq_commit_mask
    mov     x5, #1
    lsl     x6, x5, x2
    sub     x6, x6, #1                      /* (1 << count) - 1 */
    lsl     x7, x5, x3
    sub     x7, x7, #1                      /* (1 << tail_start) - 1 */
    bic     x6, x6, x7
    orr     x1, x1, x6                      /* final_mask */
    cbz     x4, .Lbcm_apply
    mov     x8, #1
    str     x8, [x0, #BQ_NEED_FLUSH]
.Lbcm_apply:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bq_apply_mask)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bq_commit_mask

/* 17b. i64 mako_bq_scan_entries(BatchQueue *bq, const RollupConfig *cfg,
 *                               const L2BlockInfo *parent, SingleBatchView *out_sb)
 * Scans buffered entries in FIFO order with 32-bit register keep_mask compaction.
 * Returns: 0 (ACCEPT -> out_sb), 1 (all scanned, no accept/undecided -> caller tries empty),
 * MAKO_ERR_NOT_FOUND (UNDECIDED -> EOF), MAKO_ERR_INVALID (pre-Holocene PAST -> queue intact). */
FN_BEGIN mako_bq_scan_entries
    ldr     x4, [x0, #BQ_BATCH_COUNT]       /* count (<= 32) */
    ldr     x5, [x0, #BQ_HOLOCENE_STRICT]   /* strict */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                         /* bq */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* parent */
    mov     x22, x3                         /* out_sb */
    mov     x23, x4                         /* count */
    mov     x24, #0                         /* keep_mask */
    mov     x25, #0                         /* idx = 0 */
    mov     x26, x5                         /* strict */
    mov     x27, #0                         /* saw_flush = 0 */
.Lbse_loop:
    cmp     x25, x23
    b.hs    .Lbse_all_done
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_bq_validate_slot)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.eq    .Lbse_accept
    cmp     x0, #MAKO_BATCH_UNDECIDED
    b.eq    .Lbse_undecided
    cmp     x0, #MAKO_BATCH_PAST
    b.eq    .Lbse_past
    cmp     x0, #MAKO_BATCH_FUTURE
    b.ne    .Lbse_drop                      /* DROP (0) */
    cbnz    x26, .Lbse_drop                 /* Holocene: drop future & flush */
    mov     x1, #1
    lsl     x1, x1, x25
    orr     x24, x24, x1                    /* pre-Holocene: retain FUTURE */
    b       .Lbse_next
.Lbse_past:
    cbz     x26, .Lbse_crit_past            /* pre-Holocene PAST: critical error, preserve queue */
    b       .Lbse_next                      /* Holocene PAST: drop without flush */
.Lbse_drop:
    mov     x27, #1                         /* saw_flush = 1 */
.Lbse_next:
    add     x25, x25, #1
    b       .Lbse_loop
.Lbse_accept:
    mov     x0, x19
    mov     x1, x25
    mov     x2, x22
    bl      SYM(mako_bq_read_slot_batch)
    add     x3, x25, #1
    mov     x28, #MAKO_OK
    b       .Lbse_commit
.Lbse_undecided:
    mov     x3, x25
    mov     x28, #MAKO_ERR_NOT_FOUND
    b       .Lbse_commit
.Lbse_all_done:
    mov     x3, x23
    mov     x28, #1
.Lbse_commit:
    mov     x0, x19
    mov     x1, x24
    mov     x2, x23
    mov     x4, x27
    bl      SYM(mako_bq_commit_mask)
    mov     x0, x28
    b       .Lbse_ret
.Lbse_crit_past:
    mov     x0, #MAKO_ERR_INVALID
.Lbse_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bq_scan_entries

/* 17c. i64 mako_bq_pop_next(BatchQueue *bq, const RollupConfig *cfg, const L2BlockInfo *parent,
 *                           u64 empty_flag, SingleBatchView *out_sb)
 * Exact OP Stack BatchQueue::derive_next_batch: scans buffered entries then falls back to empty. */
FN_BEGIN mako_bq_pop_next
    ldr     x5, [x0, #BQ_HAS_ORIGIN]
    cbz     x5, .Lbpn_eof_leaf
    ldr     x6, [x0, #BQ_L1_COUNT]
    cbz     x6, .Lbpn_eof_leaf
    ldr     x7, [x0, #BQ_BATCH_COUNT]
    cmp     x7, #MAKO_BQ_BATCH_CAP
    b.hi    .Lbpn_inv_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x3, x23
    bl      SYM(mako_bq_scan_entries)
    cmp     x0, #1
    b.ne    .Lbpn_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bq_try_empty_batch)
.Lbpn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbpn_eof_leaf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lbpn_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bq_pop_next
