/* Pure-AArch64 DaArtifactLedger (artifact.rs) & ShadowEstimator (buffered_block.rs).
 *
 * Exports:
 *   i64  mako_blease_init(l) -> 0 | MAKO_ERR_INVALID
 *   void mako_blease_clear(l)
 *   i64  mako_blease_push(l, chan_tag, flags_kind, frame_cnt, bytes) -> id | MAKO_ERR_FULL
 *   u64  mako_blease_lease(l, max_blobs, out_ids6, *out_sub_id) -> leased_count (0..6)
 *   u64  mako_blease_confirm_sub(l, sub_id) -> confirmed_now
 *   u64  mako_blease_requeue_sub(l, sub_id) -> requeued_frames
 *   u64  mako_blease_all_confirmed_for(l, chan_tag) -> 1 | 0
 *   u64  mako_blease_prune_channel(l, chan_tag) -> pruned_count
 *   u64  mako_bshd_tx_da_bytes(tx, tx_len, htab) -> est_da_bytes
 *   i64  mako_bshd_init(e, target_out_bytes, init_ratio_q15) -> 0 | MAKO_ERR_INVALID
 *   u64  mako_bshd_add_block(e, raw_bytes, user_txs_da_bytes) -> conservative_da_est
 *   u64  mako_bshd_should_close(e) -> 1 | 0
 *   u64  mako_bshd_record_actual(e, actual_raw, actual_comp) -> new_ratio_q15
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "lease_shadow.inc"

/* i64 mako_blease_init(l) -> 0 | MAKO_ERR_INVALID. */
FN_BEGIN mako_blease_init
    cbz     x0, .Lbli_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #BLEA_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
.Lbli_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blease_init

/* void mako_blease_clear(l) — clears entries while preserving monotonic NEXT_ID/NEXT_SUB_ID. */
FN_BEGIN mako_blease_clear
    str     xzr, [x0, #BLEA_COUNT]
    stp     xzr, xzr, [x0, #BLEA_READY_BLOBS]   /* ready_blobs=0, pending=0 */
    str     xzr, [x0, #BLEA_CONFIRMED]
    ret
FN_END mako_blease_clear

/* i64 mako_blease_push(l, chan_tag, flags_kind, frame_cnt, bytes) -> id | MAKO_ERR_FULL. */
FN_BEGIN mako_blease_push
    ldp     x5, x6, [x0, #BLEA_COUNT]           /* x5=count, x6=next_id */
    cmp     x5, #BLEA_CAP
    b.hs    .Lblp_full
    mov     x7, #BLEE_SIZE
    mul     x8, x5, x7
    add     x8, x8, #BLEA_ENTRIES
    add     x8, x0, x8                          /* &entries[count] */
    and     x2, x2, #BLEA_FLAGS_MASK            /* state=READY(0) | flags */
    stp     x6, xzr, [x8, #BLEE_ID]             /* id=next_id, sub_id=0 */
    stp     x1, x2, [x8, #BLEE_CHAN_TAG]        /* chan_tag, kind_state */
    stp     x3, x4, [x8, #BLEE_FRAME_CNT]       /* frame_cnt, bytes */
    add     x5, x5, #1
    mov     x9, #-1
    adds    x10, x6, #1
    csel    x10, x9, x10, cs                    /* sat_inc(next_id) */
    stp     x5, x10, [x0, #BLEA_COUNT]
    tst     x2, #BLEA_FLAG_CALLDATA
    b.ne    .Lblp_ret
    ldr     x11, [x0, #BLEA_READY_BLOBS]
    add     x11, x11, #1
    str     x11, [x0, #BLEA_READY_BLOBS]
.Lblp_ret:
    mov     x0, x6
    ret
.Lblp_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_blease_push

/* u64 mako_blease_plan_lease(l, max_blobs, out_idx6) -> run_len (0..6).
 * Read-only planner matching base/base artifact.rs cut rules. */
FN_BEGIN mako_blease_plan_lease
    ldr     x3, [x0, #BLEA_COUNT]
    mov     x4, #BLEA_CAP
    cmp     x3, x4
    csel    x3, x3, x4, ls                      /* x3 = count <= 32 */
    mov     x4, #1
    cmp     x1, #0
    csel    x1, x4, x1, eq
    mov     x4, #BLEA_MAX_LEASE
    cmp     x1, x4
    csel    x1, x1, x4, ls                      /* x1 = max_blobs in [1, 6] */
    add     x5, x0, #BLEA_ENTRIES
    mov     x6, #0                              /* i = 0 */
    mov     x7, #BLEE_SIZE
.Lblpl_find:
    cmp     x6, x3
    b.hs    .Lblpl_none
    madd    x8, x6, x7, x5
    ldr     x9, [x8, #BLEE_KIND_STATE]
    tst     x9, #BLEA_ST_MASK
    b.eq    .Lblpl_found
    add     x6, x6, #1
    b       .Lblpl_find
.Lblpl_found:
    tst     x9, #BLEA_FLAG_CALLDATA
    b.eq    .Lblpl_blobs
    str     x6, [x2, #0]
    mov     x0, #1
    ret
.Lblpl_blobs:
    mov     x10, #0                             /* run_len = 0 */
    mov     x11, #0                             /* complete = 0 */
.Lblpl_bscan:
    cmp     x6, x3
    b.hs    .Lblpl_bend
    madd    x8, x6, x7, x5
    ldr     x9, [x8, #BLEE_KIND_STATE]
    tst     x9, #BLEA_FLAG_CALLDATA
    b.ne    .Lblpl_bcomp                        /* calldata barrier closes blob run */
    tst     x9, #BLEA_ST_MASK
    b.ne    .Lblpl_bnext                        /* skip non-READY blobs */
    str     x6, [x2, x10, lsl #3]
    add     x10, x10, #1
    cmp     x10, x1
    b.hs    .Lblpl_bcomp
    tst     x9, #BLEA_FLAG_HAS_LAST
    b.ne    .Lblpl_bcomp
.Lblpl_bnext:
    add     x6, x6, #1
    b       .Lblpl_bscan
.Lblpl_bcomp:
    mov     x11, #1
.Lblpl_bend:
    cbz     x11, .Lblpl_none
    mov     x0, x10
    ret
.Lblpl_none:
    mov     x0, #0
    ret
FN_END mako_blease_plan_lease

/* u64 mako_blease_commit_lease(l, run_len, out_ids6, *out_sub_id) -> committed_cnt.
 * Marks planned indices PENDING, assigns next_sub_id, replaces indices with ArtifactIds. */
FN_BEGIN mako_blease_commit_lease
    mov     x4, #BLEA_MAX_LEASE
    cmp     x1, x4
    csel    x1, x1, x4, ls
    cbz     x1, .Lblcl_zero
    ldr     x5, [x0, #BLEA_NEXT_SUB_ID]
    mov     x6, #-1
    adds    x7, x5, #1
    csel    x7, x6, x7, cs
    str     x7, [x0, #BLEA_NEXT_SUB_ID]
    str     x5, [x3, #0]
    add     x8, x0, #BLEA_ENTRIES
    mov     x9, #BLEE_SIZE
    mov     x10, #0                             /* k = 0 */
    mov     x11, #0                             /* blob_cnt = 0 */
.Lblcl_loop:
    cmp     x10, x1
    b.hs    .Lblcl_done
    ldr     x12, [x2, x10, lsl #3]
    and     x12, x12, #31                       /* index clamped < 32 */
    madd    x13, x12, x9, x8
    ldr     x14, [x13, #BLEE_KIND_STATE]
    tst     x14, #BLEA_FLAG_CALLDATA
    cinc    x11, x11, eq
    bic     x14, x14, #BLEA_ST_MASK
    orr     x14, x14, #BLEA_ST_PENDING
    str     x14, [x13, #BLEE_KIND_STATE]
    str     x5, [x13, #BLEE_SUB_ID]
    ldr     x15, [x13, #BLEE_ID]
    str     x15, [x2, x10, lsl #3]
    add     x10, x10, #1
    b       .Lblcl_loop
.Lblcl_done:
    ldp     x14, x15, [x0, #BLEA_READY_BLOBS]
    subs    x14, x14, x11
    csel    x14, xzr, x14, lo
    add     x15, x15, x1
    stp     x14, x15, [x0, #BLEA_READY_BLOBS]
    mov     x0, x1
    ret
.Lblcl_zero:
    mov     x0, #0
    ret
FN_END mako_blease_commit_lease

/* u64 mako_blease_lease(l, max_blobs, out_ids6, *out_sub_id) -> leased_count (0..6). */
FN_BEGIN mako_blease_lease
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    bl      SYM(mako_blease_plan_lease)
    cbz     x0, .Lbll_ret
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_blease_commit_lease)
.Lbll_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_blease_lease

/* u64 mako_blease_confirm_sub(l, sub_id) -> number of artifacts newly confirmed. */
FN_BEGIN mako_blease_confirm_sub
    ldr     x2, [x0, #BLEA_COUNT]
    mov     x3, #BLEA_CAP
    cmp     x2, x3
    csel    x2, x2, x3, ls
    add     x4, x0, #BLEA_ENTRIES
    mov     x5, #0                              /* i = 0 */
    mov     x6, #0                              /* confirmed_now = 0 */
    mov     x7, #BLEE_SIZE
.Lblc_loop:
    cmp     x5, x2
    b.hs    .Lblc_done
    madd    x8, x5, x7, x4
    ldr     x9, [x8, #BLEE_KIND_STATE]
    and     x10, x9, #BLEA_ST_MASK
    cmp     x10, #BLEA_ST_PENDING
    b.ne    .Lblc_next
    ldr     x11, [x8, #BLEE_SUB_ID]
    cmp     x11, x1
    b.ne    .Lblc_next
    bic     x9, x9, #BLEA_ST_MASK
    orr     x9, x9, #BLEA_ST_CONFIRMED
    str     x9, [x8, #BLEE_KIND_STATE]
    add     x6, x6, #1
.Lblc_next:
    add     x5, x5, #1
    b       .Lblc_loop
.Lblc_done:
    ldp     x12, x13, [x0, #BLEA_PENDING]       /* x12=pending, x13=confirmed */
    subs    x12, x12, x6
    csel    x12, xzr, x12, lo
    add     x13, x13, x6
    stp     x12, x13, [x0, #BLEA_PENDING]
    mov     x0, x6
    ret
FN_END mako_blease_confirm_sub

/* u64 mako_blease_requeue_sub(l, sub_id) -> total frame count requeued to READY. */
FN_BEGIN mako_blease_requeue_sub
    ldr     x2, [x0, #BLEA_COUNT]
    mov     x3, #BLEA_CAP
    cmp     x2, x3
    csel    x2, x2, x3, ls
    add     x4, x0, #BLEA_ENTRIES
    mov     x5, #0                              /* i = 0 */
    mov     x6, #0                              /* requeued_frames = 0 */
    mov     x7, #0                              /* requeued_cnt = 0 */
    mov     x8, #0                              /* requeued_blobs = 0 */
    mov     x9, #BLEE_SIZE
.Lblr_loop:
    cmp     x5, x2
    b.hs    .Lblr_done
    madd    x10, x5, x9, x4
    ldr     x11, [x10, #BLEE_KIND_STATE]
    and     x12, x11, #BLEA_ST_MASK
    cmp     x12, #BLEA_ST_PENDING
    b.ne    .Lblr_next
    ldr     x13, [x10, #BLEE_SUB_ID]
    cmp     x13, x1
    b.ne    .Lblr_next
    bic     x11, x11, #BLEA_ST_MASK             /* state = READY */
    str     x11, [x10, #BLEE_KIND_STATE]
    str     xzr, [x10, #BLEE_SUB_ID]
    ldr     x14, [x10, #BLEE_FRAME_CNT]
    mov     x15, #-1
    adds    x6, x6, x14
    csel    x6, x15, x6, cs
    add     x7, x7, #1
    tst     x11, #BLEA_FLAG_CALLDATA
    cinc    x8, x8, eq
.Lblr_next:
    add     x5, x5, #1
    b       .Lblr_loop
.Lblr_done:
    ldp     x12, x13, [x0, #BLEA_READY_BLOBS]   /* x12=ready_blobs, x13=pending */
    add     x12, x12, x8
    subs    x13, x13, x7
    csel    x13, xzr, x13, lo
    stp     x12, x13, [x0, #BLEA_READY_BLOBS]
    mov     x0, x6
    ret
FN_END mako_blease_requeue_sub

/* u64 mako_blease_all_confirmed_for(l, chan_tag) -> 1 iff >=1 entry and all CONFIRMED. */
FN_BEGIN mako_blease_all_confirmed_for
    ldr     x2, [x0, #BLEA_COUNT]
    mov     x3, #BLEA_CAP
    cmp     x2, x3
    csel    x2, x2, x3, ls
    add     x4, x0, #BLEA_ENTRIES
    mov     x5, #0                              /* i = 0 */
    mov     x6, #0                              /* seen = 0 */
    mov     x7, #BLEE_SIZE
.Lbla_loop:
    cmp     x5, x2
    b.hs    .Lbla_done
    madd    x8, x5, x7, x4
    ldr     x9, [x8, #BLEE_CHAN_TAG]
    cmp     x9, x1
    b.ne    .Lbla_next
    mov     x6, #1
    ldr     x10, [x8, #BLEE_KIND_STATE]
    and     x10, x10, #BLEA_ST_MASK
    cmp     x10, #BLEA_ST_CONFIRMED
    b.ne    .Lbla_no
.Lbla_next:
    add     x5, x5, #1
    b       .Lbla_loop
.Lbla_done:
    mov     x0, x6
    ret
.Lbla_no:
    mov     x0, #0
    ret
FN_END mako_blease_all_confirmed_for

/* u64 mako_blease_prune_channel(l, chan_tag) -> pruned_count (compacts ledger & recounts). */
FN_BEGIN mako_blease_prune_channel
    ldr     x2, [x0, #BLEA_COUNT]
    mov     x3, #BLEA_CAP
    cmp     x2, x3
    csel    x2, x2, x3, ls                      /* x2 = old_count <= 32 */
    add     x4, x0, #BLEA_ENTRIES
    mov     x5, #0                              /* r = 0 */
    mov     x6, #0                              /* w = 0 */
    mov     x7, #0                              /* ready_blobs = 0 */
    mov     x8, #0                              /* pending = 0 */
    mov     x9, #0                              /* confirmed = 0 */
    mov     x10, #BLEE_SIZE
.Lblpr_loop:
    cmp     x5, x2
    b.hs    .Lblpr_done
    madd    x11, x5, x10, x4
    ldr     x12, [x11, #BLEE_CHAN_TAG]
    cmp     x12, x1
    b.eq    .Lblpr_skip
    cmp     x6, x5
    b.eq    .Lblpr_cnt
    madd    x13, x6, x10, x4
    ldp     x14, x15, [x11, #0]
    stp     x14, x15, [x13, #0]
    ldp     x14, x15, [x11, #16]
    stp     x14, x15, [x13, #16]
    ldp     x14, x15, [x11, #32]
    stp     x14, x15, [x13, #32]
.Lblpr_cnt:
    ldr     x14, [x11, #BLEE_KIND_STATE]
    and     x15, x14, #BLEA_ST_MASK
    cmp     x15, #BLEA_ST_PENDING
    cinc    x8, x8, eq
    cmp     x15, #BLEA_ST_CONFIRMED
    cinc    x9, x9, eq
    cbnz    x15, .Lblpr_incw
    tst     x14, #BLEA_FLAG_CALLDATA
    cinc    x7, x7, eq
.Lblpr_incw:
    add     x6, x6, #1
.Lblpr_skip:
    add     x5, x5, #1
    b       .Lblpr_loop
.Lblpr_done:
    str     x6, [x0, #BLEA_COUNT]
    stp     x7, x8, [x0, #BLEA_READY_BLOBS]
    str     x9, [x0, #BLEA_CONFIRMED]
    sub     x0, x2, x6                          /* pruned_count = old_count - w */
    ret
FN_END mako_blease_prune_channel

/* u64 mako_bshd_tx_da_bytes(tx, tx_len, htab[8192]) -> Fjord estimated DA bytes.
 * Exempt (empty or 0x7e deposit) -> 0; else mako_l1fee_fjord_est_size(flz(tx)) / 1e6. */
FN_BEGIN mako_bshd_tx_da_bytes
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_l1fee_is_exempt)
    cbnz    x0, .Lbtd_zero
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_flz_compress_len)
    bl      SYM(mako_l1fee_fjord_est_size)
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16                /* 1_000_000 */
    udiv    x0, x0, x1
    b       .Lbtd_ret
.Lbtd_zero:
    mov     x0, #0
.Lbtd_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bshd_tx_da_bytes

/* i64 mako_bshd_init(e, target_out_bytes, init_ratio_q15) -> 0 | MAKO_ERR_INVALID. */
FN_BEGIN mako_bshd_init
    cbz     x0, .Lbsi_inv
    cbz     x1, .Lbsi_inv
    mov     x3, #BSHD_DEFAULT_RATIO
    cmp     x2, #0
    csel    x2, x3, x2, eq
    mov     x4, #BSHD_RATIO_MIN
    cmp     x2, x4
    csel    x2, x4, x2, lo
    mov     x5, #BSHD_RATIO_MAX
    cmp     x2, x5
    csel    x2, x5, x2, hi
    stp     x2, x1, [x0, #BSHD_RATIO_Q15]
    stp     xzr, xzr, [x0, #BSHD_ACCUM_RAW]
    stp     xzr, xzr, [x0, #BSHD_LAST_ACTUAL_RAW]
    stp     xzr, xzr, [x0, #BSHD_SAMPLES]
    mov     x0, #0
    ret
.Lbsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bshd_init

/* u64 mako_bshd_add_block(e, raw_bytes, user_txs_da_bytes) -> max(est_da, ratio_est). */
FN_BEGIN mako_bshd_add_block
    mov     x9, #-1
    ldp     x3, x4, [x0, #BSHD_ACCUM_RAW]       /* x3=accum_raw, x4=accum_est_da */
    adds    x3, x3, x1
    csel    x3, x9, x3, cs
    adds    x5, x2, #BSHD_BATCH_OVERHEAD
    csel    x5, x9, x5, cs
    adds    x4, x4, x5
    csel    x4, x9, x4, cs
    stp     x3, x4, [x0, #BSHD_ACCUM_RAW]
    ldr     x6, [x0, #BSHD_BLOCKS]
    adds    x6, x6, #1
    csel    x6, x9, x6, cs
    str     x6, [x0, #BSHD_BLOCKS]
    /* ratio_est = sat_u64((accum_raw * ratio_q15 + 32767) >> 15) */
    ldr     x7, [x0, #BSHD_RATIO_Q15]
    umulh   x8, x3, x7
    mul     x10, x3, x7
    mov     x11, #32767
    adds    x10, x10, x11
    adc     x8, x8, xzr
    lsr     x12, x8, #15
    cbnz    x12, .Lbab_sat
    extr    x10, x8, x10, #15
    b       .Lbab_cmp
.Lbab_sat:
    mov     x10, x9
.Lbab_cmp:
    cmp     x4, x10
    csel    x0, x4, x10, hs
    ret
FN_END mako_bshd_add_block

/* u64 mako_bshd_should_close(e) -> 1 iff blocks > 0 && conservative_est >= target_out. */
FN_BEGIN mako_bshd_should_close
    ldr     x1, [x0, #BSHD_BLOCKS]
    cbz     x1, .Lbsc_no
    ldp     x2, x3, [x0, #BSHD_RATIO_Q15]       /* x2=ratio_q15, x3=target_out */
    ldp     x4, x5, [x0, #BSHD_ACCUM_RAW]       /* x4=accum_raw, x5=accum_est_da */
    cmp     x5, x3
    b.hs    .Lbsc_yes
    umulh   x6, x4, x2
    mul     x7, x4, x2
    mov     x8, #32767
    adds    x7, x7, x8
    adc     x6, x6, xzr
    lsr     x9, x6, #15
    cbnz    x9, .Lbsc_yes
    extr    x7, x6, x7, #15
    cmp     x7, x3
    cset    x0, hs
    ret
.Lbsc_yes:
    mov     x0, #1
    ret
.Lbsc_no:
    mov     x0, #0
    ret
FN_END mako_bshd_should_close

/* u64 mako_bshd_record_actual(e, actual_raw, actual_comp) -> new_ratio_q15.
 * Clamps sample to [BSHD_RATIO_MIN, BSHD_RATIO_MAX], updates 3/4 + 1/4 EWMA, resets channel. */
FN_BEGIN mako_bshd_record_actual
    ldr     x3, [x0, #BSHD_RATIO_Q15]
    mov     x4, #BSHD_RATIO_MIN
    mov     x5, #BSHD_RATIO_MAX
    cmp     x3, x4
    csel    x3, x4, x3, lo
    cmp     x3, x5
    csel    x3, x5, x3, hi
    cbz     x1, .Lbra_keep
    /* sample_q15 = min((actual_comp << 15) / actual_raw, BSHD_RATIO_MAX), saturating. */
    lsr     x6, x2, #49
    cbnz    x6, .Lbra_smax
    lsl     x7, x2, #15
    udiv    x7, x7, x1
    cmp     x7, x4
    csel    x7, x4, x7, lo
    cmp     x7, x5
    csel    x7, x5, x7, hi
    b       .Lbra_ewma
.Lbra_smax:
    mov     x7, x5
.Lbra_ewma:
    /* new_ratio = (3 * old + sample + 2) >> 2 (guaranteed inside [MIN, MAX]) */
    add     x8, x3, x3, lsl #1
    add     x8, x8, x7
    add     x8, x8, #2
    lsr     x3, x8, #2
.Lbra_keep:
    str     x3, [x0, #BSHD_RATIO_Q15]
    stp     xzr, xzr, [x0, #BSHD_ACCUM_RAW]
    stp     x1, x2, [x0, #BSHD_LAST_ACTUAL_RAW]
    ldr     x9, [x0, #BSHD_SAMPLES]
    mov     x10, #-1
    adds    x9, x9, #1
    csel    x9, x10, x9, cs
    stp     x9, xzr, [x0, #BSHD_SAMPLES]        /* samples++, blocks=0 */
    mov     x0, x3
    ret
FN_END mako_bshd_record_actual
