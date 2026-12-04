/* Pure-ASM OP Stack BatchPipeline state machine (AArch64 LE).
 * Zero-heap implementation of base/base crates/batcher/encoder/src/encoder.rs:
 *   - Parent-hash reorg check on add_block
 *   - One-transition step() with soft-target, protocol-limit, & L1-timeout closes
 *   - Multi-blob / calldata artifact leasing, confirmation, & requeue via DaArtifactLedger
 *   - Confirmation-window timeout detection & transitive atomic replay
 *   - Safe-head pruning, offset rebasing, & stalled-channel derivation reconciliation
 *   - DA backlog byte accounting, calldata->blob override, & monotonic reset
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "pipeline.inc"

.text

/* ========================================================================= *
 * Leaf memory & addressing helpers (fast Z3 verification)                   *
 * ========================================================================= */

/* void mako_bpipe_zero_hdr(BatchPipelineState *p) — zeroes header [0..255]. */
FN_BEGIN mako_bpipe_zero_hdr
    mov     x1, #0
.Lbzh_lp:
    cmp     x1, #BPIPE_HDR_SIZE
    b.hs    .Lbzh_done
    add     x2, x0, x1
    stp     xzr, xzr, [x2]
    add     x1, x1, #16
    b       .Lbzh_lp
.Lbzh_done:
    ret
FN_END mako_bpipe_zero_hdr

/* u64 mako_bpipe_eq32(const u8 *a, const u8 *b) -> 1 iff 32 bytes equal. */
FN_BEGIN mako_bpipe_eq32
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    orr     x6, x6, x2
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_bpipe_eq32

/* void mako_bpipe_copy32(u8 *dst, const u8 *src). */
FN_BEGIN mako_bpipe_copy32
    ldp     x2, x3, [x1, #0]
    stp     x2, x3, [x0, #0]
    ldp     x2, x3, [x1, #16]
    stp     x2, x3, [x0, #16]
    ret
FN_END mako_bpipe_copy32

/* void mako_bpipe_copy96(u8 *dst, const u8 *src). */
FN_BEGIN mako_bpipe_copy96
    ldp     x2, x3, [x1, #0]
    stp     x2, x3, [x0, #0]
    ldp     x2, x3, [x1, #16]
    stp     x2, x3, [x0, #16]
    ldp     x2, x3, [x1, #32]
    stp     x2, x3, [x0, #32]
    ldp     x2, x3, [x1, #48]
    stp     x2, x3, [x0, #48]
    ldp     x2, x3, [x1, #64]
    stp     x2, x3, [x0, #64]
    ldp     x2, x3, [x1, #80]
    stp     x2, x3, [x0, #80]
    ret
FN_END mako_bpipe_copy96

/* BatchPipelineBlock *mako_bpipe_block_ptr(BatchPipelineState *p, u64 rel_idx). */
FN_BEGIN mako_bpipe_block_ptr
    ldr     x2, [x0, #BPIPE_BLK_HEAD]
    add     x2, x2, x1
    and     x2, x2, #BPIPE_BLK_MASK
    add     x3, x2, x2, lsl #1                  /* idx * 3 */
    lsl     x3, x3, #5                          /* idx * 96 */
    add     x0, x0, #BPIPE_BLOCKS
    add     x0, x0, x3
    ret
FN_END mako_bpipe_block_ptr

/* BatchPipelineChan *mako_bpipe_chan_ptr(BatchPipelineState *p, u64 ch_idx). */
FN_BEGIN mako_bpipe_chan_ptr
    and     x1, x1, #7
    add     x2, x1, x1, lsl #2                  /* ch_idx * 5 */
    lsl     x2, x2, #4                          /* ch_idx * 80 */
    add     x0, x0, #BPIPE_CHANNELS
    add     x0, x0, x2
    ret
FN_END mako_bpipe_chan_ptr

/* u64 mako_bpipe_effective_da_type(const BatchPipelineState *p) -> BPIPE_DA_*. */
FN_BEGIN mako_bpipe_effective_da_type
    ldr     x1, [x0, #BPIPE_DA_TYPE]
    ldr     x2, [x0, #BPIPE_BLOB_OVERRIDE]
    cmp     x1, #BPIPE_DA_CALLDATA
    b.ne    .Lbed_ret
    cbz     x2, .Lbed_ret
    mov     x0, #BPIPE_DA_BLOB
    ret
.Lbed_ret:
    mov     x0, x1
    ret
FN_END mako_bpipe_effective_da_type

/* void mako_bpipe_set_blob_override(BatchPipelineState *p, u64 active). */
FN_BEGIN mako_bpipe_set_blob_override
    cmp     x1, #0
    cset    x1, ne
    str     x1, [x0, #BPIPE_BLOB_OVERRIDE]
    ret
FN_END mako_bpipe_set_blob_override

/* u64 mako_bpipe_ledger_has_sub_chan(const DaArtifactLedger *l, u64 sub_id, u64 tag) -> 0|1. */
FN_BEGIN mako_bpipe_ledger_has_sub_chan
    ldr     x3, [x0, #BLEA_COUNT]
    mov     x4, #BLEA_CAP
    cmp     x3, x4
    csel    x3, x4, x3, hi
    add     x5, x0, #BLEA_ENTRIES
    mov     x6, #0
.Lblh_lp:
    cmp     x6, x3
    b.hs    .Lblh_no
    ldr     x7, [x5, #BLEE_KIND_STATE]
    tst     x7, #BLEA_ST_MASK
    b.eq    .Lblh_next
    ldr     x7, [x5, #BLEE_SUB_ID]
    cmp     x7, x1
    b.ne    .Lblh_next
    ldr     x8, [x5, #BLEE_CHAN_TAG]
    cmp     x8, x2
    b.eq    .Lblh_yes
.Lblh_next:
    add     x5, x5, #BLEE_SIZE
    add     x6, x6, #1
    b       .Lblh_lp
.Lblh_yes:
    mov     x0, #1
    ret
.Lblh_no:
    mov     x0, #0
    ret
FN_END mako_bpipe_ledger_has_sub_chan

/* u64 mako_bpipe_chans_share_sub(const DaArtifactLedger *l, u64 tag_a, u64 tag_b) -> 0|1.
 * Returns 1 iff some leased/confirmed entry of tag_a shares sub_id with one of tag_b. */
FN_BEGIN mako_bpipe_chans_share_sub
    ldr     x3, [x0, #BLEA_COUNT]
    mov     x4, #BLEA_CAP
    cmp     x3, x4
    csel    x3, x4, x3, hi
    add     x5, x0, #BLEA_ENTRIES
    mov     x6, #0
.Lbcs_outer:
    cmp     x6, x3
    b.hs    .Lbcs_no
    ldr     x7, [x5, #BLEE_CHAN_TAG]
    cmp     x7, x1
    b.ne    .Lbcs_onext
    ldr     x8, [x5, #BLEE_KIND_STATE]
    tst     x8, #BLEA_ST_MASK
    b.eq    .Lbcs_onext
    ldr     x8, [x5, #BLEE_SUB_ID]
    add     x9, x0, #BLEA_ENTRIES
    mov     x10, #0
.Lbcs_inner:
    cmp     x10, x3
    b.hs    .Lbcs_onext
    ldr     x11, [x9, #BLEE_CHAN_TAG]
    cmp     x11, x2
    b.ne    .Lbcs_inext
    ldr     x12, [x9, #BLEE_KIND_STATE]
    tst     x12, #BLEA_ST_MASK
    b.eq    .Lbcs_inext
    ldr     x12, [x9, #BLEE_SUB_ID]
    cmp     x12, x8
    b.eq    .Lbcs_yes
.Lbcs_inext:
    add     x9, x9, #BLEE_SIZE
    add     x10, x10, #1
    b       .Lbcs_inner
.Lbcs_onext:
    add     x5, x5, #BLEE_SIZE
    add     x6, x6, #1
    b       .Lbcs_outer
.Lbcs_yes:
    mov     x0, #1
    ret
.Lbcs_no:
    mov     x0, #0
    ret
FN_END mako_bpipe_chans_share_sub

/* void mako_bpipe_shift_chans(BatchPipelineState *p, u64 drop_cnt).
 * Drops first drop_cnt channels, compacts remaining slots, updates ch_len. */
FN_BEGIN mako_bpipe_shift_chans
    ldr     x2, [x0, #BPIPE_CH_LEN]
    mov     x3, #BPIPE_MAX_CHANNELS
    cmp     x2, x3
    csel    x2, x3, x2, hi
    cbz     x1, .Lbsc_done
    cmp     x1, x2
    b.hs    .Lbsc_clear
    sub     x4, x2, x1                          /* new_len = ch_len - drop */
    add     x5, x0, #BPIPE_CHANNELS             /* dst = &channels[0] */
    add     x6, x1, x1, lsl #2
    lsl     x6, x6, #4                          /* drop * 80 */
    add     x6, x5, x6                          /* src = &channels[drop] */
    mov     x7, #0
.Lbsc_lp:
    cmp     x7, x4
    b.hs    .Lbsc_store
    ldp     x8, x9, [x6, #0]
    stp     x8, x9, [x5, #0]
    ldp     x8, x9, [x6, #16]
    stp     x8, x9, [x5, #16]
    ldp     x8, x9, [x6, #32]
    stp     x8, x9, [x5, #32]
    ldp     x8, x9, [x6, #48]
    stp     x8, x9, [x5, #48]
    ldp     x8, x9, [x6, #64]
    stp     x8, x9, [x5, #64]
    add     x5, x5, #BPIPC_SIZE
    add     x6, x6, #BPIPC_SIZE
    add     x7, x7, #1
    b       .Lbsc_lp
.Lbsc_clear:
    mov     x4, #0
.Lbsc_store:
    str     x4, [x0, #BPIPE_CH_LEN]
.Lbsc_done:
    ret
FN_END mako_bpipe_shift_chans

/* ========================================================================= *
 * Lifecycle: init & reset                                                   *
 * ========================================================================= */

/* i64 mako_bpipe_validate_cfg(const BatchPipelineConfig *cfg) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bpipe_validate_cfg
    cbz     x0, .Lbvc_inv_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #BPIPCFG_DA_TYPE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_DA_BLOB
    b.hi    .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_MAX_BLOBS
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbvc_inv
    cmp     x0, #BLEA_MAX_LEASE
    b.hi    .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_CONF_TIMEOUT
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_MAX_RLP
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_SOFT_TARGET
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_TARGET_FRAME
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MIN_FRAME_SIZE
    b.lo    .Lbvc_inv
    movz    x2, #(BPIPE_MAX_BLOB_PAYLOAD & 0xffff)
    movk    x2, #(BPIPE_MAX_BLOB_PAYLOAD >> 16), lsl #16
    cmp     x0, x2
    b.hi    .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbvc_inv
    mov     x0, x19
    mov     x1, #BPIPCFG_SHADOW_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbvc_inv
    mov     x0, #MAKO_OK
    b       .Lbvc_ret
.Lbvc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbvc_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbvc_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bpipe_validate_cfg

/* i64 mako_bpipe_init(BatchPipelineState *p, const BatchPipelineConfig *cfg)
 * -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_bpipe_init
    cbz     x0, .Lbpi_inv_leaf
    cbz     x1, .Lbpi_inv_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* cfg */
    mov     x0, x20
    bl      SYM(mako_bpipe_validate_cfg)
    cbnz    x0, .Lbpi_inv
    mov     x0, x19
    bl      SYM(mako_bpipe_zero_hdr)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_copy32)
    add     x0, x19, #32
    add     x1, x20, #32
    bl      SYM(mako_bpipe_copy32)
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    mov     x1, #64
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #72
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    mov     x1, #72
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_NEXT_CHAN_TAG
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_blease_init)
    mov     x0, x19
    mov     x1, #BPIPE_SOFT_TARGET
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BPIPE_SHADOW_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    mov     x2, #0
    bl      SYM(mako_bshd_init)
    mov     x0, #MAKO_OK
    b       .Lbpi_ret
.Lbpi_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpi_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbpi_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bpipe_init

/* void mako_bpipe_reset(BatchPipelineState *p) — drops buffered state; preserves
 * monotonic channel tags and ledger submission IDs across reset. */
FN_BEGIN mako_bpipe_reset
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #BPIPE_BLK_HEAD
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_LEN
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_HAS_TIP
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_RESET_CNT
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #BPIPE_RESET_CNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_blease_clear)
    mov     x0, x19
    mov     x1, #BPIPE_SHADOW_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_bshd_record_actual)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bpipe_reset

/* ========================================================================= *
 * Block ingress, channel open/close, & step() state machine                 *
 * ========================================================================= */

/* i64 mako_bpipe_add_block(BatchPipelineState *p, const BatchPipelineBlock *blk)
 * -> MAKO_OK | MAKO_ERR_INVALID (reorg parent mismatch) | MAKO_ERR_FULL. */
FN_BEGIN mako_bpipe_add_block
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #BPIPE_BLK_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_BLOCKS
    b.hs    .Lbpa_full
    mov     x21, x0                             /* blk_len */
    mov     x0, x19
    mov     x1, #BPIPE_HAS_TIP
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbpa_push
    add     x0, x19, #BPIPE_TIP_HASH
    add     x1, x20, #BPIPB_PARENT_HASH
    bl      SYM(mako_bpipe_eq32)
    cbz     x0, .Lbpa_reorg
.Lbpa_push:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_block_ptr)
    mov     x1, x20
    bl      SYM(mako_bpipe_copy96)
    add     x0, x19, #BPIPE_TIP_HASH
    add     x1, x20, #BPIPB_HASH
    bl      SYM(mako_bpipe_copy32)
    mov     x0, x19
    mov     x1, #BPIPE_HAS_TIP
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_LEN
    add     x2, x21, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbpa_ret
.Lbpa_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lbpa_ret
.Lbpa_reorg:
    mov     x0, #MAKO_ERR_INVALID
.Lbpa_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bpipe_add_block

/* i64 mako_bpipe_open_chan(BatchPipelineState *p, u64 blk_start) -> ch_idx | MAKO_ERR_FULL. */
FN_BEGIN mako_bpipe_open_chan
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                             /* blk_start */
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    b.hs    .Lbpo_full
    mov     x21, x0                             /* ch_idx */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x22, x0                             /* ch_ptr */

    /* tag = next_chan_tag++ */
    mov     x0, x19
    mov     x1, #BPIPE_NEXT_CHAN_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    add     x3, x0, #1
    mov     x0, x22
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_NEXT_CHAN_TAG
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #BPIPE_NEXT_CHAN_TAG
    bl      SYM(mako_channel_store_u64)

    /* Initialize channel metadata */
    mov     x0, x22
    mov     x1, #BPIPC_BLK_START
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_BLK_END
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x22
    mov     x1, #BPIPC_OPENED_L1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_STATUS
    mov     x2, #BPIPE_CH_OPEN
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_RAW_BYTES
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_DA_BACKLOG
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_FIRST_CONF_L1
    mov     x2, #-1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_LAST_CONF_L1
    mov     x2, #-1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BPIPC_FLAGS
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    add     x2, x21, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_METRICS_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbpo_ok
    bl      SYM(mako_bmet_record_channel_opened)
.Lbpo_ok:
    mov     x0, x21
    b       .Lbpo_ret
.Lbpo_full:
    mov     x0, #MAKO_ERR_FULL
.Lbpo_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bpipe_open_chan

/* u64 mako_bpipe_ceil_frames(u64 bytes, u64 target_frame) -> max(1, ceil(b/t)). */
FN_BEGIN mako_bpipe_ceil_frames
    cmp     x1, #0
    mov     x2, #1
    csel    x1, x2, x1, eq
    sub     x3, x1, #1
    adds    x4, x0, x3
    mov     x5, #-1
    csel    x4, x5, x4, cs
    udiv    x0, x4, x1
    cmp     x0, #0
    csel    x0, x2, x0, eq
    ret
FN_END mako_bpipe_ceil_frames

/* i64 mako_bpipe_emit_artifacts(BatchPipelineState *p, u64 tag, u64 est_out)
 * -> MAKO_OK | MAKO_ERR_FULL. Emits 1 calldata or 1..6 blob artifacts into ledger. */
FN_BEGIN mako_bpipe_emit_artifacts
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* tag */
    cmp     x2, #0
    mov     x3, #1
    csel    x21, x3, x2, eq                     /* est_out >= 1 */
    mov     x0, x19
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* ledger */
    mov     x0, x19
    mov     x1, #BPIPE_TARGET_FRAME
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                             /* target_frame */
    mov     x0, x19
    bl      SYM(mako_bpipe_effective_da_type)
    cmp     x0, #BPIPE_DA_CALLDATA
    b.ne    .Lbea_blobs
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_bpipe_ceil_frames)
    mov     x3, x0
    mov     x0, x22
    mov     x1, x20
    mov     x2, #(BLEA_FLAG_CALLDATA | BLEA_FLAG_HAS_LAST)
    mov     x4, x21
    bl      SYM(mako_blease_push)
    cmp     x0, #0
    b.lt    .Lbea_ret
    mov     x0, #MAKO_OK
    b       .Lbea_ret
.Lbea_blobs:
    movz    x24, #(BPIPE_MAX_BLOB_PAYLOAD & 0xffff)
    movk    x24, #(BPIPE_MAX_BLOB_PAYLOAD >> 16), lsl #16
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_bpipe_ceil_frames)
    cmp     x0, #BLEA_MAX_LEASE
    mov     x3, #BLEA_MAX_LEASE
    csel    x25, x3, x0, hi                     /* n_blobs in [1..6] */
    mov     x26, #0                             /* k = 0 */
.Lbea_lp:
    cmp     x26, x25
    b.hs    .Lbea_ok
    cmp     x21, x24
    csel    x4, x24, x21, hi
    sub     x21, x21, x4
    cmp     x4, #0
    mov     x5, #1
    csel    x4, x5, x4, eq
    mov     x0, x4
    mov     x1, x23
    mov     x28, x4                             /* save chunk across helper */
    bl      SYM(mako_bpipe_ceil_frames)
    mov     x3, x0
    mov     x4, x28
    add     x5, x26, #1
    cmp     x5, x25
    mov     x2, #BLEA_FLAG_HAS_LAST
    csel    x2, x2, xzr, eq
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_blease_push)
    cmp     x0, #0
    b.lt    .Lbea_ret
    add     x26, x26, #1
    b       .Lbea_lp
.Lbea_ok:
    mov     x0, #MAKO_OK
.Lbea_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bpipe_emit_artifacts

/* i64 mako_bpipe_close_chan(BatchPipelineState *p, u64 ch_idx, u64 reason)
 * -> MAKO_OK | MAKO_ERR_FULL. */
FN_BEGIN mako_bpipe_close_chan
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0                             /* p */
    mov     x20, x2                             /* reason */
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x21, x0                             /* ch_ptr */

    /* Only close if currently OPEN and non-empty */
    mov     x1, #BPIPC_STATUS
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_CH_OPEN
    b.ne    .Lbcc_ok
    mov     x0, x21
    mov     x1, #BPIPC_BLK_START
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x21
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x22
    b.ls    .Lbcc_ok
    sub     x22, x0, x22                        /* n_blks */

    /* Emit DA artifacts into ledger using conservative DA estimate */
    mov     x0, x21
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                             /* tag */
    mov     x0, x21
    mov     x1, #BPIPC_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                             /* est_out */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bpipe_emit_artifacts)
    cmp     x0, #0
    b.lt    .Lbcc_ret

    /* Mark CLOSED + RELEASED and reset ShadowEstimator channel accumulator */
    mov     x0, x21
    mov     x1, #BPIPC_STATUS
    mov     x2, #BPIPE_CH_CLOSED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #BPIPC_FLAGS
    mov     x2, #BPIPC_FLAG_RELEASED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_SHADOW_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_bshd_record_actual)

    /* Record close & I/O metrics when wired */
    mov     x0, x19
    mov     x1, #BPIPE_METRICS_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbcc_ok
    mov     x25, x0                             /* metrics */
    mov     x0, x19
    mov     x1, #BPIPE_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x21
    mov     x1, #BPIPC_OPENED_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x23, x0
    sub     x3, x23, x0
    csel    x3, x3, xzr, hi                     /* dur_blocks */
    mov     x0, x25
    mov     x1, x20                             /* reason */
    mov     x2, #6000                           /* nominal bps */
    mov     x4, x22                             /* n_blks */
    bl      SYM(mako_bmet_record_channel_closed)
    mov     x0, x21
    mov     x1, #BPIPC_RAW_BYTES
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x25
    mov     x2, x24
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bmet_record_channel_io)
.Lbcc_ok:
    mov     x0, #MAKO_OK
.Lbcc_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_close_chan

/* i64 mako_bpipe_check_timeout(BatchPipelineState *p) -> 0 | 1 | <0. */
FN_BEGIN mako_bpipe_check_timeout
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x1, #BPIPE_MAX_CHAN_DUR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbct_no
    mov     x20, x0                             /* max_dur */
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbct_no
    sub     x21, x0, #1                         /* tail_idx */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x22, x0
    mov     x1, #BPIPC_STATUS
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_CH_OPEN
    b.ne    .Lbct_no
    mov     x0, x22
    mov     x1, #BPIPC_OPENED_L1
    bl      SYM(mako_channel_load_u64)
    adds    x22, x0, x20                        /* deadline = opened + max_dur */
    mov     x2, #-1
    csel    x22, x2, x22, cs
    mov     x0, x19
    mov     x1, #BPIPE_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x22
    b.lo    .Lbct_no
    mov     x0, x19
    mov     x1, x21
    mov     x2, #BPIPE_CLOSE_TIMEOUT
    bl      SYM(mako_bpipe_close_chan)
    cmp     x0, #0
    b.lt    .Lbct_ret
    mov     x0, #1
    b       .Lbct_ret
.Lbct_no:
    mov     x0, #0
.Lbct_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bpipe_check_timeout

/* i64 mako_bpipe_step_accept(p, ch_idx, ch_ptr, cursor, blk_raw, blk_da)
 * -> BPIPE_STEP_{BLOCK_ENCODED,CHANNEL_CLOSED} | <0 err. */
FN_BEGIN mako_bpipe_step_accept
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* ch_idx */
    mov     x21, x2                             /* ch_ptr */
    mov     x22, x3                             /* cursor */
    mov     x23, x4                             /* blk_raw */
    mov     x24, x5                             /* blk_da */
    mov     x0, x21
    mov     x1, #BPIPC_RAW_BYTES
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, x23
    mov     x0, x21
    mov     x1, #BPIPC_RAW_BYTES
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #BPIPC_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    adds    x2, x0, x24
    mov     x3, #-1
    csel    x2, x3, x2, cs
    mov     x0, x21
    mov     x1, #BPIPC_DA_BACKLOG
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x21
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    add     x2, x22, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_SHADOW_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bshd_add_block)
    mov     x0, x25
    bl      SYM(mako_bshd_should_close)
    cbz     x0, .Lbsa_enc
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BPIPE_CLOSE_SOFT_TARGET
    bl      SYM(mako_bpipe_close_chan)
    cmp     x0, #0
    b.lt    .Lbsa_ret
    mov     x0, #BPIPE_STEP_CHANNEL_CLOSED
    b       .Lbsa_ret
.Lbsa_enc:
    mov     x0, #BPIPE_STEP_BLOCK_ENCODED
.Lbsa_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_step_accept

/* i64 mako_bpipe_step_reject(p, ch_idx, ch_ptr)
 * -> BPIPE_STEP_CHANNEL_CLOSED | MAKO_ERR_BOUNDS | <0 err. */
FN_BEGIN mako_bpipe_step_reject
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* ch_idx */
    mov     x21, x2                             /* ch_ptr */
    mov     x0, x21
    mov     x1, #BPIPC_BLK_START
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x21
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x22
    b.hi    .Lbsr_close
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_METRICS_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbsr_bnds
    mov     x1, #BPIPE_CLOSE_DISCARD
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bmet_record_channel_closed)
.Lbsr_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lbsr_ret
.Lbsr_close:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BPIPE_CLOSE_PROTOCOL_LIMIT
    bl      SYM(mako_bpipe_close_chan)
    cmp     x0, #0
    b.lt    .Lbsr_ret
    mov     x0, #BPIPE_STEP_CHANNEL_CLOSED
.Lbsr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bpipe_step_reject

/* i64 mako_bpipe_ensure_open_chan(BatchPipelineState *p, u64 cursor) -> ch_idx | FULL. */
FN_BEGIN mako_bpipe_ensure_open_chan
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x0, x1, x0, hi
    cbz     x0, .Lbeo_open
    sub     x21, x0, #1
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_STATUS
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_CH_OPEN
    b.ne    .Lbeo_open
    mov     x0, x21
    b       .Lbeo_ret
.Lbeo_open:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_open_chan)
.Lbeo_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bpipe_ensure_open_chan

/* i64 mako_bpipe_step(BatchPipelineState *p)
 * -> BPIPE_STEP_{IDLE,BLOCK_ENCODED,CHANNEL_CLOSED} | MAKO_ERR_BOUNDS | MAKO_ERR_FULL. */
FN_BEGIN mako_bpipe_step
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    bl      SYM(mako_bpipe_check_timeout)
    cmp     x0, #0
    b.lt    .Lbsp_ret
    cbnz    x0, .Lbsp_closed
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                             /* cursor */
    mov     x0, x19
    mov     x1, #BPIPE_BLK_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    b.hs    .Lbsp_idle
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_ensure_open_chan)
    cmp     x0, #0
    b.lt    .Lbsp_ret
    mov     x21, x0
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x22, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_block_ptr)
    mov     x23, x0                             /* blk_ptr */
    mov     x1, #BPIPB_RAW_BYTES
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                             /* blk_raw */
    mov     x0, x23
    mov     x1, #BPIPB_EST_DA_BYTES
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                             /* blk_da */
    mov     x0, x19
    mov     x1, #BPIPE_MAX_RLP
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                             /* max_rlp */
    mov     x0, x22
    mov     x1, #BPIPC_RAW_BYTES
    bl      SYM(mako_channel_load_u64)
    cmp     x24, x26
    b.hi    .Lbsp_reject
    sub     x1, x26, x24
    cmp     x0, x1
    b.hi    .Lbsp_reject
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x20
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_bpipe_step_accept)
    b       .Lbsp_ret
.Lbsp_reject:
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bpipe_step_reject)
    b       .Lbsp_ret
.Lbsp_closed:
    mov     x0, #BPIPE_STEP_CHANNEL_CLOSED
    b       .Lbsp_ret
.Lbsp_idle:
    mov     x0, #BPIPE_STEP_IDLE
.Lbsp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_step

/* i64 mako_bpipe_flush(BatchPipelineState *p) -> MAKO_OK | MAKO_ERR_FULL. */
FN_BEGIN mako_bpipe_flush
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbpf_ok
    sub     x1, x0, #1
    mov     x0, x19
    mov     x2, #BPIPE_CLOSE_FLUSH
    bl      SYM(mako_bpipe_close_chan)
    b       .Lbpf_ret
.Lbpf_ok:
    mov     x0, #MAKO_OK
.Lbpf_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bpipe_flush

/* ========================================================================= *
 * Submission leasing, confirmation, requeue, & timeout replay               *
 * ========================================================================= */

/* u64 mako_bpipe_next_submission(BatchPipelineState *p, u64 *out_ids6, u64 *out_sub_id)
 * -> leased artifact count (0..6). */
FN_BEGIN mako_bpipe_next_submission
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BPIPE_MAX_BLOBS
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x22
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_blease_lease)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bpipe_next_submission

/* u64 mako_bpipe_requeue(BatchPipelineState *p, u64 sub_id) -> requeued frame count. */
FN_BEGIN mako_bpipe_requeue
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x19
    bl      SYM(mako_blease_requeue_sub)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bpipe_requeue

/* void mako_bpipe_confirm_chan(p, ledger, ch_ptr, tag, l1_block). */
FN_BEGIN mako_bpipe_confirm_chan
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* ledger */
    mov     x21, x2                             /* ch_ptr */
    mov     x22, x3                             /* tag */
    mov     x23, x4                             /* l1_block */
    mov     x0, x21
    mov     x1, #BPIPC_FIRST_CONF_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #-1
    b.eq    .Lbcc1_sf
    cmp     x23, x0
    b.hs    .Lbcc1_cl
.Lbcc1_sf:
    mov     x0, x21
    mov     x1, #BPIPC_FIRST_CONF_L1
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
.Lbcc1_cl:
    mov     x0, x21
    mov     x1, #BPIPC_LAST_CONF_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #-1
    b.eq    .Lbcc1_sl
    cmp     x23, x0
    b.ls    .Lbcc1_cf
.Lbcc1_sl:
    mov     x0, x21
    mov     x1, #BPIPC_LAST_CONF_L1
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
.Lbcc1_cf:
    mov     x0, x21
    mov     x1, #BPIPC_FLAGS
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    tst     x24, #BPIPC_FLAG_RELEASED
    b.eq    .Lbcc1_ret
    tst     x24, #BPIPC_FLAG_FULLY_CONF
    b.ne    .Lbcc1_ret
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_blease_all_confirmed_for)
    cbz     x0, .Lbcc1_ret
    orr     x2, x24, #BPIPC_FLAG_FULLY_CONF
    mov     x0, x21
    mov     x1, #BPIPC_FLAGS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_FULLY_CONF_CNT
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #BPIPE_FULLY_CONF_CNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_METRICS_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbcc1_ret
    mov     x1, #0
    mov     x2, #0
    mov     x3, #1
    mov     x4, #0
    bl      SYM(mako_bmet_record_channel_io)
.Lbcc1_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_confirm_chan

/* u64 mako_bpipe_confirm(BatchPipelineState *p, u64 sub_id, u64 l1_block)
 * -> newly confirmed artifact count; updates per-channel inclusion window & full-conf flag. */
FN_BEGIN mako_bpipe_confirm
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* sub_id */
    mov     x21, x2                             /* l1_block */
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* ledger */
    mov     x1, x20
    bl      SYM(mako_blease_confirm_sub)
    mov     x23, x0                             /* n_conf */
    cbz     x23, .Lbcf_done
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x24, x1, x0, hi                     /* ch_len <= 8 */
    mov     x25, #0                             /* i = 0 */
.Lbcf_lp:
    cmp     x25, x24
    b.hs    .Lbcf_done
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x26, x0                             /* ch_ptr */
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x27, x0                             /* tag */
    mov     x0, x22
    mov     x1, x20
    mov     x2, x27
    bl      SYM(mako_bpipe_ledger_has_sub_chan)
    cbz     x0, .Lbcf_next
    mov     x0, x19
    mov     x1, x22
    mov     x2, x26
    mov     x3, x27
    mov     x4, x21
    bl      SYM(mako_bpipe_confirm_chan)
.Lbcf_next:
    add     x25, x25, #1
    b       .Lbcf_lp
.Lbcf_done:
    mov     x0, x23
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bpipe_confirm

/* u64 mako_bpipe_find_replay_idx(BatchPipelineState *p, u64 expired_idx) -> replay_idx.
 * Expands replay backward across contiguous channels sharing an atomic submission. */
FN_BEGIN mako_bpipe_find_replay_idx
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* replay_idx */
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x21, x1, x0, hi                     /* ch_len <= 8 */
    cmp     x20, x21
    csel    x20, x21, x20, hi
    mov     x0, x19
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* ledger */
.Lbfr_back:
    cbz     x20, .Lbfr_done
    sub     x1, x20, #1
    mov     x0, x19
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                             /* prev_tag */
    mov     x24, x20                            /* j = replay_idx */
.Lbfr_scan:
    cmp     x24, x21
    b.hs    .Lbfr_done
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_bpipe_chans_share_sub)
    cbnz    x0, .Lbfr_expand
    add     x24, x24, #1
    b       .Lbfr_scan
.Lbfr_expand:
    sub     x20, x20, #1
    b       .Lbfr_back
.Lbfr_done:
    mov     x0, x20
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_find_replay_idx

/* i64 mako_bpipe_invalidate_from(BatchPipelineState *p, u64 expired_idx) -> MAKO_OK. */
FN_BEGIN mako_bpipe_invalidate_from
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* expired_idx */
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x21, x1, x0, hi                     /* ch_len */
    cmp     x20, x21
    b.hs    .Lbiv_ok

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_find_replay_idx)
    mov     x20, x0                             /* replay_idx < ch_len */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_BLK_START
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* replay_from */

    mov     x0, x19
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                             /* ledger */
    mov     x24, x20
.Lbiv_lp:
    cmp     x24, x21
    b.hs    .Lbiv_trunc
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x23
    bl      SYM(mako_blease_prune_channel)
    add     x24, x24, #1
    b       .Lbiv_lp
.Lbiv_trunc:
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    bl      SYM(mako_channel_load_u64)
    cmp     x22, x0
    csel    x2, x22, x0, lo
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_SHADOW_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_bshd_record_actual)
    mov     x0, x19
    mov     x1, #BPIPE_REPLAY_CNT
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #BPIPE_REPLAY_CNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_METRICS_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbiv_ok
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #1
    bl      SYM(mako_bmet_record_channel_io)
.Lbiv_ok:
    mov     x0, #MAKO_OK
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_invalidate_from

/* i64 mako_bpipe_advance_l1_head(BatchPipelineState *p, u64 l1_block) -> MAKO_OK. */
FN_BEGIN mako_bpipe_advance_l1_head
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* l1_block */

    mov     x1, #BPIPE_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    b.ls    .Lbal_chk_exp
    mov     x0, x19
    mov     x1, #BPIPE_L1_HEAD
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    bl      SYM(mako_bpipe_check_timeout)

.Lbal_chk_exp:
    mov     x0, x19
    mov     x1, #BPIPE_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                             /* current l1_head */
    mov     x0, x19
    mov     x1, #BPIPE_CONF_TIMEOUT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                             /* conf_timeout */
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x22, x1, x0, hi                     /* ch_len <= 8 */
    mov     x23, #0                             /* i = 0 */
.Lbal_lp:
    cmp     x23, x22
    b.hs    .Lbal_done
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x24, x0                             /* ch_ptr */
    mov     x1, #BPIPC_FIRST_CONF_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #-1
    b.eq    .Lbal_next
    mov     x25, x0                             /* first */
    mov     x0, x24
    mov     x1, #BPIPC_LAST_CONF_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x25
    sub     x1, x0, x25
    csel    x1, x1, xzr, hi                     /* inclusion_span */
    cmp     x1, x21
    b.hi    .Lbal_expire
    mov     x0, x24
    mov     x1, #BPIPC_FLAGS
    bl      SYM(mako_channel_load_u64)
    tst     x0, #BPIPC_FLAG_FULLY_CONF
    b.ne    .Lbal_next
    adds    x26, x25, x21
    mov     x2, #-1
    csel    x26, x2, x26, cs
    cmp     x20, x26
    b.hi    .Lbal_expire
.Lbal_next:
    add     x23, x23, #1
    b       .Lbal_lp
.Lbal_expire:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bpipe_invalidate_from)
.Lbal_done:
    mov     x0, #MAKO_OK
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_advance_l1_head

/* ========================================================================= *
 * Derivation reconciliation, safe-head pruning, & DA backlog accounting     *
 * ========================================================================= */

/* void mako_bpipe_rebase_chans(BatchPipelineState *p, u64 prune_cnt).
 * Rebases blk_start/blk_end of all active channels by saturating subtraction. */
FN_BEGIN mako_bpipe_rebase_chans
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1                             /* prune_cnt */
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x21, x1, x0, hi
    mov     x22, #0
.Lbrc_lp:
    cmp     x22, x21
    b.hs    .Lbrc_done
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x23, x0
    mov     x1, #BPIPC_BLK_START
    bl      SYM(mako_channel_load_u64)
    subs    x2, x0, x20
    csel    x2, x2, xzr, hs
    mov     x0, x23
    mov     x1, #BPIPC_BLK_START
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_load_u64)
    subs    x2, x0, x20
    csel    x2, x2, xzr, hs
    mov     x0, x23
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_store_u64)
    add     x22, x22, #1
    b       .Lbrc_lp
.Lbrc_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bpipe_rebase_chans

/* void mako_bpipe_prune_chans(BatchPipelineState *p, u64 prune_cnt).
 * Drops channels with blk_end <= prune_cnt and prunes them from the ledger. */
FN_BEGIN mako_bpipe_prune_chans
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* prune_cnt */
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x21, x1, x0, hi                     /* ch_len */
    mov     x0, x19
    mov     x1, #BPIPE_LEDGER_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* ledger */
    mov     x23, #0                             /* drop_cnt */
.Lbpc_lp:
    cmp     x23, x21
    b.hs    .Lbpc_done
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x20
    b.hi    .Lbpc_done
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x1, #BPIPC_TAG
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_blease_prune_channel)
    add     x23, x23, #1
    b       .Lbpc_lp
.Lbpc_done:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bpipe_shift_chans)
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bpipe_prune_chans

/* void mako_bpipe_drain_blocks(BatchPipelineState *p, u64 blk_len, u64 prune_cnt,
 *                              const u8 *safe_hash32). */
FN_BEGIN mako_bpipe_drain_blocks
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                             /* p */
    sub     x20, x1, x2                         /* new_len */
    mov     x21, x2                             /* prune_cnt */
    mov     x22, x3                             /* safe_hash32 */
    mov     x1, #BPIPE_BLK_HEAD
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, x21
    and     x2, x2, #BPIPE_BLK_MASK
    mov     x0, x19
    mov     x1, #BPIPE_BLK_HEAD
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_LEN
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    bl      SYM(mako_channel_load_u64)
    subs    x2, x0, x21
    csel    x2, x2, xzr, hs
    mov     x0, x19
    mov     x1, #BPIPE_BLK_CURSOR
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_rebase_chans)
    mov     x0, x19
    mov     x1, #BPIPE_PRUNED_BLKS
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, x21
    mov     x0, x19
    mov     x1, #BPIPE_PRUNED_BLKS
    bl      SYM(mako_channel_store_u64)
    cbnz    x20, .Lbdb1_ret
    add     x0, x19, #BPIPE_TIP_HASH
    mov     x1, x22
    bl      SYM(mako_bpipe_copy32)
    mov     x0, x19
    mov     x1, #BPIPE_HAS_TIP
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
.Lbdb1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bpipe_drain_blocks

/* u64 mako_bpipe_prune_safe(BatchPipelineState *p, u64 safe_num, const u8 *safe_hash32)
 * -> 1 if consistent (and pruned), 0 on SafeHeadMismatch. */
FN_BEGIN mako_bpipe_prune_safe
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* safe_num */
    mov     x21, x2                             /* safe_hash32 */
    mov     x1, #BPIPE_BLK_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* blk_len */
    cbnz    x22, .Lbps_nonempty
    add     x0, x19, #BPIPE_TIP_HASH
    mov     x1, x21
    bl      SYM(mako_bpipe_copy32)
    mov     x0, x19
    mov     x1, #BPIPE_HAS_TIP
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    b       .Lbps_ok
.Lbps_nonempty:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_bpipe_block_ptr)
    mov     x23, x0                             /* oldest */
    mov     x1, #BPIPB_NUMBER
    bl      SYM(mako_channel_load_u64)
    adds    x1, x20, #1
    b.cs    .Lbps_fail
    cmp     x1, x0
    b.lo    .Lbps_fail
    sub     x24, x1, x0                         /* prune_cnt */
    cmp     x24, x22
    b.hi    .Lbps_fail
    cbnz    x24, .Lbps_chk_blk
    add     x0, x23, #BPIPB_PARENT_HASH
    mov     x1, x21
    bl      SYM(mako_bpipe_eq32)
    b       .Lbps_ret
.Lbps_chk_blk:
    mov     x0, x19
    sub     x1, x24, #1
    bl      SYM(mako_bpipe_block_ptr)
    add     x0, x0, #BPIPB_HASH
    mov     x1, x21
    bl      SYM(mako_bpipe_eq32)
    cbz     x0, .Lbps_fail
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_bpipe_prune_chans)
    mov     x0, x19
    mov     x1, x22
    mov     x2, x24
    mov     x3, x21
    bl      SYM(mako_bpipe_drain_blocks)
.Lbps_ok:
    mov     x0, #1
    b       .Lbps_ret
.Lbps_fail:
    mov     x0, #0
.Lbps_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_prune_safe

/* u64 mako_bpipe_reconcile(BatchPipelineState *p, u64 safe_num, const u8 *safe_hash32,
 *                          u64 current_l1) -> BPIPE_RECON_*. */
FN_BEGIN mako_bpipe_reconcile
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                             /* p */
    mov     x20, x1                             /* safe_num */
    mov     x21, x3                             /* current_l1 */

    bl      SYM(mako_bpipe_prune_safe)
    cbz     x0, .Lbpr_mismatch

    /* Check is_derivation_stalled across active channels */
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x22, x1, x0, hi
    mov     x0, x19
    mov     x1, #BPIPE_BLK_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                             /* blk_len */
    mov     x24, #0                             /* i = 0 */
.Lbpr_lp:
    cmp     x24, x22
    b.hs    .Lbpr_ok
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x25, x0                             /* ch_ptr */
    mov     x1, #BPIPC_FLAGS
    bl      SYM(mako_channel_load_u64)
    tst     x0, #BPIPC_FLAG_FULLY_CONF
    b.eq    .Lbpr_next
    mov     x0, x25
    mov     x1, #BPIPC_LAST_CONF_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #-1
    b.eq    .Lbpr_next
    cmp     x21, x0
    b.ls    .Lbpr_next
    mov     x0, x25
    mov     x1, #BPIPC_BLK_END
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbpr_next
    sub     x26, x0, #1
    cmp     x26, x23
    b.hs    .Lbpr_next
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_bpipe_block_ptr)
    mov     x1, #BPIPB_NUMBER
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    b.lo    .Lbpr_stalled
.Lbpr_next:
    add     x24, x24, #1
    b       .Lbpr_lp
.Lbpr_ok:
    mov     x0, #BPIPE_RECON_CONSISTENT
    b       .Lbpr_ret
.Lbpr_mismatch:
    mov     x0, #BPIPE_RECON_SAFE_MISMATCH
    b       .Lbpr_ret
.Lbpr_stalled:
    mov     x0, #BPIPE_RECON_STALLED_CHANNEL
.Lbpr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bpipe_reconcile

/* u64 mako_bpipe_da_backlog_bytes(const BatchPipelineState *p) -> saturating sum of
 * unencoded queued blocks + unconfirmed channels' DA backlog bytes. */
FN_BEGIN mako_bpipe_da_backlog_bytes
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                             /* p */
    mov     x20, #0                             /* total */

    mov     x1, #BPIPE_BLK_CURSOR
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                             /* i = blk_cursor */
    mov     x0, x19
    mov     x1, #BPIPE_BLK_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_BLOCKS
    mov     x1, #BPIPE_MAX_BLOCKS
    csel    x22, x1, x0, hi                     /* blk_len <= 64 */
.Lbdb_blk_lp:
    cmp     x21, x22
    b.hs    .Lbdb_ch
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_block_ptr)
    mov     x1, #BPIPB_EST_DA_BYTES
    bl      SYM(mako_channel_load_u64)
    adds    x20, x20, x0
    mov     x2, #-1
    csel    x20, x2, x20, cs
    add     x21, x21, #1
    b       .Lbdb_blk_lp

.Lbdb_ch:
    mov     x0, x19
    mov     x1, #BPIPE_CH_LEN
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BPIPE_MAX_CHANNELS
    mov     x1, #BPIPE_MAX_CHANNELS
    csel    x22, x1, x0, hi                     /* ch_len <= 8 */
    mov     x21, #0                             /* i = 0 */
.Lbdb_ch_lp:
    cmp     x21, x22
    b.hs    .Lbdb_done
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bpipe_chan_ptr)
    mov     x23, x0
    mov     x1, #BPIPC_FLAGS
    bl      SYM(mako_channel_load_u64)
    tst     x0, #BPIPC_FLAG_FULLY_CONF
    b.ne    .Lbdb_ch_next
    mov     x0, x23
    mov     x1, #BPIPC_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    adds    x20, x20, x0
    mov     x2, #-1
    csel    x20, x2, x20, cs
.Lbdb_ch_next:
    add     x21, x21, #1
    b       .Lbdb_ch_lp
.Lbdb_done:
    mov     x0, x20
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bpipe_da_backlog_bytes
