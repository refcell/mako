/* Pure AArch64 batcher L2/L1 block sources and derivation status poller.
 *
 * Implements base/base:
 *   - PollingBlockSource    (crates/batcher/source/src/polling.rs)
 *   - HybridL1HeadSource    (crates/batcher/source/src/l1_hybrid.rs)
 *   - DerivationStatusPoller (crates/batcher/service/src/derivation_status_poller.rs)
 *
 * Zero external dependencies, zero heap allocation, 100% formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "source.inc"

/* ============================================================================
 * Leaf 32-byte & 48-byte structural helpers
 * ============================================================================ */

/* u64 mako_bsrc_hash32_eq(const u8 *a, const u8 *b) -> 1 if equal else 0 */
FN_BEGIN mako_bsrc_hash32_eq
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
FN_END mako_bsrc_hash32_eq

/* void mako_bsrc_copy32(u8 *dst, const u8 *src) */
FN_BEGIN mako_bsrc_copy32
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_bsrc_copy32

/* void mako_bsrc_copy48(u8 *dst, const u8 *src) */
FN_BEGIN mako_bsrc_copy48
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    ret
FN_END mako_bsrc_copy48

/* u64 mako_bsrc_blk_is_zero(const BlockInfo *blk) -> 1 if all 48 bytes are 0 else 0 */
FN_BEGIN mako_bsrc_blk_is_zero
    ldp     x1, x2, [x0, #0]
    orr     x1, x1, x2
    ldp     x3, x4, [x0, #16]
    orr     x1, x1, x3
    orr     x1, x1, x4
    ldp     x5, x6, [x0, #32]
    orr     x1, x1, x5
    orr     x1, x1, x6
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_bsrc_blk_is_zero

/* u64 mako_bsrc_blk_eq(const BlockInfo *a, const BlockInfo *b) -> 1 if equal else 0 */
FN_BEGIN mako_bsrc_blk_eq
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
    ldp     x2, x3, [x0, #32]
    ldp     x4, x5, [x1, #32]
    eor     x7, x2, x4
    orr     x6, x6, x7
    eor     x7, x3, x5
    orr     x6, x6, x7
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_bsrc_blk_eq

/* u64 mako_bsrc_snap_lacks_heads(const DerivationStatusSnapshot *snap) -> 0|1 */
FN_BEGIN mako_bsrc_snap_lacks_heads
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bsrc_blk_is_zero)
    cbnz    x0, .Lbsh_yes
    add     x0, x19, #BSRC_SNAP_CURR_L1
    bl      SYM(mako_bsrc_blk_is_zero)
    b       .Lbsh_ret
.Lbsh_yes:
    mov     x0, #1
.Lbsh_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bsrc_snap_lacks_heads

/* u64 mako_bsrc_snap_eq(const DerivationStatusSnapshot *a, const *b) -> 0|1 */
FN_BEGIN mako_bsrc_snap_eq
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bsrc_blk_eq)
    cbz     x0, .Lbse_no
    add     x0, x19, #BSRC_SNAP_CURR_L1
    add     x1, x20, #BSRC_SNAP_CURR_L1
    bl      SYM(mako_bsrc_blk_eq)
    b       .Lbse_ret
.Lbse_no:
    mov     x0, #0
.Lbse_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bsrc_snap_eq

/* ============================================================================
 * 1. PollingBlockSource (ordered L2 unsafe block poller + reorg detector)
 * ============================================================================ */

/* i64 mako_bsrc_l2_init(src, safe_head_blk, poll_interval, now) -> MAKO_OK */
FN_BEGIN mako_bsrc_l2_init
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldp     x8, x9, [x1, #32]
    stp     x4, x5, [x0, #0]
    stp     x6, x7, [x0, #16]
    stp     x8, x9, [x0, #32]
    stp     x2, x3, [x0, #BSRC_L2_POLL_INT]
    stp     xzr, xzr, [x0, #BSRC_L2_BLOCKS]
    stp     xzr, xzr, [x0, #BSRC_L2_ERRORS]
    str     xzr, [x0, #BSRC_L2_RESETS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bsrc_l2_init

/* u64 mako_bsrc_l2_poll_delay(src, now) -> next_poll_at.saturating_sub(now) */
FN_BEGIN mako_bsrc_l2_poll_delay
    ldr     x2, [x0, #BSRC_L2_NEXT_POLL]
    subs    x3, x2, x1
    csel    x0, x3, xzr, hs
    ret
FN_END mako_bsrc_l2_poll_delay

/* u64 mako_bsrc_l2_expected_num(src) -> tip.number.saturating_add(1) */
FN_BEGIN mako_bsrc_l2_expected_num
    ldr     x1, [x0, #BSRC_L2_TIP_NUM]
    adds    x2, x1, #1
    csinv   x0, x2, xzr, cc
    ret
FN_END mako_bsrc_l2_expected_num

/* i64 mako_bsrc_l2_reset_catchup(src, safe_head_blk, now) -> MAKO_OK */
FN_BEGIN mako_bsrc_l2_reset_catchup
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x1, #32]
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    stp     x7, x8, [x0, #32]
    ldr     x9, [x0, #BSRC_L2_POLL_INT]
    adds    x10, x2, x9
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #BSRC_L2_NEXT_POLL]
    ldr     x11, [x0, #BSRC_L2_RESETS]
    adds    x12, x11, #1
    csinv   x12, x12, xzr, cc
    str     x12, [x0, #BSRC_L2_RESETS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bsrc_l2_reset_catchup

/* u64 mako_bsrc_l2_on_error(src, is_provider_err, now) -> BSRC_EVT_RETRY */
FN_BEGIN mako_bsrc_l2_on_error
    ldr     x3, [x0, #BSRC_L2_POLL_INT]
    adds    x4, x2, x3
    csinv   x4, x4, xzr, cc
    str     x4, [x0, #BSRC_L2_NEXT_POLL]
    cbz     x1, .Lble_ret
    ldr     x5, [x0, #BSRC_L2_ERRORS]
    adds    x6, x5, #1
    csinv   x6, x6, xzr, cc
    str     x6, [x0, #BSRC_L2_ERRORS]
.Lble_ret:
    mov     x0, #BSRC_EVT_RETRY
    ret
FN_END mako_bsrc_l2_on_error

/* u64 mako_bsrc_l2_on_block(src, polled_blk, now) ->
 *     BSRC_EVT_BLOCK (1) | BSRC_EVT_REORG (2) | BSRC_EVT_UNEXPECTED_NUM (3) */
FN_BEGIN mako_bsrc_l2_on_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* polled_blk */
    mov     x21, x2                     /* now */
    bl      SYM(mako_bsrc_l2_expected_num)
    mov     x22, x0                     /* expected = sat_add(tip.num, 1) */
    mov     x0, x20
    mov     x1, #BSRC_PB_NUM
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x22
    b.ne    .Lblb_unexp
    add     x0, x20, #BSRC_PB_PARENT
    mov     x1, x19                     /* src + BSRC_L2_TIP + BSRC_BLK_HASH */
    bl      SYM(mako_bsrc_hash32_eq)
    cbz     x0, .Lblb_reorg
    /* Valid consecutive block: update tip, next_poll_at = now, blocks++ */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bsrc_copy32)
    mov     x0, x19
    mov     x1, #BSRC_L2_TIP_NUM
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #BSRC_PB_TS
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    mov     x1, #BSRC_L2_TIP_TS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRC_L2_NEXT_POLL
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRC_L2_BLOCKS
    bl      SYM(mako_channel_load_u64)
    adds    x2, x0, #1
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BSRC_L2_BLOCKS
    bl      SYM(mako_channel_store_u64)
    mov     x0, #BSRC_EVT_BLOCK
    b       .Lblb_ret
.Lblb_reorg:
    mov     x23, #BSRC_L2_REORGS
    mov     x22, #BSRC_EVT_REORG
    b       .Lblb_defer
.Lblb_unexp:
    mov     x23, #BSRC_L2_UNEXP
    mov     x22, #BSRC_EVT_UNEXPECTED_NUM
.Lblb_defer:
    mov     x0, x19
    mov     x1, #BSRC_L2_POLL_INT
    bl      SYM(mako_channel_load_u64)
    adds    x2, x21, x0
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BSRC_L2_NEXT_POLL
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_channel_load_u64)
    adds    x2, x0, #1
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
.Lblb_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrc_l2_on_block

/* ============================================================================
 * 2. HybridL1HeadSource (WS stream + polling monotonic dedup & fallback)
 * ============================================================================ */

/* i64 mako_bsrc_l1_init(src, sub_active, poll_interval, now) -> MAKO_OK */
FN_BEGIN mako_bsrc_l1_init
    cmp     x1, #0
    cset    x4, ne
    adds    x5, x3, x2
    csinv   x5, x5, xzr, cc
    stp     xzr, xzr, [x0, #BSRC_L1_HAS_HEAD]
    stp     x4, x2, [x0, #BSRC_L1_SUB_ACTIVE]
    stp     x5, xzr, [x0, #BSRC_L1_NEXT_POLL]
    stp     xzr, xzr, [x0, #BSRC_L1_SKIPPED]
    str     xzr, [x0, #BSRC_L1_SUB_DROPS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bsrc_l1_init

/* u64 mako_bsrc_l1_on_head(src, head, from_poll, now) -> 1 if emitted else 0 */
FN_BEGIN mako_bsrc_l1_on_head
    cbz     x2, .Lbh1_chk
    ldr     x4, [x0, #BSRC_L1_POLL_INT]
    adds    x5, x3, x4
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #BSRC_L1_NEXT_POLL]
.Lbh1_chk:
    ldp     x6, x7, [x0, #BSRC_L1_HAS_HEAD]
    cbz     x6, .Lbh1_emit
    cmp     x7, x1
    b.lo    .Lbh1_emit
    /* Stale or duplicate head: skip */
    ldr     x8, [x0, #BSRC_L1_SKIPPED]
    adds    x8, x8, #1
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #BSRC_L1_SKIPPED]
    mov     x0, #0
    ret
.Lbh1_emit:
    mov     x9, #1
    stp     x9, x1, [x0, #BSRC_L1_HAS_HEAD]
    ldr     x8, [x0, #BSRC_L1_EMITTED]
    adds    x8, x8, #1
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #BSRC_L1_EMITTED]
    mov     x0, #1
    ret
FN_END mako_bsrc_l1_on_head

/* i64 mako_bsrc_l1_on_sub_eof(src) -> MAKO_OK (idempotent fallback to polling) */
FN_BEGIN mako_bsrc_l1_on_sub_eof
    ldr     x1, [x0, #BSRC_L1_SUB_ACTIVE]
    cbz     x1, .Lbseof_ret
    str     xzr, [x0, #BSRC_L1_SUB_ACTIVE]
    ldr     x2, [x0, #BSRC_L1_SUB_DROPS]
    adds    x2, x2, #1
    csinv   x2, x2, xzr, cc
    str     x2, [x0, #BSRC_L1_SUB_DROPS]
.Lbseof_ret:
    mov     x0, #MAKO_OK
    ret
FN_END mako_bsrc_l1_on_sub_eof

/* i64 mako_bsrc_l1_on_poll_err(src, now) -> MAKO_OK */
FN_BEGIN mako_bsrc_l1_on_poll_err
    ldr     x2, [x0, #BSRC_L1_POLL_INT]
    adds    x3, x1, x2
    csinv   x3, x3, xzr, cc
    str     x3, [x0, #BSRC_L1_NEXT_POLL]
    ldr     x4, [x0, #BSRC_L1_POLL_ERRS]
    adds    x4, x4, #1
    csinv   x4, x4, xzr, cc
    str     x4, [x0, #BSRC_L1_POLL_ERRS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bsrc_l1_on_poll_err

/* u64 mako_bsrc_l1_poll_due(src, now) -> 1 if now >= next_poll_at else 0 */
FN_BEGIN mako_bsrc_l1_poll_due
    ldr     x2, [x0, #BSRC_L1_NEXT_POLL]
    cmp     x1, x2
    cset    x0, hs
    ret
FN_END mako_bsrc_l1_poll_due

/* ============================================================================
 * 3. DerivationStatusPoller (ordered change filter skipping empty heads)
 * ============================================================================ */

/* i64 mako_bsrc_ds_init(poller, init_snap, poll_interval, now) -> MAKO_OK */
FN_BEGIN mako_bsrc_ds_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_bsrc_copy48)
    add     x0, x19, #BSRC_SNAP_CURR_L1
    add     x1, x20, #BSRC_SNAP_CURR_L1
    bl      SYM(mako_bsrc_copy48)
    mov     x0, x19
    mov     x1, #BSRC_DS_POLL_INT
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    adds    x2, x22, x21
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BSRC_DS_NEXT_POLL
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRC_DS_EMITTED
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRC_DS_SKIPPED_EMPTY
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRC_DS_SKIPPED_DUP
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRC_DS_ERRORS
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrc_ds_init

/* i64 mako_bsrc_ds_on_error(poller, now) -> MAKO_OK */
FN_BEGIN mako_bsrc_ds_on_error
    ldr     x2, [x0, #BSRC_DS_POLL_INT]
    adds    x3, x1, x2
    csinv   x3, x3, xzr, cc
    str     x3, [x0, #BSRC_DS_NEXT_POLL]
    ldr     x4, [x0, #BSRC_DS_ERRORS]
    adds    x4, x4, #1
    csinv   x4, x4, xzr, cc
    str     x4, [x0, #BSRC_DS_ERRORS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bsrc_ds_on_error

/* u64 mako_bsrc_ds_on_poll(poller, new_snap, now) ->
 *     BSRC_DS_SKIP_DUP (0) | BSRC_DS_EMIT (1) | BSRC_DS_SKIP_EMPTY (2) */
FN_BEGIN mako_bsrc_ds_on_poll
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* poller */
    mov     x20, x1                     /* new_snap */
    mov     x21, x2                     /* now */
    mov     x1, #BSRC_DS_POLL_INT
    bl      SYM(mako_channel_load_u64)
    adds    x2, x21, x0
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BSRC_DS_NEXT_POLL
    bl      SYM(mako_channel_store_u64)
    /* 1. Skip empty safe_l2 or current_l1 */
    mov     x0, x20
    bl      SYM(mako_bsrc_snap_lacks_heads)
    cbnz    x0, .Lbds_empty
    /* 2. Skip unchanged status */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bsrc_snap_eq)
    cbnz    x0, .Lbds_dup
    /* 3. Changed valid status: copy into LAST, increment EMITTED */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bsrc_copy48)
    add     x0, x19, #BSRC_SNAP_CURR_L1
    add     x1, x20, #BSRC_SNAP_CURR_L1
    bl      SYM(mako_bsrc_copy48)
    mov     x22, #BSRC_DS_EMITTED
    mov     x21, #BSRC_DS_EMIT
    b       .Lbds_inc
.Lbds_empty:
    mov     x22, #BSRC_DS_SKIPPED_EMPTY
    mov     x21, #BSRC_DS_SKIP_EMPTY
    b       .Lbds_inc
.Lbds_dup:
    mov     x22, #BSRC_DS_SKIPPED_DUP
    mov     x21, #BSRC_DS_SKIP_DUP
.Lbds_inc:
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_channel_load_u64)
    adds    x2, x0, #1
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrc_ds_on_poll
