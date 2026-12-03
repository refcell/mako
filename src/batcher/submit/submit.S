/* Batcher L1 submission state machine over IoVtable in pure AArch64 assembly.
 *
 * Tracks up to 16 bounded L1 tx slots with zero heap allocation:
 *   - Enqueue calldata/blob payloads into FREE slots
 *   - Broadcast via mako_io_net_send & timestamp via mako_io_clock_ns
 *   - Confirm receipts & monotonically advance L2 safe head (or requeue on revert)
 *   - Detect stalled pending txs & apply +12.5% EIP-1559 replacement fee bump (capped)
 *   - Requeue orphaned CONFIRMED slots on L1 reorg & recompute safe head
 *   - Garbage-collect finalized slots back to FREE
 *
 * Exports:
 *   u64 mako_submit_bump_fee(u64 cur_fee, u64 cap) -> bumped_fee (<= cap)
 *   u64 mako_submit_is_stalled(u64 now_ns, u64 sent_ns, u64 stall_ns) -> 0|1
 *   u64 mako_submit_slot_offset(u64 slot_idx) -> byte offset in BatcherSubmitter
 *   i64 mako_submit_init(sub, vt, handle, max_pending, stall_ns, base_gas, base_blob, cap)
 *   i64 mako_submit_enqueue(sub, da_type, payload, payload_len, l2_end) -> slot_idx | err
 *   i64 mako_submit_send_slot(sub, slot_idx) -> sent_bytes | err
 *   i64 mako_submit_on_receipt(sub, slot_idx, status, incl_l1) -> safe_l2 | 0 | err
 *   i64 mako_submit_bump_if_stalled(sub, slot_idx) -> 1(bumped) | 0(ok) | err
 *   u64 mako_submit_on_l1_reorg(sub, new_l1_head) -> requeued_count
 *   u64 mako_submit_gc_finalized(sub, finalized_l1) -> freed_count
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "submit.inc"

/* u64 mako_submit_bump_fee(u64 cur_fee, u64 cap) -> min(cap, cur + max(1, cur>>3)).
 * Branchless +12.5% replacement fee bump (exceeds 10% geth threshold), saturating & capped. */
FN_BEGIN mako_submit_bump_fee
    cmp     x0, x1
    b.hs    .Lsbf_cap
    lsr     x2, x0, #3
    mov     x3, #1
    cmp     x2, #0
    csel    x2, x3, x2, eq
    adds    x4, x0, x2
    b.cs    .Lsbf_cap
    cmp     x4, x1
    csel    x0, x1, x4, hi
    ret
.Lsbf_cap:
    mov     x0, x1
    ret
FN_END mako_submit_bump_fee

/* u64 mako_submit_is_stalled(u64 now_ns, u64 sent_ns, u64 stall_ns) -> 0|1. */
FN_BEGIN mako_submit_is_stalled
    cbz     x2, .Lsis_no
    cmp     x0, x1
    b.lo    .Lsis_no
    sub     x3, x0, x1
    cmp     x3, x2
    cset    x0, hs
    ret
.Lsis_no:
    mov     x0, #0
    ret
FN_END mako_submit_is_stalled

/* u64 mako_submit_slot_offset(u64 slot_idx) -> SUB_SLOTS_OFF + slot_idx * 96. */
FN_BEGIN mako_submit_slot_offset
    lsl     x1, x0, #6
    add     x1, x1, x0, lsl #5
    add     x0, x1, #SUB_SLOTS_OFF
    ret
FN_END mako_submit_slot_offset

/* i64 mako_submit_init(sub, vt, handle, max_pending, stall_ns, base_gas, base_blob, fee_cap). */
FN_BEGIN mako_submit_init
    cbz     x3, .Lsi_inv
    cmp     x3, #SUB_MAX_SLOTS
    b.hi    .Lsi_inv
    stp     x1, x2, [x0, #SUB_IO_VT]
    stp     x3, x4, [x0, #SUB_MAX_PENDING]
    str     x7, [x0, #SUB_FEE_CAP]
    str     xzr, [x0, #SUB_NEXT_ID]
    str     xzr, [x0, #SUB_NEXT_NONCE]
    stp     x5, x6, [x0, #SUB_BASE_GAS]
    stp     xzr, xzr, [x0, #SUB_L1_HEAD]
    stp     xzr, xzr, [x0, #SUB_PENDING_CNT]
    str     xzr, [x0, #SUB_TOTAL_REORGS]
    /* Zero all 16 x 96B slots (192 x u64 words) */
    add     x8, x0, #SUB_SLOTS_OFF
    mov     x9, #0
.Lsi_clr:
    cmp     x9, #1536
    b.hs    .Lsi_ok
    str     xzr, [x8, x9]
    add     x9, x9, #8
    b       .Lsi_clr
.Lsi_ok:
    mov     x0, #MAKO_OK
    ret
.Lsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_submit_init

/* void mako_submit_write_slot_meta(sub, slot_off, ptr, len, l2_end, da_type). Leaf helper. */
FN_BEGIN mako_submit_write_slot_meta
    add     x6, x0, x1
    stp     x2, x3, [x6, #SUB_TX_PAYLOAD_PTR]
    str     x4, [x6, #SUB_TX_L2_END]
    stp     xzr, x5, [x6, #SUB_TX_BUMPS]
    mov     x7, #SUB_STATE_QUEUED
    str     x7, [x6, #SUB_TX_STATE]
    ret
FN_END mako_submit_write_slot_meta

/* void mako_submit_bump_slot_fees(sub, slot_off). Bumps gas_price and blob_fee under cap. */
FN_BEGIN mako_submit_bump_slot_fees
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #SUB_FEE_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_GAS_PRICE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    bl      SYM(mako_submit_bump_fee)
    mov     x2, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_GAS_PRICE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_BLOB_FEE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    bl      SYM(mako_submit_bump_fee)
    mov     x2, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_BLOB_FEE
    bl      SYM(mako_channel_store_u64)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_submit_bump_slot_fees


/* i64 mako_submit_enqueue(sub, da_type, payload, payload_len, l2_end) -> slot_idx | err. */
FN_BEGIN mako_submit_enqueue
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cmp     x1, #1
    b.hi    .Lse_inv
    cbz     x3, .Lse_inv
    mov     x19, x0             /* sub */
    mov     x20, x1             /* da_type */
    mov     x21, x2             /* payload */
    mov     x22, x3             /* payload_len */
    mov     x23, x4             /* l2_end */
    mov     x24, #0             /* idx = 0..15 */
.Lse_scan:
    cmp     x24, #SUB_MAX_SLOTS
    b.hs    .Lse_full
    mov     x0, x24
    bl      SYM(mako_submit_slot_offset)
    mov     x25, x0             /* slot_off */
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lse_found
    add     x24, x24, #1
    b       .Lse_scan
.Lse_found:
    /* Assign monotonic id = next_id++ and initialize slot */
    mov     x0, x19
    mov     x1, #SUB_NEXT_ID
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    add     x2, x26, #1
    mov     x0, x19
    mov     x1, #SUB_NEXT_ID
    bl      SYM(mako_channel_store_u64)
    add     x1, x25, #SUB_TX_ID
    mov     x0, x19
    mov     x2, x26
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_BASE_GAS
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    add     x1, x25, #SUB_TX_GAS_PRICE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_BASE_BLOB
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    add     x1, x25, #SUB_TX_BLOB_FEE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x25
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x20
    bl      SYM(mako_submit_write_slot_meta)
    mov     x0, x24
    b       .Lse_ret
.Lse_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lse_ret
.Lse_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lse_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_submit_enqueue

/* i64 mako_submit_send_slot(BatcherSubmitter *sub, u64 slot_idx) -> sent_bytes | err.
 * Broadcasts a QUEUED slot over IoVtable net_send and transitions QUEUED -> PENDING. */
FN_BEGIN mako_submit_send_slot
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cmp     x1, #SUB_MAX_SLOTS
    b.hs    .Lss_inv
    mov     x19, x0             /* sub */
    mov     x0, x1
    bl      SYM(mako_submit_slot_offset)
    mov     x20, x0             /* slot_off */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #SUB_STATE_QUEUED
    b.ne    .Lss_inv
    mov     x0, x19
    mov     x1, #SUB_PENDING_CNT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0             /* pending_cnt */
    mov     x0, x19
    mov     x1, #SUB_MAX_PENDING
    bl      SYM(mako_channel_load_u64)
    cmp     x21, x0
    b.hs    .Lss_full
    /* Load vt, net_handle, payload_ptr, payload_len and send over IoVtable */
    mov     x0, x19
    mov     x1, #SUB_IO_VT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0             /* vt */
    mov     x0, x19
    mov     x1, #SUB_NET_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0             /* handle */
    mov     x0, x19
    add     x1, x20, #SUB_TX_PAYLOAD_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0             /* payload_ptr */
    mov     x0, x19
    add     x1, x20, #SUB_TX_PAYLOAD_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_io_net_send)
    cmp     x0, #0
    b.lt    .Lss_ret
    mov     x25, x0             /* sent_bytes */
    /* Record clock timestamp, assign nonce++, mark PENDING, pending_cnt++ */
    mov     x0, x22
    bl      SYM(mako_io_clock_ns)
    mov     x2, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_SENT_NS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_NEXT_NONCE
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    add     x2, x26, #1
    mov     x0, x19
    mov     x1, #SUB_NEXT_NONCE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_NONCE
    mov     x2, x26
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_PENDING_CNT
    add     x2, x21, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_STATE
    mov     x2, #SUB_STATE_PENDING
    bl      SYM(mako_channel_store_u64)
    mov     x0, x25
    b       .Lss_ret
.Lss_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lss_ret
.Lss_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lss_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_submit_send_slot

/* i64 mako_submit_on_receipt(sub, slot_idx, status, incl_l1) -> safe_l2 | 0 | err.
 * status==1: confirm & monotonically advance safe_l2_head; status==0: requeue + bump fee. */
FN_BEGIN mako_submit_on_receipt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x1, #SUB_MAX_SLOTS
    b.hs    .Lsr_inv
    mov     x19, x0             /* sub */
    mov     x21, x2             /* status */
    mov     x22, x3             /* incl_l1 */
    mov     x0, x1
    bl      SYM(mako_submit_slot_offset)
    mov     x20, x0             /* slot_off */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #SUB_STATE_PENDING
    b.ne    .Lsr_inv
    /* Decrement pending_cnt (clamped at 0) */
    mov     x0, x19
    mov     x1, #SUB_PENDING_CNT
    bl      SYM(mako_channel_load_u64)
    subs    x2, x0, #1
    csel    x2, x2, xzr, hs
    mov     x0, x19
    mov     x1, #SUB_PENDING_CNT
    bl      SYM(mako_channel_store_u64)
    cbz     x21, .Lsr_requeue
    /* Confirmed: store incl_l1, advance l1_head & safe_l2_head */
    mov     x0, x19
    add     x1, x20, #SUB_TX_INCL_L1
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_STATE
    mov     x2, #SUB_STATE_CONFIRMED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    cmp     x22, x0
    csel    x2, x22, x0, hi
    mov     x0, x19
    mov     x1, #SUB_L1_HEAD
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_L2_END
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0             /* slot.l2_end */
    mov     x0, x19
    mov     x1, #SUB_SAFE_L2_HEAD
    bl      SYM(mako_channel_load_u64)
    cmp     x23, x0
    csel    x24, x23, x0, hi    /* new safe_l2_head */
    mov     x0, x19
    mov     x1, #SUB_SAFE_L2_HEAD
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x24
    b       .Lsr_ret
.Lsr_requeue:
    mov     x0, x19
    add     x1, x20, #SUB_TX_GAS_PRICE
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #SUB_FEE_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x23
    bl      SYM(mako_submit_bump_fee)
    mov     x2, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_GAS_PRICE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_STATE
    mov     x2, #SUB_STATE_QUEUED
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Lsr_ret
.Lsr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_submit_on_receipt

/* i64 mako_submit_bump_if_stalled(BatcherSubmitter *sub, u64 slot_idx) -> 1|0|err.
 * Checks elapsed time via IoVtable clock; if stalled, bumps gas+blob fees and resends. */
FN_BEGIN mako_submit_bump_if_stalled
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cmp     x1, #SUB_MAX_SLOTS
    b.hs    .Lsbs_inv
    mov     x19, x0             /* sub */
    mov     x0, x1
    bl      SYM(mako_submit_slot_offset)
    mov     x20, x0             /* slot_off */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #SUB_STATE_PENDING
    b.ne    .Lsbs_inv
    mov     x0, x19
    mov     x1, #SUB_IO_VT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0             /* vt */
    bl      SYM(mako_io_clock_ns)
    mov     x22, x0             /* now_ns */
    mov     x0, x19
    add     x1, x20, #SUB_TX_SENT_NS
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0             /* sent_ns */
    mov     x0, x19
    mov     x1, #SUB_STALL_NS
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_submit_is_stalled)
    cbz     x0, .Lsbs_not
    /* Stalled: bump gas_price & blob_fee under fee_cap, resend over IoVtable */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_submit_bump_slot_fees)
    mov     x0, x19
    mov     x1, #SUB_NET_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_PAYLOAD_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x19
    add     x1, x20, #SUB_TX_PAYLOAD_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x21
    mov     x1, x25
    mov     x2, x26
    bl      SYM(mako_io_net_send)
    cmp     x0, #0
    b.lt    .Lsbs_ret
    mov     x0, x19
    add     x1, x20, #SUB_TX_SENT_NS
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x20, #SUB_TX_BUMPS
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    add     x1, x20, #SUB_TX_BUMPS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_TOTAL_BUMPS
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #SUB_TOTAL_BUMPS
    bl      SYM(mako_channel_store_u64)
    mov     x0, #1
    b       .Lsbs_ret
.Lsbs_not:
    mov     x0, #0
    b       .Lsbs_ret
.Lsbs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsbs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_submit_bump_if_stalled

/* u64 mako_submit_on_l1_reorg(BatcherSubmitter *sub, u64 new_l1_head) -> requeued_count.
 * Requeues any CONFIRMED slot with incl_l1 > new_l1_head and recomputes safe_l2_head. */
FN_BEGIN mako_submit_on_l1_reorg
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0             /* sub */
    mov     x20, x1             /* new_l1_head */
    mov     x1, #SUB_L1_HEAD
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x21, #0             /* idx = 0..15 */
    mov     x22, #0             /* requeued */
    mov     x23, #0             /* surviving max safe_l2 */
.Lsrg_loop:
    cmp     x21, #SUB_MAX_SLOTS
    b.hs    .Lsrg_done
    mov     x0, x21
    bl      SYM(mako_submit_slot_offset)
    mov     x24, x0             /* slot_off */
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #SUB_STATE_CONFIRMED
    b.ne    .Lsrg_next
    mov     x0, x19
    add     x1, x24, #SUB_TX_INCL_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x20
    b.ls    .Lsrg_keep
    /* Orphaned by L1 reorg: requeue! */
    mov     x0, x19
    add     x1, x24, #SUB_TX_INCL_L1
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    add     x1, x24, #SUB_TX_STATE
    mov     x2, #SUB_STATE_QUEUED
    bl      SYM(mako_channel_store_u64)
    add     x22, x22, #1
    b       .Lsrg_next
.Lsrg_keep:
    mov     x0, x19
    add     x1, x24, #SUB_TX_L2_END
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x23
    csel    x23, x0, x23, hi
.Lsrg_next:
    add     x21, x21, #1
    b       .Lsrg_loop
.Lsrg_done:
    cbz     x22, .Lsrg_ret
    mov     x0, x19
    mov     x1, #SUB_SAFE_L2_HEAD
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #SUB_TOTAL_REORGS
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, x22
    mov     x0, x19
    mov     x1, #SUB_TOTAL_REORGS
    bl      SYM(mako_channel_store_u64)
.Lsrg_ret:
    mov     x0, x22
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_submit_on_l1_reorg

/* u64 mako_submit_gc_finalized(BatcherSubmitter *sub, u64 finalized_l1) -> freed_count.
 * Reclaims CONFIRMED slots with incl_l1 <= finalized_l1 back to FREE. */
FN_BEGIN mako_submit_gc_finalized
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0             /* sub */
    mov     x20, x1             /* finalized_l1 */
    mov     x21, #0             /* idx = 0..15 */
    mov     x22, #0             /* freed */
.Lsgc_loop:
    cmp     x21, #SUB_MAX_SLOTS
    b.hs    .Lsgc_done
    mov     x0, x21
    bl      SYM(mako_submit_slot_offset)
    mov     x23, x0
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #SUB_STATE_CONFIRMED
    b.ne    .Lsgc_next
    mov     x0, x19
    add     x1, x23, #SUB_TX_INCL_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x20
    b.hi    .Lsgc_next
    mov     x0, x19
    add     x1, x23, #SUB_TX_STATE
    mov     x2, #SUB_STATE_FREE
    bl      SYM(mako_channel_store_u64)
    add     x22, x22, #1
.Lsgc_next:
    add     x21, x21, #1
    b       .Lsgc_loop
.Lsgc_done:
    mov     x0, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_submit_gc_finalized
