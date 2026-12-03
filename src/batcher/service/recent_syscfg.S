/* Pure-AArch64 RecentTxs binary-search nonce locator, bounded confirmation ring,
 * and SystemConfig batcherHash() authorization & dynamic DA/gas parameter tracker.
 * Matches base/base crates/batcher/service/src/{recent_txs.rs,system_config.rs}.
 *
 * Exports:
 *   u64 mako_brtx_search_init(s, current_l1, depth, current_nonce) -> state
 *   u64 mako_brtx_next_probe_block(s, *out_block) -> 1|0
 *   u64 mako_brtx_on_nonce(s, probed_nonce) -> new_state
 *   i64 mako_brtx_ring_init(r) -> 0|MAKO_ERR_INVALID
 *   u64 mako_brtx_ring_push(r, nonce, l1_block, da_bytes, flags) -> count
 *   u64 mako_brtx_ring_evict_reorg(r, safe_l1_tip) -> evicted_count
 *   u64 mako_brtx_ring_latest_l1(r) -> max_l1|0
 *   u64 mako_bsyc_encode_batcher_hash_call(out4) -> 4
 *   i64 mako_bsyc_decode_batcher_hash(word32, addr20_out) -> 0|MAKO_ERR_INVALID
 *   u64 mako_bsyc_addr20_eq(a20, b20) -> 1|0
 *   void mako_bsyc_copy_addr20(dst20, src20)
 *   i64 mako_bsyc_init(cfg, signer20, gas_limit, max_da_tx, max_da_blk) -> 0|err
 *   i64 mako_bsyc_apply_batcher_hash(cfg, word32, l1_epoch) -> 0|1|MAKO_ERR_INVALID
 *   i64 mako_bsyc_apply_params(cfg, gas, da_tx, da_blk, base_s, blob_s, epoch) -> 0|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "service.inc"

/* u64 mako_brtx_search_init(s, current_l1, depth, current_nonce) -> initial state. */
FN_BEGIN mako_brtx_search_init
    mov     x4, #BRTX_MAX_DEPTH
    cmp     x2, x4
    csel    x2, x2, x4, ls              /* d = min(depth, 128) */
    subs    x5, x1, x2
    csel    x5, xzr, x5, lo             /* oldest = sat_sub(current_l1, d) */
    stp     x5, x1, [x0, #BRTX_OLDEST_L1]
    stp     x3, x5, [x0, #BRTX_CURRENT_NONCE]  /* current_nonce, low=oldest */
    str     x1, [x0, #BRTX_HIGH]
    str     xzr, [x0, #BRTX_PROBES]
    cmp     x5, x1
    b.eq    .Lbsi_none
    str     x1, [x0, #BRTX_RESULT_L1]
    mov     x6, #BRTX_ST_NEED_OLDEST
    str     x6, [x0, #BRTX_STATE]
    mov     x0, x6
    ret
.Lbsi_none:
    str     x5, [x0, #BRTX_RESULT_L1]
    mov     x6, #BRTX_ST_DONE_NO_RECENT
    str     x6, [x0, #BRTX_STATE]
    mov     x0, x6
    ret
FN_END mako_brtx_search_init

/* u64 mako_brtx_next_probe_block(s, *out_block) -> 1 if probe needed else 0. */
FN_BEGIN mako_brtx_next_probe_block
    ldr     x2, [x0, #BRTX_STATE]
    cbnz    x2, .Lbnp_not_oldest
    ldr     x3, [x0, #BRTX_OLDEST_L1]
    str     x3, [x1, #0]
    mov     x0, #1
    ret
.Lbnp_not_oldest:
    cmp     x2, #BRTX_ST_SEARCHING
    b.ne    .Lbnp_done
    ldp     x3, x4, [x0, #BRTX_LOW]     /* x3=low, x4=high */
    cmp     x3, x4
    b.hs    .Lbnp_converged
    sub     x5, x4, x3
    add     x5, x3, x5, lsr #1          /* mid = low + ((high - low) >> 1) */
    str     x5, [x1, #0]
    mov     x0, #1
    ret
.Lbnp_converged:
    str     x4, [x1, #0]
    mov     x0, #0
    ret
.Lbnp_done:
    ldr     x3, [x0, #BRTX_RESULT_L1]
    str     x3, [x1, #0]
    mov     x0, #0
    ret
FN_END mako_brtx_next_probe_block

/* u64 mako_brtx_on_nonce(s, probed_nonce) -> new BRTX_ST_* state. */
FN_BEGIN mako_brtx_on_nonce
    ldr     x2, [x0, #BRTX_STATE]
    cmp     x2, #BRTX_ST_DONE_FOUND
    b.hs    .Lbon_ret_cur
    ldr     x3, [x0, #BRTX_PROBES]
    mov     x7, #-1
    adds    x4, x3, #1
    csel    x4, x7, x4, cs
    str     x4, [x0, #BRTX_PROBES]
    ldr     x5, [x0, #BRTX_CURRENT_NONCE]
    cmp     x1, x5
    b.hi    .Lbon_inconsist
    cbnz    x2, .Lbon_searching
    /* BRTX_ST_NEED_OLDEST: */
    cmp     x1, x5
    b.eq    .Lbon_no_recent
    ldp     x3, x4, [x0, #BRTX_OLDEST_L1]  /* x3=oldest, x4=current_l1 */
    stp     x3, x4, [x0, #BRTX_LOW]
    mov     x6, #BRTX_ST_SEARCHING
    str     x6, [x0, #BRTX_STATE]
    mov     x0, x6
    ret
.Lbon_no_recent:
    ldr     x3, [x0, #BRTX_OLDEST_L1]
    str     x3, [x0, #BRTX_RESULT_L1]
    mov     x6, #BRTX_ST_DONE_NO_RECENT
    str     x6, [x0, #BRTX_STATE]
    mov     x0, x6
    ret
.Lbon_searching:
    ldp     x3, x4, [x0, #BRTX_LOW]     /* x3=low, x4=high */
    cmp     x3, x4
    b.hs    .Lbon_found
    sub     x6, x4, x3
    add     x6, x3, x6, lsr #1          /* mid = low + ((high - low) >> 1) */
    cmp     x1, x5
    b.lo    .Lbon_raise_low
    mov     x4, x6                      /* high = mid */
    b       .Lbon_chk_conv
.Lbon_raise_low:
    adds    x3, x6, #1
    csel    x3, x7, x3, cs              /* low = sat_add(mid, 1) */
.Lbon_chk_conv:
    stp     x3, x4, [x0, #BRTX_LOW]
    cmp     x3, x4
    b.hs    .Lbon_found
    mov     x0, #BRTX_ST_SEARCHING
    ret
.Lbon_found:
    str     x4, [x0, #BRTX_RESULT_L1]
    mov     x6, #BRTX_ST_DONE_FOUND
    str     x6, [x0, #BRTX_STATE]
    mov     x0, x6
    ret
.Lbon_inconsist:
    ldr     x3, [x0, #BRTX_CURRENT_L1]
    str     x3, [x0, #BRTX_RESULT_L1]
    mov     x6, #BRTX_ST_DONE_INCONSIST
    str     x6, [x0, #BRTX_STATE]
    mov     x0, x6
    ret
.Lbon_ret_cur:
    mov     x0, x2
    ret
FN_END mako_brtx_on_nonce

/* i64 mako_brtx_ring_init(r) -> 0 | MAKO_ERR_INVALID. */
FN_BEGIN mako_brtx_ring_init
    cbz     x0, .Lbri_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #BRTR_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
.Lbri_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brtx_ring_init

/* u64 mako_brtx_ring_push(r, nonce, l1_block, da_bytes, flags) -> new count (1..32). */
FN_BEGIN mako_brtx_ring_push
    ldp     x5, x6, [x0, #BRTR_HEAD]    /* x5=head, x6=count */
    and     x5, x5, #31
    mov     x7, #BRTR_CAP
    cmp     x6, x7
    csel    x6, x6, x7, ls              /* clamp count <= 32 */
    cmp     x6, #BRTR_CAP
    b.hs    .Lbrp_full
    add     x8, x5, x6
    and     x8, x8, #31                 /* slot = (head + count) & 31 */
    add     x6, x6, #1
    b       .Lbrp_write
.Lbrp_full:
    mov     x8, x5                      /* overwrite oldest slot = head */
    add     x5, x5, #1
    and     x5, x5, #31
.Lbrp_write:
    stp     x5, x6, [x0, #BRTR_HEAD]
    add     x9, x0, #BRTR_ENTRIES
    add     x9, x9, x8, lsl #5          /* &entries[slot] */
    stp     x1, x2, [x9, #BRTE_NONCE]
    stp     x3, x4, [x9, #BRTE_DA_BYTES]
    ldr     x10, [x0, #BRTR_MAX_L1]
    cmp     x2, x10
    csel    x10, x2, x10, hi
    str     x10, [x0, #BRTR_MAX_L1]
    ldr     x10, [x0, #BRTR_TOTAL_RECORDED]
    mov     x11, #-1
    adds    x10, x10, #1
    csel    x10, x11, x10, cs
    str     x10, [x0, #BRTR_TOTAL_RECORDED]
    mov     x0, x6
    ret
FN_END mako_brtx_ring_push

/* u64 mako_brtx_ring_evict_reorg(r, safe_l1_tip) -> evicted_count. */
FN_BEGIN mako_brtx_ring_evict_reorg
    ldp     x2, x3, [x0, #BRTR_HEAD]    /* x2=head, x3=count */
    and     x2, x2, #31
    mov     x4, #BRTR_CAP
    cmp     x3, x4
    csel    x3, x3, x4, ls
    mov     x5, #0                      /* evicted = 0 */
    mov     x6, #0                      /* new_max_l1 = 0 */
    add     x7, x0, #BRTR_ENTRIES
.Lbre_loop:
    cbz     x3, .Lbre_done
    sub     x8, x3, #1
    add     x8, x2, x8
    and     x8, x8, #31                 /* tail_slot = (head + count - 1) & 31 */
    add     x9, x7, x8, lsl #5
    ldr     x10, [x9, #BRTE_L1_BLOCK]
    cmp     x10, x1
    b.ls    .Lbre_keep
    sub     x3, x3, #1
    add     x5, x5, #1
    b       .Lbre_loop
.Lbre_keep:
    mov     x6, x10
.Lbre_done:
    str     x3, [x0, #BRTR_COUNT]
    str     x6, [x0, #BRTR_MAX_L1]
    mov     x0, x5
    ret
FN_END mako_brtx_ring_evict_reorg

/* u64 mako_brtx_ring_latest_l1(r) -> max_l1 or 0 if empty. */
FN_BEGIN mako_brtx_ring_latest_l1
    ldp     x1, x2, [x0, #BRTR_COUNT]   /* x1=count, x2=max_l1 */
    cmp     x1, #0
    csel    x0, xzr, x2, eq
    ret
FN_END mako_brtx_ring_latest_l1

/* u64 mako_bsyc_encode_batcher_hash_call(out4) -> 4 (selector 0xe81b2c6d). */
FN_BEGIN mako_bsyc_encode_batcher_hash_call
    mov     w1, #BSYC_SEL_B0
    strb    w1, [x0, #0]
    mov     w1, #BSYC_SEL_B1
    strb    w1, [x0, #1]
    mov     w1, #BSYC_SEL_B2
    strb    w1, [x0, #2]
    mov     w1, #BSYC_SEL_B3
    strb    w1, [x0, #3]
    mov     x0, #4
    ret
FN_END mako_bsyc_encode_batcher_hash_call

/* i64 mako_bsyc_decode_batcher_hash(word32, addr20_out) -> 0 | MAKO_ERR_INVALID.
 * Validates top 12 bytes are zero (canonical ABI bytes32 address) and copies [12..32). */
FN_BEGIN mako_bsyc_decode_batcher_hash
    ldr     x2, [x0, #0]
    ldr     w3, [x0, #8]
    orr     x2, x2, x3
    cbnz    x2, .Lbdh_inv
    ldr     x4, [x0, #12]
    ldr     x5, [x0, #20]
    ldr     w6, [x0, #28]
    str     x4, [x1, #0]
    str     x5, [x1, #8]
    str     w6, [x1, #16]
    mov     x0, #0
    ret
.Lbdh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsyc_decode_batcher_hash

/* u64 mako_bsyc_addr20_eq(a20, b20) -> 1 if equal else 0. */
FN_BEGIN mako_bsyc_addr20_eq
    ldr     x2, [x0, #0]
    ldr     x3, [x1, #0]
    eor     x4, x2, x3
    ldr     x2, [x0, #8]
    ldr     x3, [x1, #8]
    eor     x5, x2, x3
    orr     x4, x4, x5
    ldr     w2, [x0, #16]
    ldr     w3, [x1, #16]
    eor     w5, w2, w3
    orr     x4, x4, x5
    cmp     x4, #0
    cset    x0, eq
    ret
FN_END mako_bsyc_addr20_eq

/* void mako_bsyc_copy_addr20(dst20, src20). */
FN_BEGIN mako_bsyc_copy_addr20
    ldr     x2, [x1, #0]
    ldr     x3, [x1, #8]
    ldr     w4, [x1, #16]
    str     x2, [x0, #0]
    str     x3, [x0, #8]
    str     w4, [x0, #16]
    ret
FN_END mako_bsyc_copy_addr20

/* i64 mako_bsyc_init(cfg, signer20, gas_limit, max_da_tx, max_da_blk) -> 0|err. */
FN_BEGIN mako_bsyc_init
    cbz     x0, .Lbyi_inv
    cbz     x1, .Lbyi_inv
    cbz     x2, .Lbyi_inv
    cbz     x3, .Lbyi_ok_da
    cbz     x4, .Lbyi_ok_da
    cmp     x3, x4
    b.hi    .Lbyi_inv
.Lbyi_ok_da:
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
    mov     x1, #BSYC_SIZE
    bl      SYM(mako_batcher_memzero)
    add     x0, x19, #BSYC_BATCHER_ADDR
    mov     x1, x20
    bl      SYM(mako_bsyc_copy_addr20)
    add     x0, x19, #BSYC_SIGNER_ADDR
    mov     x1, x20
    bl      SYM(mako_bsyc_copy_addr20)
    mov     x0, x19
    mov     x1, #BSYC_GAS_LIMIT
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSYC_MAX_DA_TX_SIZE
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSYC_MAX_DA_BLOCK_SIZE
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSYC_AUTH_OK
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbyi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsyc_init

/* i64 mako_bsyc_apply_batcher_hash(cfg, word32, l1_epoch) -> 1(auth)|0(rotated)|err. */
FN_BEGIN mako_bsyc_apply_batcher_hash
    ldr     x3, [x1, #0]
    ldr     w4, [x1, #8]
    orr     x3, x3, x4
    cbnz    x3, .Lbah_inv
    ldr     x4, [x1, #12]               /* new_addr[0..8) */
    ldr     x5, [x1, #20]               /* new_addr[8..16) */
    ldr     w6, [x1, #28]               /* new_addr[16..20) */
    /* Compare against old BATCHER_ADDR to detect rotation */
    ldr     x7, [x0, #(BSYC_BATCHER_ADDR + 0)]
    ldr     x8, [x0, #(BSYC_BATCHER_ADDR + 8)]
    ldr     w9, [x0, #(BSYC_BATCHER_ADDR + 16)]
    eor     x10, x4, x7
    eor     x11, x5, x8
    orr     x10, x10, x11
    eor     w11, w6, w9
    orr     x10, x10, x11
    cbz     x10, .Lbah_chk_auth
    str     x4, [x0, #(BSYC_BATCHER_ADDR + 0)]
    str     x5, [x0, #(BSYC_BATCHER_ADDR + 8)]
    str     w6, [x0, #(BSYC_BATCHER_ADDR + 16)]
    ldr     x12, [x0, #BSYC_ROTATIONS]
    mov     x13, #-1
    adds    x12, x12, #1
    csel    x12, x13, x12, cs
    str     x12, [x0, #BSYC_ROTATIONS]
.Lbah_chk_auth:
    /* Compare new_addr against local SIGNER_ADDR */
    ldr     x7, [x0, #(BSYC_SIGNER_ADDR + 0)]
    ldr     x8, [x0, #(BSYC_SIGNER_ADDR + 8)]
    ldr     w9, [x0, #(BSYC_SIGNER_ADDR + 16)]
    eor     x10, x4, x7
    eor     x11, x5, x8
    orr     x10, x10, x11
    eor     w11, w6, w9
    orr     x10, x10, x11
    cmp     x10, #0
    cset    x14, eq                     /* auth_ok = (new_addr == signer) */
    str     x14, [x0, #BSYC_AUTH_OK]
    str     x2, [x0, #BSYC_L1_EPOCH]
    ldr     x12, [x0, #BSYC_UPDATES]
    mov     x13, #-1
    adds    x12, x12, #1
    csel    x12, x13, x12, cs
    str     x12, [x0, #BSYC_UPDATES]
    mov     x0, x14
    ret
.Lbah_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsyc_apply_batcher_hash

/* i64 mako_bsyc_apply_params(cfg, gas, da_tx, da_blk, base_s, blob_s, epoch) -> 0|err. */
FN_BEGIN mako_bsyc_apply_params
    cbz     x1, .Lbap_inv
    cbz     x2, .Lbap_ok_da
    cbz     x3, .Lbap_ok_da
    cmp     x2, x3
    b.hi    .Lbap_inv
.Lbap_ok_da:
    stp     x1, x2, [x0, #BSYC_GAS_LIMIT]
    stp     x3, x4, [x0, #BSYC_MAX_DA_BLOCK_SIZE]
    stp     x5, x6, [x0, #BSYC_SCALAR_BLOB]
    ldr     x7, [x0, #BSYC_UPDATES]
    mov     x8, #-1
    adds    x7, x7, #1
    csel    x7, x8, x7, cs
    str     x7, [x0, #BSYC_UPDATES]
    mov     x0, #0
    ret
.Lbap_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsyc_apply_params
