/* L1 tx-manager NonceState & SendState state machines (base/base tx-manager). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "txmgr_defs.inc"

.text

/* 1. void mako_txm_nonce_init(MakoNonceState *ns) */
FN_BEGIN mako_txm_nonce_init
    stp     xzr, xzr, [x0, #TXM_NC_HAS_NONCE]
    stp     xzr, xzr, [x0, #TXM_NC_GEN]
    str     xzr, [x0, #TXM_NC_RET_LEN]
    ret
FN_END mako_txm_nonce_init

/* 2. void mako_txm_nonce_reset(MakoNonceState *ns)
 * Clears cached nonce, bumps generation, preserves reserved_high_water and returned_nonces. */
FN_BEGIN mako_txm_nonce_reset
    str     xzr, [x0, #TXM_NC_HAS_NONCE]
    ldr     x8, [x0, #TXM_NC_GEN]
    add     x8, x8, #1
    str     x8, [x0, #TXM_NC_GEN]
    ret
FN_END mako_txm_nonce_reset

/* 3. i64 mako_txm_nonce_seed(MakoNonceState *ns, u64 chain_nonce, u64 expected_gen)
 *      -> MAKO_OK or MAKO_ERR_INVALID (if reset() bumped generation mid-fetch).
 * Populates cached nonce if unset and prunes recycled nonces < chain_nonce. */
FN_BEGIN mako_txm_nonce_seed
    ldr     x8, [x0, #TXM_NC_GEN]
    cmp     x8, x2
    b.ne    .Ltns_stale
    ldr     x9, [x0, #TXM_NC_HAS_NONCE]
    cbnz    x9, .Ltns_prune
    mov     x9, #1
    str     x9, [x0, #TXM_NC_HAS_NONCE]
    str     x1, [x0, #TXM_NC_NONCE]
.Ltns_prune:
    ldr     x8, [x0, #TXM_NC_RET_LEN]
    cmp     x8, #TXM_MAX_RETURNED
    b.hi    .Ltns_stale
    add     x9, x0, #TXM_NC_RET_BUF
    mov     x10, #0                     /* read idx */
    mov     x11, #0                     /* write idx */
.Ltns_loop:
    cmp     x10, x8
    b.hs    .Ltns_done
    ldr     x12, [x9, x10, lsl #3]
    cmp     x12, x1
    b.lo    .Ltns_skip                  /* chain confirmed this returned nonce -> prune */
    str     x12, [x9, x11, lsl #3]
    add     x11, x11, #1
.Ltns_skip:
    add     x10, x10, #1
    b       .Ltns_loop
.Ltns_done:
    str     x11, [x0, #TXM_NC_RET_LEN]
    mov     x0, #MAKO_OK
    ret
.Ltns_stale:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txm_nonce_seed

/* 4. i64 mako_txm_nonce_return(MakoNonceState *ns, u64 nonce)
 *      -> MAKO_OK or MAKO_ERR_FULL (deduplicated sorted insertion into returned[0..16]). */
FN_BEGIN mako_txm_nonce_return
    ldr     x8, [x0, #TXM_NC_RET_LEN]
    cmp     x8, #TXM_MAX_RETURNED
    b.hi    .Ltnr_full
    add     x9, x0, #TXM_NC_RET_BUF
    mov     x10, #0                     /* find insert pos */
.Ltnr_find:
    cmp     x10, x8
    b.hs    .Ltnr_ins
    ldr     x11, [x9, x10, lsl #3]
    cmp     x11, x1
    b.eq    .Ltnr_ok                    /* already present -> idempotent */
    b.hi    .Ltnr_ins
    add     x10, x10, #1
    b       .Ltnr_find
.Ltnr_ins:
    cmp     x8, #TXM_MAX_RETURNED
    b.hs    .Ltnr_full
    mov     x11, x8                     /* shift [pos..len-1] right by 1 */
.Ltnr_shift:
    cmp     x11, x10
    b.ls    .Ltnr_put
    sub     x12, x11, #1
    ldr     x13, [x9, x12, lsl #3]
    str     x13, [x9, x11, lsl #3]
    mov     x11, x12
    b       .Ltnr_shift
.Ltnr_put:
    str     x1, [x9, x10, lsl #3]
    add     x8, x8, #1
    str     x8, [x0, #TXM_NC_RET_LEN]
.Ltnr_ok:
    mov     x0, #MAKO_OK
    ret
.Ltnr_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_txm_nonce_return

/* 5. i64 mako_txm_nonce_alloc(MakoNonceState *ns, u64 *out_nonce)
 *      -> MAKO_OK, MAKO_ERR_NOT_FOUND (unseeded), or MAKO_ERR_OVERFLOW (nonce == UINT64_MAX).
 * Reissues smallest recycled nonce first; else advances max(cached, reserved_high_water). */
FN_BEGIN mako_txm_nonce_alloc
    ldr     x8, [x0, #TXM_NC_RET_LEN]
    cmp     x8, #TXM_MAX_RETURNED
    b.hi    .Ltna_miss
    cbz     x8, .Ltna_fresh
    add     x9, x0, #TXM_NC_RET_BUF
    ldr     x10, [x9, #0]               /* pop smallest recycled nonce */
    str     x10, [x1]
    mov     x11, #1
.Ltna_shift:
    cmp     x11, x8
    b.hs    .Ltna_pop_done
    ldr     x12, [x9, x11, lsl #3]
    sub     x13, x11, #1
    str     x12, [x9, x13, lsl #3]
    add     x11, x11, #1
    b       .Ltna_shift
.Ltna_pop_done:
    sub     x8, x8, #1
    str     x8, [x0, #TXM_NC_RET_LEN]
    /* Update reserved_high_water = max(hw, sat_add(n, 1)) */
    adds    x11, x10, #1
    csinv   x11, x11, xzr, cc
    ldr     x12, [x0, #TXM_NC_HIGH_WATER]
    cmp     x11, x12
    csel    x11, x11, x12, hi
    str     x11, [x0, #TXM_NC_HIGH_WATER]
    mov     x0, #MAKO_OK
    ret
.Ltna_fresh:
    ldr     x8, [x0, #TXM_NC_HAS_NONCE]
    cbz     x8, .Ltna_miss
    ldr     x9, [x0, #TXM_NC_NONCE]
    ldr     x10, [x0, #TXM_NC_HIGH_WATER]
    cmp     x9, x10
    csel    x9, x9, x10, hs             /* effective = max(nonce, high_water) */
    adds    x11, x9, #1
    b.cs    .Ltna_ovf                   /* effective == UINT64_MAX -> NonceOverflow */
    str     x9, [x1]
    str     x11, [x0, #TXM_NC_NONCE]
    str     x11, [x0, #TXM_NC_HIGH_WATER]
    mov     x0, #MAKO_OK
    ret
.Ltna_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Ltna_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_txm_nonce_alloc

/* 6. i64 mako_txm_send_init(MakoSendState *ss, u64 safe_abort_ntl)
 *      -> MAKO_OK or MAKO_ERR_INVALID (if safe_abort_ntl == 0). */
FN_BEGIN mako_txm_send_init
    cbz     x1, .Ltsi_inv
    str     x1, [x0, #TXM_SS_ABORT_THRESH]
    str     xzr, [x0, #TXM_SS_HAS_PUB]
    stp     xzr, xzr, [x0, #TXM_SS_NTL_CNT]
    stp     xzr, xzr, [x0, #TXM_SS_HAS_DEADLINE]
    stp     xzr, xzr, [x0, #TXM_SS_MINED_LEN]
    str     xzr, [x0, #TXM_SS_NONCE]
    mov     x0, #MAKO_OK
    ret
.Ltsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txm_send_init

/* 7. void mako_txm_send_on_ntl(MakoSendState *ss)
 * Saturating increment of nonce_too_low_count. Pure leaf. */
FN_BEGIN mako_txm_send_on_ntl
    ldr     x8, [x0, #TXM_SS_NTL_CNT]
    adds    x8, x8, #1
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #TXM_SS_NTL_CNT]
    ret
FN_END mako_txm_send_on_ntl

/* 8. i64 mako_txm_send_tx_mined(MakoSendState *ss, const u8 *hash32)
 *      -> MAKO_OK or MAKO_ERR_FULL. Deduplicating insert into mined[0..8]. */
FN_BEGIN mako_txm_send_tx_mined
    ldr     x8, [x0, #TXM_SS_MINED_LEN]
    cmp     x8, #TXM_MAX_MINED
    b.hi    .Ltsm_full
    ldp     x12, x13, [x1, #0]
    ldp     x14, x15, [x1, #16]
    add     x9, x0, #TXM_SS_MINED
    mov     x10, #0
.Ltsm_find:
    cmp     x10, x8
    b.hs    .Ltsm_add
    add     x11, x9, x10, lsl #5
    ldp     x2, x3, [x11, #0]
    ldp     x4, x5, [x11, #16]
    eor     x2, x2, x12
    eor     x3, x3, x13
    eor     x4, x4, x14
    eor     x5, x5, x15
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbz     x2, .Ltsm_ok                /* already tracked -> idempotent */
    add     x10, x10, #1
    b       .Ltsm_find
.Ltsm_add:
    cmp     x8, #TXM_MAX_MINED
    b.hs    .Ltsm_full
    add     x11, x9, x8, lsl #5
    stp     x12, x13, [x11, #0]
    stp     x14, x15, [x11, #16]
    add     x8, x8, #1
    str     x8, [x0, #TXM_SS_MINED_LEN]
.Ltsm_ok:
    mov     x0, #MAKO_OK
    ret
.Ltsm_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_txm_send_tx_mined

/* 9. u64 mako_txm_send_tx_not_mined(MakoSendState *ss, const u8 *hash32)
 *      -> 1 if hash was present and removed, 0 otherwise.
 * Swap-removes hash; if mined_len reaches 0, resets nonce_too_low_count = 0. */
FN_BEGIN mako_txm_send_tx_not_mined
    ldr     x8, [x0, #TXM_SS_MINED_LEN]
    cmp     x8, #TXM_MAX_MINED
    b.hi    .Ltsn_no
    ldp     x12, x13, [x1, #0]
    ldp     x14, x15, [x1, #16]
    add     x9, x0, #TXM_SS_MINED
    mov     x10, #0
.Ltsn_find:
    cmp     x10, x8
    b.hs    .Ltsn_no
    add     x11, x9, x10, lsl #5
    ldp     x2, x3, [x11, #0]
    ldp     x4, x5, [x11, #16]
    eor     x2, x2, x12
    eor     x3, x3, x13
    eor     x4, x4, x14
    eor     x5, x5, x15
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbz     x2, .Ltsn_rm
    add     x10, x10, #1
    b       .Ltsn_find
.Ltsn_rm:
    sub     x8, x8, #1                  /* last index */
    add     x6, x9, x8, lsl #5
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [x11, #0]
    stp     x4, x5, [x11, #16]
    str     x8, [x0, #TXM_SS_MINED_LEN]
    cbnz    x8, .Ltsn_yes
    str     xzr, [x0, #TXM_SS_NTL_CNT]  /* reorg cleared all mined txs -> reset NTL count */
.Ltsn_yes:
    mov     x0, #1
    ret
.Ltsn_no:
    mov     x0, #0
    ret
FN_END mako_txm_send_tx_not_mined

/* 10. u64 mako_txm_send_critical_err(const MakoSendState *ss, u64 now_ns) -> TXM_CRIT_*.
 * Exact SendState::critical_error_at priority order. Pure leaf. */
FN_BEGIN mako_txm_send_critical_err
    ldr     x8, [x0, #TXM_SS_MINED_LEN]
    cbnz    x8, .Ltsc_none              /* 1. Any mined tx -> wait for confirmation */
    ldr     x9, [x0, #TXM_SS_HAS_PUB]
    ldr     x10, [x0, #TXM_SS_NTL_CNT]
    cbnz    x9, .Ltsc_chk_thr
    cbnz    x10, .Ltsc_ntl              /* 2. Unpublished + any NTL -> immediate abort */
.Ltsc_chk_thr:
    ldr     x11, [x0, #TXM_SS_ABORT_THRESH]
    cmp     x10, x11
    b.hs    .Ltsc_ntl                   /* 3. NTL count >= safe_abort threshold -> abort */
    cbnz    x9, .Ltsc_none              /* 4. Deadline only applies before publish */
    ldr     x12, [x0, #TXM_SS_HAS_DEADLINE]
    cbz     x12, .Ltsc_none
    ldr     x13, [x0, #TXM_SS_DEADLINE_NS]
    cmp     x1, x13
    b.hs    .Ltsc_exp
.Ltsc_none:
    mov     x0, #TXM_CRIT_NONE
    ret
.Ltsc_ntl:
    mov     x0, #TXM_CRIT_NONCE_TOO_LOW
    ret
.Ltsc_exp:
    mov     x0, #TXM_CRIT_MEMPOOL_EXPIRED
    ret
FN_END mako_txm_send_critical_err
