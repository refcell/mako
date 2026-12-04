/* Proposer proof dispatcher, contiguous checkpoint proof collector, CWIA DisputeGameFactory
 * calldata encoder, and L1 anchor-lag / bounded in-flight window manager.
 * Parity with public base/base crates/proof/{proposer,contracts}. Pure AArch64, 100% Z3. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../host/host_defs.inc"
#include "proposer_defs.inc"

.text
.p2align 2

/* 1. i64 mako_dgf_game_lookup_count(u64 block_interval, u64 inter_interval,
 *                                   u64 *out_count) -> MAKO_OK / ERR.
 * Validates block_interval > 0, inter_interval > 0, divisibility, and count <= 32. */
FN_BEGIN mako_dgf_game_lookup_count
    cbz     x0, .Lglc_inv
    cbz     x1, .Lglc_inv
    udiv    x3, x0, x1
    msub    x4, x3, x1, x0
    cbnz    x4, .Lglc_inv
    cmp     x3, #COL_MAX_INTERMEDIATE
    b.hi    .Lglc_bnd
    str     x3, [x2, #0]
    mov     x0, #MAKO_OK
    ret
.Lglc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lglc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_dgf_game_lookup_count

/* 2. i64 mako_dgf_encode_extra_data(u8 *out, u64 cap, u64 l2_block_num,
 *        const u8 parent_addr[20], const u8 *inter_roots, u64 root_count,
 *        u64 *out_len) -> MAKO_OK / MAKO_ERR_BOUNDS.
 * Packed CWIA format: u256_be(l2_block_num)[32] || parent_addr[20] || roots[32*N]. */
FN_BEGIN mako_dgf_encode_extra_data
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x5, #COL_MAX_INTERMEDIATE
    b.hi    .Leed_bnd
    lsl     x8, x5, #5
    add     x9, x8, #52
    cmp     x1, x9
    b.lo    .Leed_bnd
    mov     x19, x0                 /* out */
    mov     x20, x2                 /* l2_block_num */
    mov     x21, x3                 /* parent_addr */
    mov     x22, x4                 /* inter_roots */
    mov     x23, x8                 /* roots_bytes = root_count * 32 */
    mov     x24, x6                 /* out_len */
    stp     xzr, xzr, [x19, #0]
    str     xzr, [x19, #16]
    rev     x10, x20
    str     x10, [x19, #24]
    add     x0, x19, #32
    mov     x1, x21
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    cbz     x23, .Leed_done
    add     x0, x19, #52
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_bytes_copy)
.Leed_done:
    add     x9, x23, #52
    str     x9, [x24, #0]
    mov     x0, #MAKO_OK
    b       .Leed_ret
.Leed_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Leed_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_dgf_encode_extra_data

/* 3. u64 mako_dgf_write_dyn_bytes(u8 *dst, const u8 *src, u64 len) -> 32 + pad32(len).
 * Caller guarantees dst has capacity >= 32 + ((len + 31) & ~31) and len <= 2048. */
FN_BEGIN mako_dgf_write_dyn_bytes
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    add     x22, x21, #31
    and     x22, x22, #~31          /* padded = (len + 31) & ~31 */
    stp     xzr, xzr, [x19, #0]
    str     xzr, [x19, #16]
    rev     x8, x21
    str     x8, [x19, #24]
    cbz     x22, .Lwdb_done
    add     x0, x19, #32
    mov     x1, x22
    bl      SYM(mako_bytes_zero)
    cbz     x21, .Lwdb_done
    add     x0, x19, #32
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bytes_copy)
.Lwdb_done:
    add     x0, x22, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_dgf_write_dyn_bytes

/* 4. i64 mako_dgf_encode_create_calldata(u8 *out, u64 cap, u64 game_type,
 *        const u8 root_claim[32], const u8 *extra, u64 extra_len,
 *        const u8 *init_data, u64 init_len) -> total_bytes (>= 0) or MAKO_ERR_*.
 * ABI encodes createWithInitData(uint32,bytes32,bytes,bytes) selector 0x1011f377. */
FN_BEGIN mako_dgf_encode_create_calldata
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    lsr     x8, x2, #32
    cbnz    x8, .Lecc_inv
    cmp     x5, #COL_MAX_EXTRA_LEN
    b.hi    .Lecc_bnd
    cmp     x7, #COL_MAX_INIT_LEN
    b.hi    .Lecc_bnd
    add     x9, x5, #31
    and     x9, x9, #~31            /* pad_extra */
    add     x10, x7, #31
    and     x10, x10, #~31          /* pad_init */
    add     x11, x9, x10
    add     x11, x11, #196          /* 4 + 128 + 32 + pad_extra + 32 + pad_init */
    cmp     x1, x11
    b.lo    .Lecc_bnd
    add     x26, x0, #4             /* body = out + 4 (aligned offsets) */
    mov     x20, x4                 /* extra */
    mov     x21, x5                 /* extra_len */
    mov     x22, x6                 /* init_data */
    mov     x23, x7                 /* init_len */
    mov     x24, x11                /* total_bytes */
    add     x25, x9, #160           /* init_offset = 128 + 32 + pad_extra */
    /* [0..3] selector 0x1011f377 BE: 10 11 f3 77. */
    movz    w12, #0x1110
    movk    w12, #0x77f3, lsl #16
    str     w12, [x0, #0]
    /* [body+0..31] uint32 game_type BE. */
    stp     xzr, xzr, [x26, #0]
    str     xzr, [x26, #16]
    rev     x13, x2
    str     x13, [x26, #24]
    /* [body+32..63] bytes32 root_claim. */
    add     x0, x26, #32
    mov     x1, x3
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    /* [body+64..95] offset(extra)=128; [body+96..127] offset(init)=x25. */
    stp     xzr, xzr, [x26, #64]
    str     xzr, [x26, #80]
    mov     x14, #128
    rev     x14, x14
    str     x14, [x26, #88]
    stp     xzr, xzr, [x26, #96]
    str     xzr, [x26, #112]
    rev     x15, x25
    str     x15, [x26, #120]
    /* Write extraData at body+128, then initData at body+x25. */
    add     x0, x26, #128
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_dgf_write_dyn_bytes)
    add     x0, x26, x25
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_dgf_write_dyn_bytes)
    mov     x0, x24
    b       .Lecc_ret
.Lecc_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lecc_ret
.Lecc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lecc_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_dgf_encode_create_calldata

/* 5. i64 mako_disp_select_l1_head(u64 target_block, u64 fin_l2_num,
 *        u64 fin_l2_l1_origin, u64 fin_l1_num, u64 rpc_l1_num,
 *        const u8 fin_l1_hash[32], const u8 rpc_l1_hash[32]) -> MAKO_OK / ERR.
 * Enforces target <= fin_l2, fin_l1 >= origin, rpc_l1 == fin_l1, and hash equality. */
FN_BEGIN mako_disp_select_l1_head
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x0, x1
    b.hi    .Lslh_bnd
    cmp     x3, x2
    b.lo    .Lslh_inv
    cmp     x4, x3
    b.ne    .Lslh_crypto
    mov     x0, x5
    mov     x1, x6
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lslh_crypto
    mov     x0, #MAKO_OK
    b       .Lslh_ret
.Lslh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lslh_ret
.Lslh_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lslh_ret
.Lslh_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lslh_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_disp_select_l1_head

/* 6. u64 mako_disp_classify_outcome(u64 psrv_outcome, u64 sess_status,
 *        u64 reset_attempted, u64 is_l1_head_conflict) -> DISP_ACT_*.
 * Exact ProofDispatcher::dispatch_request retry/reset state machine. */
FN_BEGIN mako_disp_classify_outcome
    cmp     x0, #PSRV_OUT_REQUEUED
    b.ls    .Ldco_accept            /* CREATED(0), REPLAYED(1), REQUEUED(2) */
    cmp     x0, #PSRV_OUT_ID_COLLISION
    b.ne    .Ldco_chk_exh
    cbnz    x3, .Ldco_accept        /* benign L1-head difference on existing session */
    b       .Ldco_backoff
.Ldco_chk_exh:
    cmp     x0, #PSRV_OUT_RETRY_EXHAUSTED
    b.ne    .Ldco_backoff
    cbnz    x2, .Ldco_backoff       /* at most one reset per dispatch */
    cmp     x1, #PSRV_ST_FAILED
    b.eq    .Ldco_reset
    cmp     x1, #PSRV_ST_CANCELLED
    b.eq    .Ldco_backoff           /* never auto-reset explicitly cancelled session */
    cmp     x1, #PSRV_ST_QUEUED
    b.lo    .Ldco_backoff           /* EMPTY(0) is not active */
    cmp     x1, #PSRV_ST_SUCCEEDED
    b.ls    .Ldco_accept            /* QUEUED/RUNNING/SUCCEEDED: already recovered */
.Ldco_backoff:
    mov     x0, #DISP_ACT_BACKOFF
    ret
.Ldco_reset:
    mov     x0, #DISP_ACT_RESET_RETRY
    ret
.Ldco_accept:
    mov     x0, #DISP_ACT_ACCEPT
    ret
FN_END mako_disp_classify_outcome

/* 7. u64 mako_col_classify_poll(i64 get_rc, u64 sess_status, u64 has_result,
 *        u64 result_valid, u64 was_dispatched) -> COL_POLL_*.
 * Exact ProofCollector::poll_proof classification table. */
FN_BEGIN mako_col_classify_poll
    cbz     x0, .Lccp_ok
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lccp_wait              /* transient RPC error -> wait */
    cbz     x4, .Lccp_wait          /* not yet dispatched -> wait */
    b       .Lccp_del               /* dispatched but vanished -> delete & restart */
.Lccp_ok:
    cmp     x1, #PSRV_ST_QUEUED
    b.lo    .Lccp_del               /* EMPTY(0) */
    cmp     x1, #PSRV_ST_RUNNING
    b.ls    .Lccp_wait              /* QUEUED(1) or RUNNING(2) */
    cmp     x1, #PSRV_ST_SUCCEEDED
    b.ne    .Lccp_del               /* FAILED(3) / CANCELLED(4) / unknown */
    cbz     x2, .Lccp_del           /* succeeded without result */
    cbz     x3, .Lccp_del           /* invalid proof result */
    mov     x0, #COL_POLL_READY
    ret
.Lccp_wait:
    mov     x0, #COL_POLL_WAIT
    ret
.Lccp_del:
    mov     x0, #COL_POLL_DELETE_RETRY
    ret
FN_END mako_col_classify_poll

/* 8. u64 mako_col_classify_submit(u64 cancelled, u64 timed_out,
 *        i64 submit_rc, u64 rev_class) -> COL_SUB_*.
 * Exact ProofCollector::submit_proof outcome & signer-purge router. */
FN_BEGIN mako_col_classify_submit
    cbnz    x0, .Lccs_idle
    cbnz    x1, .Lccs_keep
    cbz     x2, .Lccs_adv
    cmp     x3, #SUBM_REV_INVALID_SIGNER
    b.eq    .Lccs_del_sig
    cmp     x3, #SUBM_REV_INVALID_PROOF
    b.eq    .Lccs_del_one
    cmp     x3, #SUBM_REV_ROOT_MISMATCH
    b.eq    .Lccs_del_one
.Lccs_keep:
    mov     x0, #COL_SUB_RESTART_KEEP
    ret
.Lccs_adv:
    mov     x0, #COL_SUB_ADVANCE
    ret
.Lccs_idle:
    mov     x0, #COL_SUB_IDLE
    ret
.Lccs_del_one:
    mov     x0, #COL_SUB_RESTART_DEL_ONE
    ret
.Lccs_del_sig:
    mov     x0, #COL_SUB_RESTART_DEL_SIGNER
    ret
FN_END mako_col_classify_submit

/* 9. i64 mako_pwin_init(MakoPropWindow *w, u64 anchor_l2,
 *                       u64 max_lag, u64 max_inflight) -> MAKO_OK / ERR. */
FN_BEGIN mako_pwin_init
    cbz     x2, .Lpwi_inv
    cbz     x3, .Lpwi_inv
    cmp     x3, #COL_MAX_INFLIGHT
    b.hi    .Lpwi_inv
    stp     x1, x1, [x0, #PW_ANCHOR_L2]
    stp     x1, x2, [x0, #PW_DISPATCHED_L2]
    stp     x3, xzr, [x0, #PW_MAX_INFLIGHT]
    stp     xzr, xzr, [x0, #PW_RESTARTS]
    mov     x0, #MAKO_OK
    ret
.Lpwi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pwin_init

/* 10. i64 mako_pwin_try_dispatch(MakoPropWindow *w, u64 target_block,
 *                                u64 finalized_head) -> MAKO_OK / ERR.
 * Enforces monotonic dispatch, finalized_head bound, in-flight cap, and anchor-lag guard. */
FN_BEGIN mako_pwin_try_dispatch
    ldr     x3, [x0, #PW_ANCHOR_L2]
    ldr     x4, [x0, #PW_DISPATCHED_L2]
    ldr     x5, [x0, #PW_MAX_LAG]
    ldr     x6, [x0, #PW_MAX_INFLIGHT]
    ldr     x7, [x0, #PW_INFLIGHT_COUNT]
    cmp     x1, x4
    b.ls    .Lpwd_bnd               /* target_block <= dispatched_l2 */
    cmp     x1, x2
    b.hi    .Lpwd_bnd               /* target_block > finalized_head */
    cmp     x1, x3
    b.lo    .Lpwd_bnd               /* target_block < anchor_l2 */
    sub     x8, x1, x3
    cmp     x8, x5
    b.hi    .Lpwd_full              /* anchor lag exceeded */
    cmp     x7, x6
    b.hs    .Lpwd_full              /* in-flight window saturated */
    add     x7, x7, #1
    str     x1, [x0, #PW_DISPATCHED_L2]
    str     x7, [x0, #PW_INFLIGHT_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lpwd_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lpwd_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_pwin_try_dispatch

/* 11. i64 mako_pwin_apply_collect(MakoPropWindow *w, u64 target_block,
 *                                 u64 sub_outcome, u64 new_anchor_l2) -> MAKO_OK / ERR.
 * Monotonically advances anchor & submitted cursor or resets dispatch window on restart. */
FN_BEGIN mako_pwin_apply_collect
    cmp     x2, #COL_SUB_RESTART_DEL_SIGNER
    b.hi    .Lpwc_inv
    ldr     x4, [x0, #PW_ANCHOR_L2]
    ldr     x5, [x0, #PW_SUBMITTED_L2]
    ldr     x6, [x0, #PW_DISPATCHED_L2]
    ldr     x7, [x0, #PW_INFLIGHT_COUNT]
    ldr     x8, [x0, #PW_RESTARTS]
    ldr     x9, [x0, #PW_FLAGS]
    cmp     x3, x4
    csel    x4, x3, x4, hi          /* anchor2 = max(anchor, new_anchor_l2) */
    cmp     x2, #COL_SUB_IDLE
    b.eq    .Lpwc_idle
    cbnz    x2, .Lpwc_restart
    /* COL_SUB_ADVANCE */
    cmp     x1, x5
    b.ls    .Lpwc_bnd               /* target <= submitted_l2 */
    cmp     x1, x6
    b.hi    .Lpwc_bnd               /* target > dispatched_l2 */
    subs    x10, x7, #1
    csel    x7, x10, xzr, hs        /* saturating dec */
    bic     x9, x9, #1              /* clear needs_reload */
    str     x4, [x0, #PW_ANCHOR_L2]
    str     x1, [x0, #PW_SUBMITTED_L2]
    str     x7, [x0, #PW_INFLIGHT_COUNT]
    str     x9, [x0, #PW_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lpwc_restart:
    cmp     x5, x4
    csel    x10, x5, x4, hs         /* base = max(submitted_l2, anchor2) */
    add     x8, x8, #1
    orr     x9, x9, #1              /* set needs_reload */
    str     x4, [x0, #PW_ANCHOR_L2]
    str     x10, [x0, #PW_DISPATCHED_L2]
    str     xzr, [x0, #PW_INFLIGHT_COUNT]
    str     x8, [x0, #PW_RESTARTS]
    str     x9, [x0, #PW_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lpwc_idle:
    str     x4, [x0, #PW_ANCHOR_L2]
    mov     x0, #MAKO_OK
    ret
.Lpwc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lpwc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_pwin_apply_collect
