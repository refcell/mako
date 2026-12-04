/* ============================================================================
 * src/proof/proposer/admin_guard.S — Proposer Admin RPC, PerChainConfig,
 * AnchorUpdater State Machine & AttemptReporter Metrics
 * ============================================================================
 * Pure AArch64 parity for:
 *   - base-proof-proposer/src/admin.rs (admin_startProposer/stop/Running)
 *   - base-proof-primitives/src/per_chain_config.rs (212B marshal + Keccak256)
 *   - base-proof-challenge/src/anchor.rs (AnchorUpdater cache & preflight)
 *   - base-proof-challenge/src/attempt_reporter.rs (AttemptReporter counters)
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "proposer_defs.inc"

.text

/* ============================================================================
 * 1. i64 mako_adm_parse_method(const u8 *method, u64 len) -> ADM_METH_* | ERR
 *    Zero-.rodata exact matcher for:
 *      "admin_startProposer"   (19) -> ADM_METH_START   (1)
 *      "admin_stopProposer"    (18) -> ADM_METH_STOP    (2)
 *      "admin_proposerRunning" (21) -> ADM_METH_RUNNING (3)
 * ============================================================================ */
FN_BEGIN mako_adm_parse_method
    cmp     x1, #19
    b.eq    .Lapm_start
    cmp     x1, #18
    b.eq    .Lapm_stop
    cmp     x1, #21
    b.eq    .Lapm_run
.Lapm_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret

.Lapm_start:
    ldr     x2, [x0, #0]
    movz    x3, #0x6461
    movk    x3, #0x696d, lsl #16
    movk    x3, #0x5f6e, lsl #32
    movk    x3, #0x7473, lsl #48            /* "admin_st" */
    cmp     x2, x3
    b.ne    .Lapm_nf
    ldr     x2, [x0, #8]
    movz    x3, #0x7261
    movk    x3, #0x5074, lsl #16
    movk    x3, #0x6f72, lsl #32
    movk    x3, #0x6f70, lsl #48            /* "artPropo" */
    cmp     x2, x3
    b.ne    .Lapm_nf
    ldrh    w2, [x0, #16]
    movz    x3, #0x6573                     /* "se" */
    cmp     w2, w3
    b.ne    .Lapm_nf
    ldrb    w2, [x0, #18]
    cmp     w2, #0x72                       /* 'r' */
    b.ne    .Lapm_nf
    mov     x0, #ADM_METH_START
    ret

.Lapm_stop:
    ldr     x2, [x0, #0]
    movz    x3, #0x6461
    movk    x3, #0x696d, lsl #16
    movk    x3, #0x5f6e, lsl #32
    movk    x3, #0x7473, lsl #48            /* "admin_st" */
    cmp     x2, x3
    b.ne    .Lapm_nf
    ldr     x2, [x0, #8]
    movz    x3, #0x706f
    movk    x3, #0x7250, lsl #16
    movk    x3, #0x706f, lsl #32
    movk    x3, #0x736f, lsl #48            /* "opPropos" */
    cmp     x2, x3
    b.ne    .Lapm_nf
    ldrh    w2, [x0, #16]
    movz    x3, #0x7265                     /* "er" */
    cmp     w2, w3
    b.ne    .Lapm_nf
    mov     x0, #ADM_METH_STOP
    ret

.Lapm_run:
    ldr     x2, [x0, #0]
    movz    x3, #0x6461
    movk    x3, #0x696d, lsl #16
    movk    x3, #0x5f6e, lsl #32
    movk    x3, #0x7270, lsl #48            /* "admin_pr" */
    cmp     x2, x3
    b.ne    .Lapm_nf
    ldr     x2, [x0, #8]
    movz    x3, #0x706f
    movk    x3, #0x736f, lsl #16
    movk    x3, #0x7265, lsl #32
    movk    x3, #0x7552, lsl #48            /* "oposerRu" */
    cmp     x2, x3
    b.ne    .Lapm_nf
    ldr     w2, [x0, #16]
    movz    x3, #0x6e6e
    movk    x3, #0x6e69, lsl #16            /* "nnin" */
    cmp     w2, w3
    b.ne    .Lapm_nf
    ldrb    w2, [x0, #20]
    cmp     w2, #0x67                       /* 'g' */
    b.ne    .Lapm_nf
    mov     x0, #ADM_METH_RUNNING
    ret
FN_END mako_adm_parse_method

/* ============================================================================
 * 2. i64 mako_adm_dispatch(MakoAdminState *st, u64 method_id, u64 now_ts,
 *                          u64 *out_running) -> MAKO_OK | ERR
 * ============================================================================ */
FN_BEGIN mako_adm_dispatch
    cmp     x1, #ADM_METH_RUNNING
    b.eq    .Ladd_run
    cmp     x1, #ADM_METH_START
    b.eq    .Ladd_start
    cmp     x1, #ADM_METH_STOP
    b.eq    .Ladd_stop
    ldr     x4, [x0, #ADM_ERR_COUNT]
    add     x4, x4, #1
    str     x4, [x0, #ADM_ERR_COUNT]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret

.Ladd_run:
    ldr     x4, [x0, #ADM_RUNNING]
    ldr     x5, [x0, #ADM_REQ_COUNT]
    add     x5, x5, #1
    str     x5, [x0, #ADM_REQ_COUNT]
    str     x4, [x3, #0]
    mov     x0, #MAKO_OK
    ret

.Ladd_start:
    ldr     x4, [x0, #ADM_LOCKED]
    cbnz    x4, .Ladd_locked
    mov     x5, #1
    str     x5, [x0, #ADM_RUNNING]
    ldr     x6, [x0, #ADM_START_COUNT]
    add     x6, x6, #1
    str     x6, [x0, #ADM_START_COUNT]
    ldr     x7, [x0, #ADM_REQ_COUNT]
    add     x7, x7, #1
    str     x7, [x0, #ADM_REQ_COUNT]
    str     x2, [x0, #ADM_LAST_CHANGE_TS]
    str     x5, [x3, #0]
    mov     x0, #MAKO_OK
    ret

.Ladd_stop:
    ldr     x4, [x0, #ADM_LOCKED]
    cbnz    x4, .Ladd_locked
    str     xzr, [x0, #ADM_RUNNING]
    ldr     x6, [x0, #ADM_STOP_COUNT]
    add     x6, x6, #1
    str     x6, [x0, #ADM_STOP_COUNT]
    ldr     x7, [x0, #ADM_REQ_COUNT]
    add     x7, x7, #1
    str     x7, [x0, #ADM_REQ_COUNT]
    str     x2, [x0, #ADM_LAST_CHANGE_TS]
    str     xzr, [x3, #0]
    mov     x0, #MAKO_OK
    ret

.Ladd_locked:
    ldr     x5, [x0, #ADM_ERR_COUNT]
    add     x5, x5, #1
    str     x5, [x0, #ADM_ERR_COUNT]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_adm_dispatch

/* ============================================================================
 * 3. i64 mako_adm_encode_rpc_response(u8 *out, u64 out_cap, u64 req_id,
 *                                     u64 kind, u64 val, u64 *out_len) -> 0/ERR
 *    kind: ADM_RESP_NULL(0), ADM_RESP_BOOL(1), ADM_RESP_ERROR(2) (-32000).
 * ============================================================================ */
FN_BEGIN mako_adm_encode_rpc_response
    cmp     x3, #ADM_RESP_ERROR
    b.hi    .Laer_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..71] = MakoJsonWriter (24B) */
    mov     x19, x2                         /* req_id */
    mov     x20, x3                         /* kind */
    mov     x21, x4                         /* val */
    mov     x22, x5                         /* out_len */

    mov     x2, x1                          /* cap */
    mov     x1, x0                          /* dst */
    add     x0, sp, #48
    bl      SYM(mako_json_w_init)

    add     x0, sp, #48
    ADR_PAGE(x1, L_adm_hdr)
    ADD_PAGEOFF(x1, L_adm_hdr)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Laer_ret

    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Laer_ret

    cmp     x20, #ADM_RESP_NULL
    b.eq    .Laer_null
    cmp     x20, #ADM_RESP_ERROR
    b.eq    .Laer_err
    cbnz    x21, .Laer_true
    ADR_PAGE(x1, L_adm_res_false)
    ADD_PAGEOFF(x1, L_adm_res_false)
    mov     x2, #16
    b       .Laer_tail

.Laer_true:
    ADR_PAGE(x1, L_adm_res_true)
    ADD_PAGEOFF(x1, L_adm_res_true)
    mov     x2, #15
    b       .Laer_tail

.Laer_null:
    ADR_PAGE(x1, L_adm_res_null)
    ADD_PAGEOFF(x1, L_adm_res_null)
    mov     x2, #15
    b       .Laer_tail

.Laer_err:
    ADR_PAGE(x1, L_adm_err)
    ADD_PAGEOFF(x1, L_adm_err)
    mov     x2, #52

.Laer_tail:
    add     x0, sp, #48
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Laer_ret
    ldr     x1, [sp, #64]                   /* MakoJsonWriter.len (offset 16) */
    str     x1, [x22, #0]
    mov     x0, #MAKO_OK

.Laer_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

.Laer_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_adm_encode_rpc_response

/* ============================================================================
 * 4. void mako_pcc_force_defaults(MakoPerChainCfg *cfg)
 *    Normalizes block_time=1, genesis.l2.number=0, overhead=0.
 * ============================================================================ */
FN_BEGIN mako_pcc_force_defaults
    mov     x1, #1
    str     x1, [x0, #PCC_BLOCK_TIME]
    str     xzr, [x0, #PCC_L2_NUM]
    str     xzr, [x0, #(PCC_OVERHEAD + 0)]
    str     xzr, [x0, #(PCC_OVERHEAD + 8)]
    str     xzr, [x0, #(PCC_OVERHEAD + 16)]
    str     xzr, [x0, #(PCC_OVERHEAD + 24)]
    ret
FN_END mako_pcc_force_defaults

/* ============================================================================
 * 5. i64 mako_pcc_marshal_binary(u8 *out, u64 out_cap,
 *                                const MakoPerChainCfg *cfg) -> 212 | ERR
 *    Exact 212-byte big-endian canonical encoding from PerChainConfig.
 * ============================================================================ */
FN_BEGIN mako_pcc_marshal_binary
    cmp     x1, #PCC_BINARY_SIZE
    b.lo    .Lpmb_bounds

    /* [0..7] version = 0, [8..31] high 24B of chain_id = 0, [32..39] BE64(chain_id). */
    str     xzr, [x0, #0]
    str     xzr, [x0, #8]
    str     xzr, [x0, #16]
    str     xzr, [x0, #24]
    ldr     x3, [x2, #PCC_CHAIN_ID]
    rev     x3, x3
    str     x3, [x0, #32]

    /* [40..71] genesis.l1.hash (32B). */
    ldp     x3, x4, [x2, #(PCC_L1_HASH + 0)]
    ldp     x5, x6, [x2, #(PCC_L1_HASH + 16)]
    stp     x3, x4, [x0, #40]
    stp     x5, x6, [x0, #56]

    /* [72..103] genesis.l2.hash (32B). */
    ldp     x3, x4, [x2, #(PCC_L2_HASH + 0)]
    ldp     x5, x6, [x2, #(PCC_L2_HASH + 16)]
    stp     x3, x4, [x0, #72]
    stp     x5, x6, [x0, #88]

    /* [104..111] BE64(genesis.l2_time). */
    ldr     x3, [x2, #PCC_L2_TIME]
    rev     x3, x3
    str     x3, [x0, #104]

    /* [112..131] genesis.system_config.batcher_addr (20B). */
    ldp     x3, x4, [x2, #(PCC_BATCHER_ADDR + 0)]
    ldr     w5, [x2, #(PCC_BATCHER_ADDR + 16)]
    stp     x3, x4, [x0, #112]
    str     w5, [x0, #128]

    /* [132..163] scalar (32B), [164..171] BE64(gas_limit), [172..191] deposit_addr (20B). */
    add     x7, x0, #132
    ldp     x3, x4, [x2, #(PCC_SCALAR + 0)]
    ldp     x5, x6, [x2, #(PCC_SCALAR + 16)]
    stp     x3, x4, [x7, #0]
    stp     x5, x6, [x7, #16]

    ldr     x3, [x2, #PCC_GAS_LIMIT]
    rev     x3, x3
    str     x3, [x7, #32]

    add     x8, x2, #PCC_DEPOSIT_ADDR
    ldp     x3, x4, [x8, #0]
    ldr     w5, [x8, #16]
    stp     x3, x4, [x7, #40]
    str     w5, [x7, #56]

    /* [192..211] l1_system_config_address (20B). */
    ldp     x3, x4, [x2, #(PCC_SYSCFG_ADDR + 0)]
    ldr     w5, [x2, #(PCC_SYSCFG_ADDR + 16)]
    stp     x3, x4, [x0, #192]
    str     w5, [x0, #208]

    mov     x0, #PCC_BINARY_SIZE
    ret

.Lpmb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_pcc_marshal_binary

/* ============================================================================
 * 6. i64 mako_pcc_hash(u8 out_hash[32], const MakoPerChainCfg *cfg) -> MAKO_OK
 *    Computes keccak256(marshal_binary(cfg)) (canonical rollupConfigHash).
 * ============================================================================ */
FN_BEGIN mako_pcc_hash
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp,#32..243] = 212-byte canonical binary encoding */
    mov     x19, x0
    mov     x2, x1
    add     x0, sp, #32
    mov     x1, #PCC_BINARY_SIZE
    bl      SYM(mako_pcc_marshal_binary)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #PCC_BINARY_SIZE
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_pcc_hash

/* ============================================================================
 * 7. i64 mako_anc_cache_lookup(MakoAnchorCache *cache, u64 anchor_l2,
 *                              const u8 anchor_root[32], const u8 anchor_game[20],
 *                              u8 out_next_game[20]) -> 1 (hit) | 0 (miss)
 *    On miss, clears cache->has_cached = 0 (AnchorUpdater::poll parity).
 * ============================================================================ */
FN_BEGIN mako_anc_cache_lookup
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* cache */
    mov     x20, x2                         /* anchor_root */
    mov     x21, x3                         /* anchor_game */
    mov     x22, x4                         /* out_next_game */

    ldr     x5, [x19, #ANC_HAS_CACHED]
    cbz     x5, .Lacl_miss
    ldr     x6, [x19, #ANC_L2_BLOCK]
    cmp     x6, x1
    b.ne    .Lacl_miss

    add     x0, x19, #ANC_ROOT
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lacl_miss

    add     x0, x19, #ANC_ANCHOR_GAME
    mov     x1, x21
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lacl_miss

    mov     x0, x22
    add     x1, x19, #ANC_NEXT_GAME
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #1
    b       .Lacl_ret

.Lacl_miss:
    str     xzr, [x19, #ANC_HAS_CACHED]
    mov     x0, #0

.Lacl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_anc_cache_lookup

/* ============================================================================
 * 8. void mako_anc_cache_store(MakoAnchorCache *cache, u64 anchor_l2,
 *                              const u8 anchor_root[32], const u8 anchor_game[20],
 *                              const u8 next_game[20])
 * ============================================================================ */
FN_BEGIN mako_anc_cache_store
    /* Write root[32], anchor_game[20], next_game[20], then metadata. */
    ldp     x5, x6, [x2, #0]
    ldp     x7, x8, [x2, #16]
    stp     x5, x6, [x0, #(ANC_ROOT + 0)]
    stp     x7, x8, [x0, #(ANC_ROOT + 16)]

    ldp     x5, x6, [x3, #0]
    ldr     w7, [x3, #16]
    stp     x5, x6, [x0, #(ANC_ANCHOR_GAME + 0)]
    str     w7, [x0, #(ANC_ANCHOR_GAME + 16)]

    add     x9, x0, #ANC_NEXT_GAME
    ldp     x5, x6, [x4, #0]
    ldr     w7, [x4, #16]
    stp     x5, x6, [x9, #0]
    str     w7, [x9, #16]

    str     x1, [x0, #ANC_L2_BLOCK]
    mov     x5, #1
    str     x5, [x0, #ANC_HAS_CACHED]
    ret
FN_END mako_anc_cache_store

/* ============================================================================
 * 9. u64 mako_anc_eval_step(MakoAnchorCache *cache, u64 game_status,
 *                           u64 is_finalized, u64 preflight_flags,
 *                           u64 game_l2, u64 anchor_l2) -> ANC_ACT_*
 *    game_status: 0=InProgress, 1=ChallengerWins, 2=DefenderWins.
 *    preflight_flags: bit0=blacklisted, bit1=retired, bit2=paused, bit3=respected.
 * ============================================================================ */
FN_BEGIN mako_anc_eval_step
    cbz     x1, .Laes_wait                  /* InProgress -> wait */
    cmp     x1, #2
    b.ne    .Laes_inval                     /* !DefenderWins -> clear cache */
    cbz     x2, .Laes_wait                  /* !finalized -> wait */
    tst     x3, #(ANC_PRE_BLACKLISTED | ANC_PRE_RETIRED)
    b.ne    .Laes_skip                      /* permanently ineligible -> skip */
    tst     x3, #ANC_PRE_PAUSED
    b.ne    .Laes_wait                      /* paused -> wait */
    tst     x3, #ANC_PRE_RESPECTED
    b.eq    .Laes_wait                      /* !respected -> wait */
    cmp     x4, x5
    b.ls    .Laes_skip                      /* game_l2 <= anchor_l2 -> stale skip */
    mov     x0, #ANC_ACT_SUBMIT
    ret

.Laes_wait:
    mov     x0, #ANC_ACT_WAIT
    ret

.Laes_skip:
    ldr     x6, [x0, #ANC_SKIPPED_TOTAL]
    add     x6, x6, #1
    str     x6, [x0, #ANC_SKIPPED_TOTAL]
    mov     x0, #ANC_ACT_SKIP
    ret

.Laes_inval:
    str     xzr, [x0, #ANC_HAS_CACHED]
    mov     x0, #ANC_ACT_INVALIDATE
    ret
FN_END mako_anc_eval_step

/* ============================================================================
 * 10. void mako_anc_record_tx_result(MakoAnchorCache *cache, u64 succeeded,
 *                                    u64 game_l2)
 * ============================================================================ */
FN_BEGIN mako_anc_record_tx_result
    cbz     x1, .Lart_err
    str     xzr, [x0, #ANC_HAS_CACHED]
    ldr     x3, [x0, #ANC_UPDATED_TOTAL]
    add     x3, x3, #1
    str     x3, [x0, #ANC_UPDATED_TOTAL]
    str     x2, [x0, #ANC_LAST_L2_SET]
    ret

.Lart_err:
    ldr     x3, [x0, #ANC_ERROR_TOTAL]
    add     x3, x3, #1
    str     x3, [x0, #ANC_ERROR_TOTAL]
    ret
FN_END mako_anc_record_tx_result

/* ============================================================================
 * 11. i64 mako_arep_record_action(MakoAttemptCounters *ctr, u64 act_kind,
 *                                 u64 detail) -> MAKO_OK | MAKO_ERR_INVALID
 * ============================================================================ */
FN_BEGIN mako_arep_record_action
    cmp     x1, #AREP_ACT_IGNORE
    b.hi    .Lara_inv
    cbz     x1, .Lara_wait
    cmp     x1, #AREP_ACT_SUBMIT
    b.eq    .Lara_submit
    cmp     x1, #AREP_ACT_REPROVE
    b.eq    .Lara_reprove
    cmp     x1, #AREP_ACT_DROP
    b.eq    .Lara_drop

    /* AREP_ACT_IGNORE (4) */
    ldr     x3, [x0, #AREP_IGNORE_TOTAL]
    add     x3, x3, #1
    str     x3, [x0, #AREP_IGNORE_TOTAL]
    mov     x0, #MAKO_OK
    ret

.Lara_wait:
    ldr     x3, [x0, #AREP_WAIT_TOTAL]
    add     x3, x3, #1
    str     x3, [x0, #AREP_WAIT_TOTAL]
    mov     x0, #MAKO_OK
    ret

.Lara_submit:
    ldr     x3, [x0, #AREP_SUBMIT_TOTAL]
    add     x3, x3, #1
    str     x3, [x0, #AREP_SUBMIT_TOTAL]
    and     x4, x2, #3
    cmp     x4, #3
    b.ne    .Lara_ok
    ldr     x5, [x0, #AREP_TEE_OBTAINED]
    add     x5, x5, #1
    str     x5, [x0, #AREP_TEE_OBTAINED]
    mov     x0, #MAKO_OK
    ret

.Lara_reprove:
    ldr     x3, [x0, #AREP_PROOF_RETRIES]
    add     x3, x3, #1
    str     x3, [x0, #AREP_PROOF_RETRIES]
    tst     x2, #1
    b.eq    .Lara_ok
    ldr     x5, [x0, #AREP_TEE_FALLBACK]
    add     x5, x5, #1
    str     x5, [x0, #AREP_TEE_FALLBACK]
    mov     x0, #MAKO_OK
    ret

.Lara_drop:
    ldr     x3, [x0, #AREP_DROP_TOTAL]
    add     x3, x3, #1
    str     x3, [x0, #AREP_DROP_TOTAL]
    cmp     x2, #AREP_DROP_RETRIES_EXH
    b.ne    .Lara_ok
    ldr     x5, [x0, #AREP_RETRIES_EXHAUSTED]
    add     x5, x5, #1
    str     x5, [x0, #AREP_RETRIES_EXHAUSTED]
.Lara_ok:
    mov     x0, #MAKO_OK
    ret

.Lara_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_arep_record_action

SECTION_RODATA
L_adm_hdr:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":"
L_adm_res_null:
    .ascii  ",\"result\":null}"
L_adm_res_true:
    .ascii  ",\"result\":true}"
L_adm_res_false:
    .ascii  ",\"result\":false}"
L_adm_err:
    .ascii  ",\"error\":{\"code\":-32000,\"message\":\"proposer error\"}}"
