/* Challenger TEE/ZK proof-source adapter, L1 dispute submitter bridge, and
 * DelayedWETH batch bond-claim planner (base-proof-challenge parity). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"
#include "../proposer/proposer_defs.inc"

.text

/* --------------------------------------------------------------------------
 * mako_cadp_addr20_eq(const u8 a[20], const u8 b[20]) -> u64 (1 iff eq else 0)
 * Constant-time 20-byte Ethereum address equality.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_addr20_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    ldr     w6, [x0, #16]
    ldr     w7, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    eor     x6, x6, x7
    orr     x2, x2, x3
    orr     x2, x2, x6
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_cadp_addr20_eq

/* --------------------------------------------------------------------------
 * mako_cadp_addr20_is_zero(const u8 a[20]) -> u64 (1 iff all-zero else 0)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_addr20_is_zero
    ldp     x1, x2, [x0, #0]
    ldr     w3, [x0, #16]
    orr     x1, x1, x2
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_cadp_addr20_is_zero

/* --------------------------------------------------------------------------
 * mako_cadp_addr_in_set(const u8 addr[20], const u8 *addrs, u64 count) -> u64
 * Searches 32B-strided address table (count <= CADP_ADDR_MAX=16).
 * Returns 1 if found, else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_addr_in_set
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x2, .Lais_no
    cmp     x2, #CADP_ADDR_MAX
    b.hi    .Lais_no
    mov     x19, x0                 /* addr */
    mov     x20, x1                 /* addrs */
    mov     x21, x2                 /* count */
    mov     x22, #0                 /* idx */
.Lais_loop:
    cmp     x22, x21
    b.hs    .Lais_no
    mov     x0, x19
    add     x1, x20, x22, lsl #5
    bl      SYM(mako_cadp_addr20_eq)
    cbnz    x0, .Lais_yes
    add     x22, x22, #1
    b       .Lais_loop
.Lais_yes:
    mov     x0, #1
    b       .Lais_ret
.Lais_no:
    mov     x0, #0
.Lais_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cadp_addr_in_set

/* --------------------------------------------------------------------------
 * mako_cadp_scan_due(u64 has_last_scan, u64 last_scan_s, u64 now_s,
 *                    u64 discovery_interval_s) -> u64 (1 iff scan due else 0)
 * Overflow-safe BondManager::scan_due parity:
 *   has_last_scan == 0 || saturating_sub(now_s, last_scan_s) >= interval.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_scan_due
    cbz     x0, .Lsd_yes
    cmp     x2, x1
    b.lo    .Lsd_sat0
    sub     x4, x2, x1
    b       .Lsd_cmp
.Lsd_sat0:
    mov     x4, #0
.Lsd_cmp:
    cmp     x4, x3
    cset    x0, hs
    ret
.Lsd_yes:
    mov     x0, #1
    ret
FN_END mako_cadp_scan_due

/* --------------------------------------------------------------------------
 * mako_cadp_session_id(u8 out_id[32], u64 proof_source,
 *                      const u8 game_addr[20], u64 invalid_index) -> i64
 * Derives deterministic, domain-separated challenger proof session ID:
 *   keccak256("base/challenger/proof-session/v2:" || subtype || ":"
 *             || game_addr[20] || ":" || be64(invalid_index))
 * subtype = "tee/aws_nitro" (DSRC_TEE=0) or "zk/sp1/snark_plonk" (DSRC_ZK=1).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_session_id
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..127] = preimage buffer (max 81 bytes, 96B slot). */
    cmp     x1, #DSRC_ZK
    b.hi    .Lsid_inv
    mov     x19, x0                 /* out_id */
    add     x4, sp, #32             /* dst */
    /* "base/cha" = 62 61 73 65 2f 63 68 61 */
    movz    x5, #0x6162
    movk    x5, #0x6573, lsl #16
    movk    x5, #0x632f, lsl #32
    movk    x5, #0x6168, lsl #48
    /* "llenger/" = 6c 6c 65 6e 67 65 72 2f */
    movz    x6, #0x6c6c
    movk    x6, #0x6e65, lsl #16
    movk    x6, #0x6567, lsl #32
    movk    x6, #0x2f72, lsl #48
    stp     x5, x6, [x4, #0]
    /* "proof-se" = 70 72 6f 6f 66 2d 73 65 */
    movz    x5, #0x7270
    movk    x5, #0x6f6f, lsl #16
    movk    x5, #0x2d66, lsl #32
    movk    x5, #0x6573, lsl #48
    /* "ssion/v2" = 73 73 69 6f 6e 2f 76 32 */
    movz    x6, #0x7373
    movk    x6, #0x6f69, lsl #16
    movk    x6, #0x2f6e, lsl #32
    movk    x6, #0x3276, lsl #48
    stp     x5, x6, [x4, #16]
    mov     w5, #0x3a               /* ':' */
    strb    w5, [x4, #32]
    cbnz    x1, .Lsid_zk
    /* "tee/aws_" = 74 65 65 2f 61 77 73 5f */
    movz    x5, #0x6574
    movk    x5, #0x2f65, lsl #16
    movk    x5, #0x7761, lsl #32
    movk    x5, #0x5f73, lsl #48
    stur    x5, [x4, #33]
    /* "nitro:" = 6e 69 74 72 6f 3a (4 + 2 bytes) */
    movz    w6, #0x696e
    movk    w6, #0x7274, lsl #16
    stur    w6, [x4, #41]
    movz    w7, #0x3a6f
    sturh   w7, [x4, #45]
    add     x8, x4, #47             /* tail dst */
    mov     x20, #76                /* total len = 47 + 20 + 1 + 8 */
    b       .Lsid_tail
.Lsid_zk:
    /* "zk/sp1/s" = 7a 6b 2f 73 70 31 2f 73 */
    movz    x5, #0x6b7a
    movk    x5, #0x732f, lsl #16
    movk    x5, #0x3170, lsl #32
    movk    x5, #0x732f, lsl #48
    /* "nark_plo" = 6e 61 72 6b 5f 70 6c 6f */
    movz    x6, #0x616e
    movk    x6, #0x6b72, lsl #16
    movk    x6, #0x705f, lsl #32
    movk    x6, #0x6f6c, lsl #48
    stur    x5, [x4, #33]
    stur    x6, [x4, #41]
    /* "nk:" = 6e 6b 3a */
    movz    w7, #0x6b6e
    sturh   w7, [x4, #49]
    mov     w5, #0x3a
    strb    w5, [x4, #51]
    add     x8, x4, #52             /* tail dst */
    mov     x20, #81                /* total len = 52 + 20 + 1 + 8 */
.Lsid_tail:
    ldp     x5, x6, [x2, #0]
    ldr     w7, [x2, #16]
    stur    x5, [x8, #0]
    stur    x6, [x8, #8]
    stur    w7, [x8, #16]
    mov     w5, #0x3a
    strb    w5, [x8, #20]
    rev     x9, x3                  /* invalid_index BE64 */
    stur    x9, [x8, #21]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    b       .Lsid_ret
.Lsid_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsid_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_cadp_session_id

/* --------------------------------------------------------------------------
 * mako_cadp_encode_zk_dispute(u8 *out, u64 out_cap, u64 result_kind,
 *                             u64 sp1_variant, const u8 vkey4[4],
 *                             const u8 *proof, u64 proof_len,
 *                             u64 has_tee_2fa) -> i64
 * Rejects non-SnarkPlonk proof results; delegates seal encoding to
 * mako_zk_encode_plonk_seal.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_encode_zk_dispute
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    /* [sp,#16] = out_written (u64) */
    cmp     x2, #CADP_PROOF_ZK_PLONK
    b.ne    .Lezk_inv
    mov     x2, x3                  /* sp1_variant */
    mov     x3, x4                  /* vkey4 */
    mov     x4, x5                  /* proof */
    mov     x5, x6                  /* proof_len */
    mov     x6, x7                  /* has_tee_2fa */
    add     x7, sp, #16             /* out_written */
    bl      SYM(mako_zk_encode_plonk_seal)
    cbnz    x0, .Lezk_ret
    ldr     x0, [sp, #16]
    b       .Lezk_ret
.Lezk_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lezk_ret:
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_cadp_encode_zk_dispute

/* --------------------------------------------------------------------------
 * mako_cadp_encode_tee_dispute(u8 *out, u64 out_cap, u64 result_kind,
 *                              const u8 prop_root[32],
 *                              const u8 expected_root[32],
 *                              const u8 sig65[65]) -> i64
 * Rejects non-TEE results (INVALID), checks prop_root == expected_root
 * (CRYPTO), enforces out_cap >= 66 (BOUNDS), and encodes 66B TEE dispute
 * proof via mako_av_encode_tee_dispute_proof. Returns 66 on success.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_encode_tee_dispute
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    cmp     x2, #CADP_PROOF_TEE
    b.ne    .Letd_inv
    cmp     x1, #AV_TEE_DISPUTE_LEN
    b.lo    .Letd_bnd
    mov     x19, x0                 /* out */
    mov     x20, x5                 /* sig65 */
    mov     x0, x3                  /* prop_root */
    mov     x1, x4                  /* expected_root */
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Letd_crypto
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_av_encode_tee_dispute_proof)
    cbnz    x0, .Letd_ret
    mov     x0, #AV_TEE_DISPUTE_LEN
    b       .Letd_ret
.Letd_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Letd_ret
.Letd_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Letd_ret
.Letd_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Letd_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cadp_encode_tee_dispute

/* --------------------------------------------------------------------------
 * mako_cadp_build_dispute_call(u8 *out, u64 out_cap, u64 source, u64 intent,
 *                              const u8 *proof, u64 proof_len,
 *                              u64 root_idx, const u8 root[32]) -> i64
 * Enforces challenger security invariants before ABI encoding:
 *   1. source in {DSRC_TEE, DSRC_ZK}, intent in {DINT_CHALLENGE, DINT_NULLIFY}
 *   2. TEE source can NEVER submit challenge() (only nullify())
 *   3. proof_len >= 1 and proof[0] == source (type-byte matches source)
 * Delegates to mako_av_encode_dispute_call.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_build_dispute_call
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x2, #DSRC_ZK
    b.hi    .Lbdc_inv
    cmp     x3, #DINT_NULLIFY
    b.hi    .Lbdc_inv
    cbnz    x2, .Lbdc_chk_proof
    cbz     x3, .Lbdc_inv           /* source==TEE && intent==CHALLENGE forbidden */
.Lbdc_chk_proof:
    cbz     x5, .Lbdc_inv
    ldrb    w8, [x4, #0]
    cmp     x8, x2
    b.ne    .Lbdc_inv
    /* is_challenge = (intent == DINT_CHALLENGE) ? 1 : 0 */
    cmp     x3, #DINT_CHALLENGE
    cset    x2, eq
    mov     x3, x4                  /* proof */
    mov     x4, x5                  /* proof_len */
    mov     x5, x6                  /* root_idx */
    mov     x6, x7                  /* root */
    bl      SYM(mako_av_encode_dispute_call)
    b       .Lbdc_ret
.Lbdc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdc_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cadp_build_dispute_call

/* --------------------------------------------------------------------------
 * mako_cadp_encode_bond_call(u8 *out, u64 out_cap, u64 bond_action) -> i64
 * Encodes 4-byte AggregateVerifier calldata for bond claiming:
 *   BCLAIM_RESOLVE (1)  -> resolve()     (0x2810e1d6)
 *   BCLAIM_UNLOCK (2)   -> claimCredit() (0x1333db2e)
 *   BCLAIM_WITHDRAW (3) -> claimCredit() (0x1333db2e)
 * Returns 4 on success, MAKO_ERR_BOUNDS if out_cap < 4, else MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_encode_bond_call
    cmp     x2, #BCLAIM_RESOLVE
    b.lo    .Lebc_inv
    cmp     x2, #BCLAIM_WITHDRAW
    b.hi    .Lebc_inv
    cmp     x1, #4
    b.lo    .Lebc_bnd
    cmp     x2, #BCLAIM_RESOLVE
    b.ne    .Lebc_claim
    movz    x3, #0xe1d6
    movk    x3, #0x2810, lsl #16
    b       .Lebc_store
.Lebc_claim:
    movz    x3, #0xdb2e
    movk    x3, #0x1333, lsl #16
.Lebc_store:
    rev     x3, x3
    lsr     x3, x3, #32
    str     w3, [x0, #0]
    mov     x0, #4
    ret
.Lebc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lebc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cadp_encode_bond_call

/* --------------------------------------------------------------------------
 * mako_cadp_submit_step(MakoZkTxSubmit *tx, u64 now_s, u64 receipt_ok,
 *                       u64 txmgr_err, u64 revert_sel_u32, u64 bump_pct,
 *                       u64 fee_cap, u64 *out_drev) -> i64 (SUBM_ACT_*)
 * Bridges ChallengeSubmitter tx outcome + KnownRevert selector classification
 * into mako_zk_tx_submit_step (EIP-1559 RBF fee bump / terminal drop).
 * Writes DREV_* code to *out_drev.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_submit_step
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* tx */
    mov     x20, x1                 /* now_s */
    mov     x21, x4                 /* revert_sel_u32 */
    mov     x22, x5                 /* bump_pct */
    mov     x23, x6                 /* fee_cap */
    mov     x24, x7                 /* out_drev */
    /* confirmed = (txmgr_err == 0 && receipt_ok != 0) ? 1 : 0 */
    cbnz    x3, .Lcss_fail
    cbz     x2, .Lcss_fail
    mov     x25, #1                 /* mined_ok */
    mov     x26, #0                 /* reverted */
    mov     x0, #DREV_NONE
    str     x0, [x24]
    mov     x21, #0
    b       .Lcss_step
.Lcss_fail:
    mov     x25, #0                 /* mined_ok */
    cbz     x21, .Lcss_trans
    mov     x26, #1                 /* reverted (known/onchain selector) */
    mov     x0, x21
    bl      SYM(mako_subm_classify_revert)
    cbnz    x0, .Lcss_set_drev
    mov     x0, #DREV_TRANSIENT
    b       .Lcss_set_drev
.Lcss_trans:
    mov     x26, #0                 /* transient txmgr error -> fee bump */
    mov     x0, #DREV_TRANSIENT
.Lcss_set_drev:
    str     x0, [x24]
.Lcss_step:
    mov     x0, x19                 /* tx */
    mov     x1, x20                 /* now_s */
    mov     x2, x25                 /* mined_ok */
    mov     x3, x26                 /* reverted */
    mov     x4, x21                 /* revert_sel_u32 */
    mov     x5, x22                 /* bump_pct */
    mov     x6, x23                 /* fee_cap */
    bl      SYM(mako_zk_tx_submit_step)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cadp_submit_step

/* --------------------------------------------------------------------------
 * mako_cadp_eval_bond_game(const MakoBondGameState *game,
 *                          const u8 *claim_addrs, u64 addr_count,
 *                          u64 now_s, u64 weth_delay_s) -> u64 (BCLAIM_*)
 * Exact BondManager::evaluate_game_for_bonds + DelayedWETH hold-period check:
 *   - Unresolved (resolved_at == 0): RESOLVE iff game_over != 0 and either
 *     bond_recipient or non-zero zk_prover is in claim_addrs.
 *   - Resolved (resolved_at != 0): requires bond_recipient in claim_addrs,
 *     bond_claimed == 0, bond_wei != 0; UNLOCK if !bond_unlocked, else
 *     WITHDRAW iff overflow-safe now_s >= unlock_ts && now_s - unlock_ts >= delay.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_eval_bond_game
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x2, .Lebg_none
    cmp     x2, #CADP_ADDR_MAX
    b.hi    .Lebg_none
    mov     x19, x0                 /* game */
    mov     x20, x1                 /* claim_addrs */
    mov     x21, x2                 /* addr_count */
    mov     x22, x3                 /* now_s */
    mov     x23, x4                 /* weth_delay_s */
    /* Check if bond_recipient is in claim_addrs. */
    add     x0, x19, #BGAM_BOND_RECIPIENT
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_cadp_addr_in_set)
    mov     x24, x0                 /* in_recipient */
    ldr     x5, [x19, #BGAM_RESOLVED_AT]
    cbnz    x5, .Lebg_resolved
    /* Unresolved: allow resolve if game_over && (in_recipient || in_nz_zk). */
    ldr     x6, [x19, #BGAM_GAME_OVER]
    cbz     x6, .Lebg_none
    cbnz    x24, .Lebg_resolve
    add     x0, x19, #BGAM_ZK_PROVER
    bl      SYM(mako_cadp_addr20_is_zero)
    cbnz    x0, .Lebg_none
    add     x0, x19, #BGAM_ZK_PROVER
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_cadp_addr_in_set)
    cbz     x0, .Lebg_none
.Lebg_resolve:
    mov     x0, #BCLAIM_RESOLVE
    b       .Lebg_ret
.Lebg_resolved:
    cbz     x24, .Lebg_none
    ldr     x6, [x19, #BGAM_BOND_CLAIMED]
    cbnz    x6, .Lebg_none
    ldr     x2, [x19, #BGAM_BOND_WEI]
    cbz     x2, .Lebg_none
    ldr     x7, [x19, #BGAM_BOND_UNLOCKED]
    cbz     x7, .Lebg_unlock
    /* Delegate mature DelayedWETH hold-period check to mako_cdrv_bond_classify. */
    mov     x0, #1                  /* game_status = resolved */
    mov     x1, #1                  /* is_claim_addr */
    ldr     x3, [x19, #BGAM_UNLOCK_TS]
    cbz     x3, .Lebg_none          /* unlocked flag set but missing unlock_ts */
    mov     x4, x22                 /* now_s */
    mov     x5, x23                 /* weth_delay_s */
    mov     x6, #0                  /* can_resolve unused */
    bl      SYM(mako_cdrv_bond_classify)
    b       .Lebg_ret
.Lebg_unlock:
    mov     x0, #BCLAIM_UNLOCK
    b       .Lebg_ret
.Lebg_none:
    mov     x0, #BCLAIM_NONE
.Lebg_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cadp_eval_bond_game

/* --------------------------------------------------------------------------
 * mako_cadp_write_plan_item(MakoBondPlanItem *dst,
 *                           const MakoBondGameState *game, u64 action) -> void
 * Pure leaf copying one 64B planned bond-claim item from game snapshot.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_write_plan_item
    ldp     x3, x4, [x1, #BGAM_GAME_ADDR]
    ldr     w5, [x1, #(BGAM_GAME_ADDR + 16)]
    ldr     x6, [x1, #BGAM_GAME_INDEX]
    stp     x3, x4, [x0, #BPLN_GAME_ADDR]
    str     w5, [x0, #(BPLN_GAME_ADDR + 16)]
    str     wzr, [x0, #(BPLN_GAME_ADDR + 20)]
    str     x6, [x0, #BPLN_GAME_INDEX]
    ldp     x3, x4, [x1, #BGAM_BOND_RECIPIENT]
    ldr     w5, [x1, #(BGAM_BOND_RECIPIENT + 16)]
    stp     x3, x4, [x0, #BPLN_RECIPIENT]
    str     w5, [x0, #(BPLN_RECIPIENT + 16)]
    str     wzr, [x0, #(BPLN_RECIPIENT + 20)]
    str     x2, [x0, #BPLN_ACTION]
    ret
FN_END mako_cadp_write_plan_item

/* --------------------------------------------------------------------------
 * mako_cadp_plan_bond_batch(const MakoBondGameState *games, u64 game_count,
 *                           const u8 *claim_addrs, u64 addr_count,
 *                           u64 now_s, u64 weth_delay_s,
 *                           MakoBondPlanItem *out_items, u64 out_cap) -> i64
 * Scans up to CADP_BOND_MAX_BATCH (64) games and emits actionable bond claims
 * (RESOLVE / UNLOCK / WITHDRAW) into out_items[0..out_cap-1].
 * Returns number of emitted actions (<= out_cap), or MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cadp_plan_bond_batch
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    cmp     x1, #CADP_BOND_MAX_BATCH
    b.hi    .Lpbb_inv
    cmp     x3, #CADP_ADDR_MAX
    b.hi    .Lpbb_inv
    cmp     x7, #CADP_BOND_MAX_BATCH
    b.hi    .Lpbb_inv
    mov     x19, x0                 /* games */
    mov     x20, x1                 /* game_count */
    mov     x21, x2                 /* claim_addrs */
    mov     x22, x3                 /* addr_count */
    mov     x23, x4                 /* now_s */
    mov     x24, x5                 /* weth_delay_s */
    mov     x25, x6                 /* out_items */
    mov     x26, x7                 /* out_cap */
    mov     x27, #0                 /* idx */
    mov     x28, #0                 /* written */
.Lpbb_loop:
    cmp     x27, x20
    b.hs    .Lpbb_done
    cmp     x28, x26
    b.hs    .Lpbb_done
    add     x0, x19, x27, lsl #7
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_cadp_eval_bond_game)
    cbz     x0, .Lpbb_next
    mov     x2, x0                  /* action */
    add     x0, x25, x28, lsl #6
    add     x1, x19, x27, lsl #7
    bl      SYM(mako_cadp_write_plan_item)
    add     x28, x28, #1
.Lpbb_next:
    add     x27, x27, #1
    b       .Lpbb_loop
.Lpbb_done:
    mov     x0, x28
    b       .Lpbb_ret
.Lpbb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpbb_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_cadp_plan_bond_batch
