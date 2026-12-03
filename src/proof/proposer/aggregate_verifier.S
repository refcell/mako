/* OP Stack AggregateVerifier & TEEProverRegistry ABI and ProofEncoder codecs.
 *
 * Parity with base-proof-contracts (aggregate_verifier.rs, tee_prover_registry.rs)
 * and base-proof-primitives (proof_encoder.rs). Pure AArch64, zero external deps.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_av_normalize_v(u64 v) -> i64
 * Normalizes ECDSA recovery id: 0->27, 1->28, 27->27, 28->28; else MAKO_ERR_CRYPTO.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_normalize_v
    cmp     x0, #1
    b.ls    .Lav_add27
    cmp     x0, #27
    b.eq    .Lav_keep
    cmp     x0, #28
    b.eq    .Lav_keep
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lav_add27:
    add     x0, x0, #27
.Lav_keep:
    ret
FN_END mako_av_normalize_v

/* --------------------------------------------------------------------------
 * mako_av_supports_fork_intervals(u64 major, u64 minor) -> u64
 * True iff (major, minor) >= (0, 3) (AggregateVerifier >= 0.3.0 Denim fork ABI).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_supports_fork_intervals
    cbnz    x0, .Lav_fi_yes
    cmp     x1, #3
    cset    x0, hs
    ret
.Lav_fi_yes:
    mov     x0, #1
    ret
FN_END mako_av_supports_fork_intervals

/* --------------------------------------------------------------------------
 * mako_av_encode_tee_init_proof(u8 out[130], const u8 sig[65],
 *                               const u8 l1_hash[32], u64 l1_num) -> i64
 * Encodes 130B initializeWithInitData proof:
 *   [0]       AV_PROOF_TYPE_TEE (0)
 *   [1..32]   l1_hash[32]
 *   [33..64]  BE uint256(l1_num)
 *   [65..129] sig[0..63] || normalize_v(sig[64])
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_encode_tee_init_proof
    ldrb    w4, [x1, #64]
    cmp     x4, #1
    b.ls    .Lav_ti_add27
    cmp     x4, #27
    b.eq    .Lav_ti_vok
    cmp     x4, #28
    b.eq    .Lav_ti_vok
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lav_ti_add27:
    add     x4, x4, #27
.Lav_ti_vok:
    /* Hoist all input reads before writing out. */
    ldp     x5, x6, [x2, #0]
    ldp     x7, x8, [x2, #16]
    ldp     x9, x10, [x1, #0]
    ldp     x11, x12, [x1, #16]
    ldp     x13, x14, [x1, #32]
    ldp     x15, x16, [x1, #48]
    rev     x3, x3
    strb    wzr, [x0, #0]
    str     x5, [x0, #1]
    str     x6, [x0, #9]
    str     x7, [x0, #17]
    str     x8, [x0, #25]
    str     xzr, [x0, #33]
    str     xzr, [x0, #41]
    str     xzr, [x0, #49]
    str     x3, [x0, #57]
    str     x9, [x0, #65]
    str     x10, [x0, #73]
    str     x11, [x0, #81]
    str     x12, [x0, #89]
    str     x13, [x0, #97]
    str     x14, [x0, #105]
    str     x15, [x0, #113]
    str     x16, [x0, #121]
    strb    w4, [x0, #129]
    mov     x0, #AV_TEE_INIT_PROOF_LEN
    ret
FN_END mako_av_encode_tee_init_proof

/* --------------------------------------------------------------------------
 * mako_av_encode_tee_dispute_proof(u8 out[66], const u8 sig[65]) -> i64
 * Encodes 66B compact TEE proof: [0]=0 || sig[0..63] || normalize_v(sig[64]).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_encode_tee_dispute_proof
    ldrb    w2, [x1, #64]
    cmp     x2, #1
    b.ls    .Lav_td_add27
    cmp     x2, #27
    b.eq    .Lav_td_vok
    cmp     x2, #28
    b.eq    .Lav_td_vok
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lav_td_add27:
    add     x2, x2, #27
.Lav_td_vok:
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x1, #32]
    ldp     x9, x10, [x1, #48]
    strb    wzr, [x0, #0]
    str     x3, [x0, #1]
    str     x4, [x0, #9]
    str     x5, [x0, #17]
    str     x6, [x0, #25]
    str     x7, [x0, #33]
    str     x8, [x0, #41]
    str     x9, [x0, #49]
    str     x10, [x0, #57]
    strb    w2, [x0, #65]
    mov     x0, #AV_TEE_DISPUTE_LEN
    ret
FN_END mako_av_encode_tee_dispute_proof

/* --------------------------------------------------------------------------
 * mako_av_encode_zk_dispute_proof(u8 *out, u64 out_cap,
 *                                 const u8 *zk_proof, u64 zk_len) -> i64
 * Encodes compact ZK proof: [0]=AV_PROOF_TYPE_ZK(1) || zk_proof[0..zk_len-1].
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_encode_zk_dispute_proof
    cmp     x3, #AV_MAX_ZK_PROOF_LEN
    b.hi    .Lav_zk_inval
    add     x4, x3, #1
    cmp     x1, x4
    b.lo    .Lav_zk_short
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4
    mov     w5, #AV_PROOF_TYPE_ZK
    strb    w5, [x0, #0]
    add     x0, x0, #1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lav_zk_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lav_zk_short:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_av_encode_zk_dispute_proof

/* --------------------------------------------------------------------------
 * mako_av_encode_verify_proposal_call(u8 *out, u64 out_cap,
 *                                     const u8 *proof, u64 proof_len) -> i64
 * ABI-encodes verifyProposalProof(bytes) (selector 0xcfcf984b).
 * Layout (68 + padded32(proof_len) bytes):
 *   [0..3]   0xcf, 0xcf, 0x98, 0x4b
 *   [4..35]  BE uint256(32)
 *   [36..67] BE uint256(proof_len)
 *   [68..]   proof[0..proof_len-1] right-zero-padded to 32B multiple
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_encode_verify_proposal_call
    mov     x4, #(AV_MAX_ZK_PROOF_LEN + 1)
    cmp     x3, x4
    b.hi    .Lav_vp_inval
    add     x5, x3, #31
    and     x5, x5, #~31
    add     x6, x5, #68
    cmp     x1, x6
    b.lo    .Lav_vp_short
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x5
    mov     x23, x6
    /* Zero full header + padded payload, then fill header + copy payload. */
    mov     x1, x6
    bl      SYM(mako_bytes_zero)
    movz    w7, #0xcfcf
    movk    w7, #0x4b98, lsl #16
    str     w7, [x19, #0]
    mov     w8, #32
    strb    w8, [x19, #35]
    rev     x9, x21
    str     x9, [x19, #60]
    add     x0, x19, #68
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bytes_copy)
    mov     x0, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lav_vp_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lav_vp_short:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_av_encode_verify_proposal_call

/* --------------------------------------------------------------------------
 * mako_av_encode_dispute_call(u8 *out, u64 out_cap, u64 is_challenge,
 *                             const u8 *proof, u64 proof_len,
 *                             u64 root_idx, const u8 root[32]) -> i64
 * ABI-encodes nullify(bytes,uint256,bytes32) (0xb97cb80f, is_challenge==0)
 * or challenge(bytes,uint256,bytes32) (0xe41f96ad, is_challenge!=0).
 * Enforces proof_len in [1..1025], proof[0] in {0,1} (and ==1 for challenge).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_encode_dispute_call
    cbz     x4, .Lav_dc_inval
    mov     x7, #(AV_MAX_ZK_PROOF_LEN + 1)
    cmp     x4, x7
    b.hi    .Lav_dc_inval
    ldrb    w8, [x3, #0]
    cbnz    x2, .Lav_dc_chk_zk
    cmp     w8, #AV_PROOF_TYPE_ZK
    b.hi    .Lav_dc_inval
    b       .Lav_dc_len_chk
.Lav_dc_chk_zk:
    cmp     w8, #AV_PROOF_TYPE_ZK
    b.ne    .Lav_dc_inval
.Lav_dc_len_chk:
    add     x9, x4, #31
    and     x9, x9, #~31
    add     x10, x9, #132
    cmp     x1, x10
    b.lo    .Lav_dc_short
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x25, x10
    mov     x1, x10
    bl      SYM(mako_bytes_zero)
    /* Selector: 0xb97cb80f (nullify) or 0xe41f96ad (challenge) in LE bytes. */
    movz    w7, #0x7cb9
    movk    w7, #0x0fb8, lsl #16
    movz    w8, #0x1fe4
    movk    w8, #0xad96, lsl #16
    cmp     x20, #0
    csel    w7, w7, w8, eq
    str     w7, [x19, #0]
    mov     w9, #96
    strb    w9, [x19, #35]
    rev     x10, x23
    str     x10, [x19, #60]
    ldp     x11, x12, [x24, #0]
    ldp     x13, x14, [x24, #16]
    str     x11, [x19, #68]
    str     x12, [x19, #76]
    str     x13, [x19, #84]
    str     x14, [x19, #92]
    rev     x15, x22
    str     x15, [x19, #124]
    add     x0, x19, #132
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bytes_copy)
    mov     x0, x25
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lav_dc_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lav_dc_short:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_av_encode_dispute_call

/* --------------------------------------------------------------------------
 * mako_av_encode_signer_query(u8 out[36], u64 query_kind,
 *                             const u8 signer[20]) -> i64
 * ABI-encodes 36B TEEProverRegistry single-address query/mutation calldata:
 *   0: isValidSigner(address)      0xd5f50582
 *   1: isRegisteredSigner(address) 0xd2560056
 *   2: signerImageHash(address)    0x86b4ebd3
 *   3: deregisterSigner(address)   0x0ba24fe0
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_encode_signer_query
    cmp     x1, #AV_REG_DEREGISTER_SIGNER
    b.hi    .Lav_sq_inval
    /* Hoist signer[20] loads before stores. */
    ldp     x4, x5, [x2, #0]
    ldr     w6, [x2, #16]
    cbz     x1, .Lav_sq_0
    cmp     x1, #1
    b.eq    .Lav_sq_1
    cmp     x1, #2
    b.eq    .Lav_sq_2
    movz    w3, #0xa20b
    movk    w3, #0xe04f, lsl #16
    b       .Lav_sq_wr
.Lav_sq_0:
    movz    w3, #0xf5d5
    movk    w3, #0x8205, lsl #16
    b       .Lav_sq_wr
.Lav_sq_1:
    movz    w3, #0x56d2
    movk    w3, #0x5600, lsl #16
    b       .Lav_sq_wr
.Lav_sq_2:
    movz    w3, #0xb486
    movk    w3, #0xd3eb, lsl #16
.Lav_sq_wr:
    str     w3, [x0, #0]
    str     xzr, [x0, #4]
    str     wzr, [x0, #12]
    str     x4, [x0, #16]
    str     x5, [x0, #24]
    str     w6, [x0, #32]
    mov     x0, #36
    ret
.Lav_sq_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_av_encode_signer_query

/* --------------------------------------------------------------------------
 * mako_av_classify_revert(const u8 *data, u64 len) -> u64
 * Maps 4-byte Solidity custom-error selector to AV_ERR_* (0..14).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_av_classify_revert
    cmp     x1, #4
    b.lo    .Lav_rv_unk
    ldr     w2, [x0, #0]
    rev     x2, x2
    lsr     x2, x2, #32
    mov     x0, #AV_ERR_INVALID_PROOF
    movz    w3, #0xe339
    movk    w3, #0x09bd, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_NULLIFIED
    movz    w3, #0xe864
    movk    w3, #0xbcf3, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_ALREADY_PROVEN
    movz    w3, #0x297a
    movk    w3, #0x7141, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_INVALID_SIGNER
    movz    w3, #0xaf43
    movk    w3, #0xbf18, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_L1_ORIGIN_TOO_OLD
    movz    w3, #0x8f81
    movk    w3, #0x0f0b, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_ROOT_SAME
    movz    w3, #0xfae6
    movk    w3, #0xbbca, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_ROOT_MISMATCH
    movz    w3, #0xa6cf
    movk    w3, #0xf33f, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_BAD_INDEX
    movz    w3, #0x61fd
    movk    w3, #0xa6c6, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_BAD_PROOF_TYPE
    movz    w3, #0x70ab
    movk    w3, #0x69ed, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_MISSING_PROOF
    movz    w3, #0x2d38
    movk    w3, #0x2582, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_INVALID_PROPOSER
    movz    w3, #0x708f
    movk    w3, #0x77f1, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_ALREADY_RESOLVED
    movz    w3, #0x4581
    movk    w3, #0xf1a9, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_NOT_PROPER_GAME
    movz    w3, #0x4fdb
    movk    w3, #0x7c3e, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
    mov     x0, #AV_ERR_INVALID_PARENT
    movz    w3, #0x19f7
    movk    w3, #0x3461, lsl #16
    cmp     w2, w3
    b.eq    .Lav_rv_ret
.Lav_rv_unk:
    mov     x0, #AV_ERR_UNKNOWN
.Lav_rv_ret:
    ret
FN_END mako_av_classify_revert
