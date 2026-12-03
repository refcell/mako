/* Nitro TEE prover, attestation validator, CertManager keys & TEE+ZK dual-proof arbiter.
 *
 * Parity with base-proof-tee-{nitro-enclave,nitro-verifier,registrar} and AggregateVerifier.
 * Pure AArch64, zero external runtime dependencies.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

SECTION_RODATA
.p2align 3
/* Full-DER Keccak-256 of pinned AWS Nitro root certificate (planner.rs). */
L_tee_pinned_root:
    .byte 0x31,0x1d,0x96,0xfc,0xd5,0xc5,0xe0,0xcc,0xf7,0x2e,0xf5,0x48,0xe2,0xea,0x7d,0x4c
    .byte 0x0c,0xd5,0x3a,0xd7,0xc4,0xcc,0x49,0xe6,0x74,0x71,0xae,0xd4,0x1d,0x61,0xf1,0x85

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_tee_pcr0_image_hash(u8 out_hash[32], const u8 pcr0[48]) -> i64
 * Rejects all-zero 48B AWS Nitro debug-mode PCR0 (MAKO_ERR_CRYPTO);
 * otherwise writes keccak256(pcr0[0..48]) to out_hash and returns 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_pcr0_image_hash
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x6, x6, x7
    orr     x2, x2, x4
    orr     x2, x2, x6
    cbz     x2, .Ltp_zero
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, #TEE_PCR_LEN
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Ltp_zero:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_tee_pcr0_image_hash

/* --------------------------------------------------------------------------
 * mako_tee_signer_from_pubkey(u8 out_addr[20], const u8 pubkey[65]) -> i64
 * Requires 65B uncompressed SEC1 point (0x04 || x[32] || y[32]) with x!=0, y!=0.
 * Derives Ethereum signer address = keccak256(pubkey[1..65])[12..32].
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_signer_from_pubkey
    ldrb    w2, [x1, #0]
    cmp     w2, #0x04
    b.ne    .Ltsp_bad
    /* Check x[32] != 0 and y[32] != 0 (unaligned 8B loads on +1..+64). */
    ldr     x3, [x1, #1]
    ldr     x4, [x1, #9]
    ldr     x5, [x1, #17]
    ldr     x6, [x1, #25]
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbz     x3, .Ltsp_bad
    ldr     x7, [x1, #33]
    ldr     x8, [x1, #41]
    ldr     x9, [x1, #49]
    ldr     x10, [x1, #57]
    orr     x7, x7, x8
    orr     x9, x9, x10
    orr     x7, x7, x9
    cbz     x7, .Ltsp_bad
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63] = digest[32] */
    mov     x19, x0
    add     x0, sp, #32
    add     x1, x1, #1
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldr     x2, [sp, #44]           /* digest[12..19] */
    ldr     x3, [sp, #52]           /* digest[20..27] */
    ldr     w4, [sp, #60]           /* digest[28..31] */
    stp     x2, x3, [x19, #0]
    str     w4, [x19, #16]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ltsp_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_tee_signer_from_pubkey

/* --------------------------------------------------------------------------
 * mako_tee_cert_revocation_id(u8 out_id[32], const u8 *issuer, u64 issuer_len,
 *                             const u8 *serial, u64 serial_len) -> i64
 * CertManager._certIdentity: keccak256(keccak256(issuer) || keccak256(serial)).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_cert_revocation_id
    cbz     x2, .Ltcr_inv
    cmp     x2, #1024
    b.hi    .Ltcr_inv
    cbz     x4, .Ltcr_inv
    cmp     x4, #64
    b.hi    .Ltcr_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=issuer_hash(32B), [80..111]=serial_hash(32B) */
    mov     x19, x0                 /* out_id */
    mov     x20, x3                 /* serial */
    mov     x21, x4                 /* serial_len */
    add     x0, sp, #48
    bl      SYM(mako_keccak256)     /* issuer_hash = keccak256(issuer, issuer_len) */
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)     /* serial_hash = keccak256(serial, serial_len) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #64
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ltcr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tee_cert_revocation_id

/* --------------------------------------------------------------------------
 * mako_tee_validate_attestation_meta(const MakoTeeAttestMeta *meta,
 *                                    u64 now_ms, u64 max_age_ms) -> i64
 * Enforces NitroValidator M-02 bounds + SignerManager attestation freshness.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_validate_attestation_meta
    ldp     x3, x4, [x0, #TEE_META_TS_MS]       /* ts_ms, mod_len */
    ldp     x5, x6, [x0, #TEE_META_CA_CNT]      /* ca_cnt, pcr_cnt */
    ldp     x7, x8, [x0, #TEE_META_LEAF_LEN]    /* leaf_len, pub_len */
    ldp     x9, x10, [x0, #TEE_META_UDATA_LEN]  /* udata_len, nonce_len */
    cbz     x3, .Ltm_inv
    cmp     x3, x1
    b.hi    .Ltm_inv                /* ts_ms > now_ms (future attestation) */
    sub     x11, x1, x3
    cmp     x11, x2
    b.hi    .Ltm_inv                /* stale attestation (> max_age_ms) */
    cbz     x4, .Ltm_inv
    cmp     x4, #256
    b.hi    .Ltm_inv
    cmp     x5, #2
    b.lo    .Ltm_inv
    cmp     x5, #32
    b.hi    .Ltm_inv
    cbz     x6, .Ltm_inv
    cmp     x6, #32
    b.hi    .Ltm_inv
    cbz     x7, .Ltm_inv
    cmp     x7, #1024
    b.hi    .Ltm_inv
    cmp     x8, #TEE_PUBKEY_LEN
    b.ne    .Ltm_inv
    cmp     x9, #512
    b.hi    .Ltm_inv
    cmp     x10, #512
    b.hi    .Ltm_inv
    mov     x0, #MAKO_OK
    ret
.Ltm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tee_validate_attestation_meta

/* --------------------------------------------------------------------------
 * mako_tee_check_root_cert_pin(const u8 *root_cert_der, u64 der_len) -> i64
 * Verifies keccak256(root_cert_der) == AWS Nitro PINNED_ROOT_CERT_HASH.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_check_root_cert_pin
    cbz     x1, .Ltrp_inv
    cmp     x1, #TEE_MAX_DER_LEN
    b.hi    .Ltrp_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* [16..47] = cert_hash[32] */
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #16
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_tee_pinned_root)
    ADD_PAGEOFF(x1, L_tee_pinned_root)
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Ltrp_mismatch
    mov     x0, #MAKO_OK
    b       .Ltrp_ret
.Ltrp_mismatch:
    mov     x0, #MAKO_ERR_CRYPTO
.Ltrp_ret:
    ldp     x29, x30, [sp], #48
    ret
.Ltrp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tee_check_root_cert_pin

/* --------------------------------------------------------------------------
 * mako_tee_verify_proposal_sig(const u8 expected_signer[20],
 *                              const u8 *journal, u64 journal_len,
 *                              const u8 sig[65]) -> i64
 * Verifies EIP-2 low-s secp256k1 signature over keccak256(journal) matches
 * expected_signer[20]. Returns 0 on match, MAKO_ERR_INVALID / MAKO_ERR_CRYPTO.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_verify_proposal_sig
    cmp     x2, #TEE_MIN_JOURNAL_LEN
    b.lo    .Ltps_inv
    cmp     x2, #TEE_MAX_JOURNAL_LEN
    b.hi    .Ltps_inv
    ldrb    w4, [x3, #64]
    cmp     x4, #1
    b.ls    .Ltps_vok
    cmp     x4, #27
    b.eq    .Ltps_sub27
    cmp     x4, #28
    b.ne    .Ltps_bad
.Ltps_sub27:
    sub     x4, x4, #27
.Ltps_vok:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=digest(32B), [80..99]=recovered_addr(20B) */
    mov     x19, x0                 /* expected_signer */
    mov     x20, x3                 /* sig */
    mov     x21, x4                 /* recid in {0, 1} */
    add     x0, sp, #48
    bl      SYM(mako_keccak256)     /* digest = keccak256(journal, journal_len) */
    add     x0, sp, #80             /* out addr20 */
    add     x1, sp, #48             /* digest */
    mov     x2, x20                 /* r */
    add     x3, x20, #32            /* s */
    mov     x4, x21                 /* recid */
    mov     x5, #1                  /* enforce_low_s */
    bl      SYM(mako_secp_ecrecover_raw)
    cbz     x0, .Ltps_fail
    ldp     x4, x5, [sp, #80]
    ldr     w6, [sp, #96]
    ldp     x7, x8, [x19, #0]
    ldr     w9, [x19, #16]
    eor     x4, x4, x7
    eor     x5, x5, x8
    eor     w6, w6, w9
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Ltps_fail
    mov     x0, #MAKO_OK
    b       .Ltps_done
.Ltps_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Ltps_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ltps_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ltps_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_tee_verify_proposal_sig

/* --------------------------------------------------------------------------
 * mako_tee_verify_dual_proof(const u8 tee_root[32], const u8 zk_root[32],
 *                            u64 tee_valid, u64 zk_valid) -> i64
 * Evaluates AggregateVerifier TEE+ZK dual-proof agreement policy.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_tee_verify_dual_proof
    cmp     x2, #1
    b.hi    .Ltdp_inv
    cmp     x3, #1
    b.hi    .Ltdp_inv
    orr     x4, x2, x3
    cbz     x4, .Ltdp_none
    cbz     x3, .Ltdp_tee_only
    cbz     x2, .Ltdp_zk_only
    /* Both valid: compare 32B tee_root vs zk_root. */
    ldp     x5, x6, [x0, #0]
    ldp     x7, x8, [x0, #16]
    ldp     x9, x10, [x1, #0]
    ldp     x11, x12, [x1, #16]
    eor     x5, x5, x9
    eor     x6, x6, x10
    eor     x7, x7, x11
    eor     x8, x8, x12
    orr     x5, x5, x6
    orr     x7, x7, x8
    orr     x5, x5, x7
    cbnz    x5, .Ltdp_disagree
    mov     x0, #AV_DUAL_VERIFIED
    ret
.Ltdp_disagree:
    mov     x0, #AV_DUAL_DISAGREE
    ret
.Ltdp_tee_only:
    mov     x0, #AV_DUAL_TEE_ONLY
    ret
.Ltdp_zk_only:
    mov     x0, #AV_DUAL_ZK_ONLY
    ret
.Ltdp_none:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Ltdp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tee_verify_dual_proof
