/* Tests for Nitro TEE prover, attestation validator, CertManager keys & dual-proof arbiter. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

SECTION_RODATA
.p2align 3
/* Public secp256k1 generator G (uncompressed 65B SEC1: 0x04 || Gx || Gy), priv=1. */
L_tt_pub_g:
    .byte 0x04
    .byte 0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07
    .byte 0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    .byte 0x48,0x3a,0xda,0x77,0x26,0xa3,0xc4,0x65,0x5d,0xa4,0xfb,0xfc,0x0e,0x11,0x08,0xa8
    .byte 0xfd,0x17,0xb4,0x48,0xa6,0x85,0x54,0x19,0x9c,0x47,0xd0,0x8f,0xfb,0x10,0xd4,0xb8

/* Known Ethereum address for priv=1 (G): 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf. */
L_tt_addr_g:
    .byte 0x7e,0x5f,0x45,0x52,0x09,0x1a,0x69,0x12,0x5d,0x5d
    .byte 0xfc,0xb7,0xb8,0xc2,0x65,0x90,0x29,0x39,0x5b,0xdf

L_tt_issuer: .ascii "CN=aws-nitro-ca"
L_tt_serial: .byte 0x01,0x23,0x45,0x67

.text
.p2align 2

FN_BEGIN mako_test_proposer_tee_prover
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* Layout:
     * [16..63]=pcr0(48B), [64..95]=hash(32B), [96..127]=addr(32B),
     * [128..191]=meta(64B), [192..387]=journal(196B), [400..431]=digest(32B),
     * [432..463]=priv(32B), [464..495]=k(32B), [496..560]=sig(65B),
     * [576..607]=root_a(32B), [608..639]=root_b(32B) */

    /* 1. PCR0 debug-mode all-zero rejected; non-zero succeeds. */
    add     x0, sp, #16
    mov     x1, #48
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #64
    add     x1, sp, #16
    bl      SYM(mako_tee_pcr0_image_hash)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltt_fail
    mov     w2, #0xab
    strb    w2, [sp, #16]
    add     x0, sp, #64
    add     x1, sp, #16
    bl      SYM(mako_tee_pcr0_image_hash)
    cbnz    x0, .Ltt_fail

    /* 2. signer_from_pubkey(G) == 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf. */
    add     x0, sp, #96
    ADR_PAGE(x1, L_tt_pub_g)
    ADD_PAGEOFF(x1, L_tt_pub_g)
    bl      SYM(mako_tee_signer_from_pubkey)
    cbnz    x0, .Ltt_fail
    ADR_PAGE(x1, L_tt_addr_g)
    ADD_PAGEOFF(x1, L_tt_addr_g)
    ldp     x2, x3, [sp, #96]
    ldr     w4, [sp, #112]
    ldp     x5, x6, [x1, #0]
    ldr     w7, [x1, #16]
    cmp     x2, x5
    b.ne    .Ltt_fail
    cmp     x3, x6
    b.ne    .Ltt_fail
    cmp     w4, w7
    b.ne    .Ltt_fail

    /* 3. CertManager revocation ID rejects empty and succeeds on valid issuer+serial. */
    add     x0, sp, #64
    ADR_PAGE(x1, L_tt_issuer)
    ADD_PAGEOFF(x1, L_tt_issuer)
    mov     x2, #0
    ADR_PAGE(x3, L_tt_serial)
    ADD_PAGEOFF(x3, L_tt_serial)
    mov     x4, #4
    bl      SYM(mako_tee_cert_revocation_id)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltt_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_tt_issuer)
    ADD_PAGEOFF(x1, L_tt_issuer)
    mov     x2, #15
    ADR_PAGE(x3, L_tt_serial)
    ADD_PAGEOFF(x3, L_tt_serial)
    mov     x4, #4
    bl      SYM(mako_tee_cert_revocation_id)
    cbnz    x0, .Ltt_fail

    /* 4. validate_attestation_meta accepts fresh valid M-02 doc and rejects stale/bad. */
    mov     x2, #10000
    mov     x3, #32
    stp     x2, x3, [sp, #128 + TEE_META_TS_MS]
    mov     x4, #4
    mov     x5, #16
    stp     x4, x5, [sp, #128 + TEE_META_CA_CNT]
    mov     x6, #512
    mov     x7, #65
    stp     x6, x7, [sp, #128 + TEE_META_LEAF_LEN]
    mov     x8, #64
    mov     x9, #32
    stp     x8, x9, [sp, #128 + TEE_META_UDATA_LEN]
    add     x0, sp, #128
    mov     x1, #10500              /* now_ms */
    mov     x2, #1000               /* max_age_ms */
    bl      SYM(mako_tee_validate_attestation_meta)
    cbnz    x0, .Ltt_fail
    /* Stale (now=12000, age=2000 > 1000) -> INVALID. */
    add     x0, sp, #128
    mov     x1, #12000
    mov     x2, #1000
    bl      SYM(mako_tee_validate_attestation_meta)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltt_fail

    /* 5. check_root_cert_pin rejects non-AWS cert with MAKO_ERR_CRYPTO. */
    ADR_PAGE(x0, L_tt_issuer)
    ADD_PAGEOFF(x0, L_tt_issuer)
    mov     x1, #15
    bl      SYM(mako_tee_check_root_cert_pin)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltt_fail

    /* 6. End-to-end secp256k1 sign + verify_proposal_sig on 196B ProofJournal (priv=1 -> G). */
    add     x0, sp, #192
    mov     x1, #196
    bl      SYM(mako_bytes_zero)
    mov     w2, #0x77
    strb    w2, [sp, #192]
    add     x0, sp, #400
    add     x1, sp, #192
    mov     x2, #196
    bl      SYM(mako_keccak256)
    add     x0, sp, #432
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w2, #1
    strb    w2, [sp, #463]          /* priv = 1 (BE) */
    mov     w3, #2
    strb    w3, [sp, #495]          /* k = 2 (BE) */
    add     x0, sp, #496
    add     x1, sp, #400
    add     x2, sp, #432
    add     x3, sp, #464
    bl      SYM(mako_secp_ecdsa_sign)
    cmp     x0, #1
    b.ne    .Ltt_fail
    /* Verify valid signature against L_tt_addr_g -> OK. */
    ADR_PAGE(x0, L_tt_addr_g)
    ADD_PAGEOFF(x0, L_tt_addr_g)
    add     x1, sp, #192
    mov     x2, #196
    add     x3, sp, #496
    bl      SYM(mako_tee_verify_proposal_sig)
    cbnz    x0, .Ltt_fail
    /* Tamper 1 byte in journal -> MAKO_ERR_CRYPTO. */
    mov     w2, #0x78
    strb    w2, [sp, #192]
    ADR_PAGE(x0, L_tt_addr_g)
    ADD_PAGEOFF(x0, L_tt_addr_g)
    add     x1, sp, #192
    mov     x2, #196
    add     x3, sp, #496
    bl      SYM(mako_tee_verify_proposal_sig)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltt_fail

    /* 7. Dual-proof arbiter: agree(0), disagree(1), tee_only(2), zk_only(3), none(CRYPTO). */
    add     x0, sp, #576
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w2, #0xaa
    strb    w2, [sp, #576]
    strb    w2, [sp, #608]
    add     x0, sp, #576
    add     x1, sp, #608
    mov     x2, #1
    mov     x3, #1
    bl      SYM(mako_tee_verify_dual_proof)
    cmp     x0, #AV_DUAL_VERIFIED
    b.ne    .Ltt_fail
    mov     w2, #0xbb
    strb    w2, [sp, #608]
    add     x0, sp, #576
    add     x1, sp, #608
    mov     x2, #1
    mov     x3, #1
    bl      SYM(mako_tee_verify_dual_proof)
    cmp     x0, #AV_DUAL_DISAGREE
    b.ne    .Ltt_fail
    add     x0, sp, #576
    add     x1, sp, #608
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_tee_verify_dual_proof)
    cmp     x0, #AV_DUAL_TEE_ONLY
    b.ne    .Ltt_fail
    add     x0, sp, #576
    add     x1, sp, #608
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_tee_verify_dual_proof)
    cmp     x0, #AV_DUAL_ZK_ONLY
    b.ne    .Ltt_fail
    add     x0, sp, #576
    add     x1, sp, #608
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_tee_verify_dual_proof)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltt_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
.Ltt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_proposer_tee_prover
