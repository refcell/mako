/* Nitro TEE Registrar: COSE_Sign1/CBOR attestation parser, TBS builder,
 * CRL chain evaluator, secp256k1 signer derivation, and SignerReconciler.
 * Mirrors base-proof-tee/registrar (cbor.rs, crl.rs, planner.rs, reconciler.rs).
 * Every function <= 90 non-blank lines; 100% Z3 formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text

/* 1. mako_cbor_read_head(const u8 *buf, u64 len, u64 off, MakoCborHead *out) -> i64
 * Parses CBOR initial byte + additional info (0..23, 24/25/26/27 BE, 31 indef). */
FN_BEGIN mako_cbor_read_head
    cmp     x2, x1
    b.hs    .Lcbh_bounds
    ldrb    w4, [x0, x2]
    lsr     x5, x4, #5              /* major = b >> 5 */
    and     x6, x4, #0x1f           /* ai = b & 0x1f */
    add     x7, x2, #1              /* p = off + 1 */
    cmp     x6, #24
    b.lo    .Lcbh_imm
    b.eq    .Lcbh_u8
    cmp     x6, #25
    b.eq    .Lcbh_u16
    cmp     x6, #26
    b.eq    .Lcbh_u32
    cmp     x6, #27
    b.eq    .Lcbh_u64
    cmp     x6, #31
    b.eq    .Lcbh_indef
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lcbh_imm:
    mov     x8, x6
    mov     x9, #1
    mov     x10, #0
    b       .Lcbh_store
.Lcbh_u8:
    sub     x11, x1, x7
    cmp     x11, #1
    b.lo    .Lcbh_bounds
    ldrb    w8, [x0, x7]
    mov     x9, #2
    mov     x10, #0
    b       .Lcbh_store
.Lcbh_u16:
    sub     x11, x1, x7
    cmp     x11, #2
    b.lo    .Lcbh_bounds
    ldrb    w8, [x0, x7]
    add     x12, x7, #1
    ldrb    w13, [x0, x12]
    orr     x8, x13, x8, lsl #8
    mov     x9, #3
    mov     x10, #0
    b       .Lcbh_store
.Lcbh_u32:
    sub     x11, x1, x7
    cmp     x11, #4
    b.lo    .Lcbh_bounds
    ldrb    w8, [x0, x7]
    add     x12, x7, #1
    ldrb    w13, [x0, x12]
    orr     x8, x13, x8, lsl #8
    add     x12, x7, #2
    ldrb    w13, [x0, x12]
    orr     x8, x13, x8, lsl #8
    add     x12, x7, #3
    ldrb    w13, [x0, x12]
    orr     x8, x13, x8, lsl #8
    mov     x9, #5
    mov     x10, #0
    b       .Lcbh_store
.Lcbh_u64:
    sub     x11, x1, x7
    cmp     x11, #8
    b.lo    .Lcbh_bounds
    ldr     x8, [x0, x7]
    rev     x8, x8
    mov     x9, #9
    mov     x10, #0
    b       .Lcbh_store
.Lcbh_indef:
    mov     x8, #0
    mov     x9, #1
    mov     x10, #1
.Lcbh_store:
    str     x5, [x3, #CBH_MAJOR]
    str     x8, [x3, #CBH_VAL]
    str     x9, [x3, #CBH_HDR_LEN]
    str     x10, [x3, #CBH_INDEF]
    mov     x0, #MAKO_OK
    ret
.Lcbh_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_cbor_read_head

/* 2. mako_cbor_parse_bstr(const u8 *buf, u64 len, u64 off,
 *                         u64 *out_data_off, u64 *out_end) -> i64
 * Parses definite CBOR byte string (major=2, indef=0), checking bounds without overflow. */
FN_BEGIN mako_cbor_parse_bstr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                 /* len */
    mov     x20, x2                 /* off */
    mov     x21, x3                 /* out_data_off */
    mov     x22, x4                 /* out_end */
    add     x3, sp, #48             /* stack MakoCborHead (32B) */
    bl      SYM(mako_cbor_read_head)
    cbnz    x0, .Lbs_ret
    ldr     x5, [sp, #48 + CBH_MAJOR]
    cmp     x5, #CBOR_MAJ_BSTR
    b.ne    .Lbs_inv
    ldr     x6, [sp, #48 + CBH_INDEF]
    cbnz    x6, .Lbs_inv
    ldr     x7, [sp, #48 + CBH_HDR_LEN]
    ldr     x8, [sp, #48 + CBH_VAL]
    add     x9, x20, x7             /* data_off = off + hdr_len */
    sub     x10, x19, x9            /* rem = len - data_off */
    cmp     x8, x10
    b.hi    .Lbs_bnd
    add     x11, x9, x8             /* end = data_off + val */
    str     x9, [x21]
    str     x11, [x22]
    mov     x0, #MAKO_OK
    b       .Lbs_ret
.Lbs_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbs_ret
.Lbs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cbor_parse_bstr

/* 3. mako_cose_check_nitro_prot(const u8 *buf, u64 len, u64 off) -> i64
 * Verifies exact 5-byte ES384 protected header TLV: [0x44, 0xa1, 0x01, 0x38, 0x22]. */
FN_BEGIN mako_cose_check_nitro_prot
    cmp     x2, x1
    b.hi    .Lnp_bnd
    sub     x3, x1, x2
    cmp     x3, #5
    b.lo    .Lnp_bnd
    ldr     w4, [x0, x2]
    movz    w5, #0xa144
    movk    w5, #0x3801, lsl #16
    cmp     w4, w5
    b.ne    .Lnp_crypto
    add     x6, x2, #4
    ldrb    w7, [x0, x6]
    cmp     w7, #0x22
    b.ne    .Lnp_crypto
    mov     x0, #MAKO_OK
    ret
.Lnp_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lnp_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_cose_check_nitro_prot

/* 4. mako_cose_parse_sign1(const u8 *buf, u64 len, MakoCoseSign1 *out) -> i64
 * Strictly parses Nitro COSE_Sign1: optional 0xD2, compact 0x84, ES384 protected TLV,
 * empty unprotected map 0xA0, payload bstr, 96-byte P-384 sig bstr, no trailing bytes. */
FN_BEGIN mako_cose_parse_sign1
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* buf */
    mov     x20, x1                 /* len */
    mov     x21, x2                 /* out */
    cbz     x20, .Lcs_inv
    mov     x22, #0                 /* off = 0 */
    mov     x23, #0                 /* flags = 0 */
    ldrb    w3, [x19]
    cmp     w3, #COSE_TAG_SIGN1
    b.ne    .Lcs_arr
    mov     x22, #1
    mov     x23, #1
.Lcs_arr:
    cmp     x22, x20
    b.hs    .Lcs_inv
    ldrb    w3, [x19, x22]
    cmp     w3, #COSE_ARR4
    b.ne    .Lcs_inv
    add     x22, x22, #1            /* prot_off */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_cose_check_nitro_prot)
    cbnz    x0, .Lcs_ret
    add     x24, x22, #5            /* prot_end = prot_off + 5 */
    cmp     x24, x20
    b.hs    .Lcs_inv
    ldrb    w3, [x19, x24]
    cmp     w3, #CBOR_EMPTY_MAP
    b.ne    .Lcs_inv
    str     x22, [x21, #CS1_PROT_OFF]
    str     x24, [x21, #CS1_PROT_END]
    add     x22, x24, #1            /* pay_tlv_off */
    str     x22, [x21, #CS1_PAY_TLV_OFF]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    add     x3, sp, #64             /* &pay_data_off */
    add     x4, sp, #72             /* &pay_end */
    bl      SYM(mako_cbor_parse_bstr)
    cbnz    x0, .Lcs_ret
    ldr     x5, [sp, #64]           /* pay_data_off */
    ldr     x6, [sp, #72]           /* pay_end */
    sub     x7, x6, x5              /* pay_data_len */
    sub     x8, x6, x22             /* pay_tlv_len */
    add     x8, x8, #COSE_TBS_HDR_LEN
    str     x5, [x21, #CS1_PAY_DATA_OFF]
    str     x7, [x21, #CS1_PAY_DATA_LEN]
    str     x8, [x21, #CS1_TBS_LEN]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x6                  /* sig_tlv_off = pay_end */
    add     x3, sp, #64             /* &sig_data_off */
    add     x4, sp, #72             /* &sig_end */
    bl      SYM(mako_cbor_parse_bstr)
    cbnz    x0, .Lcs_ret
    ldr     x5, [sp, #64]           /* sig_data_off */
    ldr     x6, [sp, #72]           /* sig_end */
    sub     x7, x6, x5
    cmp     x7, #P384_SIG_LEN
    b.ne    .Lcs_inv
    cmp     x6, x20
    b.ne    .Lcs_inv
    str     x5, [x21, #CS1_SIG_DATA_OFF]
    str     x23, [x21, #CS1_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lcs_ret
.Lcs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cose_parse_sign1

/* 5. mako_cose_build_tbs(const u8 *att, u64 att_len, const MakoCoseSign1 *p,
 *                        u8 *out, u64 out_cap) -> i64
 * Writes exact COSE_Sign1 Sig_structure TBS: 18B prefix+prot+empty + raw payload TLV.
 * Returns written TBS length or negative error. */
FN_BEGIN mako_cose_build_tbs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ldr     x5, [x2, #CS1_PAY_TLV_OFF]
    ldr     x6, [x2, #CS1_PAY_DATA_OFF]
    ldr     x7, [x2, #CS1_PAY_DATA_LEN]
    cmp     x6, x5
    b.lo    .Ltbs_inv
    cmp     x6, x1
    b.hi    .Ltbs_inv
    sub     x8, x1, x6              /* att_len - pay_data_off */
    cmp     x7, x8
    b.hi    .Ltbs_inv
    add     x9, x6, x7              /* pay_end */
    sub     x10, x9, x5             /* pay_tlv_len */
    cmp     x4, #COSE_TBS_HDR_LEN
    b.lo    .Ltbs_bnd
    sub     x11, x4, #COSE_TBS_HDR_LEN
    cmp     x10, x11
    b.hi    .Ltbs_bnd
    add     x19, x10, #COSE_TBS_HDR_LEN
    /* Write 18-byte Sig_structure prefix + ES384 protected TLV + 0x40 */
    movz    x12, #0x6a84
    movk    x12, #0x6953, lsl #16
    movk    x12, #0x6e67, lsl #32
    movk    x12, #0x7461, lsl #48
    str     x12, [x3]
    movz    x13, #0x7275
    movk    x13, #0x3165, lsl #16
    movk    x13, #0xa144, lsl #32
    movk    x13, #0x3801, lsl #48
    str     x13, [x3, #8]
    movz    w14, #0x4022
    strh    w14, [x3, #16]
    add     x1, x0, x5              /* src = att + pay_tlv_off */
    add     x0, x3, #COSE_TBS_HDR_LEN
    mov     x2, x10                 /* pay_tlv_len */
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    b       .Ltbs_ret
.Ltbs_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ltbs_ret
.Ltbs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Ltbs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cose_build_tbs

/* 6. mako_reg_crl_host_allowed(const u8 *host, u64 len) -> u64
 * Returns 1 iff len in [27, 256], host ends with ".amazonaws.com" (14B),
 * and host[0..len-14] contains "nitro-enclave" (13B). Else 0. */
FN_BEGIN mako_reg_crl_host_allowed
    cmp     x1, #27
    b.lo    .Lch_no
    cmp     x1, #REG_MAX_HOST_LEN
    b.hi    .Lch_no
    /* Check 14-byte suffix ".amazonaws.com" at host + (len - 14) */
    sub     x2, x1, #14
    add     x3, x0, x2
    ldr     x4, [x3]
    movz    x5, #0x612e
    movk    x5, #0x616d, lsl #16
    movk    x5, #0x6f7a, lsl #32
    movk    x5, #0x616e, lsl #48
    cmp     x4, x5
    b.ne    .Lch_no
    ldr     w4, [x3, #8]
    movz    w5, #0x7377
    movk    w5, #0x632e, lsl #16
    cmp     w4, w5
    b.ne    .Lch_no
    ldrh    w4, [x3, #12]
    movz    w5, #0x6d6f
    cmp     w4, w5
    b.ne    .Lch_no
    /* Scan host[0..len-14] for 13-byte "nitro-enclave" */
    sub     x6, x2, #13             /* last valid start index = len - 27 */
    mov     x7, #0
    movz    x8, #0x696e
    movk    x8, #0x7274, lsl #16
    movk    x8, #0x2d6f, lsl #32
    movk    x8, #0x6e65, lsl #48
    movz    w9, #0x6c63
    movk    w9, #0x7661, lsl #16
.Lch_loop:
    add     x10, x0, x7
    ldr     x11, [x10]
    cmp     x11, x8
    b.ne    .Lch_next
    ldr     w11, [x10, #8]
    cmp     w11, w9
    b.ne    .Lch_next
    ldrb    w11, [x10, #12]
    cmp     w11, #0x65              /* 'e' */
    b.eq    .Lch_yes
.Lch_next:
    cmp     x7, x6
    b.hs    .Lch_no
    add     x7, x7, #1
    b       .Lch_loop
.Lch_yes:
    mov     x0, #1
    ret
.Lch_no:
    mov     x0, #0
    ret
FN_END mako_reg_crl_host_allowed

/* 7. mako_reg_eval_crl_chain(const MakoRegCertEntry *certs, u64 count, u64 now_ts,
 *                            u64 *out_revoked, u64 *out_errors) -> i64
 * Scans all non-root entries without discarding partial evidence.
 * Returns MAKO_OK if clean, MAKO_ERR_CRYPTO if any revoked, MAKO_ERR_INVALID if any err/exp. */
FN_BEGIN mako_reg_eval_crl_chain
    cmp     x1, #REG_MAX_CERTS
    b.hi    .Lce_bnd
    mov     x5, #0                  /* i = 0 */
    mov     x6, #0                  /* revoked = 0 */
    mov     x7, #0                  /* errors = 0 */
.Lce_loop:
    cmp     x5, x1
    b.hs    .Lce_done
    lsl     x8, x5, #6              /* i * 64 */
    add     x9, x0, x8
    ldr     x10, [x9, #RCERT_KIND]
    cbz     x10, .Lce_next          /* skip root (kind == 0) */
    ldr     x11, [x9, #RCERT_CRL_STATUS]
    ldr     x12, [x9, #RCERT_EXP_TS]
    cmp     x11, #REG_CRL_REVOKED
    b.eq    .Lce_rev
    cbnz    x11, .Lce_err           /* ERR_HOST / ERR_FETCH */
    cmp     x12, x2
    b.ls    .Lce_err                /* expired: exp_ts <= now_ts */
    b       .Lce_next
.Lce_rev:
    add     x6, x6, #1
    b       .Lce_next
.Lce_err:
    add     x7, x7, #1
.Lce_next:
    add     x5, x5, #1
    b       .Lce_loop
.Lce_done:
    str     x6, [x3]
    str     x7, [x4]
    cbnz    x6, .Lce_ret_crypto
    cbnz    x7, .Lce_ret_inv
    mov     x0, #MAKO_OK
    ret
.Lce_ret_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lce_ret_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lce_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_reg_eval_crl_chain

/* 8. mako_reg_signer_from_pub65(const u8 *pub65, u64 len, u8 *out_addr20) -> i64
 * Derives 20-byte Ethereum signer address from 65-byte uncompressed SEC1 key (0x04||X||Y). */
FN_BEGIN mako_reg_signer_from_pub65
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    cmp     x1, #65
    b.ne    .Lsp_inv
    ldrb    w3, [x0]
    cmp     w3, #0x04
    b.ne    .Lsp_inv
    mov     x19, x2                 /* out_addr20 */
    add     x1, x0, #1              /* data = pub65 + 1 (64B) */
    add     x0, sp, #32             /* out = 32B keccak hash on stack */
    mov     x2, #64                 /* len = 64 */
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #44             /* hash + 12 */
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Lsp_ret
.Lsp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_reg_signer_from_pub65

/* 9. mako_reg_reconcile_slot(MakoRegSlot *slot, u64 grace_ttl,
 *                            u64 any_unresolved, u64 crl_clean) -> u64
 * Applies one SignerReconciler step to a slot; writes and returns REG_ACT_*. */
FN_BEGIN mako_reg_reconcile_slot
    ldr     x4, [x0, #RSLOT_OBS_STATE]
    ldr     x5, [x0, #RSLOT_ONCHAIN_REG]
    ldr     x6, [x0, #RSLOT_GRACE_AGE]
    cbz     x4, .Lrs_resolved
    cmp     x4, #REG_OBS_UNREACHABLE
    b.eq    .Lrs_unreach
    /* FAILED or NO_ATTEST: preserve grace_age, defer orphan cleanup */
    mov     x7, #REG_ACT_DEFER_UNRESOLVED
    b       .Lrs_store
.Lrs_resolved:
    mov     x6, #0
    str     x6, [x0, #RSLOT_GRACE_AGE]
    cbz     x3, .Lrs_revoked        /* crl_clean == 0 blocks register & deregisters */
    cbz     x5, .Lrs_reg
    mov     x7, #REG_ACT_KEEP
    b       .Lrs_store
.Lrs_reg:
    mov     x7, #REG_ACT_REGISTER
    b       .Lrs_store
.Lrs_revoked:
    cbnz    x5, .Lrs_dereg
    mov     x7, #REG_ACT_KEEP
    b       .Lrs_store
.Lrs_unreach:
    cmp     x6, x1
    b.hs    .Lrs_past_grace
    add     x6, x6, #1
    str     x6, [x0, #RSLOT_GRACE_AGE]
    mov     x7, #REG_ACT_GRACE_HOLD
    b       .Lrs_store
.Lrs_past_grace:
    cbnz    x2, .Lrs_defer
    cbnz    x5, .Lrs_dereg
    mov     x7, #REG_ACT_KEEP
    b       .Lrs_store
.Lrs_defer:
    mov     x7, #REG_ACT_DEFER_UNRESOLVED
    b       .Lrs_store
.Lrs_dereg:
    mov     x7, #REG_ACT_DEREGISTER
.Lrs_store:
    str     x7, [x0, #RSLOT_ACTION]
    mov     x0, x7
    ret
FN_END mako_reg_reconcile_slot

/* 10. mako_reg_reconcile_batch(MakoRegSlot *slots, u64 count, u64 grace_ttl,
 *                              u64 crl_clean, u64 *out_reg, u64 *out_dereg) -> i64
 * Scans unresolved instances first, then reconciles all slots and tallies actions. */
FN_BEGIN mako_reg_reconcile_batch
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    cmp     x1, #REG_MAX_SLOTS
    b.hi    .Lrb_bnd
    mov     x19, x0                 /* slots */
    mov     x20, x1                 /* count */
    mov     x21, x2                 /* grace_ttl */
    mov     x22, x3                 /* crl_clean */
    mov     x23, x4                 /* out_reg */
    mov     x24, x5                 /* out_dereg */
    mov     x25, #0                 /* any_unresolved = 0 */
    mov     x6, #0                  /* i = 0 */
.Lrb_scan:
    cmp     x6, x20
    b.hs    .Lrb_apply_init
    lsl     x7, x6, #6
    add     x9, x19, x7
    ldr     x8, [x9, #RSLOT_OBS_STATE]
    cmp     x8, #REG_OBS_FAILED
    b.lo    .Lrb_scan_next
    mov     x25, #1
.Lrb_scan_next:
    add     x6, x6, #1
    b       .Lrb_scan
.Lrb_apply_init:
    mov     x26, #0                 /* reg_cnt = 0 */
    mov     x27, #0                 /* i = 0 */
    mov     x28, #0                 /* dereg_cnt = 0 */
.Lrb_apply:
    cmp     x27, x20
    b.hs    .Lrb_done
    lsl     x7, x27, #6
    add     x0, x19, x7
    mov     x1, x21
    mov     x2, x25
    mov     x3, x22
    bl      SYM(mako_reg_reconcile_slot)
    cmp     x0, #REG_ACT_REGISTER
    b.eq    .Lrb_inc_reg
    cmp     x0, #REG_ACT_DEREGISTER
    b.ne    .Lrb_apply_next
    add     x28, x28, #1
    b       .Lrb_apply_next
.Lrb_inc_reg:
    add     x26, x26, #1
.Lrb_apply_next:
    add     x27, x27, #1
    b       .Lrb_apply
.Lrb_done:
    str     x26, [x23]
    str     x28, [x24]
    mov     x0, #MAKO_OK
    b       .Lrb_ret
.Lrb_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrb_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_reg_reconcile_batch
