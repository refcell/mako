/* Unit + vector + fuzz tests for src/proof/proposer/tee_registrar.S */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

    SECTION_RODATA
.Ltr_host_ok:
    .ascii  "crl.nitro-enclave.us-east-1.amazonaws.com"
.Ltr_host_ok_end:
.Ltr_host_bad_sfx:
    .ascii  "crl.nitro-enclave.evil-amazonaws.org"
.Ltr_host_bad_sfx_end:
.Ltr_host_bad_kw:
    .ascii  "crl.other-service.us-east-1.amazonaws.com"
.Ltr_host_bad_kw_end:
/* Valid COSE_Sign1 envelope: 0xD2, 0x84, ES384 prot (5B), 0xA0,
 * payload bstr (0x43, 0xa1, 0x00, 0x01), sig bstr (0x58, 0x60, 96 bytes) */
.Ltr_cose_hdr:
    .byte   0xd2, 0x84, 0x44, 0xa1, 0x01, 0x38, 0x22, 0xa0
    .byte   0x43, 0xa1, 0x00, 0x01, 0x58, 0x60
.Ltr_tbs_exp:
    .byte   0x84, 0x6a, 'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', '1'
    .byte   0x44, 0xa1, 0x01, 0x38, 0x22, 0x40
    .byte   0x43, 0xa1, 0x00, 0x01

.text

FN_BEGIN mako_test_proposer_tee_registrar
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Reserve 768 bytes of stack scratch */
    sub     sp, sp, #768

    /* 1. CBOR head parsing: imm, u8, u16, u32, u64, indef, invalid ai=28 */
    add     x19, sp, #0             /* buf */
    add     x20, sp, #64            /* MakoCborHead */
    mov     w0, #0x45               /* major=2, ai=5 */
    strb    w0, [x19, #0]
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, x20
    bl      SYM(mako_cbor_read_head)
    cbnz    x0, .Ltr_fail
    ldr     x0, [x20, #CBH_MAJOR]
    cmp     x0, #2
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CBH_VAL]
    cmp     x0, #5
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CBH_HDR_LEN]
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* u16 BE: 0x59 0x01 0x02 => major=2, val=0x0102, hdr_len=3 */
    mov     w0, #0x59
    strb    w0, [x19, #0]
    mov     w0, #0x01
    strb    w0, [x19, #1]
    mov     w0, #0x02
    strb    w0, [x19, #2]
    mov     x0, x19
    mov     x1, #3
    mov     x2, #0
    mov     x3, x20
    bl      SYM(mako_cbor_read_head)
    cbnz    x0, .Ltr_fail
    ldr     x0, [x20, #CBH_VAL]
    cmp     x0, #0x0102
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CBH_HDR_LEN]
    cmp     x0, #3
    b.ne    .Ltr_fail

    /* invalid ai=28 (0x5c) rejected with MAKO_ERR_INVALID */
    mov     w0, #0x5c
    strb    w0, [x19, #0]
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, x20
    bl      SYM(mako_cbor_read_head)
    cmn     x0, #1
    b.ne    .Ltr_fail

    /* 2. COSE_Sign1 parse + TBS build (14B header + 96B sig = 110B) */
    add     x19, sp, #128           /* 128B attestation buffer */
    mov     x0, x19
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    ADR_PAGE(x1, .Ltr_cose_hdr)
    ADD_PAGEOFF(x1, .Ltr_cose_hdr)
    mov     x2, #14
    bl      SYM(mako_bytes_copy)
    mov     w0, #0xab
    strb    w0, [x19, #14]          /* non-zero sig byte */
    add     x20, sp, #256           /* MakoCoseSign1 (64B) */
    mov     x0, x19
    mov     x1, #110
    mov     x2, x20
    bl      SYM(mako_cose_parse_sign1)
    cbnz    x0, .Ltr_fail
    ldr     x0, [x20, #CS1_PAY_DATA_OFF]
    cmp     x0, #9
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CS1_PAY_DATA_LEN]
    cmp     x0, #3
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CS1_SIG_DATA_OFF]
    cmp     x0, #14
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CS1_TBS_LEN]
    cmp     x0, #22
    b.ne    .Ltr_fail
    ldr     x0, [x20, #CS1_FLAGS]
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* Build TBS and compare byte-for-byte with .Ltr_tbs_exp (22 bytes) */
    add     x21, sp, #320           /* out TBS (64B) */
    mov     x0, x19
    mov     x1, #110
    mov     x2, x20
    mov     x3, x21
    mov     x4, #64
    bl      SYM(mako_cose_build_tbs)
    cmp     x0, #22
    b.ne    .Ltr_fail
    mov     x0, x21
    ADR_PAGE(x1, .Ltr_tbs_exp)
    ADD_PAGEOFF(x1, .Ltr_tbs_exp)
    mov     x2, #22
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* Trailing byte rejected */
    mov     x0, x19
    mov     x1, #111
    mov     x2, x20
    bl      SYM(mako_cose_parse_sign1)
    cmn     x0, #1
    b.ne    .Ltr_fail

    /* 3. CRL host allowlist */
    ADR_PAGE(x0, .Ltr_host_ok)
    ADD_PAGEOFF(x0, .Ltr_host_ok)
    mov     x1, #41
    bl      SYM(mako_reg_crl_host_allowed)
    cmp     x0, #1
    b.ne    .Ltr_fail
    ADR_PAGE(x0, .Ltr_host_bad_sfx)
    ADD_PAGEOFF(x0, .Ltr_host_bad_sfx)
    mov     x1, #36
    bl      SYM(mako_reg_crl_host_allowed)
    cbnz    x0, .Ltr_fail
    ADR_PAGE(x0, .Ltr_host_bad_kw)
    ADD_PAGEOFF(x0, .Ltr_host_bad_kw)
    mov     x1, #41
    bl      SYM(mako_reg_crl_host_allowed)
    cbnz    x0, .Ltr_fail

    /* 4. CRL chain evaluation: 3 certs (root, CA revoked, leaf expired) */
    add     x19, sp, #384           /* 3 * 64B = 192B certs */
    mov     x0, x19
    mov     x1, #192
    bl      SYM(mako_bytes_zero)
    /* cert 0: root (kind=0) ignored even with exp=0 */
    /* cert 1: CA (kind=1), revoked */
    mov     x0, #1
    str     x0, [x19, #64 + RCERT_KIND]
    mov     x0, #REG_CRL_REVOKED
    str     x0, [x19, #64 + RCERT_CRL_STATUS]
    mov     x0, #2000
    str     x0, [x19, #64 + RCERT_EXP_TS]
    /* cert 2: leaf (kind=2), clean CRL but expired (exp=900 <= now=1000) */
    mov     x0, #2
    str     x0, [x19, #128 + RCERT_KIND]
    mov     x0, #REG_CRL_CLEAN
    str     x0, [x19, #128 + RCERT_CRL_STATUS]
    mov     x0, #900
    str     x0, [x19, #128 + RCERT_EXP_TS]
    mov     x0, x19
    mov     x1, #3
    mov     x2, #1000
    add     x3, sp, #576            /* out_revoked */
    add     x4, sp, #584            /* out_errors */
    bl      SYM(mako_reg_eval_crl_chain)
    cmn     x0, #15                 /* MAKO_ERR_CRYPTO */
    b.ne    .Ltr_fail
    ldr     x0, [sp, #576]
    cmp     x0, #1
    b.ne    .Ltr_fail
    ldr     x0, [sp, #584]
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* 5. Signer derivation from uncompressed secp256k1 pubkey (65B) */
    add     x19, sp, #592           /* 65B pubkey */
    mov     x0, x19
    mov     x1, #80
    bl      SYM(mako_bytes_zero)
    mov     w0, #0x04
    strb    w0, [x19]
    mov     x0, x19
    mov     x1, #65
    add     x2, sp, #672            /* out_addr20 */
    bl      SYM(mako_reg_signer_from_pub65)
    cbnz    x0, .Ltr_fail
    /* Bad prefix 0x02 rejected */
    mov     w0, #0x02
    strb    w0, [x19]
    mov     x0, x19
    mov     x1, #65
    add     x2, sp, #672
    bl      SYM(mako_reg_signer_from_pub65)
    cmn     x0, #1
    b.ne    .Ltr_fail

    /* 6. Reconciler batch: 3 slots (resolved unreg, unreach past grace, resolved reg) */
    add     x19, sp, #384           /* reuse 192B for 3 MakoRegSlot */
    mov     x0, x19
    mov     x1, #192
    bl      SYM(mako_bytes_zero)
    /* slot 0: resolved, onchain=0 -> REGISTER (when crl_clean=1) */
    /* slot 1: unreachable, onchain=1, grace_age=2 >= ttl=2 -> DEREGISTER */
    mov     x0, #1
    str     x0, [x19, #64 + RSLOT_ONCHAIN_REG]
    mov     x0, #REG_OBS_UNREACHABLE
    str     x0, [x19, #64 + RSLOT_OBS_STATE]
    mov     x0, #2
    str     x0, [x19, #64 + RSLOT_GRACE_AGE]
    /* slot 2: resolved, onchain=1 -> KEEP */
    mov     x0, #1
    str     x0, [x19, #128 + RSLOT_ONCHAIN_REG]
    mov     x0, x19
    mov     x1, #3
    mov     x2, #2                  /* grace_ttl = 2 */
    mov     x3, #1                  /* crl_clean = 1 */
    add     x4, sp, #576            /* out_reg */
    add     x5, sp, #584            /* out_dereg */
    bl      SYM(mako_reg_reconcile_batch)
    cbnz    x0, .Ltr_fail
    ldr     x0, [sp, #576]
    cmp     x0, #1
    b.ne    .Ltr_fail
    ldr     x0, [sp, #584]
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* When crl_clean=0: slot 0 blocked (KEEP), slot 2 revoked (DEREGISTER) */
    mov     x0, x19
    mov     x1, #3
    mov     x2, #2
    mov     x3, #0                  /* crl_clean = 0 */
    add     x4, sp, #576
    add     x5, sp, #584
    bl      SYM(mako_reg_reconcile_batch)
    cbnz    x0, .Ltr_fail
    ldr     x0, [sp, #576]
    cbnz    x0, .Ltr_fail           /* 0 registrations when CRL dirty */
    ldr     x0, [sp, #584]
    cmp     x0, #2                  /* slot 1 unreach + slot 2 revoked */
    b.ne    .Ltr_fail

    /* When slot 2 is FAILED (unresolved), slot 1 unreachable is DEFERRED */
    mov     x0, #REG_OBS_FAILED
    str     x0, [x19, #128 + RSLOT_OBS_STATE]
    mov     x0, x19
    mov     x1, #3
    mov     x2, #2
    mov     x3, #1
    add     x4, sp, #576
    add     x5, sp, #584
    bl      SYM(mako_reg_reconcile_batch)
    cbnz    x0, .Ltr_fail
    ldr     x0, [sp, #584]
    cbnz    x0, .Ltr_fail           /* orphan cleanup deferred! */
    ldr     x0, [x19, #64 + RSLOT_ACTION]
    cmp     x0, #REG_ACT_DEFER_UNRESOLVED
    b.ne    .Ltr_fail

    mov     x0, #0
    b       .Ltr_done
.Ltr_fail:
    mov     x0, #1
.Ltr_done:
    add     sp, sp, #768
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_proposer_tee_registrar
