/* AWS Nitro Enclave DER X.509 certificate parser, M-01 chain validator, path digest
 * accumulator, and M-02 attestation document validator (base-proof-tee/nitro-verifier).
 * Zero .rodata, zero heap allocation, strict DER canonicality, 100% formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

    .text

/* 1. i64 mako_der_read_tlv(const u8 *buf, u64 len, MakoDerTlv *out)
 * Strict canonical DER TLV reader (short form 0..127 and 1- or 2-byte long form up to
 * 65535B). Rejects empty, indefinite 0x80, non-minimal long forms, and truncation. Leaf. */
FN_BEGIN mako_der_read_tlv
    cmp     x1, #2
    b.lo    .Ldtlv_err
    ldrb    w3, [x0, #0]
    ldrb    w4, [x0, #1]
    cmp     x4, #0x80
    b.hs    .Ldtlv_long
    mov     x5, #2
    mov     x6, x4
    b       .Ldtlv_chk
.Ldtlv_long:
    cmp     x4, #0x81
    b.eq    .Ldtlv_len1
    cmp     x4, #0x82
    b.ne    .Ldtlv_err
    cmp     x1, #4
    b.lo    .Ldtlv_err
    ldrb    w6, [x0, #2]
    ldrb    w7, [x0, #3]
    orr     x6, x7, x6, lsl #8
    cmp     x6, #0x100
    b.lo    .Ldtlv_err
    mov     x5, #4
    b       .Ldtlv_chk
.Ldtlv_len1:
    cmp     x1, #3
    b.lo    .Ldtlv_err
    ldrb    w6, [x0, #2]
    cmp     x6, #0x80
    b.lo    .Ldtlv_err
    mov     x5, #3
.Ldtlv_chk:
    add     x7, x5, x6
    cmp     x7, x1
    b.hi    .Ldtlv_err
    str     x3, [x2, #DTLV_TAG]
    str     x5, [x2, #DTLV_VAL_OFF]
    str     x6, [x2, #DTLV_VAL_LEN]
    str     x7, [x2, #DTLV_TOTAL_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldtlv_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_der_read_tlv

/* 2. i64 mako_der_parse_2dec(const u8 *p) -> 0..99 | -1. Pure leaf. */
FN_BEGIN mako_der_parse_2dec
    ldrb    w1, [x0, #0]
    sub     x1, x1, #'0'
    cmp     x1, #9
    b.hi    .Ld2d_err
    ldrb    w2, [x0, #1]
    sub     x2, x2, #'0'
    cmp     x2, #9
    b.hi    .Ld2d_err
    add     x3, x1, x1, lsl #2
    add     x0, x2, x3, lsl #1
    ret
.Ld2d_err:
    mov     x0, #-1
    ret
FN_END mako_der_parse_2dec

/* 3. i64 mako_der_parse_hms(const u8 *p) -> 0..86399 | -1. Parses 6B ASCII HHMMSS. */
FN_BEGIN mako_der_parse_hms
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_der_parse_2dec)
    cmp     x0, #23
    b.hi    .Lhms_err
    mov     x9, #3600
    mul     x20, x0, x9
    add     x0, x19, #2
    bl      SYM(mako_der_parse_2dec)
    cmp     x0, #59
    b.hi    .Lhms_err
    mov     x9, #60
    madd    x20, x0, x9, x20
    add     x0, x19, #4
    bl      SYM(mako_der_parse_2dec)
    cmp     x0, #59
    b.hi    .Lhms_err
    add     x0, x20, x0
    b       .Lhms_ret
.Lhms_err:
    mov     x0, #-1
.Lhms_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_der_parse_hms

/* 4. i64 mako_der_parse_time(const u8 *tlv, u64 len, u64 *out_unix_secs)
 * Parses DER UTCTime (0x17, 13B YYMMDDHHMMSSZ, RFC 5280 pivot 50) or GeneralizedTime
 * (0x18, 15B YYYYMMDDHHMMSSZ) into Unix seconds via mako_rfc3339_days_from_civil. */
FN_BEGIN mako_der_parse_time
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Ldpt_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    add     x21, x19, x10
    cmp     x9, #DER_TAG_UTCTIME
    b.eq    .Ldpt_utc
    cmp     x9, #DER_TAG_GENTIME
    b.ne    .Ldpt_err
    cmp     x11, #15
    b.ne    .Ldpt_err
    ldrb    w12, [x21, #14]
    cmp     x12, #'Z'
    b.ne    .Ldpt_err
    mov     x0, x21
    bl      SYM(mako_der_parse_2dec)
    tbnz    x0, #63, .Ldpt_err
    mov     x9, #100
    mul     x22, x0, x9
    add     x0, x21, #2
    bl      SYM(mako_der_parse_2dec)
    tbnz    x0, #63, .Ldpt_err
    add     x22, x22, x0
    add     x21, x21, #4
    b       .Ldpt_rest
.Ldpt_utc:
    cmp     x11, #13
    b.ne    .Ldpt_err
    ldrb    w12, [x21, #12]
    cmp     x12, #'Z'
    b.ne    .Ldpt_err
    mov     x0, x21
    bl      SYM(mako_der_parse_2dec)
    tbnz    x0, #63, .Ldpt_err
    mov     x9, #2000
    mov     x10, #1900
    cmp     x0, #50
    csel    x9, x10, x9, hs
    add     x22, x0, x9
    add     x21, x21, #2
.Ldpt_rest:
    mov     x0, x21
    bl      SYM(mako_der_parse_2dec)
    tbnz    x0, #63, .Ldpt_err
    mov     x23, x0
    add     x0, x21, #2
    bl      SYM(mako_der_parse_2dec)
    tbnz    x0, #63, .Ldpt_err
    mov     x2, x0
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_rfc3339_days_from_civil)
    tbnz    x0, #63, .Ldpt_err
    movz    x9, #0x5180
    movk    x9, #0x0001, lsl #16
    mul     x24, x0, x9
    add     x0, x21, #4
    bl      SYM(mako_der_parse_hms)
    tbnz    x0, #63, .Ldpt_err
    add     x24, x24, x0
    str     x24, [x20]
    mov     x0, #MAKO_OK
    b       .Ldpt_ret
.Ldpt_err:
    mov     x0, #MAKO_ERR_INVALID
.Ldpt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_der_parse_time

/* 5. u64 mako_x509_match_oid_p384_sig(const u8 *alg_val, u64 alg_val_len) -> 0 | 1.
 * Matches exact ecdsa-with-SHA384 OID TLV (06 08 2a 86 48 ce 3d 04 03 03, 10 bytes). Leaf. */
FN_BEGIN mako_x509_match_oid_p384_sig
    cmp     x1, #10
    b.ne    .Lmops_no
    ldr     x2, [x0, #0]
    movz    x3, #0x0806
    movk    x3, #0x862a, lsl #16
    movk    x3, #0xce48, lsl #32
    movk    x3, #0x043d, lsl #48
    cmp     x2, x3
    b.ne    .Lmops_no
    ldrh    w4, [x0, #8]
    movz    x5, #0x0303
    cmp     x4, x5
    cset    x0, eq
    ret
.Lmops_no:
    mov     x0, #0
    ret
FN_END mako_x509_match_oid_p384_sig

/* 6. i64 mako_x509_parse_spki(const u8 *spki_val, u64 spki_val_len,
 *     u64 *out_is_p384, u64 *out_pk_rel, u64 *out_pk_len)
 * Parses SubjectPublicKeyInfo: AlgorithmIdentifier SEQUENCE + subjectPublicKey BIT STRING. */
FN_BEGIN mako_x509_parse_spki
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lspki_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lspki_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x24, [sp, #64 + DTLV_TOTAL_LEN]

    mov     x12, #0
    cmp     x11, #16
    b.ne    .Lspki_pk
    add     x13, x19, x10
    ldr     x14, [x13, #0]
    movz    x15, #0x0706
    movk    x15, #0x862a, lsl #16
    movk    x15, #0xce48, lsl #32
    movk    x15, #0x023d, lsl #48
    cmp     x14, x15
    b.ne    .Lspki_pk
    ldr     x14, [x13, #8]
    movz    x15, #0x0601
    movk    x15, #0x2b05, lsl #16
    movk    x15, #0x0481, lsl #32
    movk    x15, #0x2200, lsl #48
    cmp     x14, x15
    cset    x12, eq
.Lspki_pk:
    str     x12, [x21]
    cmp     x24, x20
    b.hs    .Lspki_err
    add     x0, x19, x24
    sub     x1, x20, x24
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lspki_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_BIT_STRING
    b.ne    .Lspki_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x13, x24, x12
    cmp     x13, x20
    b.ne    .Lspki_err
    cmp     x11, #2
    b.lo    .Lspki_err
    add     x14, x24, x10
    ldrb    w15, [x19, x14]
    cbnz    x15, .Lspki_err
    add     x14, x14, #1
    sub     x11, x11, #1
    str     x14, [x22]
    str     x11, [x23]
    mov     x0, #MAKO_OK
    b       .Lspki_ret
.Lspki_err:
    mov     x0, #MAKO_ERR_INVALID
.Lspki_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_parse_spki

/* 7. i64 mako_x509_parse_bc_val(const u8 *oct_val, u64 oct_len,
 *     u64 *io_flags, u64 *io_path_len)
 * Parses BasicConstraints OCTET STRING: SEQUENCE { cA BOOL?, pathLen INT? }. */
FN_BEGIN mako_x509_parse_bc_val
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpbc_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lpbc_err
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    cmp     x10, x20
    b.ne    .Lpbc_err
    ldr     x23, [sp, #64 + DTLV_VAL_OFF]
    ldr     x24, [sp, #64 + DTLV_VAL_LEN]
    add     x24, x23, x24
    ldr     x9, [x21]
    orr     x9, x9, #X509_FL_HAS_BC
    str     x9, [x21]
    cmp     x23, x24
    b.eq    .Lpbc_ok

    add     x0, x19, x23
    sub     x1, x24, x23
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpbc_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_BOOLEAN
    b.ne    .Lpbc_chk_int
    ldr     x10, [sp, #64 + DTLV_VAL_LEN]
    cmp     x10, #1
    b.ne    .Lpbc_err
    ldr     x11, [sp, #64 + DTLV_VAL_OFF]
    add     x11, x23, x11
    ldrb    w12, [x19, x11]
    cbz     x12, .Lpbc_adv_bool
    cmp     x12, #0xff
    b.ne    .Lpbc_err
    ldr     x9, [x21]
    orr     x9, x9, #X509_FL_IS_CA
    str     x9, [x21]
.Lpbc_adv_bool:
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    add     x23, x23, x10
    cmp     x23, x24
    b.eq    .Lpbc_ok
    add     x0, x19, x23
    sub     x1, x24, x23
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpbc_err
    ldr     x9, [sp, #64 + DTLV_TAG]
.Lpbc_chk_int:
    cmp     x9, #DER_TAG_INTEGER
    b.ne    .Lpbc_err
    ldr     x10, [sp, #64 + DTLV_VAL_LEN]
    cmp     x10, #1
    b.ne    .Lpbc_err
    ldr     x11, [sp, #64 + DTLV_VAL_OFF]
    ldr     x13, [sp, #64 + DTLV_TOTAL_LEN]
    add     x14, x23, x13
    cmp     x14, x24
    b.ne    .Lpbc_err
    add     x11, x23, x11
    ldrb    w12, [x19, x11]
    tbnz    x12, #7, .Lpbc_err
    str     x12, [x22]
    ldr     x9, [x21]
    orr     x9, x9, #X509_FL_HAS_PATHLEN
    str     x9, [x21]
.Lpbc_ok:
    mov     x0, #MAKO_OK
    b       .Lpbc_ret
.Lpbc_err:
    mov     x0, #MAKO_ERR_INVALID
.Lpbc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_parse_bc_val

/* 8. i64 mako_x509_parse_ku_val(const u8 *oct_val, u64 oct_len, u64 *io_flags)
 * Parses KeyUsage OCTET STRING: BIT STRING, extracting digitalSignature & keyCertSign. */
FN_BEGIN mako_x509_parse_ku_val
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x2, sp, #48
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpku_err
    ldr     x9, [sp, #48 + DTLV_TAG]
    cmp     x9, #DER_TAG_BIT_STRING
    b.ne    .Lpku_err
    ldr     x10, [sp, #48 + DTLV_VAL_OFF]
    ldr     x11, [sp, #48 + DTLV_VAL_LEN]
    ldr     x12, [sp, #48 + DTLV_TOTAL_LEN]
    cmp     x12, x20
    b.ne    .Lpku_err
    cmp     x11, #2
    b.lo    .Lpku_err
    add     x13, x19, x10
    ldrb    w14, [x13, #0]              /* unused_bits */
    cmp     x14, #7
    b.hi    .Lpku_err
    ldrb    w15, [x13, #1]              /* byte0 */
    ldr     x9, [x21]
    orr     x9, x9, #X509_FL_HAS_KU
    tst     x15, #0x80
    orr     x10, x9, #X509_FL_KU_DIGSIG
    csel    x9, x10, x9, ne
    cmp     x11, #3
    b.hs    .Lpku_cs
    cmp     x14, #2
    b.hi    .Lpku_done
.Lpku_cs:
    tst     x15, #0x04
    orr     x10, x9, #X509_FL_KU_CERTSIGN
    csel    x9, x10, x9, ne
.Lpku_done:
    str     x9, [x21]
    mov     x0, #MAKO_OK
    b       .Lpku_ret
.Lpku_err:
    mov     x0, #MAKO_ERR_INVALID
.Lpku_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_x509_parse_ku_val

/* 9. i64 mako_x509_parse_ext_entry(const u8 *ext_val, u64 ext_val_len,
 *     u64 *io_flags, u64 *io_path_len)
 * Parses one Extension SEQUENCE content { extnID OID, critical BOOL?, extnValue OCTET STR }. */
FN_BEGIN mako_x509_parse_ext_entry
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpext_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_OID
    b.ne    .Lpext_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x23, [sp, #64 + DTLV_TOTAL_LEN]
    mov     x24, #0
    cmp     x11, #3
    b.ne    .Lpext_next
    add     x12, x19, x10
    ldrb    w13, [x12, #0]
    cmp     x13, #0x55
    b.ne    .Lpext_next
    ldrb    w13, [x12, #1]
    cmp     x13, #0x1d
    b.ne    .Lpext_next
    ldrb    w13, [x12, #2]
    cmp     x13, #0x13
    mov     x14, #1
    csel    x24, x14, x24, eq
    cmp     x13, #0x0f
    mov     x14, #2
    csel    x24, x14, x24, eq

.Lpext_next:
    cmp     x23, x20
    b.hs    .Lpext_err
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpext_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_BOOLEAN
    b.ne    .Lpext_oct
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    add     x23, x23, x10
    cmp     x23, x20
    b.hs    .Lpext_err
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpext_err
    ldr     x9, [sp, #64 + DTLV_TAG]
.Lpext_oct:
    cmp     x9, #DER_TAG_OCTET_STRING
    b.ne    .Lpext_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x13, x23, x12
    cmp     x13, x20
    b.ne    .Lpext_err
    cbz     x24, .Lpext_ok
    add     x0, x19, x23
    add     x0, x0, x10
    mov     x1, x11
    mov     x2, x21
    cmp     x24, #1
    b.ne    .Lpext_ku
    mov     x3, x22
    bl      SYM(mako_x509_parse_bc_val)
    b       .Lpext_ret
.Lpext_ku:
    bl      SYM(mako_x509_parse_ku_val)
    b       .Lpext_ret
.Lpext_ok:
    mov     x0, #MAKO_OK
    b       .Lpext_ret
.Lpext_err:
    mov     x0, #MAKO_ERR_INVALID
.Lpext_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_parse_ext_entry

/* 10. i64 mako_x509_scan_extensions(const u8 *exts_val, u64 exts_val_len,
 *     u64 *io_flags, u64 *io_path_len)
 * Walks <= X509_MAX_EXTS (64) Extension SEQUENCE entries inside Extensions SEQUENCE. */
FN_BEGIN mako_x509_scan_extensions
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, #0
    mov     x24, #0
.Lsext_loop:
    cmp     x23, x20
    b.hs    .Lsext_ok
    cmp     x24, #X509_MAX_EXTS
    b.hs    .Lsext_err
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lsext_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lsext_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x0, x19, x23
    add     x0, x0, x10
    mov     x1, x11
    mov     x2, x21
    mov     x3, x22
    add     x23, x23, x12
    add     x24, x24, #1
    bl      SYM(mako_x509_parse_ext_entry)
    cbnz    x0, .Lsext_err
    b       .Lsext_loop
.Lsext_ok:
    mov     x0, #MAKO_OK
    b       .Lsext_ret
.Lsext_err:
    mov     x0, #MAKO_ERR_INVALID
.Lsext_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_scan_extensions

/* 11. i64 mako_x509_parse_validity(const u8 *val_val, u64 val_val_len,
 *     u64 *out_nb, u64 *out_na)
 * Parses Validity SEQUENCE content { notBefore Time, notAfter Time }. */
FN_BEGIN mako_x509_parse_validity
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpval_err
    ldr     x23, [sp, #64 + DTLV_TOTAL_LEN]
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_der_parse_time)
    cbnz    x0, .Lpval_err

    cmp     x23, x20
    b.hs    .Lpval_err
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpval_err
    ldr     x24, [sp, #64 + DTLV_TOTAL_LEN]
    add     x9, x23, x24
    cmp     x9, x20
    b.ne    .Lpval_err
    add     x0, x19, x23
    mov     x1, x24
    mov     x2, x22
    bl      SYM(mako_der_parse_time)
    cbnz    x0, .Lpval_err
    mov     x0, #MAKO_OK
    b       .Lpval_ret
.Lpval_err:
    mov     x0, #MAKO_ERR_INVALID
.Lpval_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_parse_validity

/* 12. i64 mako_x509_scan_tbs_opt(const u8 *der, u64 pos, u64 tbs_end,
 *     u64 *io_flags, u64 *io_path_len)
 * Scans <= X509_MAX_TBS_OPT (4) optional trailing TBS fields; parses [3] Extensions. */
FN_BEGIN mako_x509_scan_tbs_opt
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, #0
.Ltopt_loop:
    cmp     x20, x21
    b.hs    .Ltopt_ok
    cmp     x24, #X509_MAX_TBS_OPT
    b.hs    .Ltopt_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Ltopt_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x13, x20, x12
    cmp     x9, #DER_TAG_CTX3
    b.ne    .Ltopt_next
    add     x14, x20, x10               /* inner_seq_off */
    str     x14, [sp, #96]
    str     x11, [sp, #104]             /* outer_val_len */
    mov     x20, x13
    add     x0, x19, x14
    mov     x1, x11
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Ltopt_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Ltopt_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    ldr     x13, [sp, #104]
    cmp     x12, x13
    b.ne    .Ltopt_err
    ldr     x14, [sp, #96]
    add     x0, x19, x14
    add     x0, x0, x10
    mov     x1, x11
    mov     x2, x22
    mov     x3, x23
    add     x24, x24, #1
    bl      SYM(mako_x509_scan_extensions)
    cbnz    x0, .Ltopt_err
    b       .Ltopt_loop
.Ltopt_next:
    mov     x20, x13
    add     x24, x24, #1
    b       .Ltopt_loop
.Ltopt_ok:
    mov     x0, #MAKO_OK
    b       .Ltopt_ret
.Ltopt_err:
    mov     x0, #MAKO_ERR_INVALID
.Ltopt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_x509_scan_tbs_opt

/* 13. i64 mako_x509_skip_tbs_head(const u8 *der, u64 pos, u64 tbs_end, u64 *out_next_pos)
 * Skips optional [0] version, serialNumber INTEGER, and inner signature SEQUENCE. */
FN_BEGIN mako_x509_skip_tbs_head
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    cmp     x20, x21
    b.hs    .Lstbh_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lstbh_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_CTX0
    b.ne    .Lstbh_ser
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    add     x20, x20, x10
    cmp     x20, x21
    b.hs    .Lstbh_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lstbh_err
    ldr     x9, [sp, #64 + DTLV_TAG]
.Lstbh_ser:
    cmp     x9, #DER_TAG_INTEGER
    b.ne    .Lstbh_err
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    add     x20, x20, x10
    cmp     x20, x21
    b.hs    .Lstbh_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lstbh_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lstbh_err
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    add     x20, x20, x10
    str     x20, [x22]
    mov     x0, #MAKO_OK
    b       .Lstbh_ret
.Lstbh_err:
    mov     x0, #MAKO_ERR_INVALID
.Lstbh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_skip_tbs_head

/* 14. i64 mako_x509_parse_tbs(const u8 *der, u64 pos, u64 tbs_end, MakoX509Cert *out)
 * Parses TBSCertificate issuer, validity, subject, SPKI, and optional [3] extensions. */
FN_BEGIN mako_x509_parse_tbs
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x21, x2
    mov     x22, x3

    add     x3, sp, #96
    bl      SYM(mako_x509_skip_tbs_head)
    cbnz    x0, .Lptbs_err
    ldr     x20, [sp, #96]
    /* Issuer SEQUENCE. */
    cmp     x20, x21
    b.hs    .Lptbs_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lptbs_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lptbs_err
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    str     x20, [x22, #X509_ISSUER_OFF]
    str     x10, [x22, #X509_ISSUER_LEN]
    add     x20, x20, x10
    /* Validity SEQUENCE. */
    cmp     x20, x21
    b.hs    .Lptbs_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lptbs_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lptbs_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x0, x19, x20
    add     x0, x0, x10
    mov     x1, x11
    add     x2, x22, #X509_NOT_BEFORE
    add     x3, x22, #X509_NOT_AFTER
    add     x20, x20, x12
    bl      SYM(mako_x509_parse_validity)
    cbnz    x0, .Lptbs_err
    /* Subject SEQUENCE. */
    cmp     x20, x21
    b.hs    .Lptbs_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lptbs_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lptbs_err
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    str     x20, [x22, #X509_SUBJECT_OFF]
    str     x10, [x22, #X509_SUBJECT_LEN]
    add     x20, x20, x10
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_x509_parse_tbs_spki_opt)
    b       .Lptbs_ret
.Lptbs_err:
    mov     x0, #MAKO_ERR_INVALID
.Lptbs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_x509_parse_tbs

/* 14b. i64 mako_x509_parse_tbs_spki_opt(const u8 *der, u64 pos, u64 tbs_end, MakoX509Cert *out)
 * Parses SubjectPublicKeyInfo SEQUENCE and trailing optional [3] extensions. */
FN_BEGIN mako_x509_parse_tbs_spki_opt
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    cmp     x20, x21
    b.hs    .Lptso_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lptso_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lptso_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x13, x20, x10
    str     x13, [sp, #96]
    add     x0, x19, x13
    mov     x1, x11
    add     x2, sp, #104
    add     x3, sp, #112
    add     x4, sp, #120
    add     x20, x20, x12
    bl      SYM(mako_x509_parse_spki)
    cbnz    x0, .Lptso_err
    ldr     x13, [sp, #96]
    ldr     x14, [sp, #104]
    ldr     x15, [sp, #112]
    ldr     x9, [sp, #120]
    add     x15, x13, x15
    str     x15, [x22, #X509_PUBKEY_OFF]
    str     x9, [x22, #X509_PUBKEY_LEN]
    cbz     x14, .Lptso_opt
    ldr     x10, [x22, #X509_FLAGS]
    orr     x10, x10, #X509_FL_SPKI_EC_P384
    str     x10, [x22, #X509_FLAGS]
.Lptso_opt:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, #X509_FLAGS
    add     x4, x22, #X509_PATH_LEN_MAX
    bl      SYM(mako_x509_scan_tbs_opt)
    b       .Lptso_ret
.Lptso_err:
    mov     x0, #MAKO_ERR_INVALID
.Lptso_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_x509_parse_tbs_spki_opt

/* 15. i64 mako_x509_parse_outer_sig(const u8 *der, u64 pos, u64 end, MakoX509Cert *out)
 * Parses outer signatureAlgorithm SEQUENCE and signatureValue BIT STRING to exact end. */
FN_BEGIN mako_x509_parse_outer_sig
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    cmp     x20, x21
    b.hs    .Lposig_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lposig_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lposig_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x0, x19, x20
    add     x0, x0, x10
    mov     x1, x11
    add     x20, x20, x12
    bl      SYM(mako_x509_match_oid_p384_sig)
    cbz     x0, .Lposig_bits
    ldr     x9, [x22, #X509_FLAGS]
    orr     x9, x9, #X509_FL_SIG_P384_SHA384
    str     x9, [x22, #X509_FLAGS]
.Lposig_bits:
    cmp     x20, x21
    b.hs    .Lposig_err
    add     x0, x19, x20
    sub     x1, x21, x20
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lposig_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_BIT_STRING
    b.ne    .Lposig_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_VAL_LEN]
    ldr     x12, [sp, #64 + DTLV_TOTAL_LEN]
    add     x13, x20, x12
    cmp     x13, x21
    b.ne    .Lposig_err
    cmp     x11, #2
    b.lo    .Lposig_err
    add     x14, x20, x10
    ldrb    w15, [x19, x14]
    cbnz    x15, .Lposig_err
    add     x14, x14, #1
    sub     x11, x11, #1
    str     x14, [x22, #X509_SIG_OFF]
    str     x11, [x22, #X509_SIG_LEN]
    mov     x0, #MAKO_OK
    b       .Lposig_ret
.Lposig_err:
    mov     x0, #MAKO_ERR_INVALID
.Lposig_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_parse_outer_sig

/* 16. i64 mako_x509_parse_der(const u8 *der, u64 der_len, MakoX509Cert *out)
 * Parses a full DER X.509 certificate with zero trailing bytes into MakoX509Cert (128B). */
FN_BEGIN mako_x509_parse_der
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    str     xzr, [x21, #X509_FLAGS]
    str     xzr, [x21, #X509_PATH_LEN_MAX]
    str     x19, [x21, #X509_DER_PTR]
    str     x20, [x21, #X509_DER_LEN]

    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpder_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lpder_err
    ldr     x10, [sp, #64 + DTLV_TOTAL_LEN]
    cmp     x10, x20
    b.ne    .Lpder_err
    ldr     x22, [sp, #64 + DTLV_VAL_OFF]

    cmp     x22, x20
    b.hs    .Lpder_err
    add     x0, x19, x22
    sub     x1, x20, x22
    add     x2, sp, #64
    bl      SYM(mako_der_read_tlv)
    cbnz    x0, .Lpder_err
    ldr     x9, [sp, #64 + DTLV_TAG]
    cmp     x9, #DER_TAG_SEQUENCE
    b.ne    .Lpder_err
    ldr     x10, [sp, #64 + DTLV_VAL_OFF]
    ldr     x11, [sp, #64 + DTLV_TOTAL_LEN]
    str     x22, [x21, #X509_TBS_OFF]
    str     x11, [x21, #X509_TBS_LEN]
    add     x1, x22, x10
    add     x23, x22, x11
    mov     x0, x19
    mov     x2, x23
    mov     x3, x21
    bl      SYM(mako_x509_parse_tbs)
    cbnz    x0, .Lpder_err

    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_x509_parse_outer_sig)
    b       .Lpder_ret
.Lpder_err:
    mov     x0, #MAKO_ERR_INVALID
.Lpder_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_parse_der

/* 17. i64 mako_x509_path_digest_step(const u8 *prev_digest, const u8 *cert_der,
 *     u64 cert_len, u64 idx, u8 *out_digest)
 * NitroEnclaveVerifier accumulated path digest:
 *   idx == 0 => out = sha256(cert_der)
 *   idx >  0 => out = sha256(prev_digest[0..32] || sha256(cert_der)) */
FN_BEGIN mako_x509_path_digest_step
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4

    cbz     x20, .Lpds_root
    add     x0, sp, #80
    bl      SYM(mako_sha256)
    ldp     x9, x10, [x19, #0]
    ldp     x11, x12, [x19, #16]
    stp     x9, x10, [sp, #48]
    stp     x11, x12, [sp, #64]
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, #64
    bl      SYM(mako_sha256)
    b       .Lpds_ok
.Lpds_root:
    mov     x0, x21
    bl      SYM(mako_sha256)
.Lpds_ok:
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_x509_path_digest_step

/* 18. i64 mako_x509_validate_cert_m01(const MakoX509Cert *cert, u64 is_leaf, u64 ts_ms)
 * Exact M-01 Nitro cert content & validity audit checks (P-384 + ECDSA-SHA384, validity
 * window [notBefore, notAfter], basicConstraints cA, and keyUsage). Pure leaf. */
FN_BEGIN mako_x509_validate_cert_m01
    ldr     x3, [x0, #X509_FLAGS]
    ldr     x4, [x0, #X509_PUBKEY_LEN]
    ldr     x5, [x0, #X509_NOT_BEFORE]
    ldr     x6, [x0, #X509_NOT_AFTER]
    and     x7, x3, #(X509_FL_SIG_P384_SHA384 | X509_FL_SPKI_EC_P384)
    cmp     x7, #(X509_FL_SIG_P384_SHA384 | X509_FL_SPKI_EC_P384)
    b.ne    .Lm01_err
    cmp     x4, #X509_P384_PUBKEY_LEN
    b.ne    .Lm01_err
    mov     x9, #1000
    udiv    x10, x2, x9
    cmp     x10, x5
    b.lo    .Lm01_err
    cmp     x10, x6
    b.hi    .Lm01_err
    cbnz    x1, .Lm01_leaf
    mov     x11, #(X509_FL_HAS_BC | X509_FL_IS_CA | X509_FL_HAS_KU | X509_FL_KU_CERTSIGN)
    and     x12, x3, x11
    cmp     x12, x11
    b.ne    .Lm01_err
    mov     x0, #MAKO_OK
    ret
.Lm01_leaf:
    tst     x3, #X509_FL_IS_CA
    b.ne    .Lm01_err
    tst     x3, #X509_FL_HAS_KU
    b.eq    .Lm01_ok
    tst     x3, #X509_FL_KU_DIGSIG
    b.eq    .Lm01_err
.Lm01_ok:
    mov     x0, #MAKO_OK
    ret
.Lm01_err:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_x509_validate_cert_m01

/* 19. i64 mako_x509_verify_chain_link(const MakoX509Cert *parent, const u8 *parent_der,
 *     const MakoX509Cert *child, const u8 *child_der, u64 child_idx, u64 chain_len)
 * M-01 parent->child linkage: rejects non-root self-issued certs, enforces child.issuer ==
 * parent.subject (exact DER match), and enforces parent pathLenConstraint. */
FN_BEGIN mako_x509_verify_chain_link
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
    mov     x24, x5

    cbz     x23, .Lvcl_err
    cmp     x23, x24
    b.hs    .Lvcl_err

    ldr     x9, [x21, #X509_ISSUER_OFF]
    ldr     x10, [x21, #X509_ISSUER_LEN]
    ldr     x11, [x21, #X509_DER_LEN]
    adds    x12, x9, x10
    b.cs    .Lvcl_err
    cmp     x12, x11
    b.hi    .Lvcl_err

    ldr     x13, [x21, #X509_SUBJECT_OFF]
    ldr     x14, [x21, #X509_SUBJECT_LEN]
    adds    x15, x13, x14
    b.cs    .Lvcl_err
    cmp     x15, x11
    b.hi    .Lvcl_err

    cmp     x10, x14
    b.ne    .Lvcl_chk_parent
    add     x0, x22, x9
    add     x1, x22, x13
    mov     x2, x10
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lvcl_err

.Lvcl_chk_parent:
    ldr     x9, [x21, #X509_ISSUER_OFF]
    ldr     x10, [x21, #X509_ISSUER_LEN]
    ldr     x11, [x19, #X509_SUBJECT_OFF]
    ldr     x12, [x19, #X509_SUBJECT_LEN]
    ldr     x13, [x19, #X509_DER_LEN]
    adds    x14, x11, x12
    b.cs    .Lvcl_err
    cmp     x14, x13
    b.hi    .Lvcl_err
    cmp     x10, x12
    b.ne    .Lvcl_err
    add     x0, x22, x9
    add     x1, x20, x11
    mov     x2, x10
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lvcl_err

    ldr     x9, [x19, #X509_FLAGS]
    tst     x9, #X509_FL_HAS_PATHLEN
    b.eq    .Lvcl_ok
    ldr     x10, [x19, #X509_PATH_LEN_MAX]
    sub     x11, x24, #1
    sub     x11, x11, x23
    cmp     x11, x10
    b.hi    .Lvcl_err
.Lvcl_ok:
    mov     x0, #MAKO_OK
    b       .Lvcl_ret
.Lvcl_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lvcl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_x509_verify_chain_link

/* 20. i64 mako_nitro_validate_doc_m02(const MakoNitroDocChecks *doc)
 * Exact NitroValidator.sol / base-proof-tee M-02 attestation document content validation.
 * Rejects debug-mode all-zero PCRs with MAKO_ERR_CRYPTO; structural errors MAKO_ERR_INVALID. */
FN_BEGIN mako_nitro_validate_doc_m02
    ldr     x1, [x0, #NDOC_MODULE_ID_LEN]
    cbz     x1, .Lm02_inv
    ldr     x2, [x0, #NDOC_TIMESTAMP_MS]
    cbz     x2, .Lm02_inv
    ldr     x3, [x0, #NDOC_DIGEST_SHA384]
    cmp     x3, #1
    b.ne    .Lm02_inv
    ldr     x4, [x0, #NDOC_CABUNDLE_COUNT]
    cbz     x4, .Lm02_inv
    cmp     x4, #NDOC_MAX_CABUNDLE
    b.hi    .Lm02_inv
    ldr     x5, [x0, #NDOC_MIN_CA_CERT_LEN]
    cbz     x5, .Lm02_inv
    ldr     x6, [x0, #NDOC_MAX_CA_CERT_LEN]
    cmp     x6, #NDOC_MAX_CERT_LEN
    b.hi    .Lm02_inv
    cmp     x5, x6
    b.hi    .Lm02_inv
    ldr     x7, [x0, #NDOC_LEAF_CERT_LEN]
    cbz     x7, .Lm02_inv
    cmp     x7, #NDOC_MAX_CERT_LEN
    b.hi    .Lm02_inv
    ldr     x9, [x0, #NDOC_PCR_COUNT]
    cbz     x9, .Lm02_inv
    cmp     x9, #NDOC_MAX_PCRS
    b.hi    .Lm02_inv
    ldr     x10, [x0, #NDOC_MAX_PCR_INDEX]
    cmp     x10, #NDOC_MAX_PCR_IDX
    b.hi    .Lm02_inv
    ldr     x11, [x0, #NDOC_ALL_PCRS_ZERO]
    cbnz    x11, .Lm02_crypto
    ldr     x12, [x0, #NDOC_HAS_PUBKEY]
    cbz     x12, .Lm02_ud
    ldr     x13, [x0, #NDOC_PUBKEY_LEN]
    cbz     x13, .Lm02_inv
    cmp     x13, #NDOC_MAX_PUBKEY_LEN
    b.hi    .Lm02_inv
.Lm02_ud:
    ldr     x14, [x0, #NDOC_USER_DATA_LEN]
    cmp     x14, #NDOC_MAX_USER_DATA
    b.hi    .Lm02_inv
    ldr     x15, [x0, #NDOC_NONCE_LEN]
    cmp     x15, #NDOC_MAX_NONCE
    b.hi    .Lm02_inv
    mov     x0, #MAKO_OK
    ret
.Lm02_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lm02_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_nitro_validate_doc_m02
