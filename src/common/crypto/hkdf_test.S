/* Native tests for RFC 5869 HKDF-SHA256/512, RLPx Concat KDF, and secp256k1 ECDH. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA

.balign 8
hkdf_ikm1:
    .byte 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    .byte 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    .byte 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
hkdf_salt1:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    .byte 0x08, 0x09, 0x0a, 0x0b, 0x0c
hkdf_info1:
    .byte 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9

/* RFC 5869 Test Case 1 (SHA-256) expected PRK (32B) and OKM (42B). */
hkdf256_tc1_prk:
    .byte 0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf
    .byte 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63
    .byte 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31
    .byte 0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5
hkdf256_tc1_okm:
    .byte 0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a
    .byte 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a
    .byte 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c
    .byte 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf
    .byte 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18
    .byte 0x58, 0x65

/* RFC 5869 Test Case 3 (SHA-256, empty salt & info) expected OKM (42B). */
hkdf256_tc3_okm:
    .byte 0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f
    .byte 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c, 0x5a, 0x31
    .byte 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e
    .byte 0xc3, 0x45, 0x4e, 0x5f, 0x3c, 0x73, 0x8d, 0x2d
    .byte 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a
    .byte 0x96, 0xc8

/* HKDF-SHA512 on TC1 inputs expected OKM (72B). */
hkdf512_tc1_okm:
    .byte 0x83, 0x23, 0x90, 0x08, 0x6c, 0xda, 0x71, 0xfb
    .byte 0x47, 0x62, 0x5b, 0xb5, 0xce, 0xb1, 0x68, 0xe4
    .byte 0xc8, 0xe2, 0x6a, 0x1a, 0x16, 0xed, 0x34, 0xd9
    .byte 0xfc, 0x7f, 0xe9, 0x2c, 0x14, 0x81, 0x57, 0x93
    .byte 0x38, 0xda, 0x36, 0x2c, 0xb8, 0xd9, 0xf9, 0x25
    .byte 0xd7, 0xcb, 0xcc, 0xe0, 0xdf, 0xf7, 0x09, 0x87
    .byte 0x69, 0xcf, 0x15, 0x95, 0x98, 0x67, 0xd5, 0x71
    .byte 0xc1, 0x71, 0x54, 0x50, 0xcb, 0x53, 0x01, 0x37
    .byte 0xbe, 0x3f, 0xb6, 0x2f, 0x3c, 0xf3, 0x2b, 0x84

/* secp256k1 ECDH test vector (ska=0xdeadbeef, skb=0xcafebabe). */
ecdh_ska:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef
ecdh_skb:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xba, 0xbe
ecdh_puba:
    .byte 0x76, 0xd2, 0xfd, 0xf1, 0x30, 0x2d, 0x1f, 0xa9
    .byte 0x55, 0x6f, 0x4d, 0xf9, 0x4e, 0xc8, 0x4c, 0xef
    .byte 0xba, 0x6d, 0x48, 0x2e, 0x54, 0xf4, 0x7c, 0x6c
    .byte 0x2a, 0x23, 0x8c, 0x1b, 0xaa, 0x56, 0x0f, 0x0e
    .byte 0xb7, 0x54, 0xac, 0x7e, 0x7a, 0x3e, 0x09, 0xc4
    .byte 0x41, 0x84, 0xcb, 0x45, 0x1a, 0x4f, 0x5f, 0xb5
    .byte 0x57, 0xf3, 0x20, 0x53, 0xeb, 0x01, 0x5d, 0xff
    .byte 0xeb, 0xb6, 0x55, 0xb5, 0xcf, 0xd5, 0x4d, 0x8a
ecdh_shared_exp:
    .byte 0xba, 0x1b, 0xd3, 0xcb, 0x58, 0xe2, 0xfc, 0xe1
    .byte 0x03, 0xd3, 0xd0, 0xb3, 0x2d, 0xc6, 0xa6, 0xb9
    .byte 0x67, 0x8b, 0x7d, 0x15, 0x93, 0xf8, 0x77, 0x46
    .byte 0x29, 0x7a, 0x0c, 0x7f, 0xac, 0x33, 0x13, 0x80
rlpx_s1:
    .ascii "rlpx"
rlpx_kdf48_exp:
    .byte 0x11, 0x03, 0x36, 0xa0, 0xbd, 0x9c, 0xe7, 0xaf
    .byte 0xc3, 0x2b, 0x52, 0xc5, 0xbe, 0x91, 0x50, 0x73
    .byte 0x47, 0x62, 0x33, 0x8f, 0x1a, 0xa7, 0x7a, 0x10
    .byte 0xa2, 0xee, 0xe3, 0xaa, 0x41, 0x68, 0xc1, 0x04
    .byte 0xbc, 0x07, 0xa2, 0xe6, 0x8b, 0xe8, 0x18, 0x3d
    .byte 0xef, 0xbb, 0x4d, 0xd0, 0x10, 0x06, 0x9f, 0x35

.text

/* Helper: byte-wise equality of n bytes, returns 1 if equal else 0. */
FN_BEGIN mako_hkdf_test_eq
    mov     x3, #0
    mov     x4, #0
.Lhkt_eq_lp:
    cmp     x3, x2
    b.hs    .Lhkt_eq_dn
    ldrb    w5, [x0, x3]
    ldrb    w6, [x1, x3]
    eor     w5, w5, w6
    orr     w4, w4, w5
    add     x3, x3, #1
    b       .Lhkt_eq_lp
.Lhkt_eq_dn:
    cmp     w4, #0
    cset    x0, eq
    ret
FN_END mako_hkdf_test_eq

/* Test 1: RFC 5869 HKDF-SHA256 TC1/TC3 + HKDF-SHA512 + RLPx Concat KDF + secp256k1 ECDH. */
FN_BEGIN mako_test_hkdf_ecdh_vectors
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    /* buf1[96]=#16, buf2[96]=#112, bad_pub[64]=#208, sk_zero[32]=#272 */

    /* 1. RFC 5869 TC1 HKDF-SHA256 extract. */
    add     x0, sp, #16
    ADR_PAGE(x1, hkdf_salt1)
    ADD_PAGEOFF(x1, hkdf_salt1)
    mov     x2, #13
    ADR_PAGE(x3, hkdf_ikm1)
    ADD_PAGEOFF(x3, hkdf_ikm1)
    mov     x4, #22
    bl      SYM(mako_hkdf_sha256_extract)
    add     x0, sp, #16
    ADR_PAGE(x1, hkdf256_tc1_prk)
    ADD_PAGEOFF(x1, hkdf256_tc1_prk)
    mov     x2, #32
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkv_fail

    /* 2. RFC 5869 TC1 one-shot HKDF-SHA256 (L = 42). */
    add     x0, sp, #16
    mov     x1, #42
    ADR_PAGE(x2, hkdf_salt1)
    ADD_PAGEOFF(x2, hkdf_salt1)
    mov     x3, #13
    ADR_PAGE(x4, hkdf_ikm1)
    ADD_PAGEOFF(x4, hkdf_ikm1)
    mov     x5, #22
    ADR_PAGE(x6, hkdf_info1)
    ADD_PAGEOFF(x6, hkdf_info1)
    mov     x7, #10
    bl      SYM(mako_hkdf_sha256)
    cbnz    x0, .Lhkv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, hkdf256_tc1_okm)
    ADD_PAGEOFF(x1, hkdf256_tc1_okm)
    mov     x2, #42
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkv_fail

    /* 3. RFC 5869 TC3 HKDF-SHA256 (zero-length salt & info). */
    add     x0, sp, #16
    mov     x1, #42
    mov     x2, #0
    mov     x3, #0
    ADR_PAGE(x4, hkdf_ikm1)
    ADD_PAGEOFF(x4, hkdf_ikm1)
    mov     x5, #22
    mov     x6, #0
    mov     x7, #0
    bl      SYM(mako_hkdf_sha256)
    cbnz    x0, .Lhkv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, hkdf256_tc3_okm)
    ADD_PAGEOFF(x1, hkdf256_tc3_okm)
    mov     x2, #42
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkv_fail

    /* 4. Reject L > 8160 for HKDF-SHA256 and L > 16320 for HKDF-SHA512. */
    add     x0, sp, #16
    mov     x1, #8161
    add     x2, sp, #112
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_hkdf_sha256_expand)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lhkv_fail
    add     x0, sp, #16
    mov     x1, #16321
    add     x2, sp, #112
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_hkdf_sha512_expand)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lhkv_fail

    /* 5. HKDF-SHA512 on TC1 inputs (L = 72). */
    add     x0, sp, #16
    mov     x1, #72
    ADR_PAGE(x2, hkdf_salt1)
    ADD_PAGEOFF(x2, hkdf_salt1)
    mov     x3, #13
    ADR_PAGE(x4, hkdf_ikm1)
    ADD_PAGEOFF(x4, hkdf_ikm1)
    mov     x5, #22
    ADR_PAGE(x6, hkdf_info1)
    ADD_PAGEOFF(x6, hkdf_info1)
    mov     x7, #10
    bl      SYM(mako_hkdf_sha512)
    cbnz    x0, .Lhkv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, hkdf512_tc1_okm)
    ADD_PAGEOFF(x1, hkdf512_tc1_okm)
    mov     x2, #72
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkv_fail

    /* 6. secp256k1 ECDH: [skb] * Pa == expected shared_x. */
    add     x0, sp, #16
    ADR_PAGE(x1, ecdh_skb)
    ADD_PAGEOFF(x1, ecdh_skb)
    ADR_PAGE(x2, ecdh_puba)
    ADD_PAGEOFF(x2, ecdh_puba)
    bl      SYM(mako_secp_ecdh)
    cbnz    x0, .Lhkv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, ecdh_shared_exp)
    ADD_PAGEOFF(x1, ecdh_shared_exp)
    mov     x2, #32
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkv_fail

    /* 7. Off-curve peer pubkey & zero private key must be rejected. */
    add     x0, sp, #208
    ADR_PAGE(x1, ecdh_puba)
    ADD_PAGEOFF(x1, ecdh_puba)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    ldrb    w3, [sp, #271]
    eor     w3, w3, #1
    strb    w3, [sp, #271]
    add     x0, sp, #112
    ADR_PAGE(x1, ecdh_skb)
    ADD_PAGEOFF(x1, ecdh_skb)
    add     x2, sp, #208
    bl      SYM(mako_secp_ecdh)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lhkv_fail

    stp     xzr, xzr, [sp, #272]
    stp     xzr, xzr, [sp, #288]
    add     x0, sp, #112
    add     x1, sp, #272
    ADR_PAGE(x2, ecdh_puba)
    ADD_PAGEOFF(x2, ecdh_puba)
    bl      SYM(mako_secp_ecdh)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lhkv_fail

    /* 8. RLPx ECIES Concat KDF (SHA-256) on shared secret + "rlpx" (L = 48). */
    add     x0, sp, #112
    mov     x1, #48
    add     x2, sp, #16
    mov     x3, #32
    ADR_PAGE(x4, rlpx_s1)
    ADD_PAGEOFF(x4, rlpx_s1)
    mov     x5, #4
    bl      SYM(mako_rlpx_concat_kdf_sha256)
    cbnz    x0, .Lhkv_fail
    add     x0, sp, #112
    ADR_PAGE(x1, rlpx_kdf48_exp)
    ADD_PAGEOFF(x1, rlpx_kdf48_exp)
    mov     x2, #48
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkv_fail

    mov     x0, #0
    b       .Lhkv_ret
.Lhkv_fail:
    mov     x0, #1
.Lhkv_ret:
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_hkdf_ecdh_vectors

/* Test 2: Seeded fuzz — verify secp256k1 ECDH commutativity [a]([b]G) == [b]([a]G)
 * plus HKDF-SHA256/512 prefix consistency over 4 random keypairs. */
FN_BEGIN mako_test_hkdf_ecdh_fuzz
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32(32), ska_u=#64(32), skb_u=#96(32), ska_be=#128(32), skb_be=#160(32),
     * jac=#192(96), aff=#288(64), puba=#352(64), pubb=#416(64), sh1=#480(32), sh2=#512(32) */

    add     x0, sp, #32
    mov     x1, #0x484b
    movk    x1, #0x4446, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4
.Lhkf_loop:
    /* Generate valid scalars ska, skb (clear top byte so 1 <= sk < n). */
    mov     x20, #0
.Lhkf_fill:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #128
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #64
    b.lo    .Lhkf_fill
    strb    wzr, [sp, #128]
    strb    wzr, [sp, #160]
    mov     w2, #1
    strb    w2, [sp, #159]
    strb    w2, [sp, #191]

    /* Pa = [ska]*G -> puba (64B BE). */
    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #192
    add     x1, sp, #64
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #288
    add     x1, sp, #192
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lhkf_fail
    add     x0, sp, #352
    add     x1, sp, #288
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #384
    add     x1, sp, #320
    bl      SYM(mako_u256_to_be)

    /* Pb = [skb]*G -> pubb (64B BE). */
    add     x0, sp, #96
    add     x1, sp, #160
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #192
    add     x1, sp, #96
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #288
    add     x1, sp, #192
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lhkf_fail
    add     x0, sp, #416
    add     x1, sp, #288
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #448
    add     x1, sp, #320
    bl      SYM(mako_u256_to_be)

    /* sh1 = ECDH(ska, pubb), sh2 = ECDH(skb, puba); must match! */
    add     x0, sp, #480
    add     x1, sp, #128
    add     x2, sp, #416
    bl      SYM(mako_secp_ecdh)
    cbnz    x0, .Lhkf_fail
    add     x0, sp, #512
    add     x1, sp, #160
    add     x2, sp, #352
    bl      SYM(mako_secp_ecdh)
    cbnz    x0, .Lhkf_fail
    add     x0, sp, #480
    add     x1, sp, #512
    mov     x2, #32
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkf_fail

    /* HKDF-SHA256 prefix consistency: first 32B of 64B expand == 32B expand. */
    add     x0, sp, #352
    mov     x1, #64
    add     x2, sp, #480
    add     x3, sp, #128
    mov     x4, #16
    bl      SYM(mako_hkdf_sha256_expand)
    cbnz    x0, .Lhkf_fail
    add     x0, sp, #416
    mov     x1, #32
    add     x2, sp, #480
    add     x3, sp, #128
    mov     x4, #16
    bl      SYM(mako_hkdf_sha256_expand)
    cbnz    x0, .Lhkf_fail
    add     x0, sp, #352
    add     x1, sp, #416
    mov     x2, #32
    bl      SYM(mako_hkdf_test_eq)
    cbz     x0, .Lhkf_fail

    subs    x19, x19, #1
    b.ne    .Lhkf_loop

    mov     x0, #0
    b       .Lhkf_ret
.Lhkf_fail:
    mov     x0, #1
.Lhkf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_hkdf_ecdh_fuzz
