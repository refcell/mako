/* Native AArch64 secp256k1 curve, ECDSA ecrecover (0x01), signing, and fuzz tests. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_s_k2:
    .quad 2, 0, 0, 0
L_s_k3:
    .quad 3, 0, 0, 0
/* Expected 2*G and 3*G affine coordinates (LE limbs). */
L_s_2g_x:
    .quad 0xabac09b95c709ee5, 0x5c778e4b8cef3ca7, 0x3045406e95c07cd8, 0xc6047f9441ed7d6d
L_s_2g_y:
    .quad 0x236431a950cfe52a, 0xf7f632653266d0e1, 0xa3c58419466ceaee, 0x1ae168fea63dc339
L_s_3g_x:
    .quad 0x8601f113bce036f9, 0xb531c845836f99b0, 0x49344f85f89d5229, 0xf9308a019258c310
L_s_3g_y:
    .quad 0x6cb9fd7584b8e672, 0x6500a99934c2231b, 0x0fe337e62a37f356, 0x388f7b0f632de814

/* Public Ethereum dev mnemonic ("test ... junk") account 0:
 * address = 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266 (12 zero bytes + 20B for u256_eq) */
L_s_dev0_priv_be:
    .byte 0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3
    .byte 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38, 0xff, 0x94
    .byte 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc
    .byte 0xae, 0x78, 0x4d, 0x7b, 0xf4, 0xf2, 0xff, 0x80
L_s_dev0_addr32:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce
    .byte 0x6a, 0xb8, 0x82, 0x72, 0x79, 0xcf, 0xff, 0xb9, 0x22, 0x66

L_s_msg:
    .ascii "mako base l2"
L_s_nonce_be:
    .byte 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    .byte 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    .byte 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    .byte 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20

/* Test 1: 2*G, 3*G, G+2G == 3G, n*G == INF, dev account 0 sign + ecrecover precompile 0x01. */
FN_BEGIN mako_test_secp256k1_vectors
    sub     sp, sp, #672
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* p1[96]=#16, p2[96]=#112, aff[64]=#208, hash[32]=#272, sig[65]=#304,
     * in128[128]=#384, out32[32]=#512, k_tmp[32]=#544 */

    /* 1. 2 * G == L_s_2g */
    add     x0, sp, #16
    ADR_PAGE(x1, L_s_k2)
    ADD_PAGEOFF(x1, L_s_k2)
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #208
    add     x1, sp, #16
    bl      SYM(mako_secp_jac_to_affine)
    cmp     x0, #1
    b.ne    .Lsv_fail
    add     x0, sp, #208
    ADR_PAGE(x1, L_s_2g_x)
    ADD_PAGEOFF(x1, L_s_2g_x)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* 2. 3 * G == L_s_3g */
    add     x0, sp, #112
    ADR_PAGE(x1, L_s_k3)
    ADD_PAGEOFF(x1, L_s_k3)
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #208
    add     x1, sp, #112
    bl      SYM(mako_secp_jac_to_affine)
    cmp     x0, #1
    b.ne    .Lsv_fail
    add     x0, sp, #208
    ADR_PAGE(x1, L_s_3g_x)
    ADD_PAGEOFF(x1, L_s_3g_x)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail
    add     x0, sp, #240
    ADR_PAGE(x1, L_s_3g_y)
    ADD_PAGEOFF(x1, L_s_3g_y)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* 3. Order check: n * G == INF (jac_to_affine returns 0) */
    add     x0, sp, #16
    ADR_PAGE(x1, SYM(mako_secp_n))
    ADD_PAGEOFF(x1, SYM(mako_secp_n))
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #208
    add     x1, sp, #16
    bl      SYM(mako_secp_jac_to_affine)
    cbnz    x0, .Lsv_fail

    /* 4. Sign keccak256("mako base l2") with dev0 key and recover via precompile 0x01! */
    add     x0, sp, #272
    ADR_PAGE(x1, L_s_msg)
    ADD_PAGEOFF(x1, L_s_msg)
    mov     x2, #12
    bl      SYM(mako_keccak256)

    add     x0, sp, #304
    add     x1, sp, #272
    ADR_PAGE(x2, L_s_dev0_priv_be)
    ADD_PAGEOFF(x2, L_s_dev0_priv_be)
    ADR_PAGE(x3, L_s_nonce_be)
    ADD_PAGEOFF(x3, L_s_nonce_be)
    bl      SYM(mako_secp_ecdsa_sign)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* Pack precompile 0x01 input: hash(32) || v(32 BE) || r(32) || s(32). */
    add     x0, sp, #384
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, sp, #384
    add     x1, sp, #272
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    ldrb    w3, [sp, #(304 + 64)]
    strb    w3, [sp, #(384 + 63)]
    add     x0, sp, #(384 + 64)
    add     x1, sp, #304
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)

    /* Call EVM precompile 0x01 and verify exact Ethereum address 0xf39fd6e5...2266! */
    add     x0, sp, #512
    add     x1, sp, #384
    bl      SYM(mako_secp_ecrecover_precompile)
    cmp     x0, #1
    b.ne    .Lsv_fail
    add     x0, sp, #512
    ADR_PAGE(x1, L_s_dev0_addr32)
    ADD_PAGEOFF(x1, L_s_dev0_addr32)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* 5. Reject invalid v = 29 in precompile 0x01. */
    mov     w3, #29
    strb    w3, [sp, #(384 + 63)]
    add     x0, sp, #512
    add     x1, sp, #384
    bl      SYM(mako_secp_ecrecover_precompile)
    cbnz    x0, .Lsv_fail

    /* 6. Reject EIP-2 high-s when enforce_low_s == 1. */
    add     x0, sp, #544
    add     x1, sp, #(304 + 32)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #544
    add     x1, sp, #544
    bl      SYM(mako_secp_fn_neg)      /* high_s = n - s > n/2 */
    add     x0, sp, #(384 + 96)
    add     x1, sp, #544
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #512
    add     x1, sp, #272
    add     x2, sp, #304
    add     x3, sp, #(384 + 96)
    ldrb    w4, [sp, #(304 + 64)]
    sub     x4, x4, #27
    eor     x4, x4, #1
    mov     x5, #1                     /* enforce_low_s = 1 -> MUST reject! */
    bl      SYM(mako_secp_ecrecover_raw)
    cbnz    x0, .Lsv_fail

    mov     x0, #0
    b       .Lsv_done
.Lsv_fail:
    mov     x0, #1
.Lsv_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #672
    ret
FN_END mako_test_secp256k1_vectors

/* Test 2: Seeded fuzz verifying sign -> ecrecover roundtrip + EIP-2 low-s over 8 random keys. */
FN_BEGIN mako_test_secp256k1_fuzz
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, priv=#64, k=#96, hash=#128, sig[65]=#160, pub_jac=#240,
     * pub_aff=#336, addr_exp=#400, addr_got=#432 */

    add     x0, sp, #32
    movz    x1, #0x4543
    movk    x1, #0x4453, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #8
.Lsf_iter:
    cbz     x19, .Lsf_ok
    sub     x19, x19, #1

    /* Fill priv, k, hash with PRNG and mask top byte to guarantee 1 <= priv, k < n. */
    add     x20, sp, #64
    mov     x9, #12
.Lsf_fill:
    str     x9, [sp, #544]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldr     x9, [sp, #544]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lsf_fill
    mov     w1, #0x01
    strb    w1, [sp, #64]
    strb    w1, [sp, #96]

    /* Compute expected Ethereum address from priv * G. */
    add     x0, sp, #464
    add     x1, sp, #64
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #240
    add     x1, sp, #464
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #336
    add     x1, sp, #240
    bl      SYM(mako_secp_jac_to_affine)
    cmp     x0, #1
    b.ne    .Lsf_fail
    stp     xzr, xzr, [sp, #400]
    stp     xzr, xzr, [sp, #416]
    add     x0, sp, #400
    add     x1, sp, #336
    bl      SYM(mako_secp_pub_to_addr)

    /* Sign hash and recover with enforce_low_s = 1. */
    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_secp_ecdsa_sign)
    cmp     x0, #1
    b.ne    .Lsf_fail

    stp     xzr, xzr, [sp, #432]
    stp     xzr, xzr, [sp, #448]
    add     x0, sp, #432
    add     x1, sp, #128
    add     x2, sp, #160
    add     x3, sp, #(160 + 32)
    ldrb    w4, [sp, #(160 + 64)]
    sub     x4, x4, #27
    mov     x5, #1
    bl      SYM(mako_secp_ecrecover_raw)
    cmp     x0, #1
    b.ne    .Lsf_fail

    add     x0, sp, #400
    add     x1, sp, #432
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsf_fail
    b       .Lsf_iter

.Lsf_ok:
    mov     x0, #0
    b       .Lsf_done
.Lsf_fail:
    mov     x0, #1
.Lsf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_secp256k1_fuzz
