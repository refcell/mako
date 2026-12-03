/* Native vector tests for BLS12-381 Optimal Ate pairing (0x0f) & EIP-4844 KZG (0x0a). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3

/* Official Ethereum mainnet EIP-4844 KZG vector: verify_kzg_proof_case_correct_proof_4_4 (192B). */
L_kzg_mainnet_4_4:
    /* versioned_hash (32B) */
    .byte 0x01,0xe7,0x98,0x15,0x47,0x08,0xfe,0x77,0x89,0x42,0x96,0x34
    .byte 0x05,0x3c,0xbf,0x9f,0x99,0xb6,0x19,0xf9,0xf0,0x84,0x04,0x89
    .byte 0x27,0x33,0x3f,0xce,0x63,0x7f,0x54,0x9b
    /* z = r - 1 (32B) */
    .byte 0x73,0xed,0xa7,0x53,0x29,0x9d,0x7d,0x48,0x33,0x39,0xd8,0x08
    .byte 0x09,0xa1,0xd8,0x05,0x53,0xbd,0xa4,0x02,0xff,0xfe,0x5b,0xfe
    .byte 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00
    /* y (32B) */
    .byte 0x15,0x22,0xa4,0xa7,0xf3,0x4e,0x1e,0xa3,0x50,0xae,0x07,0xc2
    .byte 0x9c,0x96,0xc7,0xe7,0x96,0x55,0xaa,0x92,0x61,0x22,0xe9,0x5f
    .byte 0xe6,0x9f,0xcb,0xd9,0x32,0xca,0x49,0xe9
    /* commitment (48B) */
    .byte 0x8f,0x59,0xa8,0xd2,0xa1,0xa6,0x25,0xa1,0x7f,0x3f,0xea,0x0f
    .byte 0xe5,0xeb,0x8c,0x89,0x6d,0xb3,0x76,0x4f,0x31,0x85,0x48,0x1b
    .byte 0xc2,0x2f,0x91,0xb4,0xaa,0xff,0xcc,0xa2,0x5f,0x26,0x93,0x68
    .byte 0x57,0xbc,0x3a,0x7c,0x25,0x39,0xea,0x8e,0xc3,0xa9,0x52,0xb7
    /* proof (48B) */
    .byte 0xa6,0x2a,0xd7,0x1d,0x14,0xc5,0x71,0x93,0x85,0xc0,0x68,0x6f
    .byte 0x18,0x71,0x43,0x04,0x75,0xbf,0x3a,0x00,0xf0,0xaa,0x3f,0x7b
    .byte 0x8d,0xd9,0x9a,0x9a,0xbc,0x21,0x60,0x74,0x4f,0xaf,0x00,0x70
    .byte 0x72,0x5e,0x00,0xb6,0x0a,0xd9,0xa0,0x26,0xa1,0x5b,0x1a,0x8c

/* Constant polynomial valid proof: C = 5*G1, z = 3, y = 5, pi = O (192B). */
L_kzg_const5:
    .byte 0x01,0xcd,0xcb,0x18,0x82,0x44,0x46,0xfa,0x30,0x41,0xb2,0x9d
    .byte 0x7d,0x3b,0x5a,0xbc,0x41,0x52,0xb4,0x17,0xcb,0x68,0x14,0xd7
    .byte 0xfd,0x18,0x52,0xfa,0x25,0x11,0xa6,0x4e
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x05
    .byte 0xb0,0xe7,0x79,0x1f,0xb9,0x72,0xfe,0x01,0x41,0x59,0xaa,0x33
    .byte 0xa9,0x86,0x22,0xda,0x3c,0xdc,0x98,0xff,0x70,0x79,0x65,0xe5
    .byte 0x36,0xd8,0x63,0x6b,0x5f,0xcc,0x5a,0xc7,0xa9,0x1a,0x8c,0x46
    .byte 0xe5,0x9a,0x00,0xdc,0xa5,0x75,0xaf,0x0f,0x18,0xfb,0x13,0xdc
    .byte 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00

.text

FN_BEGIN mako_test_bls12_381_pairing_kzg_vectors
    sub     sp, sp, #1760
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* out64=#32(64), buf768=#96(768), pt1=#864(144), pt2=#1008(288),
     * mut192=#1296(192) */

    /* 1. EIP-2537 0x0f: single pair e(G1, G2) != 1 -> out[31] == 0. */
    add     x0, sp, #96
    ADR_PAGE(x1, SYM(mako_bls_g1_gen))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_gen))
    bl      SYM(mako_bls_g1_to_pad128)

    add     x0, sp, #224
    ADR_PAGE(x1, SYM(mako_bls_g2_gen))
    ADD_PAGEOFF(x1, SYM(mako_bls_g2_gen))
    bl      SYM(mako_bls_g2_to_pad256)

    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #384
    bl      SYM(mako_bls_pairing_precompile)
    cbnz    x0, .Lbpt_fail
    ldrb    w1, [sp, #63]
    cbnz    w1, .Lbpt_fail

    /* 2. EIP-2537 0x0f bilinearity: e(2*G1, G2) * e(-G1, 2*G2) == 1. */
    add     x0, sp, #864
    ADR_PAGE(x1, SYM(mako_bls_g1_gen))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_gen))
    bl      SYM(mako_bls_g1_double)
    add     x0, sp, #96
    add     x1, sp, #864
    bl      SYM(mako_bls_g1_to_pad128)         /* pair 0: 2*G1, G2 */

    add     x0, sp, #864
    ADR_PAGE(x1, SYM(mako_bls_g1_gen))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_gen))
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #912
    add     x1, sp, #912
    bl      SYM(mako_bls_fp_neg)               /* -G1 */
    add     x0, sp, #480
    add     x1, sp, #864
    bl      SYM(mako_bls_g1_to_pad128)         /* pair 1 G1 = -G1 */

    add     x0, sp, #1008
    ADR_PAGE(x1, SYM(mako_bls_g2_gen))
    ADD_PAGEOFF(x1, SYM(mako_bls_g2_gen))
    bl      SYM(mako_bls_g2_double)
    add     x0, sp, #608
    add     x1, sp, #1008
    bl      SYM(mako_bls_g2_to_pad256)         /* pair 1 G2 = 2*G2 */

    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #768
    bl      SYM(mako_bls_pairing_precompile)
    cbnz    x0, .Lbpt_fail
    ldrb    w1, [sp, #63]
    cmp     w1, #1
    b.ne    .Lbpt_fail

    /* 3. EIP-2537 0x0f error cases: empty input & non-multiple of 384 -> MAKO_ERR_CRYPTO. */
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #0
    bl      SYM(mako_bls_pairing_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lbpt_fail

    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #383
    bl      SYM(mako_bls_pairing_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lbpt_fail

    /* 4. EIP-4844 0x0a: official Ethereum mainnet verify_kzg_proof_case_correct_proof_4_4. */
    add     x0, sp, #32
    ADR_PAGE(x1, L_kzg_mainnet_4_4)
    ADD_PAGEOFF(x1, L_kzg_mainnet_4_4)
    mov     x2, #192
    bl      SYM(mako_kzg_point_eval_precompile)
    cbnz    x0, .Lbpt_fail

    ADR_PAGE(x9, SYM(mako_bls_kzg_ret))
    ADD_PAGEOFF(x9, SYM(mako_bls_kzg_ret))
    mov     x10, #0
.Lbpt_cmp:
    ldr     x11, [sp, #32]
    add     x12, sp, #32
    ldr     x11, [x12, x10]
    ldr     x13, [x9, x10]
    cmp     x11, x13
    b.ne    .Lbpt_fail
    add     x10, x10, #8
    cmp     x10, #64
    b.lo    .Lbpt_cmp

    /* 5. EIP-4844 0x0a: constant polynomial C = 5*G1, z = 3, y = 5, pi = O -> MAKO_OK. */
    add     x0, sp, #32
    ADR_PAGE(x1, L_kzg_const5)
    ADD_PAGEOFF(x1, L_kzg_const5)
    mov     x2, #192
    bl      SYM(mako_kzg_point_eval_precompile)
    cbnz    x0, .Lbpt_fail

    /* 6. EIP-4844 0x0a negative: bad versioned hash byte 0 -> MAKO_ERR_CRYPTO. */
    add     x0, sp, #1296
    ADR_PAGE(x1, L_kzg_mainnet_4_4)
    ADD_PAGEOFF(x1, L_kzg_mainnet_4_4)
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    mov     w1, #0x02
    strb    w1, [sp, #1296]
    add     x0, sp, #32
    add     x1, sp, #1296
    mov     x2, #192
    bl      SYM(mako_kzg_point_eval_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lbpt_fail

    /* 7. EIP-4844 0x0a negative: corrupted y (breaks pairing equation) -> MAKO_ERR_CRYPTO. */
    mov     w1, #0x01
    strb    w1, [sp, #1296]
    ldrb    w2, [sp, #1391]                    /* last byte of y */
    eor     w2, w2, #0x01
    strb    w2, [sp, #1391]
    add     x0, sp, #32
    add     x1, sp, #1296
    mov     x2, #192
    bl      SYM(mako_kzg_point_eval_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lbpt_fail

    /* 8. EIP-4844 0x0a negative: non-canonical z = r -> MAKO_ERR_CRYPTO. */
    add     x0, sp, #1296
    ADR_PAGE(x1, L_kzg_mainnet_4_4)
    ADD_PAGEOFF(x1, L_kzg_mainnet_4_4)
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    mov     w1, #0x01
    strb    w1, [sp, #1359]                    /* z = r - 1 -> r */
    add     x0, sp, #32
    add     x1, sp, #1296
    mov     x2, #192
    bl      SYM(mako_kzg_point_eval_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lbpt_fail

    /* 9. EIP-4844 0x0a negative: wrong length 191 -> MAKO_ERR_CRYPTO. */
    add     x0, sp, #32
    ADR_PAGE(x1, L_kzg_mainnet_4_4)
    ADD_PAGEOFF(x1, L_kzg_mainnet_4_4)
    mov     x2, #191
    bl      SYM(mako_kzg_point_eval_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lbpt_fail

    mov     x0, #0
    b       .Lbpt_ret
.Lbpt_fail:
    mov     x0, #1
.Lbpt_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1760
    ret
FN_END mako_test_bls12_381_pairing_kzg_vectors
