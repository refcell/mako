/* Native AArch64 EIP-197 BN254 Optimal Ate Pairing precompile 0x08 vectors & tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 3
/* G1 = (1, 2) (64B BE) */
L_p_g1:
    .byte 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,1
    .byte 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,2
/* -G1 = (1, p - 2) (64B BE) */
L_p_neg_g1:
    .byte 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,1
    .byte 0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29
    .byte 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d
    .byte 0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d
    .byte 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x45

/* 2*G1 (64B BE) */
L_p_2g1:
    .byte 0x03, 0x06, 0x44, 0xe7, 0x2e, 0x13, 0x1a, 0x02
    .byte 0x9b, 0x85, 0x04, 0x5b, 0x68, 0x18, 0x15, 0x85
    .byte 0xd9, 0x78, 0x16, 0xa9, 0x16, 0x87, 0x1c, 0xa8
    .byte 0xd3, 0xc2, 0x08, 0xc1, 0x6d, 0x87, 0xcf, 0xd3
    .byte 0x15, 0xed, 0x73, 0x8c, 0x0e, 0x0a, 0x7c, 0x92
    .byte 0xe7, 0x84, 0x5f, 0x96, 0xb2, 0xae, 0x9c, 0x0a
    .byte 0x68, 0xa6, 0xa4, 0x49, 0xe3, 0x53, 0x8f, 0xc7
    .byte 0xff, 0x3e, 0xbf, 0x7a, 0x5a, 0x18, 0xa2, 0xc4

/* Official EIP-197 G2 generator (128B BE: x_im || x_re || y_im || y_re) */
L_p_g2:
    /* x_im = 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2 */
    .byte 0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a
    .byte 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb, 0x5d, 0x25
    .byte 0xf1, 0xaa, 0x49, 0x33, 0x35, 0xa9, 0xe7, 0x12
    .byte 0x97, 0xe4, 0x85, 0xb7, 0xae, 0xf3, 0x12, 0xc2
    /* x_re = 0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed */
    .byte 0x18, 0x00, 0xde, 0xef, 0x12, 0x1f, 0x1e, 0x76
    .byte 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c, 0x44, 0x79
    .byte 0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd
    .byte 0x46, 0xde, 0xbd, 0x5c, 0xd9, 0x92, 0xf6, 0xed
    /* y_im = 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b */
    .byte 0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75
    .byte 0xec, 0x9e, 0x99, 0xad, 0x69, 0x0c, 0x33, 0x95
    .byte 0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3
    .byte 0x55, 0xac, 0xda, 0xdc, 0xd1, 0x22, 0x97, 0x5b
    /* y_re = 0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa */
    .byte 0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb
    .byte 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb, 0x40, 0x8f
    .byte 0xe3, 0xd1, 0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b
    .byte 0x4c, 0xe6, 0xcc, 0x01, 0x66, 0xfa, 0x7d, 0xaa

/* Test 1: Official EIP-197 BN254 ecPairing (0x08) vectors:
 *   1. Empty input -> 1
 *   2. Non-degeneracy: e(G1, G2) -> 0 (not 1!)
 *   3. Bilinearity: e(G1, G2) * e(-G1, G2) == 1 -> 1
 *   4. Multi-pair bilinearity: e(2*G1, G2) * e(-G1, G2) * e(-G1, G2) == 1 -> 1
 *   5. Invalid length (191) -> MAKO_ERR_CRYPTO (-15)
 *   6. Off-curve G2 rejection -> MAKO_ERR_CRYPTO (-15)
 */
FN_BEGIN mako_test_bn254_pairing_vectors
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* out32=#16, pairs[576]=#48 (3 x 192B) */

    /* 1. Empty input -> 1 */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #0
    bl      SYM(mako_bn254_ecpairing_precompile)
    cbnz    x0, .Lbnp_fail
    ldrb    w0, [sp, #(16 + 31)]
    cmp     w0, #1
    b.ne    .Lbnp_fail

    /* Build pair 0 = (G1, G2) at [sp, #48..239]. */
    add     x0, sp, #48
    ADR_PAGE(x1, L_p_g1)
    ADD_PAGEOFF(x1, L_p_g1)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #112
    ADR_PAGE(x1, L_p_g2)
    ADD_PAGEOFF(x1, L_p_g2)
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)

    /* 2. Non-degeneracy: e(G1, G2) != 1 -> out32 == 0 */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #192
    bl      SYM(mako_bn254_ecpairing_precompile)
    cbnz    x0, .Lbnp_fail
    add     x0, sp, #16
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lbnp_fail

    /* 3. Bilinearity: e(G1, G2) * e(-G1, G2) == 1 -> out32[31] == 1 */
    add     x0, sp, #240
    ADR_PAGE(x1, L_p_neg_g1)
    ADD_PAGEOFF(x1, L_p_neg_g1)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #304
    ADR_PAGE(x1, L_p_g2)
    ADD_PAGEOFF(x1, L_p_g2)
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #384
    bl      SYM(mako_bn254_ecpairing_precompile)
    cbnz    x0, .Lbnp_fail
    ldrb    w0, [sp, #(16 + 31)]
    cmp     w0, #1
    b.ne    .Lbnp_fail

    /* 4. 3-pair bilinearity: e(2*G1, G2) * e(-G1, G2) * e(-G1, G2) == 1 */
    add     x0, sp, #48
    ADR_PAGE(x1, L_p_2g1)
    ADD_PAGEOFF(x1, L_p_2g1)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #432
    add     x1, sp, #240
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #576
    bl      SYM(mako_bn254_ecpairing_precompile)
    cbnz    x0, .Lbnp_fail
    ldrb    w0, [sp, #(16 + 31)]
    cmp     w0, #1
    b.ne    .Lbnp_fail

    /* 5. Invalid length (191) -> MAKO_ERR_CRYPTO (-15) */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #191
    bl      SYM(mako_bn254_ecpairing_precompile)
    cmn     x0, #15
    b.ne    .Lbnp_fail

    /* 6. Corrupted G2 y_re (off-curve) -> MAKO_ERR_CRYPTO (-15) */
    ldrb    w3, [sp, #(112 + 127)]
    eor     w3, w3, #1
    strb    w3, [sp, #(112 + 127)]
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #192
    bl      SYM(mako_bn254_ecpairing_precompile)
    cmn     x0, #15
    b.ne    .Lbnp_fail

    mov     x0, #0
    b       .Lbnp_done
.Lbnp_fail:
    mov     x0, #1
.Lbnp_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_bn254_pairing_vectors
