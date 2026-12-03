/* Native AArch64 EIP-196 BN254 ecAdd (0x06) and ecMul (0x07) vectors & fuzz tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 3
/* G1 = (1, 2) in 64-byte big-endian EIP-196 format. */
L_bn_g1_be:
    .byte 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,1
    .byte 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,2

/* Expected 2*G1 (64B BE) */
L_bn_2g1_be:
    .byte 0x03, 0x06, 0x44, 0xe7, 0x2e, 0x13, 0x1a, 0x02
    .byte 0x9b, 0x85, 0x04, 0x5b, 0x68, 0x18, 0x15, 0x85
    .byte 0xd9, 0x78, 0x16, 0xa9, 0x16, 0x87, 0x1c, 0xa8
    .byte 0xd3, 0xc2, 0x08, 0xc1, 0x6d, 0x87, 0xcf, 0xd3
    .byte 0x15, 0xed, 0x73, 0x8c, 0x0e, 0x0a, 0x7c, 0x92
    .byte 0xe7, 0x84, 0x5f, 0x96, 0xb2, 0xae, 0x9c, 0x0a
    .byte 0x68, 0xa6, 0xa4, 0x49, 0xe3, 0x53, 0x8f, 0xc7
    .byte 0xff, 0x3e, 0xbf, 0x7a, 0x5a, 0x18, 0xa2, 0xc4

/* Expected 3*G1 (64B BE) */
L_bn_3g1_be:
    .byte 0x07, 0x69, 0xbf, 0x9a, 0xc5, 0x6b, 0xea, 0x3f
    .byte 0xf4, 0x02, 0x32, 0xbc, 0xb1, 0xb6, 0xbd, 0x15
    .byte 0x93, 0x15, 0xd8, 0x47, 0x15, 0xb8, 0xe6, 0x79
    .byte 0xf2, 0xd3, 0x55, 0x96, 0x19, 0x15, 0xab, 0xf0
    .byte 0x2a, 0xb7, 0x99, 0xbe, 0xe0, 0x48, 0x94, 0x29
    .byte 0x55, 0x4f, 0xdb, 0x7c, 0x8d, 0x08, 0x64, 0x75
    .byte 0x31, 0x9e, 0x63, 0xb4, 0x0b, 0x9c, 0x5b, 0x57
    .byte 0xcd, 0xf1, 0xff, 0x3d, 0xd9, 0xfe, 0x22, 0x61

/* Expected 0x123456789abcdef * G1 (64B BE) */
L_bn_kg1_be:
    .byte 0x28, 0x2a, 0x68, 0xba, 0x90, 0xee, 0xe0, 0x79
    .byte 0x16, 0x2f, 0xa6, 0xdc, 0x19, 0x18, 0x19, 0xa5
    .byte 0x46, 0xac, 0x22, 0x38, 0x52, 0xd8, 0xbd, 0x06
    .byte 0xe2, 0x28, 0x69, 0x0a, 0x46, 0xb5, 0x7a, 0x52
    .byte 0x02, 0x61, 0xbd, 0x7c, 0xca, 0xa6, 0xde, 0x4d
    .byte 0x4f, 0x82, 0x7a, 0x57, 0x87, 0x76, 0x04, 0x45
    .byte 0x2b, 0x16, 0x9e, 0x38, 0xa5, 0x7b, 0xc3, 0xdf
    .byte 0x15, 0xad, 0x71, 0x37, 0xf1, 0x39, 0x6c, 0x09

/* Group order r (BE 32B) */
L_bn_r_be:
    .byte 0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29
    .byte 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d
    .byte 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91
    .byte 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01

/* Test 1: EIP-196 ecAdd (0x06) and ecMul (0x07) official vectors & error rejection. */
FN_BEGIN mako_test_bn254_g1_vectors
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    /* out64=#16, in128=#80 */

    /* 1. ecAdd(G1, G1) == 2*G1 */
    add     x0, sp, #80
    ADR_PAGE(x1, L_bn_g1_be)
    ADD_PAGEOFF(x1, L_bn_g1_be)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #144
    ADR_PAGE(x1, L_bn_g1_be)
    ADD_PAGEOFF(x1, L_bn_g1_be)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #128
    bl      SYM(mako_bn254_ecadd_precompile)
    cbnz    x0, .Lbnv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_bn_2g1_be)
    ADD_PAGEOFF(x1, L_bn_2g1_be)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_bn_2g1_be)
    ADD_PAGEOFF(x1, L_bn_2g1_be)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnv_fail

    /* 2. ecAdd(2*G1, G1) == 3*G1 */
    add     x0, sp, #80
    add     x1, sp, #16
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #128
    bl      SYM(mako_bn254_ecadd_precompile)
    cbnz    x0, .Lbnv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_bn_3g1_be)
    ADD_PAGEOFF(x1, L_bn_3g1_be)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_bn_3g1_be)
    ADD_PAGEOFF(x1, L_bn_3g1_be)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnv_fail

    /* 3. ecMul(G1, 0x123456789abcdef) == L_bn_kg1_be */
    add     x0, sp, #80
    ADR_PAGE(x1, L_bn_g1_be)
    ADD_PAGEOFF(x1, L_bn_g1_be)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #144
    mov     x1, #32
    bl      SYM(mako_sha256_zero_bytes)
    movz    x3, #0xcdef
    movk    x3, #0x89ab, lsl #16
    movk    x3, #0x4567, lsl #32
    movk    x3, #0x0123, lsl #48
    rev     x3, x3
    str     x3, [sp, #(144 + 24)]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #96
    bl      SYM(mako_bn254_ecmul_precompile)
    cbnz    x0, .Lbnv_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_bn_kg1_be)
    ADD_PAGEOFF(x1, L_bn_kg1_be)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_bn_kg1_be)
    ADD_PAGEOFF(x1, L_bn_kg1_be)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnv_fail

    /* 4. Order check: ecMul(G1, r) == (0, 0) infinity! */
    add     x0, sp, #144
    ADR_PAGE(x1, L_bn_r_be)
    ADD_PAGEOFF(x1, L_bn_r_be)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #96
    bl      SYM(mako_bn254_ecmul_precompile)
    cbnz    x0, .Lbnv_fail
    add     x0, sp, #16
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lbnv_fail
    add     x0, sp, #48
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lbnv_fail

    /* 5. Reject off-curve point (1, 3) -> MAKO_ERR_CRYPTO (-15). */
    mov     w3, #3
    strb    w3, [sp, #(80 + 63)]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #96
    bl      SYM(mako_bn254_ecmul_precompile)
    cmn     x0, #15
    b.ne    .Lbnv_fail

    mov     x0, #0
    b       .Lbnv_done
.Lbnv_fail:
    mov     x0, #1
.Lbnv_done:
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_bn254_g1_vectors

/* Test 2: Seeded fuzz verifying ecMul(G1, a) + ecMul(G1, b) == ecMul(G1, a+b) (8 trials). */
FN_BEGIN mako_test_bn254_g1_fuzz
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, in1=#64(96B), in2=#160(96B), add_in=#256(128B), out1=#384(64B) */

    add     x0, sp, #32
    movz    x1, #0x424e
    movk    x1, #0x3235, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #8
.Lbnf_iter:
    cbz     x19, .Lbnf_ok
    sub     x19, x19, #1

    /* Generate two random 63-bit scalars a, b -> no overflow in a + b. */
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x7fffffffffffffff
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x9, x0, #0x7fffffffffffffff
    add     x10, x20, x9               /* a + b */
    stp     x9, x10, [sp, #160]        /* temp save b, a+b */

    /* in1 = G1 || BE(a) -> add_in[0..63] = a*G1 */
    add     x0, sp, #64
    ADR_PAGE(x1, L_bn_g1_be)
    ADD_PAGEOFF(x1, L_bn_g1_be)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #128
    mov     x1, #32
    bl      SYM(mako_sha256_zero_bytes)
    rev     x3, x20
    str     x3, [sp, #(128 + 24)]
    add     x0, sp, #256
    add     x1, sp, #64
    mov     x2, #96
    bl      SYM(mako_bn254_ecmul_precompile)
    cbnz    x0, .Lbnf_fail

    /* in1 = G1 || BE(b) -> add_in[64..127] = b*G1 */
    ldp     x9, x10, [sp, #160]
    rev     x3, x9
    str     x3, [sp, #(128 + 24)]
    add     x0, sp, #320
    add     x1, sp, #64
    mov     x2, #96
    bl      SYM(mako_bn254_ecmul_precompile)
    cbnz    x0, .Lbnf_fail

    /* out1 = ecAdd(a*G1, b*G1) */
    add     x0, sp, #384
    add     x1, sp, #256
    mov     x2, #128
    bl      SYM(mako_bn254_ecadd_precompile)
    cbnz    x0, .Lbnf_fail

    /* add_in[0..63] = ecMul(G1, a + b) and compare to out1 */
    ldp     x9, x10, [sp, #160]
    rev     x3, x10
    str     x3, [sp, #(128 + 24)]
    add     x0, sp, #256
    add     x1, sp, #64
    mov     x2, #96
    bl      SYM(mako_bn254_ecmul_precompile)
    cbnz    x0, .Lbnf_fail

    add     x0, sp, #256
    add     x1, sp, #384
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnf_fail
    add     x0, sp, #288
    add     x1, sp, #416
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbnf_fail
    b       .Lbnf_iter

.Lbnf_ok:
    mov     x0, #0
    b       .Lbnf_done
.Lbnf_fail:
    mov     x0, #1
.Lbnf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_bn254_g1_fuzz
