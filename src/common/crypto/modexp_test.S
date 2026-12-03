/* Native AArch64 EIP-198/2565/7883 ModExp precompile 0x05 vectors & fuzz tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 3
/* V3: Gx^65537 mod secp256k1_p (32-byte BE) */
L_me_gx_be:
    .byte 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac
    .byte 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07
    .byte 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9
    .byte 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98
L_me_p_be:
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f
L_me_exp_v3:
    .byte 0xc4, 0xfa, 0xd2, 0xac, 0xf7, 0x3b, 0xbf, 0x94
    .byte 0xa0, 0x06, 0xf5, 0xc9, 0xc1, 0x0f, 0xa8, 0x5d
    .byte 0xe9, 0x41, 0x70, 0x13, 0xe4, 0x2a, 0xe9, 0xbe
    .byte 0xe4, 0x46, 0x15, 0x6f, 0xfd, 0x3c, 0x03, 0x18

/* V4: 512-bit prime (2^512 - 569) expected output (64-byte BE) */
L_me_exp_v4:
    .byte 0xf3, 0x82, 0xc4, 0x6d, 0xbc, 0x04, 0xae, 0xee
    .byte 0x4f, 0xc3, 0x1d, 0x88, 0x10, 0xb0, 0x49, 0xf8
    .byte 0x97, 0x02, 0x33, 0xb0, 0x2a, 0xe0, 0x79, 0x8b
    .byte 0x01, 0x10, 0x68, 0x90, 0x74, 0x9b, 0xbc, 0x60
    .byte 0xde, 0xcd, 0x76, 0x64, 0xa7, 0x2d, 0x10, 0xac
    .byte 0xb0, 0xfb, 0x38, 0xe6, 0x83, 0x91, 0xd4, 0x50
    .byte 0xd3, 0x13, 0x47, 0x44, 0xbb, 0x56, 0xdf, 0xfa
    .byte 0x23, 0xbe, 0x61, 0xe3, 0xbe, 0x57, 0xb4, 0xd4

/* V5: 128-bit even modulus */
L_me_b5:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
L_me_e5:
    .byte 0xde, 0xad, 0xbe, 0xaf
L_me_m5:
    .byte 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    .byte 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xe0
L_me_exp_v5:
    .byte 0xc6, 0x05, 0xbb, 0xff, 0x2b, 0xdd, 0x15, 0x26
    .byte 0x53, 0xdc, 0xdc, 0x41, 0x5d, 0x8d, 0x0b, 0xe1

/* Test 1: EIP-198/7883 vectors (odd, even, 256-bit, 512-bit, mod=0/1, 0^0, bounds check). */
FN_BEGIN mako_test_modexp_vectors
    sub     sp, sp, #1536
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* out_len=#16, out[1024]=#32, in[448]=#1056 */

    /* 1. V1: 3^200 mod 1000000007 == 0x08200cd5 */
    add     x0, sp, #1056
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    mov     w2, #1
    strb    w2, [sp, #(1056 + 31)]     /* Bsize = 1 */
    strb    w2, [sp, #(1056 + 63)]     /* Esize = 1 */
    mov     w2, #4
    strb    w2, [sp, #(1056 + 95)]     /* Msize = 4 */
    mov     w2, #3
    strb    w2, [sp, #(1056 + 96)]     /* base = 3 */
    mov     w2, #200
    strb    w2, [sp, #(1056 + 97)]     /* exp = 200 */
    movz    w2, #0xca07
    movk    w2, #0x3b9a, lsl #16       /* 1000000007 = 0x3b9aca07 */
    rev     w2, w2
    add     x4, sp, #(1056 + 98)
    strb    w2, [x4, #0]
    lsr     w2, w2, #8
    strb    w2, [x4, #1]
    lsr     w2, w2, #8
    strb    w2, [x4, #2]
    lsr     w2, w2, #8
    strb    w2, [x4, #3]
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #102
    bl      SYM(mako_modexp_precompile)
    cbnz    x0, .Lmv_fail
    ldr     x0, [sp, #16]
    cmp     x0, #4
    b.ne    .Lmv_fail
    ldr     w0, [sp, #32]
    rev     w0, w0
    movz    w1, #0x0cd5
    movk    w1, #0x0820, lsl #16
    cmp     w0, w1
    b.ne    .Lmv_fail

    /* 2. V3: Gx^65537 mod secp256k1_p (32-byte odd Montgomery) */
    add     x0, sp, #1056
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    mov     w2, #32
    strb    w2, [sp, #(1056 + 31)]     /* Bsize = 32 */
    mov     w2, #3
    strb    w2, [sp, #(1056 + 63)]     /* Esize = 3 */
    mov     w2, #32
    strb    w2, [sp, #(1056 + 95)]     /* Msize = 32 */
    add     x0, sp, #(1056 + 96)
    ADR_PAGE(x1, L_me_gx_be)
    ADD_PAGEOFF(x1, L_me_gx_be)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     w2, #1
    strb    w2, [sp, #(1056 + 128)]    /* 0x010001 */
    strb    w2, [sp, #(1056 + 130)]
    add     x0, sp, #(1056 + 131)
    ADR_PAGE(x1, L_me_p_be)
    ADD_PAGEOFF(x1, L_me_p_be)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #163
    bl      SYM(mako_modexp_precompile)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_me_exp_v3)
    ADD_PAGEOFF(x1, L_me_exp_v3)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmv_fail

    /* 3. V4: 512-bit (8-limb) prime mod = 2^512 - 569 */
    add     x0, sp, #1056
    mov     x1, #256
    bl      SYM(mako_sha256_zero_bytes)
    mov     w2, #64
    strb    w2, [sp, #(1056 + 31)]     /* Bsize = 64 */
    mov     w2, #8
    strb    w2, [sp, #(1056 + 63)]     /* Esize = 8 */
    mov     w2, #64
    strb    w2, [sp, #(1056 + 95)]     /* Msize = 64 */
    /* base[i] = (i * 37 + 13) & 0xFF */
    add     x4, sp, #(1056 + 96)
    mov     x5, #0
.Lmv_v4_b:
    mov     x6, #37
    mul     x6, x5, x6
    add     x6, x6, #13
    strb    w6, [x4, x5]
    add     x5, x5, #1
    cmp     x5, #64
    b.lo    .Lmv_v4_b
    /* exp = 0x123456789abcdef1 (BE) */
    movz    x6, #0xdef1
    movk    x6, #0x9abc, lsl #16
    movk    x6, #0x5678, lsl #32
    movk    x6, #0x1234, lsl #48
    rev     x6, x6
    str     x6, [sp, #(1056 + 160)]
    /* mod = 2^512 - 569 = 0xffff...fdc7 */
    add     x4, sp, #(1056 + 168)
    mov     w6, #0xff
    mov     x5, #0
.Lmv_v4_m:
    strb    w6, [x4, x5]
    add     x5, x5, #1
    cmp     x5, #62
    b.lo    .Lmv_v4_m
    mov     w6, #0xfd
    strb    w6, [x4, #62]
    mov     w6, #0xc7
    strb    w6, [x4, #63]
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #232
    bl      SYM(mako_modexp_precompile)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_me_exp_v4)
    ADD_PAGEOFF(x1, L_me_exp_v4)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmv_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_me_exp_v4)
    ADD_PAGEOFF(x1, L_me_exp_v4)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmv_fail

    /* 4. V5: 128-bit even modulus */
    add     x0, sp, #1056
    mov     x1, #144
    bl      SYM(mako_sha256_zero_bytes)
    mov     w2, #16
    strb    w2, [sp, #(1056 + 31)]
    mov     w2, #4
    strb    w2, [sp, #(1056 + 63)]
    mov     w2, #16
    strb    w2, [sp, #(1056 + 95)]
    add     x0, sp, #(1056 + 96)
    ADR_PAGE(x1, L_me_b5)
    ADD_PAGEOFF(x1, L_me_b5)
    mov     x2, #16
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #(1056 + 112)
    ADR_PAGE(x1, L_me_e5)
    ADD_PAGEOFF(x1, L_me_e5)
    mov     x2, #4
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #(1056 + 116)
    ADR_PAGE(x1, L_me_m5)
    ADD_PAGEOFF(x1, L_me_m5)
    mov     x2, #16
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #132
    bl      SYM(mako_modexp_precompile)
    cbnz    x0, .Lmv_fail
    ldp     x0, x1, [sp, #32]
    ADR_PAGE(x4, L_me_exp_v5)
    ADD_PAGEOFF(x4, L_me_exp_v5)
    ldp     x2, x3, [x4, #0]
    cmp     x0, x2
    b.ne    .Lmv_fail
    cmp     x1, x3
    b.ne    .Lmv_fail

    /* 5. Edge cases: 0^0 mod 5 == 1, mod == 1 -> 0, EIP-7883 Msize == 1025 -> MAKO_ERR_BOUNDS */
    add     x0, sp, #1056
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    mov     w2, #1
    strb    w2, [sp, #(1056 + 95)]     /* B=0, E=0, M=1 */
    mov     w2, #5
    strb    w2, [sp, #(1056 + 96)]     /* mod = 5 */
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #97
    bl      SYM(mako_modexp_precompile)
    cbnz    x0, .Lmv_fail
    ldrb    w0, [sp, #32]
    cmp     w0, #1
    b.ne    .Lmv_fail

    mov     w2, #1
    strb    w2, [sp, #(1056 + 96)]     /* mod = 1 -> 0 */
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #97
    bl      SYM(mako_modexp_precompile)
    cbnz    x0, .Lmv_fail
    ldrb    w0, [sp, #32]
    cbnz    w0, .Lmv_fail

    /* EIP-7883 cap: Msize = 1025 (0x0401) -> MAKO_ERR_BOUNDS (-4) */
    mov     w2, #4
    strb    w2, [sp, #(1056 + 94)]
    mov     w2, #1
    strb    w2, [sp, #(1056 + 95)]
    add     x0, sp, #32
    add     x1, sp, #16
    add     x2, sp, #1056
    mov     x3, #96
    bl      SYM(mako_modexp_precompile)
    cmn     x0, #4
    b.ne    .Lmv_fail

    mov     x0, #0
    b       .Lmv_done
.Lmv_fail:
    mov     x0, #1
.Lmv_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1536
    ret
FN_END mako_test_modexp_vectors

/* Test 2: Seeded fuzz verifying Montgomery odd path == general even path on 16 random
 * 256-bit odd moduli (cross-checking CIOS Montgomery against binary shift-sub modmul!). */
FN_BEGIN mako_test_modexp_fuzz
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, base[32]=#64, mod[32]=#96, exp[8]=#128, out1[32]=#144, out2[32]=#176 */

    add     x0, sp, #32
    movz    x1, #0x4d4f
    movk    x1, #0x4445, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #16
.Lmf_iter:
    cbz     x19, .Lmf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #9
.Lmf_fill:
    str     x9, [sp, #224]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldr     x9, [sp, #224]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lmf_fill
    /* Force odd modulus > 1. */
    ldr     x0, [sp, #96]
    orr     x0, x0, #1
    str     x0, [sp, #96]

    /* Run CIOS Montgomery path -> out1 */
    add     x0, sp, #144
    add     x1, sp, #64
    mov     x2, #4
    add     x3, sp, #128
    mov     x4, #3                     /* 24-bit random exponent */
    add     x5, sp, #96
    mov     x6, #4
    bl      SYM(mako_modexp_odd)

    /* Run general binary shift-sub path -> out2 */
    add     x0, sp, #176
    add     x1, sp, #64
    mov     x2, #4
    add     x3, sp, #128
    mov     x4, #3
    add     x5, sp, #96
    mov     x6, #4
    bl      SYM(mako_modexp_even)

    add     x0, sp, #144
    add     x1, sp, #176
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail
    b       .Lmf_iter

.Lmf_ok:
    mov     x0, #0
    b       .Lmf_done
.Lmf_fail:
    mov     x0, #1
.Lmf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_modexp_fuzz
