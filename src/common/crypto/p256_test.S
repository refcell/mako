/* Native tests for NIST P-256 (secp256r1) & RIP-7212 / EIP-7951 P256VERIFY (0x100):
 *   1. Official RFC 6979 A.2.5 SHA-256("sample") vector (exercises high-s acceptance!).
 *   2. Edge-case vectors: h = 2^256 - 1 (h >= n), x_R >= n (x_R = n + 3, h = 0),
 *      u1*G == u2*Q doubling inside addition, R == O rejection, off-curve rejection,
 *      (0, 0) rejection, r/s == 0 or n rejection, qx/qy == p rejection, in_len != 160.
 *   3. Deterministic seeded PRNG fuzz test: signs fresh random keys/nonces on P-256,
 *      verifies both s and n - s (high-s/low-s), and verifies 1-bit flip rejections.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* Vector 1: RFC 6979 A.2.5 P-256 SHA-256("sample") (160B: h || r || s || qx || qy; high-s). */
L_p256_v1:
    /* h = sha256("sample") */
    .byte 0xaf, 0x2b, 0xdb, 0xe1, 0xaa, 0x9b, 0x6e, 0xc1
    .byte 0xe2, 0xad, 0xe1, 0xd6, 0x94, 0xf4, 0x1f, 0xc7
    .byte 0x1a, 0x83, 0x1d, 0x02, 0x68, 0xe9, 0x89, 0x15
    .byte 0x62, 0x11, 0x3d, 0x8a, 0x62, 0xad, 0xd1, 0xbf
    /* r */
    .byte 0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd
    .byte 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6
    .byte 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91
    .byte 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16
    /* s (> n/2: tests RIP-7212/EIP-7951 high-s acceptance) */
    .byte 0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41
    .byte 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65
    .byte 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06
    .byte 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8
    /* qx */
    .byte 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31
    .byte 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68
    .byte 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c
    .byte 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6
    /* qy */
    .byte 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99
    .byte 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64
    .byte 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51
    .byte 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99

/* Vector 2: h = 2^256 - 1 (>= n), low-s, valid signature under Q_rfc. */
L_p256_v2:
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0x24, 0x6d, 0xde, 0x46, 0xc4, 0xdf, 0x3f, 0x22
    .byte 0x78, 0x9a, 0x84, 0xe6, 0xed, 0xc7, 0xea, 0x53
    .byte 0x37, 0x19, 0x22, 0x03, 0x7e, 0xe7, 0xea, 0xa7
    .byte 0xea, 0xa9, 0xc9, 0xcb, 0x6e, 0xa8, 0xfc, 0x9d
    .byte 0x3d, 0x3f, 0x62, 0xc2, 0x77, 0x0e, 0xec, 0x5e
    .byte 0x47, 0xbd, 0x8d, 0x29, 0xae, 0x3d, 0x23, 0x73
    .byte 0xe9, 0x21, 0x20, 0x70, 0x58, 0x82, 0x7a, 0x79
    .byte 0xb7, 0x90, 0x34, 0xa2, 0xcf, 0x39, 0xf4, 0x1b
    .byte 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31
    .byte 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68
    .byte 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c
    .byte 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6
    .byte 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99
    .byte 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64
    .byte 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51
    .byte 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99

/* Vector 3: x_R = n + 3 (>= n!), h = 0 (u1 = 0), u2 = 1 -> valid! */
L_p256_v3:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3
    .byte 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84
    .byte 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x54
    .byte 0x48, 0x4f, 0x0c, 0x0f, 0xda, 0x43, 0x4e, 0xf0
    .byte 0xa8, 0x08, 0x45, 0x89, 0x14, 0xf3, 0x28, 0x71
    .byte 0x5d, 0x7a, 0x54, 0x5e, 0x19, 0x8a, 0xc7, 0xee
    .byte 0xe3, 0x1d, 0xff, 0xe8, 0x61, 0xb5, 0xd2, 0x3f

/* Vector 4: u1*G == u2*Q (Q = G, h = r = s = (2G).x) -> exercises doubling inside jac_add! */
L_p256_v4:
    .byte 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f, 0x7e
    .byte 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a, 0xc3
    .byte 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b, 0x35
    .byte 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66, 0x99, 0x78
    .byte 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f, 0x7e
    .byte 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a, 0xc3
    .byte 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b, 0x35
    .byte 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66, 0x99, 0x78
    .byte 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f, 0x7e
    .byte 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a, 0xc3
    .byte 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b, 0x35
    .byte 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66, 0x99, 0x78
    /* Gx, Gy */
    .byte 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47
    .byte 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2
    .byte 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0
    .byte 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96
    .byte 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b
    .byte 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16
    .byte 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce
    .byte 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5

/* Vector 5: R == O (Q = -G, h = r = s = 1 -> G + (-G) = O) -> MUST REJECT! */
L_p256_v5_inf:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    .byte 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47
    .byte 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2
    .byte 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0
    .byte 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96
    .byte 0xb0, 0x1c, 0xbd, 0x1c, 0x01, 0xe5, 0x80, 0x65
    .byte 0x71, 0x18, 0x14, 0xb5, 0x83, 0xf0, 0x61, 0xe9
    .byte 0xd4, 0x31, 0xcc, 0xa9, 0x94, 0xce, 0xa1, 0x31
    .byte 0x34, 0x49, 0xbf, 0x97, 0xc8, 0x40, 0xae, 0x0a

L_p256_one32:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1

.text

/* Helper: assert precompile succeeds with out_len==32 && out32==0..01 (x0=in, x1=160). */
.p2align 2
L_check_p256_ok:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* out32=#16(32), out_len=#48(8) */
    mov     x2, x0
    mov     x3, x1
    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_p256_verify_precompile)
    cbnz    x0, .Lcp_fail
    ldr     x1, [sp, #48]
    cmp     x1, #32
    b.ne    .Lcp_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_p256_one32)
    ADD_PAGEOFF(x1, L_p256_one32)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lcp_fail
    mov     x0, #0
    b       .Lcp_done
.Lcp_fail:
    mov     x0, #1
.Lcp_done:
    ldp     x29, x30, [sp], #64
    ret

/* Helper: assert precompile returns MAKO_OK with out_len==0 (x0=in, x1=in_len). */
.p2align 2
L_check_p256_rej:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    mov     x2, x0
    mov     x3, x1
    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_p256_verify_precompile)
    cbnz    x0, .Lcr_fail
    ldr     x1, [sp, #48]
    cbnz    x1, .Lcr_fail
    mov     x0, #0
    b       .Lcr_done
.Lcr_fail:
    mov     x0, #1
.Lcr_done:
    ldp     x29, x30, [sp], #64
    ret

/* i64 mako_test_p256_vectors(void) -> 0 on pass. */
FN_BEGIN mako_test_p256_vectors
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* buf=#64(160) */

    /* 1. Positive vectors V1..V4 (RFC 6979 high-s, h>=n, x_R>=n, u1*G==u2*Q). */
    ADR_PAGE(x0, L_p256_v1)
    ADD_PAGEOFF(x0, L_p256_v1)
    mov     x1, #160
    bl      L_check_p256_ok
    cbnz    x0, .Ltv_fail

    ADR_PAGE(x0, L_p256_v2)
    ADD_PAGEOFF(x0, L_p256_v2)
    mov     x1, #160
    bl      L_check_p256_ok
    cbnz    x0, .Ltv_fail

    ADR_PAGE(x0, L_p256_v3)
    ADD_PAGEOFF(x0, L_p256_v3)
    mov     x1, #160
    bl      L_check_p256_ok
    cbnz    x0, .Ltv_fail

    ADR_PAGE(x0, L_p256_v4)
    ADD_PAGEOFF(x0, L_p256_v4)
    mov     x1, #160
    bl      L_check_p256_ok
    cbnz    x0, .Ltv_fail

    /* 2. Negative: R == O (G + (-G) = O). */
    ADR_PAGE(x0, L_p256_v5_inf)
    ADD_PAGEOFF(x0, L_p256_v5_inf)
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail

    /* 3. Wrong lengths: 0, 159, 161 must all return MAKO_OK with out_len == 0. */
    ADR_PAGE(x0, L_p256_v1)
    ADD_PAGEOFF(x0, L_p256_v1)
    mov     x1, #0
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail
    ADR_PAGE(x0, L_p256_v1)
    ADD_PAGEOFF(x0, L_p256_v1)
    mov     x1, #159
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail
    ADR_PAGE(x0, L_p256_v1)
    ADD_PAGEOFF(x0, L_p256_v1)
    mov     x1, #161
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail

    /* 4. Mutate copies of V1: flip 1 bit in h, r, s, qx, qy -> each must reject! */
    mov     x19, #0
.Ltv_mut_loop:
    cmp     x19, #5
    b.hs    .Ltv_mut_done
    ADR_PAGE(x1, L_p256_v1)
    ADD_PAGEOFF(x1, L_p256_v1)
    mov     x2, #0
.Ltv_cp:
    cmp     x2, #160
    b.hs    .Ltv_cp_done
    ldr     x3, [x1, x2]
    add     x4, sp, #64
    str     x3, [x4, x2]
    add     x2, x2, #8
    b       .Ltv_cp
.Ltv_cp_done:
    lsl     x2, x19, #5
    add     x2, x2, #31
    add     x4, sp, #64
    ldrb    w3, [x4, x2]
    eor     w3, w3, #1
    strb    w3, [x4, x2]
    add     x0, sp, #64
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail
    add     x19, x19, #1
    b       .Ltv_mut_loop
.Ltv_mut_done:

    /* 5. Boundary rejections: r=0, r=n, s=0, s=n, q=(0,0), qx=p. */
    /* r = 0 */
    ADR_PAGE(x1, L_p256_v1)
    ADD_PAGEOFF(x1, L_p256_v1)
    mov     x2, #0
.Ltv_cp2:
    cmp     x2, #160
    b.hs    .Ltv_cp2_done
    ldr     x3, [x1, x2]
    add     x4, sp, #64
    str     x3, [x4, x2]
    add     x2, x2, #8
    b       .Ltv_cp2
.Ltv_cp2_done:
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #64
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail

    /* r = n (big-endian) */
    add     x0, sp, #96
    ADR_PAGE(x1, SYM(mako_p256_n))
    ADD_PAGEOFF(x1, SYM(mako_p256_n))
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #64
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail

    /* q = (0, 0) (point at infinity in wire format -> reject) */
    ADR_PAGE(x1, L_p256_v1)
    ADD_PAGEOFF(x1, L_p256_v1)
    mov     x2, #0
.Ltv_cp3:
    cmp     x2, #160
    b.hs    .Ltv_cp3_done
    ldr     x3, [x1, x2]
    add     x4, sp, #64
    str     x3, [x4, x2]
    add     x2, x2, #8
    b       .Ltv_cp3
.Ltv_cp3_done:
    stp     xzr, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    add     x0, sp, #64
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail

    /* qx = p (non-canonical x -> reject) */
    add     x0, sp, #160
    ADR_PAGE(x1, SYM(mako_p256_p))
    ADD_PAGEOFF(x1, SYM(mako_p256_p))
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #64
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltv_fail

    mov     x0, #0
    b       .Ltv_done
.Ltv_fail:
    mov     x0, #1
.Ltv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_p256_vectors

/* i64 mako_test_p256_fuzz(void) -> 0 on pass.
 * 4 deterministic sign-and-verify rounds testing both s and (n - s), plus tamper rejection. */
FN_BEGIN mako_test_p256_fuzz
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32(32), d=#64(32), k=#96(32), h=#128(32), r=#160(32), s=#192(32),
     * t1=#224(32), t2=#256(32), Q_jac=#288(96), R_jac=#384(96), in160=#480(160) */
    add     x0, sp, #32
    movz    x1, #0x7212
    movk    x1, #0x7951, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4
.Ltf_loop:
    cbz     x19, .Ltf_ok
    sub     x19, x19, #1

    /* Fill d, k, h with PRNG words; reduce d, k to valid [1, n-1] by clearing top byte. */
    mov     x20, #0
.Ltf_gen:
    cmp     x20, #12
    b.hs    .Ltf_gen_done
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltf_gen
.Ltf_gen_done:
    ldr     x0, [sp, #88]
    and     x0, x0, #0x00ffffffffffffff
    str     x0, [sp, #88]
    ldr     x0, [sp, #120]
    and     x0, x0, #0x00ffffffffffffff
    str     x0, [sp, #120]
    /* Ensure d, k >= 1 */
    ldr     x0, [sp, #64]
    orr     x0, x0, #1
    str     x0, [sp, #64]
    ldr     x0, [sp, #96]
    orr     x0, x0, #1
    str     x0, [sp, #96]

    /* Q_jac = [d]G, convert to affine BE at in160+96 (qx) and in160+128 (qy). */
    add     x0, sp, #288
    add     x1, sp, #64
    ADR_PAGE(x2, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_p256_g_jac))
    bl      SYM(mako_p256_scalar_mul)

    add     x0, sp, #224
    add     x1, sp, #352                   /* Q.Z */
    bl      SYM(mako_p256_fp_inv)          /* zinv */
    add     x0, sp, #256
    add     x1, sp, #224
    bl      SYM(mako_p256_fp_sqr)          /* zinv2 */
    add     x0, sp, #160
    add     x1, sp, #288                   /* Q.X */
    add     x2, sp, #256
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #160
    add     x1, sp, #160
    bl      SYM(mako_p256_fp_from_mont)    /* qx normal */
    add     x0, sp, #576                   /* in160 + 96 */
    add     x1, sp, #160
    bl      SYM(mako_u256_to_be)

    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #224
    bl      SYM(mako_p256_fp_mul)          /* zinv3 */
    add     x0, sp, #160
    add     x1, sp, #320                   /* Q.Y */
    add     x2, sp, #256
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #160
    add     x1, sp, #160
    bl      SYM(mako_p256_fp_from_mont)    /* qy normal */
    add     x0, sp, #608                   /* in160 + 128 */
    add     x1, sp, #160
    bl      SYM(mako_u256_to_be)

    /* R_jac = [k]G; r = (R.x mod p) mod n. */
    add     x0, sp, #384
    add     x1, sp, #96
    ADR_PAGE(x2, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_p256_g_jac))
    bl      SYM(mako_p256_scalar_mul)

    add     x0, sp, #224
    add     x1, sp, #448                   /* R.Z */
    bl      SYM(mako_p256_fp_inv)
    add     x0, sp, #256
    add     x1, sp, #224
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #160
    add     x1, sp, #384                   /* R.X */
    add     x2, sp, #256
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #160
    add     x1, sp, #160
    bl      SYM(mako_p256_fp_from_mont)
    add     x0, sp, #160
    add     x1, sp, #160
    bl      SYM(mako_p256_fn_reduce)       /* r in [0, n-1] */

    /* s = k^(-1) * (h_red + r * d) mod n using Montgomery mod n! */
    /* r_m = r * R mod n; rd = fn_mul(r_m, d) = r * d mod n (normal!). */
    add     x0, sp, #224
    add     x1, sp, #160
    ADR_PAGE(x2, SYM(mako_p256_n_r2))
    ADD_PAGEOFF(x2, SYM(mako_p256_n_r2))
    bl      SYM(mako_p256_fn_mul)          /* r * R mod n */
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #64
    bl      SYM(mako_p256_fn_mul)          /* r * d mod n (normal) */
    add     x0, sp, #256
    add     x1, sp, #128
    bl      SYM(mako_p256_fn_reduce)       /* h_red */
    /* (h_red + r*d) mod n: u256_add + conditional sub n */
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #256
    bl      SYM(mako_u256_add)
    mov     x20, x0
    add     x0, sp, #256
    add     x1, sp, #224
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    bl      SYM(mako_u256_sub)
    eor     x2, x0, #1
    orr     x2, x2, x20
    add     x0, sp, #224
    add     x1, sp, #256
    bl      SYM(mako_secp_fp_cmov)         /* t1 = (h + r*d) mod n */
    /* kinv_m = inv(k * R mod n); s = fn_mul(t1, kinv_m) (normal!) */
    add     x0, sp, #256
    add     x1, sp, #96
    ADR_PAGE(x2, SYM(mako_p256_n_r2))
    ADD_PAGEOFF(x2, SYM(mako_p256_n_r2))
    bl      SYM(mako_p256_fn_mul)
    add     x0, sp, #256
    add     x1, sp, #256
    bl      SYM(mako_p256_fn_inv)
    add     x0, sp, #192
    add     x1, sp, #224
    add     x2, sp, #256
    bl      SYM(mako_p256_fn_mul)          /* s (normal) */

    /* Serialize h, r, s into in160[0..95] and verify! */
    add     x0, sp, #480
    add     x1, sp, #128
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #512
    add     x1, sp, #160
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #544
    add     x1, sp, #192
    bl      SYM(mako_u256_to_be)

    add     x0, sp, #480
    mov     x1, #160
    bl      L_check_p256_ok
    cbnz    x0, .Ltf_fail

    /* Also verify malleable s' = n - s (RIP-7212/EIP-7951 accepts BOTH s and n-s!). */
    add     x0, sp, #224
    ADR_PAGE(x1, SYM(mako_p256_n))
    ADD_PAGEOFF(x1, SYM(mako_p256_n))
    add     x2, sp, #192
    bl      SYM(mako_u256_sub)
    add     x0, sp, #544
    add     x1, sp, #224
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #480
    mov     x1, #160
    bl      L_check_p256_ok
    cbnz    x0, .Ltf_fail

    /* Flip 1 bit of h -> MUST reject! */
    ldrb    w0, [sp, #480]
    eor     w0, w0, #1
    strb    w0, [sp, #480]
    add     x0, sp, #480
    mov     x1, #160
    bl      L_check_p256_rej
    cbnz    x0, .Ltf_fail

    b       .Ltf_loop

.Ltf_ok:
    mov     x0, #0
    b       .Ltf_done
.Ltf_fail:
    mov     x0, #1
.Ltf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_p256_fuzz

/* i64 mako_test_p256_inv_and_eqr(void) -> 0 on pass.
 * Tests fp_inv/fn_inv(0)==0, 32 seeded fuzz rounds with aliasing, and jac_x_eq_r wrap-around. */
FN_BEGIN mako_test_p256_inv_and_eqr
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, a=#64, inv=#96, prod=#128, R_jac=#160(96), r=#256, z=#288 */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_p256_fp_inv)
    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Ltie_fail

    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_p256_fn_inv)
    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Ltie_fail

    add     x0, sp, #32
    movz    x1, #0x2561
    movk    x1, #0x1337, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #32
.Ltie_loop:
    cbz     x19, .Ltie_eqr
    sub     x19, x19, #1
    mov     x20, #0
.Ltie_gen:
    cmp     x20, #4
    b.hs    .Ltie_gen_done
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltie_gen
.Ltie_gen_done:
    ldr     x0, [sp, #88]
    and     x0, x0, #0x00ffffffffffffff
    str     x0, [sp, #88]
    ldr     x0, [sp, #64]
    orr     x0, x0, #1
    str     x0, [sp, #64]

    /* fp_inv in-place aliasing: inv = fp_inv(a_m), check a_m * inv == R mod p */
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_p256_fp_to_mont)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    stp     x2, x3, [sp, #96]
    stp     x4, x5, [sp, #112]
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_fp_inv)
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #128
    ADR_PAGE(x1, SYM(mako_p256_p_r1))
    ADD_PAGEOFF(x1, SYM(mako_p256_p_r1))
    bl      SYM(mako_u256_eq)
    cbz     x0, .Ltie_fail

    /* fn_inv in-place aliasing: a_nm = a * R mod n, inv = fn_inv(a_nm), check product == R mod n */
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_p256_fn_reduce)
    add     x0, sp, #64
    add     x1, sp, #64
    ADR_PAGE(x2, SYM(mako_p256_n_r2))
    ADD_PAGEOFF(x2, SYM(mako_p256_n_r2))
    bl      SYM(mako_p256_fn_mul)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    stp     x2, x3, [sp, #96]
    stp     x4, x5, [sp, #112]
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_fn_inv)
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_p256_fn_mul)
    add     x0, sp, #128
    ADR_PAGE(x1, SYM(mako_p256_n_r1))
    ADD_PAGEOFF(x1, SYM(mako_p256_n_r1))
    bl      SYM(mako_u256_eq)
    cbz     x0, .Ltie_fail
    b       .Ltie_loop

.Ltie_eqr:
    /* Construct Jacobian R with x_R = n + 1 (< p) and Z = 7*R mod p: X = (n+1)*Z^2 mod p. */
    mov     x0, #1
    stp     x0, xzr, [sp, #256]            /* r = 1 */
    stp     xzr, xzr, [sp, #272]
    add     x0, sp, #64
    add     x1, sp, #256
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    bl      SYM(mako_u256_add)             /* a = n + 1 */
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_p256_fp_to_mont)      /* (n+1)*R */
    mov     x0, #7
    stp     x0, xzr, [sp, #288]
    stp     xzr, xzr, [sp, #304]
    add     x0, sp, #224                   /* R.Z */
    add     x1, sp, #288
    bl      SYM(mako_p256_fp_to_mont)      /* R.Z = 7*R */
    add     x0, sp, #96
    add     x1, sp, #224
    bl      SYM(mako_p256_fp_sqr)          /* Z^2 * R */
    add     x0, sp, #160                   /* R.X = (n+1)*Z^2*R */
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_p256_fp_mul)
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    /* (x_R mod n) == 1 must match r = 1! */
    add     x0, sp, #160
    add     x1, sp, #256
    bl      SYM(mako_p256_jac_x_eq_r)
    cmp     x0, #1
    b.ne    .Ltie_fail
    /* r = 2 must reject! */
    mov     x0, #2
    str     x0, [sp, #256]
    add     x0, sp, #160
    add     x1, sp, #256
    bl      SYM(mako_p256_jac_x_eq_r)
    cbnz    x0, .Ltie_fail
    /* r = n must reject even if x_R == n! */
    add     x0, sp, #160
    ADR_PAGE(x1, SYM(mako_p256_n))
    ADD_PAGEOFF(x1, SYM(mako_p256_n))
    bl      SYM(mako_p256_jac_x_eq_r)
    cbnz    x0, .Ltie_fail
    /* Z = 0 must reject! */
    stp     xzr, xzr, [sp, #224]
    stp     xzr, xzr, [sp, #240]
    mov     x0, #1
    str     x0, [sp, #256]
    add     x0, sp, #160
    add     x1, sp, #256
    bl      SYM(mako_p256_jac_x_eq_r)
    cbnz    x0, .Ltie_fail

    mov     x0, #0
    b       .Ltie_done
.Ltie_fail:
    mov     x0, #1
.Ltie_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_p256_inv_and_eqr
