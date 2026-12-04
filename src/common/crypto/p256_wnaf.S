/* Variable-time wNAF Shamir multi-scalar multiplication for NIST P-256 verification.
 *
 * Exports:
 *   void mako_p256_fp_neg(U256 *dst, const U256 *a)
 *   void mako_p256_wnaf256(i8 out[257], const U256 *k, u64 w)
 *   void mako_p256_jac_add_var(SecpJac *dst, const SecpJac *p, const SecpJac *q)
 *   void mako_p256_jac_madd_finish(SecpJac *dst, const SecpJac *p, const U256 hr[2])
 *   void mako_p256_jac_madd_var(SecpJac *dst, const SecpJac *p, const U256 q_aff[2])
 *   void mako_p256_precomp_odd(SecpJac *tbl, const SecpJac *p, u64 count)
 *   void mako_p256_wnaf_step_jac(SecpJac *acc, const SecpJac *tbl, s64 digit, u64 mask)
 *   void mako_p256_wnaf_step_aff16(SecpJac *acc, const U256 tbl16[16][2], s64 digit)
 *   void mako_p256_shamir_g_wnaf(SecpJac *dst, const U256 *u1, const U256 *u2, const SecpJac *q)
 *   void mako_p256_shamir_wnaf(SecpJac *dst, const U256 *u1, const SecpJac *p1,
 *                              const U256 *u2, const SecpJac *p2)
 *
 * Public verification only (P256VERIFY 0x100 inputs are public). Constant-time secret
 * scalar multiplications remain in mako_p256_scalar_mul and mako_p256_scalar_mul_g.
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

    SECTION_RODATA
    .balign 64
.Lp256_g_odd16:
    /* [1]G */
    .quad 0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6
    .quad 0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85
    /* [3]G */
    .quad 0xffac3f904eebc127, 0xb027f84a087d81fb, 0x66ad77dd87cbbc98, 0x26936a3fb6ff747e
    .quad 0xb04c5c1fc983a7eb, 0x583e47ad0861fe1a, 0x788208311a2ee98e, 0xd5f06a29e587cc07
    /* [5]G */
    .quad 0xbe1b8aaec45c61f5, 0x90ec649a94b9537d, 0x941cb5aad076c20c, 0xc9079605890523c8
    .quad 0xeb309b4ae7ba4f10, 0x73c568efe5eb882b, 0x3540a9877e7a1f68, 0x73a076bb2dd1e916
    /* [7]G */
    .quad 0x0746354ea0173b4f, 0x2bd20213d23c00f7, 0xf43eaab50c23bb08, 0x13ba5119c3123e03
    .quad 0x2847d0303f5b9d4d, 0x6742f2f25da67bdd, 0xef933bdc77c94195, 0xeaedd9156e240867
    /* [9]G */
    .quad 0x75c96e8f264e20e8, 0xabe6bfed59a7a841, 0x2cc09c0444c8eb00, 0xe05b3080f0c4e16b
    .quad 0x1eb7777aa45f3314, 0x56af7bedce5d45e3, 0x2b6e019a88b12f1a, 0x086659cdfd835f9b
    /* [11]G */
    .quad 0xea7d260a6245e404, 0x9de407956e7fdfe0, 0x1ff3a4158dac1ab5, 0x3e7090f1649c9073
    .quad 0x1a7685612b944e88, 0x250f939ee57f61c8, 0x0c0daa891ead643d, 0x68930023e125b88e
    /* [13]G */
    .quad 0xccc425634b2ed709, 0x0e356769856fd30d, 0xbcbcd43f559e9811, 0x738477ac5395b759
    .quad 0x35752b90c00ee17f, 0x68748390742ed2e3, 0x7cd06422bd1f5bc1, 0xfbc08769c9e7b797
    /* [15]G */
    .quad 0x72bcd8b7bc60055b, 0x03cc23ee56e27e4b, 0xee337424e4819370, 0xe2aa0e430ad3da09
    .quad 0x40b8524f6383c45d, 0xd766355442a41b25, 0x64efa6de778a4797, 0x2042170a7079adf4
    /* [17]G */
    .quad 0x97091dcbd53c5c9d, 0xf17624b6ac0a177b, 0xb0f139752cfe2dff, 0xc1a35c0a6c7a574e
    .quad 0x227d314693e79987, 0x0575bf30e89cb80e, 0x2f4e247f0d1883bb, 0xebd512263274c3d0
    /* [19]G */
    .quad 0xfea912baa5659ae8, 0x68363aba25e1a16e, 0xb8842277752c41ac, 0xfe545c282897c3fc
    .quad 0x2d36e9e7dc4c696b, 0x5806244afba977c5, 0x85665e9be39508c1, 0xf720ee256d12597b
    /* [21]G */
    .quad 0x562e4cecc135b208, 0x74e1b2654783f47d, 0x6d2a506c5a3f3b30, 0xecead9f4c16762fc
    .quad 0xf29dd4b2e286e5b9, 0x1b0fadc083bb3c61, 0x7a75023e7fac29a4, 0xc086d5f1c9477fa3
    /* [23]G */
    .quad 0xf4f876532de45068, 0x37c7a7e89e2e1f6e, 0xd0825fa2a3584069, 0xaf2cea7c1727bf42
    .quad 0x0360a4fb9e4785a9, 0xe5fda49c27299f4a, 0x48068e1371ac2f71, 0x83d0687b9077666f
    /* [25]G */
    .quad 0xa4a319acd837879f, 0x6fc1b49eed6b67b0, 0xe395993332f1f3af, 0x966742eb65432a2e
    .quad 0x4b8dc9feb4966228, 0x96cc631243f43950, 0x12068859c9b731ee, 0x7b948dc356f79968
    /* [27]G */
    .quad 0x042c2af497e2feb4, 0xd36a42d7aebf7313, 0x49d2c9eb084ffdd7, 0x9f8aa54b2ef7c76a
    .quad 0x9200b7ba09895e70, 0x3bd0c66fddb7fb58, 0x2d97d10878eb4cbb, 0x2d431068d84bde31
    /* [29]G */
    .quad 0x5e5db46acb66e132, 0xf1be963a0d925880, 0x944a70270317b9e2, 0xe266f95948603d48
    .quad 0x98db66735c208899, 0x90472447a2fb18a3, 0x8a966939777c619f, 0x3798142a2a3be21b
    /* [31]G */
    .quad 0xe2f73c696755ff89, 0xdd3cf7e7473017e6, 0x8ef5689d3cf7600d, 0x948dc4f8b1fc87b4
    .quad 0xd9e9fe814ea53299, 0x2d921ca298eb6028, 0xfaecedfd0c9803fc, 0xf38ae8914d7b4745

    .balign 8
.Lp256_wnaf_p:
    .quad 0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001

    .balign 8
.Lp256_wnaf_r1:
    .quad 0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe

    .balign 8
.Lp256_wnaf_inf:
    .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

    .text

/* void mako_p256_fp_neg(U256 *dst, const U256 *a).
 * Constant-time canonical F_p negation: (a == 0) ? 0 : (p - a). 0-frame, alias-safe. */
FN_BEGIN mako_p256_fp_neg
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    orr     x6, x2, x3
    orr     x7, x4, x5
    orr     x6, x6, x7
    ADR_PAGE(x7, .Lp256_wnaf_p)
    ADD_PAGEOFF(x7, .Lp256_wnaf_p)
    ldp     x8, x9, [x7, #U256_W0]
    ldp     x10, x11, [x7, #U256_W2]
    subs    x8, x8, x2
    sbcs    x9, x9, x3
    sbcs    x10, x10, x4
    sbc     x11, x11, x5
    cmp     x6, #0
    csel    x8, x8, xzr, ne
    csel    x9, x9, xzr, ne
    csel    x10, x10, xzr, ne
    csel    x11, x11, xzr, ne
    stp     x8, x9, [x0, #U256_W0]
    stp     x10, x11, [x0, #U256_W2]
    ret
FN_END mako_p256_fp_neg

/* void mako_p256_wnaf256(i8 out[257], const U256 *k, u64 w).
 * Signed width-w NAF recoding of 256-bit unsigned integer k for w in [2..7].
 * Zero stack frame; produces 257 signed odd-or-zero bytes out[0..256]. */
FN_BEGIN mako_p256_wnaf256
    mov     x8, #1
    lsl     x4, x8, x2                 /* full = 1 << w */
    sub     x5, x4, #1                 /* mask = (1 << w) - 1 */
    lsr     x6, x4, #1                 /* half = 1 << (w - 1) */
    ldp     x10, x11, [x1, #U256_W0]
    ldp     x12, x13, [x1, #U256_W2]
    mov     x7, #0
.Lpwnaf_loop:
    cmp     x7, #257
    b.hs    .Lpwnaf_done
    tst     x10, #1
    b.eq    .Lpwnaf_even
    and     x8, x10, x5                /* raw = k0 & mask (odd) */
    cmp     x8, x6
    b.hs    .Lpwnaf_neg
    mov     x9, x8                     /* positive digit d = raw */
    sub     x10, x10, x8
    mov     x14, #0
    b       .Lpwnaf_store
.Lpwnaf_neg:
    sub     x9, x8, x4                 /* negative digit d = raw - full */
    sub     x15, x4, x8                /* addend = full - raw */
    adds    x10, x10, x15
    adcs    x11, x11, xzr
    adcs    x12, x12, xzr
    adcs    x13, x13, xzr
    adc     x14, xzr, xzr
    b       .Lpwnaf_store
.Lpwnaf_even:
    mov     x9, #0
    mov     x14, #0
.Lpwnaf_store:
    strb    w9, [x0, x7]
    lsr     x10, x10, #1
    orr     x10, x10, x11, lsl #63
    lsr     x11, x11, #1
    orr     x11, x11, x12, lsl #63
    lsr     x12, x12, #1
    orr     x12, x12, x13, lsl #63
    lsr     x13, x13, #1
    orr     x13, x13, x14, lsl #63
    add     x7, x7, #1
    b       .Lpwnaf_loop
.Lpwnaf_done:
    ret
FN_END mako_p256_wnaf256

/* void mako_p256_jac_add_var(SecpJac *dst, const SecpJac *p, const SecpJac *q).
 * Variable-time complete Jacobian addition (skips wasted doubling). Alias-safe. */
FN_BEGIN mako_p256_jac_add_var
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* vars[6]=#64..255 (U1=#64, S1=#96, H=#128, R=#160, Z1=#192, Z2=#224) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, x20, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjav_copy_q
    add     x0, x21, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjav_copy_p
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_p256_jac_add_prep)
    add     x0, sp, #128               /* H */
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjav_h_zero
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_p256_jac_add_core)
    b       .Lpjav_done
.Lpjav_h_zero:
    add     x0, sp, #160               /* R */
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjav_dbl
    mov     x0, x19
    ADR_PAGE(x1, .Lp256_wnaf_inf)
    ADD_PAGEOFF(x1, .Lp256_wnaf_inf)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    b       .Lpjav_done
.Lpjav_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_p256_jac_double)
    b       .Lpjav_done
.Lpjav_copy_q:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    b       .Lpjav_done
.Lpjav_copy_p:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
.Lpjav_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_p256_jac_add_var

/* void mako_p256_jac_madd_finish(SecpJac *dst, const SecpJac *p, const U256 hr[2]).
 * Completes mixed Jacobian + affine addition given hr = {H, R} with H != 0 (5M + 2S).
 * Alias-safe for dst == p (X1/Z1/Y1 are read before dst fields are overwritten). */
FN_BEGIN mako_p256_jac_madd_finish
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Z3=#48, H2=#80, H3=#112, V=#144, T0=#176, T1=#208 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, sp, #48
    add     x1, x20, #SECP_JAC_Z
    mov     x2, x21
    bl      SYM(mako_p256_fp_mul)      /* Z3 = Z1 * H */
    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_p256_fp_sqr)      /* H2 = H^2 */
    add     x0, sp, #112
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)      /* H3 = H * H2 */
    add     x0, sp, #144
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)      /* V = X1 * H2 */
    add     x0, sp, #176
    add     x1, x21, #32
    bl      SYM(mako_p256_fp_sqr)      /* R^2 */
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #112
    bl      SYM(mako_p256_fp_sub)      /* R^2 - H3 */
    add     x0, sp, #208
    add     x1, sp, #144
    add     x2, sp, #144
    bl      SYM(mako_p256_fp_add)      /* 2*V */
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #176
    add     x2, sp, #208
    bl      SYM(mako_p256_fp_sub)      /* X3 = R^2 - H3 - 2*V */
    add     x0, sp, #176
    add     x1, sp, #144
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_p256_fp_sub)      /* V - X3 */
    add     x0, sp, #176
    add     x1, x21, #32
    add     x2, sp, #176
    bl      SYM(mako_p256_fp_mul)      /* R * (V - X3) */
    add     x0, sp, #208
    add     x1, x20, #SECP_JAC_Y
    add     x2, sp, #112
    bl      SYM(mako_p256_fp_mul)      /* Y1 * H3 */
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #176
    add     x2, sp, #208
    bl      SYM(mako_p256_fp_sub)      /* Y3 = R*(V - X3) - Y1*H3 */
    ldp     x3, x4, [sp, #48]
    ldp     x5, x6, [sp, #64]
    stp     x3, x4, [x19, #SECP_JAC_Z]
    stp     x5, x6, [x19, #(SECP_JAC_Z + 16)]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_p256_jac_madd_finish

/* void mako_p256_jac_madd_var(SecpJac *dst, const SecpJac *p, const U256 q_aff[2]).
 * Variable-time complete mixed Jacobian + finite Montgomery affine addition (8M + 3S). */
FN_BEGIN mako_p256_jac_madd_var
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Z1Z1=#48, hr[0]=H=#80, hr[1]=R=#112 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, x20, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjmav_copy_q
    add     x0, sp, #48
    add     x1, x20, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_sqr)      /* Z1Z1 = Z1^2 */
    add     x0, sp, #80
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)      /* U2 = q.x * Z1Z1 */
    add     x0, sp, #80
    add     x1, sp, #80
    add     x2, x20, #SECP_JAC_X
    bl      SYM(mako_p256_fp_sub)      /* H = U2 - X1 */
    add     x0, sp, #112
    add     x1, x21, #32
    add     x2, x20, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_mul)      /* q.y * Z1 */
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)      /* S2 = q.y * Z1 * Z1Z1 */
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, x20, #SECP_JAC_Y
    bl      SYM(mako_p256_fp_sub)      /* R = S2 - Y1 */
    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjmav_h_zero
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_p256_jac_madd_finish)
    b       .Lpjmav_done
.Lpjmav_h_zero:
    add     x0, sp, #112
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpjmav_dbl
    mov     x0, x19
    ADR_PAGE(x1, .Lp256_wnaf_inf)
    ADD_PAGEOFF(x1, .Lp256_wnaf_inf)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    b       .Lpjmav_done
.Lpjmav_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_p256_jac_double)
    b       .Lpjmav_done
.Lpjmav_copy_q:
    ldp     x3, x4, [x21, #0]
    ldp     x5, x6, [x21, #16]
    stp     x3, x4, [x19, #SECP_JAC_X]
    stp     x5, x6, [x19, #(SECP_JAC_X + 16)]
    ldp     x3, x4, [x21, #32]
    ldp     x5, x6, [x21, #48]
    stp     x3, x4, [x19, #SECP_JAC_Y]
    stp     x5, x6, [x19, #(SECP_JAC_Y + 16)]
    ADR_PAGE(x7, .Lp256_wnaf_r1)
    ADD_PAGEOFF(x7, .Lp256_wnaf_r1)
    ldp     x3, x4, [x7, #0]
    ldp     x5, x6, [x7, #16]
    stp     x3, x4, [x19, #SECP_JAC_Z]
    stp     x5, x6, [x19, #(SECP_JAC_Z + 16)]
.Lpjmav_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_p256_jac_madd_var

/* void mako_p256_precomp_odd(SecpJac *tbl, const SecpJac *p, u64 count).
 * Precomputes tbl[0..count-1] = [1, 3, ..., 2*count-1] * P for count in [1..8]. */
FN_BEGIN mako_p256_precomp_odd
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* dbl=#64..159 */
    mov     x19, x0                    /* tbl */
    mov     x20, x2                    /* count */
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)    /* tbl[0] = P */
    cmp     x20, #1
    b.ls    .Lppo_done
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_p256_jac_double)  /* dbl = 2*P */
    mov     x21, #1
.Lppo_loop:
    cmp     x21, x20
    b.hs    .Lppo_done
    sub     x3, x21, #1
    add     x3, x3, x3, lsl #1
    add     x1, x19, x3, lsl #5        /* &tbl[i - 1] */
    add     x0, x1, #96                /* &tbl[i] */
    add     x2, sp, #64                /* &dbl */
    bl      SYM(mako_p256_jac_add_var)
    add     x21, x21, #1
    b       .Lppo_loop
.Lppo_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_p256_precomp_odd

/* void mako_p256_wnaf_step_jac(SecpJac *acc, const SecpJac *tbl, s64 digit, u64 mask).
 * Adds sign(digit) * tbl[((|digit|-1)>>1) & mask] into acc; fast-returns if digit == 0. */
FN_BEGIN mako_p256_wnaf_step_jac
    cbz     x2, .Lpsj_zero
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* neg_pt=#48..143 */
    mov     x19, x0
    tbnz    x2, #63, .Lpsj_neg
    sub     x4, x2, #1
    lsr     x4, x4, #1
    and     x4, x4, x3
    add     x4, x4, x4, lsl #1
    add     x2, x1, x4, lsl #5         /* tbl + idx * 96 */
    mov     x1, x19
    bl      SYM(mako_p256_jac_add_var)
    b       .Lpsj_done
.Lpsj_neg:
    neg     x2, x2
    sub     x4, x2, #1
    lsr     x4, x4, #1
    and     x4, x4, x3
    add     x4, x4, x4, lsl #1
    add     x20, x1, x4, lsl #5
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #(48 + SECP_JAC_Y)
    add     x1, sp, #(48 + SECP_JAC_Y)
    bl      SYM(mako_p256_fp_neg)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_p256_jac_add_var)
.Lpsj_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
.Lpsj_zero:
    ret
FN_END mako_p256_wnaf_step_jac

/* void mako_p256_wnaf_step_aff16(SecpJac *acc, const U256 tbl16[16][2], s64 digit).
 * Adds sign(digit) * tbl16[((|digit|-1)>>1) & 15] via mixed madd; fast-returns on 0. */
FN_BEGIN mako_p256_wnaf_step_aff16
    cbz     x2, .Lpsa_zero
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* neg_aff=#48..111 */
    mov     x19, x0
    tbnz    x2, #63, .Lpsa_neg
    sub     x3, x2, #1
    lsr     x3, x3, #1
    and     x3, x3, #15
    add     x2, x1, x3, lsl #6         /* tbl16 + idx * 64 */
    mov     x1, x19
    bl      SYM(mako_p256_jac_madd_var)
    b       .Lpsa_done
.Lpsa_neg:
    neg     x2, x2
    sub     x3, x2, #1
    lsr     x3, x3, #1
    and     x3, x3, #15
    add     x20, x1, x3, lsl #6
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    stp     x4, x5, [sp, #48]
    stp     x6, x7, [sp, #64]
    add     x0, sp, #80
    add     x1, x20, #32
    bl      SYM(mako_p256_fp_neg)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_p256_jac_madd_var)
.Lpsa_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
.Lpsa_zero:
    ret
FN_END mako_p256_wnaf_step_aff16

/* void mako_p256_shamir_g_wnaf(SecpJac *dst, const U256 *u1, const U256 *u2, const SecpJac *q).
 * Variable-time Shamir [u1]G + [u2]Q using w=6 affine G table + w=5 Jacobian Q table.
 * Stack (1456B): +0..47 saved, +48 acc, +144 wnaf1, +416 wnaf2, +688 q_tbl[8](768). */
FN_BEGIN mako_p256_shamir_g_wnaf
    sub     sp, sp, #1456
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                    /* dst */
    mov     x20, x2                    /* u2 */
    mov     x21, x3                    /* q */
    add     x0, sp, #144
    mov     x2, #6
    bl      SYM(mako_p256_wnaf256)     /* wnaf1 = wNAF_6(u1) */
    add     x0, sp, #416
    mov     x1, x20
    mov     x2, #5
    bl      SYM(mako_p256_wnaf256)     /* wnaf2 = wNAF_5(u2) */
    add     x0, sp, #688
    mov     x1, x21
    mov     x2, #8
    bl      SYM(mako_p256_precomp_odd) /* q_tbl = [1,3,...,15]*Q */
    add     x0, sp, #48
    ADR_PAGE(x1, .Lp256_wnaf_inf)
    ADD_PAGEOFF(x1, .Lp256_wnaf_inf)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)    /* acc = O */
    mov     x22, #257
.Lpsgw_loop:
    cbz     x22, .Lpsgw_done
    sub     x22, x22, #1
    cmp     x22, #256
    b.eq    .Lpsgw_nodbl
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_p256_jac_double)
.Lpsgw_nodbl:
    add     x3, sp, #144
    ldrb    w2, [x3, x22]
    sxtb    x2, w2
    add     x0, sp, #48
    ADR_PAGE(x1, .Lp256_g_odd16)
    ADD_PAGEOFF(x1, .Lp256_g_odd16)
    bl      SYM(mako_p256_wnaf_step_aff16)
    add     x3, sp, #416
    ldrb    w2, [x3, x22]
    sxtb    x2, w2
    add     x0, sp, #48
    add     x1, sp, #688
    mov     x3, #7
    bl      SYM(mako_p256_wnaf_step_jac)
    b       .Lpsgw_loop
.Lpsgw_done:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1456
    ret
FN_END mako_p256_shamir_g_wnaf

/* void mako_p256_shamir_wnaf(SecpJac *dst, const U256 *u1, const SecpJac *p1,
 *                            const U256 *u2, const SecpJac *p2).
 * General variable-time Shamir [u1]P1 + [u2]P2 using w=4 Jacobian odd tables.
 * Stack (1456B): +0..47 saved, +48 acc(96), +144 wnaf1(272), +416 wnaf2(272),
 *                +688 p1_tbl[4](384), +1072 p2_tbl[4](384). */
FN_BEGIN mako_p256_shamir_wnaf
    sub     sp, sp, #1456
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                    /* dst */
    mov     x20, x2                    /* p1 */
    mov     x21, x3                    /* u2 */
    mov     x22, x4                    /* p2 */
    add     x0, sp, #144
    mov     x2, #4
    bl      SYM(mako_p256_wnaf256)     /* wnaf1 = wNAF_4(u1) */
    add     x0, sp, #416
    mov     x1, x21
    mov     x2, #4
    bl      SYM(mako_p256_wnaf256)     /* wnaf2 = wNAF_4(u2) */
    add     x0, sp, #688
    mov     x1, x20
    mov     x2, #4
    bl      SYM(mako_p256_precomp_odd) /* p1_tbl = [1,3,5,7]*P1 */
    add     x0, sp, #1072
    mov     x1, x22
    mov     x2, #4
    bl      SYM(mako_p256_precomp_odd) /* p2_tbl = [1,3,5,7]*P2 */
    add     x0, sp, #48
    ADR_PAGE(x1, .Lp256_wnaf_inf)
    ADD_PAGEOFF(x1, .Lp256_wnaf_inf)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)    /* acc = O */
    mov     x22, #257
.Lpsw_loop:
    cbz     x22, .Lpsw_done
    sub     x22, x22, #1
    cmp     x22, #256
    b.eq    .Lpsw_nodbl
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_p256_jac_double)
.Lpsw_nodbl:
    add     x3, sp, #144
    ldrb    w2, [x3, x22]
    sxtb    x2, w2
    add     x0, sp, #48
    add     x1, sp, #688
    mov     x3, #3
    bl      SYM(mako_p256_wnaf_step_jac)
    add     x3, sp, #416
    ldrb    w2, [x3, x22]
    sxtb    x2, w2
    add     x0, sp, #48
    add     x1, sp, #1072
    mov     x3, #3
    bl      SYM(mako_p256_wnaf_step_jac)
    b       .Lpsw_loop
.Lpsw_done:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1456
    ret
FN_END mako_p256_shamir_wnaf
