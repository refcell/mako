/* Pure AArch64 secp256k1 GLV endomorphism & 4-way wNAF Shamir multi-scalar multiplication.
 *
 * Accelerates public verification multi-scalar multiplications [u1]P1 + [u2]P2 and [u1]G + [u2]R
 * (EVM precompile 0x01 ecrecover) via the secp256k1 GLV endomorphism phi(x,y) = (beta*x,y):
 *   - Decomposes u mod n into signed 128-bit halves u == s1*r1 + s2*r2*lam (mod n)
 *     with |r1|, |r2| < 2^128 using Babai rounding constants (g1, g2, -b1, b2).
 *   - Recodes the four 128-bit magnitudes into signed wNAF (w=5 for precomputed affine G/phi(G),
 *     w=4 for Jacobian P1/P2/phi(P1)/phi(P2)), halving doublings from 256 to 128 and replacing
 *     branchless full-double additions with complete variable-time add / 8M+3S madd.
 *
 * Public verification only (ecrecover inputs are public). Constant-time secret scalar mul remains
 * in mako_secp_scalar_mul and mako_secp_scalar_mul_g_comb.
 */

#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
    .balign 8
.Lglv_beta:
    .quad 0xc1396c28719501ee, 0x9cf0497512f58995, 0x6e64479eac3434e9, 0x7ae96a2b657c0710
.Lglv_lam:
    .quad 0xdf02967c1b23bd72, 0x122e22ea20816678, 0xa5261c028812645a, 0x5363ad4cc05c30e0
.Lglv_g1:
    .quad 0xe893209a45dbb031, 0x3daa8a1471e8ca7f, 0xe86c90e49284eb15, 0x3086d221a7d46bcd
.Lglv_g2:
    .quad 0x1571b4ae8ac47f71, 0x221208ac9df506c6, 0x6f547fa90abfe4c4, 0xe4437ed6010e8828
.Lglv_minus_b1:
    .quad 0x6f547fa90abfe4c3, 0xe4437ed6010e8828, 0x0000000000000000, 0x0000000000000000
.Lglv_b2:
    .quad 0xe86c90e49284eb15, 0x3086d221a7d46bcd, 0x0000000000000000, 0x0000000000000000

/* Precomputed affine odd multiples [1, 3, 5, 7, 9, 11, 13, 15] * G (512 bytes). */
.Lglv_g_odd_tbl:
    .quad 0x59f2815b16f81798, 0x029bfcdb2dce28d9, 0x55a06295ce870b07, 0x79be667ef9dcbbac
    .quad 0x9c47d08ffb10d4b8, 0xfd17b448a6855419, 0x5da4fbfc0e1108a8, 0x483ada7726a3c465
    .quad 0x8601f113bce036f9, 0xb531c845836f99b0, 0x49344f85f89d5229, 0xf9308a019258c310
    .quad 0x6cb9fd7584b8e672, 0x6500a99934c2231b, 0x0fe337e62a37f356, 0x388f7b0f632de814
    .quad 0xcba8d569b240efe4, 0xe88b84bddc619ab7, 0x55b4a7250a5c5128, 0x2f8bde4d1a072093
    .quad 0xdca87d3aa6ac62d6, 0xf788271bab0d6840, 0xd4dba9dda6c9c426, 0xd8ac222636e5e3d6
    .quad 0xe92bddedcac4f9bc, 0x3d419b7e0330e39c, 0xa398f365f2ea7a0e, 0x5cbdf0646e5db4ea
    .quad 0xa5082628087264da, 0xa813d0b813fde7b5, 0xa3178d6d861a54db, 0x6aebca40ba255960
    .quad 0xc35f110dfc27ccbe, 0xe09796974c57e714, 0x09ad178a9f559abd, 0xacd484e2f0c7f653
    .quad 0x05cc262ac64f9c37, 0xadd888a4375f8e0f, 0x64380971763b61e9, 0xcc338921b0a7d9fd
    .quad 0xbbec17895da008cb, 0x5649980be5c17891, 0x5ef4246b70c65aac, 0x774ae7f858a9411e
    .quad 0x301d74c9c953c61b, 0x372db1e2dff9d6a8, 0x0243dd56d7b7b365, 0xd984a032eb6b5e19
    .quad 0xdeeddf8f19405aa8, 0xb075fbc6610e58cd, 0xc7d1d205c3748651, 0xf28773c2d975288b
    .quad 0x29b5cb52db03ed81, 0x3a1a06da521fa91f, 0x758212eb65cdaf47, 0x0ab0902e8d880a89
    .quad 0x44adbcf8e27e080e, 0x31e5946f3c85f79e, 0x5a465ae3095ff411, 0xd7924d4f7d43ea96
    .quad 0xc504dc9ff6a26b58, 0xea40af2bd896d3a5, 0x83842ec228cc6def, 0x581e2872a86c72a6

/* Precomputed affine odd multiples [1, 3, 5, 7, 9, 11, 13, 15] * phi(G) (512 bytes). */
.Lglv_phi_g_odd_tbl:
    .quad 0xa7bba04400b88fcb, 0x872844067f15e98d, 0xab0102b696902325, 0xbcace2e99da01887
    .quad 0x9c47d08ffb10d4b8, 0xfd17b448a6855419, 0x5da4fbfc0e1108a8, 0x483ada7726a3c465
    .quad 0xf7f0728c77206b2f, 0x8af1e022c6dc8e1c, 0x8dcd8dcf2a28fa2f, 0xdf6edf03731f9b4b
    .quad 0x6cb9fd7584b8e672, 0x6500a99934c2231b, 0x0fe337e62a37f356, 0x388f7b0f632de814
    .quad 0x138c694695a83668, 0xa045693ee0d097cc, 0xf79f54fbccb94671, 0x337b52e3acda49df
    .quad 0xdca87d3aa6ac62d6, 0xf788271bab0d6840, 0xd4dba9dda6c9c426, 0xd8ac222636e5e3d6
    .quad 0x3bc4686e4e53bc94, 0x0d3b20e20faf7aaa, 0xa4fec4d1c095c06e, 0x13f26e754bea0b77
    .quad 0xa5082628087264da, 0xa813d0b813fde7b5, 0xa3178d6d861a54db, 0x6aebca40ba255960
    .quad 0x20cd912e65953a52, 0xb565cdf5ef6d44e1, 0x7b6558afec58ab20, 0x87b404037e44e819
    .quad 0x05cc262ac64f9c37, 0xadd888a4375f8e0f, 0x64380971763b61e9, 0xcc338921b0a7d9fd
    .quad 0xc5ff4334bb209ce7, 0x79859bb70b5ff620, 0x8d897c41bebf1a26, 0x51f4d3d1171dac1d
    .quad 0x301d74c9c953c61b, 0x372db1e2dff9d6a8, 0x0243dd56d7b7b365, 0xd984a032eb6b5e19
    .quad 0x60aaee6a475fb678, 0x32907ed74a3d0562, 0x07046c4578fc783b, 0xf14d58374bb890a2
    .quad 0x29b5cb52db03ed81, 0x3a1a06da521fa91f, 0x758212eb65cdaf47, 0x0ab0902e8d880a89
    .quad 0x3ac0a40c71b1b3b4, 0x05cc3bc9c1c0a639, 0x0e1b4825512b6948, 0x805f1105f5f9454a
    .quad 0xc504dc9ff6a26b58, 0xea40af2bd896d3a5, 0x83842ec228cc6def, 0x581e2872a86c72a6

.Lglv_inf_jac:
    .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

.text

/* void mako_secp_glv_mul_shift384(U256 *dst, const U256 *a, const U256 *b).
 * Computes dst = round((a * b) / 2^384) = ((a * b) >> 384) + bit383(a * b) as U256. */
FN_BEGIN mako_secp_glv_mul_shift384
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_mul_wide)
    ldr     x3, [sp, #72]              /* prod[5]: bit 63 is bit 383 */
    ldp     x4, x5, [sp, #80]          /* prod[6], prod[7] = prod >> 384 */
    lsr     x3, x3, #63
    adds    x4, x4, x3
    adc     x5, x5, xzr
    stp     x4, x5, [x19, #U256_W0]
    stp     xzr, xzr, [x19, #U256_W2]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_secp_glv_mul_shift384

/* u64 mako_secp_glv_split(U256 *r1, U256 *r2, const U256 *k) -> flags = neg1 | (neg2 << 1).
 * Decomposes k mod n into k == (-1)^neg1 * r1 + (-1)^neg2 * r2 * lam (mod n), r1,r2 < 2^128. */
FN_BEGIN mako_secp_glv_split
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* k_red=#64, c1=#96, c2=#128, t1=#160(64), t2=#224(64), tmp=#288, r1_mod=#320 */
    mov     x19, x0                    /* r1 */
    mov     x20, x1                    /* r2 */
    add     x0, sp, #64
    mov     x1, x2
    mov     x2, #0
    bl      SYM(mako_secp_fn_reduce_once)
    add     x0, sp, #96
    add     x1, sp, #64
    ADR_PAGE(x2, .Lglv_g1)
    ADD_PAGEOFF(x2, .Lglv_g1)
    bl      SYM(mako_secp_glv_mul_shift384)
    add     x0, sp, #128
    add     x1, sp, #64
    ADR_PAGE(x2, .Lglv_g2)
    ADD_PAGEOFF(x2, .Lglv_g2)
    bl      SYM(mako_secp_glv_mul_shift384)
    add     x0, sp, #160
    add     x1, sp, #96
    ADR_PAGE(x2, .Lglv_minus_b1)
    ADD_PAGEOFF(x2, .Lglv_minus_b1)
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #224
    add     x1, sp, #128
    ADR_PAGE(x2, .Lglv_b2)
    ADD_PAGEOFF(x2, .Lglv_b2)
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #160
    add     x1, sp, #224
    bl      SYM(mako_u256_cmp)
    tbnz    x0, #63, .Lsplit_r2_neg
    mov     x0, x20
    add     x1, sp, #160
    add     x2, sp, #224
    bl      SYM(mako_u256_sub)
    mov     x21, #0                    /* neg2 = 0 */
    b       .Lsplit_r1
.Lsplit_r2_neg:
    mov     x0, x20
    add     x1, sp, #224
    add     x2, sp, #160
    bl      SYM(mako_u256_sub)
    mov     x21, #1                    /* neg2 = 1 */
.Lsplit_r1:
    add     x0, sp, #288
    mov     x1, x20
    ADR_PAGE(x2, .Lglv_lam)
    ADD_PAGEOFF(x2, .Lglv_lam)
    bl      SYM(mako_secp_fn_mul)
    cbnz    x21, .Lsplit_r1_add
    add     x0, sp, #320
    add     x1, sp, #64
    add     x2, sp, #288
    bl      SYM(mako_secp_fn_sub)
    b       .Lsplit_r1_sign
.Lsplit_r1_add:
    add     x0, sp, #320
    add     x1, sp, #64
    add     x2, sp, #288
    bl      SYM(mako_secp_fn_add)
.Lsplit_r1_sign:
    add     x0, sp, #320
    bl      SYM(mako_secp_fn_is_high)
    mov     x22, x0                    /* neg1 in {0, 1} */
    cbz     x22, .Lsplit_r1_pos
    mov     x0, x19
    add     x1, sp, #320
    bl      SYM(mako_secp_fn_neg)
    b       .Lsplit_ret
.Lsplit_r1_pos:
    ldp     x3, x4, [sp, #320]
    ldp     x5, x6, [sp, #336]
    stp     x3, x4, [x19, #U256_W0]
    stp     x5, x6, [x19, #U256_W2]
.Lsplit_ret:
    orr     x0, x22, x21, lsl #1
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_secp_glv_split

/* void mako_secp_wnaf128(i8 out[129], u64 lo, u64 hi, u64 w).
 * Signed width-w NAF recoding of 128-bit unsigned integer (lo, hi) for w in [2..7].
 * Zero stack frame; produces 129 signed odd-or-zero digits out[0..128]. */
FN_BEGIN mako_secp_wnaf128
    mov     x8, #1
    lsl     x4, x8, x3                 /* full = 1 << w */
    sub     x5, x4, #1                 /* mask = (1 << w) - 1 */
    lsr     x6, x4, #1                 /* half = 1 << (w - 1) */
    mov     x7, #0                     /* idx = 0..128 */
.Lwnaf_loop:
    cmp     x7, #129
    b.hs    .Lwnaf_done
    tst     x1, #1
    b.eq    .Lwnaf_even
    and     x8, x1, x5                 /* raw = lo & mask (odd) */
    cmp     x8, x6
    b.hs    .Lwnaf_neg
    mov     x9, x8                     /* positive digit d = raw */
    sub     x1, x1, x8
    mov     x10, #0
    b       .Lwnaf_store
.Lwnaf_neg:
    sub     x9, x8, x4                 /* negative digit d = raw - full */
    sub     x11, x4, x8                /* addend = full - raw */
    adds    x1, x1, x11
    adcs    x2, x2, xzr
    adc     x10, xzr, xzr
    b       .Lwnaf_store
.Lwnaf_even:
    mov     x9, #0
    mov     x10, #0
.Lwnaf_store:
    strb    w9, [x0, x7]
    lsr     x1, x1, #1
    orr     x1, x1, x2, lsl #63
    lsr     x2, x2, #1
    orr     x2, x2, x10, lsl #63
    add     x7, x7, #1
    b       .Lwnaf_loop
.Lwnaf_done:
    ret
FN_END mako_secp_wnaf128

/* void mako_secp_jac_add_var(SecpJac *dst, const SecpJac *p, const SecpJac *q).
 * Variable-time complete Jacobian addition (12M + 4S; skips wasted doubling). Alias-safe. */
FN_BEGIN mako_secp_jac_add_var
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
    cbnz    x0, .Ljav_copy_q
    add     x0, x21, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ljav_copy_p
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_secp_jac_add_prep)
    add     x0, sp, #128               /* H */
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ljav_h_zero
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_add_core)
    b       .Ljav_done
.Ljav_h_zero:
    add     x0, sp, #160               /* R */
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ljav_dbl
    mov     x0, x19
    ADR_PAGE(x1, .Lglv_inf_jac)
    ADD_PAGEOFF(x1, .Lglv_inf_jac)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    b       .Ljav_done
.Ljav_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_secp_jac_double)
    b       .Ljav_done
.Ljav_copy_q:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    b       .Ljav_done
.Ljav_copy_p:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
.Ljav_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_secp_jac_add_var

/* void mako_secp_jac_madd_finish(SecpJac *dst, const SecpJac *p, const U256 hr[2]).
 * Completes mixed Jacobian + affine addition given hr = {H, R} with H != 0 (5M + 2S).
 * Alias-safe for dst == p (X1/Z1/Y1 are read before dst->X/dst->Y/dst->Z are overwritten). */
FN_BEGIN mako_secp_jac_madd_finish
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
    bl      SYM(mako_secp_fp_mul)      /* Z3 = Z1 * H */
    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_secp_fp_sqr)      /* H2 = H^2 */
    add     x0, sp, #112
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_secp_fp_mul)      /* H3 = H * H2 */
    add     x0, sp, #144
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #80
    bl      SYM(mako_secp_fp_mul)      /* V = X1 * H2 */
    add     x0, sp, #176
    add     x1, x21, #32
    bl      SYM(mako_secp_fp_sqr)      /* R^2 */
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #112
    bl      SYM(mako_secp_fp_sub)      /* R^2 - H3 */
    add     x0, sp, #208
    add     x1, sp, #144
    add     x2, sp, #144
    bl      SYM(mako_secp_fp_add)      /* 2*V */
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #176
    add     x2, sp, #208
    bl      SYM(mako_secp_fp_sub)      /* X3 = R^2 - H3 - 2*V */
    add     x0, sp, #176
    add     x1, sp, #144
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sub)      /* V - X3 */
    add     x0, sp, #176
    add     x1, x21, #32
    add     x2, sp, #176
    bl      SYM(mako_secp_fp_mul)      /* R * (V - X3) */
    add     x0, sp, #208
    add     x1, x20, #SECP_JAC_Y
    add     x2, sp, #112
    bl      SYM(mako_secp_fp_mul)      /* Y1 * H3 */
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #176
    add     x2, sp, #208
    bl      SYM(mako_secp_fp_sub)      /* Y3 = R*(V - X3) - Y1*H3 */
    ldp     x3, x4, [sp, #48]
    ldp     x5, x6, [sp, #64]
    stp     x3, x4, [x19, #SECP_JAC_Z]
    stp     x5, x6, [x19, #(SECP_JAC_Z + 16)]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_secp_jac_madd_finish

/* void mako_secp_jac_madd_var(SecpJac *dst, const SecpJac *p, const SecpAffine *q).
 * Variable-time complete mixed Jacobian + finite affine addition (8M + 3S total). Alias-safe. */
FN_BEGIN mako_secp_jac_madd_var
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
    cbnz    x0, .Ljmav_copy_q
    add     x0, sp, #48
    add     x1, x20, #SECP_JAC_Z
    bl      SYM(mako_secp_fp_sqr)      /* Z1Z1 = Z1^2 */
    add     x0, sp, #80
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_secp_fp_mul)      /* U2 = q.x * Z1Z1 */
    add     x0, sp, #80
    add     x1, sp, #80
    add     x2, x20, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sub)      /* H = U2 - X1 */
    add     x0, sp, #112
    add     x1, x21, #32
    add     x2, x20, #SECP_JAC_Z
    bl      SYM(mako_secp_fp_mul)      /* q.y * Z1 */
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #48
    bl      SYM(mako_secp_fp_mul)      /* S2 = q.y * Z1 * Z1Z1 */
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, x20, #SECP_JAC_Y
    bl      SYM(mako_secp_fp_sub)      /* R = S2 - Y1 */
    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ljmav_h_zero
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_secp_jac_madd_finish)
    b       .Ljmav_done
.Ljmav_h_zero:
    add     x0, sp, #112
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ljmav_dbl
    mov     x0, x19
    ADR_PAGE(x1, .Lglv_inf_jac)
    ADD_PAGEOFF(x1, .Lglv_inf_jac)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    b       .Ljmav_done
.Ljmav_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_secp_jac_double)
    b       .Ljmav_done
.Ljmav_copy_q:
    ldp     x3, x4, [x21, #0]
    ldp     x5, x6, [x21, #16]
    stp     x3, x4, [x19, #SECP_JAC_X]
    stp     x5, x6, [x19, #(SECP_JAC_X + 16)]
    ldp     x3, x4, [x21, #32]
    ldp     x5, x6, [x21, #48]
    stp     x3, x4, [x19, #SECP_JAC_Y]
    stp     x5, x6, [x19, #(SECP_JAC_Y + 16)]
    mov     x3, #1
    stp     x3, xzr, [x19, #SECP_JAC_Z]
    stp     xzr, xzr, [x19, #(SECP_JAC_Z + 16)]
.Ljmav_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_secp_jac_madd_var

/* void mako_secp_glv_endo_pt(SecpJac *dst, const SecpJac *src, u64 flip_y).
 * Computes dst = (beta * src.X, flip_y ? -src.Y : src.Y, src.Z). */
FN_BEGIN mako_secp_glv_endo_pt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, x19, #SECP_JAC_X
    add     x1, x20, #SECP_JAC_X
    ADR_PAGE(x2, .Lglv_beta)
    ADD_PAGEOFF(x2, .Lglv_beta)
    bl      SYM(mako_secp_fp_mul)
    cbnz    x21, .Lendo_neg
    ldp     x3, x4, [x20, #SECP_JAC_Y]
    ldp     x5, x6, [x20, #(SECP_JAC_Y + 16)]
    stp     x3, x4, [x19, #SECP_JAC_Y]
    stp     x5, x6, [x19, #(SECP_JAC_Y + 16)]
    b       .Lendo_z
.Lendo_neg:
    add     x0, x19, #SECP_JAC_Y
    add     x1, x20, #SECP_JAC_Y
    bl      SYM(mako_secp_fp_neg)
.Lendo_z:
    ldp     x3, x4, [x20, #SECP_JAC_Z]
    ldp     x5, x6, [x20, #(SECP_JAC_Z + 16)]
    stp     x3, x4, [x19, #SECP_JAC_Z]
    stp     x5, x6, [x19, #(SECP_JAC_Z + 16)]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_secp_glv_endo_pt

/* void mako_secp_glv_precomp_odd4(SecpJac tbl[4], SecpJac endo[4], const SecpJac *p,
 *                                 u64 neg_p, u64 neg_ep).
 * Precomputes tbl = [1,3,5,7]*s1*P and endo = [1,3,5,7]*s2*phi(P) in 1D + 3A + 4M. */
FN_BEGIN mako_secp_glv_precomp_odd4
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* dbl=#64..159 */
    mov     x19, x0                    /* tbl[4] */
    mov     x20, x1                    /* endo[4] */
    mov     x21, x2                    /* p */
    mov     x22, x3                    /* neg_p */
    eor     x23, x3, x4                /* flip = neg_p ^ neg_ep */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    cbz     x22, .Lpo4_dbl
    add     x0, x19, #SECP_JAC_Y
    add     x1, x19, #SECP_JAC_Y
    bl      SYM(mako_secp_fp_neg)
.Lpo4_dbl:
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_secp_jac_double)
    add     x0, x19, #96
    mov     x1, x19
    add     x2, sp, #64
    bl      SYM(mako_secp_jac_add_var)
    add     x0, x19, #192
    add     x1, x19, #96
    add     x2, sp, #64
    bl      SYM(mako_secp_jac_add_var)
    add     x0, x19, #288
    add     x1, x19, #192
    add     x2, sp, #64
    bl      SYM(mako_secp_jac_add_var)
    mov     x0, x20
    mov     x1, x19
    mov     x2, x23
    bl      SYM(mako_secp_glv_endo_pt)
    add     x0, x20, #96
    add     x1, x19, #96
    mov     x2, x23
    bl      SYM(mako_secp_glv_endo_pt)
    add     x0, x20, #192
    add     x1, x19, #192
    mov     x2, x23
    bl      SYM(mako_secp_glv_endo_pt)
    add     x0, x20, #288
    add     x1, x19, #288
    mov     x2, x23
    bl      SYM(mako_secp_glv_endo_pt)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_secp_glv_precomp_odd4

/* void mako_secp_glv_step_jac(SecpJac *acc, const SecpJac tbl[4], s64 digit).
 * Adds sign(digit) * tbl[(|digit|-1)/2 & 3] into acc; fast-returns when digit == 0. */
FN_BEGIN mako_secp_glv_step_jac
    cbz     x2, .Lsj_zero
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* neg_pt=#48..143 */
    mov     x19, x0
    tbnz    x2, #63, .Lsj_neg
    sub     x3, x2, #1
    lsr     x3, x3, #1
    and     x3, x3, #3
    add     x3, x3, x3, lsl #1         /* idx * 3 */
    add     x2, x1, x3, lsl #5         /* tbl + idx * 96 */
    mov     x1, x19
    bl      SYM(mako_secp_jac_add_var)
    b       .Lsj_done
.Lsj_neg:
    neg     x2, x2
    sub     x3, x2, #1
    lsr     x3, x3, #1
    and     x3, x3, #3
    add     x3, x3, x3, lsl #1
    add     x20, x1, x3, lsl #5
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #(48 + SECP_JAC_Y)
    add     x1, sp, #(48 + SECP_JAC_Y)
    bl      SYM(mako_secp_fp_neg)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_secp_jac_add_var)
.Lsj_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
.Lsj_zero:
    ret
FN_END mako_secp_glv_step_jac

/* void mako_secp_glv_step_aff(SecpJac *acc, const SecpAffine tbl[8], s64 digit, u64 flip).
 * Adds sign(d') * tbl[(|d'|-1)/2 & 7] into acc (d' = flip ? -digit : digit). */
FN_BEGIN mako_secp_glv_step_aff
    cbz     x2, .Lsa_zero
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* neg_aff=#48..111 */
    mov     x19, x0
    cmp     x3, #0
    cneg    x2, x2, ne
    tbnz    x2, #63, .Lsa_neg
    sub     x3, x2, #1
    lsr     x3, x3, #1
    and     x3, x3, #7
    add     x2, x1, x3, lsl #6         /* tbl + idx * 64 */
    mov     x1, x19
    bl      SYM(mako_secp_jac_madd_var)
    b       .Lsa_done
.Lsa_neg:
    neg     x2, x2
    sub     x3, x2, #1
    lsr     x3, x3, #1
    and     x3, x3, #7
    add     x20, x1, x3, lsl #6
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    stp     x4, x5, [sp, #48]
    stp     x6, x7, [sp, #64]
    add     x0, sp, #80
    add     x1, x20, #32
    bl      SYM(mako_secp_fp_neg)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_secp_jac_madd_var)
.Lsa_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
.Lsa_zero:
    ret
FN_END mako_secp_glv_step_aff

/* u64 mako_secp_glv_split_wnaf(i8 w1[129], i8 w2[129], const U256 *u, u64 w) -> flags.
 * Splits u via GLV endomorphism and encodes both 128-bit magnitudes as width-w wNAF. */
FN_BEGIN mako_secp_glv_split_wnaf
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* r1=#48, r2=#80 */
    mov     x19, x0                    /* w1 */
    mov     x20, x1                    /* w2 */
    mov     x21, x3                    /* w */
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_secp_glv_split)
    mov     x22, x0                    /* flags */
    mov     x0, x19
    ldp     x1, x2, [sp, #48]
    mov     x3, x21
    bl      SYM(mako_secp_wnaf128)
    mov     x0, x20
    ldp     x1, x2, [sp, #80]
    mov     x3, x21
    bl      SYM(mako_secp_wnaf128)
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_secp_glv_split_wnaf

/* void mako_secp_glv_shamir_mul(SecpJac *dst, const U256 *u1, const SecpJac *p1,
 *                               const U256 *u2, const SecpJac *p2).
 * General [u1]P1 + [u2]P2 via GLV endomorphism + 4-way w=4 wNAF (128 doublings). */
FN_BEGIN mako_secp_glv_shamir_mul
    sub     sp, sp, #2304
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(96), w1=#160(144), w2=#304(144), w3=#448(144), w4=#592(144),
     * tbl1=#736(384), endo1=#1120(384), tbl2=#1504(384), endo2=#1888(384) */
    mov     x19, x0                    /* dst */
    mov     x21, x2                    /* p1 */
    mov     x22, x3                    /* u2 */
    mov     x23, x4                    /* p2 */
    mov     x2, x1                     /* u1 */
    add     x0, sp, #160
    add     x1, sp, #304
    mov     x3, #4
    bl      SYM(mako_secp_glv_split_wnaf)
    and     x3, x0, #1
    lsr     x4, x0, #1
    add     x0, sp, #736
    add     x1, sp, #1120
    mov     x2, x21
    bl      SYM(mako_secp_glv_precomp_odd4)
    add     x0, sp, #448
    add     x1, sp, #592
    mov     x2, x22
    mov     x3, #4
    bl      SYM(mako_secp_glv_split_wnaf)
    and     x3, x0, #1
    lsr     x4, x0, #1
    add     x0, sp, #1504
    add     x1, sp, #1888
    mov     x2, x23
    bl      SYM(mako_secp_glv_precomp_odd4)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lglv_inf_jac)
    ADD_PAGEOFF(x1, .Lglv_inf_jac)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    mov     x20, #129
.Lgsm_loop:
    cbz     x20, .Lgsm_done
    sub     x20, x20, #1
    cmp     x20, #128
    b.eq    .Lgsm_no_dbl
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_double)
.Lgsm_no_dbl:
    add     x0, sp, #64
    add     x1, sp, #736
    add     x3, sp, #160
    ldrb    w2, [x3, x20]
    sxtb    x2, w2
    bl      SYM(mako_secp_glv_step_jac)
    add     x0, sp, #64
    add     x1, sp, #1120
    add     x3, sp, #304
    ldrb    w2, [x3, x20]
    sxtb    x2, w2
    bl      SYM(mako_secp_glv_step_jac)
    add     x0, sp, #64
    add     x1, sp, #1504
    add     x3, sp, #448
    ldrb    w2, [x3, x20]
    sxtb    x2, w2
    bl      SYM(mako_secp_glv_step_jac)
    add     x0, sp, #64
    add     x1, sp, #1888
    add     x3, sp, #592
    ldrb    w2, [x3, x20]
    sxtb    x2, w2
    bl      SYM(mako_secp_glv_step_jac)
    b       .Lgsm_loop
.Lgsm_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2304
    ret
FN_END mako_secp_glv_shamir_mul

/* void mako_secp_glv_shamir_g(SecpJac *dst, const U256 *u1, const U256 *u2, const SecpJac *p2).
 * Specialized [u1]G + [u2]P2 via precomputed affine w=5 G/phi(G) + Jacobian w=4 P2/phi(P2). */
FN_BEGIN mako_secp_glv_shamir_g
    sub     sp, sp, #1536
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(96), w1=#160(144), w2=#304(144), w3=#448(144), w4=#592(144),
     * tbl2=#736(384), endo2=#1120(384) */
    mov     x19, x0                    /* dst */
    mov     x22, x2                    /* u2 */
    mov     x23, x3                    /* p2 */
    mov     x2, x1                     /* u1 */
    add     x0, sp, #160
    add     x1, sp, #304
    mov     x3, #5
    bl      SYM(mako_secp_glv_split_wnaf)
    mov     x21, x0                    /* flags1 = neg1 | (neg2 << 1) */
    add     x0, sp, #448
    add     x1, sp, #592
    mov     x2, x22
    mov     x3, #4
    bl      SYM(mako_secp_glv_split_wnaf)
    and     x3, x0, #1
    lsr     x4, x0, #1
    add     x0, sp, #736
    add     x1, sp, #1120
    mov     x2, x23
    bl      SYM(mako_secp_glv_precomp_odd4)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lglv_inf_jac)
    ADD_PAGEOFF(x1, .Lglv_inf_jac)
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    mov     x20, #129
.Lgsg_loop:
    cbz     x20, .Lgsg_done
    sub     x20, x20, #1
    cmp     x20, #128
    b.eq    .Lgsg_no_dbl
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_double)
.Lgsg_no_dbl:
    add     x0, sp, #64
    ADR_PAGE(x1, .Lglv_g_odd_tbl)
    ADD_PAGEOFF(x1, .Lglv_g_odd_tbl)
    add     x4, sp, #160
    ldrb    w2, [x4, x20]
    sxtb    x2, w2
    and     x3, x21, #1
    bl      SYM(mako_secp_glv_step_aff)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lglv_phi_g_odd_tbl)
    ADD_PAGEOFF(x1, .Lglv_phi_g_odd_tbl)
    add     x4, sp, #304
    ldrb    w2, [x4, x20]
    sxtb    x2, w2
    lsr     x3, x21, #1
    bl      SYM(mako_secp_glv_step_aff)
    add     x0, sp, #64
    add     x1, sp, #736
    add     x3, sp, #448
    ldrb    w2, [x3, x20]
    sxtb    x2, w2
    bl      SYM(mako_secp_glv_step_jac)
    add     x0, sp, #64
    add     x1, sp, #1120
    add     x3, sp, #592
    ldrb    w2, [x3, x20]
    sxtb    x2, w2
    bl      SYM(mako_secp_glv_step_jac)
    b       .Lgsg_loop
.Lgsg_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1536
    ret
FN_END mako_secp_glv_shamir_g
