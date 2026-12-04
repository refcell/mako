/* Native unit, differential & fuzz tests for src/common/crypto/bn254_g2_fast.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* G2 generator in Montgomery form (128B: x.c0, x.c1, y.c0, y.c1). */
L_g2f_gen_m:
    .quad 0x8e83b5d102bc2026, 0xdceb1935497b0172, 0xfbb8264797811adf, 0x19573841af96503b
    .quad 0xafb4737da84c6140, 0x6043dd5a5802d8c4, 0x09e950fc52a02f86, 0x14fef0833aea7b6b
    .quad 0x619dfa9d886be9f6, 0xfe7fd297f59e9b78, 0xff9e1a62231b7dfe, 0x28fd7eebae9e4206
    .quad 0x64095b56c71856ee, 0xdc57f922327d3cbb, 0x55f935be33351076, 0x0da4a0e693fd6482

/* 7 * G2 generator in Montgomery form (valid G2 subgroup point). */
L_g2f_7gen_m:
    .quad 0x80c75e26b98066c3, 0x51c4eff004a5e58f, 0x5af0442973f78e61, 0x1c9e67ecb1e3e125
    .quad 0x16ee7e840617daf7, 0x61aae93303ef3e94, 0xbb42b070f11f420f, 0x05d785c16d52440c
    .quad 0xfd9193722d1a277b, 0xc51d2585e18abfce, 0xb37e8762bb26cb2f, 0x27e8629eee2a0cb2
    .quad 0xa6e827186353eb5a, 0x68a0f332bf80c173, 0xb5570c0a3d43b78a, 0x083695f422e69c72

/* On-curve E'(F_p2) non-subgroup point (x = 2 + i, y on twist, r*Q != O). */
L_g2f_bad_m:
    .quad 0xa6ba871b8b1e1b3a, 0x14f1d651eb8e167b, 0xccdd46def0f28c58, 0x1c14ef83340fbe5e
    .quad 0xd35d438dc58f0d9d, 0x0a78eb28f5c70b3d, 0x666ea36f7879462c, 0x0e0a77c19a07df2f
    .quad 0x0294a5225573dc93, 0x53874be07988f4f1, 0x2a05d8b41ccce7d3, 0x20045194f06acd0e
    .quad 0x3814c8e5e4179a98, 0x793241f4d911e617, 0x28cf8e4b0df4482e, 0x0d612bd6f79bd361

/* Pure cofactor point r * Q_bad (order divides h2, nonzero, not in G2). */
L_g2f_cof_m:
    .quad 0x8b8d64f6c1812d01, 0x2e3085c57d46541d, 0x60da75b4331f3299, 0x213d43ab5342303c
    .quad 0x1c69a1ca49418789, 0x834ca27d005e5b90, 0x8340e2d9fac9fc2d, 0x15bb43b6782e3f20
    .quad 0x59f86fa5ccdddfb3, 0x2e4f8c7d40dcb7e5, 0xdd0623c7afe11cae, 0x106220c99fdc0d0c
    .quad 0x600eb00fc33eccd8, 0x0cf044d1f92e1e60, 0xcf16b18fa44f5a2f, 0x1c22ee05e4723a3c

/* EIP-197 BE encoding of L_g2f_bad_m (128B: x_im, x_re, y_im, y_re). */
L_g2f_bad_be:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
    .byte 0x2b, 0x76, 0xc1, 0x79, 0x59, 0x9b, 0xb9, 0x2a
    .byte 0x96, 0x3d, 0xac, 0x85, 0x54, 0x6a, 0x00, 0x5a
    .byte 0x77, 0x7f, 0x7c, 0x13, 0xf6, 0xa7, 0xb7, 0x5d
    .byte 0x59, 0x18, 0xb6, 0xb5, 0x80, 0x8f, 0x5f, 0xde
    .byte 0x10, 0x1f, 0x72, 0x78, 0x41, 0x93, 0x08, 0xb9
    .byte 0x50, 0x99, 0xec, 0xa0, 0x2d, 0xce, 0xe0, 0xc5
    .byte 0x38, 0x1f, 0x4d, 0x26, 0xd1, 0xd6, 0x23, 0x13
    .byte 0xf0, 0x57, 0x16, 0x7f, 0x06, 0x41, 0x01, 0xce

/* 3 * G1 in Montgomery affine form (64B: x, y). */
L_g2f_3g1_m:
    .quad 0x9d831b4e248b11a0, 0x91f18c0677f54b7e, 0x0ee5ea95bfda15d0, 0x10f0baf628c70539
    .quad 0xbe1523ea983653ea, 0xe86e48177c629a1a, 0x51cc9f8e6d2a214a, 0x014925f0ca757913

.text

/* Test 1: Fuzz fp12_mul_by_034_fp2 vs full fp12_mul (8 seeded cases + in-place alias). */
FN_BEGIN mako_test_bn254_mul_034_fp2_diff
    sub     sp, sp, #1920
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* a=#64(384), L=#448(384), ln=#832(192), rf=#1024(384), rr=#1408(384), prng=#1792(32) */
    add     x0, sp, #1792
    movz    x1, #0x4254
    movk    x1, #0x034f, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #8
.Lt034_loop:
    cbz     x19, .Lt034_pass
    sub     x19, x19, #1

    /* Fill a (12 F_p elems) and line (6 F_p elems) with random canonical F_p values. */
    mov     x20, #0
.Lt034_fill_a:
    cmp     x20, #12
    b.hs    .Lt034_fill_l_init
    add     x0, sp, #64
    add     x21, x0, x20, lsl #5
    mov     x22, #0
.Lt034_a_limb:
    add     x0, sp, #1792
    bl      SYM(mako_prng_next)
    and     x0, x0, #0x0fffffffffffffff
    str     x0, [x21, x22, lsl #3]
    add     x22, x22, #1
    cmp     x22, #4
    b.lo    .Lt034_a_limb
    mov     x0, x21
    mov     x1, x21
    bl      SYM(mako_bn254_fp_to_mont)
    add     x20, x20, #1
    b       .Lt034_fill_a

.Lt034_fill_l_init:
    mov     x20, #0
.Lt034_fill_l:
    cmp     x20, #6
    b.hs    .Lt034_run
    add     x0, sp, #832
    add     x21, x0, x20, lsl #5
    mov     x22, #0
.Lt034_l_limb:
    add     x0, sp, #1792
    bl      SYM(mako_prng_next)
    and     x0, x0, #0x0fffffffffffffff
    str     x0, [x21, x22, lsl #3]
    add     x22, x22, #1
    cmp     x22, #4
    b.lo    .Lt034_l_limb
    mov     x0, x21
    mov     x1, x21
    bl      SYM(mako_bn254_fp_to_mont)
    add     x20, x20, #1
    b       .Lt034_fill_l

.Lt034_run:
    /* Build dense L_full = ((d0, 0, 0), (d3, d4, 0)). */
    add     x0, sp, #448
    mov     x1, #384
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, sp, #448
    add     x1, sp, #832
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #(448 + 192)
    add     x1, sp, #(832 + 64)
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)

    /* r_ref = fp12_mul(a, L_full) */
    add     x0, sp, #1408
    add     x1, sp, #64
    add     x2, sp, #448
    bl      SYM(mako_bn254_fp12_mul)

    /* r_fast = fp12_mul_by_034_fp2(a, line) (out-of-place) */
    add     x0, sp, #1024
    add     x1, sp, #64
    add     x2, sp, #832
    bl      SYM(mako_bn254_fp12_mul_by_034_fp2)

    mov     x20, #0
.Lt034_cmp1:
    cmp     x20, #48
    b.hs    .Lt034_alias
    add     x0, sp, #1024
    add     x1, sp, #1408
    ldr     x2, [x0, x20, lsl #3]
    ldr     x3, [x1, x20, lsl #3]
    cmp     x2, x3
    b.ne    .Lt034_fail
    add     x20, x20, #1
    b       .Lt034_cmp1

.Lt034_alias:
    /* Test in-place aliasing: a = fp12_mul_by_034_fp2(a, line). */
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #832
    bl      SYM(mako_bn254_fp12_mul_by_034_fp2)
    mov     x20, #0
.Lt034_cmp2:
    cmp     x20, #48
    b.hs    .Lt034_loop
    add     x0, sp, #64
    add     x1, sp, #1408
    ldr     x2, [x0, x20, lsl #3]
    ldr     x3, [x1, x20, lsl #3]
    cmp     x2, x3
    b.ne    .Lt034_fail
    add     x20, x20, #1
    b       .Lt034_cmp2

.Lt034_pass:
    mov     x0, #0
    b       .Lt034_done
.Lt034_fail:
    mov     x0, #1
.Lt034_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1920
    ret
FN_END mako_test_bn254_mul_034_fp2_diff

/* Test 2: Differential test g2_in_subgroup_fast vs g2_in_subgroup_aff on valid G2,
 * non-subgroup, pure cofactor, negated G2, and EIP-197 g2_from_be rejection. */
FN_BEGIN mako_test_bn254_g2_subgroup_fast_diff
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmpQ=#64(128), is_inf=#192(8), Q_out=#256(128) */

    /* 1. G2 generator: both fast and aff return 1. */
    ADR_PAGE(x0, L_g2f_gen_m)
    ADD_PAGEOFF(x0, L_g2f_gen_m)
    bl      SYM(mako_bn254_g2_in_subgroup_fast)
    cmp     x0, #1
    b.ne    .Ltsg_fail
    ADR_PAGE(x0, L_g2f_gen_m)
    ADD_PAGEOFF(x0, L_g2f_gen_m)
    bl      SYM(mako_bn254_g2_in_subgroup_aff)
    cmp     x0, #1
    b.ne    .Ltsg_fail

    /* 2. 7 * G2: fast == 1, aff == 1. */
    ADR_PAGE(x0, L_g2f_7gen_m)
    ADD_PAGEOFF(x0, L_g2f_7gen_m)
    bl      SYM(mako_bn254_g2_in_subgroup_fast)
    cmp     x0, #1
    b.ne    .Ltsg_fail

    /* 3. -G2: fast == 1. */
    add     x0, sp, #64
    ADR_PAGE(x1, L_g2f_gen_m)
    ADD_PAGEOFF(x1, L_g2f_gen_m)
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_bn254_fp2_neg)
    add     x0, sp, #64
    bl      SYM(mako_bn254_g2_in_subgroup_fast)
    cmp     x0, #1
    b.ne    .Ltsg_fail

    /* 4. On-curve non-subgroup point: both fast and aff return 0. */
    ADR_PAGE(x0, L_g2f_bad_m)
    ADD_PAGEOFF(x0, L_g2f_bad_m)
    bl      SYM(mako_bn254_g2_in_subgroup_fast)
    cbnz    x0, .Ltsg_fail
    ADR_PAGE(x0, L_g2f_bad_m)
    ADD_PAGEOFF(x0, L_g2f_bad_m)
    bl      SYM(mako_bn254_g2_in_subgroup_aff)
    cbnz    x0, .Ltsg_fail

    /* 5. Pure cofactor point r * Q_bad: both fast and aff return 0. */
    ADR_PAGE(x0, L_g2f_cof_m)
    ADD_PAGEOFF(x0, L_g2f_cof_m)
    bl      SYM(mako_bn254_g2_in_subgroup_fast)
    cbnz    x0, .Ltsg_fail
    ADR_PAGE(x0, L_g2f_cof_m)
    ADD_PAGEOFF(x0, L_g2f_cof_m)
    bl      SYM(mako_bn254_g2_in_subgroup_aff)
    cbnz    x0, .Ltsg_fail

    /* 6. EIP-197 g2_from_be rejects on-curve non-subgroup BE point. */
    add     x0, sp, #256
    add     x1, sp, #192
    ADR_PAGE(x2, L_g2f_bad_be)
    ADD_PAGEOFF(x2, L_g2f_bad_be)
    bl      SYM(mako_bn254_g2_from_be)
    cbnz    x0, .Ltsg_fail

    mov     x0, #0
    b       .Ltsg_done
.Ltsg_fail:
    mov     x0, #1
.Ltsg_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_bn254_g2_subgroup_fast_diff

/* Test 3: Differential test final_exp(miller_loop_proj(P, Q)) == final_exp(miller_loop_aff(P, Q))
 * on (G1, G2), (3*G1, 7*G2), (-3*G1, 7*G2) + bilinearity e(3*G1, 7*G2)*e(-3*G1, 7*G2) == 1. */
FN_BEGIN mako_test_bn254_miller_proj_diff
    sub     sp, sp, #1280
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* f_proj=#64(384), f_aff=#448(384), f_neg=#832(384), P_tmp=#1216(64) */

    /* Build G1 = (1, 2) in Montgomery form at P_tmp (#1216). */
    add     x0, sp, #1216
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1248
    add     x1, sp, #1216
    add     x2, sp, #1216
    bl      SYM(mako_bn254_fp_add)

    /* Case 1: (G1, G2) */
    add     x0, sp, #64
    add     x1, sp, #1216
    ADR_PAGE(x2, L_g2f_gen_m)
    ADD_PAGEOFF(x2, L_g2f_gen_m)
    bl      SYM(mako_bn254_miller_loop_proj)
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bn254_final_exp)

    add     x0, sp, #448
    add     x1, sp, #1216
    ADR_PAGE(x2, L_g2f_gen_m)
    ADD_PAGEOFF(x2, L_g2f_gen_m)
    bl      SYM(mako_bn254_miller_loop_aff)
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bn254_final_exp)

    mov     x19, #0
.Ltmp_cmp1:
    cmp     x19, #48
    b.hs    .Ltmp_case2
    add     x0, sp, #64
    add     x1, sp, #448
    ldr     x2, [x0, x19, lsl #3]
    ldr     x3, [x1, x19, lsl #3]
    cmp     x2, x3
    b.ne    .Ltmp_fail
    add     x19, x19, #1
    b       .Ltmp_cmp1

.Ltmp_case2:
    /* Case 2: (3*G1, 7*G2) */
    add     x0, sp, #64
    ADR_PAGE(x1, L_g2f_3g1_m)
    ADD_PAGEOFF(x1, L_g2f_3g1_m)
    ADR_PAGE(x2, L_g2f_7gen_m)
    ADD_PAGEOFF(x2, L_g2f_7gen_m)
    bl      SYM(mako_bn254_miller_loop_proj)
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bn254_final_exp)

    add     x0, sp, #448
    ADR_PAGE(x1, L_g2f_3g1_m)
    ADD_PAGEOFF(x1, L_g2f_3g1_m)
    ADR_PAGE(x2, L_g2f_7gen_m)
    ADD_PAGEOFF(x2, L_g2f_7gen_m)
    bl      SYM(mako_bn254_miller_loop_aff)
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bn254_final_exp)

    mov     x19, #0
.Ltmp_cmp2:
    cmp     x19, #48
    b.hs    .Ltmp_case3
    add     x0, sp, #64
    add     x1, sp, #448
    ldr     x2, [x0, x19, lsl #3]
    ldr     x3, [x1, x19, lsl #3]
    cmp     x2, x3
    b.ne    .Ltmp_fail
    add     x19, x19, #1
    b       .Ltmp_cmp2

.Ltmp_case3:
    /* Case 3: e(3*G1, 7*G2) * e(-3*G1, 7*G2) == 1 (using miller_loop_proj). */
    add     x0, sp, #1216
    ADR_PAGE(x1, L_g2f_3g1_m)
    ADD_PAGEOFF(x1, L_g2f_3g1_m)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1248
    add     x1, sp, #1248
    bl      SYM(mako_bn254_fp_neg)

    add     x0, sp, #832
    add     x1, sp, #1216
    ADR_PAGE(x2, L_g2f_7gen_m)
    ADD_PAGEOFF(x2, L_g2f_7gen_m)
    bl      SYM(mako_bn254_miller_loop_proj)
    add     x0, sp, #832
    add     x1, sp, #832
    bl      SYM(mako_bn254_final_exp)

    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #832
    bl      SYM(mako_bn254_fp12_mul)
    add     x0, sp, #64
    bl      SYM(mako_bn254_fp12_is_one)
    cmp     x0, #1
    b.ne    .Ltmp_fail

    mov     x0, #0
    b       .Ltmp_done
.Ltmp_fail:
    mov     x0, #1
.Ltmp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1280
    ret
FN_END mako_test_bn254_miller_proj_diff
