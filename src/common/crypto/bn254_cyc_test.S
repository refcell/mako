/* Differential & alias-safety tests for BN254 cyclotomic/pairing fast paths. */
#include "mako/abi.inc"

.text

/* Helper: L_bn_rand_fp12(x0=dst384, x1=prng32) -> fills 12 canonical Fp limbs (< p). */
L_bn_rand_fp12:
    sub     sp, sp, #48
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x29, sp
    mov     x19, x0
    mov     x20, x1
    mov     x21, #0
.Lbrf_fp:
    cmp     x21, #12
    b.hs    .Lbrf_done
    mov     x22, #0
.Lbrf_limb:
    cmp     x22, #4
    b.hs    .Lbrf_next
    mov     x0, x20
    bl      SYM(mako_prng_next)
    cmp     x22, #3
    b.ne    .Lbrf_st
    and     x0, x0, #0x1fffffffffffffff
.Lbrf_st:
    lsl     x1, x21, #5
    add     x1, x1, x22, lsl #3
    str     x0, [x19, x1]
    add     x22, x22, #1
    b       .Lbrf_limb
.Lbrf_next:
    add     x21, x21, #1
    b       .Lbrf_fp
.Lbrf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #48
    ret

/* Helper: L_bn_memeq(x0=a, x1=b, x2=nbytes_mult8) -> x0=1 if equal, 0 otherwise. */
L_bn_memeq:
    mov     x3, #0
    mov     x4, #0
.Lbme_lp:
    cmp     x3, x2
    b.hs    .Lbme_dn
    ldr     x5, [x0, x3]
    ldr     x6, [x1, x3]
    eor     x5, x5, x6
    orr     x4, x4, x5
    add     x3, x3, #8
    b       .Lbme_lp
.Lbme_dn:
    cmp     x4, #0
    cset    x0, eq
    ret

/* Helper: L_bn_zero(x0=dst, x1=nbytes_mult8) */
L_bn_zero:
    mov     x2, #0
.Lbz_lp:
    cmp     x2, x1
    b.hs    .Lbz_dn
    str     xzr, [x0, x2]
    add     x2, x2, #8
    b       .Lbz_lp
.Lbz_dn:
    ret

/* Test: seeded differential & alias-safety checks across all bn254_cyc routines:
 *   1. fp6_mul_karatsuba invertibility + fp6_mul_by_01 vs fp6_mul_karatsuba (out & alias)
 *   2. fp12_sqr_complex vs fp12_mul(a, a) (out & alias)
 *   3. fp12_frob_p2 vs 2x fp12_frob_p (out & alias)
 *   4. fp12_frob_p3 vs 3x fp12_frob_p (out & alias)
 *   5. fp12_cyclotomic_sqr vs fp12_mul(m, m) on final_exp_easy(a) (out & alias)
 *   6. fp12_pow_u_cyc vs fp12_pow_u on final_exp_easy(a) (out & alias)
 *   7. fp12_mul_by_034 vs fp12_mul on sparse (b0,0,0,b3,b4,0) (out & alias)
 */
FN_BEGIN mako_test_bn254_cyc_differential
    sub     sp, sp, #2432
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    mov     x29, sp
    /* prng=#32(32), a=#64(384), b=#448(384), m=#832(384),
     * r1=#1216(384), r2=#1600(384), tmp=#1984(384) */

    add     x0, sp, #32
    movz    x1, #0xc4c1
    movk    x1, #0x0254, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #8
.Lbnc_round:
    cbz     x19, .Lbnc_pass
    sub     x19, x19, #1

    add     x0, sp, #64
    add     x1, sp, #32
    bl      L_bn_rand_fp12
    add     x0, sp, #448
    add     x1, sp, #32
    bl      L_bn_rand_fp12

    /* 1a. fp6_mul_karatsuba(a0, fp6_inv(a0)) == 1 in Fp6 (c0=(R,0), c1=0, c2=0) */
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp6_inv)
    add     x0, sp, #1600
    add     x1, sp, #64
    add     x2, sp, #1216
    bl      SYM(mako_bn254_fp6_mul_karatsuba)
    add     x0, sp, #1984
    mov     x1, #192
    bl      L_bn_zero
    mov     x0, #1
    str     x0, [sp, #1984]
    add     x0, sp, #1984
    add     x1, sp, #1984
    bl      SYM(mako_bn254_fp_to_mont)
    add     x0, sp, #1600
    add     x1, sp, #1984
    mov     x2, #192
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 1b. fp6_mul_by_01(a0, b0, b1) == fp6_mul_karatsuba(a0, (b0, b1, 0)) + alias */
    add     x0, sp, #1984
    add     x1, sp, #448
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #(1984 + 128)
    mov     x1, #64
    bl      L_bn_zero
    add     x0, sp, #1216
    add     x1, sp, #64
    add     x2, sp, #1984
    add     x3, sp, #(1984 + 64)
    bl      SYM(mako_bn254_fp6_mul_by_01)
    add     x0, sp, #1600
    add     x1, sp, #64
    add     x2, sp, #1984
    bl      SYM(mako_bn254_fp6_mul_karatsuba)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #192
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #64
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    add     x2, sp, #1984
    add     x3, sp, #(1984 + 64)
    bl      SYM(mako_bn254_fp6_mul_by_01)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #192
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 2. fp12_sqr_complex(a) == fp12_mul(a, a) (out-of-place and alias dst == a) */
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp12_sqr_complex)
    add     x0, sp, #1600
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp12_mul)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #64
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bn254_fp12_sqr_complex)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 3. fp12_frob_p2(a) == frob_p(frob_p(a)) (out & alias) */
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp12_frob_p2)
    add     x0, sp, #1984
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp12_frob_p)
    add     x0, sp, #1600
    add     x1, sp, #1984
    bl      SYM(mako_bn254_fp12_frob_p)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #64
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bn254_fp12_frob_p2)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 4. fp12_frob_p3(a) == frob_p(frob_p2(a)) (out & alias) */
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp12_frob_p3)
    add     x0, sp, #1600
    add     x1, sp, #1600
    bl      SYM(mako_bn254_fp12_frob_p)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #64
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bn254_fp12_frob_p3)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 5. Project a into G_{Phi_6}: m = final_exp_easy(a).
     *    Check cyclotomic_sqr(m) == fp12_mul(m, m) (out & alias). */
    add     x0, sp, #832
    add     x1, sp, #64
    bl      SYM(mako_bn254_final_exp_easy)
    add     x0, sp, #1216
    add     x1, sp, #832
    bl      SYM(mako_bn254_fp12_cyclotomic_sqr)
    add     x0, sp, #1600
    add     x1, sp, #832
    add     x2, sp, #832
    bl      SYM(mako_bn254_fp12_mul)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #832
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bn254_fp12_cyclotomic_sqr)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 6. fp12_pow_u_cyc(m) == fp12_pow_u(m) (out & alias) */
    add     x0, sp, #1216
    add     x1, sp, #832
    bl      SYM(mako_bn254_fp12_pow_u_cyc)
    add     x0, sp, #1600
    add     x1, sp, #832
    bl      SYM(mako_bn254_fp12_pow_u)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #832
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bn254_fp12_pow_u_cyc)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    /* 7. fp12_mul_by_034(a, sparse) == fp12_mul(a, sparse) (out & alias) */
    add     x0, sp, #1984
    add     x1, sp, #448
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    /* Zero c00.c1(@32), c01(@64), c02(@128), c12(@320) for real-c00 sparse (0,3,4). */
    add     x0, sp, #(1984 + 32)
    mov     x1, #160
    bl      L_bn_zero
    add     x0, sp, #(1984 + 320)
    mov     x1, #64
    bl      L_bn_zero

    add     x0, sp, #1216
    add     x1, sp, #64
    add     x2, sp, #1984
    bl      SYM(mako_bn254_fp12_mul_by_034)
    add     x0, sp, #1600
    add     x1, sp, #64
    add     x2, sp, #1984
    bl      SYM(mako_bn254_fp12_mul)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    add     x0, sp, #1216
    add     x1, sp, #64
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1216
    add     x1, sp, #1216
    add     x2, sp, #1984
    bl      SYM(mako_bn254_fp12_mul_by_034)
    add     x0, sp, #1216
    add     x1, sp, #1600
    mov     x2, #384
    bl      L_bn_memeq
    cbz     x0, .Lbnc_fail

    b       .Lbnc_round

.Lbnc_pass:
    mov     x0, #0
    b       .Lbnc_ret
.Lbnc_fail:
    mov     x0, #1
.Lbnc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2432
    ret
FN_END mako_test_bn254_cyc_differential
