/* Differential & alias-safety tests for BLS12-381 cyclotomic/pairing fast paths. */
#include "mako/abi.inc"

.text

/* Helper: L_bls_rand_fp12(x0=dst576, x1=prng32) -> fills 12 canonical BlsFp (< p). */
L_bls_rand_fp12:
    sub     sp, sp, #48
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x29, sp
    mov     x19, x0
    mov     x20, x1
    mov     x21, #0
.Lblrf_fp:
    cmp     x21, #12
    b.hs    .Lblrf_done
    mov     x22, #0
.Lblrf_limb:
    cmp     x22, #6
    b.hs    .Lblrf_next
    mov     x0, x20
    bl      SYM(mako_prng_next)
    cmp     x22, #5
    b.ne    .Lblrf_st
    and     x0, x0, #0x0fffffffffffffff
.Lblrf_st:
    mov     x2, #48
    mul     x1, x21, x2
    add     x1, x1, x22, lsl #3
    str     x0, [x19, x1]
    add     x22, x22, #1
    b       .Lblrf_limb
.Lblrf_next:
    add     x21, x21, #1
    b       .Lblrf_fp
.Lblrf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #48
    ret

/* Helper: L_bls_memeq(x0=a, x1=b, x2=nbytes_mult8) -> x0=1 if equal, 0 otherwise. */
L_bls_memeq:
    mov     x3, #0
    mov     x4, #0
.Lblme_lp:
    cmp     x3, x2
    b.hs    .Lblme_dn
    ldr     x5, [x0, x3]
    ldr     x6, [x1, x3]
    eor     x5, x5, x6
    orr     x4, x4, x5
    add     x3, x3, #8
    b       .Lblme_lp
.Lblme_dn:
    cmp     x4, #0
    cset    x0, eq
    ret

/* Helper: L_bls_zero(x0=dst, x1=nbytes_mult8) */
L_bls_zero:
    mov     x2, #0
.Lblz_lp:
    cmp     x2, x1
    b.hs    .Lblz_dn
    str     xzr, [x0, x2]
    add     x2, x2, #8
    b       .Lblz_lp
.Lblz_dn:
    ret

/* Test: seeded differential & alias-safety checks across all bls12_381_cyc routines:
 *   1. fp6_mul_by_01 vs fp6_mul(a0, (b0, b1, 0)) (out & alias)
 *   2. fp6_mul_by_1  vs fp6_mul(a0, (0, b1, 0))  (out & alias)
 *   3. fp12_sqr_complex vs fp12_mul(a, a) (out & alias)
 *   4. fp12_frob_p2 vs 2x fp12_frob (out & alias)
 *   5. fp12_cyclotomic_sqr vs fp12_mul(m, m) on final_exp_easy(a) (out & alias)
 *   6. fp12_mul_by_014 vs fp12_mul on sparse (b0, b1, 0, 0, b4, 0) (out & alias)
 */
FN_BEGIN mako_test_bls12_381_cyc_differential
    sub     sp, sp, #3584
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    mov     x29, sp
    /* prng=#32(32), a=#64(576), b=#640(576), m=#1216(576),
     * r1=#1792(576), r2=#2368(576), tmp=#2944(576) */

    add     x0, sp, #32
    movz    x1, #0xc4c1
    movk    x1, #0x0381, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #6
.Lblc_round:
    cbz     x19, .Lblc_pass
    sub     x19, x19, #1

    add     x0, sp, #64
    add     x1, sp, #32
    bl      L_bls_rand_fp12
    add     x0, sp, #640
    add     x1, sp, #32
    bl      L_bls_rand_fp12

    /* 1. fp6_mul_by_01(a0, b0, b1) == fp6_mul(a0, (b0, b1, 0)) (out & alias) */
    add     x0, sp, #2944
    add     x1, sp, #640
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #(2944 + 192)
    mov     x1, #96
    bl      L_bls_zero

    add     x0, sp, #1792
    add     x1, sp, #64
    add     x2, sp, #2944
    add     x3, sp, #(2944 + 96)
    bl      SYM(mako_bls_fp6_mul_by_01)
    add     x0, sp, #2368
    add     x1, sp, #64
    add     x2, sp, #2944
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #288
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    add     x0, sp, #1792
    add     x1, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1792
    add     x1, sp, #1792
    add     x2, sp, #2944
    add     x3, sp, #(2944 + 96)
    bl      SYM(mako_bls_fp6_mul_by_01)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #288
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    /* 2. fp6_mul_by_1(a0, b1) == fp6_mul(a0, (0, b1, 0)) (out & alias) */
    add     x0, sp, #2944
    mov     x1, #96
    bl      L_bls_zero
    add     x0, sp, #1792
    add     x1, sp, #64
    add     x2, sp, #(2944 + 96)
    bl      SYM(mako_bls_fp6_mul_by_1)
    add     x0, sp, #2368
    add     x1, sp, #64
    add     x2, sp, #2944
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #288
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    add     x0, sp, #1792
    add     x1, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1792
    add     x1, sp, #1792
    add     x2, sp, #(2944 + 96)
    bl      SYM(mako_bls_fp6_mul_by_1)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #288
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    /* 3. fp12_sqr_complex(a) == fp12_mul(a, a) (out & alias) */
    add     x0, sp, #1792
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_sqr_complex)
    add     x0, sp, #2368
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_bls_fp12_mul)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    add     x0, sp, #1792
    add     x1, sp, #64
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1792
    add     x1, sp, #1792
    bl      SYM(mako_bls_fp12_sqr_complex)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    /* 4. fp12_frob_p2(a) == fp12_frob(fp12_frob(a)) (out & alias) */
    add     x0, sp, #1792
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_frob_p2)
    add     x0, sp, #2944
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_frob)
    add     x0, sp, #2368
    add     x1, sp, #2944
    bl      SYM(mako_bls_fp12_frob)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    add     x0, sp, #1792
    add     x1, sp, #64
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1792
    add     x1, sp, #1792
    bl      SYM(mako_bls_fp12_frob_p2)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    /* 5. m = final_exp_easy(a): cyclotomic_sqr(m) == fp12_mul(m, m) (out & alias) */
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bls_final_exp_easy)
    add     x0, sp, #1792
    add     x1, sp, #1216
    bl      SYM(mako_bls_fp12_cyclotomic_sqr)
    add     x0, sp, #2368
    add     x1, sp, #1216
    add     x2, sp, #1216
    bl      SYM(mako_bls_fp12_mul)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    add     x0, sp, #1792
    add     x1, sp, #1216
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1792
    add     x1, sp, #1792
    bl      SYM(mako_bls_fp12_cyclotomic_sqr)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    /* 6. fp12_mul_by_014(a, sparse) == fp12_mul(a, sparse) (out & alias) */
    add     x0, sp, #2944
    add     x1, sp, #640
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)
    /* Zero slots c02(@192), c10(@288), c12(@480) to make sparse (0, 1, 4). */
    add     x0, sp, #(2944 + 192)
    mov     x1, #192
    bl      L_bls_zero
    add     x0, sp, #(2944 + 480)
    mov     x1, #96
    bl      L_bls_zero

    add     x0, sp, #1792
    add     x1, sp, #64
    add     x2, sp, #2944
    bl      SYM(mako_bls_fp12_mul_by_014)
    add     x0, sp, #2368
    add     x1, sp, #64
    add     x2, sp, #2944
    bl      SYM(mako_bls_fp12_mul)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    add     x0, sp, #1792
    add     x1, sp, #64
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1792
    add     x1, sp, #1792
    add     x2, sp, #2944
    bl      SYM(mako_bls_fp12_mul_by_014)
    add     x0, sp, #1792
    add     x1, sp, #2368
    mov     x2, #576
    bl      L_bls_memeq
    cbz     x0, .Lblc_fail

    b       .Lblc_round

.Lblc_pass:
    mov     x0, #0
    b       .Lblc_ret
.Lblc_fail:
    mov     x0, #1
.Lblc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #3584
    ret
FN_END mako_test_bls12_381_cyc_differential
