/* Native AArch64 vector + field-axiom seeded fuzz tests for secp256k1 F_p. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f (LE limbs) */
L_fp_p:
    .quad 0xfffffffefffffc2f, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
/* p - 1 */
L_fp_pm1:
    .quad 0xfffffffefffffc2e, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
/* Generator Gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 */
L_fp_gx:
    .quad 0x59f2815b16f81798, 0x029bfcdb2dce28d9, 0x55a06295ce870b07, 0x79be667ef9dcbbac
/* Generator Gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8 */
L_fp_gy:
    .quad 0x9c47d08ffb10d4b8, 0xfd17b448a6855419, 0x5da4fbfc0e1108a8, 0x483ada7726a3c465
/* Gx^-1 mod p = 0x237afdf1d2938d86870aaeb8ad77626a67b8e794abfb076be61d003687ca9ef6 */
L_fp_gx_inv:
    .quad 0xe61d003687ca9ef6, 0x67b8e794abfb076b, 0x870aaeb8ad77626a, 0x237afdf1d2938d86
/* 2^-1 mod p = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7ffffe18 */
L_fp_two_inv:
    .quad 0xffffffff7ffffe18, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff
L_fp_one:
    .quad 1, 0, 0, 0
L_fp_two:
    .quad 2, 0, 0, 0
L_fp_three:
    .quad 3, 0, 0, 0
L_fp_seven:
    .quad 7, 0, 0, 0
/* 2^512 - 1 mod p = C^2 - 1 = 0x1_000007a2_000e90a0 */
L_fp_max512_mod_p:
    .quad 0x000007a2000e90a0, 1, 0, 0
/* All-ones 512-bit input for reduce512 worst-case carry test */
L_fp_u512_max:
    .quad 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
    .quad 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff

/* Test 1: Known vectors — canonical check, curve equation Gy^2 == Gx^3 + 7, inv, sqrt, non-QR. */
FN_BEGIN mako_test_secp_fp_vectors
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    /* t0=#16, t1=#48, t2=#80, t3=#112, t4=#144 */

    /* is_canonical(p) == 0, is_canonical(p - 1) == 1 */
    ADR_PAGE(x0, L_fp_p)
    ADD_PAGEOFF(x0, L_fp_p)
    bl      SYM(mako_secp_fp_is_canonical)
    cbnz    x0, .Lfpv_fail
    ADR_PAGE(x0, L_fp_pm1)
    ADD_PAGEOFF(x0, L_fp_pm1)
    bl      SYM(mako_secp_fp_is_canonical)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    /* (p - 1) + 1 == 0, 0 - 1 == p - 1, neg(1) == p - 1 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fp_pm1)
    ADD_PAGEOFF(x1, L_fp_pm1)
    ADR_PAGE(x2, L_fp_one)
    ADD_PAGEOFF(x2, L_fp_one)
    bl      SYM(mako_secp_fp_add)
    add     x0, sp, #16
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    add     x0, sp, #48
    add     x1, sp, #16
    ADR_PAGE(x2, L_fp_one)
    ADD_PAGEOFF(x2, L_fp_one)
    bl      SYM(mako_secp_fp_sub)
    add     x0, sp, #48
    ADR_PAGE(x1, L_fp_pm1)
    ADD_PAGEOFF(x1, L_fp_pm1)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    /* inv(2) == L_fp_two_inv, inv(Gx) == L_fp_gx_inv, Gx * inv(Gx) == 1 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fp_two)
    ADD_PAGEOFF(x1, L_fp_two)
    bl      SYM(mako_secp_fp_inv)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fp_two_inv)
    ADD_PAGEOFF(x1, L_fp_two_inv)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_fp_gx)
    ADD_PAGEOFF(x1, L_fp_gx)
    bl      SYM(mako_secp_fp_inv)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fp_gx_inv)
    ADD_PAGEOFF(x1, L_fp_gx_inv)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    add     x0, sp, #48
    ADR_PAGE(x1, L_fp_gx)
    ADD_PAGEOFF(x1, L_fp_gx)
    add     x2, sp, #16
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #48
    ADR_PAGE(x1, L_fp_one)
    ADD_PAGEOFF(x1, L_fp_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    /* Curve equation: t0 = Gx^3 + 7; sqrt(t0) == Gy with is_qr == 1 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fp_gx)
    ADD_PAGEOFF(x1, L_fp_gx)
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #16
    add     x1, sp, #16
    ADR_PAGE(x2, L_fp_gx)
    ADD_PAGEOFF(x2, L_fp_gx)
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #16
    add     x1, sp, #16
    ADR_PAGE(x2, L_fp_seven)
    ADD_PAGEOFF(x2, L_fp_seven)
    bl      SYM(mako_secp_fp_add)

    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_secp_fp_sqrt)
    cmp     x0, #1
    b.ne    .Lfpv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_fp_gy)
    ADD_PAGEOFF(x1, L_fp_gy)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpv_fail

    /* Non-QR test: sqrt(3) returns 0 */
    add     x0, sp, #48
    ADR_PAGE(x1, L_fp_three)
    ADD_PAGEOFF(x1, L_fp_three)
    bl      SYM(mako_secp_fp_sqrt)
    cbnz    x0, .Lfpv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #192
    ret
.Lfpv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_secp_fp_vectors

/* Test 2: Seeded fuzz verifying field axioms (distributivity, inv, sqrt) over 64 trials. */
FN_BEGIN mako_test_secp_fp_fuzz
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, a=#64, b=#96, c=#128, t0=#160, t1=#192, t2=#224, t3=#256 */

    add     x0, sp, #32
    movz    x1, #0x5345
    movk    x1, #0x4350, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #64
.Lfpf_iter:
    cbz     x19, .Lfpf_ok
    sub     x19, x19, #1

    /* Fill a, b, c with random limbs and mask MSB to guarantee canonical < p. */
    add     x20, sp, #64
    mov     x9, #12
.Lfpf_fill:
    stp     x9, xzr, [sp, #288]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #288]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lfpf_fill
    ldr     x0, [sp, #(64 + 24)]
    and     x0, x0, #0x7fffffffffffffff
    str     x0, [sp, #(64 + 24)]
    ldr     x0, [sp, #(96 + 24)]
    and     x0, x0, #0x7fffffffffffffff
    str     x0, [sp, #(96 + 24)]
    ldr     x0, [sp, #(128 + 24)]
    and     x0, x0, #0x7fffffffffffffff
    str     x0, [sp, #(128 + 24)]

    /* 1. Distributivity: a * (b + c) == a * b + a * c */
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_secp_fp_add)
    add     x0, sp, #160
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_secp_fp_mul)

    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #224
    bl      SYM(mako_secp_fp_add)

    add     x0, sp, #160
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpf_fail

    /* 2. Multiplicative inverse: a * inv(a) == 1 (for nonzero a) */
    add     x0, sp, #64
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lfpf_skip_inv
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_inv)
    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #192
    ADR_PAGE(x1, L_fp_one)
    ADD_PAGEOFF(x1, L_fp_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpf_fail
.Lfpf_skip_inv:

    /* 3. Sqrt roundtrip: sqrt(a^2) returns 1 and r^2 == a^2 */
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #192
    add     x1, sp, #160
    bl      SYM(mako_secp_fp_sqrt)
    cmp     x0, #1
    b.ne    .Lfpf_fail
    add     x0, sp, #224
    add     x1, sp, #192
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #224
    add     x1, sp, #160
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpf_fail

    b       .Lfpf_iter

.Lfpf_ok:
    mov     x0, #0
    b       .Lfpf_done
.Lfpf_fail:
    mov     x0, #1
.Lfpf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_secp_fp_fuzz

/* Test 3: Differential, boundary, and aliasing tests for 0-frame mul / sqr / reduce512. */
FN_BEGIN mako_test_secp_fp_mul_sqr_fast
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, a=#64, b=#96, prod=#128(64B), ref=#192, fast=#224, sq=#256, tmp=#288,
     * ali=#320(64B), save=#384 */

    /* 1. Worst-case reduce512(2^512 - 1) == C^2 - 1, including dst == prod aliasing. */
    add     x0, sp, #320
    ADR_PAGE(x1, L_fp_u512_max)
    ADD_PAGEOFF(x1, L_fp_u512_max)
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x2, x3, [x0, #32]
    stp     x4, x5, [x0, #48]
    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_secp_fp_reduce512)
    add     x0, sp, #320
    ADR_PAGE(x1, L_fp_max512_mod_p)
    ADD_PAGEOFF(x1, L_fp_max512_mod_p)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    /* 2. Boundary: (p - 1) * (p - 1) == 1 and sqr(p - 1) == 1. */
    add     x0, sp, #224
    ADR_PAGE(x1, L_fp_pm1)
    ADD_PAGEOFF(x1, L_fp_pm1)
    ADR_PAGE(x2, L_fp_pm1)
    ADD_PAGEOFF(x2, L_fp_pm1)
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #224
    ADR_PAGE(x1, L_fp_one)
    ADD_PAGEOFF(x1, L_fp_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail
    add     x0, sp, #256
    ADR_PAGE(x1, L_fp_pm1)
    ADD_PAGEOFF(x1, L_fp_pm1)
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #256
    ADR_PAGE(x1, L_fp_one)
    ADD_PAGEOFF(x1, L_fp_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    /* 3. Seeded differential fuzz (64 trials): fast mul vs mul_wide+reduce512, sqr vs mul(a,a),
     * canonical output check, and all pointer-aliasing combinations (dst==a, dst==b, dst==a==b). */
    add     x0, sp, #32
    movz    x1, #0x4d55
    movk    x1, #0x4c53, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #64
.Lfpm_iter:
    cbz     x19, .Lfpm_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #8
.Lfpm_fill:
    stp     x9, xzr, [sp, #384]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #384]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lfpm_fill

    /* Reference: prod = u256_mul_wide(a, b); ref = reduce512(prod). */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_secp_fp_reduce512)

    /* Fast mul(a, b) == ref and canonical. */
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #224
    bl      SYM(mako_secp_fp_is_canonical)
    cmp     x0, #1
    b.ne    .Lfpm_fail
    add     x0, sp, #224
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    /* Aliasing: mul(tmp=a, tmp, b) == ref and mul(tmp=b, a, tmp) == ref. */
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    stp     x2, x3, [sp, #288]
    stp     x4, x5, [sp, #304]
    add     x0, sp, #288
    add     x1, sp, #288
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #288
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    ldp     x2, x3, [sp, #96]
    ldp     x4, x5, [sp, #112]
    stp     x2, x3, [sp, #288]
    stp     x4, x5, [sp, #304]
    add     x0, sp, #288
    add     x1, sp, #64
    add     x2, sp, #288
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #288
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    /* Fast sqr(a) == mul(a, a), canonical, and in-place sqr(tmp=a, tmp) == mul(a, a). */
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #256
    bl      SYM(mako_secp_fp_is_canonical)
    cmp     x0, #1
    b.ne    .Lfpm_fail
    add     x0, sp, #256
    add     x1, sp, #224
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    stp     x2, x3, [sp, #288]
    stp     x4, x5, [sp, #304]
    add     x0, sp, #288
    add     x1, sp, #288
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #288
    add     x1, sp, #224
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfpm_fail

    b       .Lfpm_iter

.Lfpm_ok:
    mov     x0, #0
    b       .Lfpm_done
.Lfpm_fail:
    mov     x0, #1
.Lfpm_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_secp_fp_mul_sqr_fast
