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
