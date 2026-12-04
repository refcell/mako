/* Differential + aliasing fuzz tests for mako_mont6_mul vs generic mako_mont_mul
 * across BLS12-381 p (381-bit) and max odd 384-bit modulus 2^384 - 1 (n0inv = 1). */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_mont6_max384:
    .quad   0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
    .quad   0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
L_mont6_max384_m1:
    .quad   0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff
    .quad   0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
L_mont6_bls_pm1:
    .quad   0xb9feffffffffaaaa, 0x1eabfffeb153ffff, 0x6730d2a0f6b0f624
    .quad   0x64774b84f38512bf, 0x4b1ba7b6434bacd7, 0x1a0111ea397fe69a

.text

/* Helper: check mako_mont6_mul == mako_mont_mul for (a=x0, b=x1, m=x2, n0inv=x3) + aliasing. */
.p2align 2
L_check_mont6_pair:
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* r6=#48(48), rg=#96(48), a_cp=#144(48), b_cp=#192(48) */
    mov     x19, x0                        /* a */
    mov     x20, x1                        /* b */
    mov     x21, x2                        /* m */
    mov     x22, x3                        /* n0inv */

    /* Reference generic mako_mont_mul */
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, #6
    mov     x5, x22
    bl      SYM(mako_mont_mul)

    /* Fast mako_mont6_mul (disjoint dst) */
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_mont6_mul)

    add     x0, sp, #48
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_eq)
    cmp     x0, #1
    b.ne    .Lcm6_fail

    /* Aliasing test: dst == a */
    ldp     x0, x1, [x19, #0]
    ldp     x2, x3, [x19, #16]
    ldp     x4, x5, [x19, #32]
    stp     x0, x1, [sp, #144]
    stp     x2, x3, [sp, #160]
    stp     x4, x5, [sp, #176]
    add     x0, sp, #144
    add     x1, sp, #144
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_mont6_mul)
    add     x0, sp, #144
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_eq)
    cmp     x0, #1
    b.ne    .Lcm6_fail

    /* Aliasing test: dst == b */
    ldp     x0, x1, [x20, #0]
    ldp     x2, x3, [x20, #16]
    ldp     x4, x5, [x20, #32]
    stp     x0, x1, [sp, #192]
    stp     x2, x3, [sp, #208]
    stp     x4, x5, [sp, #224]
    add     x0, sp, #192
    mov     x1, x19
    add     x2, sp, #192
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_mont6_mul)
    add     x0, sp, #192
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_eq)
    cmp     x0, #1
    b.ne    .Lcm6_fail
    /* Differential + aliasing check for mako_mont6_sqr(dst, a, m, n0inv) vs mako_mont_mul(a, a) */
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, x19
    mov     x3, x21
    mov     x4, #6
    mov     x5, x22
    bl      SYM(mako_mont_mul)
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_mont6_sqr)
    add     x0, sp, #48
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_eq)
    cmp     x0, #1
    b.ne    .Lcm6_fail
    ldp     x0, x1, [x19, #0]
    ldp     x2, x3, [x19, #16]
    ldp     x4, x5, [x19, #32]
    stp     x0, x1, [sp, #144]
    stp     x2, x3, [sp, #160]
    stp     x4, x5, [sp, #176]
    add     x0, sp, #144
    add     x1, sp, #144
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_mont6_sqr)
    add     x0, sp, #144
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_eq)
    cmp     x0, #1
    b.ne    .Lcm6_fail

    mov     x0, #0
    b       .Lcm6_done
.Lcm6_fail:
    mov     x0, #1
.Lcm6_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret

/* i64 mako_test_mont6_differential(void) -> 0 on pass. */
FN_BEGIN mako_test_mont6_differential
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48(32), a=#80(48), b=#128(48) */
    add     x0, sp, #48
    movz    x1, #0x6666
    movk    x1, #0xc105, lsl #16
    bl      SYM(mako_prng_seed)

    /* Edge case 1: (m-1)*(m-1) mod (2^384 - 1) (maximizes carry into t6 & t7!) */
    ADR_PAGE(x0, L_mont6_max384_m1)
    ADD_PAGEOFF(x0, L_mont6_max384_m1)
    mov     x1, x0
    ADR_PAGE(x2, L_mont6_max384)
    ADD_PAGEOFF(x2, L_mont6_max384)
    mov     x3, #1
    bl      L_check_mont6_pair
    cbnz    x0, .Ltm6_fail

    /* Edge case 2: (BLS_P - 1) * (BLS_P - 1) mod BLS_P */
    ADR_PAGE(x0, L_mont6_bls_pm1)
    ADD_PAGEOFF(x0, L_mont6_bls_pm1)
    mov     x1, x0
    ADR_PAGE(x2, SYM(mako_bls_p))
    ADD_PAGEOFF(x2, SYM(mako_bls_p))
    movz    x3, #0xfffd
    movk    x3, #0xfffc, lsl #16
    movk    x3, #0xfffc, lsl #32
    movk    x3, #0x89f3, lsl #48
    bl      L_check_mont6_pair
    cbnz    x0, .Ltm6_fail

    /* 64 seeded fuzz rounds across BLS12-381 p and 2^384 - 1. */
    mov     x19, #64
.Ltm6_loop:
    cbz     x19, .Ltm6_ok
    sub     x19, x19, #1

    mov     x20, #0
.Ltm6_gen:
    cmp     x20, #12
    b.hs    .Ltm6_gen_done
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #80
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltm6_gen
.Ltm6_gen_done:

    /* 1) Full 384-bit modulus 2^384 - 1 (keep a, b < 2^384 - 1 via clearing bit 0 of top) */
    ldr     x0, [sp, #120]
    and     x0, x0, #0xfffffffffffffffe
    str     x0, [sp, #120]
    ldr     x0, [sp, #168]
    and     x0, x0, #0xfffffffffffffffe
    str     x0, [sp, #168]
    add     x0, sp, #80
    add     x1, sp, #128
    ADR_PAGE(x2, L_mont6_max384)
    ADD_PAGEOFF(x2, L_mont6_max384)
    mov     x3, #1
    bl      L_check_mont6_pair
    cbnz    x0, .Ltm6_fail

    /* 2) BLS12-381 p: mask top limb < 0x1000000000000000 < 0x1a01... */
    ldr     x0, [sp, #120]
    and     x0, x0, #0x0fffffffffffffff
    str     x0, [sp, #120]
    ldr     x0, [sp, #168]
    and     x0, x0, #0x0fffffffffffffff
    str     x0, [sp, #168]
    add     x0, sp, #80
    add     x1, sp, #128
    ADR_PAGE(x2, SYM(mako_bls_p))
    ADD_PAGEOFF(x2, SYM(mako_bls_p))
    movz    x3, #0xfffd
    movk    x3, #0xfffc, lsl #16
    movk    x3, #0xfffc, lsl #32
    movk    x3, #0x89f3, lsl #48
    bl      L_check_mont6_pair
    cbnz    x0, .Ltm6_fail

    b       .Ltm6_loop

.Ltm6_ok:
    mov     x0, #0
    b       .Ltm6_done
.Ltm6_fail:
    mov     x0, #1
.Ltm6_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_mont6_differential
