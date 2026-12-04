/* Differential + aliasing fuzz tests for mako_mont4_mul vs generic mako_mont_mul
 * across BN254 p, NIST P-256 p (256-bit top bit set, n0inv=1), and P-256 n. */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

/* Helper: check mako_mont4_mul == mako_mont_mul for (a=x0, b=x1, m=x2, n0inv=x3) + aliasing. */
.p2align 2
L_check_mont4_pair:
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* r4=#48(32), rg=#80(32), a_cp=#112(32), b_cp=#144(32) */
    mov     x19, x0                        /* a */
    mov     x20, x1                        /* b */
    mov     x21, x2                        /* m */
    mov     x22, x3                        /* n0inv */

    /* Reference generic mako_mont_mul */
    add     x0, sp, #80
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, #4
    mov     x5, x22
    bl      SYM(mako_mont_mul)

    /* Fast mako_mont4_mul (disjoint dst) */
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_mont4_mul)

    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lcm4_fail

    /* Aliasing test: dst == a */
    ldp     x0, x1, [x19, #0]
    ldp     x2, x3, [x19, #16]
    stp     x0, x1, [sp, #112]
    stp     x2, x3, [sp, #128]
    add     x0, sp, #112
    add     x1, sp, #112
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_mont4_mul)
    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lcm4_fail

    /* Aliasing test: dst == b */
    ldp     x0, x1, [x20, #0]
    ldp     x2, x3, [x20, #16]
    stp     x0, x1, [sp, #144]
    stp     x2, x3, [sp, #160]
    add     x0, sp, #144
    mov     x1, x19
    add     x2, sp, #144
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_mont4_mul)
    add     x0, sp, #144
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lcm4_fail
    /* Differential + aliasing check for mako_mont4_sqr(dst, a, m, n0inv) vs mako_mont_mul(a, a) */
    add     x0, sp, #80
    mov     x1, x19
    mov     x2, x19
    mov     x3, x21
    mov     x4, #4
    mov     x5, x22
    bl      SYM(mako_mont_mul)
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_mont4_sqr)
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lcm4_fail
    ldp     x0, x1, [x19, #0]
    ldp     x2, x3, [x19, #16]
    stp     x0, x1, [sp, #112]
    stp     x2, x3, [sp, #128]
    add     x0, sp, #112
    add     x1, sp, #112
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_mont4_sqr)
    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lcm4_fail

    mov     x0, #0
    b       .Lcm4_done
.Lcm4_fail:
    mov     x0, #1
.Lcm4_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret

/* i64 mako_test_mont4_differential(void) -> 0 on pass. */
FN_BEGIN mako_test_mont4_differential
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48(32), a=#80(32), b=#112(32), pm1=#144(32) */
    add     x0, sp, #48
    movz    x1, #0x4444
    movk    x1, #0xc105, lsl #16
    bl      SYM(mako_prng_seed)

    /* Edge case: (p - 1) * (p - 1) mod p on P-256 p (maximizes carry into t4 and t5!) */
    add     x0, sp, #144
    ADR_PAGE(x1, SYM(mako_p256_p))
    ADD_PAGEOFF(x1, SYM(mako_p256_p))
    ADR_PAGE(x2, SYM(mako_p256_one))
    ADD_PAGEOFF(x2, SYM(mako_p256_one))
    bl      SYM(mako_u256_sub)
    add     x0, sp, #144
    add     x1, sp, #144
    ADR_PAGE(x2, SYM(mako_p256_p))
    ADD_PAGEOFF(x2, SYM(mako_p256_p))
    mov     x3, #1
    bl      L_check_mont4_pair
    cbnz    x0, .Ltm4_fail

    /* Edge case: (n - 1) * (n - 1) mod n on P-256 n */
    add     x0, sp, #144
    ADR_PAGE(x1, SYM(mako_p256_n))
    ADD_PAGEOFF(x1, SYM(mako_p256_n))
    ADR_PAGE(x2, SYM(mako_p256_one))
    ADD_PAGEOFF(x2, SYM(mako_p256_one))
    bl      SYM(mako_u256_sub)
    add     x0, sp, #144
    add     x1, sp, #144
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    movz    x3, #0xbc4f
    movk    x3, #0xee00, lsl #16
    movk    x3, #0xc8aa, lsl #32
    movk    x3, #0xccd1, lsl #48
    bl      L_check_mont4_pair
    cbnz    x0, .Ltm4_fail

    /* 64 seeded fuzz rounds across BN254 p, P-256 p, and P-256 n. */
    mov     x19, #64
.Ltm4_loop:
    cbz     x19, .Ltm4_ok
    sub     x19, x19, #1

    mov     x20, #0
.Ltm4_gen:
    cmp     x20, #8
    b.hs    .Ltm4_gen_done
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #80
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltm4_gen
.Ltm4_gen_done:

    /* Keep top word < 0x2000000000000000 so a, b < BN254_P < P256_N < P256_P. */
    ldr     x0, [sp, #104]
    and     x0, x0, #0x1fffffffffffffff
    str     x0, [sp, #104]
    ldr     x0, [sp, #136]
    and     x0, x0, #0x1fffffffffffffff
    str     x0, [sp, #136]

    /* 1) BN254 p */
    add     x0, sp, #80
    add     x1, sp, #112
    ADR_PAGE(x2, SYM(mako_bn254_p))
    ADD_PAGEOFF(x2, SYM(mako_bn254_p))
    movz    x3, #0x6389
    movk    x3, #0xe486, lsl #16
    movk    x3, #0x0782, lsl #32
    movk    x3, #0x87d2, lsl #48
    bl      L_check_mont4_pair
    cbnz    x0, .Ltm4_fail

    /* 2) P-256 p */
    add     x0, sp, #80
    add     x1, sp, #112
    ADR_PAGE(x2, SYM(mako_p256_p))
    ADD_PAGEOFF(x2, SYM(mako_p256_p))
    mov     x3, #1
    bl      L_check_mont4_pair
    cbnz    x0, .Ltm4_fail

    /* 3) P-256 n */
    add     x0, sp, #80
    add     x1, sp, #112
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    movz    x3, #0xbc4f
    movk    x3, #0xee00, lsl #16
    movk    x3, #0xc8aa, lsl #32
    movk    x3, #0xccd1, lsl #48
    bl      L_check_mont4_pair
    cbnz    x0, .Ltm4_fail

    b       .Ltm4_loop

.Ltm4_ok:
    mov     x0, #0
    b       .Ltm4_done
.Ltm4_fail:
    mov     x0, #1
.Ltm4_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_mont4_differential
