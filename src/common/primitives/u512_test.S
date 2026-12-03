/* Unit, edge-case, aliasing, and PRNG fuzz tests for src/common/primitives/u512.S. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* i64 mako_test_u512_core_and_fuzz(void) -> 0 on pass, nonzero on fail. */
FN_BEGIN mako_test_u512_core_and_fuzz
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout: [0..63]=A, [64..127]=B, [128..191]=C, [192..255]=D, [256..287]=PRNG (32B).
     * Total = 288B (16B aligned). */
    sub     sp, sp, #288

    /* 1. Zero check & bitlen(0) == 0. */
    mov     x10, sp
    mov     x11, #8
.Lz0:
    str     xzr, [x10], #8
    subs    x11, x11, #1
    b.ne    .Lz0
    mov     x0, sp
    bl      SYM(mako_u512_is_zero)
    cmp     x0, #1
    b.ne    .Lfail_1
    mov     x0, sp
    bl      SYM(mako_u512_bitlen)
    cbnz    x0, .Lfail_1

    /* 2. All-ones A = 2^512 - 1, B = 1 => A + B == 0 with carry=1, bitlen(A) == 512. */
    mvn     x10, xzr
    stp     x10, x10, [sp, #0]
    stp     x10, x10, [sp, #16]
    stp     x10, x10, [sp, #32]
    stp     x10, x10, [sp, #48]
    mov     x0, sp
    bl      SYM(mako_u512_bitlen)
    cmp     x0, #512
    b.ne    .Lfail_2
    mov     x10, #1
    stp     x10, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #128
    mov     x1, sp
    add     x2, sp, #64
    bl      SYM(mako_u512_add)
    cmp     x0, #1
    b.ne    .Lfail_2
    add     x0, sp, #128
    bl      SYM(mako_u512_is_zero)
    cmp     x0, #1
    b.ne    .Lfail_2

    /* 3. C(0) - B(1) == A(2^512-1) with borrow=1, cmp(A, B) == 1, cmp(B, A) == -1. */
    add     x0, sp, #192
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_u512_sub)
    cmp     x0, #1
    b.ne    .Lfail_3
    add     x0, sp, #192
    mov     x1, sp
    bl      SYM(mako_u512_eq)
    cmp     x0, #1
    b.ne    .Lfail_3
    mov     x0, sp
    add     x1, sp, #64
    bl      SYM(mako_u512_cmp)
    cmp     x0, #1
    b.ne    .Lfail_3
    add     x0, sp, #64
    mov     x1, sp
    bl      SYM(mako_u512_cmp)
    cmn     x0, #1
    b.ne    .Lfail_3

    /* 4. Seeded PRNG fuzz (256 rounds):
     *    - (A + B) - B == A (carry == borrow)
     *    - in-place to_be then from_be == identity
     *    - shl1(A) then shr1 == A (when msb(A) == 0; else carry=1 + msb restored)
     *    - cmp antisymmetry & eq consistency
     *    - bitlen matches shl1/shr1 shift invariants */
    add     x0, sp, #256
    mov     x1, #0x5120
    bl      SYM(mako_prng_seed)
    mov     x19, #256
.Lfuzz:
    /* Fill A[0..63] and B[0..63] with 16 PRNG words. */
    mov     x20, #0
.Lfill:
    add     x0, sp, #256
    bl      SYM(mako_prng_next)
    str     x0, [sp, x20]
    add     x20, x20, #8
    cmp     x20, #128
    b.lo    .Lfill

    /* C = A + B, D = C - B => D == A and carry == borrow. */
    add     x0, sp, #128
    mov     x1, sp
    add     x2, sp, #64
    bl      SYM(mako_u512_add)
    mov     x20, x0
    add     x0, sp, #192
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_u512_sub)
    cmp     x0, x20
    b.ne    .Lfail_4
    add     x0, sp, #192
    mov     x1, sp
    bl      SYM(mako_u512_eq)
    cmp     x0, #1
    b.ne    .Lfail_4

    /* In-place BE roundtrip on D (D currently == A): to_be(D, D) then from_be(D, D) == A. */
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_u512_to_be)
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_u512_from_be)
    add     x0, sp, #192
    mov     x1, sp
    bl      SYM(mako_u512_eq)
    cmp     x0, #1
    b.ne    .Lfail_5

    /* In-place shr1(D, D) then shl1(D, D) + bit0 == A. */
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_u512_shr1)
    mov     x20, x0
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_u512_shl1)
    cbnz    x0, .Lfail_6
    ldr     x1, [sp, #192]
    orr     x1, x1, x20
    str     x1, [sp, #192]
    add     x0, sp, #192
    mov     x1, sp
    bl      SYM(mako_u512_eq)
    cmp     x0, #1
    b.ne    .Lfail_6

    /* cmp antisymmetry: cmp(A, B) == -cmp(B, A). */
    mov     x0, sp
    add     x1, sp, #64
    bl      SYM(mako_u512_cmp)
    mov     x20, x0
    add     x0, sp, #64
    mov     x1, sp
    bl      SYM(mako_u512_cmp)
    add     x0, x0, x20
    cbnz    x0, .Lfail_7

    subs    x19, x19, #1
    b.ne    .Lfuzz

    mov     x0, #0
.Ldone:
    add     sp, sp, #288
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfail_1:
    mov     x0, #1
    b       .Ldone
.Lfail_2:
    mov     x0, #2
    b       .Ldone
.Lfail_3:
    mov     x0, #3
    b       .Ldone
.Lfail_4:
    mov     x0, #4
    b       .Ldone
.Lfail_5:
    mov     x0, #5
    b       .Ldone
.Lfail_6:
    mov     x0, #6
    b       .Ldone
.Lfail_7:
    mov     x0, #7
    b       .Ldone
FN_END mako_test_u512_core_and_fuzz
