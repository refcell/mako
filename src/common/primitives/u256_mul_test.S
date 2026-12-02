/* Native AArch64 unit + vector + seeded fuzz tests for U256/U512 multiplication. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* Test 1: MAX_U256 * MAX_U256 == (2^512 - 2^257 + 1), MAX * 2, alias safety. */
FN_BEGIN mako_test_u256_mul_vectors
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    /* a=[sp,#16], b=[sp,#48], wide=[sp,#80..#143], prod=[sp,#144..#175] */
    mov     x1, #-1
    stp     x1, x1, [sp, #16]
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    stp     x1, x1, [sp, #64]

    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_u256_mul_wide)

    /* Expected: w0=1, w1=0, w2=0, w3=0, w4=0xfffffffffffffffe, w5=w6=w7=-1 */
    ldr     x2, [sp, #80]
    cmp     x2, #1
    b.ne    .Lmulv_fail
    ldr     x2, [sp, #88]
    ldr     x3, [sp, #96]
    ldr     x4, [sp, #104]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmulv_fail
    ldr     x2, [sp, #112]
    mov     x3, #-2
    cmp     x2, x3
    b.ne    .Lmulv_fail
    ldr     x2, [sp, #120]
    ldr     x3, [sp, #128]
    ldr     x4, [sp, #136]
    and     x2, x2, x3
    and     x2, x2, x4
    cmn     x2, #1
    b.ne    .Lmulv_fail

    /* mako_u256_mul(MAX, MAX) == 1 (also test in-place alias dst == a == b) */
    add     x0, sp, #16
    add     x1, sp, #16
    add     x2, sp, #16
    bl      SYM(mako_u256_mul)
    ldr     x2, [sp, #16]
    cmp     x2, #1
    b.ne    .Lmulv_fail
    ldr     x2, [sp, #24]
    ldr     x3, [sp, #32]
    ldr     x4, [sp, #40]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmulv_fail

    /* MAX * 2 -> low = MAX-1, high = 1 */
    mov     x2, #2
    stp     x2, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #80
    add     x1, sp, #48
    add     x2, sp, #16
    bl      SYM(mako_u256_mul_wide)
    ldr     x2, [sp, #80]
    cmn     x2, #2
    b.ne    .Lmulv_fail
    ldr     x2, [sp, #112]
    cmp     x2, #1
    b.ne    .Lmulv_fail
    ldr     x2, [sp, #120]
    ldr     x3, [sp, #128]
    ldr     x4, [sp, #136]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmulv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #176
    ret
.Lmulv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_test_u256_mul_vectors

/* Test 2: seeded fuzz over 2048 random triples for ring laws (comm, assoc, distrib, shift). */
FN_BEGIN mako_test_u256_mul_fuzz
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], a=[sp,#64], b=[sp,#96], c=[sp,#128],
     * w1=[sp,#160..#223], w2=[sp,#224..#287], t1=[sp,#288..#319], t2=[sp,#320..#351] */
    add     x0, sp, #32
    movz    x1, #0x1337
    movk    x1, #0x4242, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #2048
.Lmf_loop:
    cbz     x19, .Lmf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #12
.Lmf_fill:
    stp     x9, xzr, [sp, #352]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #352]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lmf_fill

    /* Commutativity of 512-bit product: mul_wide(a,b) == mul_wide(b,a) */
    add     x0, sp, #160
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_mul_wide)

    add     x0, sp, #224
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_u256_mul_wide)

    add     x0, sp, #160
    add     x1, sp, #224
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail
    add     x0, sp, #192
    add     x1, sp, #256
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail

    /* Distributivity mod 2^256: a*(b+c) == a*b + a*c */
    add     x0, sp, #288
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_u256_add)
    add     x0, sp, #288
    add     x1, sp, #64
    add     x2, sp, #288
    bl      SYM(mako_u256_mul)

    add     x0, sp, #320
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_u256_mul)
    add     x0, sp, #320
    add     x1, sp, #160
    add     x2, sp, #320
    bl      SYM(mako_u256_add)

    add     x0, sp, #288
    add     x1, sp, #320
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail

    /* Associativity mod 2^256: (a*b)*c == a*(b*c) */
    add     x0, sp, #288
    add     x1, sp, #160
    add     x2, sp, #128
    bl      SYM(mako_u256_mul)

    add     x0, sp, #320
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_u256_mul)
    add     x0, sp, #320
    add     x1, sp, #64
    add     x2, sp, #320
    bl      SYM(mako_u256_mul)

    add     x0, sp, #288
    add     x1, sp, #320
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail

    /* Shift equivalence: a * (1 << k) == a << k */
    ldr     x20, [sp, #128]
    and     x20, x20, #255
    mov     x2, #1
    stp     x2, xzr, [sp, #288]
    stp     xzr, xzr, [sp, #304]
    add     x0, sp, #288
    add     x1, sp, #288
    mov     x2, x20
    bl      SYM(mako_u256_shl)
    add     x0, sp, #288
    add     x1, sp, #64
    add     x2, sp, #288
    bl      SYM(mako_u256_mul)
    add     x0, sp, #320
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_u256_shl)
    add     x0, sp, #288
    add     x1, sp, #320
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail

    b       .Lmf_loop

.Lmf_ok:
    mov     x0, #0
    b       .Lmf_done
.Lmf_fail:
    mov     x0, #1
.Lmf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_u256_mul_fuzz
