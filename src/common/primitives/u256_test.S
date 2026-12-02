/* Native AArch64 unit + deterministic seeded fuzz tests for U256 primitives. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* Test 1: carry propagation across all 4 limbs (MAX_U256 + 1 == 0 with carry=1). */
FN_BEGIN mako_test_u256_add_carry
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* a at [sp, #16], b at [sp, #48], out at [sp, #80] */
    mov     x1, #-1
    stp     x1, x1, [sp, #16]
    stp     x1, x1, [sp, #32]
    mov     x2, #1
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]

    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_u256_add)
    cmp     x0, #1
    b.ne    .Lfail_add

    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lfail_add

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Lfail_add:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_u256_add_carry

/* Test 2: borrow propagation (0 - 1 == MAX_U256 with borrow=1) and cmp/eq checks. */
FN_BEGIN mako_test_u256_sub_borrow_cmp
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    mov     x2, #1
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]

    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_u256_sub)
    cmp     x0, #1
    b.ne    .Lfail_sub

    /* cmp(0, 1) == -1 */
    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_u256_cmp)
    cmn     x0, #1
    b.ne    .Lfail_sub

    /* cmp(MAX, 1) == 1 */
    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_u256_cmp)
    cmp     x0, #1
    b.ne    .Lfail_sub

    /* eq(out, out) == 1 */
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfail_sub

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Lfail_sub:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_u256_sub_borrow_cmp

/* Test 3: seeded fuzz over 4096 random U256 pairs verifying (a+b)-b==a and commutativity. */
FN_BEGIN mako_test_u256_fuzz_identities
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], a=[sp,#64], b=[sp,#96], sum1=[sp,#128], sum2=[sp,#160] */
    add     x0, sp, #32
    movz    x1, #0x4d41
    movk    x1, #0x4b4f, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4096
.Lfuzz_loop:
    cbz     x19, .Lfuzz_ok
    sub     x19, x19, #1

    /* Fill a[0..3] and b[0..3] from PRNG. */
    add     x20, sp, #64
    mov     x9, #8
.Lfill_limbs:
    stp     x9, xzr, [sp, #192]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #192]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lfill_limbs

    /* sum1 = a + b, c1 in x20 */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_add)
    mov     x20, x0

    /* sum2 = b + a, c2 in x0; require c1 == c2 and sum1 == sum2 */
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_u256_add)
    cmp     x0, x20
    b.ne    .Lfuzz_fail

    add     x0, sp, #128
    add     x1, sp, #160
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfuzz_fail

    /* sum2 = sum1 - b; require borrow == c1 and sum2 == a */
    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_u256_sub)
    cmp     x0, x20
    b.ne    .Lfuzz_fail

    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfuzz_fail

    b       .Lfuzz_loop

.Lfuzz_ok:
    mov     x0, #0
    b       .Lfuzz_done
.Lfuzz_fail:
    mov     x0, #1
.Lfuzz_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_test_u256_fuzz_identities
