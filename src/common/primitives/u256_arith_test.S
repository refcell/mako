/* Native AArch64 unit + Yellow Paper vectors + seeded fuzz for U256 div/mod/exp/signextend/byte. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* Test 1: Yellow Paper vectors for BYTE, SIGNEXTEND, EXP, ADDMOD, MULMOD, SDIV/SMOD. */
FN_BEGIN mako_test_u256_arith_vectors
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    /* a=[sp,#16], b=[sp,#48], n=[sp,#80], q=[sp,#112], r=[sp,#144], tmp=[sp,#176] */

    /* BYTE: MIN_I256 (0x8000..0000) -> byte(0) == 0x80, byte(31) == 0, byte(32) == 0 */
    movz    x1, #0x8000, lsl #48
    stp     xzr, xzr, [sp, #16]
    stp     xzr, x1, [sp, #32]
    mov     x0, #0
    add     x1, sp, #16
    bl      SYM(mako_u256_byte)
    cmp     x0, #0x80
    b.ne    .Lav_fail
    mov     x0, #31
    add     x1, sp, #16
    bl      SYM(mako_u256_byte)
    cbnz    x0, .Lav_fail
    mov     x0, #32
    add     x1, sp, #16
    bl      SYM(mako_u256_byte)
    cbnz    x0, .Lav_fail

    /* SIGNEXTEND(0, 0x7f) == 0x7f; SIGNEXTEND(0, 0x80) == -128 (0xff..ff80) */
    mov     x1, #0x7f
    stp     x1, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #112
    mov     x1, #0
    add     x2, sp, #16
    bl      SYM(mako_u256_signextend)
    ldr     x2, [sp, #112]
    cmp     x2, #0x7f
    b.ne    .Lav_fail
    ldr     x2, [sp, #136]
    cbnz    x2, .Lav_fail

    mov     x1, #0x80
    stp     x1, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #112
    mov     x1, #0
    add     x2, sp, #16
    bl      SYM(mako_u256_signextend)
    ldr     x2, [sp, #112]
    mov     x3, #-128
    cmp     x2, x3
    b.ne    .Lav_fail
    ldr     x2, [sp, #136]
    cmn     x2, #1
    b.ne    .Lav_fail

    /* SDIV/SMOD Yellow Paper: MIN_I256 / -1 == MIN_I256, rem == 0 */
    movz    x1, #0x8000, lsl #48
    stp     xzr, xzr, [sp, #16]
    stp     xzr, x1, [sp, #32]
    mov     x2, #-1
    stp     x2, x2, [sp, #48]
    stp     x2, x2, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_u256_sdivmod)
    add     x0, sp, #112
    add     x1, sp, #16
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lav_fail
    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lav_fail

    /* SDIV/SMOD: -7 / 3 == -2, rem == -1 */
    mov     x1, #-7
    mov     x2, #-1
    stp     x1, x2, [sp, #16]
    stp     x2, x2, [sp, #32]
    mov     x1, #3
    stp     x1, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_u256_sdivmod)
    ldr     x2, [sp, #112]
    cmn     x2, #2
    b.ne    .Lav_fail
    ldr     x2, [sp, #144]
    cmn     x2, #1
    b.ne    .Lav_fail

    /* ADDMOD overflow: (MAX_U256 + 1) mod 3 == 2^256 mod 3 == 1 */
    mov     x1, #-1
    stp     x1, x1, [sp, #16]
    stp     x1, x1, [sp, #32]
    mov     x2, #1
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x3, #3
    stp     x3, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_u256_addmod)
    ldr     x2, [sp, #112]
    cmp     x2, #1
    b.ne    .Lav_fail

    /* MULMOD overflow: (MAX_U256 - 1) * (MAX_U256 - 1) mod MAX_U256 == 1 */
    mov     x1, #-2
    mov     x2, #-1
    stp     x1, x2, [sp, #16]
    stp     x2, x2, [sp, #32]
    stp     x2, x2, [sp, #80]
    stp     x2, x2, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #16
    add     x3, sp, #80
    bl      SYM(mako_u256_mulmod)
    ldr     x2, [sp, #112]
    cmp     x2, #1
    b.ne    .Lav_fail
    ldr     x2, [sp, #120]
    ldr     x3, [sp, #128]
    ldr     x4, [sp, #136]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lav_fail

    /* EXP: 0^0 == 1, 3^5 == 243, 2^255 == MIN_I256, 2^256 == 0 */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #16
    bl      SYM(mako_u256_exp)
    ldr     x2, [sp, #112]
    cmp     x2, #1
    b.ne    .Lav_fail

    mov     x1, #3
    stp     x1, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    mov     x2, #5
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_u256_exp)
    ldr     x2, [sp, #112]
    cmp     x2, #243
    b.ne    .Lav_fail

    mov     x1, #2
    stp     x1, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    mov     x2, #255
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_u256_exp)
    ldr     x2, [sp, #136]
    movz    x3, #0x8000, lsl #48
    cmp     x2, x3
    b.ne    .Lav_fail

    mov     x2, #256
    stp     x2, xzr, [sp, #48]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_u256_exp)
    add     x0, sp, #112
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lav_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #240
    ret
.Lav_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_u256_arith_vectors

/* Test 2: seeded fuzz over 512 random inputs verifying Euclidean div/mod & mulmod identities. */
FN_BEGIN mako_test_u256_div_fuzz
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], a=[sp,#64], b=[sp,#96], q=[sp,#128], r=[sp,#160],
     * prod=[sp,#192..#255], check=[sp,#256..#287], n=[sp,#288..#319], tmp=[sp,#320..#351] */
    add     x0, sp, #32
    movz    x1, #0x5150
    movk    x1, #0xD1DF, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #512
.Ldf_loop:
    cbz     x19, .Ldf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #8
.Ldf_fill:
    stp     x9, xzr, [sp, #352]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #352]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Ldf_fill

    /* Shift b right by (iter & 192) to exercise all divisor bit widths (64, 128, 192, 256). */
    and     x2, x19, #3
    lsl     x2, x2, #6
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_u256_shr)

    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ldf_loop

    /* udivmod(a, b) -> (q, r): require r < b, mul_wide(q,b).hi == 0, q*b + r == a (no carry) */
    add     x0, sp, #128
    add     x1, sp, #160
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_u256_udivmod)

    add     x0, sp, #160
    add     x1, sp, #96
    bl      SYM(mako_u256_cmp)
    cmn     x0, #1
    b.ne    .Ldf_fail

    add     x0, sp, #192
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_u256_mul_wide)

    add     x0, sp, #224            /* high 256 bits of q*b must be 0 */
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ldf_fail

    add     x0, sp, #256
    add     x1, sp, #192
    add     x2, sp, #160
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ldf_fail

    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ldf_fail

    /* sdivmod(a, b) -> (sq, sr): require sq*b + sr == a (mod 2^256) */
    add     x0, sp, #128
    add     x1, sp, #160
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_u256_sdivmod)

    add     x0, sp, #256
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_u256_mul)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #160
    bl      SYM(mako_u256_add)
    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ldf_fail

    /* mulmod(a, b, b) == 0 and addmod(a, b, b) == a mod b */
    add     x0, sp, #256
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #96
    bl      SYM(mako_u256_mulmod)
    add     x0, sp, #256
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ldf_fail

    add     x0, sp, #256
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #96
    bl      SYM(mako_u256_addmod)
    add     x0, sp, #128
    add     x1, sp, #160
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_u256_udivmod)
    add     x0, sp, #256
    add     x1, sp, #160
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ldf_fail

    b       .Ldf_loop

.Ldf_ok:
    mov     x0, #0
    b       .Ldf_done
.Ldf_fail:
    mov     x0, #1
.Ldf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_u256_div_fuzz
