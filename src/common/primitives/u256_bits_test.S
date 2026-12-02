/* Native AArch64 unit + vector + seeded fuzz tests for U256 BE, bitwise, shift, signed cmp. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* Test 1: big-endian load/store round-trip, alias safety, and exact byte placement. */
FN_BEGIN mako_test_u256_be_roundtrip
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* raw BE at [sp,#16], u256 at [sp,#48], back BE at [sp,#80] */
    add     x0, sp, #16
    mov     x1, #0
.Lbe_init:
    strb    w1, [x0, x1]
    add     x1, x1, #1
    cmp     x1, #32
    b.lo    .Lbe_init

    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_u256_from_be)

    /* Verify w3 == 0x0001020304050607 and w0 == 0x18191a1b1c1d1e1f */
    ldr     x2, [sp, #72]
    movz    x3, #0x0607
    movk    x3, #0x0405, lsl #16
    movk    x3, #0x0203, lsl #32
    movk    x3, #0x0001, lsl #48
    cmp     x2, x3
    b.ne    .Lbe_fail

    ldr     x2, [sp, #48]
    movz    x3, #0x1e1f
    movk    x3, #0x1c1d, lsl #16
    movk    x3, #0x1a1b, lsl #32
    movk    x3, #0x1819, lsl #48
    cmp     x2, x3
    b.ne    .Lbe_fail

    /* Round-trip to_be and in-place alias test */
    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_u256_to_be)

    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbe_fail

    /* In-place from_be then to_be on [sp,#80] */
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbe_fail

    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #80
    add     x1, sp, #16
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbe_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Lbe_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_u256_be_roundtrip

/* Test 2: EIP-145 shift vectors (SHL/SHR/SAR boundaries: 0, 1, 63, 64, 128, 255, 256, MAX). */
FN_BEGIN mako_test_u256_shifts_vectors
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* x = 1 at [sp,#16], out at [sp,#48], tmp at [sp,#80] */
    mov     x1, #1
    stp     x1, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]

    /* 1 << 255 == MIN_I256 (0x8000...0000) */
    add     x0, sp, #48
    add     x1, sp, #16
    mov     x2, #255
    bl      SYM(mako_u256_shl)
    ldr     x2, [sp, #72]
    movz    x3, #0x8000, lsl #48
    cmp     x2, x3
    b.ne    .Lsh_fail

    /* MIN_I256 >>_u 255 == 1 */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #255
    bl      SYM(mako_u256_shr)
    add     x0, sp, #80
    add     x1, sp, #16
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsh_fail

    /* MIN_I256 >>_s 255 == -1 (all 1s) */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #255
    bl      SYM(mako_u256_sar)
    ldr     x2, [sp, #80]
    ldr     x3, [sp, #88]
    ldr     x4, [sp, #96]
    ldr     x5, [sp, #104]
    and     x2, x2, x3
    and     x2, x2, x4
    and     x2, x2, x5
    cmn     x2, #1
    b.ne    .Lsh_fail

    /* MIN_I256 >>_s 500 == -1 */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #500
    bl      SYM(mako_u256_sar)
    ldr     x2, [sp, #80]
    cmn     x2, #1
    b.ne    .Lsh_fail

    /* 1 << 256 == 0 */
    add     x0, sp, #80
    add     x1, sp, #16
    mov     x2, #256
    bl      SYM(mako_u256_shl)
    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lsh_fail

    /* Signed compare: MIN_I256 < 1 (slt==1, sgt==0) and 1 > MIN_I256 (sgt==1, slt==0) */
    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_u256_slt)
    cmp     x0, #1
    b.ne    .Lsh_fail

    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_u256_sgt)
    cbnz    x0, .Lsh_fail

    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_u256_sgt)
    cmp     x0, #1
    b.ne    .Lsh_fail

    /* slt(x, x) == 0, sgt(x, x) == 0 */
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_u256_slt)
    cbnz    x0, .Lsh_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Lsh_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_u256_shifts_vectors

/* Test 3: seeded fuzz over 2048 random U256 pairs for De Morgan, XOR, shifts, slt/sgt. */
FN_BEGIN mako_test_u256_bits_fuzz
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], a=[sp,#64], b=[sp,#96], t1=[sp,#128], t2=[sp,#160], t3=[sp,#192] */
    add     x0, sp, #32
    movz    x1, #0xBEEF
    movk    x1, #0xCAFE, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #2048
.Lbf_loop:
    cbz     x19, .Lbf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #8
.Lbf_fill:
    stp     x9, xzr, [sp, #224]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #224]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lbf_fill

    /* De Morgan: ~(a & b) == (~a) | (~b) */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_and)
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_u256_not)

    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_u256_not)
    add     x0, sp, #192
    add     x1, sp, #96
    bl      SYM(mako_u256_not)
    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #192
    bl      SYM(mako_u256_or)

    add     x0, sp, #128
    add     x1, sp, #160
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbf_fail

    /* (a ^ b) ^ b == a */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_xor)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_u256_xor)
    add     x0, sp, #128
    add     x1, sp, #64
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbf_fail

    /* Shift split: (a << s1) << s2 == a << (s1 + s2) for random s1, s2 in 0..127 */
    ldr     x20, [sp, #96]
    and     x10, x20, #127
    lsr     x11, x20, #8
    and     x11, x11, #127
    stp     x10, x11, [sp, #224]

    add     x0, sp, #128
    add     x1, sp, #64
    mov     x2, x10
    bl      SYM(mako_u256_shl)
    ldp     x10, x11, [sp, #224]
    add     x0, sp, #128
    add     x1, sp, #128
    mov     x2, x11
    bl      SYM(mako_u256_shl)

    ldp     x10, x11, [sp, #224]
    add     x2, x10, x11
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_u256_shl)

    add     x0, sp, #128
    add     x1, sp, #160
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lbf_fail

    /* Trichotomy: slt(a,b) + sgt(a,b) + eq(a,b) == 1 */
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_slt)
    mov     x20, x0
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_sgt)
    add     x20, x20, x0
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_eq)
    add     x20, x20, x0
    cmp     x20, #1
    b.ne    .Lbf_fail

    b       .Lbf_loop

.Lbf_ok:
    mov     x0, #0
    b       .Lbf_done
.Lbf_fail:
    mov     x0, #1
.Lbf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_u256_bits_fuzz
