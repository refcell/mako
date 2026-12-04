/* Pure AArch64 constant-time secp256k1 scalar field F_n (order n of generator G).
 *
 * n  = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 = 2^256 - NC
 * NC = 0x000000000000000000000000000000014551231950b75fc4402da1732fc9bebf (129 bits)
 *
 * Register ABI (AAPCS64):
 *   u64  mako_secp_fn_is_canonical(const U256 *a) -> 1 if a < n else 0
 *   u64  mako_secp_fn_is_high(const U256 *a) -> 1 if a > n/2 (EIP-2) else 0
 *   void mako_secp_fn_reduce_once(U256 *dst, const U256 *a, u64 carry)
 *   void mako_secp_fn_fix_borrow(U256 *dst, const U256 *a, u64 borrow)
 *   void mako_secp_fn_add(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_secp_fn_sub(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_secp_fn_neg(U256 *dst, const U256 *a)
 *   void mako_secp_fn_reduce_regs(U256 *dst, <unused>, x2..x9=prod512)
 *   void mako_secp_fn_reduce512(U256 *dst, const U512 *prod)              [secp256k1_fn_mul.S]
 *   void mako_secp_fn_mul(U256 *dst, const U256 *a, const U256 *b)        [secp256k1_fn_mul.S]
 *   void mako_secp_fn_sqr(U256 *dst, const U256 *a)                       [secp256k1_fn_mul.S]
 *   void mako_secp_fn_sqrn(U256 *dst, const U256 *a, u64 n)
 *   void mako_secp_fn_inv_odd8(U256 *tbl8, const U256 *a)
 *   void mako_secp_fn_inv_pow127(U256 *dst, const U256 *tbl8)
 *   void mako_secp_fn_inv(U256 *dst, const U256 *a)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_secp_n)
SYM(mako_secp_n):
    .quad 0xbfd25e8cd0364141, 0xbaaedce6af48a03b
    .quad 0xfffffffffffffffe, 0xffffffffffffffff

.p2align 3
.globl SYM(mako_secp_nc)
SYM(mako_secp_nc):
    .quad 0x402da1732fc9bebf, 0x4551231950b75fc4
    .quad 0x0000000000000001, 0x0000000000000000

.p2align 3
.globl SYM(mako_secp_half_n)
SYM(mako_secp_half_n):
    .quad 0xdfe92f46681b20a0, 0x5d576e7357a4501d
    .quad 0xffffffffffffffff, 0x7fffffffffffffff

.p2align 3
.globl SYM(mako_secp_nm2)
SYM(mako_secp_nm2):
    .quad 0xbfd25e8cd036413f, 0xbaaedce6af48a03b
    .quad 0xfffffffffffffffe, 0xffffffffffffffff

/* 26-entry fixed addition-chain schedule for bottom 128 bits of n - 2:
 * each pair (shift, slot_idx) applies acc = acc^(2^shift) * tbl8[slot_idx]
 * where tbl8[k] = a^(2k + 1), shift in [1, 10], slot_idx in [0, 7]. */
.Lfn_inv_tbl:
    .byte 5, 5, 3, 2, 4, 2, 4, 3, 5, 6, 2, 1
    .byte 5, 3, 6, 6, 5, 5, 4, 6, 3, 0, 6, 2
    .byte 10, 3, 4, 3, 5, 7, 4, 7, 5, 4, 6, 5
    .byte 4, 6, 5, 1, 6, 6, 10, 6, 4, 4, 9, 4
    .byte 4, 7, 1, 0

/* u64 mako_secp_fn_is_canonical(const U256 *a) -> 1 if a < n else 0 (constant-time). */
FN_BEGIN mako_secp_fn_is_canonical
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    ADR_PAGE(x5, SYM(mako_secp_nc))
    ADD_PAGEOFF(x5, SYM(mako_secp_nc))
    ldp     x6, x7, [x5, #0]
    ldr     x8, [x5, #16]
    adds    xzr, x1, x6
    adcs    xzr, x2, x7
    adcs    xzr, x3, x8
    adcs    xzr, x4, xzr
    cset    x0, cc
    ret
FN_END mako_secp_fn_is_canonical

/* u64 mako_secp_fn_is_high(const U256 *a) -> 1 if a > n/2 (EIP-2) else 0 (constant-time). */
FN_BEGIN mako_secp_fn_is_high
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    ADR_PAGE(x5, SYM(mako_secp_half_n))
    ADD_PAGEOFF(x5, SYM(mako_secp_half_n))
    ldp     x6, x7, [x5, #0]
    ldp     x8, x9, [x5, #16]
    subs    xzr, x6, x1
    sbcs    xzr, x7, x2
    sbcs    xzr, x8, x3
    sbcs    xzr, x9, x4
    cset    x0, cc
    ret
FN_END mako_secp_fn_is_high

/* void mako_secp_fn_reduce_once(U256 *dst, const U256 *a, u64 carry).
 * Constant-time conditional subtraction of n for a + carry*2^256 < 2*n. */
FN_BEGIN mako_secp_fn_reduce_once
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    ADR_PAGE(x7, SYM(mako_secp_nc))
    ADD_PAGEOFF(x7, SYM(mako_secp_nc))
    ldp     x8, x9, [x7, #0]
    ldr     x10, [x7, #16]
    adds    x11, x3, x8
    adcs    x12, x4, x9
    adcs    x13, x5, x10
    adcs    x14, x6, xzr
    adc     x15, xzr, xzr
    orr     x15, x15, x2
    cmp     x15, #0
    csel    x3, x11, x3, ne
    csel    x4, x12, x4, ne
    csel    x5, x13, x5, ne
    csel    x6, x14, x6, ne
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_secp_fn_reduce_once

/* void mako_secp_fn_fix_borrow(U256 *dst, const U256 *a, u64 borrow).
 * Constant-time conditional addition of n (= sub NC mod 2^256) when borrow != 0. */
FN_BEGIN mako_secp_fn_fix_borrow
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    ADR_PAGE(x7, SYM(mako_secp_nc))
    ADD_PAGEOFF(x7, SYM(mako_secp_nc))
    ldp     x8, x9, [x7, #0]
    ldr     x10, [x7, #16]
    subs    x11, x3, x8
    sbcs    x12, x4, x9
    sbcs    x13, x5, x10
    sbc     x14, x6, xzr
    cmp     x2, #0
    csel    x3, x11, x3, ne
    csel    x4, x12, x4, ne
    csel    x5, x13, x5, ne
    csel    x6, x14, x6, ne
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_secp_fn_fix_borrow

/* void mako_secp_fn_add(U256 *dst, const U256 *a, const U256 *b). Constant-time, alias-safe. */
FN_BEGIN mako_secp_fn_add
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_u256_add)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_secp_fn_reduce_once)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_secp_fn_add

/* void mako_secp_fn_sub(U256 *dst, const U256 *a, const U256 *b). Constant-time, alias-safe. */
FN_BEGIN mako_secp_fn_sub
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_u256_sub)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_secp_fn_fix_borrow)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_secp_fn_sub

/* void mako_secp_fn_neg(U256 *dst, const U256 *a). Constant-time, alias-safe. */
FN_BEGIN mako_secp_fn_neg
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    orr     x6, x2, x3
    orr     x7, x4, x5
    orr     x6, x6, x7
    ADR_PAGE(x8, SYM(mako_secp_n))
    ADD_PAGEOFF(x8, SYM(mako_secp_n))
    ldp     x9, x10, [x8, #0]
    ldp     x11, x12, [x8, #16]
    subs    x2, x9, x2
    sbcs    x3, x10, x3
    sbcs    x4, x11, x4
    sbc     x5, x12, x5
    cmp     x6, #0
    csel    x2, xzr, x2, eq
    csel    x3, xzr, x3, eq
    csel    x4, xzr, x4, eq
    csel    x5, xzr, x5, eq
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_secp_fn_neg

/* void mako_secp_fn_reduce_regs(U256 *dst, <unused x1>, u64 p0..p7 in x2..x9).
 * Constant-time 0-frame Fold 1: S1 = L + H * NC = L1 + H1*2^256 (H1 <= NC < 2^129, h2 <= 1),
 * then tail-jumps across object boundaries to mako_secp_fn_fold2_regs. */
FN_BEGIN mako_secp_fn_reduce_regs
    ADR_PAGE(x1, SYM(mako_secp_nc))
    ADD_PAGEOFF(x1, SYM(mako_secp_nc))
    ldp     x16, x17, [x1, #0]              /* x16 = nc0, x17 = nc1 */
    /* Step 1a: S += H * nc0 -> (x2..x5, x10, x15) */
    mul     x11, x6,  x16
    mul     x12, x7,  x16
    mul     x13, x8,  x16
    mul     x14, x9,  x16
    adds    x2,  x2,  x11
    adcs    x3,  x3,  x12
    adcs    x4,  x4,  x13
    adcs    x5,  x5,  x14
    adc     x10, xzr, xzr
    umulh   x11, x6,  x16
    umulh   x12, x7,  x16
    umulh   x13, x8,  x16
    umulh   x14, x9,  x16
    adds    x3,  x3,  x11
    adcs    x4,  x4,  x12
    adcs    x5,  x5,  x13
    adcs    x10, x10, x14
    adc     x15, xzr, xzr
    /* Step 1b: S += H * nc1 * 2^64 -> (x2..x5, x10, x15, x1) */
    mul     x11, x6,  x17
    mul     x12, x7,  x17
    mul     x13, x8,  x17
    mul     x14, x9,  x17
    adds    x3,  x3,  x11
    adcs    x4,  x4,  x12
    adcs    x5,  x5,  x13
    adcs    x10, x10, x14
    adcs    x15, x15, xzr
    adc     x1,  xzr, xzr
    umulh   x11, x6,  x17
    umulh   x12, x7,  x17
    umulh   x13, x8,  x17
    umulh   x14, x9,  x17
    adds    x4,  x4,  x11
    adcs    x5,  x5,  x12
    adcs    x10, x10, x13
    adcs    x15, x15, x14
    adc     x1,  x1,  xzr
    /* Step 1c: S += H * 2^128 -> H1 = (x10, x15, x1) with x1 <= 1 */
    adds    x4,  x4,  x6
    adcs    x5,  x5,  x7
    adcs    x10, x10, x8
    adcs    x15, x15, x9
    adc     x1,  x1,  xzr
    mov     x6,  x10                        /* h0 */
    mov     x7,  x15                        /* h1 */
    b       SYM(mako_secp_fn_fold2_regs)
FN_END mako_secp_fn_reduce_regs

/* void mako_secp_fn_sqrn(U256 *dst, const U256 *a, u64 n).
 * Computes dst = a^(2^n) mod n for n >= 1. Constant-time, alias-safe for dst == a. */
FN_BEGIN mako_secp_fn_sqrn
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_secp_fn_sqr)
    sub     x20, x20, #1
.Lfn_sqrn_loop:
    cbz     x20, .Lfn_sqrn_done
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_secp_fn_sqr)
    sub     x20, x20, #1
    b       .Lfn_sqrn_loop
.Lfn_sqrn_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_secp_fn_sqrn

/* void mako_secp_fn_inv_odd8(U256 *tbl8, const U256 *a).
 * Builds odd powers tbl8[k] = a^(2k + 1) mod n for k = 0..7 (1 sqr + 7 muls). Zeroizes a^2. */
FN_BEGIN mako_secp_fn_inv_odd8
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a^2 at [sp, #32..#63] */
    mov     x19, x0
    stp     x2, x3, [x19, #0]               /* tbl8[0] = a */
    stp     x4, x5, [x19, #16]
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_secp_fn_sqr)           /* a2 = a^2 */
    add     x0, x19, #32
    mov     x1, x19
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[1] = a^3 */
    add     x0, x19, #64
    add     x1, x19, #32
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[2] = a^5 */
    add     x0, x19, #96
    add     x1, x19, #64
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[3] = a^7 */
    add     x0, x19, #128
    add     x1, x19, #96
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[4] = a^9 */
    add     x0, x19, #160
    add     x1, x19, #128
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[5] = a^11 */
    add     x0, x19, #192
    add     x1, x19, #160
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[6] = a^13 */
    add     x0, x19, #224
    add     x1, x19, #192
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)           /* tbl8[7] = a^15 */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    add     sp, sp, #64
    ret
FN_END mako_secp_fn_inv_odd8

/* void mako_secp_fn_inv_pow127(U256 *dst, const U256 *tbl8).
 * Computes dst = a^(2^127 - 1) mod n from tbl8[0]=a, tbl8[3]=a^7, tbl8[7]=a^15
 * in 123 sqrs + 7 muls. Zeroizes stack temporaries before return. */
FN_BEGIN mako_secp_fn_inv_pow127
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* x7/x63=#32, x21=#64, tmp=#96 */
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* tbl8 */
    /* x7 = (a^15)^(2^3) * a^7 */
    add     x0, sp, #32
    add     x1, x20, #224
    mov     x2, #3
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, x20, #96
    bl      SYM(mako_secp_fn_mul)
    /* tmp = x7^(2^7) * x7 (= x14) */
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #7
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)
    /* x21 = x14^(2^7) * x7 */
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #7
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)
    /* tmp = x21^(2^21) * x21 (= x42) */
    add     x0, sp, #96
    add     x1, sp, #64
    mov     x2, #21
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_secp_fn_mul)
    /* x63 (in [sp,#32]) = x42^(2^21) * x21 */
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #21
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_secp_fn_mul)
    /* tmp = x63^(2^63) * x63 (= x126) */
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #63
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #32
    bl      SYM(mako_secp_fn_mul)
    /* dst = x126^(2^1) * a (= x127) */
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #1
    bl      SYM(mako_secp_fn_sqrn)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_secp_fn_mul)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     sp, sp, #128
    ret
FN_END mako_secp_fn_inv_pow127

/* void mako_secp_fn_inv(U256 *dst, const U256 *a).
 * Constant-time Fermat inversion a^(n-2) mod n via fixed 4-bit window addition chain
 * (253 sqrs + 40 muls, zero secret branches, full stack zeroization). Alias-safe. */
FN_BEGIN mako_secp_fn_inv
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tbl8[8]=#48..#303 (256B), acc=#304..#335 (32B) */
    mov     x19, x0                         /* dst */
    add     x0, sp, #48
    bl      SYM(mako_secp_fn_inv_odd8)
    add     x0, sp, #304
    add     x1, sp, #48
    bl      SYM(mako_secp_fn_inv_pow127)
    mov     x21, #0
.Lfn_inv_loop:
    cmp     x21, #26
    b.eq    .Lfn_inv_done
    ADR_PAGE(x4, .Lfn_inv_tbl)
    ADD_PAGEOFF(x4, .Lfn_inv_tbl)
    add     x4, x4, x21, lsl #1
    ldrb    w2, [x4, #0]                    /* shift in [1, 10] */
    ldrb    w20, [x4, #1]                   /* slot_idx in [0, 7] */
    add     x0, sp, #304
    add     x1, sp, #304
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #304
    add     x1, sp, #304
    add     x3, sp, #48
    add     x2, x3, x20, lsl #5
    bl      SYM(mako_secp_fn_mul)
    add     x21, x21, #1
    b       .Lfn_inv_loop
.Lfn_inv_done:
    ldp     x2, x3, [sp, #304]
    ldp     x4, x5, [sp, #320]
    stp     x2, x3, [x19, #U256_W0]
    stp     x4, x5, [x19, #U256_W2]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    /* Zeroize tbl8[0..7] and acc ([sp, #48..#335]) */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    stp     xzr, xzr, [sp, #224]
    stp     xzr, xzr, [sp, #240]
    stp     xzr, xzr, [sp, #256]
    stp     xzr, xzr, [sp, #272]
    stp     xzr, xzr, [sp, #288]
    stp     xzr, xzr, [sp, #304]
    stp     xzr, xzr, [sp, #320]
    add     sp, sp, #336
    ret
FN_END mako_secp_fn_inv
