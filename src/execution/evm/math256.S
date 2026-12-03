/* Verified 256-bit EVM arithmetic kernels (NEG, CLZ, BYTE, SIGNEXTEND, DIV/SDIV/MOD,
 * ADDMOD, MULMOD, EXP) in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* void mako_evm_u256_neg(U256 *dst, const U256 *a). Two's complement -a mod 2^256. Alias-safe. */
FN_BEGIN mako_evm_u256_neg
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    subs    x2, xzr, x2
    sbcs    x3, xzr, x3
    sbcs    x4, xzr, x4
    sbc     x5, xzr, x5
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_evm_u256_neg

/* void mako_evm_u256_cneg(U256 *dst, const U256 *a, u64 do_neg). Branchless conditional neg. */
FN_BEGIN mako_evm_u256_cneg
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    subs    x7, xzr, x3
    sbcs    x8, xzr, x4
    sbcs    x9, xzr, x5
    sbc     x10, xzr, x6
    tst     x2, #1
    csel    x3, x7, x3, ne
    csel    x4, x8, x4, ne
    csel    x5, x9, x5, ne
    csel    x6, x10, x6, ne
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_evm_u256_cneg

/* u64 mako_evm_u256_abs(U256 *dst, const U256 *a) -> sign bit (0 or 1). Branchless. */
FN_BEGIN mako_evm_u256_abs
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    tbnz    x5, #63, .Labs_neg
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #0
    ret
.Labs_neg:
    subs    x2, xzr, x2
    sbcs    x3, xzr, x3
    sbcs    x4, xzr, x4
    sbc     x5, xzr, x5
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #1
    ret
FN_END mako_evm_u256_abs

/* u64 mako_evm_u256_clz(const U256 *a) -> leading zero bit count (0..256, EIP-7939). */
FN_BEGIN mako_evm_u256_clz
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    cbnz    x4, .Lclz_w3
    cbnz    x3, .Lclz_w2
    cbnz    x2, .Lclz_w1
    cbnz    x1, .Lclz_w0
    mov     x0, #256
    ret
.Lclz_w3:
    clz     x0, x4
    ret
.Lclz_w2:
    clz     x0, x3
    add     x0, x0, #64
    ret
.Lclz_w1:
    clz     x0, x2
    add     x0, x0, #128
    ret
.Lclz_w0:
    clz     x0, x1
    add     x0, x0, #192
    ret
FN_END mako_evm_u256_clz

/* u64 mako_evm_u256_byte(const U256 *x, u64 idx) -> big-endian byte idx (0 if idx >= 32). */
FN_BEGIN mako_evm_u256_byte
    cmp     x1, #32
    b.hs    .Lbyte_zero
    mov     x2, #31
    sub     x2, x2, x1
    ldrb    w0, [x0, x2]
    ret
.Lbyte_zero:
    mov     x0, #0
    ret
FN_END mako_evm_u256_byte

/* void mako_evm_u256_signextend(U256 *dst, const U256 *x, u64 b).
 * Sign-extends x from (b + 1) low bytes (0 <= b < 31); copies x unchanged if b >= 31. */
FN_BEGIN mako_evm_u256_signextend
    cmp     x2, #31
    b.hs    .Lsext_copy
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x3, #248
    sub     x20, x3, x2, lsl #3              // shift = 248 - 8 * b in [8, 248]
    mov     x2, x20
    bl      SYM(mako_u256_shl)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_u256_sar)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lsext_copy:
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_evm_u256_signextend

/* u64 mako_evm_u256_get_bit(const U256 *a, u64 bit_idx) -> bit (bit_idx & 255) of a. */
FN_BEGIN mako_evm_u256_get_bit
    and     x2, x1, #0xFF
    lsr     x3, x2, #6
    ldr     x4, [x0, x3, lsl #3]
    lsr     x4, x4, x2
    and     x0, x4, #1
    ret
FN_END mako_evm_u256_get_bit

/* void mako_evm_u256_shl1_add(U256 *q, u64 bit) -> *q = (*q << 1) | (bit & 1). */
FN_BEGIN mako_evm_u256_shl1_add
    ldp     x2, x3, [x0, #U256_W0]
    ldp     x4, x5, [x0, #U256_W2]
    extr    x5, x5, x4, #63
    extr    x4, x4, x3, #63
    extr    x3, x3, x2, #63
    and     x1, x1, #1
    orr     x2, x1, x2, lsl #1
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_evm_u256_shl1_add

/* u64 mako_evm_u256_div_step(U256 *rem, const U256 *b, u64 bit_in) -> q_bit (0 or 1).
 * Branchless 257-bit restoring division step: rem2 = (rem << 1) | (bit_in & 1);
 * if rem2 >= b then rem = rem2 - b, return 1; else rem = rem2, return 0. */
FN_BEGIN mako_evm_u256_div_step
    ldp     x3, x4, [x0, #U256_W0]
    ldp     x5, x6, [x0, #U256_W2]
    lsr     x7, x6, #63
    extr    x6, x6, x5, #63
    extr    x5, x5, x4, #63
    extr    x4, x4, x3, #63
    and     x2, x2, #1
    orr     x3, x2, x3, lsl #1

    ldp     x8, x9, [x1, #U256_W0]
    ldp     x10, x11, [x1, #U256_W2]
    subs    x12, x3, x8
    sbcs    x13, x4, x9
    sbcs    x14, x5, x10
    sbcs    x15, x6, x11
    cset    x8, cs
    orr     x8, x8, x7
    cmp     x8, #0
    csel    x3, x12, x3, ne
    csel    x4, x13, x4, ne
    csel    x5, x14, x5, ne
    csel    x6, x15, x6, ne
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    mov     x0, x8
    ret
FN_END mako_evm_u256_div_step

/* void mako_evm_u256_divmod(U256 *q_out, U256 *r_out, const U256 *a, const U256 *b).
 * Unsigned 256-bit Euclidean division. When b == 0, sets q_out = 0, r_out = 0 (EVM spec).
 * Requires q_out, r_out pairwise disjoint from each other and from a, b. */
FN_BEGIN mako_evm_u256_divmod
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // q_out
    mov     x20, x1                          // r_out
    mov     x21, x2                          // a
    mov     x22, x3                          // b

    mov     x0, x22
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ldivmod_zero

    stp     xzr, xzr, [x19, #U256_W0]
    stp     xzr, xzr, [x19, #U256_W2]
    stp     xzr, xzr, [x20, #U256_W0]
    stp     xzr, xzr, [x20, #U256_W2]
    mov     x23, #256
.Ldivmod_loop:
    cbz     x23, .Ldivmod_done
    sub     x23, x23, #1
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_evm_u256_get_bit)
    mov     x2, x0
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_evm_u256_div_step)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_evm_u256_shl1_add)
    b       .Ldivmod_loop
.Ldivmod_zero:
    mov     x0, x19
    mov     x1, x20
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     xzr, xzr, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    stp     xzr, xzr, [x1, #U256_W0]
    stp     xzr, xzr, [x1, #U256_W2]
    ret
.Ldivmod_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_u256_divmod

/* void mako_evm_u256_sdivmod(U256 *q_out, U256 *r_out, const U256 *a, const U256 *b).
 * Branchless signed 256-bit EVM SDIV & SMOD (MIN_INT256 / -1 == MIN_INT256). */
FN_BEGIN mako_evm_u256_sdivmod
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_evm_u256_abs)
    mov     x23, x0
    add     x0, sp, #96
    mov     x1, x22
    bl      SYM(mako_evm_u256_abs)
    mov     x24, x0
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_evm_u256_divmod)
    mov     x0, x19
    mov     x1, x19
    eor     x2, x23, x24
    bl      SYM(mako_evm_u256_cneg)
    mov     x0, x20
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_evm_u256_cneg)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_u256_sdivmod

/* void mako_evm_u256_addmod(U256 *dst, const U256 *a, const U256 *b, const U256 *m).
 * Overflow-free (a + b) mod m (returns 0 when m == 0). */
FN_BEGIN mako_evm_u256_addmod
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // dst (holds running remainder)
    mov     x20, x1                          // a
    mov     x21, x2                          // b
    mov     x22, x3                          // m
    /* sum at [sp, #64..95] */

    stp     xzr, xzr, [x19, #U256_W0]
    stp     xzr, xzr, [x19, #U256_W2]

    mov     x0, x22
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Laddmod_done

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_u256_add)               // x0 = carry (bit 256)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_evm_u256_div_step)

    mov     x23, #256
.Laddmod_loop:
    cbz     x23, .Laddmod_done
    sub     x23, x23, #1
    add     x0, sp, #64
    mov     x1, x23
    bl      SYM(mako_evm_u256_get_bit)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_evm_u256_div_step)
    b       .Laddmod_loop
.Laddmod_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_u256_addmod

/* void mako_evm_u256_mulmod(U256 *dst, const U256 *a, const U256 *b, const U256 *m).
 * Overflow-free (a * b) mod m via full 512-bit product (returns 0 when m == 0). */
FN_BEGIN mako_evm_u256_mulmod
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // dst
    mov     x20, x1                          // a
    mov     x21, x2                          // b
    mov     x22, x3                          // m
    /* prod[8] = U512 at [sp, #64..127]: lo at [sp, #64], hi at [sp, #96] */

    stp     xzr, xzr, [x19, #U256_W0]
    stp     xzr, xzr, [x19, #U256_W2]

    mov     x0, x22
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lmulmod_done

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_u256_mul_wide)

    mov     x23, #256
.Lmulmod_hi_loop:
    cbz     x23, .Lmulmod_lo_init
    sub     x23, x23, #1
    add     x0, sp, #96
    mov     x1, x23
    bl      SYM(mako_evm_u256_get_bit)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_evm_u256_div_step)
    b       .Lmulmod_hi_loop

.Lmulmod_lo_init:
    mov     x23, #256
.Lmulmod_lo_loop:
    cbz     x23, .Lmulmod_done
    sub     x23, x23, #1
    add     x0, sp, #64
    mov     x1, x23
    bl      SYM(mako_evm_u256_get_bit)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_evm_u256_div_step)
    b       .Lmulmod_lo_loop

.Lmulmod_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_u256_mulmod

/* void mako_evm_u256_exp(U256 *dst, const U256 *base, const U256 *exp).
 * Computes base^exp mod 2^256 (0^0 == 1) via LSB-first binary square-and-multiply. */
FN_BEGIN mako_evm_u256_exp
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // dst
    mov     x20, x1                          // base
    mov     x21, x2                          // exp
    /* res at [sp, #64..95], cur_base at [sp, #96..127] */

    mov     x4, #1
    stp     x4, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    ldp     x4, x5, [x20, #U256_W0]
    ldp     x6, x7, [x20, #U256_W2]
    stp     x4, x5, [sp, #96]
    stp     x6, x7, [sp, #112]

    mov     x0, x21
    bl      SYM(mako_evm_u256_clz)
    mov     x4, #256
    sub     x22, x4, x0                      // nbits = 256 - clz(exp) in [0, 256]
    mov     x23, #0
.Lexp_loop:
    cmp     x23, x22
    b.hs    .Lexp_copy_out
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_evm_u256_get_bit)
    cbz     x0, .Lexp_square
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_mul)
.Lexp_square:
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_u256_mul)
    add     x23, x23, #1
    b       .Lexp_loop

.Lexp_copy_out:
    ldp     x4, x5, [sp, #64]
    ldp     x6, x7, [sp, #80]
    mov     x0, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x4, x5, [x0, #U256_W0]
    stp     x6, x7, [x0, #U256_W2]
    ret
FN_END mako_evm_u256_exp
