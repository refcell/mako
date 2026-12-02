/* 256-bit EVM arithmetic: neg, byte, signextend, udivmod, sdivmod, addmod, mulmod, exp. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* void mako_u256_neg(U256 *dst, const U256 *a). Two's complement -a mod 2^256. Alias-safe. */
FN_BEGIN mako_u256_neg
    ldp     x2, x3, [x1, #U256_W0]
    subs    x2, xzr, x2
    sbcs    x3, xzr, x3
    stp     x2, x3, [x0, #U256_W0]
    ldp     x2, x3, [x1, #U256_W2]
    sbcs    x2, xzr, x2
    sbc     x3, xzr, x3
    stp     x2, x3, [x0, #U256_W2]
    ret
FN_END mako_u256_neg

/* u64 mako_u256_byte(u64 idx, const U256 *val) -> BE byte idx (0..31) or 0 if idx >= 32. */
FN_BEGIN mako_u256_byte
    cmp     x0, #32
    b.hs    .Lbyte_zero
    mov     x2, #31
    sub     x2, x2, x0
    ldrb    w0, [x1, x2]
    ret
.Lbyte_zero:
    mov     x0, #0
    ret
FN_END mako_u256_byte

/* void mako_u256_signextend(U256 *dst, u64 byte_idx, const U256 *val). Alias-safe. */
FN_BEGIN mako_u256_signextend
    cmp     x1, #31
    b.hs    .Lsx_copy
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x3, #31
    sub     x3, x3, x1
    lsl     x20, x3, #3             /* shift = (31 - byte_idx) * 8 */
    mov     x1, x2
    mov     x2, x20
    bl      SYM(mako_u256_shl)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_u256_sar)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lsx_copy:
    ldp     x3, x4, [x2, #U256_W0]
    ldp     x5, x6, [x2, #U256_W2]
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_u256_signextend

/* void mako_u256_div_step(U256 *q, U256 *r, const U256 *b, u64 bit_in).
 * Branchless 257-bit restoring division step: r257 = (r<<1)|(bit_in&1), trial sub b. */
FN_BEGIN mako_u256_div_step
    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    and     x3, x3, #1
    lsr     x8, x7, #63
    extr    x7, x7, x6, #63
    extr    x6, x6, x5, #63
    extr    x5, x5, x4, #63
    orr     x4, x3, x4, lsl #1

    ldp     x9, x10, [x2, #U256_W0]
    subs    x9, x4, x9
    sbcs    x10, x5, x10
    ldp     x11, x12, [x2, #U256_W2]
    sbcs    x11, x6, x11
    sbcs    x12, x7, x12
    cset    x13, cs
    orr     x13, x13, x8
    cmp     x13, #0

    csel    x4, x9, x4, ne
    csel    x5, x10, x5, ne
    csel    x6, x11, x6, ne
    csel    x7, x12, x7, ne
    stp     x4, x5, [x1, #U256_W0]
    stp     x6, x7, [x1, #U256_W2]

    ldp     x4, x5, [x0, #U256_W0]
    ldp     x6, x7, [x0, #U256_W2]
    extr    x7, x7, x6, #63
    extr    x6, x6, x5, #63
    extr    x5, x5, x4, #63
    orr     x4, x13, x4, lsl #1
    stp     x4, x5, [x0, #U256_W0]
    stp     x6, x7, [x0, #U256_W2]
    ret
FN_END mako_u256_div_step

/* void mako_u256_udivmod(U256 *q_dst, U256 *r_dst, const U256 *a, const U256 *b).
 * Unsigned Euclidean division. If b == 0, writes q = 0, r = 0 (EVM semantics). */
FN_BEGIN mako_u256_udivmod
    ldp     x4, x5, [x2, #U256_W0]
    ldp     x6, x7, [x2, #U256_W2]
    ldp     x8, x9, [x3, #U256_W0]
    ldp     x10, x11, [x3, #U256_W2]
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* q_dst */
    mov     x20, x1                 /* r_dst */
    /* q=[sp,#48], r=[sp,#80], rem_a=[sp,#112], div_b=[sp,#144] */

    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     x4, x5, [sp, #112]
    stp     x6, x7, [sp, #128]
    stp     x8, x9, [sp, #144]
    stp     x10, x11, [sp, #160]

    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ludiv_store

    mov     x21, #256
.Ludiv_loop:
    cbz     x21, .Ludiv_store
    ldp     x4, x5, [sp, #112]
    ldp     x6, x7, [sp, #128]
    lsr     x3, x7, #63
    extr    x7, x7, x6, #63
    extr    x6, x6, x5, #63
    extr    x5, x5, x4, #63
    lsl     x4, x4, #1
    stp     x4, x5, [sp, #112]
    stp     x6, x7, [sp, #128]

    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #144
    bl      SYM(mako_u256_div_step)
    sub     x21, x21, #1
    b       .Ludiv_loop

.Ludiv_store:
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [sp, #64]
    ldp     x8, x9, [sp, #80]
    ldp     x10, x11, [sp, #96]
    mov     x12, x19
    mov     x13, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    stp     x4, x5, [x12, #U256_W0]
    stp     x6, x7, [x12, #U256_W2]
    stp     x8, x9, [x13, #U256_W0]
    stp     x10, x11, [x13, #U256_W2]
    ret
FN_END mako_u256_udivmod

/* void mako_u256_sdivmod(U256 *q_dst, U256 *r_dst, const U256 *a, const U256 *b).
 * Signed 256-bit division/modulo (EVM SDIV/SMOD, incl. MIN_I256 / -1 == MIN_I256). */
FN_BEGIN mako_u256_sdivmod
    ldp     x4, x5, [x2, #U256_W0]
    ldp     x6, x7, [x2, #U256_W2]
    ldp     x8, x9, [x3, #U256_W0]
    ldp     x10, x11, [x3, #U256_W2]
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* q_dst */
    mov     x20, x1                 /* r_dst */
    /* abs_a=[sp,#64], abs_b=[sp,#96] */
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    stp     x8, x9, [sp, #96]
    stp     x10, x11, [sp, #112]

    lsr     x23, x7, #63            /* sign_a */
    lsr     x21, x11, #63           /* sign_b */
    eor     x24, x23, x21           /* sign_q = sign_a ^ sign_b */

    cbz     x23, .Lsdiv_prep_b
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_u256_neg)

.Lsdiv_prep_b:
    cbz     x21, .Lsdiv_call
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_u256_neg)

.Lsdiv_call:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_u256_udivmod)

    cbz     x24, .Lsdiv_fix_r
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_u256_neg)

.Lsdiv_fix_r:
    cbz     x23, .Lsdiv_done
    mov     x0, x20
    mov     x1, x20
    bl      SYM(mako_u256_neg)

.Lsdiv_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_u256_sdivmod

/* void mako_u256_addmod(U256 *dst, const U256 *a, const U256 *b, const U256 *n).
 * Exact (a + b) mod n without 256-bit overflow; 0 if n == 0. Alias-safe. */
FN_BEGIN mako_u256_addmod
    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    ldp     x8, x9, [x2, #U256_W0]
    ldp     x10, x11, [x2, #U256_W2]
    ldp     x12, x13, [x3, #U256_W0]
    ldp     x14, x15, [x3, #U256_W2]
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* dst */
    /* q_tmp=[sp,#48], a_red=[sp,#80], b_red=[sp,#112], n_copy=[sp,#144] */
    stp     x4, x5, [sp, #80]
    stp     x6, x7, [sp, #96]
    stp     x8, x9, [sp, #112]
    stp     x10, x11, [sp, #128]
    stp     x12, x13, [sp, #144]
    stp     x14, x15, [sp, #160]

    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Laddmod_zero

    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #80
    add     x3, sp, #144
    bl      SYM(mako_u256_udivmod)

    add     x0, sp, #48
    add     x1, sp, #112
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_u256_udivmod)

    add     x0, sp, #80
    add     x1, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_u256_add)
    cbnz    x0, .Laddmod_sub

    add     x0, sp, #80
    add     x1, sp, #144
    bl      SYM(mako_u256_cmp)
    tbnz    x0, #63, .Laddmod_store

.Laddmod_sub:
    add     x0, sp, #80
    add     x1, sp, #80
    add     x2, sp, #144
    bl      SYM(mako_u256_sub)

.Laddmod_store:
    ldp     x4, x5, [sp, #80]
    ldp     x6, x7, [sp, #96]
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    stp     x4, x5, [x12, #U256_W0]
    stp     x6, x7, [x12, #U256_W2]
    ret

.Laddmod_zero:
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    stp     xzr, xzr, [x12, #U256_W0]
    stp     xzr, xzr, [x12, #U256_W2]
    ret
FN_END mako_u256_addmod

/* void mako_u512_rem_u256(U256 *rem_dst, const U512 *x, const U256 *n).
 * Exact x mod n for 512-bit x and 256-bit n; 0 if n == 0. Alias-safe. */
FN_BEGIN mako_u512_rem_u256
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldp     x8, x9, [x1, #32]
    ldp     x10, x11, [x1, #48]
    ldp     x12, x13, [x2, #U256_W0]
    ldp     x14, x15, [x2, #U256_W2]
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* rem_dst */
    /* q_tmp=[sp,#48], r/x_hi=[sp,#80], rem_lo=[sp,#112], n_copy=[sp,#144] */
    stp     x8, x9, [sp, #80]
    stp     x10, x11, [sp, #96]
    stp     x4, x5, [sp, #112]
    stp     x6, x7, [sp, #128]
    stp     x12, x13, [sp, #144]
    stp     x14, x15, [sp, #160]

    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lrem512_zero

    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #80
    add     x3, sp, #144
    bl      SYM(mako_u256_udivmod)

    mov     x21, #256
.Lrem512_loop:
    cbz     x21, .Lrem512_store
    ldp     x4, x5, [sp, #112]
    ldp     x6, x7, [sp, #128]
    lsr     x3, x7, #63
    extr    x7, x7, x6, #63
    extr    x6, x6, x5, #63
    extr    x5, x5, x4, #63
    lsl     x4, x4, #1
    stp     x4, x5, [sp, #112]
    stp     x6, x7, [sp, #128]

    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #144
    bl      SYM(mako_u256_div_step)
    sub     x21, x21, #1
    b       .Lrem512_loop

.Lrem512_store:
    ldp     x4, x5, [sp, #80]
    ldp     x6, x7, [sp, #96]
    mov     x12, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    stp     x4, x5, [x12, #U256_W0]
    stp     x6, x7, [x12, #U256_W2]
    ret

.Lrem512_zero:
    mov     x12, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    stp     xzr, xzr, [x12, #U256_W0]
    stp     xzr, xzr, [x12, #U256_W2]
    ret
FN_END mako_u512_rem_u256

/* void mako_u256_mulmod(U256 *dst, const U256 *a, const U256 *b, const U256 *n).
 * Exact (a * b) mod n without 256-bit overflow; 0 if n == 0. Alias-safe. */
FN_BEGIN mako_u256_mulmod
    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    ldp     x8, x9, [x2, #U256_W0]
    ldp     x10, x11, [x2, #U256_W2]
    ldp     x12, x13, [x3, #U256_W0]
    ldp     x14, x15, [x3, #U256_W2]
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* dst */
    /* a_cp=[sp,#32], b_cp=[sp,#64], n_cp=[sp,#96], prod512=[sp,#128..#191] */
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]

    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lmulmod_zero

    add     x0, sp, #128
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_mul_wide)

    add     x0, sp, #32
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_u512_rem_u256)

    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    stp     x4, x5, [x12, #U256_W0]
    stp     x6, x7, [x12, #U256_W2]
    ret

.Lmulmod_zero:
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    stp     xzr, xzr, [x12, #U256_W0]
    stp     xzr, xzr, [x12, #U256_W2]
    ret
FN_END mako_u256_mulmod

/* void mako_u256_exp(U256 *dst, const U256 *base, const U256 *exp).
 * Computes base^exp mod 2^256 (0^0 == 1 per EVM). Alias-safe. */
FN_BEGIN mako_u256_exp
    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    ldp     x8, x9, [x2, #U256_W0]
    ldp     x10, x11, [x2, #U256_W2]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* dst */
    /* res=[sp,#48], cur_base=[sp,#80], cur_exp=[sp,#112] */

    mov     x3, #1
    stp     x3, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     x4, x5, [sp, #80]
    stp     x6, x7, [sp, #96]
    stp     x8, x9, [sp, #112]
    stp     x10, x11, [sp, #128]

    mov     x20, #256
.Lexp_loop:
    cbz     x20, .Lexp_done
    add     x0, sp, #112
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lexp_done

    ldr     x3, [sp, #112]
    tbz     x3, #0, .Lexp_sq
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_u256_mul)

.Lexp_sq:
    add     x0, sp, #80
    add     x1, sp, #80
    add     x2, sp, #80
    bl      SYM(mako_u256_mul)

    add     x0, sp, #112
    add     x1, sp, #112
    mov     x2, #1
    bl      SYM(mako_u256_shr)

    sub     x20, x20, #1
    b       .Lexp_loop

.Lexp_done:
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [sp, #64]
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     x4, x5, [x12, #U256_W0]
    stp     x6, x7, [x12, #U256_W2]
    ret
FN_END mako_u256_exp
