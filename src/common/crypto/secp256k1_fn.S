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
 *   void mako_secp_fn_reduce512(U256 *dst, const U512 *prod)
 *   void mako_secp_fn_mul(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_secp_fn_sqr(U256 *dst, const U256 *a)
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

/* void mako_secp_fn_reduce512(U256 *dst, const U512 *prod).
 * Constant-time exact 512-bit reduction mod n via 3 folds with NC = 2^256 - n. */
FN_BEGIN mako_secp_fn_reduce512
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* acc_lo[4]=#32, prod_tmp[8]=#64, acc_hi[4]=#128 */
    mov     x19, x0
    ADR_PAGE(x20, SYM(mako_secp_nc))
    ADD_PAGEOFF(x20, SYM(mako_secp_nc))
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]

    /* Fold 1: P1 = H * NC (< 2^385), S1 = L + P1 = L1 + H1*2^256 (H1 < 2^130). */
    add     x0, sp, #64
    add     x1, x1, #32
    mov     x2, x20
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_add)
    stp     x0, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #128
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_u256_add)

    /* Fold 2: P2 = H1 * NC (< 2^259), S2 = L1 + P2 = L2 + c2*2^256 (c2 <= 8). */
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, x20
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_add)
    ldr     x10, [sp, #96]
    add     x2, x10, x0                /* c2 <= 8 */

    /* Fold 3: P3 = c2 * NC (< 2^132), T + c3*2^256 = L2 + P3 (< 2*n). */
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_u256_mul_u64)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_add)

    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_secp_fn_reduce_once)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_secp_fn_reduce512

/* void mako_secp_fn_mul(U256 *dst, const U256 *a, const U256 *b). Alias-safe. */
FN_BEGIN mako_secp_fn_mul
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_mul_wide)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_secp_fn_reduce512)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_secp_fn_mul

/* void mako_secp_fn_sqr(U256 *dst, const U256 *a). Alias-safe. */
FN_BEGIN mako_secp_fn_sqr
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    bl      SYM(mako_secp_fn_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_secp_fn_sqr

/* void mako_secp_fn_inv(U256 *dst, const U256 *a).
 * Constant-time Fermat inversion a^(n-2) mod n via 256-bit MSB-to-LSB binary exp. */
FN_BEGIN mako_secp_fn_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#48, res=#80, tmp=#112 */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    mov     x6, #1
    stp     x6, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    ADR_PAGE(x20, SYM(mako_secp_nm2))
    ADD_PAGEOFF(x20, SYM(mako_secp_nm2))
    mov     x21, #256

.Lfn_inv_loop:
    cbz     x21, .Lfn_inv_done
    sub     x21, x21, #1
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #112
    add     x1, sp, #80
    add     x2, sp, #48
    bl      SYM(mako_secp_fn_mul)
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    and     x2, x4, #1
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_secp_fp_cmov)
    b       .Lfn_inv_loop

.Lfn_inv_done:
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_secp_fn_inv
