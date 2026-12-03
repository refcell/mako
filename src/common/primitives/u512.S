/* 512-bit unsigned integer primitives in pure AArch64 assembly (8 x u64 LE limbs). */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* u64 mako_u512_add(U512 *dst, const U512 *a, const U512 *b) -> carry (0 or 1).
 * Alias-safe for dst == a, dst == b, or dst == a == b. */
FN_BEGIN mako_u512_add
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x2, #0]
    adds    x3, x3, x5
    adcs    x4, x4, x6
    stp     x3, x4, [x0, #0]
    ldp     x3, x4, [x1, #16]
    ldp     x5, x6, [x2, #16]
    adcs    x3, x3, x5
    adcs    x4, x4, x6
    stp     x3, x4, [x0, #16]
    ldp     x3, x4, [x1, #32]
    ldp     x5, x6, [x2, #32]
    adcs    x3, x3, x5
    adcs    x4, x4, x6
    stp     x3, x4, [x0, #32]
    ldp     x3, x4, [x1, #48]
    ldp     x5, x6, [x2, #48]
    adcs    x3, x3, x5
    adcs    x4, x4, x6
    stp     x3, x4, [x0, #48]
    adc     x0, xzr, xzr
    ret
FN_END mako_u512_add

/* u64 mako_u512_sub(U512 *dst, const U512 *a, const U512 *b) -> borrow (0 or 1).
 * Alias-safe for dst == a, dst == b, or dst == a == b. */
FN_BEGIN mako_u512_sub
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x2, #0]
    subs    x3, x3, x5
    sbcs    x4, x4, x6
    stp     x3, x4, [x0, #0]
    ldp     x3, x4, [x1, #16]
    ldp     x5, x6, [x2, #16]
    sbcs    x3, x3, x5
    sbcs    x4, x4, x6
    stp     x3, x4, [x0, #16]
    ldp     x3, x4, [x1, #32]
    ldp     x5, x6, [x2, #32]
    sbcs    x3, x3, x5
    sbcs    x4, x4, x6
    stp     x3, x4, [x0, #32]
    ldp     x3, x4, [x1, #48]
    ldp     x5, x6, [x2, #48]
    sbcs    x3, x3, x5
    sbcs    x4, x4, x6
    stp     x3, x4, [x0, #48]
    cset    x0, cc
    ret
FN_END mako_u512_sub

/* i64 mako_u512_cmp(const U512 *a, const U512 *b) -> -1 if a<b, 0 if a==b, 1 if a>b. */
FN_BEGIN mako_u512_cmp
    ldr     x2, [x0, #56]
    ldr     x3, [x1, #56]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #48]
    ldr     x3, [x1, #48]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #40]
    ldr     x3, [x1, #40]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #32]
    ldr     x3, [x1, #32]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #24]
    ldr     x3, [x1, #24]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #16]
    ldr     x3, [x1, #16]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #8]
    ldr     x3, [x1, #8]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    ldr     x2, [x0, #0]
    ldr     x3, [x1, #0]
    cmp     x2, x3
    b.ne    .Lu512_cmp_diff
    mov     x0, #0
    ret
.Lu512_cmp_diff:
    mov     x0, #1
    mov     x4, #-1
    csel    x0, x0, x4, hi
    ret
FN_END mako_u512_cmp

/* u64 mako_u512_is_zero(const U512 *a) -> 1 if a == 0, else 0 (constant-time). */
FN_BEGIN mako_u512_is_zero
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ldp     x5, x6, [x0, #32]
    ldp     x7, x8, [x0, #48]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x7, x7, x8
    orr     x1, x1, x3
    orr     x5, x5, x7
    orr     x1, x1, x5
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_u512_is_zero

/* u64 mako_u512_eq(const U512 *a, const U512 *b) -> 1 if a == b, else 0 (constant-time). */
FN_BEGIN mako_u512_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    ldp     x2, x3, [x0, #32]
    ldp     x4, x5, [x1, #32]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    ldp     x2, x3, [x0, #48]
    ldp     x4, x5, [x1, #48]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_u512_eq

/* void mako_u512_from_be(U512 *dst, const u8 *src64). Alias-safe for dst == src64. */
FN_BEGIN mako_u512_from_be
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    stp     x9, x8, [x0, #0]
    stp     x7, x6, [x0, #16]
    stp     x5, x4, [x0, #32]
    stp     x3, x2, [x0, #48]
    ret
FN_END mako_u512_from_be

/* void mako_u512_to_be(u8 *dst64, const U512 *src). Alias-safe for dst64 == src. */
FN_BEGIN mako_u512_to_be
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    stp     x9, x8, [x0, #0]
    stp     x7, x6, [x0, #16]
    stp     x5, x4, [x0, #32]
    stp     x3, x2, [x0, #48]
    ret
FN_END mako_u512_to_be

/* u64 mako_u512_shl1(U512 *dst, const U512 *a) -> carry_out (0 or 1). Alias-safe. */
FN_BEGIN mako_u512_shl1
    ldp     x2, x3, [x1, #0]
    adds    x2, x2, x2
    adcs    x3, x3, x3
    stp     x2, x3, [x0, #0]
    ldp     x2, x3, [x1, #16]
    adcs    x2, x2, x2
    adcs    x3, x3, x3
    stp     x2, x3, [x0, #16]
    ldp     x2, x3, [x1, #32]
    adcs    x2, x2, x2
    adcs    x3, x3, x3
    stp     x2, x3, [x0, #32]
    ldp     x2, x3, [x1, #48]
    adcs    x2, x2, x2
    adcs    x3, x3, x3
    stp     x2, x3, [x0, #48]
    adc     x0, xzr, xzr
    ret
FN_END mako_u512_shl1

/* u64 mako_u512_shr1(U512 *dst, const U512 *a) -> bit0_out (0 or 1). Alias-safe. */
FN_BEGIN mako_u512_shr1
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    and     x10, x2, #1
    extr    x2, x3, x2, #1
    extr    x3, x4, x3, #1
    extr    x4, x5, x4, #1
    extr    x5, x6, x5, #1
    extr    x6, x7, x6, #1
    extr    x7, x8, x7, #1
    extr    x8, x9, x8, #1
    lsr     x9, x9, #1
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    mov     x0, x10
    ret
FN_END mako_u512_shr1

/* u64 mako_u512_bitlen(const U512 *a) -> bit length in [0..512]. */
FN_BEGIN mako_u512_bitlen
    ldr     x1, [x0, #56]
    cbnz    x1, .Lbl_7
    ldr     x1, [x0, #48]
    cbnz    x1, .Lbl_6
    ldr     x1, [x0, #40]
    cbnz    x1, .Lbl_5
    ldr     x1, [x0, #32]
    cbnz    x1, .Lbl_4
    ldr     x1, [x0, #24]
    cbnz    x1, .Lbl_3
    ldr     x1, [x0, #16]
    cbnz    x1, .Lbl_2
    ldr     x1, [x0, #8]
    cbnz    x1, .Lbl_1
    ldr     x1, [x0, #0]
    cbnz    x1, .Lbl_0
    mov     x0, #0
    ret
.Lbl_7:
    mov     x2, #512
    b       .Lbl_fin
.Lbl_6:
    mov     x2, #448
    b       .Lbl_fin
.Lbl_5:
    mov     x2, #384
    b       .Lbl_fin
.Lbl_4:
    mov     x2, #320
    b       .Lbl_fin
.Lbl_3:
    mov     x2, #256
    b       .Lbl_fin
.Lbl_2:
    mov     x2, #192
    b       .Lbl_fin
.Lbl_1:
    mov     x2, #128
    b       .Lbl_fin
.Lbl_0:
    mov     x2, #64
.Lbl_fin:
    clz     x1, x1
    sub     x0, x2, x1
    ret
FN_END mako_u512_bitlen
