/* 256-bit unsigned integer primitives in pure AArch64 assembly (4 x u64 LE limbs). */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* u64 mako_u256_add(U256 *dst, const U256 *a, const U256 *b) -> carry (0 or 1).
 * Alias-safe for dst == a, dst == b, or dst == a == b. */
FN_BEGIN mako_u256_add
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x2, #U256_W0]
    adds    x3, x3, x5
    adcs    x4, x4, x6
    stp     x3, x4, [x0, #U256_W0]
    ldp     x3, x4, [x1, #U256_W2]
    ldp     x5, x6, [x2, #U256_W2]
    adcs    x3, x3, x5
    adcs    x4, x4, x6
    stp     x3, x4, [x0, #U256_W2]
    adc     x0, xzr, xzr
    ret
FN_END mako_u256_add

/* u64 mako_u256_sub(U256 *dst, const U256 *a, const U256 *b) -> borrow (0 or 1).
 * Alias-safe for dst == a, dst == b, or dst == a == b. */
FN_BEGIN mako_u256_sub
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x2, #U256_W0]
    subs    x3, x3, x5
    sbcs    x4, x4, x6
    stp     x3, x4, [x0, #U256_W0]
    ldp     x3, x4, [x1, #U256_W2]
    ldp     x5, x6, [x2, #U256_W2]
    sbcs    x3, x3, x5
    sbcs    x4, x4, x6
    stp     x3, x4, [x0, #U256_W2]
    cset    x0, cc
    ret
FN_END mako_u256_sub

/* i64 mako_u256_cmp(const U256 *a, const U256 *b) -> -1 if a<b, 0 if a==b, 1 if a>b. */
FN_BEGIN mako_u256_cmp
    ldr     x2, [x0, #U256_W3]
    ldr     x3, [x1, #U256_W3]
    cmp     x2, x3
    b.ne    .Lu256_cmp_diff
    ldr     x2, [x0, #U256_W2]
    ldr     x3, [x1, #U256_W2]
    cmp     x2, x3
    b.ne    .Lu256_cmp_diff
    ldr     x2, [x0, #U256_W1]
    ldr     x3, [x1, #U256_W1]
    cmp     x2, x3
    b.ne    .Lu256_cmp_diff
    ldr     x2, [x0, #U256_W0]
    ldr     x3, [x1, #U256_W0]
    cmp     x2, x3
    b.ne    .Lu256_cmp_diff
    mov     x0, #0
    ret
.Lu256_cmp_diff:
    mov     x0, #1
    mov     x4, #-1
    csel    x0, x0, x4, hi
    ret
FN_END mako_u256_cmp

/* u64 mako_u256_is_zero(const U256 *a) -> 1 if a == 0, else 0 (constant-time). */
FN_BEGIN mako_u256_is_zero
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_u256_is_zero

/* u64 mako_u256_eq(const U256 *a, const U256 *b) -> 1 if a == b, else 0 (constant-time). */
FN_BEGIN mako_u256_eq
    ldp     x2, x3, [x0, #U256_W0]
    ldp     x4, x5, [x1, #U256_W0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #U256_W2]
    ldp     x4, x5, [x1, #U256_W2]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_u256_eq

/* u64 mako_bswap64(u64 val) -> byte-swapped u64. */
FN_BEGIN mako_bswap64
    rev     x0, x0
    ret
FN_END mako_bswap64

/* u64 mako_clz64(u64 val) -> leading zero bit count (0..64). */
FN_BEGIN mako_clz64
    clz     x0, x0
    ret
FN_END mako_clz64
