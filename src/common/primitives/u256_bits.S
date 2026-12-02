/* 256-bit big-endian conversion, bitwise ops, shifts, and signed compares (AArch64). */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* void mako_u256_from_be(U256 *dst, const u8 src[32]). Alias-safe for dst == src. */
FN_BEGIN mako_u256_from_be
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_u256_from_be

/* void mako_u256_to_be(u8 dst[32], const U256 *src). Alias-safe for dst == src. */
FN_BEGIN mako_u256_to_be
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x5, x4, [x0, #0]
    stp     x3, x2, [x0, #16]
    ret
FN_END mako_u256_to_be

/* void mako_u256_and(U256 *dst, const U256 *a, const U256 *b). Alias-safe. */
FN_BEGIN mako_u256_and
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x2, #U256_W0]
    and     x3, x3, x5
    and     x4, x4, x6
    stp     x3, x4, [x0, #U256_W0]
    ldp     x3, x4, [x1, #U256_W2]
    ldp     x5, x6, [x2, #U256_W2]
    and     x3, x3, x5
    and     x4, x4, x6
    stp     x3, x4, [x0, #U256_W2]
    ret
FN_END mako_u256_and

/* void mako_u256_or(U256 *dst, const U256 *a, const U256 *b). Alias-safe. */
FN_BEGIN mako_u256_or
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x2, #U256_W0]
    orr     x3, x3, x5
    orr     x4, x4, x6
    stp     x3, x4, [x0, #U256_W0]
    ldp     x3, x4, [x1, #U256_W2]
    ldp     x5, x6, [x2, #U256_W2]
    orr     x3, x3, x5
    orr     x4, x4, x6
    stp     x3, x4, [x0, #U256_W2]
    ret
FN_END mako_u256_or

/* void mako_u256_xor(U256 *dst, const U256 *a, const U256 *b). Alias-safe. */
FN_BEGIN mako_u256_xor
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x2, #U256_W0]
    eor     x3, x3, x5
    eor     x4, x4, x6
    stp     x3, x4, [x0, #U256_W0]
    ldp     x3, x4, [x1, #U256_W2]
    ldp     x5, x6, [x2, #U256_W2]
    eor     x3, x3, x5
    eor     x4, x4, x6
    stp     x3, x4, [x0, #U256_W2]
    ret
FN_END mako_u256_xor

/* void mako_u256_not(U256 *dst, const U256 *a). Alias-safe. */
FN_BEGIN mako_u256_not
    ldp     x2, x3, [x1, #U256_W0]
    mvn     x2, x2
    mvn     x3, x3
    stp     x2, x3, [x0, #U256_W0]
    ldp     x2, x3, [x1, #U256_W2]
    mvn     x2, x2
    mvn     x3, x3
    stp     x2, x3, [x0, #U256_W2]
    ret
FN_END mako_u256_not

/* void mako_u256_shl(U256 *dst, const U256 *a, u64 shift). Branchless, alias-safe. */
FN_BEGIN mako_u256_shl
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    tst     x2, #128
    csel    x6, x4, x6, ne
    csel    x5, x3, x5, ne
    csel    x4, xzr, x4, ne
    csel    x3, xzr, x3, ne
    tst     x2, #64
    csel    x6, x5, x6, ne
    csel    x5, x4, x5, ne
    csel    x4, x3, x4, ne
    csel    x3, xzr, x3, ne
    ands    x7, x2, #63
    neg     x9, x7
    lsl     x6, x6, x7
    lsr     x10, x5, x9
    csel    x10, xzr, x10, eq
    orr     x6, x6, x10
    lsl     x5, x5, x7
    lsr     x10, x4, x9
    csel    x10, xzr, x10, eq
    orr     x5, x5, x10
    lsl     x4, x4, x7
    lsr     x10, x3, x9
    csel    x10, xzr, x10, eq
    orr     x4, x4, x10
    lsl     x3, x3, x7
    cmp     x2, #256
    csel    x3, xzr, x3, hs
    csel    x4, xzr, x4, hs
    csel    x5, xzr, x5, hs
    csel    x6, xzr, x6, hs
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_u256_shl

/* void mako_u256_shr(U256 *dst, const U256 *a, u64 shift). Branchless, alias-safe. */
FN_BEGIN mako_u256_shr
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    tst     x2, #128
    csel    x3, x5, x3, ne
    csel    x4, x6, x4, ne
    csel    x5, xzr, x5, ne
    csel    x6, xzr, x6, ne
    tst     x2, #64
    csel    x3, x4, x3, ne
    csel    x4, x5, x4, ne
    csel    x5, x6, x5, ne
    csel    x6, xzr, x6, ne
    ands    x7, x2, #63
    neg     x9, x7
    lsr     x3, x3, x7
    lsl     x10, x4, x9
    csel    x10, xzr, x10, eq
    orr     x3, x3, x10
    lsr     x4, x4, x7
    lsl     x10, x5, x9
    csel    x10, xzr, x10, eq
    orr     x4, x4, x10
    lsr     x5, x5, x7
    lsl     x10, x6, x9
    csel    x10, xzr, x10, eq
    orr     x5, x5, x10
    lsr     x6, x6, x7
    cmp     x2, #256
    csel    x3, xzr, x3, hs
    csel    x4, xzr, x4, hs
    csel    x5, xzr, x5, hs
    csel    x6, xzr, x6, hs
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_u256_shr

/* void mako_u256_sar(U256 *dst, const U256 *a, u64 shift). Branchless, alias-safe. */
FN_BEGIN mako_u256_sar
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    asr     x8, x6, #63
    tst     x2, #128
    csel    x3, x5, x3, ne
    csel    x4, x6, x4, ne
    csel    x5, x8, x5, ne
    csel    x6, x8, x6, ne
    tst     x2, #64
    csel    x3, x4, x3, ne
    csel    x4, x5, x4, ne
    csel    x5, x6, x5, ne
    csel    x6, x8, x6, ne
    ands    x7, x2, #63
    neg     x9, x7
    lsr     x3, x3, x7
    lsl     x10, x4, x9
    csel    x10, xzr, x10, eq
    orr     x3, x3, x10
    lsr     x4, x4, x7
    lsl     x10, x5, x9
    csel    x10, xzr, x10, eq
    orr     x4, x4, x10
    lsr     x5, x5, x7
    lsl     x10, x6, x9
    csel    x10, xzr, x10, eq
    orr     x5, x5, x10
    asr     x6, x6, x7
    cmp     x2, #256
    csel    x3, x8, x3, hs
    csel    x4, x8, x4, hs
    csel    x5, x8, x5, hs
    csel    x6, x8, x6, hs
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_u256_sar

/* u64 mako_u256_slt(const U256 *a, const U256 *b) -> 1 if (i256)a < (i256)b else 0. */
FN_BEGIN mako_u256_slt
    ldp     x2, x3, [x0, #U256_W0]
    ldp     x4, x5, [x1, #U256_W0]
    subs    xzr, x2, x4
    sbcs    xzr, x3, x5
    ldp     x2, x3, [x0, #U256_W2]
    ldp     x4, x5, [x1, #U256_W2]
    sbcs    xzr, x2, x4
    eor     x3, x3, #0x8000000000000000
    eor     x5, x5, #0x8000000000000000
    sbcs    xzr, x3, x5
    cset    x0, cc
    ret
FN_END mako_u256_slt

/* u64 mako_u256_sgt(const U256 *a, const U256 *b) -> 1 if (i256)a > (i256)b else 0. */
FN_BEGIN mako_u256_sgt
    ldp     x2, x3, [x0, #U256_W0]
    ldp     x4, x5, [x1, #U256_W0]
    subs    xzr, x4, x2
    sbcs    xzr, x5, x3
    ldp     x2, x3, [x0, #U256_W2]
    ldp     x4, x5, [x1, #U256_W2]
    sbcs    xzr, x4, x2
    eor     x3, x3, #0x8000000000000000
    eor     x5, x5, #0x8000000000000000
    sbcs    xzr, x5, x3
    cset    x0, cc
    ret
FN_END mako_u256_sgt
