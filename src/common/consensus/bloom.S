/* 2048-bit Ethereum Yellow Paper Logs Bloom filter (M_3:2048) in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* void mako_bloom_zero(u8 bloom[256]). Zeroes 256-byte bloom filter. */
FN_BEGIN mako_bloom_zero
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    stp     xzr, xzr, [x0, #160]
    stp     xzr, xzr, [x0, #176]
    stp     xzr, xzr, [x0, #192]
    stp     xzr, xzr, [x0, #208]
    stp     xzr, xzr, [x0, #224]
    stp     xzr, xzr, [x0, #240]
    ret
FN_END mako_bloom_zero

/* void mako_bloom_accrue_hash(u8 bloom[256], const u8 hash[32]).
 * Sets the 3 Yellow Paper bloom bits derived from hash[0..5] (BE 11-bit indices). */
FN_BEGIN mako_bloom_accrue_hash
    ldrb    w2, [x1, #0]
    ldrb    w3, [x1, #1]
    ldrb    w4, [x1, #2]
    ldrb    w5, [x1, #3]
    ldrb    w6, [x1, #4]
    ldrb    w7, [x1, #5]

    /* Bit 0: idx = ((h0 << 8) | h1) & 0x7ff; byte = 255 - (idx >> 3); mask = 1 << (idx & 7) */
    orr     w2, w3, w2, lsl #8
    and     x2, x2, #0x7ff
    mov     x8, #255
    sub     x9, x8, x2, lsr #3
    and     x10, x2, #7
    mov     w11, #1
    lsl     w10, w11, w10
    ldrb    w12, [x0, x9]
    orr     w12, w12, w10
    strb    w12, [x0, x9]

    /* Bit 1: h2, h3 */
    orr     w4, w5, w4, lsl #8
    and     x4, x4, #0x7ff
    sub     x9, x8, x4, lsr #3
    and     x10, x4, #7
    lsl     w10, w11, w10
    ldrb    w12, [x0, x9]
    orr     w12, w12, w10
    strb    w12, [x0, x9]

    /* Bit 2: h4, h5 */
    orr     w6, w7, w6, lsl #8
    and     x6, x6, #0x7ff
    sub     x9, x8, x6, lsr #3
    and     x10, x6, #7
    lsl     w10, w11, w10
    ldrb    w12, [x0, x9]
    orr     w12, w12, w10
    strb    w12, [x0, x9]
    ret
FN_END mako_bloom_accrue_hash

/* void mako_bloom_accrue(u8 bloom[256], const u8 *data, u64 len). */
FN_BEGIN mako_bloom_accrue
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* hash[32] at [sp,#32..#63] */
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bloom_accrue_hash)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bloom_accrue

/* u64 mako_bloom_contains_hash(const u8 bloom[256], const u8 hash[32]) -> 1 or 0. */
FN_BEGIN mako_bloom_contains_hash
    ldrb    w2, [x1, #0]
    ldrb    w3, [x1, #1]
    ldrb    w4, [x1, #2]
    ldrb    w5, [x1, #3]
    ldrb    w6, [x1, #4]
    ldrb    w7, [x1, #5]

    mov     x8, #255
    mov     w11, #1

    orr     w2, w3, w2, lsl #8
    and     x2, x2, #0x7ff
    sub     x9, x8, x2, lsr #3
    and     x10, x2, #7
    ldrb    w12, [x0, x9]
    lsr     w12, w12, w10
    and     w13, w12, w11

    orr     w4, w5, w4, lsl #8
    and     x4, x4, #0x7ff
    sub     x9, x8, x4, lsr #3
    and     x10, x4, #7
    ldrb    w12, [x0, x9]
    lsr     w12, w12, w10
    and     w13, w13, w12

    orr     w6, w7, w6, lsl #8
    and     x6, x6, #0x7ff
    sub     x9, x8, x6, lsr #3
    and     x10, x6, #7
    ldrb    w12, [x0, x9]
    lsr     w12, w12, w10
    and     w0, w13, w12
    ret
FN_END mako_bloom_contains_hash

/* u64 mako_bloom_contains(const u8 bloom[256], const u8 *data, u64 len) -> 1 or 0. */
FN_BEGIN mako_bloom_contains
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bloom_contains_hash)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bloom_contains

/* void mako_bloom_or(u8 dst[256], const u8 a[256], const u8 b[256]). Alias-safe. */
FN_BEGIN mako_bloom_or
    mov     x3, #0
.Lblor_loop:
    cmp     x3, #BLOOM_SIZE
    b.hs    .Lblor_done
    ldr     x4, [x1, x3]
    ldr     x5, [x2, x3]
    orr     x4, x4, x5
    str     x4, [x0, x3]
    add     x3, x3, #8
    b       .Lblor_loop
.Lblor_done:
    ret
FN_END mako_bloom_or

/* void mako_bloom_accrue_log(u8 bloom[256], const MakoLog *log).
 * Accrues log.address (20B) and log.topics[0..min(num_topics,4)-1] (each 32B). */
FN_BEGIN mako_bloom_accrue_log
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* bloom */
    mov     x20, x1                 /* log */

    add     x1, x20, #LOG_ADDR
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bloom_accrue)

    ldr     x21, [x20, #LOG_NUM_TOPICS]
    cmp     x21, #4
    mov     x3, #4
    csel    x21, x3, x21, hi        /* clamp to 4 */
    mov     x22, #0                 /* i = 0 */
.Lblog_loop:
    cmp     x22, x21
    b.hs    .Lblog_done
    mov     x0, x19
    add     x1, x20, #LOG_TOPICS
    add     x1, x1, x22, lsl #5     /* + i * 32 */
    mov     x2, #B256_SIZE
    bl      SYM(mako_bloom_accrue)
    add     x22, x22, #1
    b       .Lblog_loop
.Lblog_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bloom_accrue_log
