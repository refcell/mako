/* Deterministic PRNG (SplitMix64 + xoshiro256**) for DST and seeded fuzzing. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* u64 mako_splitmix64(u64 *state) -> next u64. */
FN_BEGIN mako_splitmix64
    ldr     x1, [x0]
    movz    x2, #0x7c15
    movk    x2, #0x7f4a, lsl #16
    movk    x2, #0x79b9, lsl #32
    movk    x2, #0x9e37, lsl #48
    add     x1, x1, x2
    str     x1, [x0]

    eor     x1, x1, x1, lsr #30
    movz    x2, #0xe5b9
    movk    x2, #0x1ce4, lsl #16
    movk    x2, #0x476d, lsl #32
    movk    x2, #0xbf58, lsl #48
    mul     x1, x1, x2

    eor     x1, x1, x1, lsr #27
    movz    x2, #0x11eb
    movk    x2, #0x1331, lsl #16
    movk    x2, #0x49bb, lsl #32
    movk    x2, #0x94d0, lsl #48
    mul     x1, x1, x2

    eor     x0, x1, x1, lsr #31
    ret
FN_END mako_splitmix64

/* void mako_prng_seed(u64 state[4], u64 seed). */
FN_BEGIN mako_prng_seed
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    str     x1, [sp, #32]

    add     x0, sp, #32
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #PRNG_S0]

    add     x0, sp, #32
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #PRNG_S1]

    add     x0, sp, #32
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #PRNG_S2]

    add     x0, sp, #32
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #PRNG_S3]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_prng_seed

/* u64 mako_prng_next(u64 state[4]) -> xoshiro256** output. */
FN_BEGIN mako_prng_next
    ldp     x1, x2, [x0, #PRNG_S0]
    ldp     x3, x4, [x0, #PRNG_S2]

    /* result = rotl(s1 * 5, 7) * 9 */
    add     x5, x2, x2, lsl #2
    ror     x5, x5, #57
    add     x5, x5, x5, lsl #3

    /* t = s1 << 17 */
    lsl     x6, x2, #17
    eor     x3, x3, x1
    eor     x4, x4, x2
    eor     x2, x2, x3
    eor     x1, x1, x4
    eor     x3, x3, x6
    ror     x4, x4, #19

    stp     x1, x2, [x0, #PRNG_S0]
    stp     x3, x4, [x0, #PRNG_S2]
    mov     x0, x5
    ret
FN_END mako_prng_next
