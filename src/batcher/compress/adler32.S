/* RFC 1950 Adler-32 checksum in pure AArch64 assembly (ARMv8 NEON + branchless mod 65521).
 *
 * Exports:
 *   u64 mako_adler32_step(u64 packed_adler, u64 byte) -> packed_adler'
 *   u64 mako_adler32_mod65521(u32 x) -> x mod 65521 (branchless, zero UDIV/MUL)
 *   u64 mako_adler32_neon16(u64 packed_adler, const u8 *p16) -> packed_adler'
 *   u64 mako_adler32_neon_chunk(u64 packed_adler, const u8 *src, u64 nblocks) -> packed_adler'
 *   u64 mako_adler32_update(u64 init_adler, const u8 *src, u64 len) -> adler
 *   u64 mako_adler32(const u8 *src, u64 len) -> adler
 *
 * Format: packed_adler = (s2 << 16) | s1, with 0 <= s1 < 65521 and 0 <= s2 < 65521.
 * NEON processes 16 bytes/iter with NMAX = 347*16 = 5552 bytes deferred reduction.
 */
#include "mako/abi.inc"

/* u64 mako_adler32_step(u64 packed_adler, u64 byte) -> packed_adler'. */
FN_BEGIN mako_adler32_step
    movz    w3, #0xfff1
    and     w2, w0, #0xffff
    lsr     w4, w0, #16
    and     w1, w1, #0xff
    add     w2, w2, w1
    sub     w5, w2, w3
    cmp     w2, w3
    csel    w2, w5, w2, hs
    add     w4, w4, w2
    sub     w5, w4, w3
    cmp     w4, w3
    csel    w4, w5, w4, hs
    orr     w0, w2, w4, lsl #16
    ret
FN_END mako_adler32_step

/* u64 mako_adler32_mod65521(u32 x) -> x mod 65521 (branchless, zero UDIV/MUL).
 * Uses 65536 === 15 (mod 65521): two shift-sub folds + one conditional subtract. */
FN_BEGIN mako_adler32_mod65521
    lsr     w1, w0, #16
    and     w0, w0, #0xffff
    add     w0, w0, w1, lsl #4
    sub     w0, w0, w1              /* t1 <= 1,048,560 */
    lsr     w1, w0, #16
    and     w0, w0, #0xffff
    add     w0, w0, w1, lsl #4
    sub     w0, w0, w1              /* t2 <= 65,760 < 2*65521 */
    movz    w2, #0xfff1
    sub     w3, w0, w2
    cmp     w0, w2
    csel    w0, w3, w0, hs
    ret
FN_END mako_adler32_mod65521

/* u64 mako_adler32_neon16(u64 packed_adler, const u8 *p16) -> packed_adler'.
 * Exact 16-byte ARMv8 NEON Adler-32 kernel (zero loop, exact Z3 equivalence with 16 steps). */
FN_BEGIN mako_adler32_neon16
    movz    w3, #0xfff1
    and     w4, w0, #0xffff
    lsr     w5, w0, #16
    ldr     q0, [x1]
    movz    x9, #0x0f10
    movk    x9, #0x0d0e, lsl #16
    movk    x9, #0x0b0c, lsl #32
    movk    x9, #0x090a, lsl #48
    movz    x10, #0x0708
    movk    x10, #0x0506, lsl #16
    movk    x10, #0x0304, lsl #32
    movk    x10, #0x0102, lsl #48
    fmov    d5, x9
    ins     v5.d[1], x10
    uaddlp  v3.8h, v0.16b
    uaddlp  v1.4s, v3.8h
    addv    s1, v1.4s
    umov    w6, v1.s[0]
    umull   v4.8h, v0.8b, v5.8b
    umlal2  v4.8h, v0.16b, v5.16b
    uaddlp  v2.4s, v4.8h
    addv    s2, v2.4s
    umov    w7, v2.s[0]
    add     w5, w5, w4, lsl #4
    add     w5, w5, w7
    lsr     w8, w5, #16             /* w5 <= 1,148,520: 1 fold -> <= 65,790 < 2*65521 */
    and     w5, w5, #0xffff
    add     w5, w5, w8, lsl #4
    sub     w5, w5, w8
    lsr     w8, w5, #16
    and     w5, w5, #0xffff
    add     w5, w5, w8, lsl #4
    sub     w5, w5, w8
    sub     w8, w5, w3
    cmp     w5, w3
    csel    w5, w8, w5, hs
    add     w4, w4, w6
    lsr     w8, w4, #16
    and     w4, w4, #0xffff
    add     w4, w4, w8, lsl #4
    sub     w4, w4, w8
    lsr     w8, w4, #16
    and     w4, w4, #0xffff
    add     w4, w4, w8, lsl #4
    sub     w4, w4, w8
    sub     w8, w4, w3
    cmp     w4, w3
    csel    w4, w8, w4, hs
    orr     w0, w4, w5, lsl #16
    ret
FN_END mako_adler32_neon16

/* u64 mako_adler32_neon_chunk(u64 packed_adler, const u8 *src, u64 nblocks) -> packed_adler'.
 * Processes nblocks * 16 bytes (1 <= nblocks <= 347, i.e. <= 5552B NMAX) in NEON before
 * a single exact mod-65521 reduction. Zero overflow in all 16b/32b lanes and 64b sums. */
FN_BEGIN mako_adler32_neon_chunk
    movz    x3, #0xfff1
    and     x4, x0, #0xffff
    lsr     w5, w0, #16
    movz    x9, #0x0f10
    movk    x9, #0x0d0e, lsl #16
    movk    x9, #0x0b0c, lsl #32
    movk    x9, #0x090a, lsl #48
    movz    x10, #0x0708
    movk    x10, #0x0506, lsl #16
    movk    x10, #0x0304, lsl #32
    movk    x10, #0x0102, lsl #48
    fmov    d5, x9
    ins     v5.d[1], x10
    movi    v1.4s, #0
    movi    v2.4s, #0
    movi    v6.4s, #0
    mov     x6, #0
.Ladler_nc_loop:
    cmp     x6, x2
    b.hs    .Ladler_nc_done
    ldr     q0, [x1], #16
    add     v2.4s, v2.4s, v1.4s
    uaddlp  v3.8h, v0.16b
    uadalp  v1.4s, v3.8h
    umull   v4.8h, v0.8b, v5.8b
    umlal2  v4.8h, v0.16b, v5.16b
    uadalp  v6.4s, v4.8h
    add     x6, x6, #1
    b       .Ladler_nc_loop
.Ladler_nc_done:
    addv    s1, v1.4s
    umov    w8, v1.s[0]
    addv    s2, v2.4s
    umov    w9, v2.s[0]
    addv    s6, v6.4s
    umov    w10, v6.s[0]
    lsl     x11, x2, #4
    madd    x5, x11, x4, x5
    add     x5, x5, x9, lsl #4
    add     x5, x5, x10
    add     x4, x4, x8
    lsr     w12, w4, #16            /* w4 <= 1,481,280: 1 fold -> <= 65,865 < 2*65521 */
    and     w4, w4, #0xffff
    add     w4, w4, w12, lsl #4
    sub     w4, w4, w12
    lsr     w12, w4, #16
    and     w4, w4, #0xffff
    add     w4, w4, w12, lsl #4
    sub     w4, w4, w12
    sub     w12, w4, w3
    cmp     w4, w3
    csel    w4, w12, w4, hs
    lsr     w12, w5, #16            /* w5 <= 4,294,690,200 < 2^32: 2 folds -> < 2*65521 */
    and     w5, w5, #0xffff
    add     w5, w5, w12, lsl #4
    sub     w5, w5, w12
    lsr     w12, w5, #16
    and     w5, w5, #0xffff
    add     w5, w5, w12, lsl #4
    sub     w5, w5, w12
    sub     w12, w5, w3
    cmp     w5, w3
    csel    w5, w12, w5, hs
    orr     w0, w4, w5, lsl #16
    ret
FN_END mako_adler32_neon_chunk

/* u64 mako_adler32_update(u64 init_adler, const u8 *src, u64 len) -> adler. */
FN_BEGIN mako_adler32_update
    cmp     x2, #16
    b.lo    .Ladler_scalar
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
.Ladler_chunk_loop:
    cmp     x21, #16
    b.lo    .Ladler_chunk_done
    lsr     x2, x21, #4
    mov     x3, #347
    cmp     x2, x3
    csel    x2, x3, x2, hi
    mov     x22, x2
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_adler32_neon_chunk)
    mov     x19, x0
    lsl     x4, x22, #4
    add     x20, x20, x4
    sub     x21, x21, x4
    b       .Ladler_chunk_loop
.Ladler_chunk_done:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Ladler_scalar:
    movz    w3, #0xfff1
    and     w4, w0, #0xffff
    lsr     w5, w0, #16
    mov     x6, #0
.Ladler_loop:
    cmp     x6, x2
    b.hs    .Ladler_done
    ldrb    w7, [x1, x6]
    add     w4, w4, w7
    sub     w8, w4, w3
    cmp     w4, w3
    csel    w4, w8, w4, hs
    add     w5, w5, w4
    sub     w8, w5, w3
    cmp     w5, w3
    csel    w5, w8, w5, hs
    add     x6, x6, #1
    b       .Ladler_loop
.Ladler_done:
    orr     w0, w4, w5, lsl #16
    ret
FN_END mako_adler32_update

/* u64 mako_adler32(const u8 *src, u64 len) -> adler (initial state s1=1, s2=0). */
FN_BEGIN mako_adler32
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x1, x0
    mov     x0, #1
    bl      SYM(mako_adler32_update)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_adler32
