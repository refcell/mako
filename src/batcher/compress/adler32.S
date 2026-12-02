/* RFC 1950 Adler-32 checksum in pure AArch64 assembly (branchless mod 65521).
 *
 * Exports:
 *   u64 mako_adler32_step(u64 packed_adler, u64 byte) -> packed_adler'
 *   u64 mako_adler32_update(u64 init_adler, const u8 *src, u64 len) -> adler
 *   u64 mako_adler32(const u8 *src, u64 len) -> adler
 *
 * Format: packed_adler = (s2 << 16) | s1, with 0 <= s1 < 65521 and 0 <= s2 < 65521.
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

/* u64 mako_adler32_update(u64 init_adler, const u8 *src, u64 len) -> adler. */
FN_BEGIN mako_adler32_update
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
