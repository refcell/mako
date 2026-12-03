/* Register-resident LSB-first DEFLATE bitstream helpers in pure AArch64 assembly.
 *
 * Keeps (ptr, len/cap, pos, buf, nbits) entirely in registers on hot paths with zero
 * struct load/store traffic (TigerStyle). Multi-value returns use AAPCS64 x0..x3.
 *
 * Exports:
 *   (x0=new_pos|err, x1=buf, x2=nbits)
 *     mako_bw_put_bits(x0=dst, x1=cap, x2=pos, x3=buf, x4=nbits, x5=val, x6=count)
 *   i64 mako_bw_flush(x0=dst, x1=cap, x2=pos, x3=buf, x4=nbits) -> new_pos or -14
 *   (x0=val|err, x1=pos, x2=buf, x3=nbits)
 *     mako_br_read_bits(x0=src, x1=len, x2=pos, x3=buf, x4=nbits, x5=count)
 *   (x0=bits9, x1=pos, x2=buf, x3=nbits)
 *     mako_br_peek9(x0=src, x1=len, x2=pos, x3=buf, x4=nbits)
 *   u64 mako_br_align(x0=pos, x1=nbits) -> aligned byte offset
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* Append low `count` (<=24) bits of `val` into (buf, nbits<8) and emit full bytes.
 * Returns x0 = new_pos (or MAKO_ERR_FULL), x1 = new_buf, x2 = new_nbits (<8). */
FN_BEGIN mako_bw_put_bits
    mov     x7, #1
    lsl     x7, x7, x6
    sub     x7, x7, #1
    and     x5, x5, x7
    lsl     x5, x5, x4
    orr     x3, x3, x5
    add     x4, x4, x6
.Lbw_put_loop:
    cmp     x4, #8
    b.lo    .Lbw_put_done
    cmp     x2, x1
    b.hs    .Lbw_put_full
    strb    w3, [x0, x2]
    add     x2, x2, #1
    lsr     x3, x3, #8
    sub     x4, x4, #8
    b       .Lbw_put_loop
.Lbw_put_done:
    mov     x0, x2
    mov     x1, x3
    mov     x2, x4
    ret
.Lbw_put_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_bw_put_bits

/* Flush remaining 1..7 bits (zero-padded) to dst[pos]. Returns new_pos or MAKO_ERR_FULL. */
FN_BEGIN mako_bw_flush
    cbz     x4, .Lbw_fl_ok
    cmp     x2, x1
    b.hs    .Lbw_fl_full
    strb    w3, [x0, x2]
    add     x2, x2, #1
.Lbw_fl_ok:
    mov     x0, x2
    ret
.Lbw_fl_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_bw_flush

/* Read `count` (<=16) LSB-first bits from (src, len, pos, buf, nbits<=48).
 * Returns x0 = val (or MAKO_ERR_UNDERFLOW), x1 = pos', x2 = buf', x3 = nbits'. */
FN_BEGIN mako_br_read_bits
.Lbr_rd_fill:
    cmp     x4, x5
    b.hs    .Lbr_rd_take
    cmp     x2, x1
    b.hs    .Lbr_rd_udf
    ldrb    w6, [x0, x2]
    lsl     x6, x6, x4
    orr     x3, x3, x6
    add     x2, x2, #1
    add     x4, x4, #8
    b       .Lbr_rd_fill
.Lbr_rd_take:
    mov     x7, #1
    lsl     x7, x7, x5
    sub     x7, x7, #1
    and     x0, x3, x7
    lsr     x3, x3, x5
    sub     x4, x4, x5
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    ret
.Lbr_rd_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_br_read_bits

/* Refill bit buffer up to >=9 bits (if bytes remain) and peek low 9 bits.
 * Returns x0 = bits9, x1 = pos', x2 = buf', x3 = nbits'. */
FN_BEGIN mako_br_peek9
.Lbr_pk_fill:
    cmp     x4, #9
    b.hs    .Lbr_pk_done
    cmp     x2, x1
    b.hs    .Lbr_pk_done
    ldrb    w5, [x0, x2]
    lsl     x5, x5, x4
    orr     x3, x3, x5
    add     x2, x2, #1
    add     x4, x4, #8
    b       .Lbr_pk_fill
.Lbr_pk_done:
    and     x0, x3, #0x1ff
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    ret
FN_END mako_br_peek9

/* Rewind byte cursor past prefetched full bytes and discard partial byte bits. */
FN_BEGIN mako_br_align
    sub     x0, x0, x1, lsr #3
    ret
FN_END mako_br_align
