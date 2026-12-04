/* Zero-alloc length-prefixed binary stream codec (u32-BE & canonical LEB128 uvarint)
 * with max-frame DoS guards over MakoBufReader/MakoBufWriter for IPC & P2P streams. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

.text

/* 1. i64 mako_framed_cfg_init(MakoFrameCfg *cfg, u64 mode, u64 max_frame, u64 max_retries)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_framed_cfg_init
    cmp     x1, #FRAMED_MODE_UVARINT
    b.hi    .Lfrci_inv
    cbz     x2, .Lfrci_inv
    mov     x4, #BUFIO_MAX_CAP
    cmp     x2, x4
    b.hi    .Lfrci_inv
    cbz     x3, .Lfrci_inv
    cmp     x3, #BUFIO_MAX_RETRIES
    b.hi    .Lfrci_inv
    stp     x1, x2, [x0, #FRMC_MODE]
    str     x3, [x0, #FRMC_MAX_RETRIES]
    mov     x0, #MAKO_OK
    ret
.Lfrci_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_cfg_init

/* 2. i64 mako_framed_u32be_encode(u64 val, u8 *dst) -> MAKO_OK | MAKO_ERR_OVERFLOW. Pure leaf. */
FN_BEGIN mako_framed_u32be_encode
    lsr     x2, x0, #32
    cbnz    x2, .Lfru32e_ovf
    rev     w3, w0
    str     w3, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfru32e_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_framed_u32be_encode

/* 3. u64 mako_framed_u32be_decode(const u8 *src) -> decoded u32 zero-extended to u64. Leaf. */
FN_BEGIN mako_framed_u32be_decode
    ldr     w1, [x0]
    rev     w0, w1
    ret
FN_END mako_framed_u32be_decode

/* 4. u64 mako_framed_uvarint_len(u64 val) -> canonical LEB128 byte length in [1..10]. Leaf. */
FN_BEGIN mako_framed_uvarint_len
    mov     x1, #1                      /* len = 1 */
    lsr     x0, x0, #7
.Lfruvl_loop:
    cbz     x0, .Lfruvl_done
    add     x1, x1, #1
    lsr     x0, x0, #7
    b       .Lfruvl_loop
.Lfruvl_done:
    mov     x0, x1
    ret
FN_END mako_framed_uvarint_len

/* 5. u64 mako_framed_hdr_size(u64 mode, u64 payload_len) -> header bytes (4 or 1..10) or 0. */
FN_BEGIN mako_framed_hdr_size
    cbz     x0, .Lfrhs_u32
    cmp     x0, #FRAMED_MODE_UVARINT
    b.ne    .Lfrhs_bad
    mov     x2, #1
    lsr     x1, x1, #7
.Lfrhs_uv_loop:
    cbz     x1, .Lfrhs_uv_done
    add     x2, x2, #1
    lsr     x1, x1, #7
    b       .Lfrhs_uv_loop
.Lfrhs_uv_done:
    mov     x0, x2
    ret
.Lfrhs_u32:
    lsr     x2, x1, #32
    cbnz    x2, .Lfrhs_bad
    mov     x0, #4
    ret
.Lfrhs_bad:
    mov     x0, #0
    ret
FN_END mako_framed_hdr_size

/* 6. i64 mako_framed_uvarint_peek(const u8 *src, u64 len, u64 *val_out, u64 *used_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (truncated), MAKO_ERR_INVALID (non-canon), MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_framed_uvarint_peek
    mov     x4, #0                      /* i */
    mov     x5, #0                      /* acc */
    mov     x6, #0                      /* shift */
.Lfruvp_loop:
    cmp     x4, x1
    b.hs    .Lfruvp_need
    cmp     x4, #10
    b.hs    .Lfruvp_ovf
    ldrb    w7, [x0, x4]
    cmp     x4, #9
    b.ne    .Lfruvp_norm
    cmp     w7, #1
    b.hi    .Lfruvp_ovf                 /* 10th byte > 1 overflows u64 */
    cbz     w7, .Lfruvp_inv             /* non-canonical 10th byte 0x00 */
.Lfruvp_norm:
    and     x8, x7, #0x7f
    lsl     x8, x8, x6
    orr     x5, x5, x8
    tst     w7, #0x80
    b.eq    .Lfruvp_fin
    add     x4, x4, #1
    add     x6, x6, #7
    b       .Lfruvp_loop
.Lfruvp_fin:
    cbz     x4, .Lfruvp_ok
    cbz     w7, .Lfruvp_inv             /* non-canonical trailing 0x00 byte */
.Lfruvp_ok:
    str     x5, [x2]
    add     x4, x4, #1
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lfruvp_need:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lfruvp_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lfruvp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_uvarint_peek

/* 7. i64 mako_framed_encode_mem(const MakoFrameCfg *cfg, const u8 *payload, u64 plen,
 *                               u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, MAKO_ERR_OVERFLOW (> max_frame), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_framed_encode_mem
    ldp     x8, x9, [x0, #FRMC_MODE]    /* mode, max_frame */
    cmp     x8, #FRAMED_MODE_UVARINT
    b.hi    .Lfrem_fast_inv
    cbz     x9, .Lfrem_fast_inv
    mov     x10, #BUFIO_MAX_CAP
    cmp     x9, x10
    b.hi    .Lfrem_fast_inv
    cmp     x2, x9
    b.hi    .Lfrem_fast_ovf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                     /* payload */
    mov     x20, x2                     /* plen */
    mov     x21, x3                     /* dst */
    mov     x22, x4                     /* dst_cap */
    mov     x23, x5                     /* out_len */
    cbnz    x8, .Lfrem_uv
    cmp     x22, #4
    b.lo    .Lfrem_bds
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_framed_u32be_encode)
    cbnz    x0, .Lfrem_err
    mov     x24, #4                     /* hlen = 4 */
    b       .Lfrem_body
.Lfrem_uv:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ma_uvarint_encode)
    tbnz    x0, #63, .Lfrem_err
    mov     x24, x0                     /* hlen in [1..10] */
.Lfrem_body:
    sub     x8, x22, x24                /* rem_cap */
    cmp     x20, x8
    b.hi    .Lfrem_bds
    cbz     x20, .Lfrem_ok
    add     x0, x21, x24
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bufio_copy)
.Lfrem_ok:
    add     x8, x24, x20
    mov     x1, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfrem_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lfrem_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lfrem_fast_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lfrem_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_encode_mem

/* 8. i64 mako_framed_decode_mem(const MakoFrameCfg *cfg, const u8 *src, u64 src_len,
 *                               u64 *hdr_len_out, u64 *plen_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (incomplete), MAKO_ERR_OVERFLOW (> max_frame), ERR_INVALID. */
FN_BEGIN mako_framed_decode_mem
    ldp     x8, x9, [x0, #FRMC_MODE]    /* mode, max_frame */
    cmp     x8, #FRAMED_MODE_UVARINT
    b.hi    .Lfrdm_fast_inv
    cbz     x9, .Lfrdm_fast_inv
    mov     x10, #BUFIO_MAX_CAP
    cmp     x9, x10
    b.hi    .Lfrdm_fast_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=plen, [sp+72]=hlen */
    mov     x19, x1                     /* src */
    mov     x20, x2                     /* src_len */
    mov     x21, x3                     /* hdr_len_out */
    mov     x22, x4                     /* plen_out */
    mov     x23, x9                     /* max_frame */
    cbnz    x8, .Lfrdm_uv
    cmp     x20, #4
    b.lo    .Lfrdm_need
    mov     x0, x19
    bl      SYM(mako_framed_u32be_decode)
    mov     x8, x0                      /* plen */
    mov     x9, #4                      /* hlen */
    b       .Lfrdm_chk
.Lfrdm_uv:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_framed_uvarint_peek)
    cbnz    x0, .Lfrdm_err
    ldr     x8, [sp, #64]
    ldr     x9, [sp, #72]
.Lfrdm_chk:
    cmp     x8, x23
    b.hi    .Lfrdm_ovf
    sub     x10, x20, x9                /* avail_payload = src_len - hlen */
    cmp     x10, x8
    b.lo    .Lfrdm_need
    mov     x1, x21
    mov     x2, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x9, [x1]
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lfrdm_need:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lfrdm_err
.Lfrdm_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lfrdm_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lfrdm_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_decode_mem

/* 9. i64 mako_framed_read_byte(MakoBufReader *r, u8 *byte_out, u64 max_retries)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (clean EOF), or MAKO_ERR_IO / <0. */
FN_BEGIN mako_framed_read_byte
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = byte scratch */
    mov     x19, x0                     /* r */
    mov     x20, x1                     /* byte_out */
    mov     x4, #BUFIO_MAX_RETRIES
    cmp     x2, x4
    csel    x21, x2, x4, lo             /* retry_cap */
    mov     x22, #0                     /* attempts */
.Lfrrb_loop:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_bufr_take)
    cbnz    x0, .Lfrrb_ok
    cmp     x22, x21
    b.hs    .Lfrrb_io
    mov     x0, x19
    bl      SYM(mako_bufr_fill)
    tbnz    x0, #63, .Lfrrb_err
    cbz     x0, .Lfrrb_eof
    add     x22, x22, #1
    b       .Lfrrb_loop
.Lfrrb_ok:
    ldrb    w8, [sp, #48]
    mov     x1, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfrrb_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lfrrb_err
.Lfrrb_io:
    mov     x0, #MAKO_ERR_IO
.Lfrrb_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_framed_read_byte

/* 10. i64 mako_framed_read_u32be_hdr(MakoBufReader *r, u64 max_retries, u64 *plen_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (clean EOF on byte 0), or MAKO_ERR_IO / <0. */
FN_BEGIN mako_framed_read_u32be_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48..51] = 4B big-endian length header */
    mov     x19, x0                     /* r */
    mov     x20, x1                     /* max_retries */
    mov     x21, x2                     /* plen_out */
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_framed_read_byte)
    cbnz    x0, .Lfrru32_err            /* clean EOF on byte 0 stays NOT_FOUND */
    mov     x0, x19
    add     x1, sp, #49
    mov     x2, #3
    mov     x3, x20
    bl      SYM(mako_bufr_read_exact)
    cbnz    x0, .Lfrru32_err            /* EOF mid-header returns MAKO_ERR_IO */
    add     x0, sp, #48
    bl      SYM(mako_framed_u32be_decode)
    mov     x8, x0
    mov     x1, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfrru32_err:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_framed_read_u32be_hdr

/* 11. i64 mako_framed_read_uvarint_hdr(MakoBufReader *r, u64 max_retries, u64 *plen_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (clean EOF on byte 0), ERR_INVALID, ERR_OVERFLOW, ERR_IO. */
FN_BEGIN mako_framed_read_uvarint_hdr
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..63]=10B raw hdr, [sp+64]=val, [sp+72]=used */
    mov     x19, x0                     /* r */
    mov     x20, x1                     /* max_retries */
    mov     x21, x2                     /* plen_out */
    mov     x22, #0                     /* n = 0 */
.Lfrruv_loop:
    cmp     x22, #FRAMED_HDR_MAX
    b.hs    .Lfrruv_ovf
    mov     x0, x19
    add     x1, sp, #48
    add     x1, x1, x22
    mov     x2, x20
    bl      SYM(mako_framed_read_byte)
    cbnz    x0, .Lfrruv_rd_err
    add     x8, sp, #48
    ldrb    w9, [x8, x22]
    add     x22, x22, #1
    tbnz    w9, #7, .Lfrruv_loop
    add     x0, sp, #48
    mov     x1, x22
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_framed_uvarint_peek)
    cbnz    x0, .Lfrruv_err
    ldr     x8, [sp, #64]
    mov     x1, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfrruv_rd_err:
    /* Clean EOF only if 0 bytes read; EOF mid-varint is a truncated stream (MAKO_ERR_IO). */
    cbz     x22, .Lfrruv_err
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lfrruv_err
    mov     x0, #MAKO_ERR_IO
    b       .Lfrruv_err
.Lfrruv_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lfrruv_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_framed_read_uvarint_hdr

/* 12. i64 mako_framed_read_hdr(const MakoFrameCfg *cfg, MakoBufReader *r, u64 *plen_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (EOF), MAKO_ERR_OVERFLOW (> max_frame), ERR_INVALID, ERR_IO. */
FN_BEGIN mako_framed_read_hdr
    ldp     x8, x9, [x0, #FRMC_MODE]    /* mode, max_frame */
    ldr     x10, [x0, #FRMC_MAX_RETRIES]
    cmp     x8, #FRAMED_MODE_UVARINT
    b.hi    .Lfrrh_fast_inv
    cbz     x9, .Lfrrh_fast_inv
    mov     x11, #BUFIO_MAX_CAP
    cmp     x9, x11
    b.hi    .Lfrrh_fast_inv
    cbz     x10, .Lfrrh_fast_inv
    cmp     x10, #BUFIO_MAX_RETRIES
    b.hi    .Lfrrh_fast_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+40] = tmp_plen */
    mov     x19, x9                     /* max_frame */
    mov     x20, x2                     /* plen_out */
    mov     x0, x1                      /* r */
    mov     x1, x10                     /* max_retries */
    add     x2, sp, #40
    cbnz    x8, .Lfrrh_uv
    bl      SYM(mako_framed_read_u32be_hdr)
    b       .Lfrrh_chk
.Lfrrh_uv:
    bl      SYM(mako_framed_read_uvarint_hdr)
.Lfrrh_chk:
    cbnz    x0, .Lfrrh_err
    ldr     x8, [sp, #40]
    cmp     x8, x19
    b.hi    .Lfrrh_ovf
    mov     x1, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfrrh_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lfrrh_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lfrrh_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_read_hdr

/* 13. i64 mako_framed_read_frame(const MakoFrameCfg *cfg, MakoBufReader *r, u8 *dst, u64 dst_cap,
 *                                u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND, MAKO_ERR_OVERFLOW, MAKO_ERR_BOUNDS, ERR_INVALID, ERR_IO. */
FN_BEGIN mako_framed_read_frame
    ldr     x8, [x0, #FRMC_MAX_RETRIES]
    cbz     x8, .Lfrrf_fast_inv
    cmp     x8, #BUFIO_MAX_RETRIES
    b.hi    .Lfrrf_fast_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = plen */
    mov     x19, x1                     /* r */
    mov     x20, x2                     /* dst */
    mov     x21, x3                     /* dst_cap */
    mov     x22, x4                     /* out_len */
    mov     x23, x8                     /* max_retries */
    add     x2, sp, #64
    bl      SYM(mako_framed_read_hdr)
    cbnz    x0, .Lfrrf_err
    ldr     x24, [sp, #64]              /* plen <= max_frame <= BUFIO_MAX_CAP */
    cmp     x24, x21
    b.hi    .Lfrrf_bds
    cbz     x24, .Lfrrf_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    mov     x3, x23
    bl      SYM(mako_bufr_read_exact)
    cbnz    x0, .Lfrrf_err
.Lfrrf_ok:
    mov     x8, x24
    mov     x1, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lfrrf_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lfrrf_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lfrrf_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_read_frame

/* 14. i64 mako_framed_write_frame(const MakoFrameCfg *cfg, MakoBufWriter *w,
 *                                 const u8 *payload, u64 plen)
 *   -> MAKO_OK, MAKO_ERR_INVALID, MAKO_ERR_OVERFLOW, or MAKO_ERR_IO / <0. */
FN_BEGIN mako_framed_write_frame
    ldp     x8, x9, [x0, #FRMC_MODE]    /* mode, max_frame */
    ldr     x10, [x0, #FRMC_MAX_RETRIES]
    cmp     x8, #FRAMED_MODE_UVARINT
    b.hi    .Lfrwf_fast_inv
    cbz     x9, .Lfrwf_fast_inv
    mov     x11, #BUFIO_MAX_CAP
    cmp     x9, x11
    b.hi    .Lfrwf_fast_inv
    cbz     x10, .Lfrwf_fast_inv
    cmp     x10, #BUFIO_MAX_RETRIES
    b.hi    .Lfrwf_fast_inv
    cmp     x3, x9
    b.hi    .Lfrwf_fast_ovf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..63] = header bytes (up to 10B) */
    mov     x19, x1                     /* w */
    mov     x20, x2                     /* payload */
    mov     x21, x3                     /* plen */
    mov     x22, x10                    /* max_retries */
    cbnz    x8, .Lfrwf_uv
    mov     x0, x21
    add     x1, sp, #48
    bl      SYM(mako_framed_u32be_encode)
    cbnz    x0, .Lfrwf_err
    mov     x2, #4
    b       .Lfrwf_emit
.Lfrwf_uv:
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, #FRAMED_HDR_MAX
    bl      SYM(mako_ma_uvarint_encode)
    tbnz    x0, #63, .Lfrwf_err
    mov     x2, x0
.Lfrwf_emit:
    mov     x0, x19
    add     x1, sp, #48
    mov     x3, x22
    bl      SYM(mako_bufw_write)
    cbnz    x0, .Lfrwf_err
    cbz     x21, .Lfrwf_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bufw_write)
    cbnz    x0, .Lfrwf_err
.Lfrwf_ok:
    mov     x0, #MAKO_OK
.Lfrwf_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lfrwf_fast_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lfrwf_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_write_frame

/* 15. i64 mako_framed_write_and_flush(const MakoFrameCfg *cfg, MakoBufWriter *w,
 *                                     const u8 *payload, u64 plen) -> MAKO_OK or <0. */
FN_BEGIN mako_framed_write_and_flush
    ldr     x8, [x0, #FRMC_MAX_RETRIES]
    cbz     x8, .Lfrwaf_fast_inv
    cmp     x8, #BUFIO_MAX_RETRIES
    b.hi    .Lfrwaf_fast_inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                     /* w */
    mov     x20, x8                     /* max_retries */
    bl      SYM(mako_framed_write_frame)
    cbnz    x0, .Lfrwaf_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bufw_flush)
.Lfrwaf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfrwaf_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_write_and_flush

/* 16. i64 mako_framed_skip_bytes(MakoBufReader *r, u64 n, u64 max_retries)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_IO / <0. Drains exact n bytes via 64B stack sink. */
FN_BEGIN mako_framed_skip_bytes
    cbz     x1, .Lfrsk_fast_ok
    mov     x4, #BUFIO_MAX_CAP
    cmp     x1, x4
    b.hi    .Lfrsk_fast_inv
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+64..127] = 64B discard sink */
    mov     x19, x0                     /* r */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* max_retries */
.Lfrsk_loop:
    cbz     x20, .Lfrsk_ok
    mov     x22, #64
    cmp     x20, x22
    csel    x22, x20, x22, lo           /* chunk = min(rem, 64) >= 1 */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    mov     x3, x21
    bl      SYM(mako_bufr_read_exact)
    cbnz    x0, .Lfrsk_ret
    sub     x20, x20, x22
    b       .Lfrsk_loop
.Lfrsk_ok:
    mov     x0, #MAKO_OK
.Lfrsk_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lfrsk_fast_ok:
    mov     x0, #MAKO_OK
    ret
.Lfrsk_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_framed_skip_bytes
