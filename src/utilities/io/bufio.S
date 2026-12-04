/* Zero-alloc buffered stream reader & writer over IoVtable in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

.text

/* void mako_bufio_copy(u8 *dst, const u8 *src, u64 len) — overlap-safe (dst<=src) copy. */
FN_BEGIN mako_bufio_copy
    mov     x3, #0
.Lbioc_loop:
    cmp     x3, x2
    b.hs    .Lbioc_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lbioc_loop
.Lbioc_done:
    ret
FN_END mako_bufio_copy

/* u64 mako_bufio_find_lf(const u8 *buf, u64 len) -> first '\n' index or len if absent. */
FN_BEGIN mako_bufio_find_lf
    mov     x2, #0
.Lbiof_loop:
    cmp     x2, x1
    b.hs    .Lbiof_none
    ldrb    w3, [x0, x2]
    cmp     w3, #0x0a
    b.eq    .Lbiof_hit
    add     x2, x2, #1
    b       .Lbiof_loop
.Lbiof_hit:
    mov     x0, x2
    ret
.Lbiof_none:
    mov     x0, x1
    ret
FN_END mako_bufio_find_lf

/* i64 mako_bufio_write_all(const IoVtable *vt, const u8 *src, u64 len, u64 max_retries)
 *   -> MAKO_OK or MAKO_ERR_IO / <0. Loops bounded short-write retries over IoVtable. */
FN_BEGIN mako_bufio_write_all
    cbz     x2, .Lbiowa_zero
    mov     x4, #BUFIO_MAX_CAP
    cmp     x2, x4
    b.hi    .Lbiowa_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* vt */
    mov     x20, x1                         /* src */
    mov     x21, x2                         /* len */
    mov     x4, #BUFIO_MAX_RETRIES
    cmp     x3, x4
    csel    x22, x3, x4, lo                 /* cap = min(max_retries, BUFIO_MAX_RETRIES) */
    mov     x23, #0                         /* off */
    mov     x24, #0                         /* retries */
.Lbiowa_loop:
    cmp     x23, x21
    b.hs    .Lbiowa_ok
    cmp     x24, x22
    b.hs    .Lbiowa_io
    mov     x0, x19
    add     x1, x20, x23
    sub     x2, x21, x23
    bl      SYM(mako_io_write)
    tbnz    x0, #63, .Lbiowa_ret            /* negative I/O error */
    cbz     x0, .Lbiowa_io                  /* write-zero stall */
    sub     x3, x21, x23
    cmp     x0, x3
    b.hi    .Lbiowa_io                      /* bogus write count > remaining */
    add     x23, x23, x0
    add     x24, x24, #1
    b       .Lbiowa_loop
.Lbiowa_ok:
    mov     x0, #MAKO_OK
    b       .Lbiowa_ret
.Lbiowa_io:
    mov     x0, #MAKO_ERR_IO
.Lbiowa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbiowa_zero:
    mov     x0, #MAKO_OK
    ret
.Lbiowa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bufio_write_all

/* i64 mako_bufr_init(MakoBufReader *r, const IoVtable *vt, u8 *buf, u64 cap) -> MAKO_OK or -1. */
FN_BEGIN mako_bufr_init
    cbz     x3, .Lbri_inv
    mov     x4, #BUFIO_MAX_CAP
    cmp     x3, x4
    b.hi    .Lbri_inv
    stp     x1, x2, [x0, #BUFR_VT]
    stp     x3, xzr, [x0, #BUFR_CAP]
    stp     xzr, xzr, [x0, #BUFR_LEN]
    mov     x0, #MAKO_OK
    ret
.Lbri_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bufr_init

/* u64 mako_bufr_buffered(const MakoBufReader *r) -> unread buffered bytes (0 if malformed). */
FN_BEGIN mako_bufr_buffered
    ldp     x1, x2, [x0, #BUFR_POS]         /* pos, len */
    cmp     x2, x1
    b.lo    .Lbrb_zero
    sub     x0, x2, x1
    ret
.Lbrb_zero:
    mov     x0, #0
    ret
FN_END mako_bufr_buffered

/* void mako_bufr_compact(MakoBufReader *r) — shifts unread bytes to buf[0..rem). */
FN_BEGIN mako_bufr_compact
    ldp     x1, x2, [x0, #BUFR_POS]         /* pos, len */
    cbz     x1, .Lbrc_noop
    cmp     x2, x1
    b.ls    .Lbrc_clear
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    sub     x20, x2, x1                     /* rem = len - pos */
    ldr     x0, [x19, #BUFR_BUF]
    add     x1, x0, x1                      /* src = buf + pos */
    mov     x2, x20
    bl      SYM(mako_bufio_copy)
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     xzr, x4, [x3, #BUFR_POS]
    ret
.Lbrc_clear:
    stp     xzr, xzr, [x0, #BUFR_POS]
.Lbrc_noop:
    ret
FN_END mako_bufr_compact

/* i64 mako_bufr_fill(MakoBufReader *r) -> bytes read (>=0) or <0.
 * Compacts consumed prefix, then performs one bounded mako_io_read into free tail space. */
FN_BEGIN mako_bufr_fill
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* r */
    bl      SYM(mako_bufr_compact)
    ldr     x20, [x19, #BUFR_LEN]           /* len */
    ldr     x21, [x19, #BUFR_CAP]           /* cap */
    cmp     x20, x21
    b.hs    .Lbrf_zero                      /* buffer full */
    ldr     x0, [x19, #BUFR_VT]
    ldr     x1, [x19, #BUFR_BUF]
    add     x1, x1, x20                     /* buf + len */
    sub     x2, x21, x20                    /* space = cap - len */
    bl      SYM(mako_io_read)
    tbnz    x0, #63, .Lbrf_ret              /* error */
    cbz     x0, .Lbrf_eof
    sub     x2, x21, x20                    /* space */
    cmp     x0, x2
    b.hi    .Lbrf_io                        /* bogus read > space */
    add     x3, x20, x0
    mov     x4, x19
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x3, [x4, #BUFR_LEN]
    ret
.Lbrf_eof:
    mov     x4, x19
    mov     x5, #1
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x5, [x4, #BUFR_EOF]
    mov     x0, #0
    ret
.Lbrf_zero:
    mov     x0, #0
    b       .Lbrf_ret
.Lbrf_io:
    mov     x0, #MAKO_ERR_IO
.Lbrf_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bufr_fill

/* u64 mako_bufr_take(MakoBufReader *r, u8 *dst, u64 want) -> bytes copied (0..=min(want,avail)). */
FN_BEGIN mako_bufr_take
    ldp     x3, x4, [x0, #BUFR_POS]         /* pos, len */
    cmp     x4, x3
    b.ls    .Lbrt_zero
    sub     x5, x4, x3                      /* avail */
    cmp     x2, x5
    csel    x6, x2, x5, lo                  /* take = min(want, avail) */
    cbz     x6, .Lbrt_zero
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* r */
    add     x20, x3, x6                     /* new_pos = pos + take */
    mov     x21, x6                         /* take */
    ldr     x4, [x19, #BUFR_BUF]
    mov     x0, x1                          /* dst */
    add     x1, x4, x3                      /* buf + pos */
    mov     x2, x6                          /* take */
    bl      SYM(mako_bufio_copy)
    mov     x7, x19
    mov     x8, x20
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x8, [x7, #BUFR_POS]
    ret
.Lbrt_zero:
    mov     x0, #0
    ret
FN_END mako_bufr_take

/* i64 mako_bufr_exact_step(MakoBufReader *r, u8 *dst, u64 total, u64 *off_io)
 *   -> 1 if complete (*off_io == total), 0 if progress made & more needed, <0 on EOF/IO error. */
FN_BEGIN mako_bufr_exact_step
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* r */
    mov     x20, x1                         /* dst */
    mov     x21, x2                         /* total */
    mov     x22, x3                         /* off_io */
    ldr     x23, [x22]                      /* off */
    cmp     x23, x21
    b.hs    .Lbres_done
    mov     x0, x19
    add     x1, x20, x23
    sub     x2, x21, x23
    bl      SYM(mako_bufr_take)
    add     x23, x23, x0
    cmp     x23, x21
    b.hs    .Lbres_done_store
    mov     x0, x19
    bl      SYM(mako_bufr_fill)
    tbnz    x0, #63, .Lbres_ret
    cbz     x0, .Lbres_eof
    mov     x4, x22
    mov     x5, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x5, [x4]
    mov     x0, #0
    ret
.Lbres_done_store:
    mov     x4, x22
    mov     x5, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x5, [x4]
    mov     x0, #1
    ret
.Lbres_done:
    mov     x0, #1
    b       .Lbres_ret
.Lbres_eof:
    mov     x0, #MAKO_ERR_IO
.Lbres_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bufr_exact_step

/* i64 mako_bufr_read_exact(MakoBufReader *r, u8 *dst, u64 n, u64 max_retries)
 *   -> MAKO_OK or MAKO_ERR_IO / MAKO_ERR_INVALID / <0. */
FN_BEGIN mako_bufr_read_exact
    cbz     x2, .Lbrre_ok_leaf
    mov     x4, #BUFIO_MAX_CAP
    cmp     x2, x4
    b.hi    .Lbrre_inv_leaf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64]: u64 off */
    mov     x19, x0                         /* r */
    mov     x20, x1                         /* dst */
    mov     x21, x2                         /* n */
    mov     x4, #BUFIO_MAX_RETRIES
    cmp     x3, x4
    csel    x22, x3, x4, lo                 /* cap */
    mov     x23, #0                         /* steps */
    str     xzr, [sp, #64]
.Lbrre_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64
    bl      SYM(mako_bufr_exact_step)
    tbnz    x0, #63, .Lbrre_ret
    cmp     x0, #1
    b.eq    .Lbrre_ok
    cmp     x23, x22
    b.hs    .Lbrre_io
    add     x23, x23, #1
    b       .Lbrre_loop
.Lbrre_ok:
    mov     x0, #MAKO_OK
    b       .Lbrre_ret
.Lbrre_io:
    mov     x0, #MAKO_ERR_IO
.Lbrre_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbrre_ok_leaf:
    mov     x0, #MAKO_OK
    ret
.Lbrre_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bufr_read_exact

/* i64 mako_bufr_line_step(MakoBufReader *r, u8 *dst, u64 dst_cap, u64 *w_io)
 *   -> 1 if line complete (including '\n' or non-empty EOF), 0 to continue,
 *      MAKO_ERR_NOT_FOUND on clean EOF (0 bytes), MAKO_ERR_BOUNDS, or <0 I/O err. */
FN_BEGIN mako_bufr_line_step
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* r */
    mov     x20, x1                         /* dst */
    mov     x21, x2                         /* dst_cap */
    mov     x22, x3                         /* w_io */
    ldr     x23, [x22]                      /* written */
    ldp     x24, x25, [x19, #BUFR_POS]      /* pos, len */
    cmp     x25, x24
    b.ls    .Lbrls_refill
    ldr     x0, [x19, #BUFR_BUF]
    add     x0, x0, x24
    sub     x1, x25, x24                    /* avail */
    bl      SYM(mako_bufio_find_lf)
    sub     x1, x25, x24                    /* avail */
    cmp     x0, x1
    b.lo    .Lbrls_found
    /* No '\n' in buffered chunk: copy all avail bytes if they fit dst_cap. */
    sub     x2, x21, x23                    /* dst_rem */
    cmp     x1, x2
    b.hi    .Lbrls_bnd
    mov     x26, x1                         /* chunk = avail */
    ldr     x4, [x19, #BUFR_BUF]
    add     x0, x20, x23
    add     x1, x4, x24
    mov     x2, x26
    bl      SYM(mako_bufio_copy)
    add     x23, x23, x26
    stp     xzr, xzr, [x19, #BUFR_POS]
.Lbrls_refill:
    mov     x0, x19
    bl      SYM(mako_bufr_fill)
    tbnz    x0, #63, .Lbrls_ret
    cbz     x0, .Lbrls_eof
    mov     x0, #0
    b       .Lbrls_store_w
.Lbrls_found:
    add     x26, x0, #1                     /* take = lf_idx + 1 */
    sub     x2, x21, x23
    cmp     x26, x2
    b.hi    .Lbrls_bnd
    ldr     x4, [x19, #BUFR_BUF]
    add     x0, x20, x23
    add     x1, x4, x24
    mov     x2, x26
    bl      SYM(mako_bufio_copy)
    add     x6, x24, x26                    /* new_pos */
    str     x6, [x19, #BUFR_POS]
    add     x23, x23, x26                   /* new_written */
    mov     x0, #1
    b       .Lbrls_store_w
.Lbrls_eof:
    mov     x0, #1
    mov     x1, #MAKO_ERR_NOT_FOUND
    cmp     x23, #0
    csel    x0, x0, x1, ne
.Lbrls_store_w:
    mov     x4, x22
    mov     x5, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x5, [x4]
    ret
.Lbrls_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbrls_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bufr_line_step

/* i64 mako_bufr_read_line(MakoBufReader *r, u8 *dst, u64 dst_cap, u64 *out_len, u64 max_retries)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND (EOF), MAKO_ERR_BOUNDS, or <0 I/O err. */
FN_BEGIN mako_bufr_read_line
    cbz     x2, .Lbrrl_inv_leaf
    mov     x5, #BUFIO_MAX_CAP
    cmp     x2, x5
    b.hi    .Lbrrl_inv_leaf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64]: u64 written */
    mov     x19, x0                         /* r */
    mov     x20, x1                         /* dst */
    mov     x21, x2                         /* dst_cap */
    mov     x22, x3                         /* out_len */
    mov     x5, #BUFIO_MAX_RETRIES
    cmp     x4, x5
    csel    x23, x4, x5, lo                 /* cap */
    mov     x24, #0                         /* steps */
    str     xzr, [sp, #64]
.Lbrrl_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64
    bl      SYM(mako_bufr_line_step)
    tbnz    x0, #63, .Lbrrl_ret
    cmp     x0, #1
    b.eq    .Lbrrl_ok
    cmp     x24, x23
    b.hs    .Lbrrl_io
    add     x24, x24, #1
    b       .Lbrrl_loop
.Lbrrl_ok:
    ldr     x5, [sp, #64]
    mov     x4, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x5, [x4]
    mov     x0, #MAKO_OK
    ret
.Lbrrl_io:
    mov     x0, #MAKO_ERR_IO
.Lbrrl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbrrl_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bufr_read_line

/* i64 mako_bufw_init(MakoBufWriter *w, const IoVtable *vt, u8 *buf, u64 cap) -> MAKO_OK or -1. */
FN_BEGIN mako_bufw_init
    cbz     x3, .Lbwi_inv
    mov     x4, #BUFIO_MAX_CAP
    cmp     x3, x4
    b.hi    .Lbwi_inv
    stp     x1, x2, [x0, #BUFW_VT]
    stp     x3, xzr, [x0, #BUFW_CAP]
    str     xzr, [x0, #BUFW_WRITTEN]
    mov     x0, #MAKO_OK
    ret
.Lbwi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bufw_init

/* i64 mako_bufw_flush(MakoBufWriter *w, u64 max_retries) -> MAKO_OK or <0. */
FN_BEGIN mako_bufw_flush
    ldr     x2, [x0, #BUFW_LEN]
    cbz     x2, .Lbwf_ok_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* w */
    mov     x20, x2                         /* pending */
    mov     x3, x1                          /* max_retries */
    ldr     x0, [x19, #BUFW_VT]
    ldr     x1, [x19, #BUFW_BUF]
    bl      SYM(mako_bufio_write_all)
    cbnz    x0, .Lbwf_ret
    ldr     x3, [x19, #BUFW_WRITTEN]
    adds    x4, x3, x20
    csinv   x4, x4, xzr, cc                 /* saturating u64 add */
    mov     x5, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     xzr, x4, [x5, #BUFW_LEN]
    mov     x0, #MAKO_OK
    ret
.Lbwf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbwf_ok_leaf:
    mov     x0, #MAKO_OK
    ret
FN_END mako_bufw_flush

/* i64 mako_bufw_write(MakoBufWriter *w, const u8 *src, u64 src_len, u64 max_retries)
 *   -> MAKO_OK or <0. Buffers small writes; flushes and bypasses for >=cap writes. */
FN_BEGIN mako_bufw_write
    cbz     x2, .Lbww_ok_leaf
    mov     x4, #BUFIO_MAX_CAP
    cmp     x2, x4
    b.hi    .Lbww_inv_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* src */
    mov     x21, x2                         /* src_len */
    mov     x22, x3                         /* max_retries */
    ldp     x4, x5, [x19, #BUFW_CAP]        /* cap, len */
    cmp     x5, x4
    b.hi    .Lbww_inv
    sub     x6, x4, x5                      /* avail = cap - len */
    cmp     x21, x6
    b.hi    .Lbww_flush
    ldr     x0, [x19, #BUFW_BUF]
    add     x0, x0, x5
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bufio_copy)
    ldr     x5, [x19, #BUFW_LEN]
    add     x5, x5, x21
    mov     x6, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x5, [x6, #BUFW_LEN]
    mov     x0, #MAKO_OK
    ret
.Lbww_flush:
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_bufw_flush)
    cbnz    x0, .Lbww_ret
    ldr     x4, [x19, #BUFW_CAP]
    cmp     x21, x4
    b.hs    .Lbww_direct
    ldr     x0, [x19, #BUFW_BUF]
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bufio_copy)
    mov     x5, x21
    mov     x6, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x5, [x6, #BUFW_LEN]
    mov     x0, #MAKO_OK
    ret
.Lbww_direct:
    ldr     x0, [x19, #BUFW_VT]
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bufio_write_all)
    cbnz    x0, .Lbww_ret
    ldr     x3, [x19, #BUFW_WRITTEN]
    adds    x4, x3, x21
    csinv   x4, x4, xzr, cc
    mov     x6, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x4, [x6, #BUFW_WRITTEN]
    mov     x0, #MAKO_OK
    ret
.Lbww_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbww_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbww_ok_leaf:
    mov     x0, #MAKO_OK
    ret
.Lbww_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bufw_write
