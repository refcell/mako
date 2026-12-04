/* Lock-free AArch64 LDAR/STLR acquire/release SPSC ring buffer in pure assembly.
 * 64-byte cache-line-isolated producer/consumer cursors with shadow-cursor caching,
 * single-byte, stream-batch, all-or-nothing exact, and zero-copy span reserve/commit APIs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "io_defs.inc"

.text

/* void mako_spsc_zero(MakoSpsc *q) — zero all 192 bytes of MakoSpsc. */
FN_BEGIN mako_spsc_zero
    mov     x1, #0
.Lspsc_zero_loop:
    cmp     x1, #SPSC_SIZE
    b.hs    .Lspsc_zero_done
    add     x2, x0, x1
    stp     xzr, xzr, [x2]
    add     x1, x1, #16
    b       .Lspsc_zero_loop
.Lspsc_zero_done:
    ret
FN_END mako_spsc_zero

/* i64 mako_spsc_init(MakoSpsc *q, u8 *buf, u64 cap) -> MAKO_OK | MAKO_ERR_INVALID.
 * Requires buf != NULL and cap to be a power of two in [1, 1<<30]. */
FN_BEGIN mako_spsc_init
    cbz     x1, .Lspsc_init_err
    cbz     x2, .Lspsc_init_err
    mov     x3, #1
    lsl     x3, x3, #SPSC_MAX_CAP_SHIFT
    cmp     x2, x3
    b.hi    .Lspsc_init_err
    sub     x3, x2, #1
    tst     x2, x3
    b.ne    .Lspsc_init_err
    sub     sp, sp, #48
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_spsc_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #48
    sub     x3, x2, #1
    stp     x1, x2, [x0, #SPSC_BUF]
    stp     x3, xzr, [x0, #SPSC_MASK]
    add     x4, x0, #SPSC_TAIL
    stlr    xzr, [x4]
    add     x4, x0, #SPSC_HEAD
    stlr    xzr, [x4]
    mov     x0, #MAKO_OK
    ret
.Lspsc_init_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_spsc_init

/* void mako_spsc_reset(MakoSpsc *q) — reset cursors & reservations while preserving buf/cap. */
FN_BEGIN mako_spsc_reset
    stp     xzr, xzr, [x0, #SPSC_CACHED_HEAD]
    str     xzr, [x0, #SPSC_RESERVED_LEN]
    stp     xzr, xzr, [x0, #SPSC_CACHED_TAIL]
    str     xzr, [x0, #SPSC_PEEKED_LEN]
    add     x1, x0, #SPSC_TAIL
    stlr    xzr, [x1]
    add     x1, x0, #SPSC_HEAD
    stlr    xzr, [x1]
    ret
FN_END mako_spsc_reset

/* u64 mako_spsc_len(const MakoSpsc *q) -> used bytes in [0, cap] (LDAR head then tail). */
FN_BEGIN mako_spsc_len
    ldr     x3, [x0, #SPSC_CAP]
    add     x4, x0, #SPSC_HEAD
    ldar    x1, [x4]
    add     x4, x0, #SPSC_TAIL
    ldar    x2, [x4]
    sub     x0, x2, x1
    cmp     x0, x3
    csel    x0, x3, x0, hi
    ret
FN_END mako_spsc_len

/* u64 mako_spsc_free(const MakoSpsc *q) -> free bytes in [0, cap]. */
FN_BEGIN mako_spsc_free
    ldr     x3, [x0, #SPSC_CAP]
    add     x4, x0, #SPSC_HEAD
    ldar    x1, [x4]
    add     x4, x0, #SPSC_TAIL
    ldar    x2, [x4]
    sub     x1, x2, x1
    cmp     x1, x3
    csel    x1, x3, x1, hi
    sub     x0, x3, x1
    ret
FN_END mako_spsc_free

/* u64 mako_spsc_is_empty(const MakoSpsc *q) -> 1 if head == tail, else 0. */
FN_BEGIN mako_spsc_is_empty
    add     x3, x0, #SPSC_HEAD
    ldar    x1, [x3]
    add     x3, x0, #SPSC_TAIL
    ldar    x2, [x3]
    cmp     x1, x2
    cset    x0, eq
    ret
FN_END mako_spsc_is_empty

/* u64 mako_spsc_is_full(const MakoSpsc *q) -> 1 if (tail - head) >= cap, else 0. */
FN_BEGIN mako_spsc_is_full
    ldr     x3, [x0, #SPSC_CAP]
    add     x4, x0, #SPSC_HEAD
    ldar    x1, [x4]
    add     x4, x0, #SPSC_TAIL
    ldar    x2, [x4]
    sub     x1, x2, x1
    cmp     x1, x3
    cset    x0, hs
    ret
FN_END mako_spsc_is_full

/* u64 mako_spsc_prod_avail(MakoSpsc *q, u64 need) -> producer-visible free bytes.
 * Fast path uses producer-local cached_head; slow path acquire-loads SPSC_HEAD. */
FN_BEGIN mako_spsc_prod_avail
    ldr     x2, [x0, #SPSC_CAP]
    ldp     x3, x4, [x0, #SPSC_TAIL]        /* x3 = tail, x4 = cached_head */
    sub     x5, x3, x4                      /* cached used */
    sub     x5, x2, x5                      /* cached free */
    cmp     x5, x1
    b.hs    .Lpa_fast
    add     x6, x0, #SPSC_HEAD
    ldar    x4, [x6]
    str     x4, [x0, #SPSC_CACHED_HEAD]
    sub     x5, x3, x4
    sub     x5, x2, x5
.Lpa_fast:
    mov     x0, x5
    ret
FN_END mako_spsc_prod_avail

/* u64 mako_spsc_cons_avail(MakoSpsc *q, u64 need) -> consumer-visible readable bytes.
 * Fast path uses consumer-local cached_tail; slow path acquire-loads SPSC_TAIL. */
FN_BEGIN mako_spsc_cons_avail
    ldp     x2, x3, [x0, #SPSC_HEAD]        /* x2 = head, x3 = cached_tail */
    sub     x4, x3, x2                      /* cached avail */
    cmp     x4, x1
    b.hs    .Lca_fast
    add     x5, x0, #SPSC_TAIL
    ldar    x3, [x5]
    str     x3, [x0, #SPSC_CACHED_TAIL]
    sub     x4, x3, x2
.Lca_fast:
    mov     x0, x4
    ret
FN_END mako_spsc_cons_avail

/* i64 mako_spsc_push_byte(MakoSpsc *q, u8 byte) -> MAKO_OK | MAKO_ERR_FULL. */
FN_BEGIN mako_spsc_push_byte
    str     xzr, [x0, #SPSC_RESERVED_LEN]
    ldp     x2, x3, [x0, #SPSC_BUF]         /* x2 = buf, x3 = cap */
    ldr     x4, [x0, #SPSC_MASK]            /* x4 = mask */
    ldp     x5, x6, [x0, #SPSC_TAIL]        /* x5 = tail, x6 = cached_head */
    sub     x7, x5, x6
    cmp     x7, x3
    b.lo    .Lspb_write
    add     x8, x0, #SPSC_HEAD
    ldar    x6, [x8]
    str     x6, [x0, #SPSC_CACHED_HEAD]
    sub     x7, x5, x6
    cmp     x7, x3
    b.hs    .Lspb_full
.Lspb_write:
    and     x7, x5, x4
    strb    w1, [x2, x7]
    ldr     x8, [x0, #SPSC_PRODUCED]
    adds    x9, x8, #1
    csinv   x8, x9, xzr, cc
    str     x8, [x0, #SPSC_PRODUCED]
    add     x5, x5, #1
    add     x9, x0, #SPSC_TAIL
    stlr    x5, [x9]
    mov     x0, #MAKO_OK
    ret
.Lspb_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_spsc_push_byte

/* i64 mako_spsc_pop_byte(MakoSpsc *q, u8 *out) -> MAKO_OK | MAKO_ERR_UNDERFLOW. */
FN_BEGIN mako_spsc_pop_byte
    str     xzr, [x0, #SPSC_PEEKED_LEN]
    ldr     x2, [x0, #SPSC_BUF]             /* x2 = buf */
    ldr     x3, [x0, #SPSC_MASK]            /* x3 = mask */
    ldp     x4, x5, [x0, #SPSC_HEAD]        /* x4 = head, x5 = cached_tail */
    cmp     x4, x5
    b.ne    .Lsgb_read
    add     x6, x0, #SPSC_TAIL
    ldar    x5, [x6]
    str     x5, [x0, #SPSC_CACHED_TAIL]
    cmp     x4, x5
    b.eq    .Lsgb_empty
.Lsgb_read:
    and     x6, x4, x3
    ldrb    w7, [x2, x6]
    strb    w7, [x1]
    ldr     x8, [x0, #SPSC_CONSUMED]
    adds    x9, x8, #1
    csinv   x8, x9, xzr, cc
    str     x8, [x0, #SPSC_CONSUMED]
    add     x4, x4, #1
    add     x9, x0, #SPSC_HEAD
    stlr    x4, [x9]
    mov     x0, #MAKO_OK
    ret
.Lsgb_empty:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_spsc_pop_byte

/* u64 mako_spsc_write_reserve(MakoSpsc *q, u64 want, MakoSpscSpan *span) -> reserved bytes.
 * Fills span.{ptr0,len0,ptr1,len1} with up to 2 contiguous free slices; records reserved_len. */
FN_BEGIN mako_spsc_write_reserve
    sub     sp, sp, #48
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_spsc_prod_avail)            /* x0 = free */
    mov     x3, x19                         /* q */
    mov     x4, x20                         /* want */
    mov     x5, x21                         /* span */
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #48
    cmp     x4, x0
    csel    x0, x4, x0, lo                  /* n = min(want, free) */
    ldp     x6, x7, [x3, #SPSC_BUF]         /* x6 = buf, x7 = cap */
    ldr     x8, [x3, #SPSC_MASK]            /* x8 = mask */
    ldr     x9, [x3, #SPSC_TAIL]            /* x9 = tail */
    and     x10, x9, x8                     /* idx = tail & mask */
    sub     x11, x7, x10                    /* contig = cap - idx */
    cmp     x0, x11
    csel    x12, x0, x11, lo                /* len0 = min(n, contig) */
    sub     x13, x0, x12                    /* len1 = n - len0 */
    add     x14, x6, x10                    /* buf + idx */
    cmp     x12, #0
    csel    x14, xzr, x14, eq               /* ptr0 = len0 ? buf+idx : 0 */
    cmp     x13, #0
    csel    x15, xzr, x6, eq                /* ptr1 = len1 ? buf : 0 */
    stp     x14, x12, [x5, #SPSC_SPAN_PTR0]
    stp     x15, x13, [x5, #SPSC_SPAN_PTR1]
    str     x0, [x3, #SPSC_RESERVED_LEN]
    ret
FN_END mako_spsc_write_reserve

/* i64 mako_spsc_write_commit(MakoSpsc *q, u64 n) -> MAKO_OK | MAKO_ERR_BOUNDS.
 * Commits n <= reserved_len bytes via STLR on SPSC_TAIL (n==0 cleanly aborts). */
FN_BEGIN mako_spsc_write_commit
    ldr     x2, [x0, #SPSC_RESERVED_LEN]
    cmp     x1, x2
    b.hi    .Lswc_oob
    str     xzr, [x0, #SPSC_RESERVED_LEN]
    cbz     x1, .Lswc_ok
    ldr     x3, [x0, #SPSC_TAIL]
    ldr     x4, [x0, #SPSC_PRODUCED]
    adds    x5, x4, #1
    csinv   x4, x5, xzr, cc
    str     x4, [x0, #SPSC_PRODUCED]
    add     x3, x3, x1
    add     x6, x0, #SPSC_TAIL
    stlr    x3, [x6]
.Lswc_ok:
    mov     x0, #MAKO_OK
    ret
.Lswc_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_spsc_write_commit

/* u64 mako_spsc_read_peek(MakoSpsc *q, u64 want, MakoSpscSpan *span) -> peeked bytes.
 * Fills span.{ptr0,len0,ptr1,len1} with up to 2 contiguous readable slices; sets peeked_len. */
FN_BEGIN mako_spsc_read_peek
    sub     sp, sp, #48
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_spsc_cons_avail)            /* x0 = avail */
    mov     x3, x19                         /* q */
    mov     x4, x20                         /* want */
    mov     x5, x21                         /* span */
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #48
    cmp     x4, x0
    csel    x0, x4, x0, lo                  /* n = min(want, avail) */
    ldp     x6, x7, [x3, #SPSC_BUF]         /* x6 = buf, x7 = cap */
    ldr     x8, [x3, #SPSC_MASK]            /* x8 = mask */
    ldr     x9, [x3, #SPSC_HEAD]            /* x9 = head */
    and     x10, x9, x8                     /* idx = head & mask */
    sub     x11, x7, x10                    /* contig = cap - idx */
    cmp     x0, x11
    csel    x12, x0, x11, lo                /* len0 = min(n, contig) */
    sub     x13, x0, x12                    /* len1 = n - len0 */
    add     x14, x6, x10                    /* buf + idx */
    cmp     x12, #0
    csel    x14, xzr, x14, eq               /* ptr0 = len0 ? buf+idx : 0 */
    cmp     x13, #0
    csel    x15, xzr, x6, eq                /* ptr1 = len1 ? buf : 0 */
    stp     x14, x12, [x5, #SPSC_SPAN_PTR0]
    stp     x15, x13, [x5, #SPSC_SPAN_PTR1]
    str     x0, [x3, #SPSC_PEEKED_LEN]
    ret
FN_END mako_spsc_read_peek

/* i64 mako_spsc_read_consume(MakoSpsc *q, u64 n) -> MAKO_OK | MAKO_ERR_BOUNDS.
 * Consumes n <= peeked_len bytes via STLR on SPSC_HEAD (n==0 cleanly aborts). */
FN_BEGIN mako_spsc_read_consume
    ldr     x2, [x0, #SPSC_PEEKED_LEN]
    cmp     x1, x2
    b.hi    .Lsrc_oob
    str     xzr, [x0, #SPSC_PEEKED_LEN]
    cbz     x1, .Lsrc_ok
    ldr     x3, [x0, #SPSC_HEAD]
    ldr     x4, [x0, #SPSC_CONSUMED]
    adds    x5, x4, #1
    csinv   x4, x5, xzr, cc
    str     x4, [x0, #SPSC_CONSUMED]
    add     x3, x3, x1
    add     x6, x0, #SPSC_HEAD
    stlr    x3, [x6]
.Lsrc_ok:
    mov     x0, #MAKO_OK
    ret
.Lsrc_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_spsc_read_consume

/* u64 mako_spsc_push_batch(MakoSpsc *q, const u8 *src, u64 len) -> bytes pushed <= len. */
FN_BEGIN mako_spsc_push_batch
    sub     sp, sp, #96
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* src */
    mov     x1, x2                          /* want = len */
    add     x2, sp, #64                     /* &span */
    bl      SYM(mako_spsc_write_reserve)
    mov     x21, x0                         /* n */
    cbz     x21, .Lspba_done
    ldp     x0, x22, [sp, #64]              /* x0 = ptr0, x22 = len0 */
    ldp     x23, x24, [sp, #80]             /* x23 = ptr1, x24 = len1 */
    cbz     x22, .Lspba_seg1
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_bufio_copy)
.Lspba_seg1:
    cbz     x24, .Lspba_commit
    mov     x0, x23
    add     x1, x20, x22
    mov     x2, x24
    bl      SYM(mako_bufio_copy)
.Lspba_commit:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_spsc_write_commit)
.Lspba_done:
    mov     x0, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #96
    ret
FN_END mako_spsc_push_batch

/* u64 mako_spsc_pop_batch(MakoSpsc *q, u8 *dst, u64 len) -> bytes popped <= len. */
FN_BEGIN mako_spsc_pop_batch
    sub     sp, sp, #96
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* dst */
    mov     x1, x2                          /* want = len */
    add     x2, sp, #64                     /* &span */
    bl      SYM(mako_spsc_read_peek)
    mov     x21, x0                         /* n */
    cbz     x21, .Lsgba_done
    ldp     x1, x22, [sp, #64]              /* x1 = ptr0, x22 = len0 */
    ldp     x23, x24, [sp, #80]             /* x23 = ptr1, x24 = len1 */
    cbz     x22, .Lsgba_seg1
    mov     x0, x20
    mov     x2, x22
    bl      SYM(mako_bufio_copy)
.Lsgba_seg1:
    cbz     x24, .Lsgba_consume
    add     x0, x20, x22
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bufio_copy)
.Lsgba_consume:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_spsc_read_consume)
.Lsgba_done:
    mov     x0, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #96
    ret
FN_END mako_spsc_pop_batch

/* i64 mako_spsc_push_exact(MakoSpsc *q, const u8 *src, u64 len) -> MAKO_OK | MAKO_ERR_FULL. */
FN_BEGIN mako_spsc_push_exact
    sub     sp, sp, #96
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* src */
    mov     x21, x2                         /* req_len */
    mov     x1, x2
    add     x2, sp, #64
    bl      SYM(mako_spsc_write_reserve)
    cmp     x0, x21
    b.ne    .Lspex_full
    ldp     x0, x22, [sp, #64]              /* x0 = ptr0, x22 = len0 */
    ldp     x23, x24, [sp, #80]             /* x23 = ptr1, x24 = len1 */
    cbz     x22, .Lspex_seg1
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_bufio_copy)
.Lspex_seg1:
    cbz     x24, .Lspex_commit
    mov     x0, x23
    add     x1, x20, x22
    mov     x2, x24
    bl      SYM(mako_bufio_copy)
.Lspex_commit:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_spsc_write_commit)
    mov     x0, #MAKO_OK
    b       .Lspex_ret
.Lspex_full:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_spsc_write_commit)
    mov     x0, #MAKO_ERR_FULL
.Lspex_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #96
    ret
FN_END mako_spsc_push_exact

/* i64 mako_spsc_pop_exact(MakoSpsc *q, u8 *dst, u64 len) -> MAKO_OK | MAKO_ERR_UNDERFLOW. */
FN_BEGIN mako_spsc_pop_exact
    sub     sp, sp, #96
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* dst */
    mov     x21, x2                         /* req_len */
    mov     x1, x2
    add     x2, sp, #64
    bl      SYM(mako_spsc_read_peek)
    cmp     x0, x21
    b.ne    .Lsgex_empty
    ldp     x1, x22, [sp, #64]              /* x1 = ptr0, x22 = len0 */
    ldp     x23, x24, [sp, #80]             /* x23 = ptr1, x24 = len1 */
    cbz     x22, .Lsgex_seg1
    mov     x0, x20
    mov     x2, x22
    bl      SYM(mako_bufio_copy)
.Lsgex_seg1:
    cbz     x24, .Lsgex_consume
    add     x0, x20, x22
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bufio_copy)
.Lsgex_consume:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_spsc_read_consume)
    mov     x0, #MAKO_OK
    b       .Lsgex_ret
.Lsgex_empty:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_spsc_read_consume)
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lsgex_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #96
    ret
FN_END mako_spsc_pop_exact
