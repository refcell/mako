/* Bounded power-of-two byte ring buffer with monotonic cursors in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "io_defs.inc"

/* i64 mako_ring_init(MakoRing *r, u8 *buf, u64 cap) -> MAKO_OK or MAKO_ERR_INVALID.
 * Requires cap to be a non-zero power of two <= 2^62. */
FN_BEGIN mako_ring_init
    cbz     x2, .Lring_init_err
    mov     x3, #1
    lsl     x3, x3, #30
    cmp     x2, x3
    b.hi    .Lring_init_err
    sub     x3, x2, #1
    tst     x2, x3
    b.ne    .Lring_init_err
    stp     x1, x2, [x0, #RING_BUF]
    stp     xzr, xzr, [x0, #RING_HEAD]
    mov     x0, #MAKO_OK
    ret
.Lring_init_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ring_init

/* u64 mako_ring_len(const MakoRing *r) -> used bytes (tail - head). */
FN_BEGIN mako_ring_len
    ldp     x1, x2, [x0, #RING_HEAD]    /* x1 = head, x2 = tail */
    sub     x0, x2, x1
    ret
FN_END mako_ring_len

/* u64 mako_ring_free(const MakoRing *r) -> free bytes (cap - (tail - head)). */
FN_BEGIN mako_ring_free
    ldr     x3, [x0, #RING_CAP]
    ldp     x1, x2, [x0, #RING_HEAD]    /* x1 = head, x2 = tail */
    sub     x1, x2, x1                  /* used */
    sub     x0, x3, x1                  /* free */
    ret
FN_END mako_ring_free

/* i64 mako_ring_push_byte(MakoRing *r, u8 byte) -> MAKO_OK or MAKO_ERR_FULL. */
FN_BEGIN mako_ring_push_byte
    ldp     x2, x3, [x0, #RING_BUF]     /* x2 = buf, x3 = cap */
    ldp     x4, x5, [x0, #RING_HEAD]    /* x4 = head, x5 = tail */
    sub     x6, x5, x4                  /* used */
    cmp     x6, x3
    b.hs    .Lring_pb_full
    sub     x7, x3, #1                  /* mask = cap - 1 */
    and     x6, x5, x7                  /* idx = tail & mask */
    strb    w1, [x2, x6]
    add     x5, x5, #1
    str     x5, [x0, #RING_TAIL]
    mov     x0, #MAKO_OK
    ret
.Lring_pb_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_ring_push_byte

/* i64 mako_ring_pop_byte(MakoRing *r, u8 *out) -> MAKO_OK or MAKO_ERR_UNDERFLOW. */
FN_BEGIN mako_ring_pop_byte
    ldp     x2, x3, [x0, #RING_BUF]     /* x2 = buf, x3 = cap */
    ldp     x4, x5, [x0, #RING_HEAD]    /* x4 = head, x5 = tail */
    cmp     x4, x5
    b.eq    .Lring_gb_empty
    sub     x7, x3, #1                  /* mask = cap - 1 */
    and     x6, x4, x7                  /* idx = head & mask */
    ldrb    w8, [x2, x6]
    strb    w8, [x1]
    add     x4, x4, #1
    str     x4, [x0, #RING_HEAD]
    mov     x0, #MAKO_OK
    ret
.Lring_gb_empty:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_ring_pop_byte

/* u64 mako_ring_push(MakoRing *r, const u8 *src, u64 len) -> bytes pushed <= min(len, free). */
FN_BEGIN mako_ring_push
    ldp     x3, x4, [x0, #RING_BUF]     /* x3 = buf, x4 = cap */
    ldp     x5, x6, [x0, #RING_HEAD]    /* x5 = head, x6 = tail */
    sub     x7, x6, x5                  /* used = tail - head */
    sub     x7, x4, x7                  /* avail = cap - used */
    cmp     x2, x7
    csel    x8, x2, x7, lo              /* n = min(len, avail) */
    sub     x9, x4, #1                  /* mask = cap - 1 */
    mov     x10, #0                     /* i = 0 */
.Lring_push_loop:
    cmp     x10, x8
    b.hs    .Lring_push_done
    ldrb    w11, [x1, x10]
    add     x12, x6, x10
    and     x12, x12, x9
    strb    w11, [x3, x12]
    add     x10, x10, #1
    b       .Lring_push_loop
.Lring_push_done:
    add     x6, x6, x8
    str     x6, [x0, #RING_TAIL]
    mov     x0, x8
    ret
FN_END mako_ring_push

/* u64 mako_ring_pop(MakoRing *r, u8 *dst, u64 len) -> bytes popped <= min(len, used). */
FN_BEGIN mako_ring_pop
    ldp     x3, x4, [x0, #RING_BUF]     /* x3 = buf, x4 = cap */
    ldp     x5, x6, [x0, #RING_HEAD]    /* x5 = head, x6 = tail */
    sub     x7, x6, x5                  /* used = tail - head */
    cmp     x2, x7
    csel    x8, x2, x7, lo              /* n = min(len, used) */
    sub     x9, x4, #1                  /* mask = cap - 1 */
    mov     x10, #0                     /* i = 0 */
.Lring_pop_loop:
    cmp     x10, x8
    b.hs    .Lring_pop_done
    add     x12, x5, x10
    and     x12, x12, x9
    ldrb    w11, [x3, x12]
    strb    w11, [x1, x10]
    add     x10, x10, #1
    b       .Lring_pop_loop
.Lring_pop_done:
    add     x5, x5, x8
    str     x5, [x0, #RING_HEAD]
    mov     x0, x8
    ret
FN_END mako_ring_pop
