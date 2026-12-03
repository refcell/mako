/* Non-blocking TCP connection state machine and buffered I/O over IoVtable. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

/* i64 mako_tcp_conn_init(MakoTcpConn *c, const IoVtable *vt, u64 handle,
 *                        u8 *rx_buf, u64 rx_cap, u8 *tx_buf, u64 tx_cap)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_tcp_conn_init
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* c */
    mov     x20, x1                     /* vt */
    mov     x21, x2                     /* handle */
    mov     x22, x5                     /* tx_buf */
    mov     x23, x6                     /* tx_cap */
    /* Init rx ring at c + TCP_RX_RING */
    add     x0, x19, #TCP_RX_RING
    mov     x1, x3                      /* rx_buf */
    mov     x2, x4                      /* rx_cap */
    bl      SYM(mako_ring_init)
    cbnz    x0, .Ltcp_init_err
    /* Init tx ring at c + TCP_TX_RING */
    add     x0, x19, #TCP_TX_RING
    mov     x1, x22                     /* tx_buf */
    mov     x2, x23                     /* tx_cap */
    bl      SYM(mako_ring_init)
    cbnz    x0, .Ltcp_init_err
    mov     x0, #TCP_STATE_CLOSED
    stp     x0, x21, [x19, #TCP_STATE]  /* state = CLOSED, handle */
    str     x20, [x19, #TCP_VT]
    str     xzr, [x19, #TCP_ERR]
    mov     x0, #MAKO_OK
    b       .Ltcp_init_ret
.Ltcp_init_err:
    mov     x0, #MAKO_ERR_INVALID
.Ltcp_init_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_tcp_conn_init

/* i64 mako_tcp_transition(MakoTcpConn *c, u64 next_state) -> MAKO_OK or MAKO_ERR_INVALID.
 * Validates state transition against the 5x5 TCP state machine matrix. */
FN_BEGIN mako_tcp_transition
    ldr     x2, [x0, #TCP_STATE]
    cmp     x2, #TCP_STATE_MAX
    b.hi    .Ltcp_tr_err
    cmp     x1, #TCP_STATE_MAX
    b.hi    .Ltcp_tr_err
    add     x3, x2, x2, lsl #2          /* cur * 5 */
    add     x3, x3, x1                  /* bit = cur * 5 + next */
    movz    x4, #TCP_TRANS_MASK_LO
    movk    x4, #TCP_TRANS_MASK_HI, lsl #16
    lsr     x4, x4, x3
    tbz     x4, #0, .Ltcp_tr_err
    str     x1, [x0, #TCP_STATE]
    mov     x0, #MAKO_OK
    ret
.Ltcp_tr_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tcp_transition

/* u64 mako_tcp_ring_peek(const MakoRing *r, u8 *dst, u64 len) -> bytes copied <= min(len, used).
 * Copies up to len readable bytes from r into dst without advancing r->head. */
FN_BEGIN mako_tcp_ring_peek
    ldp     x3, x4, [x0, #RING_BUF]     /* x3 = buf, x4 = cap */
    ldp     x5, x6, [x0, #RING_HEAD]    /* x5 = head, x6 = tail */
    sub     x7, x6, x5                  /* used = tail - head */
    cmp     x2, x7
    csel    x8, x2, x7, lo              /* n = min(len, used) */
    sub     x9, x4, #1                  /* mask = cap - 1 */
    mov     x10, #0                     /* i = 0 */
.Ltcp_peek_loop:
    cmp     x10, x8
    b.hs    .Ltcp_peek_done
    add     x12, x5, x10
    and     x12, x12, x9
    ldrb    w11, [x3, x12]
    strb    w11, [x1, x10]
    add     x10, x10, #1
    b       .Ltcp_peek_loop
.Ltcp_peek_done:
    mov     x0, x8
    ret
FN_END mako_tcp_ring_peek

/* i64 mako_tcp_poll_rx(MakoTcpConn *c, u8 *scratch, u64 scratch_len)
 *   -> bytes received (>= 0), MAKO_ERR_INVALID (wrong state), or MAKO_ERR_IO.
 * Enforces ring backpressure; transitions ESTABLISHED -> CLOSING on peer EOF (0). */
FN_BEGIN mako_tcp_poll_rx
    ldr     x3, [x0, #TCP_STATE]
    cmp     x3, #TCP_STATE_ESTABLISHED
    b.ne    .Ltcp_rx_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* c */
    mov     x20, x1                     /* scratch */
    mov     x21, x2                     /* scratch_len */
    add     x0, x19, #TCP_RX_RING
    bl      SYM(mako_ring_free)
    cmp     x21, x0
    csel    x22, x21, x0, lo            /* want = min(scratch_len, free) */
    cbz     x22, .Ltcp_rx_zero
    ldr     x0, [x19, #TCP_VT]
    ldr     x1, [x19, #TCP_HANDLE]
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_io_net_recv)
    cmp     x0, #0
    b.lt    .Ltcp_rx_io_err
    cbz     x0, .Ltcp_rx_eof
    cmp     x0, x22
    b.hi    .Ltcp_rx_io_err
    mov     x22, x0                     /* n = received bytes */
    add     x0, x19, #TCP_RX_RING
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_ring_push)
    b       .Ltcp_rx_ret
.Ltcp_rx_eof:
    mov     x1, #TCP_STATE_CLOSING
    str     x1, [x19, #TCP_STATE]
.Ltcp_rx_zero:
    mov     x0, #0
    b       .Ltcp_rx_ret
.Ltcp_rx_io_err:
    str     x0, [x19, #TCP_ERR]
    mov     x0, #MAKO_ERR_IO
.Ltcp_rx_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ltcp_rx_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tcp_poll_rx

/* i64 mako_tcp_flush_tx(MakoTcpConn *c, u8 *scratch, u64 scratch_len)
 *   -> bytes sent (>= 0), MAKO_ERR_INVALID (wrong state), or MAKO_ERR_IO.
 * Peeks tx_ring and advances head ONLY by actual bytes sent (lossless partial writes). */
FN_BEGIN mako_tcp_flush_tx
    ldr     x3, [x0, #TCP_STATE]
    cmp     x3, #TCP_STATE_ESTABLISHED
    b.eq    .Ltcp_tx_ok_st
    cmp     x3, #TCP_STATE_CLOSING
    b.ne    .Ltcp_tx_inv
.Ltcp_tx_ok_st:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* c */
    mov     x20, x1                     /* scratch */
    mov     x21, x2                     /* scratch_len */
    add     x0, x19, #TCP_TX_RING
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_tcp_ring_peek)
    mov     x22, x0                     /* want = peeked bytes */
    cbz     x22, .Ltcp_tx_zero
    ldr     x0, [x19, #TCP_VT]
    ldr     x1, [x19, #TCP_HANDLE]
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_io_net_send)
    cmp     x0, #0
    b.lt    .Ltcp_tx_io_err
    cmp     x0, x22
    b.hi    .Ltcp_tx_io_err
    ldr     x1, [x19, #TCP_TX_RING + RING_HEAD]
    add     x1, x1, x0
    str     x1, [x19, #TCP_TX_RING + RING_HEAD]
    b       .Ltcp_tx_ret
.Ltcp_tx_zero:
    mov     x0, #0
    b       .Ltcp_tx_ret
.Ltcp_tx_io_err:
    str     x0, [x19, #TCP_ERR]
    mov     x0, #MAKO_ERR_IO
.Ltcp_tx_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ltcp_tx_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_tcp_flush_tx
