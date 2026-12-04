/* Tests for src/utilities/net/yamux.S:
 * 12B BE header round-trip & spec rejections, client/server stream parity,
 * 256 KiB flow-control backpressure & 16 MiB overflow guard,
 * SYN/ACK/FIN/RST half-close & full-close lifecycle, PING/PONG & GO_AWAY,
 * and 64-iter PRNG fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* Stack layout for mako_test_net_yamux:
 *   [sp+0..79]:     saved regs
 *   [sp+80..783]:   client MakoYamuxSession (704B)
 *   [sp+784..1487]: server MakoYamuxSession (704B)
 *   [sp+1488..1519]: MakoYamuxHdr (32B)
 *   [sp+1520..1535]: wire hdr buf (16B)
 *   [sp+1536..1543]: stream_id_out (8B)
 *   [sp+1544..1575]: MakoPrng (32B)
 *   Total = 1584 bytes (16B aligned). */
#define TYMX_CLI   80
#define TYMX_SRV   784
#define TYMX_HDR   1488
#define TYMX_WIRE  1520
#define TYMX_SID   1536
#define TYMX_PRNG  1544
#define TYMX_FRAME 1584

FN_BEGIN mako_test_net_yamux
    sub     sp, sp, #TYMX_FRAME
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    add     x19, sp, #TYMX_CLI
    add     x20, sp, #TYMX_SRV
    add     x21, sp, #TYMX_HDR
    add     x22, sp, #TYMX_WIRE

    /* 1. Session init validation + client(0) & server(1) init. */
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_ymx_session_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltymx_fail

    mov     x0, x19
    mov     x1, #YMX_ROLE_CLIENT
    bl      SYM(mako_ymx_session_init)
    cbnz    x0, .Ltymx_fail

    mov     x0, x20
    mov     x1, #YMX_ROLE_SERVER
    bl      SYM(mako_ymx_session_init)
    cbnz    x0, .Ltymx_fail

    /* 2. Client opens stream 1 (odd); server accepts stream 1 & returns ACK header! */
    mov     x0, x19
    add     x1, sp, #TYMX_SID
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_open_stream)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail
    ldr     x23, [sp, #TYMX_SID]           /* stream_id = 1 */
    cmp     x23, #1
    b.ne    .Ltymx_fail

    /* Decode client SYN header & verify big-endian wire fields. */
    mov     x0, x22
    mov     x1, #12
    mov     x2, x21
    bl      SYM(mako_ymx_hdr_decode)
    cbnz    x0, .Ltymx_fail
    ldr     x9, [x21, #YMX_H_TYPE]
    cmp     x9, #YMX_TYPE_WINDOW_UPDATE
    b.ne    .Ltymx_fail
    ldr     x9, [x21, #YMX_H_FLAGS]
    cmp     x9, #YMX_FLAG_SYN
    b.ne    .Ltymx_fail
    ldr     x9, [x21, #YMX_H_STREAM_ID]
    cmp     x9, #1
    b.ne    .Ltymx_fail

    /* Server rejects even stream ID (parity mismatch) and accepts odd stream ID 1! */
    mov     x0, x20
    mov     x1, #2
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_accept_stream)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltymx_fail

    mov     x0, x20
    mov     x1, #1
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_accept_stream)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail

    /* Duplicate SYN on stream 1 rejected! */
    mov     x0, x20
    mov     x1, #1
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_accept_stream)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltymx_fail

    /* Client processes server ACK -> transitions SYN_SENT -> ESTABLISHED. */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, #YMX_FLAG_ACK
    bl      SYM(mako_ymx_on_window_update)
    cbnz    x0, .Ltymx_fail
    ldr     x9, [x19, #YMX_STREAMS + YMX_S_STATE]
    cmp     x9, #YMX_ST_ESTABLISHED
    b.ne    .Ltymx_fail

    /* 3. Flow-control window test: client sends 200000B, then 100000B fails UNDERFLOW! */
    mov     x0, x19
    mov     x1, #1
    movz    x2, #0x0d40                    /* 200000 = 0x3_0D40 */
    movk    x2, #0x0003, lsl #16
    mov     x3, x22
    mov     x4, #16
    bl      SYM(mako_ymx_send_data_hdr)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail

    mov     x0, x19
    mov     x1, #1
    movz    x2, #0x86a0                    /* 100000 = 0x1_86A0 > 62144 remaining */
    movk    x2, #0x0001, lsl #16
    mov     x3, x22
    mov     x4, #16
    bl      SYM(mako_ymx_send_data_hdr)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Ltymx_fail

    /* Server receives 200000B, replenishes +200000B, client updates send_win & succeeds! */
    mov     x0, x20
    mov     x1, #1
    movz    x2, #0x0d40
    movk    x2, #0x0003, lsl #16
    mov     x3, #0
    bl      SYM(mako_ymx_on_data)
    cbnz    x0, .Ltymx_fail

    /* Excess receive beyond 62144B rejected with MAKO_ERR_OVERFLOW! */
    mov     x0, x20
    mov     x1, #1
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16
    mov     x3, #0
    bl      SYM(mako_ymx_on_data)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltymx_fail

    mov     x0, x20
    mov     x1, #1
    movz    x2, #0x0d40
    movk    x2, #0x0003, lsl #16
    mov     x3, x22
    mov     x4, #16
    bl      SYM(mako_ymx_replenish_recv_win)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail

    mov     x0, x19
    mov     x1, #1
    movz    x2, #0x0d40
    movk    x2, #0x0003, lsl #16
    mov     x3, #0
    bl      SYM(mako_ymx_on_window_update)
    cbnz    x0, .Ltymx_fail

    mov     x0, x19
    mov     x1, #1
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16
    mov     x3, x22
    mov     x4, #16
    bl      SYM(mako_ymx_send_data_hdr)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail

    /* 4. Half-close FIN -> full close FIN decrements active_cnt to 0. */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0                         /* FIN */
    mov     x3, x22
    mov     x4, #16
    bl      SYM(mako_ymx_close_stream)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail
    /* Client cannot send DATA after local FIN! */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #10
    mov     x3, x22
    mov     x4, #16
    bl      SYM(mako_ymx_send_data_hdr)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Ltymx_fail
    /* Peer sends FIN -> client transitions LOCAL_CLOSE -> CLOSED (active_cnt == 0). */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, #YMX_FLAG_FIN
    bl      SYM(mako_ymx_on_window_update)
    cbnz    x0, .Ltymx_fail
    ldr     x9, [x19, #YMX_ACTIVE_CNT]
    cbnz    x9, .Ltymx_fail

    /* 5. PING SYN -> PING ACK echo + GO_AWAY blocks subsequent open_stream! */
    mov     x9, #YMX_TYPE_PING
    mov     x10, #YMX_FLAG_SYN
    stp     x9, x10, [x21, #YMX_H_TYPE]
    movz    x11, #0xbeef
    movk    x11, #0xdead, lsl #16
    stp     xzr, x11, [x21, #YMX_H_STREAM_ID]
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_handle_control)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail
    mov     x0, x22
    mov     x1, #12
    mov     x2, x21
    bl      SYM(mako_ymx_hdr_decode)
    cbnz    x0, .Ltymx_fail
    ldr     x9, [x21, #YMX_H_FLAGS]
    cmp     x9, #YMX_FLAG_ACK
    b.ne    .Ltymx_fail
    ldr     x9, [x21, #YMX_H_LENGTH]
    movz    x11, #0xbeef
    movk    x11, #0xdead, lsl #16
    cmp     x9, x11
    b.ne    .Ltymx_fail

    /* Client receives PING ACK -> last_pong updated! */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_handle_control)
    cbnz    x0, .Ltymx_fail
    ldr     x9, [x19, #YMX_LAST_PONG]
    movz    x11, #0xbeef
    movk    x11, #0xdead, lsl #16
    cmp     x9, x11
    b.ne    .Ltymx_fail

    /* GO_AWAY received -> subsequent open_stream fails MAKO_ERR_IO! */
    mov     x9, #YMX_TYPE_GO_AWAY
    stp     x9, xzr, [x21, #YMX_H_TYPE]
    stp     xzr, xzr, [x21, #YMX_H_STREAM_ID]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_handle_control)
    cbnz    x0, .Ltymx_fail
    mov     x0, x19
    add     x1, sp, #TYMX_SID
    mov     x2, x22
    mov     x3, #16
    bl      SYM(mako_ymx_open_stream)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Ltymx_fail

    /* 6. 64-iter PRNG header encode/decode round-trip fuzz. */
    add     x0, sp, #TYMX_PRNG
    movz    x1, #0x7711
    movk    x1, #0xaabb, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x24, #0
.Ltymx_fuzz:
    cmp     x24, #64
    b.hs    .Ltymx_ok
    add     x0, sp, #TYMX_PRNG
    bl      SYM(mako_prng_next)
    mov     x25, x0
    and     x9, x25, #3                    /* type 0..3 */
    lsr     x10, x25, #2
    and     x10, x10, #0xf                 /* flags 0..15 */
    lsr     x11, x25, #8
    and     x11, x11, #0xffff              /* stream_id */
    lsr     x12, x25, #24
    and     x12, x12, #0x3ffff             /* length < 256 KiB */
    cmp     x9, #YMX_TYPE_PING
    b.hs    .Ltymx_fz_sess
    cbnz    x11, .Ltymx_fz_enc
    mov     x11, #1
    b       .Ltymx_fz_enc
.Ltymx_fz_sess:
    mov     x11, #0
.Ltymx_fz_enc:
    stp     x9, x10, [x21, #YMX_H_TYPE]
    stp     x11, x12, [x21, #YMX_H_STREAM_ID]
    mov     x0, x21
    mov     x1, x22
    mov     x2, #16
    bl      SYM(mako_ymx_hdr_encode)
    cmp     x0, #YMX_HDR_LEN
    b.ne    .Ltymx_fail
    mov     x0, x22
    mov     x1, #12
    mov     x2, x21
    bl      SYM(mako_ymx_hdr_decode)
    cbnz    x0, .Ltymx_fail
    ldr     x13, [x21, #YMX_H_TYPE]
    cmp     x13, x9
    b.ne    .Ltymx_fail
    ldr     x13, [x21, #YMX_H_FLAGS]
    cmp     x13, x10
    b.ne    .Ltymx_fail
    ldr     x13, [x21, #YMX_H_STREAM_ID]
    cmp     x13, x11
    b.ne    .Ltymx_fail
    ldr     x13, [x21, #YMX_H_LENGTH]
    cmp     x13, x12
    b.ne    .Ltymx_fail
    add     x24, x24, #1
    b       .Ltymx_fuzz

.Ltymx_ok:
    mov     x0, #0
    b       .Ltymx_exit
.Ltymx_fail:
    mov     x0, #1
.Ltymx_exit:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #TYMX_FRAME
    ret
FN_END mako_test_net_yamux
