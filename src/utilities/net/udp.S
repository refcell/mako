/* IPv4 sockaddr codec and bounded UDP datagram framing over IoVtable. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

/* u64 mako_net_sockaddr_ipv4(u8 out[16], u32 ip_be, u16 port_host) -> 16.
 * Encodes canonical POSIX IPv4 sockaddr_in (Darwin sin_len+sin_family / Linux sin_family). */
FN_BEGIN mako_net_sockaddr_ipv4
    stp     xzr, xzr, [x0]
#if defined(__APPLE__)
    mov     w3, #MAKO_SOCKADDR_SIZE
    strb    w3, [x0, #0]                /* sin_len = 16 */
    mov     w3, #MAKO_AF_INET
    strb    w3, [x0, #1]                /* sin_family = AF_INET */
#else
    mov     w3, #MAKO_AF_INET
    strh    w3, [x0, #0]                /* sin_family = AF_INET */
#endif
    rev16   w2, w2                      /* host u16 -> big-endian u16 */
    strh    w2, [x0, #2]                /* sin_port */
    str     w1, [x0, #4]                /* sin_addr (already network byte order) */
    mov     x0, #MAKO_SOCKADDR_SIZE
    ret
FN_END mako_net_sockaddr_ipv4

/* i64 mako_net_sockaddr_parse(const u8 in[16], u32 *ip_be_out, u16 *port_host_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_net_sockaddr_parse
#if defined(__APPLE__)
    ldrb    w3, [x0, #0]
    cmp     w3, #MAKO_SOCKADDR_SIZE
    b.ne    .Lsa_inv
    ldrb    w3, [x0, #1]
    cmp     w3, #MAKO_AF_INET
    b.ne    .Lsa_inv
#else
    ldrh    w3, [x0, #0]
    cmp     w3, #MAKO_AF_INET
    b.ne    .Lsa_inv
#endif
    ldrh    w4, [x0, #2]
    rev16   w4, w4
    ldr     w5, [x0, #4]
    str     w5, [x1]
    strh    w4, [x2]
    mov     x0, #MAKO_OK
    ret
.Lsa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_net_sockaddr_parse

/* i64 mako_udp_frame_encode(u8 *dst, u64 dst_cap, u32 ip_be, u16 port_host,
 *                           const u8 *payload, u64 payload_len)
 *   -> total_len (8 + payload_len), MAKO_ERR_INVALID (> 1280), or MAKO_ERR_BOUNDS.
 * Wire header (8 bytes): [u32 ip_be][u16_be port][u16_be payload_len][payload]. */
FN_BEGIN mako_udp_frame_encode
    cmp     x5, #MAKO_UDP_MAX_PAYLOAD
    b.hi    .Ludp_enc_inv
    add     x6, x5, #MAKO_UDP_HDR_SIZE  /* total = 8 + payload_len */
    cmp     x1, x6
    b.lo    .Ludp_enc_bnd
    str     w2, [x0, #0]                /* ip_be */
    rev16   w7, w3                      /* port_be */
    strh    w7, [x0, #4]
    rev16   w7, w5                      /* payload_len_be */
    strh    w7, [x0, #6]
    mov     x7, #0                      /* i = 0 */
.Ludp_enc_loop:
    cmp     x7, x5
    b.hs    .Ludp_enc_done
    ldrb    w8, [x4, x7]
    add     x9, x7, #MAKO_UDP_HDR_SIZE
    strb    w8, [x0, x9]
    add     x7, x7, #1
    b       .Ludp_enc_loop
.Ludp_enc_done:
    mov     x0, x6
    ret
.Ludp_enc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ludp_enc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_udp_frame_encode

/* i64 mako_udp_frame_decode(const u8 *src, u64 src_len, u32 *ip_be_out,
 *                           u16 *port_host_out, u64 *payload_len_out)
 *   -> MAKO_UDP_HDR_SIZE (8) on valid exact-length frame, or MAKO_ERR_INVALID. */
FN_BEGIN mako_udp_frame_decode
    cmp     x1, #MAKO_UDP_HDR_SIZE
    b.lo    .Ludp_dec_inv
    ldrh    w5, [x0, #6]
    rev16   w5, w5                      /* payload_len in x5 (zero-extended) */
    cmp     x5, #MAKO_UDP_MAX_PAYLOAD
    b.hi    .Ludp_dec_inv
    add     x6, x5, #MAKO_UDP_HDR_SIZE
    cmp     x6, x1
    b.ne    .Ludp_dec_inv
    ldr     w7, [x0, #0]                /* ip_be */
    ldrh    w8, [x0, #4]
    rev16   w8, w8                      /* port_host */
    str     w7, [x2]
    strh    w8, [x3]
    str     x5, [x4]
    mov     x0, #MAKO_UDP_HDR_SIZE
    ret
.Ludp_dec_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_udp_frame_decode

/* i64 mako_udp_send(const IoVtable *vt, u64 handle, const u8 *frame, u64 frame_len)
 *   -> bytes sent (>= 0), MAKO_ERR_INVALID, or MAKO_ERR_IO. */
FN_BEGIN mako_udp_send
    cmp     x3, #MAKO_UDP_HDR_SIZE
    b.lo    .Ludp_snd_inv
    cmp     x3, #MAKO_UDP_MAX_FRAME
    b.hi    .Ludp_snd_inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3                     /* frame_len */
    bl      SYM(mako_io_net_send)
    cmp     x0, #0
    b.lt    .Ludp_snd_io
    cmp     x0, x19
    b.hi    .Ludp_snd_io
    b       .Ludp_snd_ret
.Ludp_snd_io:
    mov     x0, #MAKO_ERR_IO
.Ludp_snd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ludp_snd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_udp_send

/* i64 mako_udp_recv(const IoVtable *vt, u64 handle, u8 *buf, u64 buf_cap)
 *   -> bytes received (>= 0), MAKO_ERR_BOUNDS, or MAKO_ERR_IO. */
FN_BEGIN mako_udp_recv
    cmp     x3, #MAKO_UDP_HDR_SIZE
    b.lo    .Ludp_rcv_bnd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x4, #MAKO_UDP_MAX_FRAME
    cmp     x3, x4
    csel    x3, x3, x4, lo              /* want = min(buf_cap, 1288) */
    mov     x19, x3
    bl      SYM(mako_io_net_recv)
    cmp     x0, #0
    b.lt    .Ludp_rcv_io
    cmp     x0, x19
    b.hi    .Ludp_rcv_io
    b       .Ludp_rcv_ret
.Ludp_rcv_io:
    mov     x0, #MAKO_ERR_IO
.Ludp_rcv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ludp_rcv_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_udp_recv
