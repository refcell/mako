/* RFC 6455 WebSocket frame header parser/serializer, masking codec & close-code validator
 * for standard JSON-RPC eth_subscribe transport in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

/* 1. u64 mako_ws_opcode_valid(u64 opcode) -> 1 iff valid RFC 6455 opcode (0,1,2,8,9,10). Leaf. */
FN_BEGIN mako_ws_opcode_valid
    cmp     x0, #2
    b.ls    .Lws_ov1
    cmp     x0, #8
    b.lo    .Lws_ov0
    cmp     x0, #10
    b.ls    .Lws_ov1
.Lws_ov0:
    mov     x0, #0
    ret
.Lws_ov1:
    mov     x0, #1
    ret
FN_END mako_ws_opcode_valid

/* 2. i64 mako_ws_hdr_size(u64 payload_len, u64 masked) -> 2..14 or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_ws_hdr_size
    cmp     x1, #1
    b.hi    .Lws_hs_inv
    movz    x8, #(WS_MAX_PAYLOAD & 0xFFFF)
    movk    x8, #(WS_MAX_PAYLOAD >> 16), lsl #16
    cmp     x0, x8
    b.hi    .Lws_hs_inv
    mov     x9, #2
    cmp     x0, #125
    b.ls    .Lws_hs_mask
    mov     x10, #65535
    cmp     x0, x10
    b.ls    .Lws_hs_16
    mov     x9, #10
    b       .Lws_hs_mask
.Lws_hs_16:
    mov     x9, #4
.Lws_hs_mask:
    lsl     x11, x1, #2                 /* +4 if masked */
    add     x0, x9, x11
    ret
.Lws_hs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ws_hdr_size

/* 3. i64 mako_ws_parse_hdr(const u8 *buf, u64 len, MakoWsFrameHdr *out)
 *      -> hdr_len (2..14), MAKO_ERR_BOUNDS (truncated), or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_ws_parse_hdr
    cmp     x1, #2
    b.lo    .Lws_ph_oob
    ldrb    w8, [x0, #0]                /* b0: FIN(7) RSV(6..4) OP(3..0) */
    tst     w8, #0x70                   /* RSV1..3 must be 0 */
    b.ne    .Lws_ph_inv
    and     x9, x8, #0x0F               /* opcode */
    cmp     x9, #2
    b.ls    .Lws_ph_op_ok
    cmp     x9, #8
    b.lo    .Lws_ph_inv
    cmp     x9, #10
    b.hi    .Lws_ph_inv
.Lws_ph_op_ok:
    lsr     x10, x8, #7                 /* fin = 0|1 */
    ldrb    w11, [x0, #1]               /* b1: MASK(7) LEN7(6..0) */
    lsr     x12, x11, #7                /* masked = 0|1 */
    and     x13, x11, #0x7F             /* len7 */
    cmp     x13, #126
    b.lo    .Lws_ph_len7
    b.eq    .Lws_ph_len16
    /* 64-bit extended length (bytes 2..9) */
    cmp     x1, #10
    b.lo    .Lws_ph_oob
    ldr     x14, [x0, #2]
    rev     x14, x14                    /* big-endian u64 */
    mov     x15, #65536
    cmp     x14, x15
    b.lo    .Lws_ph_inv                 /* non-minimal 64-bit encoding */
    mov     x4, #10                     /* pos after len */
    b       .Lws_ph_chklen
.Lws_ph_len16:
    cmp     x1, #4
    b.lo    .Lws_ph_oob
    ldrb    w14, [x0, #2]
    ldrb    w15, [x0, #3]
    lsl     x14, x14, #8
    orr     x14, x14, x15
    cmp     x14, #126
    b.lo    .Lws_ph_inv                 /* non-minimal 16-bit encoding */
    mov     x4, #4
    b       .Lws_ph_chklen
.Lws_ph_len7:
    mov     x14, x13
    mov     x4, #2
.Lws_ph_chklen:
    movz    x15, #(WS_MAX_PAYLOAD & 0xFFFF)
    movk    x15, #(WS_MAX_PAYLOAD >> 16), lsl #16
    cmp     x14, x15
    b.hi    .Lws_ph_inv
    /* RFC 6455 §5.5: control frames (op >= 8) must have FIN==1 and payload <= 125 */
    cmp     x9, #8
    b.lo    .Lws_ph_mask
    cbz     x10, .Lws_ph_inv
    cmp     x14, #WS_MAX_CTRL_PAYLOAD
    b.hi    .Lws_ph_inv
.Lws_ph_mask:
    mov     x5, #0                      /* mask_key = 0 */
    cbz     x12, .Lws_ph_store
    add     x6, x4, #4
    cmp     x1, x6
    b.lo    .Lws_ph_oob
    ldr     w5, [x0, x4]                /* 4 raw mask bytes */
    mov     x4, x6
.Lws_ph_store:
    stp     x10, x9, [x2, #WS_HDR_FIN]
    stp     x12, x5, [x2, #WS_HDR_MASKED]
    stp     x14, x4, [x2, #WS_HDR_PAYLOAD_LEN]
    mov     x0, x4
    ret
.Lws_ph_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lws_ph_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ws_parse_hdr

/* 4. i64 mako_ws_write_hdr(const MakoWsFrameHdr *hdr, u8 *dst, u64 dst_cap)
 *      -> hdr_len (2..14), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Pure leaf. */
FN_BEGIN mako_ws_write_hdr
    ldp     x8, x9, [x0, #WS_HDR_FIN]       /* fin, opcode */
    ldp     x10, x11, [x0, #WS_HDR_MASKED]  /* masked, mask_key */
    ldr     x12, [x0, #WS_HDR_PAYLOAD_LEN]
    cmp     x8, #1
    b.hi    .Lws_wh_inv
    cmp     x10, #1
    b.hi    .Lws_wh_inv
    cmp     x9, #2
    b.ls    .Lws_wh_op_ok
    cmp     x9, #8
    b.lo    .Lws_wh_inv
    cmp     x9, #10
    b.hi    .Lws_wh_inv
    /* control frame rules */
    cbz     x8, .Lws_wh_inv
    cmp     x12, #WS_MAX_CTRL_PAYLOAD
    b.hi    .Lws_wh_inv
.Lws_wh_op_ok:
    movz    x13, #(WS_MAX_PAYLOAD & 0xFFFF)
    movk    x13, #(WS_MAX_PAYLOAD >> 16), lsl #16
    cmp     x12, x13
    b.hi    .Lws_wh_inv
    /* compute required header length */
    mov     x14, #2
    cmp     x12, #125
    b.ls    .Lws_wh_sz_m
    mov     x15, #65535
    cmp     x12, x15
    b.ls    .Lws_wh_sz16
    mov     x14, #10
    b       .Lws_wh_sz_m
.Lws_wh_sz16:
    mov     x14, #4
.Lws_wh_sz_m:
    add     x4, x14, x10, lsl #2        /* total hdr len = base + (masked ? 4 : 0) */
    cmp     x2, x4
    b.lo    .Lws_wh_oob
    lsl     x5, x8, #7
    orr     x5, x5, x9                  /* b0 */
    strb    w5, [x1, #0]
    lsl     x6, x10, #7                 /* mask bit */
    cmp     x14, #2
    b.eq    .Lws_wh_w7
    cmp     x14, #4
    b.eq    .Lws_wh_w16
    orr     x6, x6, #127
    strb    w6, [x1, #1]
    rev     x7, x12
    str     x7, [x1, #2]
    b       .Lws_wh_wmask
.Lws_wh_w16:
    orr     x6, x6, #126
    strb    w6, [x1, #1]
    lsr     x7, x12, #8
    strb    w7, [x1, #2]
    strb    w12, [x1, #3]
    b       .Lws_wh_wmask
.Lws_wh_w7:
    orr     x6, x6, x12
    strb    w6, [x1, #1]
.Lws_wh_wmask:
    cbz     x10, .Lws_wh_ok
    str     w11, [x1, x14]
.Lws_wh_ok:
    mov     x0, x4
    ret
.Lws_wh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lws_wh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ws_write_hdr

/* 5. void mako_ws_mask_xor(u8 *buf, u64 len, u64 mask_key)
 * In-place RFC 6455 §5.3 masking: buf[i] ^= (mask_key >> ((i & 3) * 8)) & 0xFF. Leaf. */
FN_BEGIN mako_ws_mask_xor
    mov     x3, #0
.Lws_mx_loop:
    cmp     x3, x1
    b.hs    .Lws_mx_done
    and     x4, x3, #3
    lsl     x4, x4, #3                  /* shift = (i & 3) * 8 */
    lsr     x5, x2, x4
    ldrb    w6, [x0, x3]
    eor     w6, w6, w5
    strb    w6, [x0, x3]
    add     x3, x3, #1
    b       .Lws_mx_loop
.Lws_mx_done:
    ret
FN_END mako_ws_mask_xor

/* 6. i64 mako_ws_check_complete(const MakoWsFrameHdr *hdr, u64 avail_len)
 *      -> total frame bytes (hdr_len + payload_len), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Leaf. */
FN_BEGIN mako_ws_check_complete
    ldp     x8, x9, [x0, #WS_HDR_PAYLOAD_LEN]  /* payload_len, hdr_len */
    cmp     x9, #2
    b.lo    .Lws_cc_inv
    cmp     x9, #WS_MAX_HDR_BYTES
    b.hi    .Lws_cc_inv
    movz    x10, #(WS_MAX_PAYLOAD & 0xFFFF)
    movk    x10, #(WS_MAX_PAYLOAD >> 16), lsl #16
    cmp     x8, x10
    b.hi    .Lws_cc_inv
    add     x11, x8, x9
    cmp     x1, x11
    b.lo    .Lws_cc_oob
    mov     x0, x11
    ret
.Lws_cc_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lws_cc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ws_check_complete

/* 7. i64 mako_ws_parse_close_code(const u8 *payload, u64 len, u64 *code_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. RFC 6455 §7.4.1 valid status code check. Pure leaf. */
FN_BEGIN mako_ws_parse_close_code
    cbz     x1, .Lws_pc_none
    cmp     x1, #1
    b.eq    .Lws_pc_inv
    cmp     x1, #WS_MAX_CTRL_PAYLOAD
    b.hi    .Lws_pc_inv
    ldrb    w8, [x0, #0]
    ldrb    w9, [x0, #1]
    lsl     x8, x8, #8
    orr     x8, x8, x9                  /* big-endian status code */
    mov     x10, #1000
    cmp     x8, x10
    b.lo    .Lws_pc_inv
    mov     x10, #1003
    cmp     x8, x10
    b.ls    .Lws_pc_ok
    mov     x10, #1007
    cmp     x8, x10
    b.lo    .Lws_pc_inv
    mov     x10, #1011
    cmp     x8, x10
    b.ls    .Lws_pc_ok
    mov     x10, #3000
    cmp     x8, x10
    b.lo    .Lws_pc_inv
    mov     x10, #4999
    cmp     x8, x10
    b.hi    .Lws_pc_inv
    b       .Lws_pc_ok
.Lws_pc_none:
    mov     x8, #1005                   /* RFC 6455 §7.4.1: No Status Rcvd */
.Lws_pc_ok:
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lws_pc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ws_parse_close_code
