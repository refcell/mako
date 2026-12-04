/* libp2p Yamux v1 (/yamux/1.0.0) stream multiplexer:
 * 12B BE frame header codec, 256 KiB flow-control window accounting,
 * 16-stream bounded session table, PING/GO_AWAY & SYN/ACK/FIN/RST state machine. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* 1. i64 mako_ymx_hdr_encode(const MakoYamuxHdr *hdr, u8 *dst, u64 cap)
 *   -> 12 | MAKO_ERR_BOUNDS | MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_ymx_hdr_encode
    cmp     x2, #YMX_HDR_LEN
    b.lo    .Lyhe_bnd
    ldp     x3, x4, [x0, #YMX_H_TYPE]      /* x3=type, x4=flags */
    ldp     x5, x6, [x0, #YMX_H_STREAM_ID] /* x5=stream_id, x6=length */
    cmp     x3, #YMX_TYPE_GO_AWAY
    b.hi    .Lyhe_inv
    tst     x4, #~0xf
    b.ne    .Lyhe_inv
    lsr     x7, x5, #32
    cbnz    x7, .Lyhe_inv
    lsr     x7, x6, #32
    cbnz    x7, .Lyhe_inv
    cmp     x3, #YMX_TYPE_PING
    b.hs    .Lyhe_sess_id
    cbz     x5, .Lyhe_inv                  /* DATA / WINDOW_UPDATE require stream_id != 0 */
    b       .Lyhe_write
.Lyhe_sess_id:
    cbnz    x5, .Lyhe_inv                  /* PING / GO_AWAY require stream_id == 0 */
.Lyhe_write:
    strb    wzr, [x1, #0]                  /* version = 0 */
    strb    w3, [x1, #1]                   /* type */
    rev16   w4, w4
    strh    w4, [x1, #2]                   /* flags (u16 BE) */
    rev     w5, w5
    str     w5, [x1, #4]                   /* stream_id (u32 BE) */
    rev     w6, w6
    str     w6, [x1, #8]                   /* length (u32 BE) */
    mov     x0, #YMX_HDR_LEN
    ret
.Lyhe_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lyhe_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_hdr_encode

/* 2. i64 mako_ymx_hdr_decode(const u8 *src, u64 len, MakoYamuxHdr *out)
 *   -> MAKO_OK | MAKO_ERR_BOUNDS | MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_ymx_hdr_decode
    cmp     x1, #YMX_HDR_LEN
    b.lo    .Lyhd_bnd
    ldrb    w3, [x0, #0]                   /* version */
    cbnz    w3, .Lyhd_inv
    ldrb    w4, [x0, #1]                   /* type */
    cmp     w4, #YMX_TYPE_GO_AWAY
    b.hi    .Lyhd_inv
    ldrh    w5, [x0, #2]                   /* flags BE */
    rev16   w5, w5
    and     x5, x5, #0xffff
    tst     x5, #~0xf
    b.ne    .Lyhd_inv
    ldr     w6, [x0, #4]                   /* stream_id BE */
    rev     w6, w6
    ldr     w7, [x0, #8]                   /* length BE */
    rev     w7, w7
    cmp     x4, #YMX_TYPE_PING
    b.hs    .Lyhd_sess
    cbz     x6, .Lyhd_inv
    cbnz    x4, .Lyhd_store
    movz    x8, #0x4, lsl #16              /* YMX_MAX_FRAME_DATA = 262144 */
    cmp     x7, x8
    b.hi    .Lyhd_inv
    b       .Lyhd_store
.Lyhd_sess:
    cbnz    x6, .Lyhd_inv
.Lyhd_store:
    stp     x4, x5, [x2, #YMX_H_TYPE]
    stp     x6, x7, [x2, #YMX_H_STREAM_ID]
    mov     x0, #MAKO_OK
    ret
.Lyhd_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lyhd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_hdr_decode

/* 3. i64 mako_ymx_session_init(MakoYamuxSession *s, u64 role)
 *   -> MAKO_OK | MAKO_ERR_INVALID. role=0 client (odd IDs), 1 server (even IDs). Leaf. */
FN_BEGIN mako_ymx_session_init
    cmp     x1, #YMX_ROLE_SERVER
    b.hi    .Lysi_inv
    add     x2, x1, #1                     /* next_id = role + 1 (1 or 2) */
    stp     x1, x2, [x0, #YMX_ROLE]
    stp     xzr, xzr, [x0, #YMX_ACTIVE_CNT]
    stp     xzr, xzr, [x0, #YMX_GOAWAY_CODE]
    stp     xzr, xzr, [x0, #YMX_LAST_PONG]
    add     x3, x0, #YMX_STREAMS
    mov     x4, #0
.Lysi_loop:
    cmp     x4, #YMX_MAX_STREAMS
    b.hs    .Lysi_ok
    stp     xzr, xzr, [x3, #YMX_S_STATE]
    stp     xzr, xzr, [x3, #YMX_S_SEND_WIN]
    str     xzr, [x3, #YMX_S_FLAGS]
    add     x3, x3, #YMX_S_SIZE
    add     x4, x4, #1
    b       .Lysi_loop
.Lysi_ok:
    mov     x0, #MAKO_OK
    ret
.Lysi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_session_init

/* 4. i64 mako_ymx_find_stream(const MakoYamuxSession *s, u64 stream_id)
 *   -> slot index (0..15) | MAKO_ERR_NOT_FOUND. Pure leaf. */
FN_BEGIN mako_ymx_find_stream
    cbz     x1, .Lyfs_nf
    add     x2, x0, #YMX_STREAMS
    mov     x3, #0
.Lyfs_loop:
    cmp     x3, #YMX_MAX_STREAMS
    b.hs    .Lyfs_nf
    ldp     x4, x5, [x2, #YMX_S_STATE]     /* x4=state, x5=id */
    cbz     x4, .Lyfs_next
    cmp     x4, #YMX_ST_CLOSED
    b.eq    .Lyfs_next
    cmp     x5, x1
    b.eq    .Lyfs_hit
.Lyfs_next:
    add     x2, x2, #YMX_S_SIZE
    add     x3, x3, #1
    b       .Lyfs_loop
.Lyfs_hit:
    mov     x0, x3
    ret
.Lyfs_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_ymx_find_stream

/* 5. i64 mako_ymx_alloc_slot(const MakoYamuxSession *s) -> slot 0..15 | ERR_FULL. Leaf. */
FN_BEGIN mako_ymx_alloc_slot
    add     x1, x0, #YMX_STREAMS
    mov     x2, #0
.Lyas_loop:
    cmp     x2, #YMX_MAX_STREAMS
    b.hs    .Lyas_full
    ldr     x3, [x1, #YMX_S_STATE]
    cbz     x3, .Lyas_hit
    cmp     x3, #YMX_ST_CLOSED
    b.eq    .Lyas_hit
    add     x1, x1, #YMX_S_SIZE
    add     x2, x2, #1
    b       .Lyas_loop
.Lyas_hit:
    mov     x0, x2
    ret
.Lyas_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_ymx_alloc_slot

/* 6. void mako_ymx_apply_flags(MakoYamuxSession *s, u64 slot_idx, u64 flags).
 * Applies remote ACK / FIN / RST transitions to an active slot (< 16). Leaf. */
FN_BEGIN mako_ymx_apply_flags
    cmp     x1, #YMX_MAX_STREAMS
    b.hs    .Lyaf_ret
    mov     x3, #YMX_S_SIZE
    mul     x4, x1, x3
    add     x4, x0, x4
    add     x4, x4, #YMX_STREAMS
    ldr     x5, [x4, #YMX_S_STATE]
    cbz     x5, .Lyaf_ret
    cmp     x5, #YMX_ST_CLOSED
    b.eq    .Lyaf_ret
    tst     x2, #YMX_FLAG_RST
    b.ne    .Lyaf_close
    tst     x2, #YMX_FLAG_ACK
    b.eq    .Lyaf_chk_fin
    cmp     x5, #YMX_ST_SYN_SENT
    b.ne    .Lyaf_chk_fin
    mov     x5, #YMX_ST_ESTABLISHED
.Lyaf_chk_fin:
    tst     x2, #YMX_FLAG_FIN
    b.eq    .Lyaf_store
    cmp     x5, #YMX_ST_LOCAL_CLOSE
    b.eq    .Lyaf_close
    mov     x5, #YMX_ST_REMOTE_CLOSE
.Lyaf_store:
    str     x5, [x4, #YMX_S_STATE]
    ret
.Lyaf_close:
    mov     x6, #YMX_ST_CLOSED
    str     x6, [x4, #YMX_S_STATE]
    ldr     x7, [x0, #YMX_ACTIVE_CNT]
    subs    x8, x7, #1
    csel    x7, x8, xzr, hs
    str     x7, [x0, #YMX_ACTIVE_CNT]
.Lyaf_ret:
    ret
FN_END mako_ymx_apply_flags

/* 7. i64 mako_ymx_open_stream(MakoYamuxSession *s, u64 *stream_id_out,
 *                             u8 *hdr_out, u64 cap) -> 12 | ERR_*. */
FN_BEGIN mako_ymx_open_stream
    cmp     x3, #YMX_HDR_LEN
    b.lo    .Lyos_bnd
    ldr     x9, [x0, #YMX_GOAWAY]
    cbnz    x9, .Lyos_io
    ldr     x10, [x0, #YMX_NEXT_ID]
    lsr     x11, x10, #32
    cbnz    x11, .Lyos_ovf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                        /* s */
    mov     x20, x1                        /* stream_id_out */
    mov     x21, x2                        /* hdr_out */
    mov     x22, x3                        /* cap */
    bl      SYM(mako_ymx_alloc_slot)
    tbnz    x0, #63, .Lyos_err
    ldr     x9, [x19, #YMX_NEXT_ID]
    add     x10, x9, #2
    str     x10, [x19, #YMX_NEXT_ID]
    mov     x11, #YMX_S_SIZE
    mul     x12, x0, x11
    add     x12, x19, x12
    add     x12, x12, #YMX_STREAMS
    mov     x13, #YMX_ST_SYN_SENT
    stp     x13, x9, [x12, #YMX_S_STATE]
    movz    x14, #0x4, lsl #16             /* YMX_INIT_WINDOW = 262144 */
    stp     x14, x14, [x12, #YMX_S_SEND_WIN]
    str     xzr, [x12, #YMX_S_FLAGS]
    ldr     x15, [x19, #YMX_ACTIVE_CNT]
    add     x15, x15, #1
    str     x15, [x19, #YMX_ACTIVE_CNT]
    mov     x13, #YMX_TYPE_WINDOW_UPDATE
    mov     x14, #YMX_FLAG_SYN
    stp     x13, x14, [sp, #48]
    stp     x9, xzr, [sp, #64]
    str     x9, [x20]
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ymx_hdr_encode)
.Lyos_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lyos_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lyos_io:
    mov     x0, #MAKO_ERR_IO
    ret
.Lyos_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_ymx_open_stream

/* 8. i64 mako_ymx_accept_stream(MakoYamuxSession *s, u64 stream_id,
 *                               u8 *ack_hdr_out, u64 cap) -> 12 | ERR_*. */
FN_BEGIN mako_ymx_accept_stream
    cmp     x3, #YMX_HDR_LEN
    b.lo    .Lyac_bnd
    cbz     x1, .Lyac_inv
    lsr     x9, x1, #32
    cbnz    x9, .Lyac_inv
    ldr     x10, [x0, #YMX_GOAWAY]
    cbnz    x10, .Lyac_io
    ldr     x11, [x0, #YMX_ROLE]
    and     x12, x1, #1
    cmp     x12, x11                       /* client(0)->peer even(0); server(1)->peer odd(1) */
    b.ne    .Lyac_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_ymx_find_stream)
    tbz     x0, #63, .Lyac_dup             /* already active -> reject duplicate SYN */
    mov     x0, x19
    bl      SYM(mako_ymx_alloc_slot)
    tbnz    x0, #63, .Lyac_done
    mov     x11, #YMX_S_SIZE
    mul     x12, x0, x11
    add     x12, x19, x12
    add     x12, x12, #YMX_STREAMS
    mov     x13, #YMX_ST_ESTABLISHED
    stp     x13, x20, [x12, #YMX_S_STATE]
    movz    x14, #0x4, lsl #16             /* 256 KiB */
    stp     x14, x14, [x12, #YMX_S_SEND_WIN]
    str     xzr, [x12, #YMX_S_FLAGS]
    ldr     x15, [x19, #YMX_ACTIVE_CNT]
    add     x15, x15, #1
    str     x15, [x19, #YMX_ACTIVE_CNT]
    mov     x13, #YMX_TYPE_WINDOW_UPDATE
    mov     x14, #YMX_FLAG_ACK
    stp     x13, x14, [sp, #48]
    stp     x20, xzr, [sp, #64]
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ymx_hdr_encode)
    b       .Lyac_done
.Lyac_dup:
    mov     x0, #MAKO_ERR_INVALID
.Lyac_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lyac_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lyac_io:
    mov     x0, #MAKO_ERR_IO
    ret
.Lyac_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_accept_stream

/* 9. i64 mako_ymx_send_data_hdr(MakoYamuxSession *s, u64 stream_id, u64 data_len,
 *                               u8 *hdr_out, u64 cap) -> 12 | ERR_*. */
FN_BEGIN mako_ymx_send_data_hdr
    cmp     x4, #YMX_HDR_LEN
    b.lo    .Lysd_bnd
    movz    x9, #0x4, lsl #16              /* YMX_MAX_FRAME_DATA */
    cmp     x2, x9
    b.hi    .Lysd_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_ymx_find_stream)
    tbnz    x0, #63, .Lysd_done
    mov     x10, #YMX_S_SIZE
    mul     x11, x0, x10
    add     x11, x19, x11
    add     x11, x11, #YMX_STREAMS
    ldr     x12, [x11, #YMX_S_STATE]
    cmp     x12, #YMX_ST_LOCAL_CLOSE
    b.eq    .Lysd_io                       /* local half already closed */
    ldr     x13, [x11, #YMX_S_SEND_WIN]
    cmp     x21, x13
    b.hi    .Lysd_und                      /* exceeds peer receive window */
    sub     x13, x13, x21
    str     x13, [x11, #YMX_S_SEND_WIN]
    stp     xzr, xzr, [sp, #64]            /* type=DATA(0), flags=0 */
    stp     x20, x21, [sp, #80]            /* stream_id, data_len */
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_ymx_hdr_encode)
    b       .Lysd_done
.Lysd_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lysd_done
.Lysd_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lysd_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lysd_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lysd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_send_data_hdr

/* 10. i64 mako_ymx_on_data(MakoYamuxSession *s, u64 stream_id, u64 data_len, u64 flags)
 *   -> MAKO_OK | ERR_NOT_FOUND | ERR_IO | ERR_OVERFLOW | ERR_INVALID. */
FN_BEGIN mako_ymx_on_data
    tst     x3, #~0xf
    b.ne    .Lyod_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2                        /* data_len */
    mov     x21, x3                        /* flags */
    bl      SYM(mako_ymx_find_stream)
    tbnz    x0, #63, .Lyod_done
    mov     x22, x0                        /* slot_idx */
    mov     x10, #YMX_S_SIZE
    mul     x11, x22, x10
    add     x11, x19, x11
    add     x11, x11, #YMX_STREAMS
    ldr     x12, [x11, #YMX_S_STATE]
    cmp     x12, #YMX_ST_REMOTE_CLOSE
    b.eq    .Lyod_io                       /* peer already sent FIN */
    ldr     x13, [x11, #YMX_S_RECV_WIN]
    cmp     x20, x13
    b.hi    .Lyod_ovf                      /* peer exceeded recv window */
    sub     x13, x13, x20
    str     x13, [x11, #YMX_S_RECV_WIN]
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    bl      SYM(mako_ymx_apply_flags)
    mov     x0, #MAKO_OK
    b       .Lyod_done
.Lyod_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lyod_done
.Lyod_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lyod_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lyod_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_on_data

/* 11. i64 mako_ymx_on_window_update(MakoYamuxSession *s, u64 stream_id, u64 delta, u64 flags)
 *   -> MAKO_OK | ERR_NOT_FOUND | ERR_OVERFLOW | ERR_INVALID. */
FN_BEGIN mako_ymx_on_window_update
    tst     x3, #~0xf
    b.ne    .Lywu_inv
    movz    x9, #0x100, lsl #16            /* YMX_MAX_WINDOW = 16 MiB */
    cmp     x2, x9
    b.hi    .Lywu_ovf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2                        /* delta */
    mov     x21, x3                        /* flags */
    bl      SYM(mako_ymx_find_stream)
    tbnz    x0, #63, .Lywu_done
    mov     x22, x0
    mov     x10, #YMX_S_SIZE
    mul     x11, x22, x10
    add     x11, x19, x11
    add     x11, x11, #YMX_STREAMS
    ldr     x12, [x11, #YMX_S_SEND_WIN]
    movz    x9, #0x100, lsl #16
    cmp     x12, x9
    b.hi    .Lywu_ovf_in
    sub     x13, x9, x12                   /* headroom = MAX_WINDOW - send_win */
    cmp     x20, x13
    b.hi    .Lywu_ovf_in
    add     x12, x12, x20
    str     x12, [x11, #YMX_S_SEND_WIN]
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    bl      SYM(mako_ymx_apply_flags)
    mov     x0, #MAKO_OK
    b       .Lywu_done
.Lywu_ovf_in:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lywu_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lywu_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lywu_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_ymx_on_window_update

/* 12. i64 mako_ymx_replenish_recv_win(MakoYamuxSession *s, u64 stream_id, u64 delta,
 *                                     u8 *hdr_out, u64 cap) -> 12 | ERR_*. */
FN_BEGIN mako_ymx_replenish_recv_win
    cmp     x4, #YMX_HDR_LEN
    b.lo    .Lyrr_bnd
    cbz     x2, .Lyrr_inv
    movz    x9, #0x100, lsl #16            /* YMX_MAX_WINDOW */
    cmp     x2, x9
    b.hi    .Lyrr_ovf
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_ymx_find_stream)
    tbnz    x0, #63, .Lyrr_done
    mov     x10, #YMX_S_SIZE
    mul     x11, x0, x10
    add     x11, x19, x11
    add     x11, x11, #YMX_STREAMS
    ldr     x12, [x11, #YMX_S_RECV_WIN]
    movz    x9, #0x100, lsl #16
    cmp     x12, x9
    b.hi    .Lyrr_ovf_in
    sub     x13, x9, x12
    cmp     x21, x13
    b.hi    .Lyrr_ovf_in
    add     x12, x12, x21
    str     x12, [x11, #YMX_S_RECV_WIN]
    mov     x14, #YMX_TYPE_WINDOW_UPDATE
    stp     x14, xzr, [sp, #64]
    stp     x20, x21, [sp, #80]
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_ymx_hdr_encode)
    b       .Lyrr_done
.Lyrr_ovf_in:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lyrr_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lyrr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lyrr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lyrr_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_ymx_replenish_recv_win

/* 13. i64 mako_ymx_close_stream(MakoYamuxSession *s, u64 stream_id, u64 reset,
 *                               u8 *hdr_out, u64 cap) -> 12 | ERR_*. */
FN_BEGIN mako_ymx_close_stream
    cmp     x4, #YMX_HDR_LEN
    b.lo    .Lycs_bnd
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2                        /* reset: 0=FIN, nonzero=RST */
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_ymx_find_stream)
    tbnz    x0, #63, .Lycs_done
    mov     x10, #YMX_S_SIZE
    mul     x11, x0, x10
    add     x11, x19, x11
    add     x11, x11, #YMX_STREAMS
    ldr     x12, [x11, #YMX_S_STATE]
    cbnz    x21, .Lycs_rst
    mov     x14, #YMX_FLAG_FIN
    cmp     x12, #YMX_ST_REMOTE_CLOSE
    b.eq    .Lycs_full_close
    mov     x13, #YMX_ST_LOCAL_CLOSE
    str     x13, [x11, #YMX_S_STATE]
    b       .Lycs_emit
.Lycs_rst:
    mov     x14, #YMX_FLAG_RST
.Lycs_full_close:
    mov     x13, #YMX_ST_CLOSED
    str     x13, [x11, #YMX_S_STATE]
    ldr     x15, [x19, #YMX_ACTIVE_CNT]
    subs    x16, x15, #1
    csel    x15, x16, xzr, hs
    str     x15, [x19, #YMX_ACTIVE_CNT]
.Lycs_emit:
    mov     x13, #YMX_TYPE_WINDOW_UPDATE
    stp     x13, x14, [sp, #64]
    stp     x20, xzr, [sp, #80]
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_ymx_hdr_encode)
.Lycs_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lycs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ymx_close_stream

/* 14. i64 mako_ymx_handle_control(MakoYamuxSession *s, const MakoYamuxHdr *hdr,
 *                                 u8 *reply_out, u64 cap) -> 0 | 12 | ERR_*. */
FN_BEGIN mako_ymx_handle_control
    ldp     x9, x10, [x1, #YMX_H_TYPE]     /* x9=type, x10=flags */
    ldp     x11, x12, [x1, #YMX_H_STREAM_ID] /* x11=stream_id, x12=length */
    cbnz    x11, .Lyhc_inv
    cmp     x9, #YMX_TYPE_PING
    b.eq    .Lyhc_ping
    cmp     x9, #YMX_TYPE_GO_AWAY
    b.ne    .Lyhc_inv
    cmp     x12, #YMX_GOAWAY_INTERNAL_ERR
    b.hi    .Lyhc_inv
    mov     x13, #1
    stp     x13, x12, [x0, #YMX_GOAWAY]
    mov     x0, #0
    ret
.Lyhc_ping:
    tst     x10, #YMX_FLAG_ACK
    b.ne    .Lyhc_pong
    tst     x10, #YMX_FLAG_SYN
    b.eq    .Lyhc_inv
    cmp     x3, #YMX_HDR_LEN
    b.lo    .Lyhc_bnd
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    mov     x13, #YMX_TYPE_PING
    mov     x14, #YMX_FLAG_ACK
    stp     x13, x14, [sp, #16]
    stp     xzr, x12, [sp, #32]
    add     x0, sp, #16
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_ymx_hdr_encode)
    ldp     x29, x30, [sp], #48
    ret
.Lyhc_pong:
    str     x12, [x0, #YMX_LAST_PONG]
    mov     x0, #0
    ret
.Lyhc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lyhc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ymx_handle_control
