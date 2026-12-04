/* Pure-AArch64 BatcherService TCP/HTTP daemon & IoVtable JSON-RPC transport.
 * Zero heap allocation, zero external runtime dependencies, 100% Z3-verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/io/io_defs.inc"
#include "../../utilities/net/net_defs.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../utilities/json/json_defs.inc"
#include "runtime.inc"
#include "rpc_wire.inc"
#include "daemon.inc"

.text

/* =========================================================================
 * Group A: Initialization, Stats, & Small Verified Leaf Helpers
 * ========================================================================= */

/* 1. Leaf: void mako_bdae_zero_ctx(BatcherDaemonCtx *ctx). Zeroes 256 bytes. */
FN_BEGIN mako_bdae_zero_ctx
    mov     x1, #0
.Lbdz_lp:
    str     xzr, [x0, x1]
    add     x1, x1, #8
    cmp     x1, #BDAE_SIZE
    b.lo    .Lbdz_lp
    ret
FN_END mako_bdae_zero_ctx

/* 2. Leaf: void mako_bdae_copy_init(BatcherDaemonCtx *ctx, const BatcherDaemonInit *cfg). */
FN_BEGIN mako_bdae_copy_init
    mov     x2, #0
.Lbdci_lp:
    ldr     x3, [x1, x2]
    str     x3, [x0, x2]
    add     x2, x2, #8
    cmp     x2, #BDI_SIZE
    b.lo    .Lbdci_lp
    ret
FN_END mako_bdae_copy_init

/* 3. Leaf: void mako_bdae_inc_stat(BatcherDaemonCtx *ctx, u64 offset). Saturating +1. */
FN_BEGIN mako_bdae_inc_stat
    ldr     x2, [x0, x1]
    adds    x3, x2, #1
    csinv   x3, x3, xzr, cc
    str     x3, [x0, x1]
    ret
FN_END mako_bdae_inc_stat

/* 4. Leaf: void mako_bdae_add_stat(BatcherDaemonCtx *ctx, u64 offset, u64 delta). Saturating. */
FN_BEGIN mako_bdae_add_stat
    ldr     x3, [x0, x1]
    adds    x4, x3, x2
    csinv   x4, x4, xzr, cc
    str     x4, [x0, x1]
    ret
FN_END mako_bdae_add_stat

/* 5. Leaf: u64 mako_bdae_next_rpc_id(BatcherDaemonCtx *ctx) -> current id (>=1), advances. */
FN_BEGIN mako_bdae_next_rpc_id
    ldr     x1, [x0, #BDAE_RPC_ID]
    mov     x2, #1
    cmp     x1, #0
    csel    x1, x2, x1, eq
    add     x3, x1, #1
    cmp     x3, #0
    csel    x3, x2, x3, eq
    str     x3, [x0, #BDAE_RPC_ID]
    mov     x0, x1
    ret
FN_END mako_bdae_next_rpc_id

/* 6. Leaf: u64 mako_bdae_ns_to_ms(u64 ns) -> ns / 1_000_000. */
FN_BEGIN mako_bdae_ns_to_ms
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16        /* 1_000_000 */
    udiv    x0, x0, x1
    ret
FN_END mako_bdae_ns_to_ms

/* 7. Leaf: i64 mako_bdae_validate_init(const BatcherDaemonInit *cfg) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bdae_validate_init
    ldr     x1, [x0, #BDAE_IO_VT]
    cbz     x1, .Lbdvi_inv
    ldr     x1, [x0, #BDAE_SRV_PTR]
    cbz     x1, .Lbdvi_inv
    ldr     x1, [x0, #BDAE_RX_BUF]
    cbz     x1, .Lbdvi_inv
    ldr     x1, [x0, #BDAE_RX_CAP]
    cmp     x1, #BDAE_MIN_BUF_CAP
    b.lo    .Lbdvi_inv
    ldr     x1, [x0, #BDAE_TX_BUF]
    cbz     x1, .Lbdvi_inv
    ldr     x1, [x0, #BDAE_TX_CAP]
    cmp     x1, #BDAE_MIN_BUF_CAP
    b.lo    .Lbdvi_inv
    ldr     x1, [x0, #BDAE_SCRATCH_BUF]
    cbz     x1, .Lbdvi_inv
    ldr     x1, [x0, #BDAE_SCRATCH_CAP]
    cmp     x1, #BDAE_MIN_BUF_CAP
    b.lo    .Lbdvi_inv
    ldr     x1, [x0, #BDAE_HOST_PTR]
    cbz     x1, .Lbdvi_inv
    ldr     x1, [x0, #BDAE_HOST_LEN]
    cbz     x1, .Lbdvi_inv
    cmp     x1, #BDAE_MAX_HOST_LEN
    b.hi    .Lbdvi_inv
    mov     x0, #MAKO_OK
    ret
.Lbdvi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bdae_validate_init

/* 8. i64 mako_bdae_init(BatcherDaemonCtx *ctx, const BatcherDaemonInit *cfg)
 *      -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_bdae_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* cfg */
    mov     x0, x20
    bl      SYM(mako_bdae_validate_init)
    cbnz    x0, .Lbdi_ret
    mov     x0, x19
    bl      SYM(mako_bdae_zero_ctx)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bdae_copy_init)
    mov     x0, x19
    mov     x1, #BDAE_KQ_FD
    movn    x2, #0                      /* -1 */
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BDAE_LISTEN_FD
    movn    x2, #0                      /* -1 */
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BDAE_RPC_ID
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
.Lbdi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bdae_init

/* 9. void mako_bdae_stop(BatcherDaemonCtx *ctx). Latches stop and cancels BatcherService. */
FN_BEGIN mako_bdae_stop
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #BDAE_STOPPED
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_bsrv_cancel)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bdae_stop

/* =========================================================================
 * Group B: Live OS TCP/kqueue HTTP Server & Pure IoVtable HTTP Server
 * ========================================================================= */

/* 10. i64 mako_bdae_wait_readable(i64 fd, u64 timeout_ms) -> 1 (ready), 0 (timeout), or <0. */
FN_BEGIN mako_bdae_wait_readable
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoReactorEvent (24B) at [sp, #48..71]. */
    cmp     x0, #0
    b.lt    .Lbdwr_inv
    mov     x19, x0                     /* fd */
    mov     x20, x1                     /* timeout_ms */
    bl      SYM(mako_kqueue_open)
    cmp     x0, #0
    b.lt    .Lbdwr_ret
    mov     x21, x0                     /* kq */
    mov     x1, x19
    mov     x2, #1
    bl      SYM(mako_kqueue_arm_read)
    mov     x22, x0
    cbnz    x22, .Lbdwr_close
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, #1
    mov     x3, x20
    bl      SYM(mako_kqueue_poll)
    mov     x22, x0
.Lbdwr_close:
    mov     x0, x21
    bl      SYM(mako_os_close)
    mov     x0, x22
    b       .Lbdwr_ret
.Lbdwr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdwr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_wait_readable

/* 11. i64 mako_bdae_read_http_fd(i64 fd, u8 *buf, u64 cap) -> bytes read [0, cap] or <0.
 * Bounded multi-read HTTP/1.1 framing loop handling split TCP packets and Darwin EAGAIN. */
FN_BEGIN mako_bdae_read_http_fd
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* MakoHttpReq (80B) at [sp, #64..143]. */
    cmp     x0, #0
    b.lt    .Lbdrh_inv
    mov     x19, x0                     /* fd */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* cap */
    mov     x22, #0                     /* total */
    mov     x23, #0                     /* iter */
.Lbdrh_lp:
    cmp     x23, #BDAE_MAX_READ_ITERS
    b.hs    .Lbdrh_done
    cmp     x22, x21
    b.hs    .Lbdrh_done
    sub     x24, x21, x22               /* rem = cap - total */
    mov     x0, x19
    add     x1, x20, x22
    mov     x2, x24
    bl      SYM(mako_os_read)
    cmp     x0, #0
    b.gt    .Lbdrh_got
    b.eq    .Lbdrh_done                 /* EOF */
    mov     x0, x19
    mov     x1, #BDAE_READ_WAIT_MS
    bl      SYM(mako_bdae_wait_readable)
    cmp     x0, #0
    b.le    .Lbdrh_done
    add     x23, x23, #1
    b       .Lbdrh_lp
.Lbdrh_got:
    cmp     x0, x24
    csel    x0, x24, x0, hi
    add     x22, x22, x0
    mov     x0, x20
    mov     x1, x22
    add     x2, sp, #64
    bl      SYM(mako_http_parse_request)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbdrh_done
    add     x23, x23, #1
    b       .Lbdrh_lp
.Lbdrh_done:
    mov     x0, x22
    b       .Lbdrh_ret
.Lbdrh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdrh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bdae_read_http_fd

/* 12. i64 mako_bdae_write_all_fd(i64 fd, const u8 *buf, u64 len) -> len or MAKO_ERR_IO/INV. */
FN_BEGIN mako_bdae_write_all_fd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x0, #0
    b.lt    .Lbdwa_inv
    mov     x19, x0                     /* fd */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* len */
    mov     x22, #0                     /* sent */
    mov     x23, #0                     /* iter */
.Lbdwa_lp:
    cmp     x22, x21
    b.hs    .Lbdwa_ok
    cmp     x23, #BDAE_MAX_WRITE_ITERS
    b.hs    .Lbdwa_io
    sub     x24, x21, x22               /* rem */
    mov     x0, x19
    add     x1, x20, x22
    mov     x2, x24
    bl      SYM(mako_os_write)
    cmp     x0, #0
    b.le    .Lbdwa_io
    cmp     x0, x24
    csel    x0, x24, x0, hi
    add     x22, x22, x0
    add     x23, x23, #1
    b       .Lbdwa_lp
.Lbdwa_ok:
    mov     x0, x22
    b       .Lbdwa_ret
.Lbdwa_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lbdwa_ret
.Lbdwa_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdwa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bdae_write_all_fd

/* 13. i64 mako_bdae_bind(BatcherDaemonCtx *ctx, u32 ip_be, u16 port_host) -> MAKO_OK | <0.
 * Opens kqueue, binds non-blocking TCP listener (ephemeral if port==0), arms read filter. */
FN_BEGIN mako_bdae_bind
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* bound_port u16 at [sp, #56] — use dedicated 16B slot? Wait: x23/x24 at 48..63! */
    sub     sp, sp, #16
    /* bound_port u16 at [sp, #0] */
    mov     x19, x0                     /* ctx */
    mov     w20, w1                     /* ip_be */
    and     x21, x2, #0xffff            /* port_host */
    bl      SYM(mako_kqueue_open)
    cmp     x0, #0
    b.lt    .Lbdb_ret
    mov     x22, x0                     /* kq_fd */
    str     xzr, [sp, #0]
    mov     w0, w20
    mov     w1, w21
    mov     x2, #BDAE_LISTEN_BACKLOG
    mov     x3, sp
    bl      SYM(mako_net_tcp_listen_os)
    cmp     x0, #0
    b.lt    .Lbdb_err_kq
    mov     x23, x0                     /* listen_fd */
    mov     x0, x22
    mov     x1, x23
    movz    x2, #0x5448
    movk    x2, #0x4241, lsl #16        /* BDAE_UDATA_HTTP */
    bl      SYM(mako_kqueue_arm_read)
    cbnz    x0, .Lbdb_err_all
    mov     x0, x19
    mov     x1, #BDAE_KQ_FD
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BDAE_LISTEN_FD
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    ldrh    w2, [sp, #0]
    mov     x0, x19
    mov     x1, #BDAE_LISTEN_PORT
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbdb_ret
.Lbdb_err_all:
    mov     x24, x0
    mov     x0, x23
    bl      SYM(mako_os_close)
    mov     x0, x24
.Lbdb_err_kq:
    mov     x24, x0
    mov     x0, x22
    bl      SYM(mako_os_close)
    mov     x0, x24
.Lbdb_ret:
    add     sp, sp, #16
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bdae_bind

/* 14. void mako_bdae_close(BatcherDaemonCtx *ctx). Idempotently closes listener & kqueue. */
FN_BEGIN mako_bdae_close
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #BDAE_LISTEN_FD
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #0
    b.lt    .Lbdcl_kq
    bl      SYM(mako_os_close)
    mov     x0, x19
    mov     x1, #BDAE_LISTEN_FD
    movn    x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BDAE_LISTEN_PORT
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
.Lbdcl_kq:
    mov     x0, x19
    mov     x1, #BDAE_KQ_FD
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    bl      SYM(mako_os_close)
    mov     x0, x19
    mov     x1, #BDAE_KQ_FD
    movn    x2, #0
    bl      SYM(mako_channel_store_u64)
.Lbdcl_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bdae_close

/* 15. i64 mako_bdae_serve_client_fd(BatcherDaemonCtx *ctx, i64 client_fd) -> resp_len | <0.
 * Reads full HTTP/1.1 request, dispatches mako_bsrv_handle_http, writes response, closes fd. */
FN_BEGIN mako_bdae_serve_client_fd
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cmp     x1, #0
    b.lt    .Lbdsc_inv
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* client_fd */
    mov     x1, #BDAE_RX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* rx_buf */
    mov     x0, x19
    mov     x1, #BDAE_RX_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bdae_read_http_fd)
    cmp     x0, #0
    b.le    .Lbdsc_close
    mov     x22, x0                     /* req_len */
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #BDAE_TX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    mov     x1, #BDAE_TX_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    mov     x6, x26
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #0
    b.le    .Lbdsc_close
    mov     x22, x0                     /* resp_len */
    mov     x0, x20
    mov     x1, x25
    mov     x2, x22
    bl      SYM(mako_bdae_write_all_fd)
    cmp     x0, #0
    b.lt    .Lbdsc_close
    mov     x0, x19
    mov     x1, #BDAE_HTTP_SERVED
    bl      SYM(mako_bdae_inc_stat)
    mov     x0, x19
    mov     x1, #BDAE_HTTP_BYTES_TX
    mov     x2, x22
    bl      SYM(mako_bdae_add_stat)
    mov     x0, x22
.Lbdsc_close:
    mov     x21, x0
    mov     x0, x20
    bl      SYM(mako_os_close)
    mov     x0, x21
    b       .Lbdsc_ret
.Lbdsc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdsc_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_serve_client_fd

/* 16. i64 mako_bdae_accept_and_serve(BatcherDaemonCtx *ctx) -> 1 (served), 0 (EAGAIN), <0. */
FN_BEGIN mako_bdae_accept_and_serve
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #BDAE_LISTEN_FD
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #0
    b.lt    .Lbdaas_inv
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_os_accept)
    sxtw    x1, w0
    cmp     x1, #0
    b.lt    .Lbdaas_none
    mov     x0, x19
    bl      SYM(mako_bdae_serve_client_fd)
    cmp     x0, #0
    b.lt    .Lbdaas_ret
    mov     x0, #1
    b       .Lbdaas_ret
.Lbdaas_none:
    mov     x0, #0
    b       .Lbdaas_ret
.Lbdaas_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdaas_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bdae_accept_and_serve

/* 17. i64 mako_bdae_poll_once(BatcherDaemonCtx *ctx, u64 timeout_ms) -> served (>=0) | <0. */
FN_BEGIN mako_bdae_poll_once
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #384                /* 16 * REV_SIZE (24) = 384 bytes */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* timeout_ms */
    mov     x1, #BDAE_KQ_FD
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #0
    b.lt    .Lbdpo_zero
    mov     x1, sp
    mov     x2, #MAKO_REACTOR_BATCH
    mov     x3, x20
    bl      SYM(mako_kqueue_poll)
    cmp     x0, #0
    b.le    .Lbdpo_ret
    mov     x21, #MAKO_REACTOR_BATCH
    cmp     x0, x21
    csel    x21, x0, x21, ls            /* nready in [1, 16] */
    mov     x22, #0                     /* idx */
    mov     x23, #0                     /* served */
    movz    x24, #0x5448
    movk    x24, #0x4241, lsl #16       /* BDAE_UDATA_HTTP */
.Lbdpo_lp:
    cmp     x22, x21
    b.hs    .Lbdpo_done
    mov     x0, #REV_SIZE
    mul     x1, x22, x0
    add     x1, sp, x1
    ldr     x2, [x1, #REV_UDATA]
    cmp     x2, x24
    b.ne    .Lbdpo_next
    mov     x0, x19
    bl      SYM(mako_bdae_accept_and_serve)
    cmp     x0, #0
    b.le    .Lbdpo_next
    add     x23, x23, #1
.Lbdpo_next:
    add     x22, x22, #1
    b       .Lbdpo_lp
.Lbdpo_done:
    mov     x0, x23
    b       .Lbdpo_ret
.Lbdpo_zero:
    mov     x0, #0
.Lbdpo_ret:
    add     sp, sp, #384
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bdae_poll_once

/* 18. i64 mako_bdae_serve_io_handle(BatcherDaemonCtx *ctx, u64 handle) -> resp_len | <=0.
 * Pure IoVtable HTTP server step (zero OS syscalls; runs deterministically in DST). */
FN_BEGIN mako_bdae_serve_io_handle
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* handle */
    mov     x1, #BDAE_IO_VT
    bl      SYM(mako_channel_load_u64)
    mov     x27, x0                     /* io_vt */
    mov     x0, x19
    mov     x1, #BDAE_RX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* rx_buf */
    mov     x0, x19
    mov     x1, #BDAE_RX_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x27
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_io_net_recv)
    cmp     x0, #0
    b.le    .Lbdsio_ret
    mov     x22, x0                     /* req_len */
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #BDAE_TX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    mov     x1, #BDAE_TX_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    mov     x6, x26
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #0
    b.le    .Lbdsio_ret
    mov     x22, x0                     /* resp_len */
    mov     x0, x27
    mov     x1, x20
    mov     x2, x25
    mov     x3, x22
    bl      SYM(mako_io_net_send)
    cmp     x0, #0
    b.lt    .Lbdsio_ret
    mov     x0, x19
    mov     x1, #BDAE_HTTP_SERVED
    bl      SYM(mako_bdae_inc_stat)
    mov     x0, x19
    mov     x1, #BDAE_HTTP_BYTES_TX
    mov     x2, x22
    bl      SYM(mako_bdae_add_stat)
    mov     x0, x22
.Lbdsio_ret:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_serve_io_handle

/* =========================================================================
 * Group C: Outbound JSON-RPC 2.0 HTTP/1.1 Client (IoVtable + OS TCP Helper)
 * ========================================================================= */

/* 19. i64 mako_bdae_build_http_post(BatcherDaemonCtx *ctx, const u8 *json_body, u64 body_len)
 *      -> serialized HTTP/1.1 POST request length in ctx->tx_buf (>=0) | <0 err. */
FN_BEGIN mako_bdae_build_http_post
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #96
    /* [sp,#0..23]: MakoJsonWriter (24B); [sp,#24..95]: MakoHttpClientReq (72B) */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* json_body */
    mov     x21, x2                     /* body_len */
    mov     x1, #BDAE_TX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* tx_buf */
    mov     x0, x19
    mov     x1, #BDAE_TX_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, sp
    mov     x1, x22
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    mov     x1, #BDAE_HOST_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* host_ptr */
    mov     x0, x19
    mov     x1, #BDAE_HOST_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x1, #HTTP_METHOD_POST
    str     x1, [sp, #(24 + HTTP_CREQ_METHOD)]
    ADR_PAGE(x1, L_bdae_slash)
    ADD_PAGEOFF(x1, L_bdae_slash)
    mov     x2, #1
    stp     x1, x2, [sp, #(24 + HTTP_CREQ_PATH_PTR)]
    stp     x23, x0, [sp, #(24 + HTTP_CREQ_HOST_PTR)]
    stp     xzr, xzr, [sp, #(24 + HTTP_CREQ_BEARER_PTR)]
    stp     x20, x21, [sp, #(24 + HTTP_CREQ_BODY_PTR)]
    mov     x0, sp
    add     x1, sp, #24
    bl      SYM(mako_http_write_request)
    cbnz    x0, .Lbdbhp_ret
    ldr     x0, [sp, #JSON_W_LEN]
.Lbdbhp_ret:
    add     sp, sp, #96
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bdae_build_http_post

/* 20. i64 mako_bdae_http_post_json(BatcherDaemonCtx *ctx, u64 handle,
 *       const u8 *json_body, u64 body_len, u64 *resp_off_out, u64 *resp_len_out)
 *      -> MAKO_OK | MAKO_ERR_IO | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bdae_http_post_json
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* handle */
    mov     x23, x4                     /* resp_off_out */
    mov     x24, x5                     /* resp_len_out */
    mov     x1, x2                      /* json_body */
    mov     x2, x3                      /* body_len */
    bl      SYM(mako_bdae_build_http_post)
    cmp     x0, #0
    b.lt    .Lbdhp_err
    mov     x22, x0                     /* http_len */
    mov     x0, x19
    mov     x1, #BDAE_TX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* tx_buf */
    mov     x0, x19
    mov     x1, #BDAE_IO_VT
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                     /* io_vt */
    mov     x1, x20
    mov     x2, x25
    mov     x3, x22
    bl      SYM(mako_io_net_send)
    cmp     x0, #0
    b.lt    .Lbdhp_err
    mov     x0, x19
    mov     x1, #BDAE_RX_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* rx_buf */
    mov     x0, x19
    mov     x1, #BDAE_RX_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* rx_cap */
    mov     x0, x26
    mov     x1, x20
    mov     x2, x21
    mov     x3, x25
    bl      SYM(mako_io_net_recv)
    cmp     x0, #0
    b.le    .Lbdhp_io
    cmp     x0, x25
    csel    x22, x25, x0, hi            /* rx_len <= rx_cap */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_bdae_parse_http_200)
    cbnz    x0, .Lbdhp_err
    mov     x0, x19
    mov     x1, #BDAE_RPC_CALLS_OK
    bl      SYM(mako_bdae_inc_stat)
    mov     x0, #MAKO_OK
    b       .Lbdhp_ret
.Lbdhp_io:
    mov     x0, #MAKO_ERR_IO
.Lbdhp_err:
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BDAE_RPC_CALLS_ERR
    bl      SYM(mako_bdae_inc_stat)
    mov     x0, x21
.Lbdhp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_http_post_json

/* 20b. i64 mako_bdae_parse_http_200(const u8 *rx, u64 rx_len, u64 *boff_out, u64 *blen_out)
 *       -> MAKO_OK | MAKO_ERR_INVALID | parse err. Validates status==200 and boff+blen<=rx_len. */
FN_BEGIN mako_bdae_parse_http_200
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]: status; [sp,#56]: boff; [sp,#64]: blen */
    mov     x19, x1                     /* rx_len */
    mov     x20, x2                     /* boff_out */
    mov     x21, x3                     /* blen_out */
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lbdp2_ret
    ldr     x1, [sp, #48]
    cmp     x1, #200
    b.ne    .Lbdp2_inv
    ldp     x1, x2, [sp, #56]
    adds    x3, x1, x2
    b.cs    .Lbdp2_inv
    cmp     x3, x19
    b.hi    .Lbdp2_inv
    mov     x0, x20
    mov     x2, x1
    mov     x1, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #0
    ldr     x2, [sp, #64]
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbdp2_ret
.Lbdp2_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdp2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_parse_http_200

/* 20. i64 mako_bdae_post_scratch(BatcherDaemonCtx *ctx, u64 handle, u64 req_len,
 *       const u8 **resp_ptr_out, u64 *resp_len_out) -> MAKO_OK | <0. */
FN_BEGIN mako_bdae_post_scratch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: boff; [sp,#72]: blen */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* handle */
    mov     x21, x2                     /* req_len */
    mov     x22, x3                     /* resp_ptr_out */
    mov     x23, x4                     /* resp_len_out */
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    mov     x3, x21
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_bdae_http_post_json)
    cbnz    x0, .Lbdps_ret
    mov     x0, x19
    mov     x1, #BDAE_RX_BUF
    bl      SYM(mako_channel_load_u64)
    ldr     x2, [sp, #64]
    add     x2, x0, x2                  /* rx_buf + boff */
    mov     x0, x22
    mov     x1, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #0
    ldr     x2, [sp, #72]
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
.Lbdps_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_post_scratch

/* 21. i64 mako_bdae_os_read_http_resp(i64 fd, u8 *buf, u64 cap) -> bytes read [0, cap] | <0.
 * Stops immediately once full HTTP/1.1 response (Content-Length) is parsed or on EOF. */
FN_BEGIN mako_bdae_os_read_http_resp
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: status; [sp,#72]: boff; [sp,#80]: blen */
    cmp     x0, #0
    b.lt    .Lbdor_inv
    mov     x19, x0                     /* fd */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* cap */
    mov     x22, #0                     /* total */
    mov     x23, #0                     /* iter */
.Lbdor_lp:
    cmp     x23, #BDAE_MAX_READ_ITERS
    b.hs    .Lbdor_done
    cmp     x22, x21
    b.hs    .Lbdor_done
    sub     x24, x21, x22
    mov     x0, x19
    add     x1, x20, x22
    mov     x2, x24
    bl      SYM(mako_os_read)
    cmp     x0, #0
    b.le    .Lbdor_done
    cmp     x0, x24
    csel    x0, x24, x0, hi
    add     x22, x22, x0
    mov     x0, x20
    mov     x1, x22
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_http_parse_response)
    cbz     x0, .Lbdor_done
    add     x23, x23, #1
    b       .Lbdor_lp
.Lbdor_done:
    mov     x0, x22
    b       .Lbdor_ret
.Lbdor_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdor_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_os_read_http_resp

/* 22. i64 mako_bdae_os_tcp_exchange(u32 ip_be, u16 port_host, const u8 *tx, u64 tx_len,
 *       u8 *rx, u64 rx_cap) -> bytes read (>=0) | MAKO_ERR_IO | MAKO_ERR_INVALID. */
FN_BEGIN mako_bdae_os_tcp_exchange
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..95]: sockaddr_in (16B) */
    mov     w19, w0                     /* ip_be */
    and     x20, x1, #0xffff            /* port_host */
    cbz     x20, .Lbdte_inv
    mov     x21, x2                     /* tx */
    mov     x22, x3                     /* tx_len */
    mov     x23, x4                     /* rx */
    mov     x24, x5                     /* rx_cap */
    mov     w0, #BDAE_AF_INET
    mov     w1, #MAKO_SOCK_STREAM
    mov     w2, #0
    bl      SYM(mako_os_socket)
    sxtw    x25, w0
    cmp     x25, #0
    b.lt    .Lbdte_io
    add     x0, sp, #80
    mov     w1, w19
    mov     w2, w20
    bl      SYM(mako_net_sockaddr_ipv4)
    mov     x0, x25
    add     x1, sp, #80
    mov     w2, #MAKO_SOCKADDR_SIZE
    bl      SYM(mako_os_connect)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lbdte_close_io
    mov     x0, x25
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bdae_write_all_fd)
    cmp     x0, #0
    b.lt    .Lbdte_close_io
    mov     x0, x25
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bdae_os_read_http_resp)
    mov     x26, x0
    mov     x0, x25
    bl      SYM(mako_os_close)
    mov     x0, x26
    b       .Lbdte_ret
.Lbdte_close_io:
    mov     x0, x25
    bl      SYM(mako_os_close)
.Lbdte_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lbdte_ret
.Lbdte_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdte_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_os_tcp_exchange

/* =========================================================================
 * Group D: End-to-End Wired Batcher RPC Calls, Signed Tx Send, & Tick Loop
 * ========================================================================= */

/* 23. i64 mako_bdae_fetch_l1_head(BatcherDaemonCtx *ctx, u64 now_ms) -> head (>=0) | <0. */
FN_BEGIN mako_bdae_fetch_l1_head
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]: resp_ptr; [sp,#56]: resp_len; [sp,#64]: head; [sp,#72]: rpc_err */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* now_ms */
    bl      SYM(mako_bdae_next_rpc_id)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_bwire_enc_block_number)
    cmp     x0, #0
    b.lt    .Lbdfh_ret
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BDAE_L1_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x21
    add     x3, sp, #48
    add     x4, sp, #56
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdfh_ret
    ldp     x0, x1, [sp, #48]
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_bwire_dec_u64_result)
    cbnz    x0, .Lbdfh_ret
    ldr     x21, [sp, #64]              /* head */
    mov     x0, x19
    mov     x1, #BDAE_LAST_L1_HEAD
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    mov     x2, #1                      /* from_poll = 1 */
    mov     x3, x20
    bl      SYM(mako_bsrv_on_l1_head)
    mov     x0, x19
    mov     x1, #BDAE_PIPE_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbdfh_ok
    mov     x1, x21
    bl      SYM(mako_bpipe_advance_l1_head)
.Lbdfh_ok:
    mov     x0, x21
.Lbdfh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_fetch_l1_head

/* 24. i64 mako_bdae_fetch_blob_fee(BatcherDaemonCtx *ctx) -> blob_base_fee (>=0) | <0. */
FN_BEGIN mako_bdae_fetch_blob_fee
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]: resp_ptr; [sp,#56]: resp_len; [sp,#64]: fee; [sp,#72]: rpc_err */
    mov     x19, x0
    bl      SYM(mako_bdae_next_rpc_id)
    mov     x20, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bwire_enc_blob_base_fee)
    cmp     x0, #0
    b.lt    .Lbdfb_ret
    mov     x20, x0
    mov     x0, x19
    mov     x1, #BDAE_L1_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    add     x3, sp, #48
    add     x4, sp, #56
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdfb_ret
    ldp     x0, x1, [sp, #48]
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_bwire_dec_u64_result)
    cbnz    x0, .Lbdfb_ret
    ldr     x20, [sp, #64]
    mov     x0, x19
    mov     x1, #BDAE_LAST_BLOB_FEE
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
.Lbdfb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_fetch_blob_fee

/* 25. i64 mako_bdae_fetch_nonce(BatcherDaemonCtx *ctx, const u8 addr[20], u64 tag)
 *       -> nonce (>=0) | <0. */
FN_BEGIN mako_bdae_fetch_nonce
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: resp_ptr; [sp,#72]: resp_len; [sp,#80]: nonce; [sp,#88]: rpc_err */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* addr */
    mov     x21, x2                     /* tag */
    bl      SYM(mako_bdae_next_rpc_id)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x4, x0
    mov     x0, x22
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    bl      SYM(mako_bwire_enc_get_tx_count)
    cmp     x0, #0
    b.lt    .Lbdfn_ret
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_L1_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x22
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdfn_ret
    ldp     x0, x1, [sp, #64]
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_bwire_dec_u64_result)
    cbnz    x0, .Lbdfn_ret
    ldr     x22, [sp, #80]
    mov     x0, x19
    mov     x1, #BDAE_LAST_NONCE
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
.Lbdfn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_fetch_nonce

/* 26. i64 mako_bdae_fetch_batcher_hash(BatcherDaemonCtx *ctx, const u8 syscfg_addr[20],
 *       u64 l1_epoch) -> 1 (authorized), 0 (rotated/unauthorized), or <0. */
FN_BEGIN mako_bdae_fetch_batcher_hash
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: resp_ptr; [sp,#72]: resp_len; [sp,#80]: rpc_err; [sp,#88..119]: word32 */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* syscfg_addr */
    mov     x21, x2                     /* l1_epoch */
    bl      SYM(mako_bdae_next_rpc_id)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x22
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_bwire_enc_eth_call_batcher_hash)
    cmp     x0, #0
    b.lt    .Lbdfbh_ret
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_L1_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x22
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdfbh_ret
    ldp     x0, x1, [sp, #64]
    add     x2, sp, #88
    add     x3, sp, #80
    bl      SYM(mako_bwire_dec_b256_result)
    cbnz    x0, .Lbdfbh_ret
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BSRV_SYSCFG_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbdfbh_dec_only
    add     x1, sp, #88
    mov     x2, x21
    bl      SYM(mako_bsyc_apply_batcher_hash)
    b       .Lbdfbh_ret
.Lbdfbh_dec_only:
    add     x0, sp, #88
    add     x1, sp, #88
    bl      SYM(mako_bsyc_decode_batcher_hash)
    cbnz    x0, .Lbdfbh_ret
    mov     x0, #1
.Lbdfbh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_bdae_fetch_batcher_hash

/* 27. i64 mako_bdae_fetch_sync_status(BatcherDaemonCtx *ctx, u64 now_ms,
 *       DerivationStatusSnapshot *snap_out) -> 0/1/2 (on_derivation_status) | <0. */
FN_BEGIN mako_bdae_fetch_sync_status
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: resp_ptr; [sp,#72]: resp_len */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* now_ms */
    mov     x21, x2                     /* snap_out */
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* srv */
    mov     x1, #BSRV_BRN_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* brn */
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_brn_build_sync_status_req)
    cmp     x0, #0
    b.lt    .Lbdfs_ret
    mov     x24, x0
    mov     x0, x19
    mov     x1, #BDAE_ROLLUP_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x24
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdfs_ret
    mov     x0, x23
    ldp     x1, x2, [sp, #64]
    mov     x3, x21
    bl      SYM(mako_brn_parse_sync_status)
    cbnz    x0, .Lbdfs_ret
    mov     x0, x22
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_bsrv_on_derivation_status)
.Lbdfs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_fetch_sync_status

/* 28. i64 mako_bdae_push_throttle(BatcherDaemonCtx *ctx, u64 now_ms) -> BTP_RES_* | <0. */
FN_BEGIN mako_bdae_push_throttle
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]: resp_ptr; [sp,#56]: resp_len */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* now_ms */
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BSRV_BTP_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbdpt_zero
    mov     x21, x0                     /* btp */
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_btp_build_req)
    cmp     x0, #0
    b.lt    .Lbdpt_ret
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_L2_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x22
    add     x3, sp, #48
    add     x4, sp, #56
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdpt_ret
    mov     x0, x21
    ldp     x1, x2, [sp, #48]
    mov     x3, x20
    bl      SYM(mako_btp_classify_resp)
    b       .Lbdpt_ret
.Lbdpt_zero:
    mov     x0, #0
.Lbdpt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bdae_push_throttle

/* 29. i64 mako_bdae_fetch_receipt(BatcherDaemonCtx *ctx, const u8 tx_hash[32],
 *       BWireReceipt *rcpt_out) -> MAKO_OK | MAKO_ERR_NOT_FOUND | <0. */
FN_BEGIN mako_bdae_fetch_receipt
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: resp_ptr; [sp,#72]: resp_len; [sp,#80]: rpc_err */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* tx_hash */
    mov     x21, x2                     /* rcpt_out */
    bl      SYM(mako_bdae_next_rpc_id)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x22
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_bwire_enc_get_tx_receipt)
    cmp     x0, #0
    b.lt    .Lbdfr_ret
    mov     x22, x0
    mov     x0, x19
    mov     x1, #BDAE_L1_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x22
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdfr_ret
    ldp     x0, x1, [sp, #64]
    mov     x2, x21
    add     x3, sp, #80
    bl      SYM(mako_bwire_dec_tx_receipt)
.Lbdfr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_fetch_receipt

/* 30. i64 mako_bdae_sign_and_send_tx(BatcherDaemonCtx *ctx, BatcherTxParams *params,
 *       u64 is_blob, const u8 k32[32], u8 *raw_tx_buf, u64 raw_tx_cap, u8 tx_hash_out[32])
 *      -> signed raw_tx byte len (>0) or <0 err. */
FN_BEGIN mako_bdae_sign_and_send_tx
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    sub     sp, sp, #64
    /* [sp,#0]: resp_ptr; [sp,#8]: resp_len; [sp,#16]: rpc_err; [sp,#24..55]: rpc_hash32 */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* params */
    mov     x21, x2                     /* is_blob */
    mov     x22, x3                     /* k32 */
    mov     x23, x4                     /* raw_tx_buf */
    mov     x24, x5                     /* raw_tx_cap */
    mov     x25, x6                     /* tx_hash_out (nullable) */
    mov     x1, #BDAE_SIGNER_PRIV
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbdsst_inv
    mov     x2, x0                      /* priv32 */
    mov     x0, x20
    mov     x1, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_btx_sign_and_encode)
    cmp     x0, #0
    b.lt    .Lbdsst_ret
    mov     x26, x0                     /* raw_len */
    mov     x0, x19
    mov     x1, #BDAE_TXS_ENCODED
    bl      SYM(mako_bdae_inc_stat)
    mov     x0, x19
    bl      SYM(mako_bdae_next_rpc_id)
    mov     x27, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0
    mov     x0, x19
    mov     x1, #BDAE_SCRATCH_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x4, x0
    mov     x0, x27
    mov     x1, x23
    mov     x2, x26
    mov     x3, x20
    bl      SYM(mako_bwire_enc_send_raw_tx)
    cmp     x0, #0
    b.lt    .Lbdsst_ret
    mov     x27, x0
    mov     x0, x19
    mov     x1, #BDAE_L1_HANDLE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x27
    add     x3, sp, #0
    add     x4, sp, #8
    bl      SYM(mako_bdae_post_scratch)
    cbnz    x0, .Lbdsst_ret
    ldp     x0, x1, [sp, #0]
    add     x2, sp, #24
    add     x3, sp, #16
    bl      SYM(mako_bwire_dec_b256_result)
    cbnz    x0, .Lbdsst_ret
    mov     x0, x26
    b       .Lbdsst_ret
.Lbdsst_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdsst_ret:
    add     sp, sp, #64
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bdae_sign_and_send_tx

/* 31. i64 mako_bdae_tick(BatcherDaemonCtx *ctx, u64 max_submits, u64 poll_timeout_ms,
 *       BatcherTickActions *actions_out) -> dispatched (>=0) | <0. */
FN_BEGIN mako_bdae_tick
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* max_submits */
    mov     x21, x2                     /* poll_timeout_ms */
    mov     x22, x3                     /* actions_out */
    mov     x1, x21
    bl      SYM(mako_bdae_poll_once)
    mov     x0, x19
    mov     x1, #BDAE_IO_VT
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_io_clock_ns)
    bl      SYM(mako_bdae_ns_to_ms)
    mov     x23, x0                     /* now_ms */
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* srv */
    mov     x1, x23
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_bsrv_step_tick)
    cmp     x0, #0
    b.lt    .Lbdtk_ret
    mov     x23, x0                     /* dispatched */
    mov     x0, x24
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_RUNNING
    b.ne    .Lbdtk_cnt
    mov     x0, x19
    mov     x1, #BDAE_PIPE_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbdtk_cnt
    bl      SYM(mako_bpipe_step)
.Lbdtk_cnt:
    mov     x0, x19
    mov     x1, #BDAE_TICKS_RUN
    bl      SYM(mako_bdae_inc_stat)
    mov     x0, x23
.Lbdtk_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bdae_tick

/* 32. i64 mako_bdae_run_loop(BatcherDaemonCtx *ctx, u64 max_ticks, u64 max_submits,
 *       u64 poll_timeout_ms) -> ticks executed [0, max_ticks] | <0. */
FN_BEGIN mako_bdae_run_loop
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #BTICK_SIZE         /* 64B BatcherTickActions */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* max_ticks */
    mov     x21, x2                     /* max_submits */
    mov     x22, x3                     /* poll_timeout_ms */
    mov     x23, #0                     /* ticks_done */
.Lbdrl_lp:
    cmp     x23, x20
    b.hs    .Lbdrl_done
    mov     x0, x19
    mov     x1, #BDAE_STOPPED
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbdrl_done
    mov     x0, x19
    mov     x1, #BDAE_SRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_STOPPED
    b.hs    .Lbdrl_done
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, sp
    bl      SYM(mako_bdae_tick)
    cmp     x0, #0
    b.lt    .Lbdrl_ret
    add     x23, x23, #1
    b       .Lbdrl_lp
.Lbdrl_done:
    mov     x0, x23
.Lbdrl_ret:
    add     sp, sp, #BTICK_SIZE
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bdae_run_loop

SECTION_RODATA
.balign 4
L_bdae_slash:
    .ascii "/"
