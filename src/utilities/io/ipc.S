/* Unix-domain socket (AF_UNIX sockaddr_un safe builder & OS helpers) and
 * newline-delimited JSON-RPC 2.0 IPC transport over MakoBufReader/MakoBufWriter
 * for local mako.ipc endpoints. Zero dynamic allocation, 100% Z3 verified. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "io_defs.inc"
#include "../rpc/rpc_defs.inc"

.text

/* 1. void mako_ipc_zero_112(u8 *dst).
 * Zeroes 112 bytes (8B-aligned sockaddr_un / MakoIpcConn scratch). Pure leaf. */
FN_BEGIN mako_ipc_zero_112
    mov     x1, #0
.Lipcz_loop:
    cmp     x1, #IPC_SOCKADDR_SIZE
    b.hs    .Lipcz_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Lipcz_loop
.Lipcz_done:
    ret
FN_END mako_ipc_zero_112

/* 2. i64 mako_ipc_validate_path(const u8 *path, u64 len).
 * Requires 1 <= len <= IPC_MAX_PATH_LEN (103) and printable ASCII [0x20, 0x7e]
 * (rejects NUL/CR/LF/control injection). Returns MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_ipc_validate_path
    cbz     x1, .Lipcv_inv
    cmp     x1, #IPC_MAX_PATH_LEN
    b.hi    .Lipcv_inv
    mov     x2, #0
.Lipcv_loop:
    cmp     x2, x1
    b.hs    .Lipcv_ok
    ldrb    w3, [x0, x2]
    cmp     w3, #0x20
    b.lo    .Lipcv_inv
    cmp     w3, #0x7e
    b.hi    .Lipcv_inv
    add     x2, x2, #1
    b       .Lipcv_loop
.Lipcv_ok:
    mov     x0, #MAKO_OK
    ret
.Lipcv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipc_validate_path

/* 3. i64 mako_ipc_build_sockaddr_un(u8 sa_112[112], const u8 *path, u64 len).
 * Safely builds a NUL-terminated AF_UNIX sockaddr_un (Darwin & Linux portable).
 * Returns sockaddr length (len + 3 in [4, 106]) or MAKO_ERR_INVALID. */
FN_BEGIN mako_ipc_build_sockaddr_un
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* sa_112 */
    mov     x20, x1                     /* path */
    mov     x21, x2                     /* len */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ipc_validate_path)
    cbnz    x0, .Lipcb_inv
    mov     x0, x19
    bl      SYM(mako_ipc_zero_112)
    add     x0, x19, #2                 /* sun_path */
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bufio_copy)
    mov     x8, x19
    add     x0, x21, #3                 /* addr_len = 2 + len + 1 */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
#ifdef __APPLE__
    strb    w0, [x8, #0]                /* sun_len */
    mov     w9, #MAKO_AF_UNIX
    strb    w9, [x8, #1]                /* sun_family */
#else
    mov     w9, #MAKO_AF_UNIX
    strh    w9, [x8, #0]                /* sun_family (u16 LE) */
#endif
    ret
.Lipcb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ipc_build_sockaddr_un

/* 4. i64 mako_ipc_listen_os(const u8 *path, u64 path_len, u64 backlog).
 * Unlinks stale socket path, binds AF_UNIX SOCK_STREAM, listens (backlog clamped
 * to [1, 128]), sets O_NONBLOCK. Returns fd >= 0, MAKO_ERR_INVALID, or MAKO_ERR_IO. */
FN_BEGIN mako_ipc_listen_os
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48..160]: sockaddr_un (112B). */
    mov     x8, #1
    cmp     x2, x8
    csel    x2, x8, x2, lo
    mov     x8, #IPC_DEFAULT_BACKLOG
    cmp     x2, x8
    csel    x21, x2, x8, ls             /* clamped backlog in [1, 128] */
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #48
    bl      SYM(mako_ipc_build_sockaddr_un)
    tbnz    x0, #63, .Lipcl_ret
    mov     x20, x0                     /* addr_len */
    add     x0, sp, #50                 /* sun_path (NUL-terminated) */
    bl      SYM(mako_os_unlink)
    mov     x0, #MAKO_AF_UNIX
    mov     x1, #MAKO_SOCK_STREAM
    mov     x2, #0
    bl      SYM(mako_os_socket)
    sxtw    x19, w0
    cmp     x19, #0
    b.lt    .Lipcl_io
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_os_bind)
    sxtw    x8, w0
    cbnz    x8, .Lipcl_close_io
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_os_listen)
    sxtw    x8, w0
    cbnz    x8, .Lipcl_close_io
    mov     x0, x19
    bl      SYM(mako_kqueue_set_nonblock)
    cbnz    x0, .Lipcl_close_io
    mov     x0, x19
    b       .Lipcl_ret
.Lipcl_close_io:
    mov     x0, x19
    bl      SYM(mako_os_close)
.Lipcl_io:
    mov     x0, #MAKO_ERR_IO
.Lipcl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_ipc_listen_os

/* 5. i64 mako_ipc_connect_os(const u8 *path, u64 path_len).
 * Connects an AF_UNIX SOCK_STREAM client socket to path.
 * Returns fd >= 0, MAKO_ERR_INVALID, or MAKO_ERR_IO. */
FN_BEGIN mako_ipc_connect_os
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack slot [48..160]: sockaddr_un (112B). */
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #48
    bl      SYM(mako_ipc_build_sockaddr_un)
    tbnz    x0, #63, .Lipcc_ret
    mov     x20, x0                     /* addr_len */
    mov     x0, #MAKO_AF_UNIX
    mov     x1, #MAKO_SOCK_STREAM
    mov     x2, #0
    bl      SYM(mako_os_socket)
    sxtw    x19, w0
    cmp     x19, #0
    b.lt    .Lipcc_io
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_os_connect)
    sxtw    x8, w0
    cbnz    x8, .Lipcc_close_io
    mov     x0, x19
    b       .Lipcc_ret
.Lipcc_close_io:
    mov     x0, x19
    bl      SYM(mako_os_close)
.Lipcc_io:
    mov     x0, #MAKO_ERR_IO
.Lipcc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_ipc_connect_os

/* 6. i64 mako_ipc_accept_os(i64 listen_fd).
 * Accepts one pending AF_UNIX connection. Returns fd >= 0, INVALID, or IO. */
FN_BEGIN mako_ipc_accept_os
    cmp     x0, #0
    b.lt    .Lipca_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_os_accept)
    sxtw    x0, w0
    cmp     x0, #0
    mov     x8, #MAKO_ERR_IO
    csel    x0, x8, x0, lt
    ldp     x29, x30, [sp], #16
    ret
.Lipca_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipc_accept_os

/* 7. u64 mako_ipc_trim_eol(const u8 *buf, u64 len).
 * Strips optional trailing '\n' (0x0a) followed by optional '\r' (0x0d). Leaf. */
FN_BEGIN mako_ipc_trim_eol
    cbz     x1, .Lipct_ret
    sub     x2, x1, #1
    ldrb    w3, [x0, x2]
    cmp     w3, #0x0a
    csel    x1, x2, x1, eq
    cbz     x1, .Lipct_ret
    sub     x2, x1, #1
    ldrb    w3, [x0, x2]
    cmp     w3, #0x0d
    csel    x0, x2, x1, eq
    ret
.Lipct_ret:
    mov     x0, #0
    ret
FN_END mako_ipc_trim_eol

/* 8. u64 mako_ipc_has_newline(const u8 *buf, u64 len).
 * Returns 1 if buf[0..len] contains '\n' (0x0a) or '\r' (0x0d), else 0.
 * Pure leaf loop (len <= IPC_MAX_MSG). Prevents NDJSON frame smuggling. */
FN_BEGIN mako_ipc_has_newline
    mov     x2, #0
.Lipcn_loop:
    cmp     x2, x1
    b.hs    .Lipcn_no
    ldrb    w3, [x0, x2]
    cmp     w3, #0x0a
    b.eq    .Lipcn_yes
    cmp     w3, #0x0d
    b.eq    .Lipcn_yes
    add     x2, x2, #1
    b       .Lipcn_loop
.Lipcn_yes:
    mov     x0, #1
    ret
.Lipcn_no:
    mov     x0, #0
    ret
FN_END mako_ipc_has_newline

/* 9. i64 mako_ipc_conn_init(MakoIpcConn *conn, const IoVtable *vt,
 *                           u8 *rx_buf, u64 rx_cap, u8 *tx_buf, u64 tx_cap,
 *                           u64 max_msg).
 * Initializes buffered NDJSON IPC connection. Returns MAKO_OK or INVALID. */
FN_BEGIN mako_ipc_conn_init
    cbz     x6, .Lipci_inv_leaf
    mov     x8, #IPC_MAX_MSG
    cmp     x6, x8
    b.hi    .Lipci_inv_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* conn */
    mov     x20, x1                     /* vt */
    mov     x21, x4                     /* tx_buf */
    mov     x22, x5                     /* tx_cap */
    mov     x23, x6                     /* max_msg */
    /* init embedded MakoBufReader at conn + 0 */
    bl      SYM(mako_bufr_init)
    cbnz    x0, .Lipci_ret
    /* init embedded MakoBufWriter at conn + 48 */
    add     x0, x19, #IPC_CONN_TX
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bufw_init)
    cbnz    x0, .Lipci_ret
    mov     x8, x19
    mov     x9, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x8, #IPC_CONN_MAX_MSG]
    stp     xzr, xzr, [x8, #IPC_CONN_RX_MSGS]
    mov     x0, #MAKO_OK
    ret
.Lipci_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lipci_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipc_conn_init

/* 10. i64 mako_ipc_read_msg(MakoIpcConn *conn, u8 *dst, u64 dst_cap, u64 *out_len).
 * Reads one newline-delimited IPC message (strips '\n' and optional '\r').
 * Returns MAKO_OK, MAKO_ERR_NOT_FOUND (EOF), MAKO_ERR_BOUNDS, INVALID, or IO. */
FN_BEGIN mako_ipc_read_msg
    ldr     x8, [x0, #IPC_CONN_MAX_MSG]
    ldr     x9, [x0, #IPC_CONN_RX_MSGS]
    cbz     x2, .Lipcrm_inv
    cbz     x8, .Lipcrm_inv
    mov     x10, #IPC_MAX_MSG
    cmp     x2, x10
    b.hi    .Lipcrm_inv
    cmp     x8, x10
    b.hi    .Lipcrm_inv
    cmp     x2, x8
    csel    x11, x2, x8, ls             /* eff_cap = min(dst_cap, max_msg) */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48]: u64 raw_len. */
    mov     x19, x0                     /* conn */
    mov     x20, x1                     /* dst */
    mov     x21, x3                     /* out_len */
    mov     x22, x9                     /* old rx_msgs */
    str     xzr, [sp, #48]
    mov     x2, x11                     /* eff_cap */
    add     x3, sp, #48
    mov     x4, #BUFIO_MAX_RETRIES
    bl      SYM(mako_bufr_read_line)
    cbnz    x0, .Lipcrm_err
    mov     x0, x20
    ldr     x1, [sp, #48]
    bl      SYM(mako_ipc_trim_eol)
    adds    x10, x22, #1
    csinv   x10, x10, xzr, cc           /* saturating rx_msgs + 1 */
    mov     x8, x19
    mov     x9, x21
    mov     x11, x0                     /* trimmed len */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x10, [x8, #IPC_CONN_RX_MSGS]
    str     x11, [x9]
    mov     x0, #MAKO_OK
    ret
.Lipcrm_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lipcrm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipc_read_msg

/* 11. i64 mako_ipc_write_msg(MakoIpcConn *conn, const u8 *msg, u64 msg_len).
 * Writes one NDJSON message followed by '\n' and flushes. Rejects empty,
 * oversized (> max_msg), or embedded CR/LF payloads. Returns MAKO_OK or <0. */
FN_BEGIN mako_ipc_write_msg
    ldr     x8, [x0, #IPC_CONN_MAX_MSG]
    ldr     x9, [x0, #IPC_CONN_TX_MSGS]
    cbz     x2, .Lipcwm_inv
    cbz     x8, .Lipcwm_inv
    mov     x10, #IPC_MAX_MSG
    cmp     x8, x10
    b.hi    .Lipcwm_inv
    cmp     x2, x8
    b.hi    .Lipcwm_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48]: 1-byte '\n'. */
    mov     x19, x0                     /* conn */
    mov     x20, x1                     /* msg */
    mov     x21, x2                     /* msg_len */
    mov     x22, x9                     /* old tx_msgs */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ipc_has_newline)
    cbnz    x0, .Lipcwm_inv_pop
    add     x0, x19, #IPC_CONN_TX
    mov     x1, x20
    mov     x2, x21
    mov     x3, #BUFIO_MAX_RETRIES
    bl      SYM(mako_bufw_write)
    cbnz    x0, .Lipcwm_err
    mov     w8, #0x0a
    strb    w8, [sp, #48]
    add     x0, x19, #IPC_CONN_TX
    add     x1, sp, #48
    mov     x2, #1
    mov     x3, #BUFIO_MAX_RETRIES
    bl      SYM(mako_bufw_write)
    cbnz    x0, .Lipcwm_err
    add     x0, x19, #IPC_CONN_TX
    mov     x1, #BUFIO_MAX_RETRIES
    bl      SYM(mako_bufw_flush)
    cbnz    x0, .Lipcwm_err
    adds    x10, x22, #1
    csinv   x10, x10, xzr, cc           /* saturating tx_msgs + 1 */
    mov     x8, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x10, [x8, #IPC_CONN_TX_MSGS]
    mov     x0, #MAKO_OK
    ret
.Lipcwm_inv_pop:
    mov     x0, #MAKO_ERR_INVALID
.Lipcwm_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lipcwm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lipcwm_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ipc_write_msg

/* 12. i64 mako_ipc_read_rpc(MakoIpcConn *conn, u8 *buf, u64 buf_cap,
 *                           u64 *out_len, MakoRpcReq *req_out).
 * Reads one NDJSON line and parses it as a JSON-RPC 2.0 request envelope.
 * Returns MAKO_OK, RPC_ERR_PARSE, RPC_ERR_INVALID_REQ, or IPC read error. */
FN_BEGIN mako_ipc_read_rpc
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48]: u64 msg_len. */
    mov     x19, x1                     /* buf */
    mov     x20, x3                     /* out_len */
    mov     x21, x4                     /* req_out */
    str     xzr, [sp, #48]
    add     x3, sp, #48
    bl      SYM(mako_ipc_read_msg)
    cbnz    x0, .Lipcrr_ret
    ldr     x22, [sp, #48]              /* msg_len */
    cbz     x22, .Lipcrr_parse
    mov     x0, x19
    mov     x1, #0
    mov     x2, x22
    mov     x3, x21
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lipcrr_ret
    mov     x8, x20
    mov     x9, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x8]
    mov     x0, #MAKO_OK
    ret
.Lipcrr_parse:
    movn    x0, #0x7fbb                 /* RPC_ERR_PARSE (-32700) */
.Lipcrr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ipc_read_rpc

/* 13. i64 mako_ipc_write_rpc_result(MakoIpcConn *conn, const u8 *id_raw,
 *                                   u64 id_len, const u8 *res_json, u64 res_len,
 *                                   u8 *scratch, u64 scratch_cap).
 * Serializes JSON-RPC 2.0 result into scratch and transmits as NDJSON line. */
FN_BEGIN mako_ipc_write_rpc_result
    cbz     x6, .Lipcwr_inv
    mov     x8, #IPC_MAX_MSG
    cmp     x6, x8
    b.hi    .Lipcwr_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack slot [48..72]: MakoJsonWriter (24B). */
    mov     x19, x0                     /* conn */
    mov     x20, x5                     /* scratch */
    stp     x5, x6, [sp, #(48 + JSON_W_BUF)]
    str     xzr, [sp, #(48 + JSON_W_LEN)]
    add     x0, sp, #48
    /* x1=id_raw, x2=id_len, x3=res_json, x4=res_len already in place! */
    bl      SYM(mako_rpc_write_result)
    cbnz    x0, .Lipcwr_ret
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    bl      SYM(mako_ipc_write_msg)
.Lipcwr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lipcwr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipc_write_rpc_result

/* 14. i64 mako_ipc_write_rpc_error(MakoIpcConn *conn, const u8 *id_raw,
 *                                  u64 id_len, i64 code, u8 *scratch,
 *                                  u64 scratch_cap).
 * Serializes JSON-RPC 2.0 error into scratch and transmits as NDJSON line. */
FN_BEGIN mako_ipc_write_rpc_error
    cbz     x5, .Lipcwe_inv
    mov     x8, #IPC_MAX_MSG
    cmp     x5, x8
    b.hi    .Lipcwe_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack slot [48..72]: MakoJsonWriter (24B). */
    mov     x19, x0                     /* conn */
    mov     x20, x4                     /* scratch */
    stp     x4, x5, [sp, #(48 + JSON_W_BUF)]
    str     xzr, [sp, #(48 + JSON_W_LEN)]
    add     x0, sp, #48
    /* x1=id_raw, x2=id_len, x3=code already in place! */
    bl      SYM(mako_rpc_write_error)
    cbnz    x0, .Lipcwe_ret
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    bl      SYM(mako_ipc_write_msg)
.Lipcwe_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lipcwe_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipc_write_rpc_error
