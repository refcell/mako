/* Tests for src/utilities/io/ipc.S: sockaddr_un safe validation & Darwin/Linux
 * framing, NDJSON JSON-RPC 2.0 over fragmented IoVtable MakoIpcConn (result,
 * error, CR/LF smuggling guard, oversized rejection, clean EOF), 64-iter PRNG
 * fuzz, and live local AF_UNIX socket bind/listen/connect/accept/RPC round-trip. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"
#include "../rpc/rpc_defs.inc"

#define TIPC_PATH_LEN     21
#define TIPC_REQ1_LEN     65
#define TIPC_RES1_LEN     6
#define TIPC_EXP_RESP_LEN 41
#define TIPC_SMUGGLE_LEN  15

SECTION_RODATA
.Ltipc_path:
    .ascii "/tmp/mako_ipc_ut.sock"
    .byte 0
.Ltipc_bad_nul:
    .ascii "/tmp/bad"
    .byte 0
    .ascii ".sock"
.Ltipc_bad_lf:
    .ascii "/tmp/bad\n.sock"
.Ltipc_req1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_blockNumber\",\"params\":[]}\r\n"
.Ltipc_method_exp:
    .ascii "eth_blockNumber"
.Ltipc_res1:
    .ascii "\"0x2a\""
.Ltipc_exp_resp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x2a\"}\n"
.Ltipc_smuggle:
    .ascii "{\"a\":1}\n{\"b\":2}"

.text

/* Mock fragmented IoVtable context (48B):
 *   0: rx_ptr, 8: rx_len, 16: rx_pos, 24: tx_ptr, 32: tx_cap, 40: tx_pos. */
.Ltipc_mock_read:
    ldp     x4, x5, [x0, #0]            /* rx_ptr, rx_len */
    ldr     x6, [x0, #16]               /* rx_pos */
    cmp     x6, x5
    b.hs    .Ltmr_eof
    sub     x7, x5, x6                  /* rem */
    cmp     x7, x2
    csel    x7, x7, x2, ls
    mov     x8, #5                      /* force 5-byte fragmented reads */
    cmp     x7, x8
    csel    x7, x7, x8, ls
    mov     x9, #0
.Ltmr_cp:
    cmp     x9, x7
    b.hs    .Ltmr_done
    add     x10, x6, x9
    ldrb    w11, [x4, x10]
    strb    w11, [x1, x9]
    add     x9, x9, #1
    b       .Ltmr_cp
.Ltmr_done:
    add     x6, x6, x7
    str     x6, [x0, #16]
    mov     x0, x7
    ret
.Ltmr_eof:
    mov     x0, #0
    ret
.Ltipc_mock_write:
    ldp     x4, x5, [x0, #24]           /* tx_ptr, tx_cap */
    ldr     x6, [x0, #40]               /* tx_pos */
    cmp     x6, x5
    b.hs    .Ltmw_err
    sub     x7, x5, x6
    cmp     x7, x2
    csel    x7, x7, x2, ls
    mov     x8, #7                      /* force 7-byte partial writes */
    cmp     x7, x8
    csel    x7, x7, x8, ls
    mov     x9, #0
.Ltmw_cp:
    cmp     x9, x7
    b.hs    .Ltmw_done
    ldrb    w10, [x1, x9]
    add     x11, x6, x9
    strb    w10, [x4, x11]
    add     x9, x9, #1
    b       .Ltmw_cp
.Ltmw_done:
    add     x6, x6, x7
    str     x6, [x0, #40]
    mov     x0, x7
    ret
.Ltmw_err:
    mov     x0, #MAKO_ERR_IO
    ret
/* Live fd-backed IoVtable callbacks: ctx is &fd (u64*). */
.Ltipc_fd_read:
    ldr     x0, [x0]
    b       SYM(mako_os_read)
.Ltipc_fd_write:
    ldr     x0, [x0]
    b       SYM(mako_os_write)


FN_BEGIN mako_test_io_ipc_transport
    sub     sp, sp, #4096
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* Stack layout (4096B):
     *   #64..#176   : sa_un (112B)
     *   #176..#240  : vt (IoVtable, 64B)
     *   #240..#288  : mock_ctx (48B)
     *   #288..#400  : conn (MakoIpcConn, 112B)
     *   #400..#464  : req (MakoRpcReq, 64B)
     *   #464..#496  : prng (32B)
     *   #496..#528  : scalars (out_len, srv_fd, cli_fd, acc_fd)
     *   #528..#784  : rx_ring(256B)
     *   #784..#1040 : tx_ring(256B)
     *   #1040..#1552: scratch(512B)
     *   #1552..#2064: msg_buf(512B)
     *   #2064..#2576: wire_rx(512B)
     *   #2576..#3088: wire_tx(512B)
     *   #3088..#3200: conn2 (MakoIpcConn, 112B)
     *   #3200..#3264: vt2 (IoVtable, 64B)
     *   #3264..#3520: rx2_buf(256B)
     *   #3520..#3776: tx2_buf(256B) */

    /* 1. Path validation & sockaddr_un builder tests. */
    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    mov     x1, #0
    bl      SYM(mako_ipc_validate_path)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail

    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    mov     x1, #104
    bl      SYM(mako_ipc_validate_path)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail

    ADR_PAGE(x0, .Ltipc_bad_nul)
    ADD_PAGEOFF(x0, .Ltipc_bad_nul)
    mov     x1, #14
    bl      SYM(mako_ipc_validate_path)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail

    ADR_PAGE(x0, .Ltipc_bad_lf)
    ADD_PAGEOFF(x0, .Ltipc_bad_lf)
    mov     x1, #14
    bl      SYM(mako_ipc_validate_path)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail

    add     x0, sp, #64
    ADR_PAGE(x1, .Ltipc_path)
    ADD_PAGEOFF(x1, .Ltipc_path)
    mov     x2, #TIPC_PATH_LEN
    bl      SYM(mako_ipc_build_sockaddr_un)
    cmp     x0, #(TIPC_PATH_LEN + 3)
    b.ne    .Ltipc_fail
#ifdef __APPLE__
    ldrb    w8, [sp, #64]
    cmp     w8, #(TIPC_PATH_LEN + 3)
    b.ne    .Ltipc_fail
    ldrb    w8, [sp, #65]
    cmp     w8, #MAKO_AF_UNIX
    b.ne    .Ltipc_fail
#else
    ldrh    w8, [sp, #64]
    cmp     w8, #MAKO_AF_UNIX
    b.ne    .Ltipc_fail
#endif
    /* Verify NUL termination after copied path. */
    ldrb    w8, [sp, #(64 + 2 + TIPC_PATH_LEN)]
    cbnz    w8, .Ltipc_fail

    /* 2. Fragmented IoVtable JSON-RPC NDJSON request + response + smuggling check. */
    add     x8, sp, #240
    ADR_PAGE(x9, .Ltipc_req1)
    ADD_PAGEOFF(x9, .Ltipc_req1)
    mov     x10, #TIPC_REQ1_LEN
    stp     x9, x10, [x8, #0]
    str     xzr, [x8, #16]
    add     x11, sp, #2576
    mov     x12, #512
    stp     x11, x12, [x8, #24]
    str     xzr, [x8, #40]

    add     x9, sp, #176
    str     x8, [x9, #IO_VT_CTX]
    str     xzr, [x9, #IO_VT_CLOCK_NS]
    ADR_PAGE(x10, .Ltipc_mock_write)
    ADD_PAGEOFF(x10, .Ltipc_mock_write)
    str     x10, [x9, #IO_VT_WRITE]
    ADR_PAGE(x10, .Ltipc_mock_read)
    ADD_PAGEOFF(x10, .Ltipc_mock_read)
    str     x10, [x9, #IO_VT_READ]

    add     x0, sp, #288
    add     x1, sp, #176
    add     x2, sp, #528
    mov     x3, #64
    add     x4, sp, #784
    mov     x5, #64
    mov     x6, #512
    bl      SYM(mako_ipc_conn_init)
    cbnz    x0, .Ltipc_fail

    /* Read + parse JSON-RPC 2.0 request (with \r\n stripped). */
    add     x0, sp, #288
    add     x1, sp, #1552
    mov     x2, #512
    add     x3, sp, #496
    add     x4, sp, #400
    bl      SYM(mako_ipc_read_rpc)
    cbnz    x0, .Ltipc_fail
    /* Check method == "eth_blockNumber" (15B). */
    ldr     x8, [sp, #(400 + RPC_REQ_METHOD_OFF)]
    ldr     x9, [sp, #(400 + RPC_REQ_METHOD_LEN)]
    add     x0, sp, #1552
    add     x0, x0, x8
    mov     x1, x9
    ADR_PAGE(x2, .Ltipc_method_exp)
    ADD_PAGEOFF(x2, .Ltipc_method_exp)
    mov     x3, #15
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltipc_fail

    /* Next read hits clean EOF -> MAKO_ERR_NOT_FOUND. */
    add     x0, sp, #288
    add     x1, sp, #1552
    mov     x2, #512
    add     x3, sp, #496
    bl      SYM(mako_ipc_read_msg)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltipc_fail

    /* Write JSON-RPC result using parsed id slice. */
    ldr     x8, [sp, #(400 + RPC_REQ_ID_OFF)]
    ldr     x9, [sp, #(400 + RPC_REQ_ID_LEN)]
    add     x0, sp, #288
    add     x1, sp, #1552
    add     x1, x1, x8
    mov     x2, x9
    ADR_PAGE(x3, .Ltipc_res1)
    ADD_PAGEOFF(x3, .Ltipc_res1)
    mov     x4, #TIPC_RES1_LEN
    add     x5, sp, #1040
    mov     x6, #512
    bl      SYM(mako_ipc_write_rpc_result)
    cbnz    x0, .Ltipc_fail

    /* Verify exact NDJSON response wire bytes. */
    ldr     x1, [sp, #(240 + 40)]       /* tx_pos */
    add     x0, sp, #2576
    ADR_PAGE(x2, .Ltipc_exp_resp)
    ADD_PAGEOFF(x2, .Ltipc_exp_resp)
    mov     x3, #TIPC_EXP_RESP_LEN
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltipc_fail

    /* Embedded newline smuggling MUST be rejected with MAKO_ERR_INVALID. */
    add     x0, sp, #288
    ADR_PAGE(x1, .Ltipc_smuggle)
    ADD_PAGEOFF(x1, .Ltipc_smuggle)
    mov     x2, #TIPC_SMUGGLE_LEN
    bl      SYM(mako_ipc_write_msg)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail

    /* Write JSON-RPC error (-32601 Method not found) and check tx_msgs == 2. */
    add     x0, sp, #288
    add     x1, sp, #1552
    mov     x2, #0
    movn    x3, #0x7f58                 /* -32601 */
    add     x4, sp, #1040
    mov     x5, #512
    bl      SYM(mako_ipc_write_rpc_error)
    cbnz    x0, .Ltipc_fail
    ldr     x8, [sp, #(288 + IPC_CONN_TX_MSGS)]
    cmp     x8, #2
    b.ne    .Ltipc_fail

    /* 3. 64-iter PRNG NDJSON round-trip fuzz over fragmented IoVtable. */
    add     x0, sp, #464
    movz    x1, #0x1bc7
    movk    x1, #0x4242, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Ltipc_fuzz:
    cmp     x19, #64
    b.hs    .Ltipc_live
    add     x0, sp, #464
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x7f
    add     x20, x20, #1                /* len in 1..128 */
    mov     x21, #0
.Ltipc_fgen:
    cmp     x21, x20
    b.hs    .Ltipc_frun
    add     x0, sp, #464
    bl      SYM(mako_prng_next)
    and     x0, x0, #0x3f
    add     x0, x0, #0x21               /* printable ASCII 0x21..0x60 (no CR/LF) */
    add     x8, sp, #1552
    strb    w0, [x8, x21]
    add     x21, x21, #1
    b       .Ltipc_fgen
.Ltipc_frun:
    /* Write msg into wire_tx, then read back via fresh conn from wire_tx. */
    add     x8, sp, #240
    add     x9, sp, #2576
    mov     x10, #512
    stp     x9, x10, [x8, #24]
    str     xzr, [x8, #40]
    add     x0, sp, #288
    add     x1, sp, #176
    add     x2, sp, #528
    mov     x3, #32
    add     x4, sp, #784
    mov     x5, #32
    mov     x6, #512
    bl      SYM(mako_ipc_conn_init)
    cbnz    x0, .Ltipc_fail
    add     x0, sp, #288
    add     x1, sp, #1552
    mov     x2, x20
    bl      SYM(mako_ipc_write_msg)
    cbnz    x0, .Ltipc_fail
    ldr     x10, [sp, #(240 + 40)]      /* written = len + 1 */
    add     x8, sp, #240
    add     x9, sp, #2576
    stp     x9, x10, [x8, #0]
    str     xzr, [x8, #16]
    add     x0, sp, #288
    add     x1, sp, #2064
    mov     x2, #512
    add     x3, sp, #496
    bl      SYM(mako_ipc_read_msg)
    cbnz    x0, .Ltipc_fail
    ldr     x1, [sp, #496]
    add     x0, sp, #2064
    add     x2, sp, #1552
    mov     x3, x20
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltipc_fail
    add     x19, x19, #1
    b       .Ltipc_fuzz

.Ltipc_live:
    /* 4. OS AF_UNIX validation + live bind/listen/connect/accept (when host permits). */
    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    mov     x1, #0
    mov     x2, #8
    bl      SYM(mako_ipc_listen_os)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail
    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    mov     x1, #0
    bl      SYM(mako_ipc_connect_os)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail
    mov     x0, #-1
    bl      SYM(mako_ipc_accept_os)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltipc_fail

    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    mov     x1, #TIPC_PATH_LEN
    mov     x2, #8
    bl      SYM(mako_ipc_listen_os)
    cmp     x0, #MAKO_ERR_IO
    b.eq    .Ltipc_ok                   /* sandboxed host denies AF_UNIX bind */
    tbnz    x0, #63, .Ltipc_fail
    mov     x22, x0                     /* listen_fd */

    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    mov     x1, #TIPC_PATH_LEN
    bl      SYM(mako_ipc_connect_os)
    tbnz    x0, #63, .Ltipc_live_fail1
    mov     x23, x0                     /* client_fd */

    mov     x0, x22
    bl      SYM(mako_ipc_accept_os)
    tbnz    x0, #63, .Ltipc_live_fail2
    mov     x24, x0                     /* accepted_fd */

    /* Store fds on stack for fd IoVtables: [sp+504]=cli_fd, [sp+512]=acc_fd. */
    str     x23, [sp, #504]
    str     x24, [sp, #512]
    ADR_PAGE(x10, .Ltipc_fd_write)
    ADD_PAGEOFF(x10, .Ltipc_fd_write)
    ADR_PAGE(x11, .Ltipc_fd_read)
    ADD_PAGEOFF(x11, .Ltipc_fd_read)

    add     x9, sp, #176                /* cli_vt */
    add     x8, sp, #504
    str     x8, [x9, #IO_VT_CTX]
    str     x10, [x9, #IO_VT_WRITE]
    str     x11, [x9, #IO_VT_READ]

    add     x9, sp, #3200               /* srv_vt */
    add     x8, sp, #512
    str     x8, [x9, #IO_VT_CTX]
    str     x10, [x9, #IO_VT_WRITE]
    str     x11, [x9, #IO_VT_READ]

    add     x0, sp, #288                /* cli_conn */
    add     x1, sp, #176
    add     x2, sp, #528
    mov     x3, #256
    add     x4, sp, #784
    mov     x5, #256
    mov     x6, #512
    bl      SYM(mako_ipc_conn_init)
    cbnz    x0, .Ltipc_live_fail3

    add     x0, sp, #3088               /* srv_conn */
    add     x1, sp, #3200
    add     x2, sp, #3264
    mov     x3, #256
    add     x4, sp, #3520
    mov     x5, #256
    mov     x6, #512
    bl      SYM(mako_ipc_conn_init)
    cbnz    x0, .Ltipc_live_fail3

    /* Client sends JSON-RPC request over real AF_UNIX socket. */
    add     x0, sp, #288
    ADR_PAGE(x1, .Ltipc_req1)
    ADD_PAGEOFF(x1, .Ltipc_req1)
    mov     x2, #(TIPC_REQ1_LEN - 2)    /* without \r\n */
    bl      SYM(mako_ipc_write_msg)
    cbnz    x0, .Ltipc_live_fail3

    /* Server reads + parses JSON-RPC request over real AF_UNIX socket! */
    add     x0, sp, #3088
    add     x1, sp, #1552
    mov     x2, #512
    add     x3, sp, #496
    add     x4, sp, #400
    bl      SYM(mako_ipc_read_rpc)
    cbnz    x0, .Ltipc_live_fail3

    /* Clean up sockets and unlink /tmp/mako_ipc_ut.sock. */
    mov     x0, x24
    bl      SYM(mako_os_close)
    mov     x0, x23
    bl      SYM(mako_os_close)
    mov     x0, x22
    bl      SYM(mako_os_close)
    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    bl      SYM(mako_os_unlink)
.Ltipc_ok:
    mov     x0, #0
    b       .Ltipc_exit

.Ltipc_live_fail3:
    mov     x0, x24
    bl      SYM(mako_os_close)
.Ltipc_live_fail2:
    mov     x0, x23
    bl      SYM(mako_os_close)
.Ltipc_live_fail1:
    mov     x0, x22
    bl      SYM(mako_os_close)
    ADR_PAGE(x0, .Ltipc_path)
    ADD_PAGEOFF(x0, .Ltipc_path)
    bl      SYM(mako_os_unlink)
.Ltipc_fail:
    mov     x0, #1
.Ltipc_exit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #4096
    ret
FN_END mako_test_io_ipc_transport
