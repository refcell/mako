/* Unit, live TCP/kqueue loopback, and deterministic fuzz tests for mako CLI dispatch
 * and live HTTP/Engine server runtime (src/execution/node/cli_dispatch.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../txpool/txpool.inc"
#include "../rpc/rpc.inc"
#include "../engine/engine.inc"
#include "../../utilities/net/net_defs.inc"
#include "runtime.inc"

SECTION_RODATA
L_ct_prog:      .asciz "mako"
L_ct_ver:       .asciz "version"
L_ct_help:      .asciz "help"
L_ct_node:      .asciz "node"
L_ct_cons:      .asciz "consensus"
L_ct_batch:     .asciz "batcher"
L_ct_proof:     .asciz "proof"
L_ct_replay:    .asciz "replay"
L_ct_devl1:     .asciz "--dev-l1"
L_ct_seq:       .asciz "--sequencer"
L_ct_dev:       .asciz "--dev"
L_ct_cid_sep:   .asciz "--chain-id=84532"
L_ct_cid_bad:   .asciz "--chain-id=77777"
L_ct_hp_9000:   .asciz "--http-port=9000"
L_ct_ap_9000:   .asciz "--authrpc-port=9000"
L_ct_bogus:     .asciz "bogus"
L_ct_expect_cid:.ascii "0x2105"
L_ct_expect_cap:.ascii "engine_forkchoiceUpdatedV3"
L_ct_eng_http:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 77\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":"
    .ascii "\"engine_exchangeCapabilities\",\"params\":[[]]}"
L_ct_eng_http_end:
L_ct_expect_sha2:
    .ascii "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
L_ct_call_http:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 128\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_call\",\"params\":["
    .ascii "{\"to\":\"0x0000000000000000000000000000000000000002\",\"data\":\"0x\"},\"latest\"]}"
L_ct_expect_val:.ascii "\"VALID\""
L_ct_expect_pid:.ascii "\"payloadId\":\"0x03"
L_ct_expect_bn1:.ascii "\"blockNumber\":\"0x1\""
L_ct_expect_wr: .ascii "\"withdrawalsRoot\":\"0x"
L_ct_fcu_http:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 862\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"engine_forkchoiceUpdatedV3\","
    .ascii "\"params\":[{\"headBlockHash\":\"0xf712aa9241cc24369b143cf6dce85f09"
    .ascii "02a9731e70d66818a3a5845b296c73dd\",\"safeBlockHash\":\"0xf712aa9241"
    .ascii "cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd\",\"finalized"
    .ascii "BlockHash\":\"0xf712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5"
    .ascii "845b296c73dd\"},{\"timestamp\":\"0x648a5ce5\",\"prevRandao\":\"0x0000"
    .ascii "000000000000000000000000000000000000000000000000000000000002\","
    .ascii "\"suggestedFeeRecipient\":\"0x00000000000000000000000000000000000000fe\","
    .ascii "\"withdrawals\":[],\"parentBeaconBlockRoot\":\"0x00000000000000000000"
    .ascii "00000000000000000000000000000000000000000003\",\"transactions\":["
    .ascii "\"0x7ef856a000000000000000000000000000000000000000000000000000000000"
    .ascii "00000001940000000000000000000000000000000000000011940000000000000000"
    .ascii "0000000000000000000000aa82100082100082c3508080\"],"
    .ascii "\"noTxPool\":true,\"gasLimit\":\"0x1c9c380\"}]}"
L_ct_gp_http:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 87\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"engine_getPayloadV4\","
    .ascii "\"params\":[\"0x0300000000000000\"]}"

SECTION_BSS
.p2align 4
B_ct_cap_buf:   .skip 4096
B_ct_cap_len:   .skip 8
B_ct_io_vt:     .skip IO_VT_SIZE
B_ct_cfg:       .skip CLI_CFG_SIZE
B_ct_argv:      .skip 64
B_ct_nrun:      .skip NRUN_SIZE
B_ct_gp_req:    .skip 160
B_ct_rx:        .skip 4096
B_ct_tx:        .skip 4096
B_ct_tmp:       .skip 4096
B_ct_resp:      .skip 4096
B_ct_prng:      .skip PRNG_SIZE

.text

/* Mock IoVtable clock: returns fixed deterministic monotonic timestamp 1_000_000_000_000 ns. */
L_ct_mock_clock:
    movz    x0, #0xd400
    movk    x0, #0x35a4, lsl #16
    movk    x0, #0x00e8, lsl #32
    ret

/* Mock IoVtable write(ctx, buf, len): appends to B_ct_cap_buf (bounded 4096B) and returns len. */
L_ct_mock_write:
    ADR_PAGE(x9, B_ct_cap_len)
    ADD_PAGEOFF(x9, B_ct_cap_len)
    ldr     x10, [x9]
    ADR_PAGE(x11, B_ct_cap_buf)
    ADD_PAGEOFF(x11, B_ct_cap_buf)
    mov     x12, #0
.Lmw_loop:
    cmp     x12, x2
    b.hs    .Lmw_done
    add     x13, x10, x12
    cmp     x13, #4096
    b.hs    .Lmw_done
    ldrb    w14, [x1, x12]
    strb    w14, [x11, x13]
    add     x12, x12, #1
    b       .Lmw_loop
.Lmw_done:
    add     x10, x10, x12
    str     x10, [x9]
    mov     x0, x2
    ret

/* Helper: reset mock capture buffer and init B_ct_io_vt. */
L_ct_reset_mock_io:
    ADR_PAGE(x9, B_ct_cap_len)
    ADD_PAGEOFF(x9, B_ct_cap_len)
    str     xzr, [x9]
    ADR_PAGE(x0, B_ct_io_vt)
    ADD_PAGEOFF(x0, B_ct_io_vt)
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    ADR_PAGE(x1, L_ct_mock_clock)
    ADD_PAGEOFF(x1, L_ct_mock_clock)
    str     x1, [x0, #IO_VT_CLOCK_NS]
    ADR_PAGE(x1, L_ct_mock_write)
    ADD_PAGEOFF(x1, L_ct_mock_write)
    str     x1, [x0, #IO_VT_WRITE]
    ret

/* Helper: check whether needle[0..nlen) occurs in haystack[0..hlen). Returns 1 iff found. */
L_ct_contains:
    cmp     x3, x1
    b.hi    .Lcon_no
    sub     x9, x1, x3
    mov     x10, #0
.Lcon_outer:
    cmp     x10, x9
    b.hi    .Lcon_no
    mov     x11, #0
.Lcon_inner:
    cmp     x11, x3
    b.hs    .Lcon_yes
    add     x12, x10, x11
    ldrb    w13, [x0, x12]
    ldrb    w14, [x2, x11]
    cmp     w13, w14
    b.ne    .Lcon_next
    add     x11, x11, #1
    b       .Lcon_inner
.Lcon_next:
    add     x10, x10, #1
    b       .Lcon_outer
.Lcon_yes:
    mov     x0, #1
    ret
.Lcon_no:
    mov     x0, #0
    ret

/* Helper: connect blocking TCP client to 127.0.0.1:port_host -> fd or -1. */
L_ct_tcp_connect:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..47] = sockaddr_in */
    mov     x19, x0                         /* port_host */
    mov     x0, #MAKO_AF_INET
    mov     x1, #MAKO_SOCK_STREAM
    mov     x2, #0
    bl      SYM(mako_os_socket)
    sxtw    x20, w0
    cmp     x20, #0
    b.lt    .Ltc_fail
    add     x0, sp, #32
    movz    w1, #0x007f
    movk    w1, #0x0100, lsl #16
    mov     x2, x19
    bl      SYM(mako_net_sockaddr_ipv4)
    mov     x0, x20
    add     x1, sp, #32
    mov     x2, #MAKO_SOCKADDR_SIZE
    bl      SYM(mako_os_connect)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Ltc_close
    mov     x0, x20
    b       .Ltc_ret
.Ltc_close:
    mov     x0, x20
    bl      SYM(mako_os_close)
.Ltc_fail:
    movn    x0, #0
.Ltc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: CLI parser (--dev-l1 + flags), config validator, and chain resolver. */
FN_BEGIN mako_test_cli_dispatch_parse_and_validate
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32] = extra_flags */
    ADR_PAGE(x19, B_ct_argv)
    ADD_PAGEOFF(x19, B_ct_argv)
    ADR_PAGE(x20, B_ct_cfg)
    ADD_PAGEOFF(x20, B_ct_cfg)

    /* 1a. `mako --dev-l1 --http-port=9000` -> NODE, chain=900, http=9000, DEV_L1 set. */
    ADR_PAGE(x1, L_ct_prog)
    ADD_PAGEOFF(x1, L_ct_prog)
    ADR_PAGE(x2, L_ct_devl1)
    ADD_PAGEOFF(x2, L_ct_devl1)
    ADR_PAGE(x3, L_ct_hp_9000)
    ADD_PAGEOFF(x3, L_ct_hp_9000)
    stp     x1, x2, [x19, #0]
    str     x3, [x19, #16]
    mov     x0, #3
    mov     x1, x19
    mov     x2, x20
    add     x3, sp, #32
    bl      SYM(mako_node_cli_parse)
    cbnz    x0, .Ltpv_fail
    ldr     x0, [x20, #CLI_CFG_CMD]
    cmp     x0, #CLI_CMD_NODE
    b.ne    .Ltpv_fail
    ldr     x0, [x20, #CLI_CFG_CHAIN_ID]
    cmp     x0, #NODE_DEV_L1_CHAIN_ID
    b.ne    .Ltpv_fail
    ldr     x0, [x20, #CLI_CFG_HTTP_PORT]
    movz    x1, #9000
    cmp     x0, x1
    b.ne    .Ltpv_fail
    ldr     x1, [sp, #32]
    cmp     x1, #NODE_EXT_DEV_L1
    b.ne    .Ltpv_fail
    mov     x0, x20
    bl      SYM(mako_node_validate_cfg)
    cbnz    x0, .Ltpv_fail
    mov     x0, x20
    ldr     x1, [sp, #32]
    bl      SYM(mako_node_resolve_chain_id)
    cmp     x0, #NODE_DEV_L2_CHAIN_ID
    b.ne    .Ltpv_fail

    /* 1b. Unknown chain ID rejected without --dev, accepted with --dev. */
    ADR_PAGE(x2, L_ct_node)
    ADD_PAGEOFF(x2, L_ct_node)
    ADR_PAGE(x3, L_ct_cid_bad)
    ADD_PAGEOFF(x3, L_ct_cid_bad)
    str     x2, [x19, #8]
    str     x3, [x19, #16]
    mov     x0, #3
    mov     x1, x19
    mov     x2, x20
    add     x3, sp, #32
    bl      SYM(mako_node_cli_parse)
    cbnz    x0, .Ltpv_fail
    mov     x0, x20
    ldr     x1, [sp, #32]
    bl      SYM(mako_node_validate_cfg)
    cmn     x0, #1
    b.ne    .Ltpv_fail
    ADR_PAGE(x4, L_ct_dev)
    ADD_PAGEOFF(x4, L_ct_dev)
    str     x4, [x19, #24]
    mov     x0, #4
    mov     x1, x19
    mov     x2, x20
    add     x3, sp, #32
    bl      SYM(mako_node_cli_parse)
    cbnz    x0, .Ltpv_fail
    mov     x0, x20
    ldr     x1, [sp, #32]
    bl      SYM(mako_node_validate_cfg)
    cbnz    x0, .Ltpv_fail

    /* 1c. Port collision (--http-port=9000 --authrpc-port=9000) rejected. */
    ADR_PAGE(x3, L_ct_hp_9000)
    ADD_PAGEOFF(x3, L_ct_hp_9000)
    ADR_PAGE(x4, L_ct_ap_9000)
    ADD_PAGEOFF(x4, L_ct_ap_9000)
    str     x3, [x19, #16]
    str     x4, [x19, #24]
    mov     x0, #4
    mov     x1, x19
    mov     x2, x20
    add     x3, sp, #32
    bl      SYM(mako_node_cli_parse)
    cbnz    x0, .Ltpv_fail
    mov     x0, x20
    ldr     x1, [sp, #32]
    bl      SYM(mako_node_validate_cfg)
    cmn     x0, #1
    b.ne    .Ltpv_fail

    mov     x0, #0
    b       .Ltpv_ret
.Ltpv_fail:
    mov     x0, #1
.Ltpv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_cli_dispatch_parse_and_validate

/* Test 2: End-to-end mako_cli_run for every subcommand + error codes via mock IoVtable. */
FN_BEGIN mako_test_cli_dispatch_all_subcommands
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x19, B_ct_argv)
    ADD_PAGEOFF(x19, B_ct_argv)
    ADR_PAGE(x20, B_ct_io_vt)
    ADD_PAGEOFF(x20, B_ct_io_vt)
    ADR_PAGE(x1, L_ct_prog)
    ADD_PAGEOFF(x1, L_ct_prog)
    str     x1, [x19, #0]

    /* version */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_ver)
    ADD_PAGEOFF(x1, L_ct_ver)
    str     x1, [x19, #8]
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail
    ADR_PAGE(x9, B_ct_cap_len)
    ADD_PAGEOFF(x9, B_ct_cap_len)
    ldr     x9, [x9]
    cmp     x9, #CLI_LEN_VERSION
    b.ne    .Ltas_fail

    /* help (argc=1 default) */
    bl      L_ct_reset_mock_io
    mov     x0, #1
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail
    ADR_PAGE(x9, B_ct_cap_len)
    ADD_PAGEOFF(x9, B_ct_cap_len)
    ldr     x9, [x9]
    cmp     x9, #CLI_LEN_HELP
    b.ne    .Ltas_fail

    /* node */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_node)
    ADD_PAGEOFF(x1, L_ct_node)
    str     x1, [x19, #8]
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail

    /* consensus --sequencer */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_cons)
    ADD_PAGEOFF(x1, L_ct_cons)
    ADR_PAGE(x2, L_ct_seq)
    ADD_PAGEOFF(x2, L_ct_seq)
    stp     x1, x2, [x19, #8]
    mov     x0, #3
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail

    /* batcher --chain-id=84532 */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_batch)
    ADD_PAGEOFF(x1, L_ct_batch)
    ADR_PAGE(x2, L_ct_cid_sep)
    ADD_PAGEOFF(x2, L_ct_cid_sep)
    stp     x1, x2, [x19, #8]
    mov     x0, #3
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail

    /* proof */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_proof)
    ADD_PAGEOFF(x1, L_ct_proof)
    str     x1, [x19, #8]
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail

    /* replay */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_replay)
    ADD_PAGEOFF(x1, L_ct_replay)
    str     x1, [x19, #8]
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail

    /* --dev-l1 */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_devl1)
    ADD_PAGEOFF(x1, L_ct_devl1)
    str     x1, [x19, #8]
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cbnz    x0, .Ltas_fail

    /* bogus subcommand -> exit 1 */
    bl      L_ct_reset_mock_io
    ADR_PAGE(x1, L_ct_bogus)
    ADD_PAGEOFF(x1, L_ct_bogus)
    str     x1, [x19, #8]
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_cli_run)
    cmp     x0, #1
    b.ne    .Ltas_fail

    mov     x0, #0
    b       .Ltas_ret
.Ltas_fail:
    mov     x0, #1
.Ltas_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_cli_dispatch_all_subcommands

/* Test 3: Live TCP/kqueue loopback serving BOTH eth_chainId AND engine_exchangeCapabilities. */
FN_BEGIN mako_test_cli_live_tcp_http_and_engine
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movn    x22, #0                         /* cfd = -1 */
    ADR_PAGE(x19, B_ct_nrun)
    ADD_PAGEOFF(x19, B_ct_nrun)
    mov     x0, x19
    mov     x1, #NRUN_SIZE
    bl      SYM(mako_bytes_zero)
    movn    x8, #0
    stp     x8, x8, [x19, #NRUN_HTTP_FD]
    str     x8, [x19, #NRUN_KQ_FD]

    /* 1. Boot EL RPC server in static arena for Base mainnet (8453). */
    bl      SYM(mako_node_get_arena)
    mov     x20, x0
    movz    x0, #NODE_MAINNET_CHAIN_ID
    bl      SYM(mako_genesis_by_chain_id)
    mov     x21, x0
    mov     x0, x20
    movz    x1, #NODE_MAINNET_CHAIN_ID
    mov     x2, x21
    bl      SYM(mako_node_boot_el)
    cbnz    x0, .Ltl_fail

    /* 2. Use the real Engine API V3/V4 server booted by mako_node_boot_el. */
    movz    x9, #(CAR_ENG_SRV & 0xffff)
    movk    x9, #((CAR_ENG_SRV >> 16) & 0xffff), lsl #16
    add     x23, x20, x9

    /* 3. Wire MakoNodeRunCtx buffers, servers, and mock IoVtable. */
    bl      L_ct_reset_mock_io
    add     x1, x20, #CAR_RPC_SRV
    stp     x1, x23, [x19, #NRUN_RPC_SRV]
    ADR_PAGE(x1, B_ct_io_vt)
    ADD_PAGEOFF(x1, B_ct_io_vt)
    str     x1, [x19, #NRUN_IO_VT]
    ADR_PAGE(x1, B_ct_rx)
    ADD_PAGEOFF(x1, B_ct_rx)
    mov     x2, #4096
    stp     x1, x2, [x19, #NRUN_RX_BUF]
    ADR_PAGE(x1, B_ct_tx)
    ADD_PAGEOFF(x1, B_ct_tx)
    stp     x1, x2, [x19, #NRUN_TX_BUF]
    ADR_PAGE(x1, B_ct_tmp)
    ADD_PAGEOFF(x1, B_ct_tmp)
    stp     x1, x2, [x19, #NRUN_TMP_BUF]

    /* 4. Bind both HTTP and AuthRPC on ephemeral ports (0, 0). */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_node_server_bind)
    cbnz    x0, .Ltl_fail

    /* 5. Live TCP client -> HTTP port: send eth_chainId, poll 1 tick, assert "0x2105". */
    ldr     x0, [x19, #NRUN_HTTP_PORT]
    bl      L_ct_tcp_connect
    cmp     x0, #0
    b.lt    .Ltl_fail
    mov     x22, x0
    ADR_PAGE(x1, SYM(mako_cli_s_probe_http))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_probe_http))
    mov     x2, #CLI_LEN_PROBE_HTTP
    bl      SYM(mako_os_write)
    cmp     x0, #CLI_LEN_PROBE_HTTP
    b.ne    .Ltl_fail
    mov     x0, x19
    mov     x1, #1
    mov     x2, #200
    bl      SYM(mako_node_run_loop)
    cbnz    x0, .Ltl_fail
    mov     x0, x22
    ADR_PAGE(x1, B_ct_resp)
    ADD_PAGEOFF(x1, B_ct_resp)
    mov     x2, #4096
    bl      SYM(mako_os_read)
    cmp     x0, #20
    b.lt    .Ltl_fail
    mov     x1, x0
    ADR_PAGE(x0, B_ct_resp)
    ADD_PAGEOFF(x0, B_ct_resp)
    ADR_PAGE(x2, L_ct_expect_cid)
    ADD_PAGEOFF(x2, L_ct_expect_cid)
    mov     x3, #6
    bl      L_ct_contains
    cbz     x0, .Ltl_fail
    mov     x0, x22
    bl      SYM(mako_os_close)
    movn    x22, #0

    /* 6. Live TCP client -> AuthRPC port: send engine_exchangeCapabilities, poll 1 tick. */
    ldr     x0, [x19, #NRUN_AUTH_PORT]
    bl      L_ct_tcp_connect
    cmp     x0, #0
    b.lt    .Ltl_fail
    mov     x22, x0
    ADR_PAGE(x1, L_ct_eng_http)
    ADD_PAGEOFF(x1, L_ct_eng_http)
    mov     x2, #133
    bl      SYM(mako_os_write)
    cmp     x0, #133
    b.ne    .Ltl_fail
    mov     x0, x19
    mov     x1, #1
    mov     x2, #200
    bl      SYM(mako_node_run_loop)
    cbnz    x0, .Ltl_fail
    mov     x0, x22
    ADR_PAGE(x1, B_ct_resp)
    ADD_PAGEOFF(x1, B_ct_resp)
    mov     x2, #4096
    bl      SYM(mako_os_read)
    cmp     x0, #40
    b.lt    .Ltl_fail
    mov     x1, x0
    ADR_PAGE(x0, B_ct_resp)
    ADD_PAGEOFF(x0, B_ct_resp)
    ADR_PAGE(x2, L_ct_expect_cap)
    ADD_PAGEOFF(x2, L_ct_expect_cap)
    mov     x3, #26
    bl      L_ct_contains
    cbz     x0, .Ltl_fail
    mov     x0, x22
    bl      SYM(mako_os_close)
    movn    x22, #0

    /* 6b. Live TCP client -> HTTP port: eth_call SHA-256 precompile via wired full EVM bridge. */
    ldr     x0, [x19, #NRUN_HTTP_PORT]
    bl      L_ct_tcp_connect
    cmp     x0, #0
    b.lt    .Ltl_fail
    mov     x22, x0
    ADR_PAGE(x1, L_ct_call_http)
    ADD_PAGEOFF(x1, L_ct_call_http)
    mov     x2, #185
    bl      SYM(mako_os_write)
    cmp     x0, #185
    b.ne    .Ltl_fail
    mov     x0, x19
    mov     x1, #1
    mov     x2, #200
    bl      SYM(mako_node_run_loop)
    cbnz    x0, .Ltl_fail
    mov     x0, x22
    ADR_PAGE(x1, B_ct_resp)
    ADD_PAGEOFF(x1, B_ct_resp)
    mov     x2, #4096
    bl      SYM(mako_os_read)
    cmp     x0, #80
    b.lt    .Ltl_fail
    mov     x1, x0
    ADR_PAGE(x0, B_ct_resp)
    ADD_PAGEOFF(x0, B_ct_resp)
    ADR_PAGE(x2, L_ct_expect_sha2)
    ADD_PAGEOFF(x2, L_ct_expect_sha2)
    mov     x3, #64
    bl      L_ct_contains
    cbz     x0, .Ltl_fail
    mov     x0, x22
    bl      SYM(mako_os_close)
    movn    x22, #0

    /* 6c. Live TCP AuthRPC: engine_forkchoiceUpdatedV3 builds Block 1 with 1 deposit tx. */
    ldr     x0, [x19, #NRUN_AUTH_PORT]
    bl      L_ct_tcp_connect
    cmp     x0, #0
    b.lt    .Ltl_fail
    mov     x22, x0
    ADR_PAGE(x1, L_ct_fcu_http)
    ADD_PAGEOFF(x1, L_ct_fcu_http)
    mov     x2, #919
    bl      SYM(mako_os_write)
    cmp     x0, #919
    b.ne    .Ltl_fail
    mov     x0, x19
    mov     x1, #1
    mov     x2, #200
    bl      SYM(mako_node_run_loop)
    cbnz    x0, .Ltl_fail
    mov     x0, x22
    ADR_PAGE(x1, B_ct_resp)
    ADD_PAGEOFF(x1, B_ct_resp)
    mov     x2, #4096
    bl      SYM(mako_os_read)
    cmp     x0, #40
    b.lt    .Ltl_fail
    mov     x24, x0                         /* resp len */
    ADR_PAGE(x0, B_ct_resp)
    ADD_PAGEOFF(x0, B_ct_resp)
    mov     x1, x24
    ADR_PAGE(x2, L_ct_expect_val)
    ADD_PAGEOFF(x2, L_ct_expect_val)
    mov     x3, #7
    bl      L_ct_contains
    cbz     x0, .Ltl_fail
    /* Locate "\"payloadId\":\"0x03" in B_ct_resp and patch 18-byte pid into B_ct_gp_req+122. */
    ADR_PAGE(x0, B_ct_gp_req)
    ADD_PAGEOFF(x0, B_ct_gp_req)
    ADR_PAGE(x1, L_ct_gp_http)
    ADD_PAGEOFF(x1, L_ct_gp_http)
    mov     x2, #143
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x9, B_ct_resp)
    ADD_PAGEOFF(x9, B_ct_resp)
    ADR_PAGE(x10, L_ct_expect_pid)
    ADD_PAGEOFF(x10, L_ct_expect_pid)
    mov     x11, #0
.Ltl_find_pid:
    add     x12, x11, #31
    cmp     x12, x24
    b.hi    .Ltl_fail
    mov     x13, #0
.Ltl_fp_cmp:
    cmp     x13, #17
    b.hs    .Ltl_fp_hit
    add     x14, x11, x13
    ldrb    w15, [x9, x14]
    ldrb    w16, [x10, x13]
    cmp     w15, w16
    b.ne    .Ltl_fp_next
    add     x13, x13, #1
    b       .Ltl_fp_cmp
.Ltl_fp_next:
    add     x11, x11, #1
    b       .Ltl_find_pid
.Ltl_fp_hit:
    /* Copy 18-byte "0x03..." from B_ct_resp + x11 + 13 to B_ct_gp_req + 122. */
    ADR_PAGE(x0, B_ct_gp_req)
    ADD_PAGEOFF(x0, B_ct_gp_req)
    add     x0, x0, #122
    add     x1, x9, x11
    add     x1, x1, #13
    mov     x2, #18
    bl      SYM(mako_bytes_copy)
    mov     x0, x22
    bl      SYM(mako_os_close)
    movn    x22, #0

    /* 6d. Live TCP AuthRPC: engine_getPayloadV4 fetches the built Block 1 payload. */
    ldr     x0, [x19, #NRUN_AUTH_PORT]
    bl      L_ct_tcp_connect
    cmp     x0, #0
    b.lt    .Ltl_fail
    mov     x22, x0
    ADR_PAGE(x1, B_ct_gp_req)
    ADD_PAGEOFF(x1, B_ct_gp_req)
    mov     x2, #143
    bl      SYM(mako_os_write)
    cmp     x0, #143
    b.ne    .Ltl_fail
    mov     x0, x19
    mov     x1, #1
    mov     x2, #200
    bl      SYM(mako_node_run_loop)
    cbnz    x0, .Ltl_fail
    mov     x0, x22
    ADR_PAGE(x1, B_ct_resp)
    ADD_PAGEOFF(x1, B_ct_resp)
    mov     x2, #4096
    bl      SYM(mako_os_read)
    cmp     x0, #100
    b.lt    .Ltl_fail
    mov     x24, x0
    ADR_PAGE(x0, B_ct_resp)
    ADD_PAGEOFF(x0, B_ct_resp)
    mov     x1, x24
    ADR_PAGE(x2, L_ct_expect_bn1)
    ADD_PAGEOFF(x2, L_ct_expect_bn1)
    mov     x3, #19
    bl      L_ct_contains
    cbz     x0, .Ltl_fail
    ADR_PAGE(x0, B_ct_resp)
    ADD_PAGEOFF(x0, B_ct_resp)
    mov     x1, x24
    ADR_PAGE(x2, L_ct_expect_wr)
    ADD_PAGEOFF(x2, L_ct_expect_wr)
    mov     x3, #21
    bl      L_ct_contains
    cbz     x0, .Ltl_fail
    mov     x0, x22
    bl      SYM(mako_os_close)
    movn    x22, #0

    /* 7. Verify request counters == (2, 3). */
    ldp     x1, x2, [x19, #NRUN_HTTP_REQS]
    cmp     x1, #2
    b.ne    .Ltl_fail
    cmp     x2, #3
    b.ne    .Ltl_fail

    mov     x0, x19
    bl      SYM(mako_node_server_close)
    mov     x0, #0
    b       .Ltl_ret
.Ltl_fail:
    cmp     x22, #0
    b.lt    .Ltl_skip_c
    mov     x0, x22
    bl      SYM(mako_os_close)
.Ltl_skip_c:
    mov     x0, x19
    bl      SYM(mako_node_server_close)
    mov     x0, #1
.Ltl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_cli_live_tcp_http_and_engine

/* Test 4: Deterministic PRNG fuzzing (256 iterations) of validate_cfg & resolve_chain_id. */
FN_BEGIN mako_test_cli_dispatch_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_PAGE(x19, B_ct_prng)
    ADD_PAGEOFF(x19, B_ct_prng)
    ADR_PAGE(x20, B_ct_cfg)
    ADD_PAGEOFF(x20, B_ct_cfg)
    mov     x0, x19
    movz    x1, #0xc115
    bl      SYM(mako_prng_seed)
    mov     x21, #0
.Ltf_loop:
    cmp     x21, #256
    b.hs    .Ltf_ok
    mov     x0, x20
    bl      SYM(mako_cli_config_default)
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x22, x0, #15                    /* random cmd 0..15 */
    str     x22, [x20, #CLI_CFG_CMD]
    lsr     x1, x0, #4
    and     x1, x1, #7                      /* random log_level 0..7 */
    str     x1, [x20, #CLI_CFG_LOG_LEVEL]
    lsr     x2, x0, #8
    and     x2, x2, #1                      /* random extra_flags 0..1 */
    mov     x0, x20
    mov     x1, x2
    bl      SYM(mako_node_validate_cfg)
    /* Must return 0 or MAKO_ERR_INVALID (-1); cmd==0 or cmd>7 must fail. */
    cbz     x0, .Ltf_chk_valid
    cmn     x0, #1
    b.ne    .Ltf_fail
    b       .Ltf_chk_res
.Ltf_chk_valid:
    cbz     x22, .Ltf_fail
    cmp     x22, #CLI_CMD_HELP
    b.hi    .Ltf_fail
.Ltf_chk_res:
    /* resolve_chain_id must always return a chain ID recognized by mako_genesis_by_chain_id. */
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_node_resolve_chain_id)
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Ltf_fail
    add     x21, x21, #1
    b       .Ltf_loop
.Ltf_ok:
    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail:
    mov     x0, #1
.Ltf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_cli_dispatch_fuzz
