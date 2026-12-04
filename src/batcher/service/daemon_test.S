/* Native AArch64 tests for pure-AArch64 BatcherDaemon:
 *   1. Init validation & deterministic IoVtable HTTP server (/healthz, /readyz, /metrics, admin)
 *   2. Outbound JSON-RPC 2.0 HTTP/1.1 transport (L1 head, blob fee, nonce, batcherHash,
 *      optimism_syncStatus, miner_setMaxDASize, receipt, EIP-1559 + EIP-4844 sign+send, err)
 *   3. Live OS Darwin/Linux kqueue + non-blocking TCP loopback HTTP server & run_loop */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/io/io_defs.inc"
#include "../../utilities/net/net_defs.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../utilities/health/health_defs.inc"
#include "../channel/channel.inc"
#include "../encoder/manager.inc"
#include "../encoder/lease_shadow.inc"
#include "../encoder/pipeline.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "../submit/tx_encode.inc"
#include "../driver/driver.inc"
#include "../metrics/metrics.inc"
#include "../source/source.inc"
#include "service.inc"
#include "runtime.inc"
#include "rpc_wire.inc"
#include "daemon.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

/* Mock IoVtable context layout (64 bytes):
 *   +0:  u64 now_ns
 *   +8:  const u8 *next_rx_ptr
 *   +16: u64 next_rx_len
 *   +24: u64 send_count
 *   +32: u64 last_handle
 *   +40: u64 last_tx_len
 *   +48: u8  *tx_capture_buf
 *   +56: i64 fail_recv (if != 0, return fail_recv) */
#define MIO_NOW_NS      0
#define MIO_RX_PTR      8
#define MIO_RX_LEN      16
#define MIO_SEND_CNT    24
#define MIO_LAST_HDL    32
#define MIO_LAST_TX_LEN 40
#define MIO_TX_CAP_BUF  48
#define MIO_FAIL_RECV   56
#define MIO_SIZE        64

SECTION_BSS
.p2align 4
L_bdt_ctx:      .space BDAE_SIZE
L_bdt_init:     .space BDI_SIZE
L_bdt_srv:      .space BSRV_SIZE
L_bdt_wiring:   .space BSW_SIZE
L_bdt_cfg:      .space BCFG_SIZE
L_bdt_drv:      .space DRV_SIZE
L_bdt_cm:       .space CM_TOTAL_SIZE
L_bdt_cm_cfg:   .space CM_CFG_SIZE
L_bdt_cm_raw:   .space 8 * 1024
L_bdt_cm_comp:  .space 8 * 1024
L_bdt_sub:      .space SUB_SIZE
L_bdt_iovt:     .space 64
L_bdt_mctx:     .space MIO_SIZE
L_bdt_thr:      .space THR_CFG_SIZE
L_bdt_bfp:      .space 32
L_bdt_fbuf:     .space 512
L_bdt_params:   .space 24
L_bdt_met:      .space BMET_SIZE
L_bdt_l2src:    .space BSRC_L2_SIZE
L_bdt_l1src:    .space BSRC_L1_SIZE
L_bdt_dsrc:     .space BSRC_DS_SIZE
L_bdt_btp:      .space BTP_SIZE
L_bdt_brn:      .space BRN_SIZE
L_bdt_seq:      .space BSEQ_SIZE
L_bdt_syscfg:   .space BSYC_SIZE
L_bdt_parity:   .space PMON_SIZE
L_bdt_health:   .space HEALTH_STATE_SIZE
L_bdt_pipe:     .space BPIPE_SIZE
L_bdt_pipe_cfg: .space BPIPCFG_SIZE
L_bdt_ledger:   .space BLEA_SIZE
L_bdt_shadow:   .space BSHD_SIZE
L_bdt_actions:  .space BTICK_SIZE
L_bdt_snap:     .space BSRC_SNAP_SIZE
L_bdt_blk:      .space BSRC_BLK_SIZE
L_bdt_rcpt:     .space BWIRE_RCPT_SIZE
L_bdt_txp:      .space BTXE_SIZE
L_bdt_tx_hash:  .space 32
L_bdt_raw_tx:   .space 4096
L_bdt_rx:       .space 8192
L_bdt_tx:       .space 8192
L_bdt_scratch:  .space 8192
L_bdt_capture:  .space 8192
L_bdt_cli_rx:   .space 4096

SECTION_RODATA
.p2align 3
L_bdt_host:     .ascii "127.0.0.1:18545"
.equ L_bdt_host_len, . - L_bdt_host

L_bdt_signer:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05

L_bdt_syscfg_addr:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0x00,0x01,0x02,0x03,0x04
    .byte 0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e

L_bdt_privkey:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07

L_bdt_k32:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2a

L_bdt_vhash:
    .byte 0x01,0xde,0xad,0xbe,0xef,0x11,0x22,0x33
    .byte 0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb
    .byte 0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04
    .byte 0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c

L_bdt_txdata:
    .byte 0x00,0xca,0xfe,0xba,0xbe,0x01,0x02,0x03

L_bdt_req_healthz:
    .ascii "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bdt_req_healthz_len, . - L_bdt_req_healthz

L_bdt_req_readyz:
    .ascii "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bdt_req_readyz_len, . - L_bdt_req_readyz

L_bdt_req_metrics:
    .ascii "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bdt_req_metrics_len, . - L_bdt_req_metrics

L_bdt_req_stop:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 53\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"admin_stopBatcher\"}"
.equ L_bdt_req_stop_len, . - L_bdt_req_stop

L_bdt_req_start:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 54\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"admin_startBatcher\"}"
.equ L_bdt_req_start_len, . - L_bdt_req_start

L_bdt_req_flush:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 66\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"admin_flushBatcher\",\"params\":[]}"
.equ L_bdt_req_flush_len, . - L_bdt_req_flush

L_bdt_http_200:
    .ascii "HTTP/1.1 200 OK"
.equ L_bdt_http_200_len, . - L_bdt_http_200

L_bdt_pat_prom:
    .ascii "batcher_pending_blocks"
.equ L_bdt_pat_prom_len, . - L_bdt_pat_prom

L_bdt_pat_id7:
    .ascii "\"id\":7"
.equ L_bdt_pat_id7_len, . - L_bdt_pat_id7

L_bdt_resp_l1_head:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x64\"}"
.equ L_bdt_resp_l1_head_len, . - L_bdt_resp_l1_head

L_bdt_resp_blob_fee:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 46\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":\"0x3b9aca00\"}"
.equ L_bdt_resp_blob_fee_len, . - L_bdt_resp_blob_fee

L_bdt_resp_nonce:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 39\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":\"0x7\"}"
.equ L_bdt_resp_nonce_len, . - L_bdt_resp_nonce

L_bdt_resp_bhash_ok:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 102\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":\"0x000000000000000000000000"
    .ascii "112233445566778899aabbccddeeff0102030405\"}"
.equ L_bdt_resp_bhash_ok_len, . - L_bdt_resp_bhash_ok

L_bdt_resp_bhash_rot:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 102\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":\"0x000000000000000000000000"
    .ascii "9999999999999999999999999999999999999999\"}"
.equ L_bdt_resp_bhash_rot_len, . - L_bdt_resp_bhash_rot

L_bdt_resp_sync:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 392\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
    .ascii "\"current_l1\":{\"hash\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000064"
    .ascii "\",\"number\":100,\"timestamp\":2000},"
    .ascii "\"safe_l2\":{\"hash\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000014"
    .ascii "\",\"number\":20,\"timestamp\":2000},"
    .ascii "\"unsafe_l2\":{\"hash\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000016"
    .ascii "\",\"number\":22,\"timestamp\":2000}}}"
.equ L_bdt_resp_sync_len, . - L_bdt_resp_sync

L_bdt_resp_thr_ok:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":true}"
.equ L_bdt_resp_thr_ok_len, . - L_bdt_resp_thr_ok

L_bdt_resp_rcpt_ok:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 307\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{"
    .ascii "\"status\":\"0x1\",\"blockNumber\":\"0x65\",\"transactionIndex\":\"0x0\","
    .ascii "\"gasUsed\":\"0x5208\",\"blobGasUsed\":\"0x20000\","
    .ascii "\"transactionHash\":\"0x"
    .ascii "aa000000000000000000000000000000000000000000000000000000000000bb\","
    .ascii "\"blockHash\":\"0x"
    .ascii "ee000000000000000000000000000000000000000000000000000000000000ff\"}}"
.equ L_bdt_resp_rcpt_ok_len, . - L_bdt_resp_rcpt_ok

L_bdt_resp_rcpt_null:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":null}"
.equ L_bdt_resp_rcpt_null_len, . - L_bdt_resp_rcpt_null

L_bdt_resp_txhash:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 102\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":\"0x"
    .ascii "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\"}"
.equ L_bdt_resp_txhash_len, . - L_bdt_resp_txhash

L_bdt_resp_500:
    .ascii "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr"
.equ L_bdt_resp_500_len, . - L_bdt_resp_500

.text

/* Mock IoVtable callbacks. */
.p2align 2
L_bdt_clock:
    ldr     x0, [x0, #MIO_NOW_NS]
    ret

.p2align 2
L_bdt_net_send:
    /* (ctx=x0, handle=x1, buf=x2, len=x3) -> len */
    ldr     x4, [x0, #MIO_SEND_CNT]
    add     x4, x4, #1
    str     x4, [x0, #MIO_SEND_CNT]
    str     x1, [x0, #MIO_LAST_HDL]
    str     x3, [x0, #MIO_LAST_TX_LEN]
    ldr     x5, [x0, #MIO_TX_CAP_BUF]
    cbz     x5, .Lbns_done
    mov     x6, #8192
    cmp     x3, x6
    csel    x6, x3, x6, ls
    mov     x7, #0
.Lbns_cp:
    cmp     x7, x6
    b.hs    .Lbns_done
    ldrb    w8, [x2, x7]
    strb    w8, [x5, x7]
    add     x7, x7, #1
    b       .Lbns_cp
.Lbns_done:
    mov     x0, x3
    ret

.p2align 2
L_bdt_net_recv:
    /* (ctx=x0, handle=x1, buf=x2, cap=x3) -> nread or err */
    ldr     x4, [x0, #MIO_FAIL_RECV]
    cbnz    x4, .Lbnr_fail
    ldr     x5, [x0, #MIO_RX_PTR]
    ldr     x6, [x0, #MIO_RX_LEN]
    cmp     x6, x3
    csel    x6, x3, x6, hi
    mov     x7, #0
.Lbnr_cp:
    cmp     x7, x6
    b.hs    .Lbnr_ok
    ldrb    w8, [x5, x7]
    strb    w8, [x2, x7]
    add     x7, x7, #1
    b       .Lbnr_cp
.Lbnr_ok:
    mov     x0, x6
    ret
.Lbnr_fail:
    mov     x0, x4
    ret

/* Helper: substring search pat[0..plen-1] inside buf[0..blen-1] -> 1 | 0. */
.p2align 2
L_bdt_contains:
    cmp     x3, x1
    b.hi    .Lbdc_no
    sub     x4, x1, x3
    mov     x5, #0
.Lbdc_o:
    cmp     x5, x4
    b.hi    .Lbdc_no
    mov     x6, #0
.Lbdc_i:
    cmp     x6, x3
    b.hs    .Lbdc_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Lbdc_nxt
    add     x6, x6, #1
    b       .Lbdc_i
.Lbdc_nxt:
    add     x5, x5, #1
    b       .Lbdc_o
.Lbdc_yes:
    mov     x0, #1
    ret
.Lbdc_no:
    mov     x0, #0
    ret

/* Helper: set mock rx buffer (x0=ptr, x1=len). */
.p2align 2
L_bdt_set_rx:
    LOAD_ADDR x2, L_bdt_mctx
    str     x0, [x2, #MIO_RX_PTR]
    str     x1, [x2, #MIO_RX_LEN]
    str     xzr, [x2, #MIO_FAIL_RECV]
    ret

/* Helper: wire BatcherServiceState, BatchPipelineState, IoVtable, & BatcherDaemonCtx. */
.p2align 2
L_bdt_setup_all:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* BatcherConfig */
    LOAD_ADDR x0, L_bdt_cfg
    bl      SYM(mako_bcfg_default)
    LOAD_ADDR x0, L_bdt_cfg
    ldr     x1, [x0, #BCFG_FLAGS]
    orr     x1, x1, #BCFG_FLAG_ADMIN_ADDR
    orr     x1, x1, #BCFG_FLAG_METRICS
    str     x1, [x0, #BCFG_FLAGS]
    /* ChannelManager */
    LOAD_ADDR x0, L_bdt_cm_cfg
    mov     x1, #200
    str     x1, [x0, #CM_CFG_TARGET_FRAME]
    mov     x1, #600
    str     x1, [x0, #CM_CFG_MAX_RLP]
    mov     x1, #300
    str     x1, [x0, #CM_CFG_SOFT_TARGET]
    mov     x1, #10
    str     x1, [x0, #CM_CFG_MAX_DUR]
    mov     x1, #2
    str     x1, [x0, #CM_CFG_MARGIN]
    mov     x1, #CH_FLAG_BROTLI
    str     x1, [x0, #CM_CFG_FLAGS]
    movz    x1, #0x4242
    str     x1, [x0, #CM_CFG_PRNG_SEED]
    mov     x1, #1024
    str     x1, [x0, #CM_CFG_SLOT_RAW_CAP]
    str     x1, [x0, #CM_CFG_SLOT_COMP_CAP]
    LOAD_ADDR x0, L_bdt_cm
    LOAD_ADDR x1, L_bdt_cm_cfg
    LOAD_ADDR x2, L_bdt_cm_raw
    LOAD_ADDR x3, L_bdt_cm_comp
    bl      SYM(mako_cm_init)
    cbnz    x0, .Lbds_fail
    /* Mock IoVtable */
    LOAD_ADDR x19, L_bdt_mctx
    mov     x0, x19
    mov     x1, #MIO_SIZE
    bl      SYM(mako_batcher_memzero)
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16        /* 1_000_000_000 ns = 1000 ms */
    str     x0, [x19, #MIO_NOW_NS]
    LOAD_ADDR x0, L_bdt_capture
    str     x0, [x19, #MIO_TX_CAP_BUF]
    LOAD_ADDR x20, L_bdt_iovt
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    str     x19, [x20, #IO_VT_CTX]
    LOAD_ADDR x0, L_bdt_clock
    str     x0, [x20, #IO_VT_CLOCK_NS]
    LOAD_ADDR x0, L_bdt_net_send
    str     x0, [x20, #IO_VT_NET_SEND]
    LOAD_ADDR x0, L_bdt_net_recv
    str     x0, [x20, #IO_VT_NET_RECV]
    /* BatcherSubmitter */
    LOAD_ADDR x0, L_bdt_sub
    mov     x1, x20
    mov     x2, #1
    mov     x3, #8
    mov     x4, #500
    mov     x5, #1000
    mov     x6, #10
    mov     x7, #50000
    bl      SYM(mako_submit_init)
    cbnz    x0, .Lbds_fail
    /* Throttle + BlobFeePolicy */
    LOAD_ADDR x0, L_bdt_thr
    mov     x1, #150
    str     x1, [x0, #THR_START_BYTES]
    mov     x1, #500
    str     x1, [x0, #THR_FULL_BYTES]
    movz    x1, #THR_Q15_ONE
    str     x1, [x0, #THR_MAX_INTENSITY]
    mov     x1, #1000
    str     x1, [x0, #THR_BLOCK_LOWER]
    mov     x1, #4000
    str     x1, [x0, #THR_BLOCK_UPPER]
    mov     x1, #100
    str     x1, [x0, #THR_TX_LOWER]
    mov     x1, #400
    str     x1, [x0, #THR_TX_UPPER]
    mov     x1, #THR_STRAT_LINEAR
    str     x1, [x0, #THR_STRATEGY]
    LOAD_ADDR x0, L_bdt_bfp
    mov     x1, #100
    mov     x2, #10000
    mov     x3, #90
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Lbds_fail
    /* BatchDriver */
    LOAD_ADDR x4, L_bdt_params
    mov     x0, #50
    str     x0, [x4, #0]
    mov     x0, #10
    str     x0, [x4, #8]
    str     xzr, [x4, #16]
    LOAD_ADDR x0, L_bdt_drv
    LOAD_ADDR x1, L_bdt_cm
    LOAD_ADDR x2, L_bdt_sub
    LOAD_ADDR x3, L_bdt_thr
    LOAD_ADDR x4, L_bdt_bfp
    LOAD_ADDR x5, L_bdt_fbuf
    mov     x6, #512
    LOAD_ADDR x7, L_bdt_params
    bl      SYM(mako_drv_init)
    cbnz    x0, .Lbds_fail
    /* Metrics + Sources */
    LOAD_ADDR x0, L_bdt_met
    bl      SYM(mako_bmet_init)
    LOAD_ADDR x0, L_bdt_blk
    mov     x1, #BSRC_BLK_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bdt_blk
    mov     x1, #10
    str     x1, [x0, #BSRC_BLK_NUM]
    mov     x1, #1000
    str     x1, [x0, #BSRC_BLK_TS]
    LOAD_ADDR x0, L_bdt_l2src
    LOAD_ADDR x1, L_bdt_blk
    mov     x2, #200
    mov     x3, #1000
    bl      SYM(mako_bsrc_l2_init)
    LOAD_ADDR x0, L_bdt_l1src
    mov     x1, #0
    mov     x2, #1000
    mov     x3, #1000
    bl      SYM(mako_bsrc_l1_init)
    LOAD_ADDR x0, L_bdt_snap
    mov     x1, #BSRC_SNAP_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bdt_snap
    mov     x1, #10
    str     x1, [x0, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    mov     x1, #50
    str     x1, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    LOAD_ADDR x0, L_bdt_dsrc
    LOAD_ADDR x1, L_bdt_snap
    mov     x2, #200
    mov     x3, #1000
    bl      SYM(mako_bsrc_ds_init)
    LOAD_ADDR x0, L_bdt_btp
    mov     x1, #0
    mov     x2, #0
    mov     x3, #1000
    mov     x4, #1000
    bl      SYM(mako_btp_init)
    LOAD_ADDR x0, L_bdt_brn
    mov     x1, #0
    bl      SYM(mako_brn_init)
    LOAD_ADDR x0, L_bdt_seq
    mov     x1, #1
    bl      SYM(mako_bseq_init)
    LOAD_ADDR x0, L_bdt_syscfg
    LOAD_ADDR x1, L_bdt_signer
    movz    x2, #0x1c9, lsl #16
    movk    x2, #0xc380
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bsyc_init)
    LOAD_ADDR x0, L_bdt_syscfg
    mov     x1, #1
    str     x1, [x0, #BSYC_AUTH_OK]
    LOAD_ADDR x0, L_bdt_parity
    mov     x1, #11
    mov     x2, #10
    bl      SYM(mako_bpar_init)
    /* BatchPipelineState */
    LOAD_ADDR x0, L_bdt_ledger
    bl      SYM(mako_blease_init)
    LOAD_ADDR x0, L_bdt_shadow
    movz    x1, #0xd4c0
    movk    x1, #1, lsl #16             /* 120000 target out */
    movz    x2, #BSHD_DEFAULT_RATIO
    bl      SYM(mako_bshd_init)
    LOAD_ADDR x0, L_bdt_pipe_cfg
    mov     x1, #BPIPCFG_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bdt_pipe_cfg
    mov     x1, #BPIPE_DA_BLOB
    str     x1, [x0, #BPIPCFG_DA_TYPE]
    mov     x1, #6
    str     x1, [x0, #BPIPCFG_MAX_BLOBS]
    mov     x1, #25
    str     x1, [x0, #BPIPCFG_MAX_CHAN_DUR]
    mov     x1, #10
    str     x1, [x0, #BPIPCFG_CONF_TIMEOUT]
    movz    x1, #0x86a0
    movk    x1, #1, lsl #16             /* 100000 */
    str     x1, [x0, #BPIPCFG_MAX_RLP]
    movz    x1, #0xc350                 /* 50000 */
    str     x1, [x0, #BPIPCFG_SOFT_TARGET]
    movz    x1, #0xd4c0
    movk    x1, #1, lsl #16             /* 120000 */
    str     x1, [x0, #BPIPCFG_TARGET_FRAME]
    LOAD_ADDR x1, L_bdt_ledger
    str     x1, [x0, #BPIPCFG_LEDGER_PTR]
    LOAD_ADDR x1, L_bdt_shadow
    str     x1, [x0, #BPIPCFG_SHADOW_PTR]
    LOAD_ADDR x1, L_bdt_met
    str     x1, [x0, #BPIPCFG_METRICS_PTR]
    LOAD_ADDR x0, L_bdt_pipe
    LOAD_ADDR x1, L_bdt_pipe_cfg
    bl      SYM(mako_bpipe_init)
    cbnz    x0, .Lbds_fail
    /* BatcherServiceWiring + BatcherServiceState */
    LOAD_ADDR x0, L_bdt_wiring
    LOAD_ADDR x1, L_bdt_cfg
    str     x1, [x0, #BSW_CFG_PTR]
    LOAD_ADDR x1, L_bdt_drv
    str     x1, [x0, #BSW_DRV_PTR]
    LOAD_ADDR x1, L_bdt_met
    str     x1, [x0, #BSW_MET_PTR]
    LOAD_ADDR x1, L_bdt_l2src
    str     x1, [x0, #BSW_L2SRC_PTR]
    LOAD_ADDR x1, L_bdt_l1src
    str     x1, [x0, #BSW_L1SRC_PTR]
    LOAD_ADDR x1, L_bdt_dsrc
    str     x1, [x0, #BSW_DSRC_PTR]
    LOAD_ADDR x1, L_bdt_btp
    str     x1, [x0, #BSW_BTP_PTR]
    LOAD_ADDR x1, L_bdt_brn
    str     x1, [x0, #BSW_BRN_PTR]
    LOAD_ADDR x1, L_bdt_seq
    str     x1, [x0, #BSW_SEQ_PTR]
    LOAD_ADDR x1, L_bdt_syscfg
    str     x1, [x0, #BSW_SYSCFG_PTR]
    LOAD_ADDR x1, L_bdt_parity
    str     x1, [x0, #BSW_PARITY_PTR]
    LOAD_ADDR x1, L_bdt_health
    str     x1, [x0, #BSW_HEALTH_PTR]
    LOAD_ADDR x0, L_bdt_srv
    LOAD_ADDR x1, L_bdt_wiring
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Lbds_fail
    LOAD_ADDR x0, L_bdt_srv
    mov     x1, #50
    mov     x2, #1000
    mov     x3, #10000
    bl      SYM(mako_bsrv_verify_startup)
    cbnz    x0, .Lbds_fail
    /* BatcherDaemonInit + mako_bdae_init */
    LOAD_ADDR x0, L_bdt_init
    mov     x1, #BDI_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bdt_init
    LOAD_ADDR x1, L_bdt_iovt
    str     x1, [x0, #BDAE_IO_VT]
    LOAD_ADDR x1, L_bdt_srv
    str     x1, [x0, #BDAE_SRV_PTR]
    LOAD_ADDR x1, L_bdt_pipe
    str     x1, [x0, #BDAE_PIPE_PTR]
    LOAD_ADDR x1, L_bdt_rx
    str     x1, [x0, #BDAE_RX_BUF]
    mov     x1, #8192
    str     x1, [x0, #BDAE_RX_CAP]
    LOAD_ADDR x1, L_bdt_tx
    str     x1, [x0, #BDAE_TX_BUF]
    mov     x1, #8192
    str     x1, [x0, #BDAE_TX_CAP]
    LOAD_ADDR x1, L_bdt_scratch
    str     x1, [x0, #BDAE_SCRATCH_BUF]
    mov     x1, #8192
    str     x1, [x0, #BDAE_SCRATCH_CAP]
    mov     x1, #1
    str     x1, [x0, #BDAE_L1_HANDLE]
    mov     x1, #2
    str     x1, [x0, #BDAE_L2_HANDLE]
    mov     x1, #3
    str     x1, [x0, #BDAE_ROLLUP_HANDLE]
    LOAD_ADDR x1, L_bdt_host
    str     x1, [x0, #BDAE_HOST_PTR]
    mov     x1, #L_bdt_host_len
    str     x1, [x0, #BDAE_HOST_LEN]
    LOAD_ADDR x1, L_bdt_privkey
    str     x1, [x0, #BDAE_SIGNER_PRIV]
    LOAD_ADDR x1, L_bdt_syscfg_addr
    str     x1, [x0, #BDAE_INBOX_ADDR]
    mov     x1, #900
    str     x1, [x0, #BDAE_L1_CHAIN_ID]
    LOAD_ADDR x0, L_bdt_ctx
    LOAD_ADDR x1, L_bdt_init
    bl      SYM(mako_bdae_init)
    cbnz    x0, .Lbds_fail
    mov     x0, #0
    b       .Lbds_ret
.Lbds_fail:
    mov     x0, #1
.Lbds_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* =========================================================================
 * Test 1: Init validation & deterministic IoVtable HTTP server routing
 * ========================================================================= */
FN_BEGIN mako_test_bdae_init_and_dst_http
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_bdt_setup_all
    cbnz    x0, .Lt1_fail
    /* Reject invalid init: rx_cap < 1024 */
    LOAD_ADDR x19, L_bdt_init
    mov     x1, #512
    str     x1, [x19, #BDAE_RX_CAP]
    mov     x0, x19
    bl      SYM(mako_bdae_validate_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    mov     x1, #8192
    str     x1, [x19, #BDAE_RX_CAP]
    /* Reject host_len == 0 */
    str     xzr, [x19, #BDAE_HOST_LEN]
    mov     x0, x19
    bl      SYM(mako_bdae_validate_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    mov     x1, #L_bdt_host_len
    str     x1, [x19, #BDAE_HOST_LEN]
    /* Verify initial fds == -1 and rpc_id == 1 */
    LOAD_ADDR x20, L_bdt_ctx
    ldr     x0, [x20, #BDAE_KQ_FD]
    cmn     x0, #1
    b.ne    .Lt1_fail
    ldr     x0, [x20, #BDAE_LISTEN_FD]
    cmn     x0, #1
    b.ne    .Lt1_fail
    ldr     x0, [x20, #BDAE_RPC_ID]
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Serve GET /healthz via IoVtable */
    LOAD_ADDR x0, L_bdt_req_healthz
    mov     x1, #L_bdt_req_healthz_len
    bl      L_bdt_set_rx
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_bdae_serve_io_handle)
    cmp     x0, #20
    b.le    .Lt1_fail
    LOAD_ADDR x0, L_bdt_capture
    LOAD_ADDR x1, L_bdt_mctx
    ldr     x1, [x1, #MIO_LAST_TX_LEN]
    LOAD_ADDR x2, L_bdt_http_200
    mov     x3, #L_bdt_http_200_len
    bl      L_bdt_contains
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Serve GET /readyz via IoVtable */
    LOAD_ADDR x0, L_bdt_req_readyz
    mov     x1, #L_bdt_req_readyz_len
    bl      L_bdt_set_rx
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_bdae_serve_io_handle)
    cmp     x0, #20
    b.le    .Lt1_fail
    /* Serve GET /metrics via IoVtable & verify Prometheus body */
    LOAD_ADDR x0, L_bdt_req_metrics
    mov     x1, #L_bdt_req_metrics_len
    bl      L_bdt_set_rx
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_bdae_serve_io_handle)
    cmp     x0, #100
    b.le    .Lt1_fail
    LOAD_ADDR x0, L_bdt_capture
    LOAD_ADDR x1, L_bdt_mctx
    ldr     x1, [x1, #MIO_LAST_TX_LEN]
    LOAD_ADDR x2, L_bdt_pat_prom
    mov     x3, #L_bdt_pat_prom_len
    bl      L_bdt_contains
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Serve POST / admin_stopBatcher -> verifies driver paused */
    LOAD_ADDR x0, L_bdt_req_stop
    mov     x1, #L_bdt_req_stop_len
    bl      L_bdt_set_rx
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_bdae_serve_io_handle)
    cmp     x0, #20
    b.le    .Lt1_fail
    LOAD_ADDR x1, L_bdt_drv
    ldr     x0, [x1, #DRV_STOPPED]
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Serve POST / admin_startBatcher -> verifies driver resumed */
    LOAD_ADDR x0, L_bdt_req_start
    mov     x1, #L_bdt_req_start_len
    bl      L_bdt_set_rx
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_bdae_serve_io_handle)
    cmp     x0, #20
    b.le    .Lt1_fail
    LOAD_ADDR x1, L_bdt_drv
    ldr     x0, [x1, #DRV_STOPPED]
    cbnz    x0, .Lt1_fail
    /* Check served == 5 & bytes_tx > 0 */
    ldr     x0, [x20, #BDAE_HTTP_SERVED]
    cmp     x0, #5
    b.ne    .Lt1_fail
    ldr     x0, [x20, #BDAE_HTTP_BYTES_TX]
    cbz     x0, .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_bdae_init_and_dst_http

/* =========================================================================
 * Test 2: Outbound JSON-RPC 2.0 HTTP client + EIP-1559/EIP-4844 sign+send
 * ========================================================================= */
FN_BEGIN mako_test_bdae_rpc_and_tx_sign
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_bdt_setup_all
    cbnz    x0, .Lt2_fail
    LOAD_ADDR x19, L_bdt_ctx
    /* 1. fetch_l1_head -> 0x64 (100), updates ctx, drv, and pipe */
    LOAD_ADDR x0, L_bdt_resp_l1_head
    mov     x1, #L_bdt_resp_l1_head_len
    bl      L_bdt_set_rx
    mov     x0, x19
    mov     x1, #2000
    bl      SYM(mako_bdae_fetch_l1_head)
    cmp     x0, #100
    b.ne    .Lt2_fail
    ldr     x0, [x19, #BDAE_LAST_L1_HEAD]
    cmp     x0, #100
    b.ne    .Lt2_fail
    LOAD_ADDR x1, L_bdt_pipe
    ldr     x0, [x1, #BPIPE_L1_HEAD]
    cmp     x0, #100
    b.ne    .Lt2_fail
    /* 2. fetch_blob_fee -> 1_000_000_000 wei */
    LOAD_ADDR x0, L_bdt_resp_blob_fee
    mov     x1, #L_bdt_resp_blob_fee_len
    bl      L_bdt_set_rx
    mov     x0, x19
    bl      SYM(mako_bdae_fetch_blob_fee)
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16
    cmp     x0, x1
    b.ne    .Lt2_fail
    /* 3. fetch_nonce -> 7 */
    LOAD_ADDR x0, L_bdt_resp_nonce
    mov     x1, #L_bdt_resp_nonce_len
    bl      L_bdt_set_rx
    mov     x0, x19
    LOAD_ADDR x1, L_bdt_signer
    mov     x2, #BWIRE_TAG_PENDING
    bl      SYM(mako_bdae_fetch_nonce)
    cmp     x0, #7
    b.ne    .Lt2_fail
    ldr     x0, [x19, #BDAE_LAST_NONCE]
    cmp     x0, #7
    b.ne    .Lt2_fail
    /* 4. fetch_batcher_hash -> authorized (1), then rotated (0) */
    LOAD_ADDR x0, L_bdt_resp_bhash_ok
    mov     x1, #L_bdt_resp_bhash_ok_len
    bl      L_bdt_set_rx
    mov     x0, x19
    LOAD_ADDR x1, L_bdt_syscfg_addr
    mov     x2, #100
    bl      SYM(mako_bdae_fetch_batcher_hash)
    cmp     x0, #1
    b.ne    .Lt2_fail
    LOAD_ADDR x0, L_bdt_resp_bhash_rot
    mov     x1, #L_bdt_resp_bhash_rot_len
    bl      L_bdt_set_rx
    mov     x0, x19
    LOAD_ADDR x1, L_bdt_syscfg_addr
    mov     x2, #101
    bl      SYM(mako_bdae_fetch_batcher_hash)
    cbnz    x0, .Lt2_fail
    /* 5. fetch_sync_status -> safe_l2=20, curr_l1=100 */
    LOAD_ADDR x0, L_bdt_resp_sync
    mov     x1, #L_bdt_resp_sync_len
    bl      L_bdt_set_rx
    mov     x0, x19
    mov     x1, #2500
    LOAD_ADDR x2, L_bdt_snap
    bl      SYM(mako_bdae_fetch_sync_status)
    cmp     x0, #1
    b.ne    .Lt2_fail
    LOAD_ADDR x1, L_bdt_snap
    ldr     x0, [x1, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    cmp     x0, #20
    b.ne    .Lt2_fail
    /* 6. push_throttle -> BTP_RES_OK */
    LOAD_ADDR x0, L_bdt_resp_thr_ok
    mov     x1, #L_bdt_resp_thr_ok_len
    bl      L_bdt_set_rx
    mov     x0, x19
    mov     x1, #2600
    bl      SYM(mako_bdae_push_throttle)
    cmp     x0, #BTP_RES_APPLIED
    b.ne    .Lt2_fail
    /* 7. fetch_receipt -> confirmed (block 101) & pending (null -> NOT_FOUND) */
    LOAD_ADDR x0, L_bdt_resp_rcpt_ok
    mov     x1, #L_bdt_resp_rcpt_ok_len
    bl      L_bdt_set_rx
    mov     x0, x19
    LOAD_ADDR x1, L_bdt_vhash
    LOAD_ADDR x2, L_bdt_rcpt
    bl      SYM(mako_bdae_fetch_receipt)
    cbnz    x0, .Lt2_fail
    LOAD_ADDR x1, L_bdt_rcpt
    ldr     x0, [x1, #BWIRE_RCPT_BLOCK_NUM]
    cmp     x0, #101
    b.ne    .Lt2_fail
    LOAD_ADDR x0, L_bdt_resp_rcpt_null
    mov     x1, #L_bdt_resp_rcpt_null_len
    bl      L_bdt_set_rx
    mov     x0, x19
    LOAD_ADDR x1, L_bdt_vhash
    LOAD_ADDR x2, L_bdt_rcpt
    bl      SYM(mako_bdae_fetch_receipt)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lt2_fail
    /* 8. sign_and_send_tx: EIP-1559 (is_blob=0) + EIP-4844 (is_blob=1) */
    LOAD_ADDR x20, L_bdt_txp
    mov     x0, x20
    mov     x1, #BTXE_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     x1, #900
    str     x1, [x20, #BTX_CHAIN_ID]
    mov     x1, #7
    str     x1, [x20, #BTX_NONCE]
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16
    str     x1, [x20, #BTX_MAX_PRIO_FEE]
    lsl     x1, x1, #1
    str     x1, [x20, #BTX_MAX_FEE]
    movz    x1, #0x5208                 /* 21000 */
    str     x1, [x20, #BTX_GAS_LIMIT]
    add     x0, x20, #BTX_TO_ADDR
    LOAD_ADDR x1, L_bdt_syscfg_addr
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)
    LOAD_ADDR x1, L_bdt_txdata
    str     x1, [x20, #BTX_DATA_PTR]
    mov     x1, #8
    str     x1, [x20, #BTX_DATA_LEN]
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16        /* 1_000_000 */
    str     x1, [x20, #BTX_MAX_BLOB_FEE]
    LOAD_ADDR x1, L_bdt_vhash
    str     x1, [x20, #BTX_BLOB_HASHES_PTR]
    /* Send EIP-1559 */
    LOAD_ADDR x0, L_bdt_resp_txhash
    mov     x1, #L_bdt_resp_txhash_len
    bl      L_bdt_set_rx
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0                      /* is_blob = 0 */
    LOAD_ADDR x3, L_bdt_k32
    LOAD_ADDR x4, L_bdt_raw_tx
    mov     x5, #4096
    LOAD_ADDR x6, L_bdt_tx_hash
    bl      SYM(mako_bdae_sign_and_send_tx)
    cmp     x0, #80
    b.le    .Lt2_fail
    LOAD_ADDR x1, L_bdt_raw_tx
    ldrb    w2, [x1]
    cmp     w2, #0x02                   /* EIP-1559 type byte */
    b.ne    .Lt2_fail
    /* Send EIP-4844 */
    mov     x1, #1
    str     x1, [x20, #BTX_BLOB_COUNT]
    LOAD_ADDR x0, L_bdt_resp_txhash
    mov     x1, #L_bdt_resp_txhash_len
    bl      L_bdt_set_rx
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1                      /* is_blob = 1 */
    LOAD_ADDR x3, L_bdt_k32
    LOAD_ADDR x4, L_bdt_raw_tx
    mov     x5, #4096
    LOAD_ADDR x6, L_bdt_tx_hash
    bl      SYM(mako_bdae_sign_and_send_tx)
    cmp     x0, #100
    b.le    .Lt2_fail
    LOAD_ADDR x1, L_bdt_raw_tx
    ldrb    w2, [x1]
    cmp     w2, #0x03                   /* EIP-4844 type byte */
    b.ne    .Lt2_fail
    ldr     x0, [x19, #BDAE_TXS_ENCODED]
    cmp     x0, #2
    b.ne    .Lt2_fail
    /* 9. HTTP 500 error increments BDAE_RPC_CALLS_ERR */
    LOAD_ADDR x0, L_bdt_resp_500
    mov     x1, #L_bdt_resp_500_len
    bl      L_bdt_set_rx
    mov     x0, x19
    bl      SYM(mako_bdae_fetch_blob_fee)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    ldr     x0, [x19, #BDAE_RPC_CALLS_ERR]
    cmp     x0, #1
    b.ne    .Lt2_fail
    ldr     x0, [x19, #BDAE_RPC_CALLS_OK]
    cmp     x0, #11
    b.ne    .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_bdae_rpc_and_tx_sign

/* =========================================================================
 * Test 3: Live OS kqueue + non-blocking TCP loopback server & run_loop
 * ========================================================================= */
FN_BEGIN mako_test_bdae_live_tcp_kqueue_loopback
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..79]: sockaddr_in (16B) */
    bl      L_bdt_setup_all
    cbnz    x0, .Lt3_fail
    LOAD_ADDR x19, L_bdt_ctx
    /* Bind 127.0.0.1:0 (ephemeral port) */
    mov     x0, x19
    movz    w1, #0x007f
    movk    w1, #0x0100, lsl #16        /* 127.0.0.1 in network byte order */
    mov     w2, #0
    bl      SYM(mako_bdae_bind)
    cbnz    x0, .Lt3_fail
    ldr     x20, [x19, #BDAE_LISTEN_PORT]
    cbz     x20, .Lt3_fail_close
    /* Client #1: connect, send GET /healthz, poll_once, verify 200 OK */
    mov     w0, #BDAE_AF_INET
    mov     w1, #MAKO_SOCK_STREAM
    mov     w2, #0
    bl      SYM(mako_os_socket)
    sxtw    x21, w0
    cmp     x21, #0
    b.lt    .Lt3_fail_close
    add     x0, sp, #64
    movz    w1, #0x007f
    movk    w1, #0x0100, lsl #16
    mov     w2, w20
    bl      SYM(mako_net_sockaddr_ipv4)
    mov     x0, x21
    add     x1, sp, #64
    mov     w2, #MAKO_SOCKADDR_SIZE
    bl      SYM(mako_os_connect)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lt3_fail_c1
    mov     x0, x21
    LOAD_ADDR x1, L_bdt_req_healthz
    mov     x2, #L_bdt_req_healthz_len
    bl      SYM(mako_bdae_write_all_fd)
    mov     x1, #L_bdt_req_healthz_len
    cmp     x0, x1
    b.ne    .Lt3_fail_c1
    mov     x0, x19
    mov     x1, #100
    bl      SYM(mako_bdae_poll_once)
    cmp     x0, #1
    b.ne    .Lt3_fail_c1
    mov     x0, x21
    LOAD_ADDR x1, L_bdt_cli_rx
    mov     x2, #4096
    bl      SYM(mako_bdae_os_read_http_resp)
    mov     x22, x0
    mov     x0, x21
    bl      SYM(mako_os_close)
    cmp     x22, #20
    b.le    .Lt3_fail_close
    LOAD_ADDR x0, L_bdt_cli_rx
    mov     x1, x22
    LOAD_ADDR x2, L_bdt_http_200
    mov     x3, #L_bdt_http_200_len
    bl      L_bdt_contains
    cmp     x0, #1
    b.ne    .Lt3_fail_close
    /* Client #2: connect, send POST / admin_flushBatcher, drive via run_loop(1) */
    mov     w0, #BDAE_AF_INET
    mov     w1, #MAKO_SOCK_STREAM
    mov     w2, #0
    bl      SYM(mako_os_socket)
    sxtw    x21, w0
    cmp     x21, #0
    b.lt    .Lt3_fail_close
    mov     x0, x21
    add     x1, sp, #64
    mov     w2, #MAKO_SOCKADDR_SIZE
    bl      SYM(mako_os_connect)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lt3_fail_c1
    mov     x0, x21
    LOAD_ADDR x1, L_bdt_req_flush
    mov     x2, #L_bdt_req_flush_len
    bl      SYM(mako_bdae_write_all_fd)
    mov     x1, #L_bdt_req_flush_len
    cmp     x0, x1
    b.ne    .Lt3_fail_c1
    mov     x0, x19
    mov     x1, #1                      /* max_ticks = 1 */
    mov     x2, #4                      /* max_submits = 4 */
    mov     x3, #100                    /* poll_timeout_ms = 100 */
    bl      SYM(mako_bdae_run_loop)
    cmp     x0, #1
    b.ne    .Lt3_fail_c1
    mov     x0, x21
    LOAD_ADDR x1, L_bdt_cli_rx
    mov     x2, #4096
    bl      SYM(mako_bdae_os_read_http_resp)
    mov     x22, x0
    mov     x0, x21
    bl      SYM(mako_os_close)
    cmp     x22, #20
    b.le    .Lt3_fail_close
    LOAD_ADDR x0, L_bdt_cli_rx
    mov     x1, x22
    LOAD_ADDR x2, L_bdt_pat_id7
    mov     x3, #L_bdt_pat_id7_len
    bl      L_bdt_contains
    cmp     x0, #1
    b.ne    .Lt3_fail_close
    /* Check served == 2 and ticks_run == 1 */
    ldr     x0, [x19, #BDAE_HTTP_SERVED]
    cmp     x0, #2
    b.ne    .Lt3_fail_close
    ldr     x0, [x19, #BDAE_TICKS_RUN]
    cmp     x0, #1
    b.ne    .Lt3_fail_close
    /* Stop daemon -> run_loop executes 0 ticks */
    mov     x0, x19
    bl      SYM(mako_bdae_stop)
    mov     x0, x19
    mov     x1, #5
    mov     x2, #4
    mov     x3, #1
    bl      SYM(mako_bdae_run_loop)
    cbnz    x0, .Lt3_fail_close
    /* Close twice (idempotent) & verify fds == -1, port == 0 */
    mov     x0, x19
    bl      SYM(mako_bdae_close)
    mov     x0, x19
    bl      SYM(mako_bdae_close)
    ldr     x0, [x19, #BDAE_KQ_FD]
    cmn     x0, #1
    b.ne    .Lt3_fail
    ldr     x0, [x19, #BDAE_LISTEN_FD]
    cmn     x0, #1
    b.ne    .Lt3_fail
    ldr     x0, [x19, #BDAE_LISTEN_PORT]
    cbnz    x0, .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail_c1:
    mov     x0, x21
    bl      SYM(mako_os_close)
.Lt3_fail_close:
    mov     x0, x19
    bl      SYM(mako_bdae_close)
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_bdae_live_tcp_kqueue_loopback
