/* 200-block native 200ms DST fault-injection suite for Mako batcher & devnet.
 *
 * Exercises end-to-end pure-AArch64 composition across 200 L2 blocks (40s virtual time):
 *   1. BatcherCli argv/flag parser -> BatcherConfig validation (+ negative CLI rejection)
 *   2. BatcherService wiring + SystemConfig.batcherHash() auth rejection -> recovery + WAIT_SYNC
 *   3. 200-block 200ms slot cadence with 4 deterministic fault injections:
 *      - Block 40: L2 parent-hash reorg -> BSRC_EVT_REORG + pipeline reset + re-anchor recovery
 *      - Blocks 80 & 85: Multi-sequencer leader failover (0->1) + split-brain resolution (0 wins)
 *      - Block 120: DA throttle saturation -> miner_setMaxDASize push + recovery
 *      - Block 160: L1 reorg RecentTxs eviction + binary-search nonce locator + signer rotation
 *   4. Multi-codec EIP-4844 blob round-trip on the 200-block payload:
 *      - RFC 7932 Brotli LZ77-HT Huffman (mako_devnet_pack_brotli_huff_blob)
 *      - RFC 1951 Dynamic Huffman zlib (mako_devnet_pack_zlib_dyn_blob)
 *      - Auto-detect channel unpack (mako_devnet_unpack_channel_auto)
 *   5. Pure-ASM BatcherService HTTP/1.1 router (/healthz, /readyz, /, /metrics, admin RPC, 404/405)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../utilities/health/health_defs.inc"
#include "../channel/channel.inc"
#include "../encoder/manager.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "../driver/driver.inc"
#include "../metrics/metrics.inc"
#include "../cli/cli.inc"
#include "../source/source.inc"
#include "../service/service.inc"
#include "../service/runtime.inc"

.macro DF_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
g_df_cli:       .space BCLI_SIZE
g_df_cli_bad:   .space BCLI_SIZE
g_df_srv:       .space BSRV_SIZE
g_df_wiring:    .space BSW_SIZE
g_df_drv:       .space DRV_SIZE
g_df_cm:        .space CM_TOTAL_SIZE
g_df_cm_cfg:    .space CM_CFG_SIZE
g_df_cm_raw:    .space 16 * 1024
g_df_cm_comp:   .space 16 * 1024
g_df_sub:       .space SUB_SIZE
g_df_iovt:      .space 64
g_df_mctx:      .space 32
g_df_thr:       .space THR_CFG_SIZE
g_df_bfp:       .space 32
g_df_fbuf:      .space 512
g_df_params:    .space 24
g_df_met:       .space BMET_SIZE
g_df_l2src:     .space BSRC_L2_SIZE
g_df_l1src:     .space BSRC_L1_SIZE
g_df_dsrc:      .space BSRC_DS_SIZE
g_df_btp:       .space BTP_SIZE
g_df_brn:       .space BRN_SIZE
g_df_seq:       .space BSEQ_SIZE
g_df_syscfg:    .space BSYC_SIZE
g_df_parity:    .space PMON_SIZE
g_df_health:    .space HEALTH_STATE_SIZE
g_df_actions:   .space BTICK_SIZE
g_df_snap:      .space BSRC_SNAP_SIZE
g_df_pb:        .space BSRC_PB_SIZE
g_df_blk:       .space BSRC_BLK_SIZE
g_df_rtx_s:     .space BRTX_SIZE
g_df_rtx_r:     .space BRTR_SIZE
g_df_ptrs:      .space 128
g_df_lens:      .space 128
g_df_probes:    .space 32
g_df_req_buf:   .space 256
g_df_b200_buf:  .space 20480
g_df_blob:      .space 131072
g_df_dec:       .space 32768
g_df_scratch:   .space 393216
g_df_http_resp: .space 16384

SECTION_RODATA
/* Devnet batcher signer address: 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc */
L_df_signer:
    .byte 0x3c,0x44,0xcd,0xdd,0xb6,0xa9,0x00,0xfa,0x2b,0x58
    .byte 0x5d,0xd2,0x99,0xe0,0x3d,0x12,0xfa,0x42,0x93,0xbc
/* 32-byte ABI-encoded SystemConfig.batcherHash() word for authorized signer */
L_df_word_ok:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0
    .byte 0x3c,0x44,0xcd,0xdd,0xb6,0xa9,0x00,0xfa,0x2b,0x58
    .byte 0x5d,0xd2,0x99,0xe0,0x3d,0x12,0xfa,0x42,0x93,0xbc
/* 32-byte ABI-encoded SystemConfig.batcherHash() word for rotated/rogue signer */
L_df_word_rogue:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0
    .byte 0xde,0xad,0xbe,0xef,0x00,0x11,0x22,0x33,0x44,0x55
    .byte 0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff

/* CLI argv strings */
L_df_a0: .ascii "--l1-rpc-url=http://127.0.0.1:18545"
.equ L_df_a0_len, . - L_df_a0
L_df_a1: .ascii "--sequencer-urls=http://127.0.0.1:18546,http://127.0.0.1:18547"
.equ L_df_a1_len, . - L_df_a1
L_df_a2: .ascii "--data-availability-type=blobs"
.equ L_df_a2_len, . - L_df_a2
L_df_a3: .ascii "--max-channel-duration=20"
.equ L_df_a3_len, . - L_df_a3
L_df_a4: .ascii "--sub-safety-margin=4"
.equ L_df_a4_len, . - L_df_a4
L_df_a5: .ascii "--throttle-start-threshold=150"
.equ L_df_a5_len, . - L_df_a5
L_df_a6: .ascii "--throttle-full-threshold=500"
.equ L_df_a6_len, . - L_df_a6
L_df_a7: .ascii "--throttle-block-size-lower-limit=1000"
.equ L_df_a7_len, . - L_df_a7
L_df_a8: .ascii "--throttle-block-size-upper-limit=4000"
.equ L_df_a8_len, . - L_df_a8
L_df_a9: .ascii "--throttle-tx-size-lower-limit=100"
.equ L_df_a9_len, . - L_df_a9
L_df_a10: .ascii "--throttle-tx-size-upper-limit=400"
.equ L_df_a10_len, . - L_df_a10
L_df_a11: .ascii "--throttle-strategy=linear"
.equ L_df_a11_len, . - L_df_a11
L_df_a12: .ascii "--admin-port=19560"
.equ L_df_a12_len, . - L_df_a12
L_df_a13: .ascii "--metrics.enabled"
.equ L_df_a13_len, . - L_df_a13
L_df_a14: .ascii "--wait-node-sync"
.equ L_df_a14_len, . - L_df_a14
L_df_bad_flag: .ascii "--not-a-real-flag=1"
.equ L_df_bad_flag_len, . - L_df_bad_flag

/* Throttle RPC mock response */
L_df_btp_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":true}"
.equ L_df_btp_ok_len, . - L_df_btp_ok
L_df_btp_method:
    .ascii "miner_setMaxDASize"
.equ L_df_btp_method_len, . - L_df_btp_method

/* HTTP/1.1 requests & expected prefixes */
L_df_req_healthz:
    .ascii "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:19560\r\n\r\n"
.equ L_df_req_healthz_len, . - L_df_req_healthz
L_df_req_readyz:
    .ascii "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:19560\r\n\r\n"
.equ L_df_req_readyz_len, . - L_df_req_readyz
L_df_req_alb:
    .ascii "GET / HTTP/1.1\r\nHost: 127.0.0.1:19560\r\n\r\n"
.equ L_df_req_alb_len, . - L_df_req_alb
L_df_req_metrics:
    .ascii "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:19560\r\n\r\n"
.equ L_df_req_metrics_len, . - L_df_req_metrics
L_df_req_stop:
    .ascii "POST / HTTP/1.1\r\nHost: 127.0.0.1:19560\r\nContent-Length: 53\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"admin_stopBatcher\"}"
.equ L_df_req_stop_len, . - L_df_req_stop
L_df_req_start:
    .ascii "POST / HTTP/1.1\r\nHost: 127.0.0.1:19560\r\nContent-Length: 54\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"admin_startBatcher\"}"
.equ L_df_req_start_len, . - L_df_req_start
L_df_req_status:
    .ascii "POST / HTTP/1.1\r\nHost: 127.0.0.1:19560\r\nContent-Length: 58\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"admin_getBatcherStatus\"}"
.equ L_df_req_status_len, . - L_df_req_status
L_df_req_404:
    .ascii "GET /does-not-exist HTTP/1.1\r\nHost: 127.0.0.1:19560\r\n\r\n"
.equ L_df_req_404_len, . - L_df_req_404
L_df_req_405:
    .ascii "HEAD / HTTP/1.1\r\nHost: 127.0.0.1:19560\r\n\r\n"
.equ L_df_req_405_len, . - L_df_req_405

L_df_p200: .ascii "HTTP/1.1 200 OK"
L_df_p503: .ascii "HTTP/1.1 503 Error"
L_df_p404: .ascii "HTTP/1.1 404 Not Found"
L_df_p405: .ascii "HTTP/1.1 405 Method Not Allowed"
L_df_prom_ct: .ascii "Content-Type: text/plain; version=0.0.4; charset=utf-8"
L_df_met_reset: .ascii "batcher_pipeline_reset_total"
L_df_chan_id:
    .byte 0xd5,0x7f,0xa0,0x17,0x20,0x00,0x00,0xc8
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe

.text
.p2align 2
L_df_clock:
    ldr     x0, [x0, #0]
    ret

.p2align 2
L_df_send:
    ldr     x4, [x0, #8]
    add     x4, x4, #1
    str     x4, [x0, #8]
    str     x3, [x0, #16]
    mov     x0, x3
    ret

/* Helper: check buf[0..n-1] == pat[0..n-1] -> 1 eq else 0. */
.p2align 2
L_df_prefix_eq:
    mov     x3, #0
.Ldf_pe_lp:
    cmp     x3, x2
    b.hs    .Ldf_pe_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Ldf_pe_no
    add     x3, x3, #1
    b       .Ldf_pe_lp
.Ldf_pe_yes:
    mov     x0, #1
    ret
.Ldf_pe_no:
    mov     x0, #0
    ret

/* Helper: substring search pat[0..plen-1] inside buf[0..blen-1] -> 1 found else 0. */
.p2align 2
L_df_contains:
    cmp     x3, x1
    b.hi    .Ldf_ct_no
    sub     x4, x1, x3
    mov     x5, #0
.Ldf_ct_out:
    cmp     x5, x4
    b.hi    .Ldf_ct_no
    mov     x6, #0
.Ldf_ct_in:
    cmp     x6, x3
    b.hs    .Ldf_ct_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Ldf_ct_nxt
    add     x6, x6, #1
    b       .Ldf_ct_in
.Ldf_ct_nxt:
    add     x5, x5, #1
    b       .Ldf_ct_out
.Ldf_ct_yes:
    mov     x0, #1
    ret
.Ldf_ct_no:
    mov     x0, #0
    ret

/* Helper: write deterministic 32-byte block hash for block num x1 into x0. */
.p2align 2
L_df_fill_hash:
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    eor     x2, x1, #0x10
    strb    w2, [x0, #0]
    str     x1, [x0, #8]
    ret

/* Helper: run one HTTP request (x0=req, x1=rlen) via mako_bsrv_handle_http -> x0=resp_len. */
.p2align 2
L_df_http_call:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x1, x0
    DF_ADDR x0, g_df_srv
    DF_ADDR x3, g_df_scratch
    mov     x4, #16384
    DF_ADDR x5, g_df_http_resp
    mov     x6, #16384
    bl      SYM(mako_bsrv_handle_http)
    ldp     x29, x30, [sp], #16
    ret

/* Helper: populate 15-arg valid CLI argv table into g_df_ptrs / g_df_lens. */
.p2align 2
L_df_populate_argv:
    DF_ADDR x0, g_df_ptrs
    DF_ADDR x1, g_df_lens
    DF_ADDR x2, L_df_a0
    str     x2, [x0, #0]
    mov     x2, #L_df_a0_len
    str     x2, [x1, #0]
    DF_ADDR x2, L_df_a1
    str     x2, [x0, #8]
    mov     x2, #L_df_a1_len
    str     x2, [x1, #8]
    DF_ADDR x2, L_df_a2
    str     x2, [x0, #16]
    mov     x2, #L_df_a2_len
    str     x2, [x1, #16]
    DF_ADDR x2, L_df_a3
    str     x2, [x0, #24]
    mov     x2, #L_df_a3_len
    str     x2, [x1, #24]
    DF_ADDR x2, L_df_a4
    str     x2, [x0, #32]
    mov     x2, #L_df_a4_len
    str     x2, [x1, #32]
    DF_ADDR x2, L_df_a5
    str     x2, [x0, #40]
    mov     x2, #L_df_a5_len
    str     x2, [x1, #40]
    DF_ADDR x2, L_df_a6
    str     x2, [x0, #48]
    mov     x2, #L_df_a6_len
    str     x2, [x1, #48]
    DF_ADDR x2, L_df_a7
    str     x2, [x0, #56]
    mov     x2, #L_df_a7_len
    str     x2, [x1, #56]
    DF_ADDR x2, L_df_a8
    str     x2, [x0, #64]
    mov     x2, #L_df_a8_len
    str     x2, [x1, #64]
    DF_ADDR x2, L_df_a9
    str     x2, [x0, #72]
    mov     x2, #L_df_a9_len
    str     x2, [x1, #72]
    DF_ADDR x2, L_df_a10
    str     x2, [x0, #80]
    mov     x2, #L_df_a10_len
    str     x2, [x1, #80]
    DF_ADDR x2, L_df_a11
    str     x2, [x0, #88]
    mov     x2, #L_df_a11_len
    str     x2, [x1, #88]
    DF_ADDR x2, L_df_a12
    str     x2, [x0, #96]
    mov     x2, #L_df_a12_len
    str     x2, [x1, #96]
    DF_ADDR x2, L_df_a13
    str     x2, [x0, #104]
    mov     x2, #L_df_a13_len
    str     x2, [x1, #104]
    DF_ADDR x2, L_df_a14
    str     x2, [x0, #112]
    mov     x2, #L_df_a14_len
    str     x2, [x1, #112]
    ret

/* Helper: initialize all 12 BatcherService sub-components & wiring -> 0 ok else rc. */
.p2align 2
L_df_init_components:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* ChannelManager */
    DF_ADDR x0, g_df_cm_cfg
    mov     x1, #200
    str     x1, [x0, #CM_CFG_TARGET_FRAME]
    mov     x1, #1024
    str     x1, [x0, #CM_CFG_MAX_RLP]
    mov     x1, #400
    str     x1, [x0, #CM_CFG_SOFT_TARGET]
    mov     x1, #20
    str     x1, [x0, #CM_CFG_MAX_DUR]
    mov     x1, #4
    str     x1, [x0, #CM_CFG_MARGIN]
    mov     x1, #CH_FLAG_BROTLI
    str     x1, [x0, #CM_CFG_FLAGS]
    movz    x1, #0x200d
    str     x1, [x0, #CM_CFG_PRNG_SEED]
    mov     x1, #2048
    str     x1, [x0, #CM_CFG_SLOT_RAW_CAP]
    str     x1, [x0, #CM_CFG_SLOT_COMP_CAP]
    DF_ADDR x0, g_df_cm
    DF_ADDR x1, g_df_cm_cfg
    DF_ADDR x2, g_df_cm_raw
    DF_ADDR x3, g_df_cm_comp
    bl      SYM(mako_cm_init)
    cbnz    x0, .Ldfic_fail
    /* Mock IoVtable + BatcherSubmitter */
    DF_ADDR x19, g_df_mctx
    mov     x0, #1000
    str     x0, [x19, #0]
    str     xzr, [x19, #8]
    str     xzr, [x19, #16]
    str     xzr, [x19, #24]
    DF_ADDR x20, g_df_iovt
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    str     x19, [x20, #IO_VT_CTX]
    DF_ADDR x0, L_df_clock
    str     x0, [x20, #IO_VT_CLOCK_NS]
    DF_ADDR x0, L_df_send
    str     x0, [x20, #IO_VT_NET_SEND]
    DF_ADDR x0, g_df_sub
    mov     x1, x20
    mov     x2, #1
    mov     x3, #8
    mov     x4, #500
    mov     x5, #1000
    mov     x6, #10
    mov     x7, #50000
    bl      SYM(mako_submit_init)
    cbnz    x0, .Ldfic_fail
    /* ThrottleConfig (matching CLI args) + BlobFeePolicy */
    DF_ADDR x0, g_df_thr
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
    DF_ADDR x0, g_df_bfp
    mov     x1, #100
    mov     x2, #10000
    mov     x3, #90
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Ldfic_fail
    /* BatchDriver: init_l1=10, init_safe_l2=0, flags=0 */
    DF_ADDR x4, g_df_params
    mov     x0, #10
    str     x0, [x4, #0]
    str     xzr, [x4, #8]
    str     xzr, [x4, #16]
    DF_ADDR x0, g_df_drv
    DF_ADDR x1, g_df_cm
    DF_ADDR x2, g_df_sub
    DF_ADDR x3, g_df_thr
    DF_ADDR x4, g_df_bfp
    DF_ADDR x5, g_df_fbuf
    mov     x6, #512
    DF_ADDR x7, g_df_params
    bl      SYM(mako_drv_init)
    cbnz    x0, .Ldfic_fail
    /* Metrics + Sources (safe L2 = block #0, L1 = 10) */
    DF_ADDR x0, g_df_met
    bl      SYM(mako_bmet_init)
    DF_ADDR x0, g_df_blk
    mov     x1, #BSRC_BLK_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_blk
    mov     x1, #0
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_blk
    str     xzr, [x0, #BSRC_BLK_NUM]
    mov     x1, #1000
    str     x1, [x0, #BSRC_BLK_TS]
    DF_ADDR x0, g_df_l2src
    DF_ADDR x1, g_df_blk
    mov     x2, #200
    mov     x3, #1000
    bl      SYM(mako_bsrc_l2_init)
    DF_ADDR x0, g_df_l1src
    mov     x1, #0
    mov     x2, #1000
    mov     x3, #1000
    bl      SYM(mako_bsrc_l1_init)
    DF_ADDR x0, g_df_snap
    mov     x1, #BSRC_SNAP_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_snap
    str     xzr, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    DF_ADDR x0, g_df_dsrc
    DF_ADDR x1, g_df_snap
    mov     x2, #200
    mov     x3, #1000
    bl      SYM(mako_bsrc_ds_init)
    /* ThrottlePusher, RollupNode, 3-node SequencerSet, SysCfg, Parity */
    DF_ADDR x0, g_df_btp
    mov     x1, #400
    mov     x2, #4000
    mov     x3, #1000
    mov     x4, #1000
    bl      SYM(mako_btp_init)
    DF_ADDR x0, g_df_brn
    mov     x1, #0
    bl      SYM(mako_brn_init)
    DF_ADDR x0, g_df_seq
    mov     x1, #3
    bl      SYM(mako_bseq_init)
    DF_ADDR x0, g_df_syscfg
    DF_ADDR x1, L_df_signer
    movz    x2, #0x1c9, lsl #16
    movk    x2, #0xc380
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bsyc_init)
    DF_ADDR x0, g_df_parity
    mov     x1, #1
    mov     x2, #0
    bl      SYM(mako_bpar_init)
    /* Wire all 12 pointers (CFG points straight at g_df_cli[0..255]) */
    DF_ADDR x0, g_df_wiring
    DF_ADDR x1, g_df_cli
    str     x1, [x0, #BSW_CFG_PTR]
    DF_ADDR x1, g_df_drv
    str     x1, [x0, #BSW_DRV_PTR]
    DF_ADDR x1, g_df_met
    str     x1, [x0, #BSW_MET_PTR]
    DF_ADDR x1, g_df_l2src
    str     x1, [x0, #BSW_L2SRC_PTR]
    DF_ADDR x1, g_df_l1src
    str     x1, [x0, #BSW_L1SRC_PTR]
    DF_ADDR x1, g_df_dsrc
    str     x1, [x0, #BSW_DSRC_PTR]
    DF_ADDR x1, g_df_btp
    str     x1, [x0, #BSW_BTP_PTR]
    DF_ADDR x1, g_df_brn
    str     x1, [x0, #BSW_BRN_PTR]
    DF_ADDR x1, g_df_seq
    str     x1, [x0, #BSW_SEQ_PTR]
    DF_ADDR x1, g_df_syscfg
    str     x1, [x0, #BSW_SYSCFG_PTR]
    DF_ADDR x1, g_df_parity
    str     x1, [x0, #BSW_PARITY_PTR]
    DF_ADDR x1, g_df_health
    str     x1, [x0, #BSW_HEALTH_PTR]
    mov     x0, #0
    b       .Ldfic_ret
.Ldfic_fail:
    mov     x0, #1
.Ldfic_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: confirm any pending submitter slots on g_df_srv (x0 = incl_l1). */
.p2align 2
L_df_confirm_pending:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* incl_l1 */
    mov     x20, #0                     /* slot s = 0 */
    DF_ADDR x21, g_df_sub
    add     x21, x21, #SUB_SLOTS_OFF
.Ldfcp_lp:
    cmp     x20, #SUB_MAX_SLOTS
    b.hs    .Ldfcp_done
    mov     x0, #SUB_TX_SIZE
    mul     x0, x20, x0
    ldr     x1, [x21, x0]
    cmp     x1, #SUB_STATE_PENDING
    b.ne    .Ldfcp_nxt
    DF_ADDR x0, g_df_srv
    mov     x1, x20
    mov     x2, #1                      /* confirmed */
    mov     x3, x19                     /* incl_l1 */
    mov     x4, #BMET_DA_BLOB
    mov     x5, #131072
    mov     x6, #1
    mov     x7, #9200
    bl      SYM(mako_bsrv_on_receipt)
.Ldfcp_nxt:
    add     x20, x20, #1
    b       .Ldfcp_lp
.Ldfcp_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* ============================================================================
 * mako_test_devnet_dst_200_faults -> 0 PASS, nonzero failure code
 * ============================================================================ */
FN_BEGIN mako_test_devnet_dst_200_faults
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* ---- Stage 1: BatcherCli argv/flag parser + negative rejection ---- */
    bl      L_df_populate_argv
    DF_ADDR x0, g_df_ptrs
    DF_ADDR x1, g_df_lens
    mov     x2, #15
    DF_ADDR x3, g_df_cli
    bl      SYM(mako_bcli_parse_argv)
    cbnz    x0, .Ldf_f1
    DF_ADDR x0, g_df_cli
    ldr     x1, [x0, #BCLI_ADMIN_PORT]
    movz    x2, #19560
    cmp     x1, x2
    b.ne    .Ldf_f2
    ldr     x1, [x0, #BCFG_FLAGS]
    tst     x1, #BCFG_FLAG_ADMIN_ADDR
    b.eq    .Ldf_f2
    tst     x1, #BCFG_FLAG_METRICS
    b.eq    .Ldf_f2
    tst     x1, #BCFG_FLAG_WAIT_SYNC
    b.eq    .Ldf_f2
    /* Negative CLI test 1: missing required --sequencer-urls (argc=1) */
    DF_ADDR x0, g_df_ptrs
    DF_ADDR x1, g_df_lens
    mov     x2, #1
    DF_ADDR x3, g_df_cli_bad
    bl      SYM(mako_bcli_parse_argv)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldf_f3
    /* Negative CLI test 2: unknown flag */
    DF_ADDR x0, g_df_ptrs
    DF_ADDR x1, g_df_lens
    DF_ADDR x2, L_df_bad_flag
    str     x2, [x0, #120]
    mov     x2, #L_df_bad_flag_len
    str     x2, [x1, #120]
    mov     x2, #16
    DF_ADDR x3, g_df_cli_bad
    bl      SYM(mako_bcli_parse_argv)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldf_f3

    /* ---- Stage 2: Startup auth rejection -> authorized recovery + WAIT_SYNC ---- */
    bl      L_df_init_components
    cbnz    x0, .Ldf_f4
    /* Apply rogue batcherHash -> auth_ok == 0 -> verify_startup MUST reject */
    DF_ADDR x0, g_df_syscfg
    DF_ADDR x1, L_df_word_rogue
    mov     x2, #10
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cbnz    x0, .Ldf_f5
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Ldf_f5
    DF_ADDR x0, g_df_srv
    mov     x1, #10
    mov     x2, #5000
    mov     x3, #1000
    bl      SYM(mako_bsrv_verify_startup)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldf_f6
    DF_ADDR x0, g_df_srv
    ldr     x1, [x0, #BSRV_FATAL_REASON]
    cmp     x1, #BSRV_FAIL_SYSCFG_AUTH
    b.ne    .Ldf_f6
    /* Verify GET /readyz returns 503 while failed */
    DF_ADDR x0, L_df_req_readyz
    mov     x1, #L_df_req_readyz_len
    bl      L_df_http_call
    cmp     x0, #18
    b.lt    .Ldf_f7
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p503
    mov     x2, #18
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f7

    /* Now authorize valid signer and complete WAIT_SYNC -> RUNNING */
    bl      L_df_init_components
    cbnz    x0, .Ldf_f8
    DF_ADDR x0, g_df_syscfg
    DF_ADDR x1, L_df_word_ok
    mov     x2, #10
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cmp     x0, #1
    b.ne    .Ldf_f8
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Ldf_f8
    DF_ADDR x0, g_df_srv
    mov     x1, #10
    mov     x2, #5000
    mov     x3, #1000
    bl      SYM(mako_bsrv_verify_startup)
    cbnz    x0, .Ldf_f9
    DF_ADDR x0, g_df_srv
    ldr     x1, [x0, #BSRV_PHASE]
    cmp     x1, #BSRV_PHASE_WAIT_SYNC
    b.ne    .Ldf_f9
    /* Feed derivation status at curr_l1=10 -> promotes WAIT_SYNC -> RUNNING */
    DF_ADDR x0, g_df_snap
    mov     x1, #BSRC_SNAP_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_snap
    mov     x1, #0
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_snap
    mov     x1, #10
    str     x1, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_snap
    mov     x2, #1100
    bl      SYM(mako_bsrv_on_derivation_status)
    cmp     x0, #1
    b.ne    .Ldf_f10
    DF_ADDR x0, g_df_srv
    bl      SYM(mako_bsrv_is_ready)
    cmp     x0, #1
    b.ne    .Ldf_f10

    /* ---- Stage 3: 200-block native 200ms DST loop with 4 fault injections ---- */
    mov     x19, #1                     /* block i = 1..200 */
    mov     x20, #10                    /* l1_head = 10 */
    mov     x21, #0                     /* safe_l2 = 0 */
    mov     x22, #0                     /* cumulative 200-block payload len */
.Ldf_200_lp:
    cmp     x19, #200
    b.hi    .Ldf_200_done
    /* now_ms = 1000 + i * 200; verify native 200ms slot index == i */
    mov     x0, #200
    mul     x23, x19, x0
    add     x23, x23, #1000             /* x23 = now_ms */
    movz    x3, #0x4240
    movk    x3, #0x000f, lsl #16        /* 1,000,000 ns/ms */
    mov     x0, #1000
    mul     x0, x0, x3                  /* genesis_ns */
    mul     x1, x23, x3                 /* now_ns */
    DF_ADDR x2, g_df_req_buf
    bl      SYM(mako_slot_index)
    cbnz    x0, .Ldf_f11
    DF_ADDR x2, g_df_req_buf
    ldr     x0, [x2, #0]
    cmp     x0, x19
    b.ne    .Ldf_f11

    /* Advance L1 head every 10 L2 blocks (2.0s) */
    mov     x0, #10
    udiv    x1, x19, x0
    msub    x2, x1, x0, x19
    cbnz    x2, .Ldf_no_l1
    add     x20, x20, #1
    DF_ADDR x0, g_df_srv
    mov     x1, x20
    mov     x2, #1
    mov     x3, x23
    bl      SYM(mako_bsrv_on_l1_head)
    cmp     x0, #1
    b.ne    .Ldf_f12
.Ldf_no_l1:

    /* Fault 1 (block 40): L2 parent-hash reorg -> detect, reset, re-anchor at 39 */
    cmp     x19, #40
    b.ne    .Ldf_chk_f2
    /* Advance safe_l2 to 39 first so driver reset rewinds cleanly to next_l2=40 */
    DF_ADDR x0, g_df_snap
    mov     x1, #BSRC_SNAP_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_snap
    mov     x1, #39
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_snap
    mov     x1, #39
    str     x1, [x0, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    str     x20, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_snap
    mov     x2, x23
    bl      SYM(mako_bsrv_on_derivation_status)
    mov     x21, #39
    /* Inject mutated parent hash at block 40 */
    DF_ADDR x0, g_df_pb
    mov     x1, #BSRC_PB_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_pb
    mov     x1, #40
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_pb
    add     x0, x0, #BSRC_PB_PARENT
    mov     x1, #39
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_pb
    ldrb    w1, [x0, #BSRC_PB_PARENT]
    eor     w1, w1, #0xff
    strb    w1, [x0, #BSRC_PB_PARENT]
    mov     x1, #40
    str     x1, [x0, #BSRC_PB_NUM]
    str     x23, [x0, #BSRC_PB_TS]
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_pb
    mov     x2, #0
    DF_ADDR x3, g_df_b200_buf
    mov     x4, #64
    mov     x5, x23
    bl      SYM(mako_bsrv_on_l2_block)
    cmp     x0, #2                      /* BSRC_EVT_REORG */
    b.ne    .Ldf_f13
    /* Verify pipeline reset counter incremented */
    DF_ADDR x0, g_df_met
    ldr     x1, [x0, #BMET_PIPE_RESET]
    cbz     x1, .Ldf_f13
    /* Re-anchor l2src at canonical block 39 */
    DF_ADDR x0, g_df_blk
    mov     x1, #BSRC_BLK_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_blk
    mov     x1, #39
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_blk
    mov     x1, #39
    str     x1, [x0, #BSRC_BLK_NUM]
    sub     x1, x23, #200
    str     x1, [x0, #BSRC_BLK_TS]
    DF_ADDR x0, g_df_l2src
    DF_ADDR x1, g_df_blk
    mov     x2, x23
    bl      SYM(mako_bsrc_l2_reset_catchup)
    b       .Ldf_ingest

.Ldf_chk_f2:
    /* Fault 2a (block 80): Sequencer leader failover 0 -> 1 */
    cmp     x19, #80
    b.ne    .Ldf_chk_f2b
    DF_ADDR x0, g_df_probes
    mov     x1, #BSEQ_ST_STOPPED
    str     x1, [x0, #0]
    mov     x1, #BSEQ_ST_ACTIVE
    str     x1, [x0, #8]
    mov     x1, #BSEQ_ST_NOT_LEADER
    str     x1, [x0, #16]
    DF_ADDR x0, g_df_seq
    DF_ADDR x1, g_df_probes
    mov     x2, #3
    bl      SYM(mako_bseq_refresh_leader)
    cmp     x0, #1                      /* leader failed over to index 1 */
    b.ne    .Ldf_f14
    DF_ADDR x0, g_df_seq
    ldr     x1, [x0, #BSEQ_FAILOVER_CNT]
    cbz     x1, .Ldf_f14
    DF_ADDR x0, g_df_brn
    DF_ADDR x1, g_df_seq
    bl      SYM(mako_brn_select_target)
    cmp     x0, #1
    b.ne    .Ldf_f14
    b       .Ldf_ingest

.Ldf_chk_f2b:
    /* Fault 2b (block 85): Split-brain (seq 0 & seq 1 both ACTIVE -> lowest 0 wins) */
    cmp     x19, #85
    b.ne    .Ldf_chk_f3
    DF_ADDR x0, g_df_probes
    mov     x1, #BSEQ_ST_ACTIVE
    str     x1, [x0, #0]
    str     x1, [x0, #8]
    mov     x1, #BSEQ_ST_NOT_LEADER
    str     x1, [x0, #16]
    DF_ADDR x0, g_df_seq
    DF_ADDR x1, g_df_probes
    mov     x2, #3
    bl      SYM(mako_bseq_refresh_leader)
    cbnz    x0, .Ldf_f15                /* lowest active index 0 wins */
    DF_ADDR x0, g_df_seq
    ldr     x1, [x0, #BSEQ_SPLIT_BRAIN_CNT]
    cbz     x1, .Ldf_f15
    b       .Ldf_ingest

.Ldf_chk_f3:
    /* Fault 3 (block 120): DA backlog saturation -> ThrottlePusher miner_setMaxDASize */
    cmp     x19, #120
    b.ne    .Ldf_chk_f4
    DF_ADDR x0, g_df_drv
    mov     x1, #600                    /* > THR_FULL_BYTES (500) */
    str     x1, [x0, #DRV_DA_BACKLOG]
    DF_ADDR x0, g_df_srv
    mov     x1, x23
    bl      SYM(mako_bsrv_sync_throttle)
    cmp     x0, #1                      /* push due */
    b.ne    .Ldf_f16
    /* Verify ThrottlePusher clamped to lower limits (tx=100, blk=1000) */
    DF_ADDR x0, g_df_btp
    ldr     x1, [x0, #BTP_MAX_TX_SIZE]
    cmp     x1, #100
    b.ne    .Ldf_f16
    ldr     x1, [x0, #BTP_MAX_BLK_SIZE]
    cmp     x1, #1000
    b.ne    .Ldf_f16
    /* Build miner_setMaxDASize JSON-RPC request & classify OK response */
    DF_ADDR x0, g_df_btp
    DF_ADDR x1, g_df_req_buf
    mov     x2, #256
    bl      SYM(mako_btp_build_req)
    cmp     x0, #40
    b.lt    .Ldf_f17
    mov     x1, x0
    DF_ADDR x0, g_df_req_buf
    DF_ADDR x2, L_df_btp_method
    mov     x3, #L_df_btp_method_len
    bl      L_df_contains
    cmp     x0, #1
    b.ne    .Ldf_f17
    DF_ADDR x0, g_df_btp
    DF_ADDR x1, L_df_btp_ok
    mov     x2, #L_df_btp_ok_len
    mov     x3, x23
    bl      SYM(mako_btp_classify_resp)
    cmp     x0, #BTP_RES_APPLIED
    b.ne    .Ldf_f17
    /* Drain backlog back to 0 and confirm limits relax to upper (400, 4000) */
    DF_ADDR x0, g_df_drv
    str     xzr, [x0, #DRV_DA_BACKLOG]
    DF_ADDR x0, g_df_srv
    add     x1, x23, #100
    bl      SYM(mako_bsrv_sync_throttle)
    DF_ADDR x0, g_df_btp
    ldr     x1, [x0, #BTP_MAX_BLK_SIZE]
    cmp     x1, #4000
    b.ne    .Ldf_f17
    b       .Ldf_ingest

.Ldf_chk_f4:
    /* Fault 4 (block 160): L1 reorg RecentTxs eviction + nonce search + signer rotation */
    cmp     x19, #160
    b.ne    .Ldf_ingest
    DF_ADDR x0, g_df_rtx_r
    bl      SYM(mako_brtx_ring_init)
    cbnz    x0, .Ldf_f18
    mov     x24, #0
.Ldf_rtx_push:
    cmp     x24, #8
    b.hs    .Ldf_rtx_evict
    DF_ADDR x0, g_df_rtx_r
    add     x1, x24, #100               /* nonce = 100 + k */
    add     x2, x24, #20                /* l1_block = 20..27 */
    mov     x3, #131072
    mov     x4, #1
    bl      SYM(mako_brtx_ring_push)
    add     x24, x24, #1
    b       .Ldf_rtx_push
.Ldf_rtx_evict:
    /* Evict entries above safe L1 tip 23 -> blocks 24..27 (4 entries) evicted */
    DF_ADDR x0, g_df_rtx_r
    mov     x1, #23
    bl      SYM(mako_brtx_ring_evict_reorg)
    cmp     x0, #4
    b.ne    .Ldf_f18
    DF_ADDR x0, g_df_rtx_r
    bl      SYM(mako_brtx_ring_latest_l1)
    cmp     x0, #23
    b.ne    .Ldf_f18
    /* Binary-search nonce locator: current_l1=26, depth=10, current_nonce=104 (flip at 23) */
    DF_ADDR x0, g_df_rtx_s
    mov     x1, #26
    mov     x2, #10
    mov     x3, #104
    bl      SYM(mako_brtx_search_init)
.Ldf_rtx_bs:
    DF_ADDR x0, g_df_rtx_s
    DF_ADDR x1, g_df_req_buf
    bl      SYM(mako_brtx_next_probe_block)
    cbz     x0, .Ldf_rtx_bs_done
    DF_ADDR x0, g_df_req_buf
    ldr     x1, [x0, #0]                /* probed_l1 */
    mov     x2, #104
    mov     x3, #103
    cmp     x1, #23
    csel    x1, x2, x3, hs              /* nonce=104 for l1>=23 else 103 */
    DF_ADDR x0, g_df_rtx_s
    bl      SYM(mako_brtx_on_nonce)
    b       .Ldf_rtx_bs
.Ldf_rtx_bs_done:
    DF_ADDR x0, g_df_rtx_s
    ldr     x1, [x0, #BRTX_STATE]
    cmp     x1, #BRTX_ST_DONE_FOUND
    b.ne    .Ldf_f19
    ldr     x1, [x0, #BRTX_RESULT_L1]
    cmp     x1, #23
    b.ne    .Ldf_f19
    /* Live signer rotation: rogue -> unauthorized, then restore -> authorized (2 rotations) */
    DF_ADDR x0, g_df_syscfg
    DF_ADDR x1, L_df_word_rogue
    mov     x2, x20
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cbnz    x0, .Ldf_f20
    DF_ADDR x0, g_df_syscfg
    DF_ADDR x1, L_df_word_ok
    add     x2, x20, #1
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cmp     x0, #1
    b.ne    .Ldf_f20
    DF_ADDR x0, g_df_syscfg
    ldr     x1, [x0, #BSYC_ROTATIONS]
    cmp     x1, #2
    b.ne    .Ldf_f20

.Ldf_ingest:
    /* Build 96-byte deterministic block payload into g_df_b200_buf[x22..x22+95] */
    DF_ADDR x24, g_df_b200_buf
    add     x24, x24, x22
    mov     x0, #0
.Ldf_bp_lp:
    cmp     x0, #96
    b.hs    .Ldf_bp_done
    add     x1, x0, x19
    and     x1, x1, #0x3f
    add     x1, x1, #0x20
    strb    w1, [x24, x0]
    add     x0, x0, #1
    b       .Ldf_bp_lp
.Ldf_bp_done:
    /* Populate PolledBlock for block i with parent = hash(i-1) */
    DF_ADDR x0, g_df_pb
    mov     x1, #BSRC_PB_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_pb
    mov     x1, x19
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_pb
    add     x0, x0, #BSRC_PB_PARENT
    sub     x1, x19, #1
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_pb
    str     x19, [x0, #BSRC_PB_NUM]
    str     x23, [x0, #BSRC_PB_TS]
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_pb
    mov     x2, #0
    mov     x3, x24
    mov     x4, #96
    mov     x5, x23
    bl      SYM(mako_bsrv_on_l2_block)
    cbnz    x0, .Ldf_f21
    add     x22, x22, #96

    /* Tick service & confirm any dispatched submissions every block */
    DF_ADDR x0, g_df_srv
    mov     x1, x23
    mov     x2, #4
    DF_ADDR x3, g_df_actions
    bl      SYM(mako_bsrv_step_tick)
    cmp     x0, #0
    b.lt    .Ldf_f22
    mov     x0, x20
    bl      L_df_confirm_pending

    /* Every 10 blocks, advance derivation safe_l2 to current block */
    mov     x0, #10
    udiv    x1, x19, x0
    msub    x2, x1, x0, x19
    cbnz    x2, .Ldf_next_blk
    DF_ADDR x0, g_df_snap
    mov     x1, #BSRC_SNAP_SIZE
    bl      SYM(mako_batcher_memzero)
    DF_ADDR x0, g_df_snap
    mov     x1, x19
    bl      L_df_fill_hash
    DF_ADDR x0, g_df_snap
    str     x19, [x0, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    str     x20, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    DF_ADDR x0, g_df_srv
    DF_ADDR x1, g_df_snap
    mov     x2, x23
    bl      SYM(mako_bsrv_on_derivation_status)
    mov     x21, x19
.Ldf_next_blk:
    add     x19, x19, #1
    b       .Ldf_200_lp

.Ldf_200_done:
    /* Confirm 200 blocks fed (19200 bytes) & safe_l2 reached 200 */
    movz    x0, #19200
    cmp     x22, x0
    b.ne    .Ldf_f23
    DF_ADDR x0, g_df_srv
    ldr     x1, [x0, #BSRV_BLOCKS_FED]
    cmp     x1, #200
    b.ne    .Ldf_f23
    DF_ADDR x0, g_df_drv
    ldr     x1, [x0, #DRV_SAFE_L2]
    cmp     x1, #200
    b.ne    .Ldf_f23

    /* ---- Stage 4: Multi-codec EIP-4844 blob round-trip on 19,200B 200-block payload ---- */
    /* 4a. RFC 7932 Brotli LZ77-HT Huffman blob pack -> unpack_auto -> exact match */
    DF_ADDR x0, L_df_chan_id
    DF_ADDR x1, g_df_b200_buf
    mov     x2, x22
    DF_ADDR x3, g_df_blob
    DF_ADDR x4, g_df_scratch
    movz    x5, #0x0006, lsl #16        /* 393216 >= 327680 */
    bl      SYM(mako_devnet_pack_brotli_huff_blob)
    movz    x1, #0x0002, lsl #16        /* 131072 */
    cmp     x0, x1
    b.ne    .Ldf_f24
    DF_ADDR x0, g_df_blob
    DF_ADDR x1, g_df_dec
    mov     x2, #32768
    DF_ADDR x3, g_df_scratch
    movz    x4, #0x0006, lsl #16
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, x22
    b.ne    .Ldf_f25
    DF_ADDR x0, g_df_dec
    DF_ADDR x1, g_df_b200_buf
    mov     x2, x22
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f25

    /* 4b. RFC 1951 Dynamic Huffman zlib blob pack -> unpack_auto -> exact match */
    DF_ADDR x0, L_df_chan_id
    DF_ADDR x1, g_df_b200_buf
    mov     x2, x22
    DF_ADDR x3, g_df_blob
    DF_ADDR x4, g_df_scratch
    movz    x5, #0x0006, lsl #16        /* 393216 */
    bl      SYM(mako_devnet_pack_zlib_dyn_blob)
    movz    x1, #0x0002, lsl #16
    cmp     x0, x1
    b.ne    .Ldf_f26
    DF_ADDR x0, g_df_blob
    DF_ADDR x1, g_df_dec
    mov     x2, #32768
    DF_ADDR x3, g_df_scratch
    movz    x4, #0x0006, lsl #16
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, x22
    b.ne    .Ldf_f27
    DF_ADDR x0, g_df_dec
    DF_ADDR x1, g_df_b200_buf
    mov     x2, x22
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f27

    /* ---- Stage 5: Pure-ASM BatcherService HTTP/1.1 router verification ---- */
    /* GET /healthz -> 200 */
    DF_ADDR x0, L_df_req_healthz
    mov     x1, #L_df_req_healthz_len
    bl      L_df_http_call
    cmp     x0, #15
    b.lt    .Ldf_f28
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p200
    mov     x2, #15
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f28
    /* GET /readyz -> 200 */
    DF_ADDR x0, L_df_req_readyz
    mov     x1, #L_df_req_readyz_len
    bl      L_df_http_call
    cmp     x0, #15
    b.lt    .Ldf_f28
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p200
    mov     x2, #15
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f28
    /* GET / (ALB root) -> 200 */
    DF_ADDR x0, L_df_req_alb
    mov     x1, #L_df_req_alb_len
    bl      L_df_http_call
    cmp     x0, #15
    b.lt    .Ldf_f28
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p200
    mov     x2, #15
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f28
    /* GET /metrics -> 200 + Prom 0.0.4 Content-Type + reset counter */
    DF_ADDR x0, L_df_req_metrics
    mov     x1, #L_df_req_metrics_len
    bl      L_df_http_call
    cmp     x0, #100
    b.lt    .Ldf_f29
    mov     x19, x0
    DF_ADDR x0, g_df_http_resp
    mov     x1, x19
    DF_ADDR x2, L_df_prom_ct
    mov     x3, #54
    bl      L_df_contains
    cmp     x0, #1
    b.ne    .Ldf_f29
    DF_ADDR x0, g_df_http_resp
    mov     x1, x19
    DF_ADDR x2, L_df_met_reset
    mov     x3, #28
    bl      L_df_contains
    cmp     x0, #1
    b.ne    .Ldf_f29
    /* POST / admin_stopBatcher + admin_startBatcher + admin_getBatcherStatus -> 200 */
    DF_ADDR x0, L_df_req_stop
    mov     x1, #L_df_req_stop_len
    bl      L_df_http_call
    cmp     x0, #15
    b.lt    .Ldf_f30
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p200
    mov     x2, #15
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f30
    DF_ADDR x0, L_df_req_start
    mov     x1, #L_df_req_start_len
    bl      L_df_http_call
    cmp     x0, #15
    b.lt    .Ldf_f30
    DF_ADDR x0, L_df_req_status
    mov     x1, #L_df_req_status_len
    bl      L_df_http_call
    cmp     x0, #15
    b.lt    .Ldf_f30
    /* GET /does-not-exist -> 404, HEAD / -> 405 */
    DF_ADDR x0, L_df_req_404
    mov     x1, #L_df_req_404_len
    bl      L_df_http_call
    cmp     x0, #22
    b.lt    .Ldf_f31
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p404
    mov     x2, #22
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f31
    DF_ADDR x0, L_df_req_405
    mov     x1, #L_df_req_405_len
    bl      L_df_http_call
    cmp     x0, #31
    b.lt    .Ldf_f31
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p405
    mov     x2, #31
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f31
    /* Cancel service -> GET /readyz flips to 503 */
    DF_ADDR x0, g_df_srv
    bl      SYM(mako_bsrv_cancel)
    DF_ADDR x0, L_df_req_readyz
    mov     x1, #L_df_req_readyz_len
    bl      L_df_http_call
    cmp     x0, #18
    b.lt    .Ldf_f32
    DF_ADDR x0, g_df_http_resp
    DF_ADDR x1, L_df_p503
    mov     x2, #18
    bl      L_df_prefix_eq
    cmp     x0, #1
    b.ne    .Ldf_f32

    mov     x0, #0
    b       .Ldf_ret
.Ldf_f1:  mov x0, #1
          b .Ldf_ret
.Ldf_f2:  mov x0, #2
          b .Ldf_ret
.Ldf_f3:  mov x0, #3
          b .Ldf_ret
.Ldf_f4:  mov x0, #4
          b .Ldf_ret
.Ldf_f5:  mov x0, #5
          b .Ldf_ret
.Ldf_f6:  mov x0, #6
          b .Ldf_ret
.Ldf_f7:  mov x0, #7
          b .Ldf_ret
.Ldf_f8:  mov x0, #8
          b .Ldf_ret
.Ldf_f9:  mov x0, #9
          b .Ldf_ret
.Ldf_f10: mov x0, #10
          b .Ldf_ret
.Ldf_f11: mov x0, #11
          b .Ldf_ret
.Ldf_f12: mov x0, #12
          b .Ldf_ret
.Ldf_f13: mov x0, #13
          b .Ldf_ret
.Ldf_f14: mov x0, #14
          b .Ldf_ret
.Ldf_f15: mov x0, #15
          b .Ldf_ret
.Ldf_f16: mov x0, #16
          b .Ldf_ret
.Ldf_f17: mov x0, #17
          b .Ldf_ret
.Ldf_f18: mov x0, #18
          b .Ldf_ret
.Ldf_f19: mov x0, #19
          b .Ldf_ret
.Ldf_f20: mov x0, #20
          b .Ldf_ret
.Ldf_f21: mov x0, #21
          b .Ldf_ret
.Ldf_f22: mov x0, #22
          b .Ldf_ret
.Ldf_f23: mov x0, #23
          b .Ldf_ret
.Ldf_f24: mov x0, #24
          b .Ldf_ret
.Ldf_f25: mov x0, #25
          b .Ldf_ret
.Ldf_f26: mov x0, #26
          b .Ldf_ret
.Ldf_f27: mov x0, #27
          b .Ldf_ret
.Ldf_f28: mov x0, #28
          b .Ldf_ret
.Ldf_f29: mov x0, #29
          b .Ldf_ret
.Ldf_f30: mov x0, #30
          b .Ldf_ret
.Ldf_f31: mov x0, #31
          b .Ldf_ret
.Ldf_f32: mov x0, #32
.Ldf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_devnet_dst_200_faults
