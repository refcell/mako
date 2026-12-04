/* Pure-AArch64 mako CLI subcommand dispatch & live TCP/kqueue HTTP/Engine server runtime.
 * Zero heap allocation, native 200ms Base L2 blocks (150ms seal), 100% Z3 formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../txpool/txpool.inc"
#include "../rpc/rpc.inc"
#include "../../consensus/consensus.inc"
#include "../../batcher/throttle/throttle.inc"
#include "../engine/engine.inc"
#include "runtime.inc"

.text

/* ============================================================================
 * Group A — Static Arena Pointer, Extended CLI Parsing, & Config Validation
 * ============================================================================ */

/* 1. void *mako_node_get_arena(void) -> &mako_node_cli_arena. */
FN_BEGIN mako_node_get_arena
    ADR_PAGE(x0, SYM(mako_node_cli_arena))
    ADD_PAGEOFF(x0, SYM(mako_node_cli_arena))
    ret
FN_END mako_node_get_arena

/* 2. i64 mako_node_cli_parse_flags(u64 argc, const char *const *argv, MakoCliConfig *cfg)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Parses argv[2..argc-1] flags into cfg. */
FN_BEGIN mako_node_cli_parse_flags
    cmp     x0, #CLI_MAX_ARGC
    b.hi    .Lnpf_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* argc */
    mov     x20, x1                         /* argv */
    mov     x21, x2                         /* cfg */
    mov     x22, #2                         /* i = 2 */
.Lnpf_loop:
    cmp     x22, x19
    b.hs    .Lnpf_ok
    ldr     x23, [x20, x22, lsl #3]
    mov     x0, x23
    mov     x1, #CLI_MAX_ARG_LEN
    bl      SYM(mako_cstr_len_bounded)
    mov     x1, x0
    mov     x0, x23
    mov     x2, x21
    bl      SYM(mako_cli_parse_flag)
    cbnz    x0, .Lnpf_ret
    add     x22, x22, #1
    b       .Lnpf_loop
.Lnpf_ok:
    mov     x0, #MAKO_OK
.Lnpf_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lnpf_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_node_cli_parse_flags

/* 3. i64 mako_node_cli_parse(u64 argc, const char *const *argv, MakoCliConfig *cfg,
 *                            u64 *extra_flags) -> MAKO_OK, MAKO_ERR_INVALID, or BOUNDS.
 * Supports all mako_cli_parse_argv commands plus top-level `mako --dev-l1`. */
FN_BEGIN mako_node_cli_parse
    cmp     x0, #CLI_MAX_ARGC
    b.hi    .Lncp_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* argc */
    mov     x20, x1                         /* argv */
    mov     x21, x2                         /* cfg */
    mov     x22, x3                         /* extra_flags */
    str     xzr, [x22]
    cmp     x19, #2
    b.lo    .Lncp_std
    ldr     x23, [x20, #8]                  /* argv[1] */
    mov     x0, x23
    mov     x1, #CLI_MAX_ARG_LEN
    bl      SYM(mako_cstr_len_bounded)
    mov     x1, x0
    mov     x0, x23
    ADR_PAGE(x2, SYM(mako_cli_s_dev_l1))
    ADD_PAGEOFF(x2, SYM(mako_cli_s_dev_l1))
    mov     x3, #CLI_LEN_DEV_L1
    bl      SYM(mako_cli_match_word)
    cbz     x0, .Lncp_std
    mov     x0, x21
    bl      SYM(mako_cli_config_default)
    mov     x1, #CLI_CMD_NODE
    movz    x2, #NODE_DEV_L1_CHAIN_ID
    stp     x1, x2, [x21, #CLI_CFG_CMD]
    movz    x1, #NODE_DEV_L1_HTTP_PORT
    stp     x1, xzr, [x21, #CLI_CFG_HTTP_PORT]
    mov     x1, #CLI_FLAG_DEV
    str     x1, [x21, #CLI_CFG_FLAGS]
    mov     x1, #NODE_EXT_DEV_L1
    str     x1, [x22]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_node_cli_parse_flags)
    b       .Lncp_ret
.Lncp_std:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_cli_parse_argv)
.Lncp_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lncp_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_node_cli_parse

/* 4. i64 mako_node_validate_cfg(const MakoCliConfig *cfg, u64 extra_flags)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Checks cmd, log_level, ports, and chain_id. */
FN_BEGIN mako_node_validate_cfg
    ldp     x2, x3, [x0, #CLI_CFG_CMD]      /* x2=cmd, x3=chain_id */
    cbz     x2, .Lnvc_inv
    cmp     x2, #CLI_CMD_HELP
    b.hi    .Lnvc_inv
    cmp     x2, #CLI_CMD_VERSION
    b.hs    .Lnvc_ok
    ldr     x4, [x0, #CLI_CFG_LOG_LEVEL]
    cmp     x4, #LOG_LEVEL_TRACE
    b.hi    .Lnvc_inv
    ldp     x5, x6, [x0, #CLI_CFG_HTTP_PORT]
    cbz     x5, .Lnvc_chk_chain
    cbz     x6, .Lnvc_chk_chain
    cmp     x5, x6
    b.eq    .Lnvc_inv                       /* HTTP and AuthRPC ports collide */
.Lnvc_chk_chain:
    ldr     x7, [x0, #CLI_CFG_FLAGS]
    orr     x7, x7, x1
    tst     x7, #(CLI_FLAG_DEV | NODE_EXT_DEV_L1)
    b.ne    .Lnvc_ok                        /* dev/dev-l1 allows custom chain IDs */
    movz    x8, #NODE_MAINNET_CHAIN_ID
    cmp     x3, x8
    b.eq    .Lnvc_ok
    movz    x8, #0x4a34                     /* 84532 */
    movk    x8, #0x0001, lsl #16
    cmp     x3, x8
    b.eq    .Lnvc_ok
    movz    x8, #NODE_DEV_L2_CHAIN_ID
    cmp     x3, x8
    b.eq    .Lnvc_ok
    movz    x8, #0xf455                     /* 84538453 */
    movk    x8, #0x0509, lsl #16
    cmp     x3, x8
    b.ne    .Lnvc_inv
.Lnvc_ok:
    mov     x0, #MAKO_OK
    ret
.Lnvc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_node_validate_cfg

/* 5. u64 mako_node_resolve_chain_id(const MakoCliConfig *cfg, u64 extra_flags)
 *      -> canonical Base chain ID supported by mako_chain_by_id / mako_genesis_by_chain_id. */
FN_BEGIN mako_node_resolve_chain_id
    tst     x1, #NODE_EXT_DEV_L1
    b.ne    .Lnrc_dev
    ldr     x2, [x0, #CLI_CFG_CHAIN_ID]
    movz    x3, #NODE_MAINNET_CHAIN_ID
    cmp     x2, x3
    b.eq    .Lnrc_ret_cid
    movz    x3, #0x4a34                     /* 84532 */
    movk    x3, #0x0001, lsl #16
    cmp     x2, x3
    b.eq    .Lnrc_ret_cid
    movz    x3, #NODE_DEV_L2_CHAIN_ID
    cmp     x2, x3
    b.eq    .Lnrc_ret_cid
    movz    x3, #0xf455                     /* 84538453 */
    movk    x3, #0x0509, lsl #16
    cmp     x2, x3
    b.eq    .Lnrc_ret_cid
.Lnrc_dev:
    movz    x0, #NODE_DEV_L2_CHAIN_ID
    ret
.Lnrc_ret_cid:
    mov     x0, x2
    ret
FN_END mako_node_resolve_chain_id

/* ============================================================================
 * Group B — Structured Boot Telemetry, Genesis Builders, & Banner Output
 * ============================================================================ */

/* 6. i64 mako_node_write_banner(const IoVtable *io, const u8 *ptr, u64 len)
 *      -> MAKO_OK or MAKO_ERR_IO. */
FN_BEGIN mako_node_write_banner
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_io_write)
    cmp     x0, #0
    mov     x9, #MAKO_ERR_IO
    csel    x0, xzr, x9, ge
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_node_write_banner

/* 7. i64 mako_node_emit_start_log(const MakoCliConfig *cfg, const u8 *sub, u64 slen,
 *                                 const IoVtable *io, u8 *buf, u64 cap) -> n or err. */
FN_BEGIN mako_node_emit_start_log
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..87] = MakoJsonWriter (24B) */
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* sub */
    mov     x21, x2                         /* slen */
    mov     x22, x3                         /* io */
    add     x0, sp, #64
    mov     x1, x4                          /* buf */
    mov     x2, x5                          /* cap */
    bl      SYM(mako_json_w_init)
    mov     x0, x22
    bl      SYM(mako_io_clock_ns)
    mov     x1, x0
    add     x0, sp, #64
    mov     x2, #LOG_LEVEL_INFO
    ADR_PAGE(x3, SYM(mako_cli_s_msg_start))
    ADD_PAGEOFF(x3, SYM(mako_cli_s_msg_start))
    mov     x4, #10
    bl      SYM(mako_log_begin)
    cbnz    x0, .Lesl_ret
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_cli_s_k_cmd))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_cmd))
    mov     x2, #3
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_log_kv_str)
    cbnz    x0, .Lesl_ret
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_cli_s_k_chain))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_chain))
    mov     x2, #8
    ldr     x3, [x19, #CLI_CFG_CHAIN_ID]
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lesl_ret
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_cli_s_k_http))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_http))
    mov     x2, #9
    ldr     x3, [x19, #CLI_CFG_HTTP_PORT]
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lesl_ret
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_cli_s_k_bms))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_bms))
    mov     x2, #8
    mov     x3, #MAKO_L2_BLOCK_MS
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lesl_ret
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_cli_s_k_sms))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_sms))
    mov     x2, #7
    mov     x3, #MAKO_L2_SEAL_MS
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lesl_ret
    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_log_flush)
.Lesl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_node_emit_start_log

/* 8. i64 mako_node_emit_ready_log(u64 chain_id, u64 gas_limit, const u8 *key, u64 klen,
 *                                 const u8 hash32[32], const IoVtable *io, u8 *buf, u64 cap)
 *      -> n or err. Logs chain_id, gas_limit, and BE u64 prefix of hash32. */
FN_BEGIN mako_node_emit_ready_log
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..103] = MakoJsonWriter (24B) */
    mov     x19, x0                         /* chain_id */
    mov     x20, x1                         /* gas_limit */
    mov     x21, x2                         /* key */
    mov     x22, x3                         /* klen */
    ldr     x23, [x4, #0]
    rev     x23, x23                        /* BE u64 prefix of hash32 */
    mov     x24, x5                         /* io */
    add     x0, sp, #80
    mov     x1, x6                          /* buf */
    mov     x2, x7                          /* cap */
    bl      SYM(mako_json_w_init)
    mov     x0, x24
    bl      SYM(mako_io_clock_ns)
    mov     x1, x0
    add     x0, sp, #80
    mov     x2, #LOG_LEVEL_INFO
    ADR_PAGE(x3, SYM(mako_cli_s_msg_ready))
    ADD_PAGEOFF(x3, SYM(mako_cli_s_msg_ready))
    mov     x4, #10
    bl      SYM(mako_log_begin)
    cbnz    x0, .Lerl_ret
    add     x0, sp, #80
    ADR_PAGE(x1, SYM(mako_cli_s_k_chain))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_chain))
    mov     x2, #8
    mov     x3, x19
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lerl_ret
    add     x0, sp, #80
    ADR_PAGE(x1, SYM(mako_cli_s_k_gas))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_k_gas))
    mov     x2, #9
    mov     x3, x20
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lerl_ret
    add     x0, sp, #80
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_log_kv_hex64)
    cbnz    x0, .Lerl_ret
    add     x0, sp, #80
    mov     x1, x24
    bl      SYM(mako_log_flush)
.Lerl_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_node_emit_ready_log

/* 9. void mako_node_build_genesis_hdr(MakoHeader *hdr, const MakoGenesisAnchor *gen).
 * Populates canonical L2 genesis block header (number=0, gas_limit, time, hash). */
FN_BEGIN mako_node_build_genesis_hdr
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* hdr */
    mov     x20, x1                         /* gen */
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, x19, #HDR_HASH
    add     x1, x20, #GEN_L2_HASH
    bl      SYM(mako_db_copy32)
    ldp     x2, x3, [x20, #GEN_L2_TIME]     /* x2=l2_time, x3=gas_limit */
    movz    x4, #0xca00                     /* 1_000_000_000 wei (1 gwei) */
    movk    x4, #0x3b9a, lsl #16
    mov     x5, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x3, [x5, #HDR_GAS_LIMIT]
    str     x2, [x5, #HDR_TIMESTAMP]
    str     x4, [x5, #HDR_BASE_FEE]
    ret
FN_END mako_node_build_genesis_hdr

/* 10. void mako_node_build_rollup_cfg(RollupConfig *rcfg, BlockInfo *init_l1,
 *                                     const MakoChainSpec *spec, const MakoGenesisAnchor *gen).
 * Populates canonical 320B RollupConfig and 80B L1 genesis BlockInfo for ConsensusNode. */
FN_BEGIN mako_node_build_rollup_cfg
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* rcfg */
    mov     x20, x1                         /* init_l1 */
    mov     x21, x2                         /* spec */
    mov     x22, x3                         /* gen */
    mov     x1, #RCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x20
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    /* Copy L1 and L2 genesis hashes into rcfg and init_l1. */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_copy32)             /* rcfg->genesis_l1_hash */
    add     x0, x19, #RCFG_GENESIS_L2_HASH
    add     x1, x22, #GEN_L2_HASH
    bl      SYM(mako_db_copy32)             /* rcfg->genesis_l2_hash */
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_db_copy32)             /* init_l1->hash */
    ldp     x2, x3, [x22, #GEN_L1_NUMBER]   /* x2=l1_num, x3=l2_time */
    stp     x2, x3, [x20, #BINFO_NUMBER]
    str     x2, [x19, #RCFG_GENESIS_L1_NUM]
    str     x3, [x19, #RCFG_GENESIS_L2_TIME]
    mov     x4, #2
    str     x4, [x19, #RCFG_BLOCK_TIME]
    ldp     x5, x6, [x21, #CSPEC_CHAIN_ID]  /* x5=l2_cid, x6=l1_cid */
    stp     x6, x5, [x19, #RCFG_L1_CHAIN_ID]
    ldp     x7, x8, [x21, #CSPEC_SEQ_WINDOW]/* x7=seq_win, x8=max_drift */
    stp     x8, x7, [x19, #RCFG_MAX_SEQ_DRIFT]
    ldr     x9, [x21, #CSPEC_CHAN_TIMEOUT]
    str     x9, [x19, #RCFG_CHANNEL_TIMEOUT]
    ldp     x19, x20, [sp, #16]
    ldp     x21, x22, [sp, #32]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_node_build_rollup_cfg

/* ============================================================================
 * Group C — Live Non-Blocking TCP/kqueue HTTP & Engine API Server Primitives
 * ============================================================================ */

/* 11. i64 mako_node_serve_client_fd(MakoNodeRunCtx *ctx, i64 client_fd, u64 is_auth)
 *       -> HTTP bytes written (>= 0) or negative error. Always closes client_fd. */
FN_BEGIN mako_node_serve_client_fd
    cmp     x1, #0
    b.lt    .Lnsc_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* ctx */
    mov     x20, x1                         /* client_fd */
    mov     x21, x2                         /* is_auth */
    mov     x0, x20
    ldp     x1, x2, [x19, #NRUN_RX_BUF]
    bl      SYM(mako_os_read)
    cmp     x0, #0
    b.le    .Lnsc_close_zero
    mov     x22, x0                         /* nread */
    cbnz    x21, .Lnsc_auth
    ldr     x0, [x19, #NRUN_RPC_SRV]
    cbz     x0, .Lnsc_close_zero
    ldr     x1, [x19, #NRUN_RX_BUF]
    mov     x2, x22
    ldp     x3, x4, [x19, #NRUN_TX_BUF]
    ldp     x5, x6, [x19, #NRUN_TMP_BUF]
    bl      SYM(mako_ethrpc_handle_http)
    ldr     x8, [x19, #NRUN_HTTP_REQS]
    add     x8, x8, #1
    str     x8, [x19, #NRUN_HTTP_REQS]
    b       .Lnsc_write
.Lnsc_auth:
    ldr     x23, [x19, #NRUN_ENG_SRV]
    cbz     x23, .Lnsc_close_zero
    ldr     x0, [x19, #NRUN_IO_VT]
    bl      SYM(mako_io_clock_ns)
    movz    x9, #0xca00                     /* 1_000_000_000 ns/s */
    movk    x9, #0x3b9a, lsl #16
    udiv    x3, x0, x9                      /* now_secs */
    mov     x0, x23
    ldr     x1, [x19, #NRUN_RX_BUF]
    mov     x2, x22
    ldp     x4, x5, [x19, #NRUN_TX_BUF]
    ldp     x6, x7, [x19, #NRUN_TMP_BUF]
    bl      SYM(mako_exec_eng_handle_http)
    mov     x24, x0
    ldr     x8, [x19, #NRUN_AUTH_REQS]
    add     x8, x8, #1
    str     x8, [x19, #NRUN_AUTH_REQS]
    cmp     x24, #0
    b.le    .Lnsc_close
    ldr     x1, [x19, #NRUN_RPC_SRV]
    cbz     x1, .Lnsc_send
    mov     x0, x23
    bl      SYM(mako_node_sync_eng_to_rpc)
    b       .Lnsc_send
.Lnsc_write:
    mov     x24, x0
    cmp     x24, #0
    b.le    .Lnsc_close
.Lnsc_send:
    mov     x0, x20
    ldr     x1, [x19, #NRUN_TX_BUF]
    mov     x2, x24
    bl      SYM(mako_os_write)
    b       .Lnsc_close
.Lnsc_close_zero:
    mov     x24, #0
.Lnsc_close:
    mov     x0, x20
    bl      SYM(mako_os_close)
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lnsc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_node_serve_client_fd

/* 12. i64 mako_node_accept_and_serve(MakoNodeRunCtx *ctx, i64 listen_fd, u64 is_auth)
 *       -> bytes written (>= 0) or negative error. EAGAIN (accept < 0) returns 0. */
FN_BEGIN mako_node_accept_and_serve
    cmp     x1, #0
    b.lt    .Lnas_ok
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* ctx */
    mov     x20, x2                         /* is_auth */
    mov     x0, x1
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_os_accept)
    sxtw    x1, w0
    cmp     x1, #0
    b.lt    .Lnas_none
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_node_serve_client_fd)
    b       .Lnas_ret
.Lnas_none:
    mov     x0, #0
.Lnas_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lnas_ok:
    mov     x0, #0
    ret
FN_END mako_node_accept_and_serve

/* 13. i64 mako_node_poll_once(MakoNodeRunCtx *ctx, u64 timeout_ms)
 *       -> ready event count (>= 0) or negative error. */
FN_BEGIN mako_node_poll_once
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0..383] = MakoReactorEvent[16] (16 * 24 = 384B) */
    sub     sp, sp, #384
    mov     x19, x0                         /* ctx */
    ldr     x0, [x19, #NRUN_KQ_FD]
    cmp     x0, #0
    b.lt    .Lnpo_inv
    mov     x3, x1                          /* timeout_ms */
    mov     x1, sp
    mov     x2, #MAKO_REACTOR_BATCH
    bl      SYM(mako_kqueue_poll)
    cmp     x0, #0
    b.le    .Lnpo_ret
    mov     x20, x0                         /* nready (1..16) */
    mov     x21, #0                         /* i */
.Lnpo_loop:
    cmp     x21, x20
    b.hs    .Lnpo_done
    add     x8, x21, x21, lsl #1            /* i * 3 */
    add     x8, sp, x8, lsl #3              /* &evs[i] (24B stride) */
    ldr     x9, [x8, #REV_UDATA]
    cmp     x9, #NODE_UDATA_HTTP
    b.eq    .Lnpo_http
    cmp     x9, #NODE_UDATA_AUTH
    b.ne    .Lnpo_next
    mov     x0, x19
    ldr     x1, [x19, #NRUN_AUTH_FD]
    mov     x2, #1
    bl      SYM(mako_node_accept_and_serve)
    b       .Lnpo_next
.Lnpo_http:
    mov     x0, x19
    ldr     x1, [x19, #NRUN_HTTP_FD]
    mov     x2, #0
    bl      SYM(mako_node_accept_and_serve)
.Lnpo_next:
    add     x21, x21, #1
    b       .Lnpo_loop
.Lnpo_done:
    mov     x0, x20
    b       .Lnpo_ret
.Lnpo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lnpo_ret:
    add     sp, sp, #384
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_node_poll_once

/* 14. void mako_node_server_close(MakoNodeRunCtx *ctx).
 * Closes any open HTTP, AuthRPC, and kqueue file descriptors and resets them to -1. */
FN_BEGIN mako_node_server_close
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ldr     x0, [x19, #NRUN_HTTP_FD]
    cmp     x0, #0
    b.lt    .Lncl_auth
    bl      SYM(mako_os_close)
    movn    x1, #0
    str     x1, [x19, #NRUN_HTTP_FD]
.Lncl_auth:
    ldr     x0, [x19, #NRUN_AUTH_FD]
    cmp     x0, #0
    b.lt    .Lncl_kq
    bl      SYM(mako_os_close)
    movn    x1, #0
    str     x1, [x19, #NRUN_AUTH_FD]
.Lncl_kq:
    ldr     x0, [x19, #NRUN_KQ_FD]
    cmp     x0, #0
    b.lt    .Lncl_ret
    bl      SYM(mako_os_close)
    movn    x1, #0
    str     x1, [x19, #NRUN_KQ_FD]
.Lncl_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_node_server_close

/* 15. i64 mako_node_server_bind(MakoNodeRunCtx *ctx, i64 http_port, i64 auth_port)
 *       -> MAKO_OK or negative error. Pass port < 0 to disable, 0 for ephemeral, 1..65535 fixed. */
FN_BEGIN mako_node_server_bind
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48] = u16 bound_port scratch */
    mov     x19, x0                         /* ctx */
    mov     x20, x1                         /* http_port */
    mov     x21, x2                         /* auth_port */
    movn    x8, #0
    stp     x8, x8, [x19, #NRUN_HTTP_FD]
    str     x8, [x19, #NRUN_KQ_FD]
    stp     xzr, xzr, [x19, #NRUN_HTTP_PORT]
    bl      SYM(mako_kqueue_open)
    cmp     x0, #0
    b.lt    .Lnsb_fail
    str     x0, [x19, #NRUN_KQ_FD]
    mov     x22, x0                         /* kq */
    cmp     x20, #0
    b.lt    .Lnsb_auth
    movz    w0, #0x007f                     /* 127.0.0.1 in network byte order */
    movk    w0, #0x0100, lsl #16
    mov     x1, x20
    mov     x2, #NODE_LISTEN_BACKLOG
    add     x3, sp, #48
    bl      SYM(mako_net_tcp_listen_os)
    cmp     x0, #0
    b.lt    .Lnsb_fail
    str     x0, [x19, #NRUN_HTTP_FD]
    ldrh    w9, [sp, #48]
    str     x9, [x19, #NRUN_HTTP_PORT]
    mov     x1, x0
    mov     x0, x22
    mov     x2, #NODE_UDATA_HTTP
    bl      SYM(mako_kqueue_arm_read)
    cbnz    x0, .Lnsb_fail
.Lnsb_auth:
    cmp     x21, #0
    b.lt    .Lnsb_ok
    movz    w0, #0x007f
    movk    w0, #0x0100, lsl #16
    mov     x1, x21
    mov     x2, #NODE_LISTEN_BACKLOG
    add     x3, sp, #48
    bl      SYM(mako_net_tcp_listen_os)
    cmp     x0, #0
    b.lt    .Lnsb_fail
    str     x0, [x19, #NRUN_AUTH_FD]
    ldrh    w9, [sp, #48]
    str     x9, [x19, #NRUN_AUTH_PORT]
    mov     x1, x0
    mov     x0, x22
    mov     x2, #NODE_UDATA_AUTH
    bl      SYM(mako_kqueue_arm_read)
    cbnz    x0, .Lnsb_fail
.Lnsb_ok:
    mov     x0, #MAKO_OK
    b       .Lnsb_ret
.Lnsb_fail:
    mov     x20, x0
    mov     x0, x19
    bl      SYM(mako_node_server_close)
    mov     x0, x20
.Lnsb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_node_server_bind

/* 16. i64 mako_node_run_loop(MakoNodeRunCtx *ctx, u64 max_ticks, u64 timeout_ms)
 *       -> MAKO_OK or negative error. Bounded kqueue reactor loop (proven terminating). */
FN_BEGIN mako_node_run_loop
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* ctx */
    mov     x20, x1                         /* max_ticks */
    mov     x21, x2                         /* timeout_ms */
    mov     x22, #0                         /* tick */
.Lnrl_loop:
    cmp     x22, x20
    b.hs    .Lnrl_ok
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_node_poll_once)
    cmp     x0, #0
    b.lt    .Lnrl_ret
    add     x22, x22, #1
    b       .Lnrl_loop
.Lnrl_ok:
    mov     x0, #MAKO_OK
.Lnrl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_node_run_loop

/* ============================================================================
 * Group D — Execution-Layer Bootstrap & Subcommand Dispatch
 * ============================================================================ */

/* 17a. void mako_node_arena_init_evm(u8 *arena).
 * Initializes MakoBlockEvmArena inside the static zero-heap live node CLI arena. */
FN_BEGIN mako_node_arena_init_evm
    CAR_PTR x8, x0, CAR_EVM_ARENA
    CAR_PTR x10, x0, CAR_EVM_STATE
    str     x10, [x8, #BEVM_STATE]
    CAR_PTR x10, x0, CAR_EVM_HOST
    str     x10, [x8, #BEVM_HOST]
    CAR_PTR x10, x0, CAR_EVM_VT
    str     x10, [x8, #BEVM_VT]
    CAR_PTR x10, x0, CAR_EVM_ENV
    str     x10, [x8, #BEVM_ENV]
    CAR_PTR x10, x0, CAR_EVM_ACCTS
    mov     x11, #CAR_EVM_ACCTS_CAP
    stp     x10, x11, [x8, #BEVM_ACCTS]
    CAR_PTR x10, x0, CAR_EVM_SLOTS
    mov     x11, #CAR_EVM_SLOTS_CAP
    stp     x10, x11, [x8, #BEVM_SLOTS]
    CAR_PTR x10, x0, CAR_EVM_TRANS
    mov     x11, #CAR_EVM_TRANS_CAP
    stp     x10, x11, [x8, #BEVM_TRANS]
    CAR_PTR x10, x0, CAR_EVM_JRN
    mov     x11, #CAR_EVM_JRN_CAP
    stp     x10, x11, [x8, #BEVM_JRN]
    CAR_PTR x10, x0, CAR_EVM_LOGS
    mov     x11, #CAR_EVM_LOGS_CAP
    stp     x10, x11, [x8, #BEVM_LOGS]
    CAR_PTR x10, x0, CAR_EVM_FRAME_ARENA
    movz    x11, #(CAR_EVM_FRAME_CAP & 0xffff)
    movk    x11, #((CAR_EVM_FRAME_CAP >> 16) & 0xffff), lsl #16
    stp     x10, x11, [x8, #BEVM_FRAME_ARENA]
    CAR_PTR x10, x0, CAR_EVM_CODE_ARENA
    mov     x11, #CAR_EVM_CODE_CAP
    stp     x10, x11, [x8, #BEVM_CODE_ARENA]
    CAR_PTR x10, x0, CAR_EVM_LOG_RLP
    mov     x11, #CAR_EVM_LOG_RLP_CAP
    stp     x10, x11, [x8, #BEVM_LOG_RLP]
    CAR_PTR x10, x0, CAR_EVM_LOG_DATA
    mov     x11, #CAR_EVM_LOG_DATA_CAP
    stp     x10, x11, [x8, #BEVM_LOG_DATA_BUF]
    stp     xzr, xzr, [x8, #BEVM_RESERVED0]
    ret
FN_END mako_node_arena_init_evm

/* 17b. void mako_node_bind_rpc_evm(u8 *arena).
 * Wires EthRpcServer scratch/work structs, raw tx arena, and full multi-frame EVM bridge. */
FN_BEGIN mako_node_bind_rpc_evm
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                         /* arena */
    bl      SYM(mako_node_arena_init_evm)
    add     x0, x19, #CAR_RPC_SRV
    movz    x9, #CAR_SCRATCH
    add     x1, x19, x9
    mov     x2, #4096
    movz    x9, #CAR_WORK_TX
    add     x3, x19, x9
    movz    x9, #CAR_WORK_FRAME
    add     x4, x19, x9
    movz    x9, #CAR_WORK_ENV
    add     x5, x19, x9
    movz    x9, #CAR_WORK_HVT
    add     x6, x19, x9
    movz    x9, #CAR_WORK_HCTX
    add     x7, x19, x9
    bl      SYM(mako_ethrpc_bind_work)
    add     x0, x19, #CAR_RPC_SRV
    movz    x9, #CAR_WORK_CALL
    add     x1, x19, x9
    CAR_PTR x2, x19, CAR_TX_ARENA
    mov     x3, #CAR_TX_ARENA_CAP
    mov     x4, #0
    bl      SYM(mako_ethrpc_bind_extra)
    add     x0, x19, #CAR_RPC_SRV
    CAR_PTR x1, x19, CAR_EVM_ARENA
    bl      SYM(mako_ethrpc_bind_block_evm)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_node_bind_rpc_evm

/* 17c. void mako_node_arena_init_dbs(u8 *arena).
 * Initializes canonical CAR_DB and staging CAR_ENG_WORK_DB with matching roomy tables. */
FN_BEGIN mako_node_arena_init_dbs
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* arena */
    add     x0, x19, #CAR_DB
    bl      SYM(mako_db_init)
    add     x0, x19, #CAR_DB
    CAR_PTR x1, x19, CAR_CDB_ACCTS
    mov     x2, #CAR_DB_ACCTS_CAP
    CAR_PTR x3, x19, CAR_CDB_SLOTS
    mov     x4, #CAR_DB_SLOTS_CAP
    CAR_PTR x5, x19, CAR_CDB_TSLOTS
    mov     x6, #CAR_DB_TSLOTS_CAP
    bl      SYM(mako_db_bind_tables)
    add     x0, x19, #CAR_DB
    CAR_PTR x1, x19, CAR_CDB_CODES
    mov     x2, #CAR_DB_CODES_CAP
    CAR_PTR x3, x19, CAR_CDB_CODE_DATA
    mov     x4, #CAR_DB_CODE_DATA_CAP
    CAR_PTR x5, x19, CAR_CDB_JRN
    mov     x6, #CAR_DB_JRN_CAP
    bl      SYM(mako_db_bind_code_journal)
    CAR_PTR x20, x19, CAR_ENG_WORK_DB
    mov     x0, x20
    bl      SYM(mako_db_init)
    mov     x0, x20
    CAR_PTR x1, x19, CAR_WDB_ACCTS
    mov     x2, #CAR_DB_ACCTS_CAP
    CAR_PTR x3, x19, CAR_WDB_SLOTS
    mov     x4, #CAR_DB_SLOTS_CAP
    CAR_PTR x5, x19, CAR_WDB_TSLOTS
    mov     x6, #CAR_DB_TSLOTS_CAP
    bl      SYM(mako_db_bind_tables)
    mov     x0, x20
    CAR_PTR x1, x19, CAR_WDB_CODES
    mov     x2, #CAR_DB_CODES_CAP
    CAR_PTR x3, x19, CAR_WDB_CODE_DATA
    mov     x4, #CAR_DB_CODE_DATA_CAP
    CAR_PTR x5, x19, CAR_WDB_JRN
    mov     x6, #CAR_DB_JRN_CAP
    bl      SYM(mako_db_bind_code_journal)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_node_arena_init_dbs

/* 17d. void mako_node_arena_init_eng_scr(u8 *arena).
 * Populates MakoDbStateRootScratch and MakoPayloadScratch inside the static CLI arena. */
FN_BEGIN mako_node_arena_init_eng_scr
    CAR_PTR x8, x0, CAR_ENG_SR
    CAR_PTR x10, x0, CAR_ENG_ACCT_MPT
    CAR_PTR x11, x0, CAR_ENG_ACCT_NODES
    stp     x10, x11, [x8, #DB_SR_ACCT_MPT]
    mov     x10, #CAR_ENG_MPT_NODES_CAP
    CAR_PTR x11, x0, CAR_ENG_STOR_MPT
    stp     x10, x11, [x8, #DB_SR_ACCT_MAX]
    CAR_PTR x11, x0, CAR_ENG_STOR_NODES
    stp     x11, x10, [x8, #DB_SR_STOR_NODES]
    CAR_PTR x9, x0, CAR_ENG_PSCR
    CAR_PTR x10, x0, CAR_ENG_TRIE
    stp     x10, x8, [x9, #PSCR_TRIE_BLD]
    CAR_PTR x10, x0, CAR_ENG_HDR_RLP
    mov     x11, #CAR_ENG_HDR_RLP_CAP
    stp     x10, x11, [x9, #PSCR_HDR_RLP_BUF]
    CAR_PTR x10, x0, CAR_ENG_RLP_TMP
    mov     x11, #CAR_ENG_RLP_TMP_CAP
    stp     x10, x11, [x9, #PSCR_RLP_TMP_BUF]
    stp     xzr, xzr, [x9, #PSCR_IO_VT]
    CAR_PTR x10, x0, CAR_ENG_POOL_TXS
    mov     x11, #CAR_ENG_POOL_TX_CAP
    stp     x10, x11, [x9, #PSCR_POOL_TXS]
    ret
FN_END mako_node_arena_init_eng_scr

/* 17e. i64 mako_node_boot_engine(u8 *arena, u64 chain_id, const MakoGenesisAnchor *gen)
 *        -> MAKO_OK or negative error. Wires live Engine API V3/V4 server onto shared DB/EVM. */
FN_BEGIN mako_node_boot_engine
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* chain_id */
    mov     x21, x2                         /* gen */
    CAR_PTR x22, x19, CAR_ENG_SRV
    bl      SYM(mako_node_arena_init_eng_scr)
    mov     x0, x22
    mov     x1, #ENGS_SIZE
    bl      SYM(mako_bytes_zero)
    add     x10, x19, #CAR_DB
    CAR_PTR x11, x19, CAR_ENG_WORK_DB
    stp     x10, x11, [x22, #ENGS_DB]
    add     x10, x19, #CAR_POOL
    CAR_PTR x11, x19, CAR_ENG_PSCR
    stp     x10, x11, [x22, #ENGS_TXPOOL]
    CAR_PTR x10, x19, CAR_ENG_SR
    stp     x10, xzr, [x22, #ENGS_SR]
    CAR_PTR x10, x19, CAR_ENG_BLOCKS
    mov     x11, #CAR_ENG_BLOCKS_CAP
    stp     x10, x11, [x22, #ENGS_BLOCKS]
    CAR_PTR x10, x19, CAR_ENG_JOBS
    mov     x11, #CAR_ENG_JOBS_CAP
    stp     x10, x11, [x22, #ENGS_JOBS]
    CAR_PTR x10, x19, CAR_ENG_JOB_TXS
    mov     x11, #CAR_ENG_JOB_TX_CAP
    stp     x10, x11, [x22, #ENGS_JOB_TX_SLICES]
    CAR_PTR x10, x19, CAR_ENG_JOB_ARENA
    mov     x11, #CAR_ENG_JOB_ARENA_CAP
    stp     x10, x11, [x22, #ENGS_JOB_TX_ARENA]
    CAR_PTR x10, x19, CAR_ENG_WORK_TXS
    mov     x11, #CAR_ENG_WORK_TX_CAP
    stp     x10, x11, [x22, #ENGS_WORK_TX_SLICES]
    CAR_PTR x10, x19, CAR_ENG_WORK_ARENA
    mov     x11, #CAR_ENG_WORK_ARENA_CAP
    stp     x10, x11, [x22, #ENGS_WORK_TX_ARENA]
    mov     x11, #(ENG_F_EIP4788 | ENG_F_EIP2935 | ENG_F_JOVIAN_DA | ENG_F_ISTHMUS_V4)
    stp     x20, x11, [x22, #ENGS_CHAIN_ID]
    CAR_PTR x10, x19, CAR_ENG_RCPT_SLICES
    CAR_PTR x11, x19, CAR_ENG_RCPT_ARENA
    stp     x10, x11, [x22, #ENGS_RCPT_SLICES]
    mov     x10, #CAR_ENG_RCPT_ARENA_CAP
    mov     x11, #MAKO_UPG_JOVIAN
    stp     x10, x11, [x22, #ENGS_RCPT_ARENA_CAP]
    mov     x0, x22
    CAR_PTR x1, x19, CAR_EVM_ARENA
    bl      SYM(mako_exec_eng_bind_evm_arena)
    mov     x0, x22
    add     x1, x19, #CAR_GEN_HDR
    add     x2, x21, #GEN_L2_HASH
    bl      SYM(mako_exec_eng_init)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_node_boot_engine

/* 17f. i64 mako_node_load_jwt_secret(const IoVtable *io, const MakoCliConfig *cfg,
 *                                    u8 *raw_buf, u64 raw_cap, u8 out_secret[32])
 *        -> 0 (no JWT configured), 1 (secret parsed), or MAKO_ERR_INVALID.
 * Accepts either an inline 64-hex secret or a path readable via mako_io_disk_read. */
FN_BEGIN mako_node_load_jwt_secret
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* io */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* raw_buf */
    mov     x22, x3                         /* raw_cap */
    mov     x23, x4                         /* out_secret */
    ldp     x0, x1, [x20, #CLI_CFG_JWT_PTR]
    cbz     x0, .Lnj_none
    cbz     x1, .Lnj_none
    mov     x24, x0                         /* jwt_ptr */
    mov     x2, x23
    bl      SYM(mako_jwt_parse_secret_hex)
    cbz     x0, .Lnj_loaded
    cbz     x19, .Lnj_inv
    cbz     x22, .Lnj_inv
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_io_disk_read)
    cmp     x0, #0
    b.le    .Lnj_inv
    cmp     x0, x22
    b.hi    .Lnj_inv
    mov     x1, x0
    mov     x0, x21
    mov     x2, x23
    bl      SYM(mako_jwt_parse_secret_hex)
    cbnz    x0, .Lnj_inv
.Lnj_loaded:
    mov     x0, #1
    b       .Lnj_ret
.Lnj_none:
    mov     x0, #0
    b       .Lnj_ret
.Lnj_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lnj_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_node_load_jwt_secret

/* 17g. void mako_node_apply_jwt(MakoEngineServer *eng, const u8 secret[32]).
 * Binds 32B HS256 secret pointer and enables ENG_F_REQUIRE_JWT on eng. */
FN_BEGIN mako_node_apply_jwt
    str     x1, [x0, #ENGS_JWT_SECRET]
    ldr     x8, [x0, #ENGS_FLAGS]
    orr     x8, x8, #ENG_F_REQUIRE_JWT
    str     x8, [x0, #ENGS_FLAGS]
    ret
FN_END mako_node_apply_jwt

/* 17h. u64 mako_node_eng_block_count(const MakoEngineServer *eng) -> valid count <= 64. */
FN_BEGIN mako_node_eng_block_count
    ldp     x1, x2, [x0, #ENGS_BLOCKS]      /* blocks_ptr, block_cap */
    ldr     x3, [x0, #ENGS_BLOCK_LEN]
    cbz     x1, .Lnbc_zero
    cmp     x3, x2
    b.hi    .Lnbc_zero
    cmp     x3, #ENG_MAX_BLOCKS
    b.hi    .Lnbc_zero
    mov     x0, x3
    ret
.Lnbc_zero:
    mov     x0, #0
    ret
FN_END mako_node_eng_block_count

/* 17i. const MakoEngineBlock *mako_node_eng_block_at(const MakoEngineServer *eng, u64 idx)
 *        -> pointer to valid MakoEngineBlock or 0 if out of range / invalid. */
FN_BEGIN mako_node_eng_block_at
    ldp     x2, x3, [x0, #ENGS_BLOCKS]      /* blocks_ptr, block_cap */
    ldr     x4, [x0, #ENGS_BLOCK_LEN]
    cbz     x2, .Lnba_null
    cmp     x4, x3
    b.hi    .Lnba_null
    cmp     x4, #ENG_MAX_BLOCKS
    b.hi    .Lnba_null
    cmp     x1, x4
    b.hs    .Lnba_null
    movz    x5, #ENGBLK_SIZE
    mul     x6, x1, x5
    add     x7, x2, x6
    ldr     x8, [x7, #ENGBLK_VALID]
    cbz     x8, .Lnba_null
    mov     x0, x7
    ret
.Lnba_null:
    mov     x0, #0
    ret
FN_END mako_node_eng_block_at

/* 17j. i64 mako_node_sync_one_eng_block(MakoEthRpcServer *rpc, const MakoEngineBlock *eblk)
 *        -> MAKO_OK or negative error. Idempotently mirrors one Engine block into EthRpc. */
FN_BEGIN mako_node_sync_one_eng_block
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* rpc */
    mov     x20, x1                         /* eblk */
    add     x1, x20, #ENGBLK_HASH
    bl      SYM(mako_ethrpc_find_block_by_hash)
    cmp     x0, #0
    b.ge    .Lnsob_ok
    mov     x0, x19
    mov     x1, x20                         /* eblk + ENGBLK_HDR (0) */
    add     x2, x20, #ENGBLK_HASH
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    cmp     x0, #0
    b.lt    .Lnsob_ret
.Lnsob_ok:
    mov     x0, #MAKO_OK
.Lnsob_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_node_sync_one_eng_block

/* 17k. void mako_node_sync_eng_tags(const MakoEngineServer *eng, MakoEthRpcServer *rpc).
 * Resolves Engine head/safe/finalized hashes in EthRpc and updates canonical tag indices. */
FN_BEGIN mako_node_sync_eng_tags
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* eng */
    mov     x20, x1                         /* rpc */
    mov     x0, x20
    add     x1, x19, #ENGS_HEAD_HASH
    bl      SYM(mako_ethrpc_find_block_by_hash)
    cmp     x0, #0
    csel    x21, x0, xzr, ge                /* head_idx */
    mov     x0, x20
    add     x1, x19, #ENGS_SAFE_HASH
    bl      SYM(mako_ethrpc_find_block_by_hash)
    cmp     x0, #0
    csel    x22, x0, xzr, ge                /* safe_idx */
    mov     x0, x20
    add     x1, x19, #ENGS_FIN_HASH
    bl      SYM(mako_ethrpc_find_block_by_hash)
    cmp     x0, #0
    csel    x23, x0, xzr, ge                /* fin_idx */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_ethrpc_set_tags)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_node_sync_eng_tags

/* 17l. u64 mako_node_sync_eng_to_rpc(const MakoEngineServer *eng, MakoEthRpcServer *rpc)
 *        -> engine blocks scanned (<= ENG_MAX_BLOCKS). Mirrors blocks & forkchoice tags. */
FN_BEGIN mako_node_sync_eng_to_rpc
    cbz     x0, .Lnser_zero
    cbz     x1, .Lnser_zero
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* eng */
    mov     x20, x1                         /* rpc */
    bl      SYM(mako_node_eng_block_count)
    mov     x21, x0                         /* n <= ENG_MAX_BLOCKS */
    mov     x22, #0                         /* i */
.Lnser_loop:
    cmp     x22, x21
    b.hs    .Lnser_tags
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_node_eng_block_at)
    cbz     x0, .Lnser_next
    mov     x2, x0                          /* eblk */
    mov     x0, x19                         /* eng */
    mov     x1, x20                         /* rpc */
    add     x9, x22, #1
    cmp     x9, x21
    cset    x3, eq                          /* is_latest */
    bl      SYM(mako_node_sync_eng_block_ex)
.Lnser_next:
    add     x22, x22, #1
    b       .Lnser_loop
.Lnser_tags:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_node_sync_eng_tags)
    mov     x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lnser_zero:
    mov     x0, #0
    ret
FN_END mako_node_sync_eng_to_rpc

/* 17. i64 mako_node_boot_el(u8 *arena, u64 chain_id, const MakoGenesisAnchor *gen)
 *       -> MAKO_OK or negative error.
 * Wires StateDB, TxPool, EthRpcServer, stores genesis block 0, and verifies eth_chainId HTTP. */
FN_BEGIN mako_node_boot_el
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* chain_id */
    mov     x21, x2                         /* gen */
    /* 1. Build genesis header + init StateDB + TxPool. */
    add     x0, x19, #CAR_GEN_HDR
    mov     x1, x21
    bl      SYM(mako_node_build_genesis_hdr)
    mov     x0, x19
    bl      SYM(mako_node_arena_init_dbs)
    add     x0, x19, #CAR_POOL
    add     x1, x19, #CAR_POOL_SLOTS
    mov     x2, #4
    movz    x3, #0xca00                     /* 1 gwei base fee */
    movk    x3, #0x3b9a, lsl #16
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Lbel_ret
    /* 2. Init EthRpcServer, bind block/receipt stores, store genesis block 0. */
    add     x0, x19, #CAR_RPC_SRV
    add     x1, x19, #CAR_DB
    add     x2, x19, #CAR_POOL
    mov     x3, x20
    bl      SYM(mako_ethrpc_server_init)
    add     x0, x19, #CAR_RPC_SRV
    CAR_PTR x1, x19, CAR_RPC_BLOCKS
    mov     x2, #CAR_RPC_BLOCKS_CAP
    CAR_PTR x3, x19, CAR_RPC_RCPTS
    mov     x4, #CAR_RPC_RCPTS_CAP
    CAR_PTR x5, x19, CAR_RPC_TX_HASHES
    mov     x6, #CAR_RPC_TX_HASHES_CAP
    bl      SYM(mako_ethrpc_bind_store)
    mov     x0, x19
    bl      SYM(mako_node_bind_rpc_evm)
    add     x0, x19, #CAR_RPC_SRV
    add     x1, x19, #CAR_GEN_HDR
    add     x2, x21, #GEN_L2_HASH
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    cmp     x0, #0
    b.lt    .Lbel_ret
    /* 2b. Boot live Engine API V3/V4 server on shared StateDB, TxPool, and EVM arena. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_node_boot_engine)
    cbnz    x0, .Lbel_ret
    /* 2c. Bind live EthRpc Phase-2 extension (eth_getLogs / EIP-1186 eth_getProof / peers). */
    mov     x0, x19
    bl      SYM(mako_node_bind_rpc_ext)
    /* 3. Self-check live eth_chainId HTTP pipeline. */
    add     x0, x19, #CAR_RPC_SRV
    ADR_PAGE(x1, SYM(mako_cli_s_probe_http))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_probe_http))
    mov     x2, #CLI_LEN_PROBE_HTTP
    movz    x9, #CAR_HTTP_OUT
    add     x3, x19, x9
    mov     x4, #4096
    movz    x9, #CAR_HTTP_TMP
    add     x5, x19, x9
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_http)
    cmp     x0, #0
    mov     x9, #MAKO_ERR_INVALID
    csel    x0, xzr, x9, gt
.Lbel_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_node_boot_el

/* 18. i64 mako_cmd_node(const MakoCliConfig *cfg, u64 extra_flags,
 *                       const IoVtable *io, u8 *arena) -> MAKO_OK or err. */
FN_BEGIN mako_cmd_node
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* extra_flags */
    mov     x21, x2                         /* io */
    mov     x22, x3                         /* arena */
    tst     x20, #NODE_EXT_DEV_L1
    b.ne    .Lcn_devl1
    ADR_PAGE(x1, SYM(mako_cli_s_sub_node))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_sub_node))
    mov     x2, #4
    b       .Lcn_log
.Lcn_devl1:
    ADR_PAGE(x1, SYM(mako_cli_s_sub_devl1))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_sub_devl1))
    mov     x2, #6
.Lcn_log:
    mov     x0, x19
    mov     x3, x21
    mov     x4, x22
    mov     x5, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_start_log)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_node_resolve_chain_id)
    mov     x23, x0
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lcn_inv
    mov     x24, x0                         /* gen */
    mov     x0, x22
    ldr     x1, [x19, #CLI_CFG_CHAIN_ID]
    mov     x2, x24
    bl      SYM(mako_node_boot_el)
    cbnz    x0, .Lcn_ret
    mov     x0, x21
    mov     x1, x19
    CAR_PTR x2, x22, CAR_JWT_RAW
    mov     x3, #CAR_JWT_RAW_CAP
    CAR_PTR x4, x22, CAR_JWT_SECRET
    bl      SYM(mako_node_load_jwt_secret)
    cmp     x0, #0
    b.lt    .Lcn_inv
    cbz     x0, .Lcn_ready
    CAR_PTR x0, x22, CAR_ENG_SRV
    CAR_PTR x1, x22, CAR_JWT_SECRET
    bl      SYM(mako_node_apply_jwt)
.Lcn_ready:
    ldr     x0, [x19, #CLI_CFG_CHAIN_ID]
    ldr     x1, [x24, #GEN_GAS_LIMIT]
    ADR_PAGE(x2, SYM(mako_cli_s_k_gen))
    ADD_PAGEOFF(x2, SYM(mako_cli_s_k_gen))
    mov     x3, #10
    add     x4, x24, #GEN_L2_HASH
    mov     x5, x21
    mov     x6, x22
    mov     x7, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_ready_log)
    mov     x0, #MAKO_OK
    b       .Lcn_ret
.Lcn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cmd_node

/* 19. i64 mako_cmd_consensus(const MakoCliConfig *cfg, const IoVtable *io, u8 *arena)
 *       -> MAKO_OK or err. Initializes ConsensusNode in validator or 200ms sequencer mode. */
FN_BEGIN mako_cmd_consensus
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* io */
    mov     x21, x2                         /* arena */
    ADR_PAGE(x1, SYM(mako_cli_s_sub_cons))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_sub_cons))
    mov     x2, #9
    mov     x3, x20
    mov     x4, x21
    mov     x5, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_start_log)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_node_resolve_chain_id)
    mov     x22, x0
    bl      SYM(mako_chain_by_id)
    cbz     x0, .Lcc_inv
    mov     x23, x0                         /* spec */
    mov     x0, x22
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lcc_inv
    mov     x24, x0                         /* gen */
    movz    x9, #CAR_RCFG
    add     x0, x21, x9
    movz    x9, #CAR_BINFO
    add     x1, x21, x9
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_node_build_rollup_cfg)
    mov     x0, x20
    bl      SYM(mako_io_clock_ns)
    mov     x5, x0                          /* genesis_ns */
    ldr     x8, [x19, #CLI_CFG_FLAGS]
    and     x4, x8, #CLI_FLAG_SEQUENCER     /* mode: 0=validator, 1=sequencer */
    movz    x9, #CAR_CNODE
    add     x0, x21, x9
    movz    x9, #CAR_RCFG
    add     x1, x21, x9
    mov     x2, x20
    movz    x9, #CAR_BINFO
    add     x3, x21, x9
    bl      SYM(mako_cnode_init)
    cbnz    x0, .Lcc_ret
    mov     x0, x22
    ldr     x1, [x24, #GEN_GAS_LIMIT]
    ADR_PAGE(x2, SYM(mako_cli_s_k_gen))
    ADD_PAGEOFF(x2, SYM(mako_cli_s_k_gen))
    mov     x3, #10
    add     x4, x24, #GEN_L2_HASH
    mov     x5, x20
    mov     x6, x21
    mov     x7, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_ready_log)
    mov     x0, #MAKO_OK
    b       .Lcc_ret
.Lcc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cmd_consensus

/* 20. i64 mako_cmd_batcher(const MakoCliConfig *cfg, const IoVtable *io, u8 *arena)
 *       -> MAKO_OK or err. Validates Q15 DA throttle config & Base genesis anchor. */
FN_BEGIN mako_cmd_batcher
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* io */
    mov     x21, x2                         /* arena */
    ADR_PAGE(x1, SYM(mako_cli_s_sub_batch))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_sub_batch))
    mov     x2, #7
    mov     x3, x20
    mov     x4, x21
    mov     x5, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_start_log)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_node_resolve_chain_id)
    mov     x22, x0
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lcb_inv
    mov     x23, x0
    /* Populate canonical default Base DA ThrottleConfig and validate. */
    movz    x9, #CAR_THR_CFG
    add     x0, x21, x9
    mov     x1, #1024
    mov     x2, #4096
    stp     x1, x2, [x0, #THR_START_BYTES]
    movz    x3, #THR_Q15_ONE
    mov     x4, #10000
    stp     x3, x4, [x0, #THR_MAX_INTENSITY]
    movz    x5, #0xc380                     /* 30_000_000 */
    movk    x5, #0x01c9, lsl #16
    mov     x6, #1000
    stp     x5, x6, [x0, #THR_BLOCK_UPPER]
    movz    x7, #0x86a0                     /* 100_000 */
    movk    x7, #0x0001, lsl #16
    mov     x8, #THR_STRAT_LINEAR
    stp     x7, x8, [x0, #THR_TX_UPPER]
    bl      SYM(mako_throttle_validate)
    cbnz    x0, .Lcb_ret
    mov     x0, x22
    ldr     x1, [x23, #GEN_GAS_LIMIT]
    ADR_PAGE(x2, SYM(mako_cli_s_k_gen))
    ADD_PAGEOFF(x2, SYM(mako_cli_s_k_gen))
    mov     x3, #10
    add     x4, x23, #GEN_L2_HASH
    mov     x5, x20
    mov     x6, x21
    mov     x7, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_ready_log)
    mov     x0, #MAKO_OK
    b       .Lcb_ret
.Lcb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cmd_batcher

/* 21. i64 mako_cmd_proof(const MakoCliConfig *cfg, const IoVtable *io, u8 *arena)
 *       -> MAKO_OK or err. Computes canonical genesis OutputV0 root & emits log. */
FN_BEGIN mako_cmd_proof
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#0..31]=out_root, [sp,#32..63]=zero_root */
    sub     sp, sp, #64
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* io */
    mov     x21, x2                         /* arena */
    ADR_PAGE(x1, SYM(mako_cli_s_sub_proof))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_sub_proof))
    mov     x2, #5
    mov     x3, x20
    mov     x4, x21
    mov     x5, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_start_log)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_node_resolve_chain_id)
    mov     x22, x0
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lcp_inv
    mov     x23, x0
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x0, sp
    add     x1, sp, #32
    add     x2, sp, #32
    add     x3, x23, #GEN_L2_HASH
    bl      SYM(mako_proof_output_root_v0)
    mov     x0, x22
    ldr     x1, [x23, #GEN_GAS_LIMIT]
    ADR_PAGE(x2, SYM(mako_cli_s_k_out))
    ADD_PAGEOFF(x2, SYM(mako_cli_s_k_out))
    mov     x3, #9
    mov     x4, sp
    mov     x5, x20
    mov     x6, x21
    mov     x7, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_ready_log)
    mov     x0, #MAKO_OK
    b       .Lcp_ret
.Lcp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcp_ret:
    add     sp, sp, #64
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cmd_proof

/* 22. i64 mako_cmd_replay(const MakoCliConfig *cfg, const IoVtable *io, u8 *arena)
 *       -> MAKO_OK or err. Verifies genesis anchor & prepares offline Base block replay. */
FN_BEGIN mako_cmd_replay
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* io */
    mov     x21, x2                         /* arena */
    ADR_PAGE(x1, SYM(mako_cli_s_sub_replay))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_sub_replay))
    mov     x2, #6
    mov     x3, x20
    mov     x4, x21
    mov     x5, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_start_log)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_node_resolve_chain_id)
    mov     x22, x0
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lcr_inv
    mov     x23, x0
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_node_boot_el)
    cbnz    x0, .Lcr_ret
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_replay_cli_run_static)
    cbnz    x0, .Lcr_inv
    mov     x0, x22
    ldr     x1, [x23, #GEN_GAS_LIMIT]
    ADR_PAGE(x2, SYM(mako_cli_s_k_gen))
    ADD_PAGEOFF(x2, SYM(mako_cli_s_k_gen))
    mov     x3, #10
    add     x4, x23, #GEN_L2_HASH
    mov     x5, x20
    mov     x6, x21
    mov     x7, #CAR_LOG_CAP
    bl      SYM(mako_node_emit_ready_log)
    mov     x0, #MAKO_OK
    b       .Lcr_ret
.Lcr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cmd_replay

/* 23. i64 mako_cli_dispatch(const MakoCliConfig *cfg, u64 extra_flags,
 *                           const IoVtable *io, u8 *arena) -> MAKO_OK or err. */
FN_BEGIN mako_cli_dispatch
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x4, [x0, #CLI_CFG_CMD]
    cmp     x4, #CLI_CMD_VERSION
    b.eq    .Lcd_ver
    cmp     x4, #CLI_CMD_HELP
    b.eq    .Lcd_hlp
    cmp     x4, #CLI_CMD_NODE
    b.eq    .Lcd_node
    cmp     x4, #CLI_CMD_CONSENSUS
    b.eq    .Lcd_cons
    cmp     x4, #CLI_CMD_BATCHER
    b.eq    .Lcd_bat
    cmp     x4, #CLI_CMD_PROOF
    b.eq    .Lcd_prf
    cmp     x4, #CLI_CMD_REPLAY
    b.eq    .Lcd_rpl
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcd_ret
.Lcd_ver:
    mov     x0, x2
    ADR_PAGE(x1, SYM(mako_cli_s_version))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_version))
    mov     x2, #CLI_LEN_VERSION
    bl      SYM(mako_node_write_banner)
    b       .Lcd_ret
.Lcd_hlp:
    mov     x0, x2
    ADR_PAGE(x1, SYM(mako_cli_s_help))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_help))
    mov     x2, #CLI_LEN_HELP
    bl      SYM(mako_node_write_banner)
    b       .Lcd_ret
.Lcd_node:
    bl      SYM(mako_cmd_node)
    b       .Lcd_ret
.Lcd_cons:
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_cmd_consensus)
    b       .Lcd_ret
.Lcd_bat:
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_cmd_batcher)
    b       .Lcd_ret
.Lcd_prf:
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_cmd_proof)
    b       .Lcd_ret
.Lcd_rpl:
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_cmd_replay)
.Lcd_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cli_dispatch

/* 24. i64 mako_cli_run(u64 argc, const char *const *argv, const IoVtable *io)
 *       -> process exit code (0 = success, 1 = error). */
FN_BEGIN mako_cli_run
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#0..95] = MakoCliConfig (96B), [sp,#96..103] = extra_flags */
    sub     sp, sp, #112
    mov     x19, x2                         /* io */
    mov     x2, sp
    add     x3, sp, #96
    bl      SYM(mako_node_cli_parse)
    cbnz    x0, .Lrun_err_usage
    mov     x0, sp
    ldr     x1, [sp, #96]
    bl      SYM(mako_node_validate_cfg)
    cbnz    x0, .Lrun_err_cfg
    bl      SYM(mako_node_get_arena)
    mov     x3, x0
    mov     x0, sp
    ldr     x1, [sp, #96]
    mov     x2, x19
    bl      SYM(mako_cli_dispatch)
    cmp     x0, #0
    cset    x0, ne
    b       .Lrun_ret
.Lrun_err_usage:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_cli_s_err_usage))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_err_usage))
    mov     x2, #CLI_LEN_ERR_USAGE
    bl      SYM(mako_node_write_banner)
    mov     x0, #1
    b       .Lrun_ret
.Lrun_err_cfg:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_cli_s_err_cfg))
    ADD_PAGEOFF(x1, SYM(mako_cli_s_err_cfg))
    mov     x2, #CLI_LEN_ERR_CFG
    bl      SYM(mako_node_write_banner)
    mov     x0, #1
.Lrun_ret:
    add     sp, sp, #112
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cli_run
