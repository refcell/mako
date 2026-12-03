/* Zero-alloc CLI subcommand and flag parser for mako in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli_defs.inc"

SECTION_RODATA
L_cmd_node:      .ascii "node"
L_cmd_cons:      .ascii "consensus"
L_cmd_batcher:   .ascii "batcher"
L_cmd_proof:     .ascii "proof"
L_cmd_replay:    .ascii "replay"
L_cmd_version:   .ascii "version"
L_cmd_vflag:     .ascii "--version"
L_cmd_help:      .ascii "help"
L_cmd_hflag:     .ascii "--help"
L_flg_chain:     .ascii "--chain-id"
L_flg_http:      .ascii "--http-port"
L_flg_auth:      .ascii "--authrpc-port"
L_flg_metrics:   .ascii "--metrics-port"
L_flg_log:       .ascii "--log-level"
L_flg_data:      .ascii "--datadir"
L_flg_jwt:       .ascii "--jwt-secret"
L_flg_seq:       .ascii "--sequencer"
L_flg_dev:       .ascii "--dev"

/* void mako_cli_config_default(MakoCliConfig *cfg).
 * Populates canonical Base L2 defaults (chain_id=8453, http=8545, auth=8551, metrics=9001). */
FN_BEGIN mako_cli_config_default
    mov     x1, #CLI_CMD_NONE
    movz    x2, #CLI_DEFAULT_CHAIN_ID
    stp     x1, x2, [x0, #CLI_CFG_CMD]
    movz    x1, #CLI_DEFAULT_HTTP_PORT
    movz    x2, #CLI_DEFAULT_AUTH_PORT
    stp     x1, x2, [x0, #CLI_CFG_HTTP_PORT]
    movz    x1, #CLI_DEFAULT_MET_PORT
    mov     x2, #LOG_LEVEL_INFO
    stp     x1, x2, [x0, #CLI_CFG_METRICS_PORT]
    stp     xzr, xzr, [x0, #CLI_CFG_DATADIR_PTR]
    stp     xzr, xzr, [x0, #CLI_CFG_JWT_PTR]
    stp     xzr, xzr, [x0, #CLI_CFG_FLAGS]
    ret
FN_END mako_cli_config_default

/* i64 mako_cli_match_word(const u8 *s, u64 slen, const u8 *lit, u64 llen) -> 1 iff equal. */
FN_BEGIN mako_cli_match_word
    cmp     x1, x3
    b.ne    .Lcmw_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lcmw_no:
    mov     x0, #0
    ret
FN_END mako_cli_match_word

/* i64 mako_cli_parse_meta_cmd(const u8 *arg, u64 len) -> VERSION/HELP or MAKO_ERR_INVALID. */
FN_BEGIN mako_cli_parse_meta_cmd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_cmd_version)
    ADD_PAGEOFF(x2, L_cmd_version)
    mov     x3, #7
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpme_ver
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_vflag)
    ADD_PAGEOFF(x2, L_cmd_vflag)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpme_ver
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_help)
    ADD_PAGEOFF(x2, L_cmd_help)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpme_hlp
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_hflag)
    ADD_PAGEOFF(x2, L_cmd_hflag)
    mov     x3, #6
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpme_hlp
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcpme_ret
.Lcpme_ver:
    mov     x0, #CLI_CMD_VERSION
    b       .Lcpme_ret
.Lcpme_hlp:
    mov     x0, #CLI_CMD_HELP
.Lcpme_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_cli_parse_meta_cmd

/* i64 mako_cli_parse_cmd(const u8 *arg, u64 len) -> CLI_CMD_* (1..7) or MAKO_ERR_INVALID. */
FN_BEGIN mako_cli_parse_cmd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_cmd_node)
    ADD_PAGEOFF(x2, L_cmd_node)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpc_node
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_cons)
    ADD_PAGEOFF(x2, L_cmd_cons)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpc_cons
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_batcher)
    ADD_PAGEOFF(x2, L_cmd_batcher)
    mov     x3, #7
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpc_bat
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_proof)
    ADD_PAGEOFF(x2, L_cmd_proof)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpc_prf
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_cmd_replay)
    ADD_PAGEOFF(x2, L_cmd_replay)
    mov     x3, #6
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpc_rep
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_cli_parse_meta_cmd)
    b       .Lcpc_ret
.Lcpc_node:
    mov     x0, #CLI_CMD_NODE
    b       .Lcpc_ret
.Lcpc_cons:
    mov     x0, #CLI_CMD_CONSENSUS
    b       .Lcpc_ret
.Lcpc_bat:
    mov     x0, #CLI_CMD_BATCHER
    b       .Lcpc_ret
.Lcpc_prf:
    mov     x0, #CLI_CMD_PROOF
    b       .Lcpc_ret
.Lcpc_rep:
    mov     x0, #CLI_CMD_REPLAY
    b       .Lcpc_ret
.Lcpc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_cli_parse_cmd

/* i64 mako_cli_parse_num_flag(const u8 *k, u64 klen, const u8 *v, u64 vlen, MakoCliConfig *cfg)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses --chain-id / --*-port / --log-level numeric flags. */
FN_BEGIN mako_cli_parse_num_flag
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* parsed=[sp,#64] */
    mov     x19, x0                     /* k */
    mov     x20, x1                     /* klen */
    mov     x21, x4                     /* cfg */
    mov     x0, x2                      /* v */
    mov     x1, x3                      /* vlen */
    add     x2, sp, #64
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lcpnf_inv
    ldr     x22, [sp, #64]              /* parsed u64 */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_chain)
    ADD_PAGEOFF(x2, L_flg_chain)
    mov     x3, #10
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpnf_chain
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_http)
    ADD_PAGEOFF(x2, L_flg_http)
    mov     x3, #11
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpnf_http
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_auth)
    ADD_PAGEOFF(x2, L_flg_auth)
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpnf_auth
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_metrics)
    ADD_PAGEOFF(x2, L_flg_metrics)
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpnf_met
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_log)
    ADD_PAGEOFF(x2, L_flg_log)
    mov     x3, #11
    bl      SYM(mako_cli_match_word)
    cbz     x0, .Lcpnf_inv
    cmp     x22, #LOG_LEVEL_TRACE
    b.hi    .Lcpnf_inv
    mov     x23, #CLI_CFG_LOG_LEVEL
    b       .Lcpnf_store
.Lcpnf_chain:
    mov     x23, #CLI_CFG_CHAIN_ID
    b       .Lcpnf_store
.Lcpnf_http:
    mov     x23, #CLI_CFG_HTTP_PORT
    b       .Lcpnf_port
.Lcpnf_auth:
    mov     x23, #CLI_CFG_AUTH_PORT
    b       .Lcpnf_port
.Lcpnf_met:
    mov     x23, #CLI_CFG_METRICS_PORT
.Lcpnf_port:
    movz    x24, #0xffff
    cmp     x22, x24
    b.hi    .Lcpnf_inv
.Lcpnf_store:
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, x3]
    mov     x0, #MAKO_OK
    ret
.Lcpnf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cli_parse_num_flag

/* i64 mako_cli_parse_flag(const u8 *arg, u64 len, MakoCliConfig *cfg)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_cli_parse_flag
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* arg */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* cfg */
    /* Find '=' separator for --key=val flags */
    mov     x1, #0
    mov     x2, x20
    mov     w3, #61                     /* '=' */
    bl      SYM(mako_http_find_byte)
    cmp     x0, #0
    b.lt    .Lcpf_bool
    mov     x22, x0                     /* eq_pos = klen */
    add     x23, x19, x22
    add     x23, x23, #1                /* v = arg + eq_pos + 1 */
    sub     x24, x20, x22
    sub     x24, x24, #1                /* vlen */
    cbz     x24, .Lcpf_inv
    /* Check string flags: --datadir= and --jwt-secret= */
    mov     x0, x19
    mov     x1, x22
    ADR_PAGE(x2, L_flg_data)
    ADD_PAGEOFF(x2, L_flg_data)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpf_data
    mov     x0, x19
    mov     x1, x22
    ADR_PAGE(x2, L_flg_jwt)
    ADD_PAGEOFF(x2, L_flg_jwt)
    mov     x3, #12
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpf_jwt
    /* Numeric flags */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x21
    bl      SYM(mako_cli_parse_num_flag)
    b       .Lcpf_ret
.Lcpf_data:
    stp     x23, x24, [x21, #CLI_CFG_DATADIR_PTR]
    mov     x0, #MAKO_OK
    b       .Lcpf_ret
.Lcpf_jwt:
    stp     x23, x24, [x21, #CLI_CFG_JWT_PTR]
    mov     x0, #MAKO_OK
    b       .Lcpf_ret
.Lcpf_bool:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_seq)
    ADD_PAGEOFF(x2, L_flg_seq)
    mov     x3, #11
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpf_seq
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flg_dev)
    ADD_PAGEOFF(x2, L_flg_dev)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbz     x0, .Lcpf_inv
    ldr     x1, [x21, #CLI_CFG_FLAGS]
    orr     x1, x1, #CLI_FLAG_DEV
    str     x1, [x21, #CLI_CFG_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lcpf_ret
.Lcpf_seq:
    ldr     x1, [x21, #CLI_CFG_FLAGS]
    orr     x1, x1, #CLI_FLAG_SEQUENCER
    str     x1, [x21, #CLI_CFG_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lcpf_ret
.Lcpf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcpf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cli_parse_flag

/* i64 mako_cli_parse_argv(u64 argc, const char *const *argv, MakoCliConfig *cfg)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS (argc > 64). */
FN_BEGIN mako_cli_parse_argv
    cmp     x0, #CLI_MAX_ARGC
    b.hi    .Lcpa_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* argc */
    mov     x20, x1                     /* argv */
    mov     x21, x2                     /* cfg */
    mov     x0, x21
    bl      SYM(mako_cli_config_default)
    cmp     x19, #1
    b.ls    .Lcpa_help
    ldr     x22, [x20, #8]              /* argv[1] = subcommand */
    mov     x0, x22
    mov     x1, #CLI_MAX_ARG_LEN
    bl      SYM(mako_cstr_len_bounded)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_cli_parse_cmd)
    cmp     x0, #0
    b.lt    .Lcpa_inv
    str     x0, [x21, #CLI_CFG_CMD]
    mov     x23, #2                     /* i = 2 */
.Lcpa_loop:
    cmp     x23, x19
    b.hs    .Lcpa_ok
    ldr     x22, [x20, x23, lsl #3]     /* argv[i] */
    mov     x0, x22
    mov     x1, #CLI_MAX_ARG_LEN
    bl      SYM(mako_cstr_len_bounded)
    mov     x1, x0
    mov     x0, x22
    mov     x2, x21
    bl      SYM(mako_cli_parse_flag)
    cbnz    x0, .Lcpa_ret
    add     x23, x23, #1
    b       .Lcpa_loop
.Lcpa_help:
    mov     x1, #CLI_CMD_HELP
    str     x1, [x21, #CLI_CFG_CMD]
.Lcpa_ok:
    mov     x0, #MAKO_OK
    b       .Lcpa_ret
.Lcpa_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcpa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcpa_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_cli_parse_argv
