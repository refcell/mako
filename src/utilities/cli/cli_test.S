/* Native AArch64 unit tests for CLI subcommand/flag parser and structured logfmt logger. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "cli_defs.inc"

SECTION_RODATA
L_a0:        .asciz "mako"
L_a_node:    .asciz "node"
L_a_cons:    .asciz "consensus"
L_a_ver:     .asciz "version"
L_a_cid:     .asciz "--chain-id=84532"
L_a_http:    .asciz "--http-port=9545"
L_a_auth:    .asciz "--authrpc-port=9551"
L_a_met:     .asciz "--metrics-port=9100"
L_a_lvl:     .asciz "--log-level=3"
L_a_data:    .asciz "--datadir=/var/lib/mako"
L_a_jwt:     .asciz "--jwt-secret=jwt.hex"
L_a_seq:     .asciz "--sequencer"
L_a_badport: .asciz "--http-port=70000"
L_a_unknown: .asciz "--bogus=1"

L_l_msg:     .ascii "block sealed"
L_l_kslot:   .ascii "slot"
L_l_khash:   .ascii "hash"
L_l_krole:   .ascii "role"
L_l_vseq:    .ascii "sequencer"
L_l_exp:
    .ascii "ts=200000000 level=INFO msg=\"block sealed\" "
    .ascii "slot=42 hash=0x000000000000cafe role=\"sequencer\"\n"
L_l_exp_end:

SECTION_RELRO
.p2align 3
L_argv_ok:
    .quad L_a0, L_a_node, L_a_cid, L_a_http, L_a_auth, L_a_met, L_a_lvl, L_a_data, L_a_jwt, L_a_seq
L_argv_badport:
    .quad L_a0, L_a_cons, L_a_badport
L_argv_unknown:
    .quad L_a0, L_a_ver, L_a_unknown

/* Mock IoVtable write sink: copies bytes to ctx buffer and returns len. */
FN_LOCAL L_log_sink_write
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 1: CLI subcommands, flag overrides, default values, and invalid flag/port rejection. */
FN_BEGIN mako_test_cli_parser_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* cfg=[sp,#16..111] (96 bytes) */

    /* Parse full 10-arg node invocation */
    mov     x0, #10
    ADR_PAGE(x1, L_argv_ok)
    ADD_PAGEOFF(x1, L_argv_ok)
    add     x2, sp, #16
    bl      SYM(mako_cli_parse_argv)
    cbnz    x0, .Lct_fail

    ldr     x1, [sp, #16 + CLI_CFG_CMD]
    cmp     x1, #CLI_CMD_NODE
    b.ne    .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_CHAIN_ID]
    movz    x2, #0x4a34                 /* 84532 = 0x14a34 */
    movk    x2, #0x0001, lsl #16
    cmp     x1, x2
    b.ne    .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_HTTP_PORT]
    movz    x2, #9545
    cmp     x1, x2
    b.ne    .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_LOG_LEVEL]
    cmp     x1, #LOG_LEVEL_DEBUG
    b.ne    .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_FLAGS]
    cmp     x1, #CLI_FLAG_SEQUENCER
    b.ne    .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_JWT_LEN]
    cmp     x1, #7
    b.ne    .Lct_fail

    /* Empty argv (argc=1) -> CLI_CMD_HELP with Base mainnet defaults */
    mov     x0, #1
    ADR_PAGE(x1, L_argv_ok)
    ADD_PAGEOFF(x1, L_argv_ok)
    add     x2, sp, #16
    bl      SYM(mako_cli_parse_argv)
    cbnz    x0, .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_CMD]
    cmp     x1, #CLI_CMD_HELP
    b.ne    .Lct_fail
    ldr     x1, [sp, #16 + CLI_CFG_CHAIN_ID]
    movz    x2, #CLI_DEFAULT_CHAIN_ID
    cmp     x1, x2
    b.ne    .Lct_fail

    /* Out-of-range port (> 65535) -> MAKO_ERR_INVALID */
    mov     x0, #3
    ADR_PAGE(x1, L_argv_badport)
    ADD_PAGEOFF(x1, L_argv_badport)
    add     x2, sp, #16
    bl      SYM(mako_cli_parse_argv)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lct_fail

    /* Unknown flag -> MAKO_ERR_INVALID */
    mov     x0, #3
    ADR_PAGE(x1, L_argv_unknown)
    ADD_PAGEOFF(x1, L_argv_unknown)
    add     x2, sp, #16
    bl      SYM(mako_cli_parse_argv)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lct_fail

    /* argc > 64 -> MAKO_ERR_BOUNDS */
    mov     x0, #65
    ADR_PAGE(x1, L_argv_ok)
    ADD_PAGEOFF(x1, L_argv_ok)
    add     x2, sp, #16
    bl      SYM(mako_cli_parse_argv)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lct_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #144
    ret
.Lct_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_cli_parser_vectors

/* Test 2: Structured logfmt key=value formatting and IoVtable flush verification. */
FN_BEGIN mako_test_cli_structured_log
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* w=[sp,#16..39], vt=[sp,#48..111], scratch=[sp,#128..319] (192), sink=[sp,#320..511] (192) */

    add     x0, sp, #16
    add     x1, sp, #128
    mov     x2, #192
    bl      SYM(mako_json_w_init)

    add     x0, sp, #16
    movz    x1, #0xc200
    movk    x1, #0x0beb, lsl #16        /* 200_000_000 ns */
    mov     x2, #LOG_LEVEL_INFO
    ADR_PAGE(x3, L_l_msg)
    ADD_PAGEOFF(x3, L_l_msg)
    mov     x4, #12
    bl      SYM(mako_log_begin)
    cbnz    x0, .Lcl_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_l_kslot)
    ADD_PAGEOFF(x1, L_l_kslot)
    mov     x2, #4
    mov     x3, #42
    bl      SYM(mako_log_kv_u64)
    cbnz    x0, .Lcl_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_l_khash)
    ADD_PAGEOFF(x1, L_l_khash)
    mov     x2, #4
    movz    x3, #0xcafe
    bl      SYM(mako_log_kv_hex64)
    cbnz    x0, .Lcl_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_l_krole)
    ADD_PAGEOFF(x1, L_l_krole)
    mov     x2, #4
    ADR_PAGE(x3, L_l_vseq)
    ADD_PAGEOFF(x3, L_l_vseq)
    mov     x4, #9
    bl      SYM(mako_log_kv_str)
    cbnz    x0, .Lcl_fail

    /* Flush through mock IoVtable into sink=[sp,#320] */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    add     x0, sp, #320
    str     x0, [sp, #48 + IO_VT_CTX]
    ADR_PAGE(x1, L_log_sink_write)
    ADD_PAGEOFF(x1, L_log_sink_write)
    str     x1, [sp, #48 + IO_VT_WRITE]

    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_log_flush)
    mov     x2, #(L_l_exp_end - L_l_exp)
    cmp     x0, x2
    b.ne    .Lcl_fail

    /* Verify exact logfmt line and writer reset to 0 */
    ldr     x1, [sp, #16 + JSON_W_LEN]
    cbnz    x1, .Lcl_fail
    add     x0, sp, #320
    ADR_PAGE(x1, L_l_exp)
    ADD_PAGEOFF(x1, L_l_exp)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lcl_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
.Lcl_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_cli_structured_log
