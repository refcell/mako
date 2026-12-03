/* Native AArch64 tests for zero-alloc KEY=VALUE env/config file parser & MAKO_* overrides. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli_defs.inc"

.text

FN_BEGIN mako_test_cli_env_parser
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [sp+16..111] = MakoCliConfig (96B)
     * [sp+112]     = applied_out (8B) */

    /* 1. Initialize defaults and apply realistic Base Sepolia .env config file */
    add     x0, sp, #16
    bl      SYM(mako_cli_config_default)

    ADR_PAGE(x0, L_evt_good)
    ADD_PAGEOFF(x0, L_evt_good)
    mov     x1, #(L_evt_good_end - L_evt_good)
    add     x2, sp, #16
    add     x3, sp, #112
    bl      SYM(mako_env_parse_file)
    cbnz    x0, .Levt_fail

    /* 7 known MAKO_* keys applied (OTHER_KEY ignored, comment & blank skipped) */
    ldr     x8, [sp, #112]
    cmp     x8, #7
    b.ne    .Levt_fail

    /* Verify chain_id=84532 (0x14A34), http=18545, auth=18551, metrics=19001, log=debug */
    ldr     x8, [sp, #(16 + CLI_CFG_CHAIN_ID)]
    movz    x9, #0x4A34
    movk    x9, #0x0001, lsl #16
    cmp     x8, x9
    b.ne    .Levt_fail
    ldr     x8, [sp, #(16 + CLI_CFG_HTTP_PORT)]
    movz    x9, #18545
    cmp     x8, x9
    b.ne    .Levt_fail
    ldr     x8, [sp, #(16 + CLI_CFG_AUTH_PORT)]
    movz    x9, #18551
    cmp     x8, x9
    b.ne    .Levt_fail
    ldr     x8, [sp, #(16 + CLI_CFG_LOG_LEVEL)]
    cmp     x8, #LOG_LEVEL_DEBUG
    b.ne    .Levt_fail
    /* Quoted datadir "/var/lib/mako base" -> length 18 */
    ldr     x8, [sp, #(16 + CLI_CFG_DATADIR_LEN)]
    cmp     x8, #18
    b.ne    .Levt_fail
    /* Flags: MAKO_SEQUENCER=true (1), MAKO_DEV=off (0) -> flags == 1 */
    ldr     x8, [sp, #(16 + CLI_CFG_FLAGS)]
    cmp     x8, #CLI_FLAG_SEQUENCER
    b.ne    .Levt_fail

    /* 2. Reject invalid identifier starting with digit ("1BAD=foo") */
    ADR_PAGE(x0, L_evt_bad_key)
    ADD_PAGEOFF(x0, L_evt_bad_key)
    mov     x1, #(L_evt_bad_key_end - L_evt_bad_key)
    add     x2, sp, #16
    add     x3, sp, #112
    bl      SYM(mako_env_parse_file)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Levt_fail

    /* 3. Reject unclosed quote (MAKO_DATADIR="/unclosed) */
    ADR_PAGE(x0, L_evt_bad_quote)
    ADD_PAGEOFF(x0, L_evt_bad_quote)
    mov     x1, #(L_evt_bad_quote_end - L_evt_bad_quote)
    add     x2, sp, #16
    add     x3, sp, #112
    bl      SYM(mako_env_parse_file)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Levt_fail

    /* 4. Reject out-of-range port (MAKO_HTTP_PORT=70000) */
    ADR_PAGE(x0, L_evt_bad_port)
    ADD_PAGEOFF(x0, L_evt_bad_port)
    mov     x1, #(L_evt_bad_port_end - L_evt_bad_port)
    add     x2, sp, #16
    add     x3, sp, #112
    bl      SYM(mako_env_parse_file)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Levt_fail

    mov     x0, #0
    b       .Levt_ret
.Levt_fail:
    mov     x0, #1
.Levt_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
FN_END mako_test_cli_env_parser

SECTION_RODATA
L_evt_good:
    .ascii "# Base Sepolia node overrides\n"
    .ascii "   \r\n"
    .ascii "MAKO_CHAIN_ID=84532\r\n"
    .ascii "  MAKO_HTTP_PORT=18545  \n"
    .ascii "MAKO_AUTHRPC_PORT=18551\n"
    .ascii "MAKO_LOG_LEVEL=debug\n"
    .ascii "MAKO_DATADIR=\"/var/lib/mako base\"\n"
    .ascii "MAKO_SEQUENCER=true\n"
    .ascii "MAKO_DEV=off\n"
    .ascii "OTHER_IGNORED_VAR=hello\n"
L_evt_good_end:
L_evt_bad_key:
    .ascii "1BAD=foo\n"
L_evt_bad_key_end:
L_evt_bad_quote:
    .ascii "MAKO_DATADIR=\"/unclosed\n"
L_evt_bad_quote_end:
L_evt_bad_port:
    .ascii "MAKO_HTTP_PORT=70000\n"
L_evt_bad_port_end:
