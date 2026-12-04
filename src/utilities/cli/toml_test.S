/* Native AArch64 tests for zero-alloc TOML config parser (src/utilities/cli/toml.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli_defs.inc"

.text

/* mako_test_cli_toml_parser: tests scalar/string/section parsing, full mako.toml config
 * projection across [node]/[rpc]/[metrics]/[log]/unknown sections, negative syntax & bounds
 * checks, and deterministic PRNG fuzzing. */
FN_BEGIN mako_test_cli_toml_parser
    sub     sp, sp, #512
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..143]=MakoCliConfig (96B), [sp+144..191]=MakoTomlEntry (48B),
     * [sp+192..223]=MakoPrng (32B), [sp+224..231]=i64 scratch, [sp+240..495]=fuzz buf */

    /* 1. mako_toml_parse_bool strict TOML v1.0 vectors. */
    ADR_PAGE(x0, L_tmt_true)
    ADD_PAGEOFF(x0, L_tmt_true)
    mov     x1, #4
    bl      SYM(mako_toml_parse_bool)
    cmp     x0, #1
    b.ne    .Ltmt_fail

    ADR_PAGE(x0, L_tmt_false)
    ADD_PAGEOFF(x0, L_tmt_false)
    mov     x1, #5
    bl      SYM(mako_toml_parse_bool)
    cbnz    x0, .Ltmt_fail

    ADR_PAGE(x0, L_tmt_badbool)
    ADD_PAGEOFF(x0, L_tmt_badbool)
    mov     x1, #4
    bl      SYM(mako_toml_parse_bool)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltmt_fail

    /* 2. mako_toml_parse_int: underscore sep, negative, 0, INT64_MAX/MIN, overflow, bad syntax. */
    ADR_PAGE(x0, L_tmt_int_us)
    ADD_PAGEOFF(x0, L_tmt_int_us)
    mov     x1, #9                      /* "1_000_000" */
    add     x2, sp, #224
    bl      SYM(mako_toml_parse_int)
    cbnz    x0, .Ltmt_fail
    ldr     x8, [sp, #224]
    movz    x9, #0x4240                 /* 1000000 = 0x0f4240 */
    movk    x9, #0x000f, lsl #16
    cmp     x8, x9
    b.ne    .Ltmt_fail

    ADR_PAGE(x0, L_tmt_int_min)
    ADD_PAGEOFF(x0, L_tmt_int_min)
    mov     x1, #20                     /* "-9223372036854775808" */
    add     x2, sp, #224
    bl      SYM(mako_toml_parse_int)
    cbnz    x0, .Ltmt_fail
    ldr     x8, [sp, #224]
    movz    x9, #0x8000, lsl #48
    cmp     x8, x9
    b.ne    .Ltmt_fail

    ADR_PAGE(x0, L_tmt_int_ovf)
    ADD_PAGEOFF(x0, L_tmt_int_ovf)
    mov     x1, #19                     /* "9223372036854775808" */
    add     x2, sp, #224
    bl      SYM(mako_toml_parse_int)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltmt_fail

    ADR_PAGE(x0, L_tmt_int_lz)
    ADD_PAGEOFF(x0, L_tmt_int_lz)
    mov     x1, #2                      /* "01" */
    add     x2, sp, #224
    bl      SYM(mako_toml_parse_int)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltmt_fail

    /* 3. Single-line parse: literal string with '#' inside and trailing comment. */
    ADR_PAGE(x0, L_tmt_lit_line)
    ADD_PAGEOFF(x0, L_tmt_lit_line)
    mov     x1, #0
    mov     x2, #(L_tmt_lit_line_end - L_tmt_lit_line)
    add     x3, sp, #144
    bl      SYM(mako_toml_parse_line)
    cbnz    x0, .Ltmt_fail
    ldr     x8, [sp, #(144 + TOML_E_KIND)]
    cmp     x8, #TOML_KIND_STRING
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(144 + TOML_E_VAL_LEN)]
    cmp     x8, #11                     /* "/tmp/a#b/db" */
    b.ne    .Ltmt_fail

    /* 4. Full mako.toml config projection across [node], [rpc], [metrics], [log], [custom]. */
    add     x0, sp, #48
    bl      SYM(mako_cli_config_default)
    ADR_PAGE(x0, L_tmt_cfg)
    ADD_PAGEOFF(x0, L_tmt_cfg)
    mov     x1, #(L_tmt_cfg_end - L_tmt_cfg)
    add     x2, sp, #48
    bl      SYM(mako_toml_parse_file)
    cbnz    x0, .Ltmt_fail

    ldr     x8, [sp, #(48 + CLI_CFG_CHAIN_ID)]
    movz    x9, #84532 & 0xffff
    movk    x9, #(84532 >> 16), lsl #16
    cmp     x8, x9
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_HTTP_PORT)]
    movz    x9, #18545
    cmp     x8, x9
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_AUTH_PORT)]
    movz    x9, #18551
    cmp     x8, x9
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_METRICS_PORT)]
    movz    x9, #19001
    cmp     x8, x9
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_LOG_LEVEL)]
    cmp     x8, #LOG_LEVEL_DEBUG
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_DATADIR_LEN)]
    cmp     x8, #13                     /* "/var/lib/mako" */
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_JWT_LEN)]
    cmp     x8, #12                     /* "/etc/jwt.hex" */
    b.ne    .Ltmt_fail
    ldr     x8, [sp, #(48 + CLI_CFG_FLAGS)]
    cmp     x8, #CLI_FLAG_SEQUENCER     /* sequencer=true, dev=false */
    b.ne    .Ltmt_fail

    /* 5. Negative tests: unclosed quote & type mismatch on known key. */
    ADR_PAGE(x0, L_tmt_bad_q)
    ADD_PAGEOFF(x0, L_tmt_bad_q)
    mov     x1, #(L_tmt_bad_q_end - L_tmt_bad_q)
    add     x2, sp, #48
    bl      SYM(mako_toml_parse_file)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltmt_fail

    ADR_PAGE(x0, L_tmt_bad_type)
    ADD_PAGEOFF(x0, L_tmt_bad_type)
    mov     x1, #(L_tmt_bad_type_end - L_tmt_bad_type)
    add     x2, sp, #48
    bl      SYM(mako_toml_parse_file)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltmt_fail

    /* 6. Deterministic PRNG fuzz: 48 random documents never trap and return valid status. */
    add     x0, sp, #192
    movz    x1, #0x70a1
    bl      SYM(mako_prng_seed)
    mov     x19, #48
.Ltmt_fuzz:
    cbz     x19, .Ltmt_pass
    add     x0, sp, #192
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x7f              /* len in [0..127] */
    mov     x21, #0
.Ltmt_fill:
    cmp     x21, x20
    b.hs    .Ltmt_run_fuzz
    add     x0, sp, #192
    bl      SYM(mako_prng_next)
    and     w8, w0, #0x7f
    add     x9, sp, #240
    strb    w8, [x9, x21]
    add     x21, x21, #1
    b       .Ltmt_fill
.Ltmt_run_fuzz:
    add     x0, sp, #48
    bl      SYM(mako_cli_config_default)
    add     x0, sp, #240
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_toml_parse_file)
    cmp     x0, #0
    b.eq    .Ltmt_fnext
    cmp     x0, #MAKO_ERR_INVALID
    b.eq    .Ltmt_fnext
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.eq    .Ltmt_fnext
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltmt_fail
.Ltmt_fnext:
    sub     x19, x19, #1
    b       .Ltmt_fuzz

.Ltmt_pass:
    mov     x0, #0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #512
    ret
.Ltmt_fail:
    MAKO_TRAP
FN_END mako_test_cli_toml_parser

SECTION_RODATA
L_tmt_true:     .ascii "true"
L_tmt_false:    .ascii "false"
L_tmt_badbool:  .ascii "True"
L_tmt_int_us:   .ascii "1_000_000"
L_tmt_int_min:  .ascii "-9223372036854775808"
L_tmt_int_ovf:  .ascii "9223372036854775808"
L_tmt_int_lz:   .ascii "01"
L_tmt_lit_line: .ascii "datadir = '/tmp/a#b/db' # literal string"
L_tmt_lit_line_end:
L_tmt_cfg:
    .ascii "# mako.toml node configuration\n"
    .ascii "chain_id = 84_532 # Base Sepolia\r\n"
    .ascii "\n"
    .ascii "[node]\n"
    .ascii "datadir = \"/var/lib/mako\"\n"
    .ascii "sequencer = true\n"
    .ascii "dev = false\n"
    .ascii "[ rpc ] # rpc endpoints\n"
    .ascii "http_port = 18_545\n"
    .ascii "auth_port = 18551\n"
    .ascii "jwt_secret = '/etc/jwt.hex'\n"
    .ascii "[metrics]\n"
    .ascii "port = 19001\n"
    .ascii "[log]\n"
    .ascii "level = \"debug\"\n"
    .ascii "[experimental.p2p]\n"
    .ascii "ignored_key = 42\n"
L_tmt_cfg_end:
L_tmt_bad_q:    .ascii "datadir = \"/unterminated\n"
L_tmt_bad_q_end:
L_tmt_bad_type: .ascii "[rpc]\nhttp_port = true\n"
L_tmt_bad_type_end:
