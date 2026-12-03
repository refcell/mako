/* Native AArch64 tests for Base Reth CLI presets, engine tuning, endpoints, datadir & version. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "reth_cli_defs.inc"

SECTION_RODATA
.p2align 3
L_rct_main:
    .ascii "base-mainnet"
L_rct_sep:
    .ascii "base-sepolia"
L_rct_dev:
    .ascii "base-dev"
L_rct_bad:
    .ascii "unknown-net"
L_rct_base:
    .ascii "/var/lib/mako"
L_rct_exp_dir:
    .ascii "/var/lib/mako/base-sepolia"
L_rct_name:
    .ascii "mako"
L_rct_ver:
    .ascii "0.1.0"
L_rct_exp_ver:
    .ascii "mako/0.1.0 (mako-aarch64)"

.text

FN_BEGIN mako_test_reth_cli_presets_and_tuning
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..79]   = MakoRethPreset (48B)
     * [sp+80..143]  = MakoEngineTuning (64B)
     * [sp+144..191] = MakoEndpointCfg (48B)
     * [sp+192..287] = scratch string buffer (96B) */

    /* 1. preset_by_name("base-mainnet") -> chain 8453, L1 1, gas 120M */
    ADR_PAGE(x0, L_rct_main)
    ADD_PAGEOFF(x0, L_rct_main)
    mov     x1, #12
    add     x2, sp, #32
    bl      SYM(mako_rcli_preset_by_name)
    cbnz    x0, .Lrct_fail
    ldr     x8, [sp, #(32 + RCLI_PRE_CHAIN_ID)]
    mov     x9, #RCLI_CHAIN_MAINNET
    cmp     x8, x9
    b.ne    .Lrct_fail
    ldr     x8, [sp, #(32 + RCLI_PRE_L1_CHAIN)]
    cmp     x8, #1
    b.ne    .Lrct_fail

    /* 2. preset_by_name("base-sepolia") -> chain 84532; unknown -> NOT_FOUND */
    ADR_PAGE(x0, L_rct_sep)
    ADD_PAGEOFF(x0, L_rct_sep)
    mov     x1, #12
    add     x2, sp, #32
    bl      SYM(mako_rcli_preset_by_name)
    cbnz    x0, .Lrct_fail
    ldr     x8, [sp, #(32 + RCLI_PRE_CHAIN_ID)]
    movz    x9, #(RCLI_CHAIN_SEPOLIA & 0xFFFF)
    movk    x9, #(RCLI_CHAIN_SEPOLIA >> 16), lsl #16
    cmp     x8, x9
    b.ne    .Lrct_fail
    ADR_PAGE(x0, L_rct_bad)
    ADD_PAGEOFF(x0, L_rct_bad)
    mov     x1, #11
    add     x2, sp, #32
    bl      SYM(mako_rcli_preset_by_name)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lrct_fail

    /* 3. engine_default + engine_validate(host_cores=8 -> ok, host_cores=1 -> INVALID) */
    add     x0, sp, #80
    bl      SYM(mako_rcli_engine_default)
    add     x0, sp, #80
    mov     x1, #8
    bl      SYM(mako_rcli_engine_validate)
    cbnz    x0, .Lrct_fail
    add     x0, sp, #80
    mov     x1, #1
    bl      SYM(mako_rcli_engine_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrct_fail

    /* 4. endpoints_validate: valid ports ok; http==auth collision rejected; missing jwt rejected */
    mov     x8, #8545
    mov     x9, #8546
    stp     x8, x9, [sp, #(144 + RCLI_EP_HTTP_PORT)]
    mov     x8, #8551
    mov     x9, #9001
    stp     x8, x9, [sp, #(144 + RCLI_EP_AUTH_PORT)]
    mov     x8, #16
    mov     x9, #30303
    stp     x8, x9, [sp, #(144 + RCLI_EP_JWT_LEN)]
    add     x0, sp, #144
    bl      SYM(mako_rcli_endpoints_validate)
    cbnz    x0, .Lrct_fail
    mov     x8, #8545
    str     x8, [sp, #(144 + RCLI_EP_WS_PORT)]
    add     x0, sp, #144
    bl      SYM(mako_rcli_endpoints_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrct_fail

    /* 5. build_datadir("/var/lib/mako", SEPOLIA) == "/var/lib/mako/base-sepolia" (26B) */
    ADR_PAGE(x0, L_rct_base)
    ADD_PAGEOFF(x0, L_rct_base)
    mov     x1, #13
    mov     x2, #RCLI_NET_SEPOLIA
    add     x3, sp, #192
    mov     x4, #96
    bl      SYM(mako_rcli_build_datadir)
    cmp     x0, #26
    b.ne    .Lrct_fail
    add     x0, sp, #192
    ADR_PAGE(x1, L_rct_exp_dir)
    ADD_PAGEOFF(x1, L_rct_exp_dir)
    mov     x2, #26
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    /* 6. format_version("mako", "0.1.0") == "mako/0.1.0 (mako-aarch64)" (25B) */
    ADR_PAGE(x0, L_rct_name)
    ADD_PAGEOFF(x0, L_rct_name)
    mov     x1, #4
    ADR_PAGE(x2, L_rct_ver)
    ADD_PAGEOFF(x2, L_rct_ver)
    mov     x3, #5
    add     x4, sp, #192
    mov     x5, #96
    bl      SYM(mako_rcli_format_version)
    cmp     x0, #25
    b.ne    .Lrct_fail
    add     x0, sp, #192
    ADR_PAGE(x1, L_rct_exp_ver)
    ADD_PAGEOFF(x1, L_rct_exp_ver)
    mov     x2, #25
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    mov     x0, #0
    b       .Lrct_ret
.Lrct_fail:
    mov     x0, #1
.Lrct_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_reth_cli_presets_and_tuning
