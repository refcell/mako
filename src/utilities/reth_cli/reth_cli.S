/* Base Reth CLI presets, engine tuning validator, datadir & version builder in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "reth_cli_defs.inc"

SECTION_RODATA
.p2align 3
L_rc_n_main:
    .ascii "base-mainnet"
L_rc_n_sep:
    .ascii "base-sepolia"
L_rc_n_dev:
    .ascii "base-dev"
L_rc_s_main:
    .ascii "/base-mainnet"
L_rc_s_sep:
    .ascii "/base-sepolia"
L_rc_s_dev:
    .ascii "/base-dev"
L_rc_ver_sfx:
    .ascii " (mako-aarch64)"

.text

/* 1. i64 mako_rcli_preset_by_chain_id(u64 chain_id, MakoRethPreset *out)
 *      -> MAKO_OK or MAKO_ERR_NOT_FOUND. Pure leaf. */
FN_BEGIN mako_rcli_preset_by_chain_id
    mov     x8, #RCLI_CHAIN_MAINNET
    cmp     x0, x8
    b.eq    .Lrc_p_main
    movz    x8, #(RCLI_CHAIN_SEPOLIA & 0xFFFF)
    movk    x8, #(RCLI_CHAIN_SEPOLIA >> 16), lsl #16
    cmp     x0, x8
    b.eq    .Lrc_p_sep
    mov     x8, #RCLI_CHAIN_DEV
    cmp     x0, x8
    b.eq    .Lrc_p_dev
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lrc_p_main:
    mov     x9, #RCLI_NET_MAINNET
    mov     x10, #RCLI_L1_MAINNET
    movz    x11, #(RCLI_GAS_MAINNET & 0xFFFF)
    movk    x11, #(RCLI_GAS_MAINNET >> 16), lsl #16
    b       .Lrc_p_store
.Lrc_p_sep:
    mov     x9, #RCLI_NET_SEPOLIA
    movz    x10, #(RCLI_L1_SEPOLIA & 0xFFFF)
    movk    x10, #(RCLI_L1_SEPOLIA >> 16), lsl #16
    movz    x11, #(RCLI_GAS_SEPOLIA & 0xFFFF)
    movk    x11, #(RCLI_GAS_SEPOLIA >> 16), lsl #16
    b       .Lrc_p_store
.Lrc_p_dev:
    mov     x9, #RCLI_NET_DEV
    mov     x10, #RCLI_L1_DEV
    movz    x11, #(RCLI_GAS_DEV & 0xFFFF)
    movk    x11, #(RCLI_GAS_DEV >> 16), lsl #16
.Lrc_p_store:
    mov     x12, #8545
    mov     x13, #8551
    stp     x9, x0, [x1, #RCLI_PRE_NET_ID]
    stp     x10, x12, [x1, #RCLI_PRE_L1_CHAIN]
    stp     x13, x11, [x1, #RCLI_PRE_AUTH_PORT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_rcli_preset_by_chain_id

/* 2. i64 mako_rcli_preset_by_name(const u8 *name, u64 len, MakoRethPreset *out)
 *      -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_rcli_preset_by_name
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x20, #12
    b.ne    .Lrc_pn_dev
    ADR_PAGE(x1, L_rc_n_main)
    ADD_PAGEOFF(x1, L_rc_n_main)
    mov     x2, #12
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrc_pn_sep
    mov     x0, #RCLI_CHAIN_MAINNET
    mov     x1, x21
    bl      SYM(mako_rcli_preset_by_chain_id)
    b       .Lrc_pn_ret
.Lrc_pn_sep:
    mov     x0, x19
    ADR_PAGE(x1, L_rc_n_sep)
    ADD_PAGEOFF(x1, L_rc_n_sep)
    mov     x2, #12
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrc_pn_nf
    movz    x0, #(RCLI_CHAIN_SEPOLIA & 0xFFFF)
    movk    x0, #(RCLI_CHAIN_SEPOLIA >> 16), lsl #16
    mov     x1, x21
    bl      SYM(mako_rcli_preset_by_chain_id)
    b       .Lrc_pn_ret
.Lrc_pn_dev:
    cmp     x20, #8
    b.ne    .Lrc_pn_nf
    ADR_PAGE(x1, L_rc_n_dev)
    ADD_PAGEOFF(x1, L_rc_n_dev)
    mov     x2, #8
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrc_pn_nf
    mov     x0, #RCLI_CHAIN_DEV
    mov     x1, x21
    bl      SYM(mako_rcli_preset_by_chain_id)
    b       .Lrc_pn_ret
.Lrc_pn_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrc_pn_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rcli_preset_by_name

/* 3. void mako_rcli_engine_default(MakoEngineTuning *out). Pure leaf. */
FN_BEGIN mako_rcli_engine_default
    mov     x8, #RCLI_DEF_PERSIST_THRESH
    mov     x9, #RCLI_DEF_CACHE_MB
    mov     x10, #RCLI_DEF_RESERVED_CORES
    mov     x11, #RCLI_DEF_CONCURRENCY
    stp     xzr, x8, [x0, #RCLI_ENG_FLAGS]
    stp     xzr, x9, [x0, #RCLI_ENG_MEM_BUF_TARGET]
    stp     x10, xzr, [x0, #RCLI_ENG_RESERVED_CORES]
    stp     x11, xzr, [x0, #RCLI_ENG_MAX_CONCURRENCY]
    ret
FN_END mako_rcli_engine_default

/* 4. i64 mako_rcli_engine_validate(const MakoEngineTuning *cfg, u64 host_cores)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_rcli_engine_validate
    cbz     x1, .Lrc_ev_inv
    ldr     x8, [x0, #RCLI_ENG_FLAGS]
    tst     x8, #~RCLI_FLAGS_VALID_MASK
    b.ne    .Lrc_ev_inv
    ldr     x9, [x0, #RCLI_ENG_CACHE_MB]
    movz    x10, #(RCLI_MAX_CACHE_MB & 0xFFFF)
    movk    x10, #(RCLI_MAX_CACHE_MB >> 16), lsl #16
    cmp     x9, x10
    b.hi    .Lrc_ev_inv
    ldr     x11, [x0, #RCLI_ENG_RESERVED_CORES]
    cmp     x11, x1
    b.hs    .Lrc_ev_inv
    ldr     x12, [x0, #RCLI_ENG_STATE_METRICS]
    cmp     x12, #1
    b.hi    .Lrc_ev_inv
    ldr     x13, [x0, #RCLI_ENG_MAX_CONCURRENCY]
    cbz     x13, .Lrc_ev_inv
    cmp     x13, #RCLI_MAX_CONCURRENCY
    b.hi    .Lrc_ev_inv
    mov     x0, #MAKO_OK
    ret
.Lrc_ev_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rcli_engine_validate

/* 5. i64 mako_rcli_endpoints_validate(const MakoEndpointCfg *ep)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_rcli_endpoints_validate
    mov     x15, #65535
    ldr     x8, [x0, #RCLI_EP_HTTP_PORT]
    cbz     x8, .Lrc_ep_inv
    cmp     x8, x15
    b.hi    .Lrc_ep_inv
    ldr     x9, [x0, #RCLI_EP_AUTH_PORT]
    cbz     x9, .Lrc_ep_inv
    cmp     x9, x15
    b.hi    .Lrc_ep_inv
    cmp     x8, x9
    b.eq    .Lrc_ep_inv
    ldr     x10, [x0, #RCLI_EP_WS_PORT]
    cmp     x10, x15
    b.hi    .Lrc_ep_inv
    cbz     x10, .Lrc_ep_met
    cmp     x10, x8
    b.eq    .Lrc_ep_inv
    cmp     x10, x9
    b.eq    .Lrc_ep_inv
.Lrc_ep_met:
    ldr     x11, [x0, #RCLI_EP_METRICS_PORT]
    cmp     x11, x15
    b.hi    .Lrc_ep_inv
    cbz     x11, .Lrc_ep_p2p
    cmp     x11, x8
    b.eq    .Lrc_ep_inv
    cmp     x11, x9
    b.eq    .Lrc_ep_inv
    cbz     x10, .Lrc_ep_p2p
    cmp     x11, x10
    b.eq    .Lrc_ep_inv
.Lrc_ep_p2p:
    ldr     x12, [x0, #RCLI_EP_P2P_PORT]
    cmp     x12, x15
    b.hi    .Lrc_ep_inv
    ldr     x13, [x0, #RCLI_EP_JWT_LEN]
    cbz     x13, .Lrc_ep_inv
    mov     x0, #MAKO_OK
    ret
.Lrc_ep_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rcli_endpoints_validate

/* 6. i64 mako_rcli_path_safe(const u8 *s, u64 len) -> MAKO_OK or MAKO_ERR_INVALID.
 * Requires 1 <= len <= 4096 and every byte in printable ASCII [0x20, 0x7E]. Pure leaf. */
FN_BEGIN mako_rcli_path_safe
    cbz     x1, .Lrc_ps_inv
    cmp     x1, #RCLI_MAX_PATH_LEN
    b.hi    .Lrc_ps_inv
    mov     x2, #0
.Lrc_ps_loop:
    cmp     x2, x1
    b.hs    .Lrc_ps_ok
    ldrb    w3, [x0, x2]
    cmp     w3, #0x20
    b.lo    .Lrc_ps_inv
    cmp     w3, #0x7E
    b.hi    .Lrc_ps_inv
    add     x2, x2, #1
    b       .Lrc_ps_loop
.Lrc_ps_ok:
    mov     x0, #MAKO_OK
    ret
.Lrc_ps_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rcli_path_safe

/* 7. void mako_rcli_copy_bytes(u8 *dst, const u8 *src, u64 n). Pure leaf byte copy. */
FN_BEGIN mako_rcli_copy_bytes
    mov     x3, #0
.Lrc_cb_loop:
    cmp     x3, x2
    b.hs    .Lrc_cb_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lrc_cb_loop
.Lrc_cb_done:
    ret
FN_END mako_rcli_copy_bytes

/* 8. i64 mako_rcli_build_datadir(const u8 *base_dir, u64 base_len, u64 net_id,
 *                                u8 *dst, u64 dst_cap)
 *      -> bytes written, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rcli_build_datadir
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* base_dir */
    mov     x20, x1                     /* base_len */
    mov     x21, x2                     /* net_id */
    mov     x22, x3                     /* dst */
    mov     x23, x4                     /* dst_cap */
    bl      SYM(mako_rcli_path_safe)
    cbnz    x0, .Lrc_bd_inv
    cmp     x21, #RCLI_NET_MAINNET
    b.eq    .Lrc_bd_m
    cmp     x21, #RCLI_NET_SEPOLIA
    b.eq    .Lrc_bd_s
    cmp     x21, #RCLI_NET_DEV
    b.eq    .Lrc_bd_d
    b       .Lrc_bd_inv
.Lrc_bd_m:
    ADR_PAGE(x21, L_rc_s_main)
    ADD_PAGEOFF(x21, L_rc_s_main)
    mov     x24, #13
    b       .Lrc_bd_sz
.Lrc_bd_s:
    ADR_PAGE(x21, L_rc_s_sep)
    ADD_PAGEOFF(x21, L_rc_s_sep)
    mov     x24, #13
    b       .Lrc_bd_sz
.Lrc_bd_d:
    ADR_PAGE(x21, L_rc_s_dev)
    ADD_PAGEOFF(x21, L_rc_s_dev)
    mov     x24, #9
.Lrc_bd_sz:
    add     x8, x20, x24
    cmp     x8, x23
    b.hi    .Lrc_bd_oob
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_rcli_copy_bytes)
    add     x0, x22, x20
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_rcli_copy_bytes)
    add     x0, x20, x24
    b       .Lrc_bd_ret
.Lrc_bd_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrc_bd_ret
.Lrc_bd_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrc_bd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rcli_build_datadir

/* 9. i64 mako_rcli_format_version(const u8 *name, u64 name_len, const u8 *ver, u64 ver_len,
 *                                 u8 *dst, u64 dst_cap)
 *      -> bytes written ("<name>/<ver> (mako-aarch64)"), ERR_INVALID, or ERR_BOUNDS. */
FN_BEGIN mako_rcli_format_version
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* name */
    mov     x20, x1                     /* name_len */
    mov     x21, x2                     /* ver */
    mov     x22, x3                     /* ver_len */
    mov     x23, x4                     /* dst */
    mov     x24, x5                     /* dst_cap */
    bl      SYM(mako_rcli_path_safe)
    cbnz    x0, .Lrc_fv_inv
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_rcli_path_safe)
    cbnz    x0, .Lrc_fv_inv
    add     x8, x20, x22
    add     x8, x8, #16                 /* '/' + " (mako-aarch64)" (15B) */
    cmp     x8, x24
    b.hi    .Lrc_fv_oob
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_rcli_copy_bytes)
    mov     w9, #47                     /* '/' */
    strb    w9, [x23, x20]
    add     x10, x20, #1
    add     x0, x23, x10
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rcli_copy_bytes)
    add     x10, x20, x22
    add     x10, x10, #1
    add     x0, x23, x10
    ADR_PAGE(x1, L_rc_ver_sfx)
    ADD_PAGEOFF(x1, L_rc_ver_sfx)
    mov     x2, #15
    bl      SYM(mako_rcli_copy_bytes)
    add     x0, x20, x22
    add     x0, x0, #16
    b       .Lrc_fv_ret
.Lrc_fv_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrc_fv_ret
.Lrc_fv_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrc_fv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rcli_format_version
