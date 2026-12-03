/* Base upgrade-readiness state machine, packed semver comparator & JSON formatter in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "upgrade_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
.p2align 3
L_upg_unk_pre:
    .ascii "unknown-version-type-"
L_upg_rc_pre:
    .ascii "-rc."
L_upg_j_rdy:
    .ascii "{\"ready\":"
L_upg_j_true:
    .ascii "true"
L_upg_j_false:
    .ascii "false"
L_upg_j_halt:
    .ascii ",\"wouldHalt\":"
L_upg_j_mode:
    .ascii ",\"mode\":"
L_upg_j_reason:
    .ascii ",\"reason\":"
L_upg_j_supp:
    .ascii ",\"supported\":"
L_upg_j_l1:
    .ascii ",\"l1Block\":"
L_upg_j_ver:
    .ascii ",\"nodeVersion\":\""
L_upg_j_end:
    .ascii "\"}"

.text

/* 1. void mako_upg_ver_pack(u64 *out4, u64 major, u64 minor, u64 patch, u64 prerelease)
 * Packs version-type-0 ProtocolVersions U256 (little-endian u64[4]). Pure leaf. */
FN_BEGIN mako_upg_ver_pack
    and     x1, x1, #0xffffffff
    and     x2, x2, #0xffffffff
    and     x3, x3, #0xffffffff
    and     x4, x4, #0xffffffff
    orr     x8, x4, x3, lsl #32         /* limb[0] = (patch << 32) | prerelease */
    orr     x9, x2, x1, lsl #32         /* limb[1] = (major << 32) | minor */
    stp     x8, x9, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret
FN_END mako_upg_ver_pack

/* 2. i64 mako_upg_ver_cmp(const u64 *a4, const u64 *b4) -> -1, 0, or +1.
 * Exact PackedProtocolVersion::cmp:
 *   key = (version_type, major, minor, patch, prerelease == 0 ? u64::MAX : prerelease).
 * Ignores build (limb[2]) and reserved bits (limb[3] low 56 bits). Pure leaf. */
FN_BEGIN mako_upg_ver_cmp
    ldr     x8, [x0, #24]
    ldr     x9, [x1, #24]
    lsr     x8, x8, #56                 /* a.version_type */
    lsr     x9, x9, #56                 /* b.version_type */
    cmp     x8, x9
    b.lo    .Luvc_lt
    b.hi    .Luvc_gt
    ldr     x8, [x0, #8]                /* a: (major << 32) | minor */
    ldr     x9, [x1, #8]                /* b: (major << 32) | minor */
    cmp     x8, x9
    b.lo    .Luvc_lt
    b.hi    .Luvc_gt
    ldr     x8, [x0, #0]                /* a: (patch << 32) | pre */
    ldr     x9, [x1, #0]                /* b: (patch << 32) | pre */
    lsr     x10, x8, #32                /* a.patch */
    lsr     x11, x9, #32                /* b.patch */
    cmp     x10, x11
    b.lo    .Luvc_lt
    b.hi    .Luvc_gt
    and     x10, x8, #0xffffffff        /* a.prerelease */
    and     x11, x9, #0xffffffff        /* b.prerelease */
    cmp     x10, #0
    csinv   x10, x10, xzr, ne           /* 0 -> UINT64_MAX (final release > all RCs) */
    cmp     x11, #0
    csinv   x11, x11, xzr, ne
    cmp     x10, x11
    b.lo    .Luvc_lt
    b.hi    .Luvc_gt
    mov     x0, #0
    ret
.Luvc_lt:
    mov     x0, #-1
    ret
.Luvc_gt:
    mov     x0, #1
    ret
FN_END mako_upg_ver_cmp

/* 3. u64 mako_upg_supports_ver(const MakoUpgradeCfg *cfg, const u64 *req_ver4)
 *      -> 1 if req version_type == 0 && node_ver >= req_ver, else 0 (fail-closed). */
FN_BEGIN mako_upg_supports_ver
    ldr     x8, [x1, #24]
    lsr     x8, x8, #56
    cbnz    x8, .Lusv_no                /* unrecognized version_type -> fail-closed */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_upg_ver_cmp)       /* x0 = cfg (node_ver at offset 0), x1 = req_ver4 */
    cmp     x0, #0
    cset    x0, ge
    ldp     x29, x30, [sp], #16
    ret
.Lusv_no:
    mov     x0, #0
    ret
FN_END mako_upg_supports_ver

/* 4. u64 mako_upg_signal_is_malformed(const MakoUpgradeSignal *sig)
 *      -> 1 if activation_timestamp > 0 && protocol_version == 0, else 0. Pure leaf. */
FN_BEGIN mako_upg_signal_is_malformed
    ldr     x8, [x0, #UPG_SIG_ACT_TS]
    cbz     x8, .Lusm_no
    ldp     x9, x10, [x0, #(UPG_SIG_VER + 0)]
    ldp     x11, x12, [x0, #(UPG_SIG_VER + 16)]
    orr     x9, x9, x10
    orr     x11, x11, x12
    orr     x9, x9, x11
    cmp     x9, #0
    cset    x0, eq
    ret
.Lusm_no:
    mov     x0, #0
    ret
FN_END mako_upg_signal_is_malformed

/* 5. u64 mako_upg_signal_would_halt(const MakoUpgradeCfg *cfg, const MakoUpgradeSignal *sig,
 *                                   u64 now_secs) -> 1 if fail-closed halt active, else 0. */
FN_BEGIN mako_upg_signal_would_halt
    ldr     x8, [x0, #UPG_CFG_MODE]
    cmp     x8, #UPG_MODE_RUNTIME_ADMIN
    b.ne    .Luwh_no
    ldr     x9, [x1, #UPG_SIG_ACT_TS]
    cbz     x9, .Luwh_no                /* cleared signal never halts */
    ldr     x10, [x0, #UPG_CFG_HALT_LEAD_SECS]
    adds    x10, x2, x10
    csinv   x10, x10, xzr, cc           /* sat_add(now_secs, lead_secs) */
    cmp     x10, x9
    b.lo    .Luwh_no                    /* outside halt lead window */
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* sig */
    mov     x0, x20
    bl      SYM(mako_upg_signal_is_malformed)
    cbnz    x0, .Luwh_yes
    mov     x0, x19
    add     x1, x20, #UPG_SIG_VER
    bl      SYM(mako_upg_supports_ver)
    cmp     x0, #0
    cset    x0, eq                      /* halt if !supported */
    b       .Luwh_ep
.Luwh_yes:
    mov     x0, #1
.Luwh_ep:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Luwh_no:
    mov     x0, #0
    ret
FN_END mako_upg_signal_would_halt

/* 6. u64 mako_upg_sig_is_scheduled(const MakoUpgradeSignal *sig)
 *      -> 1 if activation_timestamp > 0, else 0. Pure leaf helper. */
FN_BEGIN mako_upg_sig_is_scheduled
    ldr     x8, [x0, #UPG_SIG_ACT_TS]
    cmp     x8, #0
    cset    x0, ne
    ret
FN_END mako_upg_sig_is_scheduled

/* 7. void mako_upg_eval_readiness(const MakoUpgradeCfg *cfg, const MakoUpgradeSignal *sigs,
 *                                 u64 count, u64 now_secs, const u64 *target_ver4_or_null,
 *                                 MakoUpgradeReadiness *out)
 * Mirrors UpgradeSignalConfig::evaluate_readiness (base/base upgrade-signal). */
FN_BEGIN mako_upg_eval_readiness
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* sigs */
    mov     x21, x2                     /* count */
    mov     x22, x3                     /* now_secs */
    mov     x23, x4                     /* target_ver4 or NULL */
    mov     x24, x5                     /* out */
    mov     x25, #0                     /* idx */
    mov     x26, #0                     /* supported_cnt */
    mov     x27, #0                     /* flags: bit0=malformed, bit1=unsupported, bit2=halt */
.Luer_loop:
    cmp     x25, x21
    b.hs    .Luer_decide
    mov     x8, #UPG_SIG_SIZE
    mul     x8, x25, x8
    add     x28, x20, x8                /* sig = &sigs[idx] */
    mov     x0, x28
    bl      SYM(mako_upg_sig_is_scheduled)
    cbz     x0, .Luer_next              /* ignore cleared signals (act_ts == 0) */
    mov     x0, x28
    bl      SYM(mako_upg_signal_is_malformed)
    orr     x27, x27, x0                /* bit0 |= malformed */
    mov     x0, x19
    add     x1, x28, #UPG_SIG_VER
    bl      SYM(mako_upg_supports_ver)
    add     x26, x26, x0                /* supported_cnt += supported */
    eor     x8, x0, #1
    orr     x27, x27, x8, lsl #1        /* bit1 |= !supported */
    mov     x0, x19
    mov     x1, x28
    mov     x2, x22
    bl      SYM(mako_upg_signal_would_halt)
    orr     x27, x27, x0, lsl #2        /* bit2 |= would_halt */
.Luer_next:
    add     x25, x25, #1
    b       .Luer_loop
.Luer_decide:
    cbz     x23, .Luer_sched
    /* Explicit target_version: pure binary capability check */
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_upg_supports_ver)
    mov     x8, x0                      /* ready */
    cmp     x8, #0
    mov     x9, #UPG_REASON_UNSUPPORTED
    csel    x9, xzr, x9, ne             /* reason = OK or UNSUPPORTED */
    b       .Luer_store
.Luer_sched:
    ldr     x0, [x19, #UPG_CFG_MODE]
    mov     x1, x21
    mov     x2, x27
    bl      SYM(mako_upg_sched_reason)
    mov     x9, x0                      /* reason */
    cmp     x9, #UPG_REASON_OK
    cset    x8, eq                      /* ready */
.Luer_store:
    lsr     x10, x27, #2
    and     x10, x10, #1                /* would_halt */
    mov     x11, x26                    /* supported_cnt */
    mov     x12, x24                    /* out */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x8, [x12, #UPG_RDY_READY]
    str     x10, [x12, #UPG_RDY_WOULD_HALT]
    str     x11, [x12, #UPG_RDY_SUPPORTED_CNT]
    str     x9, [x12, #UPG_RDY_REASON]
    ret
FN_END mako_upg_eval_readiness

/* 7b. u64 mako_upg_sched_reason(u64 mode, u64 count, u64 flags) -> UPG_REASON_*. Pure leaf. */
FN_BEGIN mako_upg_sched_reason
    cmp     x0, #UPG_MODE_RUNTIME_ADMIN
    b.ne    .Lusr_mode
    cbz     x1, .Lusr_empty
    tst     x2, #1
    b.ne    .Lusr_malf
    tst     x2, #2
    b.ne    .Lusr_unsupp
    mov     x0, #UPG_REASON_OK
    ret
.Lusr_mode:
    mov     x0, #UPG_REASON_MODE_INACTIVE
    ret
.Lusr_empty:
    mov     x0, #UPG_REASON_EMPTY_SCHEDULE
    ret
.Lusr_malf:
    mov     x0, #UPG_REASON_MALFORMED
    ret
.Lusr_unsupp:
    mov     x0, #UPG_REASON_UNSUPPORTED
    ret
FN_END mako_upg_sched_reason

/* 8. i64 mako_upg_ver_format(const u64 *ver4, u8 *dst, u64 dst_cap)
 *      -> bytes written or MAKO_ERR_BOUNDS.
 * Renders "major.minor.patch[-rc.N]" or "unknown-version-type-V". */
FN_BEGIN mako_upg_ver_format
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..71] = MakoJsonWriter (24B, reused as checked byte/u64 formatter) */
    ldr     x19, [x0, #0]               /* patch|pre */
    ldr     x20, [x0, #8]               /* major|minor */
    ldr     x21, [x0, #24]
    lsr     x21, x21, #56               /* version_type */
    add     x0, sp, #48
    bl      SYM(mako_json_w_init)       /* w(dst=x1, cap=x2) */
    cbnz    x21, .Luvf_unk
    add     x0, sp, #48
    lsr     x1, x20, #32                /* major */
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luvf_oob
    add     x0, sp, #48
    mov     x1, #'.'
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Luvf_oob
    add     x0, sp, #48
    and     x1, x20, #0xffffffff        /* minor */
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luvf_oob
    add     x0, sp, #48
    mov     x1, #'.'
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Luvf_oob
    add     x0, sp, #48
    lsr     x1, x19, #32                /* patch */
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luvf_oob
    and     x22, x19, #0xffffffff       /* prerelease */
    cbz     x22, .Luvf_done
    add     x0, sp, #48
    ADR_PAGE(x1, L_upg_rc_pre)
    ADD_PAGEOFF(x1, L_upg_rc_pre)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Luvf_oob
    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luvf_oob
    b       .Luvf_done
.Luvf_unk:
    add     x0, sp, #48
    ADR_PAGE(x1, L_upg_unk_pre)
    ADD_PAGEOFF(x1, L_upg_unk_pre)
    mov     x2, #21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Luvf_oob
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luvf_oob
.Luvf_done:
    ldr     x0, [sp, #(48 + JSON_W_LEN)]
    b       .Luvf_ret
.Luvf_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Luvf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_upg_ver_format

/* 9. i64 mako_upg_write_bool(MakoJsonWriter *w, u64 val) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Helper writing JSON "true" (val != 0) or "false" (val == 0). */
FN_BEGIN mako_upg_write_bool
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x1, .Luwb_f
    ADR_PAGE(x1, L_upg_j_true)
    ADD_PAGEOFF(x1, L_upg_j_true)
    mov     x2, #4
    b       .Luwb_go
.Luwb_f:
    ADR_PAGE(x1, L_upg_j_false)
    ADD_PAGEOFF(x1, L_upg_j_false)
    mov     x2, #5
.Luwb_go:
    bl      SYM(mako_json_w_raw)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_upg_write_bool

/* 10a. i64 mako_upg_write_rdy_head(MakoJsonWriter *w, const MakoUpgradeCfg *cfg,
 *                                  const MakoUpgradeReadiness *rdy) -> MAKO_OK | ERR_BOUNDS. */
FN_BEGIN mako_upg_write_rdy_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* cfg */
    mov     x21, x2                     /* rdy */
    ADR_PAGE(x1, L_upg_j_rdy)
    ADD_PAGEOFF(x1, L_upg_j_rdy)
    mov     x2, #9
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ldr     x1, [x21, #UPG_RDY_READY]
    bl      SYM(mako_upg_write_bool)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ADR_PAGE(x1, L_upg_j_halt)
    ADD_PAGEOFF(x1, L_upg_j_halt)
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ldr     x1, [x21, #UPG_RDY_WOULD_HALT]
    bl      SYM(mako_upg_write_bool)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ADR_PAGE(x1, L_upg_j_mode)
    ADD_PAGEOFF(x1, L_upg_j_mode)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ldr     x1, [x20, #UPG_CFG_MODE]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ADR_PAGE(x1, L_upg_j_reason)
    ADD_PAGEOFF(x1, L_upg_j_reason)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Luwh_oob
    mov     x0, x19
    ldr     x1, [x21, #UPG_RDY_REASON]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Luwh_oob
    mov     x0, #MAKO_OK
    b       .Luwh_ret
.Luwh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Luwh_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_upg_write_rdy_head

/* 10b. i64 mako_upg_format_readiness_json(const MakoUpgradeCfg *cfg,
 *                                         const MakoUpgradeReadiness *rdy,
 *                                         u64 l1_block, u8 *dst, u64 dst_cap)
 *        -> bytes written or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_upg_format_readiness_json
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..71] = MakoJsonWriter (24B), [sp+72..135] = formatted version (64B) */
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* rdy */
    mov     x21, x2                     /* l1_block */
    add     x0, sp, #48
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    add     x1, sp, #72
    mov     x2, #64
    bl      SYM(mako_upg_ver_format)
    cmp     x0, #0
    b.lt    .Lurj_oob
    mov     x22, x0                     /* ver_len */
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_upg_write_rdy_head)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_upg_j_supp)
    ADD_PAGEOFF(x1, L_upg_j_supp)
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    ldr     x1, [x20, #UPG_RDY_SUPPORTED_CNT]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_upg_j_l1)
    ADD_PAGEOFF(x1, L_upg_j_l1)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_upg_j_ver)
    ADD_PAGEOFF(x1, L_upg_j_ver)
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    add     x1, sp, #72
    mov     x2, x22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lurj_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_upg_j_end)
    ADD_PAGEOFF(x1, L_upg_j_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lurj_oob
    ldr     x0, [sp, #(48 + JSON_W_LEN)]
    b       .Lurj_ret
.Lurj_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lurj_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_upg_format_readiness_json
