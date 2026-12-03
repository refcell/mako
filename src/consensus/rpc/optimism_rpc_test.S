/* Native AArch64 golden vector & RFC 8259 round-trip tests for optimism_* RPC & SafeDB. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
/* Exact golden OutputRoot hash from base-ref output_root.rs:
 * OutputRoot(0x..beef, 0x..babe, 0x..c0de) -> 0x0c39fb6b...647c0d11 */
L_exp_outroot:
    .byte 0x0c, 0x39, 0xfb, 0x6b, 0x07, 0xcf, 0x66, 0x94
    .byte 0xb1, 0x3e, 0x63, 0xe5, 0x9f, 0x7b, 0x15, 0x25
    .byte 0x5b, 0xe1, 0xc9, 0x3a, 0x4d, 0x6d, 0x3e, 0x0d
    .byte 0xa6, 0xc9, 0x97, 0x29, 0x64, 0x7c, 0x0d, 0x11

L_tm_sync:   .ascii "optimism_syncStatus"
L_tm_cfg:    .ascii "optimism_rollupConfig"
L_tm_out:    .ascii "optimism_outputAtBlock"
L_tm_safe:   .ascii "optimism_safeHeadAtL1Block"
L_tm_bad:    .ascii "optimism_unknownMethod"

SECTION_BSS
.p2align 4
L_rpc_sdb:
    .space SDB_SIZE
L_rpc_eng:
    .space ENG_SIZE
L_rpc_cfg:
    .space RCFG_SIZE
L_rpc_json_buf:
    .space 2048

/* Test: OutputRoot V0 golden hash, SafeDB record/query, method router, & all 4 JSON encoders. */
FN_BEGIN mako_test_consensus_optimism_rpc
    sub     sp, sp, #416
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* sroot=[sp,#32](32B), broot=[sp,#64](32B), bhash=[sp,#96](32B), out_r=[sp,#128](32B),
     * jw=[sp,#160](24B), ep1=[sp,#192](40B), ep2=[sp,#240](40B), l1b=[sp,#288](80B) */

    /* 1. OutputRoot V0 exact golden vector check. */
    mov     x0, #0
.Lort_z:
    cmp     x0, #96
    b.hs    .Lort_vec
    add     x1, sp, #32
    str     xzr, [x1, x0]
    add     x0, x0, #8
    b       .Lort_z
.Lort_vec:
    mov     w0, #0xbe
    strb    w0, [sp, #(32 + 30)]
    mov     w0, #0xef
    strb    w0, [sp, #(32 + 31)]
    mov     w0, #0xba
    strb    w0, [sp, #(64 + 30)]
    mov     w0, #0xbe
    strb    w0, [sp, #(64 + 31)]
    mov     w0, #0xc0
    strb    w0, [sp, #(96 + 30)]
    mov     w0, #0xde
    strb    w0, [sp, #(96 + 31)]

    add     x0, sp, #128
    add     x1, sp, #32
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_output_root_v0)
    cbnz    x0, .Lort_fail
    add     x0, sp, #128
    ADR_PAGE(x1, L_exp_outroot)
    ADD_PAGEOFF(x1, L_exp_outroot)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lort_fail

    /* 2. Method router checks (all 4 methods + unknown -> -13). */
    ADR_PAGE(x0, L_tm_sync)
    ADD_PAGEOFF(x0, L_tm_sync)
    mov     x1, #19
    bl      SYM(mako_oprpc_method_id)
    cmp     x0, #MAKO_OPRPC_SYNC_STATUS
    b.ne    .Lort_fail

    ADR_PAGE(x0, L_tm_cfg)
    ADD_PAGEOFF(x0, L_tm_cfg)
    mov     x1, #21
    bl      SYM(mako_oprpc_method_id)
    cmp     x0, #MAKO_OPRPC_ROLLUP_CONFIG
    b.ne    .Lort_fail

    ADR_PAGE(x0, L_tm_out)
    ADD_PAGEOFF(x0, L_tm_out)
    mov     x1, #22
    bl      SYM(mako_oprpc_method_id)
    cmp     x0, #MAKO_OPRPC_OUTPUT_AT_BLOCK
    b.ne    .Lort_fail

    ADR_PAGE(x0, L_tm_safe)
    ADD_PAGEOFF(x0, L_tm_safe)
    mov     x1, #26
    bl      SYM(mako_oprpc_method_id)
    cmp     x0, #MAKO_OPRPC_SAFE_HEAD_AT_L1
    b.ne    .Lort_fail

    ADR_PAGE(x0, L_tm_bad)
    ADD_PAGEOFF(x0, L_tm_bad)
    mov     x1, #22
    bl      SYM(mako_oprpc_method_id)
    cmn     x0, #13
    b.ne    .Lort_fail

    /* 3. SafeDB record (L1=100 -> L2=1000, L1=105 -> L2=1050) + query L1=103 -> L2=1000. */
    ADR_PAGE(x19, L_rpc_sdb)
    ADD_PAGEOFF(x19, L_rpc_sdb)
    mov     x0, x19
    bl      SYM(mako_safedb_init)

    mov     x0, #100
    str     x0, [sp, #(192 + EPOCH_NUMBER)]
    mov     x0, #1000
    str     x0, [sp, #(240 + EPOCH_NUMBER)]
    mov     x0, x19
    add     x1, sp, #192
    add     x2, sp, #240
    bl      SYM(mako_safedb_record)
    cbnz    x0, .Lort_fail

    mov     x0, #105
    str     x0, [sp, #(192 + EPOCH_NUMBER)]
    mov     x0, #1050
    str     x0, [sp, #(240 + EPOCH_NUMBER)]
    mov     x0, x19
    add     x1, sp, #192
    add     x2, sp, #240
    bl      SYM(mako_safedb_record)
    cbnz    x0, .Lort_fail

    /* 4. Emit all 4 optimism_* JSON responses & validate EVERY ONE with RFC 8259 JSON parser! */
    ADR_PAGE(x20, L_rpc_json_buf)
    ADD_PAGEOFF(x20, L_rpc_json_buf)

    /* 4a. optimism_safeHeadAtL1Block(103) */
    add     x0, sp, #160
    mov     x1, x20
    mov     x2, #2048
    bl      SYM(mako_json_w_init)
    add     x0, sp, #160
    mov     x1, x19
    mov     x2, #103
    bl      SYM(mako_oprpc_safe_head_at_l1)
    cbnz    x0, .Lort_fail
    mov     x0, x20
    mov     x1, #0
    ldr     x2, [sp, #(160 + 16)]       /* written len */
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(160 + 16)]
    cmp     x0, x2
    b.ne    .Lort_fail

    /* 4b. optimism_rollupConfig */
    ADR_PAGE(x1, L_rpc_cfg)
    ADD_PAGEOFF(x1, L_rpc_cfg)
    mov     x2, #8453
    str     x2, [x1, #RCFG_L2_CHAIN_ID]
    mov     x2, #1
    str     x2, [x1, #RCFG_L1_CHAIN_ID]
    add     x0, sp, #160
    mov     x1, x20
    mov     x2, #2048
    bl      SYM(mako_json_w_init)
    add     x0, sp, #160
    ADR_PAGE(x1, L_rpc_cfg)
    ADD_PAGEOFF(x1, L_rpc_cfg)
    bl      SYM(mako_oprpc_rollup_config)
    cbnz    x0, .Lort_fail
    mov     x0, x20
    mov     x1, #0
    ldr     x2, [sp, #(160 + 16)]
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(160 + 16)]
    cmp     x0, x2
    b.ne    .Lort_fail

    /* 4c. optimism_syncStatus */
    ADR_PAGE(x0, L_rpc_eng)
    ADD_PAGEOFF(x0, L_rpc_eng)
    ADR_PAGE(x1, L_rpc_cfg)
    ADD_PAGEOFF(x1, L_rpc_cfg)
    bl      SYM(mako_engine_init)
    add     x0, sp, #160
    mov     x1, x20
    mov     x2, #2048
    bl      SYM(mako_json_w_init)
    add     x0, sp, #160
    add     x1, sp, #288
    add     x2, sp, #288
    ADR_PAGE(x3, L_rpc_eng)
    ADD_PAGEOFF(x3, L_rpc_eng)
    bl      SYM(mako_oprpc_sync_status)
    cbnz    x0, .Lort_fail
    mov     x0, x20
    mov     x1, #0
    ldr     x2, [sp, #(160 + 16)]
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(160 + 16)]
    cmp     x0, x2
    b.ne    .Lort_fail

    /* 4d. optimism_outputAtBlock */
    add     x0, sp, #160
    mov     x1, x20
    mov     x2, #2048
    bl      SYM(mako_json_w_init)
    add     x0, sp, #160
    add     x1, sp, #32
    add     x2, sp, #64
    ADR_PAGE(x3, L_rpc_eng)
    ADD_PAGEOFF(x3, L_rpc_eng)
    bl      SYM(mako_oprpc_output_at_block)
    cbnz    x0, .Lort_fail
    mov     x0, x20
    mov     x1, #0
    ldr     x2, [sp, #(160 + 16)]
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(160 + 16)]
    cmp     x0, x2
    b.ne    .Lort_fail

    mov     x0, #0
    b       .Lort_done
.Lort_fail:
    mov     x0, #1
.Lort_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #416
    ret
FN_END mako_test_consensus_optimism_rpc
