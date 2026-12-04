/* Tests & deterministic fuzz suite for Base Hardfork Upgrade Schedule & UpdateDataValidator
 * (src/common/genesis/schedule.S). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3

.Lsc_name_pec:
    .ascii " Pectra_Blob-Schedule \t\n"
.Lsc_name_v1:
    .ascii "  V-1_ "
.Lsc_name_base_eve:
    .ascii "Base-Everest"
.Lsc_name_zenith:
    .ascii "zenith"
.Lsc_name_bedrock:
    .ascii "bedrock"
.Lsc_name_shanghai:
    .ascii "SHANGHAI"

.text

FN_BEGIN mako_test_genesis_schedule_vectors
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* 1-4. is_execution, is_contract_backed, exec_idx, contract_idx */
    mov     x0, #MAKO_SCHED_UPG_BEDROCK
    bl      SYM(mako_sched_is_execution)
    cmp     x0, #1
    b.ne    .Lsv_fail
    mov     x0, #MAKO_SCHED_UPG_BEDROCK
    bl      SYM(mako_sched_is_contract_backed)
    cbnz    x0, .Lsv_fail

    mov     x0, #MAKO_SCHED_UPG_DELTA
    bl      SYM(mako_sched_is_execution)
    cbnz    x0, .Lsv_fail
    mov     x0, #MAKO_SCHED_UPG_DELTA
    bl      SYM(mako_sched_is_contract_backed)
    cmp     x0, #1
    b.ne    .Lsv_fail

    mov     x0, #MAKO_SCHED_UPG_EVEREST
    bl      SYM(mako_sched_exec_idx)
    cmp     x0, #13
    b.ne    .Lsv_fail
    mov     x0, #MAKO_SCHED_UPG_EVEREST
    bl      SYM(mako_sched_contract_idx)
    cmp     x0, #14
    b.ne    .Lsv_fail

    mov     x0, #MAKO_SCHED_UPG_ZENITH
    bl      SYM(mako_sched_is_execution)
    cbnz    x0, .Lsv_fail
    mov     x0, #MAKO_SCHED_UPG_ZENITH
    bl      SYM(mako_sched_is_contract_backed)
    cbnz    x0, .Lsv_fail

    /* 5-6. execution_hardfork <-> from_eth_hardfork */
    mov     x0, #MAKO_SCHED_UPG_AZUL
    bl      SYM(mako_sched_execution_hardfork)
    cmp     x0, #MAKO_ETH_FORK_OSAKA
    b.ne    .Lsv_fail
    bl      SYM(mako_sched_from_eth_hardfork)
    cmp     x0, #MAKO_SCHED_UPG_AZUL
    b.ne    .Lsv_fail

    /* 7-11. normalize & from_contract_name (including whitespace/case/punctuation & rejections) */
    ADR_PAGE(x0, .Lsc_name_pec)
    ADD_PAGEOFF(x0, .Lsc_name_pec)
    mov     x1, #24
    bl      SYM(mako_sched_from_contract_name)
    cmp     x0, #MAKO_SCHED_UPG_PECTRA_BLOB
    b.ne    .Lsv_fail

    ADR_PAGE(x0, .Lsc_name_v1)
    ADD_PAGEOFF(x0, .Lsc_name_v1)
    mov     x1, #7
    bl      SYM(mako_sched_from_contract_name)
    cmp     x0, #MAKO_SCHED_UPG_AZUL
    b.ne    .Lsv_fail

    ADR_PAGE(x0, .Lsc_name_base_eve)
    ADD_PAGEOFF(x0, .Lsc_name_base_eve)
    mov     x1, #12
    bl      SYM(mako_sched_from_contract_name)
    cmp     x0, #MAKO_SCHED_UPG_EVEREST
    b.ne    .Lsv_fail

    ADR_PAGE(x0, .Lsc_name_shanghai)
    ADD_PAGEOFF(x0, .Lsc_name_shanghai)
    mov     x1, #8
    bl      SYM(mako_sched_from_contract_name)
    cmp     x0, #MAKO_SCHED_UPG_CANYON
    b.ne    .Lsv_fail

    /* Zenith and Bedrock must be rejected by from_contract_name */
    ADR_PAGE(x0, .Lsc_name_zenith)
    ADD_PAGEOFF(x0, .Lsc_name_zenith)
    mov     x1, #6
    bl      SYM(mako_sched_from_contract_name)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lsv_fail

    ADR_PAGE(x0, .Lsc_name_bedrock)
    ADD_PAGEOFF(x0, .Lsc_name_bedrock)
    mov     x1, #7
    bl      SYM(mako_sched_from_contract_name)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lsv_fail

    /* 12-14. init_chain(8453), get_ts, apply_override (blocks Zenith) */
    add     x0, sp, #48                 /* sched[128] at [sp+48..176] */
    movz    x1, #8453
    bl      SYM(mako_sched_init_chain)
    cbnz    x0, .Lsv_fail

    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_PECTRA_BLOB
    bl      SYM(mako_sched_get_ts)
    adds    xzr, x0, #1                 /* must be UINT64_MAX on Mainnet */
    b.ne    .Lsv_fail

    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_ZENITH
    mov     x2, #100
    bl      SYM(mako_sched_apply_override)
    cbnz    x0, .Lsv_fail               /* Zenith must return 0 (ignored) */

    /* 15. replace_watermark monotonicity */
    str     xzr, [sp, #176]             /* last_l1 */
    str     xzr, [sp, #184]             /* has_wm = 0 */
    add     x0, sp, #176
    add     x1, sp, #184
    mov     x2, #500
    bl      SYM(mako_sched_replace_watermark)
    cmp     x0, #1
    b.ne    .Lsv_fail
    add     x0, sp, #176
    add     x1, sp, #184
    mov     x2, #499                    /* stale < 500 -> rejected (0) */
    bl      SYM(mako_sched_replace_watermark)
    cbnz    x0, .Lsv_fail
    ldr     x3, [sp, #176]
    cmp     x3, #500
    b.ne    .Lsv_fail

    /* 16-19. Historical cascading semantics:
     * Schedule with ONLY Jovian=1000 & Azul=2000:
     *   - At ts=1000: Regolith..Holocene, Isthmus, Jovian are active; PectraBlob & Azul are NOT.
     *   - first_block(Regolith, 1000, 999) == 1.
     *   - eth_fork_activation(SHANGHAI) -> Timestamp(1000); OSAKA -> Timestamp(2000).
     *   - active_exec_upgrade(2000) == Azul(11). */
    movn    x1, #0
    mov     x2, #0
.Lsv_clr:
    str     x1, [sp, #48]
    add     x3, sp, #48
    str     x1, [x3, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, #16
    b.lo    .Lsv_clr

    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_JOVIAN
    movz    x2, #1000
    bl      SYM(mako_sched_apply_override)
    cmp     x0, #1
    b.ne    .Lsv_fail
    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_AZUL
    movz    x2, #2000
    bl      SYM(mako_sched_apply_override)

    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_REGOLITH
    movz    x2, #1000
    bl      SYM(mako_sched_is_active_cascading)
    cmp     x0, #1
    b.ne    .Lsv_fail

    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_PECTRA_BLOB
    movz    x2, #1000
    bl      SYM(mako_sched_is_active_cascading)
    cbnz    x0, .Lsv_fail               /* PectraBlob does NOT cascade */

    add     x0, sp, #48
    mov     x1, #MAKO_SCHED_UPG_REGOLITH
    movz    x2, #1000
    movz    x3, #999
    bl      SYM(mako_sched_is_first_block_cascading)
    cmp     x0, #1
    b.ne    .Lsv_fail

    add     x0, sp, #176                /* kind */
    add     x1, sp, #184                /* val */
    add     x2, sp, #48
    mov     x3, #MAKO_ETH_FORK_SHANGHAI
    bl      SYM(mako_sched_eth_fork_activation)
    cbnz    x0, .Lsv_fail
    ldr     x4, [sp, #176]
    ldr     x5, [sp, #184]
    cmp     x4, #MAKO_FORK_COND_TIMESTAMP
    b.ne    .Lsv_fail
    movz    x6, #1000
    cmp     x5, x6
    b.ne    .Lsv_fail

    add     x0, sp, #48
    movz    x1, #2000
    bl      SYM(mako_sched_active_exec_upgrade)
    cmp     x0, #MAKO_SCHED_UPG_AZUL
    b.ne    .Lsv_fail

    /* 20. validate_update_data: valid 96B ABI header + bad len + bad ptr */
    /* Zero [sp+192..288] (96B) */
    mov     x2, #0
.Lsv_z96:
    add     x3, sp, #192
    str     xzr, [x3, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, #12
    b.lo    .Lsv_z96

    mov     x4, #32
    rev     x4, x4
    add     x3, sp, #192
    str     x4, [x3, #24]
    str     x4, [x3, #56]

    add     x0, sp, #192
    mov     x1, #96
    bl      SYM(mako_sched_validate_update_data)
    cmp     x0, #MAKO_UPDVAL_OK
    b.ne    .Lsv_fail

    add     x0, sp, #192
    mov     x1, #95
    bl      SYM(mako_sched_validate_update_data)
    cmp     x0, #MAKO_UPDVAL_BAD_LEN
    b.ne    .Lsv_fail

    mov     x4, #1
    strb    w4, [sp, #192]
    add     x0, sp, #192
    mov     x1, #96
    bl      SYM(mako_sched_validate_update_data)
    cmp     x0, #MAKO_UPDVAL_PTR_DECODE
    b.ne    .Lsv_fail

    mov     x0, #0
    b       .Lsv_done
.Lsv_fail:
    mov     x0, #1
.Lsv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_genesis_schedule_vectors

/* Deterministic 128-iter fuzz: Base Sepolia monotonic active_exec_upgrade. */
FN_BEGIN mako_test_genesis_schedule_fuzz
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    add     x0, sp, #48                 /* sched[128] */
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16        /* 84532 */
    bl      SYM(mako_sched_init_chain)
    cbnz    x0, .Lsf_fail

    movz    x1, #0x7777
    movk    x1, #0x2026, lsl #16
    str     x1, [sp, #176]
    mov     x19, #128

.Lsf_loop:
    add     x0, sp, #176
    bl      SYM(mako_prng_next)
    /* Pick two timestamps around 1_690_000_000..1_810_000_000 with t1 <= t2 */
    and     x20, x0, #0x07ffffff
    movz    x2, #0x4e00
    movk    x2, #0x64bc, lsl #16        /* ~1690062336 */
    add     x20, x20, x2
    lsr     x21, x0, #32
    and     x21, x21, #0x00ffffff
    add     x21, x20, x21               /* t2 >= t1 */

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_sched_active_exec_upgrade)
    mov     x22, x0

    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_sched_active_exec_upgrade)
    cmp     x0, x22
    b.lo    .Lsf_fail                   /* active_exec_upgrade must be monotonic in ts */

    subs    x19, x19, #1
    b.ne    .Lsf_loop

    mov     x0, #0
    b       .Lsf_done
.Lsf_fail:
    mov     x0, #1
.Lsf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_test_genesis_schedule_fuzz
