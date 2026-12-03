/* Native AArch64 tests for IntermediateRootSampler, ScheduleId golden vector, and Journal. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "client_defs.inc"

SECTION_RODATA
/* Exact golden hash from base/base/crates/proof/proof/src/schedule_id.rs line 89:
 * ProtocolVersions schedule [10, 20, None*8, 30, None*4] pinned at l2_ts=30 ->
 * 0xc04583a182a2a57476d1ca57f9e5e7aa24f1eee188221f75fe17634b8a63f00c! */
L_sched_golden:
    .byte 0xc0,0x45,0x83,0xa1,0x82,0xa2,0xa5,0x74,0x76,0xd1,0xca,0x57,0xf9,0xe5,0xe7,0xaa
    .byte 0x24,0xf1,0xee,0xe1,0x88,0x22,0x1f,0x75,0xfe,0x17,0x63,0x4b,0x8a,0x63,0xf0,0x0c

FN_BEGIN mako_test_proof_journal_and_schedule
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..71]   MakoRootSampler (40B)
     * [80..207]  roots_buf[4] (128B)
     * [208..327] timestamps[15] (120B)
     * [336..367] schedule_id (32B)
     * [368..399] root_tmp (32B)
     * [400..527] boot (128B)
     * [528..559] journal1 (32B)
     * [560..591] journal2 (32B)
     * [592..615] proposer (20B)
     * [616..623] out_cnt */

    /* 1. Verify EXACT Base ProtocolVersions golden ScheduleId! */
    add     x1, sp, #208
    mov     x0, #-1
    mov     x19, #0
.Ltjs_init_ts:
    cmp     x19, #15
    b.hs    .Ltjs_set_ts
    str     x0, [x1, x19, lsl #3]
    add     x19, x19, #1
    b       .Ltjs_init_ts
.Ltjs_set_ts:
    mov     x0, #10
    str     x0, [x1, #0]        /* index 0: Regolith = 10 */
    mov     x0, #20
    str     x0, [x1, #8]        /* index 1: Canyon = 20 */
    mov     x0, #30
    str     x0, [x1, #80]       /* index 10: Azul = 30 */

    add     x0, sp, #336
    mov     x2, #15
    mov     x3, #30
    bl      SYM(mako_proof_schedule_pin)

    add     x0, sp, #336
    ADR_PAGE(x1, L_sched_golden)
    ADD_PAGEOFF(x1, L_sched_golden)
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Ltjs_fail

    /* When nothing is active (l2_ts = 5), ScheduleId must be B256::ZERO. */
    add     x0, sp, #368
    add     x1, sp, #208
    mov     x2, #15
    mov     x3, #5
    bl      SYM(mako_proof_schedule_pin)
    ldp     x0, x1, [sp, #368]
    ldp     x2, x3, [sp, #384]
    orr     x0, x0, x1
    orr     x2, x2, x3
    orr     x0, x0, x2
    cbnz    x0, .Ltjs_fail

    /* 2. IntermediateRootSampler: interval=3, push 9 blocks -> 3 sampled roots (3, 6, 9). */
    add     x0, sp, #32
    mov     x1, #3
    add     x2, sp, #80
    mov     x3, #4
    bl      SYM(mako_proof_sampler_init)
    cbnz    x0, .Ltjs_fail

    /* EmptyRange rejected before any push. */
    add     x0, sp, #32
    add     x1, sp, #616
    bl      SYM(mako_proof_sampler_finish)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltjs_fail

    mov     x19, #1
.Ltjs_push:
    cmp     x19, #10
    b.hs    .Ltjs_fin
    stp     x19, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    add     x0, sp, #32
    add     x1, sp, #368
    bl      SYM(mako_proof_sampler_push)
    cbnz    x0, .Ltjs_fail
    add     x19, x19, #1
    b       .Ltjs_push
.Ltjs_fin:
    add     x0, sp, #32
    add     x1, sp, #616
    bl      SYM(mako_proof_sampler_finish)
    cbnz    x0, .Ltjs_fail
    ldr     x0, [sp, #616]
    cmp     x0, #3
    b.ne    .Ltjs_fail
    /* Check sampled roots are blocks 3, 6, 9! */
    ldr     x0, [sp, #80]
    cmp     x0, #3
    b.ne    .Ltjs_fail
    ldr     x0, [sp, #112]
    cmp     x0, #6
    b.ne    .Ltjs_fail
    ldr     x0, [sp, #144]
    cmp     x0, #9
    b.ne    .Ltjs_fail

    /* Push 1 more (blocks=10, not multiple of 3) -> PartialInterval rejected! */
    add     x0, sp, #32
    add     x1, sp, #368
    bl      SYM(mako_proof_sampler_push)
    cbnz    x0, .Ltjs_fail
    add     x0, sp, #32
    add     x1, sp, #616
    bl      SYM(mako_proof_sampler_finish)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltjs_fail

    /* 3. Proof journal determinism and sensitivity to proposer address. */
    add     x0, sp, #400
    mov     x1, #16
    bl      SYM(mako_sim_zero_u64s)
    movz    x0, #BASE_MAINNET_CHAIN_ID
    str     x0, [sp, #400 + BOOT_CHAIN_ID]
    add     x0, sp, #592
    stp     xzr, xzr, [x0, #0]
    str     wzr, [x0, #16]

    add     x0, sp, #528
    add     x1, sp, #400
    add     x2, sp, #336
    add     x3, sp, #592
    add     x4, sp, #80
    mov     x5, #3
    bl      SYM(mako_proof_journal_hash)

    /* Flip 1 byte in proposer -> journal MUST change! */
    mov     w0, #1
    strb    w0, [sp, #592]
    add     x0, sp, #560
    add     x1, sp, #400
    add     x2, sp, #336
    add     x3, sp, #592
    add     x4, sp, #80
    mov     x5, #3
    bl      SYM(mako_proof_journal_hash)

    add     x0, sp, #528
    add     x1, sp, #560
    bl      SYM(mako_preimage_key_eq)
    cbnz    x0, .Ltjs_fail

    mov     x0, #0
    b       .Ltjs_done
.Ltjs_fail:
    mov     x0, #1
.Ltjs_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_proof_journal_and_schedule
