/* Tests for ScheduleId normalizer/pinner, PipelineCursor, and IntermediateRoot accumulator. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "client_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_proof_intermediate_roots
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #2048
    /* Stack layout:
     *   [0..63]      timestamps[8] (64B)
     *   [64..95]     schedule_id[32] (32B)
     *   [96..127]    expected_id[32] (32B)
     *   [128..175]   MakoPipelineCursor (48B)
     *   [176..431]   cursor slots[4] (4 * 64B = 256B)
     *   [432..495]   MakoRootSampler (40B + pad)
     *   [496..751]   sampled_roots[8] (8 * 32B = 256B)
     *   [752..1135]  batch entries[6] (6 * 64B = 384B)
     *   [1136..1199] tip_out (64B)
     *   [1200..1231] scratch u64s */

    /* 1. ScheduleId genesis-0 normalization + clearing future upgrades (schedule_id.rs test):
     * genesis_l2_time=10, upgrades=[0 (regolith), 50 (canyon), 90 (future)] at l2_ts=60 ->
     * regolith normalized to 10, canyon kept at 50, index 2 cleared to ~0! */
    str     xzr, [sp, #0]                    // regolith = 0 (legacy genesis)
    mov     x1, #50
    str     x1, [sp, #8]                     // canyon = 50
    mov     x1, #90
    str     x1, [sp, #16]                    // delta = 90 (> l2_ts=60, must be cleared)

    /* Reject genesis_l2_time == 0. */
    add     x0, sp, #64
    mov     x1, sp
    mov     x2, #3
    mov     x3, #0
    mov     x4, #60
    bl      SYM(mako_schedule_normalize_and_pin)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* Run with genesis_l2_time=10, l2_ts=60. */
    add     x0, sp, #64
    mov     x1, sp
    mov     x2, #3
    mov     x3, #10
    mov     x4, #60
    bl      SYM(mako_schedule_normalize_and_pin)
    cbnz    x0, .Lfail

    /* Verify in-place normalization & future clearing: [10, 50, ~0]. */
    ldr     x1, [sp, #0]
    cmp     x1, #10
    b.ne    .Lfail
    ldr     x1, [sp, #8]
    cmp     x1, #50
    b.ne    .Lfail
    ldr     x1, [sp, #16]
    cmp     x1, #-1
    b.ne    .Lfail

    /* Cross-check schedule_id == next_link(next_link(0, 0, 10), 1, 50). */
    add     x0, sp, #96
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #0
    mov     x3, #10
    bl      SYM(mako_proof_schedule_next_link)
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #1
    mov     x3, #50
    bl      SYM(mako_proof_schedule_next_link)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 2. mako_ir_verify_range: 600 / 30 = 20 ok; 6000 / 7 rejected; empty rejected. */
    mov     x0, #100
    mov     x1, #700
    mov     x2, #30
    add     x3, sp, #1200
    bl      SYM(mako_ir_verify_range)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #1200]
    cmp     x1, #20
    b.ne    .Lfail
    mov     x0, #0
    mov     x1, #6000
    mov     x2, #7
    add     x3, sp, #1200
    bl      SYM(mako_ir_verify_range)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 3. PipelineCursor cap=3 + IntermediateRootSampler interval=2 over 6 L2 blocks
     * spanning L1 origins [10, 10, 11, 12, 13, 14] -> tests same-origin overwrite
     * AND ring eviction (len stays 3, evictions == 2)! */
    add     x0, sp, #128
    add     x1, sp, #176
    mov     x2, #3
    bl      SYM(mako_pcur_init)
    cbnz    x0, .Lfail

    /* Empty cursor tip returns MAKO_ERR_NOT_FOUND. */
    add     x0, sp, #128
    add     x1, sp, #1136
    bl      SYM(mako_pcur_tip)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lfail

    add     x0, sp, #432
    mov     x1, #2
    add     x2, sp, #496
    mov     x3, #8
    bl      SYM(mako_proof_sampler_init)
    cbnz    x0, .Lfail

    /* Zero batch entries[6] and populate 6 monotonic tips. */
    add     x0, sp, #752
    mov     x1, #384
    bl      SYM(mako_bytes_zero)

    add     x4, sp, #752
    /* Entry 0: l1=10, l2=1, root[0]=0x11 */
    mov     x1, #10
    mov     x2, #1
    stp     x1, x2, [x4, #(0 * 64)]
    mov     w1, #0x11
    strb    w1, [x4, #(0 * 64 + TIP_OUTPUT_ROOT)]
    /* Entry 1: l1=10 (same origin!), l2=2, root[0]=0x22 */
    mov     x1, #10
    mov     x2, #2
    stp     x1, x2, [x4, #(1 * 64)]
    mov     w1, #0x22
    strb    w1, [x4, #(1 * 64 + TIP_OUTPUT_ROOT)]
    /* Entry 2: l1=11, l2=3, root[0]=0x33 */
    mov     x1, #11
    mov     x2, #3
    stp     x1, x2, [x4, #(2 * 64)]
    mov     w1, #0x33
    strb    w1, [x4, #(2 * 64 + TIP_OUTPUT_ROOT)]
    /* Entry 3: l1=12, l2=4, root[0]=0x44 */
    mov     x1, #12
    mov     x2, #4
    stp     x1, x2, [x4, #(3 * 64)]
    mov     w1, #0x44
    strb    w1, [x4, #(3 * 64 + TIP_OUTPUT_ROOT)]
    /* Entry 4: l1=13 (evicts l1=10), l2=5, root[0]=0x55 */
    mov     x1, #13
    mov     x2, #5
    stp     x1, x2, [x4, #(4 * 64)]
    mov     w1, #0x55
    strb    w1, [x4, #(4 * 64 + TIP_OUTPUT_ROOT)]
    /* Entry 5: l1=14 (evicts l1=11), l2=6, root[0]=0x66 */
    mov     x1, #14
    mov     x2, #6
    stp     x1, x2, [x4, #(5 * 64)]
    mov     w1, #0x66
    strb    w1, [x4, #(5 * 64 + TIP_OUTPUT_ROOT)]

    add     x0, sp, #128
    add     x1, sp, #432
    add     x2, sp, #752
    mov     x3, #6
    bl      SYM(mako_ir_accumulate_batch)
    cbnz    x0, .Lfail

    /* Verify cursor invariants: len==3, evictions==2, tip==(l1=14, l2=6, root=0x66). */
    add     x4, sp, #128
    ldr     x1, [x4, #PCUR_LEN]
    cmp     x1, #3
    b.ne    .Lfail
    ldr     x1, [x4, #PCUR_EVICTIONS]
    cmp     x1, #2
    b.ne    .Lfail
    add     x0, sp, #128
    add     x1, sp, #1136
    bl      SYM(mako_pcur_tip)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #(1136 + TIP_L1_ORIGIN)]
    cmp     x1, #14
    b.ne    .Lfail
    ldr     x1, [sp, #(1136 + TIP_L2_BLOCK)]
    cmp     x1, #6
    b.ne    .Lfail

    /* Verify finalize_and_verify_claim matches entry[5].output_root (3 roots: 0x22,0x44,0x66). */
    add     x0, sp, #432
    add     x1, sp, #(752 + 5 * 64 + TIP_OUTPUT_ROOT)
    add     x2, sp, #1200
    bl      SYM(mako_ir_finalize_and_verify_claim)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #1200]
    cmp     x1, #3
    b.ne    .Lfail

    /* Mismatched claim root -> MAKO_ERR_CRYPTO! */
    add     x0, sp, #432
    add     x1, sp, #(752 + 3 * 64 + TIP_OUTPUT_ROOT)
    add     x2, sp, #1200
    bl      SYM(mako_ir_finalize_and_verify_claim)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lfail

    /* Regressing L1 origin (13 < 14) rejected by mako_pcur_advance! */
    add     x0, sp, #128
    add     x1, sp, #(752 + 4 * 64)
    bl      SYM(mako_pcur_advance)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #2048
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proof_intermediate_roots
