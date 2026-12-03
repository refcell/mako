/* OP Stack / Base IntermediateRootSampler accumulator, ScheduleId normalizer/pinner,
 * and capacity-bounded L1-origin -> L2-safe-head PipelineCursor (base-proof/driver). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "client_defs.inc"

.text
.p2align 2

/* i64 mako_schedule_normalize_and_pin(out_id[32], u64 *timestamps, u64 count,
 *                                     u64 genesis_l2_time, u64 l2_ts) -> 0 / MAKO_ERR_INVALID.
 * 1) Rejects genesis_l2_time == 0 or count > SCHED_MAX_UPGRADES (32).
 * 2) Normalizes legacy 0 timestamps -> genesis_l2_time in-place.
 * 3) Clears upgrades above the highest activated prefix (index >= pinned_count) to ~0 (None).
 * 4) Computes ProtocolVersions.activatedScheduleId(l2_ts) via mako_proof_schedule_pin. */
FN_BEGIN mako_schedule_normalize_and_pin
    cbz     x3, .Lsnp_bad
    cmp     x2, #SCHED_MAX_UPGRADES
    b.hi    .Lsnp_bad
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // out_id
    mov     x20, x1                          // timestamps
    mov     x21, x2                          // count
    mov     x22, x4                          // l2_ts
    /* Pass 1: normalize legacy zero activation timestamp -> genesis_l2_time. */
    mov     x9, #0
.Lsnp_norm:
    cmp     x9, x21
    b.hs    .Lsnp_norm_done
    ldr     x10, [x20, x9, lsl #3]
    cbnz    x10, .Lsnp_norm_next
    str     x3, [x20, x9, lsl #3]
.Lsnp_norm_next:
    add     x9, x9, #1
    b       .Lsnp_norm
.Lsnp_norm_done:
    /* Find pinned_count via verified mako_proof_schedule_pinned_count. */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_proof_schedule_pinned_count)
    mov     x23, x0                          // pinned_count <= count
    /* Pass 2: clear upgrades in [pinned_count, count) to ~0 (None). */
    mov     x9, x23
    mov     x10, #-1
.Lsnp_clr:
    cmp     x9, x21
    b.hs    .Lsnp_clr_done
    str     x10, [x20, x9, lsl #3]
    add     x9, x9, #1
    b       .Lsnp_clr
.Lsnp_clr_done:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_proof_schedule_pin)
    mov     x0, #MAKO_OK
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lsnp_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_schedule_normalize_and_pin

/* i64 mako_pcur_init(MakoPipelineCursor *cur, MakoTipEntry *slots, u64 cap) -> 0 / ERR_INVALID. */
FN_BEGIN mako_pcur_init
    cbz     x2, .Lpci_bad
    cmp     x2, #PCUR_MAX_CAP
    b.hi    .Lpci_bad
    stp     x1, x2, [x0, #PCUR_SLOTS]        // slots, cap
    stp     xzr, xzr, [x0, #PCUR_LEN]        // len=0, head=0
    stp     xzr, xzr, [x0, #PCUR_TAIL]       // tail=0, evictions=0
    mov     x0, #MAKO_OK
    ret
.Lpci_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pcur_init

/* i64 mako_pcur_advance(MakoPipelineCursor *cur, const MakoTipEntry *tip) -> 0 / ERR_INVALID.
 * Enforces monotonic L1 origin and L2 block number; updates same-origin tip in-place without
 * consuming capacity, or appends/evicts oldest entry when advancing to a newer L1 origin. */
FN_BEGIN mako_pcur_advance
    ldp     x2, x3, [x0, #PCUR_SLOTS]        // x2=slots, x3=cap
    cbz     x3, .Lpca_bad
    cmp     x3, #PCUR_MAX_CAP
    b.hi    .Lpca_bad
    ldp     x4, x5, [x0, #PCUR_LEN]          // x4=len, x5=head
    ldp     x6, x7, [x0, #PCUR_TAIL]         // x6=tail, x7=evictions
    cmp     x4, x3
    b.hi    .Lpca_bad
    cmp     x5, x3
    b.hs    .Lpca_bad
    cmp     x6, x3
    b.hs    .Lpca_bad
    /* Hoist incoming tip fields before any store. */
    ldp     x8, x9, [x1, #0]                 // l1_origin, l2_block
    ldp     x10, x11, [x1, #16]              // l2_ts, reserved
    ldp     x12, x13, [x1, #32]              // root[0..15]
    ldp     x14, x15, [x1, #48]              // root[16..31]
    cbz     x4, .Lpca_first
    add     x16, x2, x6, lsl #6              // &slots[tail]
    ldp     x17, x1, [x16, #0]               // prev_l1, prev_l2
    cmp     x8, x17
    b.lo    .Lpca_bad                        // L1 origin must not regress
    cmp     x9, x1
    b.lo    .Lpca_bad                        // L2 block must not regress
    cmp     x8, x17
    b.eq    .Lpca_write                      // same L1 origin -> overwrite tail in-place
    /* Newer L1 origin: advance tail = (tail + 1 == cap) ? 0 : tail + 1. */
    add     x6, x6, #1
    cmp     x6, x3
    csel    x6, xzr, x6, hs
    cmp     x4, x3
    b.lo    .Lpca_grow
    /* Full: evict oldest by advancing head = (head + 1 == cap) ? 0 : head + 1. */
    add     x5, x5, #1
    cmp     x5, x3
    csel    x5, xzr, x5, hs
    add     x7, x7, #1
    b       .Lpca_write
.Lpca_grow:
    add     x4, x4, #1
    b       .Lpca_write
.Lpca_first:
    mov     x4, #1
    mov     x5, #0
    mov     x6, #0
.Lpca_write:
    add     x16, x2, x6, lsl #6
    stp     x8, x9, [x16, #0]
    stp     x10, x11, [x16, #16]
    stp     x12, x13, [x16, #32]
    stp     x14, x15, [x16, #48]
    stp     x4, x5, [x0, #PCUR_LEN]
    stp     x6, x7, [x0, #PCUR_TAIL]
    mov     x0, #MAKO_OK
    ret
.Lpca_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pcur_advance

/* i64 mako_pcur_tip(const MakoPipelineCursor *cur, MakoTipEntry *out_tip) -> 0 / ERR. */
FN_BEGIN mako_pcur_tip
    ldp     x2, x3, [x0, #PCUR_SLOTS]        // slots, cap
    ldp     x4, x5, [x0, #PCUR_LEN]          // len, head
    ldr     x6, [x0, #PCUR_TAIL]             // tail
    cbz     x3, .Lpct_bad
    cmp     x3, #PCUR_MAX_CAP
    b.hi    .Lpct_bad
    cbz     x4, .Lpct_empty
    cmp     x6, x3
    b.hs    .Lpct_bad
    add     x7, x2, x6, lsl #6
    ldp     x8, x9, [x7, #0]
    ldp     x10, x11, [x7, #16]
    ldp     x12, x13, [x7, #32]
    ldp     x14, x15, [x7, #48]
    stp     x8, x9, [x1, #0]
    stp     x10, x11, [x1, #16]
    stp     x12, x13, [x1, #32]
    stp     x14, x15, [x1, #48]
    mov     x0, #MAKO_OK
    ret
.Lpct_empty:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lpct_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pcur_tip

/* i64 mako_ir_verify_range(u64 start_block, u64 target_block, u64 interval, u64 *out_roots) -> i64.
 * Pre-flight alignment check: interval > 0, target > start, (target - start) % interval == 0. */
FN_BEGIN mako_ir_verify_range
    cbz     x2, .Livr_bad
    cmp     x1, x0
    b.ls    .Livr_bad
    sub     x4, x1, x0
    udiv    x5, x4, x2
    msub    x6, x5, x2, x4
    cbnz    x6, .Livr_bad
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret
.Livr_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ir_verify_range

/* i64 mako_ir_accumulate_batch(MakoPipelineCursor *cur, MakoRootSampler *samp,
 *                              const MakoTipEntry *entries, u64 count) -> 0 / ERR. */
FN_BEGIN mako_ir_accumulate_batch
    cmp     x3, #IR_MAX_BATCH
    b.hi    .Liab_bad
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // cur
    mov     x20, x1                          // samp
    mov     x21, x2                          // entries
    mov     x22, x3                          // count
    mov     x23, #0                          // i = 0
.Liab_loop:
    cmp     x23, x22
    b.hs    .Liab_ok
    mov     x0, x19
    add     x1, x21, x23, lsl #6             // &entries[i]
    bl      SYM(mako_pcur_advance)
    cbnz    x0, .Liab_ret
    mov     x0, x20
    add     x1, x21, x23, lsl #6
    add     x1, x1, #TIP_OUTPUT_ROOT         // entries[i].output_root
    bl      SYM(mako_proof_sampler_push)
    cbnz    x0, .Liab_ret
    add     x23, x23, #1
    b       .Liab_loop
.Liab_ok:
    mov     x0, #MAKO_OK
.Liab_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Liab_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ir_accumulate_batch

/* i64 mako_ir_finalize_and_verify_claim(const MakoRootSampler *samp, const u8 claimed_root[32],
 *                                       u64 *out_count) -> 0 / ERR_INVALID / ERR_CRYPTO.
 * Finalizes sampler and checks last sampled root == claimed_root (AggregateVerifier). */
FN_BEGIN mako_ir_finalize_and_verify_claim
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48] = root_cnt */
    mov     x19, x0                          // samp
    mov     x20, x1                          // claimed_root
    mov     x21, x2                          // out_count
    add     x1, sp, #48
    bl      SYM(mako_proof_sampler_finish)
    cbnz    x0, .Lifv_ret
    ldr     x9, [sp, #48]                    // cnt
    cbz     x9, .Lifv_inv
    ldr     x10, [x19, #SAMP_ROOTS_CAP]
    cmp     x9, x10
    b.hi    .Lifv_inv
    ldr     x11, [x19, #SAMP_ROOTS_PTR]
    sub     x12, x9, #1
    add     x0, x11, x12, lsl #5             // &roots[cnt - 1]
    mov     x1, x20
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Lifv_mismatch
    ldr     x9, [sp, #48]
    str     x9, [x21]
    mov     x0, #MAKO_OK
    b       .Lifv_ret
.Lifv_mismatch:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lifv_ret
.Lifv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lifv_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ir_finalize_and_verify_claim
