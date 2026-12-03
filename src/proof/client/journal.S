/* OP Stack / Base IntermediateRootSampler, ScheduleId hash chain, and Proof Journal. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "client_defs.inc"

/* i64 mako_proof_sampler_init(sampler, interval, roots_buf, cap) -> 0 / MAKO_ERR_INVALID. */
FN_BEGIN mako_proof_sampler_init
    cbz     x1, .Lpsi_bad
    stp     x1, xzr, [x0, #SAMP_INTERVAL]
    stp     x2, x3, [x0, #SAMP_ROOTS_PTR]
    str     xzr, [x0, #SAMP_ROOTS_LEN]
    mov     x0, #MAKO_OK
    ret
.Lpsi_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proof_sampler_init

/* i64 mako_proof_sampler_push(sampler, output_root[32]) -> 0 / ERR_INVALID / ERR_FULL. */
FN_BEGIN mako_proof_sampler_push
    ldr     x2, [x0, #SAMP_INTERVAL]
    cbz     x2, .Lpsp_bad
    ldr     x3, [x0, #SAMP_BLOCKS]
    add     x3, x3, #1
    udiv    x4, x3, x2
    msub    x5, x4, x2, x3      /* rem = blocks % interval */
    cbnz    x5, .Lpsp_nosamp
    ldr     x6, [x0, #SAMP_ROOTS_LEN]
    ldr     x7, [x0, #SAMP_ROOTS_CAP]
    cmp     x6, x7
    b.hs    .Lpsp_full
    ldr     x8, [x0, #SAMP_ROOTS_PTR]
    add     x8, x8, x6, lsl #5  /* &roots[roots_len] */
    ldp     x9, x10, [x1, #0]
    ldp     x11, x12, [x1, #16]
    stp     x9, x10, [x8, #0]
    stp     x11, x12, [x8, #16]
    add     x6, x6, #1
    str     x6, [x0, #SAMP_ROOTS_LEN]
.Lpsp_nosamp:
    str     x3, [x0, #SAMP_BLOCKS]
    mov     x0, #MAKO_OK
    ret
.Lpsp_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lpsp_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_proof_sampler_push

/* i64 mako_proof_sampler_finish(const MakoRootSampler *s, u64 *out_cnt) -> 0 / ERR_INVALID. */
FN_BEGIN mako_proof_sampler_finish
    ldr     x2, [x0, #SAMP_INTERVAL]
    cbz     x2, .Lpsf_bad
    ldr     x3, [x0, #SAMP_BLOCKS]
    cbz     x3, .Lpsf_bad       /* EmptyRange */
    udiv    x4, x3, x2
    msub    x5, x4, x2, x3
    cbnz    x5, .Lpsf_bad       /* PartialInterval */
    ldr     x6, [x0, #SAMP_ROOTS_LEN]
    str     x6, [x1]
    mov     x0, #MAKO_OK
    ret
.Lpsf_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proof_sampler_finish

/* void mako_proof_schedule_next_link(out[32], prev[32], u64 index, u64 timestamp).
 * Exact Solidity ProtocolVersions hash chain: keccak256(abi.encode(prev, index, timestamp)). */
FN_BEGIN mako_proof_schedule_next_link
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* [sp,#16..111] = 96-byte ABI-encoded buffer */
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    stp     x4, x5, [sp, #16]
    stp     x6, x7, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    rev     x2, x2
    stp     xzr, x2, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    rev     x3, x3
    stp     xzr, x3, [sp, #96]
    add     x1, sp, #16
    mov     x2, #96
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_proof_schedule_next_link

/* u64 mako_proof_schedule_pinned_count(const u64 *timestamps, u64 count, u64 l2_ts) -> n <= count.
 * Sentinel ~0 means unscheduled (None). Returns highest active index + 1 (or 0 if none). */
FN_BEGIN mako_proof_schedule_pinned_count
    mov     x3, #0              /* i = 0 */
    mov     x4, #0              /* pinned = 0 */
.Lpspc_loop:
    cmp     x3, x1
    b.hs    .Lpspc_done
    ldr     x5, [x0, x3, lsl #3]
    cmp     x5, #-1
    b.eq    .Lpspc_next         /* None / unscheduled */
    cmp     x5, x2
    b.hi    .Lpspc_next         /* future upgrade > l2_ts */
    add     x4, x3, #1
.Lpspc_next:
    add     x3, x3, #1
    b       .Lpspc_loop
.Lpspc_done:
    mov     x0, x4
    ret
FN_END mako_proof_schedule_pinned_count

/* void mako_proof_schedule_pin(out_id[32], const u64 *timestamps, u64 count, u64 l2_ts).
 * Exact Base ProtocolVersions.activatedScheduleId(l2_ts) hash chain (holes hash as 0). */
FN_BEGIN mako_proof_schedule_pin
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0             /* out_id */
    mov     x20, x1             /* timestamps */
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_proof_schedule_pinned_count)
    mov     x21, x0             /* pinned_count */
    stp     xzr, xzr, [x19, #0]
    stp     xzr, xzr, [x19, #16]
    mov     x22, #0             /* idx = 0 */
.Lpsp_loop:
    cmp     x22, x21
    b.hs    .Lpsp_done
    ldr     x3, [x20, x22, lsl #3]
    cmp     x3, #-1
    csel    x3, xzr, x3, eq     /* map unscheduled hole (~0) -> 0 */
    mov     x0, x19
    mov     x1, x19
    mov     x2, x22
    bl      SYM(mako_proof_schedule_next_link)
    add     x22, x22, #1
    b       .Lpsp_loop
.Lpsp_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_proof_schedule_pin

/* void mako_proof_journal_hash(out_journal[32], boot, schedule_id[32], proposer[20],
 *                              interm_roots, interm_count).
 * Streams BootInfo + schedule_id + proposer + intermediate roots into Keccak-256. */
FN_BEGIN mako_proof_journal_hash
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..79]  = be64(claimed_block) || be64(chain_id) (16B)
     * [sp,#80..287] = Keccak256Ctx (208B) */
    mov     x19, x0             /* out_journal */
    mov     x20, x1             /* boot */
    mov     x21, x2             /* schedule_id */
    mov     x22, x3             /* proposer */
    mov     x23, x4             /* interm_roots */
    mov     x24, x5             /* interm_count */
    add     x0, sp, #80
    bl      SYM(mako_keccak_init)
    /* Hash BootInfo hashes: l1_head(32) || agreed(32) || claimed(32) = 96 bytes. */
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, #96
    bl      SYM(mako_keccak_update)
    /* Hash BE u64 claimed_block + BE u64 chain_id (16 bytes). */
    ldp     x1, x2, [x20, #BOOT_CLAIMED_BLOCK]
    rev     x1, x1
    rev     x2, x2
    stp     x1, x2, [sp, #64]
    add     x0, sp, #80
    add     x1, sp, #64
    mov     x2, #16
    bl      SYM(mako_keccak_update)
    /* Hash schedule_id (32 bytes) and proposer address (20 bytes). */
    add     x0, sp, #80
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_keccak_update)
    add     x0, sp, #80
    mov     x1, x22
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_keccak_update)
    /* Hash intermediate roots (interm_count * 32 bytes). */
    cbz     x24, .Lpjh_fin
    add     x0, sp, #80
    mov     x1, x23
    lsl     x2, x24, #5
    bl      SYM(mako_keccak_update)
.Lpjh_fin:
    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_keccak_final)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_proof_journal_hash
