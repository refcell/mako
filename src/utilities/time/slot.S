/* Base L2 native 200 ms slot clock and 150 ms seal deadline (overflow-safe AArch64). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* Constants derived from MAKO_L2_BLOCK_MS (200) and MAKO_L2_SEAL_MS (150):
 *   NS_PER_MS = 1_000_000    = 0x000F4240
 *   SLOT_NS   = 200_000_000  = 0x0BEBC200
 *   SEAL_NS   = 150_000_000  = 0x08F0D180
 *   MAX_MS    = UINT64_MAX / 1_000_000   = 18_446_744_073_709 = 0x000010C6F7A0B5ED
 *   MAX_SLOT  = UINT64_MAX / 200_000_000 = 92_233_720_368     = 0x00000015798EE230 */

/* u64 mako_time_ms_to_ns(u64 ms) -> saturating ms * 1_000_000. */
FN_BEGIN mako_time_ms_to_ns
    movz    x1, #0xb5ed
    movk    x1, #0xf7a0, lsl #16
    movk    x1, #0x10c6, lsl #32        /* MAX_MS = 18_446_744_073_709 */
    cmp     x0, x1
    b.hi    .Lms_to_ns_sat
    movz    x2, #0x4240
    movk    x2, #0x000f, lsl #16        /* 1_000_000 */
    mul     x0, x0, x2
    ret
.Lms_to_ns_sat:
    mov     x0, #-1
    ret
FN_END mako_time_ms_to_ns

/* u64 mako_time_ns_to_ms(u64 ns) -> floor(ns / 1_000_000). */
FN_BEGIN mako_time_ns_to_ms
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16        /* 1_000_000 */
    udiv    x0, x0, x1
    ret
FN_END mako_time_ns_to_ms

/* u64 mako_slot_div_200m(u64 elapsed_ns) -> floor(elapsed_ns / 200_000_000). */
FN_BEGIN mako_slot_div_200m
    movz    x1, #0xc200
    movk    x1, #0x0beb, lsl #16        /* 200_000_000 ns */
    udiv    x0, x0, x1
    ret
FN_END mako_slot_div_200m

/* i64 mako_slot_to_ns(u64 slot_idx, u64 *ns_out) -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Exact overflow-safe multiplication by MAKO_L2_BLOCK_MS * 1_000_000 (200_000_000 ns). */
FN_BEGIN mako_slot_to_ns
    movz    x2, #0xe230
    movk    x2, #0x798e, lsl #16
    movk    x2, #0x0015, lsl #32        /* MAX_SLOT = 92_233_720_368 */
    cmp     x0, x2
    b.hi    .Lslot_ns_ovf
    movz    x3, #0xc200
    movk    x3, #0x0beb, lsl #16        /* 200_000_000 ns */
    mul     x0, x0, x3
    str     x0, [x1]
    mov     x0, #MAKO_OK
    ret
.Lslot_ns_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_slot_to_ns

/* i64 mako_slot_index(u64 genesis_ns, u64 now_ns, u64 *slot_idx_out)
 *   -> MAKO_OK or MAKO_ERR_UNDERFLOW (if now_ns < genesis_ns). */
FN_BEGIN mako_slot_index
    cmp     x1, x0
    b.lo    .Lslot_idx_udf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* slot_idx_out */
    sub     x0, x1, x0                  /* elapsed = now_ns - genesis_ns */
    bl      SYM(mako_slot_div_200m)
    str     x0, [x19]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lslot_idx_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_slot_index

/* i64 mako_slot_next(u64 genesis_ns, u64 now_ns, u64 *next_slot_ns_out, u64 *slot_idx_out)
 *   -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Returns the next 200 ms slot boundary strictly after now_ns (or slot 0 at genesis_ns
 * when now_ns < genesis_ns). Zero silent overflow on 64-bit wraparound. */
FN_BEGIN mako_slot_next
    cmp     x1, x0
    b.hs    .Lslot_next_ge
    str     x0, [x2]
    str     xzr, [x3]
    mov     x0, #MAKO_OK
    ret
.Lslot_next_ge:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* genesis_ns */
    mov     x20, x2                     /* next_slot_ns_out */
    mov     x21, x3                     /* slot_idx_out */
    sub     x0, x1, x0                  /* elapsed = now_ns - genesis_ns */
    bl      SYM(mako_slot_div_200m)
    add     x22, x0, #1                 /* next_slot = cur_slot + 1 */
    mov     x0, x22
    add     x1, sp, #48                 /* &off_ns */
    bl      SYM(mako_slot_to_ns)
    cbnz    x0, .Lslot_next_ret
    ldr     x4, [sp, #48]               /* off_ns = next_slot * 200_000_000 */
    adds    x5, x19, x4                 /* genesis_ns + off_ns */
    b.cs    .Lslot_next_ovf
    str     x5, [x20]
    str     x22, [x21]
    mov     x0, #MAKO_OK
    b       .Lslot_next_ret
.Lslot_next_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lslot_next_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_slot_next

/* i64 mako_seal_deadline(u64 slot_start_ns, u64 *deadline_ns_out)
 *   -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Computes slot_start_ns + 150 ms (MAKO_L2_SEAL_MS) with exact overflow detection. */
FN_BEGIN mako_seal_deadline
    movz    x2, #0xd180
    movk    x2, #0x08f0, lsl #16        /* 150_000_000 ns */
    adds    x3, x0, x2
    b.cs    .Lseal_ovf
    str     x3, [x1]
    mov     x0, #MAKO_OK
    ret
.Lseal_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_seal_deadline

/* u64 mako_slot_remaining_ns(u64 deadline_ns, u64 now_ns) -> max(0, deadline_ns - now_ns). */
FN_BEGIN mako_slot_remaining_ns
    subs    x2, x0, x1
    csel    x0, x2, xzr, hi
    ret
FN_END mako_slot_remaining_ns

/* i64 mako_slot_phase(u64 genesis_ns, u64 now_ns, u64 *slot_idx_out)
 *   -> 0 (BUILD: offset < 150 ms), 1 (SEAL: offset >= 150 ms), or MAKO_ERR_UNDERFLOW. */
FN_BEGIN mako_slot_phase
    cmp     x1, x0
    b.lo    .Lphase_udf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     x19, x1, x0                 /* elapsed = now_ns - genesis_ns */
    mov     x20, x2                     /* slot_idx_out */
    mov     x0, x19
    bl      SYM(mako_slot_div_200m)
    mov     x21, x0                     /* slot_idx */
    add     x1, sp, #48
    bl      SYM(mako_slot_to_ns)
    ldr     x4, [sp, #48]               /* slot_idx * 200_000_000 */
    sub     x5, x19, x4                 /* offset_in_slot */
    movz    x6, #0xd180
    movk    x6, #0x08f0, lsl #16        /* 150_000_000 ns */
    cmp     x5, x6
    cset    x0, hs                      /* 0 = BUILD (<150ms), 1 = SEAL (>=150ms) */
    str     x21, [x20]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lphase_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_slot_phase

/* u64 mako_slot_now_ns(const IoVtable *vt) -> monotonic nanoseconds from injected IoVtable. */
FN_BEGIN mako_slot_now_ns
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_io_clock_ns)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_slot_now_ns
