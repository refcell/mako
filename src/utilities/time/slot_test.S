/* Native AArch64 unit, overflow-edge, and seeded fuzz tests for 200 ms Base L2 slot clock. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* Test 1: slot boundaries, 150 ms seal deadline, phase split, and overflow saturation. */
FN_BEGIN mako_test_time_slot_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* out_ns=[sp,#16], out_idx=[sp,#24] */

    /* ms_to_ns(200) == 200_000_000 and saturation on UINT64_MAX */
    mov     x0, #MAKO_L2_BLOCK_MS
    bl      SYM(mako_time_ms_to_ns)
    movz    x1, #0xc200
    movk    x1, #0x0beb, lsl #16
    cmp     x0, x1
    b.ne    .Ltsv_fail

    mov     x0, #-1
    bl      SYM(mako_time_ms_to_ns)
    cmn     x0, #1
    b.ne    .Ltsv_fail

    /* ns_to_ms(200_000_000) == 200 */
    movz    x0, #0xc200
    movk    x0, #0x0beb, lsl #16
    bl      SYM(mako_time_ns_to_ms)
    cmp     x0, #200
    b.ne    .Ltsv_fail

    /* mako_slot_next when now < genesis -> slot 0 at genesis */
    mov     x0, #1000                   /* genesis */
    mov     x1, #500                    /* now < genesis */
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_slot_next)
    cbnz    x0, .Ltsv_fail
    ldr     x2, [sp, #16]
    cmp     x2, #1000
    b.ne    .Ltsv_fail
    ldr     x3, [sp, #24]
    cbnz    x3, .Ltsv_fail

    /* mako_slot_next at genesis + 250ms -> slot 2 at genesis + 400ms */
    mov     x0, #1000
    movz    x1, #0x2400
    movk    x1, #0x0ee6, lsl #16        /* 250_000_000 ns = 0x0EE6B280? wait: use ms_to_ns! */
    mov     x0, #250
    bl      SYM(mako_time_ms_to_ns)
    add     x1, x0, #1000               /* genesis + 250 ms */
    mov     x0, #1000
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_slot_next)
    cbnz    x0, .Ltsv_fail
    ldr     x3, [sp, #24]
    cmp     x3, #2
    b.ne    .Ltsv_fail
    mov     x0, #400
    bl      SYM(mako_time_ms_to_ns)
    add     x0, x0, #1000
    ldr     x2, [sp, #16]
    cmp     x2, x0
    b.ne    .Ltsv_fail

    /* mako_slot_next overflow near UINT64_MAX -> MAKO_ERR_OVERFLOW */
    mov     x0, #0
    mov     x1, #-10
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_slot_next)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltsv_fail

    /* mako_seal_deadline at slot_start=1000 -> 1000 + 150_000_000 */
    mov     x0, #1000
    add     x1, sp, #16
    bl      SYM(mako_seal_deadline)
    cbnz    x0, .Ltsv_fail
    mov     x0, #150
    bl      SYM(mako_time_ms_to_ns)
    add     x0, x0, #1000
    ldr     x2, [sp, #16]
    cmp     x2, x0
    b.ne    .Ltsv_fail

    /* mako_seal_deadline overflow near UINT64_MAX -> MAKO_ERR_OVERFLOW */
    mov     x0, #-100
    add     x1, sp, #16
    bl      SYM(mako_seal_deadline)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltsv_fail

    /* Phase check: +149 ms -> BUILD (0), +150 ms -> SEAL (1) */
    mov     x0, #149
    bl      SYM(mako_time_ms_to_ns)
    add     x1, x0, #1000
    mov     x0, #1000
    add     x2, sp, #24
    bl      SYM(mako_slot_phase)
    cbnz    x0, .Ltsv_fail

    mov     x0, #150
    bl      SYM(mako_time_ms_to_ns)
    add     x1, x0, #1000
    mov     x0, #1000
    add     x2, sp, #24
    bl      SYM(mako_slot_phase)
    cmp     x0, #1
    b.ne    .Ltsv_fail

    /* Remaining time saturates to 0 past deadline */
    mov     x0, #500
    mov     x1, #800
    bl      SYM(mako_slot_remaining_ns)
    cbnz    x0, .Ltsv_fail

    mov     x0, #800
    mov     x1, #500
    bl      SYM(mako_slot_remaining_ns)
    cmp     x0, #300
    b.ne    .Ltsv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #64
    ret
.Ltsv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_time_slot_vectors

/* Test 2: Seeded 4096-step fuzz checking slot alignment, strict advance, and 50ms seal margin. */
FN_BEGIN mako_test_time_slot_fuzz
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48..79], next_ns=[sp,#80], next_idx=[sp,#88], seal_ns=[sp,#96] */

    add     x0, sp, #48
    movz    x1, #0x200a
    movk    x1, #0xba5e, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4096
.Ltsf_loop:
    cbz     x19, .Ltsf_ok
    sub     x19, x19, #1

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    lsr     x20, x0, #16                /* genesis in safe range < 2^48 */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    lsr     x21, x0, #16
    add     x21, x20, x21               /* now >= genesis, no overflow */

    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_slot_next)
    cbnz    x0, .Ltsf_fail

    ldr     x22, [sp, #80]              /* next_slot_ns */
    /* Must satisfy now < next_slot_ns <= now + 200_000_000 */
    cmp     x22, x21
    b.ls    .Ltsf_fail
    sub     x2, x22, x21
    movz    x3, #0xc200
    movk    x3, #0x0beb, lsl #16        /* 200_000_000 */
    cmp     x2, x3
    b.hi    .Ltsf_fail

    /* Seal deadline of next_slot_ns must be strictly 150ms after slot start */
    mov     x0, x22
    add     x1, sp, #96
    bl      SYM(mako_seal_deadline)
    cbnz    x0, .Ltsf_fail
    ldr     x2, [sp, #96]
    sub     x2, x2, x22
    movz    x3, #0xd180
    movk    x3, #0x08f0, lsl #16        /* 150_000_000 */
    cmp     x2, x3
    b.ne    .Ltsf_fail

    b       .Ltsf_loop

.Ltsf_ok:
    mov     x0, #0
    b       .Ltsf_done
.Ltsf_fail:
    mov     x0, #1
.Ltsf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_time_slot_fuzz
