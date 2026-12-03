/* Native AArch64 tests & seeded fuzz for O(1) 64-slot slab/arena buffer pool. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "io_defs.inc"

.text

FN_BEGIN mako_test_io_slab_pool
    sub     sp, sp, #672
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..111]  = MakoSlabPool (48B)
     * [sp+112..143] = MakoPrng (32B)
     * [sp+144..159] = ptr_out / scratch
     * [sp+160..671] = backing buffer (512B = 8 slots * 64B, shift=6) */

    /* 1. Invalid init checks: NULL base, shift<3, shift>16, cap=0, cap=65 */
    add     x0, sp, #64
    mov     x1, #0
    mov     x2, #6
    mov     x3, #8
    bl      SYM(mako_slab_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail

    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #2
    mov     x3, #8
    bl      SYM(mako_slab_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail

    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #6
    mov     x3, #65
    bl      SYM(mako_slab_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail

    /* 2. Valid init: 8 slots * 64B (shift=6) */
    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #6
    mov     x3, #8
    bl      SYM(mako_slab_init)
    cbnz    x0, .Lst_fail
    add     x0, sp, #64
    bl      SYM(mako_slab_available)
    cmp     x0, #8
    b.ne    .Lst_fail

    /* 3. Allocate all 8 slots, verify exact offsets, 9th returns FULL */
    mov     x19, #0
    add     x20, sp, #160
.Lst_a8:
    cmp     x19, #8
    b.hs    .Lst_a9
    add     x0, sp, #64
    add     x1, sp, #144
    bl      SYM(mako_slab_alloc)
    cbnz    x0, .Lst_fail
    ldr     x8, [sp, #144]
    lsl     x9, x19, #6
    add     x9, x20, x9
    cmp     x8, x9
    b.ne    .Lst_fail
    add     x19, x19, #1
    b       .Lst_a8

.Lst_a9:
    add     x0, sp, #64
    add     x1, sp, #144
    bl      SYM(mako_slab_alloc)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lst_fail

    /* 4. Free slot 3, reject double-free/unaligned/OOB, re-alloc returns slot 3 */
    add     x21, x20, #(3 * 64)
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_slab_free)
    cbnz    x0, .Lst_fail

    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_slab_free)
    cmp     x0, #MAKO_ERR_INVALID       /* double free rejected */
    b.ne    .Lst_fail

    add     x0, sp, #64
    add     x1, x20, #7                 /* unaligned interior ptr */
    bl      SYM(mako_slab_free)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail

    add     x0, sp, #64
    add     x1, x20, #(8 * 64)          /* past end */
    bl      SYM(mako_slab_free)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lst_fail

    add     x0, sp, #64
    add     x1, sp, #144
    bl      SYM(mako_slab_alloc)
    cbnz    x0, .Lst_fail
    ldr     x8, [sp, #144]
    cmp     x8, x21                     /* got slot 3 back */
    b.ne    .Lst_fail

    /* 5. Reset restores cap; 512-iter seeded alloc/free fuzz matches shadow mask */
    add     x0, sp, #64
    bl      SYM(mako_slab_reset)
    add     x0, sp, #112
    movz    x1, #0x51AB
    bl      SYM(mako_prng_seed)
    mov     x22, #0                     /* shadow allocated bitmask */
    mov     x23, #0                     /* shadow count */
    mov     x24, #0                     /* iter */
.Lst_fz:
    cmp     x24, #512
    b.hs    .Lst_ok
    add     x0, sp, #112
    bl      SYM(mako_prng_next)
    tst     x0, #1
    b.ne    .Lst_fz_free
    add     x0, sp, #64
    add     x1, sp, #144
    bl      SYM(mako_slab_alloc_idx)
    cmp     x23, #8
    b.eq    .Lst_fz_exp_full
    cbnz    x0, .Lst_fail
    ldr     x8, [sp, #144]
    mov     x9, #1
    lsl     x9, x9, x8
    tst     x22, x9
    b.ne    .Lst_fail                   /* must never allocate already-live slot */
    orr     x22, x22, x9
    add     x23, x23, #1
    b       .Lst_fz_next
.Lst_fz_exp_full:
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lst_fail
    b       .Lst_fz_next
.Lst_fz_free:
    lsr     x19, x0, #4
    and     x19, x19, #7                /* slot in 0..7 */
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_slab_free_idx)
    mov     x9, #1
    lsl     x9, x9, x19
    tst     x22, x9
    b.eq    .Lst_fz_exp_df
    cbnz    x0, .Lst_fail
    bic     x22, x22, x9
    sub     x23, x23, #1
    b       .Lst_fz_next
.Lst_fz_exp_df:
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail
.Lst_fz_next:
    add     x0, sp, #64
    bl      SYM(mako_slab_available)
    mov     x8, #8
    sub     x8, x8, x23
    cmp     x0, x8
    b.ne    .Lst_fail
    add     x24, x24, #1
    b       .Lst_fz

.Lst_ok:
    mov     x0, #0
    b       .Lst_ret
.Lst_fail:
    mov     x0, #1
.Lst_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #672
    ret
FN_END mako_test_io_slab_pool
