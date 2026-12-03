/* Zero-alloc O(1) 64-slot fixed-size slab/arena buffer pool in pure AArch64.
 * Supports packet & HTTP buffer pooling with double-free, alignment, and bounds guards. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "io_defs.inc"

.text

/* 1. i64 mako_slab_init(MakoSlabPool *p, u8 *base, u64 slot_shift, u64 cap)
 *      -> MAKO_OK or MAKO_ERR_INVALID.
 * Requires base != NULL, 3 <= slot_shift <= 16 (8B..64KiB), 1 <= cap <= 64, no wrap. Pure leaf. */
FN_BEGIN mako_slab_init
    cbz     x1, .Ls_in_inv
    cmp     x2, #SLAB_MIN_SHIFT
    b.lo    .Ls_in_inv
    cmp     x2, #SLAB_MAX_SHIFT
    b.hi    .Ls_in_inv
    cbz     x3, .Ls_in_inv
    cmp     x3, #SLAB_MAX_CAP
    b.hi    .Ls_in_inv
    mov     x8, #1
    lsl     x9, x8, x2                  /* slot_size = 1 << slot_shift */
    lsl     x10, x3, x2                 /* total_bytes = cap << slot_shift */
    adds    x11, x1, x10
    b.cs    .Ls_in_inv                  /* reject address wraparound */
    /* free_mask = (cap == 64) ? ~0ULL : ((1ULL << cap) - 1) */
    cmp     x3, #64
    b.eq    .Ls_in_all
    lsl     x12, x8, x3
    sub     x12, x12, #1
    b       .Ls_in_store
.Ls_in_all:
    mvn     x12, xzr
.Ls_in_store:
    stp     x1, x9, [x0, #SLAB_BASE]
    stp     x2, x3, [x0, #SLAB_SLOT_SHIFT]
    stp     x12, xzr, [x0, #SLAB_FREE_MASK]
    mov     x0, #MAKO_OK
    ret
.Ls_in_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_slab_init

/* 2. i64 mako_slab_alloc_idx(MakoSlabPool *p, u64 *idx_out)
 *      -> MAKO_OK or MAKO_ERR_FULL. O(1) lowest-free-bit allocation via clz(m & -m). Pure leaf. */
FN_BEGIN mako_slab_alloc_idx
    ldr     x8, [x0, #SLAB_FREE_MASK]
    cbz     x8, .Ls_ai_full
    sub     x9, xzr, x8                 /* -mask */
    and     x9, x8, x9                  /* lowest set bit (exact 1 << idx) */
    clz     x10, x9                     /* leading zeros */
    mov     x11, #63
    sub     x10, x11, x10               /* idx = 63 - clz(lsb) in [0, 63] */
    ldr     x12, [x0, #SLAB_CAP]
    cmp     x10, x12
    b.hs    .Ls_ai_full
    bic     x8, x8, x9                  /* clear bit idx */
    ldr     x13, [x0, #SLAB_IN_USE]
    add     x13, x13, #1
    stp     x8, x13, [x0, #SLAB_FREE_MASK]
    str     x10, [x1]
    mov     x0, #MAKO_OK
    ret
.Ls_ai_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_slab_alloc_idx

/* 3. i64 mako_slab_slot_ptr(const MakoSlabPool *p, u64 idx, u8 **ptr_out)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. Pure leaf. */
FN_BEGIN mako_slab_slot_ptr
    ldr     x8, [x0, #SLAB_CAP]
    cmp     x1, x8
    b.hs    .Ls_sp_oob
    ldr     x9, [x0, #SLAB_BASE]
    ldr     x10, [x0, #SLAB_SLOT_SHIFT]
    lsl     x11, x1, x10
    add     x12, x9, x11
    str     x12, [x2]
    mov     x0, #MAKO_OK
    ret
.Ls_sp_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_slab_slot_ptr

/* 4. i64 mako_slab_alloc(MakoSlabPool *p, u8 **ptr_out)
 *      -> MAKO_OK or MAKO_ERR_FULL. Allocates one fixed-size buffer slot. */
FN_BEGIN mako_slab_alloc
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32] = idx */
    mov     x19, x0
    mov     x20, x1
    add     x1, sp, #32
    bl      SYM(mako_slab_alloc_idx)
    cbnz    x0, .Ls_al_full
    mov     x0, x19
    ldr     x1, [sp, #32]
    mov     x2, x20
    bl      SYM(mako_slab_slot_ptr)
    cbnz    x0, .Ls_al_full
    mov     x0, #MAKO_OK
    b       .Ls_al_ret
.Ls_al_full:
    mov     x0, #MAKO_ERR_FULL
.Ls_al_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_slab_alloc

/* 5. i64 mako_slab_free_idx(MakoSlabPool *p, u64 idx)
 *      -> MAKO_OK, MAKO_ERR_BOUNDS (idx >= cap), or MAKO_ERR_INVALID (double free). Pure leaf. */
FN_BEGIN mako_slab_free_idx
    ldr     x8, [x0, #SLAB_CAP]
    cmp     x1, x8
    b.hs    .Ls_fi_oob
    cmp     x1, #64
    b.hs    .Ls_fi_oob
    ldr     x9, [x0, #SLAB_FREE_MASK]
    mov     x10, #1
    lsl     x10, x10, x1
    tst     x9, x10
    b.ne    .Ls_fi_inv                  /* double-free guard */
    orr     x9, x9, x10
    ldr     x11, [x0, #SLAB_IN_USE]
    subs    x12, x11, #1
    csel    x11, x12, xzr, hs
    stp     x9, x11, [x0, #SLAB_FREE_MASK]
    mov     x0, #MAKO_OK
    ret
.Ls_fi_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ls_fi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_slab_free_idx

/* 6. i64 mako_slab_ptr_to_idx(const MakoSlabPool *p, const u8 *ptr, u64 *idx_out)
 *      -> MAKO_OK, MAKO_ERR_BOUNDS (out of range), or MAKO_ERR_INVALID (unaligned). Pure leaf. */
FN_BEGIN mako_slab_ptr_to_idx
    ldr     x8, [x0, #SLAB_BASE]
    cmp     x1, x8
    b.lo    .Ls_pi_oob
    sub     x9, x1, x8                  /* delta = ptr - base */
    ldr     x10, [x0, #SLAB_SLOT_SIZE]
    sub     x11, x10, #1                /* alignment mask = slot_size - 1 */
    tst     x9, x11
    b.ne    .Ls_pi_inv
    ldr     x12, [x0, #SLAB_SLOT_SHIFT]
    lsr     x13, x9, x12                /* idx = delta >> slot_shift */
    ldr     x14, [x0, #SLAB_CAP]
    cmp     x13, x14
    b.hs    .Ls_pi_oob
    str     x13, [x2]
    mov     x0, #MAKO_OK
    ret
.Ls_pi_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ls_pi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_slab_ptr_to_idx

/* 7. i64 mako_slab_free(MakoSlabPool *p, const u8 *ptr)
 *      -> MAKO_OK, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID (misaligned or double free). */
FN_BEGIN mako_slab_free
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp+24] = idx */
    mov     x19, x0
    add     x2, sp, #24
    bl      SYM(mako_slab_ptr_to_idx)
    cbnz    x0, .Ls_fr_ret
    mov     x0, x19
    ldr     x1, [sp, #24]
    bl      SYM(mako_slab_free_idx)
.Ls_fr_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_slab_free

/* 8. u64 mako_slab_available(const MakoSlabPool *p) -> saturating (cap - in_use). Pure leaf. */
FN_BEGIN mako_slab_available
    ldr     x8, [x0, #SLAB_CAP]
    ldr     x9, [x0, #SLAB_IN_USE]
    subs    x10, x8, x9
    csel    x0, x10, xzr, hs
    ret
FN_END mako_slab_available

/* 9. void mako_slab_reset(MakoSlabPool *p) -> mark all [0, cap) slots free, in_use=0. Pure leaf. */
FN_BEGIN mako_slab_reset
    ldr     x8, [x0, #SLAB_CAP]
    cmp     x8, #64
    b.hs    .Ls_rs_all
    mov     x9, #1
    lsl     x10, x9, x8
    sub     x10, x10, #1
    b       .Ls_rs_store
.Ls_rs_all:
    mvn     x10, xzr
.Ls_rs_store:
    stp     x10, xzr, [x0, #SLAB_FREE_MASK]
    ret
FN_END mako_slab_reset
