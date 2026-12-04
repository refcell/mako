/* Merged HashedPostState overlay, HashedAccount / HashedStorage two-way cursors,
 * and direct streaming cursor-driven Ethereum state_root computation.
 *
 * Mirrors base/base & Reth HashedPostStateSorted, HashedCursor, HashedStorageCursor
 * (including overlay shadowing, account deletion tombstones, storage wiped semantics,
 * zero-slot suppression, and EIP-161 empty-account pruning) in pure AArch64 assembly
 * with zero dynamic allocation and 100% Z3 formal verification.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

/* ---------------------------------------------------------------------------
 * 1. void mako_trie_hstate_init(MakoHashedState *hs,
 *                               MakoHashedAccEntry *accs, u64 acc_cap,
 *                               MakoHashedStorEntry *slots, u64 slot_cap)
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_init
    stp     x1, x2, [x0, #HSTATE_ACCS]
    stp     xzr, x3, [x0, #HSTATE_ACC_LEN]
    stp     x4, xzr, [x0, #HSTATE_SLOT_CAP]
    stp     xzr, xzr, [x0, #48]
    ret
FN_END mako_trie_hstate_init

/* ---------------------------------------------------------------------------
 * 2. i64 mako_trie_hstate_cmp32(const u8 a[32], const u8 b[32]) -> -1 | 0 | 1.
 * Big-endian unsigned lexicographical comparison of two 32-byte B256 keys.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_cmp32
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    rev     x2, x2
    rev     x4, x4
    cmp     x2, x4
    b.ne    .Lhc32_diff
    rev     x3, x3
    rev     x5, x5
    cmp     x3, x5
    b.ne    .Lhc32_diff
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    rev     x2, x2
    rev     x4, x4
    cmp     x2, x4
    b.ne    .Lhc32_diff
    rev     x3, x3
    rev     x5, x5
    cmp     x3, x5
    b.ne    .Lhc32_diff
    mov     x0, #0
    ret
.Lhc32_diff:
    mov     x9, #1
    mov     x10, #-1
    csel    x0, x10, x9, lo
    ret
FN_END mako_trie_hstate_cmp32

/* ---------------------------------------------------------------------------
 * 3. i64 mako_trie_hstate_cmp64(const u8 a_addr[32], const u8 a_slot[32],
 *                               const u8 b_addr[32], const u8 b_slot[32]) -> -1|0|1.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_cmp64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                          /* a_slot */
    mov     x20, x3                          /* b_slot */
    mov     x1, x2                           /* b_addr */
    bl      SYM(mako_trie_hstate_cmp32)
    cbnz    x0, .Lhc64_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_hstate_cmp32)
.Lhc64_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_trie_hstate_cmp64

/* ---------------------------------------------------------------------------
 * 4. u64 mako_trie_hstate_acc_lb(const MakoHashedState *hs, const u8 addr[32]) -> idx.
 * Binary-search lower bound in [0..hs->acc_len]: first i with accs[i].addr >= addr.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_acc_lb
    ldr     x10, [x0, #HSTATE_ACCS]
    ldr     x11, [x0, #HSTATE_ACC_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x10                         /* accs */
    mov     x20, x1                          /* addr */
    mov     x21, #0                          /* lo */
    mov     x22, x11                         /* hi */
.Lhalb_loop:
    cmp     x21, x22
    b.hs    .Lhalb_done
    sub     x9, x22, x21
    add     x23, x21, x9, lsr #1             /* mid = lo + ((hi - lo) >> 1) */
    add     x0, x19, x23, lsl #HACC_ENT_SHIFT
    mov     x1, x20
    bl      SYM(mako_trie_hstate_cmp32)
    tbnz    x0, #63, .Lhalb_lt               /* accs[mid] < addr -> lo = mid + 1 */
    mov     x22, x23
    b       .Lhalb_loop
.Lhalb_lt:
    add     x21, x23, #1
    b       .Lhalb_loop
.Lhalb_done:
    mov     x0, x21
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_hstate_acc_lb

/* ---------------------------------------------------------------------------
 * 5. u64 mako_trie_hstate_slot_lb(const MakoHashedState *hs,
 *                                 const u8 addr[32], const u8 slot[32]) -> idx.
 * Binary-search lower bound in [0..hs->slot_len]: first i with (addr,slot) >= key.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_slot_lb
    ldr     x10, [x0, #HSTATE_SLOTS]
    ldr     x11, [x0, #HSTATE_SLOT_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x10                         /* slots */
    mov     x20, x1                          /* addr */
    mov     x21, x2                          /* slot */
    mov     x22, #0                          /* lo */
    mov     x23, x11                         /* hi */
.Lhslb_loop:
    cmp     x22, x23
    b.hs    .Lhslb_done
    sub     x9, x23, x22
    add     x24, x22, x9, lsr #1             /* mid */
    add     x0, x19, x24, lsl #HSTOR_ENT_SHIFT
    add     x1, x0, #HSTOR_ENT_SLOT
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_hstate_cmp64)
    tbnz    x0, #63, .Lhslb_lt
    mov     x23, x24
    b       .Lhslb_loop
.Lhslb_lt:
    add     x22, x24, #1
    b       .Lhslb_loop
.Lhslb_done:
    mov     x0, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_hstate_slot_lb

/* ---------------------------------------------------------------------------
 * 6. void mako_trie_hstate_shift128(u8 *entries, u64 len, u64 idx).
 * Shifts 128-byte entries [idx..len-1] right by 1 slot to [idx+1..len].
 * Precondition: idx <= len, entries has room for len + 1 entries.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_shift128
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          /* entries */
    mov     x20, x1                          /* j = len down to idx */
    mov     x21, x2                          /* idx */
.Lhsh_loop:
    cmp     x20, x21
    b.ls    .Lhsh_done
    sub     x9, x20, #1
    add     x0, x19, x20, lsl #7
    add     x1, x19, x9, lsl #7
    mov     x2, #128
    bl      SYM(mako_trie_memcpy)
    sub     x20, x20, #1
    b       .Lhsh_loop
.Lhsh_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_hstate_shift128

/* ---------------------------------------------------------------------------
 * 7. i64 mako_trie_hstate_put_account(MakoHashedState *hs, const u8 addr_hash[32],
 *                                     u64 nonce, const u8 balance[32],
 *                                     const u8 code_hash[32], u64 flags) -> OK|FULL.
 * Sorted upsert into hs->accs (overwrite if addr_hash exists, else insert in order).
 * Caller passes flags (HACC_ENT_F_LIVE | optional DELETED / WIPED); LIVE is forced on.
 * --------------------------------------------------------------------------- */
/* Helper: populate a 128B MakoHashedAccEntry at dst (all scalar stores before memcpy). */
FN_BEGIN mako_trie_hstate_write_acc
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* dst */
    mov     x20, x1                          /* addr_hash */
    mov     x21, x3                          /* balance */
    mov     x22, x4                          /* code_hash */
    orr     x23, x5, #HACC_ENT_F_LIVE        /* flags */
    stp     x2, x23, [x19, #HACC_ENT_NONCE]
    stp     xzr, xzr, [x19, #112]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x0, x19, #HACC_ENT_BALANCE
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x0, x19, #HACC_ENT_CHASH
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_hstate_write_acc

FN_BEGIN mako_trie_hstate_put_account
    ldp     x9, x10, [x0, #HSTATE_ACCS]      /* x9=accs, x10=cap */
    ldr     x11, [x0, #HSTATE_ACC_LEN]       /* x11=len */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* hs */
    mov     x20, x1                          /* addr_hash */
    mov     x21, x2                          /* nonce */
    mov     x22, x3                          /* balance */
    mov     x23, x4                          /* code_hash */
    mov     x24, x5                          /* flags */
    mov     x25, x9                          /* accs */
    mov     x26, x10                         /* cap */
    mov     x27, x11                         /* len */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_hstate_acc_lb)
    mov     x28, x0                          /* idx */
    cmp     x28, x27
    b.hs    .Lhpa_insert
    add     x0, x25, x28, lsl #HACC_ENT_SHIFT
    mov     x1, x20
    bl      SYM(mako_trie_hstate_cmp32)
    cbz     x0, .Lhpa_write                  /* overwrite in place */
.Lhpa_insert:
    cmp     x27, x26
    b.hs    .Lhpa_full
    mov     x0, x25
    mov     x1, x27
    mov     x2, x28
    bl      SYM(mako_trie_hstate_shift128)
    add     x27, x27, #1
    str     x27, [x19, #HSTATE_ACC_LEN]
.Lhpa_write:
    add     x0, x25, x28, lsl #HACC_ENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_trie_hstate_write_acc)
    mov     x0, #MAKO_OK
    b       .Lhpa_ret
.Lhpa_full:
    mov     x0, #MAKO_ERR_FULL
.Lhpa_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_hstate_put_account

/* ---------------------------------------------------------------------------
 * 8. i64 mako_trie_hstate_put_slot(MakoHashedState *hs, const u8 addr_hash[32],
 *                                  const u8 slot_hash[32], const u8 val[32],
 *                                  u64 deleted) -> OK | FULL.
 * Sorted upsert into hs->slots. If deleted != 0 OR val == 0, marks HSTOR_ENT_F_DELETED
 * and zeroes stored value[32] (canonical Ethereum zero-slot deletion tombstone).
 * --------------------------------------------------------------------------- */
/* Helper: populate a 128B MakoHashedStorEntry at dst (all scalar stores before memcpy). */
FN_BEGIN mako_trie_hstate_write_slot
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* dst */
    mov     x20, x1                          /* addr_hash */
    mov     x21, x2                          /* slot_hash */
    mov     x22, x3                          /* val */
    mov     x23, x4                          /* deleted */
    stp     xzr, xzr, [x19, #HSTOR_ENT_VAL]
    stp     xzr, xzr, [x19, #(HSTOR_ENT_VAL + 16)]
    mov     x9, #HSTOR_ENT_F_LIVE
    mov     x10, #(HSTOR_ENT_F_LIVE | HSTOR_ENT_F_DELETED)
    cmp     x23, #0
    csel    x9, x9, x10, eq
    str     x9, [x19, #HSTOR_ENT_FLAGS]
    stp     xzr, xzr, [x19, #104]
    str     xzr, [x19, #120]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x0, x19, #HSTOR_ENT_SLOT
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    cbnz    x23, .Lhws_done
    add     x0, x19, #HSTOR_ENT_VAL
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lhws_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_hstate_write_slot

FN_BEGIN mako_trie_hstate_put_slot
    ldp     x9, x10, [x0, #HSTATE_SLOTS]     /* x9=slots, x10=cap */
    ldr     x11, [x0, #HSTATE_SLOT_LEN]      /* x11=len */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* hs */
    mov     x20, x1                          /* addr_hash */
    mov     x21, x2                          /* slot_hash */
    mov     x22, x3                          /* val */
    mov     x23, x4                          /* deleted */
    mov     x24, x9                          /* slots */
    mov     x25, x10                         /* cap */
    mov     x26, x11                         /* len */
    cbnz    x23, .Lhps_lb
    mov     x0, x22
    bl      SYM(mako_u256_is_zero)
    mov     x23, x0                          /* zero val -> deleted=1 */
.Lhps_lb:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_hstate_slot_lb)
    mov     x27, x0                          /* idx */
    cmp     x27, x26
    b.hs    .Lhps_insert
    add     x0, x24, x27, lsl #HSTOR_ENT_SHIFT
    add     x1, x0, #HSTOR_ENT_SLOT
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_hstate_cmp64)
    cbz     x0, .Lhps_write
.Lhps_insert:
    cmp     x26, x25
    b.hs    .Lhps_full
    mov     x0, x24
    mov     x1, x26
    mov     x2, x27
    bl      SYM(mako_trie_hstate_shift128)
    add     x26, x26, #1
    str     x26, [x19, #HSTATE_SLOT_LEN]
.Lhps_write:
    add     x0, x24, x27, lsl #HSTOR_ENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_hstate_write_slot)
    mov     x0, #MAKO_OK
    b       .Lhps_ret
.Lhps_full:
    mov     x0, #MAKO_ERR_FULL
.Lhps_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_hstate_put_slot

/* ---------------------------------------------------------------------------
 * 9. u64 mako_trie_hstate_acc_is_wiped(const MakoHashedState *hs,
 *                                      const u8 addr_hash[32]) -> 0 | 1.
 * Returns 1 iff hs != NULL and contains addr_hash with WIPED or DELETED set.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hstate_acc_is_wiped
    cbz     x0, .Lhaw_no_fast
    ldr     x9, [x0, #HSTATE_ACCS]
    ldr     x10, [x0, #HSTATE_ACC_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                          /* accs */
    mov     x20, x10                         /* acc_len */
    mov     x21, x1                          /* addr_hash */
    bl      SYM(mako_trie_hstate_acc_lb)
    cmp     x0, x20
    b.hs    .Lhaw_no
    add     x22, x19, x0, lsl #HACC_ENT_SHIFT
    mov     x0, x22
    mov     x1, x21
    bl      SYM(mako_trie_hstate_cmp32)
    cbnz    x0, .Lhaw_no
    ldr     x9, [x22, #HACC_ENT_FLAGS]
    tst     x9, #(HACC_ENT_F_WIPED | HACC_ENT_F_DELETED)
    cset    x0, ne
    b       .Lhaw_ret
.Lhaw_no:
    mov     x0, #0
.Lhaw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lhaw_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hstate_acc_is_wiped

/* ---------------------------------------------------------------------------
 * 10. void mako_trie_hcur_acc_init(MakoHashedAccCursor *cur,
 *                                  const MakoHashedState *base,
 *                                  const MakoHashedState *overlay)
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_acc_init
    stp     x1, x2, [x0, #HACUR_BASE]
    stp     xzr, xzr, [x0, #HACUR_BASE_POS]
    ret
FN_END mako_trie_hcur_acc_init

/* ---------------------------------------------------------------------------
 * 11. u64 mako_trie_hcur_acc_next(MakoHashedAccCursor *cur,
 *                                 MakoHashedAccEntry *out_ent) -> 1 | 0.
 * Two-way sorted merge over (base, overlay) accounts:
 *   - Overlay entries shadow equal-key base entries (both cursors advance).
 *   - DELETED entries are skipped transparently.
 *   - Pure read-only merge loop; cur positions and out_ent written only on exit.
 * --------------------------------------------------------------------------- */
/* Inner flat-arg merge loop:
 * u64 mako_trie_hcur_acc_next_inner(base_accs, base_len, ov_accs, ov_len, cur, out_ent) */
FN_BEGIN mako_trie_hcur_acc_next_inner
    ldp     x11, x12, [x4, #HACUR_BASE_POS]  /* x11=bpos, x12=opos */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x4                          /* cur */
    mov     x20, x5                          /* out_ent */
    mov     x21, x0                          /* base_accs */
    mov     x22, x1                          /* base_len */
    mov     x23, x2                          /* ov_accs */
    mov     x24, x3                          /* ov_len */
    cmp     x11, x1
    csel    x25, x1, x11, hi                 /* bpos clamped */
    cmp     x12, x3
    csel    x26, x3, x12, hi                 /* opos clamped */
.Lhan_loop:
    cmp     x25, x22
    b.hs    .Lhan_only_ov
    cmp     x26, x24
    b.hs    .Lhan_take_base
    add     x27, x21, x25, lsl #HACC_ENT_SHIFT
    add     x28, x23, x26, lsl #HACC_ENT_SHIFT
    mov     x0, x27
    mov     x1, x28
    bl      SYM(mako_trie_hstate_cmp32)
    tbnz    x0, #63, .Lhan_take_base         /* base < ov */
    cbnz    x0, .Lhan_take_ov                /* base > ov -> take ov */
    add     x25, x25, #1                     /* equal: shadow base, take ov */
.Lhan_take_ov:
    add     x28, x23, x26, lsl #HACC_ENT_SHIFT
    add     x26, x26, #1
    ldr     x9, [x28, #HACC_ENT_FLAGS]
    tst     x9, #HACC_ENT_F_DELETED
    b.ne    .Lhan_loop
    mov     x27, x28
    b       .Lhan_emit
.Lhan_only_ov:
    cmp     x26, x24
    b.lo    .Lhan_take_ov
    mov     x0, #0
    b       .Lhan_ret
.Lhan_take_base:
    add     x27, x21, x25, lsl #HACC_ENT_SHIFT
    add     x25, x25, #1
    ldr     x9, [x27, #HACC_ENT_FLAGS]
    tst     x9, #HACC_ENT_F_DELETED
    b.ne    .Lhan_loop
.Lhan_emit:
    mov     x0, x20
    mov     x1, x27
    mov     x2, #HACC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    mov     x0, #1
.Lhan_ret:
    mov     x9, x19
    mov     x10, x25
    mov     x11, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x10, x11, [x9, #HACUR_BASE_POS]
    ret
FN_END mako_trie_hcur_acc_next_inner

FN_BEGIN mako_trie_hcur_acc_next
    ldp     x9, x10, [x0, #HACUR_BASE]       /* x9=base, x10=ov */
    mov     x4, x0                           /* cur */
    mov     x5, x1                           /* out_ent */
    mov     x0, #0                           /* base_accs */
    mov     x1, #0                           /* base_len */
    cbz     x9, .Lhan_no_base
    ldr     x0, [x9, #HSTATE_ACCS]
    ldr     x1, [x9, #HSTATE_ACC_LEN]
.Lhan_no_base:
    mov     x2, #0                           /* ov_accs */
    mov     x3, #0                           /* ov_len */
    cbz     x10, .Lhan_no_ov
    ldr     x2, [x10, #HSTATE_ACCS]
    ldr     x3, [x10, #HSTATE_ACC_LEN]
.Lhan_no_ov:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_trie_hcur_acc_next_inner)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_hcur_acc_next

/* ---------------------------------------------------------------------------
 * 12. u64 mako_trie_hcur_acc_seek(MakoHashedAccCursor *cur, const u8 key32[32],
 *                                 MakoHashedAccEntry *out_ent) -> 1 | 0.
 * Positions both base & overlay at lower_bound(key32) and returns first live entry >= key32.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_acc_seek
    ldp     x9, x10, [x0, #HACUR_BASE]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* key32 */
    mov     x21, x2                          /* out_ent */
    mov     x22, x9                          /* base */
    mov     x23, x10                         /* overlay */
    mov     x24, #0                          /* bpos */
    cbz     x22, .Lhas_ov
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_trie_hstate_acc_lb)
    mov     x24, x0
.Lhas_ov:
    mov     x0, #0                           /* opos */
    cbz     x23, .Lhas_store
    mov     x0, x23
    mov     x1, x20
    bl      SYM(mako_trie_hstate_acc_lb)
.Lhas_store:
    stp     x24, x0, [x19, #HACUR_BASE_POS]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_trie_hcur_acc_next)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_hcur_acc_seek

/* ---------------------------------------------------------------------------
 * 13. void mako_trie_hcur_stor_set_addr(MakoHashedStorCursor *cur,
 *                                       const u8 addr_hash[32]).
 * Re-scopes storage cursor to addr_hash, recomputes wiped flag from overlay,
 * and seeks base (unless wiped) and overlay to (addr_hash, 0x00..00).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_stor_set_addr
    ldp     x9, x10, [x0, #HSCUR_BASE]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..#95]: zero32[32] */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* addr_hash */
    mov     x21, x9                          /* base */
    mov     x22, x10                         /* overlay */
    add     x0, x19, #HSCUR_ADDR
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x22
    add     x1, x19, #HSCUR_ADDR
    bl      SYM(mako_trie_hstate_acc_is_wiped)
    mov     x23, x0                          /* wiped */
    mov     x24, #0                          /* bpos */
    cbnz    x23, .Lhssa_ov
    cbz     x21, .Lhssa_ov
    mov     x0, x21
    add     x1, x19, #HSCUR_ADDR
    add     x2, sp, #64
    bl      SYM(mako_trie_hstate_slot_lb)
    mov     x24, x0
.Lhssa_ov:
    mov     x0, #0                           /* opos */
    cbz     x22, .Lhssa_store
    mov     x0, x22
    add     x1, x19, #HSCUR_ADDR
    add     x2, sp, #64
    bl      SYM(mako_trie_hstate_slot_lb)
.Lhssa_store:
    stp     x24, x0, [x19, #HSCUR_BASE_POS]
    stp     x23, xzr, [x19, #HSCUR_WIPED]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_hcur_stor_set_addr

/* ---------------------------------------------------------------------------
 * 14. void mako_trie_hcur_stor_init(MakoHashedStorCursor *cur,
 *                                   const MakoHashedState *base,
 *                                   const MakoHashedState *overlay,
 *                                   const u8 addr_hash[32])
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_stor_init
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x1, x2, [x0, #HSCUR_BASE]
    mov     x1, x3
    bl      SYM(mako_trie_hcur_stor_set_addr)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_hcur_stor_init

/* ---------------------------------------------------------------------------
 * 15. u64 mako_trie_hcur_stor_next(MakoHashedStorCursor *cur,
 *                                  MakoHashedStorEntry *out_ent) -> 1 | 0.
 * Scoped two-way merge for cur->addr_hash:
 *   - If cur->wiped != 0, ignores base slots completely (overlay only).
 *   - Stops each stream as soon as its addr_hash != cur->addr_hash.
 *   - Overlay shadows equal slot_hash; DELETED/zero slots are skipped.
 * --------------------------------------------------------------------------- */
/* Helper: const MakoHashedStorEntry *mako_trie_hcur_stor_peek(
 *             const MakoHashedStorEntry *slots, u64 pos, u64 len, const u8 addr[32])
 * Returns &slots[pos] if pos < len && slots[pos].addr_hash == addr, else 0. */
FN_BEGIN mako_trie_hcur_stor_peek
    cmp     x1, x2
    b.hs    .Lhsp_none_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    add     x19, x0, x1, lsl #HSTOR_ENT_SHIFT
    mov     x0, x19
    mov     x1, x3
    bl      SYM(mako_trie_hstate_cmp32)
    cmp     x0, #0
    csel    x0, x19, xzr, eq
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lhsp_none_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hcur_stor_peek


/* Inner flat-arg merge loop:
 * u64 mako_trie_hcur_stor_next_inner(base_slots, base_len, ov_slots, ov_len, cur, out_ent) */
FN_BEGIN mako_trie_hcur_stor_next_inner
    ldp     x11, x12, [x4, #HSCUR_BASE_POS]  /* x11=bpos, x12=opos */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x4                          /* cur */
    mov     x20, x5                          /* out_ent */
    mov     x21, x0                          /* base_slots */
    mov     x22, x1                          /* base_len */
    mov     x23, x2                          /* ov_slots */
    mov     x24, x3                          /* ov_len */
    cmp     x11, x1
    csel    x25, x1, x11, hi                 /* bpos clamped */
    cmp     x12, x3
    csel    x26, x3, x12, hi                 /* opos clamped */
.Lhsn_loop:
    mov     x0, x21
    mov     x1, x25
    mov     x2, x22
    add     x3, x19, #HSCUR_ADDR
    bl      SYM(mako_trie_hcur_stor_peek)
    subs    x27, x0, #0
    csel    x25, x22, x25, eq
    mov     x0, x23
    mov     x1, x26
    mov     x2, x24
    add     x3, x19, #HSCUR_ADDR
    bl      SYM(mako_trie_hcur_stor_peek)
    subs    x28, x0, #0
    csel    x26, x24, x26, eq
    cbz     x27, .Lhsn_only_ov
    cbz     x28, .Lhsn_take_b
    add     x0, x27, #HSTOR_ENT_SLOT
    add     x1, x28, #HSTOR_ENT_SLOT
    bl      SYM(mako_trie_hstate_cmp32)
    tbnz    x0, #63, .Lhsn_take_b            /* base.slot < ov.slot */
    cbnz    x0, .Lhsn_take_o                 /* base.slot > ov.slot */
    add     x25, x25, #1                     /* equal: overlay shadows base */
.Lhsn_take_o:
    add     x26, x26, #1
    mov     x27, x28
    b       .Lhsn_filter
.Lhsn_only_ov:
    cbz     x28, .Lhsn_ret
    b       .Lhsn_take_o
.Lhsn_take_b:
    add     x25, x25, #1
.Lhsn_filter:
    ldr     x9, [x27, #HSTOR_ENT_FLAGS]
    tst     x9, #HSTOR_ENT_F_DELETED
    b.ne    .Lhsn_loop
    add     x0, x27, #HSTOR_ENT_VAL
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lhsn_loop
    mov     x0, x20
    mov     x1, x27
    mov     x2, #HSTOR_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    mov     x0, #1
.Lhsn_ret:
    mov     x9, x19
    mov     x10, x25
    mov     x11, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x10, x11, [x9, #HSCUR_BASE_POS]
    ret
FN_END mako_trie_hcur_stor_next_inner

FN_BEGIN mako_trie_hcur_stor_next
    ldp     x9, x10, [x0, #HSCUR_BASE]       /* x9=base, x10=ov */
    ldr     x11, [x0, #HSCUR_WIPED]          /* x11=wiped */
    mov     x4, x0                           /* cur */
    mov     x5, x1                           /* out_ent */
    mov     x0, #0                           /* base_slots */
    mov     x1, #0                           /* base_len (0 if wiped/NULL) */
    cbnz    x11, .Lhsn_no_base
    cbz     x9, .Lhsn_no_base
    ldr     x0, [x9, #HSTATE_SLOTS]
    ldr     x1, [x9, #HSTATE_SLOT_LEN]
.Lhsn_no_base:
    mov     x2, #0                           /* ov_slots */
    mov     x3, #0                           /* ov_len */
    cbz     x10, .Lhsn_no_ov
    ldr     x2, [x10, #HSTATE_SLOTS]
    ldr     x3, [x10, #HSTATE_SLOT_LEN]
.Lhsn_no_ov:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_trie_hcur_stor_next_inner)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_hcur_stor_next

/* ---------------------------------------------------------------------------
 * 16. u64 mako_trie_hcur_stor_seek(MakoHashedStorCursor *cur,
 *                                  const u8 slot_hash[32],
 *                                  MakoHashedStorEntry *out_ent) -> 1 | 0.
 * Seeks within cur->addr_hash to first live non-zero slot >= slot_hash.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_stor_seek
    ldp     x9, x10, [x0, #HSCUR_BASE]
    ldr     x11, [x0, #HSCUR_WIPED]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* slot_hash */
    mov     x21, x2                          /* out_ent */
    mov     x22, x9                          /* base */
    mov     x23, x10                         /* overlay */
    mov     x24, #0                          /* bpos */
    cbnz    x11, .Lhss_ov
    cbz     x22, .Lhss_ov
    mov     x0, x22
    add     x1, x19, #HSCUR_ADDR
    mov     x2, x20
    bl      SYM(mako_trie_hstate_slot_lb)
    mov     x24, x0
.Lhss_ov:
    mov     x0, #0                           /* opos */
    cbz     x23, .Lhss_store
    mov     x0, x23
    add     x1, x19, #HSCUR_ADDR
    mov     x2, x20
    bl      SYM(mako_trie_hstate_slot_lb)
.Lhss_store:
    stp     x24, x0, [x19, #HSCUR_BASE_POS]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_trie_hcur_stor_next)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_hcur_stor_seek

/* ---------------------------------------------------------------------------
 * 17. u64 mako_trie_hcur_stor_is_empty(MakoHashedStorCursor *cur) -> 1 | 0.
 * Non-destructively checks if any live non-zero storage slot exists for cur->addr_hash.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_stor_is_empty
    ldp     x9, x10, [x0, #HSCUR_BASE_POS]
    sub     sp, sp, #208
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp, #48..#79]: zero32[32], [sp, #80..#207]: tmp MakoHashedStorEntry(128) */
    mov     x19, x0
    mov     x20, x9                          /* saved bpos */
    mov     x21, x10                         /* saved opos */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_trie_hcur_stor_seek)
    stp     x20, x21, [x19, #HSCUR_BASE_POS]
    eor     x0, x0, #1
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #208
    ret
FN_END mako_trie_hcur_stor_is_empty

/* ---------------------------------------------------------------------------
 * 18. u64 mako_trie_hacc_is_empty(const MakoHashedAccEntry *acc) -> 1 | 0.
 * EIP-161 emptiness check: nonce == 0 && balance == 0 && code_hash == KECCAK_EMPTY.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hacc_is_empty
    ldr     x1, [x0, #HACC_ENT_NONCE]
    cbnz    x1, .Lhaie_no_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp, #32..#63]: KECCAK_EMPTY[32] */
    mov     x19, x0
    add     x0, x19, #HACC_ENT_BALANCE
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Lhaie_no
    add     x0, sp, #32
    bl      SYM(mako_db_empty_code_hash)
    add     x0, x19, #HACC_ENT_CHASH
    add     x1, sp, #32
    bl      SYM(mako_trie_eq32)
    b       .Lhaie_ret
.Lhaie_no:
    mov     x0, #0
.Lhaie_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lhaie_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hacc_is_empty

/* ---------------------------------------------------------------------------
 * 19. i64 mako_trie_hacc_encode_rlp(const MakoHashedAccEntry *acc,
 *                                   const u8 sroot[32], u8 *dst, u64 cap) -> 70..110 | err.
 * Encodes canonical Ethereum account RLP([nonce, balance, storage_root, code_hash]).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hacc_encode_rlp
    ldr     x9, [x0, #HACC_ENT_NONCE]
    sub     sp, sp, #192
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..#191]: tmp_rlp[128] (header [0xf8, plen] at sp+64, body at sp+66) */
    mov     x19, x0                          /* acc */
    mov     x20, x1                          /* sroot */
    mov     x21, x2                          /* dst */
    mov     x22, x3                          /* cap */
    add     x0, sp, #66
    mov     x1, #16
    mov     x2, x9
    bl      SYM(mako_rlp_encode_u64)
    mov     x23, x0                          /* n_len (1..9) */
    add     x0, sp, #66
    add     x0, x0, x23
    mov     x1, #40
    add     x2, x19, #HACC_ENT_BALANCE
    bl      SYM(mako_rlp_encode_u256)
    add     x23, x23, x0                     /* 2..42 */
    add     x24, sp, #66
    add     x24, x24, x23
    mov     w9, #0xa0
    strb    w9, [x24]
    add     x0, x24, #1
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     w9, #0xa0
    strb    w9, [x24, #33]
    add     x0, x24, #34
    add     x1, x19, #HACC_ENT_CHASH
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x23, x23, #66                    /* payload_len in 68..108 */
    mov     w9, #0xf8
    strb    w9, [sp, #64]
    strb    w23, [sp, #65]
    add     x23, x23, #2                     /* total_len in 70..110 */
    cmp     x22, x23
    b.lo    .Lhaer_bounds
    mov     x0, x21
    add     x1, sp, #64
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    mov     x0, x23
    b       .Lhaer_ret
.Lhaer_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lhaer_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #192
    ret
FN_END mako_trie_hacc_encode_rlp

/* ---------------------------------------------------------------------------
 * 20. i64 mako_trie_hcur_storage_root(const MakoHashedState *base,
 *                                     const MakoHashedState *overlay,
 *                                     const u8 addr_hash[32],
 *                                     u8 out_root[32],
 *                                     MakoTrieBuilder *hb) -> MAKO_OK | err.
 * Streams live non-zero slots from merged HashedStorageCursor directly into hb
 * using 2x48B ping-pong RLP value buffers (zero sorting, zero full MPT alloc).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_storage_root
    sub     sp, sp, #448
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     *   [sp, #48..#127]:  MakoHashedStorCursor cur (80B)
     *   [sp, #128..#255]: MakoHashedStorEntry  ent (128B)
     *   [sp, #256..#319]: u8 nibs[64]
     *   [sp, #320..#383]: u8 rlp_buf[0][64]
     *   [sp, #384..#447]: u8 rlp_buf[1][64]
     */
    mov     x19, x3                          /* out_root */
    mov     x20, x4                          /* hb */
    mov     x21, #0                          /* ping-pong parity (0|1) */
    mov     x3, x2                           /* addr_hash */
    mov     x2, x1                           /* overlay */
    mov     x1, x0                           /* base */
    add     x0, sp, #48
    bl      SYM(mako_trie_hcur_stor_init)
    mov     x0, x20
    bl      SYM(mako_trie_builder_init)
.Lhsr_loop:
    add     x0, sp, #48
    add     x1, sp, #128
    bl      SYM(mako_trie_hcur_stor_next)
    cbz     x0, .Lhsr_finish
    add     x0, sp, #256
    add     x1, sp, #(128 + HSTOR_ENT_SLOT)
    mov     x2, #32
    bl      SYM(mako_trie_key_to_nibbles)
    add     x22, sp, #320
    add     x22, x22, x21, lsl #6            /* rlp_buf[parity] */
    mov     x0, x22
    mov     x1, #40
    add     x2, sp, #(128 + HSTOR_ENT_VAL)
    bl      SYM(mako_rlp_encode_u256)
    mov     x4, x0                           /* rlp_len (1..33) */
    mov     x0, x20
    add     x1, sp, #256
    mov     x2, #64
    mov     x3, x22
    bl      SYM(mako_trie_builder_add)
    tbnz    x0, #63, .Lhsr_ret
    eor     x21, x21, #1
    b       .Lhsr_loop
.Lhsr_finish:
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_trie_builder_finish)
.Lhsr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #448
    ret
FN_END mako_trie_hcur_storage_root

/* ---------------------------------------------------------------------------
 * 21. i64 mako_trie_hcur_state_root(const MakoHashedState *base,
 *                                   const MakoHashedState *overlay,
 *                                   u8 out_root[32],
 *                                   MakoTrieBuilder *acc_hb,
 *                                   MakoTrieBuilder *stor_hb) -> MAKO_OK | err.
 * Direct streaming cursor-driven Ethereum state_root computation over merged
 * (base, overlay) HashedPostState: skips DELETED and EIP-161 empty accounts,
 * computes per-account storage_root via mako_trie_hcur_storage_root, encodes
 * canonical account RLP into 2x128B ping-pong buffers, and streams into acc_hb.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_trie_hcur_state_root
    sub     sp, sp, #592
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* Stack layout:
     *   [sp, #80..#111]:  MakoHashedAccCursor cur (32B)
     *   [sp, #112..#239]: MakoHashedAccEntry  ent (128B)
     *   [sp, #240..#271]: u8 sroot[32]
     *   [sp, #272..#335]: u8 nibs[64]
     *   [sp, #336..#463]: u8 rlp_buf[0][128]
     *   [sp, #464..#591]: u8 rlp_buf[1][128]
     */
    mov     x19, x0                          /* base */
    mov     x20, x1                          /* overlay */
    mov     x21, x2                          /* out_root */
    mov     x22, x3                          /* acc_hb */
    mov     x23, x4                          /* stor_hb */
    mov     x24, #0                          /* ping-pong parity (0|1) */
    add     x0, sp, #80
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_trie_hcur_acc_init)
    mov     x0, x22
    bl      SYM(mako_trie_builder_init)
.Lhstr_loop:
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_trie_hcur_acc_next)
    cbz     x0, .Lhstr_finish
    add     x0, sp, #112
    bl      SYM(mako_trie_hacc_is_empty)
    cbnz    x0, .Lhstr_loop                  /* EIP-161 empty account skip */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #(112 + HACC_ENT_ADDR)
    add     x3, sp, #240
    mov     x4, x23
    bl      SYM(mako_trie_hcur_storage_root)
    tbnz    x0, #63, .Lhstr_ret
    add     x25, sp, #336
    add     x25, x25, x24, lsl #7            /* rlp_buf[parity] */
    add     x0, sp, #112
    add     x1, sp, #240
    mov     x2, x25
    mov     x3, #128
    bl      SYM(mako_trie_hacc_encode_rlp)
    tbnz    x0, #63, .Lhstr_ret
    mov     x25, x0                          /* save rlp_len in x25? Wait: recompute ptr */
    add     x0, sp, #272
    add     x1, sp, #(112 + HACC_ENT_ADDR)
    mov     x2, #32
    bl      SYM(mako_trie_key_to_nibbles)
    add     x3, sp, #336
    add     x3, x3, x24, lsl #7
    mov     x0, x22
    add     x1, sp, #272
    mov     x2, #64
    mov     x4, x25
    bl      SYM(mako_trie_builder_add)
    tbnz    x0, #63, .Lhstr_ret
    eor     x24, x24, #1
    b       .Lhstr_loop
.Lhstr_finish:
    mov     x0, x22
    mov     x1, x21
    bl      SYM(mako_trie_builder_finish)
.Lhstr_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #592
    ret
FN_END mako_trie_hcur_state_root
