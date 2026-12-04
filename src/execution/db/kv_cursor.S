/* Ordered key-range, prefix-scoped, tombstone-skipping, and versioned cursor over MakoKvStore.
 *
 * Matches base/base crates/execution/trie/src/db/cursor.rs (BlockNumberVersionedCursor &
 * tombstone-skipping ordered reads). Uses a caller-supplied u64 slot-order buffer so the
 * underlying MakoKvStore index is never mutated and zero dynamic allocation occurs.
 * All disk reads route through mako_io_disk_read (IoVtable) for 100% DST compatibility.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* 1. i64 mako_kv_key_cmp(const u8 *a, u64 alen, const u8 *b, u64 blen) -> -1, 0, or +1. */
FN_BEGIN mako_kv_key_cmp
    cmp     x1, x3
    csel    x4, x1, x3, lo           /* min_len = min(alen, blen) */
    mov     x5, #0
.Lkvc_cmp_loop:
    cmp     x5, x4
    b.hs    .Lkvc_cmp_len
    ldrb    w6, [x0, x5]
    ldrb    w7, [x2, x5]
    cmp     w6, w7
    b.lo    .Lkvc_cmp_lt
    b.hi    .Lkvc_cmp_gt
    add     x5, x5, #1
    b       .Lkvc_cmp_loop
.Lkvc_cmp_len:
    cmp     x1, x3
    b.lo    .Lkvc_cmp_lt
    b.hi    .Lkvc_cmp_gt
    mov     x0, #0
    ret
.Lkvc_cmp_lt:
    mov     x0, #-1
    ret
.Lkvc_cmp_gt:
    mov     x0, #1
    ret
FN_END mako_kv_key_cmp

/* 2. u64 mako_kv_has_prefix(const u8 *key, u64 klen, const u8 *pfx, u64 plen) -> 1 | 0. */
FN_BEGIN mako_kv_has_prefix
    cmp     x1, x3
    b.lo    .Lkvc_pfx_no
    mov     x4, #0
.Lkvc_pfx_loop:
    cmp     x4, x3
    b.hs    .Lkvc_pfx_yes
    ldrb    w5, [x0, x4]
    ldrb    w6, [x2, x4]
    cmp     w5, w6
    b.ne    .Lkvc_pfx_no
    add     x4, x4, #1
    b       .Lkvc_pfx_loop
.Lkvc_pfx_yes:
    mov     x0, #1
    ret
.Lkvc_pfx_no:
    mov     x0, #0
    ret
FN_END mako_kv_has_prefix

/* 3. void mako_kv_cursor_init(MakoKvCursor *cur, const MakoKvStore *kv,
 *                             u64 *order_ptr, u64 order_cap). */
FN_BEGIN mako_kv_cursor_init
    stp     x1, x2, [x0, #KVC_KV]
    stp     x3, xzr, [x0, #KVC_ORDER_CAP]
    stp     xzr, xzr, [x0, #KVC_POS]
    stp     xzr, xzr, [x0, #KVC_PREFIX_LEN]
    stp     xzr, xzr, [x0, #KVC_TOMB_SKIPPED]
    stp     xzr, xzr, [x0, #KVC_NEXTS]
    ret
FN_END mako_kv_cursor_init

/* 4. i64 mako_kv_cursor_set_prefix(MakoKvCursor *cur, const u8 *pfx, u64 plen) -> OK|BOUNDS. */
FN_BEGIN mako_kv_cursor_set_prefix
    cmp     x2, #KV_MAX_KEY
    b.hi    .Lkvc_sp_bounds
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    cbz     x20, .Lkvc_sp_done
    add     x0, x19, #KVC_PREFIX
    bl      SYM(mako_trie_memcpy)
.Lkvc_sp_done:
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1, #KVC_PREFIX_LEN]
    stp     xzr, xzr, [x1, #KVC_POS]
    mov     x0, #MAKO_OK
    ret
.Lkvc_sp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_cursor_set_prefix

/* 5. void mako_kv_cursor_clear_prefix(MakoKvCursor *cur). */
FN_BEGIN mako_kv_cursor_clear_prefix
    str     xzr, [x0, #KVC_PREFIX_LEN]
    stp     xzr, xzr, [x0, #KVC_POS]
    ret
FN_END mako_kv_cursor_clear_prefix

/* 6. u64 mako_kv_cursor_entry_lt(const MakoKvStore *kv, u64 idx_a, u64 idx_b) -> 1 | 0.
 * Strict total order on KV index entries: lexicographic key, tie-broken by index slot. */
FN_BEGIN mako_kv_cursor_entry_lt
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x12, [x0, #KV_IDX_LEN]
    cmp     x1, x12
    b.hs    .Lkvc_elt_oob
    cmp     x2, x12
    b.hs    .Lkvc_elt_oob
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                  /* idx_a */
    mov     x20, x2                  /* idx_b */
    add     x10, x9, x1, lsl #KV_IDX_SHIFT
    add     x11, x9, x2, lsl #KV_IDX_SHIFT
    ldr     x1, [x10, #KV_IDX_KLEN]
    mov     x13, #KV_MAX_KEY
    cmp     x1, x13
    csel    x1, x1, x13, ls
    ldr     x3, [x11, #KV_IDX_KLEN]
    cmp     x3, x13
    csel    x3, x3, x13, ls
    add     x0, x10, #KV_IDX_KEY
    add     x2, x11, #KV_IDX_KEY
    bl      SYM(mako_kv_key_cmp)
    tbnz    x0, #63, .Lkvc_elt_yes
    cbnz    x0, .Lkvc_elt_no
    cmp     x19, x20
    cset    x0, lo
    b       .Lkvc_elt_ret
.Lkvc_elt_yes:
    mov     x0, #1
    b       .Lkvc_elt_ret
.Lkvc_elt_no:
    mov     x0, #0
.Lkvc_elt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lkvc_elt_oob:
    mov     x0, #0
    ret
FN_END mako_kv_cursor_entry_lt

/* 7. i64 mako_kv_cursor_collect_live(MakoKvCursor *cur) -> live_count or MAKO_ERR_FULL.
 * Scans kv->idx[0..idx_len), skipping tombstones and prefix-mismatched keys. */
FN_BEGIN mako_kv_cursor_collect_live
    ldp     x9, x10, [x0, #KVC_KV]            /* x9=kv, x10=order_ptr */
    ldr     x11, [x0, #KVC_ORDER_CAP]         /* x11=order_cap */
    ldr     x12, [x0, #KVC_PREFIX_LEN]        /* x12=prefix_len */
    ldr     x13, [x9, #KV_IDX_PTR]            /* x13=idx_ptr */
    ldr     x14, [x9, #KV_IDX_LEN]            /* x14=idx_len */
    ldr     x15, [x9, #KV_SEQ]                /* x15=seq */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x14, x15, [sp, #96]               /* [sp,#96]=idx_len, [sp,#104]=seq */
    mov     x19, x0                  /* cur */
    mov     x20, x10                 /* order_ptr */
    mov     x21, x11                 /* order_cap */
    mov     x22, x12                 /* prefix_len */
    mov     x23, x13                 /* idx_ptr */
    mov     x24, #0                  /* i */
    mov     x25, #0                  /* out_len */
    mov     x26, #0                  /* tomb_skipped */
    add     x27, x19, #KVC_PREFIX    /* prefix ptr */
    mov     x28, x14                 /* idx_len */
.Lkvc_cl_loop:
    cmp     x24, x28
    b.hs    .Lkvc_cl_done
    add     x9, x23, x24, lsl #KV_IDX_SHIFT
    ldr     x10, [x9, #KV_IDX_FLAGS]
    tbz     x10, #0, .Lkvc_cl_tomb
    cbz     x22, .Lkvc_cl_keep
    add     x0, x9, #KV_IDX_KEY
    ldr     x1, [x9, #KV_IDX_KLEN]
    mov     x10, #KV_MAX_KEY
    cmp     x1, x10
    csel    x1, x1, x10, ls
    mov     x2, x27
    mov     x3, x22
    bl      SYM(mako_kv_has_prefix)
    cbz     x0, .Lkvc_cl_next
.Lkvc_cl_keep:
    cmp     x25, x21
    b.hs    .Lkvc_cl_full
    str     x24, [x20, x25, lsl #3]
    add     x25, x25, #1
    b       .Lkvc_cl_next
.Lkvc_cl_tomb:
    add     x26, x26, #1
.Lkvc_cl_next:
    add     x24, x24, #1
    b       .Lkvc_cl_loop
.Lkvc_cl_done:
    ldr     x4, [sp, #104]           /* seq */
    mov     x1, x19                  /* cur */
    mov     x0, x25                  /* out_len */
    mov     x2, x26                  /* tomb_skipped */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x0, [x1, #KVC_ORDER_LEN]
    stp     xzr, xzr, [x1, #KVC_POS]
    str     x4, [x1, #KVC_SNAP_SEQ]
    str     x2, [x1, #KVC_TOMB_SKIPPED]
    ret
.Lkvc_cl_full:
    mov     x0, #MAKO_ERR_FULL
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_kv_cursor_collect_live

/* 8. void mako_kv_cursor_insert_step(const MakoKvStore *kv, u64 *order_ptr, u64 i).
 * Inserts order_ptr[i] into sorted prefix order_ptr[0..i). */
FN_BEGIN mako_kv_cursor_insert_step
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* order_ptr */
    mov     x21, x2                  /* j = i */
    ldr     x22, [x20, x21, lsl #3]  /* key_idx = order_ptr[i] */
.Lkvc_ins_loop:
    cbz     x21, .Lkvc_ins_done
    sub     x9, x21, #1
    ldr     x23, [x20, x9, lsl #3]   /* prev_idx = order_ptr[j - 1] */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_kv_cursor_entry_lt)
    cbz     x0, .Lkvc_ins_done
    str     x23, [x20, x21, lsl #3]
    sub     x21, x21, #1
    b       .Lkvc_ins_loop
.Lkvc_ins_done:
    str     x22, [x20, x21, lsl #3]
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_cursor_insert_step

/* 9. void mako_kv_cursor_sort_order(MakoKvCursor *cur). */
FN_BEGIN mako_kv_cursor_sort_order
    ldp     x9, x10, [x0, #KVC_KV]            /* x9=kv, x10=order_ptr */
    ldr     x11, [x0, #KVC_ORDER_LEN]
    cmp     x11, #2
    b.lo    .Lkvc_so_trivial
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                  /* kv */
    mov     x20, x10                 /* order_ptr */
    mov     x21, x11                 /* order_len */
    mov     x22, #1                  /* i = 1 */
.Lkvc_so_loop:
    cmp     x22, x21
    b.hs    .Lkvc_so_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_kv_cursor_insert_step)
    add     x22, x22, #1
    b       .Lkvc_so_loop
.Lkvc_so_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lkvc_so_trivial:
    ret
FN_END mako_kv_cursor_sort_order

/* 10. i64 mako_kv_cursor_snapshot(MakoKvCursor *cur) -> live_count or MAKO_ERR_FULL.
 * Builds a consistent sorted point-in-time live view over kv (skipping tombstones). */
FN_BEGIN mako_kv_cursor_snapshot
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_kv_cursor_collect_live)
    tbnz    x0, #63, .Lkvc_snap_ret
    mov     x20, x0
    mov     x0, x19
    bl      SYM(mako_kv_cursor_sort_order)
    mov     x0, x20
.Lkvc_snap_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_kv_cursor_snapshot

/* 11. u64 mako_kv_cursor_lower_bound(const MakoKvCursor *cur, const u8 *key, u64 klen)
 *     -> smallest lo in [0, order_len] with entry(order[lo]).key >= key. */
FN_BEGIN mako_kv_cursor_lower_bound
    ldp     x9, x10, [x0, #KVC_KV]            /* x9=kv, x10=order_ptr */
    ldr     x11, [x0, #KVC_ORDER_LEN]         /* x11=order_len */
    ldr     x12, [x9, #KV_IDX_PTR]            /* x12=idx_ptr */
    ldr     x13, [x9, #KV_IDX_LEN]            /* x13=idx_len */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x10                 /* order_ptr */
    mov     x20, x12                 /* idx_ptr */
    mov     x21, x1                  /* key */
    mov     x22, x2                  /* klen */
    mov     x23, #0                  /* lo */
    mov     x24, x11                 /* hi = order_len */
    mov     x26, x13                 /* idx_len */
.Lkvc_lb_loop:
    cmp     x23, x24
    b.hs    .Lkvc_lb_done
    sub     x9, x24, x23
    add     x25, x23, x9, lsr #1     /* mid = lo + ((hi - lo) >> 1) */
    ldr     x10, [x19, x25, lsl #3]  /* slot = order_ptr[mid] */
    cmp     x10, x26
    b.hs    .Lkvc_lb_hi
    add     x11, x20, x10, lsl #KV_IDX_SHIFT
    add     x0, x11, #KV_IDX_KEY
    ldr     x1, [x11, #KV_IDX_KLEN]
    mov     x12, #KV_MAX_KEY
    cmp     x1, x12
    csel    x1, x1, x12, ls
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_kv_key_cmp)
    tbnz    x0, #63, .Lkvc_lb_right  /* entry < key -> lo = mid + 1 */
.Lkvc_lb_hi:
    mov     x24, x25                 /* entry >= key -> hi = mid */
    b       .Lkvc_lb_loop
.Lkvc_lb_right:
    add     x23, x25, #1
    b       .Lkvc_lb_loop
.Lkvc_lb_done:
    mov     x0, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_kv_cursor_lower_bound

/* 12. i64 mako_kv_cursor_seek(MakoKvCursor *cur, const u8 *key, u64 klen) -> idx | NOT_FOUND. */
FN_BEGIN mako_kv_cursor_seek
    ldr     x9, [x0, #KVC_ORDER_PTR]
    ldr     x10, [x0, #KVC_ORDER_LEN]
    ldr     x11, [x0, #KVC_SEEKS]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* cur */
    mov     x20, x9                  /* order_ptr */
    mov     x21, x10                 /* order_len */
    add     x22, x11, #1             /* seeks + 1 */
    bl      SYM(mako_kv_cursor_lower_bound)
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x4, [x1, #KVC_SEEKS]
    cmp     x0, x3
    b.hs    .Lkvc_sk_nf
    mov     x5, #1
    stp     x0, x5, [x1, #KVC_POS]
    ldr     x0, [x2, x0, lsl #3]
    ret
.Lkvc_sk_nf:
    stp     x3, xzr, [x1, #KVC_POS]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_seek

/* 13. i64 mako_kv_cursor_seek_exact(MakoKvCursor *cur, const u8 *key, u64 klen) -> idx|NF. */
FN_BEGIN mako_kv_cursor_seek_exact
    ldp     x9, x10, [x0, #KVC_KV]            /* x9=kv, x10=order_ptr */
    ldr     x11, [x0, #KVC_ORDER_LEN]
    ldr     x12, [x0, #KVC_SEEKS]
    ldr     x13, [x9, #KV_IDX_PTR]
    ldr     x14, [x9, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* cur */
    mov     x20, x10                 /* order_ptr */
    mov     x21, x11                 /* order_len */
    add     x22, x12, #1             /* seeks + 1 */
    mov     x23, x13                 /* idx_ptr */
    mov     x24, x1                  /* key */
    mov     x25, x2                  /* klen */
    mov     x28, x14                 /* idx_len */
    bl      SYM(mako_kv_cursor_lower_bound)
    cmp     x0, x21
    b.hs    .Lkvc_se_nf
    mov     x26, x0                  /* lo */
    ldr     x27, [x20, x26, lsl #3]  /* slot */
    cmp     x27, x28
    b.hs    .Lkvc_se_nf
    add     x9, x23, x27, lsl #KV_IDX_SHIFT
    add     x0, x9, #KV_IDX_KEY
    ldr     x1, [x9, #KV_IDX_KLEN]
    mov     x10, #KV_MAX_KEY
    cmp     x1, x10
    csel    x1, x1, x10, ls
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_kv_key_cmp)
    cbnz    x0, .Lkvc_se_nf
    mov     x1, x19
    mov     x2, x26                  /* pos = lo */
    mov     x3, x22                  /* seeks' */
    mov     x0, x27                  /* slot */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x4, #1
    stp     x2, x4, [x1, #KVC_POS]
    str     x3, [x1, #KVC_SEEKS]
    ret
.Lkvc_se_nf:
    mov     x1, x19
    mov     x2, x21                  /* order_len */
    mov     x3, x22                  /* seeks' */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, xzr, [x1, #KVC_POS]
    str     x3, [x1, #KVC_SEEKS]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_seek_exact

/* 14. i64 mako_kv_cursor_first(MakoKvCursor *cur) -> idx | MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_kv_cursor_first
    ldr     x1, [x0, #KVC_ORDER_PTR]
    ldr     x2, [x0, #KVC_ORDER_LEN]
    cbz     x2, .Lkvc_first_nf
    mov     x3, #1
    stp     xzr, x3, [x0, #KVC_POS]
    ldr     x0, [x1]
    ret
.Lkvc_first_nf:
    stp     xzr, xzr, [x0, #KVC_POS]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_first

/* 15. i64 mako_kv_cursor_last(MakoKvCursor *cur) -> idx | MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_kv_cursor_last
    ldr     x1, [x0, #KVC_ORDER_PTR]
    ldr     x2, [x0, #KVC_ORDER_LEN]
    cbz     x2, .Lkvc_last_nf
    sub     x2, x2, #1
    mov     x3, #1
    stp     x2, x3, [x0, #KVC_POS]
    ldr     x0, [x1, x2, lsl #3]
    ret
.Lkvc_last_nf:
    stp     xzr, xzr, [x0, #KVC_POS]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_last

/* 16. i64 mako_kv_cursor_next(MakoKvCursor *cur) -> idx | MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_kv_cursor_next
    ldr     x1, [x0, #KVC_ORDER_PTR]
    ldr     x2, [x0, #KVC_ORDER_LEN]
    ldp     x3, x4, [x0, #KVC_POS]            /* x3=pos, x4=positioned */
    ldr     x5, [x0, #KVC_NEXTS]
    cbz     x2, .Lkvc_next_nf
    cbz     x4, .Lkvc_next_first
    add     x3, x3, #1
    cmp     x3, x2
    b.hs    .Lkvc_next_nf
    add     x5, x5, #1
    mov     x6, #1
    stp     x3, x6, [x0, #KVC_POS]
    str     x5, [x0, #KVC_NEXTS]
    ldr     x0, [x1, x3, lsl #3]
    ret
.Lkvc_next_first:
    add     x5, x5, #1
    mov     x6, #1
    stp     xzr, x6, [x0, #KVC_POS]
    str     x5, [x0, #KVC_NEXTS]
    ldr     x0, [x1]
    ret
.Lkvc_next_nf:
    stp     x2, xzr, [x0, #KVC_POS]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_next

/* 17. i64 mako_kv_cursor_prev(MakoKvCursor *cur) -> idx | MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_kv_cursor_prev
    ldr     x1, [x0, #KVC_ORDER_PTR]
    ldr     x2, [x0, #KVC_ORDER_LEN]
    ldp     x3, x4, [x0, #KVC_POS]
    ldr     x5, [x0, #KVC_NEXTS]
    cbz     x2, .Lkvc_prev_nf
    cbz     x4, .Lkvc_prev_last
    cbz     x3, .Lkvc_prev_nf
    sub     x3, x3, #1
    cmp     x3, x2
    b.hs    .Lkvc_prev_nf
    add     x5, x5, #1
    mov     x6, #1
    stp     x3, x6, [x0, #KVC_POS]
    str     x5, [x0, #KVC_NEXTS]
    ldr     x0, [x1, x3, lsl #3]
    ret
.Lkvc_prev_last:
    sub     x3, x2, #1
    add     x5, x5, #1
    mov     x6, #1
    stp     x3, x6, [x0, #KVC_POS]
    str     x5, [x0, #KVC_NEXTS]
    ldr     x0, [x1, x3, lsl #3]
    ret
.Lkvc_prev_nf:
    stp     xzr, xzr, [x0, #KVC_POS]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_prev

/* 18. i64 mako_kv_cursor_current(const MakoKvCursor *cur) -> idx | MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_kv_cursor_current
    ldr     x1, [x0, #KVC_ORDER_PTR]
    ldr     x2, [x0, #KVC_ORDER_LEN]
    ldp     x3, x4, [x0, #KVC_POS]
    cbz     x4, .Lkvc_cur_nf
    cmp     x3, x2
    b.hs    .Lkvc_cur_nf
    ldr     x0, [x1, x3, lsl #3]
    ret
.Lkvc_cur_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_cursor_current

/* 19. i64 mako_kv_cursor_read_key(const MakoKvCursor *cur, u8 *out_key, u64 cap)
 *     -> key_len or NOT_FOUND / BOUNDS. */
FN_BEGIN mako_kv_cursor_read_key
    ldr     x9, [x0, #KVC_KV]
    ldr     x10, [x9, #KV_IDX_PTR]
    ldr     x11, [x9, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x10                 /* idx_ptr */
    mov     x20, x1                  /* out_key */
    mov     x21, x2                  /* cap */
    mov     x23, x11                 /* idx_len */
    bl      SYM(mako_kv_cursor_current)
    tbnz    x0, #63, .Lkvc_rk_ret
    cmp     x0, x23
    b.hs    .Lkvc_rk_bounds
    add     x9, x19, x0, lsl #KV_IDX_SHIFT
    ldr     x22, [x9, #KV_IDX_KLEN]
    cmp     x22, #KV_MAX_KEY
    b.hi    .Lkvc_rk_bounds
    cmp     x21, x22
    b.lo    .Lkvc_rk_bounds
    cbz     x22, .Lkvc_rk_ok
    mov     x0, x20
    add     x1, x9, #KV_IDX_KEY
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
.Lkvc_rk_ok:
    mov     x0, x22
    b       .Lkvc_rk_ret
.Lkvc_rk_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lkvc_rk_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_cursor_read_key

/* 20. i64 mako_kv_cursor_read_val(const MakoKvCursor *cur, u8 *out_val, u64 cap)
 *     -> val_len or NOT_FOUND / BOUNDS / IO. */
FN_BEGIN mako_kv_cursor_read_val
    ldr     x9, [x0, #KVC_KV]
    ldp     x10, x11, [x9, #KV_VT]            /* x10=vt, x11=idx_ptr */
    ldr     x12, [x9, #KV_IDX_LEN]            /* x12=idx_len */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x10                 /* vt */
    mov     x20, x11                 /* idx_ptr */
    mov     x21, x1                  /* out_val */
    mov     x22, x2                  /* cap */
    mov     x24, x12                 /* idx_len */
    bl      SYM(mako_kv_cursor_current)
    tbnz    x0, #63, .Lkvc_rv_ret
    cmp     x0, x24
    b.hs    .Lkvc_rv_bounds
    add     x9, x20, x0, lsl #KV_IDX_SHIFT
    ldp     x1, x23, [x9, #KV_IDX_VAL_OFF]    /* x1=val_off, x23=val_len */
    cmp     x22, x23
    b.lo    .Lkvc_rv_bounds
    cbz     x23, .Lkvc_rv_ok
    mov     x0, x19
    mov     x2, x21
    mov     x3, x23
    bl      SYM(mako_io_disk_read)
    cmp     x0, x23
    b.ne    .Lkvc_rv_io
.Lkvc_rv_ok:
    mov     x0, x23
    b       .Lkvc_rv_ret
.Lkvc_rv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lkvc_rv_ret
.Lkvc_rv_io:
    mov     x0, #MAKO_ERR_IO
.Lkvc_rv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_cursor_read_val

/* 21. u64 mako_kv_cursor_match_exact(const MakoKvStore *kv, u64 slot,
 *                                    const u8 *probe, u64 plen) -> 1 | 0. */
FN_BEGIN mako_kv_cursor_match_exact
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    cmp     x1, x10
    b.hs    .Lkvc_me_no
    add     x11, x9, x1, lsl #KV_IDX_SHIFT
    ldr     x12, [x11, #KV_IDX_KLEN]
    cmp     x12, x3
    b.ne    .Lkvc_me_no
    cmp     x12, #KV_MAX_KEY
    b.hi    .Lkvc_me_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x11, #KV_IDX_KEY
    mov     x1, x12
    bl      SYM(mako_kv_key_cmp)
    cmp     x0, #0
    cset    x0, eq
    ldp     x29, x30, [sp], #16
    ret
.Lkvc_me_no:
    mov     x0, #0
    ret
FN_END mako_kv_cursor_match_exact

/* 22. u64 mako_kv_cursor_match_ver(const MakoKvStore *kv, u64 slot, const u8 *base_key,
 *                                  u64 base_len, u64 *out_block) -> 1 | 0.
 * Verifies kv->idx[slot].key == base_key[0..base_len) || be64(blk) and writes *out_block. */
FN_BEGIN mako_kv_cursor_match_ver
    cmp     x3, #KVC_MAX_BASE_KEY
    b.hi    .Lkvc_mv_no
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    cmp     x1, x10
    b.hs    .Lkvc_mv_no
    add     x11, x9, x1, lsl #KV_IDX_SHIFT
    ldr     x12, [x11, #KV_IDX_KLEN]
    add     x13, x3, #8
    cmp     x12, x13
    b.ne    .Lkvc_mv_no
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x11                 /* ent */
    mov     x20, x3                  /* base_len */
    mov     x21, x4                  /* out_block */
    add     x0, x11, #KV_IDX_KEY
    mov     x1, x12
    bl      SYM(mako_kv_has_prefix)
    cbz     x0, .Lkvc_mv_ret
    add     x9, x19, #KV_IDX_KEY
    ldr     x10, [x9, x20]
    rev     x10, x10
    cbz     x21, .Lkvc_mv_ok
    str     x10, [x21]
.Lkvc_mv_ok:
    mov     x0, #1
.Lkvc_mv_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lkvc_mv_no:
    mov     x0, #0
    ret
FN_END mako_kv_cursor_match_ver

/* 23. i64 mako_kv_cursor_version_at(MakoKvCursor *cur, const u8 *base_key, u64 base_len,
 *                                   u64 max_block, u64 *out_block) -> idx | NF | BOUNDS.
 * Resolves latest live version <= max_block for keys formatted as base_key || be64(block). */
FN_BEGIN mako_kv_cursor_version_at
    cbz     x2, .Lkvc_va_bounds
    cmp     x2, #KVC_MAX_BASE_KEY
    b.hi    .Lkvc_va_bounds
    ldp     x9, x10, [x0, #KVC_KV]            /* x9=kv, x10=order_ptr */
    ldr     x11, [x0, #KVC_ORDER_LEN]
    ldr     x12, [x0, #KVC_SEEKS]
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96 .. #159] = probe[64] */
    mov     x19, x0                  /* cur */
    mov     x20, x1                  /* base_key */
    mov     x21, x2                  /* base_len */
    mov     x22, x3                  /* max_block */
    mov     x23, x4                  /* out_block */
    add     x24, x12, #1             /* seeks + 1 */
    mov     x25, x9                  /* kv */
    mov     x26, x10                 /* order_ptr */
    mov     x27, x11                 /* order_len */
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    rev     x9, x22
    add     x10, sp, #96
    str     x9, [x10, x21]
    mov     x0, x19
    add     x1, sp, #96
    add     x2, x21, #8
    bl      SYM(mako_kv_cursor_lower_bound)
    mov     x28, x0                  /* lo */
    cmp     x28, x27
    b.hs    .Lkvc_va_pred
    mov     x0, x25
    ldr     x1, [x26, x28, lsl #3]
    add     x2, sp, #96
    add     x3, x21, #8
    bl      SYM(mako_kv_cursor_match_exact)
    cbz     x0, .Lkvc_va_pred
    ldr     x0, [x26, x28, lsl #3]
    cbz     x23, .Lkvc_va_hit_lo
    str     x22, [x23]
.Lkvc_va_hit_lo:
    mov     x2, x28
    b       .Lkvc_va_found
.Lkvc_va_pred:
    cbz     x28, .Lkvc_va_nf
    sub     x28, x28, #1
    mov     x0, x25
    ldr     x1, [x26, x28, lsl #3]
    mov     x2, x20
    mov     x3, x21
    mov     x4, x23
    bl      SYM(mako_kv_cursor_match_ver)
    cbz     x0, .Lkvc_va_nf
    ldr     x0, [x26, x28, lsl #3]
    mov     x2, x28
.Lkvc_va_found:
    mov     x4, #1
    b       .Lkvc_va_exit
.Lkvc_va_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    mov     x2, x27
    mov     x4, #0
.Lkvc_va_exit:
    mov     x1, x19
    mov     x3, x24
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    stp     x2, x4, [x1, #KVC_POS]
    str     x3, [x1, #KVC_SEEKS]
    ret
.Lkvc_va_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_cursor_version_at

/* 23. u64 mako_kv_cursor_count_range(const MakoKvCursor *cur,
 *         const u8 *lo_key, u64 lo_len, const u8 *hi_key, u64 hi_len) -> count in [lo, hi). */
FN_BEGIN mako_kv_cursor_count_range
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    bl      SYM(mako_kv_cursor_lower_bound)
    mov     x22, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_kv_cursor_lower_bound)
    subs    x9, x0, x22
    csel    x0, x9, xzr, hi
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_kv_cursor_count_range
