/* Crash-safe WAL compaction, dead-space accounting, and state equivalence verifier for MakoKvStore.
 *
 * Pure AArch64, zero dynamic allocation, zero direct OS syscalls (100% DST-compatible).
 * Compaction treats `src` as strictly read-only and streams only live (non-tombstoned) latest
 * records into a fresh destination WAL `dst`, guaranteeing crash safety at every byte boundary.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* u64 mako_kv_live_count(const MakoKvStore *kv) -> number of live entries in index. */
FN_BEGIN mako_kv_live_count
    ldr     x1, [x0, #KV_IDX_PTR]
    ldr     x2, [x0, #KV_IDX_LEN]
    mov     x3, #0                   /* i */
    mov     x0, #0                   /* live_count */
.Lklc_loop:
    cmp     x3, x2
    b.hs    .Lklc_done
    add     x4, x1, x3, lsl #KV_IDX_SHIFT
    ldr     x5, [x4, #KV_IDX_FLAGS]
    and     x5, x5, #KV_IDX_F_LIVE
    add     x0, x0, x5
    add     x3, x3, #1
    b       .Lklc_loop
.Lklc_done:
    ret
FN_END mako_kv_live_count

/* u64 mako_kv_live_wal_bytes(const MakoKvStore *kv) -> exact compacted WAL byte length. */
FN_BEGIN mako_kv_live_wal_bytes
    ldr     x1, [x0, #KV_IDX_PTR]
    ldr     x2, [x0, #KV_IDX_LEN]
    mov     x3, #0                   /* i */
    mov     x0, #0                   /* total_bytes */
.Lklb_loop:
    cmp     x3, x2
    b.hs    .Lklb_done
    add     x4, x1, x3, lsl #KV_IDX_SHIFT
    ldr     x5, [x4, #KV_IDX_FLAGS]
    tbz     x5, #0, .Lklb_next
    ldr     x6, [x4, #KV_IDX_KLEN]
    ldr     x7, [x4, #KV_IDX_VAL_LEN]
    cmp     x6, #KV_MAX_KEY
    b.hi    .Lklb_next
    cmp     x7, #KV_MAX_VAL
    b.hi    .Lklb_next
    add     x6, x6, x7
    add     x6, x6, #KV_REC_HDR_SIZE
    add     x0, x0, x6
.Lklb_next:
    add     x3, x3, #1
    b       .Lklb_loop
.Lklb_done:
    ret
FN_END mako_kv_live_wal_bytes

/* u64 mako_kv_dead_bytes(const MakoKvStore *kv) -> reclaimable WAL bytes (wal_off - live_bytes). */
FN_BEGIN mako_kv_dead_bytes
    ldr     x9, [x0, #KV_WAL_OFF]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x9                  /* wal_off */
    bl      SYM(mako_kv_live_wal_bytes)
    cmp     x19, x0
    b.ls    .Lkdb_zero
    sub     x0, x19, x0
    b       .Lkdb_ret
.Lkdb_zero:
    mov     x0, #0
.Lkdb_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_kv_dead_bytes

/* i64 mako_kv_compact_entry(const MakoKvStore *src, u64 idx, MakoKvStore *dst,
 *                           u8 *val_buf, u64 val_cap) -> 1 (copied) | 0 (skipped) | <0 (err). */
FN_BEGIN mako_kv_compact_entry
    ldp     x9, x10, [x0, #KV_VT]             /* x9=src->vt, x10=src->idx_ptr */
    ldr     x11, [x0, #KV_IDX_LEN]            /* x11=src->idx_len */
    cmp     x1, x11
    b.hs    .Lkce_bounds_fast
    add     x12, x10, x1, lsl #KV_IDX_SHIFT   /* entry ptr */
    ldr     x13, [x12, #KV_IDX_FLAGS]
    tbz     x13, #0, .Lkce_skip_fast
    ldp     x14, x15, [x12, #KV_IDX_KLEN]     /* x14=klen, x15=val_off */
    ldr     x16, [x12, #KV_IDX_VAL_LEN]       /* x16=val_len */
    cbz     x14, .Lkce_invalid_fast
    cmp     x14, #KV_MAX_KEY
    b.hi    .Lkce_invalid_fast
    cmp     x16, #KV_MAX_VAL
    b.hi    .Lkce_bounds_fast
    cmp     x16, x4
    b.hi    .Lkce_bounds_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x2                  /* dst */
    add     x20, x12, #KV_IDX_KEY    /* key_ptr */
    mov     x21, x14                 /* klen */
    mov     x22, x3                  /* val_buf */
    mov     x23, x16                 /* val_len */
    mov     x24, x9                  /* src->vt */
    mov     x25, x15                 /* val_off */
    cbz     x23, .Lkce_do_put
    mov     x0, x24
    mov     x1, x25
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_io_disk_read)
    cmp     x0, x23
    b.ne    .Lkce_io_err
.Lkce_do_put:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_kv_put)
    tbnz    x0, #63, .Lkce_ret
    mov     x0, #1
    b       .Lkce_ret
.Lkce_io_err:
    mov     x0, #MAKO_ERR_IO
.Lkce_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lkce_skip_fast:
    mov     x0, #0
    ret
.Lkce_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkce_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_compact_entry

/* i64 mako_kv_compact(const MakoKvStore *src, MakoKvStore *dst,
 *                     u8 *val_buf, u64 val_cap) -> live_count (>=0) or <0 err. */
FN_BEGIN mako_kv_compact
    ldr     x9, [x0, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* src */
    mov     x20, x1                  /* dst */
    mov     x21, x2                  /* val_buf */
    mov     x22, x3                  /* val_cap */
    mov     x23, x9                  /* idx_len */
    mov     x24, #0                  /* i */
    mov     x25, #0                  /* live_count */
.Lkc_loop:
    cmp     x24, x23
    b.hs    .Lkc_done
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_kv_compact_entry)
    tbnz    x0, #63, .Lkc_ret
    add     x25, x25, x0
    add     x24, x24, #1
    b       .Lkc_loop
.Lkc_done:
    mov     x0, x25
.Lkc_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_kv_compact

/* i64 mako_kv_entry_eq_in(const MakoKvStore *a, u64 idx, const MakoKvStore *b,
 *                         u8 *buf_a, u8 *buf_b, u64 buf_cap) -> 1 (eq) | 0 (neq) | <0 (err). */
FN_BEGIN mako_kv_entry_eq_in
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    cmp     x1, x10
    b.hs    .Lkee_bounds_fast
    add     x11, x9, x1, lsl #KV_IDX_SHIFT
    ldr     x12, [x11, #KV_IDX_FLAGS]
    tbz     x12, #0, .Lkee_eq_fast
    ldr     x13, [x11, #KV_IDX_KLEN]
    cbz     x13, .Lkee_invalid_fast
    cmp     x13, #KV_MAX_KEY
    b.hi    .Lkee_invalid_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x2                  /* b */
    add     x20, x11, #KV_IDX_KEY    /* key */
    mov     x21, x13                 /* klen */
    mov     x22, x3                  /* buf_a */
    mov     x23, x4                  /* buf_b */
    mov     x24, x5                  /* buf_cap */
    /* Read value from store a. */
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_kv_get)
    tbnz    x0, #63, .Lkee_ret
    mov     x25, x0                  /* len_a */
    /* Read value from store b. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_kv_get)
    cmn     x0, #13                  /* MAKO_ERR_NOT_FOUND == -13 */
    b.eq    .Lkee_neq
    tbnz    x0, #63, .Lkee_ret
    cmp     x0, x25
    b.ne    .Lkee_neq
    mov     x0, x22
    mov     x1, x23
    mov     x2, x25
    bl      SYM(mako_kv_bytes_eq)
    b       .Lkee_ret
.Lkee_neq:
    mov     x0, #0
.Lkee_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lkee_eq_fast:
    mov     x0, #1
    ret
.Lkee_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkee_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_entry_eq_in

/* i64 mako_kv_verify_eq(const MakoKvStore *a, const MakoKvStore *b,
 *                       u8 *buf_a, u8 *buf_b, u64 buf_cap) -> 1 (eq) | 0 (neq) | <0 (err). */
FN_BEGIN mako_kv_verify_eq
    ldr     x9, [x0, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* a */
    mov     x20, x1                  /* b */
    mov     x21, x2                  /* buf_a */
    mov     x22, x3                  /* buf_b */
    mov     x23, x4                  /* buf_cap */
    mov     x24, x9                  /* a->idx_len */
    bl      SYM(mako_kv_live_count)
    mov     x25, x0                  /* live_a */
    mov     x0, x20
    bl      SYM(mako_kv_live_count)
    cmp     x0, x25
    b.ne    .Lkve_neq
    mov     x25, #0                  /* i */
.Lkve_loop:
    cmp     x25, x24
    b.hs    .Lkve_eq
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_kv_entry_eq_in)
    cmp     x0, #1
    b.ne    .Lkve_ret
    add     x25, x25, #1
    b       .Lkve_loop
.Lkve_eq:
    mov     x0, #1
    b       .Lkve_ret
.Lkve_neq:
    mov     x0, #0
.Lkve_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_kv_verify_eq
