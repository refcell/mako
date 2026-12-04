/* Atomic staged WriteBatch & read-your-writes snapshot session over MakoKvStore.
 *
 * Matches base/base crates/execution/trie/src/batch_provider.rs (BaseProofsBatchSession):
 * - Append-only staged write log in caller-owned arenas (zero dynamic allocation).
 * - O(1) nested savepoints and rollback across overwrites and deletes.
 * - Read-your-writes get, exists, and version_at lookups mathematically equivalent to post-commit.
 * - Snapshot-isolation (OCC base_seq) & capacity pre-validation with zero-side-effect failure.
 * - Deduplicated last-write-wins WAL flush on commit and zero-side-effect abort.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* 1. void mako_kv_batch_init(MakoBatchSession *sess, MakoKvStore *kv,
 *                            MakoBatchEntry *ent_ptr, u64 ent_cap,
 *                            u8 *val_buf, u64 val_cap). */
FN_BEGIN mako_kv_batch_init
    ldr     x6, [x1, #KV_SEQ]
    stp     x1, x2, [x0, #KVB_KV]
    stp     x3, xzr, [x0, #KVB_ENT_CAP]
    stp     x4, x5, [x0, #KVB_VAL_BUF]
    stp     xzr, xzr, [x0, #KVB_VAL_USED]      /* val_used=0, state=OPEN(0) */
    stp     xzr, xzr, [x0, #KVB_STAGE_SEQ]     /* stage_seq=0, puts_staged=0 */
    stp     xzr, xzr, [x0, #KVB_DELS_STAGED]   /* dels_staged=0, commits=0 */
    stp     xzr, xzr, [x0, #KVB_READ_HITS_STAGE]
    stp     xzr, x6, [x0, #KVB_BLOCK_NUM]      /* block_num=0, base_seq=kv->seq */
    ret
FN_END mako_kv_batch_init

/* 2. void mako_kv_batch_reset(MakoBatchSession *sess).
 * Re-opens session against current kv->seq and clears staged ops (preserves commits). */
FN_BEGIN mako_kv_batch_reset
    ldr     x1, [x0, #KVB_KV]
    ldr     x2, [x1, #KV_SEQ]
    str     xzr, [x0, #KVB_ENT_LEN]
    stp     xzr, xzr, [x0, #KVB_VAL_USED]      /* val_used=0, state=OPEN(0) */
    str     xzr, [x0, #KVB_STAGE_SEQ]
    str     x2, [x0, #KVB_BASE_SEQ]
    ret
FN_END mako_kv_batch_reset

/* 3. i64 mako_kv_batch_set_block(MakoBatchSession *sess, u64 block_num) -> OK|INVALID. */
FN_BEGIN mako_kv_batch_set_block
    ldr     x2, [x0, #KVB_STATE]
    cbnz    x2, .Lkvb_sb_inv
    str     x1, [x0, #KVB_BLOCK_NUM]
    mov     x0, #MAKO_OK
    ret
.Lkvb_sb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_batch_set_block

/* 4. i64 mako_kv_batch_savepoint(const MakoBatchSession *sess, MakoBatchSavepoint *sp) -> OK|ERR */
FN_BEGIN mako_kv_batch_savepoint
    ldr     x2, [x0, #KVB_STATE]
    cbnz    x2, .Lkvb_sp_inv
    ldr     x3, [x0, #KVB_ENT_LEN]
    ldr     x4, [x0, #KVB_VAL_USED]
    ldr     x5, [x0, #KVB_STAGE_SEQ]
    ldr     x6, [x0, #KVB_BLOCK_NUM]
    stp     x3, x4, [x1, #KVB_SP_ENT_LEN]
    stp     x5, x6, [x1, #KVB_SP_STAGE_SEQ]
    mov     x0, #MAKO_OK
    ret
.Lkvb_sp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_batch_savepoint

/* 5. i64 mako_kv_batch_rollback(MakoBatchSession *sess, const MakoBatchSavepoint *sp) -> OK|INV. */
FN_BEGIN mako_kv_batch_rollback
    ldr     x2, [x0, #KVB_STATE]
    cbnz    x2, .Lkvb_rb_inv
    ldr     x3, [x0, #KVB_ENT_LEN]
    ldr     x4, [x0, #KVB_VAL_USED]
    ldr     x5, [x0, #KVB_STAGE_SEQ]
    ldp     x6, x7, [x1, #KVB_SP_ENT_LEN]      /* sp.ent_len, sp.val_used */
    ldp     x8, x9, [x1, #KVB_SP_STAGE_SEQ]    /* sp.stage_seq, sp.block_num */
    cmp     x6, x3
    b.hi    .Lkvb_rb_inv
    cmp     x7, x4
    b.hi    .Lkvb_rb_inv
    cmp     x8, x5
    b.hi    .Lkvb_rb_inv
    str     x6, [x0, #KVB_ENT_LEN]
    str     x7, [x0, #KVB_VAL_USED]
    str     x8, [x0, #KVB_STAGE_SEQ]
    str     x9, [x0, #KVB_BLOCK_NUM]
    mov     x0, #MAKO_OK
    ret
.Lkvb_rb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_batch_rollback

/* 6. void mako_kv_batch_abort(MakoBatchSession *sess).
 * Discards all staged writes and marks session ABORTED with zero side effects on kv. */
FN_BEGIN mako_kv_batch_abort
    mov     x1, #KVB_STATE_ABORTED
    str     xzr, [x0, #KVB_ENT_LEN]
    stp     xzr, x1, [x0, #KVB_VAL_USED]       /* val_used=0, state=ABORTED */
    ret
FN_END mako_kv_batch_abort

/* 7. i64 mako_kv_batch_find_latest(const MakoBatchSession *sess, const u8 *key, u64 klen)
 * -> latest staged entry index (0..ent_len-1) or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_kv_batch_find_latest
    ldr     x9, [x0, #KVB_ENT_PTR]
    ldr     x10, [x0, #KVB_ENT_LEN]
    cbz     x10, .Lkvb_fl_nf_fast
    cmp     x2, #KV_MAX_KEY
    b.hi    .Lkvb_fl_nf_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                  /* ent_ptr */
    mov     x20, x10                 /* rem = ent_len down to 1 */
    mov     x21, x1                  /* key */
    mov     x22, x2                  /* klen */
.Lkvb_fl_loop:
    cbz     x20, .Lkvb_fl_nf
    sub     x23, x20, #1             /* idx = rem - 1 */
    add     x24, x19, x23, lsl #KVB_ENT_SHIFT
    ldr     x9, [x24, #KVB_ENT_KLEN]
    cmp     x9, x22
    b.ne    .Lkvb_fl_next
    add     x0, x24, #KVB_ENT_KEY
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_kv_bytes_eq)
    cbnz    x0, .Lkvb_fl_found
.Lkvb_fl_next:
    mov     x20, x23
    b       .Lkvb_fl_loop
.Lkvb_fl_found:
    mov     x0, x23
    b       .Lkvb_fl_ret
.Lkvb_fl_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lkvb_fl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lkvb_fl_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_batch_find_latest

/* 8. u64 mako_kv_batch_is_latest(const MakoBatchSession *sess, u64 idx) -> 1 | 0.
 * Returns 1 iff idx < ent_len, klen <= KV_MAX_KEY, and no later entry has the same key. */
FN_BEGIN mako_kv_batch_is_latest
    ldr     x9, [x0, #KVB_ENT_PTR]
    ldr     x10, [x0, #KVB_ENT_LEN]
    cmp     x1, x10
    b.hs    .Lkvb_il_no_fast
    add     x11, x9, x1, lsl #KVB_ENT_SHIFT
    ldr     x12, [x11, #KVB_ENT_KLEN]
    cmp     x12, #KV_MAX_KEY
    b.hi    .Lkvb_il_no_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                  /* idx */
    add     x1, x11, #KVB_ENT_KEY
    mov     x2, x12
    bl      SYM(mako_kv_batch_find_latest)
    cmp     x0, x19
    cset    x0, eq
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lkvb_il_no_fast:
    mov     x0, #0
    ret
FN_END mako_kv_batch_is_latest

/* 9. i64 mako_kv_batch_put(MakoBatchSession *sess, const u8 *key, u64 klen,
 *                          const u8 *val, u64 vlen) -> OK|INVALID|BOUNDS|FULL. */
FN_BEGIN mako_kv_batch_put
    ldr     x9, [x0, #KVB_STATE]
    cbnz    x9, .Lkvb_put_inv
    cbz     x2, .Lkvb_put_bounds
    cmp     x2, #KV_MAX_KEY
    b.hi    .Lkvb_put_bounds
    cmp     x4, #KV_MAX_VAL
    b.hi    .Lkvb_put_bounds
    ldp     x10, x11, [x0, #KVB_ENT_CAP]       /* x10=ent_cap, x11=ent_len */
    cmp     x11, x10
    b.hs    .Lkvb_put_full
    ldp     x12, x13, [x0, #KVB_VAL_CAP]       /* x12=val_cap, x13=val_used */
    cmp     x13, x12
    b.hi    .Lkvb_put_full
    sub     x14, x12, x13                      /* rem_val */
    cmp     x4, x14
    b.hi    .Lkvb_put_full
    ldr     x15, [x0, #KVB_ENT_PTR]
    ldr     x16, [x0, #KVB_VAL_BUF]
    ldp     x5, x6, [x0, #KVB_STAGE_SEQ]       /* x5=stage_seq, x6=puts_staged */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* sess */
    mov     x20, x3                  /* val */
    mov     x21, x4                  /* vlen */
    mov     x22, x11                 /* ent_len */
    mov     x23, x13                 /* val_used */
    mov     x24, x16                 /* val_buf */
    add     x25, x15, x11, lsl #KVB_ENT_SHIFT  /* &ent[ent_len] */
    add     x26, x5, #1              /* stage_seq' */
    add     x27, x6, #1              /* puts_staged' */
    mov     x28, x2                  /* klen */
    add     x0, x25, #KVB_ENT_KEY
    bl      SYM(mako_trie_memcpy)
    cbz     x21, .Lkvb_put_val_done
    add     x0, x24, x23
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
.Lkvb_put_val_done:
    mov     x0, #KVB_OP_PUT
    stp     x0, x28, [x25, #KVB_ENT_OP]        /* op=PUT, klen */
    stp     x23, x21, [x25, #KVB_ENT_VAL_OFF]  /* val_off, val_len */
    stp     x26, xzr, [x25, #KVB_ENT_SEQ]      /* seq, flags=0 */
    mov     x1, x19
    add     x2, x22, #1              /* ent_len' */
    add     x3, x23, x21             /* val_used' */
    mov     x4, x26                  /* stage_seq' */
    mov     x5, x27                  /* puts_staged' */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1, #KVB_ENT_LEN]
    str     x3, [x1, #KVB_VAL_USED]
    stp     x4, x5, [x1, #KVB_STAGE_SEQ]
    mov     x0, #MAKO_OK
    ret
.Lkvb_put_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lkvb_put_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkvb_put_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_kv_batch_put

/* 10. i64 mako_kv_batch_delete(MakoBatchSession *sess, const u8 *key, u64 klen)
 * -> OK|INVALID|BOUNDS|FULL. */
FN_BEGIN mako_kv_batch_delete
    ldr     x9, [x0, #KVB_STATE]
    cbnz    x9, .Lkvb_del_inv
    cbz     x2, .Lkvb_del_bounds
    cmp     x2, #KV_MAX_KEY
    b.hi    .Lkvb_del_bounds
    ldp     x10, x11, [x0, #KVB_ENT_CAP]       /* x10=ent_cap, x11=ent_len */
    cmp     x11, x10
    b.hs    .Lkvb_del_full
    ldr     x12, [x0, #KVB_ENT_PTR]
    ldr     x13, [x0, #KVB_STAGE_SEQ]
    ldr     x14, [x0, #KVB_DELS_STAGED]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* sess */
    mov     x20, x11                 /* ent_len */
    mov     x21, x2                  /* klen */
    add     x22, x12, x11, lsl #KVB_ENT_SHIFT  /* &ent[ent_len] */
    add     x23, x13, #1             /* stage_seq' */
    add     x24, x14, #1             /* dels_staged' */
    add     x0, x22, #KVB_ENT_KEY
    bl      SYM(mako_trie_memcpy)
    mov     x0, #KVB_OP_DEL
    stp     x0, x21, [x22, #KVB_ENT_OP]
    stp     xzr, xzr, [x22, #KVB_ENT_VAL_OFF]
    stp     x23, xzr, [x22, #KVB_ENT_SEQ]
    mov     x1, x19
    add     x2, x20, #1
    mov     x3, x23
    mov     x4, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1, #KVB_ENT_LEN]
    str     x3, [x1, #KVB_STAGE_SEQ]
    str     x4, [x1, #KVB_DELS_STAGED]
    mov     x0, #MAKO_OK
    ret
.Lkvb_del_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lkvb_del_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkvb_del_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_kv_batch_delete

/* 11. i64 mako_kv_batch_read_stage_val(const MakoBatchSession *sess, u64 idx,
 *                                      u8 *out_val, u64 out_cap) -> vlen|NOT_FOUND|BOUNDS|INV. */
FN_BEGIN mako_kv_batch_read_stage_val
    ldr     x9, [x0, #KVB_ENT_PTR]
    ldr     x10, [x0, #KVB_ENT_LEN]
    cmp     x1, x10
    b.hs    .Lkvb_rsv_bounds
    add     x11, x9, x1, lsl #KVB_ENT_SHIFT
    ldr     x12, [x11, #KVB_ENT_OP]
    cmp     x12, #KVB_OP_DEL
    b.eq    .Lkvb_rsv_nf
    cmp     x12, #KVB_OP_PUT
    b.ne    .Lkvb_rsv_inv
    ldp     x13, x14, [x11, #KVB_ENT_VAL_OFF]  /* x13=val_off, x14=val_len */
    cmp     x14, x3
    b.hi    .Lkvb_rsv_bounds
    ldp     x15, x16, [x0, #KVB_VAL_BUF]       /* x15=val_buf, x16=val_cap */
    cmp     x13, x16
    b.hi    .Lkvb_rsv_bounds
    sub     x17, x16, x13
    cmp     x14, x17
    b.hi    .Lkvb_rsv_bounds
    cbz     x14, .Lkvb_rsv_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x14
    mov     x0, x2                   /* out_val */
    add     x1, x15, x13             /* val_buf + val_off */
    mov     x2, x14
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lkvb_rsv_zero:
    mov     x0, #0
    ret
.Lkvb_rsv_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lkvb_rsv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkvb_rsv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_batch_read_stage_val

/* 12. i64 mako_kv_batch_read_base_slot(const MakoKvStore *kv, u64 slot,
 *                                      u8 *out_val, u64 out_cap) -> vlen|NOT_FOUND|BOUNDS|IO. */
FN_BEGIN mako_kv_batch_read_base_slot
    ldp     x9, x10, [x0, #KV_VT]              /* x9=vt, x10=idx_ptr */
    ldr     x11, [x0, #KV_IDX_LEN]
    cmp     x1, x11
    b.hs    .Lkvb_rbs_bounds
    add     x12, x10, x1, lsl #KV_IDX_SHIFT
    ldr     x13, [x12, #KV_IDX_FLAGS]
    tbz     x13, #0, .Lkvb_rbs_nf
    ldp     x14, x15, [x12, #KV_IDX_VAL_OFF]   /* x14=val_off, x15=val_len */
    cmp     x15, x3
    b.hi    .Lkvb_rbs_bounds
    cbz     x15, .Lkvb_rbs_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x15                 /* val_len */
    mov     x0, x9                   /* vt */
    mov     x1, x14                  /* val_off */
    mov     x3, x15                  /* val_len */
    bl      SYM(mako_io_disk_read)
    cmp     x0, x19
    b.ne    .Lkvb_rbs_io
    mov     x0, x19
    b       .Lkvb_rbs_ret
.Lkvb_rbs_io:
    mov     x0, #MAKO_ERR_IO
.Lkvb_rbs_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lkvb_rbs_zero:
    mov     x0, #0
    ret
.Lkvb_rbs_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lkvb_rbs_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_read_base_slot

/* 13. i64 mako_kv_batch_get(MakoBatchSession *sess, const u8 *key, u64 klen,
 *                           u8 *out_val, u64 out_cap) -> vlen|NOT_FOUND|BOUNDS|IO|INVALID.
 * Read-your-writes lookup: checks latest staged op first, falls back to base MakoKvStore. */
FN_BEGIN mako_kv_batch_get
    cbz     x2, .Lkvb_get_bounds
    cmp     x2, #KV_MAX_KEY
    b.hi    .Lkvb_get_bounds
    ldr     x9, [x0, #KVB_KV]
    ldp     x10, x11, [x0, #KVB_READ_HITS_STAGE]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* sess */
    mov     x20, x1                  /* key */
    mov     x21, x2                  /* klen */
    mov     x22, x3                  /* out_val */
    mov     x23, x4                  /* out_cap */
    mov     x24, x9                  /* kv */
    mov     x25, x10                 /* hits_stage */
    mov     x26, x11                 /* hits_base */
    bl      SYM(mako_kv_batch_find_latest)
    tbnz    x0, #63, .Lkvb_get_base
    mov     x1, x0                   /* idx */
    mov     x0, x19
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_kv_batch_read_stage_val)
    add     x25, x25, #1             /* stage hit (including staged DEL) */
    b       .Lkvb_get_done
.Lkvb_get_base:
    mov     x0, x24                  /* kv */
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_kv_get)
    tbnz    x0, #63, .Lkvb_get_done
    add     x26, x26, #1
.Lkvb_get_done:
    mov     x1, x19
    mov     x2, x25
    mov     x3, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x3, [x1, #KVB_READ_HITS_STAGE]
    ret
.Lkvb_get_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_get

/* 14. i64 mako_kv_batch_exists(const MakoBatchSession *sess, const u8 *key, u64 klen)
 * -> 1 if live in overlay+base, 0 if absent/deleted, MAKO_ERR_BOUNDS if klen invalid. */
FN_BEGIN mako_kv_batch_exists
    cbz     x2, .Lkvb_ex_bounds
    cmp     x2, #KV_MAX_KEY
    b.hi    .Lkvb_ex_bounds
    ldp     x9, x10, [x0, #KVB_KV]             /* x9=kv, x10=ent_ptr */
    ldr     x11, [x0, #KVB_ENT_LEN]
    ldr     x12, [x9, #KV_IDX_PTR]
    ldr     x13, [x9, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9                  /* kv */
    mov     x20, x10                 /* ent_ptr */
    mov     x21, x11                 /* ent_len */
    mov     x22, x1                  /* key */
    mov     x23, x2                  /* klen */
    mov     x24, x12                 /* idx_ptr */
    mov     x25, x13                 /* idx_len */
    bl      SYM(mako_kv_batch_find_latest)
    tbnz    x0, #63, .Lkvb_ex_base
    cmp     x0, x21
    b.hs    .Lkvb_ex_no
    add     x9, x20, x0, lsl #KVB_ENT_SHIFT
    ldr     x10, [x9, #KVB_ENT_OP]
    cmp     x10, #KVB_OP_PUT
    cset    x0, eq
    b       .Lkvb_ex_ret
.Lkvb_ex_base:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_kv_index_find)
    tbnz    x0, #63, .Lkvb_ex_no
    cmp     x0, x25
    b.hs    .Lkvb_ex_no
    add     x9, x24, x0, lsl #KV_IDX_SHIFT
    ldr     x10, [x9, #KV_IDX_FLAGS]
    and     x0, x10, #KV_IDX_F_LIVE
    b       .Lkvb_ex_ret
.Lkvb_ex_no:
    mov     x0, #0
.Lkvb_ex_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lkvb_ex_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_exists

/* 15. u64 mako_kv_batch_count_new_keys(const MakoBatchSession *sess) -> count of distinct
 * latest staged PUT keys not currently present in kv->idx (exact new index slots required). */
FN_BEGIN mako_kv_batch_count_new_keys
    ldp     x9, x10, [x0, #KVB_KV]             /* x9=kv, x10=ent_ptr */
    ldr     x11, [x0, #KVB_ENT_LEN]
    cbz     x11, .Lkvb_cnk_zero
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* sess */
    mov     x20, x9                  /* kv */
    mov     x21, x10                 /* ent_ptr */
    mov     x22, x11                 /* ent_len */
    mov     x23, #0                  /* i */
    mov     x24, #0                  /* new_keys */
.Lkvb_cnk_loop:
    cmp     x23, x22
    b.hs    .Lkvb_cnk_done
    add     x9, x21, x23, lsl #KVB_ENT_SHIFT
    ldp     x10, x11, [x9, #KVB_ENT_OP]        /* x10=op, x11=klen */
    cmp     x10, #KVB_OP_PUT
    b.ne    .Lkvb_cnk_next
    cbz     x11, .Lkvb_cnk_next
    cmp     x11, #KV_MAX_KEY
    b.hi    .Lkvb_cnk_next
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_kv_batch_is_latest)
    cbz     x0, .Lkvb_cnk_next
    add     x9, x21, x23, lsl #KVB_ENT_SHIFT
    ldr     x2, [x9, #KVB_ENT_KLEN]
    mov     x0, x20
    add     x1, x9, #KVB_ENT_KEY
    bl      SYM(mako_kv_index_find)
    tbz     x0, #63, .Lkvb_cnk_next
    add     x24, x24, #1
.Lkvb_cnk_next:
    add     x23, x23, #1
    b       .Lkvb_cnk_loop
.Lkvb_cnk_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lkvb_cnk_zero:
    mov     x0, #0
    ret
FN_END mako_kv_batch_count_new_keys

/* 16. i64 mako_kv_batch_validate_entry(const MakoBatchSession *sess, u64 idx)
 * -> MAKO_OK | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_kv_batch_validate_entry
    ldr     x9, [x0, #KVB_ENT_PTR]
    ldr     x10, [x0, #KVB_ENT_LEN]
    cmp     x1, x10
    b.hs    .Lkvb_ve_bounds
    add     x11, x9, x1, lsl #KVB_ENT_SHIFT
    ldp     x12, x13, [x11, #KVB_ENT_OP]       /* x12=op, x13=klen */
    cbz     x13, .Lkvb_ve_bounds
    cmp     x13, #KV_MAX_KEY
    b.hi    .Lkvb_ve_bounds
    cmp     x12, #KVB_OP_DEL
    b.eq    .Lkvb_ve_ok
    cmp     x12, #KVB_OP_PUT
    b.ne    .Lkvb_ve_inv
    ldp     x14, x15, [x11, #KVB_ENT_VAL_OFF]  /* x14=val_off, x15=val_len */
    cmp     x15, #KV_MAX_VAL
    b.hi    .Lkvb_ve_bounds
    ldr     x16, [x0, #KVB_VAL_CAP]
    cmp     x14, x16
    b.hi    .Lkvb_ve_bounds
    sub     x17, x16, x14
    cmp     x15, x17
    b.hi    .Lkvb_ve_bounds
.Lkvb_ve_ok:
    mov     x0, #MAKO_OK
    ret
.Lkvb_ve_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkvb_ve_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_batch_validate_entry

/* 17. i64 mako_kv_batch_validate_commit(const MakoBatchSession *sess)
 * -> OK | INVALID (not open / stale base_seq) | BOUNDS | FULL (kv idx cap exceeded). */
FN_BEGIN mako_kv_batch_validate_commit
    ldr     x9, [x0, #KVB_STATE]
    cbnz    x9, .Lkvb_vc_inv_fast
    ldp     x10, x11, [x0, #KVB_ENT_CAP]       /* x10=ent_cap, x11=ent_len */
    cmp     x11, x10
    b.hi    .Lkvb_vc_inv_fast
    ldp     x12, x13, [x0, #KVB_VAL_CAP]       /* x12=val_cap, x13=val_used */
    cmp     x13, x12
    b.hi    .Lkvb_vc_inv_fast
    ldr     x14, [x0, #KVB_KV]
    ldr     x15, [x0, #KVB_BASE_SEQ]
    ldr     x16, [x14, #KV_SEQ]
    cmp     x16, x15
    b.ne    .Lkvb_vc_inv_fast
    ldp     x1, x2, [x14, #KV_IDX_CAP]         /* x1=idx_cap, x2=idx_len */
    cmp     x2, x1
    b.hi    .Lkvb_vc_inv_fast
    sub     x17, x1, x2                        /* idx_free = idx_cap - idx_len */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* sess */
    mov     x20, x11                 /* ent_len */
    mov     x21, x17                 /* idx_free */
    mov     x22, #0                  /* i */
.Lkvb_vc_loop:
    cmp     x22, x20
    b.hs    .Lkvb_vc_cap
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_kv_batch_is_latest)
    cbz     x0, .Lkvb_vc_next
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_kv_batch_validate_entry)
    tbnz    x0, #63, .Lkvb_vc_ret
.Lkvb_vc_next:
    add     x22, x22, #1
    b       .Lkvb_vc_loop
.Lkvb_vc_cap:
    mov     x0, x19
    bl      SYM(mako_kv_batch_count_new_keys)
    cmp     x0, x21
    b.hi    .Lkvb_vc_full
    mov     x0, #MAKO_OK
    b       .Lkvb_vc_ret
.Lkvb_vc_full:
    mov     x0, #MAKO_ERR_FULL
.Lkvb_vc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lkvb_vc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_batch_validate_commit

/* 18. i64 mako_kv_batch_apply_one(MakoBatchSession *sess, u64 idx) -> OK | err.
 * Flushes entry idx to kv iff it is the latest op for its key (deduplicated last-write-wins). */
FN_BEGIN mako_kv_batch_apply_one
    ldp     x9, x10, [x0, #KVB_KV]             /* x9=kv, x10=ent_ptr */
    ldr     x11, [x0, #KVB_ENT_LEN]
    cmp     x1, x11
    b.hs    .Lkvb_ao_bounds_fast
    ldp     x12, x13, [x0, #KVB_VAL_BUF]       /* x12=val_buf, x13=val_cap */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                  /* kv */
    mov     x20, x10                 /* ent_ptr */
    mov     x21, x1                  /* idx */
    mov     x22, x12                 /* val_buf */
    mov     x23, x13                 /* val_cap */
    bl      SYM(mako_kv_batch_is_latest)
    cbz     x0, .Lkvb_ao_skip
    add     x24, x20, x21, lsl #KVB_ENT_SHIFT
    ldp     x9, x10, [x24, #KVB_ENT_OP]        /* x9=op, x10=klen */
    cbz     x10, .Lkvb_ao_bounds
    cmp     x10, #KV_MAX_KEY
    b.hi    .Lkvb_ao_bounds
    cmp     x9, #KVB_OP_DEL
    b.eq    .Lkvb_ao_del
    cmp     x9, #KVB_OP_PUT
    b.ne    .Lkvb_ao_inv
    ldp     x11, x12, [x24, #KVB_ENT_VAL_OFF]  /* x11=val_off, x12=val_len */
    cmp     x12, #KV_MAX_VAL
    b.hi    .Lkvb_ao_bounds
    cmp     x11, x23
    b.hi    .Lkvb_ao_bounds
    sub     x13, x23, x11
    cmp     x12, x13
    b.hi    .Lkvb_ao_bounds
    mov     x0, x19
    add     x1, x24, #KVB_ENT_KEY
    mov     x2, x10
    add     x3, x22, x11
    mov     x4, x12
    bl      SYM(mako_kv_put)
    b       .Lkvb_ao_ret
.Lkvb_ao_del:
    mov     x0, x19
    add     x1, x24, #KVB_ENT_KEY
    mov     x2, x10
    bl      SYM(mako_kv_delete)
    b       .Lkvb_ao_ret
.Lkvb_ao_skip:
    mov     x0, #MAKO_OK
    b       .Lkvb_ao_ret
.Lkvb_ao_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lkvb_ao_ret
.Lkvb_ao_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lkvb_ao_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lkvb_ao_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_apply_one

/* 19. i64 mako_kv_batch_commit(MakoBatchSession *sess) -> MAKO_OK | err.
 * Pre-validates isolation/bounds/capacity (zero side effects on error), then flushes latest ops. */
FN_BEGIN mako_kv_batch_commit
    ldr     x9, [x0, #KVB_KV]
    ldr     x10, [x0, #KVB_ENT_LEN]
    ldr     x11, [x0, #KVB_COMMITS]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* sess */
    mov     x20, x9                  /* kv */
    mov     x21, x10                 /* ent_len */
    mov     x22, x11                 /* commits */
    bl      SYM(mako_kv_batch_validate_commit)
    tbnz    x0, #63, .Lkvb_cm_err
    mov     x23, #0                  /* i */
.Lkvb_cm_loop:
    cmp     x23, x21
    b.hs    .Lkvb_cm_ok
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_kv_batch_apply_one)
    tbnz    x0, #63, .Lkvb_cm_err
    add     x23, x23, #1
    b       .Lkvb_cm_loop
.Lkvb_cm_ok:
    ldr     x4, [x20, #KV_SEQ]       /* updated kv->seq */
    mov     x1, x19
    add     x2, x22, #1              /* commits' */
    mov     x3, #KVB_STATE_COMMITTED
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x3, [x1, #KVB_STATE]
    str     x2, [x1, #KVB_COMMITS]
    str     x4, [x1, #KVB_BASE_SEQ]
    mov     x0, #MAKO_OK
    ret
.Lkvb_cm_err:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_batch_commit

/* 20. i64 mako_kv_batch_live_delta(const MakoBatchSession *sess) -> signed net live-key delta. */
FN_BEGIN mako_kv_batch_live_delta
    ldp     x9, x10, [x0, #KVB_KV]             /* x9=kv, x10=ent_ptr */
    ldr     x11, [x0, #KVB_ENT_LEN]
    cbz     x11, .Lkvb_ld_zero
    ldr     x12, [x9, #KV_IDX_PTR]
    ldr     x13, [x9, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* sess */
    mov     x20, x9                  /* kv */
    mov     x21, x10                 /* ent_ptr */
    mov     x22, x11                 /* ent_len */
    mov     x23, #0                  /* i */
    mov     x24, #0                  /* delta */
    mov     x25, x12                 /* idx_ptr */
    mov     x26, x13                 /* idx_len */
.Lkvb_ld_loop:
    cmp     x23, x22
    b.hs    .Lkvb_ld_done
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_kv_batch_is_latest)
    cbz     x0, .Lkvb_ld_next
    add     x9, x21, x23, lsl #KVB_ENT_SHIFT
    ldp     x10, x11, [x9, #KVB_ENT_OP]
    cbz     x11, .Lkvb_ld_next
    cmp     x11, #KV_MAX_KEY
    b.hi    .Lkvb_ld_next
    mov     x0, x20
    add     x1, x9, #KVB_ENT_KEY
    mov     x2, x11
    bl      SYM(mako_kv_index_find)
    mov     x12, #0                  /* base_live = 0 */
    tbnz    x0, #63, .Lkvb_ld_chk
    cmp     x0, x26
    b.hs    .Lkvb_ld_chk
    add     x13, x25, x0, lsl #KV_IDX_SHIFT
    ldr     x14, [x13, #KV_IDX_FLAGS]
    and     x12, x14, #KV_IDX_F_LIVE
.Lkvb_ld_chk:
    add     x9, x21, x23, lsl #KVB_ENT_SHIFT
    ldr     x10, [x9, #KVB_ENT_OP]
    cmp     x10, #KVB_OP_PUT
    b.ne    .Lkvb_ld_del
    cbnz    x12, .Lkvb_ld_next
    add     x24, x24, #1
    b       .Lkvb_ld_next
.Lkvb_ld_del:
    cmp     x10, #KVB_OP_DEL
    b.ne    .Lkvb_ld_next
    cbz     x12, .Lkvb_ld_next
    sub     x24, x24, #1
.Lkvb_ld_next:
    add     x23, x23, #1
    b       .Lkvb_ld_loop
.Lkvb_ld_done:
    mov     x0, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lkvb_ld_zero:
    mov     x0, #0
    ret
FN_END mako_kv_batch_live_delta

/* 21. i64 mako_kv_batch_put_ver(MakoBatchSession *sess, const u8 *base_key, u64 base_len,
 *                               u64 blk, const u8 *val, u64 vlen) -> OK|err. */
FN_BEGIN mako_kv_batch_put_ver
    cmp     x2, #KVC_MAX_BASE_KEY
    b.hi    .Lkvb_pv_bounds
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* sess */
    mov     x20, x2                  /* base_len */
    mov     x21, x3                  /* blk */
    mov     x22, x4                  /* val */
    mov     x23, x5                  /* vlen */
    add     x24, sp, #64             /* key_buf[64] */
    cbz     x20, .Lkvb_pv_blk
    mov     x0, x24
    bl      SYM(mako_trie_memcpy)
.Lkvb_pv_blk:
    rev     x9, x21
    str     x9, [x24, x20]
    mov     x0, x19
    mov     x1, x24
    add     x2, x20, #8
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_kv_batch_put)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lkvb_pv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_put_ver

/* 22. i64 mako_kv_batch_del_ver(MakoBatchSession *sess, const u8 *base_key, u64 base_len,
 *                               u64 blk) -> OK|err. */
FN_BEGIN mako_kv_batch_del_ver
    cmp     x2, #KVC_MAX_BASE_KEY
    b.hi    .Lkvb_dv_bounds
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* sess */
    mov     x20, x2                  /* base_len */
    mov     x21, x3                  /* blk */
    add     x22, sp, #48             /* key_buf[64] */
    cbz     x20, .Lkvb_dv_blk
    mov     x0, x22
    bl      SYM(mako_trie_memcpy)
.Lkvb_dv_blk:
    rev     x9, x21
    str     x9, [x22, x20]
    mov     x0, x19
    mov     x1, x22
    add     x2, x20, #8
    bl      SYM(mako_kv_batch_delete)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lkvb_dv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_del_ver

/* 23. u64 mako_kv_batch_match_ver(const u8 *key, u64 klen, const u8 *base_key,
 *                                 u64 base_len, u64 *out_blk) -> 1 | 0. */
FN_BEGIN mako_kv_batch_match_ver
    cmp     x3, #KVC_MAX_BASE_KEY
    b.hi    .Lkvb_mv_no_fast
    add     x9, x3, #8
    cmp     x1, x9
    b.ne    .Lkvb_mv_no_fast
    cbz     x3, .Lkvb_mv_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                  /* key */
    mov     x20, x3                  /* base_len */
    mov     x21, x4                  /* out_blk */
    mov     x1, x2                   /* base_key */
    mov     x2, x3                   /* base_len */
    bl      SYM(mako_kv_bytes_eq)
    cbz     x0, .Lkvb_mv_ret
    ldr     x9, [x19, x20]
    rev     x9, x9
    str     x9, [x21]
    mov     x0, #1
.Lkvb_mv_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lkvb_mv_leaf:
    ldr     x9, [x0]
    rev     x9, x9
    str     x9, [x4]
    mov     x0, #1
    ret
.Lkvb_mv_no_fast:
    mov     x0, #0
    ret
FN_END mako_kv_batch_match_ver

/* 24. i64 mako_kv_batch_best_stage_ver(const MakoBatchSession *sess, const u8 *base_key,
 *                                      u64 base_len, u64 max_blk, u64 *out_blk) -> idx|NF. */
FN_BEGIN mako_kv_batch_best_stage_ver
    cmp     x2, #KVC_MAX_BASE_KEY
    b.hi    .Lkvb_bsv_nf_fast
    ldr     x9, [x0, #KVB_ENT_PTR]
    ldr     x10, [x0, #KVB_ENT_LEN]
    cbz     x10, .Lkvb_bsv_nf_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* sess */
    mov     x20, x9                  /* ent_ptr */
    mov     x21, x10                 /* ent_len */
    mov     x22, x1                  /* base_key */
    mov     x23, x2                  /* base_len */
    mov     x24, x3                  /* max_blk */
    mov     x25, x4                  /* out_blk */
    mov     x26, #0                  /* i */
    mov     x27, #MAKO_ERR_NOT_FOUND /* best_idx */
    mov     x28, #0                  /* best_blk */
.Lkvb_bsv_loop:
    cmp     x26, x21
    b.hs    .Lkvb_bsv_done
    add     x9, x20, x26, lsl #KVB_ENT_SHIFT
    ldp     x10, x11, [x9, #KVB_ENT_OP]
    cmp     x10, #KVB_OP_PUT
    b.ne    .Lkvb_bsv_next
    add     x12, x23, #8
    cmp     x11, x12
    b.ne    .Lkvb_bsv_next
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_kv_batch_is_latest)
    cbz     x0, .Lkvb_bsv_next
    add     x9, x20, x26, lsl #KVB_ENT_SHIFT
    add     x0, x9, #KVB_ENT_KEY
    add     x1, x23, #8
    mov     x2, x22
    mov     x3, x23
    add     x4, sp, #96              /* blk_tmp */
    bl      SYM(mako_kv_batch_match_ver)
    cbz     x0, .Lkvb_bsv_next
    ldr     x9, [sp, #96]
    cmp     x9, x24
    b.hi    .Lkvb_bsv_next
    tbnz    x27, #63, .Lkvb_bsv_take
    cmp     x9, x28
    b.ls    .Lkvb_bsv_next
.Lkvb_bsv_take:
    mov     x27, x26
    mov     x28, x9
.Lkvb_bsv_next:
    add     x26, x26, #1
    b       .Lkvb_bsv_loop
.Lkvb_bsv_done:
    tbnz    x27, #63, .Lkvb_bsv_ret
    str     x28, [x25]
.Lkvb_bsv_ret:
    mov     x0, x27
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lkvb_bsv_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_batch_best_stage_ver

/* 25. i64 mako_kv_batch_best_base_ver(const MakoBatchSession *sess, const MakoKvCursor *cur,
 *                                     const u8 *base_key, u64 base_len, u64 max_blk,
 *                                     u64 *out_blk) -> slot | MAKO_ERR_NOT_FOUND.
 * Finds highest live unshadowed base version (blk <= max_blk) in cur's snapshot. */
FN_BEGIN mako_kv_batch_best_base_ver
    cmp     x3, #KVC_MAX_BASE_KEY
    b.hi    .Lkvb_bbv_nf_fast
    ldp     x9, x10, [x1, #KVC_KV]             /* x9=kv, x10=order_ptr */
    ldr     x11, [x1, #KVC_ORDER_LEN]
    cbz     x11, .Lkvb_bbv_nf_fast
    ldr     x12, [x9, #KV_IDX_PTR]
    ldr     x13, [x9, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x9, x10, [sp, #96]                 /* [96]=kv, [104]=order_ptr */
    stp     x12, x13, [sp, #112]               /* [112]=idx_ptr, [120]=idx_len */
    str     x5, [sp, #128]                     /* [128]=out_blk */
    mov     x19, x0                  /* sess */
    mov     x20, x11                 /* order_len */
    mov     x21, x2                  /* base_key */
    mov     x22, x3                  /* base_len */
    mov     x23, x4                  /* max_blk */
    mov     x24, #0                  /* i */
    mov     x25, #MAKO_ERR_NOT_FOUND /* best_slot */
    mov     x26, #0                  /* best_blk */
.Lkvb_bbv_loop:
    cmp     x24, x20
    b.hs    .Lkvb_bbv_done
    ldr     x9, [sp, #104]           /* order_ptr */
    ldr     x27, [x9, x24, lsl #3]   /* slot */
    ldr     x10, [sp, #120]          /* idx_len */
    cmp     x27, x10
    b.hs    .Lkvb_bbv_next
    ldr     x11, [sp, #112]          /* idx_ptr */
    add     x28, x11, x27, lsl #KV_IDX_SHIFT
    ldr     x12, [x28, #KV_IDX_FLAGS]
    tbz     x12, #0, .Lkvb_bbv_next
    ldr     x0, [sp, #96]            /* kv */
    mov     x1, x27
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #136             /* blk_tmp */
    bl      SYM(mako_kv_cursor_match_ver)
    cbz     x0, .Lkvb_bbv_next
    ldr     x9, [sp, #136]
    cmp     x9, x23
    b.hi    .Lkvb_bbv_next
    mov     x0, x19
    add     x1, x28, #KV_IDX_KEY
    add     x2, x22, #8
    bl      SYM(mako_kv_batch_find_latest)
    tbz     x0, #63, .Lkvb_bbv_next  /* shadowed by staged PUT or DEL */
    ldr     x9, [sp, #136]
    tbnz    x25, #63, .Lkvb_bbv_take
    cmp     x9, x26
    b.ls    .Lkvb_bbv_next
.Lkvb_bbv_take:
    mov     x25, x27
    mov     x26, x9
.Lkvb_bbv_next:
    add     x24, x24, #1
    b       .Lkvb_bbv_loop
.Lkvb_bbv_done:
    tbnz    x25, #63, .Lkvb_bbv_ret
    ldr     x10, [sp, #128]
    str     x26, [x10]
.Lkvb_bbv_ret:
    mov     x0, x25
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lkvb_bbv_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_kv_batch_best_base_ver

/* 26. i64 mako_kv_batch_version_at(MakoBatchSession *sess, const MakoKvCursor *cur,
 *                                  const u8 *base_key, u64 base_len, u64 max_blk,
 *                                  u8 *out_val, u64 out_cap) -> vlen|NOT_FOUND|BOUNDS|IO.
 * Merged read-your-writes version lookup: exact equivalence with post-commit cursor_version_at. */
FN_BEGIN mako_kv_batch_version_at
    cmp     x3, #KVC_MAX_BASE_KEY
    b.hi    .Lkvb_va_bounds
    ldp     x9, x10, [x0, #KVB_READ_HITS_STAGE]
    ldr     x11, [x1, #KVC_KV]
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x9, x10, [sp, #96]                 /* [96]=hits_stage, [104]=hits_base */
    mov     x19, x0                  /* sess */
    mov     x20, x1                  /* cur */
    mov     x21, x2                  /* base_key */
    mov     x22, x3                  /* base_len */
    mov     x23, x4                  /* max_blk */
    mov     x24, x5                  /* out_val */
    mov     x25, x6                  /* out_cap */
    mov     x26, x11                 /* cur->kv */
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    add     x4, sp, #112             /* &s_blk */
    bl      SYM(mako_kv_batch_best_stage_ver)
    mov     x27, x0                  /* s_idx */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, sp, #120             /* &b_blk */
    bl      SYM(mako_kv_batch_best_base_ver)
    mov     x28, x0                  /* b_slot */
    tbnz    x27, #63, .Lkvb_va_try_base
    tbnz    x28, #63, .Lkvb_va_use_stage
    ldp     x9, x10, [sp, #112]      /* x9=s_blk, x10=b_blk */
    cmp     x9, x10
    b.hs    .Lkvb_va_use_stage
.Lkvb_va_try_base:
    tbnz    x28, #63, .Lkvb_va_nf
    mov     x0, x26                  /* cur->kv */
    mov     x1, x28                  /* b_slot */
    mov     x2, x24                  /* out_val */
    mov     x3, x25                  /* out_cap */
    bl      SYM(mako_kv_batch_read_base_slot)
    ldp     x2, x3, [sp, #96]
    tbnz    x0, #63, .Lkvb_va_done
    add     x3, x3, #1
    b       .Lkvb_va_done
.Lkvb_va_use_stage:
    mov     x0, x19
    mov     x1, x27
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_kv_batch_read_stage_val)
    ldp     x2, x3, [sp, #96]
    tbnz    x0, #63, .Lkvb_va_done
    add     x2, x2, #1
    b       .Lkvb_va_done
.Lkvb_va_nf:
    ldp     x2, x3, [sp, #96]
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lkvb_va_done:
    mov     x1, x19
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x2, x3, [x1, #KVB_READ_HITS_STAGE]
    ret
.Lkvb_va_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_batch_version_at
