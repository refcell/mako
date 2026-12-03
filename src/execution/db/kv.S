/* Crash-safe checksummed append-only WAL flat KV store routing all I/O through IoVtable.
 *
 * Pure AArch64, zero dynamic allocation, zero direct OS syscalls (100% DST-compatible).
 * Every WAL record carries a Keccak-256 64-bit integrity checksum over header+key+value so
 * torn crash tails and disk corruption stop replay cleanly at the last valid record.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* void mako_kv_init(MakoKvStore *kv, const IoVtable *vt, MakoKvIdxEntry *idx, u64 idx_cap). */
FN_BEGIN mako_kv_init
    stp     x1, x2, [x0, #KV_VT]
    stp     x3, xzr, [x0, #KV_IDX_CAP]
    stp     xzr, xzr, [x0, #KV_WAL_OFF]
    stp     xzr, xzr, [x0, #48]
    ret
FN_END mako_kv_init

/* u64 mako_kv_bytes_eq(const u8 *a, const u8 *b, u64 len) -> 1 if equal, else 0. */
FN_BEGIN mako_kv_bytes_eq
    mov     x3, #0
.Lkbe_loop:
    cmp     x3, x2
    b.hs    .Lkbe_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lkbe_ne
    add     x3, x3, #1
    b       .Lkbe_loop
.Lkbe_eq:
    mov     x0, #1
    ret
.Lkbe_ne:
    mov     x0, #0
    ret
FN_END mako_kv_bytes_eq

/* i64 mako_kv_index_find(const MakoKvStore *kv, const u8 *key, u64 klen) -> idx or NOT_FOUND. */
FN_BEGIN mako_kv_index_find
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                  /* idx_ptr */
    mov     x20, x10                 /* idx_len */
    mov     x21, x1                  /* key */
    mov     x22, x2                  /* klen */
    mov     x23, #0                  /* i */
.Lkif_loop:
    cmp     x23, x20
    b.hs    .Lkif_nf
    add     x24, x19, x23, lsl #KV_IDX_SHIFT
    ldr     x9, [x24, #KV_IDX_KLEN]
    cmp     x9, x22
    b.ne    .Lkif_next
    add     x0, x24, #KV_IDX_KEY
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_kv_bytes_eq)
    cbnz    x0, .Lkif_found
.Lkif_next:
    add     x23, x23, #1
    b       .Lkif_loop
.Lkif_found:
    mov     x0, x23
    b       .Lkif_ret
.Lkif_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lkif_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_index_find

/* i64 mako_kv_index_upsert(MakoKvStore *kv, const u8 *key, u64 klen,
 *                          u64 val_off, u64 val_len, u64 rec_off, u64 seq) -> OK|FULL. */
FN_BEGIN mako_kv_index_upsert
    ldr     x9, [x0, #KV_IDX_PTR]
    ldp     x10, x11, [x0, #KV_IDX_CAP]       /* x10=idx_cap, x11=idx_len */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x9, x10, [sp, #96]
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* key */
    mov     x21, x2                  /* klen */
    mov     x22, x3                  /* val_off */
    mov     x23, x4                  /* val_len */
    mov     x24, x5                  /* rec_off */
    mov     x25, x6                  /* seq */
    mov     x26, x11                 /* idx_len */
    bl      SYM(mako_kv_index_find)
    ldp     x27, x28, [sp, #96]      /* x27=idx_ptr, x28=idx_cap */
    tbz     x0, #63, .Lkiu_write_existing
    cmp     x26, x28
    b.hs    .Lkiu_full
    add     x27, x27, x26, lsl #KV_IDX_SHIFT  /* new entry ptr */
    add     x0, x27, #KV_IDX_KEY
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    add     x26, x26, #1
    mov     x0, x19
    mov     x1, x27
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    mov     x7, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x8, #KV_IDX_F_LIVE
    stp     x2, x3, [x1, #KV_IDX_KLEN]
    stp     x4, x8, [x1, #KV_IDX_VAL_LEN]
    stp     x5, x6, [x1, #KV_IDX_REC_OFF]
    str     x7, [x0, #KV_IDX_LEN]
    mov     x0, #MAKO_OK
    ret
.Lkiu_write_existing:
    add     x1, x27, x0, lsl #KV_IDX_SHIFT
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x8, #KV_IDX_F_LIVE
    stp     x2, x3, [x1, #KV_IDX_KLEN]
    stp     x4, x8, [x1, #KV_IDX_VAL_LEN]
    stp     x5, x6, [x1, #KV_IDX_REC_OFF]
    mov     x0, #MAKO_OK
    ret
.Lkiu_full:
    mov     x0, #MAKO_ERR_FULL
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_kv_index_upsert

/* void mako_kv_index_mark_del(MakoKvStore *kv, const u8 *key, u64 klen). */
FN_BEGIN mako_kv_index_mark_del
    ldr     x9, [x0, #KV_IDX_PTR]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x9
    bl      SYM(mako_kv_index_find)
    tbnz    x0, #63, .Lkimd_done
    add     x1, x19, x0, lsl #KV_IDX_SHIFT
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x1, #KV_IDX_FLAGS]
    ret
.Lkimd_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_kv_index_mark_del

/* u64 mako_kv_checksum64(const u8 *data, u64 len) -> low 64 bits of Keccak-256(data, len). */
FN_BEGIN mako_kv_checksum64
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* [sp, #16..#47]: hash[32] */
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #16
    bl      SYM(mako_keccak256)
    ldr     x0, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_kv_checksum64

/* i64 mako_kv_append_wal(MakoKvStore *kv, u64 op, const u8 *key, u64 klen,
 *                        const u8 *val, u64 vlen) -> rec_off (>=0) or err.
 * Serializes checksummed WAL record into kv->io_buf and writes via mako_io_disk_write. */
FN_BEGIN mako_kv_append_wal
    cbz     x3, .Lkaw_invalid_fast
    cmp     x3, #KV_MAX_KEY
    b.hi    .Lkaw_invalid_fast
    cmp     x5, #KV_MAX_VAL
    b.hi    .Lkaw_bounds_fast
    ldr     x9, [x0, #KV_VT]
    ldp     x10, x11, [x0, #KV_WAL_OFF]       /* x10=wal_off, x11=seq */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* kv */
    mov     x20, x9                  /* vt */
    mov     x21, x10                 /* rec_off = wal_off */
    add     x22, x11, #1             /* next_seq */
    mov     x23, x3                  /* klen */
    mov     x24, x4                  /* val */
    mov     x25, x5                  /* vlen */
    add     x26, x19, #KV_IO_BUF     /* rec_buf */
    /* Populate header[8..31]: magic, op, klen, vlen, seq. */
    movz    w12, #KV_MAGIC_LO
    movk    w12, #KV_MAGIC_HI, lsl #16
    str     w12, [x26, #KV_REC_MAGIC]
    str     w1, [x26, #KV_REC_OP]
    str     w23, [x26, #KV_REC_KLEN]
    str     w25, [x26, #KV_REC_VLEN]
    str     x22, [x26, #KV_REC_SEQ]
    add     x0, x26, #KV_REC_HDR_SIZE
    mov     x1, x2                   /* key */
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    add     x0, x26, #KV_REC_HDR_SIZE
    add     x0, x0, x23
    mov     x1, x24                  /* val */
    mov     x2, x25
    bl      SYM(mako_trie_memcpy)
    /* Checksum over rec[8 .. 32 + klen + vlen) -> store at rec[0]. */
    add     x27, x23, x25
    add     x28, x27, #KV_REC_HDR_SIZE        /* total rec_len */
    add     x0, x26, #8
    add     x1, x27, #24
    bl      SYM(mako_kv_checksum64)
    str     x0, [x26, #KV_REC_CSUM]
    mov     x0, x20                  /* vt */
    mov     x1, x21                  /* wal_off */
    mov     x2, x26                  /* rec_buf */
    mov     x3, x28                  /* rec_len */
    bl      SYM(mako_io_disk_write)
    cmp     x0, x28
    b.ne    .Lkaw_io_err
    mov     x0, x21                  /* return rec_off */
    mov     x1, x19
    add     x2, x21, x28             /* new wal_off */
    mov     x3, x22                  /* new seq */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x1, #KV_WAL_OFF]
    ret
.Lkaw_io_err:
    mov     x0, #MAKO_ERR_IO
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lkaw_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lkaw_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_append_wal

/* i64 mako_kv_put(MakoKvStore *kv, const u8 *key, u64 klen, const u8 *val, u64 vlen) -> OK|err. */
FN_BEGIN mako_kv_put
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* key */
    mov     x21, x2                  /* klen */
    mov     x22, x4                  /* vlen */
    mov     x5, x4                   /* vlen */
    mov     x4, x3                   /* val */
    mov     x3, x2                   /* klen */
    mov     x2, x1                   /* key */
    mov     x1, #KV_OP_PUT
    bl      SYM(mako_kv_append_wal)
    tbnz    x0, #63, .Lkp_ret
    mov     x5, x0                   /* rec_off */
    add     x3, x0, #KV_REC_HDR_SIZE
    add     x3, x3, x21              /* val_off = rec_off + 32 + klen */
    ldr     x6, [x19, #KV_SEQ]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x4, x22
    bl      SYM(mako_kv_index_upsert)
.Lkp_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_put

/* i64 mako_kv_delete(MakoKvStore *kv, const u8 *key, u64 klen) -> MAKO_OK or err. */
FN_BEGIN mako_kv_delete
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x3, x2
    mov     x2, x1
    mov     x1, #KV_OP_DEL
    mov     x4, x20                  /* dummy readable ptr, vlen=0 */
    mov     x5, #0
    bl      SYM(mako_kv_append_wal)
    tbnz    x0, #63, .Lkd_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_kv_index_mark_del)
    mov     x0, #MAKO_OK
.Lkd_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_kv_delete

/* i64 mako_kv_get(const MakoKvStore *kv, const u8 *key, u64 klen,
 *                 u8 *out_val, u64 out_cap) -> val_len or NOT_FOUND / BOUNDS / IO. */
FN_BEGIN mako_kv_get
    ldp     x9, x10, [x0, #KV_VT]             /* x9=vt, x10=idx_ptr */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x9                  /* vt */
    mov     x20, x10                 /* idx_ptr */
    mov     x21, x3                  /* out_val */
    mov     x22, x4                  /* out_cap */
    bl      SYM(mako_kv_index_find)
    tbnz    x0, #63, .Lkg_ret
    add     x11, x20, x0, lsl #KV_IDX_SHIFT
    ldr     x12, [x11, #KV_IDX_FLAGS]
    tbz     x12, #0, .Lkg_nf         /* tombstone deleted */
    ldp     x1, x23, [x11, #KV_IDX_VAL_OFF]   /* x1=val_off, x23=val_len */
    cmp     x22, x23
    b.lo    .Lkg_bounds
    cbz     x23, .Lkg_ok
    mov     x0, x19                  /* vt */
    mov     x2, x21                  /* out_val */
    mov     x3, x23                  /* val_len */
    bl      SYM(mako_io_disk_read)
    cmp     x0, x23
    b.ne    .Lkg_io
.Lkg_ok:
    mov     x0, x23
    b       .Lkg_ret
.Lkg_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lkg_ret
.Lkg_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lkg_ret
.Lkg_io:
    mov     x0, #MAKO_ERR_IO
.Lkg_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kv_get

/* i64 mako_kv_validate_hdr(const u8 hdr[32], u64 max_rem) -> payload_len (1..4160) or -1.
 * Validates WAL magic, op in {PUT,DEL}, 1<=klen<=64, vlen<=4096, and 32+klen+vlen<=max_rem. */
FN_BEGIN mako_kv_validate_hdr
    ldr     w2, [x0, #KV_REC_MAGIC]
    movz    w3, #KV_MAGIC_LO
    movk    w3, #KV_MAGIC_HI, lsl #16
    cmp     w2, w3
    b.ne    .Lkvh_bad
    ldr     w2, [x0, #KV_REC_OP]
    sub     w2, w2, #1
    cmp     w2, #1
    b.hi    .Lkvh_bad
    ldr     w3, [x0, #KV_REC_KLEN]
    cbz     w3, .Lkvh_bad
    cmp     w3, #KV_MAX_KEY
    b.hi    .Lkvh_bad
    ldr     w4, [x0, #KV_REC_VLEN]
    cmp     w4, #KV_MAX_VAL
    b.hi    .Lkvh_bad
    add     x5, x3, x4               /* payload_len (1..4160) */
    add     x6, x5, #KV_REC_HDR_SIZE
    cmp     x6, x1
    b.hi    .Lkvh_bad
    mov     x0, x5
    ret
.Lkvh_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_validate_hdr

/* i64 mako_kv_recover_one(MakoKvStore *kv, u64 max_wal_bytes) -> 1 applied, 0 stop, <0 err.
 * Validates WAL header magic/bounds/Keccak-256 checksum; stops cleanly on EOF or torn tail. */
FN_BEGIN mako_kv_recover_one
    ldr     x9, [x0, #KV_VT]
    ldr     x10, [x0, #KV_WAL_OFF]
    sub     x11, x1, x10
    cmp     x11, #KV_REC_HDR_SIZE
    b.lo    .Lkro_stop_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* kv */
    mov     x20, x9                  /* vt */
    mov     x21, x10                 /* rec_off */
    mov     x22, x1                  /* max_wal_bytes */
    add     x23, x19, #KV_IO_BUF     /* rec_buf */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x23
    mov     x3, #KV_REC_HDR_SIZE
    bl      SYM(mako_io_disk_read)
    cmp     x0, #KV_REC_HDR_SIZE
    b.ne    .Lkro_stop
    mov     x0, x23
    sub     x1, x22, x21
    bl      SYM(mako_kv_validate_hdr)
    tbnz    x0, #63, .Lkro_stop
    mov     x27, x0                  /* payload_len (1..4160) */
    add     x28, x27, #KV_REC_HDR_SIZE
    ldr     w24, [x23, #KV_REC_OP]
    ldr     w25, [x23, #KV_REC_KLEN]
    ldr     w26, [x23, #KV_REC_VLEN]
    mov     x0, x20
    add     x1, x21, #KV_REC_HDR_SIZE
    add     x2, x23, #KV_REC_HDR_SIZE
    mov     x3, x27
    bl      SYM(mako_io_disk_read)
    cmp     x0, x27
    b.ne    .Lkro_stop
    /* Verify 64-bit Keccak-256 checksum over rec[8 .. rec_len). */
    add     x0, x23, #8
    add     x1, x27, #24
    bl      SYM(mako_kv_checksum64)
    ldr     x9, [x23, #KV_REC_CSUM]
    cmp     x0, x9
    b.ne    .Lkro_stop
    /* Valid checksummed record! Apply to in-memory index and advance wal_off & seq. */
    ldr     x6, [x23, #KV_REC_SEQ]
    cmp     w24, #KV_OP_DEL
    b.eq    .Lkro_del
    mov     x0, x19
    add     x1, x23, #KV_REC_HDR_SIZE
    mov     x2, x25
    add     x3, x21, #KV_REC_HDR_SIZE
    add     x3, x3, x25              /* val_off */
    mov     x4, x26                  /* vlen */
    mov     x5, x21                  /* rec_off */
    bl      SYM(mako_kv_index_upsert)
    tbnz    x0, #63, .Lkro_ret
    b       .Lkro_advance
.Lkro_del:
    mov     x0, x19
    add     x1, x23, #KV_REC_HDR_SIZE
    mov     x2, x25
    bl      SYM(mako_kv_index_mark_del)
.Lkro_advance:
    ldr     x3, [x23, #KV_REC_SEQ]
    mov     x1, x19
    add     x2, x21, x28
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x1, #KV_WAL_OFF]
    mov     x0, #1
    ret
.Lkro_stop:
    mov     x0, #0
.Lkro_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lkro_stop_fast:
    mov     x0, #0
    ret
FN_END mako_kv_recover_one

/* i64 mako_kv_recover(MakoKvStore *kv, u64 max_wal_bytes) -> recovered_count or err.
 * Replays WAL from offset 0 up to max_wal_bytes, stopping cleanly at EOF or torn crash tail. */
FN_BEGIN mako_kv_recover
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* max_wal_bytes */
    stp     xzr, xzr, [x19, #KV_IDX_LEN]
    str     xzr, [x19, #KV_SEQ]
    mov     x21, #0                  /* count */
    lsr     x22, x20, #5             /* fuel = max_wal_bytes / 32 (every record >= 33B) */
.Lkr_loop:
    cbz     x22, .Lkr_done
    sub     x22, x22, #1
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_kv_recover_one)
    tbnz    x0, #63, .Lkr_ret
    cbz     x0, .Lkr_done
    add     x21, x21, #1
    b       .Lkr_loop
.Lkr_done:
    mov     x0, x21
.Lkr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_kv_recover
