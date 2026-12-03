/* Crash-safe StateDB <-> MakoKvStore checkpoint persistence and verified reload.
 *
 * Pure AArch64, zero dynamic allocation, 100% DST-compatible (all disk I/O via IoVtable).
 * Persists accounts ('A'), non-zero storage slots ('S'), contract bytecode ('C'), and
 * checkpoint metadata ("META" = block_number || state_root), deleting destroyed accounts and
 * zeroed storage slots so cold crash-recovery preserves the exact Ethereum state_root.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* i64 mako_db_persist_save_account(MakoKvStore *kv, const MakoDbAccount *acc) -> MAKO_OK or err. */
FN_BEGIN mako_db_persist_save_account
    ldrb    w9, [x1, #DB_ACC_FLAGS]
    tbz     w9, #0, .Lpsa_ok_fast            /* !DB_ACC_F_LIVE -> skip */
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#79]: key[21]; [sp,#80..#183]: val[104] */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* acc */
    mov     x21, x9                          /* flags */
    mov     w10, #DB_P_TAG_ACC
    strb    w10, [sp, #48]
    add     x0, sp, #49
    mov     x1, x20
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)
    tbnz    x21, #3, .Lpsa_del               /* DB_ACC_F_DESTROYED -> delete */
    add     x0, sp, #80
    add     x1, x20, #DB_ACC_NONCE
    mov     x2, #DB_P_ACC_VLEN
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_P_ACC_KLEN
    add     x3, sp, #80
    mov     x4, #DB_P_ACC_VLEN
    bl      SYM(mako_kv_put)
    b       .Lpsa_ret
.Lpsa_del:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_P_ACC_KLEN
    bl      SYM(mako_kv_delete)
.Lpsa_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
.Lpsa_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_persist_save_account

/* i64 mako_db_persist_save_slot(MakoKvStore *kv, const MakoDbSlot *slot) -> MAKO_OK or err. */
FN_BEGIN mako_db_persist_save_slot
    ldrb    w9, [x1, #DB_SLOT_FLAGS]
    tbz     w9, #0, .Lpss_ok_fast            /* !DB_SLOT_F_LIVE -> skip */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#48..#100]: key[53] = 'S' || addr[20] || slot_key[32] */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* slot */
    mov     w10, #DB_P_TAG_SLOT
    strb    w10, [sp, #48]
    add     x0, sp, #49
    mov     x1, x20
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)
    add     x0, sp, #69
    add     x1, x20, #DB_SLOT_KEY
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x0, x20, #DB_SLOT_VAL
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpss_del
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_P_SLOT_KLEN
    add     x3, x20, #DB_SLOT_VAL
    mov     x4, #DB_P_SLOT_VLEN
    bl      SYM(mako_kv_put)
    b       .Lpss_ret
.Lpss_del:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_P_SLOT_KLEN
    bl      SYM(mako_kv_delete)
.Lpss_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lpss_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_persist_save_slot

/* i64 mako_db_persist_save_code(MakoKvStore *kv, const MakoDbCodeEntry *ce,
 *                               const u8 *code_buf, u64 buf_len) -> MAKO_OK or err. */
FN_BEGIN mako_db_persist_save_code
    ldp     x9, x10, [x1, #DB_CODE_OFF]      /* x9=off, x10=len */
    cmp     x10, #KV_MAX_VAL
    b.hi    .Lpsc_bounds_fast
    cmp     x9, x3
    b.hi    .Lpsc_bounds_fast
    sub     x11, x3, x9
    cmp     x10, x11
    b.hi    .Lpsc_bounds_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#80]: key[33] = 'C' || code_hash[32] */
    mov     x19, x0                          /* kv */
    add     x20, x2, x9                      /* code_ptr = code_buf + off */
    mov     x21, x10                         /* code_len */
    mov     w12, #DB_P_TAG_CODE
    strb    w12, [sp, #48]
    add     x0, sp, #49
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)            /* x1 still == ce (DB_CODE_HASH == 0) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_P_CODE_KLEN
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_kv_put)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lpsc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_persist_save_code

/* i64 mako_db_persist_save_meta(MakoKvStore *kv, u64 block_num, const u8 root[32]) -> OK|err. */
FN_BEGIN mako_db_persist_save_meta
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#35]: "META"; [sp,#48..#87]: val[40] = block_num(8) || root(32) */
    mov     x19, x0
    movz    w9, #0x454d                      /* "ME" LE */
    movk    w9, #0x4154, lsl #16             /* "TA" LE */
    str     w9, [sp, #32]
    str     x1, [sp, #48]
    add     x0, sp, #56
    mov     x1, x2
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #DB_P_META_KLEN
    add     x3, sp, #48
    mov     x4, #DB_P_META_VLEN
    bl      SYM(mako_kv_put)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_db_persist_save_meta

/* i64 mako_db_persist_load_meta(const MakoKvStore *kv, u64 *out_blk, u8 out_root[32]) -> OK|err. */
FN_BEGIN mako_db_persist_load_meta
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#35]: "META"; [sp,#48..#87]: val[40] */
    mov     x19, x1                          /* out_blk */
    mov     x20, x2                          /* out_root */
    movz    w9, #0x454d
    movk    w9, #0x4154, lsl #16
    str     w9, [sp, #32]
    add     x1, sp, #32
    mov     x2, #DB_P_META_KLEN
    add     x3, sp, #48
    mov     x4, #DB_P_META_VLEN
    bl      SYM(mako_kv_get)
    tbnz    x0, #63, .Lplm_ret
    cmp     x0, #DB_P_META_VLEN
    b.ne    .Lplm_inv
    ldr     x9, [sp, #48]
    str     x9, [x19]
    mov     x0, x20
    add     x1, sp, #56
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, #MAKO_OK
    b       .Lplm_ret
.Lplm_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lplm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_db_persist_load_meta

/* i64 mako_db_persist_save_all_accounts(MakoKvStore *kv, const MakoStateDb *db) -> OK|err. */
FN_BEGIN mako_db_persist_save_all_accounts
    ldr     x9, [x1, #DB_ACC_PTR]
    ldr     x10, [x1, #DB_ACC_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* kv */
    mov     x20, x9                          /* acc_ptr */
    mov     x21, x10                         /* acc_len */
    mov     x22, #0
.Lpsaa_loop:
    cmp     x22, x21
    b.hs    .Lpsaa_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #DB_ACC_SHIFT
    bl      SYM(mako_db_persist_save_account)
    cbnz    x0, .Lpsaa_ret
    add     x22, x22, #1
    b       .Lpsaa_loop
.Lpsaa_ok:
    mov     x0, #MAKO_OK
.Lpsaa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_persist_save_all_accounts

/* i64 mako_db_persist_save_all_slots(MakoKvStore *kv, const MakoStateDb *db) -> OK|err. */
FN_BEGIN mako_db_persist_save_all_slots
    ldr     x9, [x1, #DB_SLOT_PTR]
    ldr     x10, [x1, #DB_SLOT_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* kv */
    mov     x20, x9                          /* slot_ptr */
    mov     x21, x10                         /* slot_len */
    mov     x22, #0
.Lpsas_loop:
    cmp     x22, x21
    b.hs    .Lpsas_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #DB_SLOT_SHIFT
    bl      SYM(mako_db_persist_save_slot)
    cbnz    x0, .Lpsas_ret
    add     x22, x22, #1
    b       .Lpsas_loop
.Lpsas_ok:
    mov     x0, #MAKO_OK
.Lpsas_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_persist_save_all_slots

/* i64 mako_db_persist_save_all_codes(MakoKvStore *kv, const MakoStateDb *db) -> OK|err. */
FN_BEGIN mako_db_persist_save_all_codes
    ldr     x9, [x1, #DB_CODE_PTR]
    ldr     x10, [x1, #DB_CODE_LEN_F]
    ldr     x11, [x1, #DB_CODE_BUF]
    ldr     x12, [x1, #DB_CODE_BUF_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* kv */
    mov     x20, x9                          /* code_ptr */
    mov     x21, x10                         /* code_len */
    mov     x22, x11                         /* code_buf */
    mov     x23, x12                         /* code_buf_len */
    mov     x24, #0
.Lpsac_loop:
    cmp     x24, x21
    b.hs    .Lpsac_ok
    mov     x0, x19
    add     x1, x20, x24, lsl #DB_CODE_SHIFT
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_db_persist_save_code)
    cbnz    x0, .Lpsac_ret
    add     x24, x24, #1
    b       .Lpsac_loop
.Lpsac_ok:
    mov     x0, #MAKO_OK
.Lpsac_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_persist_save_all_codes

/* i64 mako_db_checkpoint_save(MakoKvStore *kv, const MakoStateDb *db,
 *                             u64 block_num, const u8 state_root[32]) -> MAKO_OK or err. */
FN_BEGIN mako_db_checkpoint_save
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* db */
    mov     x21, x2                          /* block_num */
    mov     x22, x3                          /* state_root */
    bl      SYM(mako_db_persist_save_all_codes)
    cbnz    x0, .Lcs_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_persist_save_all_accounts)
    cbnz    x0, .Lcs_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_persist_save_all_slots)
    cbnz    x0, .Lcs_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_db_persist_save_meta)
.Lcs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_checkpoint_save

/* i64 mako_db_persist_load_account(const MakoKvStore *kv, const MakoKvIdxEntry *ent,
 *                                  MakoStateDb *db) -> MAKO_OK or err. */
FN_BEGIN mako_db_persist_load_account
    ldr     x9, [x0, #KV_VT]
    ldp     x10, x11, [x1, #KV_IDX_VAL_OFF]  /* x10=val_off, x11=val_len */
    ldp     x12, x13, [x2, #DB_ACC_PTR]      /* x12=acc_ptr, x13=acc_cap */
    cmp     x11, #DB_P_ACC_VLEN
    b.ne    .Lpla_inv_fast
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..#167]: val[104] */
    mov     x19, x1                          /* ent */
    mov     x20, x2                          /* db */
    mov     x21, x12                         /* acc_ptr */
    mov     x22, x13                         /* acc_cap */
    mov     x0, x9                           /* vt */
    mov     x1, x10                          /* val_off */
    add     x2, sp, #64
    mov     x3, #DB_P_ACC_VLEN
    bl      SYM(mako_io_disk_read)
    cmp     x0, #DB_P_ACC_VLEN
    b.ne    .Lpla_io
    mov     x0, x20                          /* db */
    add     x1, x19, #(KV_IDX_KEY + 1)       /* addr[20] */
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lpla_ret
    cmp     x0, x22
    b.hs    .Lpla_bounds
    add     x23, x21, x0, lsl #DB_ACC_SHIFT
    add     x0, x23, #DB_ACC_NONCE
    add     x1, sp, #64
    mov     x2, #DB_P_ACC_VLEN
    bl      SYM(mako_trie_memcpy)
    mov     x0, #MAKO_OK
    b       .Lpla_ret
.Lpla_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lpla_ret
.Lpla_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpla_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
.Lpla_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_persist_load_account

/* i64 mako_db_persist_load_slot(const MakoKvStore *kv, const MakoKvIdxEntry *ent,
 *                               MakoStateDb *db) -> MAKO_OK or err. */
FN_BEGIN mako_db_persist_load_slot
    ldr     x9, [x0, #KV_VT]
    ldp     x10, x11, [x1, #KV_IDX_VAL_OFF]  /* x10=val_off, x11=val_len */
    cmp     x11, #DB_P_SLOT_VLEN
    b.ne    .Lpls_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#48..#79]: val[32] */
    mov     x19, x1                          /* ent */
    mov     x20, x2                          /* db */
    mov     x0, x9
    mov     x1, x10
    add     x2, sp, #48
    mov     x3, #DB_P_SLOT_VLEN
    bl      SYM(mako_io_disk_read)
    cmp     x0, #DB_P_SLOT_VLEN
    b.ne    .Lpls_io
    mov     x0, x20                          /* db */
    add     x1, x19, #(KV_IDX_KEY + 1)       /* addr[20] */
    add     x2, x19, #(KV_IDX_KEY + 21)      /* key[32] */
    add     x3, sp, #48                      /* val[32] */
    bl      SYM(mako_db_sstore)
    b       .Lpls_ret
.Lpls_io:
    mov     x0, #MAKO_ERR_IO
.Lpls_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpls_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_persist_load_slot

/* i64 mako_db_persist_load_code(const MakoKvStore *kv, const MakoKvIdxEntry *ent,
 *                               MakoStateDb *db, u8 scratch[4096]) -> MAKO_OK or err.
 * Reads bytecode and verifies keccak256(code) == key[1..33] (fails closed with CRYPTO). */
FN_BEGIN mako_db_persist_load_code
    ldr     x9, [x0, #KV_VT]
    ldp     x10, x11, [x1, #KV_IDX_VAL_OFF]  /* x10=val_off, x11=val_len */
    cmp     x11, #KV_MAX_VAL
    b.hi    .Lplc_bounds_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#64..#95]: got_hash[32] */
    mov     x19, x1                          /* ent */
    mov     x20, x2                          /* db */
    mov     x21, x3                          /* scratch */
    mov     x22, x11                         /* val_len */
    cbz     x22, .Lplc_put
    mov     x0, x9
    mov     x1, x10
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_io_disk_read)
    cmp     x0, x22
    b.ne    .Lplc_io
.Lplc_put:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    bl      SYM(mako_db_put_code)
    cbnz    x0, .Lplc_ret
    add     x0, sp, #64
    add     x1, x19, #(KV_IDX_KEY + 1)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lplc_crypto
    mov     x0, #MAKO_OK
    b       .Lplc_ret
.Lplc_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lplc_ret
.Lplc_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lplc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lplc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_persist_load_code

/* i64 mako_db_persist_load_entry(const MakoKvStore *kv, const MakoKvIdxEntry *ent,
 *                                MakoStateDb *db, u8 scratch[4096]) -> MAKO_OK or err. */
FN_BEGIN mako_db_persist_load_entry
    ldr     x9, [x1, #KV_IDX_FLAGS]
    tbz     x9, #0, .Lple_ok_fast            /* tombstone -> skip */
    ldr     x10, [x1, #KV_IDX_KLEN]
    ldrb    w11, [x1, #KV_IDX_KEY]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     w11, #DB_P_TAG_ACC
    b.ne    .Lple_chk_slot
    cmp     x10, #DB_P_ACC_KLEN
    b.ne    .Lple_skip
    bl      SYM(mako_db_persist_load_account)
    b       .Lple_ret
.Lple_chk_slot:
    cmp     w11, #DB_P_TAG_SLOT
    b.ne    .Lple_chk_code
    cmp     x10, #DB_P_SLOT_KLEN
    b.ne    .Lple_skip
    bl      SYM(mako_db_persist_load_slot)
    b       .Lple_ret
.Lple_chk_code:
    cmp     w11, #DB_P_TAG_CODE
    b.ne    .Lple_skip
    cmp     x10, #DB_P_CODE_KLEN
    b.ne    .Lple_skip
    bl      SYM(mako_db_persist_load_code)
    b       .Lple_ret
.Lple_skip:
    mov     x0, #MAKO_OK
.Lple_ret:
    ldp     x29, x30, [sp], #16
    ret
.Lple_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_persist_load_entry

/* i64 mako_db_checkpoint_load(const MakoKvStore *kv, MakoStateDb *db, u8 scr[4096]) -> OK|err. */
FN_BEGIN mako_db_checkpoint_load
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* db */
    mov     x21, x2                          /* scratch */
    mov     x22, x9                          /* idx_ptr */
    mov     x23, x10                         /* idx_len */
    mov     x24, #0
.Lcl_loop:
    cmp     x24, x23
    b.hs    .Lcl_ok
    mov     x0, x19
    add     x1, x22, x24, lsl #KV_IDX_SHIFT
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_db_persist_load_entry)
    cbnz    x0, .Lcl_ret
    add     x24, x24, #1
    b       .Lcl_loop
.Lcl_ok:
    mov     x0, #MAKO_OK
.Lcl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_checkpoint_load
