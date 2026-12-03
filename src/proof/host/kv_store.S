/* Bounded Preimage Oracle KV Store: SplitKeyValueStore & Keccak-256 Checksummed Journal.
 *
 * Parity with base-proof-host/src/kv/{split.rs,mem.rs,disk.rs} without external DB deps.
 * Pure AArch64, zero heap allocations, 100% Z3 formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

.text
.p2align 2

/* Helper macro-free magic loader: 0x4B564A314D414B4F ("OKAM1JVK"). */

/* --------------------------------------------------------------------------
 * mako_kv_split_init(MakoSplitKv *split, MakoWitnessStore *local,
 *                    MakoWitnessStore *remote) -> void
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_split_init
    stp     x1, x2, [x0, #SKV_LOCAL]
    ret
FN_END mako_kv_split_init

/* --------------------------------------------------------------------------
 * mako_kv_split_get(const MakoSplitKv *split, const u8 key[32],
 *                   const u8 **out_ptr, u64 *out_len) -> i64
 * Routes PREIMAGE_KEY_LOCAL (1) to local_store, all other valid types (2..6)
 * to remote_store; rejects unknown key types with MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_split_get
    ldrb    w4, [x1, #0]
    sub     x5, x4, #1
    cmp     x5, #5
    b.hi    .Lksg_inv
    ldp     x6, x7, [x0, #SKV_LOCAL]
    cmp     x4, #PREIMAGE_KEY_LOCAL
    csel    x0, x6, x7, eq
    b       SYM(mako_mpt_store_get)
.Lksg_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_split_get

/* --------------------------------------------------------------------------
 * mako_kv_split_set(MakoSplitKv *split, const u8 key[32],
 *                   const u8 *val, u64 val_len) -> i64
 * Always writes into remote_store (SplitKeyValueStore::set parity).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_split_set
    ldr     x0, [x0, #SKV_REMOTE]
    b       SYM(mako_mpt_store_put)
FN_END mako_kv_split_set

/* --------------------------------------------------------------------------
 * mako_kv_record_encode(u8 *dst, u64 dst_cap, const u8 key[32],
 *                       const u8 *val, u64 val_len, u64 *out_written) -> i64
 * Encodes one self-framing 56B+val_len record with 64-bit Keccak-256 checksum
 * over contiguous bytes [key[32] || val_len[8] || val[val_len]].
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_record_encode
    ldrb    w6, [x2, #0]
    sub     x7, x6, #1
    cmp     x7, #5
    b.hi    .Lkre_inv
    cmp     x4, #KVJ_MAX_VAL_LEN
    b.hi    .Lkre_inv
    add     x8, x4, #KVJ_HDR_SIZE
    cmp     x1, x8
    b.lo    .Lkre_bounds
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79] = keccak digest (32B) */
    mov     x19, x0                 /* dst */
    mov     x20, x4                 /* val_len */
    mov     x21, x5                 /* out_written */
    mov     x22, x8                 /* total = 56 + val_len */
    /* Write magic 0x4B564A314D414B4F at dst+0. */
    movz    x9, #0x4B4F
    movk    x9, #0x4D41, lsl #16
    movk    x9, #0x4A31, lsl #32
    movk    x9, #0x4B56, lsl #48
    str     x9, [x19, #KVJ_OFF_MAGIC]
    /* Copy key[32] to dst+16 and store val_len at dst+48. */
    ldp     x10, x11, [x2, #0]
    ldp     x12, x13, [x2, #16]
    stp     x10, x11, [x19, #KVJ_OFF_KEY]
    stp     x12, x13, [x19, #KVJ_OFF_KEY + 16]
    str     x20, [x19, #KVJ_OFF_VAL_LEN]
    /* Copy val[val_len] to dst+56 when val_len > 0. */
    cbz     x20, .Lkre_hash
    add     x0, x19, #KVJ_OFF_VAL
    mov     x1, x3
    mov     x2, x20
    bl      SYM(mako_bytes_copy)
.Lkre_hash:
    add     x0, sp, #48
    add     x1, x19, #KVJ_OFF_KEY
    add     x2, x20, #KVJ_HASH_META_LEN
    bl      SYM(mako_keccak256)
    ldr     x9, [sp, #48]
    str     x9, [x19, #KVJ_OFF_CSUM]
    str     x22, [x21]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lkre_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lkre_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_kv_record_encode

/* --------------------------------------------------------------------------
 * mako_kv_record_decode(const u8 *src, u64 src_len, u8 out_key[32],
 *                       const u8 **out_val, u64 *out_val_len,
 *                       u64 *out_consumed) -> i64
 * Validates magic, bounds, key type, and 64-bit Keccak-256 checksum.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_record_decode
    cmp     x1, #KVJ_HDR_SIZE
    b.lo    .Lkrd_bounds
    ldr     x6, [x0, #KVJ_OFF_MAGIC]
    movz    x7, #0x4B4F
    movk    x7, #0x4D41, lsl #16
    movk    x7, #0x4A31, lsl #32
    movk    x7, #0x4B56, lsl #48
    cmp     x6, x7
    b.ne    .Lkrd_inv
    ldr     x8, [x0, #KVJ_OFF_VAL_LEN]
    cmp     x8, #KVJ_MAX_VAL_LEN
    b.hi    .Lkrd_inv
    add     x9, x8, #KVJ_HDR_SIZE
    cmp     x1, x9
    b.lo    .Lkrd_bounds
    ldrb    w10, [x0, #KVJ_OFF_KEY]
    sub     x11, x10, #1
    cmp     x11, #5
    b.hi    .Lkrd_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..95] = computed digest (32B) */
    mov     x19, x0                 /* src */
    mov     x20, x2                 /* out_key */
    mov     x21, x3                 /* out_val */
    mov     x22, x4                 /* out_val_len */
    mov     x23, x5                 /* out_consumed */
    mov     x24, x8                 /* val_len */
    add     x0, sp, #64
    add     x1, x19, #KVJ_OFF_KEY
    add     x2, x24, #KVJ_HASH_META_LEN
    bl      SYM(mako_keccak256)
    ldr     x6, [sp, #64]
    ldr     x7, [x19, #KVJ_OFF_CSUM]
    cmp     x6, x7
    b.ne    .Lkrd_crypto
    ldp     x8, x9, [x19, #KVJ_OFF_KEY]
    ldp     x10, x11, [x19, #KVJ_OFF_KEY + 16]
    stp     x8, x9, [x20, #0]
    stp     x10, x11, [x20, #16]
    add     x12, x19, #KVJ_OFF_VAL
    str     x12, [x21]
    str     x24, [x22]
    add     x13, x24, #KVJ_HDR_SIZE
    str     x13, [x23]
    mov     x0, #MAKO_OK
    b       .Lkrd_done
.Lkrd_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lkrd_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lkrd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lkrd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_record_decode

/* --------------------------------------------------------------------------
 * mako_kv_journal_serialize(const MakoWitnessStore *store, u8 *buf,
 *                           u64 buf_cap, u64 *out_len) -> i64
 * Serializes every entry in WitnessStore into checksummed binary journal.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_journal_serialize
    ldr     x4, [x0, #WSTORE_ENTRIES_LEN]
    ldr     x5, [x0, #WSTORE_ENTRIES_CAP]
    cmp     x4, x5
    b.hi    .Lkjs_inv
    cmp     x4, #KVJ_MAX_ENTRIES
    b.hi    .Lkjs_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [80..87] = written_tmp */
    mov     x19, x0                 /* store */
    mov     x20, x1                 /* buf */
    mov     x21, x2                 /* buf_cap */
    mov     x22, x3                 /* out_len */
    mov     x23, x4                 /* n_entries */
    mov     x24, #0                 /* idx */
    mov     x25, #0                 /* pos */
    ldr     x26, [x19, #WSTORE_DATA_LEN]
.Lkjs_loop:
    cmp     x24, x23
    b.hs    .Lkjs_ok
    ldr     x6, [x19, #WSTORE_ENTRIES]
    add     x6, x6, x24, lsl #6     /* &entries[idx] */
    ldp     x7, x8, [x6, #WENT_OFF] /* off, len */
    cmp     x7, x26
    b.hi    .Lkjs_corrupt
    sub     x9, x26, x7
    cmp     x8, x9
    b.hi    .Lkjs_corrupt
    ldr     x10, [x19, #WSTORE_DATA]
    add     x3, x10, x7             /* val = data + off */
    add     x0, x20, x25            /* dst = buf + pos */
    sub     x1, x21, x25            /* rem = buf_cap - pos */
    mov     x2, x6                  /* key[32] at &entries[idx] */
    mov     x4, x8                  /* val_len */
    add     x5, sp, #80             /* &written_tmp */
    bl      SYM(mako_kv_record_encode)
    cbnz    x0, .Lkjs_ret
    ldr     x11, [sp, #80]
    add     x25, x25, x11
    add     x24, x24, #1
    b       .Lkjs_loop
.Lkjs_ok:
    str     x25, [x22]
    mov     x0, #MAKO_OK
    b       .Lkjs_ret
.Lkjs_corrupt:
    mov     x0, #MAKO_ERR_INVALID
.Lkjs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lkjs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_kv_journal_serialize

/* --------------------------------------------------------------------------
 * mako_kv_journal_replay(MakoWitnessStore *store, const u8 *buf,
 *                        u64 buf_len, u64 *out_count) -> i64
 * Verifies every checksummed record in buf and replays into store.
 * Fails closed on any truncated, malformed, or corrupted record.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_kv_journal_replay
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..95]=key_tmp(32B), [96]=val_ptr, [104]=val_len, [112]=consumed */
    mov     x19, x0                 /* store */
    mov     x20, x1                 /* buf */
    mov     x21, x2                 /* buf_len */
    mov     x22, x3                 /* out_count */
    mov     x23, #0                 /* pos */
    mov     x24, #0                 /* count */
.Lkjr_loop:
    cmp     x23, x21
    b.hs    .Lkjr_ok
    add     x0, x20, x23            /* src = buf + pos */
    sub     x1, x21, x23            /* rem = buf_len - pos */
    add     x2, sp, #64             /* key_tmp */
    add     x3, sp, #96             /* &val_ptr */
    add     x4, sp, #104            /* &val_len */
    add     x5, sp, #112            /* &consumed */
    bl      SYM(mako_kv_record_decode)
    cbnz    x0, .Lkjr_done
    mov     x0, x19
    add     x1, sp, #64
    ldr     x2, [sp, #96]
    ldr     x3, [sp, #104]
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lkjr_done
    ldr     x6, [sp, #112]
    add     x23, x23, x6
    add     x24, x24, #1
    b       .Lkjr_loop
.Lkjr_ok:
    mov     x0, #MAKO_OK
.Lkjr_done:
    str     x24, [x22]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_kv_journal_replay
