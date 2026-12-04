/* Persistent SafeDB binary KV codec (append/reset/prune/binary-search), L1Watcher head/safe/
 * finalized tracker with 32-block canonical reorg window, and admin_postUnsafePayload JSON-RPC 2.0
 * wire handler in pure AArch64 assembly (zero heap, zero .rodata). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

.text

/* ============================================================================================
 * Part 1: Persistent SafeDB binary KV codec (exact base-ref 72B value + 80B KV record format)
 * ============================================================================================ */

/* u64 mako_safedb_encode_val72(u8 out[72], const u8 l1_hash[32], const u8 l2_hash[32],
 *                              u64 l2_num) -> MAKO_OK (0).
 * Exact base-ref SafeDB::encode_value layout: [l1_hash(32) | l2_hash(32) | l2_num_be(8)]. */
FN_BEGIN mako_safedb_encode_val72
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldp     x8, x9, [x2, #0]
    ldp     x10, x11, [x2, #16]
    rev     x12, x3
    stp     x4, x5, [x0, #0]
    stp     x6, x7, [x0, #16]
    stp     x8, x9, [x0, #32]
    stp     x10, x11, [x0, #48]
    str     x12, [x0, #64]
    mov     x0, #MAKO_OK
    ret
FN_END mako_safedb_encode_val72

/* u64 mako_safedb_decode_val72(const u8 in[72], u8 l1_hash[32], u8 l2_hash[32],
 *                              u64 *l2_num_out) -> MAKO_OK (0).
 * Exact inverse of mako_safedb_encode_val72. Load-all-then-store-all, zero spills. */
FN_BEGIN mako_safedb_decode_val72
    ldp     x4, x5, [x0, #0]
    ldp     x6, x7, [x0, #16]
    ldp     x8, x9, [x0, #32]
    ldp     x10, x11, [x0, #48]
    ldr     x12, [x0, #64]
    rev     x12, x12
    stp     x4, x5, [x1, #0]
    stp     x6, x7, [x1, #16]
    stp     x8, x9, [x2, #0]
    stp     x10, x11, [x2, #16]
    str     x12, [x3, #0]
    mov     x0, #MAKO_OK
    ret
FN_END mako_safedb_decode_val72

/* u64 mako_safedb_encode_kv80(u8 out[80], const SafeDbEntry *e) -> MAKO_OK (0).
 * Encodes 80B SafeDbEntry to [l1_num_be(8) | l1_hash(32) | l2_hash(32) | l2_num_be(8)]. */
FN_BEGIN mako_safedb_encode_kv80
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    ldp     x10, x11, [x1, #64]
    rev     x6, x6
    rev     x11, x11
    stp     x6, x2, [x0, #0]
    stp     x3, x4, [x0, #16]
    stp     x5, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    stp     x10, x11, [x0, #64]
    mov     x0, #MAKO_OK
    ret
FN_END mako_safedb_encode_kv80

/* u64 mako_safedb_decode_kv80(const u8 in[80], SafeDbEntry *out) -> MAKO_OK (0).
 * Decodes canonical 80B KV record into SafeDbEntry. Load-all-then-store-all, alias-safe. */
FN_BEGIN mako_safedb_decode_kv80
    ldp     x6, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ldp     x5, x7, [x0, #32]
    ldp     x8, x9, [x0, #48]
    ldp     x10, x11, [x0, #64]
    rev     x6, x6
    rev     x11, x11
    stp     x2, x3, [x1, #0]
    stp     x4, x5, [x1, #16]
    stp     x6, x7, [x1, #32]
    stp     x8, x9, [x1, #48]
    stp     x10, x11, [x1, #64]
    mov     x0, #MAKO_OK
    ret
FN_END mako_safedb_decode_kv80

/* i64 mako_safedb_serialize(const SafeDb *db, u8 *out, u64 cap) -> bytes_written or <0.
 * Writes 24B header ("MAKOSDB1" | ver=1 BE | count BE) + count*80B KV records. */
FN_BEGIN mako_safedb_serialize
    ldr     x3, [x0, #SDB_COUNT]
    cmp     x3, #MAKO_SAFEDB_CAP
    b.hi    .Lsdser_inv_fast
    lsl     x4, x3, #6
    add     x4, x4, x3, lsl #4              /* count * 80 */
    add     x4, x4, #MAKO_SDB_HDR_SIZE      /* total = 24 + count * 80 */
    cmp     x2, x4
    b.lo    .Lsdser_bnd_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    add     x19, x0, #SDB_ENTRIES           /* src entry ptr */
    add     x20, x1, #MAKO_SDB_HDR_SIZE     /* dst record ptr */
    mov     x21, x3                         /* count */
    mov     x22, x4                         /* total */
    mov     x23, #0                         /* i = 0 */
    /* Write header: ASCII "MAKOSDB1" (LE u64 0x314244534F4B414D), ver=1 BE, count BE. */
    movz    x5, #0x414D
    movk    x5, #0x4F4B, lsl #16
    movk    x5, #0x4453, lsl #32
    movk    x5, #0x3142, lsl #48
    mov     x6, #MAKO_SDB_FORMAT_VER
    rev     x6, x6
    rev     x7, x21
    stp     x5, x6, [x1, #0]
    str     x7, [x1, #16]
.Lsdser_loop:
    cmp     x23, x21
    b.hs    .Lsdser_done
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_safedb_encode_kv80)
    add     x19, x19, #SDBE_SIZE
    add     x20, x20, #MAKO_SDB_KV80_SIZE
    add     x23, x23, #1
    b       .Lsdser_loop
.Lsdser_done:
    mov     x0, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lsdser_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsdser_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_safedb_serialize

/* i64 mako_safedb_deserialize(SafeDb *db, const u8 *in, u64 len) -> MAKO_OK or <0.
 * Validates header, exact byte length, and strictly ascending l1_number keys (fail-closed). */
FN_BEGIN mako_safedb_deserialize
    cmp     x2, #MAKO_SDB_HDR_SIZE
    b.lo    .Lsddes_bnd_fast
    ldp     x3, x4, [x1, #0]
    ldr     x5, [x1, #16]
    movz    x6, #0x414D
    movk    x6, #0x4F4B, lsl #16
    movk    x6, #0x4453, lsl #32
    movk    x6, #0x3142, lsl #48
    cmp     x3, x6
    b.ne    .Lsddes_inv_fast
    rev     x4, x4
    cmp     x4, #MAKO_SDB_FORMAT_VER
    b.ne    .Lsddes_inv_fast
    rev     x5, x5                          /* count */
    cmp     x5, #MAKO_SAFEDB_CAP
    b.hi    .Lsddes_inv_fast
    lsl     x6, x5, #6
    add     x6, x6, x5, lsl #4
    add     x6, x6, #MAKO_SDB_HDR_SIZE
    cmp     x2, x6
    b.ne    .Lsddes_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* db */
    add     x20, x0, #SDB_ENTRIES           /* dst entry ptr */
    add     x21, x1, #MAKO_SDB_HDR_SIZE     /* src record ptr */
    mov     x22, x5                         /* count */
    mov     x23, #0                         /* i = 0 */
    mov     x24, #0                         /* prev_l1 */
.Lsddes_loop:
    cmp     x23, x22
    b.hs    .Lsddes_ok
    ldr     x25, [x21, #0]
    rev     x25, x25                        /* curr_l1 */
    cbz     x23, .Lsddes_dec
    cmp     x25, x24
    b.ls    .Lsddes_fail
.Lsddes_dec:
    mov     x24, x25
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_safedb_decode_kv80)
    add     x21, x21, #MAKO_SDB_KV80_SIZE
    add     x20, x20, #SDBE_SIZE
    add     x23, x23, #1
    b       .Lsddes_loop
.Lsddes_ok:
    mov     x3, x19
    mov     x4, x22
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x4, xzr, [x3, #SDB_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lsddes_fail:
    mov     x3, x19
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     xzr, xzr, [x3, #SDB_COUNT]
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsddes_bnd_fast:
    stp     xzr, xzr, [x0, #SDB_COUNT]
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lsddes_inv_fast:
    stp     xzr, xzr, [x0, #SDB_COUNT]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_safedb_deserialize

/* i64 mako_safedb_bsearch(const SafeDb *db, u64 l1_num, Epoch *out_l1, Epoch *out_safe)
 *   -> MAKO_OK or MAKO_ERR_NOT_FOUND (-13).
 * O(log N) binary search for greatest index with entries[idx].l1.number <= l1_num. */
FN_BEGIN mako_safedb_bsearch
    ldr     x4, [x0, #SDB_COUNT]
    cbz     x4, .Lsdb_nf_fast
    cmp     x4, #MAKO_SAFEDB_CAP
    b.hi    .Lsdb_nf_fast
    add     x5, x0, #SDB_ENTRIES
    mov     x6, #0                          /* lo = 0 */
    mov     x7, x4                          /* hi = count */
.Lsdb_loop:
    cmp     x6, x7
    b.hs    .Lsdb_done
    sub     x8, x7, x6                      /* hi - lo >= 1 */
    add     x8, x6, x8, lsr #1              /* mid = lo + ((hi - lo) >> 1) */
    lsl     x9, x8, #6
    add     x9, x9, x8, lsl #4              /* mid * 80 */
    add     x9, x5, x9
    ldr     x10, [x9, #(SDBE_L1_EPOCH + EPOCH_NUMBER)]
    cmp     x10, x1
    b.hi    .Lsdb_left
    add     x6, x8, #1                      /* lo = mid + 1 */
    b       .Lsdb_loop
.Lsdb_left:
    mov     x7, x8                          /* hi = mid */
    b       .Lsdb_loop
.Lsdb_done:
    cbz     x6, .Lsdb_nf_fast
    sub     x8, x6, #1                      /* best = lo - 1 < count */
    lsl     x9, x8, #6
    add     x9, x9, x8, lsl #4
    add     x9, x5, x9
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3                         /* out_safe */
    mov     x20, x9                         /* entry ptr */
    mov     x0, x2                          /* out_l1 */
    mov     x1, x9
    bl      SYM(mako_batch_copy40)
    mov     x0, x19
    add     x1, x20, #SDBE_SAFE_EPOCH
    bl      SYM(mako_batch_copy40)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_OK
    ret
.Lsdb_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_safedb_bsearch

/* u64 mako_safedb_shift_right(SafeDb *db, u64 pos, u64 count) -> MAKO_OK or MAKO_ERR_INVALID.
 * Shifts entries[pos..count) right by one slot to entries[pos+1..count+1). */
FN_BEGIN mako_safedb_shift_right
    cmp     x2, #MAKO_SAFEDB_CAP
    b.hs    .Lsdsr_inv_fast
    cmp     x1, x2
    b.hi    .Lsdsr_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    add     x19, x0, #SDB_ENTRIES
    mov     x20, x1                         /* pos */
    mov     x21, x2                         /* j = count */
.Lsdsr_loop:
    cmp     x21, x20
    b.ls    .Lsdsr_ok
    lsl     x4, x21, #6
    add     x4, x4, x21, lsl #4
    add     x0, x19, x4                     /* &entries[j] */
    sub     x1, x0, #SDBE_SIZE              /* &entries[j - 1] */
    bl      SYM(mako_binfo_copy80)
    sub     x21, x21, #1
    b       .Lsdsr_loop
.Lsdsr_ok:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_OK
    ret
.Lsdsr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_safedb_shift_right

/* i64 mako_safedb_upsert_sorted(SafeDb *db, const Epoch *l1, const Epoch *safe) -> 0 or <0.
 * Maintains strictly ascending l1.number keys; overwrites on equal key or inserts in order. */
FN_BEGIN mako_safedb_upsert_sorted
    ldr     x3, [x0, #SDB_COUNT]
    cmp     x3, #MAKO_SAFEDB_CAP
    b.hi    .Lsdus_inv_fast
    ldr     x4, [x1, #EPOCH_NUMBER]
    add     x5, x0, #SDB_ENTRIES
    mov     x6, #0                          /* pos = 0 */
.Lsdus_scan:
    cmp     x6, x3
    b.hs    .Lsdus_insert
    lsl     x7, x6, #6
    add     x7, x7, x6, lsl #4
    add     x7, x5, x7
    ldr     x8, [x7, #(SDBE_L1_EPOCH + EPOCH_NUMBER)]
    cmp     x8, x4
    b.eq    .Lsdus_replace
    b.hi    .Lsdus_insert
    add     x6, x6, #1
    b       .Lsdus_scan
.Lsdus_insert:
    cmp     x3, #MAKO_SAFEDB_CAP
    b.hs    .Lsdus_full_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* l1 */
    mov     x21, x2                         /* safe */
    mov     x22, x6                         /* pos */
    add     x23, x3, #1                     /* new_count */
    mov     x1, x6
    mov     x2, x3
    bl      SYM(mako_safedb_shift_right)
    b       .Lsdus_write
.Lsdus_replace:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* l1 */
    mov     x21, x2                         /* safe */
    mov     x22, x6                         /* pos */
    mov     x23, x3                         /* new_count = count */
.Lsdus_write:
    lsl     x4, x22, #6
    add     x4, x4, x22, lsl #4
    add     x24, x19, #SDB_ENTRIES
    add     x24, x24, x4
    mov     x0, x24
    mov     x1, x20
    bl      SYM(mako_batch_copy40)
    add     x0, x24, #SDBE_SAFE_EPOCH
    mov     x1, x21
    bl      SYM(mako_batch_copy40)
    mov     x3, x19
    mov     x4, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x3, #SDB_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lsdus_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lsdus_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_safedb_upsert_sorted

/* i64 mako_safedb_reset(SafeDb *db, const L2BlockInfo *reset_safe) -> deleted_count or -1.
 * Exact base-ref SafeDB::safe_head_reset: truncates from first entry with
 * (l1 >= reset_origin && l2 >= reset_l2) and re-anchors at reset_safe.l1_origin. */
FN_BEGIN mako_safedb_reset
    ldr     x2, [x0, #SDB_COUNT]
    cmp     x2, #MAKO_SAFEDB_CAP
    b.hi    .Lsdrst_inv_fast
    ldr     x3, [x1, #L2BINFO_L1_NUMBER]    /* reset_origin */
    ldr     x4, [x1, #L2BINFO_NUMBER]       /* reset_l2 */
    add     x5, x0, #SDB_ENTRIES
    mov     x6, #0                          /* fk = 0 */
.Lsdrst_scan:
    cmp     x6, x2
    b.hs    .Lsdrst_noop
    lsl     x7, x6, #6
    add     x7, x7, x6, lsl #4
    add     x7, x5, x7
    ldr     x8, [x7, #(SDBE_L1_EPOCH + EPOCH_NUMBER)]
    cmp     x8, x3
    b.lo    .Lsdrst_next
    ldr     x9, [x7, #(SDBE_SAFE_EPOCH + EPOCH_NUMBER)]
    cmp     x9, x4
    b.hs    .Lsdrst_found
.Lsdrst_next:
    add     x6, x6, #1
    b       .Lsdrst_scan
.Lsdrst_noop:
    mov     x0, #0
    ret
.Lsdrst_found:
    /* Truncate [fk..count) and re-anchor at reset_safe.l1_origin (fk < count <= CAP). */
    sub     x7, x2, x6                      /* deleted >= 1 */
    str     x6, [x0, #SDB_COUNT]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* safe_ep[40] at [sp, #48..88] */
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* reset_safe */
    mov     x21, x7                         /* deleted */
    add     x0, sp, #48
    bl      SYM(mako_binfo_to_epoch)
    mov     x0, x19
    add     x1, x20, #L2BINFO_L1_HASH       /* Epoch { l1_hash, l1_number } in-place */
    add     x2, sp, #48                     /* safe_ep */
    bl      SYM(mako_safedb_upsert_sorted)
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lsdrst_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_safedb_reset

/* i64 mako_safedb_prune_before(SafeDb *db, u64 min_l1_num) -> pruned_count or -1.
 * Drops redundant historical entries before min_l1_num while preserving the anchor entry
 * covering all queries >= min_l1_num. */
FN_BEGIN mako_safedb_prune_before
    ldr     x2, [x0, #SDB_COUNT]
    cmp     x2, #MAKO_SAFEDB_CAP
    b.hi    .Lsdpr_inv_fast
    add     x3, x0, #SDB_ENTRIES
    mov     x4, #0                          /* k = count of entries with l1 <= min_l1_num */
.Lsdpr_scan:
    cmp     x4, x2
    b.hs    .Lsdpr_scan_done
    lsl     x5, x4, #6
    add     x5, x5, x4, lsl #4
    add     x5, x3, x5
    ldr     x6, [x5, #(SDBE_L1_EPOCH + EPOCH_NUMBER)]
    cmp     x6, x1
    b.hi    .Lsdpr_scan_done
    add     x4, x4, #1
    b       .Lsdpr_scan
.Lsdpr_scan_done:
    cmp     x4, #1
    b.ls    .Lsdpr_zero
    sub     x5, x4, #1                      /* drop = k - 1 >= 1 */
    sub     x6, x2, x5                      /* rem = count - drop >= 1 */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* db */
    add     x20, x0, #SDB_ENTRIES           /* dst = &entries[0] */
    lsl     x7, x5, #6
    add     x7, x7, x5, lsl #4
    add     x21, x20, x7                    /* src = &entries[drop] */
    mov     x22, x6                         /* rem */
    mov     x23, x5                         /* drop */
    mov     x24, #0                         /* i = 0 */
.Lsdpr_shift:
    cmp     x24, x22
    b.hs    .Lsdpr_done
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_binfo_copy80)
    add     x20, x20, #SDBE_SIZE
    add     x21, x21, #SDBE_SIZE
    add     x24, x24, #1
    b       .Lsdpr_shift
.Lsdpr_done:
    mov     x3, x19
    mov     x4, x22                         /* rem */
    mov     x0, x23                         /* drop */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x3, #SDB_COUNT]
    ret
.Lsdpr_zero:
    mov     x0, #0
    ret
.Lsdpr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_safedb_prune_before

/* ============================================================================================
 * Part 2: L1Watcher head/safe/finalized tracker with 32-block canonical reorg window
 * ============================================================================================ */

/* u64 mako_l1w_init(L1Watcher *w, u64 verifier_confs) -> MAKO_OK (0).
 * Resets flags/counters/window and sets initial log-retry backoff (50 ms). */
FN_BEGIN mako_l1w_init
    movz    x2, #(MAKO_L1W_INIT_BACKOFF_NS & 0xFFFF)
    movk    x2, #((MAKO_L1W_INIT_BACKOFF_NS >> 16) & 0xFFFF), lsl #16
    stp     xzr, x1, [x0, #L1W_FLAGS]       /* flags=0, verifier_confs=x1 */
    stp     xzr, xzr, [x0, #L1W_HEAD_NUM]   /* head_num=0, reorg_count=0 */
    stp     xzr, xzr, [x0, #L1W_HEAD_UPDATES] /* head_updates=0, hist_count=0 */
    stp     x2, xzr, [x0, #L1W_BACKOFF_NS]  /* backoff_ns=50ms, retry_attempts=0 */
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1w_init

/* u64 mako_l1w_hash_eq(const BlockInfo *a, const BlockInfo *b) -> 1 if a.hash == b.hash else 0. */
FN_BEGIN mako_l1w_hash_eq
    ldp     x2, x3, [x0, #BINFO_HASH]
    ldp     x4, x5, [x1, #BINFO_HASH]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #(BINFO_HASH + 16)]
    ldp     x4, x5, [x1, #(BINFO_HASH + 16)]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_l1w_hash_eq

/* i64 mako_l1w_hist_push(L1Watcher *w, const BlockInfo *blk) -> MAKO_OK or MAKO_ERR_INVALID.
 * Appends blk to canonical 32-slot sliding history window (evicts oldest on full). */
FN_BEGIN mako_l1w_hist_push
    ldr     x2, [x0, #L1W_HIST_COUNT]
    cmp     x2, #MAKO_L1W_HIST_CAP
    b.hi    .Ll1hp_inv_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* blk */
    mov     x21, x2                         /* cnt */
    cmp     x21, #MAKO_L1W_HIST_CAP
    b.lo    .Ll1hp_append
    add     x22, x19, #L1W_HIST             /* dst = &hist[0] */
    mov     x23, #0                         /* i = 0..30 */
.Ll1hp_shift:
    cmp     x23, #(MAKO_L1W_HIST_CAP - 1)
    b.hs    .Ll1hp_write_last
    mov     x0, x22
    add     x1, x22, #BINFO_SIZE
    bl      SYM(mako_binfo_copy80)
    add     x22, x22, #BINFO_SIZE
    add     x23, x23, #1
    b       .Ll1hp_shift
.Ll1hp_write_last:
    mov     x0, x22                         /* &hist[31] */
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    b       .Ll1hp_ok
.Ll1hp_append:
    lsl     x4, x21, #6
    add     x4, x4, x21, lsl #4
    add     x0, x19, #L1W_HIST
    add     x0, x0, x4
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    add     x21, x21, #1
.Ll1hp_ok:
    mov     x3, x19
    mov     x4, x21
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x3, #L1W_HIST_COUNT]
    mov     x0, #MAKO_OK
    ret
.Ll1hp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1w_hist_push

/* i64 mako_l1w_hist_rewind(L1Watcher *w, const BlockInfo *blk) -> MAKO_OK or MAKO_ERR_INVALID.
 * Preserves parent-linked prefix matching blk.parent_hash (or resets to empty) and pushes blk. */
FN_BEGIN mako_l1w_hist_rewind
    ldr     x2, [x0, #L1W_HIST_COUNT]
    cmp     x2, #MAKO_L1W_HIST_CAP
    b.hi    .Ll1hr_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* blk */
    mov     x21, x2                         /* i = hist_count */
    add     x22, x0, #L1W_HIST
.Ll1hr_loop:
    cbz     x21, .Ll1hr_push
    sub     x4, x21, #1
    lsl     x5, x4, #6
    add     x5, x5, x4, lsl #4
    add     x0, x22, x5                     /* &hist[i - 1] */
    mov     x1, x20
    bl      SYM(mako_binfo_is_parent_of)
    cbnz    x0, .Ll1hr_push
    sub     x21, x21, #1
    b       .Ll1hr_loop
.Ll1hr_push:
    str     x21, [x19, #L1W_HIST_COUNT]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_hist_push)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ll1hr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1w_hist_rewind

/* i64 mako_l1w_on_head(L1Watcher *w, const BlockInfo *blk)
 *   -> MAKO_L1W_DUP (0), MAKO_L1W_ADVANCED (1), MAKO_L1W_REORG (2), or MAKO_ERR_INVALID (-1).
 * Tracks L1 head, deduplicates identical polls, detects rollback/fork/parent-mismatch reorgs. */
FN_BEGIN mako_l1w_on_head
    ldr     x2, [x0, #L1W_HIST_COUNT]
    cmp     x2, #MAKO_L1W_HIST_CAP
    b.hi    .Ll1oh_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* blk */
    ldr     x21, [x19, #L1W_FLAGS]
    tbz     x21, #0, .Ll1oh_first
    ldr     x4, [x19, #(L1W_HEAD_L1 + BINFO_NUMBER)]
    ldr     x5, [x20, #BINFO_NUMBER]
    cmp     x5, x4
    b.lo    .Ll1oh_reorg
    b.eq    .Ll1oh_same_num
    cmn     x4, #1
    b.eq    .Ll1oh_adv
    add     x6, x4, #1
    cmp     x5, x6
    b.hi    .Ll1oh_adv
    add     x0, x19, #L1W_HEAD_L1
    mov     x1, x20
    bl      SYM(mako_binfo_is_parent_of)
    cbnz    x0, .Ll1oh_adv
    b       .Ll1oh_reorg
.Ll1oh_same_num:
    add     x0, x19, #L1W_HEAD_L1
    mov     x1, x20
    bl      SYM(mako_l1w_hash_eq)
    cbz     x0, .Ll1oh_reorg
    mov     x0, #MAKO_L1W_DUP
    b       .Ll1oh_ret
.Ll1oh_first:
    orr     x21, x21, #MAKO_L1W_HAS_HEAD
    str     x21, [x19, #L1W_FLAGS]
.Ll1oh_adv:
    mov     x22, #MAKO_L1W_ADVANCED
    b       .Ll1oh_commit
.Ll1oh_reorg:
    mov     x22, #MAKO_L1W_REORG
    ldr     x4, [x19, #L1W_REORG_COUNT]
    add     x4, x4, #1
    str     x4, [x19, #L1W_REORG_COUNT]
.Ll1oh_commit:
    add     x0, x19, #L1W_HEAD_L1
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    ldr     x4, [x20, #BINFO_NUMBER]
    str     x4, [x19, #L1W_HEAD_NUM]
    ldr     x5, [x19, #L1W_HEAD_UPDATES]
    add     x5, x5, #1
    str     x5, [x19, #L1W_HEAD_UPDATES]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_hist_rewind)
    mov     x0, x22
.Ll1oh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ll1oh_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1w_on_head

/* i64 mako_l1w_on_safe(L1Watcher *w, const BlockInfo *blk)
 *   -> MAKO_L1W_DUP (0), MAKO_L1W_ADVANCED (1), or MAKO_L1W_REORG (2). */
FN_BEGIN mako_l1w_on_safe
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x19, #L1W_FLAGS]
    tbz     x21, #1, .Ll1os_first
    ldr     x4, [x19, #(L1W_SAFE_L1 + BINFO_NUMBER)]
    ldr     x5, [x20, #BINFO_NUMBER]
    cmp     x5, x4
    b.lo    .Ll1os_reorg
    b.hi    .Ll1os_adv
    add     x0, x19, #L1W_SAFE_L1
    mov     x1, x20
    bl      SYM(mako_l1w_hash_eq)
    cbz     x0, .Ll1os_reorg
    mov     x0, #MAKO_L1W_DUP
    b       .Ll1os_ret
.Ll1os_first:
    orr     x21, x21, #MAKO_L1W_HAS_SAFE
    str     x21, [x19, #L1W_FLAGS]
.Ll1os_adv:
    mov     x22, #MAKO_L1W_ADVANCED
    b       .Ll1os_copy
.Ll1os_reorg:
    mov     x22, #MAKO_L1W_REORG
.Ll1os_copy:
    add     x0, x19, #L1W_SAFE_L1
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x0, x22
.Ll1os_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1w_on_safe

/* i64 mako_l1w_on_finalized(L1Watcher *w, const BlockInfo *blk)
 *   -> MAKO_L1W_DUP (0), MAKO_L1W_ADVANCED (1), or MAKO_ERR_INVALID (-1) on regression/fork. */
FN_BEGIN mako_l1w_on_finalized
    ldr     x2, [x0, #L1W_FLAGS]
    tbz     x2, #2, .Ll1of_apply
    ldr     x3, [x0, #(L1W_FINALIZED_L1 + BINFO_NUMBER)]
    ldr     x4, [x1, #BINFO_NUMBER]
    cmp     x4, x3
    b.lo    .Ll1of_inv_fast
    b.hi    .Ll1of_apply
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #L1W_FINALIZED_L1
    bl      SYM(mako_l1w_hash_eq)
    ldp     x29, x30, [sp], #16
    cbz     x0, .Ll1of_inv_fast
    mov     x0, #MAKO_L1W_DUP
    ret
.Ll1of_apply:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    orr     x20, x2, #MAKO_L1W_HAS_FIN
    add     x0, x19, #L1W_FINALIZED_L1
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x4, [x3, #L1W_FLAGS]
    mov     x0, #MAKO_L1W_ADVANCED
    ret
.Ll1of_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1w_on_finalized

/* u64 mako_l1w_set_current(L1Watcher *w, const BlockInfo *blk) -> MAKO_OK (0). */
FN_BEGIN mako_l1w_set_current
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ldr     x20, [x0, #L1W_FLAGS]
    orr     x20, x20, #MAKO_L1W_HAS_CUR
    add     x0, x19, #L1W_CURRENT_L1
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x4, [x3, #L1W_FLAGS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1w_set_current

/* i64 mako_l1w_derivation_head(const L1Watcher *w, BlockInfo *out)
 *   -> MAKO_OK (0), MAKO_ERR_NOT_FOUND (-13), or MAKO_ERR_INVALID (-1).
 * Returns head_l1 if verifier_confs == 0 or head < confs, else hist[head - confs]. */
FN_BEGIN mako_l1w_derivation_head
    ldr     x2, [x0, #L1W_FLAGS]
    tbz     x2, #0, .Ll1dh_nf_fast
    ldr     x3, [x0, #L1W_VERIFIER_CONFS]
    ldr     x4, [x0, #(L1W_HEAD_L1 + BINFO_NUMBER)]
    cbz     x3, .Ll1dh_use_head
    cmp     x4, x3
    b.lo    .Ll1dh_use_head
    ldr     x5, [x0, #L1W_HIST_COUNT]
    cmp     x5, #MAKO_L1W_HIST_CAP
    b.hi    .Ll1dh_inv_fast
    cmp     x3, x5
    b.hs    .Ll1dh_nf_fast
    sub     x6, x5, #1
    sub     x6, x6, x3                      /* idx = hist_count - 1 - confs < hist_count */
    lsl     x7, x6, #6
    add     x7, x7, x6, lsl #4
    add     x8, x0, #L1W_HIST
    add     x8, x8, x7                      /* &hist[idx] */
    sub     x9, x4, x3                      /* target = head - confs */
    ldr     x10, [x8, #BINFO_NUMBER]
    cmp     x10, x9
    b.ne    .Ll1dh_nf_fast
    b       .Ll1dh_copy
.Ll1dh_use_head:
    add     x8, x0, #L1W_HEAD_L1
.Ll1dh_copy:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x1
    mov     x1, x8
    bl      SYM(mako_binfo_copy80)
    ldp     x29, x30, [sp], #16
    mov     x0, #MAKO_OK
    ret
.Ll1dh_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Ll1dh_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1w_derivation_head

/* u64 mako_l1w_sync_to_status(const L1Watcher *w, SyncStatus *st) -> MAKO_OK (0).
 * Mirrors L1WatcherQueryExecutor::l1_state (sets current_l1_finalized = finalized_l1). */
FN_BEGIN mako_l1w_sync_to_status
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* st */
    ldr     x21, [x19, #L1W_FLAGS]
    tbz     x21, #3, .Ll1st_head
    add     x0, x20, #SYNC_CURRENT_L1
    add     x1, x19, #L1W_CURRENT_L1
    bl      SYM(mako_binfo_copy80)
.Ll1st_head:
    tbz     x21, #0, .Ll1st_safe
    add     x0, x20, #SYNC_HEAD_L1
    add     x1, x19, #L1W_HEAD_L1
    bl      SYM(mako_binfo_copy80)
.Ll1st_safe:
    tbz     x21, #1, .Ll1st_fin
    add     x0, x20, #SYNC_SAFE_L1
    add     x1, x19, #L1W_SAFE_L1
    bl      SYM(mako_binfo_copy80)
.Ll1st_fin:
    tbz     x21, #2, .Ll1st_done
    add     x0, x20, #SYNC_FINALIZED_L1
    add     x1, x19, #L1W_FINALIZED_L1
    bl      SYM(mako_binfo_copy80)
    add     x0, x20, #SYNC_CURRENT_L1_FIN
    add     x1, x19, #L1W_FINALIZED_L1
    bl      SYM(mako_binfo_copy80)
.Ll1st_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1w_sync_to_status

/* u64 mako_l1w_backoff_next(L1Watcher *w, u64 max_backoff_ns) -> wait_ns.
 * Matches base-ref LogRetrier: returns current backoff, increments attempts, saturating 2x cap. */
FN_BEGIN mako_l1w_backoff_next
    ldp     x2, x3, [x0, #L1W_BACKOFF_NS]   /* cur_backoff, attempts */
    add     x3, x3, #1
    adds    x4, x2, x2                      /* doubled */
    csel    x4, x1, x4, cs                  /* saturate on carry to max_backoff_ns */
    cmp     x4, x1
    csel    x4, x1, x4, hi                  /* min(doubled, max_backoff_ns) */
    stp     x4, x3, [x0, #L1W_BACKOFF_NS]
    mov     x0, x2
    ret
FN_END mako_l1w_backoff_next

/* u64 mako_l1w_backoff_reset(L1Watcher *w, u64 init_backoff_ns) -> MAKO_OK (0). */
FN_BEGIN mako_l1w_backoff_reset
    stp     x1, xzr, [x0, #L1W_BACKOFF_NS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1w_backoff_reset

/* ============================================================================================
 * Part 3: admin_postUnsafePayload JSON-RPC 2.0 wire parser & ConsensusNode handler
 * ============================================================================================ */

/* i64 mako_oprpc_parse_hex_u64_quoted(const u8 *tok, u64 len, u64 *out) -> MAKO_OK or <0.
 * Strict parser for quoted Ethereum hex QUANTITY ("0x" + 1..16 hex digits). */
FN_BEGIN mako_oprpc_parse_hex_u64_quoted
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_eng_check_quoted)
    cbnz    x0, .Lphu_inv
    add     x0, x19, #1
    sub     x1, x20, #2
    mov     x2, x21
    bl      SYM(mako_oprpc_parse_hex_u64)
    b       .Lphu_ret
.Lphu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lphu_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_oprpc_parse_hex_u64_quoted

/* i64 mako_oprpc_parse_exec_payload_core(const u8 *buf, u64 ep_off, u64 buf_len,
 *                                        AdminUnsafePayload *out) -> MAKO_OK or -1.
 * Parses required blockHash, parentHash, blockNumber, timestamp from executionPayload object. */
FN_BEGIN mako_oprpc_parse_exec_payload_core
    cmp     x1, x2
    b.hi    .Lpepc_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vo=[sp,#64], vl=[sp,#72] */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* ep_off */
    mov     x21, x2                         /* buf_len */
    mov     x22, x3                         /* out */
    /* 1. blockHash */
    ADR_PAGE(x3, SYM(mako_sdb_k_block_hash))
    ADD_PAGEOFF(x3, SYM(mako_sdb_k_block_hash))
    mov     x4, #9
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpepc_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #AUP_BLK_HASH
    bl      SYM(mako_eng_parse_b256_quoted)
    cbnz    x0, .Lpepc_inv
    /* 2. parentHash */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_sdb_k_parent_hash))
    ADD_PAGEOFF(x3, SYM(mako_sdb_k_parent_hash))
    mov     x4, #10
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpepc_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #AUP_PARENT_HASH
    bl      SYM(mako_eng_parse_b256_quoted)
    cbnz    x0, .Lpepc_inv
    /* 3. blockNumber */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_sdb_k_block_num))
    ADD_PAGEOFF(x3, SYM(mako_sdb_k_block_num))
    mov     x4, #11
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpepc_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #AUP_BLK_NUMBER
    bl      SYM(mako_oprpc_parse_hex_u64_quoted)
    cbnz    x0, .Lpepc_inv
    /* 4. timestamp */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_sdb_k_timestamp))
    ADD_PAGEOFF(x3, SYM(mako_sdb_k_timestamp))
    mov     x4, #9
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpepc_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #AUP_TIMESTAMP
    bl      SYM(mako_oprpc_parse_hex_u64_quoted)
    cbnz    x0, .Lpepc_inv
    mov     x0, #MAKO_OK
    b       .Lpepc_ret
.Lpepc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpepc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpepc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_parse_exec_payload_core

/* i64 mako_oprpc_parse_unsafe_envelope(const u8 *buf, u64 env_off, u64 buf_len,
 *                                      AdminUnsafePayload *out) -> MAKO_OK or -1.
 * Parses JSON BaseExecutionPayloadEnvelope: required executionPayload + optional beacon root. */
FN_BEGIN mako_oprpc_parse_unsafe_envelope
    cmp     x1, x2
    b.hi    .Lpue_inv_fast
    stp     xzr, xzr, [x3, #64]
    stp     xzr, xzr, [x3, #80]
    stp     xzr, xzr, [x3, #96]
    stp     xzr, xzr, [x3, #112]
    stp     xzr, xzr, [x3, #128]
    stp     xzr, xzr, [x3, #144]
    str     xzr, [x3, #160]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vo=[sp,#64], vl=[sp,#72] */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* env_off */
    mov     x21, x2                         /* buf_len */
    mov     x22, x3                         /* out */
    ADR_PAGE(x3, SYM(mako_sdb_k_exec_payload))
    ADD_PAGEOFF(x3, SYM(mako_sdb_k_exec_payload))
    mov     x4, #16
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpue_inv
    ldp     x23, x24, [sp, #64]             /* ep_off, ep_len */
    stp     x23, x24, [x22, #AUP_PAYLOAD_OFF]
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_oprpc_parse_exec_payload_core)
    cbnz    x0, .Lpue_inv
    /* Optional parentBeaconBlockRoot (absent or null -> has_beacon = 0). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_sdb_k_beacon_root))
    ADD_PAGEOFF(x3, SYM(mako_sdb_k_beacon_root))
    mov     x4, #21
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13                         /* MAKO_ERR_NOT_FOUND -> absent */
    b.eq    .Lpue_ok
    cbnz    x0, .Lpue_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpue_ok
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #AUP_BEACON_ROOT
    bl      SYM(mako_eng_parse_b256_quoted)
    cbnz    x0, .Lpue_inv
    mov     x4, #1
    str     x4, [x22, #AUP_HAS_BEACON]
.Lpue_ok:
    mov     x0, #MAKO_OK
    b       .Lpue_ret
.Lpue_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpue_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpue_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_parse_unsafe_envelope

/* i64 mako_oprpc_apply_unsafe_payload(ConsensusNode *node, const AdminUnsafePayload *aup)
 *   -> MAKO_OK (0) or MAKO_OPRPC_ERR_SERVER (-32000).
 * Deduplicates via SeenCache (idempotent on dup) and promotes EngineDriver unsafe head. */
FN_BEGIN mako_oprpc_apply_unsafe_payload
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* l2blk[128] at [sp, #48..176] */
    mov     x19, x0                         /* node */
    mov     x20, x1                         /* aup */
    /* Assemble L2BlockInfo: hash/parent/num/ts from aup; L1 origin + seq+1 from unsafe tip. */
    ldp     x4, x5, [x20, #AUP_BLK_HASH]
    ldp     x6, x7, [x20, #(AUP_BLK_HASH + 16)]
    stp     x4, x5, [sp, #(48 + L2BINFO_HASH)]
    stp     x6, x7, [sp, #(48 + L2BINFO_HASH + 16)]
    ldp     x4, x5, [x20, #AUP_PARENT_HASH]
    ldp     x6, x7, [x20, #(AUP_PARENT_HASH + 16)]
    stp     x4, x5, [sp, #(48 + L2BINFO_PARENT_HASH)]
    stp     x6, x7, [sp, #(48 + L2BINFO_PARENT_HASH + 16)]
    ldp     x4, x5, [x20, #AUP_BLK_NUMBER]  /* num, ts */
    stp     x4, x5, [sp, #(48 + L2BINFO_NUMBER)]
    add     x8, x19, #(CNODE_ENG + ENG_UNSAFE_HEAD)
    ldp     x4, x5, [x8, #L2BINFO_L1_HASH]
    ldp     x6, x7, [x8, #(L2BINFO_L1_HASH + 16)]
    stp     x4, x5, [sp, #(48 + L2BINFO_L1_HASH)]
    stp     x6, x7, [sp, #(48 + L2BINFO_L1_HASH + 16)]
    ldp     x4, x5, [x8, #L2BINFO_L1_NUMBER] /* l1_num, seq_num */
    add     x5, x5, #1
    stp     x4, x5, [sp, #(48 + L2BINFO_L1_NUMBER)]
    /* SeenCache dedup / max-5-per-height check. */
    add     x0, x19, #CNODE_SEEN
    ldr     x1, [x20, #AUP_BLK_NUMBER]
    add     x2, x20, #AUP_BLK_HASH
    bl      SYM(mako_p2p_seen_check_and_insert)
    cmn     x0, #1                          /* duplicate -> idempotent OK */
    b.eq    .Laup_ok
    tbnz    x0, #63, .Laup_srv
    add     x0, x19, #CNODE_ENG
    add     x1, sp, #48
    bl      SYM(mako_engine_promote_unsafe)
    tbnz    x0, #63, .Laup_srv
    ldr     x4, [x19, #CNODE_P2P_ACCEPTED]
    add     x4, x4, #1
    str     x4, [x19, #CNODE_P2P_ACCEPTED]
.Laup_ok:
    mov     x0, #MAKO_OK
    b       .Laup_ret
.Laup_srv:
    mov     x0, #MAKO_OPRPC_ERR_SERVER
.Laup_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_oprpc_apply_unsafe_payload

/* i64 mako_oprpc_exec_post_unsafe(const u8 *buf, u64 len, const MakoRpcReq *req,
 *                                 OpRpcExtCtx *ext, MakoJsonWriter *res_w)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), -32005 (isolated), -32601, -32602, or -32000.
 * Matches base-ref AdminRpc::admin_post_unsafe_payload (no sequencer-mode guard). */
FN_BEGIN mako_oprpc_exec_post_unsafe
    ldr     x5, [x3, #OPRPC_EXT_P2P_EN]
    cbz     x5, .Lepu_iso_fast
    ldr     x6, [x3, #OPRPC_EXT_BASE]
    ldr     x7, [x6, #OPRPC_CTX_ADMIN_EN]
    cbz     x7, .Lepu_nometh_fast
    ldr     x8, [x2, #RPC_REQ_FLAGS]
    tbz     x8, #1, .Lepu_invp_fast
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* eo=[sp,#48], el=[sp,#56], aup[168]=[sp,#64..232] */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* len */
    mov     x21, x3                         /* ext */
    mov     x22, x4                         /* res_w */
    ldp     x1, x2, [x2, #RPC_REQ_PARAMS_OFF]
    mov     x3, x20
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_oprpc_extract_first_param)
    cbnz    x0, .Lepu_invp
    ldr     x1, [sp, #48]                   /* eo */
    mov     x0, x19
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_oprpc_parse_unsafe_envelope)
    cbnz    x0, .Lepu_invp
    ldr     x0, [x21, #OPRPC_EXT_NODE]
    cbz     x0, .Lepu_write_null
    add     x1, sp, #64
    bl      SYM(mako_oprpc_apply_unsafe_payload)
    cbnz    x0, .Lepu_ret
.Lepu_write_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_sdb_j_null))
    ADD_PAGEOFF(x1, SYM(mako_sdb_j_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lepu_ret
.Lepu_invp:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lepu_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
.Lepu_iso_fast:
    mov     x0, #MAKO_OPRPC_ERR_ISOLATED_NET
    ret
.Lepu_nometh_fast:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    ret
.Lepu_invp_fast:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    ret
FN_END mako_oprpc_exec_post_unsafe

/* i64 mako_oprpc_handle_request_v2(OpRpcExtCtx *ext, const u8 *req_buf, u64 req_len,
 *                                  u8 *resp_buf, u64 resp_cap, u8 *scratch, u64 scratch_cap)
 *   -> response bytes written (>= 0) or MAKO_ERR_BOUNDS (-4).
 * Full 21-method OP Stack consensus JSON-RPC 2.0 server (adds admin_postUnsafePayload). */
FN_BEGIN mako_oprpc_handle_request_v2
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* req[64]=[sp,#80..144], resp_w[24]=[sp,#144..168], res_w[24]=[sp,#168..192] */
    mov     x19, x0                         /* ext */
    mov     x20, x1                         /* req_buf */
    mov     x21, x2                         /* req_len */
    mov     x22, x3                         /* resp_buf */
    mov     x23, x4                         /* resp_cap */
    mov     x24, x5                         /* scratch */
    mov     x25, x6                         /* scratch_cap */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    add     x3, sp, #80
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lhrv2_fallback
    ldp     x0, x1, [sp, #(80 + RPC_REQ_METHOD_OFF)]
    cmp     x1, #23
    b.ne    .Lhrv2_fallback
    add     x0, x20, x0
    ADR_PAGE(x1, SYM(mako_sdb_m_post_unsafe))
    ADD_PAGEOFF(x1, SYM(mako_sdb_m_post_unsafe))
    mov     x2, #23
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lhrv2_fallback
    /* Matched admin_postUnsafePayload: init writers and execute directly. */
    add     x0, sp, #144
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_init)
    add     x0, sp, #168
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    mov     x3, x19
    add     x4, sp, #168
    bl      SYM(mako_oprpc_exec_post_unsafe)
    cmn     x0, #4
    b.eq    .Lhrv2_ret
    mov     x26, x0                         /* err or 0 */
    ldp     x1, x2, [sp, #(80 + RPC_REQ_ID_OFF)]
    ldr     x4, [sp, #(80 + RPC_REQ_FLAGS)]
    add     x1, x20, x1
    tst     x4, #RPC_FLAG_HAS_ID
    csel    x2, x2, xzr, ne
    add     x0, sp, #144
    cbnz    x26, .Lhrv2_err
    mov     x3, x24
    ldr     x4, [sp, #(168 + JSON_W_LEN)]
    bl      SYM(mako_rpc_write_result)
    b       .Lhrv2_fin
.Lhrv2_err:
    mov     x3, x26
    bl      SYM(mako_rpc_write_error)
.Lhrv2_fin:
    cbnz    x0, .Lhrv2_ret
    ldr     x0, [sp, #(144 + JSON_W_LEN)]
    b       .Lhrv2_ret
.Lhrv2_fallback:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_oprpc_handle_request_ext)
.Lhrv2_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_oprpc_handle_request_v2
