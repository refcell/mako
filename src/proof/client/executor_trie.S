/* Stateless fault-proof TrieDB overlay, Holocene/Jovian EIP-1559 header extra_data codecs,
 * L2ToL1MessagePasser storage root cache/derivation, and header commitment verifier.
 * Parity with public base/base crates/proof/executor. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "client_defs.inc"

.text
.p2align 2

/* i64 mako_exec_decode_holocene_extra(const u8 *extra, u64 extra_len,
 *                                     u64 *out_denom, u64 *out_elast) -> 0 / ERR.
 * Format (9B): [0x00 | denom_be32 (4B) | elast_be32 (4B)]. Rejects denom == 0. */
FN_BEGIN mako_exec_decode_holocene_extra
    cmp     x1, #EXEC_HOLOCENE_LEN
    b.ne    .Ledh_inv
    ldrb    w4, [x0, #0]
    cmp     w4, #EXEC_HOLOCENE_VER
    b.ne    .Ledh_inv
    ldr     x5, [x0, #1]                /* bytes [1..8]: denom_be32 in lo32, elast_be32 in hi32 */
    rev     x6, x5                      /* hi32 = denom_le, lo32 = elast_le */
    lsr     x7, x6, #32                 /* denom (u32 zero-extended) */
    cbz     x7, .Ledh_inv
    and     x8, x6, #0xffffffff         /* elast (u32 zero-extended) */
    str     x7, [x2, #0]
    str     x8, [x3, #0]
    mov     x0, #MAKO_OK
    ret
.Ledh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_decode_holocene_extra

/* i64 mako_exec_decode_jovian_extra(const u8 *extra, u64 extra_len, u64 *out_denom,
 *                                   u64 *out_elast, u64 *out_min_base_fee) -> 0 / ERR.
 * Format (17B): [0x01 | denom_be32 (4B) | elast_be32 (4B) | min_base_fee_be64 (8B)]. */
FN_BEGIN mako_exec_decode_jovian_extra
    cmp     x1, #EXEC_JOVIAN_LEN
    b.ne    .Ledj_inv
    ldrb    w5, [x0, #0]
    cmp     w5, #EXEC_JOVIAN_VER
    b.ne    .Ledj_inv
    ldr     x6, [x0, #1]
    rev     x7, x6
    lsr     x8, x7, #32                 /* denom */
    cbz     x8, .Ledj_inv
    and     x9, x7, #0xffffffff         /* elast */
    ldr     x10, [x0, #9]
    rev     x10, x10                    /* min_base_fee */
    str     x8, [x2, #0]
    str     x9, [x3, #0]
    str     x10, [x4, #0]
    mov     x0, #MAKO_OK
    ret
.Ledj_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_decode_jovian_extra

/* i64 mako_exec_encode_holocene_extra(u8 out[9], const u8 params8[8],
 *                                     u64 def_denom, u64 def_elast) -> 0 / ERR.
 * If params8 == 0, uses (def_denom, def_elast); else uses params8. Rejects denom == 0 or >u32. */
FN_BEGIN mako_exec_encode_holocene_extra
    ldr     x4, [x1, #0]
    cbnz    x4, .Leeh_custom
    /* Default post-Canyon params: validate denom != 0 and both fit in u32. */
    cbz     x2, .Leeh_inv
    lsr     x5, x2, #32
    cbnz    x5, .Leeh_inv
    lsr     x6, x3, #32
    cbnz    x6, .Leeh_inv
    lsl     x7, x2, #32
    orr     x7, x7, x3                  /* hi32=def_denom, lo32=def_elast */
    rev     x4, x7                      /* bytes [0..3]=be32(denom), [4..7]=be32(elast) */
    b       .Leeh_write
.Leeh_custom:
    /* Custom params8: first 4 bytes (lo32 of LE load) encode be32(denom); must be non-zero. */
    and     x5, x4, #0xffffffff
    cbz     x5, .Leeh_inv
.Leeh_write:
    strb    wzr, [x0, #0]
    str     x4, [x0, #1]
    mov     x0, #MAKO_OK
    ret
.Leeh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_encode_holocene_extra

/* i64 mako_exec_encode_jovian_extra(u8 out[17], const u8 params8[8], u64 def_denom,
 *                                   u64 def_elast, u64 min_base_fee) -> 0 / ERR. */
FN_BEGIN mako_exec_encode_jovian_extra
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x4
    bl      SYM(mako_exec_encode_holocene_extra)
    cbnz    x0, .Leej_ret
    mov     w1, #EXEC_JOVIAN_VER
    strb    w1, [x19, #0]
    rev     x2, x20
    str     x2, [x19, #9]
    mov     x0, #MAKO_OK
.Leej_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_exec_encode_jovian_extra

/* i64 mako_triedb_init(MakoTrieDb *db, const u8 state_root[32], const u8 parent_hash[32],
 *                      u64 parent_num, u64 parent_ts, MakoWitnessStore *store,
 *                      MakoTrieStorageRoot *sroots, u64 sroots_cap) -> 0 / ERR. */
FN_BEGIN mako_triedb_init
    cbz     x7, .Ltdi_inv
    cmp     x7, #TDB_MAX_SROOTS
    b.hi    .Ltdi_inv
    ldp     x8, x9, [x1, #0]
    ldp     x10, x11, [x1, #16]
    stp     x8, x9, [x0, #TDB_STATE_ROOT]
    stp     x10, x11, [x0, #TDB_STATE_ROOT + 16]
    ldp     x8, x9, [x2, #0]
    ldp     x10, x11, [x2, #16]
    stp     x8, x9, [x0, #TDB_PARENT_HASH]
    stp     x10, x11, [x0, #TDB_PARENT_HASH + 16]
    stp     x3, x4, [x0, #TDB_PARENT_NUM]
    stp     x5, x6, [x0, #TDB_STORE]
    stp     x7, xzr, [x0, #TDB_SROOTS_CAP]
    stp     xzr, xzr, [x0, #TDB_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ltdi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_triedb_init

/* i64 mako_triedb_find_sroot(const MakoTrieDb *db, const u8 addr[20],
 *                            u8 out_sroot[32]) -> 1 (hit) / 0 (miss). */
FN_BEGIN mako_triedb_find_sroot
    ldr     x3, [x0, #TDB_SROOTS]
    ldr     x4, [x0, #TDB_SROOTS_LEN]
    ldr     x5, [x0, #TDB_SROOTS_CAP]
    cmp     x4, x5
    csel    x4, x5, x4, hi
    ldp     x6, x7, [x1, #0]            /* target addr[0..15] */
    ldr     w8, [x1, #16]               /* target addr[16..19] */
    mov     x9, #0
.Ltdf_loop:
    cmp     x9, x4
    b.hs    .Ltdf_miss
    lsl     x10, x9, #6                 /* TDB_SR_SIZE = 64 */
    add     x10, x3, x10
    ldr     x11, [x10, #TDB_SR_VALID]
    cbz     x11, .Ltdf_next
    ldp     x12, x13, [x10, #TDB_SR_ADDR]
    ldr     w14, [x10, #TDB_SR_ADDR + 16]
    eor     x12, x12, x6
    eor     x13, x13, x7
    eor     x14, x14, x8
    orr     x12, x12, x13
    orr     x12, x12, x14
    cbnz    x12, .Ltdf_next
    ldp     x12, x13, [x10, #TDB_SR_ROOT]
    ldp     x14, x15, [x10, #TDB_SR_ROOT + 16]
    stp     x12, x13, [x2, #0]
    stp     x14, x15, [x2, #16]
    mov     x0, #1
    ret
.Ltdf_next:
    add     x9, x9, #1
    b       .Ltdf_loop
.Ltdf_miss:
    mov     x0, #0
    ret
FN_END mako_triedb_find_sroot

/* i64 mako_triedb_cache_sroot(MakoTrieDb *db, const u8 addr[20],
 *                             const u8 sroot[32]) -> 0 / MAKO_ERR_FULL.
 * Updates existing address entry in-place or appends when len < cap. */
FN_BEGIN mako_triedb_cache_sroot
    ldr     x3, [x0, #TDB_SROOTS]
    ldr     x4, [x0, #TDB_SROOTS_LEN]
    ldr     x5, [x0, #TDB_SROOTS_CAP]
    cmp     x4, x5
    b.hi    .Ltdc_full
    ldp     x6, x7, [x1, #0]
    ldr     w8, [x1, #16]
    mov     x9, #0
.Ltdc_loop:
    cmp     x9, x4
    b.hs    .Ltdc_append
    lsl     x10, x9, #6
    add     x10, x3, x10
    ldr     x11, [x10, #TDB_SR_VALID]
    cbz     x11, .Ltdc_next
    ldp     x12, x13, [x10, #TDB_SR_ADDR]
    ldr     w14, [x10, #TDB_SR_ADDR + 16]
    eor     x12, x12, x6
    eor     x13, x13, x7
    eor     x14, x14, x8
    orr     x12, x12, x13
    orr     x12, x12, x14
    cbnz    x12, .Ltdc_next
    /* Existing entry found: update storage_root in-place. */
    ldp     x12, x13, [x2, #0]
    ldp     x14, x15, [x2, #16]
    stp     x12, x13, [x10, #TDB_SR_ROOT]
    stp     x14, x15, [x10, #TDB_SR_ROOT + 16]
    mov     x0, #MAKO_OK
    ret
.Ltdc_next:
    add     x9, x9, #1
    b       .Ltdc_loop
.Ltdc_append:
    cmp     x4, x5
    b.hs    .Ltdc_full
    lsl     x10, x4, #6
    add     x10, x3, x10
    ldp     x12, x13, [x2, #0]
    ldp     x14, x15, [x2, #16]
    stp     x6, x7, [x10, #TDB_SR_ADDR]
    str     w8, [x10, #TDB_SR_ADDR + 16]
    mov     x11, #1
    str     x11, [x10, #TDB_SR_VALID]
    stp     x12, x13, [x10, #TDB_SR_ROOT]
    stp     x14, x15, [x10, #TDB_SR_ROOT + 16]
    add     x4, x4, #1
    str     x4, [x0, #TDB_SROOTS_LEN]
    mov     x0, #MAKO_OK
    ret
.Ltdc_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_triedb_cache_sroot

/* i64 mako_triedb_message_passer_root(MakoTrieDb *db, u8 out_sroot[32]) -> 0 / ERR.
 * Returns cached L2ToL1MessagePasser (0x4200...0016) storage root, or verifies it
 * against db->state_root via MakoWitnessStore and caches the result. */
FN_BEGIN mako_triedb_message_passer_root
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..51] = L2ToL1MessagePasser address (20B): 0x42, 18*0x00, 0x16 */
    mov     x19, x0
    mov     x20, x1
    mov     x2, #0x42
    stp     x2, xzr, [sp, #32]
    movz    w3, #0x1600, lsl #16
    str     w3, [sp, #48]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_triedb_find_sroot)
    cbnz    x0, .Ltdm_ok
    add     x0, x19, #TDB_STATE_ROOT
    ldr     x1, [x19, #TDB_STORE]
    mov     x2, x20
    bl      SYM(mako_mpt_verify_l2_withdrawals_root)
    cbnz    x0, .Ltdm_ret
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_triedb_cache_sroot)
    /* Ignore cache-full on read-only fallback; verified root is already in out_sroot. */
.Ltdm_ok:
    mov     x0, #MAKO_OK
.Ltdm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_triedb_message_passer_root

/* i64 mako_triedb_compute_output_root(MakoTrieDb *db, u8 out_root[32]) -> 0 / ERR.
 * Computes OP Stack OutputV0 = keccak256(0x00..00 || state_root || withdrawals_root || hash). */
FN_BEGIN mako_triedb_compute_output_root
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = withdrawals_root (32B) */
    mov     x19, x0
    mov     x20, x1
    add     x1, sp, #32
    bl      SYM(mako_triedb_message_passer_root)
    cbnz    x0, .Ltdo_ret
    mov     x0, x20
    add     x1, x19, #TDB_STATE_ROOT
    add     x2, sp, #32
    add     x3, x19, #TDB_PARENT_HASH
    bl      SYM(mako_proof_output_root_v0)
    mov     x0, #MAKO_OK
.Ltdo_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_triedb_compute_output_root

/* i64 mako_triedb_advance_block(MakoTrieDb *db, const u8 new_state_root[32],
 *                               const u8 new_block_hash[32], u64 new_block_num, u64 new_ts,
 *                               const u8 new_withdraw_root[32]) -> 0 / ERR.
 * Enforces strict block progression (num == parent_num + 1, ts >= parent_ts),
 * updates TrieDB header commitment, invalidates stale storage roots, and caches withdrawals. */
FN_BEGIN mako_triedb_advance_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Check overflow-safe parent_num + 1 == new_block_num and new_ts >= parent_ts. */
    ldp     x6, x7, [x0, #TDB_PARENT_NUM]
    adds    x8, x6, #1
    b.cs    .Ltda_inv
    cmp     x3, x8
    b.ne    .Ltda_inv
    cmp     x4, x7
    b.lo    .Ltda_inv
    mov     x19, x0
    mov     x20, x5
    /* Commit new state_root, parent_hash, parent_num, parent_ts, clear sroots_len. */
    ldp     x8, x9, [x1, #0]
    ldp     x10, x11, [x1, #16]
    stp     x8, x9, [x0, #TDB_STATE_ROOT]
    stp     x10, x11, [x0, #TDB_STATE_ROOT + 16]
    ldp     x8, x9, [x2, #0]
    ldp     x10, x11, [x2, #16]
    stp     x8, x9, [x0, #TDB_PARENT_HASH]
    stp     x10, x11, [x0, #TDB_PARENT_HASH + 16]
    stp     x3, x4, [x0, #TDB_PARENT_NUM]
    str     xzr, [x0, #TDB_SROOTS_LEN]
    /* Cache new L2ToL1MessagePasser storage root at slot 0. */
    mov     x6, #0x42
    stp     x6, xzr, [sp, #32]
    movz    w7, #0x1600, lsl #16
    str     w7, [sp, #48]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_triedb_cache_sroot)
    b       .Ltda_ret
.Ltda_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltda_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_triedb_advance_block

/* i64 mako_triedb_verify_header_commitment(const u8 *header_rlp, u64 header_len,
 *                                          const u8 expected_hash[32]) -> 0 / ERR.
 * Validates header length in [64, 4096] and constant-time keccak256(header_rlp) == expected. */
FN_BEGIN mako_triedb_verify_header_commitment
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    cmp     x1, #EXEC_HDR_MIN_RLP
    b.lo    .Ltdv_inv
    cmp     x1, #EXEC_HDR_MAX_RLP
    b.hi    .Ltdv_inv
    mov     x19, x2
    /* mako_keccak256(out32, data, len) */
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    ldp     x3, x4, [sp, #32]
    ldp     x5, x6, [sp, #48]
    ldp     x7, x8, [x19, #0]
    ldp     x9, x10, [x19, #16]
    eor     x3, x3, x7
    eor     x4, x4, x8
    eor     x5, x5, x9
    eor     x6, x6, x10
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbnz    x3, .Ltdv_crypto
    mov     x0, #MAKO_OK
    b       .Ltdv_ret
.Ltdv_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Ltdv_ret
.Ltdv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltdv_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_triedb_verify_header_commitment
