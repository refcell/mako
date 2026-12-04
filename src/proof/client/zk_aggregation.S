/* SP1 range & aggregation proof continuity verifier, packed journal encoder,
 * and deduplicated PreimageWitnessCollector (base-proof-zk parity). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "client_defs.inc"

.text

/* 1. i64 mako_zkagg_vkey_to_b256(u8 out[32], const u32 vkey[8]) -> MAKO_OK
 * Encodes SP1 multi_block_vkey ([u32; 8]) as 32B big-endian imageHash. */
FN_BEGIN mako_zkagg_vkey_to_b256
    mov     x2, #0
.Lzv_loop:
    cmp     x2, #8
    b.hs    .Lzv_done
    ldr     w3, [x1, x2, lsl #2]
    rev     x3, x3
    lsr     x3, x3, #32
    str     w3, [x0, x2, lsl #2]
    add     x2, x2, #1
    b       .Lzv_loop
.Lzv_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_zkagg_vkey_to_b256

/* 2. i64 mako_zkagg_validate_range(const MakoRangeBootInfo *r) -> MAKO_OK / ERR
 * Checks interval > 0, l2_post_block >= l2_pre_block, and roots_count <= 256. */
FN_BEGIN mako_zkagg_validate_range
    ldr     x1, [x0, #ZKRB_INTERVAL]
    cbz     x1, .Lzvr_inv
    ldr     x2, [x0, #ZKRB_L2_PRE_BLOCK]
    ldr     x3, [x0, #ZKRB_L2_POST_BLOCK]
    cmp     x3, x2
    b.lo    .Lzvr_inv
    ldr     x4, [x0, #ZKRB_ROOTS_COUNT]
    cmp     x4, #ZKAGG_MAX_TOTAL_ROOTS
    b.hi    .Lzvr_bnd
    mov     x0, #MAKO_OK
    ret
.Lzvr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lzvr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_zkagg_validate_range

/* 3. i64 mako_zkagg_check_pair(const MakoRangeBootInfo *prev,
 *        const MakoRangeBootInfo *curr) -> MAKO_OK / MAKO_ERR_CRYPTO / INVALID.
 * Verifies exact SP1 aggregation continuity across adjacent range boot infos:
 * l2PostBlock==l2PreBlock, interval match (>0), l2PostRoot==l2PreRoot,
 * rollupConfigHash match, and scheduleId match. */
FN_BEGIN mako_zkagg_check_pair
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldr     x2, [x19, #ZKRB_INTERVAL]
    cbz     x2, .Lzcp_inv
    ldr     x3, [x20, #ZKRB_INTERVAL]
    cmp     x2, x3
    b.ne    .Lzcp_cry
    ldr     x4, [x19, #ZKRB_L2_POST_BLOCK]
    ldr     x5, [x20, #ZKRB_L2_PRE_BLOCK]
    cmp     x4, x5
    b.ne    .Lzcp_cry
    add     x0, x19, #ZKRB_L2_POST_ROOT
    add     x1, x20, #ZKRB_L2_PRE_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lzcp_cry
    add     x0, x19, #ZKRB_ROLLUP_CFG_HASH
    add     x1, x20, #ZKRB_ROLLUP_CFG_HASH
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lzcp_cry
    add     x0, x19, #ZKRB_SCHEDULE_ID
    add     x1, x20, #ZKRB_SCHEDULE_ID
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lzcp_cry
    mov     x0, #MAKO_OK
    b       .Lzcp_ret
.Lzcp_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lzcp_ret
.Lzcp_cry:
    mov     x0, #MAKO_ERR_CRYPTO
.Lzcp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_zkagg_check_pair

/* 4. i64 mako_zkagg_verify_continuity(const MakoRangeBootInfo *ranges,
 *        u64 count) -> MAKO_OK / ERR.
 * Validates all ranges (1..32) and every adjacent pair for seamless chaining. */
FN_BEGIN mako_zkagg_verify_continuity
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    cbz     x1, .Lzvc_inv
    cmp     x1, #ZKAGG_MAX_RANGES
    b.hi    .Lzvc_bnd
    mov     x19, x0
    mov     x20, x1
    mov     x0, x19
    bl      SYM(mako_zkagg_validate_range)
    cbnz    x0, .Lzvc_ret
    mov     x21, #1
.Lzvc_loop:
    cmp     x21, x20
    b.hs    .Lzvc_ok
    add     x0, x19, x21, lsl #8
    bl      SYM(mako_zkagg_validate_range)
    cbnz    x0, .Lzvc_ret
    sub     x2, x21, #1
    add     x0, x19, x2, lsl #8
    add     x1, x19, x21, lsl #8
    bl      SYM(mako_zkagg_check_pair)
    cbnz    x0, .Lzvc_ret
    add     x21, x21, #1
    b       .Lzvc_loop
.Lzvc_ok:
    mov     x0, #MAKO_OK
    b       .Lzvc_ret
.Lzvc_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lzvc_ret
.Lzvc_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lzvc_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_zkagg_verify_continuity

/* 5. i64 mako_zkagg_verify_l1_chain(const MakoAggL1Hdr *hdrs, u64 hdr_count,
 *        const u8 latest_head[32]) -> MAKO_OK / ERR.
 * Walks hdrs in reverse (hdr_count-1 down to 0), verifying strict parent_hash
 * ancestry from latest_head through every L1 header. */
FN_BEGIN mako_zkagg_verify_l1_chain
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x1, .Lzl1_inv
    cmp     x1, #ZKAGG_MAX_L1_HDRS
    b.hi    .Lzl1_bnd
    mov     x19, x0                         /* hdrs */
    mov     x20, x1                         /* remaining = hdr_count */
    mov     x21, x2                         /* expected_ptr = latest_head */
.Lzl1_loop:
    cbz     x20, .Lzl1_ok
    sub     x22, x20, #1
    add     x0, x19, x22, lsl #6            /* &hdrs[k].block_hash */
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lzl1_cry
    add     x21, x19, x22, lsl #6
    add     x21, x21, #ZKAH_PARENT_HASH
    mov     x20, x22
    b       .Lzl1_loop
.Lzl1_ok:
    mov     x0, #MAKO_OK
    b       .Lzl1_ret
.Lzl1_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lzl1_ret
.Lzl1_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lzl1_ret
.Lzl1_cry:
    mov     x0, #MAKO_ERR_CRYPTO
.Lzl1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_zkagg_verify_l1_chain

/* 6. u64 mako_zkagg_head_in_chain(const MakoAggL1Hdr *hdrs, u64 hdr_count,
 *        const u8 target_head[32]) -> 1 if found, 0 otherwise. */
FN_BEGIN mako_zkagg_head_in_chain
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cmp     x1, #ZKAGG_MAX_L1_HDRS
    b.hi    .Lzhc_no
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lzhc_loop:
    cmp     x22, x20
    b.hs    .Lzhc_no
    add     x0, x19, x22, lsl #6
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lzhc_yes
    add     x22, x22, #1
    b       .Lzhc_loop
.Lzhc_yes:
    mov     x0, #1
    b       .Lzhc_ret
.Lzhc_no:
    mov     x0, #0
.Lzhc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_zkagg_head_in_chain

/* 7. i64 mako_zkagg_verify_all_l1_heads(const MakoRangeBootInfo *ranges,
 *        u64 range_count, const MakoAggL1Hdr *hdrs, u64 hdr_count,
 *        const u8 latest_head[32]) -> MAKO_OK / ERR.
 * Verifies L1 checkpoint chain integrity and checks every range's l1_head is in it. */
FN_BEGIN mako_zkagg_verify_all_l1_heads
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    cbz     x1, .Lzah_inv
    cmp     x1, #ZKAGG_MAX_RANGES
    b.hi    .Lzah_bnd
    cbz     x3, .Lzah_inv
    cmp     x3, #ZKAGG_MAX_L1_HDRS
    b.hi    .Lzah_bnd
    mov     x19, x0                         /* ranges */
    mov     x20, x1                         /* range_count */
    mov     x21, x2                         /* hdrs */
    mov     x22, x3                         /* hdr_count */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x4
    bl      SYM(mako_zkagg_verify_l1_chain)
    cbnz    x0, .Lzah_ret
    mov     x23, #0
.Lzah_loop:
    cmp     x23, x20
    b.hs    .Lzah_ok
    mov     x0, x21
    mov     x1, x22
    add     x2, x19, x23, lsl #8            /* &ranges[i].l1_head */
    bl      SYM(mako_zkagg_head_in_chain)
    cbz     x0, .Lzah_nf
    add     x23, x23, #1
    b       .Lzah_loop
.Lzah_ok:
    mov     x0, #MAKO_OK
    b       .Lzah_ret
.Lzah_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lzah_ret
.Lzah_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lzah_ret
.Lzah_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lzah_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_zkagg_verify_all_l1_heads

/* 8. i64 mako_zkagg_concat_roots(u8 *out_roots, u64 out_root_cap,
 *        const MakoRangeBootInfo *ranges, u64 range_count,
 *        u64 *out_total_roots) -> MAKO_OK / ERR.
 * Consolidates intermediateRoots across all ranges into one contiguous array. */
FN_BEGIN mako_zkagg_concat_roots
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    cbz     x3, .Lzcr_inv
    cmp     x3, #ZKAGG_MAX_RANGES
    b.hi    .Lzcr_bnd
    cmp     x1, #ZKAGG_MAX_TOTAL_ROOTS
    b.hi    .Lzcr_bnd
    mov     x19, x0                         /* out_roots */
    mov     x20, x1                         /* out_root_cap */
    mov     x21, x2                         /* ranges */
    mov     x22, x3                         /* range_count */
    mov     x23, #0                         /* i */
    mov     x24, #0                         /* total */
    mov     x25, x4                         /* out_total_roots */
.Lzcr_loop:
    cmp     x23, x22
    b.hs    .Lzcr_ok
    add     x5, x21, x23, lsl #8
    ldr     x6, [x5, #ZKRB_ROOTS_COUNT]
    sub     x7, x20, x24                    /* remaining cap */
    cmp     x6, x7
    b.hi    .Lzcr_bnd
    cbz     x6, .Lzcr_next
    ldr     x1, [x5, #ZKRB_ROOTS_PTR]
    add     x0, x19, x24, lsl #5
    lsl     x2, x6, #5
    add     x24, x24, x6
    bl      SYM(mako_bytes_copy)
.Lzcr_next:
    add     x23, x23, #1
    b       .Lzcr_loop
.Lzcr_ok:
    str     x24, [x25, #0]
    mov     x0, #MAKO_OK
    b       .Lzcr_ret
.Lzcr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lzcr_ret
.Lzcr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lzcr_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_zkagg_concat_roots

/* 9. i64 mako_zkagg_encode_packed_outputs(u8 *out, u64 cap,
 *        const MakoAggOutputs *agg) -> total_bytes (228 + 32*N) or MAKO_ERR_BOUNDS.
 * Exact Solidity AggregationOutputs::abi_encode_packed() layout. */
FN_BEGIN mako_zkagg_encode_packed_outputs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ldr     x22, [x2, #ZKAO_ROOTS_COUNT]
    cmp     x22, #ZKAGG_MAX_TOTAL_ROOTS
    b.hi    .Lzep_bnd
    lsl     x3, x22, #5                     /* roots_bytes */
    add     x21, x3, #ZKAGG_PACKED_FIXED    /* total_bytes */
    cmp     x1, x21
    b.lo    .Lzep_bnd
    mov     x19, x0                         /* out */
    mov     x20, x2                         /* agg */
    /* [0..19] proverAddress (20B) */
    mov     x0, x19
    add     x1, x20, #ZKAO_PROVER_ADDR
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    /* [20..83] l1Head (32B) || l2PreRoot (32B) = contiguous 64B at agg+32 */
    add     x0, x19, #20
    add     x1, x20, #ZKAO_L1_HEAD
    mov     x2, #64
    bl      SYM(mako_bytes_copy)
    /* [84..91] BE64(startingL2SequenceNumber) */
    ldr     x4, [x20, #ZKAO_START_L2_SEQ]
    rev     x4, x4
    stur    x4, [x19, #84]
    /* [92..123] l2PostRoot (32B) */
    add     x0, x19, #92
    add     x1, x20, #ZKAO_L2_POST_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    /* [124..131] BE64(endingL2SequenceNumber) */
    ldr     x5, [x20, #ZKAO_END_L2_SEQ]
    rev     x5, x5
    stur    x5, [x19, #124]
    /* [132..132+32*N-1] intermediateRoots */
    cbz     x22, .Lzep_tail
    add     x0, x19, #132
    ldr     x1, [x20, #ZKAO_ROOTS_PTR]
    lsl     x2, x22, #5
    bl      SYM(mako_bytes_copy)
.Lzep_tail:
    /* [132+32*N .. +95] rollupConfigHash(32) || imageHash(32) || scheduleId(32) */
    add     x0, x19, #132
    add     x0, x0, x22, lsl #5
    add     x1, x20, #ZKAO_ROLLUP_CFG_HASH
    mov     x2, #96
    bl      SYM(mako_bytes_copy)
    mov     x0, x21
    b       .Lzep_ret
.Lzep_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lzep_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_zkagg_encode_packed_outputs

/* 10. i64 mako_zkagg_commit_digest(u8 out_digest[32], u8 *scratch,
 *         u64 scratch_cap, const MakoAggOutputs *agg) -> MAKO_OK / ERR.
 * Computes keccak256(abi.encodePacked(AggregationOutputs)). */
FN_BEGIN mako_zkagg_commit_digest
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* out_digest */
    mov     x20, x1                         /* scratch */
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_zkagg_encode_packed_outputs)
    cmp     x0, #0
    b.lt    .Lzcd_ret
    mov     x2, x0                          /* packed_len */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lzcd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_zkagg_commit_digest

/* 11. i64 mako_zkagg_witness_collect(MakoWitnessStore *store, const u8 key[32],
 *         const u8 *val, u64 val_len, u64 *out_dedup) -> MAKO_OK / ERR.
 * Deduplicated PreimageWitnessCollector::save over MakoWitnessStore. */
FN_BEGIN mako_zkagg_witness_collect
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    sub     sp, sp, #16                     /* [sp+0]=out_val, [sp+8]=out_len */
    mov     x19, x0                         /* store */
    mov     x20, x1                         /* key */
    mov     x21, x2                         /* val */
    mov     x22, x3                         /* val_len */
    mov     x23, x4                         /* out_dedup */
    add     x2, sp, #0
    add     x3, sp, #8
    bl      SYM(mako_mpt_store_get)
    cbz     x0, .Lzwc_dup
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lzwc_ret
    str     xzr, [x23, #0]
    mov     x0, #MAKO_OK
    b       .Lzwc_ret
.Lzwc_dup:
    mov     x5, #1
    str     x5, [x23, #0]
    mov     x0, #MAKO_OK
.Lzwc_ret:
    add     sp, sp, #16
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_zkagg_witness_collect
