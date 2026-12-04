/* Bounded L1/L2 & Rollup RPC Cache with Reorg Invalidation (base-proof-rpc parity).
 * Metered LRU cache, parent-hash reorg detection & suffix invalidation, and
 * optimism_outputAtBlock / optimism_syncStatus JSON-RPC 2.0 codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/json/json_defs.inc"
#include "host_defs.inc"

SECTION_RODATA
L_rc_m_oab: .ascii ",\"method\":\"optimism_outputAtBlock\",\"params\":["
L_rc_m_ss:  .ascii ",\"method\":\"optimism_syncStatus\",\"params\":[]}"
L_rc_end:   .ascii "]}"
L_rc_k_res: .ascii "result"
L_rc_k_or:  .ascii "outputRoot"
L_rc_k_br:  .ascii "blockRef"
L_rc_k_h:   .ascii "hash"
L_rc_k_ph:  .ascii "parentHash"
L_rc_k_num: .ascii "number"
L_rc_k_ts:  .ascii "timestamp"

.text

/* 1. mako_rcache_init(MakoRpcCache *c, MakoRpcCacheEntry *entries, u64 cap) -> i64 */
FN_BEGIN mako_rcache_init
    cbz     x2, .Lrci_bnd
    cmp     x2, #RCACHE_MAX_CAP
    b.hi    .Lrci_bnd
    str     x1, [x0, #RCACHE_ENTRIES]
    str     x2, [x0, #RCACHE_CAP]
    stp     xzr, xzr, [x0, #RCACHE_COUNT]
    stp     xzr, xzr, [x0, #RCACHE_HITS]
    stp     xzr, xzr, [x0, #RCACHE_EVICTIONS]
    mov     x3, #0
.Lrci_loop:
    cmp     x3, x2
    b.hs    .Lrci_ok
    lsl     x4, x3, #7
    add     x5, x1, x4
    str     xzr, [x5, #RCENT_VALID]
    add     x3, x3, #1
    b       .Lrci_loop
.Lrci_ok:
    mov     x0, #MAKO_OK
    ret
.Lrci_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rcache_init

/* 2. mako_rcache_find_slot(const MakoRpcCacheEntry *entries, u64 cap,
 *                          u64 block_num) -> i64 (idx or MAKO_ERR_NOT_FOUND/BOUNDS) */
FN_BEGIN mako_rcache_find_slot
    cmp     x1, #RCACHE_MAX_CAP
    b.hi    .Lrcf_bnd
    mov     x3, #0
.Lrcf_loop:
    cmp     x3, x1
    b.hs    .Lrcf_nf
    lsl     x4, x3, #7
    add     x5, x0, x4
    ldr     x6, [x5, #RCENT_VALID]
    cbz     x6, .Lrcf_next
    ldr     x7, [x5, #RCENT_BLOCK_NUM]
    cmp     x7, x2
    b.eq    .Lrcf_hit
.Lrcf_next:
    add     x3, x3, #1
    b       .Lrcf_loop
.Lrcf_hit:
    mov     x0, x3
    ret
.Lrcf_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lrcf_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rcache_find_slot

/* 3. mako_rcache_pick_victim(const MakoRpcCacheEntry *entries, u64 cap) -> i64
 * Returns first empty slot, or LRU (minimum last_use) slot if full. */
FN_BEGIN mako_rcache_pick_victim
    cbz     x1, .Lrcv_bnd
    cmp     x1, #RCACHE_MAX_CAP
    b.hi    .Lrcv_bnd
    mov     x2, #0                  /* best_idx = 0 */
    ldr     x3, [x0, #RCENT_VALID]
    cbz     x3, .Lrcv_done
    ldr     x4, [x0, #RCENT_LAST_USE]   /* best_lu */
    mov     x5, #1                  /* i = 1 */
.Lrcv_loop:
    cmp     x5, x1
    b.hs    .Lrcv_done
    lsl     x6, x5, #7
    add     x7, x0, x6
    ldr     x8, [x7, #RCENT_VALID]
    cbz     x8, .Lrcv_empty
    ldr     x9, [x7, #RCENT_LAST_USE]
    cmp     x9, x4
    b.hs    .Lrcv_next
    mov     x2, x5
    mov     x4, x9
.Lrcv_next:
    add     x5, x5, #1
    b       .Lrcv_loop
.Lrcv_empty:
    mov     x2, x5
.Lrcv_done:
    mov     x0, x2
    ret
.Lrcv_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rcache_pick_victim

/* 4. mako_rcache_get(MakoRpcCache *c, u64 block_num, MakoRpcCacheEntry *out) -> i64 */
FN_BEGIN mako_rcache_get
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* c */
    mov     x20, x2                 /* out */
    ldr     x21, [x19, #RCACHE_ENTRIES]
    ldr     x22, [x19, #RCACHE_CAP]
    cmp     x22, #RCACHE_MAX_CAP
    b.hi    .Lrcg_bnd
    mov     x0, x21
    mov     x2, x1                  /* block_num */
    mov     x1, x22                 /* cap */
    bl      SYM(mako_rcache_find_slot)
    tbnz    x0, #63, .Lrcg_miss
    lsl     x4, x0, #7
    add     x1, x21, x4             /* slot */
    ldr     x5, [x19, #RCACHE_TICK]
    add     x5, x5, #1
    str     x5, [x19, #RCACHE_TICK]
    str     x5, [x1, #RCENT_LAST_USE]
    ldr     x6, [x19, #RCACHE_HITS]
    add     x6, x6, #1
    str     x6, [x19, #RCACHE_HITS]
    mov     x0, x20
    mov     x2, #RCENT_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Lrcg_ret
.Lrcg_miss:
    ldr     x6, [x19, #RCACHE_MISSES]
    add     x6, x6, #1
    str     x6, [x19, #RCACHE_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lrcg_ret
.Lrcg_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrcg_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rcache_get

/* 5. mako_rcache_put(MakoRpcCache *c, const MakoRpcCacheEntry *entry) -> i64 */
FN_BEGIN mako_rcache_put
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                 /* c */
    mov     x20, x1                 /* entry */
    ldr     x21, [x19, #RCACHE_ENTRIES]
    ldr     x22, [x19, #RCACHE_CAP]
    cbz     x22, .Lrcp_bnd
    cmp     x22, #RCACHE_MAX_CAP
    b.hi    .Lrcp_bnd
    ldr     x2, [x20, #RCENT_BLOCK_NUM]
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_rcache_find_slot)
    tbz     x0, #63, .Lrcp_write
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_rcache_pick_victim)
    tbnz    x0, #63, .Lrcp_ret
    lsl     x4, x0, #7
    add     x23, x21, x4
    ldr     x5, [x23, #RCENT_VALID]
    cbnz    x5, .Lrcp_evict
    ldr     x6, [x19, #RCACHE_COUNT]
    add     x6, x6, #1
    str     x6, [x19, #RCACHE_COUNT]
    b       .Lrcp_copy
.Lrcp_evict:
    ldr     x6, [x19, #RCACHE_EVICTIONS]
    add     x6, x6, #1
    str     x6, [x19, #RCACHE_EVICTIONS]
    b       .Lrcp_copy
.Lrcp_write:
    lsl     x4, x0, #7
    add     x23, x21, x4
.Lrcp_copy:
    mov     x0, x23
    mov     x1, x20
    mov     x2, #RCENT_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x5, [x19, #RCACHE_TICK]
    add     x5, x5, #1
    str     x5, [x19, #RCACHE_TICK]
    mov     x6, #1
    str     x6, [x23, #RCENT_VALID]
    str     x5, [x23, #RCENT_LAST_USE]
    mov     x0, #MAKO_OK
    b       .Lrcp_ret
.Lrcp_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrcp_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rcache_put

/* 6. mako_rcache_invalidate_from(MakoRpcCache *c, u64 min_block,
 *                                u64 *out_purged) -> i64
 * Invalidates all cached entries with block_num >= min_block. */
FN_BEGIN mako_rcache_invalidate_from
    ldr     x3, [x0, #RCACHE_ENTRIES]
    ldr     x4, [x0, #RCACHE_CAP]
    cmp     x4, #RCACHE_MAX_CAP
    b.hi    .Lrcinv_bnd
    ldr     x5, [x0, #RCACHE_COUNT]
    ldr     x6, [x0, #RCACHE_REORG_PURGES]
    mov     x7, #0                  /* i = 0 */
    mov     x8, #0                  /* purged = 0 */
.Lrcinv_loop:
    cmp     x7, x4
    b.hs    .Lrcinv_done
    lsl     x9, x7, #7
    add     x10, x3, x9
    ldr     x11, [x10, #RCENT_VALID]
    cbz     x11, .Lrcinv_next
    ldr     x12, [x10, #RCENT_BLOCK_NUM]
    cmp     x12, x1
    b.lo    .Lrcinv_next
    str     xzr, [x10, #RCENT_VALID]
    add     x8, x8, #1
    cbz     x5, .Lrcinv_next
    sub     x5, x5, #1
.Lrcinv_next:
    add     x7, x7, #1
    b       .Lrcinv_loop
.Lrcinv_done:
    str     x5, [x0, #RCACHE_COUNT]
    add     x6, x6, x8
    str     x6, [x0, #RCACHE_REORG_PURGES]
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrcinv_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rcache_invalidate_from

/* 7. mako_rcache_check_reorg_and_put(MakoRpcCache *c, const MakoRpcCacheEntry *blk,
 *                                    u64 *out_reorged) -> i64
 * Detects parent-hash mismatch (at blk-1) or block-hash conflict (at blk),
 * invalidates stale suffix on reorg, then inserts blk. */
FN_BEGIN mako_rcache_check_reorg_and_put
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64] = purged scratch */
    mov     x19, x0                 /* c */
    mov     x20, x1                 /* blk */
    mov     x21, x2                 /* out_reorged */
    ldr     x22, [x19, #RCACHE_ENTRIES]
    ldr     x23, [x19, #RCACHE_CAP]
    cbz     x23, .Lrcr_bnd
    cmp     x23, #RCACHE_MAX_CAP
    b.hi    .Lrcr_bnd
    mov     x24, #0                 /* reorged = 0 */
    ldr     x4, [x20, #RCENT_BLOCK_NUM]
    cbz     x4, .Lrcr_chk_same
    sub     x2, x4, #1
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_rcache_find_slot)
    tbnz    x0, #63, .Lrcr_chk_same
    lsl     x5, x0, #7
    add     x0, x22, x5
    add     x0, x0, #RCENT_BLOCK_HASH
    add     x1, x20, #RCENT_PARENT_HASH
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lrcr_chk_same
    mov     x24, #1
    ldr     x1, [x20, #RCENT_BLOCK_NUM]
    sub     x1, x1, #1
    mov     x0, x19
    add     x2, sp, #64
    bl      SYM(mako_rcache_invalidate_from)
    cbnz    x0, .Lrcr_ret
    b       .Lrcr_put
.Lrcr_chk_same:
    ldr     x2, [x20, #RCENT_BLOCK_NUM]
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_rcache_find_slot)
    tbnz    x0, #63, .Lrcr_put
    lsl     x5, x0, #7
    add     x0, x22, x5
    add     x0, x0, #RCENT_BLOCK_HASH
    add     x1, x20, #RCENT_BLOCK_HASH
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lrcr_put
    mov     x24, #1
    ldr     x1, [x20, #RCENT_BLOCK_NUM]
    mov     x0, x19
    add     x2, sp, #64
    bl      SYM(mako_rcache_invalidate_from)
    cbnz    x0, .Lrcr_ret
.Lrcr_put:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rcache_put)
    cbnz    x0, .Lrcr_ret
    str     x24, [x21]
    mov     x0, #MAKO_OK
    b       .Lrcr_ret
.Lrcr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrcr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rcache_check_reorg_and_put

/* 8. mako_rcache_req_output_at_block(u64 req_id, u64 block_num,
 *                                    u8 *out, u64 cap, u64 *out_len) -> i64 */
FN_BEGIN mako_rcache_req_output_at_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* req_id */
    mov     x20, x1                 /* block_num */
    mov     x21, x4                 /* out_len */
    add     x0, sp, #48             /* MakoJsonWriter (24B) */
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_rc_m_oab)
    ADD_PAGEOFF(x2, L_rc_m_oab)
    mov     x3, #45
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lroab_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lroab_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_rc_end)
    ADD_PAGEOFF(x1, L_rc_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lroab_ret
    ldr     x1, [sp, #48 + JSON_W_LEN]
    str     x1, [x21]
    mov     x0, #MAKO_OK
.Lroab_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rcache_req_output_at_block

/* 9. mako_rcache_req_sync_status(u64 req_id, u8 *out, u64 cap, u64 *out_len) -> i64 */
FN_BEGIN mako_rcache_req_sync_status
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* req_id */
    mov     x20, x3                 /* out_len */
    add     x0, sp, #48
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_rc_m_ss)
    ADD_PAGEOFF(x2, L_rc_m_ss)
    mov     x3, #44
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrss_ret
    ldr     x1, [sp, #48 + JSON_W_LEN]
    str     x1, [x20]
    mov     x0, #MAKO_OK
.Lrss_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rcache_req_sync_status

/* 10. mako_rcache_parse_hex32_field(json, json_len, key, key_len, out32) -> i64
 * Extracts quoted 32-byte "0x..." hex field from JSON object; rejects wrong length. */
FN_BEGIN mako_rcache_parse_hex32_field
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=voff, [sp,#40]=vlen, [sp,#48]=dlen */
    mov     x19, x0                 /* json */
    mov     x20, x4                 /* out32 */
    mov     x4, x3                  /* key_len */
    mov     x3, x2                  /* key */
    mov     x2, x1                  /* json_len */
    mov     x1, #0
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lph32_ret
    ldr     x0, [sp, #32]
    add     x0, x19, x0
    ldr     x1, [sp, #40]
    mov     x2, x20
    mov     x3, #32
    add     x4, sp, #48
    bl      SYM(mako_proof_rpc_decode_quoted_hex)
    cbnz    x0, .Lph32_ret
    ldr     x1, [sp, #48]
    cmp     x1, #32
    b.ne    .Lph32_inv
    mov     x0, #MAKO_OK
    b       .Lph32_ret
.Lph32_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lph32_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rcache_parse_hex32_field

/* 11. mako_rcache_parse_u64_field(json, json_len, key, key_len, out_val) -> i64
 * Extracts decimal u64 field from JSON object. */
FN_BEGIN mako_rcache_parse_u64_field
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x4
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x1, #0
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpu64_ret
    ldr     x0, [sp, #32]
    add     x0, x19, x0
    ldr     x1, [sp, #40]
    mov     x2, x20
    bl      SYM(mako_dec_to_u64)
.Lpu64_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rcache_parse_u64_field

/* 12. mako_rcache_parse_output_at_block(const u8 *json, u64 json_len,
 *                                       MakoRpcCacheEntry *out) -> i64
 * Parses optimism_outputAtBlock JSON-RPC response into MakoRpcCacheEntry. */
FN_BEGIN mako_rcache_parse_output_at_block
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    mov     x2, x1
    mov     x1, #0
    ADR_PAGE(x3, L_rc_k_res)
    ADD_PAGEOFF(x3, L_rc_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpoab_ret
    ldr     x21, [sp, #64]
    add     x21, x19, x21
    ldr     x22, [sp, #72]
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_rc_k_or)
    ADD_PAGEOFF(x2, L_rc_k_or)
    mov     x3, #10
    add     x4, x20, #RCENT_OUTPUT_ROOT
    bl      SYM(mako_rcache_parse_hex32_field)
    cbnz    x0, .Lpoab_ret
    mov     x0, x21
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_rc_k_br)
    ADD_PAGEOFF(x3, L_rc_k_br)
    mov     x4, #8
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpoab_ret
    ldr     x23, [sp, #64]
    add     x23, x21, x23
    ldr     x24, [sp, #72]
    mov     x0, x23
    mov     x1, x24
    ADR_PAGE(x2, L_rc_k_h)
    ADD_PAGEOFF(x2, L_rc_k_h)
    mov     x3, #4
    add     x4, x20, #RCENT_BLOCK_HASH
    bl      SYM(mako_rcache_parse_hex32_field)
    cbnz    x0, .Lpoab_ret
    mov     x0, x23
    mov     x1, x24
    ADR_PAGE(x2, L_rc_k_ph)
    ADD_PAGEOFF(x2, L_rc_k_ph)
    mov     x3, #10
    add     x4, x20, #RCENT_PARENT_HASH
    bl      SYM(mako_rcache_parse_hex32_field)
    cbnz    x0, .Lpoab_ret
    mov     x0, x23
    mov     x1, x24
    ADR_PAGE(x2, L_rc_k_num)
    ADD_PAGEOFF(x2, L_rc_k_num)
    mov     x3, #6
    add     x4, x20, #RCENT_BLOCK_NUM
    bl      SYM(mako_rcache_parse_u64_field)
    cbnz    x0, .Lpoab_ret
    mov     x0, x23
    mov     x1, x24
    ADR_PAGE(x2, L_rc_k_ts)
    ADD_PAGEOFF(x2, L_rc_k_ts)
    mov     x3, #9
    add     x4, x20, #RCENT_TIMESTAMP
    bl      SYM(mako_rcache_parse_u64_field)
    cbnz    x0, .Lpoab_ret
    mov     x3, #1
    str     x3, [x20, #RCENT_VALID]
    str     xzr, [x20, #RCENT_LAST_USE]
    mov     x0, #MAKO_OK
.Lpoab_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_rcache_parse_output_at_block
