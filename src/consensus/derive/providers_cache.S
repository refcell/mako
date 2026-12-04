/* Bounded L1/L2 Chain Provider LRU Caches, Beacon Blob Primary-to-Fallback DA Selector,
 * & L1 JSON-RPC Block/Receipt Response Parsers (base-ref consensus/providers parity).
 * Zero heap allocation, zero .rodata (strings live in providers_strings.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

.text

/* =========================================================================
 * Group 1: Pipeline Error Classifiers & Bounded L1 BlockInfo LRU Cache
 * ========================================================================= */

/* u64 mako_l1prov_err_kind(i64 err, u64 by_hash) -> MAKO_PERR_{OK,TEMP,RESET}.
 * Matches base-ref AlloyChainProviderError -> PipelineErrorKind:
 * hash-based NOT_FOUND => RESET (reorged out); number-based NOT_FOUND => TEMP (not mined yet). */
FN_BEGIN mako_l1prov_err_kind
    cmp     x0, #0
    b.ge    .Ll1ek_ok
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ll1ek_temp
    cbz     x1, .Ll1ek_temp
    mov     x0, #MAKO_PERR_RESET
    ret
.Ll1ek_temp:
    mov     x0, #MAKO_PERR_TEMP
    ret
.Ll1ek_ok:
    mov     x0, #MAKO_PERR_OK
    ret
FN_END mako_l1prov_err_kind

/* u64 mako_l2prov_err_kind(i64 err) -> MAKO_PERR_{OK,TEMP,RESET}.
 * Matches base-ref AlloyL2ChainProviderError -> PipelineErrorKind:
 * any L2 NOT_FOUND (hash or number) => RESET (canonical L2 block disappeared). */
FN_BEGIN mako_l2prov_err_kind
    cmp     x0, #0
    b.ge    .Ll2ek_ok
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Ll2ek_reset
    mov     x0, #MAKO_PERR_TEMP
    ret
.Ll2ek_reset:
    mov     x0, #MAKO_PERR_RESET
    ret
.Ll2ek_ok:
    mov     x0, #MAKO_PERR_OK
    ret
FN_END mako_l2prov_err_kind

/* i64 mako_l1cache_init(MakoL1Cache *c, u64 trust_rpc) -> MAKO_OK. */
FN_BEGIN mako_l1cache_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    cmp     x1, #0
    cset    x20, ne
    mov     x1, #L1C_SIZE
    bl      SYM(mako_bytes_zero)
    str     x20, [x19, #L1C_TRUST_RPC]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_l1cache_init

/* i64 mako_l1cache_find_hash(const MakoL1Cache *c, const u8 hash[32]) -> idx [0..31] or -13. */
FN_BEGIN mako_l1cache_find_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    add     x19, x0, #L1C_ENTRIES       /* cur entry */
    mov     x20, x1                     /* hash */
    mov     x21, #0                     /* idx */
.Ll1fh_loop:
    cmp     x21, #MAKO_PCACHE_CAP
    b.hs    .Ll1fh_nf
    ldr     x2, [x19, #L1CE_TICK]
    cbz     x2, .Ll1fh_next
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Ll1fh_found
.Ll1fh_next:
    add     x21, x21, #1
    add     x19, x19, #L1CE_SIZE
    b       .Ll1fh_loop
.Ll1fh_found:
    mov     x0, x21
    b       .Ll1fh_ret
.Ll1fh_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ll1fh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1cache_find_hash

/* (u64 idx, u64 was_evict) mako_l1cache_select_victim(const MakoL1Cache *c).
 * Leaf: returns first empty slot (idx, 0), else minimum-tick LRU victim (idx, 1). */
FN_BEGIN mako_l1cache_select_victim
    add     x2, x0, #L1C_ENTRIES        /* cur */
    mov     x3, #0                      /* i */
    mov     x4, #0                      /* best_idx */
    mov     x5, #-1                     /* best_tick = UINT64_MAX */
.Ll1sv_loop:
    cmp     x3, #MAKO_PCACHE_CAP
    b.hs    .Ll1sv_evict
    ldr     x6, [x2, #L1CE_TICK]
    cbz     x6, .Ll1sv_empty
    cmp     x6, x5
    csel    x4, x3, x4, lo
    csel    x5, x6, x5, lo
    add     x3, x3, #1
    add     x2, x2, #L1CE_SIZE
    b       .Ll1sv_loop
.Ll1sv_empty:
    mov     x0, x3
    mov     x1, #0
    ret
.Ll1sv_evict:
    mov     x0, x4
    mov     x1, #1
    ret
FN_END mako_l1cache_select_victim

/* i64 mako_l1cache_get_by_hash(MakoL1Cache *c, const u8 hash[32], BlockInfo *out) -> 0 or -13. */
FN_BEGIN mako_l1cache_get_by_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* c */
    mov     x20, x2                     /* out */
    bl      SYM(mako_l1cache_find_hash)
    tbnz    x0, #63, .Ll1gh_miss
    /* entry = c + L1C_ENTRIES + idx * 96 = idx<<6 + idx<<5 */
    lsl     x3, x0, #6
    add     x3, x3, x0, lsl #5
    add     x21, x19, #L1C_ENTRIES
    add     x21, x21, x3
    ldr     x4, [x19, #L1C_TICK]
    add     x4, x4, #1
    mov     x5, #1
    cmp     x4, #0
    csel    x4, x5, x4, eq
    str     x4, [x19, #L1C_TICK]
    str     x4, [x21, #L1CE_TICK]
    ldr     x6, [x19, #L1C_HITS]
    add     x6, x6, #1
    str     x6, [x19, #L1C_HITS]
    mov     x0, x20
    mov     x1, x21
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Ll1gh_ret
.Ll1gh_miss:
    ldr     x6, [x19, #L1C_MISSES]
    add     x6, x6, #1
    str     x6, [x19, #L1C_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ll1gh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1cache_get_by_hash

/* i64 mako_l1cache_get_by_num(MakoL1Cache *c, u64 number, BlockInfo *out) -> 0 or -13.
 * Only matches canonical entries (flags & MAKO_PCACHE_F_CANON != 0). */
FN_BEGIN mako_l1cache_get_by_num
    add     x3, x0, #L1C_ENTRIES        /* cur */
    mov     x4, #0                      /* i */
.Ll1gn_loop:
    cmp     x4, #MAKO_PCACHE_CAP
    b.hs    .Ll1gn_miss
    ldp     x5, x6, [x3, #L1CE_TICK]    /* x5=tick, x6=flags */
    cbz     x5, .Ll1gn_next
    tbz     x6, #0, .Ll1gn_next         /* MAKO_PCACHE_F_CANON == 1 */
    ldr     x7, [x3, #BINFO_NUMBER]
    cmp     x7, x1
    b.eq    .Ll1gn_hit
.Ll1gn_next:
    add     x4, x4, #1
    add     x3, x3, #L1CE_SIZE
    b       .Ll1gn_loop
.Ll1gn_hit:
    ldr     x8, [x0, #L1C_TICK]
    add     x8, x8, #1
    mov     x9, #1
    cmp     x8, #0
    csel    x8, x9, x8, eq
    str     x8, [x0, #L1C_TICK]
    str     x8, [x3, #L1CE_TICK]
    ldr     x10, [x0, #L1C_HITS]
    add     x10, x10, #1
    str     x10, [x0, #L1C_HITS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2
    mov     x1, x3
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x29, x30, [sp], #16
    mov     x0, #MAKO_OK
    ret
.Ll1gn_miss:
    ldr     x10, [x0, #L1C_MISSES]
    add     x10, x10, #1
    str     x10, [x0, #L1C_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_l1cache_get_by_num

/* i64 mako_l1cache_put(MakoL1Cache *c, const BlockInfo *blk, u64 is_canonical) -> MAKO_OK. */
FN_BEGIN mako_l1cache_put
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                     /* c */
    mov     x20, x1                     /* blk */
    cmp     x2, #0
    cset    x21, ne                     /* canon_bit in {0, 1} */
    bl      SYM(mako_l1cache_find_hash)
    tbnz    x0, #63, .Ll1p_new
    /* Update existing entry in place, ORing CANON flag. */
    lsl     x3, x0, #6
    add     x3, x3, x0, lsl #5
    add     x22, x19, #L1C_ENTRIES
    add     x22, x22, x3
    ldr     x23, [x22, #L1CE_FLAGS]
    orr     x23, x23, x21
    b       .Ll1p_store
.Ll1p_new:
    mov     x0, x19
    bl      SYM(mako_l1cache_select_victim)
    /* x0=idx [0..31], x1=was_evict {0,1} */
    lsl     x3, x0, #6
    add     x3, x3, x0, lsl #5
    add     x22, x19, #L1C_ENTRIES
    add     x22, x22, x3
    mov     x23, x21
    cbnz    x1, .Ll1p_evict
    ldr     x4, [x19, #L1C_COUNT]
    add     x4, x4, #1
    str     x4, [x19, #L1C_COUNT]
    b       .Ll1p_store
.Ll1p_evict:
    ldr     x4, [x19, #L1C_EVICTIONS]
    add     x4, x4, #1
    str     x4, [x19, #L1C_EVICTIONS]
.Ll1p_store:
    mov     x0, x22
    mov     x1, x20
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x4, [x19, #L1C_TICK]
    add     x4, x4, #1
    mov     x5, #1
    cmp     x4, #0
    csel    x4, x5, x4, eq
    str     x4, [x19, #L1C_TICK]
    stp     x4, x23, [x22, #L1CE_TICK]
    mov     x0, #MAKO_OK
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_l1cache_put

/* u64 mako_l1cache_invalidate_from(MakoL1Cache *c, u64 min_number) -> cleared_count.
 * Leaf: purges all entries with number >= min_number (reorg invalidation). */
FN_BEGIN mako_l1cache_invalidate_from
    add     x2, x0, #L1C_ENTRIES        /* cur */
    mov     x3, #0                      /* i */
    mov     x4, #0                      /* cleared */
    ldr     x5, [x0, #L1C_COUNT]        /* count */
.Ll1inv_loop:
    cmp     x3, #MAKO_PCACHE_CAP
    b.hs    .Ll1inv_done
    ldr     x6, [x2, #L1CE_TICK]
    cbz     x6, .Ll1inv_next
    ldr     x7, [x2, #BINFO_NUMBER]
    cmp     x7, x1
    b.lo    .Ll1inv_next
    stp     xzr, xzr, [x2, #L1CE_TICK]
    add     x4, x4, #1
    cbz     x5, .Ll1inv_next
    sub     x5, x5, #1
.Ll1inv_next:
    add     x3, x3, #1
    add     x2, x2, #L1CE_SIZE
    b       .Ll1inv_loop
.Ll1inv_done:
    str     x5, [x0, #L1C_COUNT]
    mov     x0, x4
    ret
FN_END mako_l1cache_invalidate_from

/* =========================================================================
 * Group 2: Bounded L2 Chain Provider LRU Cache (L2BlockInfo + SystemConfig)
 * ========================================================================= */

/* i64 mako_l2cache_init(MakoL2Cache *c, u64 trust_rpc) -> MAKO_OK. */
FN_BEGIN mako_l2cache_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    cmp     x1, #0
    cset    x20, ne
    mov     x1, #L2C_SIZE
    bl      SYM(mako_bytes_zero)
    str     x20, [x19, #L2C_TRUST_RPC]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_l2cache_init

/* i64 mako_l2cache_find_hash(const MakoL2Cache *c, const u8 hash[32]) -> idx [0..31] or -13. */
FN_BEGIN mako_l2cache_find_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    add     x19, x0, #L2C_ENTRIES       /* cur entry */
    mov     x20, x1                     /* hash */
    mov     x21, #0                     /* idx */
.Ll2fh_loop:
    cmp     x21, #MAKO_PCACHE_CAP
    b.hs    .Ll2fh_nf
    ldr     x2, [x19, #L2CE_TICK]
    cbz     x2, .Ll2fh_next
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Ll2fh_found
.Ll2fh_next:
    add     x21, x21, #1
    add     x19, x19, #L2CE_SIZE
    b       .Ll2fh_loop
.Ll2fh_found:
    mov     x0, x21
    b       .Ll2fh_ret
.Ll2fh_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ll2fh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l2cache_find_hash

/* (u64 idx, u64 was_evict) mako_l2cache_select_victim(const MakoL2Cache *c).
 * Leaf: returns first empty slot (idx, 0), else minimum-tick LRU victim (idx, 1). */
FN_BEGIN mako_l2cache_select_victim
    add     x2, x0, #L2C_ENTRIES        /* cur */
    mov     x3, #0                      /* i */
    mov     x4, #0                      /* best_idx */
    mov     x5, #-1                     /* best_tick */
.Ll2sv_loop:
    cmp     x3, #MAKO_PCACHE_CAP
    b.hs    .Ll2sv_evict
    ldr     x6, [x2, #L2CE_TICK]
    cbz     x6, .Ll2sv_empty
    cmp     x6, x5
    csel    x4, x3, x4, lo
    csel    x5, x6, x5, lo
    add     x3, x3, #1
    add     x2, x2, #L2CE_SIZE
    b       .Ll2sv_loop
.Ll2sv_empty:
    mov     x0, x3
    mov     x1, #0
    ret
.Ll2sv_evict:
    mov     x0, x4
    mov     x1, #1
    ret
FN_END mako_l2cache_select_victim

/* i64 mako_l2cache_get_info_by_hash(MakoL2Cache *c, const u8 hash[32], L2BlockInfo *out) */
FN_BEGIN mako_l2cache_get_info_by_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_l2cache_find_hash)
    tbnz    x0, #63, .Ll2gh_miss
    /* idx * 304 = (idx << 8) + (idx << 5) + (idx << 4) */
    lsl     x3, x0, #8
    add     x3, x3, x0, lsl #5
    add     x3, x3, x0, lsl #4
    add     x21, x19, #L2C_ENTRIES
    add     x21, x21, x3
    ldr     x4, [x19, #L2C_TICK]
    add     x4, x4, #1
    mov     x5, #1
    cmp     x4, #0
    csel    x4, x5, x4, eq
    str     x4, [x19, #L2C_TICK]
    str     x4, [x21, #L2CE_TICK]
    ldr     x6, [x19, #L2C_HITS]
    add     x6, x6, #1
    str     x6, [x19, #L2C_HITS]
    mov     x0, x20
    mov     x1, x21
    mov     x2, #L2BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Ll2gh_ret
.Ll2gh_miss:
    ldr     x6, [x19, #L2C_MISSES]
    add     x6, x6, #1
    str     x6, [x19, #L2C_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ll2gh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l2cache_get_info_by_hash

/* i64 mako_l2cache_get_info_by_num(MakoL2Cache *c, u64 number, L2BlockInfo *out)
 * Matches base-ref invariant: only returns entries seeded with MAKO_PCACHE_F_CANON. */
FN_BEGIN mako_l2cache_get_info_by_num
    add     x3, x0, #L2C_ENTRIES
    mov     x4, #0
.Ll2gn_loop:
    cmp     x4, #MAKO_PCACHE_CAP
    b.hs    .Ll2gn_miss
    ldp     x5, x6, [x3, #L2CE_TICK]    /* tick, flags */
    cbz     x5, .Ll2gn_next
    tbz     x6, #0, .Ll2gn_next
    ldr     x7, [x3, #L2BINFO_NUMBER]
    cmp     x7, x1
    b.eq    .Ll2gn_hit
.Ll2gn_next:
    add     x4, x4, #1
    add     x3, x3, #L2CE_SIZE
    b       .Ll2gn_loop
.Ll2gn_hit:
    ldr     x8, [x0, #L2C_TICK]
    add     x8, x8, #1
    mov     x9, #1
    cmp     x8, #0
    csel    x8, x9, x8, eq
    str     x8, [x0, #L2C_TICK]
    str     x8, [x3, #L2CE_TICK]
    ldr     x10, [x0, #L2C_HITS]
    add     x10, x10, #1
    str     x10, [x0, #L2C_HITS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2
    mov     x1, x3
    mov     x2, #L2BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x29, x30, [sp], #16
    mov     x0, #MAKO_OK
    ret
.Ll2gn_miss:
    ldr     x10, [x0, #L2C_MISSES]
    add     x10, x10, #1
    str     x10, [x0, #L2C_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_l2cache_get_info_by_num

/* i64 mako_l2cache_get_syscfg_by_hash(MakoL2Cache *c, const u8 hash[32], SystemConfig *out) */
FN_BEGIN mako_l2cache_get_syscfg_by_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_l2cache_find_hash)
    tbnz    x0, #63, .Ll2gs_miss
    lsl     x3, x0, #8
    add     x3, x3, x0, lsl #5
    add     x3, x3, x0, lsl #4
    add     x21, x19, #L2C_ENTRIES
    add     x21, x21, x3
    ldr     x5, [x21, #L2CE_FLAGS]
    tbz     x5, #1, .Ll2gs_miss         /* MAKO_PCACHE_F_HAS_SYSCFG == 2 */
    ldr     x4, [x19, #L2C_TICK]
    add     x4, x4, #1
    mov     x6, #1
    cmp     x4, #0
    csel    x4, x6, x4, eq
    str     x4, [x19, #L2C_TICK]
    str     x4, [x21, #L2CE_TICK]
    ldr     x7, [x19, #L2C_HITS]
    add     x7, x7, #1
    str     x7, [x19, #L2C_HITS]
    mov     x0, x20
    add     x1, x21, #L2CE_SYSCFG
    mov     x2, #SYSCFG_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Ll2gs_ret
.Ll2gs_miss:
    ldr     x7, [x19, #L2C_MISSES]
    add     x7, x7, #1
    str     x7, [x19, #L2C_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ll2gs_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l2cache_get_syscfg_by_hash

/* i64 mako_l2cache_put(MakoL2Cache *c, const L2BlockInfo *info, const SystemConfig *sc_or_null,
 *                      u64 is_canonical) -> MAKO_OK. */
FN_BEGIN mako_l2cache_put
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* c */
    mov     x20, x1                     /* info */
    mov     x21, x2                     /* sc_or_null */
    cmp     x3, #0
    cset    x22, ne                     /* canon_bit */
    bl      SYM(mako_l2cache_find_hash)
    tbnz    x0, #63, .Ll2p_new
    lsl     x4, x0, #8
    add     x4, x4, x0, lsl #5
    add     x4, x4, x0, lsl #4
    add     x23, x19, #L2C_ENTRIES
    add     x23, x23, x4
    ldr     x24, [x23, #L2CE_FLAGS]
    orr     x24, x24, x22
    b       .Ll2p_store
.Ll2p_new:
    mov     x0, x19
    bl      SYM(mako_l2cache_select_victim)
    lsl     x4, x0, #8
    add     x4, x4, x0, lsl #5
    add     x4, x4, x0, lsl #4
    add     x23, x19, #L2C_ENTRIES
    add     x23, x23, x4
    mov     x24, x22
    cbnz    x1, .Ll2p_evict
    ldr     x5, [x19, #L2C_COUNT]
    add     x5, x5, #1
    str     x5, [x19, #L2C_COUNT]
    b       .Ll2p_store
.Ll2p_evict:
    ldr     x5, [x19, #L2C_EVICTIONS]
    add     x5, x5, #1
    str     x5, [x19, #L2C_EVICTIONS]
.Ll2p_store:
    mov     x0, x23
    mov     x1, x20
    mov     x2, #L2BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    cbz     x21, .Ll2p_fin
    add     x0, x23, #L2CE_SYSCFG
    mov     x1, x21
    mov     x2, #SYSCFG_SIZE
    bl      SYM(mako_bytes_copy)
    orr     x24, x24, #MAKO_PCACHE_F_HAS_SYSCFG
.Ll2p_fin:
    ldr     x5, [x19, #L2C_TICK]
    add     x5, x5, #1
    mov     x6, #1
    cmp     x5, #0
    csel    x5, x6, x5, eq
    str     x5, [x19, #L2C_TICK]
    stp     x5, x24, [x23, #L2CE_TICK]
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_l2cache_put

/* u64 mako_l2cache_invalidate_from(MakoL2Cache *c, u64 min_number) -> cleared_count. */
FN_BEGIN mako_l2cache_invalidate_from
    add     x2, x0, #L2C_ENTRIES
    mov     x3, #0
    mov     x4, #0
    ldr     x5, [x0, #L2C_COUNT]
.Ll2inv_loop:
    cmp     x3, #MAKO_PCACHE_CAP
    b.hs    .Ll2inv_done
    ldr     x6, [x2, #L2CE_TICK]
    cbz     x6, .Ll2inv_next
    ldr     x7, [x2, #L2BINFO_NUMBER]
    cmp     x7, x1
    b.lo    .Ll2inv_next
    stp     xzr, xzr, [x2, #L2CE_TICK]
    add     x4, x4, #1
    cbz     x5, .Ll2inv_next
    sub     x5, x5, #1
.Ll2inv_next:
    add     x3, x3, #1
    add     x2, x2, #L2CE_SIZE
    b       .Ll2inv_loop
.Ll2inv_done:
    str     x5, [x0, #L2C_COUNT]
    mov     x0, x4
    ret
FN_END mako_l2cache_invalidate_from

/* =========================================================================
 * Group 3: Beacon Blob Primary-to-Fallback DA Selector & Beacon JSON Parsers
 * ========================================================================= */

/* i64 mako_blobsel_init(MakoBlobSelector *sel, u64 genesis_time, u64 slot_interval,
 *                       u64 has_fallback) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_blobsel_init
    cbz     x2, .Lbsi_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                     /* genesis_time */
    mov     x21, x2                     /* slot_interval */
    cmp     x3, #0
    cset    x22, ne                     /* has_fallback */
    mov     x1, #BSEL_SIZE
    bl      SYM(mako_bytes_zero)
    stp     x20, x21, [x19, #BSEL_GENESIS_TIME]
    str     x22, [x19, #BSEL_HAS_FALLBACK]
    mov     x4, #MAKO_BLOBSEL_DEF_FAIL_THRESH
    /* 30,000,000,000 = 0x00000006_FC23AC00 */
    movz    x5, #0xAC00
    movk    x5, #0xFC23, lsl #16
    movk    x5, #0x0006, lsl #32
    stp     x4, x5, [x19, #BSEL_PRI_FAIL_THRESH]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blobsel_init

/* u64 mako_blobsel_pick_source(const MakoBlobSelector *sel, u64 now_ns) -> 0(PRI) or 1(FB).
 * Probes primary again once pri_cooldown_ns has elapsed since demotion. */
FN_BEGIN mako_blobsel_pick_source
    ldp     x2, x3, [x0, #BSEL_HAS_FALLBACK]    /* has_fb, fb_active */
    cbz     x2, .Lbsp_pri
    cbz     x3, .Lbsp_pri
    ldp     x4, x5, [x0, #BSEL_PRI_COOLDOWN_NS] /* cooldown, demoted_ns */
    cmp     x1, x5
    b.lo    .Lbsp_fb
    sub     x6, x1, x5
    cmp     x6, x4
    b.hs    .Lbsp_pri
.Lbsp_fb:
    mov     x0, #MAKO_BLOB_SRC_FALLBACK
    ret
.Lbsp_pri:
    mov     x0, #MAKO_BLOB_SRC_PRIMARY
    ret
FN_END mako_blobsel_pick_source

/* u64 mako_blobsel_record_outcome(MakoBlobSelector *sel, u64 src, u64 http_status,
 *                                 u64 now_ns, u64 tried_mask) -> MAKO_BLOB_ACT_*. */
FN_BEGIN mako_blobsel_record_outcome
    stp     x2, x1, [x0, #BSEL_LAST_HTTP_STATUS]
    cmp     x2, #200
    b.ne    .Lbsr_err
    cbnz    x1, .Lbsr_fb_ok
    ldr     x5, [x0, #BSEL_TOTAL_PRI_OK]
    add     x5, x5, #1
    str     x5, [x0, #BSEL_TOTAL_PRI_OK]
    stp     xzr, xzr, [x0, #BSEL_FALLBACK_ACTIVE]
    mov     x0, #MAKO_BLOB_ACT_DONE
    ret
.Lbsr_fb_ok:
    ldr     x5, [x0, #BSEL_TOTAL_FB_OK]
    add     x5, x5, #1
    str     x5, [x0, #BSEL_TOTAL_FB_OK]
    mov     x0, #MAKO_BLOB_ACT_DONE
    ret
.Lbsr_err:
    cmp     x2, #404
    b.ne    .Lbsr_chk_src
    ldr     x5, [x0, #BSEL_TOTAL_SLOT_404]
    add     x5, x5, #1
    str     x5, [x0, #BSEL_TOTAL_SLOT_404]
.Lbsr_chk_src:
    cbnz    x1, .Lbsr_fb_err
    ldr     x5, [x0, #BSEL_TOTAL_PRI_ERR]
    add     x5, x5, #1
    str     x5, [x0, #BSEL_TOTAL_PRI_ERR]
    ldp     x6, x7, [x0, #BSEL_PRI_FAILURES]    /* failures, thresh */
    add     x6, x6, #1
    str     x6, [x0, #BSEL_PRI_FAILURES]
    ldr     x8, [x0, #BSEL_HAS_FALLBACK]
    cbz     x8, .Lbsr_terminal
    cmp     x6, x7
    b.lo    .Lbsr_pri_alt
    mov     x9, #1
    str     x9, [x0, #BSEL_FALLBACK_ACTIVE]
    str     x3, [x0, #BSEL_PRI_DEMOTED_NS]
.Lbsr_pri_alt:
    tbnz    x4, #1, .Lbsr_terminal
    mov     x0, #MAKO_BLOB_ACT_TRY_FALLBACK
    ret
.Lbsr_fb_err:
    ldr     x5, [x0, #BSEL_TOTAL_FB_ERR]
    add     x5, x5, #1
    str     x5, [x0, #BSEL_TOTAL_FB_ERR]
    tbnz    x4, #0, .Lbsr_terminal
    mov     x0, #MAKO_BLOB_ACT_TRY_PRIMARY
    ret
.Lbsr_terminal:
    cmp     x2, #404
    mov     x6, #MAKO_BLOB_ACT_RESET
    mov     x7, #MAKO_BLOB_ACT_RETRY_TEMP
    csel    x0, x6, x7, eq
    ret
FN_END mako_blobsel_record_outcome

/* (i64 cnt_or_err, u64 eff_status) mako_blobsel_try_one(u64 src, const MakoBlobFetchInput *inp,
 *                                  const u8 *vhashes, u64 hash_count, const u8 **out_blobs). */
FN_BEGIN mako_blobsel_try_one
    cbnz    x0, .Lbsto_fb
    ldp     x5, x6, [x1, #BFIN_PRI_SC]
    ldr     x7, [x1, #BFIN_PRI_STATUS]
    b       .Lbsto_run
.Lbsto_fb:
    ldp     x5, x6, [x1, #BFIN_FB_SC]
    ldr     x7, [x1, #BFIN_FB_STATUS]
.Lbsto_run:
    cmp     x7, #200
    b.ne    .Lbsto_http_err
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x4                      /* out_blobs */
    mov     x1, x5                      /* sidecars */
    mov     x4, x3                      /* hash_count */
    mov     x3, x2                      /* expected_hashes */
    mov     x2, x6                      /* sidecar_count */
    bl      SYM(mako_blob_filter_and_validate)
    ldp     x29, x30, [sp], #16
    tbnz    x0, #63, .Lbsto_val_err
    mov     x1, #200
    ret
.Lbsto_val_err:
    mov     x1, #502
    ret
.Lbsto_http_err:
    mov     x0, #MAKO_ERR_IO
    mov     x1, x7
    ret
FN_END mako_blobsel_try_one

/* i64 mako_blobsel_fetch_blobs(MakoBlobSelector *sel, const BlockInfo *l1_blk,
 *                              const u8 *vhashes, u64 hash_count, const MakoBlobFetchInput *inp,
 *                              const u8 **out_blobs, u64 now_ns) -> hash_count or < 0.
 * Primary-to-fallback Beacon DA selector: verifies KZG hashes and maps terminal 404 to -13. */
FN_BEGIN mako_blobsel_fetch_blobs
    cmp     x3, #MAKO_BEACON_MAX_BLOBS
    b.hi    .Lbsfb_bounds
    cbz     x3, .Lbsfb_zero
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* sel */
    mov     x20, x2                     /* vhashes */
    mov     x21, x3                     /* hash_count */
    mov     x22, x4                     /* inp */
    mov     x23, x5                     /* out_blobs */
    mov     x24, x6                     /* now_ns */
    /* Derive Beacon slot = (l1_blk->timestamp - genesis) / slot_interval. */
    ldr     x2, [x1, #BINFO_TIMESTAMP]
    ldp     x0, x1, [x19, #BSEL_GENESIS_TIME]
    bl      SYM(mako_beacon_slot_for_time)
    tbnz    x0, #63, .Lbsfb_ret
    str     x1, [x19, #BSEL_LAST_SLOT]
    /* Attempt 1: pick active source (primary or fallback). */
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_blobsel_pick_source)
    mov     x25, x0                     /* src1 */
    mov     x1, x22
    mov     x2, x20
    mov     x3, x21
    mov     x4, x23
    bl      SYM(mako_blobsel_try_one)
    mov     x26, x0                     /* res1 */
    mov     x2, x1                      /* eff_status1 */
    mov     x0, x19
    mov     x1, x25
    mov     x3, x24
    mov     x4, #1
    lsl     x4, x4, x25                 /* tried_mask = 1 << src1 */
    bl      SYM(mako_blobsel_record_outcome)
    cbz     x0, .Lbsfb_ok1
    cmp     x0, #MAKO_BLOB_ACT_RESET
    b.eq    .Lbsfb_nf
    cmp     x0, #MAKO_BLOB_ACT_RETRY_TEMP
    b.eq    .Lbsfb_io
    /* Attempt 2: alternate source (TRY_FALLBACK => 1, TRY_PRIMARY => 0). */
    cmp     x0, #MAKO_BLOB_ACT_TRY_FALLBACK
    cset    x25, eq                     /* src2 */
    mov     x0, x25
    mov     x1, x22
    mov     x2, x20
    mov     x3, x21
    mov     x4, x23
    bl      SYM(mako_blobsel_try_one)
    mov     x26, x0                     /* res2 */
    mov     x2, x1                      /* eff_status2 */
    mov     x0, x19
    mov     x1, x25
    mov     x3, x24
    mov     x4, #3                      /* both sources tried */
    bl      SYM(mako_blobsel_record_outcome)
    cbz     x0, .Lbsfb_ok1
    cmp     x0, #MAKO_BLOB_ACT_RESET
    b.eq    .Lbsfb_nf
.Lbsfb_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lbsfb_ret
.Lbsfb_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lbsfb_ret
.Lbsfb_ok1:
    mov     x0, x26
.Lbsfb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbsfb_zero:
    mov     x0, #0
    ret
.Lbsfb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_blobsel_fetch_blobs

/* i64 mako_beacon_parse_u64_data_field(const u8 *buf, u64 len, const u8 *key, u64 key_len,
 *                                      u64 *out_val) -> MAKO_OK or MAKO_ERR_INVALID.
 * Parses Beacon API {"data":{"<key>":"<decimal u64>"}}. */
FN_BEGIN mako_beacon_parse_u64_data_field
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp+64]=vo, [sp+72]=vl */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* key */
    mov     x22, x3                     /* key_len */
    mov     x23, x4                     /* out_val */
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, SYM(mako_prv_k_data))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_data))
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbpdf_inv
    mov     x0, x19
    ldr     x1, [sp, #64]               /* data_off */
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbpdf_inv
    ldp     x21, x22, [sp, #64]         /* val_off, val_len */
    add     x0, x19, x21
    mov     x1, x22
    bl      SYM(mako_eng_check_quoted)
    cbnz    x0, .Lbpdf_inv
    add     x0, x19, x21
    add     x0, x0, #1
    sub     x1, x22, #2
    mov     x2, x23
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lbpdf_inv
    mov     x0, #MAKO_OK
    b       .Lbpdf_ret
.Lbpdf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpdf_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_beacon_parse_u64_data_field

/* i64 mako_beacon_parse_genesis(const u8 *buf, u64 len, u64 *out_genesis_time) -> 0 or -1. */
FN_BEGIN mako_beacon_parse_genesis
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x2
    ADR_PAGE(x2, SYM(mako_prv_k_genesis_time))
    ADD_PAGEOFF(x2, SYM(mako_prv_k_genesis_time))
    mov     x3, #12
    bl      SYM(mako_beacon_parse_u64_data_field)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_beacon_parse_genesis

/* i64 mako_beacon_parse_spec(const u8 *buf, u64 len, u64 *out_secs_per_slot) -> 0 or -1. */
FN_BEGIN mako_beacon_parse_spec
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x2
    ADR_PAGE(x2, SYM(mako_prv_k_secs_per_slot))
    ADD_PAGEOFF(x2, SYM(mako_prv_k_secs_per_slot))
    mov     x3, #16
    bl      SYM(mako_beacon_parse_u64_data_field)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_beacon_parse_spec

/* =========================================================================
 * Group 4: L1 JSON-RPC Block & Receipt Response Parsers (RFC 8259 strict)
 * ========================================================================= */

/* u64 mako_l1rpc_is_null(const u8 *buf, u64 off, u64 len) -> 1 iff slice == "null". */
FN_BEGIN mako_l1rpc_is_null
    cmp     x2, #4
    b.ne    .Lln_no
    add     x3, x0, x1
    ldrb    w4, [x3, #0]
    cmp     w4, #'n'
    b.ne    .Lln_no
    ldrb    w4, [x3, #1]
    cmp     w4, #'u'
    b.ne    .Lln_no
    ldrb    w4, [x3, #2]
    cmp     w4, #'l'
    b.ne    .Lln_no
    ldrb    w4, [x3, #3]
    cmp     w4, #'l'
    cset    x0, eq
    ret
.Lln_no:
    mov     x0, #0
    ret
FN_END mako_l1rpc_is_null

/* i64 mako_l1rpc_parse_b256_quoted(const u8 *tok, u64 len, u8 out[32]) -> 0 or -1. */
FN_BEGIN mako_l1rpc_parse_b256_quoted
    cmp     x1, #68
    b.ne    .Lpbq_inv
    ldrb    w3, [x0, #0]
    cmp     w3, #'"'
    b.ne    .Lpbq_inv
    ldrb    w3, [x0, #67]
    cmp     w3, #'"'
    b.ne    .Lpbq_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #1
    mov     x1, #66
    bl      SYM(mako_fmt_parse_b256_0x)
    ldp     x29, x30, [sp], #16
    ret
.Lpbq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1rpc_parse_b256_quoted

/* i64 mako_l1rpc_parse_addr_quoted(const u8 *tok, u64 len, u8 out[20]) -> 0 or -1. */
FN_BEGIN mako_l1rpc_parse_addr_quoted
    cmp     x1, #44
    b.ne    .Lpaq_inv
    ldrb    w3, [x0, #0]
    cmp     w3, #'"'
    b.ne    .Lpaq_inv
    ldrb    w3, [x0, #43]
    cmp     w3, #'"'
    b.ne    .Lpaq_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #1
    mov     x1, #42
    bl      SYM(mako_fmt_parse_addr_0x)
    ldp     x29, x30, [sp], #16
    ret
.Lpaq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1rpc_parse_addr_quoted

/* i64 mako_l1rpc_parse_bytes_quoted(const u8 *tok, u64 len, u8 *dst, u64 dst_cap)
 *   -> decoded byte length or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_l1rpc_parse_bytes_quoted
    cmp     x1, #4
    b.lo    .Lpby_inv
    ldrb    w4, [x0, #0]
    cmp     w4, #'"'
    b.ne    .Lpby_inv
    sub     x5, x1, #1
    ldrb    w4, [x0, x5]
    cmp     w4, #'"'
    b.ne    .Lpby_inv
    ldrb    w4, [x0, #1]
    cmp     w4, #'0'
    b.ne    .Lpby_inv
    ldrb    w4, [x0, #2]
    cmp     w4, #'x'
    b.ne    .Lpby_inv
    sub     x6, x1, #4                  /* hex_len */
    tbnz    x6, #0, .Lpby_inv
    lsr     x7, x6, #1                  /* byte_len */
    cmp     x7, x3
    b.hi    .Lpby_bounds
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x0, #3                  /* src = tok + 3 */
    mov     x0, x2                      /* dst */
    mov     x2, x6                      /* hex_len */
    bl      SYM(mako_hex_decode)
    ldp     x29, x30, [sp], #16
    ret
.Lpby_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lpby_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1rpc_parse_bytes_quoted

/* i64 mako_l1rpc_parse_block_obj(const u8 *buf, u64 obj_off, u64 total_len, BlockInfo *out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses hash, parentHash, number, timestamp. */
FN_BEGIN mako_l1rpc_parse_block_obj
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=vo, [sp+56]=vl */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_off */
    mov     x21, x2                     /* total_len */
    mov     x22, x3                     /* out */
    /* "hash" */
    ADR_PAGE(x3, SYM(mako_prv_k_hash))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_hash))
    mov     x4, #4
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpbo_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #BINFO_HASH
    bl      SYM(mako_l1rpc_parse_b256_quoted)
    cbnz    x0, .Lpbo_inv
    /* "parentHash" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_parent_hash))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_parent_hash))
    mov     x4, #10
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpbo_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #BINFO_PARENT_HASH
    bl      SYM(mako_l1rpc_parse_b256_quoted)
    cbnz    x0, .Lpbo_inv
    /* "number" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_number))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_number))
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpbo_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #BINFO_NUMBER
    bl      SYM(mako_oprpc_parse_hex_u64_quoted)
    cbnz    x0, .Lpbo_inv
    /* "timestamp" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_timestamp))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_timestamp))
    mov     x4, #9
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpbo_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #BINFO_TIMESTAMP
    bl      SYM(mako_oprpc_parse_hex_u64_quoted)
    cbnz    x0, .Lpbo_inv
    mov     x0, #MAKO_OK
    b       .Lpbo_ret
.Lpbo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpbo_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_l1rpc_parse_block_obj

/* i64 mako_l1rpc_parse_block_resp(const u8 *buf, u64 len, BlockInfo *out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND ("result":null), or MAKO_ERR_INVALID. */
FN_BEGIN mako_l1rpc_parse_block_resp
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp+48..111] = MakoRpcResp (64B) */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    mov     x1, #0
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lpbr_inv
    ldr     x4, [sp, #(48 + RPC_RESP_FLAGS)]
    cmp     x4, #RPC_RESP_FLAG_OK
    b.ne    .Lpbr_inv
    ldp     x1, x2, [sp, #(48 + RPC_RESP_RESULT_OFF)]
    mov     x0, x19
    bl      SYM(mako_l1rpc_is_null)
    cbnz    x0, .Lpbr_nf
    mov     x0, x19
    ldr     x1, [sp, #(48 + RPC_RESP_RESULT_OFF)]
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_l1rpc_parse_block_obj)
    b       .Lpbr_ret
.Lpbr_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lpbr_ret
.Lpbr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpbr_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_l1rpc_parse_block_resp

/* i64 mako_l1rpc_parse_log_topics(const u8 *buf, u64 arr_off, u64 total_len, MakoLog *out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses 0..4 B256 topics into out->topics/num_topics. */
FN_BEGIN mako_l1rpc_parse_log_topics
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=cursor, [sp+56]=elem_off, [sp+64]=elem_len */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* total_len */
    mov     x21, x3                     /* out */
    mov     x22, #0                     /* ntopics */
    add     x3, sp, #48
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lplt_inv
.Lplt_loop:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    tbnz    x0, #63, .Lplt_inv
    cbz     x0, .Lplt_done
    cmp     x22, #MAKO_L1RPC_MAX_TOPICS
    b.hs    .Lplt_inv
    ldp     x1, x2, [sp, #56]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x21, #LOG_TOPICS
    add     x2, x2, x22, lsl #5
    bl      SYM(mako_l1rpc_parse_b256_quoted)
    cbnz    x0, .Lplt_inv
    add     x22, x22, #1
    b       .Lplt_loop
.Lplt_done:
    str     x22, [x21, #LOG_NUM_TOPICS]
    mov     x0, #MAKO_OK
    b       .Lplt_ret
.Lplt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lplt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_l1rpc_parse_log_topics

/* i64 mako_l1rpc_parse_log_obj(const u8 *buf, u64 obj_off, u64 total_len,
 *                              MakoLog *out, MakoReceiptArena *arena) -> MAKO_OK or < 0. */
FN_BEGIN mako_l1rpc_parse_log_obj
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=vo, [sp+72]=vl */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_off */
    mov     x21, x2                     /* total_len */
    mov     x22, x3                     /* out */
    mov     x23, x4                     /* arena */
    mov     x0, x22
    mov     x1, #LOG_SIZE
    bl      SYM(mako_bytes_zero)
    /* "address" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_address))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_address))
    mov     x4, #7
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lplo_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #LOG_ADDR
    bl      SYM(mako_l1rpc_parse_addr_quoted)
    cbnz    x0, .Lplo_inv
    /* "topics" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_topics))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_topics))
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lplo_inv
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_l1rpc_parse_log_topics)
    cbnz    x0, .Lplo_inv
    /* "data" -> decode into arena data bump buffer */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_data))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_data))
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lplo_inv
    ldp     x4, x5, [x23, #RARN_DATA_PTR]   /* data_ptr, data_cap */
    ldr     x6, [x23, #RARN_DATA_USED]
    cmp     x6, x5
    b.hi    .Lplo_bounds
    add     x24, x4, x6                 /* dst */
    sub     x3, x5, x6                  /* rem_cap */
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    mov     x2, x24
    bl      SYM(mako_l1rpc_parse_bytes_quoted)
    tbnz    x0, #63, .Lplo_ret
    stp     x24, x0, [x22, #LOG_DATA]
    ldr     x6, [x23, #RARN_DATA_USED]
    add     x6, x6, x0
    str     x6, [x23, #RARN_DATA_USED]
    mov     x0, #MAKO_OK
    b       .Lplo_ret
.Lplo_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lplo_ret
.Lplo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lplo_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_l1rpc_parse_log_obj

/* i64 mako_l1rpc_parse_rcpt_logs(const u8 *buf, u64 arr_off, u64 total_len,
 *                                MakoReceipt *out, MakoReceiptArena *arena) -> MAKO_OK or < 0. */
FN_BEGIN mako_l1rpc_parse_rcpt_logs
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp+80]=cursor, [sp+88]=elem_off, [sp+96]=elem_len */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* total_len */
    mov     x21, x3                     /* out */
    mov     x22, x4                     /* arena */
    ldp     x5, x6, [x22, #RARN_LOGS_PTR]   /* logs_ptr, logs_cap */
    ldr     x7, [x22, #RARN_LOGS_USED]
    cmp     x7, x6
    b.hi    .Lprl_bounds
    /* start_ptr = logs_ptr + logs_used * 176 (176 = 128 + 32 + 16) */
    lsl     x8, x7, #7
    add     x8, x8, x7, lsl #5
    add     x8, x8, x7, lsl #4
    add     x23, x5, x8                 /* start_ptr */
    mov     x24, x23                    /* cur_log_ptr */
    mov     x25, #0                     /* log_count */
    sub     x26, x6, x7                 /* rem_slots */
    add     x3, sp, #80
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lprl_inv
.Lprl_loop:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    add     x3, sp, #88
    add     x4, sp, #96
    bl      SYM(mako_json_arr_next)
    tbnz    x0, #63, .Lprl_inv
    cbz     x0, .Lprl_done
    cmp     x25, #MAKO_L1RPC_MAX_LOGS_PER_RCPT
    b.hs    .Lprl_bounds
    cmp     x25, x26
    b.hs    .Lprl_bounds
    mov     x0, x19
    ldr     x1, [sp, #88]
    mov     x2, x20
    mov     x3, x24
    mov     x4, x22
    bl      SYM(mako_l1rpc_parse_log_obj)
    tbnz    x0, #63, .Lprl_ret
    add     x25, x25, #1
    add     x24, x24, #LOG_SIZE
    b       .Lprl_loop
.Lprl_done:
    ldr     x7, [x22, #RARN_LOGS_USED]
    add     x7, x7, x25
    str     x7, [x22, #RARN_LOGS_USED]
    stp     x23, x25, [x21, #RECEIPT_LOGS]
    mov     x0, #MAKO_OK
    b       .Lprl_ret
.Lprl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lprl_ret
.Lprl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lprl_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_l1rpc_parse_rcpt_logs

/* i64 mako_l1rpc_obj_hex_u64(const u8 *buf, u64 obj_off, u64 total_len, const u8 *key,
 *                            u64 key_len, u64 *out) -> 0, -13 (absent), or -1 (malformed). */
FN_BEGIN mako_l1rpc_obj_hex_u64
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32]=vo, [sp+40]=vl */
    mov     x19, x0                     /* buf */
    mov     x20, x5                     /* out */
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lohu_nf
    ldp     x1, x2, [sp, #32]
    add     x0, x19, x1
    mov     x1, x2
    mov     x2, x20
    bl      SYM(mako_oprpc_parse_hex_u64_quoted)
    cbnz    x0, .Lohu_inv
    mov     x0, #MAKO_OK
    b       .Lohu_ret
.Lohu_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lohu_ret
.Lohu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lohu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1rpc_obj_hex_u64

/* i64 mako_l1rpc_parse_receipt_obj(const u8 *buf, u64 obj_off, u64 total_len,
 *                                  MakoReceipt *out, MakoReceiptArena *arena) -> 0 or < 0. */
FN_BEGIN mako_l1rpc_parse_receipt_obj
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp+64]=vo, [sp+72]=vl, [sp+80]=tmp_u64 */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_off */
    mov     x21, x2                     /* total_len */
    mov     x22, x3                     /* out */
    mov     x23, x4                     /* arena */
    mov     x0, x22
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    /* Optional "status" (0x0 or 0x1). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_status))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_status))
    mov     x4, #6
    add     x5, sp, #80
    bl      SYM(mako_l1rpc_obj_hex_u64)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lpro_gas
    cbnz    x0, .Lpro_inv
    ldr     x4, [sp, #80]
    cmp     x4, #1
    b.hi    .Lpro_inv
    mov     x5, #RECEIPT_FLAG_STATUS
    stp     x5, x4, [x22, #RECEIPT_FLAGS]
.Lpro_gas:
    /* Required "cumulativeGasUsed". */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_cum_gas))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_cum_gas))
    mov     x4, #17
    add     x5, x22, #RECEIPT_CUM_GAS
    bl      SYM(mako_l1rpc_obj_hex_u64)
    cbnz    x0, .Lpro_inv
    /* Optional "type". */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_type))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_type))
    mov     x4, #4
    add     x5, x22, #RECEIPT_TX_TYPE
    bl      SYM(mako_l1rpc_obj_hex_u64)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lpro_logs
    cbnz    x0, .Lpro_inv
.Lpro_logs:
    /* Required "logs" array. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_prv_k_logs))
    ADD_PAGEOFF(x3, SYM(mako_prv_k_logs))
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpro_inv
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_l1rpc_parse_rcpt_logs)
    b       .Lpro_ret
.Lpro_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpro_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_l1rpc_parse_receipt_obj

/* i64 mako_l1rpc_parse_receipts_resp(const u8 *buf, u64 len, MakoReceipt *out_rcpts,
 *                                    u64 rcpt_cap, MakoReceiptArena *arena)
 *   -> receipt_count (>=0), MAKO_ERR_NOT_FOUND ("result":null), or < 0. */
FN_BEGIN mako_l1rpc_parse_receipts_resp
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp+80..143]=MakoRpcResp(64B), [sp+144]=cursor, [sp+152]=elem_off, [sp+160]=elem_len */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* cur_rcpt */
    mov     x22, x3                     /* rcpt_cap */
    mov     x23, x4                     /* arena */
    mov     x24, #0                     /* rcpt_count */
    mov     x1, #0
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lprr_inv
    ldr     x4, [sp, #(80 + RPC_RESP_FLAGS)]
    cmp     x4, #RPC_RESP_FLAG_OK
    b.ne    .Lprr_inv
    ldp     x1, x2, [sp, #(80 + RPC_RESP_RESULT_OFF)]
    mov     x0, x19
    bl      SYM(mako_l1rpc_is_null)
    cbnz    x0, .Lprr_nf
    mov     x0, x19
    ldr     x1, [sp, #(80 + RPC_RESP_RESULT_OFF)]
    mov     x2, x20
    add     x3, sp, #144
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lprr_inv
.Lprr_loop:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #144
    add     x3, sp, #152
    add     x4, sp, #160
    bl      SYM(mako_json_arr_next)
    tbnz    x0, #63, .Lprr_inv
    cbz     x0, .Lprr_done
    cmp     x24, #MAKO_L1RPC_MAX_RCPTS
    b.hs    .Lprr_bounds
    cmp     x24, x22
    b.hs    .Lprr_bounds
    mov     x0, x19
    ldr     x1, [sp, #152]
    mov     x2, x20
    mov     x3, x21
    mov     x4, x23
    bl      SYM(mako_l1rpc_parse_receipt_obj)
    tbnz    x0, #63, .Lprr_ret
    add     x24, x24, #1
    add     x21, x21, #RECEIPT_SIZE
    b       .Lprr_loop
.Lprr_done:
    mov     x0, x24
    b       .Lprr_ret
.Lprr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lprr_ret
.Lprr_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lprr_ret
.Lprr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lprr_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_l1rpc_parse_receipts_resp
