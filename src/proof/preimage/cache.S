/* Bounded CachingOracle wrapping MakoWitnessStore + IoVtable preimage/hint client. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../mpt/mpt_defs.inc"
#include "preimage_defs.inc"

/* void mako_preimage_cache_init(co, oracle_vt, hint_vt, store). */
FN_BEGIN mako_preimage_cache_init
    stp     x1, x2, [x0, #CORA_ORACLE_VT]
    stp     x3, xzr, [x0, #CORA_STORE]
    stp     xzr, xzr, [x0, #CORA_MISSES]
    stp     xzr, xzr, [x0, #CORA_HINTS_SENT]
    ret
FN_END mako_preimage_cache_init

/* void mako_preimage_cache_flush(MakoCachingOracle *co).
 * Implements FlushableCache::flush: clears store entries & arena and bumps eviction count. */
FN_BEGIN mako_preimage_cache_flush
    ldr     x1, [x0, #CORA_STORE]
    str     xzr, [x1, #WSTORE_ENTRIES_LEN]
    str     xzr, [x1, #WSTORE_DATA_LEN]
    ldr     x2, [x0, #CORA_EVICTIONS]
    add     x2, x2, #1
    str     x2, [x0, #CORA_EVICTIONS]
    ret
FN_END mako_preimage_cache_flush

/* void mako_preimage_cache_insert(MakoCachingOracle *co, key[32], val, val_len).
 * Best-effort bounded insert: flushes cache once if full and retries. */
FN_BEGIN mako_preimage_cache_insert
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0             /* co */
    mov     x20, x1             /* key */
    mov     x21, x2             /* val */
    mov     x22, x3             /* val_len */
    ldr     x0, [x19, #CORA_STORE]
    bl      SYM(mako_mpt_store_put)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lpci_done
    mov     x0, x19
    bl      SYM(mako_preimage_cache_flush)
    ldr     x0, [x19, #CORA_STORE]
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_mpt_store_put)
.Lpci_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_preimage_cache_insert

/* i64 mako_preimage_cache_hint(MakoCachingOracle *co, const u8 *hint, u64 len) -> 0 / ERR. */
FN_BEGIN mako_preimage_cache_hint
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    ldr     x0, [x19, #CORA_HINT_VT]
    bl      SYM(mako_preimage_hint_write)
    cbnz    x0, .Lpch_ret
    ldr     x1, [x19, #CORA_HINTS_SENT]
    add     x1, x1, #1
    str     x1, [x19, #CORA_HINTS_SENT]
    mov     x0, #MAKO_OK
.Lpch_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_preimage_cache_hint

/* i64 mako_preimage_cache_get(co, key[32], buf, cap, *out_len) -> 0 / ERR.
 * Serves from store on hit (zero oracle I/O), else fetches from IoVtable and caches. */
FN_BEGIN mako_preimage_cache_get
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp,#64]=cached_ptr, [sp,#72]=cached_len */
    mov     x19, x0             /* co */
    mov     x20, x1             /* key */
    mov     x21, x2             /* buf */
    mov     x22, x3             /* cap */
    mov     x23, x4             /* out_len */
    ldr     x0, [x19, #CORA_STORE]
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lpcg_miss
    ldr     x2, [sp, #72]       /* cached_len */
    cmp     x2, x22
    b.hi    .Lpcg_bounds
    mov     x0, x21
    ldr     x1, [sp, #64]
    mov     x3, #MAKO_OK
    bl      SYM(mako_preimage_copy_ret)
    ldr     x2, [sp, #72]
    str     x2, [x23]
    ldr     x1, [x19, #CORA_HITS]
    add     x1, x1, #1
    str     x1, [x19, #CORA_HITS]
    mov     x0, #MAKO_OK
    b       .Lpcg_ret
.Lpcg_miss:
    ldr     x0, [x19, #CORA_ORACLE_VT]
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_preimage_oracle_get)
    cbnz    x0, .Lpcg_ret
    ldr     x1, [x19, #CORA_MISSES]
    add     x1, x1, #1
    str     x1, [x19, #CORA_MISSES]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x23]
    bl      SYM(mako_preimage_cache_insert)
    mov     x0, #MAKO_OK
    b       .Lpcg_ret
.Lpcg_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpcg_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_preimage_cache_get

/* i64 mako_preimage_cache_get_exact(co, key[32], buf, exact_len) -> 0 / ERR. */
FN_BEGIN mako_preimage_cache_get_exact
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=cached_ptr, [sp,#56]=cached_len */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ldr     x0, [x19, #CORA_STORE]
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lpce_miss
    ldr     x2, [sp, #56]
    cmp     x2, x22
    b.ne    .Lpce_bounds
    mov     x0, x21
    ldr     x1, [sp, #48]
    mov     x3, #MAKO_OK
    bl      SYM(mako_preimage_copy_ret)
    ldr     x1, [x19, #CORA_HITS]
    add     x1, x1, #1
    str     x1, [x19, #CORA_HITS]
    mov     x0, #MAKO_OK
    b       .Lpce_ret
.Lpce_miss:
    ldr     x0, [x19, #CORA_ORACLE_VT]
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_preimage_oracle_get_exact)
    cbnz    x0, .Lpce_ret
    ldr     x1, [x19, #CORA_MISSES]
    add     x1, x1, #1
    str     x1, [x19, #CORA_MISSES]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_preimage_cache_insert)
    mov     x0, #MAKO_OK
    b       .Lpce_ret
.Lpce_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpce_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_preimage_cache_get_exact
