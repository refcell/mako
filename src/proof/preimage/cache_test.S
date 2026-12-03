/* Native AArch64 tests for CachingOracle (cache hit, miss, eviction flush, exact-len check). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../mpt/mpt_defs.inc"
#include "preimage_defs.inc"

/* Mock oracle ctx (32 bytes): [0]=calls, [8]=resp_pos, [16]=hdr_be8, [24]=payload_u64. */
FN_LOCAL L_co_mock_write
    ldr     x3, [x0, #0]
    add     x3, x3, #1
    str     x3, [x0, #0]
    str     xzr, [x0, #8]
    mov     x0, x2
    ret

FN_LOCAL L_co_mock_read
    /* Serves 8-byte BE len (8) + 8-byte payload_u64 = 16 bytes total. */
    ldr     x3, [x0, #8]
    mov     x4, #16
    cmp     x3, x4
    b.hs    .Lcmr_eof2
    sub     x4, x4, x3
    cmp     x2, x4
    csel    x2, x2, x4, lo
    add     x5, x0, #16
    add     x5, x5, x3
    mov     x6, #0
.Lcmr_cp2:
    cmp     x6, x2
    b.hs    .Lcmr_done2
    ldrb    w7, [x5, x6]
    strb    w7, [x1, x6]
    add     x6, x6, #1
    b       .Lcmr_cp2
.Lcmr_done2:
    add     x3, x3, x2
    str     x3, [x0, #8]
    mov     x0, x2
    ret
.Lcmr_eof2:
    mov     x0, #0
    ret

FN_BEGIN mako_test_preimage_caching_oracle
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..95]   MakoCachingOracle (64B)
     * [96..143]  MakoWitnessStore (48B)
     * [144..207] entries[1] (64B — cap=1 to test eviction!)
     * [208..271] data_arena (64B)
     * [272..335] IoVtable (64B)
     * [336..367] mock_ctx (32B)
     * [368..399] key1 (32B)
     * [400..431] key2 (32B)
     * [432..463] buf (32B)
     * [464..471] out_len */

    /* Init 1-slot store + mock oracle IoVtable. */
    add     x0, sp, #96
    add     x1, sp, #144
    mov     x2, #1              /* cap=1 forces eviction on 2nd distinct key! */
    add     x3, sp, #208
    mov     x4, #64
    bl      SYM(mako_mpt_store_init)

    add     x1, sp, #336
    stp     xzr, xzr, [x1, #0]
    mov     x2, #8
    rev     x2, x2
    movz    x3, #0xbeef
    movk    x3, #0xdead, lsl #16
    stp     x2, x3, [x1, #16]

    str     x1, [sp, #272 + IO_VT_CTX]
    adr     x2, L_co_mock_write
    str     x2, [sp, #272 + IO_VT_WRITE]
    adr     x2, L_co_mock_read
    str     x2, [sp, #272 + IO_VT_READ]

    add     x0, sp, #32
    add     x1, sp, #272
    add     x2, sp, #272
    add     x3, sp, #96
    bl      SYM(mako_preimage_cache_init)

    add     x0, sp, #368
    mov     x1, #1
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #400
    mov     x1, #2
    bl      SYM(mako_preimage_key_local)

    /* 1. First get(key1) -> MISS (oracle calls=1, misses=1, hits=0). */
    add     x0, sp, #32
    add     x1, sp, #368
    add     x2, sp, #432
    mov     x3, #32
    add     x4, sp, #464
    bl      SYM(mako_preimage_cache_get)
    cbnz    x0, .Ltpco_fail
    ldr     x0, [sp, #464]
    cmp     x0, #8
    b.ne    .Ltpco_fail
    ldr     x0, [sp, #336]      /* mock write calls == 1 */
    cmp     x0, #1
    b.ne    .Ltpco_fail

    /* 2. Second get(key1) -> HIT (oracle calls STILL 1, hits=1!). */
    add     x0, sp, #32
    add     x1, sp, #368
    add     x2, sp, #432
    mov     x3, #32
    add     x4, sp, #464
    bl      SYM(mako_preimage_cache_get)
    cbnz    x0, .Ltpco_fail
    ldr     x0, [sp, #336]      /* STILL 1 — zero host I/O! */
    cmp     x0, #1
    b.ne    .Ltpco_fail
    ldr     x0, [sp, #32 + CORA_HITS]
    cmp     x0, #1
    b.ne    .Ltpco_fail

    /* 3. get_exact(key1, 8) -> HIT (hits=2); wrong len 7 -> MAKO_ERR_BOUNDS! */
    add     x0, sp, #32
    add     x1, sp, #368
    add     x2, sp, #432
    mov     x3, #8
    bl      SYM(mako_preimage_cache_get_exact)
    cbnz    x0, .Ltpco_fail
    add     x0, sp, #32
    add     x1, sp, #368
    add     x2, sp, #432
    mov     x3, #7
    bl      SYM(mako_preimage_cache_get_exact)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltpco_fail

    /* 4. get(key2) -> MISS + cache full -> automatic flush (evictions=1, misses=2)! */
    add     x0, sp, #32
    add     x1, sp, #400
    add     x2, sp, #432
    mov     x3, #32
    add     x4, sp, #464
    bl      SYM(mako_preimage_cache_get)
    cbnz    x0, .Ltpco_fail
    ldr     x0, [sp, #32 + CORA_EVICTIONS]
    cmp     x0, #1
    b.ne    .Ltpco_fail
    ldr     x0, [sp, #32 + CORA_MISSES]
    cmp     x0, #2
    b.ne    .Ltpco_fail

    mov     x0, #0
    b       .Ltpco_done
.Ltpco_fail:
    mov     x0, #1
.Ltpco_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_preimage_caching_oracle
