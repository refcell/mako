/* Unit tests, JSON-RPC / Beacon vectors, & 128-round seeded PRNG fuzz for
 * src/consensus/derive/providers_cache.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

.section __TEXT,__const
.p2align 3

.Lgen_json:
    .ascii  "{\"data\":{\"genesis_time\":\"1606824023\",\"genesis_validators_root\":\"0x4b36\"}}"
.Lgen_json_end:

.Lspec_json:
    .ascii  "{\"data\":{\"PRESET_BASE\":\"mainnet\",\"SECONDS_PER_SLOT\":\"12\"}}"
.Lspec_json_end:

.Lbad_gen_json:
    .ascii  "{\"data\":{\"genesis_time\":1606824023}}"
.Lbad_gen_json_end:

.Lblk_json:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
    .ascii  "\"hash\":\"0x1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii  "\"parentHash\":\"0x2222222222222222222222222222222222222222222222222222222222222222\","
    .ascii  "\"number\":\"0x123456\","
    .ascii  "\"timestamp\":\"0x65f00000\"}}"
.Lblk_json_end:

.Lnull_json:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}"
.Lnull_json_end:

.Lerr_json:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"err\"}}"
.Lerr_json_end:

.Lrcpts_json:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":["
    .ascii  "{\"status\":\"0x1\",\"cumulativeGasUsed\":\"0x5208\",\"type\":\"0x2\",\"logs\":["
    .ascii  "{\"address\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    .ascii  "\"topics\":[\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
    .ascii  "\"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"],"
    .ascii  "\"data\":\"0xdeadbeef\"},"
    .ascii  "{\"address\":\"0x1234567890abcdef1234567890abcdef12345678\","
    .ascii  "\"topics\":[],\"data\":\"0x\"}"
    .ascii  "]},"
    .ascii  "{\"cumulativeGasUsed\":\"0xa410\",\"logs\":[]}"
    .ascii  "]}"
.Lrcpts_json_end:

.Lbad_topics_json:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":["
    .ascii  "{\"status\":\"0x1\",\"cumulativeGasUsed\":\"0x1\",\"logs\":[{"
    .ascii  "\"address\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    .ascii  "\"topics\":["
    .ascii  "\"0x0101010101010101010101010101010101010101010101010101010101010101\","
    .ascii  "\"0x0202020202020202020202020202020202020202020202020202020202020202\","
    .ascii  "\"0x0303030303030303030303030303030303030303030303030303030303030303\","
    .ascii  "\"0x0404040404040404040404040404040404040404040404040404040404040404\","
    .ascii  "\"0x0505050505050505050505050505050505050505050505050505050505050505\"],"
    .ascii  "\"data\":\"0x\"}]}]}"
.Lbad_topics_json_end:

.bss
.p2align 4
.Ll1_cache_buf:     .space L1C_SIZE
.Ll2_cache_buf:     .space L2C_SIZE
.Lbsel_buf:         .space BSEL_SIZE
.Lrcpt_buf:         .space (RECEIPT_SIZE * 4)
.Llog_buf:          .space (LOG_SIZE * 8)
.Ldata_buf:         .space 256
.Lpri_blob_dummy:   .space 64
.Lfb_blob_dummy:    .space 64
.Lprng_buf:         .space 32

.text

/* Helper: make synthetic BlockInfo with number = x1, hash[0..7] = x1 ^ 0xA5A5, ts = 1000+x1. */
.Lmake_l1_blk:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x3, #0xA5A5
    eor     x4, x20, x3
    str     x4, [x19, #BINFO_HASH]
    str     x20, [x19, #BINFO_NUMBER]
    add     x5, x20, #1000
    str     x5, [x19, #BINFO_TIMESTAMP]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: make synthetic L2BlockInfo with number = x1, hash[0..7] = x1 ^ 0x5A5A. */
.Lmake_l2_blk:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #L2BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x3, #0x5A5A
    eor     x4, x20, x3
    str     x4, [x19, #L2BINFO_HASH]
    str     x20, [x19, #L2BINFO_NUMBER]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 1: Pipeline error classifiers + L1 & L2 bounded LRU caches (hit, miss, evict, reorg). */
FN_BEGIN mako_test_prov_l1_l2_caches
    sub     sp, sp, #512
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+64..143]=blk(80), [sp+144..223]=out_l1(80), [sp+224..351]=l2blk(128),
     * [sp+352..511]=sc(160) */
    /* Error classifiers. */
    mov     x0, #0
    mov     x1, #1
    bl      SYM(mako_l1prov_err_kind)
    cbnz    x0, .Lt1_fail
    mov     x0, #MAKO_ERR_NOT_FOUND
    mov     x1, #1
    bl      SYM(mako_l1prov_err_kind)
    cmp     x0, #MAKO_PERR_RESET
    b.ne    .Lt1_fail
    mov     x0, #MAKO_ERR_NOT_FOUND
    mov     x1, #0
    bl      SYM(mako_l1prov_err_kind)
    cmp     x0, #MAKO_PERR_TEMP
    b.ne    .Lt1_fail
    mov     x0, #MAKO_ERR_NOT_FOUND
    bl      SYM(mako_l2prov_err_kind)
    cmp     x0, #MAKO_PERR_RESET
    b.ne    .Lt1_fail
    mov     x0, #MAKO_ERR_IO
    bl      SYM(mako_l2prov_err_kind)
    cmp     x0, #MAKO_PERR_TEMP
    b.ne    .Lt1_fail

    /* L1 cache init + non-canonical put vs canonical lookup. */
    ADR_PAGE(x19, .Ll1_cache_buf)
    ADD_PAGEOFF(x19, .Ll1_cache_buf)
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_l1cache_init)
    cbnz    x0, .Lt1_fail
    ldr     x1, [x19, #L1C_TRUST_RPC]
    cmp     x1, #1
    b.ne    .Lt1_fail

    /* Insert block 100 as non-canonical: hash hit, num miss. */
    add     x0, sp, #64
    mov     x1, #100
    bl      .Lmake_l1_blk
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #0
    bl      SYM(mako_l1cache_put)
    cbnz    x0, .Lt1_fail
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_num)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lt1_fail
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_hash)
    cbnz    x0, .Lt1_fail
    ldr     x1, [sp, #(144 + BINFO_NUMBER)]
    cmp     x1, #100
    b.ne    .Lt1_fail

    /* Upgrade block 100 to canonical -> now get_by_num hits. */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_l1cache_put)
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_num)
    cbnz    x0, .Lt1_fail

    /* Fill remaining 31 slots (101..131), touch 100 so 101 is LRU, then insert 132. */
    mov     x21, #101
.Lt1_fill:
    cmp     x21, #132
    b.hs    .Lt1_fill_done
    add     x0, sp, #64
    mov     x1, x21
    bl      .Lmake_l1_blk
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_l1cache_put)
    add     x21, x21, #1
    b       .Lt1_fill
.Lt1_fill_done:
    ldr     x1, [x19, #L1C_COUNT]
    cmp     x1, #32
    b.ne    .Lt1_fail
    /* Touch block 100 so block 101 becomes oldest LRU. */
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_num)
    cbnz    x0, .Lt1_fail
    /* Insert block 132 -> evicts block 101, keeps 100! */
    add     x0, sp, #64
    mov     x1, #132
    bl      .Lmake_l1_blk
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_l1cache_put)
    ldr     x1, [x19, #L1C_EVICTIONS]
    cmp     x1, #1
    b.ne    .Lt1_fail
    mov     x0, x19
    mov     x1, #101
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_num)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lt1_fail
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_num)
    cbnz    x0, .Lt1_fail

    /* Invalidate >= 120 -> clears 120..132 (13 entries), leaves count == 19. */
    mov     x0, x19
    mov     x1, #120
    bl      SYM(mako_l1cache_invalidate_from)
    cmp     x0, #13
    b.ne    .Lt1_fail
    ldr     x1, [x19, #L1C_COUNT]
    cmp     x1, #19
    b.ne    .Lt1_fail

    /* L2 cache: put info without syscfg, check syscfg miss, then upgrade w/ syscfg. */
    ADR_PAGE(x20, .Ll2_cache_buf)
    ADD_PAGEOFF(x20, .Ll2_cache_buf)
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_l2cache_init)
    cbnz    x0, .Lt1_fail
    add     x0, sp, #224
    mov     x1, #500
    bl      .Lmake_l2_blk
    mov     x0, x20
    add     x1, sp, #224
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_l2cache_put)
    cbnz    x0, .Lt1_fail
    mov     x0, x20
    add     x1, sp, #224
    add     x2, sp, #352
    bl      SYM(mako_l2cache_get_syscfg_by_hash)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lt1_fail
    /* Now attach SystemConfig with gas_limit = 30000000. */
    add     x0, sp, #352
    mov     x1, #SYSCFG_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x3, #0xC380
    movk    x3, #0x01C9, lsl #16        /* 30,000,000 */
    str     x3, [sp, #(352 + SYSCFG_GAS_LIMIT)]
    mov     x0, x20
    add     x1, sp, #224
    add     x2, sp, #352
    mov     x3, #1
    bl      SYM(mako_l2cache_put)
    /* Read back syscfg & info by number. */
    add     x0, sp, #352
    mov     x1, #SYSCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x20
    add     x1, sp, #224
    add     x2, sp, #352
    bl      SYM(mako_l2cache_get_syscfg_by_hash)
    cbnz    x0, .Lt1_fail
    ldr     x4, [sp, #(352 + SYSCFG_GAS_LIMIT)]
    movz    x3, #0xC380
    movk    x3, #0x01C9, lsl #16
    cmp     x4, x3
    b.ne    .Lt1_fail
    mov     x0, x20
    mov     x1, #500
    add     x2, sp, #224
    bl      SYM(mako_l2cache_get_info_by_num)
    cbnz    x0, .Lt1_fail
    mov     x0, x20
    mov     x1, #500
    bl      SYM(mako_l2cache_invalidate_from)
    cmp     x0, #1
    b.ne    .Lt1_fail

    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #512
    ret
FN_END mako_test_prov_l1_l2_caches

/* Test 2: Beacon Blob Primary-to-Fallback DA selector + Beacon JSON parsers. */
FN_BEGIN mako_test_prov_blob_fallback
    sub     sp, sp, #512
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+64..143]=l1_blk(80), [sp+144..255]=pri_sc(112), [sp+256..367]=fb_sc(112),
     * [sp+368..399]=vhash(32), [sp+400..447]=bfin(48), [sp+448..463]=out_blobs(16), [sp+464]=val */
    ADR_PAGE(x19, .Lbsel_buf)
    ADD_PAGEOFF(x19, .Lbsel_buf)
    /* Reject slot_interval == 0. */
    mov     x0, x19
    mov     x1, #1000
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_blobsel_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail

    /* Init valid selector: genesis=1000, slot=12, has_fallback=1. */
    mov     x0, x19
    mov     x1, #1000
    mov     x2, #12
    mov     x3, #1
    bl      SYM(mako_blobsel_init)
    cbnz    x0, .Lt2_fail

    /* Prepare L1 block at ts = 1000 + 12*42 = 1504 -> slot 42. */
    add     x0, sp, #64
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x3, #1504
    str     x3, [sp, #(64 + BINFO_TIMESTAMP)]

    /* Prepare primary & fallback sidecars with identical valid KZG commitment -> vhash. */
    add     x0, sp, #144
    mov     x1, #(BSIDE_SIZE * 2)
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x20, .Lpri_blob_dummy)
    ADD_PAGEOFF(x20, .Lpri_blob_dummy)
    ADR_PAGE(x21, .Lfb_blob_dummy)
    ADD_PAGEOFF(x21, .Lfb_blob_dummy)
    str     x20, [sp, #(144 + BSIDE_BLOB_PTR)]
    str     x21, [sp, #(256 + BSIDE_BLOB_PTR)]
    mov     w3, #0xAB
    strb    w3, [sp, #(144 + BSIDE_COMMITMENT)]
    strb    w3, [sp, #(256 + BSIDE_COMMITMENT)]
    /* Compute real KZG versioned hash for commitment. */
    add     x0, sp, #368
    add     x1, sp, #(144 + BSIDE_COMMITMENT)
    bl      SYM(mako_eip4844_kzg_to_versioned_hash)

    /* Case A: Primary 200 OK -> serves primary, last_slot == 42. */
    add     x3, sp, #144
    mov     x4, #1
    mov     x5, #200
    stp     x3, x4, [sp, #(400 + BFIN_PRI_SC)]
    str     x5, [sp, #(400 + BFIN_PRI_STATUS)]
    add     x3, sp, #256
    stp     x3, x4, [sp, #(400 + BFIN_FB_SC)]
    str     x5, [sp, #(400 + BFIN_FB_STATUS)]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #368
    mov     x3, #1
    add     x4, sp, #400
    add     x5, sp, #448
    mov     x6, #1000
    bl      SYM(mako_blobsel_fetch_blobs)
    cmp     x0, #1
    b.ne    .Lt2_fail
    ldr     x1, [sp, #448]
    cmp     x1, x20
    b.ne    .Lt2_fail
    ldr     x1, [x19, #BSEL_LAST_SLOT]
    cmp     x1, #42
    b.ne    .Lt2_fail

    /* Case B: Primary 503, Fallback 200 -> fails over to fallback! */
    mov     x5, #503
    str     x5, [sp, #(400 + BFIN_PRI_STATUS)]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #368
    mov     x3, #1
    add     x4, sp, #400
    add     x5, sp, #448
    mov     x6, #2000
    bl      SYM(mako_blobsel_fetch_blobs)
    cmp     x0, #1
    b.ne    .Lt2_fail
    ldr     x1, [sp, #448]
    cmp     x1, x21
    b.ne    .Lt2_fail

    /* Case C: 2 more primary failures -> demotes primary (fallback_active == 1). */
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #368
    mov     x3, #1
    add     x4, sp, #400
    add     x5, sp, #448
    mov     x6, #3000
    bl      SYM(mako_blobsel_fetch_blobs)
    cmp     x0, #1
    b.ne    .Lt2_fail
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #368
    mov     x3, #1
    add     x4, sp, #400
    add     x5, sp, #448
    mov     x6, #4000
    bl      SYM(mako_blobsel_fetch_blobs)
    cmp     x0, #1
    b.ne    .Lt2_fail
    ldr     x1, [x19, #BSEL_FALLBACK_ACTIVE]
    cmp     x1, #1
    b.ne    .Lt2_fail
    /* During cooldown (t=5000 < 4000+30e9), pick_source picks FALLBACK(1). */
    mov     x0, x19
    mov     x1, #5000
    bl      SYM(mako_blobsel_pick_source)
    cmp     x0, #MAKO_BLOB_SRC_FALLBACK
    b.ne    .Lt2_fail
    /* After 30s cooldown, pick_source probes PRIMARY(0) and primary 200 restores it. */
    movz    x22, #0xC000
    movk    x22, #0xFC23, lsl #16
    movk    x22, #0x0006, lsl #32       /* > 4000 + 30_000_000_000 */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_blobsel_pick_source)
    cmp     x0, #MAKO_BLOB_SRC_PRIMARY
    b.ne    .Lt2_fail
    mov     x5, #200
    str     x5, [sp, #(400 + BFIN_PRI_STATUS)]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #368
    mov     x3, #1
    add     x4, sp, #400
    add     x5, sp, #448
    mov     x6, x22
    bl      SYM(mako_blobsel_fetch_blobs)
    cmp     x0, #1
    b.ne    .Lt2_fail
    ldr     x1, [x19, #BSEL_FALLBACK_ACTIVE]
    cbnz    x1, .Lt2_fail

    /* Case D: Both 404 -> returns MAKO_ERR_NOT_FOUND (-13). */
    mov     x5, #404
    str     x5, [sp, #(400 + BFIN_PRI_STATUS)]
    str     x5, [sp, #(400 + BFIN_FB_STATUS)]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #368
    mov     x3, #1
    add     x4, sp, #400
    add     x5, sp, #448
    mov     x6, x22
    bl      SYM(mako_blobsel_fetch_blobs)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lt2_fail

    /* Beacon JSON genesis & spec parsers. */
    ADR_PAGE(x0, .Lgen_json)
    ADD_PAGEOFF(x0, .Lgen_json)
    ADR_PAGE(x1, .Lgen_json_end)
    ADD_PAGEOFF(x1, .Lgen_json_end)
    sub     x1, x1, x0
    add     x2, sp, #464
    bl      SYM(mako_beacon_parse_genesis)
    cbnz    x0, .Lt2_fail
    ldr     x1, [sp, #464]
    movz    x2, #0x3057
    movk    x2, #0x5FC6, lsl #16        /* 1606824023 = 0x5FC63057 */
    cmp     x1, x2
    b.ne    .Lt2_fail
    ADR_PAGE(x0, .Lspec_json)
    ADD_PAGEOFF(x0, .Lspec_json)
    ADR_PAGE(x1, .Lspec_json_end)
    ADD_PAGEOFF(x1, .Lspec_json_end)
    sub     x1, x1, x0
    add     x2, sp, #464
    bl      SYM(mako_beacon_parse_spec)
    cbnz    x0, .Lt2_fail
    ldr     x1, [sp, #464]
    cmp     x1, #12
    b.ne    .Lt2_fail
    /* Unquoted genesis_time must fail closed. */
    ADR_PAGE(x0, .Lbad_gen_json)
    ADD_PAGEOFF(x0, .Lbad_gen_json)
    ADR_PAGE(x1, .Lbad_gen_json_end)
    ADD_PAGEOFF(x1, .Lbad_gen_json_end)
    sub     x1, x1, x0
    add     x2, sp, #464
    bl      SYM(mako_beacon_parse_genesis)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail

    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #512
    ret
FN_END mako_test_prov_blob_fallback

/* Test 3: L1 JSON-RPC block & receipt response parsers. */
FN_BEGIN mako_test_prov_l1rpc_block_receipts
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..127]=BlockInfo(80), [sp+128..175]=MakoReceiptArena(48) */
    ADR_PAGE(x0, .Lblk_json)
    ADD_PAGEOFF(x0, .Lblk_json)
    ADR_PAGE(x1, .Lblk_json_end)
    ADD_PAGEOFF(x1, .Lblk_json_end)
    sub     x1, x1, x0
    add     x2, sp, #48
    bl      SYM(mako_l1rpc_parse_block_resp)
    cbnz    x0, .Lt3_fail
    ldrb    w1, [sp, #(48 + BINFO_HASH)]
    cmp     w1, #0x11
    b.ne    .Lt3_fail
    ldrb    w1, [sp, #(48 + BINFO_PARENT_HASH)]
    cmp     w1, #0x22
    b.ne    .Lt3_fail
    ldr     x1, [sp, #(48 + BINFO_NUMBER)]
    movz    x2, #0x3456
    movk    x2, #0x0012, lsl #16
    cmp     x1, x2
    b.ne    .Lt3_fail
    ldr     x1, [sp, #(48 + BINFO_TIMESTAMP)]
    movz    x2, #0x0000
    movk    x2, #0x65f0, lsl #16
    cmp     x1, x2
    b.ne    .Lt3_fail

    /* "result":null -> MAKO_ERR_NOT_FOUND; RPC error -> MAKO_ERR_INVALID. */
    ADR_PAGE(x0, .Lnull_json)
    ADD_PAGEOFF(x0, .Lnull_json)
    ADR_PAGE(x1, .Lnull_json_end)
    ADD_PAGEOFF(x1, .Lnull_json_end)
    sub     x1, x1, x0
    add     x2, sp, #48
    bl      SYM(mako_l1rpc_parse_block_resp)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lt3_fail
    ADR_PAGE(x0, .Lerr_json)
    ADD_PAGEOFF(x0, .Lerr_json)
    ADR_PAGE(x1, .Lerr_json_end)
    ADD_PAGEOFF(x1, .Lerr_json_end)
    sub     x1, x1, x0
    add     x2, sp, #48
    bl      SYM(mako_l1rpc_parse_block_resp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt3_fail

    /* Parse 2 receipts with logs into bump arena. */
    ADR_PAGE(x19, .Lrcpt_buf)
    ADD_PAGEOFF(x19, .Lrcpt_buf)
    ADR_PAGE(x20, .Llog_buf)
    ADD_PAGEOFF(x20, .Llog_buf)
    ADR_PAGE(x21, .Ldata_buf)
    ADD_PAGEOFF(x21, .Ldata_buf)
    str     x20, [sp, #(128 + RARN_LOGS_PTR)]
    mov     x3, #8
    str     x3, [sp, #(128 + RARN_LOGS_CAP)]
    str     xzr, [sp, #(128 + RARN_LOGS_USED)]
    str     x21, [sp, #(128 + RARN_DATA_PTR)]
    mov     x3, #256
    str     x3, [sp, #(128 + RARN_DATA_CAP)]
    str     xzr, [sp, #(128 + RARN_DATA_USED)]

    ADR_PAGE(x0, .Lrcpts_json)
    ADD_PAGEOFF(x0, .Lrcpts_json)
    ADR_PAGE(x1, .Lrcpts_json_end)
    ADD_PAGEOFF(x1, .Lrcpts_json_end)
    sub     x1, x1, x0
    mov     x2, x19
    mov     x3, #4
    add     x4, sp, #128
    bl      SYM(mako_l1rpc_parse_receipts_resp)
    cmp     x0, #2
    b.ne    .Lt3_fail
    /* Check receipt 0: status=1, cum_gas=0x5208, type=2, 2 logs. */
    ldr     x1, [x19, #RECEIPT_FLAGS]
    cmp     x1, #RECEIPT_FLAG_STATUS
    b.ne    .Lt3_fail
    ldr     x1, [x19, #RECEIPT_STATUS]
    cmp     x1, #1
    b.ne    .Lt3_fail
    ldr     x1, [x19, #RECEIPT_CUM_GAS]
    movz    x2, #0x5208
    cmp     x1, x2
    b.ne    .Lt3_fail
    ldr     x1, [x19, #RECEIPT_TX_TYPE]
    cmp     x1, #2
    b.ne    .Lt3_fail
    ldp     x2, x3, [x19, #RECEIPT_LOGS]
    cmp     x2, x20
    b.ne    .Lt3_fail
    cmp     x3, #2
    b.ne    .Lt3_fail
    /* Check log 0: addr[0]=0xaa, 2 topics, topic0[0]=0xbb, data=0xdeadbeef (len=4). */
    ldrb    w1, [x20, #LOG_ADDR]
    cmp     w1, #0xAA
    b.ne    .Lt3_fail
    ldr     x1, [x20, #LOG_NUM_TOPICS]
    cmp     x1, #2
    b.ne    .Lt3_fail
    ldrb    w1, [x20, #LOG_TOPICS]
    cmp     w1, #0xBB
    b.ne    .Lt3_fail
    ldp     x2, x3, [x20, #LOG_DATA]
    cmp     x3, #4
    b.ne    .Lt3_fail
    ldrb    w1, [x2, #0]
    cmp     w1, #0xDE
    b.ne    .Lt3_fail
    ldrb    w1, [x2, #3]
    cmp     w1, #0xEF
    b.ne    .Lt3_fail
    /* Check receipt 1: no status flag, cum_gas=0xa410, 0 logs. */
    add     x22, x19, #RECEIPT_SIZE
    ldr     x1, [x22, #RECEIPT_FLAGS]
    cbnz    x1, .Lt3_fail
    ldr     x1, [x22, #RECEIPT_CUM_GAS]
    movz    x2, #0xA410
    cmp     x1, x2
    b.ne    .Lt3_fail

    /* 5 topics (>4) must fail with MAKO_ERR_INVALID. */
    str     xzr, [sp, #(128 + RARN_LOGS_USED)]
    str     xzr, [sp, #(128 + RARN_DATA_USED)]
    ADR_PAGE(x0, .Lbad_topics_json)
    ADD_PAGEOFF(x0, .Lbad_topics_json)
    ADR_PAGE(x1, .Lbad_topics_json_end)
    ADD_PAGEOFF(x1, .Lbad_topics_json_end)
    sub     x1, x1, x0
    mov     x2, x19
    mov     x3, #4
    add     x4, sp, #128
    bl      SYM(mako_l1rpc_parse_receipts_resp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt3_fail

    /* Tight arena (cap=1 log) on 2-log receipt must fail with MAKO_ERR_BOUNDS. */
    mov     x3, #1
    str     x3, [sp, #(128 + RARN_LOGS_CAP)]
    str     xzr, [sp, #(128 + RARN_LOGS_USED)]
    str     xzr, [sp, #(128 + RARN_DATA_USED)]
    ADR_PAGE(x0, .Lrcpts_json)
    ADD_PAGEOFF(x0, .Lrcpts_json)
    ADR_PAGE(x1, .Lrcpts_json_end)
    ADD_PAGEOFF(x1, .Lrcpts_json_end)
    sub     x1, x1, x0
    mov     x2, x19
    mov     x3, #4
    add     x4, sp, #128
    bl      SYM(mako_l1rpc_parse_receipts_resp)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt3_fail

    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_prov_l1rpc_block_receipts

/* Test 4: 128-round seeded PRNG stress test over L1/L2 caches and Beacon selector. */
FN_BEGIN mako_test_prov_fuzz
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..143]=l1blk(80), [sp+144..223]=l1out(80) */
    ADR_PAGE(x19, .Lprng_buf)
    ADD_PAGEOFF(x19, .Lprng_buf)
    mov     x0, x19
    movz    x1, #0xC0DE
    movk    x1, #0x4242, lsl #16
    bl      SYM(mako_prng_seed)
    ADR_PAGE(x20, .Ll1_cache_buf)
    ADD_PAGEOFF(x20, .Ll1_cache_buf)
    mov     x0, x20
    mov     x1, #1
    bl      SYM(mako_l1cache_init)
    ADR_PAGE(x21, .Lbsel_buf)
    ADD_PAGEOFF(x21, .Lbsel_buf)
    mov     x0, x21
    mov     x1, #1000
    mov     x2, #12
    mov     x3, #1
    bl      SYM(mako_blobsel_init)
    mov     x22, #0                     /* round */
    mov     x23, #0                     /* now_ns */
.Ltf_loop:
    cmp     x22, #128
    b.hs    .Ltf_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x24, x0
    and     x1, x24, #63                /* block number 0..63 */
    lsr     x2, x24, #8
    and     x2, x2, #3                  /* op 0..3 */
    cmp     x2, #2
    b.lo    .Ltf_put
    cmp     x2, #2
    b.eq    .Ltf_get
    /* op 3: invalidate_from */
    mov     x0, x20
    bl      SYM(mako_l1cache_invalidate_from)
    b       .Ltf_chk
.Ltf_put:
    add     x0, sp, #64
    bl      .Lmake_l1_blk
    mov     x0, x20
    add     x1, sp, #64
    and     x2, x24, #1
    bl      SYM(mako_l1cache_put)
    b       .Ltf_chk
.Ltf_get:
    mov     x0, x20
    add     x2, sp, #144
    bl      SYM(mako_l1cache_get_by_num)
    cbnz    x0, .Ltf_chk
    ldr     x3, [sp, #(144 + BINFO_NUMBER)]
    and     x1, x24, #63
    cmp     x3, x1
    b.ne    .Ltf_fail
.Ltf_chk:
    ldr     x3, [x20, #L1C_COUNT]
    cmp     x3, #MAKO_PCACHE_CAP
    b.hi    .Ltf_fail
    /* Drive Beacon selector transitions. */
    movz    x3, #0x0500
    movk    x3, #0x2A05, lsl #16
    movk    x3, #0x0001, lsl #32        /* 5,000,000,000 ns = 5s */
    add     x23, x23, x3
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_blobsel_pick_source)
    mov     x1, x0                      /* src */
    tst     x24, #0x1000
    mov     x2, #200
    mov     x3, #503
    csel    x2, x2, x3, eq
    mov     x0, x21
    mov     x3, x23
    mov     x4, #1
    lsl     x4, x4, x1
    bl      SYM(mako_blobsel_record_outcome)
    cmp     x0, #MAKO_BLOB_ACT_RETRY_TEMP
    b.hi    .Ltf_fail
    ldr     x3, [x21, #BSEL_FALLBACK_ACTIVE]
    cmp     x3, #1
    b.hi    .Ltf_fail
    add     x22, x22, #1
    b       .Ltf_loop
.Ltf_ok:
    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail:
    mov     x0, #1
.Ltf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_prov_fuzz
