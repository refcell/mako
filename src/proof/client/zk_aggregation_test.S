/* Unit, vector, and continuity tests for SP1 range & aggregation codec. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "client_defs.inc"
#include "../mpt/mpt_defs.inc"

.text

FN_BEGIN mako_test_proof_zk_aggregation
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #2432
    /* Stack layout:
     *  [0..511]     MakoRangeBootInfo[2] (512B)
     *  [512..703]   MakoAggL1Hdr[3] (192B)
     *  [704..959]   MakoAggOutputs (256B)
     *  [960..1471]  scratch / packed outputs (512B)
     *  [1472..1599] roots_buf (128B: 4 x 32B)
     *  [1600..1663] vkey[8] (32B) + image_hash (32B)
     *  [1664..1727] digest1 (32B) + digest2 (32B)
     *  [1728..1775] MakoWitnessStore (48B)
     *  [1776..2031] WENT[4] (256B)
     *  [2032..2287] store data buf (256B)
     *  [2288..2351] key[32] + val[16] + outs[16] */

    /* 1. vkey[8] -> big-endian B256 imageHash. */
    movz    x5, #0x7856
    movk    x5, #0x1234, lsl #16            /* 0x12347856 */
    str     w5, [sp, #1600]
    str     wzr, [sp, #1604]
    str     wzr, [sp, #1608]
    str     wzr, [sp, #1612]
    str     wzr, [sp, #1616]
    str     wzr, [sp, #1620]
    str     wzr, [sp, #1624]
    mov     w6, #0xab
    str     w6, [sp, #1628]
    add     x0, sp, #1632
    add     x1, sp, #1600
    bl      SYM(mako_zkagg_vkey_to_b256)
    cbnz    x0, .Lfail
    ldrb    w7, [sp, #1632]
    cmp     w7, #0x12
    b.ne    .Lfail
    ldrb    w7, [sp, #1635]
    cmp     w7, #0x56
    b.ne    .Lfail
    ldrb    w7, [sp, #1663]
    cmp     w7, #0xab
    b.ne    .Lfail

    /* 2. Build 2 continuous ranges + 3-header L1 chain. */
    add     x0, sp, #0
    mov     x1, #960
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #1472
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    /* L1 headers: H0(hash=0x10, par=0x00) <- H1(hash=0x11, par=0x10) <- H2(hash=0x12, par=0x11) */
    mov     w5, #0x10
    strb    w5, [sp, #(512 + ZKAH_BLOCK_HASH)]
    mov     w5, #0x11
    strb    w5, [sp, #(576 + ZKAH_BLOCK_HASH)]
    mov     w5, #0x10
    strb    w5, [sp, #(576 + ZKAH_PARENT_HASH)]
    mov     w5, #0x12
    strb    w5, [sp, #(640 + ZKAH_BLOCK_HASH)]
    mov     w5, #0x11
    strb    w5, [sp, #(640 + ZKAH_PARENT_HASH)]

    /* Range 0: blocks 100..200, l1Head=H0, pre=0x20, post=0x21, cfg=0x77, sched=0x88, 1 root. */
    mov     w5, #0x10
    strb    w5, [sp, #(0 + ZKRB_L1_HEAD)]
    mov     w5, #0x20
    strb    w5, [sp, #(0 + ZKRB_L2_PRE_ROOT)]
    mov     w5, #0x21
    strb    w5, [sp, #(0 + ZKRB_L2_POST_ROOT)]
    mov     w5, #0x77
    strb    w5, [sp, #(0 + ZKRB_ROLLUP_CFG_HASH)]
    mov     w5, #0x88
    strb    w5, [sp, #(0 + ZKRB_SCHEDULE_ID)]
    mov     x5, #100
    str     x5, [sp, #(0 + ZKRB_L2_PRE_BLOCK)]
    mov     x5, #200
    str     x5, [sp, #(0 + ZKRB_L2_POST_BLOCK)]
    mov     x5, #100
    str     x5, [sp, #(0 + ZKRB_INTERVAL)]
    mov     w5, #0xaa
    strb    w5, [sp, #1472]
    add     x5, sp, #1472
    str     x5, [sp, #(0 + ZKRB_ROOTS_PTR)]
    mov     x5, #1
    str     x5, [sp, #(0 + ZKRB_ROOTS_COUNT)]

    /* Range 1: blocks 200..300, l1Head=H2, pre=0x21, post=0x22, cfg=0x77, sched=0x88, 1 root. */
    mov     w5, #0x12
    strb    w5, [sp, #(256 + ZKRB_L1_HEAD)]
    mov     w5, #0x21
    strb    w5, [sp, #(256 + ZKRB_L2_PRE_ROOT)]
    mov     w5, #0x22
    strb    w5, [sp, #(256 + ZKRB_L2_POST_ROOT)]
    mov     w5, #0x77
    strb    w5, [sp, #(256 + ZKRB_ROLLUP_CFG_HASH)]
    mov     w5, #0x88
    strb    w5, [sp, #(256 + ZKRB_SCHEDULE_ID)]
    mov     x5, #200
    str     x5, [sp, #(256 + ZKRB_L2_PRE_BLOCK)]
    mov     x5, #300
    str     x5, [sp, #(256 + ZKRB_L2_POST_BLOCK)]
    mov     x5, #100
    str     x5, [sp, #(256 + ZKRB_INTERVAL)]
    mov     w5, #0xbb
    strb    w5, [sp, #1504]
    add     x5, sp, #1504
    str     x5, [sp, #(256 + ZKRB_ROOTS_PTR)]
    mov     x5, #1
    str     x5, [sp, #(256 + ZKRB_ROOTS_COUNT)]

    /* 3. Verify continuity passes; gap fails with CRYPTO. */
    add     x0, sp, #0
    mov     x1, #2
    bl      SYM(mako_zkagg_verify_continuity)
    cbnz    x0, .Lfail
    /* Inject 1-block gap -> must reject. */
    mov     x5, #201
    str     x5, [sp, #(256 + ZKRB_L2_PRE_BLOCK)]
    add     x0, sp, #0
    mov     x1, #2
    bl      SYM(mako_zkagg_verify_continuity)
    cmn     x0, #(-MAKO_ERR_CRYPTO)
    b.ne    .Lfail
    mov     x5, #200
    str     x5, [sp, #(256 + ZKRB_L2_PRE_BLOCK)]

    /* 4. Verify all L1 heads in checkpoint chain; orphan head rejected. */
    add     x0, sp, #0
    mov     x1, #2
    add     x2, sp, #512
    mov     x3, #3
    add     x4, sp, #(640 + ZKAH_BLOCK_HASH)
    bl      SYM(mako_zkagg_verify_all_l1_heads)
    cbnz    x0, .Lfail
    mov     w5, #0x99
    strb    w5, [sp, #(256 + ZKRB_L1_HEAD)]
    add     x0, sp, #0
    mov     x1, #2
    add     x2, sp, #512
    mov     x3, #3
    add     x4, sp, #(640 + ZKAH_BLOCK_HASH)
    bl      SYM(mako_zkagg_verify_all_l1_heads)
    cmn     x0, #(-MAKO_ERR_NOT_FOUND)
    b.ne    .Lfail
    mov     w5, #0x12
    strb    w5, [sp, #(256 + ZKRB_L1_HEAD)]

    /* 5. Concat intermediate roots into [1536..1599] (2 roots = 64B). */
    add     x0, sp, #1536
    mov     x1, #2
    add     x2, sp, #0
    mov     x3, #2
    add     x4, sp, #2336
    bl      SYM(mako_zkagg_concat_roots)
    cbnz    x0, .Lfail
    ldr     x5, [sp, #2336]
    cmp     x5, #2
    b.ne    .Lfail
    ldrb    w6, [sp, #1536]
    cmp     w6, #0xaa
    b.ne    .Lfail
    ldrb    w6, [sp, #1568]
    cmp     w6, #0xbb
    b.ne    .Lfail

    /* 6. Encode packed AggregationOutputs + deterministic Keccak256 digest. */
    mov     x5, #100
    str     x5, [sp, #(704 + ZKAO_START_L2_SEQ)]
    mov     x5, #300
    str     x5, [sp, #(704 + ZKAO_END_L2_SEQ)]
    add     x5, sp, #1536
    str     x5, [sp, #(704 + ZKAO_ROOTS_PTR)]
    mov     x5, #2
    str     x5, [sp, #(704 + ZKAO_ROOTS_COUNT)]
    add     x0, sp, #960
    mov     x1, #512
    add     x2, sp, #704
    bl      SYM(mako_zkagg_encode_packed_outputs)
    cmp     x0, #292                        /* 228 + 2*32 */
    b.ne    .Lfail
    add     x0, sp, #1664
    add     x1, sp, #960
    mov     x2, #512
    add     x3, sp, #704
    bl      SYM(mako_zkagg_commit_digest)
    cbnz    x0, .Lfail
    /* Direct keccak256 over [960..960+292] must match bit-for-bit. */
    add     x0, sp, #1696
    add     x1, sp, #960
    mov     x2, #292
    bl      SYM(mako_keccak256)
    add     x0, sp, #1664
    add     x1, sp, #1696
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 7. Deduplicated PreimageWitnessCollector over MakoWitnessStore. */
    add     x0, sp, #1728
    add     x1, sp, #1776
    mov     x2, #4
    add     x3, sp, #2032
    mov     x4, #256
    bl      SYM(mako_mpt_store_init)
    add     x0, sp, #2288
    mov     x1, #48
    bl      SYM(mako_bytes_zero)
    mov     w5, #2                          /* PREIMAGE_KEY_KECCAK256 */
    strb    w5, [sp, #2288]                 /* key[0] */
    mov     w5, #0x42
    strb    w5, [sp, #2289]                 /* key[1] */
    mov     w5, #0x99
    strb    w5, [sp, #2320]                 /* val */
    /* First collect inserts (dedup=0). */
    add     x0, sp, #1728
    add     x1, sp, #2288
    add     x2, sp, #2320
    mov     x3, #16
    add     x4, sp, #2336
    bl      SYM(mako_zkagg_witness_collect)
    cbnz    x0, .Lfail
    ldr     x5, [sp, #2336]
    cbnz    x5, .Lfail
    /* Second collect deduplicates (dedup=1). */
    add     x0, sp, #1728
    add     x1, sp, #2288
    add     x2, sp, #2320
    mov     x3, #16
    add     x4, sp, #2336
    bl      SYM(mako_zkagg_witness_collect)
    cbnz    x0, .Lfail
    ldr     x5, [sp, #2336]
    cmp     x5, #1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #2432
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proof_zk_aggregation
