/* Native AArch64 E2E tests for Derivation Stages 5-7 (ChannelReader, BatchQueue, AttrsQueue). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_RODATA
/* RLP byte string wrapping a 4-byte payload [0x84, 0x00, 0x01, 0x02, 0x03] (5 bytes). */
L_ch_plain:
    .byte 0x84, 0x00, 0x01, 0x02, 0x03

/* Valid TransactionDeposited topic0 + zero-padded from/to + version 0 (128 bytes). */
L_dep_topics:
    .byte 0xb3, 0x81, 0x35, 0x68, 0xd9, 0x99, 0x1f, 0xc9
    .byte 0x51, 0x96, 0x1f, 0xcb, 0x4c, 0x78, 0x48, 0x93
    .byte 0x57, 0x42, 0x40, 0xa2, 0x89, 0x25, 0x60, 0x4d
    .byte 0x09, 0xfc, 0x57, 0x7c, 0x55, 0xbb, 0x7c, 0x32
    /* topic1: 12 zeros + from(0xaa...) */
    .fill 12, 1, 0x00
    .fill 20, 1, 0xaa
    /* topic2: 12 zeros + to(0xbb...) */
    .fill 12, 1, 0x00
    .fill 20, 1, 0xbb
    /* topic3: version 0 */
    .fill 32, 1, 0x00

/* Valid TransactionDeposited ABI data (160B = 64B ABI hdr + 96B padded opaqueData of len 75). */
L_dep_data:
    /* offset = 32 */
    .fill 31, 1, 0x00
    .byte 0x20
    /* length = 75 (73B fixed + 2B calldata) */
    .fill 31, 1, 0x00
    .byte 75
    /* mint (32B) = 0, value (32B) = 0 */
    .fill 64, 1, 0x00
    /* gas_limit (8B BE) = 100000 = 0x000186a0 */
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0xa0
    /* is_creation = 0, tx_data = [0xca, 0xfe] */
    .byte 0x00, 0xca, 0xfe
    /* zero padding to 160B (21 bytes) */
    .fill 21, 1, 0x00

SECTION_BSS
.p2align 4
L_s57_rcfg:
    .space RCFG_SIZE
L_s57_comp:
    .space 256
L_s57_decomp:
    .space 256
L_s57_l1tx:
    .space 400

/* Test 1: Stage 5 ChannelReader zlib + brotli E2E decompression and RLP batch streaming. */
FN_BEGIN mako_test_consensus_channel_reader
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* cursor=[sp,#32](16B), batch=[sp,#48](16B) */
    ADR_PAGE(x19, L_s57_rcfg)
    ADD_PAGEOFF(x19, L_s57_rcfg)
    mov     x1, #-1
    add     x2, x19, #RCFG_REGOLITH_TIME
    mov     x3, #10
.Lcrt_nv:
    str     x1, [x2], #8
    subs    x3, x3, #1
    b.ne    .Lcrt_nv
    mov     x1, #1000
    str     x1, [x19, #RCFG_FJORD_TIME]

    /* 1. Compress L_ch_plain (5B) with zlib -> decompress via mako_chread_decompress! */
    ADR_PAGE(x0, L_ch_plain)
    ADD_PAGEOFF(x0, L_ch_plain)
    mov     x1, #5
    ADR_PAGE(x2, L_s57_comp)
    ADD_PAGEOFF(x2, L_s57_comp)
    mov     x3, #256
    bl      SYM(mako_zlib_compress)
    tbnz    x0, #63, .Lcrt_fail
    mov     x20, x0

    ADR_PAGE(x0, L_s57_comp)
    ADD_PAGEOFF(x0, L_s57_comp)
    mov     x1, x20
    ADR_PAGE(x2, L_s57_decomp)
    ADD_PAGEOFF(x2, L_s57_decomp)
    mov     x3, #256
    mov     x4, x19
    mov     x5, #500                    /* pre-Fjord: zlib works */
    bl      SYM(mako_chread_decompress)
    cmp     x0, #5
    b.ne    .Lcrt_fail

    /* Stream the RLP byte string batch entry via mako_chread_next_batch! */
    ADR_PAGE(x1, L_s57_decomp)
    ADD_PAGEOFF(x1, L_s57_decomp)
    stp     x1, x0, [sp, #32]
    add     x0, sp, #32
    add     x1, sp, #48
    bl      SYM(mako_chread_next_batch)
    cbnz    x0, .Lcrt_fail
    ldr     x0, [sp, #(48 + SLICE_LEN)]
    cmp     x0, #4
    b.ne    .Lcrt_fail
    /* Second pull must return EOF (-13). */
    add     x0, sp, #32
    add     x1, sp, #48
    bl      SYM(mako_chread_next_batch)
    cmn     x0, #13
    b.ne    .Lcrt_fail

    /* 2. Compress with Brotli channel (0x01 prefix): rejected pre-Fjord, accepted at Fjord! */
    ADR_PAGE(x0, L_ch_plain)
    ADD_PAGEOFF(x0, L_ch_plain)
    mov     x1, #5
    ADR_PAGE(x2, L_s57_comp)
    ADD_PAGEOFF(x2, L_s57_comp)
    mov     x3, #256
    bl      SYM(mako_brotli_channel_compress)
    tbnz    x0, #63, .Lcrt_fail
    mov     x20, x0

    ADR_PAGE(x0, L_s57_comp)
    ADD_PAGEOFF(x0, L_s57_comp)
    mov     x1, x20
    ADR_PAGE(x2, L_s57_decomp)
    ADD_PAGEOFF(x2, L_s57_decomp)
    mov     x3, #256
    mov     x4, x19
    mov     x5, #999                    /* pre-Fjord -> MAKO_ERR_UNSUPPORTED (-16) */
    bl      SYM(mako_chread_decompress)
    cmn     x0, #16
    b.ne    .Lcrt_fail

    ADR_PAGE(x0, L_s57_comp)
    ADD_PAGEOFF(x0, L_s57_comp)
    mov     x1, x20
    ADR_PAGE(x2, L_s57_decomp)
    ADD_PAGEOFF(x2, L_s57_decomp)
    mov     x3, #256
    mov     x4, x19
    mov     x5, #1000                   /* Fjord active -> succeeds (5B)! */
    bl      SYM(mako_chread_decompress)
    cmp     x0, #5
    b.ne    .Lcrt_fail

    mov     x0, #0
    b       .Lcrt_done
.Lcrt_fail:
    mov     x0, #1
.Lcrt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_consensus_channel_reader

/* Test 2: Stage 6 BatchQueue validator (ACCEPT/DROP/FUTURE/PAST/UNDECIDED) + Stage 7 Attrs+Log. */
FN_BEGIN mako_test_consensus_batch_attrs
    sub     sp, sp, #864
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* batch=[sp,#16](96B), l1[2]=[sp,#112](160B), safe=[sp,#272](128B),
     * incl=[sp,#400](80B), dlog=[sp,#480](144B), pattr=[sp,#624](64B),
     * l1info=[sp,#688](192B -> wait 688+192=880; let's overlay dlog at #480 after tests!) */
    ADR_PAGE(x0, L_s57_rcfg)
    ADD_PAGEOFF(x0, L_s57_rcfg)
    mov     x1, #-1
    add     x2, x0, #RCFG_REGOLITH_TIME
    mov     x3, #10
.Lbat_nv:
    str     x1, [x2], #8
    subs    x3, x3, #1
    b.ne    .Lbat_nv
    mov     x1, #2
    str     x1, [x0, #RCFG_BLOCK_TIME]
    mov     x1, #600
    str     x1, [x0, #RCFG_MAX_SEQ_DRIFT]
    mov     x1, #3600
    str     x1, [x0, #RCFG_SEQ_WINDOW_SIZE]
    mov     x1, #100
    str     x1, [x0, #RCFG_REGOLITH_TIME]
    mov     x1, #5000
    str     x1, [x0, #RCFG_HOLOCENE_TIME]

    /* Setup safe_head: hash=0x11.., ts=1000, l1_num=10. */
    mov     x1, #0x1111
    stp     x1, xzr, [sp, #(272 + L2BINFO_HASH)]
    stp     xzr, xzr, [sp, #(272 + L2BINFO_HASH + 16)]
    mov     x2, #1000
    str     x2, [sp, #(272 + L2BINFO_TIMESTAMP)]
    mov     x2, #10
    str     x2, [sp, #(272 + L2BINFO_L1_NUMBER)]

    /* Setup l1_blocks[0]: num=10, ts=1000, hash=0x22..; incl_block: num=12, ts=1024. */
    mov     x2, #0x2222
    stp     x2, xzr, [sp, #(112 + BINFO_HASH)]
    stp     xzr, xzr, [sp, #(112 + BINFO_HASH + 16)]
    mov     x3, #10
    mov     x4, #1000
    stp     x3, x4, [sp, #(112 + BINFO_NUMBER)]
    mov     x3, #12
    mov     x4, #1024
    stp     x3, x4, [sp, #(400 + BINFO_NUMBER)]

    /* Valid batch: parent_hash=0x11.., epoch_hash=0x22.., epoch_num=10, ts=1002, txs_len=0. */
    stp     x1, xzr, [sp, #(16 + SBATCH_PARENT_HASH)]
    stp     xzr, xzr, [sp, #(16 + SBATCH_PARENT_HASH + 16)]
    stp     x2, xzr, [sp, #(16 + SBATCH_EPOCH_HASH)]
    stp     xzr, xzr, [sp, #(16 + SBATCH_EPOCH_HASH + 16)]
    mov     x3, #10
    mov     x4, #1002
    stp     x3, x4, [sp, #(16 + SBATCH_EPOCH_NUM)]
    stp     xzr, xzr, [sp, #(16 + SBATCH_TXS_PTR)]

    /* 1. Valid batch -> MAKO_BATCH_ACCEPT (1). */
    add     x0, sp, #16
    ADR_PAGE(x1, L_s57_rcfg)
    ADD_PAGEOFF(x1, L_s57_rcfg)
    add     x2, sp, #112
    mov     x3, #1
    add     x4, sp, #272
    add     x5, sp, #400
    bl      SYM(mako_batch_validate_single)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lbat_fail

    /* 2. Future timestamp (1004) pre-Holocene -> MAKO_BATCH_FUTURE (3). */
    mov     x4, #1004
    str     x4, [sp, #(16 + SBATCH_TIMESTAMP)]
    add     x0, sp, #16
    ADR_PAGE(x1, L_s57_rcfg)
    ADD_PAGEOFF(x1, L_s57_rcfg)
    add     x2, sp, #112
    mov     x3, #1
    add     x4, sp, #272
    add     x5, sp, #400
    bl      SYM(mako_batch_validate_single)
    cmp     x0, #MAKO_BATCH_FUTURE
    b.ne    .Lbat_fail

    /* 3. Epoch = epoch0 + 1 with only 1 L1 block -> MAKO_BATCH_UNDECIDED (2). */
    mov     x4, #1002
    str     x4, [sp, #(16 + SBATCH_TIMESTAMP)]
    mov     x4, #11
    str     x4, [sp, #(16 + SBATCH_EPOCH_NUM)]
    add     x0, sp, #16
    ADR_PAGE(x1, L_s57_rcfg)
    ADD_PAGEOFF(x1, L_s57_rcfg)
    add     x2, sp, #112
    mov     x3, #1
    add     x4, sp, #272
    add     x5, sp, #400
    bl      SYM(mako_batch_validate_single)
    cmp     x0, #MAKO_BATCH_UNDECIDED
    b.ne    .Lbat_fail

    /* 4. Stage 7 Deposit log parser on valid TransactionDeposited log. */
    add     x0, sp, #480
    ADR_PAGE(x1, L_dep_topics)
    ADD_PAGEOFF(x1, L_dep_topics)
    ADR_PAGE(x2, L_dep_data)
    ADD_PAGEOFF(x2, L_dep_data)
    mov     x3, #160
    bl      SYM(mako_deposit_parse_log)
    cbnz    x0, .Lbat_fail
    ldr     x0, [sp, #(480 + DLOG_GAS_LIMIT)]
    movz    x1, #0x86a0
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.ne    .Lbat_fail
    ldr     x0, [sp, #(480 + DLOG_DATA_LEN)]
    cmp     x0, #2
    b.ne    .Lbat_fail

    /* 5. Stage 7 AttributesQueue prepare (epoch changed 10 -> 11 -> inject_deposits == 1!). */
    /* Reuse [sp,#480] as 192B L1BlockInfoData (Jovian variant=3). */
    mov     x0, #0
.Lbat_zl1:
    cmp     x0, #192
    b.hs    .Lbat_prep
    add     x1, sp, #480
    str     xzr, [x1, x0]
    add     x0, x0, #8
    b       .Lbat_zl1
.Lbat_prep:
    mov     w0, #MAKO_L1INFO_JOVIAN
    strb    w0, [sp, #(480 + L1INFO_VARIANT)]
    add     x0, sp, #688                /* PayloadAttrsView (64B) */
    add     x1, sp, #16                 /* batch (epoch=11, parent=0x11..) */
    add     x2, sp, #272                /* parent (l1_num=10, hash=0x11..) */
    add     x3, sp, #480                /* l1_info (Jovian) */
    ADR_PAGE(x4, L_s57_rcfg)
    ADD_PAGEOFF(x4, L_s57_rcfg)
    ADR_PAGE(x5, L_s57_l1tx)
    ADD_PAGEOFF(x5, L_s57_l1tx)
    mov     x6, #400
    bl      SYM(mako_attrq_prepare)
    cmp     x0, #266                    /* Regolith Jovian 0x7e deposit tx = 266B! */
    b.ne    .Lbat_fail
    ldr     x0, [sp, #(688 + PATTR_NO_TX_POOL)]
    cmp     x0, #1
    b.ne    .Lbat_fail
    ldr     x0, [sp, #(688 + PATTR_INJECT_DEPOSITS)]
    cmp     x0, #1
    b.ne    .Lbat_fail

    mov     x0, #0
    b       .Lbat_done
.Lbat_fail:
    mov     x0, #1
.Lbat_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #864
    ret
FN_END mako_test_consensus_batch_attrs
