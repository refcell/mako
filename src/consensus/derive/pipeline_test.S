/* Full 7-stage E2E OP Stack derivation pipeline test in pure AArch64 assembly:
 * SingleBatches -> RLP -> Brotli/Zlib -> 2 v0 Frames -> 131KB EIP-4844 Blob -> Blob decode ->
 * DerivePipeline (L1Traversal + L1Retrieval + FrameQueue + ChannelBank + ChannelReader +
 * BatchQueue + AttributesQueue) -> 0x7e L1BlockInfo deposit tx + L1 reorg reset test! */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_e2e_pipe:     .space DPIPE_SIZE       /* 20272 bytes */
L_e2e_blob:     .space 131072           /* 128 KiB EIP-4844 blob */
L_e2e_blob_dec: .space 131072
L_e2e_rlp_in:   .space 1024
L_e2e_comp:     .space 1024
L_e2e_frames:   .space 1024
L_e2e_comp_out: .space 1024
L_e2e_rlp_out:  .space 1024
L_e2e_l1_tx:    .space 512

SECTION_RODATA
.p2align 3
L_e2e_ch_id:
    .byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80
    .byte 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01

/* Full E2E test: L1 EIP-4844 Blob -> 7-stage DerivePipeline -> Validated PayloadAttrsView! */
FN_BEGIN mako_test_consensus_derive_e2e
    sub     sp, sp, #1152
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* cfg=[sp,#48](320B->368), l1_0=[sp,#368](80B), l1_1=[sp,#448](80B), l1_reorg=[sp,#528](80B),
     * safe=[sp,#608](96B), sb=[sp,#704](96B), pattr=[sp,#800](64B), l1info=[sp,#864](192B) */

    /* 1. Initialize RollupConfig (all OP Stack forks Regolith..Jovian active from ts=0). */
    add     x0, sp, #48
    mov     x1, #0
.Le2e_zcfg:
    cmp     x1, #RCFG_SIZE
    b.hs    .Le2e_zcfg_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Le2e_zcfg
.Le2e_zcfg_done:
    mov     x1, #2
    str     x1, [x0, #RCFG_BLOCK_TIME]
    mov     x1, #600
    str     x1, [x0, #RCFG_MAX_SEQ_DRIFT]
    mov     x1, #3600
    str     x1, [x0, #RCFG_SEQ_WINDOW_SIZE]
    mov     x1, #300
    str     x1, [x0, #RCFG_CHANNEL_TIMEOUT]
    mov     x1, #50
    str     x1, [x0, #RCFG_GRANITE_TIMEOUT]
    mov     x1, #-1
    str     x1, [x0, #RCFG_DENIM_TIME]

    /* 2. Build L1 origin block #100 (ts=1770002048) and child L1 block #101 (ts+12). */
    add     x0, sp, #368
    mov     x1, #100
    movz    x2, #0x4400
    movk    x2, #0x68e7, lsl #16        /* ts = 0x68e74400 = 1,759,986,688 -> use 1770000000 */
    movz    x2, #0x1680
    movk    x2, #0x6980, lsl #16        /* 0x69801680 = 1,770,002,048 (Jovian active!) */
    str     x1, [x0, #BINFO_NUMBER]
    str     x2, [x0, #BINFO_TIMESTAMP]
    mov     x3, #0x11
    str     x3, [x0, #BINFO_HASH]
    str     xzr, [x0, #(BINFO_HASH + 8)]
    str     xzr, [x0, #(BINFO_HASH + 16)]
    str     xzr, [x0, #(BINFO_HASH + 24)]
    str     xzr, [x0, #BINFO_PARENT_HASH]

    add     x0, sp, #448
    mov     x1, #101
    add     x2, x2, #12
    str     x1, [x0, #BINFO_NUMBER]
    str     x2, [x0, #BINFO_TIMESTAMP]
    mov     x3, #0x22
    str     x3, [x0, #BINFO_HASH]
    str     xzr, [x0, #(BINFO_HASH + 8)]
    str     xzr, [x0, #(BINFO_HASH + 16)]
    str     xzr, [x0, #(BINFO_HASH + 24)]
    mov     x3, #0x11
    str     x3, [x0, #BINFO_PARENT_HASH]
    str     xzr, [x0, #(BINFO_PARENT_HASH + 8)]
    str     xzr, [x0, #(BINFO_PARENT_HASH + 16)]
    str     xzr, [x0, #(BINFO_PARENT_HASH + 24)]

    /* 3. Build L2 safe_head at block #50, parent L1=#100, ts = l1_1.ts (so next_ts = l1_1.ts+2). */
    add     x0, sp, #608
    mov     x3, #0x55
    str     x3, [x0, #L2BINFO_HASH]
    str     xzr, [x0, #(L2BINFO_HASH + 8)]
    str     xzr, [x0, #(L2BINFO_HASH + 16)]
    str     xzr, [x0, #(L2BINFO_HASH + 24)]
    mov     x1, #50
    str     x1, [x0, #L2BINFO_NUMBER]
    str     x2, [x0, #L2BINFO_TIMESTAMP]
    mov     x1, #100
    str     x1, [x0, #L2BINFO_L1_NUMBER]

    /* 4. Encode 2 SingleBatches into L_e2e_rlp_in:
     *    - Batch 0: wrong parent_hash (0x99) -> Stage 6 MUST DROP!
     *    - Batch 1: valid parent (0x55), epoch=#101 (hash 0x22), ts = l1_1.ts+2 -> ACCEPT! */
    ADR_PAGE(x19, L_e2e_rlp_in)
    ADD_PAGEOFF(x19, L_e2e_rlp_in)
    mov     x20, #0                     /* rlp_in total len */

    /* Batch 0 (invalid parent -> DROP) */
    add     x4, sp, #736
    mov     x3, #0x99
    str     x3, [x4, #SBATCH_PARENT_HASH]
    str     xzr, [x4, #(SBATCH_PARENT_HASH + 8)]
    str     xzr, [x4, #(SBATCH_PARENT_HASH + 16)]
    str     xzr, [x4, #(SBATCH_PARENT_HASH + 24)]
    mov     x3, #0x22
    str     x3, [x4, #SBATCH_EPOCH_HASH]
    str     xzr, [x4, #(SBATCH_EPOCH_HASH + 8)]
    str     xzr, [x4, #(SBATCH_EPOCH_HASH + 16)]
    str     xzr, [x4, #(SBATCH_EPOCH_HASH + 24)]
    mov     x1, #101
    str     x1, [x4, #SBATCH_EPOCH_NUM]
    add     x2, x2, #2                  /* next_ts = l1_1.ts + 2 */
    str     x2, [x4, #SBATCH_TIMESTAMP]
    stp     xzr, xzr, [x4, #SBATCH_TXS_PTR]

    ADR_PAGE(x21, L_e2e_comp_out)       /* temp scratch for encoded batch */
    ADD_PAGEOFF(x21, L_e2e_comp_out)
    mov     x0, x21
    mov     x1, #512
    add     x2, sp, #736
    bl      SYM(mako_single_batch_encode)
    tbnz    x0, #63, .Le2e_fail
    mov     x22, x0
    /* Wrap batch 0 in RLP byte string header into L_e2e_rlp_in[0..] */
    add     x0, x19, x20
    mov     x1, x22
    mov     x2, #0
    bl      SYM(mako_batch_rlp_hdr_encode)
    add     x20, x20, x0
    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    add     x20, x20, x22

    /* Batch 1 (valid parent 0x55 -> ACCEPT) */
    add     x4, sp, #736
    mov     x3, #0x55
    str     x3, [x4, #SBATCH_PARENT_HASH]
    mov     x0, x21
    mov     x1, #512
    add     x2, sp, #736
    bl      SYM(mako_single_batch_encode)
    tbnz    x0, #63, .Le2e_fail
    mov     x22, x0
    add     x0, x19, x20
    mov     x1, x22
    mov     x2, #0
    bl      SYM(mako_batch_rlp_hdr_encode)
    add     x20, x20, x0
    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    add     x20, x20, x22

    /* 5. Compress RLP channel stream using Fjord Brotli (0x01 prefix)! */
    ADR_PAGE(x21, L_e2e_comp)
    ADD_PAGEOFF(x21, L_e2e_comp)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #1024
    bl      SYM(mako_brotli_channel_compress)
    tbnz    x0, #63, .Le2e_fail
    mov     x22, x0                     /* comp_len */

    /* 6. Split compressed channel into 2 OP Stack v0 frames (version byte 0x00 + f0 + f1)! */
    ADR_PAGE(x19, L_e2e_frames)
    ADD_PAGEOFF(x19, L_e2e_frames)
    strb    wzr, [x19, #0]              /* DERIVATION_VERSION_0 = 0x00 */
    lsr     x20, x22, #1                /* half1 = comp_len / 2 */
    /* Frame 0 (is_last=0) */
    add     x4, sp, #832                /* reuse 64B slot for FrameView */
    ADR_PAGE(x5, L_e2e_ch_id)
    ADD_PAGEOFF(x5, L_e2e_ch_id)
    ldp     x6, x7, [x5, #0]
    stp     x6, x7, [x4, #FRAME_CHANNEL_ID]
    strh    wzr, [x4, #FRAME_NUMBER]
    strb    wzr, [x4, #FRAME_IS_LAST]
    str     x21, [x4, #FRAME_DATA_PTR]
    str     w20, [x4, #FRAME_DATA_LEN]
    add     x0, x19, #1
    mov     x1, #1023
    mov     x2, x4
    bl      SYM(mako_frame_encode)
    tbnz    x0, #63, .Le2e_fail
    add     x20, x0, #1                 /* frame_buf_off after version + f0 */
    /* Frame 1 (number=1, is_last=1) */
    add     x4, sp, #832
    mov     w5, #1
    strh    w5, [x4, #FRAME_NUMBER]
    strb    w5, [x4, #FRAME_IS_LAST]
    lsr     x6, x22, #1
    add     x7, x21, x6
    sub     x8, x22, x6
    str     x7, [x4, #FRAME_DATA_PTR]
    str     w8, [x4, #FRAME_DATA_LEN]
    add     x0, x19, x20
    mov     x1, #1024
    sub     x1, x1, x20
    mov     x2, x4
    bl      SYM(mako_frame_encode)
    tbnz    x0, #63, .Le2e_fail
    add     x20, x20, x0                /* total v0_frames_len */

    /* 7. Encode v0 frames into 131,072B EIP-4844 blob (batcher) and decode (consensus)! */
    ADR_PAGE(x21, L_e2e_blob)
    ADD_PAGEOFF(x21, L_e2e_blob)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_batcher_blob_encode)
    tbnz    x0, #63, .Le2e_fail
    ADR_PAGE(x19, L_e2e_blob_dec)
    ADD_PAGEOFF(x19, L_e2e_blob_dec)
    mov     x0, x19
    mov     x1, #131072
    mov     x2, x21
    bl      SYM(mako_blob_decode)
    cmp     x0, x20
    b.ne    .Le2e_fail

    /* 8. Run 7-stage DerivePipeline: init(l1_0) -> reject reorg -> advance(l1_1) ->
     *    ingest_frame_data -> pull_channel -> next_valid_batch -> attrq_prepare! */
    ADR_PAGE(x21, L_e2e_pipe)
    ADD_PAGEOFF(x21, L_e2e_pipe)
    mov     x0, x21
    add     x1, sp, #48
    add     x2, sp, #368
    bl      SYM(mako_pipe_init)

    /* Reorg attempt (l1_reorg has wrong parent_hash 0xff) MUST fail with -1! */
    add     x0, sp, #528
    mov     x1, #101
    str     x1, [x0, #BINFO_NUMBER]
    mov     x1, #0xff
    str     x1, [x0, #BINFO_PARENT_HASH]
    mov     x0, x21
    add     x1, sp, #528
    bl      SYM(mako_pipe_advance_l1)
    cmn     x0, #1
    b.ne    .Le2e_fail

    /* Canonical L1 advance to l1_1 (#101). */
    mov     x0, x21
    add     x1, sp, #448
    bl      SYM(mako_pipe_advance_l1)
    tbnz    x0, #63, .Le2e_fail

    /* Ingest decoded EIP-4844 blob frame data at out_raw[4..4+len] (expect 2 frames). */
    mov     x0, x21
    add     x1, x19, #4
    mov     x2, x20
    bl      SYM(mako_pipe_ingest_frame_data)
    cmp     x0, #2
    b.ne    .Le2e_fail

    /* Pull & assemble & Brotli-decompress ready channel! */
    mov     x0, x21
    ADR_PAGE(x1, L_e2e_comp_out)
    ADD_PAGEOFF(x1, L_e2e_comp_out)
    mov     x2, #1024
    ADR_PAGE(x3, L_e2e_rlp_out)
    ADD_PAGEOFF(x3, L_e2e_rlp_out)
    mov     x4, #1024
    bl      SYM(mako_pipe_pull_channel)
    tbnz    x0, #63, .Le2e_fail

    /* Pull next valid SingleBatch: Batch 0 auto-dropped, Batch 1 accepted! */
    mov     x0, x21
    add     x1, sp, #736
    add     x2, sp, #608
    bl      SYM(mako_pipe_next_valid_batch)
    cbnz    x0, .Le2e_fail
    ldr     x0, [sp, #(736 + SBATCH_EPOCH_NUM)]
    cmp     x0, #101
    b.ne    .Le2e_fail

    /* Stage 7: Prepare PayloadAttrsView + EIP-2718 0x7e L1BlockInfo deposit tx! */
    add     x4, sp, #896                /* L1BlockInfoData (192B) */
    mov     w5, #MAKO_L1INFO_JOVIAN
    strb    w5, [x4, #L1INFO_VARIANT]
    mov     x5, #101
    str     x5, [x4, #L1INFO_NUMBER]
    ldr     x5, [sp, #(448 + BINFO_TIMESTAMP)]
    str     x5, [x4, #L1INFO_TIME]
    str     xzr, [x4, #L1INFO_BASE_FEE]
    mov     x5, #0x22
    str     x5, [x4, #L1INFO_BLOCK_HASH]
    str     xzr, [x4, #L1INFO_SEQ_NUM]
    stp     xzr, xzr, [x4, #L1INFO_BLOB_BASE_FEE_HI]
    str     wzr, [x4, #L1INFO_BASE_FEE_SCALAR]
    str     wzr, [x4, #L1INFO_BLOB_BASE_FEE_SCALAR]
    str     wzr, [x4, #L1INFO_OP_FEE_SCALAR]
    str     xzr, [x4, #L1INFO_OP_FEE_CONST]
    strh    wzr, [x4, #L1INFO_DA_FOOTPRINT_SCALAR]

    add     x0, sp, #832                /* PayloadAttrsView */
    add     x1, sp, #736                /* validated batch */
    add     x2, sp, #608                /* safe_head */
    add     x3, sp, #896                /* l1_info */
    add     x4, sp, #48                 /* cfg */
    ADR_PAGE(x5, L_e2e_l1_tx)
    ADD_PAGEOFF(x5, L_e2e_l1_tx)
    mov     x6, #512
    bl      SYM(mako_attrq_prepare)
    tbnz    x0, #63, .Le2e_fail
    /* Must start with 0x7e deposit type, no_tx_pool=1, inject_deposits=1 (epoch 100->101). */
    ADR_PAGE(x5, L_e2e_l1_tx)
    ADD_PAGEOFF(x5, L_e2e_l1_tx)
    ldrb    w0, [x5, #0]
    cmp     w0, #0x7e
    b.ne    .Le2e_fail
    ldr     x0, [sp, #(832 + PATTR_INJECT_DEPOSITS)]
    cmp     x0, #1
    b.ne    .Le2e_fail
    ldr     x0, [sp, #(832 + PATTR_NO_TX_POOL)]
    cmp     x0, #1
    b.ne    .Le2e_fail

    /* Pipeline reset on L1 reorg returns cleanly to l1_0 with empty cursor. */
    mov     x0, x21
    add     x1, sp, #368
    bl      SYM(mako_pipe_reset)
    cbnz    x0, .Le2e_fail
    mov     x0, x21
    add     x1, sp, #736
    add     x2, sp, #608
    bl      SYM(mako_pipe_next_valid_batch)
    cmn     x0, #13                     /* MAKO_ERR_NOT_FOUND after reset */
    b.ne    .Le2e_fail

    mov     x0, #0
    b       .Le2e_done
.Le2e_fail:
    mov     x0, #1
.Le2e_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1152
    ret
FN_END mako_test_consensus_derive_e2e
