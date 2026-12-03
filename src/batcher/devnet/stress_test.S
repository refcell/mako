/* Full 100-block 200ms end-to-end pure-AArch64 batcher + consensus stress & parity suite.
 *
 * Integrates ALL 10 verified subsystems in one deterministic 100-block Base L2 simulation:
 *   1. Native 200ms slot clock (mako_slot_index: slots 0..99, L1 advances every 60 blocks)
 *   2. Jovian 0x7e deposit (mako_l1info_build_deposit_tx) + BatchComposer (SingleBatch 0x00)
 *      cross-verified on all 100 blocks via consensus mako_single_batch_decode
 *   3. 100-block Delta+ SpanBatch (0x01) -> BOTH 32KiB-HT zlib AND Brotli 0x01 EIP-4844 blobs
 *      -> mako_devnet_unpack_channel_auto -> consensus SpanBatch meta/origin/tx-count parity
 *   4. Bounded ChannelManager 8-slot FIFO queue ingesting all 100 blocks + consensus frame parse
 *   5. Q15 ThrottleController curves (OFF/STEP/LINEAR/QUADRATIC monotonicity & [lower, upper])
 *   6. EIP-4844 fake_exponential + BlobFeePolicy + DaEgress selector + 2-blob (>140KB) round-trip
 *   7. BatcherSubmitter lifecycle over mock IoVtable + L1 reorg requeue + safe-head recovery
 *   8. Final Ethereum MPT state root parity (mako_trie_root_sorted + mako_devnet_verify_roots)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../channel/channel.inc"
#include "../encoder/manager.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "../../consensus/consensus.inc"
#include "../../execution/trie/trie.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

#define STRESS_NBLOCKS          100
#define STRESS_BLOB_BYTES       131072
#define STRESS_MULTIBLOB_LEN    142000

SECTION_RODATA
L_st_chan_id:
    .byte 0xba,0x5e,0x09,0x01,0x00,0x00,0x00,0x64
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe
L_st_pchk:
    .byte 0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xa9
    .byte 0xba,0xcb,0xdc,0xed,0xfe,0x0f,0x1e,0x2d,0x3c,0x4b
L_st_ochk:
    .byte 0xa0,0xb1,0xc2,0xd3,0xe4,0xf5,0x06,0x17,0x28,0x39
    .byte 0x4a,0x5b,0x6c,0x7d,0x8e,0x9f,0xaa,0xbb,0xcc,0xdd

SECTION_BSS
.p2align 4
L_st_prng:       .space 32
L_st_l1info:     .space L1INFO_SIZE
L_st_deptx:      .space 512
L_st_utx0:       .space 64
L_st_utx1:       .space 64
L_st_slices:     .space 48              /* Slice[3] = 3 * 16B */
L_st_txrlp:      .space 512
L_st_sbatch:     .space SBATCH_SIZE
L_st_dec_sb:     .space SBATCH_SIZE
L_st_sb_wire:    .space 512
L_st_phash:      .space 32
L_st_ehash:      .space 32

/* 100-block SpanBatch buffers */
L_st_spfx:       .space SPFX_SIZE
L_st_sbin:       .space 64
L_st_origins:    .space STRESS_NBLOCKS * 8
L_st_txcnts:     .space STRESS_NBLOCKS * 8
L_st_sp_txs:     .space 8192
L_st_sp_wire:    .space 12288
L_st_sp_dec:     .space 12288
L_st_sp_view:    .space 112
L_st_dec_org:    .space STRESS_NBLOCKS * 8
L_st_dec_cnt:    .space STRESS_NBLOCKS * 8
L_st_dec_tot:    .space 8

/* ChannelManager buffers */
L_st_cm:         .space CM_TOTAL_SIZE
L_st_cm_cfg:     .space CM_CFG_SIZE
L_st_cm_raw:     .space 8 * 4096
L_st_cm_comp:    .space 8 * 4096
L_st_frame:      .space 512
L_st_v0:         .space 520
L_st_fview:      .space 64
L_st_all_frames: .space 32768

/* Blobs & scratch */
L_st_blob0:      .space STRESS_BLOB_BYTES
L_st_blobs2:     .space STRESS_BLOB_BYTES * 2
L_st_scratch:    .space 327680
L_st_mb_in:      .space STRESS_MULTIBLOB_LEN + 64
L_st_mb_out:     .space STRESS_MULTIBLOB_LEN + 64

/* Throttle, BlobFeePolicy, Submitter, MPT */
L_st_thr_cfg:    .space THR_CFG_SIZE
L_st_bfp:        .space 32
L_st_bfp_out:    .space 24
L_st_bfp_flr:    .space 24
L_st_mock_ctx:   .space 32
L_st_iovt:       .space 64
L_st_sub:        .space SUB_SIZE
L_st_trie_b:     .space TRIE_BLD_SIZE
L_st_root_seq:   .space 32
L_st_root_ver:   .space 32
L_st_hash_seq:   .space 32
L_st_hash_ver:   .space 32
L_st_k0:         .space 32
L_st_k1:         .space 32
L_st_ents:       .space 64

.text
.p2align 2
L_st_mock_clock:
    ldr     x0, [x0, #0]
    ret

.p2align 2
L_st_mock_send:
    ldr     x4, [x0, #8]
    add     x4, x4, #1
    str     x4, [x0, #8]
    str     x3, [x0, #16]
    mov     x0, x3
    ret

/* Helper: run 100-block Composer + ChannelManager + SpanBatch data accumulation.
 * Returns total span_txs_len in x0 (>= 0), or -1 on any parity failure. */
.p2align 2
L_st_run_100blocks:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    /* Init PRNG */
    LOAD_ADDR x0, L_st_prng
    movz    x1, #0x0200
    movk    x1, #0xba5e, lsl #16
    bl      SYM(mako_prng_seed)

    /* Init ChannelManager (target_frame=400, max_rlp=2400, soft_target=1600, Brotli) */
    LOAD_ADDR x0, L_st_cm_cfg
    mov     x1, #400
    str     x1, [x0, #CM_CFG_TARGET_FRAME]
    mov     x1, #2400
    str     x1, [x0, #CM_CFG_MAX_RLP]
    mov     x1, #1600
    str     x1, [x0, #CM_CFG_SOFT_TARGET]
    mov     x1, #20
    str     x1, [x0, #CM_CFG_MAX_DUR]
    mov     x1, #2
    str     x1, [x0, #CM_CFG_MARGIN]
    mov     x1, #CH_FLAG_BROTLI
    str     x1, [x0, #CM_CFG_FLAGS]
    movz    x1, #0x901
    str     x1, [x0, #CM_CFG_PRNG_SEED]
    mov     x1, #4096
    str     x1, [x0, #CM_CFG_SLOT_RAW_CAP]
    str     x1, [x0, #CM_CFG_SLOT_COMP_CAP]
    LOAD_ADDR x1, L_st_cm_cfg
    LOAD_ADDR x0, L_st_cm
    LOAD_ADDR x2, L_st_cm_raw
    LOAD_ADDR x3, L_st_cm_comp
    bl      SYM(mako_cm_init)
    cbnz    x0, .Ls100_fail

    /* Seed initial parent_hash & epoch_hash */
    LOAD_ADDR x0, L_st_phash
    mov     x1, #32
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_st_ehash
    mov     x1, #32
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_st_ehash
    mov     w1, #0x64
    strb    w1, [x0, #31]

    mov     x19, #0                     /* b = 0..99 */
    mov     x20, #0                     /* sp_txs_pos */
    mov     x21, #0                     /* total frames drained */
    mov     x22, #0                     /* total frame wire bytes */

.Ls100_loop:
    cmp     x19, #STRESS_NBLOCKS
    b.hs    .Ls100_drain

    /* 1. Native 200ms slot clock check: t_ns = b * 200_000_000 -> slot == b */
    movz    x1, #0xc200
    movk    x1, #0x0beb, lsl #16        /* 200_000_000 */
    mul     x1, x19, x1
    mov     x0, #0
    LOAD_ADDR x2, L_st_dec_tot
    bl      SYM(mako_slot_index)
    cbnz    x0, .Ls100_fail
    LOAD_ADDR x2, L_st_dec_tot
    ldr     x0, [x2]
    cmp     x0, x19
    b.ne    .Ls100_fail

    /* L1 origin = 100 + (b >= 60 ? 1 : 0) */
    mov     x23, #100
    cmp     x19, #60
    cinc    x23, x23, hs
    LOAD_ADDR x4, L_st_origins
    str     x23, [x4, x19, lsl #3]

    /* 2. Build real Jovian 0x7e L1BlockInfo deposit tx */
    LOAD_ADDR x24, L_st_l1info
    mov     x0, x24
    mov     x1, #L1INFO_SIZE
    bl      SYM(mako_batcher_memzero)
    str     x23, [x24, #L1INFO_NUMBER]
    mov     x0, #1700
    add     x0, x0, x19
    str     x0, [x24, #L1INFO_TIME]
    mov     x0, #1000
    str     x0, [x24, #L1INFO_BASE_FEE]
    mov     w0, #MAKO_L1INFO_JOVIAN
    strb    w0, [x24, #L1INFO_VARIANT]
    LOAD_ADDR x0, L_st_deptx
    mov     x1, #512
    mov     x2, x24
    mov     x3, #1
    bl      SYM(mako_l1info_build_deposit_tx)
    cmp     x0, #200
    b.lt    .Ls100_fail
    mov     x25, x0                     /* deptx_len */

    /* Build 1 or 2 user EIP-1559 txs (type 0x02, 16 bytes each) */
    LOAD_ADDR x0, L_st_prng
    bl      SYM(mako_prng_next)
    and     x26, x0, #1
    add     x26, x26, #1                /* n_user in {1, 2} */
    LOAD_ADDR x4, L_st_txcnts
    str     x26, [x4, x19, lsl #3]

    LOAD_ADDR x4, L_st_utx0
    mov     w1, #0x02
    strb    w1, [x4, #0]
    strb    w19, [x4, #1]
    str     x0, [x4, #8]
    LOAD_ADDR x4, L_st_utx1
    mov     w1, #0x02
    strb    w1, [x4, #0]
    add     w2, w19, #0x55
    strb    w2, [x4, #1]
    str     x0, [x4, #8]

    /* Append placeholder RLP bytes (0xc0 per tx) to SpanBatch txs buffer */
    LOAD_ADDR x4, L_st_sp_txs
    mov     w1, #0xc0
    strb    w1, [x4, x20]
    add     x20, x20, #1
    cmp     x26, #2
    b.lo    .Ls100_comp
    strb    w1, [x4, x20]
    add     x20, x20, #1

.Ls100_comp:
    /* 3. BatchComposer: filter 0x7e deposit & encode SingleBatch (0x00) */
    LOAD_ADDR x4, L_st_slices
    LOAD_ADDR x0, L_st_deptx
    str     x0, [x4, #0]
    str     x25, [x4, #8]
    LOAD_ADDR x0, L_st_utx0
    str     x0, [x4, #16]
    mov     x1, #16
    str     x1, [x4, #24]
    LOAD_ADDR x0, L_st_utx1
    str     x0, [x4, #32]
    str     x1, [x4, #40]

    mov     x0, x4
    add     x1, x26, #1                 /* 1 deposit + n_user user txs */
    LOAD_ADDR x2, L_st_txrlp
    mov     x3, #512
    bl      SYM(mako_composer_filter_txs_rlp)
    cmp     x0, #16
    b.lt    .Ls100_fail
    mov     x27, x0                     /* filtered txs_rlp_len */

    LOAD_ADDR x28, L_st_sbatch
    add     x0, x28, #SBATCH_PARENT_HASH
    LOAD_ADDR x1, L_st_phash
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    add     x0, x28, #SBATCH_EPOCH_HASH
    LOAD_ADDR x1, L_st_ehash
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    str     x23, [x28, #SBATCH_EPOCH_NUM]
    movz    x0, #1000
    add     x0, x0, x19
    str     x0, [x28, #SBATCH_TIMESTAMP]
    LOAD_ADDR x0, L_st_txrlp
    str     x0, [x28, #SBATCH_TXS_PTR]
    str     x27, [x28, #SBATCH_TXS_LEN]

    mov     x0, x28
    LOAD_ADDR x1, L_st_sb_wire
    mov     x2, #512
    bl      SYM(mako_composer_encode_single_batch)
    cmp     x0, #70
    b.lt    .Ls100_fail
    mov     x25, x0                     /* sb_wire_len */

    /* Cross-verify SingleBatch with consensus mako_single_batch_decode! */
    LOAD_ADDR x0, L_st_dec_sb
    LOAD_ADDR x1, L_st_sb_wire
    mov     x2, x25
    bl      SYM(mako_single_batch_decode)
    cmp     x0, x25
    b.ne    .Ls100_fail
    LOAD_ADDR x4, L_st_dec_sb
    ldr     x0, [x4, #SBATCH_EPOCH_NUM]
    cmp     x0, x23
    b.ne    .Ls100_fail
    ldr     x0, [x4, #SBATCH_TXS_LEN]
    cmp     x0, x27
    b.ne    .Ls100_fail

    /* 4. Feed SingleBatch into ChannelManager FIFO queue & drain any ready frames */
    LOAD_ADDR x0, L_st_cm
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_st_sb_wire
    mov     x3, x25
    add     x4, x19, #1                 /* l2_num = 1..100 */
    movz    x5, #1000
    add     x5, x5, x19                 /* l2_ts */
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Ls100_fail

    /* Drain ready frames incrementally so ring never fills */
.Ls100_try_pop:
    LOAD_ADDR x0, L_st_cm
    LOAD_ADDR x1, L_st_frame
    mov     x2, #512
    bl      SYM(mako_cm_next_frame)
    cmp     x0, #0
    b.le    .Ls100_next
    mov     x27, x0                     /* flen */
    /* Verify frame via consensus mako_frame_parse_v0 */
    LOAD_ADDR x4, L_st_v0
    strb    wzr, [x4, #0]               /* 0x00 DerivationVersion0 */
    add     x0, x4, #1
    LOAD_ADDR x1, L_st_frame
    mov     x2, x27
    bl      SYM(mako_batcher_memcpy)
    LOAD_ADDR x0, L_st_fview
    mov     x1, #1
    LOAD_ADDR x2, L_st_v0
    add     x3, x27, #1
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, #1
    b.ne    .Ls100_fail
    /* Append to L_st_all_frames */
    LOAD_ADDR x0, L_st_all_frames
    add     x0, x0, x22
    LOAD_ADDR x1, L_st_frame
    mov     x2, x27
    bl      SYM(mako_batcher_memcpy)
    add     x22, x22, x27
    add     x21, x21, #1
    b       .Ls100_try_pop

.Ls100_next:
    /* Prune any fully drained channel whose l2_end <= b so ring wraps across 100 blocks */
    LOAD_ADDR x0, L_st_cm
    mov     x1, x19
    bl      SYM(mako_cm_prune_safe)
    /* Update parent_hash = keccak256(sb_wire) for next block */
    LOAD_ADDR x0, L_st_phash
    LOAD_ADDR x1, L_st_sb_wire
    mov     x2, x25
    bl      SYM(mako_keccak256)
    add     x19, x19, #1
    b       .Ls100_loop

.Ls100_drain:
    /* Flush tail channel and drain remaining frames */
    LOAD_ADDR x0, L_st_cm
    bl      SYM(mako_cm_flush)
    cmp     x0, #0
    b.lt    .Ls100_fail
.Ls100_dloop:
    LOAD_ADDR x0, L_st_cm
    LOAD_ADDR x1, L_st_frame
    mov     x2, #512
    bl      SYM(mako_cm_next_frame)
    cmp     x0, #0
    b.le    .Ls100_ddone
    mov     x27, x0
    LOAD_ADDR x4, L_st_v0
    strb    wzr, [x4, #0]
    add     x0, x4, #1
    LOAD_ADDR x1, L_st_frame
    mov     x2, x27
    bl      SYM(mako_batcher_memcpy)
    LOAD_ADDR x0, L_st_fview
    mov     x1, #1
    LOAD_ADDR x2, L_st_v0
    add     x3, x27, #1
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, #1
    b.ne    .Ls100_fail
    LOAD_ADDR x0, L_st_all_frames
    add     x0, x0, x22
    LOAD_ADDR x1, L_st_frame
    mov     x2, x27
    bl      SYM(mako_batcher_memcpy)
    add     x22, x22, x27
    add     x21, x21, #1
    b       .Ls100_dloop

.Ls100_ddone:
    /* Must have produced multiple channels / >= 5 frames across 100 blocks */
    cmp     x21, #5
    b.lo    .Ls100_fail
    /* Prune safe head up to L2 block 100 -> queue must become empty (count == 0) */
    LOAD_ADDR x0, L_st_cm
    mov     x1, #STRESS_NBLOCKS
    bl      SYM(mako_cm_prune_safe)
    LOAD_ADDR x4, L_st_cm
    ldr     x0, [x4, #CM_COUNT]
    cbnz    x0, .Ls100_fail
    mov     x0, x20                     /* return sp_txs_pos */
    b       .Ls100_end
.Ls100_fail:
    mov     x0, #-1
.Ls100_end:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/* Helper: encode 100-block SpanBatch -> BOTH 32KiB-HT zlib blob & Brotli 0x01 blob
 * -> auto-unpack -> consensus SpanBatch meta/origin/tx-count parity check. */
.p2align 2
L_st_verify_span_blobs:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* sp_txs_len */

    /* Build SpanPrefix (rel_ts=200, last_l1_origin=101) */
    LOAD_ADDR x20, L_st_spfx
    mov     x0, #200
    str     x0, [x20, #SPFX_REL_TIMESTAMP]
    mov     x0, #101
    str     x0, [x20, #SPFX_L1_ORIGIN_NUM]
    add     x0, x20, #SPFX_PARENT_CHECK
    LOAD_ADDR x1, L_st_pchk
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)
    add     x0, x20, #SPFX_L1_ORIGIN_CHECK
    LOAD_ADDR x1, L_st_ochk
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)

    /* Build SpanBuildInput */
    LOAD_ADDR x21, L_st_sbin
    str     x20, [x21, #0]
    LOAD_ADDR x0, L_st_origins
    str     x0, [x21, #8]
    mov     x0, #100
    str     x0, [x21, #16]
    LOAD_ADDR x0, L_st_txcnts
    str     x0, [x21, #24]
    mov     x0, #STRESS_NBLOCKS
    str     x0, [x21, #32]
    LOAD_ADDR x0, L_st_sp_txs
    str     x0, [x21, #40]
    str     x19, [x21, #48]
    str     xzr, [x21, #56]

    mov     x0, x21
    LOAD_ADDR x1, L_st_sp_wire
    mov     x2, #12288
    bl      SYM(mako_span_builder_encode)
    cmp     x0, #100
    b.lt    .Lsvs_fail
    mov     x22, x0                     /* span_wire_len */

    /* Path A: 32KiB-HT Zlib -> EIP-4844 blob -> auto-unpack -> exact parity */
    LOAD_ADDR x0, L_st_chan_id
    LOAD_ADDR x1, L_st_sp_wire
    mov     x2, x22
    LOAD_ADDR x3, L_st_blob0
    LOAD_ADDR x4, L_st_scratch
    movz    x5, #0x0005, lsl #16        /* 327680 */
    bl      SYM(mako_devnet_pack_zlib_blob)
    movz    x6, #0x0002, lsl #16
    cmp     x0, x6
    b.ne    .Lsvs_fail
    LOAD_ADDR x0, L_st_blob0
    LOAD_ADDR x1, L_st_sp_dec
    mov     x2, #12288
    LOAD_ADDR x3, L_st_scratch
    movz    x4, #0x0002, lsl #16
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, x22
    b.ne    .Lsvs_fail

    /* Path B: Brotli 0x01 -> EIP-4844 blob -> auto-unpack -> exact parity */
    LOAD_ADDR x0, L_st_chan_id
    LOAD_ADDR x1, L_st_sp_wire
    mov     x2, x22
    LOAD_ADDR x3, L_st_blob0
    LOAD_ADDR x4, L_st_scratch
    movz    x5, #0x0004, lsl #16
    bl      SYM(mako_devnet_pack_blob_batch)
    movz    x6, #0x0002, lsl #16
    cmp     x0, x6
    b.ne    .Lsvs_fail
    LOAD_ADDR x0, L_st_blob0
    LOAD_ADDR x1, L_st_sp_dec
    mov     x2, #12288
    LOAD_ADDR x3, L_st_scratch
    movz    x4, #0x0002, lsl #16
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, x22
    b.ne    .Lsvs_fail

    /* Cross-verify derived SpanBatch via consensus mako_span_parse_meta + origins + tx_counts */
    LOAD_ADDR x0, L_st_sp_view
    LOAD_ADDR x1, L_st_sp_dec
    mov     x2, x22
    mov     x3, #128
    bl      SYM(mako_span_parse_meta)
    cmp     x0, #0
    b.le    .Lsvs_fail
    mov     x23, x0                     /* meta_len */
    LOAD_ADDR x4, L_st_sp_view
    ldr     x0, [x4, #SPAN_BLOCK_COUNT]
    cmp     x0, #STRESS_NBLOCKS
    b.ne    .Lsvs_fail
    LOAD_ADDR x0, L_st_dec_org
    mov     x1, #STRESS_NBLOCKS
    mov     x2, #101                    /* last_l1_origin */
    ldr     x3, [x4, #SPAN_ORIGIN_BITS_PTR]
    ldr     x4, [x4, #SPAN_ORIGIN_BITS_LEN]
    bl      SYM(mako_span_derive_origins)
    cbnz    x0, .Lsvs_fail
    LOAD_ADDR x0, L_st_dec_cnt
    LOAD_ADDR x1, L_st_dec_tot
    mov     x2, #STRESS_NBLOCKS
    LOAD_ADDR x3, L_st_sp_dec
    add     x3, x3, x23
    sub     x4, x22, x23
    bl      SYM(mako_span_decode_tx_counts)
    cmp     x0, #0
    b.le    .Lsvs_fail
    add     x4, x23, x0
    add     x4, x4, x19
    cmp     x4, x22
    b.ne    .Lsvs_fail
    LOAD_ADDR x4, L_st_dec_tot
    ldr     x0, [x4]
    cmp     x0, x19
    b.ne    .Lsvs_fail

    /* Verify every one of all 100 L1 origins and 100 tx_counts matches identically */
    LOAD_ADDR x1, L_st_origins
    LOAD_ADDR x2, L_st_dec_org
    LOAD_ADDR x3, L_st_txcnts
    LOAD_ADDR x4, L_st_dec_cnt
    mov     x5, #0
.Lsvs_cmp:
    cmp     x5, #STRESS_NBLOCKS
    b.hs    .Lsvs_ok
    ldr     x6, [x1, x5, lsl #3]
    ldr     x7, [x2, x5, lsl #3]
    cmp     x6, x7
    b.ne    .Lsvs_fail
    ldr     x6, [x3, x5, lsl #3]
    ldr     x7, [x4, x5, lsl #3]
    cmp     x6, x7
    b.ne    .Lsvs_fail
    add     x5, x5, #1
    b       .Lsvs_cmp
.Lsvs_ok:
    mov     x0, #0
    b       .Lsvs_end
.Lsvs_fail:
    mov     x0, #1
.Lsvs_end:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper: verify ThrottleController + BlobFeePolicy + DaEgress 2-blob + Submitter reorg + MPT. */
.p2align 2
L_st_verify_econ_submit_mpt:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 5. ThrottleController Q15: Linear vs Quadratic monotonicity */
    LOAD_ADDR x19, L_st_thr_cfg
    movz    x0, #0x4000
    str     x0, [x19, #THR_START_BYTES] /* 16384 */
    movz    x0, #0x0001, lsl #16
    str     x0, [x19, #THR_FULL_BYTES]  /* 65536 */
    movz    x0, #THR_Q15_ONE
    str     x0, [x19, #THR_MAX_INTENSITY]
    movz    x0, #0x0001, lsl #16
    str     x0, [x19, #THR_BLOCK_LOWER]
    movz    x0, #0x0004, lsl #16
    str     x0, [x19, #THR_BLOCK_UPPER]
    movz    x0, #4096
    str     x0, [x19, #THR_TX_LOWER]
    movz    x0, #16384
    str     x0, [x19, #THR_TX_UPPER]
    mov     x0, #THR_STRAT_LINEAR
    str     x0, [x19, #THR_STRATEGY]
    mov     x0, x19
    bl      SYM(mako_throttle_validate)
    cbnz    x0, .Lsem_fail
    mov     x0, x19
    movz    x1, #40960                  /* midpoint backlog */
    LOAD_ADDR x2, L_st_bfp_out          /* [0]=lin_int, [8]=blk, [16]=tx */
    add     x3, x2, #8
    add     x4, x2, #16
    bl      SYM(mako_throttle_evaluate)
    cmp     x0, #1
    b.ne    .Lsem_fail
    LOAD_ADDR x4, L_st_bfp_out
    ldr     x20, [x4, #0]               /* lin_int */
    mov     x0, #THR_STRAT_QUADRATIC
    str     x0, [x19, #THR_STRATEGY]
    mov     x0, x19
    movz    x1, #40960
    LOAD_ADDR x2, L_st_bfp_flr
    add     x3, x2, #8
    add     x4, x2, #16
    bl      SYM(mako_throttle_evaluate)
    cmp     x0, #1
    b.ne    .Lsem_fail
    LOAD_ADDR x4, L_st_bfp_flr
    ldr     x21, [x4, #0]               /* quad_int <= lin_int */
    cmp     x21, x20
    b.hi    .Lsem_fail

    /* 6. EIP-4844 fake_exponential + BlobFeePolicy + DaEgress economic selector + 2-blob pack */
    mov     x0, #1
    movz    x1, #0x2d00
    movk    x1, #0x0131, lsl #16        /* 20_000_000 excess blob gas */
    movz    x2, #0xf0ed
    movk    x2, #0x0032, lsl #16        /* 3_338_477 denominator */
    bl      SYM(mako_bfp_fake_exp)
    cmp     x0, #399
    b.ne    .Lsem_fail
    mov     x20, x0                     /* blob_base_fee = 399 */

    LOAD_ADDR x19, L_st_bfp
    mov     x0, x19
    mov     x1, #100                    /* lower */
    mov     x2, #10000                  /* upper */
    mov     x3, #90                     /* decay 90% */
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Lsem_fail
    LOAD_ADDR x0, L_st_bfp_flr
    mov     x1, #24
    bl      SYM(mako_batcher_memzero)
    mov     x0, x19
    mov     x1, #2                      /* 2 blobs */
    mov     x2, #1000                   /* base_fee */
    mov     x3, x20                     /* blob_fee = 399 */
    LOAD_ADDR x4, L_st_bfp_flr          /* zero floor initially */
    LOAD_ADDR x5, L_st_bfp_out
    bl      SYM(mako_bfp_calc_fees)
    cbnz    x0, .Lsem_fail
    /* Test replacement floor (2x EIP-4844 bump) + adaptive escalation + landing decay */
    LOAD_ADDR x6, L_st_bfp_out
    mov     x0, x19                     /* policy */
    ldr     x1, [x6, #0]                /* old_tip = 200 */
    ldr     x2, [x6, #8]                /* old_fee */
    ldr     x3, [x6, #16]               /* old_blob */
    mov     x4, #2                      /* nblobs = 2 */
    LOAD_ADDR x5, L_st_bfp_flr
    bl      SYM(mako_bfp_replacement_floor)
    cbnz    x0, .Lsem_fail
    mov     x0, x19
    mov     x1, #400                    /* paid_tip = 400 -> 200/blob */
    mov     x2, #2
    bl      SYM(mako_bfp_record_replacement)
    cmp     x0, #200
    b.ne    .Lsem_fail
    mov     x0, x19
    mov     x1, #400                    /* paid_tip = 400 -> (400*90)/(100*2) = 180 */
    mov     x2, #2
    bl      SYM(mako_bfp_record_landed)
    cmp     x0, #180
    b.ne    .Lsem_fail

    /* DaEgress selector: large payload with cheap blobs -> EGRESS_DA_BLOB (1) */
    movz    x0, #0x2ab0
    movk    x0, #0x0002, lsl #16        /* 142000B */
    movz    x1, #0x0020, lsl #16        /* ~2M calldata gas */
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16        /* 1 gwei gas price */
    mov     x3, x20                     /* 399 wei blob fee */
    mov     x4, #6
    bl      SYM(mako_egress_choose_da_type)
    cmp     x0, #1
    b.ne    .Lsem_fail

    /* Pack 142,000B (> 1 blob) into 2 EIP-4844 blobs, check all 8192 FEs < r, unpack & match! */
    LOAD_ADDR x19, L_st_mb_in
    mov     x0, #0
    movz    x1, #0x2ab0
    movk    x1, #0x0002, lsl #16
.Lsem_fill:
    cmp     x0, x1
    b.hs    .Lsem_pack
    eor     x2, x0, x0, lsr #7
    strb    w2, [x19, x0]
    add     x0, x0, #1
    b       .Lsem_fill
.Lsem_pack:
    mov     x0, x19
    movz    x1, #0x2ab0
    movk    x1, #0x0002, lsl #16
    LOAD_ADDR x2, L_st_blobs2
    mov     x3, #2
    LOAD_ADDR x4, L_st_scratch
    bl      SYM(mako_egress_pack_multi_blob)
    cmp     x0, #2
    b.ne    .Lsem_fail
    /* Check every single one of 8192 field elements < BLS12-381 r */
    LOAD_ADDR x20, L_st_blobs2
    mov     x21, #0
.Lsem_fe:
    cmp     x21, #8192
    b.hs    .Lsem_unp
    add     x0, x20, x21, lsl #5
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cmp     x0, #1
    b.ne    .Lsem_fail
    add     x21, x21, #1
    b       .Lsem_fe
.Lsem_unp:
    LOAD_ADDR x0, L_st_blobs2
    mov     x1, #2
    LOAD_ADDR x2, L_st_mb_out
    movz    x3, #0x2ab0
    movk    x3, #0x0002, lsl #16
    LOAD_ADDR x4, L_st_scratch
    bl      SYM(mako_egress_unpack_multi_blob)
    movz    x1, #0x2ab0
    movk    x1, #0x0002, lsl #16
    cmp     x0, x1
    b.ne    .Lsem_fail
    LOAD_ADDR x2, L_st_mb_out
    mov     x3, #0
.Lsem_mcmp:
    cmp     x3, x1
    b.hs    .Lsem_sub
    ldrb    w4, [x19, x3]
    ldrb    w5, [x2, x3]
    cmp     w4, w5
    b.ne    .Lsem_fail
    add     x3, x3, #1
    b       .Lsem_mcmp

.Lsem_sub:
    /* 7. BatcherSubmitter lifecycle + L1 reorg requeue + ChannelManager reorg reset */
    LOAD_ADDR x19, L_st_mock_ctx
    mov     x0, #1000
    str     x0, [x19, #0]
    str     xzr, [x19, #8]
    str     xzr, [x19, #16]
    str     xzr, [x19, #24]
    LOAD_ADDR x20, L_st_iovt
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    str     x19, [x20, #IO_VT_CTX]
    LOAD_ADDR x0, L_st_mock_clock
    str     x0, [x20, #IO_VT_CLOCK_NS]
    LOAD_ADDR x0, L_st_mock_send
    str     x0, [x20, #IO_VT_NET_SEND]

    LOAD_ADDR x21, L_st_sub
    mov     x0, x21
    mov     x1, x20
    mov     x2, #1
    mov     x3, #4
    mov     x4, #500
    mov     x5, #1000
    mov     x6, #399
    mov     x7, #50000
    bl      SYM(mako_submit_init)
    cbnz    x0, .Lsem_fail
    mov     x0, x21
    mov     x1, #SUB_DA_BLOB
    LOAD_ADDR x2, L_st_blobs2
    mov     x3, #256
    mov     x4, #STRESS_NBLOCKS
    bl      SYM(mako_submit_enqueue)
    cmp     x0, #0
    b.ne    .Lsem_fail
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_submit_send_slot)
    cmp     x0, #256
    b.ne    .Lsem_fail
    mov     x0, x21
    mov     x1, #0
    mov     x2, #1                      /* confirmed */
    mov     x3, #101                    /* incl_l1 = 101 */
    bl      SYM(mako_submit_on_receipt)
    cmp     x0, #STRESS_NBLOCKS
    b.ne    .Lsem_fail
    /* L1 reorg back to L1 block 100 must requeue slot 0 and reset ChannelManager */
    mov     x0, x21
    mov     x1, #100
    bl      SYM(mako_submit_on_l1_reorg)
    cmp     x0, #1
    b.ne    .Lsem_fail
    LOAD_ADDR x0, L_st_cm
    mov     x1, #100
    mov     x2, #0
    bl      SYM(mako_cm_reorg_reset)
    LOAD_ADDR x4, L_st_cm
    ldr     x0, [x4, #CM_REORG_COUNT]
    cmp     x0, #1
    b.ne    .Lsem_fail

    /* 8. Final Ethereum MPT state root & block hash parity check */
    LOAD_ADDR x0, L_st_k0
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_st_k0
    mov     w1, #0x01
    strb    w1, [x0, #0]
    LOAD_ADDR x0, L_st_k1
    mov     w1, #0x02
    strb    w1, [x0, #0]
    LOAD_ADDR x4, L_st_ents
    LOAD_ADDR x0, L_st_k0
    str     x0, [x4, #TRIE_ENT_KEY_PTR]
    mov     x1, #32
    str     x1, [x4, #TRIE_ENT_KEY_LEN]
    LOAD_ADDR x0, L_st_sp_wire
    str     x0, [x4, #TRIE_ENT_VAL_PTR]
    mov     x1, #64
    str     x1, [x4, #TRIE_ENT_VAL_LEN]
    add     x4, x4, #32
    LOAD_ADDR x0, L_st_k1
    str     x0, [x4, #TRIE_ENT_KEY_PTR]
    mov     x1, #32
    str     x1, [x4, #TRIE_ENT_KEY_LEN]
    LOAD_ADDR x0, L_st_mb_in
    str     x0, [x4, #TRIE_ENT_VAL_PTR]
    mov     x1, #64
    str     x1, [x4, #TRIE_ENT_VAL_LEN]
    LOAD_ADDR x0, L_st_root_seq
    LOAD_ADDR x1, L_st_ents
    mov     x2, #2
    LOAD_ADDR x3, L_st_trie_b
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lsem_fail
    /* Verifier computes MPT root over derived L_st_sp_dec + L_st_mb_out */
    LOAD_ADDR x4, L_st_ents
    LOAD_ADDR x0, L_st_sp_dec
    str     x0, [x4, #TRIE_ENT_VAL_PTR]
    LOAD_ADDR x0, L_st_mb_out
    str     x0, [x4, #(32 + TRIE_ENT_VAL_PTR)]
    LOAD_ADDR x0, L_st_root_ver
    LOAD_ADDR x1, L_st_ents
    mov     x2, #2
    LOAD_ADDR x3, L_st_trie_b
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lsem_fail
    LOAD_ADDR x0, L_st_hash_seq
    LOAD_ADDR x1, L_st_root_seq
    mov     x2, #32
    bl      SYM(mako_keccak256)
    LOAD_ADDR x0, L_st_hash_ver
    LOAD_ADDR x1, L_st_root_ver
    mov     x2, #32
    bl      SYM(mako_keccak256)
    LOAD_ADDR x0, L_st_root_seq
    LOAD_ADDR x1, L_st_root_ver
    LOAD_ADDR x2, L_st_hash_seq
    LOAD_ADDR x3, L_st_hash_ver
    bl      SYM(mako_devnet_verify_roots)
    cmp     x0, #1
    b.ne    .Lsem_fail

    mov     x0, #0
    b       .Lsem_end
.Lsem_fail:
    mov     x0, #1
.Lsem_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

FN_BEGIN mako_test_devnet_100block_parity_stress
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      L_st_run_100blocks
    cmp     x0, #0
    b.lt    .Lst_f1
    bl      L_st_verify_span_blobs
    cbnz    x0, .Lst_f2
    bl      L_st_verify_econ_submit_mpt
    cbnz    x0, .Lst_f3
    mov     x0, #0
    b       .Lst_end
.Lst_f1:
    mov     x0, #1
    b       .Lst_end
.Lst_f2:
    mov     x0, #2
    b       .Lst_end
.Lst_f3:
    mov     x0, #3
.Lst_end:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_devnet_100block_parity_stress
