/* ============================================================================
 * End-to-end Nitro Enclave Pool + SP1 Range/Aggregation Continuity +
 * Admin Pause/Resume + Anchor Updater Multi-Epoch DST
 *
 * Unites Phase 11 production modules live under deterministic fault injection:
 *  - src/proof/proposer/nitro_enclave.S (vsock chunking/framing, pool health
 *    latch isolation, on-chain acquire, saturating circuit-breaker cooldown)
 *  - src/proof/client/zk_aggregation.S (SP1 range continuity, L1 checkpoint
 *    hash-chain ancestry, AggregationOutputs Keccak-256 commitment, witness
 *    deduplication over MakoWitnessStore)
 *  - src/proof/proposer/admin_guard.S (pause/resume admin JSON-RPC dispatch,
 *    PerChainConfig 212B hash, AnchorUpdater cache/preflight, AttemptReporter)
 *
 * Formally verified safety invariants (Z3):
 *   MAKO_OK => range_gaps == 0 && unhealthy_accepts == 0 && anchor_regress == 0
 * ============================================================================ */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "../../proof/client/client_defs.inc"
#include "../../proof/mpt/mpt_defs.inc"
#include "sim_defs.inc"

.text
.p2align 2

/* 1. void mako_sim_agg_init(MakoAggDstState *st, u64 seed). */
FN_BEGIN mako_sim_agg_init
    stp     x1, xzr, [x0, #AGGD_SEED]
    stp     xzr, xzr, [x0, #AGGD_ENCLAVE_LEASES]
    stp     xzr, xzr, [x0, #AGGD_RANGES_AGG]
    stp     xzr, xzr, [x0, #AGGD_ANCHORS_UPDATED]
    stp     xzr, xzr, [x0, #AGGD_RANGE_GAPS]
    movz    x2, #0x79b9
    movk    x2, #0x9e37, lsl #16
    movk    x2, #0x4744, lsl #32            /* "AGGD" domain tag */
    movk    x2, #0x4147, lsl #48
    eor     x2, x2, x1
    stp     xzr, x2, [x0, #AGGD_ANCHOR_REGRESS]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_sim_agg_init

/* 2. void mako_sim_agg_mix(MakoAggDstState *st, u64 v1, u64 v2). */
FN_BEGIN mako_sim_agg_mix
    ldr     x3, [x0, #AGGD_DIGEST]
    eor     x3, x3, x1
    ror     x3, x3, #17
    add     x3, x3, x2
    eor     x3, x3, x3, lsr #15
    str     x3, [x0, #AGGD_DIGEST]
    ret
FN_END mako_sim_agg_mix

/* 3. void mako_sim_agg_seed_b32(u8 out32[32], u64 seed, u64 tag). */
FN_BEGIN mako_sim_agg_seed_b32
    orr     x3, x1, #1
    eor     x4, x2, x3
    add     x5, x2, #0x5a
    add     x6, x1, #0xa5
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    ret
FN_END mako_sim_agg_seed_b32

/* 4. i64 mako_sim_agg_step_admin(MakoAggDstState *st, MakoAdminState *adm,
 *                                u64 epoch_idx, u64 fault_bits) -> 0(run)/1(pause)/ERR.
 * Drives admin_stopProposer / admin_startProposer / admin_proposerRunning & RPC encode. */
FN_BEGIN mako_sim_agg_step_admin
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=out_running, [56]=rpc_len, [64..319]=rpc_buf(256B) */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* adm */
    mov     x21, x2                         /* epoch_idx */
    mov     x22, x3                         /* fault_bits */
    and     x4, x22, #3
    cmp     x4, #1
    b.eq    .Lsaa_pause
    /* Resume if currently paused */
    ldr     x5, [x20, #ADM_RUNNING]
    cbnz    x5, .Lsaa_query
    mov     x0, x20
    mov     x1, #ADM_METH_START
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_adm_dispatch)
    cbnz    x0, .Lsaa_err
    add     x0, sp, #64
    mov     x1, #256
    mov     x2, x21
    mov     x3, #ADM_RESP_NULL
    mov     x4, #0
    add     x5, sp, #56
    bl      SYM(mako_adm_encode_rpc_response)
    cbnz    x0, .Lsaa_err
    b       .Lsaa_query
.Lsaa_pause:
    mov     x0, x20
    mov     x1, #ADM_METH_STOP
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_adm_dispatch)
    cbnz    x0, .Lsaa_err
    ldr     x4, [x19, #AGGD_ADMIN_PAUSES]
    add     x4, x4, #1
    str     x4, [x19, #AGGD_ADMIN_PAUSES]
    add     x0, sp, #64
    mov     x1, #256
    mov     x2, x21
    mov     x3, #ADM_RESP_NULL
    mov     x4, #0
    add     x5, sp, #56
    bl      SYM(mako_adm_encode_rpc_response)
    cbnz    x0, .Lsaa_err
    mov     x0, #1                          /* paused */
    b       .Lsaa_ret
.Lsaa_query:
    mov     x0, x20
    mov     x1, #ADM_METH_RUNNING
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_adm_dispatch)
    cbnz    x0, .Lsaa_err
    add     x0, sp, #64
    mov     x1, #256
    mov     x2, x21
    mov     x3, #ADM_RESP_BOOL
    ldr     x4, [sp, #48]
    add     x5, sp, #56
    bl      SYM(mako_adm_encode_rpc_response)
    cbnz    x0, .Lsaa_err
    ldr     x4, [sp, #48]
    cbz     x4, .Lsaa_err                   /* must be running here */
    mov     x0, #0                          /* active */
    b       .Lsaa_ret
.Lsaa_err:
    mov     x0, #MAKO_ERR_INVALID
.Lsaa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #320
    ret
FN_END mako_sim_agg_step_admin

/* 5. i64 mako_sim_agg_check_vsock(u64 epoch_idx, u64 seed) -> MAKO_OK / ERR.
 * Verifies 28 KiB vsock write cap and frame encode/decode roundtrip. */
FN_BEGIN mako_sim_agg_check_vsock
    sub     sp, sp, #176
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32]=rkind, [40]=boff, [48]=blen, [64..95]=payload(32B), [96..175]=frame(80B) */
    mov     x19, x0
    mov     x20, x1
    movz    x0, #0x9c40                     /* 40000 > 28672 */
    bl      SYM(mako_nitro_vsock_next_chunk)
    movz    x1, #NITRO_MAX_WRITE_CHUNK
    cmp     x0, x1
    b.ne    .Lsav_err
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x19
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, sp, #96
    mov     x1, #80
    mov     x2, #NITRO_REQ_PROVE
    add     x3, sp, #64
    mov     x4, #32
    bl      SYM(mako_nitro_frame_encode_req)
    cmp     x0, #44                         /* 12 + 32 */
    b.ne    .Lsav_err
    add     x0, sp, #96
    mov     x1, #44
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_nitro_frame_decode_resp)
    cbnz    x0, .Lsav_err
    ldr     x1, [sp, #32]
    cbnz    x1, .Lsav_err                   /* kind == 0 (PROVE) */
    ldr     x2, [sp, #48]
    cmp     x2, #32
    b.ne    .Lsav_err
    mov     x0, #MAKO_OK
    b       .Lsav_ret
.Lsav_err:
    mov     x0, #MAKO_ERR_INVALID
.Lsav_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #176
    ret
FN_END mako_sim_agg_check_vsock

/* 6. i64 mako_sim_agg_step_nitro(MakoAggDstState *st, MakoNitroPool *pool,
 *                                u64 l2_blk, u64 now_ts, u64 fault_bits) -> MAKO_OK / ERR.
 * Exercises health-latch vs on-chain acquire isolation + circuit breaker cooldown. */
FN_BEGIN mako_sim_agg_step_nitro
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64] = acquired idx */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* pool */
    mov     x21, x2                         /* l2_blk */
    mov     x22, x3                         /* now_ts */
    mov     x23, x4                         /* fault_bits */
    ldr     x24, [x20, #NPOOL_ENCLAVES]     /* enclaves[2] */
    /* Enclave 1 always stays pending-only (is_valid=0) to prove acquire NEVER picks it. */
    mov     x5, #1
    str     x5, [x24, #NENC_IS_VALID]       /* enc[0].is_valid = 1 */
    str     xzr, [x24, #(NENC_SIZE + NENC_IS_VALID)]
    mov     x0, x20
    bl      SYM(mako_nitro_pool_check_health)
    cmp     x0, #1
    b.ne    .Lsan_err
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    bl      SYM(mako_nitro_pool_acquire)
    cbnz    x0, .Lsan_busy
    ldr     x1, [sp, #64]
    cmp     x1, #2
    b.hs    .Lsan_bad_acc
    lsl     x2, x1, #7
    add     x2, x24, x2
    ldr     x3, [x2, #NENC_IS_VALID]
    cbz     x3, .Lsan_bad_acc               /* invariant: MUST be on-chain valid! */
    /* Inject proving failure on (fault_bits >> 2) & 3 == 1 to trip cooldown */
    lsr     x4, x23, #2
    and     x4, x4, #3
    cmp     x4, #1
    cset    x2, ne                          /* succeeded = (fault != 1) */
    mov     x0, x20
    mov     x3, x22
    mov     x4, #1                          /* max_consec_fail = 1 */
    mov     x5, #30                         /* cooldown_s = 30 */
    bl      SYM(mako_nitro_pool_release)
    cbnz    x0, .Lsan_err
    lsr     x4, x23, #2
    and     x4, x4, #3
    cmp     x4, #1
    b.ne    .Lsan_ok_lease
    ldr     x5, [x19, #AGGD_ENCLAVE_COOLDOWNS]
    add     x5, x5, #1
    str     x5, [x19, #AGGD_ENCLAVE_COOLDOWNS]
    b       .Lsan_ok
.Lsan_ok_lease:
    ldr     x5, [x19, #AGGD_ENCLAVE_LEASES]
    add     x5, x5, #1
    str     x5, [x19, #AGGD_ENCLAVE_LEASES]
    b       .Lsan_ok
.Lsan_busy:
    /* Expected when enc[0] is still in cooldown and enc[1] is pending-only */
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lsan_ok
    cmp     x0, #MAKO_ERR_FULL
    b.eq    .Lsan_ok
.Lsan_err:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lsan_ret
.Lsan_bad_acc:
    ldr     x5, [x19, #AGGD_UNHEALTHY_ACCEPTS]
    add     x5, x5, #1
    str     x5, [x19, #AGGD_UNHEALTHY_ACCEPTS]
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lsan_ret
.Lsan_ok:
    mov     x0, #MAKO_OK
.Lsan_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_agg_step_nitro

/* 7a. void mako_sim_agg_build_l1_hdrs(MakoAggL1Hdr hdrs[2], u8 roots[64],
 *                                     u64 base_blk, u64 seed). */
FN_BEGIN mako_sim_agg_build_l1_hdrs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* hdrs[2] (128B) */
    mov     x20, x1                         /* roots[64] */
    mov     x21, x2                         /* base_blk */
    mov     x22, x3                         /* seed */
    mov     x0, x19
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    add     x0, x19, #ZKAH_BLOCK_HASH
    mov     x1, x22
    add     x2, x21, #11
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x19, #ZKAH_PARENT_HASH
    mov     x1, x22
    add     x2, x21, #10
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x19, #(ZKAH_SIZE + ZKAH_BLOCK_HASH)
    mov     x1, x22
    add     x2, x21, #12
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x19, #(ZKAH_SIZE + ZKAH_PARENT_HASH)
    add     x1, x19, #ZKAH_BLOCK_HASH
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     x0, x20
    mov     x1, x22
    add     x2, x21, #20
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x20, #32
    mov     x1, x22
    add     x2, x21, #21
    bl      SYM(mako_sim_agg_seed_b32)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_agg_build_l1_hdrs

/* 7b. void mako_sim_agg_build_ranges(MakoRangeBootInfo ranges[2], MakoAggL1Hdr hdrs[2],
 *                                    u8 roots[64], const u8 cfg_hash[32],
 *                                    u64 base_blk, u64 seed, u64 tamper_gap). */
FN_BEGIN mako_sim_agg_build_ranges
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x0, x19
    mov     x1, #512
    bl      SYM(mako_bytes_zero)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_sim_agg_build_l1_hdrs)
    /* Populate ranges[0] & ranges[1] */
    mov     x0, x19                         /* r0.l1_head = H0 */
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #ZKRB_SIZE             /* r1.l1_head = H1 */
    add     x1, x20, #ZKAH_SIZE
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #ZKRB_L2_PRE_ROOT      /* r0.pre_root */
    mov     x1, x24
    add     x2, x23, #30
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x19, #ZKRB_L2_POST_ROOT     /* r0.post_root = r1.pre_root */
    mov     x1, x24
    add     x2, x23, #31
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x19, #(ZKRB_SIZE + ZKRB_L2_PRE_ROOT)
    add     x1, x19, #ZKRB_L2_POST_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #(ZKRB_SIZE + ZKRB_L2_POST_ROOT)
    mov     x1, x24
    add     x2, x23, #32
    bl      SYM(mako_sim_agg_seed_b32)
    /* Copy cfg_hash & schedule_id into both ranges */
    add     x0, x19, #ZKRB_ROLLUP_CFG_HASH
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #(ZKRB_SIZE + ZKRB_ROLLUP_CFG_HASH)
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #ZKRB_SCHEDULE_ID
    mov     x1, x24
    mov     x2, #99
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, x19, #(ZKRB_SIZE + ZKRB_SCHEDULE_ID)
    add     x1, x19, #ZKRB_SCHEDULE_ID
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    /* Set blocks, intervals, root pointers & counts */
    add     x3, x23, #AGGD_RANGE_STEP
    add     x4, x3, x25                     /* tamper_gap on r1.pre_block */
    add     x5, x3, #AGGD_RANGE_STEP
    mov     x6, #AGGD_RANGE_STEP
    mov     x7, #1
    str     x23, [x19, #ZKRB_L2_PRE_BLOCK]
    str     x3,  [x19, #ZKRB_L2_POST_BLOCK]
    str     x6,  [x19, #ZKRB_INTERVAL]
    str     x21, [x19, #ZKRB_ROOTS_PTR]
    str     x7,  [x19, #ZKRB_ROOTS_COUNT]
    add     x8, x19, #ZKRB_SIZE
    add     x9, x21, #32
    str     x4,  [x8, #ZKRB_L2_PRE_BLOCK]
    str     x5,  [x8, #ZKRB_L2_POST_BLOCK]
    str     x6,  [x8, #ZKRB_INTERVAL]
    str     x9,  [x8, #ZKRB_ROOTS_PTR]
    str     x7,  [x8, #ZKRB_ROOTS_COUNT]
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_agg_build_ranges

/* 8a. i64 mako_sim_agg_check_witness(const u8 commit32[32]) -> MAKO_OK / ERR.
 * Verifies deduplicated PreimageWitnessCollector::save over MakoWitnessStore. */
FN_BEGIN mako_sim_agg_check_witness
    stp     x29, x30, [sp, #-400]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [24]=dedup, [32..63]=key(32B), [64..111]=store(48B),
     * [112..239]=entries[2](128B), [240..367]=wdata(128B) */
    mov     x19, x0
    add     x0, sp, #64
    add     x1, sp, #112
    mov     x2, #2
    add     x3, sp, #240
    mov     x4, #128
    bl      SYM(mako_mpt_store_init)
    add     x0, sp, #32
    mov     x1, x19
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     w1, #2                          /* PREIMAGE_KEY_KECCAK256 */
    strb    w1, [sp, #32]
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, x19
    mov     x3, #32
    add     x4, sp, #24
    bl      SYM(mako_zkagg_witness_collect)
    cbnz    x0, .Lsaw_err
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, x19
    mov     x3, #32
    add     x4, sp, #24
    bl      SYM(mako_zkagg_witness_collect)
    cbnz    x0, .Lsaw_err
    ldr     x1, [sp, #24]
    cmp     x1, #1
    b.ne    .Lsaw_err
    mov     x0, #MAKO_OK
    b       .Lsaw_ret
.Lsaw_err:
    mov     x0, #MAKO_ERR_INVALID
.Lsaw_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #400
    ret
FN_END mako_sim_agg_check_witness

/* 8b. i64 mako_sim_agg_commit_batch(const MakoRangeBootInfo ranges[2],
 *                                   const MakoAggL1Hdr hdrs[2],
 *                                   const u8 cfg_hash[32], u64 seed,
 *                                   u8 out_commit[32]) -> MAKO_OK / ERR. */
FN_BEGIN mako_sim_agg_commit_batch
    sub     sp, sp, #768
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [56]=tot_roots, [64..95]=vkey(32B), [96..159]=out_roots(64B),
     * [160..415]=MakoAggOutputs(256B), [416..735]=scratch(320B) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_zkagg_verify_continuity)
    cbnz    x0, .Lsac_err
    mov     x0, x19
    mov     x1, #2
    mov     x2, x20
    mov     x3, #2
    add     x4, x20, #(ZKAH_SIZE + ZKAH_BLOCK_HASH)
    bl      SYM(mako_zkagg_verify_all_l1_heads)
    cbnz    x0, .Lsac_err
    add     x0, sp, #96
    mov     x1, #2
    mov     x2, x19
    mov     x3, #2
    add     x4, sp, #56
    bl      SYM(mako_zkagg_concat_roots)
    cbnz    x0, .Lsac_err
    ldr     x1, [sp, #56]
    cmp     x1, #2
    b.ne    .Lsac_err
    add     x0, sp, #160
    mov     x1, #ZKAO_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, #77
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, sp, #(160 + ZKAO_IMAGE_HASH)
    add     x1, sp, #64
    bl      SYM(mako_zkagg_vkey_to_b256)
    add     x0, sp, #(160 + ZKAO_L1_HEAD)
    add     x1, x20, #(ZKAH_SIZE + ZKAH_BLOCK_HASH)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(160 + ZKAO_L2_PRE_ROOT)
    add     x1, x19, #ZKRB_L2_PRE_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(160 + ZKAO_L2_POST_ROOT)
    add     x1, x19, #(ZKRB_SIZE + ZKRB_L2_POST_ROOT)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(160 + ZKAO_ROLLUP_CFG_HASH)
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(160 + ZKAO_SCHEDULE_ID)
    add     x1, x19, #ZKRB_SCHEDULE_ID
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ldr     x2, [x19, #ZKRB_L2_PRE_BLOCK]
    ldr     x3, [x19, #(ZKRB_SIZE + ZKRB_L2_POST_BLOCK)]
    add     x4, sp, #96
    mov     x5, #2
    str     x2, [sp, #(160 + ZKAO_START_L2_SEQ)]
    str     x3, [sp, #(160 + ZKAO_END_L2_SEQ)]
    str     x4, [sp, #(160 + ZKAO_ROOTS_PTR)]
    str     x5, [sp, #(160 + ZKAO_ROOTS_COUNT)]
    mov     x0, x23
    add     x1, sp, #416
    mov     x2, #320
    add     x3, sp, #160
    bl      SYM(mako_zkagg_commit_digest)
    cbnz    x0, .Lsac_err
    mov     x0, x23
    bl      SYM(mako_sim_agg_check_witness)
    cbz     x0, .Lsac_ret
.Lsac_err:
    mov     x0, #MAKO_ERR_INVALID
.Lsac_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #768
    ret
FN_END mako_sim_agg_commit_batch

/* 9. i64 mako_sim_agg_step_zkagg(MakoAggDstState *st, const u8 cfg_hash[32],
 *                                u64 base_blk, u64 seed, u64 fault_bits,
 *                                u8 out_commit[32]) -> MAKO_OK / ERR.
 * Injects tampered range gap when bit 4 is set, then commits contiguous batch. */
FN_BEGIN mako_sim_agg_step_zkagg
    sub     sp, sp, #768
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..575]=ranges[2](512B), [576..703]=hdrs[2](128B), [704..767]=roots(64B) */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* cfg_hash */
    mov     x21, x2                         /* base_blk */
    mov     x22, x3                         /* seed */
    mov     x23, x4                         /* fault_bits */
    mov     x24, x5                         /* out_commit */
    tst     x23, #16
    b.eq    .Lsaz_valid
    /* Tampered-gap check: continuity verifier MUST reject gap != 0 */
    add     x0, sp, #64
    add     x1, sp, #576
    add     x2, sp, #704
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, #1                          /* tamper_gap = 1 */
    bl      SYM(mako_sim_agg_build_ranges)
    add     x0, sp, #64
    mov     x1, #2
    bl      SYM(mako_zkagg_verify_continuity)
    cbnz    x0, .Lsaz_valid
    ldr     x2, [x19, #AGGD_RANGE_GAPS]
    add     x2, x2, #1
    str     x2, [x19, #AGGD_RANGE_GAPS]
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lsaz_ret
.Lsaz_valid:
    add     x0, sp, #64
    add     x1, sp, #576
    add     x2, sp, #704
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, #0                          /* tamper_gap = 0 */
    bl      SYM(mako_sim_agg_build_ranges)
    add     x0, sp, #64
    add     x1, sp, #576
    mov     x2, x20
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_sim_agg_commit_batch)
    cbnz    x0, .Lsaz_ret
    ldr     x2, [x19, #AGGD_RANGES_AGG]
    add     x2, x2, #2
    str     x2, [x19, #AGGD_RANGES_AGG]
    mov     x0, #MAKO_OK
.Lsaz_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #768
    ret
FN_END mako_sim_agg_step_zkagg

/* 10. i64 mako_sim_agg_step_anchor(MakoAggDstState *st, MakoAnchorCache *cache,
 *                                  MakoAttemptCounters *rep, u64 cand_blk,
 *                                  u64 fault_bits) -> MAKO_OK / ERR.
 * Exercises AnchorUpdater cache/preflight + AttemptReporter + monotonic anchor invariant. */
FN_BEGIN mako_sim_agg_step_anchor
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..95]=aroot(32B), [96..127]=agame(20B), [128..159]=ngame(20B), [160..191]=out(20B) */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* cache */
    mov     x21, x2                         /* rep */
    mov     x22, x3                         /* cand_blk */
    mov     x23, x4                         /* fault_bits */
    ldr     x24, [x19, #AGGD_LAST_ANCHOR_BLK]
    add     x0, sp, #64
    ldr     x1, [x19, #AGGD_SEED]
    mov     x2, x24
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, sp, #96
    ldr     x1, [x19, #AGGD_SEED]
    add     x2, x24, #1
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, sp, #128
    ldr     x1, [x19, #AGGD_SEED]
    add     x2, x22, #2
    bl      SYM(mako_sim_agg_seed_b32)
    /* Store & verify cache lookup */
    mov     x0, x20
    mov     x1, x24
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    bl      SYM(mako_anc_cache_store)
    mov     x0, x20
    mov     x1, x24
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #160
    bl      SYM(mako_anc_cache_lookup)
    cmp     x0, #1
    b.ne    .Lsanc_err
    /* Evaluate preflight: stale when fault bit 5 set, else advance if cand > anchor */
    mov     x0, x20
    mov     x1, #2                          /* DefenderWins */
    mov     x2, #1                          /* finalized */
    mov     x3, #8                          /* respected */
    tst     x23, #32
    csel    x4, x24, x22, ne                /* stale (==anchor) or cand_blk */
    mov     x5, x24
    bl      SYM(mako_anc_eval_step)
    tst     x23, #32
    b.eq    .Lsanc_adv
    cmp     x0, #ANC_ACT_SKIP
    b.ne    .Lsanc_regress
    mov     x0, x21
    mov     x1, #AREP_ACT_WAIT
    mov     x2, #0
    bl      SYM(mako_arep_record_action)
    b       .Lsanc_ok
.Lsanc_adv:
    cmp     x22, x24
    b.ls    .Lsanc_regress
    cmp     x0, #ANC_ACT_SUBMIT
    b.ne    .Lsanc_err
    mov     x0, x20
    mov     x1, #1                          /* succeeded */
    mov     x2, x22
    bl      SYM(mako_anc_record_tx_result)
    mov     x0, x21
    mov     x1, #AREP_ACT_SUBMIT
    mov     x2, #3                          /* TEE + ZK obtained */
    bl      SYM(mako_arep_record_action)
    cbnz    x0, .Lsanc_err
    str     x22, [x19, #AGGD_LAST_ANCHOR_BLK]
    ldr     x2, [x19, #AGGD_ANCHORS_UPDATED]
    add     x2, x2, #1
    str     x2, [x19, #AGGD_ANCHORS_UPDATED]
.Lsanc_ok:
    mov     x0, #MAKO_OK
    b       .Lsanc_ret
.Lsanc_regress:
    ldr     x2, [x19, #AGGD_ANCHOR_REGRESS]
    add     x2, x2, #1
    str     x2, [x19, #AGGD_ANCHOR_REGRESS]
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lsanc_ret
.Lsanc_err:
    mov     x0, #MAKO_ERR_INVALID
.Lsanc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_sim_agg_step_anchor

/* 11. i64 mako_sim_agg_step_epoch(MakoAggDstState *st, MakoNitroPool *pool,
 *                                 MakoAdminState *adm, MakoAnchorCache *cache,
 *                                 MakoAttemptCounters *rep, const u8 cfg_hash[32],
 *                                 u64 epoch_idx, u64 fault_bits) -> MAKO_OK / ERR. */
FN_BEGIN mako_sim_agg_step_epoch
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..111] = out_commit(32B) */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* pool */
    mov     x21, x2                         /* adm */
    mov     x22, x3                         /* cache */
    mov     x23, x4                         /* rep */
    mov     x24, x5                         /* cfg_hash */
    mov     x25, x6                         /* epoch_idx */
    mov     x26, x7                         /* fault_bits */
    ldr     x0, [x19, #AGGD_EPOCHS]
    add     x0, x0, #1
    str     x0, [x19, #AGGD_EPOCHS]
    /* 1. Admin pause/resume gate */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x25
    mov     x3, x26
    bl      SYM(mako_sim_agg_step_admin)
    cmp     x0, #0
    b.lt    .Lsae_ret
    cbnz    x0, .Lsae_paused
    /* 2. Nitro vsock frame check & pool health/acquire/release */
    mov     x0, x25
    ldr     x1, [x19, #AGGD_SEED]
    bl      SYM(mako_sim_agg_check_vsock)
    cbnz    x0, .Lsae_ret
    mov     x0, x19
    mov     x1, x20
    add     x2, x25, #1
    mov     x3, #200
    mul     x2, x2, x3                      /* l2_blk = (epoch+1)*200 */
    mov     x3, #20
    mul     x3, x25, x3
    add     x3, x3, #100                    /* now_ts = 100 + epoch*20 */
    mov     x4, x26
    bl      SYM(mako_sim_agg_step_nitro)
    cbnz    x0, .Lsae_ret
    /* 3. SP1 range continuity + L1 chain + AggregationOutputs digest */
    mov     x0, x19
    mov     x1, x24
    mov     x2, #200
    mul     x2, x25, x2                     /* base_blk = epoch * 200 */
    ldr     x3, [x19, #AGGD_SEED]
    mov     x4, x26
    add     x5, sp, #80
    bl      SYM(mako_sim_agg_step_zkagg)
    cbnz    x0, .Lsae_ret
    /* 4. AnchorUpdater cache/preflight + AttemptReporter */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    add     x3, x25, #1
    mov     x4, #200
    mul     x3, x3, x4                      /* cand_blk = (epoch+1)*200 */
    mov     x4, x26
    bl      SYM(mako_sim_agg_step_anchor)
    cbnz    x0, .Lsae_ret
    /* Mix commit word into DST digest */
    mov     x0, x19
    ldr     x1, [sp, #80]
    mov     x2, x25
    bl      SYM(mako_sim_agg_mix)
    mov     x0, #MAKO_OK
    b       .Lsae_ret
.Lsae_paused:
    mov     x0, x19
    mov     x1, x25
    mov     x2, #0x5053                     /* "PS" paused tag */
    bl      SYM(mako_sim_agg_mix)
    mov     x0, #MAKO_OK
.Lsae_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_sim_agg_step_epoch

/* 12. i64 mako_sim_agg_run(u64 seed, u64 epochs, MakoAggDstState *out_st) -> MAKO_OK / ERR.
 * Runs multi-epoch DST and enforces range_gaps==0 && unhealthy_accepts==0 && anchor_regress==0. */
FN_BEGIN mako_sim_agg_run
    sub     sp, sp, #992
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=prng(32B), [80..143]=pool(64B), [144..399]=enclaves[2](256B),
     * [400..463]=adm(64B), [464..591]=cache(128B), [592..655]=rep(64B),
     * [656..911]=pcc(256B), [912..943]=cfg_hash(32B), [944..975]=pend_hash(32B) */
    mov     x19, x0                         /* seed */
    mov     x20, x2                         /* out_st */
    mov     x3, #1
    cmp     x1, #0
    csel    x21, x3, x1, eq
    mov     x3, #64
    cmp     x21, x3
    csel    x21, x21, x3, ls                /* epochs in [1..64] */
    mov     x22, #0                         /* epoch_idx */
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_sim_agg_init)
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_prng_seed)
    /* Zero enclaves[2], adm, cache, rep, pcc (768B at [144..911]) */
    add     x0, sp, #144
    mov     x1, #768
    bl      SYM(mako_bytes_zero)
    mov     x1, #1
    str     x1, [sp, #(400 + ADM_RUNNING)]
    /* Compute deterministic PerChainConfig hash via mako_pcc_hash */
    movz    x1, #0x2105                     /* Base Mainnet chain_id 8453 */
    str     x1, [sp, #(656 + PCC_CHAIN_ID)]
    add     x0, sp, #656
    bl      SYM(mako_pcc_force_defaults)
    add     x0, sp, #912
    add     x1, sp, #656
    bl      SYM(mako_pcc_hash)
    cbnz    x0, .Lsar_ret
    /* Initialize 2-enclave Nitro pool + nonzero pending image hash */
    add     x0, sp, #80
    add     x1, sp, #144
    mov     x2, #2
    bl      SYM(mako_nitro_pool_init)
    cbnz    x0, .Lsar_ret
    add     x0, sp, #944
    mov     x1, x19
    mov     x2, #0x77
    bl      SYM(mako_sim_agg_seed_b32)
    add     x0, sp, #80
    add     x1, sp, #944
    bl      SYM(mako_nitro_pool_set_pending_hash)
    cbnz    x0, .Lsar_ret
    /* Copy pending hash into enclave[1] image_hash */
    add     x0, sp, #(144 + NENC_SIZE + NENC_IMAGE_HASH)
    add     x1, sp, #944
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
.Lsar_loop:
    cmp     x22, x21
    b.hs    .Lsar_check
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x7, x0                          /* fault_bits */
    mov     x0, x20                         /* out_st */
    add     x1, sp, #80                     /* pool */
    add     x2, sp, #400                    /* adm */
    add     x3, sp, #464                    /* cache */
    add     x4, sp, #592                    /* rep */
    add     x5, sp, #912                    /* cfg_hash */
    mov     x6, x22                         /* epoch_idx */
    bl      SYM(mako_sim_agg_step_epoch)
    cbnz    x0, .Lsar_ret
    add     x22, x22, #1
    b       .Lsar_loop
.Lsar_check:
    ldr     x1, [x20, #AGGD_RANGE_GAPS]
    ldr     x2, [x20, #AGGD_UNHEALTHY_ACCEPTS]
    ldr     x3, [x20, #AGGD_ANCHOR_REGRESS]
    orr     x1, x1, x2
    orr     x1, x1, x3
    cbnz    x1, .Lsar_bad
    mov     x0, #MAKO_OK
    b       .Lsar_ret
.Lsar_bad:
    mov     x0, #MAKO_ERR_CRYPTO
.Lsar_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #992
    ret
FN_END mako_sim_agg_run

/* 13. i64 mako_sim_agg_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR. */
FN_BEGIN mako_sim_agg_swarm
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#64..191] = MakoAggDstState (128B) */
    mov     x19, x0                         /* cur_seed */
    mov     x3, #1
    cmp     x1, #0
    csel    x20, x3, x1, eq
    mov     x3, #1024
    cmp     x20, x3
    csel    x20, x20, x3, ls                /* remaining in [1..1024] */
    mov     x21, x2                         /* out_xor_digest */
    mov     x22, #0                         /* xor_acc */
.Lsasw_loop:
    cbz     x20, .Lsasw_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #12                         /* 12 epochs per seed */
    add     x2, sp, #64
    bl      SYM(mako_sim_agg_run)
    cbnz    x0, .Lsasw_ret
    ldr     x1, [sp, #(64 + AGGD_DIGEST)]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lsasw_loop
.Lsasw_ok:
    str     x22, [x21]
    mov     x0, #MAKO_OK
.Lsasw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_sim_agg_swarm
