/* Unit, protocol-vector, multi-fork, and deterministic PRNG fuzz tests for
 * StatefulAttributesBuilder (src/consensus/derive/attr_builder.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_RODATA
.p2align 3
/* keccak256("TransactionDeposited(address,address,uint256,bytes)") */
L_at_dep_topic0:
    .byte 0xb3, 0x81, 0x35, 0x68, 0xd9, 0x99, 0x1f, 0xc9
    .byte 0x51, 0x96, 0x1f, 0xcb, 0x4c, 0x78, 0x48, 0x93
    .byte 0x57, 0x42, 0x40, 0xa2, 0x89, 0x25, 0x60, 0x4d
    .byte 0x09, 0xfc, 0x57, 0x7c, 0x55, 0xbb, 0x7c, 0x32

/* keccak256("ConfigUpdate(uint256,uint8,bytes)") */
L_at_cfg_topic0:
    .byte 0x1d, 0x2b, 0x0b, 0xda, 0x21, 0xd5, 0x6b, 0x8b
    .byte 0xd1, 0x2d, 0x4f, 0x94, 0xeb, 0xac, 0xff, 0xdf
    .byte 0xb3, 0x5f, 0x5e, 0x22, 0x6f, 0x84, 0xb4, 0x61
    .byte 0x10, 0x3b, 0xb8, 0xbe, 0xab, 0x63, 0x53, 0xbe

/* Valid ABI-encoded ConfigUpdate data for GasLimit = 30_000_000 (0x01c9c380):
 * offset(32)=32, len(32)=32, gas_limit(32)=30_000_000. */
L_at_gaslimit_data:
    .space 31, 0
    .byte 0x20
    .space 31, 0
    .byte 0x20
    .space 28, 0
    .byte 0x01, 0xc9, 0xc3, 0x80

/* Valid ABI-encoded TransactionDeposited v0 opaqueData (data_len=160, opaque_len=76):
 * offset=32, len=76, mint=0x100(32B), value=0x200(32B), gas=50000(8B), isCreation=0(1B),
 * calldata={0xaa,0xbb,0xcc}(3B), pad(20B). */
L_at_dep_opaque:
    .space 31, 0
    .byte 0x20
    .space 31, 0
    .byte 0x4c                              /* 76 bytes */
    .space 30, 0
    .byte 0x01, 0x00                        /* mint = 256 */
    .space 30, 0
    .byte 0x02, 0x00                        /* value = 512 */
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc3, 0x50  /* gas = 50000 */
    .byte 0x00                              /* isCreation = 0 */
    .byte 0xaa, 0xbb, 0xcc                  /* 3 bytes calldata */
    .space 20, 0

/* Batch RLP tx list: two valid non-deposit txs: [0x02, 0xaa] and [0x01, 0xbb, 0xcc]. */
L_at_batch_txs_ok:
    .byte 0x82, 0x02, 0xaa, 0x83, 0x01, 0xbb, 0xcc

/* Batch RLP tx list with forbidden 0x7e deposit tx: [0x7e, 0x01]. */
L_at_batch_txs_dep:
    .byte 0x82, 0x7e, 0x01

/* Batch RLP tx list with forbidden empty tx: []. */
L_at_batch_txs_empty:
    .byte 0x80

.text

/* Helper: zero n bytes (n multiple of 8): void L_at_zero(void *p, u64 n). */
L_at_zero:
    cbz     x1, 1f
    str     xzr, [x0], #8
    sub     x1, x1, #8
    b       L_at_zero
1:
    ret

/* Helper: initialize standard RollupConfig with all forks unscheduled (-1), block_time=2. */
L_at_init_rcfg:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x1, #RCFG_SIZE
    bl      L_at_zero
    mov     x2, #2
    str     x2, [x19, #RCFG_BLOCK_TIME]
    mov     x3, #-1
    str     x3, [x19, #RCFG_REGOLITH_TIME]
    str     x3, [x19, #RCFG_CANYON_TIME]
    str     x3, [x19, #RCFG_DELTA_TIME]
    str     x3, [x19, #RCFG_ECOTONE_TIME]
    str     x3, [x19, #RCFG_FJORD_TIME]
    str     x3, [x19, #RCFG_GRANITE_TIME]
    str     x3, [x19, #RCFG_HOLOCENE_TIME]
    str     x3, [x19, #RCFG_ISTHMUS_TIME]
    str     x3, [x19, #RCFG_JOVIAN_TIME]
    str     x3, [x19, #RCFG_DENIM_TIME]
    mov     w4, #0xde
    strb    w4, [x19, #RCFG_DEPOSIT_CONTRACT_ADDR]
    mov     w4, #0x5c
    strb    w4, [x19, #RCFG_L1_SYS_CONFIG_ADDR]
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* ----------------------------------------------------------------------------
 * Test 1: AttrBuilder lifecycle + AttrArena push/commit/bounds/full.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_lifecycle_arena
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #768
    /* +0..+319=AttrBuilder(320), +320..+479=SystemConfig(160),
     * +480..+607=L2BlockInfo(128), +608..+655=AttrArena(48),
     * +656..+687=EngineTxSlice[2](32), +688..+719=buf(32). */
    mov     x0, sp
    mov     x1, #720
    bl      L_at_zero

    movz    x2, #(1000000 & 0xffff)
    movk    x2, #(1000000 >> 16), lsl #16
    str     x2, [sp, #(320 + SYSCFG_GAS_LIMIT)]
    mov     x0, sp
    movz    x1, #0x1234
    add     x2, sp, #320
    mov     x3, #500                        /* prague_time */
    mov     x4, #900                        /* osaka_time */
    bl      SYM(mako_attrb_init)

    ldr     x0, [sp, #ATTRB_CFG]
    movz    x1, #0x1234
    cmp     x0, x1
    b.ne    .Lt1_fail
    ldr     x0, [sp, #ATTRB_HAS_CACHE]
    cbnz    x0, .Lt1_fail
    ldr     x0, [sp, #(ATTRB_SYSCFG + SYSCFG_GAS_LIMIT)]
    movz    x1, #(1000000 & 0xffff)
    movk    x1, #(1000000 >> 16), lsl #16
    cmp     x0, x1
    b.ne    .Lt1_fail
    ldr     x0, [sp, #ATTRB_PRAGUE_TIME]
    cmp     x0, #500
    b.ne    .Lt1_fail
    ldr     x0, [sp, #ATTRB_OSAKA_TIME]
    cmp     x0, #900
    b.ne    .Lt1_fail

    /* set_state sets has_cache=1 and copies parent & syscfg. */
    mov     x2, #77
    str     x2, [sp, #(480 + L2BINFO_NUMBER)]
    movz    x2, #(2000000 & 0xffff)
    movk    x2, #(2000000 >> 16), lsl #16
    str     x2, [sp, #(320 + SYSCFG_GAS_LIMIT)]
    mov     x0, sp
    add     x1, sp, #320
    add     x2, sp, #480
    bl      SYM(mako_attrb_set_state)
    ldr     x0, [sp, #ATTRB_HAS_CACHE]
    cmp     x0, #1
    b.ne    .Lt1_fail
    ldr     x0, [sp, #(ATTRB_PARENT + L2BINFO_NUMBER)]
    cmp     x0, #77
    b.ne    .Lt1_fail

    /* Arena init, commit(10), push_slice, then full error, plus bounds check. */
    add     x0, sp, #608
    add     x1, sp, #656
    mov     x2, #2
    add     x3, sp, #688
    mov     x4, #16
    bl      SYM(mako_attrb_arena_init)

    add     x0, sp, #608
    mov     x1, #17
    bl      SYM(mako_attrb_arena_commit)
    cmn     x0, #4
    b.ne    .Lt1_fail

    add     x0, sp, #608
    mov     x1, #10
    bl      SYM(mako_attrb_arena_commit)
    cbnz    x0, .Lt1_fail
    ldr     x0, [sp, #(608 + ATRA_TX_COUNT)]
    cmp     x0, #1
    b.ne    .Lt1_fail
    ldr     x0, [sp, #(608 + ATRA_USED)]
    cmp     x0, #10
    b.ne    .Lt1_fail

    add     x0, sp, #608
    add     x1, sp, #688
    mov     x2, #4
    bl      SYM(mako_attrb_arena_push_slice)
    cbnz    x0, .Lt1_fail
    add     x0, sp, #608
    add     x1, sp, #688
    mov     x2, #4
    bl      SYM(mako_attrb_arena_push_slice)
    cmn     x0, #14
    b.ne    .Lt1_fail

    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    add     sp, sp, #768
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_lifecycle_arena

/* ----------------------------------------------------------------------------
 * Test 2: Denim gas scaling + EIP-4844 blob schedule selection.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_denim_and_sched
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    movz    x0, #(60000000 & 0xffff)
    movk    x0, #(60000000 >> 16), lsl #16
    mov     x1, #50
    bl      SYM(mako_attrb_denim_scale)
    movz    x2, #(6000000 & 0xffff)
    movk    x2, #(6000000 >> 16), lsl #16
    cmp     x0, x2
    b.ne    .Lt2_fail
    cmp     x1, #500
    b.ne    .Lt2_fail

    /* Saturating u32 multiplication: 0x30000000 * 10 > UINT32_MAX -> 0xffffffff. */
    mov     x0, #99
    movz    x1, #0x3000, lsl #16
    bl      SYM(mako_attrb_denim_scale)
    cmp     x0, #9
    b.ne    .Lt2_fail
    mov     x2, #0xffffffff
    cmp     x1, x2
    b.ne    .Lt2_fail

    /* Blob schedule: Cancun(0), Prague(1), Osaka(2), -1 unscheduled. */
    mov     x0, #100
    mov     x1, #200
    mov     x2, #300
    bl      SYM(mako_attrb_blob_sched_id)
    cmp     x0, #MAKO_BLOB_SCHED_CANCUN
    b.ne    .Lt2_fail

    mov     x0, #200
    mov     x1, #200
    mov     x2, #300
    bl      SYM(mako_attrb_blob_sched_id)
    cmp     x0, #MAKO_BLOB_SCHED_PRAGUE
    b.ne    .Lt2_fail

    mov     x0, #300
    mov     x1, #200
    mov     x2, #300
    bl      SYM(mako_attrb_blob_sched_id)
    cmp     x0, #MAKO_BLOB_SCHED_OSAKA
    b.ne    .Lt2_fail

    movz    x0, #(999999 & 0xffff)
    movk    x0, #(999999 >> 16), lsl #16
    mov     x1, #-1
    mov     x2, #-1
    bl      SYM(mako_attrb_blob_sched_id)
    cmp     x0, #MAKO_BLOB_SCHED_CANCUN
    b.ne    .Lt2_fail

    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #2
.Lt2_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_denim_and_sched

/* ----------------------------------------------------------------------------
 * Test 3: L1BlockInfo variant selection across fork activation boundaries + build_l1info.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_l1info_variants
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #1792
    /* +0..+319=RollupConfig, +320..+639=AttrBuilder(320), +640..+799=SystemConfig(160),
     * +800..+1519=MakoHeader(720), +1520..+1711=L1BlockInfoData(192). */
    mov     x0, sp
    bl      L_at_init_rcfg
    mov     x2, #100
    str     x2, [sp, #RCFG_ECOTONE_TIME]
    mov     x2, #200
    str     x2, [sp, #RCFG_ISTHMUS_TIME]
    mov     x2, #300
    str     x2, [sp, #RCFG_JOVIAN_TIME]

    /* Ecotone activation block (parent=98, target=100) MUST still be Bedrock(0). */
    mov     x0, sp
    mov     x1, #98
    mov     x2, #100
    bl      SYM(mako_attrb_select_l1info_variant)
    cmp     x0, #MAKO_L1INFO_BEDROCK
    b.ne    .Lt3_fail

    mov     x0, sp
    mov     x1, #100
    mov     x2, #102
    bl      SYM(mako_attrb_select_l1info_variant)
    cmp     x0, #MAKO_L1INFO_ECOTONE
    b.ne    .Lt3_fail

    mov     x0, sp
    mov     x1, #198
    mov     x2, #200
    bl      SYM(mako_attrb_select_l1info_variant)
    cmp     x0, #MAKO_L1INFO_ECOTONE
    b.ne    .Lt3_fail

    mov     x0, sp
    mov     x1, #200
    mov     x2, #202
    bl      SYM(mako_attrb_select_l1info_variant)
    cmp     x0, #MAKO_L1INFO_ISTHMUS
    b.ne    .Lt3_fail

    mov     x0, sp
    mov     x1, #298
    mov     x2, #300
    bl      SYM(mako_attrb_select_l1info_variant)
    cmp     x0, #MAKO_L1INFO_ISTHMUS
    b.ne    .Lt3_fail

    mov     x0, sp
    mov     x1, #300
    mov     x2, #302
    bl      SYM(mako_attrb_select_l1info_variant)
    cmp     x0, #MAKO_L1INFO_JOVIAN
    b.ne    .Lt3_fail

    /* Build Jovian L1BlockInfoData with scalar v1, excess_blob_gas=0 -> blob_base_fee=1,
     * da_footprint_scalar=0 -> default 400. */
    add     x0, sp, #640
    mov     x1, #1072
    bl      L_at_zero
    mov     w2, #1
    strb    w2, [sp, #(640 + SYSCFG_SCALAR)]
    mov     w2, #0x05000000
    str     w2, [sp, #(640 + SYSCFG_SCALAR + 24)]
    mov     w2, #0x07000000
    str     w2, [sp, #(640 + SYSCFG_SCALAR + 28)]
    mov     w2, #SYSCFG_FLAG_OP_FEE
    str     w2, [sp, #(640 + SYSCFG_FLAGS)]
    mov     w2, #11
    str     w2, [sp, #(640 + SYSCFG_OP_FEE_SCALAR)]
    mov     x2, #22
    str     x2, [sp, #(640 + SYSCFG_OP_FEE_CONST)]

    add     x0, sp, #320
    mov     x1, sp
    add     x2, sp, #640
    mov     x3, #-1
    mov     x4, #-1
    bl      SYM(mako_attrb_init)

    mov     x2, #42
    str     x2, [sp, #(800 + HDR_NUMBER)]
    mov     x2, #290
    str     x2, [sp, #(800 + HDR_TIMESTAMP)]
    movz    x2, #12345
    str     x2, [sp, #(800 + HDR_BASE_FEE)]
    mov     x2, #(HDR_FLAG_BASE_FEE | HDR_FLAG_EXCESS_BLOB)
    str     x2, [sp, #(800 + HDR_FLAGS)]

    add     x0, sp, #1520
    add     x1, sp, #320
    add     x2, sp, #640
    add     x3, sp, #800
    mov     x4, #3                          /* seq_num */
    mov     x5, #300                        /* parent_ts */
    mov     x6, #302                        /* target_ts */
    bl      SYM(mako_attrb_build_l1info)
    cbnz    x0, .Lt3_fail

    ldrb    w0, [sp, #(1520 + L1INFO_VARIANT)]
    cmp     w0, #MAKO_L1INFO_JOVIAN
    b.ne    .Lt3_fail
    ldr     x0, [sp, #(1520 + L1INFO_BLOB_BASE_FEE_LO)]
    cmp     x0, #1
    b.ne    .Lt3_fail
    ldr     w0, [sp, #(1520 + L1INFO_BASE_FEE_SCALAR)]
    cmp     w0, #7
    b.ne    .Lt3_fail
    ldr     w0, [sp, #(1520 + L1INFO_BLOB_BASE_FEE_SCALAR)]
    cmp     w0, #5
    b.ne    .Lt3_fail
    ldr     w0, [sp, #(1520 + L1INFO_OP_FEE_SCALAR)]
    cmp     w0, #11
    b.ne    .Lt3_fail
    ldr     x0, [sp, #(1520 + L1INFO_OP_FEE_CONST)]
    cmp     x0, #22
    b.ne    .Lt3_fail
    ldrh    w0, [sp, #(1520 + L1INFO_DA_FOOTPRINT_SCALAR)]
    cmp     w0, #MAKO_DA_FOOTPRINT_DEFAULT
    b.ne    .Lt3_fail

    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #3
.Lt3_ret:
    add     sp, sp, #1792
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_l1info_variants

/* ----------------------------------------------------------------------------
 * Test 4: Denim BaseTimeUpdateTx exact 122-byte encoding & round-trip checks.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_basetime_tx
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp

    add     x0, sp, #16
    mov     x1, #121
    mov     x2, #100
    mov     x3, #200
    bl      SYM(mako_attrb_encode_basetime_tx)
    cmn     x0, #4
    b.ne    .Lt4_fail

    add     x0, sp, #16
    mov     x1, #128
    mov     x2, #100
    mov     x3, #1000
    bl      SYM(mako_attrb_encode_basetime_tx)
    cmn     x0, #1
    b.ne    .Lt4_fail

    add     x0, sp, #16
    mov     x1, #128
    mov     x2, #42
    mov     x3, #600
    bl      SYM(mako_attrb_encode_basetime_tx)
    cmp     x0, #MAKO_BASETIME_TX_LEN
    b.ne    .Lt4_fail

    ldrb    w0, [sp, #16]
    cmp     w0, #0x7e
    b.ne    .Lt4_fail
    ldrb    w0, [sp, #17]
    cmp     w0, #0xf8
    b.ne    .Lt4_fail
    ldrb    w0, [sp, #18]
    cmp     w0, #0x77
    b.ne    .Lt4_fail
    ldrb    w0, [sp, #19]
    cmp     w0, #0xa0
    b.ne    .Lt4_fail

    add     x0, sp, #160
    mov     x1, #42
    bl      SYM(mako_source_hash_base_time)
    add     x0, sp, #20
    add     x1, sp, #160
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt4_fail

    ldrb    w0, [sp, #(16 + 58)]
    cmp     w0, #0x42
    b.ne    .Lt4_fail
    ldrb    w0, [sp, #(16 + 77)]
    cmp     w0, #0x30
    b.ne    .Lt4_fail

    add     x0, sp, #192
    add     x1, sp, #(16 + 86)
    mov     x2, #36
    bl      SYM(mako_basetime_decode_calldata)
    cbnz    x0, .Lt4_fail
    ldr     x0, [sp, #192]
    cmp     x0, #600
    b.ne    .Lt4_fail

    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #4
.Lt4_ret:
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_attrb_basetime_tx

/* ----------------------------------------------------------------------------
 * Test 5: User deposit derivation & EIP-2718 0x7e encoding from L1 receipts.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_user_deposit
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #2048
    /* +0..+239=RollupConfig(240), +240..+271=l1_hash(32), +272..+319=AttrArena(48),
     * +320..+383=EngineTxSlice[4](64), +384..+895=buf(512),
     * +896..+1535=MakoReceipt[2](640), +1536..+1887=MakoLog[2](352). */
    mov     x0, sp
    mov     x1, #1920
    bl      L_at_zero
    mov     x0, sp
    bl      L_at_init_rcfg

    add     x0, sp, #272
    add     x1, sp, #320
    mov     x2, #4
    add     x3, sp, #384
    mov     x4, #512
    bl      SYM(mako_attrb_arena_init)

    /* Receipt 0: REVERTED (status=0) containing a log -> must be skipped! */
    add     x3, sp, #896
    mov     x2, #RECEIPT_FLAG_STATUS
    str     x2, [x3, #RECEIPT_FLAGS]
    str     xzr, [x3, #RECEIPT_STATUS]
    add     x2, sp, #1536
    mov     x4, #1
    stp     x2, x4, [x3, #RECEIPT_LOGS]

    /* Receipt 1: SUCCESS (status=1) containing 2 logs: log0=unrelated, log1=deposit! */
    add     x3, x3, #RECEIPT_SIZE
    mov     x2, #RECEIPT_FLAG_STATUS
    str     x2, [x3, #RECEIPT_FLAGS]
    mov     x2, #1
    str     x2, [x3, #RECEIPT_STATUS]
    add     x2, sp, #1536
    mov     x4, #2
    stp     x2, x4, [x3, #RECEIPT_LOGS]

    /* Log 0: unrelated address (0x11), 1 topic -> increments global_idx to 1. */
    add     x3, sp, #1536
    mov     w2, #0x11
    strb    w2, [x3, #LOG_ADDR]
    mov     x2, #1
    str     x2, [x3, #LOG_NUM_TOPICS]

    /* Log 1: TransactionDeposited at deposit_contract (0xde), 4 topics, global_idx=1. */
    add     x3, x3, #LOG_SIZE
    mov     w2, #0xde
    strb    w2, [x3, #LOG_ADDR]
    mov     x2, #4
    str     x2, [x3, #LOG_NUM_TOPICS]
    ADR_PAGE(x4, L_at_dep_topic0)
    ADD_PAGEOFF(x4, L_at_dep_topic0)
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [x3, #LOG_TOPICS]
    stp     x7, x8, [x3, #(LOG_TOPICS + 16)]
    mov     w2, #0xaa
    strb    w2, [x3, #(LOG_TOPICS + 63)]
    mov     w2, #0xbb
    strb    w2, [x3, #(LOG_TOPICS + 95)]
    ADR_PAGE(x4, L_at_dep_opaque)
    ADD_PAGEOFF(x4, L_at_dep_opaque)
    mov     x2, #160
    stp     x4, x2, [x3, #LOG_DATA]

    add     x0, sp, #272
    mov     x1, sp
    add     x2, sp, #240
    add     x3, sp, #896
    mov     x4, #2
    bl      SYM(mako_attrb_derive_deposits_receipts)
    cbnz    x0, .Lt5_fail

    /* Expect 1 user deposit tx starting with 0x7e and ending in calldata {0xaa,0xbb,0xcc}. */
    ldr     x0, [sp, #(272 + ATRA_TX_COUNT)]
    cmp     x0, #1
    b.ne    .Lt5_fail
    ldp     x1, x2, [sp, #320]
    cmp     x2, #80
    b.lo    .Lt5_fail
    ldrb    w3, [x1, #0]
    cmp     w3, #MAKO_DEPOSIT_TX_TYPE
    b.ne    .Lt5_fail
    add     x4, x1, x2
    ldrb    w5, [x4, #-3]
    cmp     w5, #0xaa
    b.ne    .Lt5_fail
    ldrb    w5, [x4, #-1]
    cmp     w5, #0xcc
    b.ne    .Lt5_fail

    /* Wrong topic count (3 instead of 4) on matching deposit log -> MAKO_ERR_INVALID. */
    add     x3, sp, #(1536 + LOG_SIZE)
    mov     x2, #3
    str     x2, [x3, #LOG_NUM_TOPICS]
    add     x0, sp, #272
    mov     x1, sp
    add     x2, sp, #240
    add     x3, sp, #896
    mov     x4, #2
    bl      SYM(mako_attrb_derive_deposits_receipts)
    cmn     x0, #1
    b.ne    .Lt5_fail

    mov     x0, #0
    b       .Lt5_ret
.Lt5_fail:
    mov     x0, #5
.Lt5_ret:
    add     sp, sp, #2048
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_user_deposit

/* ----------------------------------------------------------------------------
 * Test 6: SystemConfig ConfigUpdate log application from L1 receipts.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_syscfg_receipts
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #1024
    /* +0..+239=RollupConfig(240), +240..+399=SystemConfig(160),
     * +400..+719=MakoReceipt[1](320), +720..+895=MakoLog[1](176). */
    mov     x0, sp
    mov     x1, #960
    bl      L_at_zero
    mov     x0, sp
    bl      L_at_init_rcfg
    movz    x2, #(10000000 & 0xffff)
    movk    x2, #(10000000 >> 16), lsl #16
    str     x2, [sp, #(240 + SYSCFG_GAS_LIMIT)]

    /* Log 0: ConfigUpdate version=0, kind=GasLimit(2) from l1_sys_config_addr (0x5c). */
    add     x3, sp, #720
    mov     w2, #0x5c
    strb    w2, [x3, #LOG_ADDR]
    mov     x2, #3
    str     x2, [x3, #LOG_NUM_TOPICS]
    ADR_PAGE(x4, L_at_cfg_topic0)
    ADD_PAGEOFF(x4, L_at_cfg_topic0)
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [x3, #LOG_TOPICS]
    stp     x7, x8, [x3, #(LOG_TOPICS + 16)]
    mov     w2, #2
    strb    w2, [x3, #(LOG_TOPICS + 95)]
    ADR_PAGE(x4, L_at_gaslimit_data)
    ADD_PAGEOFF(x4, L_at_gaslimit_data)
    mov     x2, #96
    stp     x4, x2, [x3, #LOG_DATA]

    /* Receipt 0: reverted (status=0) -> must NOT update gas_limit. */
    add     x3, sp, #400
    mov     x2, #RECEIPT_FLAG_STATUS
    str     x2, [x3, #RECEIPT_FLAGS]
    str     xzr, [x3, #RECEIPT_STATUS]
    add     x2, sp, #720
    mov     x4, #1
    stp     x2, x4, [x3, #RECEIPT_LOGS]

    add     x0, sp, #240
    mov     x1, sp
    add     x2, sp, #400
    mov     x3, #1
    mov     x4, #0
    bl      SYM(mako_attrb_update_syscfg_receipts)
    cbnz    x0, .Lt6_fail
    ldr     x0, [sp, #(240 + SYSCFG_GAS_LIMIT)]
    movz    x1, #(10000000 & 0xffff)
    movk    x1, #(10000000 >> 16), lsl #16
    cmp     x0, x1
    b.ne    .Lt6_fail

    /* Flip Receipt 0 to status=1 -> updates gas_limit to 30_000_000! */
    mov     x2, #1
    str     x2, [sp, #(400 + RECEIPT_STATUS)]
    add     x0, sp, #240
    mov     x1, sp
    add     x2, sp, #400
    mov     x3, #1
    mov     x4, #0
    bl      SYM(mako_attrb_update_syscfg_receipts)
    cbnz    x0, .Lt6_fail
    ldr     x0, [sp, #(240 + SYSCFG_GAS_LIMIT)]
    movz    x1, #(30000000 & 0xffff)
    movk    x1, #(30000000 >> 16), lsl #16
    cmp     x0, x1
    b.ne    .Lt6_fail

    mov     x0, #0
    b       .Lt6_ret
.Lt6_fail:
    mov     x0, #6
.Lt6_ret:
    add     sp, sp, #1024
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_syscfg_receipts

/* ----------------------------------------------------------------------------
 * Test 7: Batch RLP tx appending + deposit/empty tx rejection.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_batch_txs
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    add     x0, sp, #16
    mov     x1, #288
    bl      L_at_zero

    add     x0, sp, #160
    add     x1, sp, #208
    mov     x2, #4
    add     x3, sp, #272
    mov     x4, #32
    bl      SYM(mako_attrb_arena_init)

    add     x0, sp, #16
    add     x1, sp, #160
    ADR_PAGE(x2, L_at_batch_txs_ok)
    ADD_PAGEOFF(x2, L_at_batch_txs_ok)
    mov     x3, #7
    bl      SYM(mako_attrb_append_batch_txs)
    cbnz    x0, .Lt7_fail
    ldr     x0, [sp, #(16 + ENGATTR_TX_COUNT)]
    cmp     x0, #2
    b.ne    .Lt7_fail
    ldr     x0, [sp, #(208 + ENGTX_LEN)]
    cmp     x0, #2
    b.ne    .Lt7_fail
    ldr     x0, [sp, #(208 + ENGTX_SIZE + ENGTX_LEN)]
    cmp     x0, #3
    b.ne    .Lt7_fail

    add     x0, sp, #16
    add     x1, sp, #160
    ADR_PAGE(x2, L_at_batch_txs_dep)
    ADD_PAGEOFF(x2, L_at_batch_txs_dep)
    mov     x3, #3
    bl      SYM(mako_attrb_append_batch_txs)
    cmn     x0, #1
    b.ne    .Lt7_fail

    add     x0, sp, #16
    add     x1, sp, #160
    ADR_PAGE(x2, L_at_batch_txs_empty)
    ADD_PAGEOFF(x2, L_at_batch_txs_empty)
    mov     x3, #1
    bl      SYM(mako_attrb_append_batch_txs)
    cmn     x0, #1
    b.ne    .Lt7_fail

    mov     x0, #0
    b       .Lt7_ret
.Lt7_fail:
    mov     x0, #7
.Lt7_ret:
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_attrb_batch_txs

/* ----------------------------------------------------------------------------
 * Test 8: End-to-end mako_attrb_prepare across Ecotone/Holocene/Jovian + error atomicity.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_prepare_bedrock_to_jovian
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #4096
    sub     sp, sp, #4096
    sub     sp, sp, #4096
    sub     sp, sp, #4096
    mov     x0, sp
    mov     x1, #2048
    bl      L_at_zero
    mov     x0, sp
    bl      L_at_init_rcfg

    mov     x2, #100
    str     x2, [sp, #RCFG_CANYON_TIME]
    str     x2, [sp, #RCFG_ECOTONE_TIME]
    mov     x2, #200
    str     x2, [sp, #RCFG_HOLOCENE_TIME]
    mov     x2, #300
    str     x2, [sp, #RCFG_JOVIAN_TIME]

    add     x1, sp, #560
    movz    x2, #(30000000 & 0xffff)
    movk    x2, #(30000000 >> 16), lsl #16
    str     x2, [x1, #SYSCFG_GAS_LIMIT]
    mov     w2, #50
    str     w2, [x1, #SYSCFG_EIP1559_DENOM]
    mov     w2, #6
    str     w2, [x1, #SYSCFG_EIP1559_ELASTIC]
    mov     x2, #777
    str     x2, [x1, #SYSCFG_MIN_BASE_FEE]
    mov     w2, #(SYSCFG_FLAG_EIP1559 | SYSCFG_FLAG_MIN_BASE_FEE)
    str     w2, [x1, #SYSCFG_FLAGS]

    add     x0, sp, #240
    mov     x1, sp
    add     x2, sp, #560
    mov     x3, #-1
    mov     x4, #-1
    bl      SYM(mako_attrb_init)

    add     x0, sp, #1712
    add     x1, sp, #1760
    mov     x2, #16
    add     x3, sp, #2048
    movz    x4, #14336
    bl      SYM(mako_attrb_arena_init)

    /* Case A: Ecotone+Canyon activation block (parent_ts=98, target_ts=100), same epoch=10. */
    add     x1, sp, #720
    mov     x2, #10
    str     x2, [x1, #L2BINFO_NUMBER]
    mov     x2, #98
    str     x2, [x1, #L2BINFO_TIMESTAMP]
    mov     x2, #10
    str     x2, [x1, #L2BINFO_L1_NUMBER]
    mov     x2, #0x42
    str     x2, [x1, #L2BINFO_L1_HASH]
    mov     x2, #4
    str     x2, [x1, #L2BINFO_SEQ_NUM]

    add     x1, sp, #848
    mov     x2, #10
    str     x2, [x1, #HDR_NUMBER]
    mov     x2, #96
    str     x2, [x1, #HDR_TIMESTAMP]
    mov     x2, #0x42
    add     x3, x1, #HDR_HASH
    str     x2, [x3, #0]
    mov     x2, #0x99
    str     x2, [x1, #HDR_BEACON_ROOT]
    mov     x2, #HDR_FLAG_BEACON_ROOT
    str     x2, [x1, #HDR_FLAGS]

    add     x0, sp, #1568
    add     x1, sp, #240
    add     x2, sp, #1712
    add     x3, sp, #720
    add     x4, sp, #848
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    bl      SYM(mako_attrb_prepare)
    cbnz    x0, .Lt8_fail

    /* 1 L1Info tx + 6 Ecotone upgrade txs = 7 txs; Canyon withdrawals + Ecotone beacon root. */
    add     x1, sp, #1568
    ldr     x0, [x1, #ENGATTR_TX_COUNT]
    cmp     x0, #7
    b.ne    .Lt8_fail
    ldr     x0, [x1, #ENGATTR_TIMESTAMP]
    cmp     x0, #100
    b.ne    .Lt8_fail
    ldr     x0, [x1, #ENGATTR_BEACON_ROOT]
    cmp     x0, #0x99
    b.ne    .Lt8_fail
    ldr     x0, [x1, #ENGATTR_FLAGS]
    mov     x2, #(MAKO_ATTR_BASE_FLAGS | MAKO_ATTR_HAS_WITHDRAWALS | MAKO_ATTR_HAS_BEACON_ROOT)
    cmp     x0, x2
    b.ne    .Lt8_fail

    /* Case B: Holocene activation block (parent_ts=198, target_ts=200) -> eip1559_params == 0. */
    add     x1, sp, #720
    mov     x2, #198
    str     x2, [x1, #L2BINFO_TIMESTAMP]
    add     x0, sp, #1568
    add     x1, sp, #240
    add     x2, sp, #1712
    add     x3, sp, #720
    add     x4, sp, #848
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    bl      SYM(mako_attrb_prepare)
    cbnz    x0, .Lt8_fail
    add     x1, sp, #1568
    ldr     x0, [x1, #ENGATTR_EIP1559_PARAMS]
    cbnz    x0, .Lt8_fail
    ldr     x0, [x1, #ENGATTR_FLAGS]
    tst     x0, #MAKO_ATTR_HAS_EIP1559
    b.eq    .Lt8_fail

    /* Case C: Post-Jovian block (parent_ts=300, target_ts=302) -> eip1559=(50<<32)|6, minbf=777. */
    add     x1, sp, #720
    mov     x2, #300
    str     x2, [x1, #L2BINFO_TIMESTAMP]
    add     x0, sp, #1568
    add     x1, sp, #240
    add     x2, sp, #1712
    add     x3, sp, #720
    add     x4, sp, #848
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    bl      SYM(mako_attrb_prepare)
    cbnz    x0, .Lt8_fail
    add     x1, sp, #1568
    ldr     x0, [x1, #ENGATTR_EIP1559_PARAMS]
    mov     x2, #50
    lsl     x2, x2, #32
    orr     x2, x2, #6
    cmp     x0, x2
    b.ne    .Lt8_fail
    ldr     x0, [x1, #ENGATTR_MIN_BASE_FEE]
    cmp     x0, #777
    b.ne    .Lt8_fail
    ldr     x0, [x1, #ENGATTR_FLAGS]
    tst     x0, #MAKO_ATTR_HAS_MIN_BASE_FEE
    b.eq    .Lt8_fail

    /* Case D: Atomicity on error — wrong L1 epoch hash fails & leaves cached parent.ts=300. */
    add     x1, sp, #848
    add     x3, x1, #HDR_HASH
    mov     x2, #0xbad
    str     x2, [x3, #0]
    add     x1, sp, #720
    mov     x2, #400
    str     x2, [x1, #L2BINFO_TIMESTAMP]
    add     x0, sp, #1568
    add     x1, sp, #240
    add     x2, sp, #1712
    add     x3, sp, #720
    add     x4, sp, #848
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    bl      SYM(mako_attrb_prepare)
    cmn     x0, #1
    b.ne    .Lt8_fail
    add     x1, sp, #240
    ldr     x0, [x1, #(ATTRB_PARENT + L2BINFO_TIMESTAMP)]
    cmp     x0, #300
    b.ne    .Lt8_fail

    mov     x0, #0
    b       .Lt8_ret
.Lt8_fail:
    mov     x0, #8
.Lt8_ret:
    add     sp, sp, #4096
    add     sp, sp, #4096
    add     sp, sp, #4096
    add     sp, sp, #4096
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_prepare_bedrock_to_jovian

/* ----------------------------------------------------------------------------
 * Test 9: Denim activation scaling (/10 gas_limit, *10 denom) & BaseTimeUpdateTx injection.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_prepare_denim
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #4096
    mov     x0, sp
    mov     x1, #1920
    bl      L_at_zero
    mov     x0, sp
    bl      L_at_init_rcfg

    mov     x2, #100
    str     x2, [sp, #RCFG_CANYON_TIME]
    str     x2, [sp, #RCFG_ECOTONE_TIME]
    str     x2, [sp, #RCFG_HOLOCENE_TIME]
    mov     x2, #500
    str     x2, [sp, #RCFG_DENIM_TIME]

    add     x1, sp, #560
    movz    x2, #(60000000 & 0xffff)
    movk    x2, #(60000000 >> 16), lsl #16
    str     x2, [x1, #SYSCFG_GAS_LIMIT]
    mov     w2, #50
    str     w2, [x1, #SYSCFG_EIP1559_DENOM]
    mov     w2, #6
    str     w2, [x1, #SYSCFG_EIP1559_ELASTIC]
    mov     w2, #SYSCFG_FLAG_EIP1559
    str     w2, [x1, #SYSCFG_FLAGS]

    add     x0, sp, #240
    mov     x1, sp
    add     x2, sp, #560
    mov     x3, #-1
    mov     x4, #-1
    bl      SYM(mako_attrb_init)

    add     x0, sp, #1712
    add     x1, sp, #1760
    mov     x2, #8
    add     x3, sp, #1920
    mov     x4, #2176
    bl      SYM(mako_attrb_arena_init)

    add     x1, sp, #720
    mov     x2, #99
    str     x2, [x1, #L2BINFO_NUMBER]
    mov     x2, #498
    str     x2, [x1, #L2BINFO_TIMESTAMP]
    mov     x2, #10
    str     x2, [x1, #L2BINFO_L1_NUMBER]
    mov     x2, #0x77
    str     x2, [x1, #L2BINFO_L1_HASH]

    add     x1, sp, #848
    mov     x2, #10
    str     x2, [x1, #HDR_NUMBER]
    mov     x2, #490
    str     x2, [x1, #HDR_TIMESTAMP]
    add     x3, x1, #HDR_HASH
    mov     x2, #0x77
    str     x2, [x3, #0]

    /* Denim activation block (target_ts=500, target_num=100, target_ms=400). */
    add     x0, sp, #1568
    add     x1, sp, #240
    add     x2, sp, #1712
    add     x3, sp, #720
    add     x4, sp, #848
    mov     x5, #0
    mov     x6, #0
    mov     x7, #400
    bl      SYM(mako_attrb_prepare)
    cbnz    x0, .Lt9_fail

    add     x1, sp, #1568
    ldr     x0, [x1, #ENGATTR_GAS_LIMIT]
    movz    x2, #(6000000 & 0xffff)
    movk    x2, #(6000000 >> 16), lsl #16
    cmp     x0, x2
    b.ne    .Lt9_fail
    ldr     x0, [x1, #ENGATTR_EIP1559_PARAMS]
    mov     x2, #500
    lsl     x2, x2, #32
    orr     x2, x2, #6
    cmp     x0, x2
    b.ne    .Lt9_fail
    ldr     x0, [x1, #ENGATTR_TX_COUNT]
    cmp     x0, #2
    b.ne    .Lt9_fail
    ldr     x0, [sp, #(1760 + ENGTX_SIZE + ENGTX_LEN)]
    cmp     x0, #MAKO_BASETIME_TX_LEN
    b.ne    .Lt9_fail

    /* Post-Denim block (parent_ts=500, target_ts=502, target_ms=800): NO second /10 scaling! */
    add     x1, sp, #720
    mov     x2, #100
    str     x2, [x1, #L2BINFO_NUMBER]
    mov     x2, #500
    str     x2, [x1, #L2BINFO_TIMESTAMP]
    add     x0, sp, #1568
    add     x1, sp, #240
    add     x2, sp, #1712
    add     x3, sp, #720
    add     x4, sp, #848
    mov     x5, #0
    mov     x6, #0
    mov     x7, #800
    bl      SYM(mako_attrb_prepare)
    cbnz    x0, .Lt9_fail

    add     x1, sp, #1568
    ldr     x0, [x1, #ENGATTR_GAS_LIMIT]
    movz    x2, #(6000000 & 0xffff)
    movk    x2, #(6000000 >> 16), lsl #16
    cmp     x0, x2
    b.ne    .Lt9_fail
    ldr     x0, [x1, #ENGATTR_TX_COUNT]
    cmp     x0, #2
    b.ne    .Lt9_fail
    ldr     x2, [sp, #(1760 + ENGTX_SIZE + ENGTX_PTR)]
    add     x0, sp, #1912
    add     x1, x2, #86
    mov     x2, #36
    bl      SYM(mako_basetime_decode_calldata)
    cbnz    x0, .Lt9_fail
    ldr     x0, [sp, #1912]
    cmp     x0, #800
    b.ne    .Lt9_fail

    mov     x0, #0
    b       .Lt9_ret
.Lt9_fail:
    mov     x0, #9
.Lt9_ret:
    add     sp, sp, #4096
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_attrb_prepare_denim

/* ----------------------------------------------------------------------------
 * Test 10: Deterministic seeded PRNG fuzz of attr_builder pure/codec helpers (256 iters).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_attrb_fuzz
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x0, sp, #48
    movz    x1, #0xa77b
    movk    x1, #0x2026, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #256
.Lt10_loop:
    cbz     x19, .Lt10_ok
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x21, x0

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_attrb_denim_scale)
    cmp     x0, x20
    b.hi    .Lt10_fail
    mov     x2, #0xffffffff
    cmp     x1, x2
    b.hi    .Lt10_fail

    mov     x2, #5
    udiv    x3, x21, x2
    msub    x22, x3, x2, x21
    mov     x2, #200
    mul     x22, x22, x2                    /* ms in {0,200,400,600,800} */
    add     x0, sp, #144
    mov     x1, #128
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_attrb_encode_basetime_tx)
    cmp     x0, #MAKO_BASETIME_TX_LEN
    b.ne    .Lt10_fail
    add     x0, sp, #272
    add     x1, sp, #(144 + 86)
    mov     x2, #36
    bl      SYM(mako_basetime_decode_calldata)
    cbnz    x0, .Lt10_fail
    ldr     x0, [sp, #272]
    cmp     x0, x22
    b.ne    .Lt10_fail

    stp     x20, x21, [sp, #80]
    stp     x21, x20, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_attrb_be32_to_u256)
    ldr     x2, [sp, #(112 + U256_W3)]
    rev     x3, x20
    cmp     x2, x3
    b.ne    .Lt10_fail
    ldr     x2, [sp, #(112 + U256_W0)]
    cmp     x2, x3
    b.ne    .Lt10_fail

    sub     x19, x19, #1
    b       .Lt10_loop
.Lt10_ok:
    mov     x0, #0
    b       .Lt10_ret
.Lt10_fail:
    mov     x0, #10
.Lt10_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_attrb_fuzz
