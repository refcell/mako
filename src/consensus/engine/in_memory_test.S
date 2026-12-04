/* Native tests + deterministic fuzz for InMemoryEngine, EngineQuery, and
 * ForkchoiceState reconciliation (src/consensus/engine/in_memory.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
.Limt_el:       .space IMEL_SIZE
.Limt_rcfg:     .space RCFG_SIZE
.Limt_sc:       .space SYSCFG_SIZE
.Limt_blk:      .space IMBLK_SIZE
.Limt_blk2:     .space IMBLK_SIZE
.Limt_fcu:      .space FCU_SIZE
.Limt_qout:     .space ENGQ_SIZE
.Limt_eng:      .space ENG_SIZE
.Limt_sync:     .space SYNC_SIZE
.Limt_l1c:      .space L1C_SIZE
.Limt_cp:       .space FCR_SIZE
.Limt_fc:       .space L2FC_SIZE
.Limt_binfo:    .space BINFO_SIZE
.Limt_l2bi:     .space L2BINFO_SIZE
.Limt_sc_out:   .space SYSCFG_SIZE
.Limt_sroot:    .space 32
.Limt_wroot:    .space 32
.Limt_fbroot:   .space 32
.Limt_exp_out:  .space 32
.Limt_rng:      .space 32
.Limt_pid:      .space 8

.text

/* Local helper: fill MakoInMemBlock at x0 with num=x1, ts=x2, l1_num=x3, hash_tag=x4,
 * parent_tag=x5, l1_tag=x6, has_wroot=x7. */
.Limt_make_blk:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1                     /* num */
    mov     x21, x2                     /* ts */
    mov     x22, x3                     /* l1_num */
    mov     x23, x4                     /* hash_tag */
    mov     x24, x5                     /* parent_tag */
    mov     x25, x6                     /* l1_tag */
    mov     x26, x7                     /* has_wroot */
    mov     x1, #(IMBLK_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    str     x23, [x19, #L2BINFO_HASH]
    str     x24, [x19, #L2BINFO_PARENT_HASH]
    stp     x20, x21, [x19, #L2BINFO_NUMBER]
    str     x25, [x19, #L2BINFO_L1_HASH]
    str     x22, [x19, #L2BINFO_L1_NUMBER]
    mov     x8, #0x42
    str     x8, [x19, #(IMBLK_SYSCFG + SYSCFG_GAS_LIMIT)]
    add     x9, x20, #0x100
    str     x9, [x19, #IMBLK_STATE_ROOT]
    add     x10, x20, #0x200
    str     x10, [x19, #IMBLK_WITHDRAWALS_ROOT]
    mov     x8, #MAKO_IMBLK_F_VALID
    cbz     x26, .Limt_mb_fl
    orr     x8, x8, #MAKO_IMBLK_F_HAS_WROOT
.Limt_mb_fl:
    str     x8, [x19, #IMBLK_FLAGS]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Local helper: initialize base RollupConfig (genesis L2 hash tag=0xAA, seq_win=4,
 * isthmus_time=1000) and InMemoryEngine at .Limt_el. */
.Limt_setup_el:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x19, .Limt_rcfg)
    ADD_PAGEOFF(x19, .Limt_rcfg)
    mov     x0, x19
    mov     x1, #(RCFG_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    mov     x8, #0x11
    str     x8, [x19, #RCFG_GENESIS_L1_HASH]
    mov     x8, #100
    str     x8, [x19, #RCFG_GENESIS_L1_NUM]
    mov     x8, #0xAA
    str     x8, [x19, #RCFG_GENESIS_L2_HASH]
    mov     x8, #0
    str     x8, [x19, #RCFG_GENESIS_L2_NUM]
    mov     x8, #500
    str     x8, [x19, #RCFG_GENESIS_L2_TIME]
    mov     x8, #2
    str     x8, [x19, #RCFG_BLOCK_TIME]
    mov     x8, #4
    str     x8, [x19, #RCFG_SEQ_WINDOW_SIZE]
    /* Set Regolith..Holocene active at 0, Isthmus at 1000, Jovian/Denim never */
    mov     x8, #1000
    str     x8, [x19, #RCFG_ISTHMUS_TIME]
    mov     x8, #-1
    str     x8, [x19, #RCFG_JOVIAN_TIME]
    str     x8, [x19, #RCFG_DENIM_TIME]
    ADR_PAGE(x20, .Limt_sc)
    ADD_PAGEOFF(x20, .Limt_sc)
    mov     x0, x20
    mov     x1, #(SYSCFG_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    mov     x8, #30000
    str     x8, [x20, #SYSCFG_GAS_LIMIT]
    ADR_PAGE(x3, .Limt_sroot)
    ADD_PAGEOFF(x3, .Limt_sroot)
    mov     x8, #0x55
    str     x8, [x3]
    ADR_PAGE(x4, .Limt_wroot)
    ADD_PAGEOFF(x4, .Limt_wroot)
    mov     x8, #0x77
    str     x8, [x4]
    ADR_PAGE(x0, .Limt_el)
    ADD_PAGEOFF(x0, .Limt_el)
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_imel_init)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 1: InMemoryEngine lifecycle, newPayload validation, FCU, getPayload, & L2 reorg. */
FN_BEGIN mako_test_imel_lifecycle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      .Limt_setup_el
    ADR_PAGE(x19, .Limt_el)
    ADD_PAGEOFF(x19, .Limt_el)
    ADR_PAGE(x20, .Limt_blk)
    ADD_PAGEOFF(x20, .Limt_blk)
    ADR_PAGE(x21, .Limt_fcu)
    ADD_PAGEOFF(x21, .Limt_fcu)
    ADR_PAGE(x22, .Limt_blk2)
    ADD_PAGEOFF(x22, .Limt_blk2)
    /* Genesis tag resolves to block 0 */
    mov     x0, x19
    mov     x1, #MAKO_BLK_TAG_GENESIS
    mov     x2, #0
    mov     x3, x22
    bl      SYM(mako_imel_get_block_by_tag)
    cbnz    x0, .Lt1_fail
    ldr     x8, [x22, #L2BINFO_HASH]
    cmp     x8, #0xAA
    b.ne    .Lt1_fail
    /* Insert blocks 1 (ts=502), 2 (ts=504), 3 (ts=506) */
    mov     x0, x20
    mov     x1, #1
    mov     x2, #502
    mov     x3, #101
    mov     x4, #0xB1
    mov     x5, #0xAA
    mov     x6, #0x101
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    /* Idempotent duplicate insert returns VALID, count stays 2 */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    ldr     x8, [x19, #IMEL_COUNT]
    cmp     x8, #2
    b.ne    .Lt1_fail
    /* Insert block 2 & 3 */
    mov     x0, x20
    mov     x1, #2
    mov     x2, #504
    mov     x3, #102
    mov     x4, #0xB2
    mov     x5, #0xB1
    mov     x6, #0x102
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    mov     x0, x20
    mov     x1, #3
    mov     x2, #506
    mov     x3, #103
    mov     x4, #0xB3
    mov     x5, #0xB2
    mov     x6, #0x103
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    /* Bad number (num=99 with parent 0xB3) -> INVALID */
    mov     x0, x20
    mov     x1, #99
    mov     x2, #510
    mov     x3, #104
    mov     x4, #0xB9
    mov     x5, #0xB3
    mov     x6, #0x104
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_INVALID
    b.ne    .Lt1_fail
    /* Unknown parent -> SYNCING */
    mov     x0, x20
    mov     x1, #4
    mov     x2, #508
    mov     x3, #104
    mov     x4, #0xB4
    mov     x5, #0xDEAD
    mov     x6, #0x104
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_SYNCING
    b.ne    .Lt1_fail
    /* FCU head=3, safe=2, fin=1 + stage build payload 4 */
    mov     x0, x21
    mov     x1, #(FCU_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    mov     x8, #0xB3
    str     x8, [x21, #FCU_HEAD_HASH]
    mov     x8, #0xB2
    str     x8, [x21, #FCU_SAFE_HASH]
    mov     x8, #0xB1
    str     x8, [x21, #FCU_FINALIZED_HASH]
    mov     x0, x20
    mov     x1, #4
    mov     x2, #1002
    mov     x3, #104
    mov     x4, #0xB4
    mov     x5, #0xB3
    mov     x6, #0x104
    mov     x7, #1
    bl      .Limt_make_blk
    ADR_PAGE(x3, .Limt_pid)
    ADD_PAGEOFF(x3, .Limt_pid)
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    /* getPayload(pid) returns block 4 */
    ADR_PAGE(x8, .Limt_pid)
    ADD_PAGEOFF(x8, .Limt_pid)
    ldr     x1, [x8]
    cmp     x1, #1
    b.ne    .Lt1_fail
    mov     x0, x19
    mov     x2, x22
    bl      SYM(mako_imel_get_payload)
    cbnz    x0, .Lt1_fail
    ldr     x8, [x22, #L2BINFO_HASH]
    cmp     x8, #0xB4
    b.ne    .Lt1_fail
    /* Invalid FCU (fin=3 > safe=2) rejected without mutating heads */
    mov     x8, #0xB3
    str     x8, [x21, #FCU_FINALIZED_HASH]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_INVALID
    b.ne    .Lt1_fail
    /* L2 reorg: insert fork 2' (0xC2 -> 0xB1) and 3' (0xC3 -> 0xC2), FCU to head=3' */
    mov     x0, x20
    mov     x1, #2
    mov     x2, #505
    mov     x3, #102
    mov     x4, #0xC2
    mov     x5, #0xB1
    mov     x6, #0x102
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    mov     x0, x20
    mov     x1, #3
    mov     x2, #507
    mov     x3, #103
    mov     x4, #0xC3
    mov     x5, #0xC2
    mov     x6, #0x103
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    mov     x8, #0xC3
    str     x8, [x21, #FCU_HEAD_HASH]
    mov     x8, #0xB1
    str     x8, [x21, #FCU_SAFE_HASH]
    str     x8, [x21, #FCU_FINALIZED_HASH]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt1_fail
    /* Canonical block at height 2 must now be 0xC2 (not 0xB2) */
    mov     x0, x19
    mov     x1, #MAKO_BLK_TAG_NUMBER
    mov     x2, #2
    mov     x3, x22
    bl      SYM(mako_imel_get_block_by_tag)
    cbnz    x0, .Lt1_fail
    ldr     x8, [x22, #L2BINFO_HASH]
    cmp     x8, #0xC2
    b.ne    .Lt1_fail
    /* Syncing mode returns SYNCING */
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_imel_set_syncing)
    mov     x0, x19
    mov     x1, x21
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_SYNCING
    b.ne    .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_imel_lifecycle

/* Test 2: EngineQuery (pre/post-Isthmus OutputRootV0, SystemConfig, SyncStatus, atomic update). */
FN_BEGIN mako_test_engq_queries
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    bl      .Limt_setup_el
    ADR_PAGE(x19, .Limt_el)
    ADD_PAGEOFF(x19, .Limt_el)
    ADR_PAGE(x20, .Limt_rcfg)
    ADD_PAGEOFF(x20, .Limt_rcfg)
    ADR_PAGE(x21, .Limt_blk)
    ADD_PAGEOFF(x21, .Limt_blk)
    ADR_PAGE(x22, .Limt_qout)
    ADD_PAGEOFF(x22, .Limt_qout)
    ADR_PAGE(x23, .Limt_fbroot)
    ADD_PAGEOFF(x23, .Limt_fbroot)
    mov     x8, #0x99
    str     x8, [x23]
    /* Insert pre-Isthmus block 1 (ts=800 < 1000) & post-Isthmus block 2 (ts=1000, wroot=1)
     * & post-Isthmus block 3 without wroot (has_wroot=0 -> NoWithdrawalsRoot error) */
    mov     x0, x21
    mov     x1, #1
    mov     x2, #800
    mov     x3, #101
    mov     x4, #0xD1
    mov     x5, #0xAA
    mov     x6, #0x101
    mov     x7, #0
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_imel_new_payload)
    mov     x0, x21
    mov     x1, #2
    mov     x2, #1000
    mov     x3, #102
    mov     x4, #0xD2
    mov     x5, #0xD1
    mov     x6, #0x102
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_imel_new_payload)
    mov     x0, x21
    mov     x1, #3
    mov     x2, #1002
    mov     x3, #103
    mov     x4, #0xD3
    mov     x5, #0xD2
    mov     x6, #0x103
    mov     x7, #0
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_imel_new_payload)
    ADR_PAGE(x24, .Limt_fcu)
    ADD_PAGEOFF(x24, .Limt_fcu)
    mov     x0, x24
    mov     x1, #(FCU_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    mov     x8, #0xD3
    str     x8, [x24, #FCU_HEAD_HASH]
    mov     x8, #0xD2
    str     x8, [x24, #FCU_SAFE_HASH]
    mov     x8, #0xD1
    str     x8, [x24, #FCU_FINALIZED_HASH]
    mov     x0, x19
    mov     x1, x24
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt2_fail
    /* Pre-Isthmus block 1 uses fallback_sroot and matches mako_output_root_v0 */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #MAKO_BLK_TAG_NUMBER
    mov     x3, #1
    mov     x4, x23
    mov     x5, #0
    mov     x6, x22
    bl      SYM(mako_engq_output_at_block)
    cbnz    x0, .Lt2_fail
    ldr     x8, [x22, #ENGQ_STORAGE_ROOT]
    cmp     x8, #0x99
    b.ne    .Lt2_fail
    ADR_PAGE(x0, .Limt_exp_out)
    ADD_PAGEOFF(x0, .Limt_exp_out)
    add     x1, x22, #ENGQ_STATE_ROOT
    mov     x2, x23
    mov     x3, x22
    bl      SYM(mako_output_root_v0)
    ADR_PAGE(x0, .Limt_exp_out)
    ADD_PAGEOFF(x0, .Limt_exp_out)
    add     x1, x22, #ENGQ_OUTPUT_ROOT
    bl      SYM(mako_hash32_eq)
    cmp     x0, #1
    b.ne    .Lt2_fail
    /* Post-Isthmus block 2 uses header withdrawals_root (0x202), ignoring fallback */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #MAKO_BLK_TAG_SAFE
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, x22
    bl      SYM(mako_engq_output_at_block)
    cbnz    x0, .Lt2_fail
    ldr     x8, [x22, #ENGQ_STORAGE_ROOT]
    cmp     x8, #0x202
    b.ne    .Lt2_fail
    /* Post-Isthmus block 3 without withdrawals_root -> MAKO_ERR_INVALID */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #MAKO_BLK_TAG_LATEST
    mov     x3, #0
    mov     x4, x23
    mov     x5, #0
    mov     x6, x22
    bl      SYM(mako_engq_output_at_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    /* SystemConfig query at SAFE returns gas_limit=0x42 */
    ADR_PAGE(x3, .Limt_sc_out)
    ADD_PAGEOFF(x3, .Limt_sc_out)
    mov     x0, x19
    mov     x1, #MAKO_BLK_TAG_SAFE
    mov     x2, #0
    bl      SYM(mako_engq_system_config)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x8, .Limt_sc_out)
    ADD_PAGEOFF(x8, .Limt_sc_out)
    ldr     x9, [x8, #SYSCFG_GAS_LIMIT]
    cmp     x9, #0x42
    b.ne    .Lt2_fail
    /* Atomic EngineSyncStateUpdate: valid promote + rejected inversion */
    ADR_PAGE(x24, .Limt_eng)
    ADD_PAGEOFF(x24, .Limt_eng)
    mov     x0, x24
    mov     x1, x20
    bl      SYM(mako_engine_init)
    ADR_PAGE(x21, .Limt_l2bi)
    ADD_PAGEOFF(x21, .Limt_l2bi)
    mov     x0, x19
    mov     x1, #MAKO_BLK_TAG_LATEST
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_engq_l2_block_info)
    cbnz    x0, .Lt2_fail
    /* Promote unsafe=3 succeeds */
    mov     x0, x24
    mov     x1, #MAKO_ESS_UPD_UNSAFE
    mov     x2, x21
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_engq_apply_sync_update)
    cbnz    x0, .Lt2_fail
    /* Setting safe=3 while local_safe=0 must fail atomically */
    mov     x0, x24
    mov     x1, #MAKO_ESS_UPD_SAFE
    mov     x2, #0
    mov     x3, #0
    mov     x4, x21
    mov     x5, #0
    bl      SYM(mako_engq_apply_sync_update)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    ldr     x8, [x24, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cbnz    x8, .Lt2_fail
    /* SyncStatus invariants hold */
    ADR_PAGE(x1, .Limt_binfo)
    ADD_PAGEOFF(x1, .Limt_binfo)
    mov     x0, x1
    mov     x1, #(BINFO_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    ADR_PAGE(x1, .Limt_binfo)
    ADD_PAGEOFF(x1, .Limt_binfo)
    ADR_PAGE(x5, .Limt_sync)
    ADD_PAGEOFF(x5, .Limt_sync)
    mov     x0, x24
    mov     x2, x1
    mov     x3, x1
    mov     x4, x1
    bl      SYM(mako_engq_sync_status)
    ADR_PAGE(x0, .Limt_sync)
    ADD_PAGEOFF(x0, .Limt_sync)
    bl      SYM(mako_sync_status_check_invariants)
    cmp     x0, #1
    b.ne    .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_engq_queries

/* Test 3: ForkchoiceState reconciliation (L1 reorg walk, pruned checkpoint & binary search). */
FN_BEGIN mako_test_fcr_reconcile
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    bl      .Limt_setup_el
    ADR_PAGE(x19, .Limt_el)
    ADD_PAGEOFF(x19, .Limt_el)
    ADR_PAGE(x20, .Limt_l1c)
    ADD_PAGEOFF(x20, .Limt_l1c)
    ADR_PAGE(x21, .Limt_rcfg)
    ADD_PAGEOFF(x21, .Limt_rcfg)
    ADR_PAGE(x22, .Limt_blk)
    ADD_PAGEOFF(x22, .Limt_blk)
    ADR_PAGE(x23, .Limt_fc)
    ADD_PAGEOFF(x23, .Limt_fc)
    ADR_PAGE(x24, .Limt_binfo)
    ADD_PAGEOFF(x24, .Limt_binfo)
    mov     x0, x20
    bl      SYM(mako_l1cache_init)
    /* Insert L1 canonical blocks 100..106 into L1 cache (l1_hash = 0x100+i, except 105,106
     * reorged to 0x905, 0x906 while L2 blocks 5, 6 still point to stale 0x105, 0x106!) */
    mov     x25, #0
.Lt3_l1_loop:
    cmp     x25, #7
    b.hs    .Lt3_l2_build
    mov     x0, x24
    mov     x1, #(BINFO_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    add     x8, x25, #100
    str     x8, [x24, #BINFO_NUMBER]
    add     x9, x25, #0x100
    cmp     x25, #0
    b.ne    .Lt3_l1_chk5
    mov     x9, #0x11
    b       .Lt3_l1_put
.Lt3_l1_chk5:
    cmp     x25, #5
    b.lo    .Lt3_l1_put
    add     x9, x25, #0x900
.Lt3_l1_put:
    str     x9, [x24, #BINFO_HASH]
    mov     x0, x20
    mov     x1, x24
    mov     x2, #1
    bl      SYM(mako_l1cache_put)
    add     x25, x25, #1
    b       .Lt3_l1_loop
.Lt3_l2_build:
    /* Insert L2 blocks 1..6 (hashes 0xE1..0xE6, L1 origins 101..106 with hashes 0x101..0x106) */
    mov     x25, #1
    mov     x26, #0xAA                  /* parent_hash */
.Lt3_l2_loop:
    cmp     x25, #7
    b.hs    .Lt3_set_fcu
    mov     x0, x22
    mov     x1, x25
    add     x2, x25, #500
    add     x3, x25, #100
    add     x4, x25, #0xE0
    mov     x5, x26
    add     x6, x25, #0x100
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt3_fail
    add     x26, x25, #0xE0
    add     x25, x25, #1
    b       .Lt3_l2_loop
.Lt3_set_fcu:
    /* FCU head=6 (0xE6), safe=4 (0xE4), fin=2 (0xE2) */
    ADR_PAGE(x1, .Limt_fcu)
    ADD_PAGEOFF(x1, .Limt_fcu)
    mov     x0, x1
    mov     x1, #(FCU_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    ADR_PAGE(x1, .Limt_fcu)
    ADD_PAGEOFF(x1, .Limt_fcu)
    mov     x8, #0xE6
    str     x8, [x1, #FCU_HEAD_HASH]
    mov     x8, #0xE4
    str     x8, [x1, #FCU_SAFE_HASH]
    mov     x8, #0xE2
    str     x8, [x1, #FCU_FINALIZED_HASH]
    mov     x0, x19
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt3_fail
    /* 1. Reconcile across L1 reorg at L1=105..106: unsafe must walk back 2 -> block 4 */
    ADR_PAGE(x6, .Limt_eng)
    ADD_PAGEOFF(x6, .Limt_eng)
    mov     x0, x19
    mov     x1, x20
    mov     x2, #106
    mov     x3, x21
    mov     x4, #0
    mov     x5, x23
    bl      SYM(mako_fcr_find_starting_fc)
    cbnz    x0, .Lt3_fail
    ldr     x8, [x23, #(L2FC_UNSAFE + L2BINFO_NUMBER)]
    cmp     x8, #4
    b.ne    .Lt3_fail
    ldr     x8, [x23, #L2FC_UNSAFE_WALKED]
    cmp     x8, #2
    b.ne    .Lt3_fail
    ldr     x8, [x23, #(L2FC_SAFE + L2BINFO_NUMBER)]
    cmp     x8, #4
    b.ne    .Lt3_fail
    /* EngineDriver reconciled to unsafe=4, safe=4, fin=2 */
    ADR_PAGE(x8, .Limt_eng)
    ADD_PAGEOFF(x8, .Limt_eng)
    ldr     x9, [x8, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x9, #4
    b.ne    .Lt3_fail
    ldr     x9, [x8, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x9, #2
    b.ne    .Lt3_fail
    /* 2. Prune blocks 0..3 -> binary search without checkpoint finds earliest unpruned = 4 */
    mov     x25, #0
.Lt3_prune:
    cmp     x25, #4
    b.hs    .Lt3_bs_test
    mov     x0, x19
    mov     x1, x25
    mov     x2, #1
    bl      SYM(mako_imel_mark_pruned)
    cbnz    x0, .Lt3_fail
    add     x25, x25, #1
    b       .Lt3_prune
.Lt3_bs_test:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #106
    mov     x3, x21
    mov     x4, #0
    mov     x5, x23
    mov     x6, #0
    bl      SYM(mako_fcr_find_starting_fc)
    cbnz    x0, .Lt3_fail
    ldr     x8, [x23, #(L2FC_FINALIZED + L2BINFO_NUMBER)]
    cmp     x8, #4
    b.ne    .Lt3_fail
    /* 3. With valid checkpoint for pruned block 2, recovers fin=2 & sets used_fin_cp=1 */
    ADR_PAGE(x25, .Limt_cp)
    ADD_PAGEOFF(x25, .Limt_cp)
    mov     x0, x25
    mov     x1, #(FCR_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    mov     x8, #1
    str     x8, [x25, #FCR_HAS_FIN]
    mov     x0, x19
    mov     x1, #MAKO_BLK_TAG_NUMBER
    mov     x2, #2
    mov     x3, x22
    bl      SYM(mako_imel_get_block_by_tag)
    add     x0, x25, #FCR_FIN_CP
    mov     x1, x22
    bl      SYM(mako_l2binfo_copy128)
    mov     x0, x19
    mov     x1, x20
    mov     x2, #106
    mov     x3, x21
    mov     x4, x25
    mov     x5, x23
    mov     x6, #0
    bl      SYM(mako_fcr_find_starting_fc)
    cbnz    x0, .Lt3_fail
    ldr     x8, [x23, #(L2FC_FINALIZED + L2BINFO_NUMBER)]
    cmp     x8, #2
    b.ne    .Lt3_fail
    ldr     x8, [x23, #L2FC_USED_FIN_CP]
    cmp     x8, #1
    b.ne    .Lt3_fail
    /* 4. Tampered checkpoint hash -> MAKO_FCR_ERR_CP_MISMATCH */
    mov     x8, #0xBEEF
    str     x8, [x25, #(FCR_FIN_CP + L2BINFO_HASH)]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #106
    mov     x3, x21
    mov     x4, x25
    mov     x5, x23
    mov     x6, #0
    bl      SYM(mako_fcr_find_starting_fc)
    cmp     x0, #MAKO_FCR_ERR_CP_MISMATCH
    b.ne    .Lt3_fail
    /* 5. Latest itself pruned -> MAKO_FCR_ERR_NO_UNPRUNED */
    mov     x0, x19
    mov     x1, #6
    mov     x2, #1
    bl      SYM(mako_imel_mark_pruned)
    mov     x0, x19
    mov     x1, #2
    ADR_PAGE(x2, .Limt_l2bi)
    ADD_PAGEOFF(x2, .Limt_l2bi)
    bl      SYM(mako_fcr_find_earliest_unpruned)
    cmp     x0, #MAKO_FCR_ERR_NO_UNPRUNED
    b.ne    .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_fcr_reconcile

/* Test 4: Deterministic PRNG fuzz of InMemoryEngine ring, FCU invariants, & sat_5x. */
FN_BEGIN mako_test_imel_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* Verify exact boundary cases of mako_fcr_sat_5x */
    mov     x0, #0
    bl      SYM(mako_fcr_sat_5x)
    cbnz    x0, .Lt4_fail
    mov     x0, #3600
    bl      SYM(mako_fcr_sat_5x)
    mov     x8, #18000
    cmp     x0, x8
    b.ne    .Lt4_fail
    mov     x0, #0x3333
    movk    x0, #0x3333, lsl #16
    movk    x0, #0x3333, lsl #32
    movk    x0, #0x3333, lsl #48        /* UINT64_MAX / 5 */
    bl      SYM(mako_fcr_sat_5x)
    mov     x8, #0xFFFF
    movk    x8, #0xFFFF, lsl #16
    movk    x8, #0xFFFF, lsl #32
    movk    x8, #0xFFFF, lsl #48
    cmp     x0, x8
    b.ne    .Lt4_fail
    mov     x0, #0x3334
    movk    x0, #0x3333, lsl #16
    movk    x0, #0x3333, lsl #32
    movk    x0, #0x3333, lsl #48        /* (UINT64_MAX / 5) + 1 -> saturates! */
    bl      SYM(mako_fcr_sat_5x)
    cmp     x0, x8
    b.ne    .Lt4_fail
    /* Seed PRNG and build 40-block deterministic chain with randomized safe/fin promotions */
    ADR_PAGE(x19, .Limt_rng)
    ADD_PAGEOFF(x19, .Limt_rng)
    mov     x0, x19
    mov     x1, #0x1234
    bl      SYM(mako_prng_seed)
    bl      .Limt_setup_el
    ADR_PAGE(x20, .Limt_el)
    ADD_PAGEOFF(x20, .Limt_el)
    ADR_PAGE(x21, .Limt_blk)
    ADD_PAGEOFF(x21, .Limt_blk)
    ADR_PAGE(x22, .Limt_fcu)
    ADD_PAGEOFF(x22, .Limt_fcu)
    mov     x23, #1                     /* num */
    mov     x24, #0xAA                  /* parent hash tag */
    mov     x25, #500                   /* prev ts */
.Lt4_loop:
    cmp     x23, #41
    b.hs    .Lt4_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x8, x0, #3
    add     x25, x25, x8                /* monotonic ts += [0..3] */
    add     x26, x23, #0x1000           /* unique hash tag */
    mov     x0, x21
    mov     x1, x23
    mov     x2, x25
    add     x3, x23, #100
    mov     x4, x26
    mov     x5, x24
    add     x6, x23, #0x500
    mov     x7, #1
    bl      .Limt_make_blk
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_imel_new_payload)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt4_fail
    /* Advance FCU: head = cur, safe = prev, fin = 0 (keep current) */
    mov     x0, x22
    mov     x1, #(FCU_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    str     x26, [x22, #FCU_HEAD_HASH]
    str     x24, [x22, #FCU_SAFE_HASH]
    mov     x0, x20
    mov     x1, x22
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_imel_fcu)
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt4_fail
    /* Verify LATEST.number == num and SAFE.number == num - 1 */
    ADR_PAGE(x3, .Limt_l2bi)
    ADD_PAGEOFF(x3, .Limt_l2bi)
    mov     x0, x20
    mov     x1, #MAKO_BLK_TAG_LATEST
    mov     x2, #0
    bl      SYM(mako_engq_l2_block_info)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x8, .Limt_l2bi)
    ADD_PAGEOFF(x8, .Limt_l2bi)
    ldr     x9, [x8, #L2BINFO_NUMBER]
    cmp     x9, x23
    b.ne    .Lt4_fail
    mov     x24, x26
    add     x23, x23, #1
    b       .Lt4_loop
.Lt4_ok:
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_imel_fuzz
