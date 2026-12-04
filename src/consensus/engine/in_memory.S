/* Deterministic InMemoryEngine EL backend, EngineQuery (L2BlockInfo, SystemConfig,
 * OutputRootV0, SyncStatus, EngineSyncStateUpdate), and ForkchoiceState reconciliation
 * (find_starting_forkchoice + checkpoint fallback + pruned-body binary search) in pure
 * AArch64 assembly (zero .rodata, zero heap allocation). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* =========================================================================
 * Part 1: Deterministic InMemoryEngine EL Backend (16 functions)
 * ========================================================================= */

/* MakoInMemBlock *mako_imel_slot_ptr(MakoInMemEngine *el, u64 idx).
 * Pure arithmetic leaf: el + IMEL_BLOCKS + idx * 384 (shift+add, zero mul). */
FN_BEGIN mako_imel_slot_ptr
    add     x0, x0, #IMEL_BLOCKS
    add     x0, x0, x1, lsl #8
    add     x0, x0, x1, lsl #7
    ret
FN_END mako_imel_slot_ptr

/* MakoInMemBlock *mako_imel_pend_ptr(MakoInMemEngine *el, u64 idx).
 * Pure arithmetic leaf: el + IMEL_PEND_BLKS + idx * 384. */
FN_BEGIN mako_imel_pend_ptr
    add     x0, x0, #IMEL_PEND_BLKS
    add     x0, x0, x1, lsl #8
    add     x0, x0, x1, lsl #7
    ret
FN_END mako_imel_pend_ptr

/* u64 mako_imel_hash_is_zero(const u8 h[32]) -> 1 iff all 32 bytes are 0, else 0. */
FN_BEGIN mako_imel_hash_is_zero
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_imel_hash_is_zero

/* u64 mako_imel_init(MakoInMemEngine *el, const RollupConfig *cfg,
 *                    const SystemConfig *gen_sc, const u8 gen_sroot[32],
 *                    const u8 gen_wroot[32]) -> MAKO_OK.
 * Initializes deterministic EL with genesis at slot 0 (head == safe == finalized == 0). */
FN_BEGIN mako_imel_init
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* cfg */
    mov     x21, x2                     /* gen_sc */
    mov     x22, x3                     /* gen_sroot */
    mov     x23, x4                     /* gen_wroot */
    /* Zero header + pending pids (176 bytes = 22 qwords) */
    mov     x1, #(IMEL_PEND_BLKS / 8)
    bl      SYM(mako_zero_qwords)
    /* Zero slot 0 (384 bytes = 48 qwords) */
    add     x24, x19, #IMEL_BLOCKS      /* slot0 */
    mov     x0, x24
    mov     x1, #(IMBLK_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    /* Populate genesis L2BlockInfo, SystemConfig, state_root, withdrawals_root */
    mov     x0, x24
    mov     x1, x20
    bl      SYM(mako_l2binfo_from_genesis)
    add     x0, x24, #IMBLK_SYSCFG
    mov     x1, x21
    mov     x2, #(SYSCFG_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x24, #IMBLK_STATE_ROOT
    mov     x1, x22
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    add     x0, x24, #IMBLK_WITHDRAWALS_ROOT
    mov     x1, x23
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    /* Mark slot 0 VALID | HAS_WROOT | CANON = 13 */
    mov     x8, #(MAKO_IMBLK_F_VALID | MAKO_IMBLK_F_HAS_WROOT | MAKO_IMBLK_F_CANON)
    str     x8, [x24, #IMBLK_FLAGS]
    /* Header fields: cfg, count=1, next_slot=1, head=safe=fin=0, next_pid=1, sync_done=1 */
    mov     x9, #1
    str     x20, [x19, #IMEL_CFG]
    stp     x9, x9, [x19, #IMEL_COUNT]
    stp     xzr, xzr, [x19, #IMEL_HEAD_IDX]
    stp     xzr, x9, [x19, #IMEL_FIN_IDX]
    stp     xzr, x9, [x19, #IMEL_SYNCING]
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_imel_init

/* i64 mako_imel_find_by_hash(const MakoInMemEngine *el, const u8 hash[32])
 *   -> slot index [0..63] or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_imel_find_by_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* hash */
    ldr     x21, [x19, #IMEL_COUNT]
    cmp     x21, #MAKO_IMEL_CAP
    mov     x8, #MAKO_IMEL_CAP
    csel    x21, x21, x8, ls            /* n = min(count, 64) */
    mov     x22, #0                     /* i */
.Lifh_loop:
    cmp     x22, x21
    b.hs    .Lifh_nf
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbz     x8, #0, .Lifh_next
    mov     x1, x20
    bl      SYM(mako_hash32_eq)
    cbnz    x0, .Lifh_hit
.Lifh_next:
    add     x22, x22, #1
    b       .Lifh_loop
.Lifh_hit:
    mov     x0, x22
    b       .Lifh_ret
.Lifh_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lifh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_imel_find_by_hash

/* i64 mako_imel_find_by_num(const MakoInMemEngine *el, u64 num, u64 canon_only)
 *   -> slot index [0..63] or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_imel_find_by_num
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* num */
    mov     x21, x2                     /* canon_only */
    ldr     x22, [x19, #IMEL_COUNT]
    cmp     x22, #MAKO_IMEL_CAP
    mov     x8, #MAKO_IMEL_CAP
    csel    x22, x22, x8, ls            /* n = min(count, 64) */
    mov     x23, #0                     /* i */
.Lifn_loop:
    cmp     x23, x22
    b.hs    .Lifn_nf
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbz     x8, #0, .Lifn_next
    cbz     x21, .Lifn_chk_num
    tbz     x8, #3, .Lifn_next
.Lifn_chk_num:
    ldr     x9, [x0, #L2BINFO_NUMBER]
    cmp     x9, x20
    b.eq    .Lifn_hit
.Lifn_next:
    add     x23, x23, #1
    b       .Lifn_loop
.Lifn_hit:
    mov     x0, x23
    b       .Lifn_ret
.Lifn_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lifn_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_imel_find_by_num

/* i64 mako_imel_mark_pruned(MakoInMemEngine *el, u64 num, u64 pruned)
 *   -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Sets or clears MAKO_IMBLK_F_PRUNED on the canonical block at height num. */
FN_BEGIN mako_imel_mark_pruned
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* el */
    mov     x20, x2                     /* pruned */
    mov     x2, #1                      /* canon_only */
    bl      SYM(mako_imel_find_by_num)
    tbnz    x0, #63, .Limp_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    orr     x9, x8, #MAKO_IMBLK_F_PRUNED
    bic     x10, x8, #MAKO_IMBLK_F_PRUNED
    cmp     x20, #0
    csel    x8, x9, x10, ne
    str     x8, [x0, #IMBLK_FLAGS]
    mov     x0, #MAKO_OK
.Limp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_imel_mark_pruned

/* u64 mako_imel_set_syncing(MakoInMemEngine *el, u64 syncing) -> MAKO_OK. */
FN_BEGIN mako_imel_set_syncing
    cmp     x1, #0
    cset    x2, ne
    cset    x3, eq
    stp     x2, x3, [x0, #IMEL_SYNCING]
    mov     x0, #MAKO_OK
    ret
FN_END mako_imel_set_syncing

/* u64 mako_imel_stage_build(MakoInMemEngine *el, const MakoInMemBlock *blk,
 *                           u64 *pid_out) -> MAKO_OK.
 * Allocates monotonic payload_id and stores blk into the 8-slot pending build ring. */
FN_BEGIN mako_imel_stage_build
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* blk */
    mov     x21, x2                     /* pid_out */
    ldr     x22, [x19, #IMEL_NEXT_PID]
    cbnz    x22, .Lisb_pid_ok
    mov     x22, #1
.Lisb_pid_ok:
    add     x8, x22, #1
    str     x8, [x19, #IMEL_NEXT_PID]
    ldr     x9, [x19, #IMEL_BUILD_CNT]
    and     x10, x9, #(MAKO_IMEL_BUILD_CAP - 1)
    add     x9, x9, #1
    str     x9, [x19, #IMEL_BUILD_CNT]
    add     x11, x19, #IMEL_PEND_PIDS
    str     x22, [x11, x10, lsl #3]
    mov     x0, x19
    mov     x1, x10
    bl      SYM(mako_imel_pend_ptr)
    mov     x1, x20
    mov     x2, #(IMBLK_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    str     x22, [x21]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_imel_stage_build

/* i64 mako_imel_new_payload(MakoInMemEngine *el, const MakoInMemBlock *blk)
 *   -> MAKO_ENG_STATUS_VALID / SYNCING / INVALID.
 * Idempotent by block hash; checks parent presence, num == parent.num+1, ts >= parent.ts. */
FN_BEGIN mako_imel_new_payload
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* blk */
    ldr     x8, [x19, #IMEL_NEWP_CNT]
    add     x8, x8, #1
    str     x8, [x19, #IMEL_NEWP_CNT]
    ldr     x9, [x19, #IMEL_SYNCING]
    cbnz    x9, .Linp_syncing
    /* Idempotent if block hash already stored */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_find_by_hash)
    tbz     x0, #63, .Linp_valid
    /* Parent must exist */
    mov     x0, x19
    add     x1, x20, #L2BINFO_PARENT_HASH
    bl      SYM(mako_imel_find_by_hash)
    tbnz    x0, #63, .Linp_syncing
    /* Verify number == parent.number + 1 and timestamp >= parent.timestamp */
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldp     x8, x9, [x0, #L2BINFO_NUMBER]       /* parent num, ts */
    ldp     x10, x11, [x20, #L2BINFO_NUMBER]    /* blk num, ts */
    adds    x12, x8, #1
    b.cs    .Linp_invalid
    cmp     x10, x12
    b.ne    .Linp_invalid
    cmp     x11, x9
    b.lo    .Linp_invalid
    /* Choose slot: append if count < 64, else overwrite next_slot (ring) */
    ldp     x21, x22, [x19, #IMEL_COUNT]        /* count, next_slot */
    cmp     x21, #MAKO_IMEL_CAP
    b.hs    .Linp_evict
    mov     x22, x21
    add     x21, x21, #1
    b       .Linp_store
.Linp_evict:
    and     x22, x22, #(MAKO_IMEL_CAP - 1)
.Linp_store:
    add     x8, x22, #1
    and     x8, x8, #(MAKO_IMEL_CAP - 1)
    stp     x21, x8, [x19, #IMEL_COUNT]
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_imel_slot_ptr)
    mov     x21, x0
    mov     x1, x20
    mov     x2, #(IMBLK_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    /* Set VALID, clear CANON until FCU promotes it */
    ldr     x8, [x21, #IMBLK_FLAGS]
    orr     x8, x8, #MAKO_IMBLK_F_VALID
    bic     x8, x8, #MAKO_IMBLK_F_CANON
    str     x8, [x21, #IMBLK_FLAGS]
.Linp_valid:
    mov     x0, #MAKO_ENG_STATUS_VALID
    b       .Linp_ret
.Linp_syncing:
    mov     x0, #MAKO_ENG_STATUS_SYNCING
    b       .Linp_ret
.Linp_invalid:
    mov     x0, #MAKO_ENG_STATUS_INVALID
.Linp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_imel_new_payload

/* u64 mako_imel_clear_canon(MakoInMemEngine *el) -> MAKO_OK.
 * Clears MAKO_IMBLK_F_CANON across all stored blocks before canonical chain walk. */
FN_BEGIN mako_imel_clear_canon
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    ldr     x20, [x19, #IMEL_COUNT]
    cmp     x20, #MAKO_IMEL_CAP
    mov     x8, #MAKO_IMEL_CAP
    csel    x20, x20, x8, ls
    mov     x21, #0
.Licc_loop:
    cmp     x21, x20
    b.hs    .Licc_done
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    bic     x8, x8, #MAKO_IMBLK_F_CANON
    str     x8, [x0, #IMBLK_FLAGS]
    add     x21, x21, #1
    b       .Licc_loop
.Licc_done:
    mov     x0, #MAKO_OK
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_imel_clear_canon

/* i64 mako_imel_reorg_canonical(MakoInMemEngine *el, u64 head_idx)
 *   -> MAKO_OK or MAKO_ERR_INVALID.
 * Re-marks canonical chain walking parent_hash backwards from head_idx (<= 64 steps). */
FN_BEGIN mako_imel_reorg_canonical
    cmp     x1, #MAKO_IMEL_CAP
    b.hs    .Lirc_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* cur_idx */
    bl      SYM(mako_imel_clear_canon)
    mov     x21, #0                     /* steps */
.Lirc_loop:
    cmp     x21, #MAKO_IMEL_CAP
    b.hs    .Lirc_done
    cmp     x20, #MAKO_IMEL_CAP
    b.hs    .Lirc_done
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbz     x8, #0, .Lirc_done
    orr     x8, x8, #MAKO_IMBLK_F_CANON
    str     x8, [x0, #IMBLK_FLAGS]
    ldr     x9, [x0, #L2BINFO_NUMBER]
    cbz     x9, .Lirc_done
    add     x1, x0, #L2BINFO_PARENT_HASH
    mov     x0, x19
    bl      SYM(mako_imel_find_by_hash)
    tbnz    x0, #63, .Lirc_done
    mov     x20, x0
    add     x21, x21, #1
    b       .Lirc_loop
.Lirc_done:
    mov     x0, #MAKO_OK
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lirc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_imel_reorg_canonical

/* i64 mako_imel_resolve_head_hash(const MakoInMemEngine *el, const u8 h32[32],
 *                                 u64 cur_idx) -> idx [0..63] or MAKO_ERR_NOT_FOUND.
 * Zero hash keeps cur_idx (if valid); non-zero hash looks up block in el. */
FN_BEGIN mako_imel_resolve_head_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* h32 */
    mov     x21, x2                     /* cur_idx */
    mov     x0, x20
    bl      SYM(mako_imel_hash_is_zero)
    cbnz    x0, .Lirhh_zero
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_imel_find_by_hash)
    b       .Lirhh_ret
.Lirhh_zero:
    cmp     x21, #MAKO_IMEL_CAP
    b.hs    .Lirhh_nf
    mov     x0, x21
    b       .Lirhh_ret
.Lirhh_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lirhh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_imel_resolve_head_hash

/* i64 mako_imel_fcu(MakoInMemEngine *el, const ForkchoiceState *fcu,
 *                   const MakoInMemBlock *build_opt, u64 *pid_out_opt)
 *   -> MAKO_ENG_STATUS_VALID / SYNCING / INVALID.
 * Validates finalized <= safe <= head, updates canonical chain, optionally stages build. */
FN_BEGIN mako_imel_fcu
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* fcu */
    mov     x21, x2                     /* build_opt */
    mov     x22, x3                     /* pid_out_opt */
    ldr     x8, [x19, #IMEL_FCU_CNT]
    add     x8, x8, #1
    str     x8, [x19, #IMEL_FCU_CNT]
    ldr     x9, [x19, #IMEL_SYNCING]
    cbnz    x9, .Lifcu_syncing
    /* Head hash must exist */
    mov     x0, x19
    add     x1, x20, #FCU_HEAD_HASH
    bl      SYM(mako_imel_find_by_hash)
    tbnz    x0, #63, .Lifcu_syncing
    mov     x23, x0                     /* head_idx */
    /* Resolve safe_idx (zero keeps current) */
    mov     x0, x19
    add     x1, x20, #FCU_SAFE_HASH
    ldr     x2, [x19, #IMEL_SAFE_IDX]
    bl      SYM(mako_imel_resolve_head_hash)
    tbnz    x0, #63, .Lifcu_invalid
    mov     x24, x0                     /* safe_idx */
    /* Resolve fin_idx (zero keeps current) */
    mov     x0, x19
    add     x1, x20, #FCU_FINALIZED_HASH
    ldr     x2, [x19, #IMEL_FIN_IDX]
    bl      SYM(mako_imel_resolve_head_hash)
    tbnz    x0, #63, .Lifcu_invalid
    mov     x25, x0                     /* fin_idx */
    /* Enforce fin.num <= safe.num <= head.num */
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_imel_slot_ptr)
    ldr     x26, [x0, #L2BINFO_NUMBER]  /* head_num */
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #L2BINFO_NUMBER]   /* safe_num */
    cmp     x8, x26
    b.hi    .Lifcu_invalid
    mov     x26, x8                     /* safe_num */
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #L2BINFO_NUMBER]   /* fin_num */
    cmp     x8, x26
    b.hi    .Lifcu_invalid
    /* Commit heads, mark el_sync_done=1, and re-mark canonical chain */
    stp     x23, x24, [x19, #IMEL_HEAD_IDX]
    str     x25, [x19, #IMEL_FIN_IDX]
    mov     x8, #1
    str     x8, [x19, #IMEL_EL_SYNC_DONE]
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_imel_reorg_canonical)
    /* Stage build payload if both pointers provided */
    cbz     x21, .Lifcu_valid
    cbz     x22, .Lifcu_valid
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_imel_stage_build)
.Lifcu_valid:
    mov     x0, #MAKO_ENG_STATUS_VALID
    b       .Lifcu_ret
.Lifcu_syncing:
    mov     x0, #MAKO_ENG_STATUS_SYNCING
    b       .Lifcu_ret
.Lifcu_invalid:
    mov     x0, #MAKO_ENG_STATUS_INVALID
.Lifcu_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_imel_fcu

/* i64 mako_imel_get_payload(MakoInMemEngine *el, u64 pid, MakoInMemBlock *out)
 *   -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_imel_get_payload
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* pid */
    mov     x21, x2                     /* out */
    ldr     x8, [x19, #IMEL_GETP_CNT]
    add     x8, x8, #1
    str     x8, [x19, #IMEL_GETP_CNT]
    cbz     x20, .Ligp_nf
    mov     x22, #0
.Ligp_loop:
    cmp     x22, #MAKO_IMEL_BUILD_CAP
    b.hs    .Ligp_nf
    add     x9, x19, #IMEL_PEND_PIDS
    ldr     x10, [x9, x22, lsl #3]
    cmp     x10, x20
    b.eq    .Ligp_hit
    add     x22, x22, #1
    b       .Ligp_loop
.Ligp_hit:
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_imel_pend_ptr)
    mov     x1, x0
    mov     x0, x21
    mov     x2, #(IMBLK_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
    b       .Ligp_ret
.Ligp_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ligp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_imel_get_payload

/* i64 mako_imel_resolve_tag(const MakoInMemEngine *el, u64 tag, u64 num)
 *   -> slot index [0..63] or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_imel_resolve_tag
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #MAKO_BLK_TAG_NUMBER
    b.eq    .Lirt_num
    cmp     x1, #MAKO_BLK_TAG_LATEST
    b.eq    .Lirt_latest
    cmp     x1, #MAKO_BLK_TAG_SAFE
    b.eq    .Lirt_safe
    cmp     x1, #MAKO_BLK_TAG_FINALIZED
    b.eq    .Lirt_fin
    cmp     x1, #MAKO_BLK_TAG_GENESIS
    b.ne    .Lirt_nf
    mov     x1, #0
    mov     x2, #1
    bl      SYM(mako_imel_find_by_num)
    b       .Lirt_ret
.Lirt_num:
    mov     x1, x2
    mov     x2, #1
    bl      SYM(mako_imel_find_by_num)
    b       .Lirt_ret
.Lirt_latest:
    ldr     x0, [x0, #IMEL_HEAD_IDX]
    b       .Lirt_chk
.Lirt_safe:
    ldr     x0, [x0, #IMEL_SAFE_IDX]
    b       .Lirt_chk
.Lirt_fin:
    ldr     x0, [x0, #IMEL_FIN_IDX]
.Lirt_chk:
    cmp     x0, #MAKO_IMEL_CAP
    b.lo    .Lirt_ret
.Lirt_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lirt_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_imel_resolve_tag

/* i64 mako_imel_get_block_by_tag(const MakoInMemEngine *el, u64 tag, u64 num,
 *                                MakoInMemBlock *out) -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_imel_get_block_by_tag
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* el */
    mov     x20, x3                     /* out */
    bl      SYM(mako_imel_resolve_tag)
    tbnz    x0, #63, .Ligbt_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    mov     x1, x0
    mov     x0, x20
    mov     x2, #(IMBLK_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
.Ligbt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_imel_get_block_by_tag

/* =========================================================================
 * Part 2: EngineQuery (L2BlockInfo, SystemConfig, OutputRootV0, SyncStatus) (5 fns)
 * ========================================================================= */

/* i64 mako_engq_l2_block_info(const MakoInMemEngine *el, u64 tag, u64 num,
 *                             L2BlockInfo *out) -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Rejects pruned block bodies (matching FromBlockError::MissingL1InfoDeposit). */
FN_BEGIN mako_engq_l2_block_info
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_imel_resolve_tag)
    tbnz    x0, #63, .Leqi_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbnz    x8, #1, .Leqi_nf            /* pruned body cannot hydrate L2BlockInfo */
    mov     x1, x0
    mov     x0, x20
    bl      SYM(mako_l2binfo_copy128)
    mov     x0, #MAKO_OK
    b       .Leqi_ret
.Leqi_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Leqi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_engq_l2_block_info

/* i64 mako_engq_system_config(const MakoInMemEngine *el, u64 tag, u64 num,
 *                             SystemConfig *out) -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_engq_system_config
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_imel_resolve_tag)
    tbnz    x0, #63, .Leqs_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbnz    x8, #1, .Leqs_nf
    add     x1, x0, #IMBLK_SYSCFG
    mov     x0, x20
    mov     x2, #(SYSCFG_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
    b       .Leqs_ret
.Leqs_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Leqs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_engq_system_config

/* i64 mako_engq_output_at_block(const MakoInMemEngine *el, const RollupConfig *cfg,
 *                               u64 tag, u64 num, const u8 fallback_sroot[32],
 *                               const EngineTaskQueue *etq_opt, MakoEngQueryOut *out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_INVALID (NoWithdrawalsRoot).
 * Matches EngineQueries::OutputAtBlock: uses header withdrawals_root when Isthmus is active,
 * otherwise fallback_sroot (L2ToL1MessagePasser storage proof), and computes OutputRootV0. */
FN_BEGIN mako_engq_output_at_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* cfg */
    mov     x21, x4                     /* fallback_sroot */
    mov     x22, x5                     /* etq_opt */
    mov     x23, x6                     /* out */
    mov     x1, x2                      /* tag */
    mov     x2, x3                      /* num */
    bl      SYM(mako_imel_resolve_tag)
    tbnz    x0, #63, .Leqo_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    mov     x24, x0                     /* slot ptr */
    ldr     x8, [x24, #IMBLK_FLAGS]
    tbnz    x8, #1, .Leqo_nf            /* pruned */
    /* Check Isthmus (L2ToL1MessageRoot) activation at block timestamp */
    mov     x0, x20
    mov     x1, #MAKO_FORK_ISTHMUS
    ldr     x2, [x24, #L2BINFO_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Leqo_pre_isthmus
    ldr     x8, [x24, #IMBLK_FLAGS]
    tbz     x8, #2, .Leqo_inv           /* NoWithdrawalsRoot */
    add     x25, x24, #IMBLK_WITHDRAWALS_ROOT
    b       .Leqo_emit
.Leqo_pre_isthmus:
    cbz     x21, .Leqo_inv
    mov     x25, x21
.Leqo_emit:
    /* Copy L2BlockInfo, state_root, storage_root; compute OutputRootV0 */
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x23, #ENGQ_STATE_ROOT
    add     x1, x24, #IMBLK_STATE_ROOT
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    add     x0, x23, #ENGQ_STORAGE_ROOT
    mov     x1, x25
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    add     x0, x23, #ENGQ_OUTPUT_ROOT
    add     x1, x24, #IMBLK_STATE_ROOT
    mov     x2, x25
    mov     x3, x24                     /* block_hash at offset 0 */
    bl      SYM(mako_output_root_v0)
    /* Snapshot task queue length & el_sync_done */
    mov     x26, #0
    cbz     x22, .Leqo_qlen_done
    ldr     x26, [x22, #ETQ_LEN]
.Leqo_qlen_done:
    ldr     x8, [x19, #IMEL_EL_SYNC_DONE]
    stp     x26, x8, [x23, #ENGQ_TASK_QLEN]
    mov     x0, #MAKO_OK
    b       .Leqo_ret
.Leqo_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Leqo_ret
.Leqo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Leqo_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_engq_output_at_block

/* u64 mako_engq_sync_status(const EngineDriver *eng, const BlockInfo *cur_l1,
 *                           const BlockInfo *head_l1, const BlockInfo *safe_l1,
 *                           const BlockInfo *fin_l1, SyncStatus *out) -> MAKO_OK. */
FN_BEGIN mako_engq_sync_status
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x6, x0                      /* eng */
    mov     x0, x5                      /* out */
    mov     x5, x4                      /* fin_l1 */
    mov     x4, x3                      /* safe_l1 */
    mov     x3, x2                      /* head_l1 */
    mov     x2, x1                      /* cur_l1 */
    mov     x1, x6                      /* eng */
    bl      SYM(mako_sync_status_from_engine)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_engq_sync_status

/* i64 mako_engq_apply_sync_update(EngineDriver *eng, u64 mask,
 *                                 const L2BlockInfo *u_opt, const L2BlockInfo *ls_opt,
 *                                 const L2BlockInfo *s_opt, const L2BlockInfo *f_opt)
 *   -> MAKO_OK or MAKO_ERR_INVALID.
 * Atomic EngineSyncStateUpdate preserving finalized <= safe <= local_safe <= unsafe. */
/* u64 mako_engq_maybe_copy128(L2BlockInfo *dst, const L2BlockInfo *src, u64 en) -> 0.
 * Copies 128B L2BlockInfo iff en != 0; keeps apply_sync_update commit phase branchless. */
FN_BEGIN mako_engq_maybe_copy128
    cbz     x2, .Lemc_done
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_l2binfo_copy128)
    ldp     x29, x30, [sp], #16
.Lemc_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_engq_maybe_copy128

/* (i64 err in x0, u64 num in x1) mako_engq_eff_num(const EngineDriver *eng, u64 off,
 *                                                  u64 mask_bit, const L2BlockInfo *opt).
 * Validates non-null opt when mask_bit != 0 and returns effective target block number. */
FN_BEGIN mako_engq_eff_num
    cbz     x2, .Leen_cur
    cbz     x3, .Leen_inv
    ldr     x1, [x3, #L2BINFO_NUMBER]
    mov     x0, #MAKO_OK
    ret
.Leen_cur:
    add     x0, x0, x1
    ldr     x1, [x0, #L2BINFO_NUMBER]
    mov     x0, #MAKO_OK
    ret
.Leen_inv:
    mov     x0, #MAKO_ERR_INVALID
    mov     x1, #0
    ret
FN_END mako_engq_eff_num

FN_BEGIN mako_engq_apply_sync_update
    tst     x1, #~15
    b.ne    .Leau_inv_early
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* eng */
    mov     x20, x1                     /* mask */
    mov     x21, x2                     /* u_opt */
    mov     x22, x3                     /* ls_opt */
    mov     x23, x4                     /* s_opt */
    mov     x24, x5                     /* f_opt */
    mov     x1, #ENG_UNSAFE_HEAD
    and     x2, x20, #1
    mov     x3, x21
    bl      SYM(mako_engq_eff_num)
    cbnz    x0, .Leau_inv
    mov     x25, x1                     /* u_num */
    mov     x0, x19
    mov     x1, #ENG_LOCAL_SAFE_HEAD
    and     x2, x20, #2
    mov     x3, x22
    bl      SYM(mako_engq_eff_num)
    cbnz    x0, .Leau_inv
    mov     x26, x1                     /* ls_num */
    mov     x0, x19
    mov     x1, #ENG_SAFE_HEAD
    and     x2, x20, #4
    mov     x3, x23
    bl      SYM(mako_engq_eff_num)
    cbnz    x0, .Leau_inv
    mov     x27, x1                     /* s_num */
    mov     x0, x19
    mov     x1, #ENG_FINALIZED_HEAD
    and     x2, x20, #8
    mov     x3, x24
    bl      SYM(mako_engq_eff_num)
    cbnz    x0, .Leau_inv
    /* Enforce finalized <= safe <= local_safe <= unsafe before mutating */
    cmp     x1, x27
    b.hi    .Leau_inv
    cmp     x27, x26
    b.hi    .Leau_inv
    cmp     x26, x25
    b.hi    .Leau_inv
    mov     x0, x19
    mov     x1, x21
    and     x2, x20, #1
    bl      SYM(mako_engq_maybe_copy128)
    add     x0, x19, #ENG_LOCAL_SAFE_HEAD
    mov     x1, x22
    and     x2, x20, #2
    bl      SYM(mako_engq_maybe_copy128)
    add     x0, x19, #ENG_SAFE_HEAD
    mov     x1, x23
    and     x2, x20, #4
    bl      SYM(mako_engq_maybe_copy128)
    add     x0, x19, #ENG_FINALIZED_HEAD
    mov     x1, x24
    and     x2, x20, #8
    bl      SYM(mako_engq_maybe_copy128)
    mov     x0, #MAKO_OK
    b       .Leau_ret
.Leau_inv:
    mov     x0, #MAKO_ERR_INVALID
.Leau_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Leau_inv_early:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_engq_apply_sync_update

/* =========================================================================
 * Part 3: ForkchoiceState Reconciliation & find_starting_forkchoice (8 fns)
 * ========================================================================= */

/* u64 mako_fcr_binfo_eq(const BlockInfo *a, const BlockInfo *b) -> 1 iff 80B equal.
 * Constant-time equality over hash[32], parent_hash[32], number, timestamp. */
FN_BEGIN mako_fcr_binfo_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x10, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x10, x10, x2
    orr     x10, x10, x3
    ldp     x2, x3, [x0, #32]
    ldp     x4, x5, [x1, #32]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x10, x10, x2
    orr     x10, x10, x3
    ldp     x2, x3, [x0, #48]
    ldp     x4, x5, [x1, #48]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x10, x10, x2
    orr     x10, x10, x3
    ldp     x2, x3, [x0, #64]
    ldp     x4, x5, [x1, #64]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x10, x10, x2
    orr     x10, x10, x3
    cmp     x10, #0
    cset    x0, eq
    ret
FN_END mako_fcr_binfo_eq

/* i64 mako_fcr_hydrate_or_cp(const MakoInMemEngine *el, u64 slot,
 *                            const MakoFcCheckpoint *cp_opt, u64 is_fin,
 *                            L2BlockInfo *out, u64 *used_cp_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_FCR_ERR_CP_MISMATCH.
 * Matches block_info_from_reth_or_checkpoint in crates/consensus/engine/src/sync/forkchoice.rs. */
FN_BEGIN mako_fcr_hydrate_or_cp
    cmp     x1, #MAKO_IMEL_CAP
    b.hs    .Lfhc_nf_early
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x2                     /* cp_opt */
    mov     x20, x3                     /* is_fin */
    mov     x21, x4                     /* out */
    mov     x22, x5                     /* used_cp_out */
    bl      SYM(mako_imel_slot_ptr)
    mov     x23, x0                     /* slot ptr */
    ldr     x8, [x23, #IMBLK_FLAGS]
    tbz     x8, #0, .Lfhc_nf
    tbnz    x8, #1, .Lfhc_pruned
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_l2binfo_copy128)
    str     xzr, [x22]
    mov     x0, #MAKO_OK
    b       .Lfhc_ret
.Lfhc_pruned:
    cbz     x19, .Lfhc_nf
    cbnz    x20, .Lfhc_fin_cp
    ldr     x8, [x19, #FCR_HAS_SAFE]
    cbz     x8, .Lfhc_nf
    add     x24, x19, #FCR_SAFE_CP
    b       .Lfhc_chk_cp
.Lfhc_fin_cp:
    ldr     x8, [x19, #FCR_HAS_FIN]
    cbz     x8, .Lfhc_nf
    add     x24, x19, #FCR_FIN_CP
.Lfhc_chk_cp:
    mov     x0, x24
    mov     x1, x23
    bl      SYM(mako_fcr_binfo_eq)
    cbz     x0, .Lfhc_mismatch
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_l2binfo_copy128)
    mov     x8, #1
    str     x8, [x22]
    mov     x0, #MAKO_OK
    b       .Lfhc_ret
.Lfhc_mismatch:
    mov     x0, #MAKO_FCR_ERR_CP_MISMATCH
    b       .Lfhc_ret
.Lfhc_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfhc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lfhc_nf_early:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_fcr_hydrate_or_cp

/* i64 mako_fcr_find_earliest_unpruned(const MakoInMemEngine *el, u64 pruned_num,
 *                                     L2BlockInfo *out)
 *   -> MAKO_OK, MAKO_FCR_ERR_NO_UNPRUNED, or MAKO_ERR_NOT_FOUND.
 * Exact binary search between pruned_num and latest block (forkchoice.rs:201-304). */
FN_BEGIN mako_fcr_find_earliest_unpruned
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* lo = pruned_num */
    mov     x21, x2                     /* out */
    ldr     x23, [x19, #IMEL_HEAD_IDX]
    cmp     x23, #MAKO_IMEL_CAP
    b.hs    .Lfeu_nf
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbz     x8, #0, .Lfeu_nf
    tbnz    x8, #1, .Lfeu_no_unpruned   /* latest itself is pruned */
    ldr     x22, [x0, #L2BINFO_NUMBER]  /* hi = latest_number */
    mov     x24, x23                    /* last_known_unpruned slot */
    cmp     x20, x22
    b.hs    .Lfeu_emit
.Lfeu_loop:
    cmp     x20, x22
    b.hs    .Lfeu_emit
    sub     x8, x22, x20
    add     x23, x20, x8, lsr #1        /* mid = lo + ((hi - lo) >> 1) */
    mov     x0, x19
    mov     x1, x23
    mov     x2, #1                      /* canon_only */
    bl      SYM(mako_imel_find_by_num)
    tbnz    x0, #63, .Lfeu_nf
    mov     x25, x0                     /* mid_slot */
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbnz    x8, #1, .Lfeu_mid_pruned
    mov     x24, x25
    mov     x22, x23                    /* hi = mid */
    b       .Lfeu_loop
.Lfeu_mid_pruned:
    add     x20, x23, #1                /* lo = mid + 1 */
    b       .Lfeu_loop
.Lfeu_emit:
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_imel_slot_ptr)
    mov     x1, x0
    mov     x0, x21
    bl      SYM(mako_l2binfo_copy128)
    mov     x0, #MAKO_OK
    b       .Lfeu_ret
.Lfeu_no_unpruned:
    mov     x0, #MAKO_FCR_ERR_NO_UNPRUNED
    b       .Lfeu_ret
.Lfeu_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfeu_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_fcr_find_earliest_unpruned

/* i64 mako_fcr_load_current(const MakoInMemEngine *el, const RollupConfig *cfg,
 *                           const MakoFcCheckpoint *cp_opt, MakoL2FcState *out)
 *   -> MAKO_OK or error.
 * Exact L2ForkchoiceState::current_with_checkpoint_reader (forkchoice.rs:62-140). */
FN_BEGIN mako_fcr_load_current
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* cfg */
    mov     x21, x2                     /* cp_opt */
    mov     x22, x3                     /* out */
    stp     xzr, xzr, [x22, #L2FC_UNSAFE_WALKED]
    stp     xzr, xzr, [x22, #L2FC_USED_SAFE_CP]
    /* 1. Finalized head (fallback to genesis if absent; binary search if pruned w/o cp) */
    ldr     x23, [x19, #IMEL_FIN_IDX]
    cmp     x23, #MAKO_IMEL_CAP
    b.hs    .Lflc_fin_gen
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    mov     x3, #1                      /* is_fin */
    add     x4, x22, #L2FC_FINALIZED
    add     x5, x22, #L2FC_USED_FIN_CP
    bl      SYM(mako_fcr_hydrate_or_cp)
    cbz     x0, .Lflc_safe
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lflc_ret
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_imel_slot_ptr)
    ldr     x1, [x0, #L2BINFO_NUMBER]
    mov     x0, x19
    add     x2, x22, #L2FC_FINALIZED
    bl      SYM(mako_fcr_find_earliest_unpruned)
    cbnz    x0, .Lflc_ret
    b       .Lflc_safe
.Lflc_fin_gen:
    add     x0, x22, #L2FC_FINALIZED
    mov     x1, x20
    bl      SYM(mako_l2binfo_from_genesis)
.Lflc_safe:
    /* 2. Safe head (fallback to finalized if absent or pruned without checkpoint) */
    ldr     x23, [x19, #IMEL_SAFE_IDX]
    cmp     x23, #MAKO_IMEL_CAP
    b.hs    .Lflc_safe_fb
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    mov     x3, #0                      /* is_fin = 0 (safe) */
    add     x4, x22, #L2FC_SAFE
    add     x5, x22, #L2FC_USED_SAFE_CP
    bl      SYM(mako_fcr_hydrate_or_cp)
    cbz     x0, .Lflc_unsafe
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lflc_ret
.Lflc_safe_fb:
    add     x0, x22, #L2FC_SAFE
    add     x1, x22, #L2FC_FINALIZED
    bl      SYM(mako_l2binfo_copy128)
.Lflc_unsafe:
    /* 3. Unsafe head (latest must exist and be unpruned) */
    mov     x0, x19
    mov     x1, #MAKO_BLK_TAG_LATEST
    mov     x2, #0
    mov     x3, x22
    bl      SYM(mako_engq_l2_block_info)
.Lflc_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_fcr_load_current

/* u64 mako_fcr_sat_5x(u64 w) -> saturating_mul(w, 5).
 * Branchless exact 64-bit saturating multiply by 5 (zero mul, 0ms Z3 QF_BV). */
FN_BEGIN mako_fcr_sat_5x
    adds    x1, x0, x0                  /* 2*w */
    csinv   x1, x1, xzr, cc
    adds    x1, x1, x1                  /* 4*w */
    csinv   x1, x1, xzr, cc
    adds    x0, x1, x0                  /* 5*w */
    csinv   x0, x0, xzr, cc
    ret
FN_END mako_fcr_sat_5x

/* i64 mako_fcr_walk_unsafe(const MakoInMemEngine *el, MakoL1Cache *l1c,
 *                          u64 l1_head_num, const RollupConfig *cfg,
 *                          MakoL2FcState *fc) -> MAKO_OK or MAKO_FCR_ERR_*.
 * Walks unsafe head backwards until its L1 origin is plausible on canonical L1. */
FN_BEGIN mako_fcr_walk_unsafe
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80..160]: 80B BlockInfo scratch for L1 lookup */
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* l1c */
    mov     x21, x2                     /* l1_head_num */
    mov     x22, x4                     /* fc */
    ldr     x23, [x22, #(L2FC_UNSAFE + L2BINFO_L1_NUMBER)]
    ldr     x0, [x3, #RCFG_SEQ_WINDOW_SIZE]
    bl      SYM(mako_fcr_sat_5x)
    mov     x24, x0                     /* max_reorg_depth = sat_mul(seq_win, 5) */
    mov     x25, #0                     /* walked */
.Lfwu_loop:
    /* 1. If unsafe.num <= finalized.num && unsafe.hash != finalized.hash -> MismatchFin */
    ldr     x8, [x22, #(L2FC_UNSAFE + L2BINFO_NUMBER)]
    ldr     x9, [x22, #(L2FC_FINALIZED + L2BINFO_NUMBER)]
    cmp     x8, x9
    b.hi    .Lfwu_chk_depth
    mov     x0, x22
    add     x1, x22, #L2FC_FINALIZED
    bl      SYM(mako_hash32_eq)
    cbz     x0, .Lfwu_mismatch_fin
.Lfwu_chk_depth:
    /* 2. TooDeepReorg: origin.num.saturating_add(max_reorg) < prev_unsafe_origin */
    ldr     x26, [x22, #(L2FC_UNSAFE + L2BINFO_L1_NUMBER)]
    adds    x10, x26, x24
    csinv   x10, x10, xzr, cc
    cmp     x10, x23
    b.lo    .Lfwu_too_deep
    /* 3. Plausibility check against canonical L1 cache / visible l1_head_num */
    mov     x0, x20
    mov     x1, x26
    add     x2, sp, #80
    bl      SYM(mako_l1cache_get_by_num)
    tbnz    x0, #63, .Lfwu_l1_missing
    add     x0, sp, #80
    add     x1, x22, #(L2FC_UNSAFE + L2BINFO_L1_HASH)
    bl      SYM(mako_hash32_eq)
    cbnz    x0, .Lfwu_ok
    b       .Lfwu_step_back
.Lfwu_l1_missing:
    cmp     x26, x21                    /* origin.num > l1_head_num => plausible */
    b.hi    .Lfwu_ok
.Lfwu_step_back:
    ldr     x8, [x22, #(L2FC_UNSAFE + L2BINFO_NUMBER)]
    ldr     x9, [x22, #(L2FC_FINALIZED + L2BINFO_NUMBER)]
    cmp     x8, x9
    b.ls    .Lfwu_fin_noncanon
    cmp     x25, #MAKO_IMEL_CAP
    b.hs    .Lfwu_nf
    mov     x0, x19
    add     x1, x22, #(L2FC_UNSAFE + L2BINFO_PARENT_HASH)
    bl      SYM(mako_imel_find_by_hash)
    tbnz    x0, #63, .Lfwu_nf
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbnz    x8, #1, .Lfwu_nf
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_l2binfo_copy128)
    add     x25, x25, #1
    b       .Lfwu_loop
.Lfwu_ok:
    str     x25, [x22, #L2FC_UNSAFE_WALKED]
    mov     x0, #MAKO_OK
    b       .Lfwu_ret
.Lfwu_mismatch_fin:
    mov     x0, #MAKO_FCR_ERR_MISMATCH_FIN
    b       .Lfwu_ret
.Lfwu_too_deep:
    mov     x0, #MAKO_FCR_ERR_TOO_DEEP
    b       .Lfwu_ret
.Lfwu_fin_noncanon:
    mov     x0, #MAKO_FCR_ERR_FIN_NONCANON
    b       .Lfwu_ret
.Lfwu_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfwu_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_fcr_walk_unsafe

/* u64 mako_fcr_safe_stop_pred(const L2BlockInfo *cur, u64 cutoff,
 *                             const MakoL2FcState *fc, const RollupConfig *cfg)
 *   -> 1 iff cur is a valid safe stop point, else 0. */
FN_BEGIN mako_fcr_safe_stop_pred
    ldr     x8, [x0, #L2BINFO_L1_NUMBER]
    cmp     x8, x1
    b.lo    .Lfsp_yes                   /* cur.l1_origin.num < sat_sub(unsafe.l1, seq_win) */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* cur */
    mov     x20, x2                     /* fc */
    mov     x21, x3                     /* cfg */
    add     x1, x20, #L2FC_SAFE
    bl      SYM(mako_hash32_eq)
    cbnz    x0, .Lfsp_ret_yes
    mov     x0, x19
    add     x1, x20, #L2FC_FINALIZED
    bl      SYM(mako_hash32_eq)
    cbnz    x0, .Lfsp_ret_yes
    mov     x0, x19
    add     x1, x21, #RCFG_GENESIS_L2_HASH
    bl      SYM(mako_hash32_eq)
    b       .Lfsp_ret
.Lfsp_ret_yes:
    mov     x0, #1
.Lfsp_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lfsp_yes:
    mov     x0, #1
    ret
FN_END mako_fcr_safe_stop_pred

/* i64 mako_fcr_walk_safe(const MakoInMemEngine *el, const RollupConfig *cfg,
 *                        MakoL2FcState *fc) -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Walks safe_cursor backwards from fc.unsafe until behind seq window / safe / fin / genesis. */
FN_BEGIN mako_fcr_walk_safe
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..192]: 128B L2BlockInfo safe_cursor */
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* cfg */
    mov     x21, x2                     /* fc */
    ldr     x8, [x21, #(L2FC_UNSAFE + L2BINFO_L1_NUMBER)]
    ldr     x9, [x20, #RCFG_SEQ_WINDOW_SIZE]
    subs    x22, x8, x9
    csel    x22, x22, xzr, hs           /* cutoff = sat_sub(unsafe.l1, seq_win) */
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_l2binfo_copy128)
    mov     x23, #0                     /* walked */
.Lfws_loop:
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_fcr_safe_stop_pred)
    cbnz    x0, .Lfws_found
    cmp     x23, #MAKO_IMEL_CAP
    b.hs    .Lfws_nf
    /* Shortcut if parent_hash matches labeled safe or finalized */
    add     x0, sp, #(64 + L2BINFO_PARENT_HASH)
    add     x1, x21, #L2FC_SAFE
    bl      SYM(mako_hash32_eq)
    cbnz    x0, .Lfws_use_safe
    add     x0, sp, #(64 + L2BINFO_PARENT_HASH)
    add     x1, x21, #L2FC_FINALIZED
    bl      SYM(mako_hash32_eq)
    cbnz    x0, .Lfws_use_fin
    mov     x0, x19
    add     x1, sp, #(64 + L2BINFO_PARENT_HASH)
    bl      SYM(mako_imel_find_by_hash)
    tbnz    x0, #63, .Lfws_nf
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_imel_slot_ptr)
    ldr     x8, [x0, #IMBLK_FLAGS]
    tbnz    x8, #1, .Lfws_nf
    mov     x1, x0
    b       .Lfws_copy_next
.Lfws_use_safe:
    add     x1, x21, #L2FC_SAFE
    b       .Lfws_copy_next
.Lfws_use_fin:
    add     x1, x21, #L2FC_FINALIZED
.Lfws_copy_next:
    add     x0, sp, #64
    bl      SYM(mako_l2binfo_copy128)
    add     x23, x23, #1
    b       .Lfws_loop
.Lfws_found:
    add     x0, x21, #L2FC_SAFE
    add     x1, sp, #64
    bl      SYM(mako_l2binfo_copy128)
    str     x23, [x21, #L2FC_SAFE_WALKED]
    mov     x0, #MAKO_OK
    b       .Lfws_ret
.Lfws_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfws_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_fcr_walk_safe

/* i64 mako_fcr_find_starting_fc(const MakoInMemEngine *el, MakoL1Cache *l1c,
 *                               u64 l1_head_num, const RollupConfig *cfg,
 *                               const MakoFcCheckpoint *cp_opt, MakoL2FcState *out,
 *                               EngineDriver *eng_opt) -> MAKO_OK or error.
 * End-to-end find_starting_forkchoice + optional atomic reconciliation into EngineDriver. */
FN_BEGIN mako_fcr_find_starting_fc
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                     /* el */
    mov     x20, x1                     /* l1c */
    mov     x21, x2                     /* l1_head_num */
    mov     x22, x3                     /* cfg */
    mov     x23, x5                     /* out */
    mov     x24, x6                     /* eng_opt */
    mov     x1, x22
    mov     x2, x4                      /* cp_opt */
    mov     x3, x23
    bl      SYM(mako_fcr_load_current)
    cbnz    x0, .Lffsc_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_fcr_walk_unsafe)
    cbnz    x0, .Lffsc_ret
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_fcr_walk_safe)
    cbnz    x0, .Lffsc_ret
    cbz     x24, .Lffsc_ret
    /* Reconcile EngineDriver heads: unsafe=out.unsafe, local_safe=safe=out.safe, fin=out.fin */
    mov     x0, x24
    mov     x1, x23
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x24, #ENG_LOCAL_SAFE_HEAD
    add     x1, x23, #L2FC_SAFE
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x24, #ENG_SAFE_HEAD
    add     x1, x23, #L2FC_SAFE
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x24, #ENG_FINALIZED_HEAD
    add     x1, x23, #L2FC_FINALIZED
    bl      SYM(mako_l2binfo_copy128)
    mov     x8, #1
    str     x8, [x24, #ENG_EL_SYNC_DONE]
    str     xzr, [x24, #ENG_NEED_RESET]
    mov     x0, #MAKO_OK
.Lffsc_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_fcr_find_starting_fc
