/* OP Stack Consensus Engine driver state machine in pure AArch64 assembly.
 * Tracks unsafe/local_safe/safe/finalized L2 heads, enforces finalized <= safe <= local_safe
 * <= unsafe on every transition, orchestrates FCU/newPayload/getPayload, and handles L1 reorgs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_l2binfo_copy128(L2BlockInfo *dst, const L2BlockInfo *src) -> 0.
 * Zero-spill, load-all-then-store-all 128-byte copy (alias-safe, 16 caller-saved regs). */
FN_BEGIN mako_l2binfo_copy128
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    ldp     x10, x11, [x1, #64]
    ldp     x12, x13, [x1, #80]
    ldp     x14, x15, [x1, #96]
    ldp     x16, x17, [x1, #112]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    stp     x10, x11, [x0, #64]
    stp     x12, x13, [x0, #80]
    stp     x14, x15, [x0, #96]
    stp     x16, x17, [x0, #112]
    mov     x0, #0
    ret
FN_END mako_l2binfo_copy128

/* u64 mako_engine_init(EngineDriver *eng, const RollupConfig *cfg) -> 0.
 * Initializes all four heads to L2 genesis (establishing finalized == safe == unsafe). */
FN_BEGIN mako_engine_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_l2binfo_from_genesis)
    add     x0, x19, #ENG_LOCAL_SAFE_HEAD
    mov     x1, x19
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #ENG_SAFE_HEAD
    mov     x1, x19
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #ENG_FINALIZED_HEAD
    mov     x1, x19
    bl      SYM(mako_l2binfo_copy128)
    mov     x2, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    add     x3, x2, #ENG_PAYLOAD_ID
    stp     xzr, xzr, [x3, #0]
    stp     xzr, xzr, [x3, #16]
    stp     xzr, xzr, [x3, #32]
    mov     x0, #MAKO_OK
    ret
FN_END mako_engine_init

/* u64 mako_engine_fcu_state(ForkchoiceState *out, const EngineDriver *eng) -> 0.
 * Zero-spill load-hoisted extraction of { unsafe.hash, safe.hash, finalized.hash }. */
FN_BEGIN mako_engine_fcu_state
    ldp     x2, x3, [x1, #(ENG_UNSAFE_HEAD + L2BINFO_HASH)]
    ldp     x4, x5, [x1, #(ENG_UNSAFE_HEAD + L2BINFO_HASH + 16)]
    ldp     x6, x7, [x1, #(ENG_SAFE_HEAD + L2BINFO_HASH)]
    ldp     x8, x9, [x1, #(ENG_SAFE_HEAD + L2BINFO_HASH + 16)]
    ldp     x10, x11, [x1, #(ENG_FINALIZED_HEAD + L2BINFO_HASH)]
    ldp     x12, x13, [x1, #(ENG_FINALIZED_HEAD + L2BINFO_HASH + 16)]
    stp     x2, x3, [x0, #FCU_HEAD_HASH]
    stp     x4, x5, [x0, #(FCU_HEAD_HASH + 16)]
    stp     x6, x7, [x0, #FCU_SAFE_HASH]
    stp     x8, x9, [x0, #(FCU_SAFE_HASH + 16)]
    stp     x10, x11, [x0, #FCU_FINALIZED_HASH]
    stp     x12, x13, [x0, #(FCU_FINALIZED_HASH + 16)]
    mov     x0, #0
    ret
FN_END mako_engine_fcu_state

/* u64 mako_engine_fcu_version(const RollupConfig *cfg, u64 ts) -> 2 (Bedrock..Delta) or 3. */
FN_BEGIN mako_engine_fcu_version
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x1, #MAKO_FORK_ECOTONE
    bl      SYM(mako_rollup_fork_active)
    add     x0, x0, #2
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_engine_fcu_version

/* u64 mako_engine_new_payload_version(const RollupConfig *cfg, u64 ts) -> 2, 3, or 4. */
FN_BEGIN mako_engine_new_payload_version
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lnpv_v4
    mov     x0, x19
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    add     x0, x0, #2
    b       .Lnpv_done
.Lnpv_v4:
    mov     x0, #4
.Lnpv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_engine_new_payload_version

/* i64 mako_engine_promote_unsafe(EngineDriver *eng, const L2BlockInfo *new_unsafe).
 * Advances unsafe head by +1 with parent_hash check; preserves head monotonicity. */
FN_BEGIN mako_engine_promote_unsafe
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_binfo_is_parent_of)
    cbz     x0, .Lepu_invalid
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
    mov     x0, #MAKO_OK
    b       .Lepu_ret
.Lepu_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lepu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_engine_promote_unsafe

/* i64 mako_engine_promote_safe(EngineDriver *eng, const L2BlockInfo *new_safe).
 * Monotonically promotes safe head (rejecting < safe or < finalized); also advances local_safe
 * and unsafe heads if needed to strictly preserve finalized <= safe <= local_safe <= unsafe. */
FN_BEGIN mako_engine_promote_safe
    ldr     x2, [x1, #L2BINFO_NUMBER]
    ldr     x3, [x0, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x2, x3
    b.lo    .Leps_invalid
    ldr     x4, [x0, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x2, x4
    b.lo    .Leps_invalid
    ldr     x5, [x0, #(ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x6, [x0, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x5
    mov     x23, x6
    add     x0, x19, #ENG_SAFE_HEAD
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
    cmp     x21, x22
    b.ls    .Leps_chk_unsafe
    add     x0, x19, #ENG_LOCAL_SAFE_HEAD
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
.Leps_chk_unsafe:
    cmp     x21, x23
    b.ls    .Leps_ok
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
.Leps_ok:
    mov     x0, #MAKO_OK
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Leps_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_engine_promote_safe

/* i64 mako_engine_promote_finalized(EngineDriver *eng, const L2BlockInfo *new_fin).
 * Monotonically promotes finalized head within [finalized.number, safe.number]. */
FN_BEGIN mako_engine_promote_finalized
    ldr     x2, [x1, #L2BINFO_NUMBER]
    ldr     x3, [x0, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x2, x3
    b.lo    .Lepf_invalid
    ldr     x4, [x0, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x2, x4
    b.hi    .Lepf_invalid
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #ENG_FINALIZED_HEAD
    bl      SYM(mako_l2binfo_copy128)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Lepf_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_engine_promote_finalized

/* i64 mako_engine_reorg_reset(EngineDriver *eng, const L2BlockInfo *safe_anchor,
 *                             const L2BlockInfo *fin_anchor).
 * L1 reorg recovery: requires fin_anchor >= current finalized and fin_anchor <= safe_anchor.
 * Resets unsafe/local_safe/safe to safe_anchor, finalized to fin_anchor, phase to IDLE. */
FN_BEGIN mako_engine_reorg_reset
    ldr     x3, [x2, #L2BINFO_NUMBER]   /* fin_anchor.num */
    ldr     x4, [x1, #L2BINFO_NUMBER]   /* safe_anchor.num */
    ldr     x5, [x0, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x3, x5
    b.lo    .Lerr_invalid               /* never revert finalized! */
    cmp     x3, x4
    b.hi    .Lerr_invalid               /* fin must be <= safe! */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #ENG_LOCAL_SAFE_HEAD
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #ENG_SAFE_HEAD
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #ENG_FINALIZED_HEAD
    mov     x1, x21
    bl      SYM(mako_l2binfo_copy128)
    mov     x3, x19
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    add     x4, x3, #ENG_PAYLOAD_ID
    stp     xzr, xzr, [x4, #0]          /* payload_id = 0, phase = IDLE */
    str     xzr, [x4, #24]              /* need_reset = 0 */
    mov     x0, #MAKO_OK
    ret
.Lerr_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_engine_reorg_reset

/* i64 mako_engine_begin_build(EngineDriver *eng, u64 payload_id, u64 fcu_status, u64 is_safe).
 * Zero-spill leaf handling engine_forkchoiceUpdated response to start payload building. */
FN_BEGIN mako_engine_begin_build
    add     x4, x0, #ENG_PAYLOAD_ID
    ldr     x5, [x4, #8]                /* phase */
    cbnz    x5, .Lebb_invalid
    ldr     x6, [x4, #24]               /* need_reset */
    cbnz    x6, .Lebb_invalid
    cmp     x2, #MAKO_ENG_STATUS_SYNCING
    b.eq    .Lebb_syncing
    cmp     x2, #MAKO_ENG_STATUS_VALID
    b.ne    .Lebb_bad_fcu
    cbz     x1, .Lebb_invalid
    mov     x7, #MAKO_ENG_BUILDING
    stp     x1, x7, [x4, #0]            /* payload_id, phase = BUILDING */
    mov     x8, #1
    str     x8, [x4, #16]               /* el_sync_done = 1 */
    str     x3, [x4, #32]               /* build_is_safe */
    mov     x0, #MAKO_OK
    ret
.Lebb_syncing:
    str     xzr, [x4, #16]              /* el_sync_done = 0 */
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lebb_bad_fcu:
    mov     x7, #MAKO_ENG_RESETTING
    mov     x8, #1
    str     x7, [x4, #8]                /* phase = RESETTING */
    str     x8, [x4, #24]               /* need_reset = 1 */
.Lebb_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_engine_begin_build

/* i64 mako_engine_finish_payload(EngineDriver *eng, u64 np_status, const L2BlockInfo *blk).
 * Completes getPayload + newPayload + FCU commit while strictly preserving head monotonicity. */
FN_BEGIN mako_engine_finish_payload
    add     x3, x0, #ENG_PAYLOAD_ID
    ldr     x4, [x3, #8]
    cmp     x4, #MAKO_ENG_BUILDING
    b.ne    .Lefp_invalid
    stp     xzr, xzr, [x3, #0]          /* clear payload_id, return to IDLE */
    cmp     x1, #MAKO_ENG_STATUS_SYNCING
    b.eq    .Lefp_syncing
    cmp     x1, #MAKO_ENG_STATUS_VALID
    b.ne    .Lefp_invalid
    ldr     x5, [x3, #32]               /* build_is_safe */
    mov     x1, x2
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbnz    x5, .Lefp_safe
    bl      SYM(mako_engine_promote_unsafe)
    b       .Lefp_done
.Lefp_safe:
    bl      SYM(mako_engine_promote_safe)
.Lefp_done:
    ldp     x29, x30, [sp], #16
    ret
.Lefp_syncing:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lefp_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_engine_finish_payload
