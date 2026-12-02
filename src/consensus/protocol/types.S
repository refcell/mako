/* OP Stack / Base consensus protocol types: BlockInfo, L2BlockInfo, Epoch,
 * SystemConfig, and RollupConfig in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_binfo_is_parent_of(const BlockInfo *parent, const BlockInfo *child) -> 0 or 1.
 * Returns 1 iff parent.number != UINT64_MAX && parent.number + 1 == child.number
 * && parent.hash == child.parent_hash. */
FN_BEGIN mako_binfo_is_parent_of
    ldr     x2, [x0, #BINFO_NUMBER]
    cmn     x2, #1
    b.eq    .Lbinfo_not_parent
    add     x2, x2, #1
    ldr     x3, [x1, #BINFO_NUMBER]
    cmp     x2, x3
    b.ne    .Lbinfo_not_parent
    ldp     x2, x3, [x0, #BINFO_HASH]
    ldp     x4, x5, [x1, #BINFO_PARENT_HASH]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #(BINFO_HASH + 16)]
    ldp     x4, x5, [x1, #(BINFO_PARENT_HASH + 16)]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
.Lbinfo_not_parent:
    mov     x0, #0
    ret
FN_END mako_binfo_is_parent_of

/* u64 mako_binfo_to_epoch(Epoch *dst, const BlockInfo *src) -> 0.
 * Extracts { hash, number } from BlockInfo into Epoch. */
FN_BEGIN mako_binfo_to_epoch
    ldp     x2, x3, [x1, #BINFO_HASH]
    ldp     x4, x5, [x1, #(BINFO_HASH + 16)]
    ldr     x6, [x1, #BINFO_NUMBER]
    stp     x2, x3, [x0, #EPOCH_HASH]
    stp     x4, x5, [x0, #(EPOCH_HASH + 16)]
    str     x6, [x0, #EPOCH_NUMBER]
    mov     x0, #MAKO_OK
    ret
FN_END mako_binfo_to_epoch

/* u64 mako_l2binfo_from_genesis(L2BlockInfo *dst, const RollupConfig *cfg) -> 0.
 * Builds canonical L2 genesis L2BlockInfo (parent_hash = 0, seq_num = 0). */
FN_BEGIN mako_l2binfo_from_genesis
    ldp     x2, x3, [x1, #RCFG_GENESIS_L2_HASH]
    ldp     x4, x5, [x1, #(RCFG_GENESIS_L2_HASH + 16)]
    stp     x2, x3, [x0, #L2BINFO_HASH]
    stp     x4, x5, [x0, #(L2BINFO_HASH + 16)]
    stp     xzr, xzr, [x0, #L2BINFO_PARENT_HASH]
    stp     xzr, xzr, [x0, #(L2BINFO_PARENT_HASH + 16)]
    ldp     x2, x3, [x1, #RCFG_GENESIS_L2_NUM]
    stp     x2, x3, [x0, #L2BINFO_NUMBER]
    ldp     x2, x3, [x1, #RCFG_GENESIS_L1_HASH]
    ldp     x4, x5, [x1, #(RCFG_GENESIS_L1_HASH + 16)]
    ldr     x6, [x1, #RCFG_GENESIS_L1_NUM]
    stp     x2, x3, [x0, #L2BINFO_L1_HASH]
    stp     x4, x5, [x0, #(L2BINFO_L1_HASH + 16)]
    stp     x6, xzr, [x0, #L2BINFO_L1_NUMBER]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l2binfo_from_genesis

/* u64 mako_fork_ts_reached(u64 fork_ts, u64 ts) -> 1 iff fork_ts != -1 && ts >= fork_ts. */
FN_BEGIN mako_fork_ts_reached
    cmn     x0, #1
    cset    x2, ne
    cmp     x1, x0
    cset    x3, hs
    and     x0, x2, x3
    ret
FN_END mako_fork_ts_reached

/* u64 mako_rollup_fork_active(const RollupConfig *cfg, u64 fork_id, u64 ts) -> 0 or 1.
 * OP Stack cascading fork schedule: Bedrock (0) always active; Regolith..Jovian (1..9)
 * cascade forward; Denim (10) is standalone; >10 returns 0. */
FN_BEGIN mako_rollup_fork_active
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x1, .Lfork_yes
    cmp     x1, #MAKO_FORK_DENIM
    b.hi    .Lfork_no
    b.eq    .Lfork_denim
    add     x19, x0, #RCFG_REGOLITH_TIME
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
    mov     x23, #0
.Lfork_loop:
    ldr     x0, [x19, x22, lsl #3]
    mov     x1, x21
    bl      SYM(mako_fork_ts_reached)
    add     x24, x22, #1
    cmp     x20, x24
    cset    x1, ls
    and     x0, x0, x1
    orr     x23, x23, x0
    add     x22, x22, #1
    cmp     x22, #9
    b.lo    .Lfork_loop
    mov     x0, x23
    b       .Lfork_done
.Lfork_denim:
    ldr     x0, [x0, #RCFG_DENIM_TIME]
    mov     x1, x2
    bl      SYM(mako_fork_ts_reached)
    b       .Lfork_done
.Lfork_yes:
    mov     x0, #1
    b       .Lfork_done
.Lfork_no:
    mov     x0, #0
.Lfork_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rollup_fork_active

/* u64 mako_rollup_max_seq_drift(const RollupConfig *cfg, u64 ts) -> drift seconds.
 * Denim: 21600, Fjord: 1800, otherwise cfg->max_sequencer_drift. */
FN_BEGIN mako_rollup_max_seq_drift
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Ldrift_denim
    mov     x0, x19
    mov     x1, #MAKO_FORK_FJORD
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Ldrift_fjord
    ldr     x0, [x19, #RCFG_MAX_SEQ_DRIFT]
    b       .Ldrift_done
.Ldrift_denim:
    movz    x0, #MAKO_DENIM_MAX_SEQ_DRIFT
    b       .Ldrift_done
.Ldrift_fjord:
    movz    x0, #MAKO_FJORD_MAX_SEQ_DRIFT
.Ldrift_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rollup_max_seq_drift

/* u64 mako_rollup_channel_timeout(const RollupConfig *cfg, u64 ts) -> L1 blocks.
 * Granite+: cfg->granite_channel_timeout, otherwise cfg->channel_timeout. */
FN_BEGIN mako_rollup_channel_timeout
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x2, x1
    mov     x1, #MAKO_FORK_GRANITE
    bl      SYM(mako_rollup_fork_active)
    ldr     x1, [x19, #RCFG_CHANNEL_TIMEOUT]
    ldr     x2, [x19, #RCFG_GRANITE_TIMEOUT]
    cmp     x0, #0
    csel    x0, x2, x1, ne
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rollup_channel_timeout

/* u64 mako_rollup_max_rlp_bytes(const RollupConfig *cfg, u64 ts) -> max bytes per channel.
 * Fjord+: 100_000_000 (0x05F5E100), Bedrock: 10_000_000 (0x00989680). */
FN_BEGIN mako_rollup_max_rlp_bytes
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x1, #MAKO_FORK_FJORD
    bl      SYM(mako_rollup_fork_active)
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16
    movz    x2, #0xe100
    movk    x2, #0x05f5, lsl #16
    cmp     x0, #0
    csel    x0, x2, x1, ne
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rollup_max_rlp_bytes

/* i64 mako_syscfg_check_ecotone_scalar(const u8 scalar[32]) -> MAKO_OK or MAKO_ERR_INVALID.
 * v0 requires scalar[1..28] == 0; v1 requires scalar[1..24] == 0; else invalid. */
FN_BEGIN mako_syscfg_check_ecotone_scalar
    ldr     x1, [x0, #0]
    and     x5, x1, #0xff
    lsr     x1, x1, #8
    ldp     x2, x3, [x0, #8]
    orr     x1, x1, x2
    orr     x1, x1, x3
    cbz     x5, .Lscalar_v0
    cmp     x5, #1
    b.ne    .Lscalar_err
    cbnz    x1, .Lscalar_err
    mov     x0, #MAKO_OK
    ret
.Lscalar_v0:
    ldr     w4, [x0, #24]
    orr     x1, x1, x4
    cbnz    x1, .Lscalar_err
    mov     x0, #MAKO_OK
    ret
.Lscalar_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_syscfg_check_ecotone_scalar

/* u64 mako_syscfg_eip1559_params(const SystemConfig *sc, const RollupConfig *cfg,
 *                                u64 parent_ts, u64 next_ts, u8 out_b64[8]) -> 0 or 1.
 * Returns 0 if Holocene inactive at next_ts. Returns 1 and writes B64::ZERO on first
 * Holocene block, or be32(denom)||be32(elastic) on subsequent Holocene blocks. */
FN_BEGIN mako_syscfg_eip1559_params
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x4
    mov     x0, x20
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x3
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Leip1559_none
    mov     x0, x20
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x21
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Leip1559_first
    ldr     w1, [x19, #SYSCFG_FLAGS]
    tst     w1, #SYSCFG_FLAG_EIP1559
    b.eq    .Leip1559_first
    ldr     w2, [x19, #SYSCFG_EIP1559_DENOM]
    ldr     w3, [x19, #SYSCFG_EIP1559_ELASTIC]
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    lsr     x3, x3, #32
    str     w2, [x22, #0]
    str     w3, [x22, #4]
    mov     x0, #1
    b       .Leip1559_done
.Leip1559_first:
    str     xzr, [x22, #0]
    mov     x0, #1
    b       .Leip1559_done
.Leip1559_none:
    mov     x0, #0
.Leip1559_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_syscfg_eip1559_params
