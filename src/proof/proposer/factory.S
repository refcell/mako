/* OP Stack DisputeGameFactory, AnchorStateRegistry, and DelayedWETH ABI codecs &
 * preflight/maturity validators (base-proof-contracts parity, pure leaf AArch64). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text
.p2align 2

/* u64 mako_dgf_encode_game_at_index(u8 out[36], u64 index) -> 36.
 * Encodes IDisputeGameFactory.gameAtIndex(uint256): 0xbb8aa1fc || 0x00*24 || be64(index). */
FN_BEGIN mako_dgf_encode_game_at_index
    /* 0xbb8aa1fc in little-endian memory bytes [bb, 8a, a1, fc] = 0xfca18abb. */
    movz    w2, #0x8abb
    movk    w2, #0xfca1, lsl #16
    rev     x3, x1
    str     w2, [x0, #0]
    str     xzr, [x0, #4]
    str     xzr, [x0, #12]
    str     xzr, [x0, #20]
    str     x3, [x0, #28]
    mov     x0, #36
    ret
FN_END mako_dgf_encode_game_at_index

/* i64 mako_dgf_decode_game_at_index(const u8 raw[96], u64 raw_len, MakoGameAtIndex *out).
 * Decodes ABI (uint32 gameType, uint64 timestamp, address proxy), rejecting dirty padding. */
FN_BEGIN mako_dgf_decode_game_at_index
    cmp     x1, #96
    b.ne    .Ldgf_bad
    /* Hoist all input loads before any stores to out. */
    ldr     x4, [x0, #0]
    ldr     x5, [x0, #8]
    ldr     x6, [x0, #16]
    ldr     w7, [x0, #24]
    orr     x4, x4, x5
    orr     x6, x6, x7
    orr     x4, x4, x6
    ldr     x5, [x0, #32]
    ldr     x6, [x0, #40]
    ldr     x7, [x0, #48]
    orr     x4, x4, x5
    orr     x6, x6, x7
    orr     x4, x4, x6
    ldr     x5, [x0, #64]
    ldr     w6, [x0, #72]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Ldgf_bad
    ldr     w8, [x0, #28]
    rev     x8, x8
    lsr     x8, x8, #32                 /* game_type (be32 -> u64) */
    ldr     x9, [x0, #56]
    rev     x9, x9                      /* timestamp (be64 -> u64) */
    ldr     x10, [x0, #76]              /* proxy[0..7] */
    ldr     x11, [x0, #84]              /* proxy[8..15] */
    ldr     w12, [x0, #92]              /* proxy[16..19] */
    str     x8, [x2, #DGF_GAME_TYPE]
    str     x9, [x2, #DGF_GAME_TIMESTAMP]
    str     x10, [x2, #DGF_GAME_PROXY]
    str     x11, [x2, #DGF_GAME_PROXY + 8]
    str     w12, [x2, #DGF_GAME_PROXY + 16]
    str     wzr, [x2, #36]
    str     xzr, [x2, #DGF_GAME_L2_BLOCK]
    str     xzr, [x2, #DGF_GAME_FLAGS]
    str     xzr, [x2, #DGF_GAME_BOND]
    mov     x0, #MAKO_OK
    ret
.Ldgf_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_dgf_decode_game_at_index

/* u64 mako_dgf_is_already_exists_err(const u8 *revert_data, u64 len) -> 0|1.
 * Matches GameAlreadyExists(bytes32) revert selector 0x014f6fe5 with 32B uuid payload. */
FN_BEGIN mako_dgf_is_already_exists_err
    cmp     x1, #36
    b.lo    .Ldae_no
    ldr     w2, [x0, #0]
    /* Bytes [01, 4f, 6f, e5] in LE u32 = 0xe56f4f01. */
    movz    w3, #0x4f01
    movk    w3, #0xe56f, lsl #16
    cmp     w2, w3
    cset    x0, eq
    ret
.Ldae_no:
    mov     x0, #0
    ret
FN_END mako_dgf_is_already_exists_err

/* u64 mako_anchor_encode_set_state(u8 out[36], const u8 game_addr[20]) -> 36.
 * Encodes IAnchorStateRegistry.setAnchorState(address): 0x17cf21a9 || 0x00*12 || addr[20]. */
FN_BEGIN mako_anchor_encode_set_state
    ldr     x2, [x1, #0]
    ldr     x3, [x1, #8]
    ldr     w4, [x1, #16]
    /* Bytes [17, cf, 21, a9] in LE u32 = 0xa921cf17. */
    movz    w5, #0xcf17
    movk    w5, #0xa921, lsl #16
    str     w5, [x0, #0]
    str     xzr, [x0, #4]
    str     wzr, [x0, #12]
    str     x2, [x0, #16]
    str     x3, [x0, #24]
    str     w4, [x0, #32]
    mov     x0, #36
    ret
FN_END mako_anchor_encode_set_state

/* i64 mako_anchor_decode_root(const u8 raw[64], u64 raw_len, MakoAnchorState *out).
 * Decodes ABI (bytes32 root, uint256 l2SequenceNumber), rejecting l2SequenceNumber >= 2^64. */
FN_BEGIN mako_anchor_decode_root
    cmp     x1, #64
    b.ne    .Ladr_bad
    ldr     x4, [x0, #32]
    ldr     x5, [x0, #40]
    ldr     x6, [x0, #48]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Ladr_bad
    ldp     x7, x8, [x0, #0]
    ldp     x9, x10, [x0, #16]
    ldr     x11, [x0, #56]
    rev     x11, x11
    stp     x7, x8, [x2, #ANCHOR_ROOT]
    stp     x9, x10, [x2, #ANCHOR_ROOT + 16]
    str     x11, [x2, #ANCHOR_L2_BLOCK]
    str     xzr, [x2, #ANCHOR_GAME_ADDR]
    str     xzr, [x2, #ANCHOR_GAME_ADDR + 8]
    str     xzr, [x2, #ANCHOR_GAME_ADDR + 16]
    mov     x0, #MAKO_OK
    ret
.Ladr_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_anchor_decode_root

/* u64 mako_anchor_eval_preflight(u64 flags, u64 anchor_l2_block, u64 game_l2_block) -> action.
 * Evaluates AnchorStateRegistry setAnchorState() eligibility per base-proof-contracts:
 *  - blacklisted | retired -> ANCHOR_ACT_PERM_INELIGIBLE (1)
 *  - paused                -> ANCHOR_ACT_RETRY_PAUSED (2)
 *  - respected & finalized & defender_wins & game_l2_block > anchor_l2_block -> ELIGIBLE (0)
 *  - otherwise             -> ANCHOR_ACT_STALE_OR_UNREADY (3). */
FN_BEGIN mako_anchor_eval_preflight
    tst     x0, #(ANCHOR_FLG_BLACKLISTED | ANCHOR_FLG_RETIRED)
    b.ne    .Laep_perm
    tst     x0, #ANCHOR_FLG_PAUSED
    b.ne    .Laep_paused
    mov     x4, #(ANCHOR_FLG_RESPECTED | ANCHOR_FLG_FINALIZED | ANCHOR_FLG_DEFENDER_WINS)
    and     x3, x0, x4
    cmp     x3, x4
    b.ne    .Laep_stale
    cmp     x2, x1
    b.ls    .Laep_stale
    mov     x0, #ANCHOR_ACT_ELIGIBLE
    ret
.Laep_perm:
    mov     x0, #ANCHOR_ACT_PERM_INELIGIBLE
    ret
.Laep_paused:
    mov     x0, #ANCHOR_ACT_RETRY_PAUSED
    ret
.Laep_stale:
    mov     x0, #ANCHOR_ACT_STALE_OR_UNREADY
    ret
FN_END mako_anchor_eval_preflight

/* u64 mako_dweth_encode_withdrawals(u8 out[68], const u8 owner[20], const u8 guy[20]) -> 68.
 * Encodes IDelayedWETH.withdrawals(owner,guy): 0xcd47bde1 || pad12 || owner || pad12 || guy. */
FN_BEGIN mako_dweth_encode_withdrawals
    ldr     x3, [x1, #0]
    ldr     x4, [x1, #8]
    ldr     w5, [x1, #16]
    ldr     x6, [x2, #0]
    ldr     x7, [x2, #8]
    ldr     w8, [x2, #16]
    /* Bytes [cd, 47, bd, e1] in LE u32 = 0xe1bd47cd. */
    movz    w9, #0x47cd
    movk    w9, #0xe1bd, lsl #16
    str     w9, [x0, #0]
    str     xzr, [x0, #4]
    str     wzr, [x0, #12]
    str     x3, [x0, #16]
    str     x4, [x0, #24]
    str     w5, [x0, #32]
    str     xzr, [x0, #36]
    str     wzr, [x0, #44]
    str     x6, [x0, #48]
    str     x7, [x0, #56]
    str     w8, [x0, #64]
    mov     x0, #68
    ret
FN_END mako_dweth_encode_withdrawals

/* u64 mako_dweth_can_withdraw(u64 amount_wei, u64 unlock_ts, u64 delay_secs, u64 now_ts) -> 0|1.
 * Overflow-safe DelayedWETH check: amount > 0 && unlock_ts > 0 && now >= unlock + delay. */
FN_BEGIN mako_dweth_can_withdraw
    cbz     x0, .Ldw_no
    cbz     x1, .Ldw_no
    adds    x4, x1, x2
    b.cs    .Ldw_no
    cmp     x3, x4
    cset    x0, hs
    ret
.Ldw_no:
    mov     x0, #0
    ret
FN_END mako_dweth_can_withdraw
