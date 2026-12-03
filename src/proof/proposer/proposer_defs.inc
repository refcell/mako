/* L2 output-root proposer struct layouts and status constants. */
#ifndef MAKO_PROOF_PROPOSER_DEFS_INC
#define MAKO_PROOF_PROPOSER_DEFS_INC

/* MakoProposal (64 bytes, cache-line aligned):
 *  [0..31]  output_root[32]
 *  [32]     l2_block_number (u64)
 *  [40]     timestamp (u64)
 *  [48]     status (0=PENDING, 1=SUBMITTED, 2=FINALIZED, 3=CHALLENGED)
 *  [56]     reserved */
#define PROP_SIZE         64
#define PROP_OUTPUT_ROOT  0
#define PROP_L2_BLOCK     32
#define PROP_TIMESTAMP    40
#define PROP_STATUS       48

#define PROP_ST_PENDING    0
#define PROP_ST_SUBMITTED  1
#define PROP_ST_FINALIZED  2
#define PROP_ST_CHALLENGED 3

/* MakoGameAtIndex (64 bytes, power-of-2 stride for scanner/DST arrays):
 *  [0..7]   game_type (u64, canonical u32)
 *  [8..15]  timestamp (u64)
 *  [16..35] proxy[20]
 *  [36..39] pad0
 *  [40..47] l2_block (u64)
 *  [48..55] flags (u64 bitmask, see ANCHOR_FLG_*)
 *  [56..63] bond_wei (u64) */
#define DGF_GAME_SIZE       64
#define DGF_GAME_TYPE       0
#define DGF_GAME_TIMESTAMP  8
#define DGF_GAME_PROXY      16
#define DGF_GAME_L2_BLOCK   40
#define DGF_GAME_FLAGS      48
#define DGF_GAME_BOND       56

/* MakoAnchorState (64 bytes):
 *  [0..31]  root[32]
 *  [32..39] l2_block (u64)
 *  [40..59] anchor_game[20]
 *  [60..63] pad0 */
#define ANCHOR_SIZE         64
#define ANCHOR_ROOT         0
#define ANCHOR_L2_BLOCK     32
#define ANCHOR_GAME_ADDR    40

/* AnchorPreflight + resolution bit flags (base-proof-contracts parity). */
#define ANCHOR_FLG_BLACKLISTED   1
#define ANCHOR_FLG_RETIRED       2
#define ANCHOR_FLG_RESPECTED     4
#define ANCHOR_FLG_PAUSED        8
#define ANCHOR_FLG_FINALIZED     16
#define ANCHOR_FLG_DEFENDER_WINS 32

/* Anchor preflight action verdicts. */
#define ANCHOR_ACT_ELIGIBLE         0
#define ANCHOR_ACT_PERM_INELIGIBLE  1
#define ANCHOR_ACT_RETRY_PAUSED     2
#define ANCHOR_ACT_STALE_OR_UNREADY 3


#endif /* MAKO_PROOF_PROPOSER_DEFS_INC */
