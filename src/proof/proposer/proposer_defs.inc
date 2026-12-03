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

#endif /* MAKO_PROOF_PROPOSER_DEFS_INC */
