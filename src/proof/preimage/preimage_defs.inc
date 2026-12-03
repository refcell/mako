/* OP Stack Preimage Oracle key types and local boot identifiers. */
#ifndef MAKO_PROOF_PREIMAGE_DEFS_INC
#define MAKO_PROOF_PREIMAGE_DEFS_INC

/* PreimageKeyType byte values (specs.base.org / Kona). */
#define PREIMAGE_KEY_LOCAL          1
#define PREIMAGE_KEY_KECCAK256      2
#define PREIMAGE_KEY_GLOBAL_GENERIC 3
#define PREIMAGE_KEY_SHA256         4
#define PREIMAGE_KEY_BLOB           5
#define PREIMAGE_KEY_PRECOMPILE     6
#define PREIMAGE_KEY_SIZE           32

/* OP Stack Local BootInfo preimage identifiers. */
#define LOCAL_IDENT_L1_HEAD         1
#define LOCAL_IDENT_L2_OUTPUT_ROOT  2
#define LOCAL_IDENT_L2_CLAIM        3
#define LOCAL_IDENT_L2_CLAIM_BLOCK  4
#define LOCAL_IDENT_L2_CHAIN_ID     5
#define LOCAL_IDENT_L2_ROLLUP_CFG   6
#define LOCAL_IDENT_L1_CONFIG       7
#define LOCAL_IDENT_PROPOSER        8
#define LOCAL_IDENT_INTERM_INTERVAL 9
#define LOCAL_IDENT_L1_HEAD_NUM     10
#define LOCAL_IDENT_L2_SCHED_BLOCK  11

/* MakoCachingOracle (64 bytes): bounded preimage cache + hint writer wrapper. */
#define CORA_SIZE       64
#define CORA_ORACLE_VT  0
#define CORA_HINT_VT    8
#define CORA_STORE      16
#define CORA_HITS       24
#define CORA_MISSES     32
#define CORA_EVICTIONS  40
#define CORA_HINTS_SENT 48

#endif /* MAKO_PROOF_PREIMAGE_DEFS_INC */
