/* Canonical constants and struct layouts for Base Execution Layer chainspec & fees. */
#ifndef MAKO_EXEC_CHAINSPEC_INC
#define MAKO_EXEC_CHAINSPEC_INC

/* Base chain IDs. */
#define MAKO_CHAIN_BASE_MAINNET  8453
#define MAKO_CHAIN_BASE_SEPOLIA  84532
#define MAKO_CHAIN_BASE_DEVNET   84538453

/* Base EIP-1559 default parameters (base-ref crates/common/chains/src/config.rs). */
#define MAKO_MAINNET_ELASTICITY     6
#define MAKO_SEPOLIA_ELASTICITY     10
#define MAKO_DEVNET_ELASTICITY      6
#define MAKO_BEDROCK_DENOMINATOR    50
#define MAKO_CANYON_DENOMINATOR     250

/* Base Canyon activation timestamps. */
#define MAKO_MAINNET_CANYON_TS      1704992401
#define MAKO_SEPOLIA_CANYON_TS      1699981200

/* Fork identifiers for base-fee & L1-fee schedules (monotonically ordered). */
#define MAKO_FORK_BEDROCK   0
#define MAKO_FORK_REGOLITH  1
#define MAKO_FORK_CANYON    2
#define MAKO_FORK_ECOTONE   3
#define MAKO_FORK_FJORD     4
#define MAKO_FORK_HOLOCENE  5
#define MAKO_FORK_ISTHMUS   6
#define MAKO_FORK_JOVIAN    7

/* Base fee fork schedule modes for mako_chainspec_next_base_fee. */
#define MAKO_BF_MODE_BEDROCK   0
#define MAKO_BF_MODE_CANYON    1
#define MAKO_BF_MODE_HOLOCENE  2
#define MAKO_BF_MODE_JOVIAN    3

/* Holocene / Jovian header extra_data wire format constants. */
#define MAKO_HOLOCENE_EXTRA_LEN  9
#define MAKO_HOLOCENE_VERSION    0
#define MAKO_JOVIAN_EXTRA_LEN    17
#define MAKO_JOVIAN_VERSION      1

/* MakoBaseFeeCtx (56 bytes, flat POD, 8-byte aligned). */
#define BF_CTX_CHAIN_ID          0
#define BF_CTX_MODE              8
#define BF_CTX_TIMESTAMP         16
#define BF_CTX_GAS_USED          24
#define BF_CTX_GAS_LIMIT         32
#define BF_CTX_BASE_FEE          40
#define BF_CTX_BLOB_GAS_USED     48
#define BF_CTX_SIZE              56

/* Decoded Jovian extra_data output struct (24 bytes). */
#define JOVIAN_OUT_ELASTICITY    0
#define JOVIAN_OUT_DENOM         8
#define JOVIAN_OUT_MIN_BASE_FEE  16
#define JOVIAN_OUT_SIZE          24

#endif /* MAKO_EXEC_CHAINSPEC_INC */
