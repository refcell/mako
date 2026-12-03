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

/* OP Stack L1 & Operator fee constants (base-ref crates/common/{l1-fees,flz}). */
#define MAKO_TX_TYPE_DEPOSIT        0x7E
#define MAKO_ZERO_BYTE_GAS          4
#define MAKO_NONZERO_BYTE_GAS       16
#define MAKO_PRE_REGOLITH_SIG_GAS   1088       /* 68 * 16 */
#define MAKO_FJORD_FASTLZ_COEF      836500
#define MAKO_FJORD_INTERCEPT        42585600
#define MAKO_FJORD_MIN_TX_SCALED    100000000  /* 100 * 1_000_000 */
#define MAKO_L1_FEE_SCALE_1E6       1000000
#define MAKO_L1_FEE_SCALE_16E6      16000000
#define MAKO_L1_FEE_SCALE_1E12      1000000000000
#define MAKO_OP_FEE_SCALAR_DEC      1000000
#define MAKO_OP_FEE_JOVIAN_MUL      100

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

/* MakoVaultLedger: 5 x U256 = 160 bytes (caller + 4 OP Stack fee sinks). */
#define LEDGER_CALLER            0
#define LEDGER_COINBASE          32
#define LEDGER_BASE_FEE_VAULT    64
#define LEDGER_L1_FEE_VAULT      96
#define LEDGER_OP_FEE_VAULT      128
#define LEDGER_SIZE              160

/* MakoTxFeeReq: 104 bytes, flat POD transaction fee settlement parameters. */
#define FEEREQ_GAS_LIMIT         0
#define FEEREQ_GAS_USED          8
#define FEEREQ_BASE_FEE          16
#define FEEREQ_MAX_FEE           24
#define FEEREQ_MAX_PRIORITY      32
#define FEEREQ_IS_DEPOSIT        40
#define FEEREQ_TX_VALUE          48   /* U256 (32 bytes: 48..79) */
#define FEEREQ_L1_FEE            80
#define FEEREQ_OP_FEE_LIMIT      88
#define FEEREQ_OP_FEE_USED       96
#define FEEREQ_SIZE              104

/* MakoFeeCharge: 72 bytes, upfront charge receipt passed into vault settlement. */
#define CHARGE_EFF_TIP           0
#define CHARGE_BASE_FEE          8
#define CHARGE_GAS_LIMIT         16
#define CHARGE_L1_FEE            24
#define CHARGE_OP_FEE_LIMIT      32
#define CHARGE_UPFRONT           40   /* U256 (32 bytes: 40..71) */
#define CHARGE_SIZE              72

#endif /* MAKO_EXEC_CHAINSPEC_INC */
