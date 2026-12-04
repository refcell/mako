/* Canonical fixed-size struct layouts and offsets for mako (AArch64 LE). */
#ifndef MAKO_LAYOUT_INC
#define MAKO_LAYOUT_INC

/* U256: 32 bytes, 4 x u64 limbs in little-endian limb order [w0, w1, w2, w3]. */
#define U256_SIZE      32
#define U256_W0        0
#define U256_W1        8
#define U256_W2        16
#define U256_W3        24

/* U512: 64 bytes, 8 x u64 limbs in little-endian limb order. */
#define U512_SIZE      64

/* B256 (hash / word): 32 bytes, big-endian wire order. */
#define B256_SIZE      32

/* Address: 20 bytes, big-endian wire order. */
#define ADDR_SIZE      20

/* Slice { ptr: u64, len: u64 }: 16 bytes. */
#define SLICE_SIZE     16
#define SLICE_PTR      0
#define SLICE_LEN      8

/* xoshiro256** PRNG state: 32 bytes (4 x u64). */
#define PRNG_SIZE      32
#define PRNG_S0        0
#define PRNG_S1        8
#define PRNG_S2        16
#define PRNG_S3        24

/* Injected IO vtable layout (all I/O routes through this for DST). */
#define IO_VT_SIZE       64
#define IO_VT_CTX        0
#define IO_VT_CLOCK_NS   8
#define IO_VT_WRITE      16
#define IO_VT_READ       24
#define IO_VT_NET_SEND   32
#define IO_VT_NET_RECV   40
#define IO_VT_DISK_READ  48
#define IO_VT_DISK_WRITE 56

/* Base L2 native subsecond cadence (regular 200ms block builder). */
#define MAKO_L2_BLOCK_MS      200
#define MAKO_L2_SEAL_MS       150

/* Keccak-256 sponge context: 25 x u64 state (200B) + u64 pos (8B) = 208B. */
#define KECCAK_STATE_SIZE  200
#define KECCAK_RATE        136
#define KECCAK_POS_OFF     200
#define KECCAK_CTX_SIZE    208

/* SHA-256 context: 8 x u32 state (32B) + buf[64] + u64 total_len (8B) + pad = 112B. */
#define SHA256_STATE_OFF   0
#define SHA256_BUF_OFF     32
#define SHA256_LEN_OFF     96
#define SHA256_BLOCK_SIZE  64
#define SHA256_CTX_SIZE    112

/* RIPEMD-160 context: 5 x u32 state (20B) + pad(4B) + u64 len (8B) + buf[64] = 96B. */
#define RIPEMD160_STATE_OFF   0
#define RIPEMD160_LEN_OFF     24
#define RIPEMD160_BUF_OFF     32
#define RIPEMD160_BLOCK_SIZE  64
#define RIPEMD160_CTX_SIZE    96

/* secp256k1 points: Affine (X, Y = 64B) and Jacobian (X, Y, Z = 96B, Z==0 => inf). */
#define SECP_AFFINE_SIZE  64
#define SECP_JAC_X        0
#define SECP_JAC_Y        32
#define SECP_JAC_Z        64
#define SECP_JAC_SIZE     96

/* RlpHeader: 32 bytes — decoded zero-copy RLP item header. */
#define RLP_HDR_SIZE     32
#define RLP_HDR_IS_LIST  0
#define RLP_HDR_HDR_LEN  8
#define RLP_HDR_PAY_LEN  16
#define RLP_HDR_PAY_PTR  24

/* EIP-2718 + OP Stack transaction type identifiers. */
#define MAKO_TX_LEGACY           0x00
#define MAKO_TX_EIP2930          0x01
#define MAKO_TX_EIP1559          0x02
#define MAKO_TX_EIP4844          0x03
#define MAKO_TX_EIP7702          0x04
#define MAKO_TX_DEPOSIT          0x7e

/* MakoTx: 384 bytes — unified zero-copy struct for Legacy/2930/1559/4844/7702/Deposit. */
#define TX_SIZE                  384
#define TX_TYPE                  0
#define TX_FLAGS                 8
#define TX_CHAIN_ID              16
#define TX_NONCE                 24
#define TX_GAS_LIMIT             32
#define TX_MAX_FEE               40
#define TX_MAX_PRIO_FEE          48
#define TX_MAX_BLOB_FEE          56
#define TX_V                     64
#define TX_MINT_LO               72
#define TX_MINT_HI               80
#define TX_TO                    88
#define TX_FROM                  112
#define TX_SOURCE_HASH           136
#define TX_VALUE                 168
#define TX_SIG_R                 200
#define TX_SIG_S                 232
#define TX_INPUT                 264
#define TX_ACCESS_LIST           280
#define TX_BLOB_HASHES           296
#define TX_AUTH_LIST             312
#define TX_HASH                  328
#define TX_FLAGS_HAS_TO          1
#define TX_FLAGS_HAS_CHAIN_ID    2
#define TX_FLAGS_IS_SYSTEM_TX    4

/* 2048-bit Ethereum Logs Bloom filter: 256 bytes. */
#define BLOOM_SIZE               256

/* MakoLog: 176 bytes — Ethereum receipt log entry (0..4 topics). */
#define LOG_SIZE                 176
#define LOG_ADDR                 0
#define LOG_NUM_TOPICS           24
#define LOG_TOPICS               32
#define LOG_DATA                 160

/* MakoWithdrawal: 48 bytes — EIP-4895 consensus withdrawal. */
#define WITHDRAWAL_SIZE          48
#define WITHDRAWAL_INDEX         0
#define WITHDRAWAL_VAL_IDX       8
#define WITHDRAWAL_ADDR          16
#define WITHDRAWAL_AMOUNT        40

/* MakoReceipt: 320 bytes — EIP-2718 / EIP-658 / OP Stack DepositReceipt. */
#define RECEIPT_SIZE             320
#define RECEIPT_TX_TYPE          0
#define RECEIPT_FLAGS            8
#define RECEIPT_STATUS           16
#define RECEIPT_CUM_GAS          24
#define RECEIPT_DEP_NONCE        32
#define RECEIPT_DEP_VERSION      40
#define RECEIPT_LOGS             48
#define RECEIPT_BLOOM            64
#define RECEIPT_FLAG_STATUS      1
#define RECEIPT_FLAG_DEP_NONCE   2
#define RECEIPT_FLAG_DEP_VER     4

/* MakoHeader: 720 bytes — Ethereum & OP Stack (Bedrock..Jovian/Prague) block header. */
#define HDR_SIZE                 720
#define HDR_FLAGS                0
#define HDR_NUMBER               8
#define HDR_GAS_LIMIT            16
#define HDR_GAS_USED             24
#define HDR_TIMESTAMP            32
#define HDR_BASE_FEE             40
#define HDR_BLOB_GAS_USED        48
#define HDR_EXCESS_BLOB_GAS      56
#define HDR_NONCE                64
#define HDR_BENEFICIARY          72
#define HDR_EXTRA_DATA           96
#define HDR_PARENT_HASH          112
#define HDR_OMMERS_HASH          144
#define HDR_STATE_ROOT           176
#define HDR_TXS_ROOT             208
#define HDR_RECEIPTS_ROOT        240
#define HDR_MIX_HASH             272
#define HDR_DIFFICULTY           304
#define HDR_WITHDRAWALS_ROOT     336
#define HDR_BEACON_ROOT          368
#define HDR_REQUESTS_HASH        400
#define HDR_BLOOM                432
#define HDR_HASH                 688
#define HDR_FLAG_BASE_FEE        1
#define HDR_FLAG_WITHDRAWALS     2
#define HDR_FLAG_BLOB_GAS        4
#define HDR_FLAG_EXCESS_BLOB     8
#define HDR_FLAG_BEACON_ROOT     16
#define HDR_FLAG_REQUESTS_HASH   32

/* Base hardfork upgrade IDs (monotonically ordered, 14 total). */
#define MAKO_UPG_BEDROCK         0
#define MAKO_UPG_REGOLITH        1
#define MAKO_UPG_CANYON          2
#define MAKO_UPG_DELTA           3
#define MAKO_UPG_ECOTONE         4
#define MAKO_UPG_FJORD           5
#define MAKO_UPG_GRANITE         6
#define MAKO_UPG_HOLOCENE        7
#define MAKO_UPG_ISTHMUS         8
#define MAKO_UPG_JOVIAN          9
#define MAKO_UPG_AZUL            10
#define MAKO_UPG_BERYL           11
#define MAKO_UPG_COBALT          12
#define MAKO_UPG_DENIM           13
#define MAKO_UPG_COUNT           14

/* MakoChainSpec: 256 bytes — canonical Base chain config & upgrade timestamps. */
#define CSPEC_SIZE               256
#define CSPEC_CHAIN_ID           0
#define CSPEC_L1_CHAIN_ID        8
#define CSPEC_BLOCK_TIME_MS      16
#define CSPEC_SEAL_MS            24
#define CSPEC_SEQ_WINDOW         32
#define CSPEC_MAX_SEQ_DRIFT      40
#define CSPEC_CHAN_TIMEOUT       48
#define CSPEC_ELASTICITY         56
#define CSPEC_DENOM              64
#define CSPEC_DENOM_CANYON       72
#define CSPEC_GENESIS_L1_NUM     80
#define CSPEC_GENESIS_L2_TIME    88
#define CSPEC_GENESIS_GAS_LIM    96
#define CSPEC_UPGRADES           104
#define CSPEC_BATCH_INBOX        216
#define CSPEC_DEPOSIT_CONTRACT   236

/* MakoGenesisAnchor: 128 bytes — L1/L2 genesis block hashes & SystemConfig defaults. */
#define GEN_SIZE                 128
#define GEN_L1_HASH              0
#define GEN_L2_HASH              32
#define GEN_L1_NUMBER            64
#define GEN_L2_TIME              72
#define GEN_GAS_LIMIT            80
#define GEN_OVERHEAD             88
#define GEN_SCALAR               96
#define GEN_BATCHER_ADDR         104

/* MakoL1FeeParams: 80 bytes — OP Stack L1 data & operator fee parameters. */
#define L1FEE_SIZE               80
#define L1FEE_L1_BASE_FEE        0
#define L1FEE_OVERHEAD           8
#define L1FEE_BASE_SCALAR        16
#define L1FEE_BLOB_BASE_FEE      24
#define L1FEE_BLOB_SCALAR        32
#define L1FEE_OP_SCALAR          40
#define L1FEE_OP_CONSTANT        48
#define L1FEE_DA_SCALAR          56
#define L1FEE_FLAGS              64
#define L1FEE_FLAG_EMPTY_ECOTONE 1

/* MakoAccessListEntry: 48 bytes — zero-copy EIP-2930 access-list entry. */
#define AL_ENTRY_SIZE            48
#define AL_ENTRY_ADDR            0
#define AL_ENTRY_KEYS_PTR        24
#define AL_ENTRY_KEYS_LEN        32
#define AL_ENTRY_NUM_KEYS        40

/* MakoAuthTuple: 144 bytes — EIP-7702 set-code authorization tuple. */
#define AUTH_SIZE                144
#define AUTH_CHAIN_ID            0
#define AUTH_ADDR                32
#define AUTH_NONCE               56
#define AUTH_Y_PARITY            64
#define AUTH_SIG_R               72
#define AUTH_SIG_S               104

/* EIP-2930 / EIP-4844 / EIP-7702 protocol constants. */
#define MAKO_AL_ADDR_GAS         2400
#define MAKO_AL_KEY_GAS          1900
#define MAKO_BLOB_GAS_PER_BLOB   131072
#define MAKO_BLOB_KZG_VERSION    1
#define MAKO_AUTH_EMPTY_ACC_GAS  25000
#define MAKO_AUTH_BASE_GAS       12500

/* OP Stack SystemConfig ConfigUpdate decoded event (96 bytes). */
#define SYSUPD_SIZE              96
#define SYSUPD_KIND              0   /* u64: 0..7 (MAKO_SYSUPD_*) */
#define SYSUPD_FLAGS             8   /* u64: bit 0 = MAKO_SYSUPD_FLAG_IGNORED */
#define SYSUPD_VAL0              16  /* u64: gas_limit|denom|op_scalar|min_base|da_scalar */
#define SYSUPD_VAL1              24  /* u64: elasticity|op_constant */
#define SYSUPD_ADDR              32  /* u8[20]: batcher|signer (aliases overhead low 20B) */
#define SYSUPD_OVERHEAD          32  /* u8[32]: B256 BE overhead (kind=1) */
#define SYSUPD_SCALAR            64  /* u8[32]: B256 BE scalar (kind=1) */

#define MAKO_SYSUPD_BATCHER      0
#define MAKO_SYSUPD_GAS_CONFIG   1
#define MAKO_SYSUPD_GAS_LIMIT    2
#define MAKO_SYSUPD_SIGNER       3
#define MAKO_SYSUPD_EIP1559      4
#define MAKO_SYSUPD_OP_FEE       5
#define MAKO_SYSUPD_MIN_BASE_FEE 6
#define MAKO_SYSUPD_DA_FOOTPRINT 7
#define MAKO_SYSUPD_FLAG_IGNORED 1
#define MAKO_DA_FOOTPRINT_DEFAULT 400

/* OP Stack / Base L2 predeploy IDs (Predeploys::ALL order). */
#define MAKO_PREDEPLOY_COUNT               25
#define MAKO_PREDEPLOY_LEGACY_MSG_PASSER   0   /* 0x4200...0000 */
#define MAKO_PREDEPLOY_DEPLOYER_WHITELIST  1   /* 0x4200...0002 */
#define MAKO_PREDEPLOY_LEGACY_ERC20_ETH    2   /* 0xDead...0000 */
#define MAKO_PREDEPLOY_WETH9               3   /* 0x4200...0006 */
#define MAKO_PREDEPLOY_L2_XDM              4   /* 0x4200...0007 */
#define MAKO_PREDEPLOY_L2_STANDARD_BRIDGE  5   /* 0x4200...0010 */
#define MAKO_PREDEPLOY_SEQUENCER_FEE_VAULT 6   /* 0x4200...0011 */
#define MAKO_PREDEPLOY_ERC20_FACTORY       7   /* 0x4200...0012 */
#define MAKO_PREDEPLOY_L1_BLOCK_NUMBER     8   /* 0x4200...0013 */
#define MAKO_PREDEPLOY_GAS_PRICE_ORACLE    9   /* 0x4200...000f */
#define MAKO_PREDEPLOY_GOVERNANCE_TOKEN    10  /* 0x4200...0042 */
#define MAKO_PREDEPLOY_L1_BLOCK_INFO       11  /* 0x4200...0015 */
#define MAKO_PREDEPLOY_L2_TO_L1_MSG_PASSER 12  /* 0x4200...0016 */
#define MAKO_PREDEPLOY_L2_ERC721_BRIDGE    13  /* 0x4200...0014 */
#define MAKO_PREDEPLOY_ERC721_FACTORY      14  /* 0x4200...0017 */
#define MAKO_PREDEPLOY_PROXY_ADMIN         15  /* 0x4200...0018 */
#define MAKO_PREDEPLOY_BASE_FEE_VAULT      16  /* 0x4200...0019 */
#define MAKO_PREDEPLOY_L1_FEE_VAULT        17  /* 0x4200...001a */
#define MAKO_PREDEPLOY_SCHEMA_REGISTRY     18  /* 0x4200...0020 */
#define MAKO_PREDEPLOY_EAS                 19  /* 0x4200...0021 */
#define MAKO_PREDEPLOY_BEACON_BLOCK_ROOT   20  /* 0x000F...ac02 */
#define MAKO_PREDEPLOY_OPERATOR_FEE_VAULT  21  /* 0x4200...001b */
#define MAKO_PREDEPLOY_CROSS_L2_INBOX      22  /* 0x4200...0022 */
#define MAKO_PREDEPLOY_L2_TO_L2_XDM        23  /* 0x4200...0023 */
#define MAKO_PREDEPLOY_BASE_TIME           24  /* 0x4200...0030 */

/* OP Stack / Base protocol upgrade deployer IDs (0x4210...0000..0007). */
#define MAKO_DEPLOYER_COUNT                8
#define MAKO_DEPLOYER_ECOTONE_L1_BLOCK     0
#define MAKO_DEPLOYER_ECOTONE_GPO          1
#define MAKO_DEPLOYER_FJORD_GPO            2
#define MAKO_DEPLOYER_ISTHMUS_L1_BLOCK     3
#define MAKO_DEPLOYER_ISTHMUS_GPO          4
#define MAKO_DEPLOYER_ISTHMUS_OP_VAULT     5
#define MAKO_DEPLOYER_JOVIAN_L1_BLOCK      6
#define MAKO_DEPLOYER_JOVIAN_GPO           7

/* BaseTime predeploy (0x4200...0030) & Denim 200ms timestamp schedule. */
#define MAKO_BASETIME_CALLDATA_LEN         36
#define MAKO_REGOLITH_SYSTEM_TX_GAS        1000000
#define DENIM_SCHED_SIZE                   32
#define DENIM_SCHED_GENESIS_NUM            0   /* u64: genesis_block_number */
#define DENIM_SCHED_GENESIS_TS             8   /* u64: genesis_timestamp (sec) */
#define DENIM_SCHED_LEGACY_INTERVAL        16  /* u64: legacy_block_interval (sec) */
#define DENIM_SCHED_ACTIVATION_TS          24  /* u64: denim_activation_ts (sec) */

/* Base AA transaction (type 0x79, EIP-8430) gas schedule & intrinsic breakdown. */
#define MAKO_TX_BASE_AA                  0x79
#define MAKO_BTX_COLD_SLOAD              2100
#define MAKO_BTX_WARM_SLOAD              100
#define MAKO_BTX_SSTORE_SET              20000
#define MAKO_BTX_SSTORE_RESET            2900
#define MAKO_BTX_COLD_ACCOUNT            2600
#define MAKO_BTX_DATA_ZERO               4
#define MAKO_BTX_DATA_NONZERO            16
#define MAKO_BTX_FLOOR_PER_TOKEN         10
#define MAKO_BTX_AA_BASE_COST            12000
#define MAKO_BTX_NONCE_FREE_COST         13000
#define MAKO_BTX_NONCE_FIRST_USE_COST    22100
#define MAKO_BTX_NONCE_EXISTING_COST     5000
#define MAKO_BTX_DELEGATION_DEPOSIT_COST 4600
#define MAKO_BTX_VALUE_COST              6000
#define MAKO_BTX_NEW_ACCOUNT_COST        25000
#define MAKO_BTX_K1_AUTH_COST            5100
#define MAKO_EIP3860_MAX_INITCODE        49152

/* MakoBaseTxIntrinsic: 80 bytes (10 x u64) — matches base-tx::IntrinsicGas. */
#define BTX_GAS_SIZE                     80
#define BTX_GAS_BASE                     0
#define BTX_GAS_PAYLOAD                  8
#define BTX_GAS_PAYLOAD_FLOOR            16
#define BTX_GAS_FIRST_CALL               24
#define BTX_GAS_SENDER_ACCOUNT           32
#define BTX_GAS_NONCE_KEY                40
#define BTX_GAS_VALUE_TRANSFER           48
#define BTX_GAS_ACCOUNT_CHANGES          56
#define BTX_GAS_SENDER_AUTH              64
#define BTX_GAS_PAYER_AUTH               72

/* MakoBlockBody: 64 bytes — zero-copy decoded canonical RLP block body. */
#define BODY_SIZE                 64
#define BODY_TXS_PTR              0   /* const u8 *: transactions RLP list payload */
#define BODY_TXS_LEN              8   /* u64: byte length of transactions payload */
#define BODY_OMMERS_PTR           16  /* const u8 *: ommers RLP list payload */
#define BODY_OMMERS_LEN           24  /* u64: byte length of ommers payload */
#define BODY_WITHDRAWALS_PTR      32  /* const u8 *: withdrawals RLP list payload */
#define BODY_WITHDRAWALS_LEN      40  /* u64: byte length of withdrawals payload */
#define BODY_FLAGS                48  /* u64: bit 0 = BODY_FLAG_HAS_WITHDRAWALS */
#define BODY_TX_COUNT             56  /* u64: validated transaction item count */
#define BODY_FLAG_HAS_WITHDRAWALS 1

/* MakoChainContracts: 128 bytes — L1/L2 contract address book per Base chain. */
#define CBOOK_SIZE                     128
#define CBOOK_FLAGS                    0   /* u64: bit i = slot i populated (i=0..5) */
#define CBOOK_BATCH_INBOX              8   /* u8[20]: L1 batch inbox */
#define CBOOK_DEPOSIT_CONTRACT         28  /* u8[20]: L1 OptimismPortal */
#define CBOOK_SYSTEM_CONFIG            48  /* u8[20]: L1 SystemConfig proxy */
#define CBOOK_PROTOCOL_VERSIONS        68  /* u8[20]: L1 ProtocolVersions */
#define CBOOK_UNSAFE_SIGNER            88  /* u8[20]: P2P unsafe block signer */
#define CBOOK_BERYL_ADMIN              108 /* u8[20]: Beryl/Cobalt activation admin */

/* Address kind indices for mako_contracts_get_addr (0..5). */
#define MAKO_ADDR_BATCH_INBOX          0
#define MAKO_ADDR_DEPOSIT_CONTRACT     1
#define MAKO_ADDR_SYSTEM_CONFIG        2
#define MAKO_ADDR_PROTOCOL_VERSIONS    3
#define MAKO_ADDR_UNSAFE_SIGNER        4
#define MAKO_ADDR_BERYL_ADMIN          5
#define MAKO_ADDR_KIND_COUNT           6

/* Rollup consensus limit constants (base/base RollupConfig). */
#define MAKO_ROLLUP_DRIFT_FJORD        1800
#define MAKO_ROLLUP_DRIFT_DENIM        21600
#define MAKO_ROLLUP_TIMEOUT_GRANITE    50
#define MAKO_ROLLUP_MAX_RLP_BEDROCK    10000000
#define MAKO_ROLLUP_MAX_RLP_FJORD      100000000
#define MAKO_ROLLUP_BANK_BEDROCK       100000000
#define MAKO_ROLLUP_BANK_FJORD         1000000000

/* BaseFeature protocol feature registry count (IDs 0..60 across Bedrock..Denim). */
#define MAKO_FEAT_MONOTONIC_TS         0
#define MAKO_FEAT_DEPOSIT_GAS          1
#define MAKO_FEAT_WITHDRAWALS          6
#define MAKO_FEAT_SPAN_BATCHES         10
#define MAKO_FEAT_BLOB_L1_FEES         11
#define MAKO_FEAT_FASTLZ_L1_FEES       19
#define MAKO_FEAT_SHORT_CHAN_TIMEOUT   27
#define MAKO_FEAT_DYN_BASE_FEE         29
#define MAKO_FEAT_OPERATOR_FEE         33
#define MAKO_FEAT_EIP7702              35
#define MAKO_FEAT_EMPTY_REQUESTS_HASH  38
#define MAKO_FEAT_SCALED_OP_FEE        43
#define MAKO_FEAT_DA_FOOTPRINT         44
#define MAKO_FEAT_REPRICED_P256        50
#define MAKO_FEAT_TOKEN_PRECOMPILES    53
#define MAKO_FEAT_NONCE_MGR_PRECOMPILE 56
#define MAKO_FEAT_SUBSECOND_BLOCKS     57
#define MAKO_FEAT_EXT_SEQ_DRIFT        58
#define MAKO_FEAT_SINGULAR_BATCH_ONLY  60
#define MAKO_FEAT_COUNT                61

/* MakoBlobParams: 48 bytes (6 x u64) — EIP-4844/7691/7840/7892/7918 schedule. */
#define BPARAMS_SIZE                   48
#define BPARAMS_TARGET_BLOBS           0   /* u64: target_blob_count */
#define BPARAMS_MAX_BLOBS              8   /* u64: max_blob_count */
#define BPARAMS_UPDATE_FRACTION        16  /* u64: base_fee_update_fraction (nonzero) */
#define BPARAMS_MIN_BLOB_FEE           24  /* u64: min_blob_fee (1 wei) */
#define BPARAMS_MAX_BLOBS_PER_TX       32  /* u64: max_blobs_per_tx */
#define BPARAMS_BLOB_BASE_COST         40  /* u64: EIP-7918 reserve gas (0 or 8192) */

#define MAKO_BLOB_SCHED_CANCUN         0
#define MAKO_BLOB_SCHED_PRAGUE         1
#define MAKO_BLOB_SCHED_OSAKA          2
#define MAKO_BLOB_SCHED_BPO1           3
#define MAKO_BLOB_SCHED_BPO2           4
#define MAKO_BLOB_SCHED_COUNT          5
#define MAKO_EIP7918_BLOB_BASE_COST    8192

/* EIP-7702 delegation indicator & EIP-8430 BaseTx (0x79) signing/window constants. */
#define MAKO_DELEG_INDICATOR_SIZE      23  /* 0xef 0x01 0x00 || target[20] */
#define MAKO_BTX_DOMAIN_SENDER         0   /* [0x79, 0x00] */
#define MAKO_BTX_DOMAIN_PAYER          1   /* [0x79, 0x01] */
#define MAKO_BTX_DOMAIN_REPLAY_ID      2   /* [0x79, 0x02] */
#define MAKO_BTX_ACCT_CHG_DELEGATION   1   /* rlp([0x01, target20]) = 23B */
#define MAKO_BTX_K1_SIG_LEN            65  /* r(32) || s(32) || v(1) */
#define MAKO_BTX_NAMED_K1_LEN          85  /* address(1)(20) || 65B sig */
#define MAKO_BTX_MAX_CALL_PHASES       1024
#define MAKO_BTX_MAX_ACCT_CHANGES      1
#define MAKO_BTX_NONCE_FREE_WINDOW_MS  20000

/* MakoBaseTxWindow: 64 bytes for EIP-8430 validity-window checks. */
#define BTXWIN_SIZE                    64
#define BTXWIN_NONCE_KEY               0   /* U256 (32B): U256::MAX = nonce-free */
#define BTXWIN_NONCE_SEQ               32  /* u64 */
#define BTXWIN_VALID_AFTER             40  /* u64 (raw seconds or ms) */
#define BTXWIN_VALID_BEFORE            48  /* u64 (raw seconds or ms) */
#define BTXWIN_FLAGS                   56  /* u64 */

/* MakoBaseTxTimestampStatus return codes (0 = valid, 1..5 = rejection). */
#define MAKO_BTX_TS_OK                 0
#define MAKO_BTX_TS_NONCE_FREE_MALFORMED 1
#define MAKO_BTX_TS_NOT_YET_VALID      2
#define MAKO_BTX_TS_NONCE_FREE_EXPIRED 3
#define MAKO_BTX_TS_NONCE_FREE_TOO_FAR 4
#define MAKO_BTX_TS_EXPIRED            5

/* Payer mode selector for mako_btx_validate_auth. */
#define MAKO_BTX_PAYER_NONE            0
#define MAKO_BTX_PAYER_OPEN            1
#define MAKO_BTX_PAYER_NAMED           2

/* Ethereum L1 chain IDs, hardfork indices, and MakoEthL1Config (96B). */
#define MAKO_ETH_L1_MAINNET_ID         1
#define MAKO_ETH_L1_SEPOLIA_ID         11155111
#define MAKO_ETH_L1_HOLESKY_ID         17000
#define MAKO_ETH_L1_HOODI_ID           560048
#define MAKO_ETH_L1_DEVNET_ID          1337
#define MAKO_ETH_L1_COUNT              5

#define MAKO_ETH_FORK_SHANGHAI         0
#define MAKO_ETH_FORK_CANCUN           1
#define MAKO_ETH_FORK_PRAGUE           2
#define MAKO_ETH_FORK_OSAKA            3
#define MAKO_ETH_FORK_BPO1             4
#define MAKO_ETH_FORK_BPO2             5
#define MAKO_ETH_FORK_COUNT            6

#define ETHL1_SIZE                     96
#define ETHL1_CHAIN_ID                 0   /* u64 */
#define ETHL1_MERGE_NETSPLIT_BLK       8   /* u64 (0 = none) */
#define ETHL1_FORK_TIMES               16  /* u64[6]: Shanghai..BPO2 (48B) */
#define ETHL1_FLAGS                    64  /* bit0=dao, bit1=ethash, bit2=deposit */
#define ETHL1_DEPOSIT_CONTRACT         72  /* Address (20B) + 4B pad */
#define MAKO_ETH_L1_FLAG_DAO           1
#define MAKO_ETH_L1_FLAG_ETHASH        2
#define MAKO_ETH_L1_FLAG_DEPOSIT       4

/* MakoBaseTxCall: 72 bytes (BaseTx 0x79 Call: rlp([to, value, data])). */
#define BTXCALL_SIZE                   72
#define BTXCALL_TO                     0   /* Address (20B) + 4B pad */
#define BTXCALL_VALUE                  24  /* U256 (32B) */
#define BTXCALL_DATA                   56  /* Slice (ptr:8, len:8) */

/* MakoBaseTxReceipt: 320 bytes (0x79 || rlp([status, cum_gas, bloom, logs, committed_phases])). */
#define BTXRCPT_SIZE                   320
#define BTXRCPT_STATUS                 0   /* u64 (0 or 1) */
#define BTXRCPT_CUM_GAS                8   /* u64 */
#define BTXRCPT_COMMITTED_PHASES       16  /* u64 */
#define BTXRCPT_FLAGS                  24  /* u64 (reserved = 0) */
#define BTXRCPT_LOGS                   32  /* Slice (16B: pre-encoded logs RLP payload) */
#define BTXRCPT_BLOOM                  48  /* u8[256] (256B -> 304) + 16B pad = 320 */

/* TxBaseReceipt committed_phases validation codes & per-phase status bytes. */
#define MAKO_BTX_PHASES_OK             0
#define MAKO_BTX_PHASES_EXCEEDS        1
#define MAKO_BTX_PHASES_STATUS_MISMATCH 2
#define MAKO_BTX_PHASE_REVERTED        0x00
#define MAKO_BTX_PHASE_COMMITTED       0x01

/* EIP-7685 / EIP-6110 / EIP-7002 / EIP-7251 execution layer requests constants. */
#define MAKO_REQ_TYPE_DEPOSIT          0x00
#define MAKO_REQ_TYPE_WITHDRAWAL       0x01
#define MAKO_REQ_TYPE_CONSOLIDATION    0x02
#define MAKO_REQ_DEPOSIT_ITEM_SIZE     192  /* 48+32+8+96+8 */
#define MAKO_REQ_WITHDRAWAL_ITEM_SIZE  76   /* 20+48+8 */
#define MAKO_REQ_CONSOL_ITEM_SIZE      116  /* 20+48+48 */
#define MAKO_REQ_MAX_DEPOSITS          8192
#define MAKO_REQ_MAX_WITHDRAWALS       16
#define MAKO_REQ_MAX_CONSOLIDATIONS    2
#define MAKO_REQ_SYSADDR_CALLER        0    /* 0xffff...fffe */
#define MAKO_REQ_SYSADDR_WITHDRAWAL    1    /* EIP-7002 predeploy */
#define MAKO_REQ_SYSADDR_CONSOLIDATION 2    /* EIP-7251 predeploy */

/* Canonical Ethereum ECDSA signature (EIP-2 / EIP-155 / EIP-2098): 72 bytes. */
#define SIG_R                          0    /* U256 (32B, LE limbs) */
#define SIG_S                          32   /* U256 (32B, LE limbs) */
#define SIG_Y_PARITY                   64   /* u64 (0 or 1) */
#define SIG_SIZE                       72

/* Base FeeConfig (24 bytes): EIP-1559 elasticity & pre/post-Canyon denominators. */
#define FEECFG_ELASTICITY              0    /* u64 (Base default: 6) */
#define FEECFG_DENOM                   8    /* u64 (Base pre-Canyon: 50) */
#define FEECFG_DENOM_CANYON            16   /* u64 (Base post-Canyon: 250) */
#define FEECFG_SIZE                    24

/* Genesis SystemConfig state (160 bytes, matches base_common_genesis::SystemConfig). */
#define GSYSCFG_OVERHEAD               0    /* u8[32]: B256 BE fee overhead */
#define GSYSCFG_SCALAR                 32   /* u8[32]: B256 BE fee scalar */
#define GSYSCFG_BATCHER_ADDR           64   /* u8[20]: L1 batcher address */
#define GSYSCFG_FLAGS                  84   /* u32: presence bitmask (MAKO_GSYSCFG_HAS_*) */
#define GSYSCFG_GAS_LIMIT              88   /* u64: L2 block gas limit */
#define GSYSCFG_EIP1559_DENOM          96   /* u32: Holocene EIP-1559 denominator */
#define GSYSCFG_EIP1559_ELASTIC        100  /* u32: Holocene EIP-1559 elasticity */
#define GSYSCFG_OP_FEE_SCALAR          104  /* u32: Isthmus operator fee scalar */
#define GSYSCFG_DA_FOOTPRINT           108  /* u16: Jovian DA footprint gas scalar */
#define GSYSCFG_OP_FEE_CONST           112  /* u64: Isthmus operator fee constant */
#define GSYSCFG_MIN_BASE_FEE           120  /* u64: Jovian min base fee */
#define GSYSCFG_BASE_FEE_SCALAR        128  /* u64: optional base fee scalar */
#define GSYSCFG_BLOB_FEE_SCALAR        136  /* u64: optional blob base fee scalar */
#define GSYSCFG_SIZE                   160

#define MAKO_GSYSCFG_HAS_EIP1559       1
#define MAKO_GSYSCFG_HAS_OP_FEE        2
#define MAKO_GSYSCFG_HAS_MIN_BASE_FEE  4
#define MAKO_GSYSCFG_HAS_DA_FOOTPRINT  8
#define MAKO_GSYSCFG_HAS_BASE_SCALAR   16
#define MAKO_GSYSCFG_HAS_BLOB_SCALAR   32

/* MakoBaseTx: 288 bytes — zero-copy BaseTx (0x79) signed envelope.
 * account_changes and calls Slices point to their RLP list payload bytes;
 * metadata, sender_auth, payer_auth, and metered_payload are raw byte Slices. */
#define BTX_SIZE                       288
#define BTX_CHAIN_ID                   0    /* u64 */
#define BTX_NONCE_SEQ                  8    /* u64 */
#define BTX_VALID_AFTER                16   /* u64 (raw seconds or ms) */
#define BTX_VALID_BEFORE               24   /* u64 (raw seconds or ms) */
#define BTX_GAS_LIMIT                  32   /* u64 */
#define BTX_HAS_SENDER                 40   /* u64: 0=EOA (None), 1=Named (Some) */
#define BTX_PAYER_MODE                 48   /* u64: 0=NONE, 1=OPEN, 2=NAMED */
#define BTX_NONCE_KEY                  56   /* U256 (32B: 56..87) */
#define BTX_MAX_PRIO_LO                88   /* u64: u128 lo */
#define BTX_MAX_PRIO_HI                96   /* u64: u128 hi */
#define BTX_MAX_FEE_LO                 104  /* u64: u128 lo */
#define BTX_MAX_FEE_HI                 112  /* u64: u128 hi */
#define BTX_SENDER                     120  /* Address (20B) + 4B pad */
#define BTX_PAYER                      144  /* Address (20B) + 4B pad */
#define BTX_ACCT_CHANGES               168  /* Slice (16B: RLP list payload) */
#define BTX_CALLS                      184  /* Slice (16B: RLP list payload) */
#define BTX_METADATA                   200  /* Slice (16B: raw bytes) */
#define BTX_SENDER_AUTH                216  /* Slice (16B: raw bytes) */
#define BTX_PAYER_AUTH                 232  /* Slice (16B: raw bytes) */
#define BTX_METERED_PAYLOAD            248  /* Slice (16B: rlp(ac)||rlp(calls)||rlp(meta)) */
#define BTX_CALL_PHASES                264  /* u64: validated phase count (0..1024) */
#define BTX_ACCT_CHG_COUNT             272  /* u64: validated account_change count (0..1) */
#define BTX_RESERVED                   280  /* u64: 0 */

/* TxBaseStaticError status codes (0 = OK, 1..4 = rejection). */
#define MAKO_BTX_STATIC_OK             0
#define MAKO_BTX_STATIC_CHAIN_ID       1
#define MAKO_BTX_STATIC_TIP_GT_CAP     2
#define MAKO_BTX_STATIC_ZERO_GAS       3
#define MAKO_BTX_STATIC_ZERO_FEE       4

/* TxBaseStructuralError status codes (0 = OK, 1..4 = rejection). */
#define MAKO_BTX_STRUCT_OK             0
#define MAKO_BTX_STRUCT_TOO_MANY_PHASES 1
#define MAKO_BTX_STRUCT_BAD_SENDER_AUTH 2
#define MAKO_BTX_STRUCT_BAD_PAYER_AUTH  3
#define MAKO_BTX_STRUCT_BAD_ACCT_CHANGE 4

/* Transaction Bundle spec (`MakoBundleSpec`, 96 bytes). */
#define BSPEC_SIZE                     96
#define BSPEC_TXS                      0    /* Slice of MakoSlice raw EIP-2718 txs (len=count) */
#define BSPEC_REVERTING                16   /* Slice of B256 allowed-reverting hashes (len=cnt) */
#define BSPEC_DROPPING                 32   /* Slice of B256 allowed-dropping hashes (len=cnt) */
#define BSPEC_BLOCK_NUM                48   /* u64: target block number (0 = any) */
#define BSPEC_MIN_TS                   56   /* u64: inclusive min timestamp (0 = unbounded) */
#define BSPEC_MAX_TS                   64   /* u64: inclusive max timestamp (0 = unbounded) */
#define BSPEC_FLAGS                    72   /* u64: bit 0 = has_replacement_uuid */
#define BSPEC_UUID                     80   /* u8[16]: 128-bit bundle / replacement UUID */

/* Bundle eligibility status codes. */
#define MAKO_BUNDLE_ELIG_OK            0
#define MAKO_BUNDLE_ELIG_EMPTY         1
#define MAKO_BUNDLE_ELIG_BAD_WINDOW    2
#define MAKO_BUNDLE_ELIG_WRONG_BLOCK   3
#define MAKO_BUNDLE_ELIG_TOO_EARLY     4
#define MAKO_BUNDLE_ELIG_EXPIRED       5

/* Bundle per-tx failure disposition codes. */
#define MAKO_BUNDLE_ONFAIL_REJECT      0
#define MAKO_BUNDLE_ONFAIL_REVERT_OK   1
#define MAKO_BUNDLE_ONFAIL_DROP_OK     2

/* Per-transaction bundle metering item (`MakoBundleTxMeter`, 160 bytes). */
#define BTXM_SIZE                      160
#define BTXM_TX_HASH                   0    /* B256 (32B) */
#define BTXM_GAS_FEES                  32   /* U256 (32B) */
#define BTXM_COINBASE_DIFF             64   /* U256 (32B) */
#define BTXM_ETH_TO_COINBASE           96   /* U256 (32B) */
#define BTXM_GAS_USED                  128  /* u64 */
#define BTXM_EXEC_US_LO                136  /* u64: u128 lo */
#define BTXM_EXEC_US_HI                144  /* u64: u128 hi */
#define BTXM_DA_SIZE                   152  /* u64: Fjord estimated DA bytes */

/* Aggregated bundle metering response (`MakoBundleMeter`, 192 bytes). */
#define BMTR_SIZE                      192
#define BMTR_BUNDLE_HASH               0    /* B256 (32B) */
#define BMTR_BUNDLE_GAS_PRICE          32   /* U256 (32B) */
#define BMTR_TOTAL_GAS_FEES            64   /* U256 (32B) */
#define BMTR_COINBASE_DIFF             96   /* U256 (32B) */
#define BMTR_ETH_TO_COINBASE           128  /* U256 (32B) */
#define BMTR_TOTAL_GAS_USED            160  /* u64 */
#define BMTR_TOTAL_EXEC_LO             168  /* u64: u128 lo */
#define BMTR_TOTAL_EXEC_HI             176  /* u64: u128 hi */
#define BMTR_TOTAL_DA_SIZE             184  /* u64 */

/* BasePayloadAttributes (`MakoPayloadAttrs`, 160 bytes, 8-byte aligned).
 * Flags bitmask (`BPATTR_FLAGS`):
 *   bit 0: withdrawals present (Some)   bit 3: gas_limit present (Some)
 *   bit 1: beacon_root present (Some)   bit 4: eip_1559_params present (Some)
 *   bit 2: no_tx_pool == Some(true)     bit 5: min_base_fee present (Some) */
#define BPATTR_SIZE                    160
#define BPATTR_FLAGS                   0    /* u64: BPATTR_F_* bitmask */
#define BPATTR_TIMESTAMP               8    /* u64: block timestamp (seconds) */
#define BPATTR_PREV_RANDAO             16   /* B256 (32B) */
#define BPATTR_FEE_RECIPIENT           48   /* Address (20B) + 4B pad */
#define BPATTR_BEACON_ROOT             72   /* B256 (32B): parent_beacon_block_root */
#define BPATTR_TXS_PTR                 104  /* const Slice *: forced EIP-2718 txs */
#define BPATTR_TXS_COUNT               112  /* u64: forced tx count */
#define BPATTR_GAS_LIMIT               120  /* u64: optional gas_limit */
#define BPATTR_EIP1559_PARAMS          128  /* B64 (8B): be32 denom || be32 elast */
#define BPATTR_MIN_BASE_FEE            136  /* u64: optional min_base_fee (Jovian+) */
#define BPATTR_WD_RLP_PTR              144  /* const u8 *: pre-RLP withdrawals */
#define BPATTR_WD_RLP_LEN              152  /* u64: byte len (0 -> 0xc0 empty list) */

#define BPATTR_F_HAS_WITHDRAWALS       1
#define BPATTR_F_HAS_BEACON_ROOT       2
#define BPATTR_F_NO_TX_POOL            4
#define BPATTR_F_HAS_GAS_LIMIT         8
#define BPATTR_F_HAS_EIP1559           16
#define BPATTR_F_HAS_MIN_BF            32

/* Engine API / SSZ Execution Payload protocol limits (base-common-rpc-types-engine). */
#define MAKO_MAX_TXS_PER_PAYLOAD       1048576   /* 1 << 20 */
#define MAKO_MAX_WITHDRAWALS_PER_PAYLOAD 0       /* Base V2+ withdrawals must be empty */
#define MAKO_MAX_DECOMP_ENVELOPE_BYTES 10485760  /* 10 MiB */

/* Base native precompile primitives (`base_precompiles.S`, base/base precompiles). */
#define MAKO_BPREC_ACTIVATION_REGISTRY  0   /* 0x8453...0001 */
#define MAKO_BPREC_POLICY_REGISTRY      1   /* 0x8453...0002 */
#define MAKO_BPREC_B20_FACTORY          2   /* 0xB20F...0000 */
#define MAKO_BPREC_NONCE_MANAGER        3   /* 0x8130...aa01 */
#define MAKO_BPREC_TX_CONTEXT           4   /* 0x8130...aa02 */
#define MAKO_BPREC_ADDR_COUNT           5

#define MAKO_BPREC_ACT_POLICY_REGISTRY  0   /* keccak256("base.policy_registry") */
#define MAKO_BPREC_ACT_B20_STABLECOIN   1   /* keccak256("base.b20_stablecoin") */
#define MAKO_BPREC_ACT_B20_ASSET        2   /* keccak256("base.b20_asset") */
#define MAKO_BPREC_ACT_COUNT            3

#define MAKO_B20_PREFIX_BYTE            0xb2
#define MAKO_B20_VARIANT_ASSET          0
#define MAKO_B20_VARIANT_STABLECOIN     1

#define MAKO_B20_PAUSE_TRANSFER         0
#define MAKO_B20_PAUSE_MINT             1
#define MAKO_B20_PAUSE_BURN             2
#define MAKO_B20_PAUSE_SEIZE            3

#define MAKO_B20_POLICY_TRANSFER_SENDER   0
#define MAKO_B20_POLICY_TRANSFER_RECEIVER 1
#define MAKO_B20_POLICY_TRANSFER_EXECUTOR 2
#define MAKO_B20_POLICY_MINT_RECEIVER     3
#define MAKO_B20_POLICY_SEIZE_EXEMPT      4
#define MAKO_B20_POLICY_SEIZE_RECEIVER    5
#define MAKO_B20_POLICY_SCOPE_COUNT       6

#define MAKO_POL_TYPE_BLOCKLIST         0
#define MAKO_POL_TYPE_ALLOWLIST         1
#define MAKO_POL_TYPE_UNION             2
#define MAKO_POL_TYPE_INTERSECT         3
#define MAKO_POL_ALWAYS_ALLOW_ID        0
#define MAKO_POL_MAX_BATCH_ACCOUNTS     64
#define MAKO_POL_MIN_CHILDREN           2
#define MAKO_POL_MAX_CHILDREN           4
#define MAKO_BPREC_POLF_INVERTED        0x0100
#define MAKO_BPREC_POLF_WELL_FORMED     0x0200
#define MAKO_BPREC_POLF_COMPOSITE       0x0400
#define MAKO_BPREC_POLF_BUILTIN         0x0800
#define MAKO_BPREC_POLF_VALID_CHILD     0x1000

#define MAKO_BPREC_CAP_BN254_PAIR       0
#define MAKO_BPREC_CAP_BLS_G1_MSM       1
#define MAKO_BPREC_CAP_BLS_G2_MSM       2
#define MAKO_BPREC_CAP_BLS_PAIRING      3
#define MAKO_BPREC_CAP_COUNT            4


/* Base B-20 token roles, ERC-7201 namespaces, decimals & EIP-2612 Permit struct */
#define MAKO_B20_ROLE_DEFAULT_ADMIN     0
#define MAKO_B20_ROLE_MINT              1
#define MAKO_B20_ROLE_BURN              2
#define MAKO_B20_ROLE_BURN_BLOCKED      3
#define MAKO_B20_ROLE_SEIZE             4
#define MAKO_B20_ROLE_PAUSE             5
#define MAKO_B20_ROLE_UNPAUSE           6
#define MAKO_B20_ROLE_METADATA          7
#define MAKO_B20_ROLE_OPERATOR          8
#define MAKO_B20_ROLE_COUNT             9

#define MAKO_B20_NS_CORE                0
#define MAKO_B20_NS_ASSET               1
#define MAKO_B20_NS_STABLECOIN          2
#define MAKO_B20_NS_POLICY_REGISTRY     3
#define MAKO_B20_NS_ACTIVATION_REGISTRY 4
#define MAKO_B20_NS_NONCE_MANAGER       5
#define MAKO_B20_NS_COUNT               6

#define MAKO_B20_MIN_DECIMALS           6
#define MAKO_B20_MAX_DECIMALS           18
#define MAKO_B20_STABLECOIN_DECIMALS    6
#define MAKO_B20_PERMIT_RECOVER_GAS     3000

#define B20PERMIT_OWNER                 0       /* u8[20] */
#define B20PERMIT_SPENDER               20      /* u8[20] */
#define B20PERMIT_VALUE                 40      /* MakoU256 (32B LE limbs) */
#define B20PERMIT_NONCE                 72      /* MakoU256 (32B LE limbs) */
#define B20PERMIT_DEADLINE              104     /* MakoU256 (32B LE limbs) */
#define B20PERMIT_SIZE                  136

/* Base PolicyRegistry V1..V3, Precompile Versions, NonceManager, TxContext & Activation */
#define MAKO_POL_BUILTIN_COUNT          2
#define MAKO_POL_SLOT_POLICIES          0
#define MAKO_POL_SLOT_MEMBERS           1
#define MAKO_POL_SLOT_PENDING_ADMINS    2
#define MAKO_POL_SLOT_NEXT_COUNTER      3
#define MAKO_POL_SLOT_CHILDREN          4

#define MAKO_POL_CREATE_OK              0
#define MAKO_POL_CREATE_ZERO_ADMIN      1
#define MAKO_POL_CREATE_BAD_TYPE        2
#define MAKO_POL_CREATE_BAD_RANGE       3
#define MAKO_POL_CREATE_BAD_VERSION     3

#define MAKO_POL_CHILD_OK               0
#define MAKO_POL_CHILD_RANGE            1
#define MAKO_POL_CHILD_NOT_FOUND        2
#define MAKO_POL_CHILD_INVALID          3

#define MAKO_PREC_TARGET_POLICY         0
#define MAKO_PREC_TARGET_ASSET          1
#define MAKO_PREC_TARGET_STABLECOIN     2
#define MAKO_PREC_TARGET_FACTORY        3
#define MAKO_PREC_TARGET_COUNT          4

#define MAKO_NM_SLOT_NONCES             0
#define MAKO_NM_SLOT_EXPIRING_SEEN      1
#define MAKO_NM_SLOT_EXPIRING_RING      2
#define MAKO_NM_SLOT_EXPIRING_RING_PTR  3
#define MAKO_NM_REPLAY_RING_CAP         340000
#define MAKO_NM_EXPIRY_WINDOW_MS        30000

#define MAKO_NM_EXP_OK                  0
#define MAKO_NM_EXP_ZERO_HASH           1
#define MAKO_NM_EXP_BAD_WINDOW          2
#define MAKO_NM_EXP_REPLAY              3
#define MAKO_NM_EXP_RING_FULL           4

#define MAKO_TXCTX_SLOT_SENDER          0
#define MAKO_TXCTX_SLOT_PAYER           1
#define MAKO_TXCTX_SLOT_ACTOR_ID        2

#define MAKO_ACT_SLOT_FEATURES          0
#define MAKO_ACT_SLOT_ADMIN             1

/* B20CoreStorage & B20AssetExtensionStorage ERC-7201 slot offsets */
#define MAKO_B20_SLOT_NAME              0
#define MAKO_B20_SLOT_SYMBOL            1
#define MAKO_B20_SLOT_CONTRACT_URI      2
#define MAKO_B20_SLOT_TOTAL_SUPPLY      3
#define MAKO_B20_SLOT_BALANCES          4
#define MAKO_B20_SLOT_ALLOWANCES        5
#define MAKO_B20_SLOT_ROLES             6
#define MAKO_B20_SLOT_ROLE_ADMINS       7
#define MAKO_B20_SLOT_ADMIN_COUNT       8
#define MAKO_B20_SLOT_TRANSFER_POLS     9
#define MAKO_B20_SLOT_MINT_POL          10
#define MAKO_B20_SLOT_PAUSED            11
#define MAKO_B20_SLOT_SUPPLY_CAP        12
#define MAKO_B20_SLOT_NONCES            13
#define MAKO_B20_SLOT_SEIZE_POLS        14

#define MAKO_B20_ASSET_SLOT_DECIMALS    0
#define MAKO_B20_ASSET_SLOT_MULTIPLIER  1
#define MAKO_B20_ASSET_SLOT_ANN_IDS     2
#define MAKO_B20_ASSET_SLOT_EXTRA_META  3
#define MAKO_B20_ASSET_SLOT_PENDING_MUL 4

/* Precompile EVM gas schedule constants (EIP-2200/2929/3529, Yellow Paper) */
#define MAKO_B20A_GAS_KECCAK            30
#define MAKO_B20A_GAS_KECCAK_WORD       6
#define MAKO_B20A_GAS_LOG               375
#define MAKO_B20A_GAS_LOG_TOPIC         375
#define MAKO_B20A_GAS_LOG_BYTE          8
#define MAKO_B20A_GAS_CODE_DEPOSIT      200
#define MAKO_B20A_GAS_CREATE            32000
#define MAKO_B20A_GAS_WARM_READ         100
#define MAKO_B20A_GAS_COLD_ACCT_ADD     2500
#define MAKO_B20A_GAS_COLD_SLOAD_ADD    2000
#define MAKO_B20A_GAS_COLD_SLOAD        2100
#define MAKO_B20A_GAS_CALL_STIPEND      2300
#define MAKO_B20A_GAS_SSTORE_SET        20000
#define MAKO_B20A_GAS_SSTORE_RESET      2900
#define MAKO_B20A_GAS_SSTORE_CLEARS     4800

/* ERC-8056 scheduled multiplier validation status codes */
#define MAKO_B20A_SCHED_OK              0
#define MAKO_B20A_SCHED_BAD_MUL         1
#define MAKO_B20A_SCHED_IN_PAST         2
#define MAKO_B20A_SCHED_TOO_FAR         3
#define MAKO_B20A_SCHED_EXISTS          4

/* MakoAbiFpSpec (72 bytes) for streaming AbiFingerprint::compute */
#define ABIFP_SELS_PTR                  0
#define ABIFP_N_SELS                    8
#define ABIFP_EV_PTR                    16
#define ABIFP_N_EV                      24
#define ABIFP_ERR_PTR                   32
#define ABIFP_N_ERR                     40
#define ABIFP_ENUM_COUNT                48
#define ABIFP_ORDS_PTR                  56
#define ABIFP_N_ORDS                    64
#define ABIFP_SPEC_SIZE                 72
#define ABIFP_MAX_ITEMS                 1024
#define ABIFP_MAX_ORDS                  256

/* Canonical 17-entry BaseUpgrade schedule (base-ref genesis/src/chain/upgrade.rs) */
#define MAKO_SCHED_UPG_BEDROCK          0
#define MAKO_SCHED_UPG_REGOLITH         1
#define MAKO_SCHED_UPG_CANYON           2
#define MAKO_SCHED_UPG_DELTA            3
#define MAKO_SCHED_UPG_ECOTONE          4
#define MAKO_SCHED_UPG_FJORD            5
#define MAKO_SCHED_UPG_GRANITE          6
#define MAKO_SCHED_UPG_HOLOCENE         7
#define MAKO_SCHED_UPG_PECTRA_BLOB      8
#define MAKO_SCHED_UPG_ISTHMUS          9
#define MAKO_SCHED_UPG_JOVIAN           10
#define MAKO_SCHED_UPG_AZUL             11
#define MAKO_SCHED_UPG_BERYL            12
#define MAKO_SCHED_UPG_COBALT           13
#define MAKO_SCHED_UPG_DENIM            14
#define MAKO_SCHED_UPG_EVEREST          15
#define MAKO_SCHED_UPG_ZENITH           16
#define MAKO_SCHED_UPG_COUNT            17

/* MakoUpgSchedule (128 bytes = 16 x u64 timestamps for Regolith..Zenith; UINT64_MAX = None) */
#define SCHED_REGOLITH                  0
#define SCHED_CANYON                    8
#define SCHED_DELTA                     16
#define SCHED_ECOTONE                   24
#define SCHED_FJORD                     32
#define SCHED_GRANITE                   40
#define SCHED_HOLOCENE                  48
#define SCHED_PECTRA_BLOB               56
#define SCHED_ISTHMUS                   64
#define SCHED_JOVIAN                    72
#define SCHED_AZUL                      80
#define SCHED_BERYL                     88
#define SCHED_COBALT                    96
#define SCHED_DENIM                     104
#define SCHED_EVEREST                   112
#define SCHED_ZENITH                    120
#define SCHED_SIZE                      128

#define MAKO_ETH_FORK_PRE_SHANGHAI      6
#define MAKO_FORK_COND_NEVER            0
#define MAKO_FORK_COND_BLOCK            1
#define MAKO_FORK_COND_TIMESTAMP        2

/* SystemConfig UpdateDataValidator error codes (genesis/src/updates/validator.rs) */
#define MAKO_UPDVAL_OK                  0
#define MAKO_UPDVAL_BAD_LEN             1
#define MAKO_UPDVAL_PTR_DECODE          2
#define MAKO_UPDVAL_BAD_PTR             3
#define MAKO_UPDVAL_LEN_DECODE          4
#define MAKO_UPDVAL_BAD_DATA_LEN        5
#define MAKO_DENIM_GAS_SCALE            10

/* Engine API ExecutionPayload sidecar, SSZ bounds & canonical 2718 (sidecar.S) */
#define MAKO_SC_MAX_DECOMP_ENV          10485760 /* 10 * (1 << 20) */
#define MAKO_SC_MAX_TXS_PER_PAYLOAD     1048576  /* 1 << 20 */
#define MAKO_SC_MAX_WITHDRAWALS         0        /* Base: empty withdrawals list */
#define MAKO_SC_MAX_EXTRA_DATA          32       /* MAX_EXTRA_DATA_BYTES */
#define MAKO_SC_V1_FIXED                508
#define MAKO_SC_V2_FIXED                512
#define MAKO_SC_V3_FIXED                528
#define MAKO_SC_V4_FIXED                560
#define MAKO_SC_V1_PREFIX               65       /* 65B sig */
#define MAKO_SC_V2_PREFIX               65       /* 65B sig */
#define MAKO_SC_V3_PREFIX               97       /* 65B sig + 32B beacon root */
#define MAKO_SC_V4_PREFIX               97       /* 65B sig + 32B beacon root */
#define MAKO_SC_EXTRA_DATA_OFF          436
#define MAKO_SC_TXS_OFF                 504
#define MAKO_SC_WITHDRAWALS_OFF         508

/* MakoPayloadSidecar (72 bytes) */
#define MAKO_SC_SIDECAR_NONE            0
#define MAKO_SC_SIDECAR_V3              1
#define MAKO_SC_SIDECAR_V4              2
#define SC_KIND                         0        /* u64: 0=None, 1=V3, 2=V4 */
#define SC_BEACON_ROOT                  8        /* 32B: parent_beacon_block_root */
#define SC_REQUESTS_HASH                40       /* 32B: requests_hash */
#define SC_SIZE                         72

/* MakoPayloadSidecar Base validation status codes */
#define MAKO_SC_VALID_OK                0
#define MAKO_SC_VALID_BAD_VERSION       1
#define MAKO_SC_VALID_NONEMPTY_BLOBS    2
#define MAKO_SC_VALID_NONEMPTY_REQS     3
#define MAKO_SC_VALID_KIND_MISMATCH     4
#define MAKO_SC_VALID_BAD_REQ_HASH      5

/* MakoPayloadReady (40 bytes) */
#define PREADY_ID                       0        /* u64: PayloadId */
#define PREADY_PARENT                   8        /* 32B: parent_hash */
#define PREADY_SIZE                     40

/* MakoSszEnvView (48 bytes) */
#define SSZENV_FIXED_LEN                0        /* u64 */
#define SSZENV_EXTRA_OFF                8        /* u64 */
#define SSZENV_EXTRA_LEN                16       /* u64 */
#define SSZENV_TXS_OFF                  24       /* u64 */
#define SSZENV_TXS_LEN                  32       /* u64 */
#define SSZENV_TX_COUNT                 40       /* u64 */
#define SSZENV_SIZE                     48

/* ============================================================================
 * Base Precompile ABI Dispatch, Selectors, Errors & Event Topics (precompile_abi.S)
 * ============================================================================ */

#define MAKO_PABI_CALLDATA_WORD_GAS     6        /* G_SHA3WORD (Nonce / Activation) */
#define MAKO_PABI_OUTPUT_WORD_GAS       3        /* W_copy (TransactionContext) */

/* IActivationRegistry function selector IDs */
#define MAKO_PABI_ACT_IS_ACTIVATED      0        /* isActivated(bytes32) */
#define MAKO_PABI_ACT_CHECK_ACTIVATED   1        /* checkActivated(bytes32) */
#define MAKO_PABI_ACT_ADMIN             2        /* admin() */
#define MAKO_PABI_ACT_SET_ADMIN         3        /* setAdmin(address) */
#define MAKO_PABI_ACT_ACTIVATE          4        /* activate(bytes32) */
#define MAKO_PABI_ACT_DEACTIVATE        5        /* deactivate(bytes32) */

/* ITransactionContext function selector IDs */
#define MAKO_PABI_TXCTX_SENDER          0        /* getTransactionSender() */
#define MAKO_PABI_TXCTX_PAYER           1        /* getTransactionPayer() */
#define MAKO_PABI_TXCTX_SENDER_ACTOR    2        /* getTransactionSenderActorId() */

/* INonceManager function selector IDs */
#define MAKO_PABI_NONCE_GET             0        /* getNonce(address,uint256) */

/* BasePrecompileError kinds */
#define MAKO_PABI_ERRKIND_PANIC         0
#define MAKO_PABI_ERRKIND_OUT_OF_GAS    1
#define MAKO_PABI_ERRKIND_UNKNOWN_SEL   2
#define MAKO_PABI_ERRKIND_ABI_DECODE    3
#define MAKO_PABI_ERRKIND_SLOT_OVERFLOW 4
#define MAKO_PABI_ERRKIND_STATIC_CALL   5
#define MAKO_PABI_ERRKIND_REVERT        6
#define MAKO_PABI_ERRKIND_FATAL         7

/* Precompile ABI custom & standard error IDs (mako_pabi_error_selector) */
#define MAKO_PABI_ERR_UNAUTHORIZED      0
#define MAKO_PABI_ERR_ALREADY_ACT       1
#define MAKO_PABI_ERR_NOT_ACT           2
#define MAKO_PABI_ERR_DELEGATECALL      3
#define MAKO_PABI_ERR_STATICCALL        4
#define MAKO_PABI_ERR_ADMIN_DISABLED    5
#define MAKO_PABI_ERR_ZERO_ADMIN        6
#define MAKO_PABI_ERR_NONPAYABLE        7
#define MAKO_PABI_ERR_PROTO_NONCE       8
#define MAKO_PABI_ERR_BAD_NONCE_KEY     9
#define MAKO_PABI_ERR_BAD_REPLAY_ID     10
#define MAKO_PABI_ERR_NONCE_OVF         11
#define MAKO_PABI_ERR_BAD_EXPIRY        12
#define MAKO_PABI_ERR_EXP_REPLAY        13
#define MAKO_PABI_ERR_EXP_SET_FULL      14
#define MAKO_PABI_ERR_PANIC             15
#define MAKO_PABI_ERR_STRING            16
#define MAKO_PABI_ERR_COUNT             17

/* IActivationRegistry event topic IDs (mako_pabi_event_topic) */
#define MAKO_PABI_EVT_FEATURE_ACT       0
#define MAKO_PABI_EVT_FEATURE_DEACT     1
#define MAKO_PABI_EVT_ADMIN_CHANGED     2
#define MAKO_PABI_EVT_COUNT             3

/* Precompile call guard & ActivationRegistry mutation check outcomes */
#define MAKO_PABI_GUARD_OK              0
#define MAKO_PABI_GUARD_DELEGATECALL    1
#define MAKO_PABI_GUARD_NONPAYABLE      2

#define MAKO_PABI_ACT_ERR_OK            0
#define MAKO_PABI_ACT_ERR_STATIC        1
#define MAKO_PABI_ACT_ERR_ADMIN_DISABLED 2
#define MAKO_PABI_ACT_ERR_ZERO_ADMIN    3
#define MAKO_PABI_ACT_ERR_UNAUTH        4
#define MAKO_PABI_ACT_ERR_ALREADY       5
#define MAKO_PABI_ACT_ERR_NOT_ACT       6

/* ============================================================================
 * Base Receipt Envelope, Bloomless Storage RLP & RPC Fee Metadata (receipt_env.S)
 * ============================================================================ */

#define MAKO_RENV_FLAG_STATUS           1        /* EIP-658 boolean status */
#define MAKO_RENV_FLAG_DEP_NONCE        2        /* Deposit receipt nonce present (Regolith+) */
#define MAKO_RENV_FLAG_DEP_VER          4        /* Deposit receipt version present (Canyon+) */
#define MAKO_RENV_FLAG_HAS_BLOOM        8        /* 256-byte logs_bloom populated */

/* MakoReceiptEnv (336 bytes): unified BaseReceiptEnvelope / BaseReceipt */
#define RENV_TX_TYPE                    0        /* u64: 0x00/0x01/0x02/0x04/0x79/0x7e */
#define RENV_FLAGS                      8        /* u64: MAKO_RENV_FLAG_* bitmask */
#define RENV_STATUS                     16       /* u64: 0 or 1 */
#define RENV_CUM_GAS                    24       /* u64: cumulative_gas_used */
#define RENV_DEP_NONCE                  32       /* u64: DepositReceipt.deposit_nonce */
#define RENV_DEP_VERSION                40       /* u64: DepositReceipt.deposit_receipt_version */
#define RENV_COMMITTED_PHASES           48       /* u64: TxBaseReceipt.committed_phases */
#define RENV_RESERVED                   56       /* u64: reserved (0) */
#define RENV_LOGS                       64       /* Slice (16B: pre-encoded logs RLP payload) */
#define RENV_BLOOM                      80       /* u8[256] (ends at 336) */
#define RENV_SIZE                       336

/* RPC BaseTransactionReceipt / L1BlockInfo field presence bitmask */
#define MAKO_RENV_META_L1_GAS_PRICE     1        /* l1GasPrice (non-deposit) */
#define MAKO_RENV_META_L1_GAS_USED      2        /* l1GasUsed (non-deposit) */
#define MAKO_RENV_META_L1_FEE           4        /* l1Fee (non-deposit) */
#define MAKO_RENV_META_L1_FEE_SCALAR    8        /* l1FeeScalar (pre-Ecotone only) */
#define MAKO_RENV_META_ECOTONE_FEES     16       /* l1BaseFeeScalar/l1BlobBaseFee/Scalar */
#define MAKO_RENV_META_OPERATOR_FEE     32       /* operatorFeeScalar/Const (Isthmus+ & nonzero) */
#define MAKO_RENV_META_DA_FOOTPRINT     64       /* daFootprintGasScalar & blobGasUsed (Jovian+) */
#define MAKO_RENV_META_DEP_NONCE        128      /* depositNonce (Deposit & Regolith+) */
#define MAKO_RENV_META_DEP_VER          256      /* depositReceiptVersion (Deposit & Canyon+) */
#define MAKO_RENV_META_BASE_TX_FIELDS   512      /* payer/phaseStatuses/metadata (0x79) */
#define MAKO_RENV_META_TO_IS_NULL       1024     /* BaseTx overrides receipt.to = null */

/* MakoReceiptRpcIn (96 bytes): inputs to mako_renv_compute_rpc_meta */
#define RMIN_TX_TYPE                    0        /* u64 */
#define RMIN_UPGRADE_ID                 8        /* u64 (MAKO_SCHED_UPG_*) */
#define RMIN_CUM_GAS                    16       /* u64 */
#define RMIN_PREV_CUM_GAS               24       /* u64 */
#define RMIN_MAX_FEE                    32       /* u64 (or Legacy/2930 gas_price) */
#define RMIN_MAX_PRIO                   40       /* u64 (ignored for Legacy/2930/Deposit) */
#define RMIN_BASE_FEE                   48       /* u64 */
#define RMIN_FLZ_EST_SCALED             56       /* u64 (tx_estimated_size_fjord, scaled 1e6) */
#define RMIN_OP_FEE_SCALAR              64       /* u64 */
#define RMIN_OP_FEE_CONST               72       /* u64 */
#define RMIN_DA_SCALAR                  80       /* u64 (u16 Jovian da_footprint_gas_scalar) */
#define RMIN_DEP_NONCE                  88       /* u64 */
#define RMIN_SIZE                       96

/* MakoReceiptRpcMeta (80 bytes): derived RPC receipt fields */
#define RMETA_FIELD_MASK                0        /* u64 (MAKO_RENV_META_* bitmask) */
#define RMETA_GAS_USED                  8        /* u64 (cum_gas - prev_cum_gas) */
#define RMETA_EFF_GAS_PRICE             16       /* u64 */
#define RMETA_L1_DATA_GAS               24       /* u64 (Fjord fastlz data gas if >= Fjord) */
#define RMETA_OPERATOR_FEE              32       /* u64 (Isthmus/Jovian operator fee) */
#define RMETA_DA_FOOTPRINT              40       /* u64 (Jovian blob_gas_used) */
#define RMETA_DEP_NONCE                 48       /* u64 (valid iff META_DEP_NONCE) */
#define RMETA_DEP_VERSION               56       /* u64 (1 iff META_DEP_VER, else 0) */
#define RMETA_OP_FEE_SCALAR             64       /* u64 (valid iff META_OPERATOR_FEE) */
#define RMETA_OP_FEE_CONST              72       /* u64 (valid iff META_OPERATOR_FEE) */
#define RMETA_SIZE                      80

/* ============================================================================
 * Base Observability Events: Gate, Schema, Rotation & IDs (obs_events.S)
 * ============================================================================ */

#define MAKO_OBS_DEFAULT_QUEUE_CAP      16384     /* DEFAULT_QUEUE_CAPACITY */
#define MAKO_OBS_DEFAULT_MAX_FILE_BYTES 134217728 /* 128 MiB */
#define MAKO_OBS_DEFAULT_MAX_FILES      8         /* DEFAULT_MAX_FILES */
#define MAKO_OBS_MAX_DATA_DEPTH         16        /* MAX_DATA_VALIDATION_DEPTH */
#define MAKO_OBS_MAX_ROTATE_ATTEMPTS    1000      /* MAX_ROTATED_PATH_ATTEMPTS */
#define MAKO_OBS_SCHEMA_VER_LEN         20        /* strlen("transaction-event/v1") */
#define MAKO_OBS_EVENT_ID_HEX_LEN       66        /* "0x" + 64 lowercase hex */

/* TransactionEventProducer (4 variants) */
#define MAKO_OBS_PROD_RETH_NODE         0         /* "base-reth-node" */
#define MAKO_OBS_PROD_BUILDER           1         /* "base-builder" */
#define MAKO_OBS_PROD_INGRESS_RPC       2         /* "ingress-rpc" (retired) */
#define MAKO_OBS_PROD_PROXYD            3         /* "base-routing/proxyd" */
#define MAKO_OBS_PROD_COUNT             4

/* TransactionEventType (41 native-block variants, 0..40) */
#define MAKO_OBS_EVT_PROXY_RECEIVED                     0
#define MAKO_OBS_EVT_PROXY_REJECTED                     1
#define MAKO_OBS_EVT_PROXY_VALIDATION_ACCEPTED          2
#define MAKO_OBS_EVT_PROXY_VALIDATION_REJECTED          3
#define MAKO_OBS_EVT_PROXY_ROUTED_TO_BACKEND            4
#define MAKO_OBS_EVT_PROXY_BACKEND_SUCCESS              5
#define MAKO_OBS_EVT_PROXY_BACKEND_FAILURE              6
#define MAKO_OBS_EVT_PROXY_INGRESS_RPC_ATTEMPT          7
#define MAKO_OBS_EVT_PROXY_INGRESS_RPC_SUCCESS          8
#define MAKO_OBS_EVT_PROXY_INGRESS_RPC_FAILURE          9
#define MAKO_OBS_EVT_INGRESS_RECEIVED                   10
#define MAKO_OBS_EVT_SIMULATION_STARTED                 11
#define MAKO_OBS_EVT_SIMULATION_SUCCEEDED               12
#define MAKO_OBS_EVT_SIMULATION_FAILED                  13
#define MAKO_OBS_EVT_INGRESS_METERING_SEND_ATTEMPT      14
#define MAKO_OBS_EVT_INGRESS_METERING_SEND_SUCCESS      15
#define MAKO_OBS_EVT_INGRESS_METERING_SEND_FAILURE      16
#define MAKO_OBS_EVT_INGRESS_METERING_SEND_DROPPED      17
#define MAKO_OBS_EVT_TXPOOL_PENDING                     18
#define MAKO_OBS_EVT_TXPOOL_QUEUED                      19
#define MAKO_OBS_EVT_TXPOOL_PENDING_TO_QUEUED           20
#define MAKO_OBS_EVT_TXPOOL_QUEUED_TO_PENDING           21
#define MAKO_OBS_EVT_TXPOOL_DROPPED                     22
#define MAKO_OBS_EVT_TXPOOL_REPLACED                    23
#define MAKO_OBS_EVT_TXPOOL_TRACKING_OVERFLOWED         24
#define MAKO_OBS_EVT_TXPOOL_BUILDER_FORWARD_ATTEMPT     25
#define MAKO_OBS_EVT_TXPOOL_BUILDER_FORWARD_SUCCESS     26
#define MAKO_OBS_EVT_TXPOOL_BUILDER_FORWARD_FAILURE     27
#define MAKO_OBS_EVT_TXPOOL_BUILDER_FORWARD_DROPPED     28
#define MAKO_OBS_EVT_TXPOOL_BUILDER_CONSUMED            29
#define MAKO_OBS_EVT_TXPOOL_VALIDATED_INSERT_ACCEPTED   30
#define MAKO_OBS_EVT_TXPOOL_VALIDATED_INSERT_REJECTED   31
#define MAKO_OBS_EVT_TXPOOL_SEND_RAW_TX                 32
#define MAKO_OBS_EVT_TXPOOL_SEND_RAW_TX_VALIDITY        33
#define MAKO_OBS_EVT_BUILDER_CONSIDERED                 34
#define MAKO_OBS_EVT_BUILDER_ACCEPTED                   35
#define MAKO_OBS_EVT_BUILDER_REJECTED                   36
#define MAKO_OBS_EVT_BUILDER_DEFERRED                   37
#define MAKO_OBS_EVT_BUILDER_EXPIRED                    38
#define MAKO_OBS_EVT_BUILDER_INCLUDED                   39
#define MAKO_OBS_EVT_BUILDER_PAYLOAD_FINALIZED          40
#define MAKO_OBS_EVT_COUNT                              41

/* TransactionEventValidationError status codes */
#define MAKO_OBS_VAL_OK                 0
#define MAKO_OBS_VAL_BAD_SCHEMA         1         /* InvalidSchemaVersion */
#define MAKO_OBS_VAL_MISSING_ID         2         /* MissingEventId */
#define MAKO_OBS_VAL_FORBIDDEN_KEY      3         /* ForbiddenDataKey */
#define MAKO_OBS_VAL_DATA_TOO_DEEP      4         /* DataTooDeep */
#define MAKO_OBS_VAL_BAD_PRODUCER       5         /* producer >= PROD_COUNT */
#define MAKO_OBS_VAL_BAD_EVENT_TYPE     6         /* event_type >= EVT_COUNT */
#define MAKO_OBS_VAL_BAD_JSON           7         /* malformed JSON data object */

/* Join key presence flags for MakoObsEvent */
#define MAKO_OBS_KEY_TX_HASH            1
#define MAKO_OBS_KEY_BLOCK_HASH         2
#define MAKO_OBS_KEY_BLOCK_NUMBER       4
#define MAKO_OBS_KEY_PAYLOAD_ID         8
#define MAKO_OBS_KEY_REQUEST_ID         16
#define MAKO_OBS_KEY_NETWORK            32

/* MakoObsGate (16 bytes): TransactionEventGate + gated skip counter */
#define OBSG_OPEN                       0         /* u64: 0=closed, 1=open */
#define OBSG_GATED_CNT                  8         /* u64: skipped events while closed */
#define OBSG_SIZE                       16

/* MakoObsRollCfg (32 bytes): SizeRollingFile + bounded queue parameters */
#define OBSR_QUEUE_CAP                  0         /* u64: max(1, queue_capacity) */
#define OBSR_MAX_FILE_BYTES             8         /* u64: max(1, max_file_bytes) */
#define OBSR_MAX_FILES                  16        /* u64: max(1, max_files) */
#define OBSR_CURRENT_SIZE               24        /* u64: active segment bytes written */
#define OBSR_SIZE                       32

/* MakoObsQueue (64 bytes): bounded non-blocking queue & drop counters */
#define OBSQ_ENABLED                    0         /* u64: 0=disabled, 1=enabled */
#define OBSQ_CONNECTED                  8         /* u64: 0=disconnected, 1=connected */
#define OBSQ_CAP                        16        /* u64: bounded capacity (>= 1) */
#define OBSQ_LEN                        24        /* u64: currently queued events */
#define OBSQ_SUBMITTED                  32        /* u64: submitted_events counter */
#define OBSQ_DROPPED_DIS                40        /* u64: dropped(disabled) */
#define OBSQ_DROPPED_BP                 48        /* u64: dropped(backpressure) */
#define OBSQ_DROPPED_DISC               56        /* u64: dropped(disconnected) */
#define OBSQ_SIZE                       64

/* MakoObsEvent (128 bytes): TransactionEvent envelope metadata */
#define OBSE_SCHEMA                     0         /* Slice (16B: schema_version) */
#define OBSE_EVENT_ID                   16        /* Slice (16B: event_id) */
#define OBSE_PRODUCER                   32        /* u64: TransactionEventProducer */
#define OBSE_EVENT_TYPE                 40        /* u64: TransactionEventType */
#define OBSE_TIME_MS                    48        /* u64: UTC epoch ms */
#define OBSE_KEY_FLAGS                  56        /* u64: MAKO_OBS_KEY_* bitmask */
#define OBSE_BLOCK_NUM                  64        /* u64: optional block_number */
#define OBSE_RESERVED                   72        /* u64: reserved (0) */
#define OBSE_TX_HASH                    80        /* u8[32]: optional tx_hash */
#define OBSE_DATA_JSON                  112       /* Slice (16B: optional JSON data) */
#define OBSE_SIZE                       128

/* Base RPC TransactionRequest & TxBase (0x79) simulation constants & layouts */
#define MAKO_TXREQ_STUB_FILL            0xFF
#define MAKO_TXREQ_AUTH_SEL_LEN         20
#define MAKO_TXREQ_K1_SIG_LEN           65
#define MAKO_TXREQ_PREFIXED_LEN         85
#define MAKO_TXREQ_MAX_ACCT_CHANGES     1
#define MAKO_TXREQ_MAX_CALL_PHASES      1024
#define MAKO_TXREQ_UNSIGNED_PAYER_LO    0x8130

/* Presence bitmask flags for MakoTxReq (bits 0..9 = Base AA fields) */
#define TXREQ_F_NONCE_KEY               1         /* 1 << 0 */
#define TXREQ_F_ACCT_CHANGES            2         /* 1 << 1 */
#define TXREQ_F_CALLS                   4         /* 1 << 2 */
#define TXREQ_F_VALID_AFTER             8         /* 1 << 3 */
#define TXREQ_F_VALID_BEFORE            16        /* 1 << 4 */
#define TXREQ_F_METADATA                32        /* 1 << 5 */
#define TXREQ_F_SENDER                  64        /* 1 << 6 */
#define TXREQ_F_SENDER_AUTH             128       /* 1 << 7 */
#define TXREQ_F_PAYER                   256       /* 1 << 8 */
#define TXREQ_F_PAYER_AUTH              512       /* 1 << 9 */
#define TXREQ_AA_MASK                   0x03FF
#define TXREQ_F_FROM                    1024      /* 1 << 10 */
#define TXREQ_F_TO_CALL                 2048      /* 1 << 11 */
#define TXREQ_F_TO_CREATE               4096      /* 1 << 12 */
#define TXREQ_F_VALUE                   8192      /* 1 << 13 */
#define TXREQ_F_DATA                    16384     /* 1 << 14 */
#define TXREQ_F_GAS                     32768     /* 1 << 15 */
#define TXREQ_F_TX_TYPE                 65536     /* 1 << 16 */
#define TXREQ_F_MAX_FEE                 131072    /* 1 << 17 */
#define TXREQ_F_MAX_PRIO                262144    /* 1 << 18 */
#define TXREQ_F_GAS_PRICE               524288    /* 1 << 19 */
#define TXREQ_F_ACCESS_LIST             1048576   /* 1 << 20 */
#define TXREQ_F_AUTH_LIST               2097152   /* 1 << 21 */
#define TXREQ_F_BLOB_HASHES             4194304   /* 1 << 22 */

/* TxBaseSimulationRequestError codes */
#define MAKO_TXSIM_OK                   0
#define MAKO_TXSIM_ERR_NOT_TX_BASE      1
#define MAKO_TXSIM_ERR_MISSING_SENDER   2
#define MAKO_TXSIM_ERR_SENDER_MISMATCH  3
#define MAKO_TXSIM_ERR_UNREC_PAYER_AUTH 4
#define MAKO_TXSIM_ERR_CALLS_AND_SINGLE 5
#define MAKO_TXSIM_ERR_SINGLE_NO_TO     6
#define MAKO_TXSIM_ERR_CONTRACT_CREATE  7
#define MAKO_TXSIM_ERR_TOO_MANY_PHASES  8
#define MAKO_TXSIM_ERR_TOO_MANY_CHANGES 9
#define MAKO_TXSIM_ERR_BAD_SENDER_AUTH  10
#define MAKO_TXSIM_ERR_BAD_PAYER_AUTH   11

/* Simulation call resolution & auth synthesis modes */
#define MAKO_TXSIM_CALLS_NONE           0
#define MAKO_TXSIM_CALLS_BATCH          1
#define MAKO_TXSIM_CALLS_SINGLE         2
#define MAKO_TXSIM_AUTH_EMPTY           0
#define MAKO_TXSIM_AUTH_DEFAULT_BARE    1
#define MAKO_TXSIM_AUTH_DEFAULT_PFX     2
#define MAKO_TXSIM_AUTH_STUB_BARE       3
#define MAKO_TXSIM_AUTH_STUB_PFX        4
#define MAKO_TXSIM_AUTH_KEEP_RAW        5

/* MakoTxReq (256 bytes): flat BaseTransactionRequest view */
#define TXREQ_FLAGS                     0         /* u64: TXREQ_F_* bitmask */
#define TXREQ_TX_TYPE                   8         /* u64: explicit tx type */
#define TXREQ_GAS                       16        /* u64: optional gas */
#define TXREQ_PAYER_MODE                24        /* u64: MAKO_BTX_PAYER_* */
#define TXREQ_NUM_CALL_PHASES           32        /* u64: calls.len() */
#define TXREQ_NUM_ACCT_CHANGES          40        /* u64: account_changes.len() */
#define TXREQ_VALID_AFTER               48        /* u64 */
#define TXREQ_VALID_BEFORE              56        /* u64 */
#define TXREQ_FROM                      64        /* u8[20] + 4B pad */
#define TXREQ_SENDER                    88        /* u8[20] + 4B pad */
#define TXREQ_TO                        112       /* u8[20] + 4B pad */
#define TXREQ_PAYER                     136       /* u8[20] + 4B pad */
#define TXREQ_VALUE                     160       /* u8[32]: U256 LE */
#define TXREQ_DATA                      192       /* Slice (16B): input/data */
#define TXREQ_SENDER_AUTH               208       /* Slice (16B): sender_auth */
#define TXREQ_PAYER_AUTH                224       /* Slice (16B): payer_auth */
#define TXREQ_MAX_FEE                   240       /* u64 */
#define TXREQ_MAX_PRIO                  248       /* u64 */
#define TXREQ_SIZE                      256

/* MakoTxSimPlan (96 bytes): validated TxBase simulation plan */
#define TXSIM_ACCOUNT                   0         /* u8[20] + 4B pad */
#define TXSIM_GAS_LIMIT                 24        /* u64 */
#define TXSIM_EXPLICIT_SENDER           32        /* u64: 0=EOA, 1=named */
#define TXSIM_SENDER_AUTH_ACT           40        /* u64: MAKO_TXSIM_AUTH_* */
#define TXSIM_SENDER_AUTH_LEN           48        /* u64 */
#define TXSIM_PAYER_MODE                56        /* u64: MAKO_BTX_PAYER_* */
#define TXSIM_PAYER_AUTH_ACT            64        /* u64: MAKO_TXSIM_AUTH_* */
#define TXSIM_PAYER_AUTH_LEN            72        /* u64 */
#define TXSIM_CALLS_MODE                80        /* u64: MAKO_TXSIM_CALLS_* */
#define TXSIM_CALL_PHASES               88        /* u64 */
#define TXSIM_SIZE                      96

/* ============================================================================
 * Base EVM / TxBase Execution Accounting, MeteredGas & L1BlockInfo (btx_exec.S)
 * ============================================================================ */

/* TxBase execution & pool search constants (base-ref common/evm/src/base_tx.rs) */
#define MAKO_BTXE_MAX_REFUND_QUOTIENT   5         /* EIP-3529: gross_used / 5 */
#define MAKO_BTXE_POOL_SEARCH_MAX_ITERS 16        /* bisection hard backstop */
#define MAKO_BTXE_POOL_TOL_PER_MILLE    15        /* 1.5% early-exit tolerance */
#define MAKO_BTXE_K1_AUTH_COST          5100      /* AUTH_EXEC_K1(3000) + COLD_SLOAD(2100) */
#define MAKO_BTXE_COLD_ACCT_COST        2600      /* EIP-2929 COLD_ACCOUNT_ACCESS_COST */
#define MAKO_BTXE_WARM_ACCT_COST        100       /* EIP-2929 WARM_STORAGE_READ_COST */
#define MAKO_BTXE_NEW_ACCOUNT_COST      25000     /* TxBaseGasSchedule::NEW_ACCOUNT_COST */
#define MAKO_BTXE_SYS_STUB_BYTE         0xEF      /* Everest EIP-3541 1B system stub */

/* FeeCheck validation error codes (execution/base-tx/src/fee.rs) */
#define MAKO_BTXE_FEE_OK                0
#define MAKO_BTXE_FEE_TIP_ABOVE_CAP     1
#define MAKO_BTXE_FEE_CAP_BELOW_BASE    2
#define MAKO_BTXE_FEE_INSUFF_PAYER      3
#define MAKO_BTXE_FEE_INSUFF_SENDER     4

/* Pool search step return & stage codes */
#define MAKO_BTXE_POOL_DONE             0
#define MAKO_BTXE_POOL_PROBE            1
#define MAKO_BTXE_PS_DONE               0
#define MAKO_BTXE_PS_FAST_SPENT         1
#define MAKO_BTXE_PS_SEED               2
#define MAKO_BTXE_PS_BISECT             3

/* L1BlockInfo storage slot numbers & big-endian byte offsets (common/evm/src/l1block.rs) */
#define MAKO_BTXE_L1B_SLOT_BASE_FEE     1
#define MAKO_BTXE_L1B_SLOT_ECOTONE_SCAL 3
#define MAKO_BTXE_L1B_SLOT_OVERHEAD     5
#define MAKO_BTXE_L1B_SLOT_SCALAR       6
#define MAKO_BTXE_L1B_SLOT_BLOB_FEE     7
#define MAKO_BTXE_L1B_SLOT_OP_SCALARS   8
#define MAKO_BTXE_L1B_OFF_BASE_SCAL     16        /* 4B BE u32 in slot 3 */
#define MAKO_BTXE_L1B_OFF_BLOB_SCAL     20        /* 4B BE u32 in slot 3 */
#define MAKO_BTXE_L1B_OFF_DA_SCAL       18        /* 2B BE u16 in slot 8 */
#define MAKO_BTXE_L1B_OFF_OP_SCAL       20        /* 4B BE u32 in slot 8 */
#define MAKO_BTXE_L1B_OFF_OP_CONST      24        /* 8B BE u64 in slot 8 */

/* MakoBtxOutcome (64 bytes): pre-call accounting summary for TxBase settlement */
#define BTXE_OUT_GAS_LIMIT              0         /* u64 */
#define BTXE_OUT_SENDER_INTR            8         /* u64 */
#define BTXE_OUT_SENDER_FLOOR           16        /* u64 */
#define BTXE_OUT_PAYER_AUTH             24        /* u64 */
#define BTXE_OUT_EXEC_AVAIL             32        /* u64 */
#define BTXE_OUT_EFF_PRICE              40        /* u64 */
#define BTXE_OUT_BASE_FEE               48        /* u64 */
#define BTXE_OUT_BUMP_NONCE             56        /* u64: 0 or 1 */
#define BTXE_OUT_SIZE                   64

/* MakoBtxPhaseState (40 bytes): TxBase phased-call state machine & refund counter */
#define BTXE_PH_POOL                    0         /* u64: initial call gas pool */
#define BTXE_PH_REMAINING               8         /* u64: remaining pool */
#define BTXE_PH_REFUND                  16        /* i64: signed tx-level refund counter */
#define BTXE_PH_COMMITTED               24        /* u64: committed phase count */
#define BTXE_PH_REVERTED                32        /* u64: 0=ok, 1=reverted */
#define BTXE_PH_SIZE                    40

/* MakoBtxMetered (32 bytes): MeteredGas single-consumption handoff slot */
#define BTXE_MG_PRESENT                 0         /* u64: 0=None, 1=Some */
#define BTXE_MG_GAS_USED                8         /* u64 */
#define BTXE_MG_HAS_PAYER_AUTH          16        /* u64: 0=None, 1=Some */
#define BTXE_MG_PAYER_AUTH_RES          24        /* u64: payer_auth_gas_reserved */
#define BTXE_MG_SIZE                    32

/* MakoBtxPoolSearch (40 bytes): bisection state for search_estimate_pool */
#define BTXE_PS_LOWEST                  0         /* u64 */
#define BTXE_PS_HIGHEST                 8         /* u64 */
#define BTXE_PS_ITERS                   16        /* u64 */
#define BTXE_PS_CANDIDATE               24        /* u64 */
#define BTXE_PS_STAGE                   32        /* u64: MAKO_BTXE_PS_* */
#define BTXE_PS_SIZE                    40

/* MakoBtxSettle (40 bytes): checked fee split (billable, base, priority, total, refund) */
#define BTXE_SET_BILLABLE_GAS           0         /* u64 */
#define BTXE_SET_BASE_AMT               8         /* u64 */
#define BTXE_SET_PRIO_AMT               16        /* u64 */
#define BTXE_SET_TOTAL_COST             24        /* u64 */
#define BTXE_SET_PAYER_REFUND           32        /* u64 */
#define BTXE_SET_SIZE                   40

/* Base Genesis ChainConfig, Superchain FeeParams & Genesis Header (chain_config.S) */
#define MAKO_CCFG_CHAIN_MAINNET         8453
#define MAKO_CCFG_CHAIN_SEPOLIA         84532
#define MAKO_CCFG_CHAIN_DEVNET          84538453
#define MAKO_CCFG_CHAIN_ZERONET         763360
#define MAKO_CCFG_L1_MAINNET            1
#define MAKO_CCFG_L1_SEPOLIA            11155111
#define MAKO_CCFG_L1_DEVNET             1337
#define MAKO_CCFG_L1_ZERONET            560048
#define MAKO_CCFG_KIND_MAINNET          0
#define MAKO_CCFG_KIND_SEPOLIA          1
#define MAKO_CCFG_KIND_DEVNET           2
#define MAKO_CCFG_KIND_ZERONET          3
#define MAKO_CCFG_KIND_COUNT            4
#define MAKO_CCFG_FLAG_HAS_SIGNER       1
#define MAKO_CCFG_FLAG_HAS_BERYL_ADMIN  2
#define MAKO_CCFG_FLAG_ECOTONE_GEN      4
#define MAKO_CCFG_FLAG_ISTHMUS_GEN      8
#define MAKO_CCFG_FLAG_JOVIAN_GEN       16
#define MAKO_CCFG_GEN_BASE_FEE          1000000000

/* MakoChainCfg (160 bytes): Base ChainConfig parameters across all 4 networks */
#define CCFG_CHAIN_ID                   0         /* u64 */
#define CCFG_L1_CHAIN_ID                8         /* u64 */
#define CCFG_GENESIS_KIND               16        /* u64: MAKO_CCFG_KIND_* */
#define CCFG_BLOCK_TIME                 24        /* u64: seconds */
#define CCFG_SEQ_WINDOW                 32        /* u64 */
#define CCFG_MAX_SEQ_DRIFT              40        /* u64 */
#define CCFG_CHAN_TIMEOUT               48        /* u64 */
#define CCFG_ELASTICITY                 56        /* u64 */
#define CCFG_DENOM                      64        /* u64 */
#define CCFG_DENOM_CANYON               72        /* u64 */
#define CCFG_GEN_L1_NUM                 80        /* u64 */
#define CCFG_GEN_L2_NUM                 88        /* u64 */
#define CCFG_GEN_L2_TIME                96        /* u64 */
#define CCFG_GEN_GAS_LIMIT              104       /* u64 */
#define CCFG_PRUNE_LIMIT                112       /* u64 */
#define CCFG_FLAGS                      120       /* u64: MAKO_CCFG_FLAG_* */
#define CCFG_GEN_OVERHEAD               128       /* u64 */
#define CCFG_GEN_SCALAR_LO              136       /* u64 */
#define CCFG_GEN_SCALAR_VER             144       /* u64: 0=Bedrock, 1=Ecotone */
#define CCFG_GEN_BASE_FEE               152       /* u64 */
#define CCFG_SIZE                       160

/* MakoFeeParams (32 bytes): Superchain EIP-1559 BaseFeeParams / FeeInfo */
#define MAKO_CCFG_FP_HAS_ELAST          1
#define MAKO_CCFG_FP_HAS_DENOM          2
#define MAKO_CCFG_FP_HAS_CANYON         4
#define CCFG_FP_DENOM                   0         /* u64: max_change_denominator */
#define CCFG_FP_ELAST                   8         /* u64: elasticity_multiplier */
#define CCFG_FP_DENOM_CANYON            16        /* u64: Canyon denominator */
#define CCFG_FP_FLAGS                   24        /* u64: MAKO_CCFG_FP_HAS_* */
#define CCFG_FP_SIZE                    32

/* MakoGenHdrSpec (144 bytes): canonical Base genesis block-header builder/validator spec */
#define MAKO_GHDR_HAS_BASE_FEE          1
#define MAKO_GHDR_CANYON                2
#define MAKO_GHDR_ECOTONE               4
#define MAKO_GHDR_ISTHMUS               8
#define MAKO_GHDR_JOVIAN                16
#define MAKO_GHDR_HAS_PASSER            32
#define GHDR_TIMESTAMP                  0         /* u64 */
#define GHDR_GAS_LIMIT                  8         /* u64 */
#define GHDR_BASE_FEE                   16        /* u64 */
#define GHDR_FLAGS                      24        /* u64: MAKO_GHDR_* */
#define GHDR_EXTRA_PTR                  32        /* const u8 * */
#define GHDR_EXTRA_LEN                  40        /* u64 */
#define GHDR_COINBASE                   48        /* u8[20] (+4 pad) */
#define GHDR_STATE_ROOT                 72        /* u8[32] */
#define GHDR_PASSER_ROOT                104       /* u8[32] (Isthmus L2ToL1MessagePasser root) */
#define GHDR_SIZE                       144

/* Base RPC Block, Log, Genesis & Engine Payload V1..V5 / Envelope (rpc_block.S) */
#define MAKO_RPCB_PV_V1                 1
#define MAKO_RPCB_PV_V2                 2
#define MAKO_RPCB_PV_V3                 3
#define MAKO_RPCB_PV_V4                 4
#define MAKO_RPCB_FLD_CORE              1         /* 14 core V1 fields present */
#define MAKO_RPCB_FLD_WITHDRAWALS       2         /* withdrawals field present */
#define MAKO_RPCB_FLD_BLOB_GAS          4         /* blobGasUsed present */
#define MAKO_RPCB_FLD_EXCESS_BLOB       8         /* excessBlobGas present */
#define MAKO_RPCB_FLD_WD_ROOT           16        /* withdrawalsRoot present */
#define MAKO_RPCB_PERR_OK               0
#define MAKO_RPCB_PERR_BAD_VERSION      1
#define MAKO_RPCB_PERR_NONEMPTY_WD      2         /* BasePayloadError::NonEmptyL1Withdrawals */
#define MAKO_RPCB_PERR_BLOB_TX          3         /* BasePayloadError::BlobTransaction */
#define MAKO_RPCB_PERR_NONEMPTY_BLOBS   4         /* BasePayloadError::NonEmptyBlobVersionedHash */
#define MAKO_RPCB_PERR_NONEMPTY_REQS    5         /* BasePayloadError::NonEmptyELRequests */
#define MAKO_RPCB_PERR_BAD_REQ_HASH     6         /* requests_hash != EMPTY_REQUESTS_HASH */
#define MAKO_RPCB_PERR_MISSING_BEACON   7         /* Missing parent_beacon_block_root */
#define MAKO_RPCB_PERR_BAD_ENVELOPE     8         /* Invalid envelope framing / version */
#define MAKO_RPCB_PATTR_PRE_HOLOCENE    0
#define MAKO_RPCB_PATTR_HOLOCENE        1
#define MAKO_RPCB_PATTR_JOVIAN          2

/* MakoRpcHeaderMeta (48 bytes): BaseHeaderResponse metadata + timestampMs */
#define MAKO_RPCB_HM_HAS_TS_MS          1
#define MAKO_RPCB_HM_HAS_BASE_FEE       2
#define MAKO_RPCB_HM_HAS_WD_ROOT        4
#define MAKO_RPCB_HM_HAS_BEACON         8
#define MAKO_RPCB_HM_HAS_REQS           16
#define RPCB_HM_NUMBER                  0         /* u64 */
#define RPCB_HM_TIMESTAMP               8         /* u64: seconds */
#define RPCB_HM_TIMESTAMP_MS            16        /* u64: milliseconds */
#define RPCB_HM_GAS_LIMIT               24        /* u64 */
#define RPCB_HM_GAS_USED                32        /* u64 */
#define RPCB_HM_FLAGS                   40        /* u64: MAKO_RPCB_HM_HAS_* */
#define RPCB_HM_SIZE                    48

/* MakoRpcLogMeta (48 bytes): BaseLogResponse metadata + blockTimestampMs */
#define MAKO_RPCB_LM_HAS_BLOCK_NUM      1
#define MAKO_RPCB_LM_HAS_TX_IDX         2
#define MAKO_RPCB_LM_HAS_LOG_IDX        4
#define MAKO_RPCB_LM_HAS_TS             8
#define MAKO_RPCB_LM_HAS_TS_MS          16
#define MAKO_RPCB_LM_REMOVED            32
#define RPCB_LM_BLOCK_NUM               0         /* u64 */
#define RPCB_LM_TX_IDX                  8         /* u64 */
#define RPCB_LM_LOG_IDX                 16        /* u64 */
#define RPCB_LM_BLOCK_TS                24        /* u64: seconds */
#define RPCB_LM_BLOCK_TS_MS             32        /* u64: milliseconds */
#define RPCB_LM_FLAGS                   40        /* u64: MAKO_RPCB_LM_* */
#define RPCB_LM_SIZE                    48

/* MakoRpcTxMeta (104 bytes): Base RPC Transaction & TransactionSerdeHelper metadata */
#define MAKO_RPCB_TX_HAS_BLOCK          1
#define MAKO_RPCB_TX_HAS_TS             2
#define MAKO_RPCB_TX_HAS_TS_MS          4
#define MAKO_RPCB_TX_HAS_DEP_NONCE      8
#define MAKO_RPCB_TX_HAS_DEP_VER        16
#define MAKO_RPCB_TX_HAS_EFF_PRICE      32
#define MAKO_RPCB_TX_HAS_FROM           64
#define MAKO_RPCB_TX_INNER_GAS_PRICE    128
#define MAKO_RPCB_SER_EMIT_FROM         1
#define MAKO_RPCB_SER_EMIT_HASH         2
#define MAKO_RPCB_SER_EMIT_GAS_PRICE    4
#define MAKO_RPCB_SER_EMIT_DEP_NONCE    8
#define MAKO_RPCB_SER_EMIT_DEP_VER      16
#define MAKO_RPCB_SER_EMIT_TS_MS        32
#define RPCB_TX_TYPE                    0         /* u64: EIP-2718 tx type */
#define RPCB_TX_BLOCK_NUM               8         /* u64 */
#define RPCB_TX_INDEX                   16        /* u64 */
#define RPCB_TX_BLOCK_TS                24        /* u64 */
#define RPCB_TX_BLOCK_TS_MS             32        /* u64 */
#define RPCB_TX_EFF_GAS_PRICE           40        /* u64 */
#define RPCB_TX_DEP_NONCE               48        /* u64 */
#define RPCB_TX_DEP_RCPT_VER            56        /* u64 */
#define RPCB_TX_FLAGS                   64        /* u64: MAKO_RPCB_TX_* */
#define RPCB_TX_SER_FLAGS               72        /* u64: MAKO_RPCB_SER_* */
#define RPCB_TX_FROM                    80        /* u8[20] (+4 pad) */
#define RPCB_TX_SIZE                    104

/* MakoRpcGenInfo (168 bytes): Base RPC GenesisInfo, UpgradeInfo & FeeInfo */
#define MAKO_RPCB_GI_COUNT              15        /* 0..8 OP forks + 9..14 Base forks */
#define MAKO_RPCB_GI_HAS_ADMIN          32768     /* (1 << 15) */
#define MAKO_RPCB_GI_FEE_PRESENT        1
#define MAKO_RPCB_GI_FEE_HAS_ELAST      2
#define MAKO_RPCB_GI_FEE_HAS_DENOM      4
#define MAKO_RPCB_GI_FEE_HAS_CANYON     8
#define RPCB_GI_PRESENT                 0         /* u64 bitmask: bits 0..14 + bit 15 admin */
#define RPCB_GI_TIMES                   8         /* u64[15] (120B) */
#define RPCB_GI_ADMIN                   128       /* u8[20] (+4 pad) */
#define RPCB_GI_FEE_ELAST               152       /* u32 */
#define RPCB_GI_FEE_DENOM               156       /* u32 */
#define RPCB_GI_FEE_CANYON              160       /* u32 */
#define RPCB_GI_FEE_FLAGS               164       /* u32: MAKO_RPCB_GI_FEE_* */
#define RPCB_GI_SIZE                    168

/* MakoRpcEnvSummary (152 bytes): BaseExecutionPayloadEnvelope / NetworkPayloadEnvelope / V5 */
#define MAKO_RPCB_ENV_HAS_BEACON        1
#define MAKO_RPCB_ENV_HAS_SIG           2
#define MAKO_RPCB_ENV_HAS_PHASH         4
#define MAKO_RPCB_ENV_OVERRIDE_BLD      8
#define MAKO_RPCB_ENV_IS_V5             16
#define RPCB_ENV_VERSION                0         /* u64: 1..4 */
#define RPCB_ENV_FLAGS                  8         /* u64: MAKO_RPCB_ENV_* */
#define RPCB_ENV_SSZ_OFF                16        /* u64 */
#define RPCB_ENV_SSZ_LEN                24        /* u64 */
#define RPCB_ENV_BEACON_ROOT            32        /* u8[32] */
#define RPCB_ENV_PAYLOAD_HASH           64        /* u8[32] */
#define RPCB_ENV_SIG_OFF                96        /* u64 */
#define RPCB_ENV_REQ_COUNT              104       /* u64 */
#define RPCB_ENV_BLOB_COUNT             112       /* u64 */
#define RPCB_ENV_BLOCK_VAL              120       /* u8[32]: U256 blockValue */
#define RPCB_ENV_SIZE                   152

/* Base EVMv2 fork transitions, block-hook & execution rules (evm2_rules.S). */
#define MAKO_EVM2_ETH_MERGE             0
#define MAKO_EVM2_ETH_SHANGHAI          1
#define MAKO_EVM2_ETH_CANCUN            2
#define MAKO_EVM2_ETH_PRAGUE            3
#define MAKO_EVM2_ETH_OSAKA             4

#define MAKO_EVM2_SYS_NONE              0
#define MAKO_EVM2_SYS_EIP2935           1         /* Prague+, !genesis -> HISTORY_STORAGE */
#define MAKO_EVM2_SYS_EIP4788           2         /* Cancun+, !genesis -> BEACON_ROOTS */
#define MAKO_EVM2_PREERR_OK             0
#define MAKO_EVM2_PREERR_NO_BEACON      1         /* MissingParentBeaconBlockRoot */
#define MAKO_EVM2_PREERR_GEN_BEACON_NZ  2         /* CancunGenesisBeaconRootNotZero */

#define MAKO_EVM2_BT_NOOP               0         /* Denim inactive or impl_slot != 0 */
#define MAKO_EVM2_BT_INSTALL            1         /* Deploy impl + link proxy impl_slot */
#define MAKO_EVM2_BT_MISSING_PROXY      2         /* BaseTimeTransitionError::MissingProxy */
#define MAKO_EVM2_BT_CODELESS_PROXY     3         /* BaseTimeTransitionError::CodelessProxy */
#define MAKO_EVM2_BT_BAD_ADMIN          4         /* BaseTimeTransitionError::UnexpectedAdmin */

#define MAKO_EVM2_PC_P256_FJORD         1         /* Fjord..Jovian RIP-7212 P256VERIFY */
#define MAKO_EVM2_PC_P256_OSAKA         2         /* Azul+ Osaka-priced P256VERIFY */
#define MAKO_EVM2_PC_BN254_GRANITE      4         /* Granite..Isthmus 112687B cap */
#define MAKO_EVM2_PC_BN254_JOVIAN       8         /* Jovian+ 81984B cap */
#define MAKO_EVM2_PC_BLS_ISTHMUS        16        /* Isthmus BLS12-381 caps */
#define MAKO_EVM2_PC_BLS_JOVIAN         32        /* Jovian+ tighter BLS12-381 caps */

#define MAKO_EVM2_STOP_SUCCESS          0
#define MAKO_EVM2_STOP_REVERT           1
#define MAKO_EVM2_STOP_HALT             2
#define MAKO_EVM2_STOP_OUT_OF_FUNDS     3

#define MAKO_EVM2_ADMIT_OK              0
#define MAKO_EVM2_ADMIT_BLK_GAS         1         /* BlockGasLimitExceeded */
#define MAKO_EVM2_ADMIT_DA_FOOTPRINT    2         /* DaFootprintAboveGasLimit */
#define MAKO_EVM2_ADMIT_BASE_TX_UNSUP   3         /* TxBaseExecutionUnsupported */
#define MAKO_EVM2_ADMIT_TX_UNSUP        4         /* UnsupportedTransactionType */

#define MAKO_EVM2_FEE_IS_DEPOSIT        1
#define MAKO_EVM2_FEE_CHARGE_ON         2
#define MAKO_EVM2_FEE_BAL_CHECK_ON      4

/* MakoEvm2BlockAcc (40 bytes): BaseBlockExecutor running block accumulator */
#define EVM2_ACC_UPGRADE                0         /* u64: BaseUpgrade (0..16) */
#define EVM2_ACC_GAS_LIMIT              8         /* u64: block gas_limit */
#define EVM2_ACC_GAS_USED               16        /* u64: cumulative gas_used */
#define EVM2_ACC_DA_USED                24        /* u64: cumulative Jovian da_footprint_used */
#define EVM2_ACC_TX_COUNT               32        /* u64: receipts count */
#define EVM2_ACC_SIZE                   40

/* MakoEvm2FeeCtx (160 bytes): BaseTxHandlerHooks upfront & settlement U256 ledger */
#define EVM2_FEE_L1                     0         /* U256 (32B): stashed l1_fee */
#define EVM2_FEE_OP_CHARGED             32        /* U256 (32B): operator_fee on gas_limit */
#define EVM2_FEE_OP_USED                64        /* U256 (32B): operator_fee on gas_used */
#define EVM2_FEE_OP_REFUND              96        /* U256 (32B): sat_sub(charged, used) */
#define EVM2_FEE_BASE_VAULT             128       /* U256 (32B): basefee * gas_used (sat) */
#define EVM2_FEE_SIZE                   160

#endif /* MAKO_LAYOUT_INC */
