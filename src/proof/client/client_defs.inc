/* OP Stack / Base fault-proof client struct layouts and chain constants. */
#ifndef MAKO_PROOF_CLIENT_DEFS_INC
#define MAKO_PROOF_CLIENT_DEFS_INC

/* Base chain IDs (public specs.base.org). */
#define BASE_MAINNET_CHAIN_ID 8453
#define BASE_SEPOLIA_CHAIN_ID 84532
#define BASE_DEVNET_CHAIN_ID  901

/* MakoBootInfo (128 bytes). */
#define BOOT_SIZE             128
#define BOOT_L1_HEAD          0
#define BOOT_AGREED_OUT_ROOT  32
#define BOOT_CLAIMED_OUT_ROOT 64
#define BOOT_CLAIMED_BLOCK    96
#define BOOT_CHAIN_ID         104
#define BOOT_L1_HEAD_NUM      112
#define BOOT_INTERM_INTERVAL  120

/* OP Stack OutputV0 preimage (128 bytes): version(32 zero bytes) || state || withdraw || hash. */
#define OUTV0_SIZE            128
#define OUTV0_VERSION         0
#define OUTV0_STATE_ROOT      32
#define OUTV0_WITHDRAW_ROOT   64
#define OUTV0_BLOCK_HASH      96

/* MakoL2Transition (128 bytes): derived & executed L2 block commitment. */
#define L2TR_SIZE             128
#define L2TR_STATE_ROOT       0
#define L2TR_WITHDRAW_ROOT    32
#define L2TR_BLOCK_HASH       64
#define L2TR_BLOCK_NUM        96
#define L2TR_TIMESTAMP        104
#define L2TR_L1_ORIGIN_NUM    112
#define L2TR_GAS_USED         120

/* MakoClientCallbacks (24 bytes): injected derivation & execution hooks. */
#define CLICB_SIZE            24
#define CLICB_CTX             0
#define CLICB_DERIVE          8
#define CLICB_EXEC            16

/* MakoRootSampler (40 bytes): intermediate output-root checkpoint sampler. */
#define SAMP_SIZE      40
#define SAMP_INTERVAL  0
#define SAMP_BLOCKS    8
#define SAMP_ROOTS_PTR 16
#define SAMP_ROOTS_CAP 24
#define SAMP_ROOTS_LEN 32

/* MakoTransitionRun (128 bytes): end-to-end multi-block fault-proof bridge descriptor. */
#define TRRUN_SIZE            128
#define TRRUN_ORACLE_VT       0
#define TRRUN_CB              8
#define TRRUN_BOOT            16
#define TRRUN_SCHEDULE_ID     24
#define TRRUN_PROPOSER        32
#define TRRUN_INTERM_ROOTS    40
#define TRRUN_INTERM_CAP      48
#define TRRUN_INTERM_INTERVAL 56
#define TRRUN_SAFE_BLOCK      64
#define TRRUN_SAFE_TIMESTAMP  72
#define TRRUN_SAFE_L1_ORIGIN  80
#define TRRUN_MAX_BLOCKS      88
#define TRRUN_BLOCK_TIME_S    96
#define TRRUN_GAS_LIMIT       104

#endif /* MAKO_PROOF_CLIENT_DEFS_INC */
