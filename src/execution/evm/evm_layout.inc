/* Canonical EVM frame, environment, host vtable, and gas constants (AArch64 LE). */
#ifndef MAKO_EVM_LAYOUT_INC
#define MAKO_EVM_LAYOUT_INC

/* EVM architectural bounds. */
#define EVM_STACK_MAX             1024
#define EVM_STACK_BYTES           32768
#define EVM_CALL_DEPTH_MAX        1024
#define EVM_MAX_CODE_SIZE         24576
#define EVM_MAX_INITCODE_SIZE     49152
#define EVM_REFUND_QUOTIENT       5

/* Execution status codes stored in EvmFrame.status. */
#define EVM_STATUS_CONTINUE       0
#define EVM_STATUS_STOP           1
#define EVM_STATUS_RETURN         2
#define EVM_STATUS_SELFDESTRUCT   3
#define EVM_STATUS_REVERT         4
#define EVM_STATUS_OUT_OF_GAS     5
#define EVM_STATUS_STACK_OVF      6
#define EVM_STATUS_STACK_UDF      7
#define EVM_STATUS_INVALID_JUMP   8
#define EVM_STATUS_INVALID_OP     9
#define EVM_STATUS_STATIC_WRITE   10
#define EVM_STATUS_CALL_DEPTH     11
#define EVM_STATUS_MEM_OOB        12
#define EVM_STATUS_INITCODE_SIZE  13
#define EVM_STATUS_CODE_SIZE      14
#define EVM_STATUS_PRECOMPILE     15

/* Base / OP-Stack hardfork spec IDs (monotonically ordered). */
#define EVM_SPEC_BEDROCK          0
#define EVM_SPEC_REGOLITH         1
#define EVM_SPEC_CANYON           2
#define EVM_SPEC_ECOTONE          3
#define EVM_SPEC_FJORD            4
#define EVM_SPEC_GRANITE          5
#define EVM_SPEC_HOLOCENE         6
#define EVM_SPEC_ISTHMUS          7
#define EVM_SPEC_JOVIAN           8
#define EVM_SPEC_AZUL             9
#define EVM_SPEC_BERYL            10
#define EVM_SPEC_COBALT           11
#define EVM_SPEC_DENIM            12
#define EVM_SPEC_EVEREST          13

/* Base protocol upgrade constants (EIP-7825, Canyon Create2Deployer, Denim BaseTime). */
#define EVM_EIP7825_TX_GAS_CAP    16777216
#define EVM_CREATE2_DEPLOYER_LEN  1584
#define EVM_BASETIME_IMPL_LEN     878

/* EvmFrame flags bitfield. */
#define EVM_FLAG_STATIC           1
#define EVM_FLAG_CREATE           2
#define EVM_FLAG_DELEGATE         4

/* EvmFrame layout: 304 bytes (16-byte aligned, all scalar fields 8-byte aligned). */
#define EVM_FRAME_SIZE            304
#define EVM_F_STACK_PTR           0
#define EVM_F_STACK_LEN           8
#define EVM_F_MEM_PTR             16
#define EVM_F_MEM_LEN             24
#define EVM_F_MEM_CAP             32
#define EVM_F_MEM_GAS             40
#define EVM_F_GAS_REM             48
#define EVM_F_GAS_REFUND          56
#define EVM_F_GAS_LIMIT           64
#define EVM_F_CODE_PTR            72
#define EVM_F_CODE_LEN            80
#define EVM_F_JUMPDEST            88
#define EVM_F_PC                  96
#define EVM_F_CD_PTR              104
#define EVM_F_CD_LEN              112
#define EVM_F_RD_PTR              120
#define EVM_F_RD_LEN              128
#define EVM_F_OUT_OFF             136
#define EVM_F_OUT_LEN             144
#define EVM_F_HOST_VT             152
#define EVM_F_HOST_CTX            160
#define EVM_F_DEPTH               168
#define EVM_F_FLAGS               176
#define EVM_F_SPEC_ID             184
#define EVM_F_STATUS              192
#define EVM_F_ADDRESS             200
#define EVM_F_CALLER              224
#define EVM_F_CALLVALUE           248
#define EVM_F_ENV_PTR             280
#define EVM_F_RD_CAP              288
#define EVM_F_RESERVED            296

/* EvmHostVtable layout: 128 bytes (16 function pointers, ctx always in x0). */
#define EVM_HVT_SIZE              128
#define EVM_HVT_SLOAD             0
#define EVM_HVT_SSTORE            8
#define EVM_HVT_TLOAD             16
#define EVM_HVT_TSTORE            24
#define EVM_HVT_BALANCE           32
#define EVM_HVT_EXTCODESIZE       40
#define EVM_HVT_EXTCODEHASH       48
#define EVM_HVT_EXTCODECOPY       56
#define EVM_HVT_BLOCKHASH         64
#define EVM_HVT_LOG               72
#define EVM_HVT_SELFDESTRUCT      80
#define EVM_HVT_CALL              88
#define EVM_HVT_CREATE            96
#define EVM_HVT_WARM_ACCOUNT      104
#define EVM_HVT_KECCAK256         112
#define EVM_HVT_ACCOUNT_LOAD      120

/* EvmEnv layout: 224 bytes (block and transaction context). */
#define EVM_ENV_SIZE              224
#define EVM_ENV_ORIGIN            0
#define EVM_ENV_COINBASE          24
#define EVM_ENV_GASPRICE          48
#define EVM_ENV_BASEFEE           80
#define EVM_ENV_BLOBBASEFEE       112
#define EVM_ENV_PREVRANDAO        144
#define EVM_ENV_TIMESTAMP         176
#define EVM_ENV_NUMBER            184
#define EVM_ENV_GASLIMIT          192
#define EVM_ENV_CHAINID           200
#define EVM_ENV_BLOBS_PTR         208
#define EVM_ENV_BLOBS_LEN         216

/* EvmSstoreInfo layout: 72 bytes (returned by host SSTORE query/write). */
#define EVM_SSTORE_INFO_SIZE      72
#define EVM_SS_ORIGINAL           0
#define EVM_SS_CURRENT            32
#define EVM_SS_IS_COLD            64

/* EvmCallParams layout: 128 bytes. */
#define EVM_CALL_PARAMS_SIZE      128
#define EVM_CP_KIND               0
#define EVM_CP_GAS                8
#define EVM_CP_TARGET             16
#define EVM_CP_VALUE              40
#define EVM_CP_IN_PTR             72
#define EVM_CP_IN_LEN             80
#define EVM_CP_OUT_PTR            88
#define EVM_CP_OUT_CAP            96
#define EVM_CP_DEPTH              104
#define EVM_CP_IS_STATIC          112
#define EVM_CP_SPEC_ID            120

/* Call kinds for EvmCallParams.kind. */
#define EVM_CALL_KIND_CALL        0
#define EVM_CALL_KIND_CALLCODE    1
#define EVM_CALL_KIND_DELEGATE    2
#define EVM_CALL_KIND_STATIC      3

/* EvmCreateParams layout: 128 bytes. */
#define EVM_CREATE_PARAMS_SIZE    128
#define EVM_CR_IS_CREATE2         0
#define EVM_CR_GAS                8
#define EVM_CR_VALUE              16
#define EVM_CR_SALT               48
#define EVM_CR_INIT_PTR           80
#define EVM_CR_INIT_LEN           88
#define EVM_CR_DEPTH              96
#define EVM_CR_SPEC_ID            104
#define EVM_CR_OUT_PTR            112
#define EVM_CR_OUT_CAP            120

/* EvmCallResult layout: 64 bytes. */
#define EVM_CALL_RESULT_SIZE      64
#define EVM_CRES_STATUS           0
#define EVM_CRES_GAS_USED         8
#define EVM_CRES_GAS_REFUND       16
#define EVM_CRES_OUT_LEN          24
#define EVM_CRES_CREATED_ADDR     32

/* EvmAccountInfo layout: 80 bytes. */
#define EVM_ACCT_INFO_SIZE        80
#define EVM_AI_BALANCE            0
#define EVM_AI_NONCE              32
#define EVM_AI_CODE_PTR           40
#define EVM_AI_CODE_LEN           48
#define EVM_AI_IS_COLD            56
#define EVM_AI_IS_EMPTY           64
#define EVM_AI_FLAGS              72

/* EvmSelfdestructInfo layout: 32 bytes. */
#define EVM_SD_INFO_SIZE          32
#define EVM_SD_IS_COLD            0
#define EVM_SD_BENEF_EMPTY        8
#define EVM_SD_HAS_BALANCE        16
#define EVM_SD_CREATED_SAME_TX    24

/* Canonical gas schedule constants (Cancun / Prague / Base). */
#define EVM_GAS_ZERO              0
#define EVM_GAS_BASE              2
#define EVM_GAS_VERYLOW           3
#define EVM_GAS_LOW               5
#define EVM_GAS_MID               8
#define EVM_GAS_HIGH              10
#define EVM_GAS_JUMPDEST          1
#define EVM_GAS_MEMORY            3
#define EVM_GAS_COPY              3
#define EVM_GAS_KECCAK_BASE       30
#define EVM_GAS_KECCAK_WORD       6
#define EVM_GAS_EXP_BASE          10
#define EVM_GAS_EXP_BYTE          50
#define EVM_GAS_LOG_BASE          375
#define EVM_GAS_LOG_TOPIC         375
#define EVM_GAS_LOG_DATA          8
#define EVM_GAS_WARM_ACCESS       100
#define EVM_GAS_COLD_ACCOUNT      2600
#define EVM_GAS_COLD_SLOAD        2100
#define EVM_GAS_SSTORE_SET        20000
#define EVM_GAS_SSTORE_RESET      2900
#define EVM_GAS_SSTORE_CLEAR_REF  4800
#define EVM_GAS_SSTORE_STIPEND    2300
#define EVM_GAS_CALL_VALUE        9000
#define EVM_GAS_CALL_STIPEND      2300
#define EVM_GAS_NEW_ACCOUNT       25000
#define EVM_GAS_CREATE            32000
#define EVM_GAS_INITCODE_WORD     2
#define EVM_GAS_CODEDEPOSIT       200
#define EVM_GAS_SELFDESTRUCT      5000
#define EVM_GAS_BLOCKHASH         20
#define EVM_GAS_TLOAD             100
#define EVM_GAS_TSTORE            100

/* EvmPrecompileReq (64B) & EvmPrecompileRes (16B) layouts. */
#define EVM_PC_REQ_SIZE           64
#define EVM_PC_ID                 0
#define EVM_PC_SPEC_ID            8
#define EVM_PC_IN_PTR             16
#define EVM_PC_IN_LEN             24
#define EVM_PC_GAS_LIMIT          32
#define EVM_PC_OUT_PTR            40
#define EVM_PC_OUT_CAP            48
#define EVM_PC_EXT_FN             56

#define EVM_PC_RES_SIZE           16
#define EVM_PCR_GAS_USED          0
#define EVM_PCR_OUT_LEN           8

/* Transaction type constants & EIP-7702 / EIP-7623 / OP-Stack gas constants. */
#define EVM_TX_TYPE_DEPOSIT       0x7E
#define EVM_GAS_TX_BASE           21000
#define EVM_GAS_ACCESS_ADDR       2400
#define EVM_GAS_ACCESS_KEY        1900
#define EVM_GAS_EIP7702_EMPTY     25000
#define EVM_GAS_EIP7702_AUTH      12500
#define EVM_EIP7702_CODE_LEN      23

/* EvmTxGasInput layout: 64 bytes. */
#define EVM_TXG_SIZE              64
#define EVM_TXG_SPEC_ID           0
#define EVM_TXG_DATA_PTR          8
#define EVM_TXG_DATA_LEN          16
#define EVM_TXG_IS_CREATE         24
#define EVM_TXG_ACCESS_ADDRS      32
#define EVM_TXG_ACCESS_KEYS       40
#define EVM_TXG_AUTH_COUNT        48
#define EVM_TXG_IS_DEPOSIT        56

/* EvmDepositTx layout: 112 bytes. */
#define EVM_DEP_SIZE              112
#define EVM_DEP_FROM              0
#define EVM_DEP_TO                24
#define EVM_DEP_VALUE             48
#define EVM_DEP_DATA_PTR          80
#define EVM_DEP_DATA_LEN          88
#define EVM_DEP_IS_CREATE         96
#define EVM_DEP_IS_SYSTEM         104

/* Static-arena journaled EVM state layouts (power-of-two entries). */
#define EVM_STATE_SIZE            128
#define EVM_ST_ACCTS_PTR          0
#define EVM_ST_ACCTS_LEN          8
#define EVM_ST_ACCTS_CAP          16
#define EVM_ST_SLOTS_PTR          24
#define EVM_ST_SLOTS_LEN          32
#define EVM_ST_SLOTS_CAP          40
#define EVM_ST_TRANS_PTR          48
#define EVM_ST_TRANS_LEN          56
#define EVM_ST_TRANS_CAP          64
#define EVM_ST_JRN_PTR            72
#define EVM_ST_JRN_LEN            80
#define EVM_ST_JRN_CAP            88
#define EVM_ST_LOGS_PTR           96
#define EVM_ST_LOGS_LEN           104
#define EVM_ST_LOGS_CAP           112

/* EvmAcctEntry: 128 bytes (lsl #7). */
#define EVM_AE_SIZE               128
#define EVM_AE_ADDR               0
#define EVM_AE_BALANCE            24
#define EVM_AE_NONCE              56
#define EVM_AE_CODE_PTR           64
#define EVM_AE_CODE_LEN           72
#define EVM_AE_CODE_HASH          80
#define EVM_AE_FLAGS              112
#define EVM_AF_EXISTS             1
#define EVM_AF_WARM               2
#define EVM_AF_CREATED            4
#define EVM_AF_SELFDESTRUCT       8

/* EvmSlotEntry: 128 bytes (lsl #7). */
#define EVM_SE_SIZE               128
#define EVM_SE_ADDR               0
#define EVM_SE_FLAGS              24
#define EVM_SE_KEY                32
#define EVM_SE_ORIGINAL           64
#define EVM_SE_CURRENT            96
#define EVM_SF_WARM               1

/* EvmTransEntry: 128 bytes (lsl #7). */
#define EVM_TE_SIZE               128
#define EVM_TE_ADDR               0
#define EVM_TE_KEY                32
#define EVM_TE_VAL                64

/* EvmJournalEntry: 64 bytes (lsl #6). */
#define EVM_JE_SIZE               64
#define EVM_JE_KIND               0
#define EVM_JE_INDEX              8
#define EVM_JE_OLD_U256           16
#define EVM_JE_AUX                48
#define EVM_JK_BALANCE            1
#define EVM_JK_NONCE              2
#define EVM_JK_ACCT_FLAGS         3
#define EVM_JK_ACCT_CODE          4
#define EVM_JK_STORAGE            5
#define EVM_JK_SLOT_WARM          6
#define EVM_JK_TSTORAGE           7
#define EVM_JK_LOG_LEN            8

/* EvmLogEntry: 256 bytes (power-of-two lsl #8 indexing). */
#define EVM_LE_SIZE               256
#define EVM_LE_ADDR               0
#define EVM_LE_NTOPICS            24
#define EVM_LE_TOPICS             32
#define EVM_LE_DATA_PTR           160
#define EVM_LE_DATA_LEN           168

/* EvmL1FeeParams (88B, u64 fields for Base L1/operator/DA fees). */
#define EVM_L1F_SIZE              88
#define EVM_L1F_BASE_FEE          0
#define EVM_L1F_OVERHEAD          8
#define EVM_L1F_BASE_SCALAR       16
#define EVM_L1F_BLOB_BASE_FEE     24
#define EVM_L1F_BLOB_SCALAR       32
#define EVM_L1F_OP_SCALAR         40
#define EVM_L1F_OP_CONST          48
#define EVM_L1F_DA_SCALAR         56
#define EVM_L1F_EMPTY_ECOTONE     64
#define EVM_L1F_RESERVED          72

/* EvmTxSettleOut (48B): final gas & fee settlement summary. */
#define EVM_TSO_SIZE              48
#define EVM_TSO_FINAL_GAS         0
#define EVM_TSO_EFF_REFUND        8
#define EVM_TSO_REIMBURSE_GAS     16
#define EVM_TSO_OP_FEE_REFUND     24
#define EVM_TSO_CALLER_REFUND_WEI 32
#define EVM_TSO_CALLER_REFUND_HI  40

/* EvmHost (128B): concrete multi-frame execution host backed by EvmState. */
#define EVM_HOST_SIZE             128
#define EVM_H_STATE_PTR           0
#define EVM_H_VT_PTR              8
#define EVM_H_ENV_PTR             16
#define EVM_H_ARENA_PTR           24
#define EVM_H_ARENA_OFF           32
#define EVM_H_ARENA_CAP           40
#define EVM_H_CODE_ARENA          48
#define EVM_H_CODE_OFF            56
#define EVM_H_CODE_CAP            64
#define EVM_H_MAX_STEPS           72
#define EVM_H_CUR_CALLER          80
#define EVM_H_CUR_ADDR            88
#define EVM_H_CUR_VAL             96

/* Per-child-frame arena slice layout (49664 = 0xC200 bytes total). */
#define EVM_CHILD_MEM_CAP         8192
#define EVM_CHILD_JD_CAP          4096
#define EVM_CHILD_RD_CAP          4096
#define EVM_CHILD_OFF_STACK       320
#define EVM_CHILD_OFF_MEM         33088
#define EVM_CHILD_OFF_JD          41280
#define EVM_CHILD_OFF_RD          45376
#define EVM_CHILD_ARENA_STRIDE    49664

/* EvmChildSpec (128B): compact descriptor passed to mako_evm_host_run_child. */
#define EVM_CS_SIZE               128
#define EVM_CS_CALLER             0
#define EVM_CS_ADDR               24
#define EVM_CS_VALUE              48
#define EVM_CS_CODE_PTR           80
#define EVM_CS_CODE_LEN           88
#define EVM_CS_IN_PTR             96
#define EVM_CS_IN_LEN             104
#define EVM_CS_OUT_PTR            112
#define EVM_CS_OUT_CAP            120
#define EVM_CS_GAS                128
#define EVM_CS_DEPTH              136
#define EVM_CS_FLAGS              144
#define EVM_CS_SPEC_ID            152
#define EVM_CS_TOTAL_SIZE         160

/* Base / OP-Stack fee vault predeploy low bytes (0x42000000000000000000000000000000000000XX). */
#define EVM_VAULT_BASE_FEE        0x19
#define EVM_VAULT_L1_FEE          0x1A
#define EVM_VAULT_OPERATOR        0x1B

/* EvmTxExecReq (256B): canonical transaction execution request for mako_evm_exec_tx. */
#define EVM_TXR_SIZE              256
#define EVM_TXR_TX_TYPE           0
#define EVM_TXR_SPEC_ID           8
#define EVM_TXR_IS_CREATE         16
#define EVM_TXR_IS_SYSTEM         24
#define EVM_TXR_CALLER            32
#define EVM_TXR_TO                56
#define EVM_TXR_VALUE             80
#define EVM_TXR_MINT              112
#define EVM_TXR_NONCE             144
#define EVM_TXR_GAS_LIMIT         152
#define EVM_TXR_MAX_FEE           160
#define EVM_TXR_MAX_PRIO          168
#define EVM_TXR_DATA_PTR          176
#define EVM_TXR_DATA_LEN          184
#define EVM_TXR_L1_PARAMS         192
#define EVM_TXR_L1_DATA_OR_FLZ    200
#define EVM_TXR_AL_PTR            208
#define EVM_TXR_AL_LEN            216
#define EVM_TXR_AUTH_PTR          224
#define EVM_TXR_AUTH_LEN          232
#define EVM_TXR_OUT_PTR           240
#define EVM_TXR_OUT_CAP           248

/* EvmTxPrepOut (96B): validated gas & fee precomputation for one transaction. */
#define EVM_TXP_SIZE              96
#define EVM_TXP_EFF_PRICE         0
#define EVM_TXP_INIT_GAS          8
#define EVM_TXP_FLOOR_GAS         16
#define EVM_TXP_OP_FEE_LIM        24
#define EVM_TXP_L1_FEE            32
#define EVM_TXP_AL_ADDRS          64
#define EVM_TXP_AL_KEYS           72
#define EVM_TXP_AUTH_COUNT        80

/* EvmTxExecRes (384B): full transaction execution receipt, gas/fee summary, and LogsBloom. */
#define EVM_TXO_SIZE              384
#define EVM_TXO_STATUS            0
#define EVM_TXO_SUCCESS           8
#define EVM_TXO_GAS_USED          16
#define EVM_TXO_GAS_REFUNDED      24
#define EVM_TXO_EFF_GAS_PRICE     32
#define EVM_TXO_OUT_LEN           40
#define EVM_TXO_LOG_START         48
#define EVM_TXO_LOG_COUNT         56
#define EVM_TXO_CREATED_ADDR      64
#define EVM_TXO_L1_FEE_WEI        88
#define EVM_TXO_OP_FEE_WEI        120
#define EVM_TXO_BLOOM             128

/* System contract constants (EIP-4788 / EIP-2935 ring window = 8191). */
#define EVM_SYS_RING_WINDOW       8191

/* EvmBlockReq (128B): block execution request for mako_evm_exec_block. */
#define EVM_BREQ_SIZE             128
#define EVM_BREQ_SPEC_ID          0
#define EVM_BREQ_HAS_BEACON       8
#define EVM_BREQ_HAS_PARENT_HASH  16
#define EVM_BREQ_BEACON_ROOT      24
#define EVM_BREQ_PARENT_HASH      56
#define EVM_BREQ_TXS_PTR          88
#define EVM_BREQ_TX_COUNT         96
#define EVM_BREQ_RECEIPTS_PTR     104
#define EVM_BREQ_L1_FEE_OUT       112
#define EVM_BREQ_UPGRADE_FLAGS    120
#define EVM_BREQ_RESERVED         120
#define EVM_UF_CANYON_ACTIVATE    1
#define EVM_UF_DENIM_BASETIME     2
#define EVM_UF_EVEREST_NONCE_MGR  4

/* EvmBlockRes (320B): cumulative block execution outcome and LogsBloom. */
#define EVM_BRES_SIZE             320
#define EVM_BRES_TXS_EXECUTED     0
#define EVM_BRES_GAS_USED         8
#define EVM_BRES_DA_FOOTPRINT     16
#define EVM_BRES_TOTAL_LOGS       24
#define EVM_BRES_BEACON_APPLIED   32
#define EVM_BRES_EIP2935_APPLIED  40
#define EVM_BRES_L1INFO_APPLIED   48
#define EVM_BRES_RESERVED         56
#define EVM_BRES_BLOOM            64

#endif /* MAKO_EVM_LAYOUT_INC */
