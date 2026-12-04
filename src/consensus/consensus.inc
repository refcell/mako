/* Canonical fixed-size struct layouts and protocol constants for mako consensus (AArch64 LE). */
#ifndef MAKO_CONSENSUS_INC
#define MAKO_CONSENSUS_INC

/* BlockInfo / L1BlockInfo (80 bytes, 8-byte aligned). */
#define BINFO_HASH           0
#define BINFO_PARENT_HASH    32
#define BINFO_NUMBER         64
#define BINFO_TIMESTAMP      72
#define BINFO_SIZE           80

/* Epoch / BlockNumHash (40 bytes, 8-byte aligned). */
#define EPOCH_HASH           0
#define EPOCH_NUMBER         32
#define EPOCH_SIZE           40

/* L2BlockInfo (128 bytes, 8-byte aligned): BlockInfo + L1 origin Epoch + seq_num. */
#define L2BINFO_HASH         0
#define L2BINFO_PARENT_HASH  32
#define L2BINFO_NUMBER       64
#define L2BINFO_TIMESTAMP    72
#define L2BINFO_L1_HASH      80
#define L2BINFO_L1_NUMBER    112
#define L2BINFO_SEQ_NUM      120
#define L2BINFO_SIZE         128

/* SystemConfig (160 bytes, 8-byte aligned). */
#define SYSCFG_OVERHEAD            0
#define SYSCFG_SCALAR              32
#define SYSCFG_BATCHER_ADDR        64
#define SYSCFG_FLAGS               84
#define SYSCFG_GAS_LIMIT           88
#define SYSCFG_BASE_FEE_SCALAR     96
#define SYSCFG_BLOB_BASE_FEE_SCALAR 104
#define SYSCFG_EIP1559_DENOM       112
#define SYSCFG_EIP1559_ELASTIC     116
#define SYSCFG_OP_FEE_SCALAR       120
#define SYSCFG_DA_FOOTPRINT_SCALAR 124
#define SYSCFG_PAD                 126
#define SYSCFG_OP_FEE_CONST        128
#define SYSCFG_MIN_BASE_FEE        136
#define SYSCFG_SIZE                160

#define SYSCFG_FLAG_BASE_FEE_SCALAR      1
#define SYSCFG_FLAG_BLOB_BASE_FEE_SCALAR 2
#define SYSCFG_FLAG_EIP1559              4
#define SYSCFG_FLAG_OP_FEE               8
#define SYSCFG_FLAG_MIN_BASE_FEE         16
#define SYSCFG_FLAG_DA_FOOTPRINT         32

/* RollupConfig (320 bytes, 8-byte aligned). */
#define RCFG_GENESIS_L1_HASH       0
#define RCFG_GENESIS_L1_NUM        32
#define RCFG_GENESIS_L2_HASH       40
#define RCFG_GENESIS_L2_NUM        72
#define RCFG_GENESIS_L2_TIME       80
#define RCFG_BLOCK_TIME            88
#define RCFG_MAX_SEQ_DRIFT         96
#define RCFG_SEQ_WINDOW_SIZE       104
#define RCFG_CHANNEL_TIMEOUT       112
#define RCFG_GRANITE_TIMEOUT       120
#define RCFG_L1_CHAIN_ID           128
#define RCFG_L2_CHAIN_ID           136
#define RCFG_REGOLITH_TIME         144
#define RCFG_CANYON_TIME           152
#define RCFG_DELTA_TIME            160
#define RCFG_ECOTONE_TIME          168
#define RCFG_FJORD_TIME            176
#define RCFG_GRANITE_TIME          184
#define RCFG_HOLOCENE_TIME         192
#define RCFG_ISTHMUS_TIME          200
#define RCFG_JOVIAN_TIME           208
#define RCFG_DENIM_TIME            216
#define RCFG_BATCH_INBOX_ADDR      224
#define RCFG_DEPOSIT_CONTRACT_ADDR 244
#define RCFG_L1_SYS_CONFIG_ADDR    264
#define RCFG_PROTO_VERSIONS_ADDR   284
#define RCFG_EIP1559_ELASTIC       304
#define RCFG_EIP1559_DENOM         308
#define RCFG_EIP1559_DENOM_CANYON  312
#define RCFG_SIZE                  320

/* Upgrade IDs matching RollupConfig timestamp table (1..9 cascade; 10 Denim standalone). */
#define MAKO_FORK_BEDROCK    0
#define MAKO_FORK_REGOLITH   1
#define MAKO_FORK_CANYON     2
#define MAKO_FORK_DELTA      3
#define MAKO_FORK_ECOTONE    4
#define MAKO_FORK_FJORD      5
#define MAKO_FORK_GRANITE    6
#define MAKO_FORK_HOLOCENE   7
#define MAKO_FORK_ISTHMUS    8
#define MAKO_FORK_JOVIAN     9
#define MAKO_FORK_DENIM      10

/* OP Stack FrameView (40 bytes, 8-byte aligned, zero-copy payload pointer). */
#define FRAME_CHANNEL_ID     0
#define FRAME_DATA_PTR       16
#define FRAME_DATA_LEN       24
#define FRAME_NUMBER         28
#define FRAME_IS_LAST        30
#define FRAME_PAD            31
#define FRAME_WIRE_LEN       32
#define FRAME_SIZE           40

/* OP Stack / Base protocol constants. */
#define MAKO_DERIVATION_VERSION_0      0
#define MAKO_FRAME_OVERHEAD            23
#define MAKO_FRAME_CHANNEL_OVERHEAD    200
#define MAKO_FRAME_MAX_LEN             1000000
#define MAKO_FJORD_MAX_SEQ_DRIFT       1800
#define MAKO_DENIM_MAX_SEQ_DRIFT       21600
#define MAKO_GRANITE_CHANNEL_TIMEOUT   50
#define MAKO_MAX_RLP_BYTES_BEDROCK     10000000
#define MAKO_MAX_RLP_BYTES_FJORD       100000000
#define MAKO_DA_FOOTPRINT_DEFAULT      400

/* Batch types and SpanBatch limits (Delta+). */
#define MAKO_BATCH_TYPE_SINGLE         0
#define MAKO_BATCH_TYPE_SPAN           1
#define MAKO_MAX_SPAN_BATCH_ELEMENTS   10000000

/* EIP-2718 transaction types allowed in OP Stack batches (Deposit 0x7e forbidden). */
#define MAKO_TX_TYPE_LEGACY            0
#define MAKO_TX_TYPE_EIP2930           1
#define MAKO_TX_TYPE_EIP1559           2
#define MAKO_TX_TYPE_EIP7702           4

/* Minimal RLP header descriptor (32 bytes, 8-byte aligned). */
#define RLPH_PAYLOAD_PTR     0
#define RLPH_PAYLOAD_LEN     8
#define RLPH_HEADER_LEN      16
#define RLPH_IS_LIST         24
#define RLPH_SIZE            32

/* SingleBatchView (96 bytes, 8-byte aligned, zero-copy txs RLP list slice). */
#define SBATCH_PARENT_HASH   0
#define SBATCH_EPOCH_HASH    32
#define SBATCH_EPOCH_NUM     64
#define SBATCH_TIMESTAMP     72
#define SBATCH_TXS_PTR       80
#define SBATCH_TXS_LEN       88
#define SBATCH_SIZE          96

/* SpanBatchPrefix (56 bytes, 8-byte aligned). */
#define SPFX_REL_TIMESTAMP   0
#define SPFX_L1_ORIGIN_NUM   8
#define SPFX_PARENT_CHECK    16
#define SPFX_L1_ORIGIN_CHECK 36
#define SPFX_SIZE            56

/* SpanTxDataView (24 bytes, 8-byte aligned, zero-copy tx data slice). */
#define STX_DATA_PTR         0
#define STX_DATA_LEN         8
#define STX_TX_TYPE          16
#define STX_SIZE             24

/* SpanBatchView (112 bytes, 8-byte aligned, zero-copy wire pointers). */
#define SPAN_PREFIX          0
#define SPAN_BLOCK_COUNT     56
#define SPAN_ORIGIN_BITS_PTR 64
#define SPAN_ORIGIN_BITS_LEN 72
#define SPAN_TOTAL_TX_COUNT  80
#define SPAN_TXS_PTR         88
#define SPAN_TXS_LEN         96
#define SPAN_WIRE_HDR_LEN    104
#define SPAN_SIZE            112

/* L1BlockInfoData (192 bytes, 8-byte aligned; Bedrock/Ecotone/Isthmus/Jovian). */
#define L1INFO_BLOCK_HASH            0
#define L1INFO_OVERHEAD              32
#define L1INFO_SCALAR                64
#define L1INFO_NUMBER                96
#define L1INFO_TIME                  104
#define L1INFO_BASE_FEE              112
#define L1INFO_SEQ_NUM               120
#define L1INFO_BLOB_BASE_FEE_HI      128
#define L1INFO_BLOB_BASE_FEE_LO      136
#define L1INFO_OP_FEE_CONST          144
#define L1INFO_BATCHER_ADDR          152
#define L1INFO_BASE_FEE_SCALAR       172
#define L1INFO_BLOB_BASE_FEE_SCALAR  176
#define L1INFO_OP_FEE_SCALAR         180
#define L1INFO_DA_FOOTPRINT_SCALAR   184
#define L1INFO_VARIANT               186
#define L1INFO_SIZE                  192

#define MAKO_L1INFO_BEDROCK          0
#define MAKO_L1INFO_ECOTONE          1
#define MAKO_L1INFO_ISTHMUS          2
#define MAKO_L1INFO_JOVIAN           3

#define MAKO_L1INFO_BEDROCK_LEN      260
#define MAKO_L1INFO_ECOTONE_LEN      164
#define MAKO_L1INFO_ISTHMUS_LEN      176
#define MAKO_L1INFO_JOVIAN_LEN       178

/* Deposit transaction type & source domain IDs. */
#define MAKO_DEPOSIT_TX_TYPE         0x7e
#define MAKO_DEPOSIT_DOMAIN_USER     0
#define MAKO_DEPOSIT_DOMAIN_L1INFO   1
#define MAKO_DEPOSIT_DOMAIN_UPGRADE  2

/* EIP-4844 OP Stack Blob constants. */
#define MAKO_BYTES_PER_BLOB          131072
#define MAKO_BLOB_ENCODING_VERSION   0
#define MAKO_BLOB_ENCODING_ROUNDS    1024
#define MAKO_BLOB_MAX_DATA_SIZE      130044
#define MAKO_BLOB_RAW_SIZE           130048

/* Derivation Stage 1: L1Traversal state (112 bytes, 8-byte aligned). */
#define L1TRAV_BLOCK                 0
#define L1TRAV_DONE                  80
#define L1TRAV_HAS_BLOCK             88
#define L1TRAV_HOLOCENE_ACTIVE       96
#define L1TRAV_SIZE                  112

/* Derivation status codes (positive, non-error control signals). */
#define MAKO_DERIVE_RESET_HOLOCENE   1

/* Derivation Stage 2: L1Retrieval state (112 bytes, 8-byte aligned). */
#define L1RET_BLOCK                  0
#define L1RET_HAS_BLOCK              80
#define L1RET_TX_INDEX               88
#define L1RET_BLOB_INDEX             96
#define L1RET_EOF                    104
#define L1RET_SIZE                   112

/* Derivation Stage 3: FrameQueue bounded static queue (2584 bytes, 8-byte aligned). */
#define MAKO_FQ_CAP                  64
#define FQ_HEAD                      0
#define FQ_LEN                       8
#define FQ_PAD                       16
#define FQ_FRAMES                    24
#define FQ_SIZE                      2584

/* Derivation Stage 4: ChannelSlot (1088 bytes) and ChannelBank (17568 bytes). */
#define MAKO_CH_MAX_FRAMES           64
#define MAKO_CB_CAP                  16
#define MAKO_CB_MAX_SIZE_BEDROCK     100000000
#define MAKO_CB_MAX_SIZE_FJORD       1000000000

#define CBCH_ID                      0
#define CBCH_OPEN_BLOCK_NUM          16
#define CBCH_EST_SIZE                24
#define CBCH_HIGHEST_L1_NUM          32
#define CBCH_FRAME_MASK              40
#define CBCH_CLOSED                  48
#define CBCH_ACTIVE                  49
#define CBCH_LAST_FRAME              50
#define CBCH_HIGHEST_FRAME           52
#define CBCH_FRAME_COUNT             54
#define CBCH_FRAMES                  56
#define CBCH_SIZE                    1088

#define CB_COUNT                     0
#define CB_TOTAL_SIZE                8
#define CB_MAX_SIZE                  16
#define CB_HOLOCENE_MODE             24
#define CB_FIFO                      32
#define CB_SLOTS                     160
#define CB_SIZE                      17568

/* Derivation Stages 5-7: ChannelReader, BatchQueue validity, DepositLog, AttributesQueue. */
#define MAKO_CH_COMP_BROTLI          1
#define MAKO_CH_COMP_ZLIB_METHOD     8

#define MAKO_BATCH_DROP              0
#define MAKO_BATCH_ACCEPT            1
#define MAKO_BATCH_UNDECIDED         2
#define MAKO_BATCH_FUTURE            3
#define MAKO_BATCH_PAST              4

/* DepositLogView (144 bytes, 8-byte aligned; decoded TransactionDeposited v0 log). */
#define DLOG_MINT                    0
#define DLOG_VALUE                   32
#define DLOG_FROM                    64
#define DLOG_TO                      84
#define DLOG_GAS_LIMIT               104
#define DLOG_DATA_PTR                112
#define DLOG_DATA_LEN                120
#define DLOG_IS_CREATION             128
#define DLOG_SIZE                    144

/* PayloadAttrsView (64 bytes, 8-byte aligned; output of Stage 7 AttributesQueue). */
#define PATTR_TIMESTAMP              0
#define PATTR_L1_TX_PTR              8
#define PATTR_L1_TX_LEN              16
#define PATTR_BATCH_TXS_PTR          24
#define PATTR_BATCH_TXS_LEN          32
#define PATTR_NO_TX_POOL             40
#define PATTR_INJECT_DEPOSITS        48
#define PATTR_EPOCH_NUM              56
#define PATTR_SIZE                   64

/* Consensus Engine driver state machine (576 bytes, 8-byte aligned). */
#define ENG_UNSAFE_HEAD              0
#define ENG_LOCAL_SAFE_HEAD          128
#define ENG_SAFE_HEAD                256
#define ENG_FINALIZED_HEAD           384
#define ENG_PAYLOAD_ID               512
#define ENG_PHASE                    520
#define ENG_EL_SYNC_DONE             528
#define ENG_NEED_RESET               536
#define ENG_BUILD_IS_SAFE            544
#define ENG_L1_FINALIZED_NUM         552
#define ENG_SIZE                     576

#define MAKO_ENG_IDLE                0
#define MAKO_ENG_BUILDING            1
#define MAKO_ENG_INSERTING           2
#define MAKO_ENG_COMMITTING          3
#define MAKO_ENG_RESETTING           4

#define MAKO_ENG_STATUS_VALID        0
#define MAKO_ENG_STATUS_INVALID      1
#define MAKO_ENG_STATUS_SYNCING      2
#define MAKO_ENG_STATUS_ACCEPTED     3
#define MAKO_ENG_STATUS_INVALID_HASH 4

/* ForkchoiceState (96 bytes, 8-byte aligned). */
#define FCU_HEAD_HASH                0
#define FCU_SAFE_HASH                32
#define FCU_FINALIZED_HASH           64
#define FCU_SIZE                     96

/* 200 ms subsecond Sequencer state (256 bytes, 8-byte aligned; 150 ms seal deadline). */
#define SEQ_CUR_L1                   0
#define SEQ_NEXT_L1                  80
#define SEQ_HAS_NEXT_L1              160
#define SEQ_GENESIS_NS               168
#define SEQ_ACTIVE_SLOT              176
#define SEQ_SEAL_DEADLINE_NS         184
#define SEQ_STATE                    192
#define SEQ_ACTIVE_PAYLOAD_ID        200
#define SEQ_RECOVERY_MODE            208
#define SEQ_BLOCKS_PRODUCED          216
#define SEQ_LAST_PUBLISHED_NUM       224
#define SEQ_NEXT_L2_TS_MS            232
#define SEQ_NEXT_NO_TX_POOL          240
#define SEQ_SIZE                     256

#define MAKO_SEQ_STOPPED             0
#define MAKO_SEQ_IDLE                1
#define MAKO_SEQ_BUILDING            2
#define MAKO_SEQ_SEALED              3

#define MAKO_SEQ_ORIGIN_CURRENT      0
#define MAKO_SEQ_ORIGIN_ADVANCED     1

/* P2P unsafe L2 block gossip envelope, Snappy framing, and bounded peer scoring. */
#define MAKO_P2P_MAX_GOSSIP_BYTES    10485760
#define MAKO_P2P_SIG_LEN             65
#define MAKO_P2P_MAX_FUTURE_SEC      5
#define MAKO_P2P_MAX_PAST_SEC        60

/* P2pEnvelopeView (24 bytes, 8-byte aligned; zero-copy pointers into decompressed frame). */
#define P2PENV_SIG_PTR               0
#define P2PENV_PAYLOAD_PTR           8
#define P2PENV_PAYLOAD_LEN           16
#define P2PENV_SIZE                  24

/* Bounded PeerTable (32 peers x 48 bytes + 16-byte header = 1552 bytes; fixed-point x1000). */
#define MAKO_PEER_CAP                32
#define MAKO_PEER_GOSSIP_THRESH      (-10000)
#define MAKO_PEER_GRAYLIST_THRESH    (-40000)
#define MAKO_PEER_MAX_SCORE          34000
#define MAKO_PEER_MIN_SCORE          (-1000000)

#define PEER_ID                      0
#define PEER_SCORE                   16
#define PEER_INVALID_MSGS            24
#define PEER_VALID_MSGS              32
#define PEER_ACTIVE                  40
#define PEER_ENTRY_SIZE              48

#define PT_COUNT                     0
#define PT_GRAYLISTED                8
#define PT_ENTRIES                   16
#define PT_SIZE                      1552

/* SafeDB (64 entries x 80B + 16B header = 5136 bytes) and optimism_* RPC constants. */
#define MAKO_SAFEDB_CAP              64
#define SDBE_L1_EPOCH                0
#define SDBE_SAFE_EPOCH              40
#define SDBE_SIZE                    80

#define SDB_COUNT                    0
#define SDB_PAD                      8
#define SDB_ENTRIES                  16
#define SDB_SIZE                     5136

#define MAKO_OPRPC_SYNC_STATUS       1
#define MAKO_OPRPC_ROLLUP_CONFIG     2
#define MAKO_OPRPC_OUTPUT_AT_BLOCK   3
#define MAKO_OPRPC_SAFE_HEAD_AT_L1   4
#define MAKO_OPRPC_JSON_W_SIZE       24
#define MAKO_OPRPC_ADMIN_SEQ_ACTIVE  5
#define MAKO_OPRPC_ADMIN_START_SEQ   6
#define MAKO_OPRPC_ADMIN_STOP_SEQ    7
#define MAKO_OPRPC_ERR_SERVER        -32000

/* OpRpcCtx (80 bytes, 8-byte aligned; live CL component pointers for JSON-RPC dispatch). */
#define OPRPC_CTX_CUR_L1             0
#define OPRPC_CTX_HEAD_L1            8
#define OPRPC_CTX_ENG                16
#define OPRPC_CTX_CFG                24
#define OPRPC_CTX_SAFEDB             32
#define OPRPC_CTX_SEQ                40
#define OPRPC_CTX_OUT_STATE          48
#define OPRPC_CTX_OUT_BRIDGE         56
#define OPRPC_CTX_OUT_BLK            64
#define OPRPC_CTX_ADMIN_EN           72
#define OPRPC_CTX_SIZE               80

/* P2P SeenCache anti-replay & max-5-per-height guard (64 x 40B + 16B = 2576 bytes). */
#define MAKO_SEEN_CAP                64
#define MAKO_SEEN_MAX_PER_HEIGHT     5
#define SEEN_E_HASH                  0
#define SEEN_E_HEIGHT                32
#define SEEN_E_SIZE                  40

#define SEEN_COUNT                   0
#define SEEN_NEXT_EVICT              8
#define SEEN_ENTRIES                 16
#define SEEN_SIZE                    2576

/* SpanTxsView (128 bytes, 8-byte aligned; zero-copy SpanBatchTransactions columns). */
#define STXV_TOTAL_TXS               0
#define STXV_LEGACY_TXS              8
#define STXV_CC_BITS_PTR             16
#define STXV_CC_BITS_LEN             24
#define STXV_YPAR_BITS_PTR           32
#define STXV_YPAR_BITS_LEN           40
#define STXV_SIGS_PTR                48
#define STXV_TOS_PTR                 56
#define STXV_TOS_COUNT               64
#define STXV_TXDATA_PTR              72
#define STXV_TXDATA_LEN              80
#define STXV_NONCES_PTR              88
#define STXV_GASES_PTR               96
#define STXV_PROT_BITS_PTR           104
#define STXV_PROT_BITS_LEN           112
#define STXV_WIRE_LEN                120
#define STXV_SIZE                    128

/* DerivePipeline (20656 bytes, 16-byte aligned; zero-alloc 7-stage OP Stack driver). */
#define DPIPE_CFG                    0
#define DPIPE_TRAV                   8
#define DPIPE_RET                    120
#define DPIPE_FQ                     232
#define DPIPE_CB                     2816
#define DPIPE_CURSOR                 20384
#define DPIPE_L1_WIN                 20400
#define DPIPE_L1_COUNT               20560
#define DPIPE_INCL                   20568
#define DPIPE_SIZE                   20656

/* Stateful BatchQueue / BatchMux (7040 bytes, 16-byte aligned; static bounded buffers). */
#define MAKO_BQ_L1_CAP               16
#define MAKO_BQ_BATCH_CAP            32
#define MAKO_BQ_ORIGIN_READY         0
#define MAKO_BQ_ORIGIN_BEHIND        1
#define MAKO_BQ_EMPTY_WAIT           0
#define MAKO_BQ_EMPTY_GEN            1
#define MAKO_BQ_EMPTY_ADVANCE        2

/* BatchEntry (176 bytes, 8-byte aligned: SingleBatchView + inclusion BlockInfo). */
#define BQE_BATCH                    0
#define BQE_INCL                     96
#define BQE_SIZE                     176

#define BQ_L1_COUNT                  0
#define BQ_BATCH_COUNT               8
#define BQ_HOLOCENE_STRICT           16
#define BQ_NEED_FLUSH                24
#define BQ_HAS_ORIGIN                32
#define BQ_ORIGIN                    40
#define BQ_L1_BLOCKS                 120
#define BQ_ENTRIES                   1400
#define BQ_SIZE                      7040

/* Network upgrade deposit tx builders (Ecotone, Fjord, Isthmus, Jovian). */
#define MAKO_UPGRADE_ECOTONE         0
#define MAKO_UPGRADE_FJORD           1
#define MAKO_UPGRADE_ISTHMUS         2
#define MAKO_UPGRADE_JOVIAN          3
#define MAKO_UPGRADE_COUNT           4
#define MAKO_UPGRADE_TX_ECOTONE      6
#define MAKO_UPGRADE_TX_FJORD        3
#define MAKO_UPGRADE_TX_ISTHMUS      8
#define MAKO_UPGRADE_TX_JOVIAN       5
#define MAKO_UPGRADE_TX_TOTAL        22
#define MAKO_UPGRADE_BIT_ECOTONE     1
#define MAKO_UPGRADE_BIT_FJORD       2
#define MAKO_UPGRADE_BIT_ISTHMUS     4
#define MAKO_UPGRADE_BIT_JOVIAN      8
#define MAKO_UPGRADE_DEPOSIT_DOMAIN  2
#define MAKO_UPGRADE_CALLDATA_LEN    36
#define MAKO_UPGRADE_MAX_INPUT_LEN   1048576

#define MAKO_UPG_FROM_ZERO           0
#define MAKO_UPG_FROM_DEPOSITOR      1
#define MAKO_UPG_FROM_DEPLOYER       2
#define MAKO_UPG_FROM_EXTRA          3
#define MAKO_UPG_TO_CREATE           0
#define MAKO_UPG_TO_PREDEPLOY        1
#define MAKO_UPG_IN_BYTECODE         0
#define MAKO_UPG_IN_UPGRADE_TO       1
#define MAKO_UPG_IN_SELECTOR         2

/* UpgradeDepositDesc (144 bytes, 8-byte aligned; self-contained upgrade TxDeposit). */
#define UPG_DESC_SOURCE_HASH         0
#define UPG_DESC_FROM                32
#define UPG_DESC_HAS_TO              52
#define UPG_DESC_TO                  56
#define UPG_DESC_GAS_LIMIT           80
#define UPG_DESC_INPUT_PTR           88
#define UPG_DESC_INPUT_LEN           96
#define UPG_DESC_DATA_INLINE         104
#define UPG_DESC_SIZE                144

/* Engine API JSON-RPC wire codec (V2/V3/V4 requests & PayloadStatusV1/FCU responses). */
#define MAKO_ENG_API_V2              2
#define MAKO_ENG_API_V3              3
#define MAKO_ENG_API_V4              4
#define MAKO_ENG_MAX_TXS             4096
#define MAKO_ENG_MAX_DATA_LEN        1048576

/* EngineTxSlice (16 bytes, 8-byte aligned; zero-copy raw EIP-2718 tx bytes). */
#define ENGTX_PTR                    0
#define ENGTX_LEN                    8
#define ENGTX_SIZE                   16

/* EnginePayloadAttrs flags bitmask. */
#define MAKO_ATTR_HAS_TXS            1
#define MAKO_ATTR_HAS_NO_TX_POOL     2
#define MAKO_ATTR_NO_TX_POOL_VAL     4
#define MAKO_ATTR_HAS_GAS_LIMIT      8
#define MAKO_ATTR_HAS_EIP1559        16
#define MAKO_ATTR_HAS_MIN_BASE_FEE   32
#define MAKO_ATTR_HAS_WITHDRAWALS    64
#define MAKO_ATTR_HAS_BEACON_ROOT    128
#define MAKO_ATTR_BASE_FLAGS         15

/* EnginePayloadAttrs (144 bytes, 8-byte aligned; OP Stack BasePayloadAttributes). */
#define ENGATTR_TIMESTAMP            0
#define ENGATTR_PREV_RANDAO          8
#define ENGATTR_FEE_RECIPIENT        40
#define ENGATTR_BEACON_ROOT          64
#define ENGATTR_TXS_PTR              96
#define ENGATTR_TX_COUNT             104
#define ENGATTR_GAS_LIMIT            112
#define ENGATTR_EIP1559_PARAMS       120
#define ENGATTR_MIN_BASE_FEE         128
#define ENGATTR_FLAGS                136
#define ENGATTR_SIZE                 144

/* EngineExecPayload (624 bytes, 8-byte aligned; ExecutionPayloadV2/V3/V4 + beacon root). */
#define ENGP_PARENT_HASH             0
#define ENGP_FEE_RECIPIENT           32
#define ENGP_STATE_ROOT              56
#define ENGP_RECEIPTS_ROOT           88
#define ENGP_LOGS_BLOOM              120
#define ENGP_PREV_RANDAO             376
#define ENGP_BASE_FEE                408
#define ENGP_BLOCK_HASH              440
#define ENGP_WITHDRAWALS_ROOT        472
#define ENGP_BEACON_ROOT             504
#define ENGP_BLOCK_NUMBER            536
#define ENGP_GAS_LIMIT               544
#define ENGP_GAS_USED                552
#define ENGP_TIMESTAMP               560
#define ENGP_BLOB_GAS_USED           568
#define ENGP_EXCESS_BLOB_GAS         576
#define ENGP_EXTRA_PTR               584
#define ENGP_EXTRA_LEN               592
#define ENGP_TXS_PTR                 600
#define ENGP_TX_COUNT                608
#define ENGP_SIZE                    624

/* EnginePayloadStatus (64 bytes, 8-byte aligned; parsed Engine API PayloadStatusV1). */
#define ENGST_STATUS                 0
#define ENGST_HAS_VALID_HASH         8
#define ENGST_LATEST_VALID_HASH      16
#define ENGST_VAL_ERR_OFF            48
#define ENGST_VAL_ERR_LEN            56
#define ENGST_SIZE                   64

/* EngineFcuResult (80 bytes, 8-byte aligned; parsed Engine API ForkchoiceUpdatedV1). */
#define ENGF_STATUS                  0
#define ENGF_HAS_PAYLOAD_ID          64
#define ENGF_PAYLOAD_ID              72
#define ENGF_SIZE                    80

/* Unified ConsensusNode service (38576 bytes, 16-byte aligned; static/arena, zero heap). */
#define MAKO_NODE_MODE_VALIDATOR     0
#define MAKO_NODE_MODE_SEQUENCER     1

#define MAKO_CNODE_ACT_NONE          0
#define MAKO_CNODE_ACT_RESET         1
#define MAKO_CNODE_ACT_SEQ_BUILD     2
#define MAKO_CNODE_ACT_SEQ_SEAL      4
#define MAKO_CNODE_ACT_DERIVE_SAFE   8
#define MAKO_CNODE_ACT_FIN_PROMOTE   16
#define MAKO_CNODE_ACT_P2P_UNSAFE    32

#define MAKO_P2P_SCORE_VALID         1000
#define MAKO_P2P_SCORE_INVALID       (-10000)

#define CNODE_CFG                    0
#define CNODE_IO                     8
#define CNODE_MODE                   16
#define CNODE_ADMIN_EN               24
#define CNODE_NEXT_PAYLOAD_ID        32
#define CNODE_STEPS                  40
#define CNODE_DERIVED_COUNT          48
#define CNODE_P2P_ACCEPTED           56
#define CNODE_P2P_REJECTED           64
#define CNODE_RESETS                 72
#define CNODE_HAS_L1_FIN             80
#define CNODE_VERIFIER_L1_CONFS      88
#define CNODE_SIGNER_ADDR            96
#define CNODE_HEAD_L1                128
#define CNODE_FIN_L1                 208
#define CNODE_SAFE_ANCHOR            288
#define CNODE_FIN_ANCHOR             416
#define CNODE_SYSCFG                 544
#define CNODE_RPC_CTX                704
#define CNODE_ENG                    784
#define CNODE_SEQ                    1360
#define CNODE_PEERS                  1616
#define CNODE_SEEN                   3168
#define CNODE_SAFEDB                 5744
#define CNODE_BQ                     10880
#define CNODE_PIPE                   17920
#define CNODE_SIZE                   38576

/* OP Stack ENR `opstack` entry (16 bytes, 8-byte aligned; chain_id + version uvarints). */
#define ENROP_CHAIN_ID               0
#define ENROP_VERSION                8
#define ENROP_SIZE                   16

#define MAKO_ENR_VALID               0
#define MAKO_ENR_ERR_DECODE          1
#define MAKO_ENR_ERR_VERSION         2
#define MAKO_ENR_ERR_CHAIN_ID        3

/* Bounded P2P Connection Gater (IPv4/IPv6 addresses, CIDR subnets, peer block/protect sets). */
#define MAKO_IP_V4                   4
#define MAKO_IP_V6                   6

/* MakoIpAddr (24 bytes, 8-byte aligned; big-endian network bytes at IP_BYTES). */
#define IP_FAMILY                    0
#define IP_BYTES                     8
#define IP_SIZE                      24

/* MakoCidr (32 bytes, 8-byte aligned; canonical masked network bytes + prefix 0..32/128). */
#define CIDR_FAMILY                  0
#define CIDR_BYTES                   8
#define CIDR_PREFIX                  24
#define CIDR_SIZE                    32

/* MakoPeerGater (2848 bytes, 16-byte aligned; 32-entry cap per set, zero heap). */
#define MAKO_GATER_CAP               32
#define GATER_BLK_PEER_CNT           0
#define GATER_PROT_PEER_CNT          8
#define GATER_BLK_ADDR_CNT           16
#define GATER_BLK_SUBNET_CNT         24
#define GATER_BLK_PEERS              32
#define GATER_PROT_PEERS             544
#define GATER_BLK_ADDRS              1056
#define GATER_BLK_SUBNETS            1824
#define GATER_SIZE                   2848

#define MAKO_GATE_ALLOW              0
#define MAKO_GATE_PEER_BLOCKED       1
#define MAKO_GATE_ADDR_BLOCKED       2
#define MAKO_GATE_SUBNET_BLOCKED     3
#define MAKO_GATE_BAD_IP             4

/* OP Stack P2P ExecutionPayloadEnvelope V1..V4 SSZ wire codec & BlockValidity verdicts. */
#define MAKO_P2P_V1                  1
#define MAKO_P2P_V2                  2
#define MAKO_P2P_V3                  3
#define MAKO_P2P_V4                  4

#define MAKO_SSZ_EP_V1_FIXED         508
#define MAKO_SSZ_EP_V2_FIXED         512
#define MAKO_SSZ_EP_V3_FIXED         528
#define MAKO_SSZ_EP_V4_FIXED         560
#define MAKO_P2P_MAX_EXTRA_LEN       32

/* P2pPayloadEnvelope (752 bytes, 16-byte aligned; embeds EngineExecPayload at +120). */
#define P2PPL_VERSION                0
#define P2PPL_HAS_BEACON             8
#define P2PPL_SIG                    16
#define P2PPL_PAYLOAD_HASH           88
#define P2PPL_PAYLOAD                120
#define P2PPL_SIZE                   752

#define MAKO_BLKVAL_OK               0
#define MAKO_BLKVAL_ERR_VERSION      1
#define MAKO_BLKVAL_ERR_TIMESTAMP    2
#define MAKO_BLKVAL_ERR_SIG          3
#define MAKO_BLKVAL_ERR_BASE_FEE     4
#define MAKO_BLKVAL_ERR_GAS          5
#define MAKO_BLKVAL_ERR_EXTRA        6
#define MAKO_BLKVAL_ERR_BLOB_GAS     7
#define MAKO_BLKVAL_ERR_EXCESS_BLOB  8
#define MAKO_BLKVAL_ERR_BEACON_ROOT  9
#define MAKO_BLKVAL_ERR_BLOCK_HASH   10
#define MAKO_BLKVAL_ERR_TOO_MANY     11
#define MAKO_BLKVAL_ERR_SEEN         12

#define MAKO_P2P_ACCEPT              0
#define MAKO_P2P_IGNORE              1
#define MAKO_P2P_REJECT              2

/* L1 confirmation-depth filter (24 bytes, 8-byte aligned; matches ConfDepthProvider). */
#define CDEPTH_L1_HEAD               0
#define CDEPTH_DEPTH                 8
#define CDEPTH_FILTERED              16
#define CDEPTH_SIZE                  24

/* EIP-4844 Beacon blob sidecar (112 bytes, 8-byte aligned; zero-copy blob pointer). */
#define MAKO_BEACON_MAX_BLOBS        64
#define MAKO_BLOB_COMMIT_LEN         48
#define MAKO_BLOB_PROOF_LEN          48
#define MAKO_BLOB_VHASH_LEN          32
#define BSIDE_BLOB_PTR               0
#define BSIDE_INDEX                  8
#define BSIDE_COMMITMENT             16
#define BSIDE_PROOF                  64
#define BSIDE_SIZE                   112


/* Stateful AttributesBuilder (320 bytes, 16-byte aligned; static, zero heap). */
#define MAKO_DENIM_GAS_SCALE         10
#define MAKO_BASETIME_TX_LEN         122
#define MAKO_ATTRB_MAX_RECEIPTS      4096
#define MAKO_ATTRB_MAX_LOGS          4096
#define ATTRB_CFG                    0
#define ATTRB_SYSCFG                 8
#define ATTRB_HAS_CACHE              168
#define ATTRB_PARENT                 176
#define ATTRB_PRAGUE_TIME            304
#define ATTRB_OSAKA_TIME             312
#define ATTRB_SIZE                   320

/* Caller-owned static output arena for AttributesBuilder transactions (48 bytes). */
#define ATRA_TXS                     0
#define ATRA_TX_COUNT                8
#define ATRA_TX_CAP                  16
#define ATRA_BUF                     24
#define ATRA_USED                    32
#define ATRA_CAP                     40
#define ATRA_SIZE                    48

/* Safe/unsafe attribute consolidation match & mismatch codes (attributes.rs). */
#define MAKO_ATTR_MATCH_OK                       0
#define MAKO_ATTR_MISMATCH_PARENT_HASH           1
#define MAKO_ATTR_MISMATCH_TIMESTAMP             2
#define MAKO_ATTR_MISMATCH_PREV_RANDAO           3
#define MAKO_ATTR_MISMATCH_TX_LEN                4
#define MAKO_ATTR_MISMATCH_TX_CONTENT            5
#define MAKO_ATTR_MISMATCH_GAS_LIMIT             6
#define MAKO_ATTR_MISMATCH_WITHDRAWALS_BEDROCK   7
#define MAKO_ATTR_MISMATCH_WITHDRAWALS_CANYON    8
#define MAKO_ATTR_MISMATCH_WITHDRAWALS_EMPTY_HASH 9
#define MAKO_ATTR_MISMATCH_WITHDRAWALS_ISTHMUS   10
#define MAKO_ATTR_MISMATCH_BEACON_ROOT           11
#define MAKO_ATTR_MISMATCH_FEE_RECIPIENT         12
#define MAKO_ATTR_MISMATCH_MISSING_ATTR_EIP1559  13
#define MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO 14
#define MAKO_ATTR_MISMATCH_MISSING_BLK_EIP1559   15
#define MAKO_ATTR_MISMATCH_EXTRA_DATA_VER        16
#define MAKO_ATTR_MISMATCH_EIP1559_PARAMS        17
#define MAKO_ATTR_MISMATCH_MISSING_ATTR_MIN_BF   18
#define MAKO_ATTR_MISMATCH_MIN_BASE_FEE          19

#define MAKO_CONSOL_ACT_TRANSIENT                0
#define MAKO_CONSOL_ACT_SEND_FCU                 1
#define MAKO_CONSOL_ACT_BUILD                    2

/* Engine Task Queue kinds/priorities (Reset > Build > InsertUnsafe > Consolidate > Finalize). */
#define MAKO_ETASK_FINALIZE                      1
#define MAKO_ETASK_CONSOLIDATE                   2
#define MAKO_ETASK_INSERT_UNSAFE                 3
#define MAKO_ETASK_BUILD                         4
#define MAKO_ETASK_RESET                         5

/* Engine Task error severities and resulting drain actions. */
#define MAKO_ESEV_TEMPORARY                      0
#define MAKO_ESEV_DEFERRED                       1
#define MAKO_ESEV_FLUSH                          2
#define MAKO_ESEV_RESET                          3
#define MAKO_ESEV_CRITICAL                       4

#define MAKO_ETQ_ACT_RETRY                       0
#define MAKO_ETQ_ACT_DEFER                       1
#define MAKO_ETQ_ACT_FLUSH                       2
#define MAKO_ETQ_ACT_RESET                       3
#define MAKO_ETQ_ACT_CRITICAL                    4

/* EngineTaskItem (64 bytes, 8-byte aligned) & bounded EngineTaskQueue (4128 bytes). */
#define MAKO_ETQ_CAP                             64
#define ETASK_KIND                               0
#define ETASK_SEQ                                8
#define ETASK_ARG0                               16
#define ETASK_ARG1                               24
#define ETASK_HASH                               32
#define ETASK_SIZE                               64

#define ETQ_LEN                                  0
#define ETQ_NEXT_SEQ                             8
#define ETQ_DROPPED                              16
#define ETQ_RESET_COUNT                          24
#define ETQ_ITEMS                                32
#define ETQ_SIZE                                 4128

/* Engine API HTTP+JWT client framing config (56 bytes, 8-byte aligned). */
#define EHTTP_HOST_PTR                           0
#define EHTTP_HOST_LEN                           8
#define EHTTP_SECRET_PTR                         16
#define EHTTP_NOW_SECS                           24
#define EHTTP_REQ_ID                             32
#define EHTTP_SCRATCH_PTR                        40
#define EHTTP_SCRATCH_CAP                        48
#define EHTTP_SIZE                               56

/* Extended OP Stack consensus RPC method IDs (8..20: healthz, extended admin_*, opp2p_*). */
#define MAKO_OPRPC_HEALTHZ                       8
#define MAKO_OPRPC_ADMIN_CONDUCTOR_EN            9
#define MAKO_OPRPC_ADMIN_RECOVER_MODE            10
#define MAKO_OPRPC_ADMIN_SET_RECOVER             11
#define MAKO_OPRPC_ADMIN_OVERRIDE_LEADER         12
#define MAKO_OPRPC_P2P_SELF                      13
#define MAKO_OPRPC_P2P_PEERS                     14
#define MAKO_OPRPC_P2P_PEER_STATS                15
#define MAKO_OPRPC_P2P_BLOCK_PEER                16
#define MAKO_OPRPC_P2P_UNBLOCK_PEER              17
#define MAKO_OPRPC_P2P_LIST_BLOCKED              18
#define MAKO_OPRPC_P2P_PROTECT_PEER              19
#define MAKO_OPRPC_P2P_UNPROTECT_PEER            20

/* OpRpcExtCtx (64 bytes, 8-byte aligned; wires OpRpcCtx + PeerTable + MakoPeerGater + Node). */
#define OPRPC_EXT_BASE                           0
#define OPRPC_EXT_PEERS                          8
#define OPRPC_EXT_GATER                          16
#define OPRPC_EXT_SELF_ID                        24
#define OPRPC_EXT_COND_EN                        32
#define OPRPC_EXT_LEADER_OVRD                    40
#define OPRPC_EXT_P2P_EN                         48
#define OPRPC_EXT_NODE                           56
#define OPRPC_EXT_SIZE                           64

/* Sequencer Conductor, Recovery-Mode, & PayloadSealer state machine (base-ref parity). */
#define MAKO_SEAL_IDLE                           0
#define MAKO_SEAL_SEALED                         1
#define MAKO_SEAL_COMMITTED                      2
#define MAKO_SEAL_GOSSIPED                       3
#define MAKO_SEAL_PRIVATE                        4

#define MAKO_SEAL_OUT_IDLE                       0
#define MAKO_SEAL_OUT_PENDING                    1
#define MAKO_SEAL_OUT_INSERTED                   2
#define MAKO_SEAL_OUT_RETRY                      3

#define MAKO_COND_ROLE_FOLLOWER                  0
#define MAKO_COND_ROLE_LEADER                    1
#define MAKO_COND_ROLE_DEGRADED                  2

#define MAKO_COND_OK                             0
#define MAKO_COND_ERR_NOT_LEADER                 1
#define MAKO_COND_ERR_INACTIVE                   2
#define MAKO_COND_ERR_RPC                        3
#define MAKO_COND_ERR_REJECTED                   4

/* CondState (192 bytes, 8-byte aligned; static HA conductor + sealer + recovery counters). */
#define COND_ENABLED                             0
#define COND_ACTIVE                              8
#define COND_IS_LEADER                           16
#define COND_LEADER_OVERRIDDEN                   24
#define COND_BINARY_COMMIT                       32
#define COND_TERM                                40
#define COND_LAST_HEARTBEAT_NS                   48
#define COND_LEASE_TIMEOUT_NS                    56
#define COND_COMMITS_OK                          64
#define COND_COMMITS_ERR                         72
#define COND_FAILOVERS                           80
#define COND_RECOVERY_BLOCKS                     88
#define COND_DRIFT_EMPTY_BLOCKS                  96
#define COND_UPGRADE_EMPTY_BLOCKS                104
#define COND_SEAL_STATE                          112
#define COND_SEAL_PRIVATE                        120
#define COND_SEAL_BLK_NUM                        128
#define COND_SEAL_BLK_HASH                       136
#define COND_SEAL_RETRIES                        168
#define COND_PENDING_STOP                        176
#define COND_LAST_ERR                            184
#define COND_SIZE                                192

/* Multi-node consensus DST 88-byte wire packet (fits MakoSimWorld SIM_MAX_PAYLOAD = 88). */
#define MAKO_CDST_KIND_UNSAFE_BLK                1
#define MAKO_CDST_KIND_L1_SAFE                   2
#define MAKO_CDST_KIND_HEARTBEAT                 3
#define MAKO_CDST_MAX_DRAIN                      64
#define MAKO_CDST_SIM_MAX_NODES                  8

#define CDST_PKT_KIND                            0
#define CDST_PKT_TERM                            8
#define CDST_PKT_BLK_NUM                         16
#define CDST_PKT_TIMESTAMP                       24
#define CDST_PKT_L1_NUM                          32
#define CDST_PKT_BLK_HASH                        40
#define CDST_PKT_PARENT_LO                       72
#define CDST_PKT_L1_HASH_LO                      80
#define CDST_PKT_SIZE                            88

/* Discv5 Kademlia routing, bounded ENR BootStore, and PeerMonitoring (base-ref parity). */
#define MAKO_BOOTSTORE_CAP                       32
#define MAKO_PMON_BAN_CAP                        32
#define MAKO_SCORE_Q16                           65536
#define MAKO_PSCORE_OFF                          0
#define MAKO_PSCORE_LIGHT                        1
#define MAKO_PMON_DEFAULT_EPS                    10
#define MAKO_PMON_BAN_REFRESHED                  0
#define MAKO_PMON_BAN_NEW                        1
#define MAKO_PMON_BAN_PROTECTED                  2

/* DiscPeerRec (112 bytes, 8-byte aligned; validated Discv5/ENR peer record). */
#define DPEER_NODE_ID                            0
#define DPEER_PEER_ID                            32
#define DPEER_IP                                 48
#define DPEER_UDP_PORT                           72
#define DPEER_TCP_PORT                           80
#define DPEER_ENR_SEQ                            88
#define DPEER_CHAIN_ID                           96
#define DPEER_LAST_SEEN_NS                       104
#define DPEER_SIZE                               112

/* BootStore (3616 bytes, 16-byte aligned; 32-entry FIFO ring w/ chain_id ENR validation). */
#define BSTORE_CHAIN_ID                          0
#define BSTORE_HEAD                              8
#define BSTORE_COUNT                             16
#define BSTORE_EVICTED                           24
#define BSTORE_RECS                              32
#define BSTORE_SIZE                              3616

/* PeerBanEntry (32 bytes, 8-byte aligned; timed auto-ban record). */
#define PBAN_PEER_ID                             0
#define PBAN_UNTIL_NS                            16
#define PBAN_ACTIVE                              24
#define PBAN_SIZE                                32

/* PeerMonitor (1104 bytes, 16-byte aligned; score decay + timed ban enforcement). */
#define PMON_BAN_THRESH                          0
#define PMON_BAN_DURATION_NS                     8
#define PMON_DECAY_Q16                           16
#define PMON_DECAY_ZERO_EPS                      24
#define PMON_DECAY_INTERVAL_NS                   32
#define PMON_LAST_DECAY_NS                       40
#define PMON_TOTAL_BANS                          48
#define PMON_TOTAL_UNBANS                        56
#define PMON_ACTIVE_BANS                         64
#define PMON_PAD                                 72
#define PMON_BANS                                80
#define PMON_SIZE                                1104

/* Base canonical chain IDs, OP Stack SyncStatus, FromBlockError, and timing constants. */
#define MAKO_CHAIN_BASE_MAINNET                  8453
#define MAKO_CHAIN_BASE_SEPOLIA                  84532
#define MAKO_CHAIN_BASE_DEVNET                   84538453
#define MAKO_L2_SLOT_PRE_DENIM_MS                2000
#define MAKO_L2_SLOT_DENIM_MS                    200
#define MAKO_DEFAULT_SEAL_OFFSET_MS              150
#define MAKO_NS_PER_MS                           1000000

/* L2BlockInfo::from_block_and_genesis / to_system_config error codes. */
#define MAKO_FBE_OK                              0
#define MAKO_FBE_INVALID_GENESIS_HASH            -101
#define MAKO_FBE_MISSING_L1_DEPOSIT              -102
#define MAKO_FBE_FIRST_TX_NON_DEPOSIT            -103
#define MAKO_FBE_DEPOSIT_RLP_INVALID             -104
#define MAKO_FBE_L1INFO_DECODE_ERR               -105
#define MAKO_FBE_EXTRA_DATA_INVALID              -106

/* OP Stack SyncStatus (912 bytes, 16-byte aligned; 5 BlockInfo + 4 L2BlockInfo). */
#define SYNC_CURRENT_L1                          0
#define SYNC_CURRENT_L1_FIN                      80
#define SYNC_HEAD_L1                             160
#define SYNC_SAFE_L1                             240
#define SYNC_FINALIZED_L1                        320
#define SYNC_UNSAFE_L2                           400
#define SYNC_SAFE_L2                             528
#define SYNC_FINALIZED_L2                        656
#define SYNC_LOCAL_SAFE_L2                       784
#define SYNC_SIZE                                912

/* Persistent SafeDB binary KV format (base-ref SafeDB: u64 BE key + 72B packed value). */
#define MAKO_SDB_FORMAT_VER                      1
#define MAKO_SDB_HDR_SIZE                        24
#define MAKO_SDB_VAL72_SIZE                      72
#define MAKO_SDB_KV80_SIZE                       80
#define MAKO_SDB_MAX_BIN_SIZE                    5144

/* L1Watcher head/safe/finalized tracker w/ 32-block canonical reorg history window (2944B). */
#define MAKO_L1W_HIST_CAP                        32
#define MAKO_L1W_HAS_HEAD                        1
#define MAKO_L1W_HAS_SAFE                        2
#define MAKO_L1W_HAS_FIN                         4
#define MAKO_L1W_HAS_CUR                         8
#define MAKO_L1W_DUP                             0
#define MAKO_L1W_ADVANCED                        1
#define MAKO_L1W_REORG                           2
#define MAKO_L1W_INIT_BACKOFF_NS                 50000000
#define MAKO_L1W_MAX_BACKOFF_NS                  5000000000

#define L1W_FLAGS                                0
#define L1W_VERIFIER_CONFS                       8
#define L1W_HEAD_NUM                             16
#define L1W_REORG_COUNT                          24
#define L1W_HEAD_UPDATES                         32
#define L1W_HIST_COUNT                           40
#define L1W_BACKOFF_NS                           48
#define L1W_RETRY_ATTEMPTS                       56
#define L1W_HEAD_L1                              64
#define L1W_SAFE_L1                              144
#define L1W_FINALIZED_L1                         224
#define L1W_CURRENT_L1                           304
#define L1W_HIST                                 384
#define L1W_SIZE                                 2944

/* admin_postUnsafePayload RPC wire handler & BaseExecutionPayloadEnvelope parsed struct (168B). */
#define MAKO_OPRPC_ADMIN_POST_UNSAFE             21
#define MAKO_OPRPC_ERR_SEQ_UNAVAIL               -32001
#define MAKO_OPRPC_ERR_NOT_LEADER                -32002
#define MAKO_OPRPC_ERR_ISOLATED_NET              -32005

#define AUP_BLK_HASH                             0
#define AUP_PARENT_HASH                          32
#define AUP_BEACON_ROOT                          64
#define AUP_BLK_NUMBER                           96
#define AUP_TIMESTAMP                            104
#define AUP_HAS_BEACON                           112
#define AUP_PAYLOAD_OFF                          120
#define AUP_PAYLOAD_LEN                          128
#define AUP_GAS_LIMIT                            136
#define AUP_GAS_USED                             144
#define AUP_FLAGS                                152
#define AUP_PAD                                  160
#define AUP_SIZE                                 168

/* Bounded L1/L2 Chain Provider LRU Caches, Beacon Blob Fallback Selector, & L1 JSON-RPC. */
#define MAKO_PCACHE_CAP                          32
#define MAKO_PCACHE_F_CANON                      1
#define MAKO_PCACHE_F_HAS_SYSCFG                 2

/* Pipeline error classes matching base-ref PipelineErrorKind. */
#define MAKO_PERR_OK                             0
#define MAKO_PERR_TEMP                           1
#define MAKO_PERR_RESET                          2
#define MAKO_PERR_CRIT                           3

/* MakoL1CacheEntry (96 bytes, 8-byte aligned): BlockInfo(80) + lru_tick(8) + flags(8). */
#define L1CE_BINFO                               0
#define L1CE_TICK                                80
#define L1CE_FLAGS                               88
#define L1CE_SIZE                                96

/* MakoL1Cache (3120 bytes, 16-byte aligned): 48B header + 32 x 96B LRU entries. */
#define L1C_TICK                                 0
#define L1C_COUNT                                8
#define L1C_HITS                                 16
#define L1C_MISSES                               24
#define L1C_EVICTIONS                            32
#define L1C_TRUST_RPC                            40
#define L1C_ENTRIES                              48
#define L1C_SIZE                                 3120

/* MakoL2CacheEntry (304 bytes, 16-byte aligned): L2BlockInfo(128) + SysCfg(160) + tick + flg. */
#define L2CE_L2BINFO                             0
#define L2CE_SYSCFG                              128
#define L2CE_TICK                                288
#define L2CE_FLAGS                               296
#define L2CE_SIZE                                304

/* MakoL2Cache (9776 bytes, 16-byte aligned): 48B header + 32 x 304B LRU entries. */
#define L2C_TICK                                 0
#define L2C_COUNT                                8
#define L2C_HITS                                 16
#define L2C_MISSES                               24
#define L2C_EVICTIONS                            32
#define L2C_TRUST_RPC                            40
#define L2C_ENTRIES                              48
#define L2C_SIZE                                 9776

/* Beacon Blob Primary-to-Fallback DA Selector (144 bytes, 16-byte aligned). */
#define MAKO_BLOB_SRC_PRIMARY                    0
#define MAKO_BLOB_SRC_FALLBACK                   1
#define MAKO_BLOB_ACT_DONE                       0
#define MAKO_BLOB_ACT_TRY_FALLBACK               1
#define MAKO_BLOB_ACT_TRY_PRIMARY                2
#define MAKO_BLOB_ACT_RESET                      3
#define MAKO_BLOB_ACT_RETRY_TEMP                 4
#define MAKO_BLOBSEL_DEF_FAIL_THRESH             3
#define MAKO_BLOBSEL_DEF_COOLDOWN_NS             30000000000

#define BSEL_GENESIS_TIME                        0
#define BSEL_SLOT_INTERVAL                       8
#define BSEL_HAS_FALLBACK                        16
#define BSEL_FALLBACK_ACTIVE                     24
#define BSEL_PRI_FAILURES                        32
#define BSEL_PRI_FAIL_THRESH                     40
#define BSEL_PRI_COOLDOWN_NS                     48
#define BSEL_PRI_DEMOTED_NS                      56
#define BSEL_TOTAL_PRI_OK                        64
#define BSEL_TOTAL_PRI_ERR                       72
#define BSEL_TOTAL_FB_OK                         80
#define BSEL_TOTAL_FB_ERR                        88
#define BSEL_TOTAL_SLOT_404                      96
#define BSEL_LAST_SLOT                           104
#define BSEL_LAST_HTTP_STATUS                    112
#define BSEL_LAST_SRC                            120
#define BSEL_PAD                                 128
#define BSEL_SIZE                                144

/* MakoBlobFetchInput (48 bytes, 8-byte aligned): primary + fallback sidecars + HTTP codes. */
#define BFIN_PRI_SC                              0
#define BFIN_PRI_CNT                             8
#define BFIN_PRI_STATUS                          16
#define BFIN_FB_SC                               24
#define BFIN_FB_CNT                              32
#define BFIN_FB_STATUS                           40
#define BFIN_SIZE                                48

/* MakoReceiptArena (48 bytes, 8-byte aligned): zero-heap log + log-data bump arena. */
#define RARN_LOGS_PTR                            0
#define RARN_LOGS_CAP                            8
#define RARN_LOGS_USED                           16
#define RARN_DATA_PTR                            24
#define RARN_DATA_CAP                            32
#define RARN_DATA_USED                           40
#define RARN_SIZE                                48
#define MAKO_L1RPC_MAX_TOPICS                    4
#define MAKO_L1RPC_MAX_LOGS_PER_RCPT             128
#define MAKO_L1RPC_MAX_RCPTS                     512

/* Engine HTTP/JWT Transport over IoVtable (MakoEngTransport: 128 bytes, 16-byte aligned). */
#define MAKO_ENGX_OUT_OK                         0
#define MAKO_ENGX_OUT_RETRY                      1
#define MAKO_ENGX_OUT_DEFER                      2
#define MAKO_ENGX_OUT_FLUSH                      3
#define MAKO_ENGX_OUT_RESET                      4
#define MAKO_ENGX_OUT_CRIT                       5

#define MAKO_ETQ_EXEC_IDLE                       0
#define MAKO_ETQ_EXEC_DONE                       1
#define MAKO_ETQ_EXEC_RESET                      2
#define MAKO_ETQ_EXEC_RETRY                      3
#define MAKO_ETQ_EXEC_DEFER                      4
#define MAKO_ETQ_EXEC_FLUSHED                    5
#define MAKO_ETQ_EXEC_RESET_ENQ                  6
#define MAKO_ETQ_EXEC_CRITICAL                   7

#define ENGX_IO                                  0
#define ENGX_HANDLE                              8
#define ENGX_HCFG                                16
#define ENGX_TX_BUF                              72
#define ENGX_TX_CAP                              80
#define ENGX_RX_BUF                              88
#define ENGX_RX_CAP                              96
#define ENGX_REQS_SENT                           104
#define ENGX_REQS_OK                             112
#define ENGX_REQS_ERR                            120
#define ENGX_SIZE                                128

/* Bounded L1OriginSelector prefetch cache (MakoOriginSel: 320 bytes, 16-byte aligned). */
#define MAKO_OSEL_IDLE                           0
#define MAKO_OSEL_INFLIGHT                       1
#define MAKO_OSEL_READY                          2
#define MAKO_OSEL_ERR_NOT_ENOUGH_DATA            (-111)
#define MAKO_OSEL_ERR_ORPHANED                   (-112)

#define OSEL_HAS_CURRENT                         0
#define OSEL_NEXT_STATE                          8
#define OSEL_HAS_VIEW                            16
#define OSEL_NEXT_HAS_RCPTS                      24
#define OSEL_BUF_HITS                            32
#define OSEL_BUF_MISSES                          40
#define OSEL_ORPHAN_COUNT                        48
#define OSEL_ADVANCE_COUNT                       56
#define OSEL_VIEW_HASH                           64
#define OSEL_READY_VIEW                          96
#define OSEL_INFLIGHT_PARENT                     128
#define OSEL_CURRENT                             160
#define OSEL_NEXT                                240
#define OSEL_SIZE                                320

/* Unified Standalone ConsensusNode Driver (MakoStandaloneDriver: 224 bytes, 16-byte aligned). */
#define MAKO_SDRV_F_RUNNING                      1
#define MAKO_SDRV_F_STOP_REQ                     2
#define MAKO_SDRV_F_STANDALONE                   4
#define MAKO_SDRV_F_ISOLATED                     8

#define SDRV_NODE                                0
#define SDRV_COND                                8
#define SDRV_ETQ                                 16
#define SDRV_ENGX                                24
#define SDRV_OSEL                                32
#define SDRV_L1W                                 40
#define SDRV_L1C                                 48
#define SDRV_L2C                                 56
#define SDRV_EXT_RPC                             64
#define SDRV_FLAGS                               72
#define SDRV_TICKS                               80
#define SDRV_TASKS_EXEC                          88
#define SDRV_BLOCKS_BUILT                        96
#define SDRV_L1_REORGS                           104
#define SDRV_LAST_ACT                            112
#define SDRV_LAST_ERR                            120
#define SDRV_SNAPSHOT_ORIGIN                     128
#define SDRV_BOUNDARY_SEQ                        208
#define SDRV_LAST_TICK_NS                        216
#define SDRV_SIZE                                224

/* Consensus Node CLI Configuration (MakoConsCfg: 320 bytes, 16-byte aligned). */
#define MAKO_NODE_MODE_FOLLOW                    2
#define MAKO_CNCFG_MAX_ARGC                       64
#define MAKO_CNCFG_MAX_SHADOW_BLOCKS              1000

#define MAKO_CNCFG_F_L1_TRUST_RPC                 1
#define MAKO_CNCFG_F_L2_TRUST_RPC                 2
#define MAKO_CNCFG_F_RPC_DISABLED                 4
#define MAKO_CNCFG_F_RPC_ADMIN                    8
#define MAKO_CNCFG_F_RPC_WS                       16
#define MAKO_CNCFG_F_RPC_DEV                      32
#define MAKO_CNCFG_F_P2P_NO_DISC                  64
#define MAKO_CNCFG_F_SEQ_STOPPED                  128
#define MAKO_CNCFG_F_SEQ_RECOVER                  256
#define MAKO_CNCFG_F_SEQ_ISOLATED                 512
#define MAKO_CNCFG_F_COND_ENABLED                 1024
#define MAKO_CNCFG_F_COND_BINARY                  2048
#define MAKO_CNCFG_F_SIGNER_LOCAL                 4096
#define MAKO_CNCFG_F_SIGNER_REMOTE                8192
#define MAKO_CNCFG_F_SIGNER_TLS_CERT              16384
#define MAKO_CNCFG_F_SIGNER_TLS_KEY               32768
#define MAKO_CNCFG_F_HAS_JWT_HEX                  65536
#define MAKO_CNCFG_F_HAS_JWT_PATH                 131072
#define MAKO_CNCFG_F_HAS_SAFEDB                   262144
#define MAKO_CNCFG_F_HAS_FOLLOW_SRC               524288
#define MAKO_CNCFG_F_HAS_SIGNER_ADDR              1048576
#define MAKO_CNCFG_F_HAS_SEQ_KEY_PATH             2097152

#define CNCFG_CHAIN_ID                            0
#define CNCFG_MODE                                8
#define CNCFG_FLAGS                               16
#define CNCFG_L1_RPC_TIMEOUT_MS                   24
#define CNCFG_L1_VERIFIER_CONFS                   32
#define CNCFG_L1_SLOT_OVERRIDE                    40
#define CNCFG_L2_ENGINE_TIMEOUT_MS                48
#define CNCFG_RPC_PORT                            56
#define CNCFG_RPC_TIMEOUT_S                       64
#define CNCFG_RPC_MAX_CONC                        72
#define CNCFG_P2P_TCP_PORT                        80
#define CNCFG_P2P_UDP_PORT                        88
#define CNCFG_P2P_PEERS_HI                        96
#define CNCFG_P2P_MESH_D                          104
#define CNCFG_SEQ_L1_CONFS                        112
#define CNCFG_SEQ_L1_TIMEOUT_MS                   120
#define CNCFG_SEQ_SHADOW_BLOCKS                   128
#define CNCFG_COND_TIMEOUT_S                      136
#define CNCFG_FOLLOW_INSERT_DELAY_MS              144
#define CNCFG_FOLLOW_PROOF_GATE_MAX               152
#define CNCFG_JWT_SECRET                          160
#define CNCFG_SIGNER_KEY                          192
#define CNCFG_SIGNER_ADDR                         224
#define CNCFG_METRICS_PORT                        248
#define CNCFG_L1_URL_PTR                          256
#define CNCFG_L1_URL_LEN                          264
#define CNCFG_L2_URL_PTR                          272
#define CNCFG_L2_URL_LEN                          280
#define CNCFG_BEACON_URL_PTR                      288
#define CNCFG_BEACON_URL_LEN                      296
#define CNCFG_FOLLOW_URL_PTR                      304
#define CNCFG_FOLLOW_URL_LEN                      312
#define CNCFG_SIZE                                320

/* Local / Remote Block Signer (MakoBlockSigner: 160 bytes, 16-byte aligned). */
#define MAKO_BSIG_NONE                           0
#define MAKO_BSIG_LOCAL                          1
#define MAKO_BSIG_REMOTE                         2

#define BSIG_KIND                                0
#define BSIG_CHAIN_ID                            8
#define BSIG_ADDR                                16
#define BSIG_PRIV32                              40
#define BSIG_IO                                  72
#define BSIG_HANDLE                              80
#define BSIG_HOST_PTR                            88
#define BSIG_HOST_LEN                            96
#define BSIG_TX_BUF                              104
#define BSIG_TX_CAP                              112
#define BSIG_RX_BUF                              120
#define BSIG_RX_CAP                              128
#define BSIG_NEXT_ID                             136
#define BSIG_SIGNED_CNT                          144
#define BSIG_ERR_CNT                             152
#define BSIG_SIZE                                160

/* Dual-EL FollowNode Sync Controller (MakoFollowNode: 2192 bytes, 16-byte aligned). */
#define MAKO_FLWN_PREF_CAP                       16
#define MAKO_FLWN_OUT_IDLE                       0
#define MAKO_FLWN_OUT_INSERTED                   1
#define MAKO_FLWN_OUT_WAIT_GATE                  2
#define MAKO_FLWN_OUT_WAIT_DELAY                 3
#define MAKO_FLWN_OUT_CANCELLED                  4

#define FLWN_ENG                                 0
#define FLWN_L1C                                 8
#define FLWN_L2C                                 16
#define FLWN_IO                                  24
#define FLWN_NEXT_BLOCK                          32
#define FLWN_PROOF_GATE_EN                       40
#define FLWN_PROOF_MAX_AHEAD                     48
#define FLWN_PROOF_CAP                           56
#define FLWN_INSERT_DELAY_NS                     64
#define FLWN_NEXT_INSERT_NS                      72
#define FLWN_LAST_SAFETY_NS                      80
#define FLWN_CANCELLED                           88
#define FLWN_INSERTED_CNT                        96
#define FLWN_SAFE_PROMO_CNT                      104
#define FLWN_FIN_PROMO_CNT                       112
#define FLWN_L1_MISMATCH_CNT                     120
#define FLWN_PREF_HEAD                           128
#define FLWN_PREF_COUNT                          136
#define FLWN_PREF_RING                           144
#define FLWN_SIZE                                2192


/* Deterministic InMemoryEngine EL Backend, EngineQuery, & Forkchoice Reconciliation. */
#define MAKO_IMEL_CAP                            64
#define MAKO_IMEL_BUILD_CAP                      8
#define MAKO_IMEL_NONE                           (-1)

#define MAKO_IMBLK_F_VALID                       1
#define MAKO_IMBLK_F_PRUNED                      2
#define MAKO_IMBLK_F_HAS_WROOT                   4
#define MAKO_IMBLK_F_CANON                       8

/* MakoInMemBlock (384 bytes = 48 qwords, 16-byte aligned; stride = (i<<8)+(i<<7)). */
#define IMBLK_INFO                               0
#define IMBLK_SYSCFG                             128
#define IMBLK_STATE_ROOT                         288
#define IMBLK_WITHDRAWALS_ROOT                   320
#define IMBLK_FLAGS                              352
#define IMBLK_GAS_USED                           360
#define IMBLK_TX_COUNT                           368
#define IMBLK_BASE_FEE                           376
#define IMBLK_SIZE                               384

/* MakoInMemEngine (27824 bytes, 16-byte aligned; static bounded EL backend). */
#define IMEL_CFG                                 0
#define IMEL_COUNT                               8
#define IMEL_NEXT_SLOT                           16
#define IMEL_HEAD_IDX                            24
#define IMEL_SAFE_IDX                            32
#define IMEL_FIN_IDX                             40
#define IMEL_NEXT_PID                            48
#define IMEL_SYNCING                             56
#define IMEL_EL_SYNC_DONE                        64
#define IMEL_FCU_CNT                             72
#define IMEL_NEWP_CNT                            80
#define IMEL_GETP_CNT                            88
#define IMEL_BUILD_CNT                           96
#define IMEL_PAD                                 104
#define IMEL_PEND_PIDS                           112
#define IMEL_PEND_BLKS                           176
#define IMEL_BLOCKS                              3248
#define IMEL_SIZE                                27824

/* BlockNumberOrTag enum & EngineSyncStateUpdate bitmask. */
#define MAKO_BLK_TAG_NUMBER                      0
#define MAKO_BLK_TAG_LATEST                      1
#define MAKO_BLK_TAG_SAFE                        2
#define MAKO_BLK_TAG_FINALIZED                   3
#define MAKO_BLK_TAG_GENESIS                     4

#define MAKO_ESS_UPD_UNSAFE                      1
#define MAKO_ESS_UPD_LOCAL_SAFE                  2
#define MAKO_ESS_UPD_SAFE                        4
#define MAKO_ESS_UPD_FINALIZED                   8

/* MakoEngQueryOut (240 bytes, 16-byte aligned; EngineQueries::OutputAtBlock output). */
#define ENGQ_BLK                                 0
#define ENGQ_OUTPUT_ROOT                         128
#define ENGQ_STATE_ROOT                          160
#define ENGQ_STORAGE_ROOT                        192
#define ENGQ_TASK_QLEN                           224
#define ENGQ_EL_SYNC_DONE                        232
#define ENGQ_SIZE                                240

/* ForkchoiceCheckpointReader & L2ForkchoiceState reconciliation (sync/mod.rs parity). */
#define MAKO_FCR_MAX_REORG_SEQ_WINS              5
#define MAKO_FCR_ERR_CP_MISMATCH                 (-20)
#define MAKO_FCR_ERR_NO_UNPRUNED                 (-21)
#define MAKO_FCR_ERR_MISMATCH_FIN                (-22)
#define MAKO_FCR_ERR_TOO_DEEP                    (-23)
#define MAKO_FCR_ERR_FIN_NONCANON                (-24)

/* MakoFcCheckpoint (272 bytes, 16-byte aligned). */
#define FCR_HAS_SAFE                             0
#define FCR_HAS_FIN                              8
#define FCR_SAFE_CP                              16
#define FCR_FIN_CP                               144
#define FCR_SIZE                                 272

/* MakoL2FcState (416 bytes, 16-byte aligned). */
#define L2FC_UNSAFE                              0
#define L2FC_SAFE                                128
#define L2FC_FINALIZED                           256
#define L2FC_UNSAFE_WALKED                       384
#define L2FC_SAFE_WALKED                         392
#define L2FC_USED_SAFE_CP                        400
#define L2FC_USED_FIN_CP                         408
#define L2FC_SIZE                                416

#endif /* MAKO_CONSENSUS_INC */
