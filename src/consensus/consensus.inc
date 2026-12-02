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

#endif /* MAKO_CONSENSUS_INC */
