/* Optimism/Base rollup JSON-RPC layouts mirroring base/base/crates/utilities/optimism-rpc. */
#ifndef MAKO_OP_RPC_DEFS_INC
#define MAKO_OP_RPC_DEFS_INC

/* BlockNumberOrTag kinds */
#define OP_TAG_NUMBER           0
#define OP_TAG_LATEST           1
#define OP_TAG_SAFE             2
#define OP_TAG_FINALIZED        3
#define OP_TAG_PENDING          4
#define OP_TAG_EARLIEST         5
#define OP_TAG_MAX              5

/* MakoOpL1BlockId (40 bytes) */
#define OP_L1ID_HASH            0   /* u8[32] */
#define OP_L1ID_NUMBER          32  /* u64 */
#define OP_L1ID_SIZE            40

/* MakoOpL1BlockRef (80 bytes) */
#define OP_L1REF_HASH           0   /* u8[32] */
#define OP_L1REF_NUMBER         32  /* u64 */
#define OP_L1REF_PARENT_HASH    40  /* u8[32] */
#define OP_L1REF_TIMESTAMP      72  /* u64 */
#define OP_L1REF_SIZE           80

/* MakoOpL2BlockRef (128 bytes; first 80B layout matches MakoOpL1BlockRef) */
#define OP_L2REF_HASH           0   /* u8[32] */
#define OP_L2REF_NUMBER         32  /* u64 */
#define OP_L2REF_PARENT_HASH    40  /* u8[32] */
#define OP_L2REF_TIMESTAMP      72  /* u64 */
#define OP_L2REF_L1_ID          80  /* MakoOpL1BlockId (40B: hash[32] + number) */
#define OP_L2REF_L1_HASH        80  /* u8[32] */
#define OP_L2REF_L1_NUMBER      112 /* u64 */
#define OP_L2REF_SEQ_NUM        120 /* u64 */
#define OP_L2REF_SIZE           128

/* MakoOpOutputAtBlock (160 bytes) */
#define OP_OUT_ROOT             0   /* u8[32] */
#define OP_OUT_BLOCK_REF        32  /* MakoOpL2BlockRef (128B) */
#define OP_OUT_SIZE             160

#endif /* MAKO_OP_RPC_DEFS_INC */
