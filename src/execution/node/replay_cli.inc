/* Offline Base mainnet .mrp binary replay bundle format & static CLI arena layout.
 *
 * Pure AArch64 assembly, zero heap allocation, 100% formally verified.
 *
 * Binary format (.mrp v1, little-endian, 100% pointer-free on the wire):
 *   Fixed header (MRP_HDR_SIZE = 1728 bytes, 16-byte aligned):
 *     +0:    u32 magic              ("MKRP" = 0x50524b4d LE)
 *     +4:    u32 version            (MRP_VERSION = 1)
 *     +8:    u64 chain_id           (e.g. 8453 Base Mainnet)
 *     +16:   u64 upgrade_id         (MAKO_UPG_*)
 *     +24:   u64 bf_mode            (MAKO_BF_MODE_*)
 *     +32:   u64 blk_flags          (BLK_F_*)
 *     +40:   u64 replay_flags       (REPLAY_F_*)
 *     +48:   u64 acc_count          (<= RCAR_MAX_ACC)
 *     +56:   u64 slot_count         (<= RCAR_MAX_SLOT)
 *     +64:   u64 tx_count           (<= RCAR_MAX_TX)
 *     +72:   u64 witness_count      (<= RCAR_MAX_WIT)
 *     +80:   u64 max_block_bytes    (0 = unlimited)
 *     +88:   u64 has_l1_params      (0 or 1)
 *     +96:   u8  pre_root[32]       (expected pre-state MPT root)
 *     +128:  MakoL1FeeParams (80B)  (OP Stack L1/operator/DA fee params)
 *     +208:  u64 parent_extra_len   (<= MRP_MAX_EXTRA_LEN = 32)
 *     +216:  u64 block_extra_len    (<= MRP_MAX_EXTRA_LEN = 32)
 *     +224:  u8  parent_extra[32]   (inline parent header extra_data bytes)
 *     +256:  u8  block_extra[32]    (inline block header extra_data bytes)
 *     +288:  MakoHeader parent_hdr  (720B; HDR_EXTRA_DATA patched on decode)
 *     +1008: MakoHeader block_hdr   (720B; HDR_EXTRA_DATA patched on decode)
 *   Variable tail (exact byte match required; trailing garbage rejected):
 *     1. acc_count * { addr[20], pad[4], nonce(u64), balance[32], code_len(u64), code[code_len] }
 *     2. slot_count * MakoReplaySlot (96B each: addr[20], pad[12], key[32], val[32])
 *     3. tx_count * { len(u64), bytes[len] }
 *     4. witness_count * { len(u64), bytes[len] }
 */
#ifndef MAKO_EXECUTION_NODE_REPLAY_CLI_INC
#define MAKO_EXECUTION_NODE_REPLAY_CLI_INC

#include "mako/layout.inc"

/* .mrp v1 header constants. */
#define MRP_MAGIC_LO           0x4b4d    /* "MK" */
#define MRP_MAGIC_HI           0x5052    /* "RP" */
#define MRP_MAGIC              0x50524b4d
#define MRP_VERSION            1
#define MRP_MAX_EXTRA_LEN      32
#define MRP_ACC_FIXED_BYTES    64        /* addr[20] + pad[4] + nonce[8] + balance[32] */

#define MRP_MAGIC_OFF          0         /* u32 magic */
#define MRP_VER_OFF            4         /* u32 version */
#define MRP_CHAIN_ID           8         /* u64 chain_id */
#define MRP_UPG_ID             16        /* u64 upgrade_id */
#define MRP_BF_MODE            24        /* u64 bf_mode */
#define MRP_BLK_FLAGS          32        /* u64 blk_flags */
#define MRP_REPLAY_FLAGS       40        /* u64 replay_flags */
#define MRP_ACC_COUNT          48        /* u64 pre-state account count */
#define MRP_SLOT_COUNT         56        /* u64 pre-state storage slot count */
#define MRP_TX_COUNT           64        /* u64 block transaction count */
#define MRP_WITNESS_COUNT      72        /* u64 MPT witness node count */
#define MRP_MAX_BLK_BYTES      80        /* u64 max block bytes (0 = unlimited) */
#define MRP_HAS_L1_PARAMS      88        /* u64 0 or 1 */
#define MRP_PRE_ROOT           96        /* u8[32] expected pre-state root */
#define MRP_L1_PARAMS          128       /* MakoL1FeeParams (80B: 128..207) */
#define MRP_PARENT_EXTRA_LEN   208       /* u64 parent header extra_data len (<= 32) */
#define MRP_BLOCK_EXTRA_LEN    216       /* u64 block header extra_data len (<= 32) */
#define MRP_PARENT_EXTRA       224       /* u8[32] parent header extra_data */
#define MRP_BLOCK_EXTRA        256       /* u8[32] block header extra_data */
#define MRP_PARENT_HDR         288       /* MakoHeader (720B: 288..1007) */
#define MRP_BLOCK_HDR          1008      /* MakoHeader (720B: 1008..1727) */
#define MRP_HDR_SIZE           1728      /* 16-byte aligned fixed header size */

/* Static zero-heap replay CLI workspace arena (RCAR_SIZE = 736032 bytes, 16-byte aligned). */
#define RCAR_MAX_ACC           64
#define RCAR_MAX_SLOT          128
#define RCAR_MAX_TS            16
#define RCAR_MAX_CODE          8
#define RCAR_CODE_BUF_CAP      4096
#define RCAR_MAX_JRN           128
#define RCAR_MAX_TX            64
#define RCAR_MAX_WIT           128
#define RCAR_MPT_NODE_CAP      128
#define RCAR_RCPT_ARENA_CAP    8192
#define RCAR_HDR_RLP_CAP       2048
#define RCAR_RLP_TMP_CAP       4096
#define RCAR_WIT_RLP_CAP       512
#define RCAR_MRP_BUF_CAP       65536
#define RCAR_EVM_MAX_ACCTS     64
#define RCAR_EVM_MAX_SLOTS     128
#define RCAR_EVM_MAX_TRANS     32
#define RCAR_EVM_MAX_JRN       256
#define RCAR_EVM_MAX_LOGS      64
#define RCAR_EVM_FRAME_CAP     198656    /* 4 * EVM_CHILD_ARENA_STRIDE (49664) */
#define RCAR_EVM_CODE_CAP      16384
#define RCAR_EVM_LOG_RLP_CAP   8192
#define RCAR_EVM_LOG_DATA_CAP  8192

#define RCAR_DB                0         /* MakoStateDb (160B) */
#define RCAR_SR_SCR            160       /* MakoStateRootScratch (48B) */
#define RCAR_PSCR              208       /* MakoPayloadScratch (80B) */
#define RCAR_BOUT              288       /* MakoBlockOut (528B) */
#define RCAR_BND               816       /* MakoReplayBundle (144B) */
#define RCAR_BCFG              960       /* MakoBlockCfg (64B) */
#define RCAR_RCTX              1024      /* MakoReplayCtx (48B) */
#define RCAR_RRES              1072      /* MakoReplayResult (192B) */
#define RCAR_PARENT_HDR        1264      /* MakoHeader patched copy (720B) */
#define RCAR_BLOCK_HDR         1984      /* MakoHeader patched copy (720B) */
#define RCAR_DB_ACC            2704      /* 64 * 128 = 8192B */
#define RCAR_DB_SLOT           10896     /* 128 * 128 = 16384B */
#define RCAR_DB_TS             27280     /* 16 * 128 = 2048B */
#define RCAR_DB_CODE           29328     /* 8 * 64 = 512B */
#define RCAR_DB_CODE_BUF       29840     /* 4096B */
#define RCAR_DB_JRN            33936     /* 128 * 128 = 16384B */
#define RCAR_PRE_ACC           50320     /* 64 * 96 = 6144B (MakoReplayAccount[]) */
#define RCAR_TX_SL             56464     /* 64 * 16 = 1024B (MakoSlice[]) */
#define RCAR_WIT_SL            57488     /* 128 * 16 = 2048B (MakoSlice[]) */
#define RCAR_RCPT_SL           59536     /* 64 * 16 = 1024B (MakoSlice[]) */
#define RCAR_RCPT_ARENA        60560     /* 8192B */
#define RCAR_HDR_RLP           68752     /* 2048B */
#define RCAR_RLP_TMP           70800     /* 4096B */
#define RCAR_WIT_RLP           74896     /* 512B */
#define RCAR_FLZ_HTAB          75408     /* 8192 * 4 = 32768B */
#define RCAR_TRIE              108176    /* TrieBuilder (55360B) */
#define RCAR_ACCT_MPT          163536    /* MakoMpt (5552B) */
#define RCAR_ACCT_NODES        169088    /* 128 * 512 = 65536B */
#define RCAR_STOR_MPT          234624    /* MakoMpt (5552B) */
#define RCAR_STOR_NODES        240176    /* 128 * 512 = 65536B */
#define RCAR_WIT_MPT           305712    /* MakoMpt (5552B) */
#define RCAR_WIT_NODES         311264    /* 128 * 512 = 65536B */
#define RCAR_MRP_BUF           376800    /* 65536B disk-loaded .mrp bundle buffer */
#define RCAR_EVM_ARENA         442336    /* MakoBlockEvmArena (192B) */
#define RCAR_EVM_STATE         442528    /* EvmState (128B) */
#define RCAR_EVM_HOST          442656    /* MakoEvmBridgeHost (160B) */
#define RCAR_EVM_VT            442816    /* EvmHostVtable (128B) */
#define RCAR_EVM_ENV           442944    /* EvmEnv (224B) */
#define RCAR_EVM_ACCTS         443168    /* 64 * 128 = 8192B */
#define RCAR_EVM_SLOTS         451360    /* 128 * 128 = 16384B */
#define RCAR_EVM_TRANS         467744    /* 32 * 128 = 4096B */
#define RCAR_EVM_JRN           471840    /* 256 * 64 = 16384B */
#define RCAR_EVM_LOGS          488224    /* 64 * 256 = 16384B */
#define RCAR_EVM_FRAME_ARENA   504608    /* 4 * 49664 = 198656B */
#define RCAR_EVM_CODE_ARENA    703264    /* 16384B */
#define RCAR_EVM_LOG_RLP       719648    /* 8192B */
#define RCAR_EVM_LOG_DATA      727840    /* 8192B */
#define RCAR_SIZE              736032    /* 727840 + 8192, 16-byte aligned */

#endif /* MAKO_EXECUTION_NODE_REPLAY_CLI_INC */
