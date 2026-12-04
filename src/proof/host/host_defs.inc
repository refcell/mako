/* OP Stack Preimage Host Server struct layout and hint type constants. */
#ifndef MAKO_PROOF_HOST_DEFS_INC
#define MAKO_PROOF_HOST_DEFS_INC

/* MakoHostServer (48 bytes): serves preimages & routes hints over IoVtable. */
#define HSRV_SIZE         48
#define HSRV_ORACLE_VT    0
#define HSRV_HINT_VT      8
#define HSRV_STORE        16
#define HSRV_ROUTE_CB     24
#define HSRV_ROUTE_CTX    32
#define HSRV_SERVED_CNT   40

/* OP Stack HintType identifiers (specs.base.org / Kona). */
#define HINT_L1_BLOCK_HEADER    1
#define HINT_L1_TRANSACTIONS    2
#define HINT_L1_RECEIPTS        3
#define HINT_L1_BLOB            4
#define HINT_L1_PRECOMPILE      5
#define HINT_L2_BLOCK_HEADER    6
#define HINT_L2_TRANSACTIONS    7
#define HINT_L2_CODE            8
#define HINT_STARTING_L2_OUTPUT 9
#define HINT_L2_STATE_NODE      10
#define HINT_L2_ACCOUNT_PROOF   11
#define HINT_L2_STORAGE_PROOF   12
#define HINT_L2_PAYLOAD_WITNESS 13

/* EIP-4844 Blob preimage hint & field-element oracle constants. */
#define BLOB_COMMITMENT_LEN     48
#define BLOB_VHASH_VERSION      1
#define BLOB_HINT_META_LEN      40
#define BLOB_HINT_WIRE_LEN      88
#define BLOB_FIELD_KEY_LEN      80
#define BLOB_FIELD_ELEMENTS     4096
#define BLOB_FE_BYTES           32


/* Host-side accelerated precompile oracle (OP Stack HintType::L1Precompile). */
#define PCACC_HINT_HDR_LEN      28   /* addr[20] || gas_be[8] */
#define PCACC_STATUS_ERR        0
#define PCACC_STATUS_OK         1
#define PCACC_SPEC_ISTHMUS      7    /* matches EVM_SPEC_ISTHMUS */

/* EvmPrecompileReq (64B) / EvmPrecompileRes (16B) ABI offsets. */
#define PCACC_REQ_SIZE          64
#define PCACC_REQ_ID            0
#define PCACC_REQ_SPEC_ID       8
#define PCACC_REQ_IN_PTR        16
#define PCACC_REQ_IN_LEN        24
#define PCACC_REQ_GAS_LIMIT     32
#define PCACC_REQ_OUT_PTR       40
#define PCACC_REQ_OUT_CAP       48
#define PCACC_REQ_EXT_FN        56
#define PCACC_RES_SIZE          16
#define PCACC_RES_GAS_USED      0
#define PCACC_RES_OUT_LEN       8

/* Bounded Preimage Oracle KV Store & Checksummed Binary Journal (base-proof-host/kv parity). */
/* MakoSplitKv (16 bytes): routes Local(1) reads to local_store, all else to remote_store. */
#define SKV_SIZE                16
#define SKV_LOCAL               0
#define SKV_REMOTE              8

/* Binary KV Journal record header (56 bytes):
 *  [0..7]   magic (u64)     = 0x4B564A314D414B4F ("OKAM1JVK" LE)
 *  [8..15]  checksum (u64)  = keccak256(rec[16 .. 56 + val_len])[0..7]
 *  [16..47] key[32]         = PreimageKey (key[0] in 1..6)
 *  [48..55] val_len (u64)   = value length (0..4096)
 *  [56..]   val[val_len]    = raw preimage bytes */
#define KVJ_HDR_SIZE            56
#define KVJ_OFF_MAGIC           0
#define KVJ_OFF_CSUM            8
#define KVJ_OFF_KEY             16
#define KVJ_OFF_VAL_LEN         48
#define KVJ_OFF_VAL             56
#define KVJ_HASH_META_LEN       40   /* key[32] + val_len[8] */
#define KVJ_MAX_VAL_LEN         4096
#define KVJ_MAX_ENTRIES         1024

/* Multi-hint Preimage Host Service Router (base-proof-host service/handler parity). */
/* MakoHostService (80 bytes):
 *  [0]   split_kv     (MakoSplitKv *)    -- Local(1)->local, 2..6->remote
 *  [8]   oracle_vt    (const IoVtable *) -- Preimage oracle channel
 *  [16]  hint_vt      (const IoVtable *) -- Hint channel
 *  [24]  provider_cb  (fn(ctx, hint_id, raw, raw_len, split_kv) -> i64)
 *  [32]  provider_ctx (void *)
 *  [40]  chain_id     (u64)              -- Validated Base L2 chain ID
 *  [48]  flags        (u64)              -- HSVC_FLG_* bitmask
 *  [56]  hints_ok     (u64)              -- Dispatched hints that succeeded
 *  [64]  hints_err    (u64)              -- Dispatched hints that failed
 *  [72]  preimages_ok (u64)              -- Preimages served from SplitKV
 */
#define HSVC_SIZE                 80
#define HSVC_SPLIT_KV             0
#define HSVC_ORACLE_VT            8
#define HSVC_HINT_VT              16
#define HSVC_PROVIDER_CB          24
#define HSVC_PROVIDER_CTX         32
#define HSVC_CHAIN_ID             40
#define HSVC_FLAGS                48
#define HSVC_HINTS_OK             56
#define HSVC_HINTS_ERR            64
#define HSVC_PREIMAGES_OK         72

#define HSVC_FLG_ONLINE           1
#define HSVC_FLG_PRECOMPILE_ACCEL 2
#define HSVC_FLG_PAYLOAD_WITNESS  4

#define HSVC_MAX_HINT_DATA        2048
#define HSVC_HINT_TYPE_COUNT      13

/* Fault-proof JSON-RPC witness & prover codecs (base-proof-rpc / base-prover-service parity). */
#define WRPC_ERR_TRANSPORT        1
#define WRPC_ERR_TIMEOUT          2
#define WRPC_ERR_CONNECTION       3
#define WRPC_ERR_BLOCK_NOT_FOUND  4
#define WRPC_ERR_HEADER_NOT_FOUND 5
#define WRPC_ERR_PROOF_NOT_FOUND  6
#define WRPC_ERR_WITNESS_NF       7
#define WRPC_ERR_INVALID_RESP     8
#define WRPC_ERR_SERIALIZATION    9
#define WRPC_ERR_HEADER_INVALID   10

#define WRPC_MAX_ERR_LEN          500
#define WRPC_TRUNC_SUFFIX_LEN     15   /* "... (truncated)" */
#define WRPC_MAX_ARRAY_ITEMS      256
#define WRPC_MAX_STATUS           4

/* --- Phase 9: Idempotent Prover-Service Session Registry (base-prover-service parity) --- */
#define PSRV_ST_EMPTY             0
#define PSRV_ST_QUEUED            1
#define PSRV_ST_RUNNING           2
#define PSRV_ST_SUCCEEDED         3
#define PSRV_ST_FAILED            4
#define PSRV_ST_CANCELLED         5

#define PSRV_OUT_CREATED          0
#define PSRV_OUT_REPLAYED         1
#define PSRV_OUT_REQUEUED         2
#define PSRV_OUT_RETRY_DISALLOWED 3
#define PSRV_OUT_RETRY_EXHAUSTED  4
#define PSRV_OUT_CANCELLED        5
#define PSRV_OUT_ID_COLLISION     6

#define PSRV_DEFAULT_LIMIT        50
#define PSRV_MAX_LIMIT            1000
#define PSRV_MAX_SLOTS            64
#define PSRV_MAX_NS_LEN           64

/* MakoProverSession (128 bytes, stride <<7):
 *  [0..31]  session_id (32B)
 *  [32]     start_block (u64)
 *  [40]     num_blocks (u64)
 *  [48]     proof_type (u64: 0=TEE, 1=ZK)
 *  [56]     status (u64: PSRV_ST_*)
 *  [64]     retries (u64)
 *  [72]     max_retries (u64)
 *  [80..99] tee_signer (20B) + [100..103] pad0
 *  [104]    created_ts (u64)
 *  [112]    updated_ts (u64)
 *  [120]    flags (u64) */
#define PSES_SIZE                 128
#define PSES_SID                  0
#define PSES_START_BLK            32
#define PSES_NUM_BLKS             40
#define PSES_PROOF_TYPE           48
#define PSES_STATUS               56
#define PSES_RETRIES              64
#define PSES_MAX_RETRIES          72
#define PSES_TEE_SIGNER           80
#define PSES_CREATED_TS           104
#define PSES_UPDATED_TS           112
#define PSES_FLAGS                120

/* --- Phase 9: Bounded L1/L2 & Rollup RPC Cache with Reorg Invalidation --- */
#define RCACHE_MAX_CAP            64

/* MakoRpcCacheEntry (128 bytes, stride <<7):
 *  [0]       block_num (u64)
 *  [8]       valid (u64: 0=empty, 1=occupied)
 *  [16]      last_use (u64: monotonic LRU tick)
 *  [24]      timestamp (u64)
 *  [32..63]  block_hash (32B)
 *  [64..95]  parent_hash (32B)
 *  [96..127] output_root (32B) */
#define RCENT_SIZE                128
#define RCENT_BLOCK_NUM           0
#define RCENT_VALID               8
#define RCENT_LAST_USE            16
#define RCENT_TIMESTAMP           24
#define RCENT_BLOCK_HASH          32
#define RCENT_PARENT_HASH         64
#define RCENT_OUTPUT_ROOT         96

/* MakoRpcCache (64 bytes):
 *  [0]  entries (MakoRpcCacheEntry *)
 *  [8]  cap (u64, 1..64)
 *  [16] count (u64)
 *  [24] tick (u64)
 *  [32] hits (u64)
 *  [40] misses (u64)
 *  [48] evictions (u64)
 *  [56] reorg_purges (u64) */
#define RCACHE_SIZE               64
#define RCACHE_ENTRIES            0
#define RCACHE_CAP                8
#define RCACHE_COUNT              16
#define RCACHE_TICK               24
#define RCACHE_HITS               32
#define RCACHE_MISSES             40
#define RCACHE_EVICTIONS          48
#define RCACHE_REORG_PURGES       56

#endif /* MAKO_PROOF_HOST_DEFS_INC */
