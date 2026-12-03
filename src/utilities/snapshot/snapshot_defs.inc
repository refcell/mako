/* Modular snapshot manifest layouts & constants (base/base snapshot-manifest). */
#ifndef MAKO_SNAPSHOT_DEFS_INC
#define MAKO_SNAPSHOT_DEFS_INC

/* Supported Reth/Base snapshot storage versions */
#define SNAP_STORAGE_V1         1
#define SNAP_STORAGE_V2         2

/* MakoSnapHeader (64 bytes) */
#define SNAP_HDR_BLOCK          0   /* u64 block number */
#define SNAP_HDR_CHAIN_ID       8   /* u64 chain id (e.g. 8453) */
#define SNAP_HDR_STORAGE_VER    16  /* u64 storage_version (1 or 2) */
#define SNAP_HDR_TIMESTAMP      24  /* u64 unix seconds */
#define SNAP_HDR_BASE_URL_PTR   32  /* const u8 * (NULL if absent) */
#define SNAP_HDR_BASE_URL_LEN   40  /* u64 */
#define SNAP_HDR_VER_PTR        48  /* const u8 * reth_version (NULL if absent) */
#define SNAP_HDR_VER_LEN        56  /* u64 */
#define SNAP_HDR_SIZE           64

/* MakoSnapChunkSpec (32 bytes) */
#define SNAP_CHK_BLOCKS_PER     0   /* u64 blocks_per_file (>= 1) */
#define SNAP_CHK_TOTAL_BLOCKS   8   /* u64 total_blocks */
#define SNAP_CHK_COMP_BYTES     16  /* u64 sum of compressed chunk sizes */
#define SNAP_CHK_DECOMP_BYTES   24  /* u64 sum of extracted sizes (0 = omit) */
#define SNAP_CHK_SIZE           32

/* MakoSnapSingle (72 bytes) */
#define SNAP_SNG_FILE_PTR       0   /* const u8 * relative file path */
#define SNAP_SNG_FILE_LEN       8   /* u64 */
#define SNAP_SNG_SIZE           16  /* u64 compressed archive size */
#define SNAP_SNG_DECOMP_SIZE    24  /* u64 extracted size (0 = omit in JSON) */
#define SNAP_SNG_HAS_HASH       32  /* u64 0/1 optional BLAKE3 checksum */
#define SNAP_SNG_HASH           40  /* u8[32] BLAKE3 digest */
#define SNAP_SNG_STRUCT_SIZE    72

#endif /* MAKO_SNAPSHOT_DEFS_INC */
