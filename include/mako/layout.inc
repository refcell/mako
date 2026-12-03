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

/* RlpHeader: 32 bytes — decoded zero-copy RLP item header. */
#define RLP_HDR_SIZE     32
#define RLP_HDR_IS_LIST  0
#define RLP_HDR_HDR_LEN  8
#define RLP_HDR_PAY_LEN  16
#define RLP_HDR_PAY_PTR  24

#endif /* MAKO_LAYOUT_INC */
