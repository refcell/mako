/* OP Stack ChannelBuilder struct layout and protocol constants (AArch64 LE). */
#ifndef MAKO_BATCHER_CHANNEL_INC
#define MAKO_BATCHER_CHANNEL_INC

/* ChannelBuilder fixed-size state struct (144 bytes, 8-byte aligned). */
#define CH_ID               0    /* u8[16]: OP Stack ChannelId */
#define CH_RAW_BUF          16   /* u8*: uncompressed batch RLP buffer */
#define CH_RAW_CAP          24   /* u64: raw buffer capacity */
#define CH_RAW_LEN          32   /* u64: accumulated raw RLP bytes */
#define CH_COMP_BUF         40   /* u8*: compressed channel output buffer */
#define CH_COMP_CAP         48   /* u64: compressed buffer capacity */
#define CH_COMP_LEN         56   /* u64: compressed bytes written on close */
#define CH_COMP_POS         64   /* u64: compressed bytes already emitted as frames */
#define CH_TARGET_FRAME     72   /* u64: max serialized frame size in [24, 1000000] */
#define CH_MAX_RLP_BYTES    80   /* u64: max uncompressed RLP bytes (Fjord 100MB) */
#define CH_OPENED_L1        88   /* u64: L1 block number when channel opened */
#define CH_DEADLINE_L1      96   /* u64: L1 block deadline (opened + saturating_sub(dur, margin)) */
#define CH_BLOCKS_ADDED     104  /* u64: number of L2 batches accumulated */
#define CH_NEXT_FRAME_NUM   112  /* u64: next OP Stack frame number (0..65535) */
#define CH_FLAGS            120  /* u64: status & mode bitmask */
#define CH_FIRST_EPOCH      128  /* u64: first L1 epoch number */
#define CH_LAST_L2_TIME     136  /* u64: last added L2 block timestamp */
#define CH_SIZE             144

/* ChannelBuilder flags. */
#define CH_FLAG_CLOSED      1
#define CH_FLAG_TERMINAL    2
#define CH_FLAG_BROTLI      4
#define CH_FLAG_SPAN_BATCH  8

/* OP Stack derivation frame & batch constants. */
#define CH_DERIVATION_V0    0
#define CH_COMP_BROTLI      1
#define CH_FRAME_OVERHEAD   23
#define CH_FRAME_MAX_LEN    1000000
#define CH_MAX_FRAMES       65535
#define CH_BATCH_SINGULAR   0
#define CH_BATCH_SPAN       1
#define CH_FJORD_MAX_RLP    100000000

#endif /* MAKO_BATCHER_CHANNEL_INC */
