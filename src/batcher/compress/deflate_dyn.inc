/* RFC 1951 Dynamic Huffman (BTYPE=2) stack workspace layout (1200 bytes, 16-byte aligned). */
#ifndef MAKO_DEFLATE_DYN_INC
#define MAKO_DEFLATE_DYN_INC

/* Canonical Huffman table layout (Mark Adler puff.c representation):
 *   +0..+31:  counts[0..15]  (16 x u16)
 *   +32..:    syms[0..N-1]   (N x u16, sorted by (length, symbol))
 */
#define HUFF_COUNTS_OFF     0
#define HUFF_SYMS_OFF       32
#define HUFF_MAX_BITS       15
#define HUFF_MAX_LIT        288
#define HUFF_MAX_DIST       32
#define HUFF_MAX_CL         19
#define HUFF_LIT_TAB_SIZE   608     /* 32 + 288*2 */
#define HUFF_DIST_TAB_SIZE  96      /* 32 + 32*2 */
#define HUFF_CL_TAB_SIZE    80      /* 32 + 20*2 (+8 pad) */

/* Stack scratch workspace offsets for mako_deflate_decode_dyn_block (1200B total). */
#define DYN_WS_LIT_TAB      0       /* 608B: literal/length canonical Huffman table */
#define DYN_WS_DIST_TAB     608     /* 96B:  distance canonical Huffman table */
#define DYN_WS_CL_TAB       704     /* 80B:  code-length canonical Huffman table */
#define DYN_WS_LENS         784     /* 320B: decoded litlen+dist code lengths (max 316) */
#define DYN_WS_OFFS         1104    /* 32B:  u16[16] prefix offsets for mako_huff_build */
#define DYN_WS_CL_LENS      1136    /* 32B:  u8[19] code-length alphabet lengths */
#define DYN_WS_DST          1168    /* u64:  output buffer pointer */
#define DYN_WS_OPOS         1176    /* u64:  current output position */
#define DYN_WS_DCAP         1184    /* u64:  output buffer capacity */
#define DYN_WS_SIZE         1200    /* 16-byte aligned (75 * 16) */

#endif /* MAKO_DEFLATE_DYN_INC */
