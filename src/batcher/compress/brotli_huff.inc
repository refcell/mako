/* RFC 7932 Brotli Prefix-Code (Huffman) Decoder & Multi-Block Encoder layout.
 * Zero-heap 16384-byte caller-provided workspace (16-byte aligned).
 */
#ifndef MAKO_BROTLI_HUFF_INC
#define MAKO_BROTLI_HUFF_INC

/* RFC 7932 alphabet limits. */
#define BHUFF_LIT_SYMS      256
#define BHUFF_IC_SYMS       704
#define BHUFF_DIST_MAX_SYMS 544     /* max 16 + 120 + (48 << 3) = 520, padded */
#define BHUFF_CL_SYMS       18
#define BHUFF_MAX_SYMS      704
#define BHUFF_MAX_BITS      15
#define BHUFF_CL_MAX_BITS   5
#define BHUFF_MAX_CHUNK     32768
#define BHUFF_HUFF_MIN_SPAN 64
#define BHUFF_HUFF_OVERHEAD 1024    /* conservative bit margin over uncompressed */

/* Tree layout matches deflate_dyn.inc: u16 counts[16] @ +0, u16 syms[A] @ +32.
 * counts[0] == 1 encodes an RFC 7932 1-symbol (0-bit) constant prefix code. */
#define BHT_SYMS_OFF        32

/* Workspace section offsets (total 16384B, 16-byte aligned). */
#define BHW_LIT_TREE        0       /* 544B:  counts[16] + syms[256] */
#define BHW_IC_TREE         544     /* 1440B: counts[16] + syms[704] (enc: lit_codes[256]) */
#define BHW_DIST_TREE       1984    /* 1120B: counts[16] + syms[544] */
#define BHW_LENS            3104    /* 704B:  u8[704] (enc: lit_lens[256]) */
#define BHW_CL_LENS         3808    /* 32B:   u8[18] padded */
#define BHW_CL_TREE         3840    /* 80B:   counts[16] + syms[18] */
#define BHW_OFFSETS         3920    /* 32B:   u16[16] scatter scratch */
#define BHW_DRING           3952    /* 32B:   u64[4] distance ring [16, 15, 11, 4] */
#define BHW_STATE           3984    /* 128B:  decoder cursor & meta-block state */

/* Encoder workspace offsets (4112..16384, non-overlapping with decoder). */
#define BHW_ENC_HTWS        4112    /* 11008B: exact DYNENC_WS_SIZE for huff_tree.S */
#define BHW_ENC_FREQ        15120   /* 1024B:  u32[256] literal frequency table */
#define BHW_ENC_CLFRE       16144   /* 80B:    u32[20]  CL frequency table */
#define BHW_ENC_CLLEN       16224   /* 32B:    u8[18]   CL code lengths */
#define BHW_ENC_CLCOD       16256   /* 48B:    u16[18]  CL canonical codes */
#define BHW_ENC_BSTATE      16304   /* 64B:    encoder bit-writer state */
#define BHUFF_WS_SIZE       16384   /* 16-byte aligned */

/* BHW_STATE field offsets (u64 each, relative to ws + BHW_STATE). */
#define BHS_SRC             0
#define BHS_SLEN            8
#define BHS_BPOS            16
#define BHS_BBUF            24
#define BHS_BNB             32
#define BHS_DST             40
#define BHS_DCAP            48
#define BHS_OPOS            56
#define BHS_MLEN            64
#define BHS_NPOSTFIX        72
#define BHS_NDIRECT         80
#define BHS_DALPHA          88
#define BHS_DRING_IDX       96
#define BHS_ISLAST          104

/* BHW_ENC_BSTATE field offsets (u64 each, relative to ws + BHW_ENC_BSTATE). */
#define BWE_DST             0
#define BWE_DCAP            8
#define BWE_DPOS            16
#define BWE_BUF             24
#define BWE_NB              32

#endif /* MAKO_BROTLI_HUFF_INC */
