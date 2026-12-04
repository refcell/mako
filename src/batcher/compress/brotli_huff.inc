/* RFC 7932 Brotli Multi-Block-Type / Context-Map Decoder & LZ77-HT Huffman Encoder.
 * Zero-heap 65536-byte caller-provided workspace (16-byte aligned).
 */
#ifndef MAKO_BROTLI_HUFF_INC
#define MAKO_BROTLI_HUFF_INC

/* RFC 7932 alphabet & multi-block capacity limits. */
#define BHUFF_LIT_SYMS      256
#define BHUFF_IC_SYMS       704
#define BHUFF_DIST_MAX_SYMS 544     /* max 16 + 120 + (48 << 3) = 520, padded */
#define BHUFF_DIST_ENC_SYMS 64      /* NPOSTFIX=0, NDIRECT=0 encoder distance alphabet */
#define BHUFF_CL_SYMS       18
#define BHUFF_BLEN_SYMS     26
#define BHUFF_MAX_SYMS      704
#define BHUFF_MAX_BITS      15
#define BHUFF_CL_MAX_BITS   5
#define BHUFF_MAX_CHUNK     32768
#define BHUFF_HUFF_MIN_SPAN 16
#define BHUFF_MAX_MATCH     2117

/* Multi-block-type & context-map decoder limits (covers brotli -q 0..6 up to 128KB+). */
#define BHUFF_MAX_NBL_L     16
#define BHUFF_MAX_NBL_I     12
#define BHUFF_MAX_NBL_D     12
#define BHUFF_MAX_LIT_TREES 24
#define BHUFF_MAX_IC_TREES  12
#define BHUFF_MAX_DIST_TREES 12

/* Per-tree byte strides (16-byte aligned; counts[16] @ +0, syms[A] @ +32). */
#define BHT_SYMS_OFF        32
#define BHT_LIT_STRIDE      544     /* 32 + 256*2 */
#define BHT_IC_STRIDE       1440    /* 32 + 704*2 */
#define BHT_DIST_STRIDE     1120    /* 32 + 544*2 */
#define BHT_BT_STRIDE       80      /* 32 + 18*2 = 68, padded to 80 */
#define BHT_BL_STRIDE       96      /* 32 + 26*2 = 84, padded to 96 */

/* ======================== DECODER WORKSPACE (0..46928) ======================== */
#define BHW_LIT_TREE        0       /* 13056B: 24 * 544B literal prefix trees */
#define BHW_IC_TREE         13056   /* 17280B: 12 * 1440B IC prefix trees */
#define BHW_DIST_TREE       30336   /* 13440B: 12 * 1120B distance prefix trees */
#define BHW_BT_TREES        43776   /* 240B:   3 * 80B block-type trees (L/I/D) */
#define BHW_BL_TREES        44016   /* 288B:   3 * 96B block-length trees (L/I/D) */
#define BHW_CMAP_TREE       44304   /* 144B:   temp prefix tree for context map (<=40 syms) */
#define BHW_CMODES          44448   /* 16B:    u8[16] literal context modes */
#define BHW_LMAP            44464   /* 1024B:  u8[16*64] literal context map */
#define BHW_DMAP            45488   /* 48B:    u8[12*4] distance context map */
#define BHW_IMTF            45536   /* 256B:   u8[256] IMTF scratch table */
#define BHW_LENS            45792   /* 704B:   u8[704] code-length decode buffer */
#define BHW_CL_LENS         46496   /* 32B:    u8[18] padded */
#define BHW_CL_TREE         46528   /* 80B:    counts[16] + syms[18] */
#define BHW_OFFSETS         46608   /* 32B:    u16[16] scatter scratch */
#define BHW_DRING           46640   /* 32B:    u64[4] distance ring [16, 15, 11, 4] */
#define BHW_STATE           46672   /* 256B:   decoder cursor, meta-block & switch state */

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
#define BHS_NBL             112     /* u64[3]: NBLTYPES_L/I/D (+112, +120, +128) */
#define BHS_BTYPE           136     /* u64[3]: active block type (+136, +144, +152) */
#define BHS_BPREV           160     /* u64[3]: previous block type (+160, +168, +176) */
#define BHS_BCNT            184     /* u64[3]: remaining block length (+184, +192, +200) */
#define BHS_NTL             208     /* u64: literal tree count (1..24) */
#define BHS_NTD             216     /* u64: distance tree count (1..12) */

/* ======================== ENCODER WORKSPACE (0..55008) ======================== */
#define BHE_HT              0       /* 32768B: u16[16384] O(1) LZ77 hash table (0xffff empty) */
#define BHE_DYNWS           32768   /* 11008B: exact DYNENC_WS_SIZE for huff_tree.S */
#define BHE_LIT_FREQ        43776   /* 1024B:  u32[256] literal frequencies */
#define BHE_IC_FREQ         44800   /* 2816B:  u32[704] IC frequencies */
#define BHE_DIST_FREQ       47616   /* 256B:   u32[64]  distance frequencies */
#define BHE_LIT_LENS        47872   /* 256B:   u8[256]  literal code lengths */
#define BHE_LIT_CODES       48128   /* 512B:   u16[256] literal canonical codes */
#define BHE_IC_LENS         48640   /* 704B:   u8[704]  IC code lengths */
#define BHE_IC_CODES        49344   /* 1408B:  u16[704] IC canonical codes */
#define BHE_DIST_LENS       50752   /* 64B:    u8[64]   distance code lengths */
#define BHE_DIST_CODES      50816   /* 128B:   u16[64]  distance canonical codes */
#define BHE_COMP_FREQ       50944   /* 1024B:  u32[256] compacted active IC freqs */
#define BHE_COMP_SYM        51968   /* 512B:   u16[256] compacted active IC syms */
#define BHE_COMP_LENS       52480   /* 256B:   u8[256]  compacted active IC lens */
#define BHE_COMP_CODES      52736   /* 512B:   u16[256] compacted active IC codes */
#define BHE_CL_FREQ         53248   /* 80B:    u32[20]  CL frequencies */
#define BHE_CL_LENS         53328   /* 32B:    u8[18]   CL code lengths */
#define BHE_CL_CODES        53360   /* 48B:    u16[18]  CL canonical codes */
#define BHE_TOK_SYM         53408   /* 720B:   u8[720]  RLE-tokenized prefix length syms */
#define BHE_TOK_EXT         54128   /* 720B:   u8[720]  RLE-tokenized extra bits */
#define BHE_ESTATE          54848   /* 128B:   encoder scalar & tree metadata */
#define BHW_ENC_BSTATE      54976   /* 64B:    encoder bit-writer state */

#define BHUFF_WS_SIZE       65536   /* 64 KiB, 16-byte aligned */

/* BHE_ESTATE field offsets (u64 each, relative to ws + BHE_ESTATE). */
#define BES_LAST_DIST       0
#define BES_LIT_ACT         8
#define BES_LIT_SYM0        16
#define BES_IC_ACT          24
#define BES_IC_SYM0         32
#define BES_DIST_ACT        40
#define BES_DIST_SYM0       48
#define BES_CL_ACT          56
#define BES_SAVE_DPOS       64
#define BES_SAVE_BUF        72
#define BES_SAVE_NB         80
#define BES_NEW_LAST_DIST   88

/* BHW_ENC_BSTATE field offsets (u64 each, relative to ws + BHW_ENC_BSTATE). */
#define BWE_DST             0
#define BWE_DCAP            8
#define BWE_DPOS            16
#define BWE_BUF             24
#define BWE_NB              32

#endif /* MAKO_BROTLI_HUFF_INC */
