/* RFC 1951 Dynamic Huffman (BTYPE=2) Encoder workspace layout (11008 bytes, zero heap). */
#ifndef MAKO_DEFLATE_DYN_ENC_INC
#define MAKO_DEFLATE_DYN_ENC_INC

/* Maximum symbol counts per RFC 1951 Section 3.2.7. */
#define DYNENC_MAX_LIT      286
#define DYNENC_MAX_DIST     30
#define DYNENC_MAX_CL       19
#define DYNENC_MAX_BITS     15
#define DYNENC_CL_MAX_BITS  7

/* Optimal block mode return codes from mako_dynenc_calc_costs. */
#define DYNENC_MODE_STORED  0
#define DYNENC_MODE_FIXED   1
#define DYNENC_MODE_DYNAMIC 2

/* DynEncWs offsets (11008 bytes total, 16-byte aligned). */
#define DYNENC_LIT_FREQ     0       /* u32[288] = 1152B */
#define DYNENC_DIST_FREQ    1152    /* u32[32]  =  128B */
#define DYNENC_CL_FREQ      1280    /* u32[20]  =   80B */
#define DYNENC_LIT_LEN      1360    /* u8[288]  =  288B */
#define DYNENC_DIST_LEN     1648    /* u8[32]   =   32B */
#define DYNENC_CL_LEN       1680    /* u8[32]   =   32B */
#define DYNENC_LIT_CODE     1712    /* u16[288] =  576B */
#define DYNENC_DIST_CODE    2288    /* u16[32]  =   64B */
#define DYNENC_CL_CODE      2352    /* u16[24]  =   48B */
#define DYNENC_COMB_LEN     2400    /* u8[320]  =  320B */
#define DYNENC_RLE_SYM      2720    /* u8[320]  =  320B */
#define DYNENC_RLE_EXT      3040    /* u8[320]  =  320B */
#define DYNENC_HLIT         3360    /* u64: 257..286 */
#define DYNENC_HDIST        3368    /* u64: 1..30 */
#define DYNENC_HCLEN        3376    /* u64: 4..19 */
#define DYNENC_RLE_CNT      3384    /* u64: 0..316 */
#define DYNENC_DYN_BITS     3392    /* u64: exact dynamic block bit length */
#define DYNENC_FIX_BITS     3400    /* u64: exact fixed block bit length */
#define DYNENC_STO_BITS     3408    /* u64: exact stored block bit length */
#define DYNENC_META_PAD     3416    /* u64: reserved */
#define DYNENC_BL_CNT       3424    /* u16[16]  =   32B */
#define DYNENC_NEXT_CODE    3456    /* u16[16]  =   32B */
#define DYNENC_WEIGHT       3488    /* u64[576] = 4608B (Van Leeuwen tree weights) */
#define DYNENC_SYM          8096    /* u16[288] =  576B (sorted active leaf symbols) */
#define DYNENC_PARENT       8672    /* u16[576] = 1152B (DAG parent pointers) */
#define DYNENC_DEPTH        9824    /* u16[576] = 1152B (node depths) */
#define DYNENC_WS_SIZE      11008   /* 16-byte aligned */

#endif /* MAKO_DEFLATE_DYN_ENC_INC */
