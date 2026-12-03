/* Snapshot manifest parser, formatter & chunk integrity helpers in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "snapshot_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
.p2align 3
L_sn_k_blk:
    .ascii "block"
L_sn_k_cid:
    .ascii "chain_id"
L_sn_k_sver:
    .ascii "storage_version"
L_sn_k_ts:
    .ascii "timestamp"
L_sn_j_blk:
    .ascii "{\"block\":"
L_sn_j_cid:
    .ascii ",\"chain_id\":"
L_sn_j_sver:
    .ascii ",\"storage_version\":"
L_sn_j_ts:
    .ascii ",\"timestamp\":"
L_sn_j_burl:
    .ascii ",\"base_url\":"
L_sn_j_rver:
    .ascii ",\"reth_version\":"
L_sn_j_comps_st:
    .ascii ",\"components\":{\"state\":"
L_sn_j_comps_em:
    .ascii ",\"components\":{}}"
L_sn_j_close2:
    .ascii "}}"
L_sn_j_sfile:
    .ascii "{\"file\":"
L_sn_j_ssize:
    .ascii ",\"size\":"
L_sn_j_sdec:
    .ascii ",\"decompressed_size\":"
L_sn_j_sbl3:
    .ascii ",\"blake3\":\""
L_sn_j_qbrace:
    .ascii "\"}"
L_sn_j_cbpf:
    .ascii "{\"blocks_per_file\":"
L_sn_j_ctot:
    .ascii ",\"total_blocks\":"
L_sn_j_cnc:
    .ascii ",\"num_chunks\":"
L_sn_j_cby:
    .ascii ",\"total_bytes\":"
L_sn_j_cdby:
    .ascii ",\"decompressed_bytes\":"

.text

/* 1. i64 mako_snap_div_ceil(u64 total, u64 per) -> ceil(total/per) or MAKO_ERR_INVALID.
 * Overflow-safe ChunkedArchive::num_chunks. Pure leaf. */
FN_BEGIN mako_snap_div_ceil
    cbz     x1, .Lsdc_inv
    cbz     x0, .Lsdc_zero
    sub     x8, x0, #1
    udiv    x8, x8, x1
    add     x0, x8, #1
    ret
.Lsdc_zero:
    mov     x0, #0
    ret
.Lsdc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_snap_div_ceil

/* 2a. i64 mako_snap_mul_checked(u64 a, u64 b, u64 *out) -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Exact 64x64->64 overflow-checked unsigned multiply. Pure leaf. */
FN_BEGIN mako_snap_mul_checked
    umulh   x8, x0, x1
    cbnz    x8, .Lsmc_ovf
    mul     x9, x0, x1
    str     x9, [x2]
    mov     x0, #MAKO_OK
    ret
.Lsmc_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_snap_mul_checked

/* 2b. i64 mako_snap_chunk_range(u64 blocks_per, u64 total_blocks, u64 idx, u64 *out_pair)
 *       -> MAKO_OK, MAKO_ERR_INVALID (blocks_per==0), or MAKO_ERR_BOUNDS (idx out of range).
 * Writes out_pair[0] = start, out_pair[1] = min(start + blocks_per, total_blocks). */
FN_BEGIN mako_snap_chunk_range
    cbz     x0, .Lscr_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = start scratch */
    mov     x19, x0                     /* blocks_per */
    mov     x20, x1                     /* total_blocks */
    mov     x21, x3                     /* out_pair */
    mov     x1, x0                      /* b = blocks_per */
    mov     x0, x2                      /* a = idx */
    add     x2, sp, #48
    bl      SYM(mako_snap_mul_checked)
    cbnz    x0, .Lscr_oob_pop
    ldr     x9, [sp, #48]               /* start = idx * blocks_per */
    cmp     x9, x20
    b.hs    .Lscr_oob_pop
    adds    x10, x9, x19
    csinv   x10, x10, xzr, cc           /* sat_add(start, blocks_per) */
    cmp     x10, x20
    csel    x10, x10, x20, lo           /* end = min(start + blocks_per, total_blocks) */
    stp     x9, x10, [x21, #0]
    mov     x0, #MAKO_OK
    b       .Lscr_pop
.Lscr_oob_pop:
    mov     x0, #MAKO_ERR_BOUNDS
.Lscr_pop:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lscr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_snap_chunk_range

/* 3. u64 mako_snap_digest_eq(const u8 *a32, const u8 *b32) -> 1 if equal, 0 otherwise.
 * Constant-time 32-byte BLAKE3 digest comparison. Pure leaf. */
FN_BEGIN mako_snap_digest_eq
    ldp     x8, x9, [x0, #0]
    ldp     x10, x11, [x1, #0]
    eor     x8, x8, x10
    eor     x9, x9, x11
    orr     x12, x8, x9
    ldp     x8, x9, [x0, #16]
    ldp     x10, x11, [x1, #16]
    eor     x8, x8, x10
    eor     x9, x9, x11
    orr     x12, x12, x8
    orr     x12, x12, x9
    cmp     x12, #0
    cset    x0, eq
    ret
FN_END mako_snap_digest_eq

/* 4. i64 mako_snap_verify_file(u64 actual_sz, u64 expected_sz, const u8 *a32, const u8 *b32)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Checks size and 32-byte BLAKE3 digest. */
FN_BEGIN mako_snap_verify_file
    cmp     x0, x1
    b.ne    .Lsvf_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_snap_digest_eq)
    cmp     x0, #1
    mov     x8, #MAKO_ERR_INVALID
    csel    x0, xzr, x8, eq
    ldp     x29, x30, [sp], #16
    ret
.Lsvf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_snap_verify_file

/* 5. i64 mako_snap_sum_sizes(const u64 *sizes, u64 count, u64 *out_total)
 *      -> MAKO_OK or MAKO_ERR_OVERFLOW. Checked sum of u64 chunk sizes. Pure leaf. */
FN_BEGIN mako_snap_sum_sizes
    mov     x8, #0                      /* acc */
    mov     x9, #0                      /* idx */
.Lsss_loop:
    cmp     x9, x1
    b.hs    .Lsss_ok
    ldr     x10, [x0, x9, lsl #3]
    adds    x8, x8, x10
    b.cs    .Lsss_ovf
    add     x9, x9, #1
    b       .Lsss_loop
.Lsss_ok:
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lsss_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_snap_sum_sizes

/* 6. i64 mako_snap_hdr_validate(const MakoSnapHeader *hdr) -> MAKO_OK or MAKO_ERR_INVALID.
 * Checks chain_id != 0, storage_version in {1, 2}, and non-NULL pointers when len > 0. */
FN_BEGIN mako_snap_hdr_validate
    ldr     x8, [x0, #SNAP_HDR_CHAIN_ID]
    cbz     x8, .Lshv_inv
    ldr     x9, [x0, #SNAP_HDR_STORAGE_VER]
    cmp     x9, #SNAP_STORAGE_V1
    b.eq    .Lshv_ptr
    cmp     x9, #SNAP_STORAGE_V2
    b.ne    .Lshv_inv
.Lshv_ptr:
    ldr     x10, [x0, #SNAP_HDR_BASE_URL_LEN]
    cbz     x10, .Lshv_ver
    ldr     x11, [x0, #SNAP_HDR_BASE_URL_PTR]
    cbz     x11, .Lshv_inv
.Lshv_ver:
    ldr     x10, [x0, #SNAP_HDR_VER_LEN]
    cbz     x10, .Lshv_ok
    ldr     x11, [x0, #SNAP_HDR_VER_PTR]
    cbz     x11, .Lshv_inv
.Lshv_ok:
    mov     x0, #MAKO_OK
    ret
.Lshv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_snap_hdr_validate

/* 7. i64 mako_snap_get_u64_field(const u8 *json, u64 len, const u8 *key, u64 key_len, u64 *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Looks up a top-level u64 JSON key. */
FN_BEGIN mako_snap_get_u64_field
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = val_off, [sp+56] = val_len */
    mov     x19, x0                     /* json */
    mov     x20, x1                     /* len */
    mov     x21, x4                     /* out */
    mov     x4, x3                      /* key_len */
    mov     x3, x2                      /* key */
    mov     x2, x20                     /* len */
    mov     x1, #0                      /* obj_pos = 0 */
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsgu_inv
    ldr     x8, [sp, #48]
    ldr     x9, [sp, #56]
    add     x0, x19, x8
    mov     x1, x9
    mov     x2, x21
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lsgu_inv
    mov     x0, #MAKO_OK
    b       .Lsgu_ret
.Lsgu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsgu_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_snap_get_u64_field

/* 8. i64 mako_snap_hdr_parse_json(const u8 *json, u64 len, MakoSnapHeader *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Parses required header integers & validates. */
FN_BEGIN mako_snap_hdr_parse_json
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* json */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    stp     xzr, xzr, [x21, #SNAP_HDR_BASE_URL_PTR]
    stp     xzr, xzr, [x21, #SNAP_HDR_VER_PTR]
    ADR_PAGE(x2, L_sn_k_blk)
    ADD_PAGEOFF(x2, L_sn_k_blk)
    mov     x3, #5
    add     x4, x21, #SNAP_HDR_BLOCK
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lshp_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_sn_k_cid)
    ADD_PAGEOFF(x2, L_sn_k_cid)
    mov     x3, #8
    add     x4, x21, #SNAP_HDR_CHAIN_ID
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lshp_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_sn_k_sver)
    ADD_PAGEOFF(x2, L_sn_k_sver)
    mov     x3, #15
    add     x4, x21, #SNAP_HDR_STORAGE_VER
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lshp_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_sn_k_ts)
    ADD_PAGEOFF(x2, L_sn_k_ts)
    mov     x3, #9
    add     x4, x21, #SNAP_HDR_TIMESTAMP
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lshp_inv
    mov     x0, x21
    bl      SYM(mako_snap_hdr_validate)
    b       .Lshp_ret
.Lshp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lshp_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_snap_hdr_parse_json

/* 9a. i64 mako_snap_write_blake3_field(MakoJsonWriter *w, const u8 *hash32)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits ,"blake3":"<64hex>"} */
FN_BEGIN mako_snap_write_blake3_field
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_sn_j_sbl3)
    ADD_PAGEOFF(x1, L_sn_j_sbl3)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswb_oob
    mov     x0, x20
    add     x1, sp, #32
    mov     x2, #66
    bl      SYM(mako_fmt_b256_0x)
    cmp     x0, #66
    b.ne    .Lswb_oob
    mov     x0, x19
    add     x1, sp, #34
    mov     x2, #64
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswb_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_qbrace)
    ADD_PAGEOFF(x1, L_sn_j_qbrace)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswb_oob
    mov     x0, #MAKO_OK
    b       .Lswb_ret
.Lswb_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_snap_write_blake3_field

/* 9b. i64 mako_snap_write_single_head(MakoJsonWriter *w, const MakoSnapSingle *sng)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits {"file":"...","size":N */
FN_BEGIN mako_snap_write_single_head
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_sn_j_sfile)
    ADD_PAGEOFF(x1, L_sn_j_sfile)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswhs_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_SNG_FILE_PTR]
    ldr     x2, [x20, #SNAP_SNG_FILE_LEN]
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Lswhs_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_ssize)
    ADD_PAGEOFF(x1, L_sn_j_ssize)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswhs_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_SNG_SIZE]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswhs_oob
    mov     x0, #MAKO_OK
    b       .Lswhs_ret
.Lswhs_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswhs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_single_head

/* 9c. i64 mako_snap_write_single_json(MakoJsonWriter *w, const MakoSnapSingle *sng)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Formats SingleArchive JSON object. */
FN_BEGIN mako_snap_write_single_json
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_snap_write_single_head)
    cbnz    x0, .Lsws_oob
    ldr     x8, [x20, #SNAP_SNG_DECOMP_SIZE]
    cbz     x8, .Lsws_hash
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_sdec)
    ADD_PAGEOFF(x1, L_sn_j_sdec)
    mov     x2, #21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsws_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_SNG_DECOMP_SIZE]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lsws_oob
.Lsws_hash:
    ldr     x8, [x20, #SNAP_SNG_HAS_HASH]
    cbz     x8, .Lsws_close
    mov     x0, x19
    add     x1, x20, #SNAP_SNG_HASH
    bl      SYM(mako_snap_write_blake3_field)
    cbnz    x0, .Lsws_oob
    b       .Lsws_ok
.Lsws_close:
    mov     x0, x19
    mov     x1, #'}'
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lsws_oob
.Lsws_ok:
    mov     x0, #MAKO_OK
    b       .Lsws_ret
.Lsws_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsws_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_single_json

/* 10a. i64 mako_snap_write_chunked_head(MakoJsonWriter *w, const MakoSnapChunkSpec *chk,
 *                                       u64 num_chunks) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_snap_write_chunked_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x1, L_sn_j_cbpf)
    ADD_PAGEOFF(x1, L_sn_j_cbpf)
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswch_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_CHK_BLOCKS_PER]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswch_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_ctot)
    ADD_PAGEOFF(x1, L_sn_j_ctot)
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswch_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_CHK_TOTAL_BLOCKS]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswch_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_cnc)
    ADD_PAGEOFF(x1, L_sn_j_cnc)
    mov     x2, #14
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswch_oob
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswch_oob
    mov     x0, #MAKO_OK
    b       .Lswch_ret
.Lswch_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswch_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_snap_write_chunked_head

/* 10b. i64 mako_snap_write_chunked_json(MakoJsonWriter *w, const MakoSnapChunkSpec *chk)
 *        -> MAKO_OK, MAKO_ERR_INVALID (blocks_per==0), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_snap_write_chunked_json
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldr     x0, [x20, #SNAP_CHK_TOTAL_BLOCKS]
    ldr     x1, [x20, #SNAP_CHK_BLOCKS_PER]
    bl      SYM(mako_snap_div_ceil)
    cmp     x0, #0
    b.lt    .Lswc_inv
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_snap_write_chunked_head)
    cbnz    x0, .Lswc_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_cby)
    ADD_PAGEOFF(x1, L_sn_j_cby)
    mov     x2, #15
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswc_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_CHK_COMP_BYTES]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswc_oob
    ldr     x8, [x20, #SNAP_CHK_DECOMP_BYTES]
    cbz     x8, .Lswc_end
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_cdby)
    ADD_PAGEOFF(x1, L_sn_j_cdby)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswc_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_CHK_DECOMP_BYTES]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswc_oob
.Lswc_end:
    mov     x0, x19
    mov     x1, #'}'
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lswc_oob
    mov     x0, #MAKO_OK
    b       .Lswc_ret
.Lswc_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lswc_ret
.Lswc_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_chunked_json

/* 11a. i64 mako_snap_write_hdr_ids(MakoJsonWriter *w, const MakoSnapHeader *hdr)
 *        -> MAKO_OK or MAKO_ERR_BOUNDS. Writes {"block":B,"chain_id":C */
FN_BEGIN mako_snap_write_hdr_ids
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_sn_j_blk)
    ADD_PAGEOFF(x1, L_sn_j_blk)
    mov     x2, #9
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswhi_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_HDR_BLOCK]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswhi_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_cid)
    ADD_PAGEOFF(x1, L_sn_j_cid)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswhi_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_HDR_CHAIN_ID]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswhi_oob
    mov     x0, #MAKO_OK
    b       .Lswhi_ret
.Lswhi_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswhi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_hdr_ids

/* 11b. i64 mako_snap_write_hdr_meta(MakoJsonWriter *w, const MakoSnapHeader *hdr)
 *        -> MAKO_OK or MAKO_ERR_BOUNDS. Writes ,"storage_version":V,"timestamp":T */
FN_BEGIN mako_snap_write_hdr_meta
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_sn_j_sver)
    ADD_PAGEOFF(x1, L_sn_j_sver)
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswhm_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_HDR_STORAGE_VER]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswhm_oob
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_ts)
    ADD_PAGEOFF(x1, L_sn_j_ts)
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswhm_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_HDR_TIMESTAMP]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lswhm_oob
    mov     x0, #MAKO_OK
    b       .Lswhm_ret
.Lswhm_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswhm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_hdr_meta

/* 11c. i64 mako_snap_write_hdr_opt(MakoJsonWriter *w, const MakoSnapHeader *hdr)
 *        -> MAKO_OK or MAKO_ERR_BOUNDS. Writes optional base_url & reth_version. */
FN_BEGIN mako_snap_write_hdr_opt
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldr     x8, [x20, #SNAP_HDR_BASE_URL_LEN]
    cbz     x8, .Lswho_ver
    ADR_PAGE(x1, L_sn_j_burl)
    ADD_PAGEOFF(x1, L_sn_j_burl)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswho_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_HDR_BASE_URL_PTR]
    ldr     x2, [x20, #SNAP_HDR_BASE_URL_LEN]
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Lswho_oob
.Lswho_ver:
    ldr     x8, [x20, #SNAP_HDR_VER_LEN]
    cbz     x8, .Lswho_ok
    mov     x0, x19
    ADR_PAGE(x1, L_sn_j_rver)
    ADD_PAGEOFF(x1, L_sn_j_rver)
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lswho_oob
    mov     x0, x19
    ldr     x1, [x20, #SNAP_HDR_VER_PTR]
    ldr     x2, [x20, #SNAP_HDR_VER_LEN]
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Lswho_oob
.Lswho_ok:
    mov     x0, #MAKO_OK
    b       .Lswho_ret
.Lswho_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswho_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_hdr_opt

/* 11d. i64 mako_snap_write_hdr_json(MakoJsonWriter *w, const MakoSnapHeader *hdr)
 *        -> MAKO_OK or MAKO_ERR_BOUNDS. Writes manifest header fields before "components". */
FN_BEGIN mako_snap_write_hdr_json
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_snap_write_hdr_ids)
    cbnz    x0, .Lswh_oob
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_snap_write_hdr_meta)
    cbnz    x0, .Lswh_oob
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_snap_write_hdr_opt)
    cbnz    x0, .Lswh_oob
    mov     x0, #MAKO_OK
    b       .Lswh_ret
.Lswh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lswh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_snap_write_hdr_json

/* 11b. i64 mako_snap_format_manifest_json(const MakoSnapHeader *hdr,
 *                                         const MakoSnapSingle *state_or_null,
 *                                         u8 *dst, u64 dst_cap)
 *        -> bytes written or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_snap_format_manifest_json
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..55] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* hdr */
    mov     x20, x1                     /* state_or_null */
    add     x0, sp, #32
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_snap_write_hdr_json)
    cbnz    x0, .Lsfm_oob
    cbz     x20, .Lsfm_empty
    add     x0, sp, #32
    ADR_PAGE(x1, L_sn_j_comps_st)
    ADD_PAGEOFF(x1, L_sn_j_comps_st)
    mov     x2, #24
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsfm_oob
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_snap_write_single_json)
    cbnz    x0, .Lsfm_oob
    add     x0, sp, #32
    ADR_PAGE(x1, L_sn_j_close2)
    ADD_PAGEOFF(x1, L_sn_j_close2)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsfm_oob
    b       .Lsfm_ok
.Lsfm_empty:
    add     x0, sp, #32
    ADR_PAGE(x1, L_sn_j_comps_em)
    ADD_PAGEOFF(x1, L_sn_j_comps_em)
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsfm_oob
.Lsfm_ok:
    ldr     x0, [sp, #(32 + JSON_W_LEN)]
    b       .Lsfm_ret
.Lsfm_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsfm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_snap_format_manifest_json
