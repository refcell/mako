/* Full EIP-170 (up to 24 KiB) chunked bytecode WAL persistence over MakoKvStore.
 *
 * Crash-safe 4 KiB chunk protocol:
 *   - Data chunks 'K'||code_hash[32]||idx(u16 LE) (35B) -> bytes[1..4096] written FIRST.
 *   - Commit header 'H'||code_hash[32] (33B) -> total_len(8)||chunk_count(8) written LAST.
 *   - Load reassembles all chunks and verifies full-code Keccak-256 == code_hash (fail-closed).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"

.text

/* u64 mako_db_code_chunk_count(u64 code_len) -> ceil(code_len / 4096). */
FN_BEGIN mako_db_code_chunk_count
    cbz     x0, .Ldccc_zero
    mov     x1, #4095
    add     x0, x0, x1
    lsr     x0, x0, #DB_CC_CHUNK_SHIFT
    ret
.Ldccc_zero:
    mov     x0, #0
    ret
FN_END mako_db_code_chunk_count

/* i64 mako_db_code_put_chunk(MakoKvStore *kv, const u8 code_hash[32], u64 idx,
 *                            const u8 *chunk, u64 chunk_len) -> MAKO_OK or err. */
FN_BEGIN mako_db_code_put_chunk
    cmp     x2, #DB_CC_MAX_CHUNKS
    b.hs    .Ldcpc_bounds_fast
    cmp     x4, #KV_MAX_VAL
    b.hi    .Ldcpc_bounds_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#95]: key[35] = 'K' || code_hash[32] || idx(u16 LE) */
    mov     x19, x0                  /* kv */
    mov     x20, x2                  /* idx */
    mov     x21, x3                  /* chunk */
    mov     x22, x4                  /* chunk_len */
    mov     w9, #DB_CC_TAG_DATA
    strb    w9, [sp, #48]
    add     x0, sp, #49
    /* x1 is already code_hash */
    bl      SYM(mako_db_copy32)
    strh    w20, [sp, #81]           /* u16 LE chunk idx */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_CC_DATA_KLEN
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_kv_put)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldcpc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_code_put_chunk

/* i64 mako_db_code_get_chunk(MakoKvStore *kv, const u8 code_hash[32], u64 idx,
 *                            u8 *out_chunk, u64 cap) -> chunk_len or err. */
FN_BEGIN mako_db_code_get_chunk
    cmp     x2, #DB_CC_MAX_CHUNKS
    b.hs    .Ldcgc_bounds_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#95]: key[35] = 'K' || code_hash[32] || idx(u16 LE) */
    mov     x19, x0                  /* kv */
    mov     x20, x2                  /* idx */
    mov     x21, x3                  /* out_chunk */
    mov     x22, x4                  /* cap */
    mov     w9, #DB_CC_TAG_DATA
    strb    w9, [sp, #48]
    add     x0, sp, #49
    bl      SYM(mako_db_copy32)
    strh    w20, [sp, #81]
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_CC_DATA_KLEN
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_kv_get)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldcgc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_code_get_chunk

/* i64 mako_db_code_save_chunked(MakoKvStore *kv, const u8 code_hash[32],
 *                               const u8 *code, u64 code_len) -> MAKO_OK or err.
 * Writes data chunks 0..nchunks-1 first, then writes commit header 'H'||code_hash LAST. */
FN_BEGIN mako_db_code_save_chunked
    cmp     x3, #DB_MAX_CODE_SIZE
    b.hi    .Ldcsc_bounds_fast
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#111]: hkey[33]; [sp,#112..#127]: hval[16] */
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* code_hash */
    mov     x21, x2                  /* code */
    mov     x22, x3                  /* code_len */
    mov     x0, x3
    bl      SYM(mako_db_code_chunk_count)
    mov     x23, x0                  /* nchunks (0..6) */
    mov     x24, #0                  /* idx */
.Ldcsc_loop:
    cmp     x24, x23
    b.hs    .Ldcsc_hdr
    lsl     x9, x24, #DB_CC_CHUNK_SHIFT
    sub     x10, x22, x9             /* rem = code_len - off */
    mov     x11, #KV_MAX_VAL
    cmp     x10, x11
    csel    x4, x10, x11, ls         /* clen = min(rem, 4096) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    add     x3, x21, x9
    bl      SYM(mako_db_code_put_chunk)
    tbnz    x0, #63, .Ldcsc_ret
    add     x24, x24, #1
    b       .Ldcsc_loop
.Ldcsc_hdr:
    mov     w9, #DB_CC_TAG_HDR
    strb    w9, [sp, #64]
    add     x0, sp, #65
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    stp     x22, x23, [sp, #112]     /* total_len || nchunks */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #DB_CC_HDR_KLEN
    add     x3, sp, #112
    mov     x4, #DB_CC_HDR_VLEN
    bl      SYM(mako_kv_put)
.Ldcsc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Ldcsc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_code_save_chunked

/* i64 mako_db_code_read_chunks(MakoKvStore *kv, const u8 code_hash[32], u8 *out_code,
 *                              u64 total_len, u64 nchunks) -> MAKO_OK or err. */
FN_BEGIN mako_db_code_read_chunks
    cmp     x3, #DB_MAX_CODE_SIZE
    b.hi    .Ldcrc_bounds_fast
    cmp     x4, #DB_CC_MAX_CHUNKS
    b.hi    .Ldcrc_bounds_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* code_hash */
    mov     x21, x2                  /* out_code */
    mov     x22, x3                  /* total_len */
    mov     x23, x4                  /* nchunks */
    mov     x24, #0                  /* idx */
.Ldcrc_loop:
    cmp     x24, x23
    b.hs    .Ldcrc_ok
    lsl     x9, x24, #DB_CC_CHUNK_SHIFT
    cmp     x9, x22
    b.hs    .Ldcrc_invalid
    sub     x10, x22, x9
    mov     x11, #KV_MAX_VAL
    cmp     x10, x11
    csel    x25, x10, x11, ls        /* exp_len = min(rem, 4096) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    add     x3, x21, x9
    mov     x4, x25
    bl      SYM(mako_db_code_get_chunk)
    tbnz    x0, #63, .Ldcrc_ret
    cmp     x0, x25
    b.ne    .Ldcrc_invalid
    add     x24, x24, #1
    b       .Ldcrc_loop
.Ldcrc_ok:
    mov     x0, #MAKO_OK
    b       .Ldcrc_ret
.Ldcrc_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Ldcrc_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldcrc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_code_read_chunks

/* i64 mako_db_code_load_chunked(MakoKvStore *kv, const u8 code_hash[32],
 *                               u8 *out_code, u64 out_cap) -> code_len or err.
 * Reads header, reassembles all chunks, and verifies keccak256(out_code) == code_hash. */
FN_BEGIN mako_db_code_load_chunked
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#111]: hkey[33]; [sp,#112..#127]: hval[16]; [sp,#128..#159]: actual_hash[32] */
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* code_hash */
    mov     x21, x2                  /* out_code */
    mov     x22, x3                  /* out_cap */
    mov     w9, #DB_CC_TAG_HDR
    strb    w9, [sp, #64]
    add     x0, sp, #65
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #DB_CC_HDR_KLEN
    add     x3, sp, #112
    mov     x4, #DB_CC_HDR_VLEN
    bl      SYM(mako_kv_get)
    tbnz    x0, #63, .Ldclc_ret
    cmp     x0, #DB_CC_HDR_VLEN
    b.ne    .Ldclc_invalid
    ldp     x23, x24, [sp, #112]     /* x23=total_len, x24=nchunks */
    cmp     x23, #DB_MAX_CODE_SIZE
    b.hi    .Ldclc_invalid
    cmp     x23, x22
    b.hi    .Ldclc_bounds
    mov     x0, x23
    bl      SYM(mako_db_code_chunk_count)
    cmp     x0, x24
    b.ne    .Ldclc_invalid
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_db_code_read_chunks)
    tbnz    x0, #63, .Ldclc_ret
    add     x0, sp, #128
    mov     x1, x21
    mov     x2, x23
    bl      SYM(mako_keccak256)
    add     x0, sp, #128
    mov     x1, x20
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Ldclc_crypto
    mov     x0, x23
    b       .Ldclc_ret
.Ldclc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Ldclc_ret
.Ldclc_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Ldclc_ret
.Ldclc_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Ldclc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_db_code_load_chunked

/* i64 mako_db_code_delete_chunked(MakoKvStore *kv, const u8 code_hash[32]) -> MAKO_OK or err.
 * Deletes commit header FIRST (crash-safe invalidation), then deletes data chunks 0..nchunks-1. */
FN_BEGIN mako_db_code_delete_chunked
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#95]: key[35]; [sp,#96..#111]: hval[16] */
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* code_hash */
    mov     w9, #DB_CC_TAG_HDR
    strb    w9, [sp, #48]
    add     x0, sp, #49
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_CC_HDR_KLEN
    add     x3, sp, #96
    mov     x4, #DB_CC_HDR_VLEN
    bl      SYM(mako_kv_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Ldcdc_ok
    tbnz    x0, #63, .Ldcdc_ret
    cmp     x0, #DB_CC_HDR_VLEN
    b.ne    .Ldcdc_invalid
    ldr     x21, [sp, #104]          /* nchunks */
    cmp     x21, #DB_CC_MAX_CHUNKS
    b.hi    .Ldcdc_invalid
    /* Delete header FIRST so crash mid-delete never leaves partial committed bytecode */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_CC_HDR_KLEN
    bl      SYM(mako_kv_delete)
    tbnz    x0, #63, .Ldcdc_ret
    mov     w9, #DB_CC_TAG_DATA
    strb    w9, [sp, #48]
    mov     x22, #0                  /* idx */
.Ldcdc_loop:
    cmp     x22, x21
    b.hs    .Ldcdc_ok
    strh    w22, [sp, #81]
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_CC_DATA_KLEN
    bl      SYM(mako_kv_delete)
    tbnz    x0, #63, .Ldcdc_ret
    add     x22, x22, #1
    b       .Ldcdc_loop
.Ldcdc_ok:
    mov     x0, #MAKO_OK
    b       .Ldcdc_ret
.Ldcdc_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Ldcdc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_db_code_delete_chunked

/* i64 mako_db_code_save_all_chunked(const MakoStateDb *db, MakoKvStore *kv) -> MAKO_OK or err.
 * Persists every bytecode in MakoStateDb (up to full EIP-170 24 KiB) via 4 KiB WAL chunks. */
FN_BEGIN mako_db_code_save_all_chunked
    ldr     x9, [x0, #DB_CODE_PTR]
    ldr     x10, [x0, #DB_CODE_LEN_F]
    ldp     x11, x12, [x0, #DB_CODE_BUF]        /* x11=cbuf, x12=cbuf_cap */
    cbz     x10, .Ldcsa_ok_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                  /* kv */
    mov     x20, x9                  /* codes */
    mov     x21, x10                 /* code_len */
    mov     x22, x11                 /* cbuf */
    mov     x23, x12                 /* cbuf_cap */
    mov     x24, #0                  /* i */
.Ldcsa_loop:
    cmp     x24, x21
    b.hs    .Ldcsa_ok
    lsl     x9, x24, #DB_CODE_SHIFT
    add     x9, x20, x9
    ldp     x10, x11, [x9, #DB_CODE_OFF]        /* x10=off, x11=len */
    cmp     x10, x23
    b.hi    .Ldcsa_bounds
    sub     x12, x23, x10
    cmp     x11, x12
    b.hi    .Ldcsa_bounds
    mov     x0, x19
    mov     x1, x9                   /* code_hash (+0) */
    add     x2, x22, x10
    mov     x3, x11
    bl      SYM(mako_db_code_save_chunked)
    tbnz    x0, #63, .Ldcsa_ret
    add     x24, x24, #1
    b       .Ldcsa_loop
.Ldcsa_ok:
    mov     x0, #MAKO_OK
    b       .Ldcsa_ret
.Ldcsa_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Ldcsa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldcsa_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_code_save_all_chunked

/* i64 mako_db_code_load_to_db(MakoStateDb *db, MakoKvStore *kv, const u8 code_hash[32],
 *                             u8 *scratch, u64 scratch_cap) -> code_len or err.
 * Reassembles & verifies full EIP-170 bytecode from WAL chunks and installs it into StateDB. */
FN_BEGIN mako_db_code_load_to_db
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: out_hash[32] */
    mov     x19, x0                  /* db */
    mov     x20, x3                  /* scratch */
    mov     x0, x1                   /* kv */
    mov     x1, x2                   /* code_hash */
    mov     x2, x3                   /* scratch */
    mov     x3, x4                   /* scratch_cap */
    bl      SYM(mako_db_code_load_chunked)
    tbnz    x0, #63, .Ldcldb_ret
    mov     x21, x0                  /* code_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_db_put_code)
    tbnz    x0, #63, .Ldcldb_ret
    mov     x0, x21
.Ldcldb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_code_load_to_db
