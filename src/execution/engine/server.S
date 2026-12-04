/* Engine API V3/V4 Execution Layer Server in pure AArch64 assembly.
 * Implements JWT-authenticated HTTP JSON-RPC 2.0 dispatch for:
 *   engine_exchangeCapabilities, engine_forkchoiceUpdatedV3,
 *   engine_newPayloadV3, engine_newPayloadV4, engine_getPayloadV3, engine_getPayloadV4.
 * Non-destructive staging StateDB cloning, real mako_payload_build (200 ms / 150 ms seal)
 * and real mako_block_execute validation with atomic rollback on INVALID. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "engine.inc"

.text

/* 1. i64 mako_exec_eng_clone_db(MakoStateDb *dst, const MakoStateDb *src)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Copies active accounts, slots, code index, and bytecode bytes from src into dst. */
FN_BEGIN mako_exec_eng_clone_db
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* src */
    ldr     x2, [x20, #DB_ACC_LEN]
    ldr     x3, [x19, #DB_ACC_CAP]
    cmp     x2, x3
    b.hi    .Lcdb_bnd
    ldr     x4, [x20, #DB_SLOT_LEN]
    ldr     x5, [x19, #DB_SLOT_CAP]
    cmp     x4, x5
    b.hi    .Lcdb_bnd
    ldr     x6, [x20, #DB_CODE_LEN_F]
    ldr     x7, [x19, #DB_CODE_CAP]
    cmp     x6, x7
    b.hi    .Lcdb_bnd
    ldr     x8, [x20, #DB_CODE_BUF_LEN]
    ldr     x9, [x19, #DB_CODE_BUF_CAP]
    cmp     x8, x9
    b.hi    .Lcdb_bnd
    ldr     x0, [x19, #DB_ACC_PTR]
    ldr     x1, [x20, #DB_ACC_PTR]
    lsl     x2, x2, #DB_ACC_SHIFT
    bl      SYM(mako_http_copy_bytes)
    ldr     x0, [x19, #DB_SLOT_PTR]
    ldr     x1, [x20, #DB_SLOT_PTR]
    ldr     x2, [x20, #DB_SLOT_LEN]
    lsl     x2, x2, #DB_SLOT_SHIFT
    bl      SYM(mako_http_copy_bytes)
    ldr     x0, [x19, #DB_CODE_PTR]
    ldr     x1, [x20, #DB_CODE_PTR]
    ldr     x2, [x20, #DB_CODE_LEN_F]
    lsl     x2, x2, #DB_CODE_SHIFT
    bl      SYM(mako_http_copy_bytes)
    ldr     x0, [x19, #DB_CODE_BUF]
    ldr     x1, [x20, #DB_CODE_BUF]
    ldr     x2, [x20, #DB_CODE_BUF_LEN]
    bl      SYM(mako_http_copy_bytes)
    ldr     x2, [x20, #DB_ACC_LEN]
    ldr     x3, [x20, #DB_SLOT_LEN]
    ldr     x4, [x20, #DB_CODE_LEN_F]
    ldr     x5, [x20, #DB_CODE_BUF_LEN]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x2, [x0, #DB_ACC_LEN]
    str     x3, [x0, #DB_SLOT_LEN]
    str     xzr, [x0, #DB_TS_LEN]
    str     x4, [x0, #DB_CODE_LEN_F]
    str     x5, [x0, #DB_CODE_BUF_LEN]
    str     xzr, [x0, #DB_JRN_LEN]
    str     xzr, [x0, #DB_SNAP_DEPTH]
    mov     x0, #MAKO_OK
    ret
.Lcdb_bnd:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_exec_eng_clone_db

/* 2. void mako_exec_eng_copy_hdr_owned(Header *dst_hdr, u8 dst_extra[32],
 *                                      const Header *src_hdr).
 * Copies a 720-byte Header and rebinds HDR_EXTRA_DATA.ptr to owned dst_extra[32]. */
FN_BEGIN mako_exec_eng_copy_hdr_owned
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* dst_hdr */
    mov     x20, x1                         /* dst_extra */
    mov     x21, x2                         /* src_hdr */
    mov     x1, x21
    mov     x2, #HDR_SIZE
    bl      SYM(mako_http_copy_bytes)
    ldp     x1, x2, [x21, #HDR_EXTRA_DATA]
    mov     x3, #ENG_MAX_EXTRA_DATA
    cmp     x2, x3
    csel    x2, x2, x3, lo
    str     x2, [x19, #(HDR_EXTRA_DATA + 8)]
    str     x20, [x19, #HDR_EXTRA_DATA]
    cbz     x2, .Lcho_ret
    cbz     x1, .Lcho_ret
    mov     x0, x20
    bl      SYM(mako_http_copy_bytes)
.Lcho_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_copy_hdr_owned

/* 3. i64 mako_exec_eng_find_block(const MakoEngineServer *srv, const u8 hash[32])
 *      -> index in [0..block_len) or MAKO_ERR_NOT_FOUND (-13). */
FN_BEGIN mako_exec_eng_find_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    ldr     x19, [x0, #ENGS_BLOCKS]
    ldr     x20, [x0, #ENGS_BLOCK_LEN]
    mov     x9, #ENG_MAX_BLOCKS
    cmp     x20, x9
    csel    x20, x20, x9, lo
    mov     x21, x1                         /* hash */
    mov     x22, #0                         /* i */
    mov     x23, #ENGBLK_SIZE
.Lfb_loop:
    cmp     x22, x20
    b.hs    .Lfb_nf
    mul     x3, x22, x23
    add     x3, x19, x3
    ldr     x4, [x3, #ENGBLK_VALID]
    cbz     x4, .Lfb_next
    add     x0, x3, #ENGBLK_HASH
    mov     x1, x21
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lfb_found
.Lfb_next:
    add     x22, x22, #1
    b       .Lfb_loop
.Lfb_found:
    mov     x0, x22
    b       .Lfb_ret
.Lfb_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_find_block

/* 4. i64 mako_exec_eng_store_block(MakoEngineServer *srv, const Header *hdr,
 *                                  const u8 hash[32]) -> idx or MAKO_ERR_FULL (-14).
 * Idempotent: returns existing idx if hash is already stored. */
FN_BEGIN mako_exec_eng_store_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* hdr */
    mov     x21, x2                         /* hash */
    mov     x1, x21
    bl      SYM(mako_exec_eng_find_block)
    tbz     x0, #63, .Lsb_ret
    ldr     x22, [x19, #ENGS_BLOCK_LEN]
    ldr     x3, [x19, #ENGS_BLOCK_CAP]
    mov     x4, #ENG_MAX_BLOCKS
    cmp     x3, x4
    csel    x3, x3, x4, lo
    cmp     x22, x3
    b.hs    .Lsb_full
    ldr     x5, [x19, #ENGS_BLOCKS]
    mov     x6, #ENGBLK_SIZE
    mul     x23, x22, x6
    add     x23, x5, x23                    /* slot ptr */
    add     x0, x23, #ENGBLK_HDR
    add     x1, x23, #ENGBLK_EXTRA
    mov     x2, x20
    bl      SYM(mako_exec_eng_copy_hdr_owned)
    add     x0, x23, #ENGBLK_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x23, #(ENGBLK_HDR + HDR_HASH)
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    mov     x1, #1
    str     x1, [x23, #ENGBLK_VALID]
    add     x2, x22, #1
    str     x2, [x19, #ENGS_BLOCK_LEN]
    mov     x0, x22
    b       .Lsb_ret
.Lsb_full:
    mov     x0, #MAKO_ERR_FULL
.Lsb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_store_block

/* 5. i64 mako_exec_eng_init(MakoEngineServer *srv, const Header *genesis_hdr,
 *                           const u8 genesis_hash[32]) -> MAKO_OK or MAKO_ERR_FULL.
 * Resets block/job counters, stores genesis at slot 0, sets head/safe/finalized = genesis. */
FN_BEGIN mako_exec_eng_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2                         /* genesis_hash */
    str     xzr, [x19, #ENGS_BLOCK_LEN]
    str     xzr, [x19, #ENGS_HEAD_IDX]
    str     xzr, [x19, #ENGS_JOB_NEXT]
    str     xzr, [x19, #ENGS_JOB_TX_USED]
    str     xzr, [x19, #ENGS_JOB_TX_ARENA_USED]
    bl      SYM(mako_exec_eng_store_block)
    tbnz    x0, #63, .Lein_ret
    add     x0, x19, #ENGS_HEAD_HASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGS_SAFE_HASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGS_FIN_HASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
.Lein_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_init

/* 6. i64 mako_exec_eng_find_job(const MakoEngineServer *srv, u64 pid)
 *      -> job idx in [0..job_cap) or MAKO_ERR_NOT_FOUND (-13). */
FN_BEGIN mako_exec_eng_find_job
    cbz     x1, .Lfj_nf
    ldr     x2, [x0, #ENGS_JOBS]
    ldr     x3, [x0, #ENGS_JOB_CAP]
    mov     x9, #ENG_MAX_JOBS
    cmp     x3, x9
    csel    x3, x3, x9, lo
    mov     x4, #0
    mov     x5, #ENGJOB_SIZE
.Lfj_loop:
    cmp     x4, x3
    b.hs    .Lfj_nf
    mul     x6, x4, x5
    add     x6, x2, x6
    ldr     x7, [x6, #ENGJOB_VALID]
    cbz     x7, .Lfj_next
    ldr     x8, [x6, #ENGJOB_PAYLOAD_ID]
    cmp     x8, x1
    b.eq    .Lfj_found
.Lfj_next:
    add     x4, x4, #1
    b       .Lfj_loop
.Lfj_found:
    mov     x0, x4
    ret
.Lfj_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_exec_eng_find_job

/* 7. u64 mako_exec_eng_derive_pid(const u8 parent_hash[32], const MakoPayloadAttrs *pa)
 *      -> non-zero big-endian V3 payloadId (byte 0 = 0x03, bytes 1..7 from keccak256). */
FN_BEGIN mako_exec_eng_derive_pid
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..159] = 128B preimage: parent(32)|ts_be(8)|randao(32)|fee(20)|beacon(32)|dep(4)
     * [sp,#160..191] = 32B digest */
    mov     x19, x0                         /* parent_hash */
    mov     x20, x1                         /* pa */
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_db_copy32)
    ldr     x1, [x20, #PATTR_TIMESTAMP]
    rev     x1, x1
    str     x1, [sp, #64]
    add     x0, sp, #72
    add     x1, x20, #PATTR_PREV_RANDAO
    bl      SYM(mako_db_copy32)
    add     x0, sp, #104
    add     x1, x20, #PATTR_FEE_RECIPIENT
    bl      SYM(mako_db_copy20)
    add     x0, sp, #124
    add     x1, x20, #PATTR_BEACON_ROOT
    bl      SYM(mako_db_copy32)
    ldr     w1, [x20, #PATTR_DEP_COUNT]
    rev     w1, w1
    str     w1, [sp, #156]
    add     x0, sp, #160                    /* dst */
    add     x1, sp, #32                     /* src */
    mov     x2, #128                        /* len */
    bl      SYM(mako_keccak256)
    ldr     x0, [sp, #160]
    rev     x0, x0                          /* big-endian u64 */
    mov     x1, #0x00ff000000000000
    lsl     x1, x1, #8                      /* 0xff00000000000000 */
    bic     x0, x0, x1
    mov     x2, #ENG_PID_V3_VERSION
    lsl     x2, x2, #56
    orr     x0, x0, x2                      /* byte 0 = 0x03 -> strictly non-zero */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_exec_eng_derive_pid

/* 8a. i64 mako_exec_eng_cache_one_tx(MakoEngineServer *srv, const Slice *src_slices,
 *                                    u64 src_idx, u64 dst_idx, u64 arena_used)
 *       -> new arena_used (>= arena_used) or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_exec_eng_cache_one_tx
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* srv */
    mov     x20, x3                         /* dst_idx */
    mov     x21, x4                         /* arena_used */
    lsl     x5, x2, #4
    add     x5, x1, x5
    ldp     x1, x2, [x5]                    /* tx_ptr, tx_len */
    ldr     x3, [x19, #ENGS_JOB_TX_ARENA_CAP]
    adds    x22, x21, x2
    b.cs    .Lcot_bnd
    cmp     x22, x3
    b.hi    .Lcot_bnd
    ldr     x23, [x19, #ENGS_JOB_TX_ARENA]
    add     x23, x23, x21                   /* dst ptr */
    mov     x0, x23
    mov     x21, x2                         /* tx_len */
    bl      SYM(mako_http_copy_bytes)
    ldr     x0, [x19, #ENGS_JOB_TX_SLICES]
    mov     x1, x20
    mov     x2, x23
    mov     x3, x21
    bl      SYM(mako_payload_write_slice)
    mov     x0, x22                         /* new arena_used */
    b       .Lcot_ret
.Lcot_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lcot_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_cache_one_tx

/* 8b. i64 mako_exec_eng_cache_job_txs(MakoEngineServer *srv, const Slice *src_slices,
 *                                     u64 tx_cnt, u64 *off_out) -> MAKO_OK or BOUNDS.
 * Copies raw tx bytes into ENGS_JOB_TX_ARENA & records slices in ENGS_JOB_TX_SLICES. */
FN_BEGIN mako_exec_eng_cache_job_txs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* src_slices */
    mov     x21, x2                         /* tx_cnt */
    mov     x22, x3                         /* off_out */
    ldr     x23, [x19, #ENGS_JOB_TX_USED]
    ldr     x4, [x19, #ENGS_JOB_TX_CAP]
    adds    x5, x23, x21
    b.cs    .Lcjt_bnd
    cmp     x5, x4
    b.hi    .Lcjt_bnd
    mov     x9, #ENG_MAX_TXS
    cmp     x21, x9
    b.hi    .Lcjt_bnd
    ldr     x24, [x19, #ENGS_JOB_TX_ARENA_USED]
    mov     x25, #0                         /* i = 0 */
    mov     x26, x23                        /* start_off */
.Lcjt_loop:
    cmp     x25, x21
    b.hs    .Lcjt_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x25
    add     x3, x26, x25
    mov     x4, x24
    bl      SYM(mako_exec_eng_cache_one_tx)
    tbnz    x0, #63, .Lcjt_bnd
    mov     x24, x0
    add     x25, x25, #1
    b       .Lcjt_loop
.Lcjt_ok:
    add     x3, x26, x21
    str     x3, [x19, #ENGS_JOB_TX_USED]
    str     x24, [x19, #ENGS_JOB_TX_ARENA_USED]
    mov     x1, x22
    mov     x2, x26
    mov     x0, #MAKO_OK
    b       .Lcjt_epil
.Lcjt_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    mov     x1, #0
.Lcjt_epil:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    cbz     x1, .Lcjt_done
    str     x2, [x1]
.Lcjt_done:
    ret
FN_END mako_exec_eng_cache_job_txs

/* 9a. MakoEngineJob *mako_exec_eng_alloc_job_slot(MakoEngineServer *srv)
 *       -> job slot pointer in ENGS_JOBS[0..cap-1], or 0 if ENGS_JOB_CAP == 0. */
FN_BEGIN mako_exec_eng_alloc_job_slot
    ldr     x2, [x0, #ENGS_JOB_CAP]
    cbz     x2, .Lajs_zero
    mov     x9, #ENG_MAX_JOBS
    cmp     x2, x9
    csel    x2, x2, x9, lo
    ldr     x1, [x0, #ENGS_JOB_NEXT]
    cmp     x1, x2
    csel    x4, xzr, x1, hs                 /* slot_idx = (next < cap) ? next : 0 */
    add     x5, x4, #1
    cmp     x5, x2
    csel    x5, xzr, x5, hs
    ldr     x6, [x0, #ENGS_JOBS]
    str     x5, [x0, #ENGS_JOB_NEXT]
    mov     x7, #ENGJOB_SIZE
    mul     x0, x4, x7
    add     x0, x6, x0
    ret
.Lajs_zero:
    mov     x0, #0
    ret
FN_END mako_exec_eng_alloc_job_slot

/* 9b. i64 mako_exec_eng_cache_job(MakoEngineServer *srv, u64 pid, const Header *hdr,
 *                                 u64 block_val, const Slice *tx_slices, u64 tx_cnt)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Writes built payload into next ENGS_JOBS ring slot. */
FN_BEGIN mako_exec_eng_cache_job
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* off_out=[sp,#64] */
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* pid */
    mov     x21, x2                         /* hdr */
    mov     x22, x3                         /* block_val */
    mov     x23, x5                         /* tx_cnt */
    ldr     x6, [x19, #ENGS_JOB_CAP]
    cbz     x6, .Lcj_bnd
    mov     x1, x4                          /* tx_slices */
    mov     x2, x23
    add     x3, sp, #64
    bl      SYM(mako_exec_eng_cache_job_txs)
    cbnz    x0, .Lcj_ret
    mov     x0, x19
    bl      SYM(mako_exec_eng_alloc_job_slot)
    cbz     x0, .Lcj_bnd
    mov     x24, x0                         /* job ptr */
    add     x0, x24, #ENGJOB_HDR
    add     x1, x24, #ENGJOB_EXTRA
    mov     x2, x21
    bl      SYM(mako_exec_eng_copy_hdr_owned)
    add     x0, x24, #ENGJOB_BLOCK_HASH
    add     x1, x21, #HDR_HASH
    bl      SYM(mako_db_copy32)
    ldr     x1, [sp, #64]                   /* tx_off */
    str     x20, [x24, #ENGJOB_PAYLOAD_ID]
    str     x22, [x24, #ENGJOB_BLOCK_VALUE]
    str     x1, [x24, #ENGJOB_TX_OFF]
    str     x23, [x24, #ENGJOB_TX_COUNT]
    mov     x2, #1
    str     x2, [x24, #ENGJOB_VALID]
    mov     x0, #MAKO_OK
    b       .Lcj_ret
.Lcj_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lcj_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_cache_job

/* 10. i64 mako_exec_eng_route_method(const u8 *name, u64 len)
 *       -> ENG_MID_* (1..6) or MAKO_ERR_NOT_FOUND (-13). */
FN_BEGIN mako_exec_eng_route_method
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    cmp     x1, #27
    b.eq    .Lrm_caps
    cmp     x1, #26
    b.eq    .Lrm_fcu3
    cmp     x1, #19
    b.ne    .Lrm_nf
    ADR_PAGE(x1, SYM(mako_xeng_s_m_np3))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_m_np3))
    mov     x2, #19
    bl      SYM(mako_json_bytes_eq)
    cbnz    x0, .Lrm_hit_np3
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_m_np4))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_m_np4))
    mov     x2, #19
    bl      SYM(mako_json_bytes_eq)
    cbnz    x0, .Lrm_hit_np4
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_m_gp3))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_m_gp3))
    mov     x2, #19
    bl      SYM(mako_json_bytes_eq)
    cbnz    x0, .Lrm_hit_gp3
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_m_gp4))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_m_gp4))
    mov     x2, #19
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrm_nf
    mov     x0, #ENG_MID_GET_PAYLOAD_V4
    b       .Lrm_ret
.Lrm_caps:
    ADR_PAGE(x1, SYM(mako_xeng_s_m_caps))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_m_caps))
    mov     x2, #27
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrm_nf
    mov     x0, #ENG_MID_EXCHANGE_CAPS
    b       .Lrm_ret
.Lrm_fcu3:
    ADR_PAGE(x1, SYM(mako_xeng_s_m_fcu3))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_m_fcu3))
    mov     x2, #26
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrm_nf
    mov     x0, #ENG_MID_FCU_V3
    b       .Lrm_ret
.Lrm_hit_np3:
    mov     x0, #ENG_MID_NEW_PAYLOAD_V3
    b       .Lrm_ret
.Lrm_hit_np4:
    mov     x0, #ENG_MID_NEW_PAYLOAD_V4
    b       .Lrm_ret
.Lrm_hit_gp3:
    mov     x0, #ENG_MID_GET_PAYLOAD_V3
    b       .Lrm_ret
.Lrm_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrm_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_exec_eng_route_method

/* 11. i64 mako_exec_eng_exec_caps(const u8 *buf, u64 len, const MakoRpcReq *req,
 *                                 MakoJsonWriter *res_w)
 *       -> MAKO_OK, RPC_ERR_INVALID_PARAMS (-32602), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_exec_eng_exec_caps
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* eoff=[sp,#32], elen=[sp,#40], cur=[sp,#48] */
    mov     x19, x0
    mov     x20, x3                         /* res_w */
    ldr     x4, [x2, #RPC_REQ_FLAGS]
    tbz     x4, #1, .Lcaps_inv              /* RPC_FLAG_HAS_PARAMS */
    ldp     x5, x6, [x2, #RPC_REQ_PARAMS_OFF]
    mov     x3, x1                          /* buf_len */
    mov     x1, x5
    mov     x2, x6
    add     x4, sp, #32
    add     x5, sp, #40
    bl      SYM(mako_oprpc_extract_first_param)
    cbnz    x0, .Lcaps_inv
    mov     x0, x19
    ldr     x1, [sp, #32]
    ldr     x2, [sp, #40]
    add     x2, x1, x2
    add     x3, sp, #48
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lcaps_inv
    mov     x0, x20
    ADR_PAGE(x1, SYM(mako_xeng_s_caps_res))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_caps_res))
    mov     x2, #118
    bl      SYM(mako_json_w_raw)
    b       .Lcaps_ret
.Lcaps_inv:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lcaps_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_exec_caps

/* 12. i64 mako_exec_eng_build_and_cache(MakoEngineServer *srv, const Header *head_hdr,
 *                                       MakoPayloadAttrs *pa, u64 *pid_out)
 *       -> MAKO_OK or error. Clones DB, runs mako_payload_build (200ms/150ms), caches job. */
FN_BEGIN mako_exec_eng_build_and_cache
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #896                    /* [sp,#0..719]=hdr, [sp,#720..879]=pout, #880=pid */
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* head_hdr */
    mov     x21, x2                         /* pa */
    mov     x22, x3                         /* pid_out */
    ldr     x0, [x19, #ENGS_WORK_DB]
    ldr     x1, [x19, #ENGS_DB]
    bl      SYM(mako_exec_eng_clone_db)
    cbnz    x0, .Lbac_ret
    ldr     x1, [x19, #ENGS_NOW_NS]
    str     x1, [x21, #PATTR_SLOT_START_NS]
    ldr     x1, [x19, #ENGS_UPG_ID]
    str     x1, [x21, #PATTR_UPG_ID]
    ldr     x1, [x19, #ENGS_L1_FEE_PARAMS]
    str     x1, [x21, #PATTR_L1_FEE_PARAMS]
    ldr     x1, [x19, #ENGS_CHAIN_ID]
    str     x1, [x21, #PATTR_CHAIN_ID]
    ldr     x1, [x21, #PATTR_GAS_LIMIT]
    cbnz    x1, .Lbac_gl_ok
    ldr     x1, [x20, #HDR_GAS_LIMIT]
    str     x1, [x21, #PATTR_GAS_LIMIT]
.Lbac_gl_ok:
    ldr     x1, [x19, #ENGS_FLAGS]
    lsr     x1, x1, #1                      /* map ENG_F_{4788,2935,JOV} -> PATTR_F_* */
    and     x1, x1, #7
    str     x1, [x21, #PATTR_FLAGS]
    ldr     x1, [x19, #ENGS_EVM_ARENA]
    str     x1, [x21, #PATTR_EVM_ARENA]
    add     x0, sp, #720
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, sp                          /* out_hdr */
    str     x0, [sp, #(720 + POUT_HEADER)]
    ldp     x1, x2, [x19, #ENGS_WORK_TX_SLICES]
    str     x1, [sp, #(720 + POUT_TX_SLICES)]
    str     x2, [sp, #(720 + POUT_TX_CAP)]
    ldr     x1, [x19, #ENGS_RCPT_SLICES]
    ldp     x2, x3, [x19, #ENGS_RCPT_ARENA]
    str     x1, [sp, #(720 + POUT_RCPT_SLICES)]
    str     x2, [sp, #(720 + POUT_RCPT_ARENA)]
    str     x3, [sp, #(720 + POUT_RCPT_ARENA_CAP)]
    str     xzr, [x19, #ENGS_LAST_TX_CNT]   /* payload build reuses scratch tx/rcpt tables */
    ldr     x0, [x19, #ENGS_WORK_DB]
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x19, #ENGS_TXPOOL]
    add     x4, sp, #720
    ldr     x5, [x19, #ENGS_PSCR]
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lbac_ret
    mov     x0, sp
    ldr     x1, [x19, #ENGS_PSCR]
    ldr     x2, [x19, #ENGS_FLAGS]
    bl      SYM(mako_exec_eng_rehash_v4)
    cbnz    x0, .Lbac_ret
    add     x0, x20, #HDR_HASH
    mov     x1, x21
    bl      SYM(mako_exec_eng_derive_pid)
    str     x0, [sp, #880]                  /* pid */
    mov     x1, x0
    mov     x0, x19
    mov     x2, sp                          /* built hdr */
    ldr     x3, [sp, #(720 + POUT_TOTAL_PRIO_FEES)]
    ldr     x4, [x19, #ENGS_WORK_TX_SLICES]
    ldr     x5, [sp, #(720 + POUT_TX_COUNT)]
    bl      SYM(mako_exec_eng_cache_job)
    cbnz    x0, .Lbac_ret
    ldr     x1, [sp, #880]
    str     x1, [x22]
    mov     x0, #MAKO_OK
.Lbac_ret:
    add     sp, sp, #896
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_build_and_cache

/* 12b. i64 mako_exec_eng_rehash_v4(Header *hdr, const MakoPayloadScratch *scr, u64 flags)
 *        -> MAKO_OK or err. If ENG_F_ISTHMUS_V4 set, enables requestsHash & re-hashes hdr. */
FN_BEGIN mako_exec_eng_rehash_v4
    tbz     x2, #4, .Lrv4_ok                /* ENG_F_ISTHMUS_V4 */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* hdr */
    mov     x20, x1                         /* scr */
    ldr     x3, [x19, #HDR_FLAGS]
    orr     x3, x3, #HDR_FLAG_REQUESTS_HASH
    str     x3, [x19, #HDR_FLAGS]
    add     x0, x19, #HDR_REQUESTS_HASH
    bl      SYM(mako_empty_requests_hash)
    ldp     x0, x1, [x20, #PSCR_HDR_RLP_BUF]
    mov     x2, x19
    ldp     x3, x4, [x20, #PSCR_RLP_TMP_BUF]
    bl      SYM(mako_header_encode)
    tbnz    x0, #63, .Lrv4_ret
    mov     x2, x0                          /* rlp_len */
    add     x0, x19, #HDR_HASH
    ldr     x1, [x20, #PSCR_HDR_RLP_BUF]
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lrv4_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lrv4_ok:
    mov     x0, #MAKO_OK
    ret
FN_END mako_exec_eng_rehash_v4

/* 13. i64 mako_exec_eng_validate_fcu_hashes(MakoEngineServer *srv, const ForkchoiceState *fcu,
 *                                           u64 *head_idx_out)
 *       -> 1 (head known & valid, hashes updated), 0 (head unknown -> SYNCING),
 *          or ENG_ERR_INVALID_FCU_STATE (-38002). */
FN_BEGIN mako_exec_eng_validate_fcu_hashes
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* fcu */
    mov     x21, x2                         /* head_idx_out */
    add     x0, x20, #FCU_HEAD_HASH
    bl      SYM(mako_b256_is_zero)
    cbnz    x0, .Lvfh_inv
    mov     x0, x19
    add     x1, x20, #FCU_HEAD_HASH
    bl      SYM(mako_exec_eng_find_block)
    tbnz    x0, #63, .Lvfh_sync
    mov     x22, x0                         /* head_idx */
    ldr     x2, [x19, #ENGS_BLOCKS]
    mov     x3, #ENGBLK_SIZE
    mul     x4, x22, x3
    add     x4, x2, x4
    ldr     x23, [x4, #(ENGBLK_HDR + HDR_NUMBER)]  /* head_num */
    mov     x24, x23                        /* safe_num default = head_num */
    add     x0, x20, #FCU_SAFE_HASH
    bl      SYM(mako_b256_is_zero)
    cbnz    x0, .Lvfh_fin
    mov     x0, x19
    add     x1, x20, #FCU_SAFE_HASH
    bl      SYM(mako_exec_eng_find_block)
    tbnz    x0, #63, .Lvfh_inv
    ldr     x2, [x19, #ENGS_BLOCKS]
    mov     x3, #ENGBLK_SIZE
    mul     x4, x0, x3
    add     x4, x2, x4
    ldr     x24, [x4, #(ENGBLK_HDR + HDR_NUMBER)]
    cmp     x24, x23
    b.hi    .Lvfh_inv
.Lvfh_fin:
    add     x0, x20, #FCU_FINALIZED_HASH
    bl      SYM(mako_b256_is_zero)
    cbnz    x0, .Lvfh_commit
    mov     x0, x19
    add     x1, x20, #FCU_FINALIZED_HASH
    bl      SYM(mako_exec_eng_find_block)
    tbnz    x0, #63, .Lvfh_inv
    ldr     x2, [x19, #ENGS_BLOCKS]
    mov     x3, #ENGBLK_SIZE
    mul     x4, x0, x3
    add     x4, x2, x4
    ldr     x5, [x4, #(ENGBLK_HDR + HDR_NUMBER)]
    cmp     x5, x24
    b.hi    .Lvfh_inv
.Lvfh_commit:
    str     x22, [x19, #ENGS_HEAD_IDX]
    str     x22, [x21]
    add     x0, x19, #ENGS_HEAD_HASH
    add     x1, x20, #FCU_HEAD_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGS_SAFE_HASH
    add     x1, x20, #FCU_SAFE_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGS_FIN_HASH
    add     x1, x20, #FCU_FINALIZED_HASH
    bl      SYM(mako_db_copy32)
    mov     x0, #1
    b       .Lvfh_ret
.Lvfh_sync:
    mov     x0, #0
    b       .Lvfh_ret
.Lvfh_inv:
    movz    x0, #38002
    neg     x0, x0
.Lvfh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_validate_fcu_hashes

/* 14. i64 mako_exec_eng_extract_params(const u8 *buf, u64 poff, u64 plen, u64 buf_len,
 *                                      u64 expected_n, Slice *out_params)
 *       -> MAKO_OK or RPC_ERR_INVALID_PARAMS (-32602).
 * Extracts exact `expected_n` (1..4) JSON array elements into out_params[i] = {off, len}. */
FN_BEGIN mako_exec_eng_extract_params
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* cur=[sp,#64], tmp0=[sp,#72], tmp1=[sp,#80] */
    adds    x6, x1, x2
    b.cs    .Lep_inv
    cmp     x6, x3
    b.hi    .Lep_inv
    mov     x19, x0                         /* buf */
    mov     x20, x6                         /* end */
    mov     x21, x4                         /* expected_n */
    mov     x22, x5                         /* out_params */
    mov     x23, #0                         /* i */
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lep_inv
.Lep_loop:
    cmp     x23, x21
    b.hs    .Lep_tail
    lsl     x7, x23, #4
    add     x24, x22, x7
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, x24, #0
    add     x4, x24, #8
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Lep_inv
    add     x23, x23, #1
    b       .Lep_loop
.Lep_tail:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cbz     x0, .Lep_ok
.Lep_inv:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    b       .Lep_ret
.Lep_ok:
    mov     x0, #MAKO_OK
.Lep_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_exec_eng_extract_params

/* 15a. i64 mako_exec_eng_fcu_build_attrs(MakoEngineServer *srv, const u8 *buf, u64 len,
 *                                        u64 attrs_off, u64 head_idx,
 *                                        const u8 head_hash[32], MakoJsonWriter *res_w)
 *        -> MAKO_OK or ENG_ERR_INVALID_PAYLOAD_ATTRS (-38003). */
FN_BEGIN mako_exec_eng_fcu_build_attrs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#0..255]=pa(256), [sp,#256]=pid */
    sub     sp, sp, #272
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* buf */
    mov     x21, x2                         /* len */
    mov     x22, x3                         /* attrs_off */
    mov     x23, x4                         /* head_idx */
    mov     x24, x5                         /* head_hash */
    mov     x25, x6                         /* res_w */
    stp     xzr, xzr, [x19, #ENGS_WORK_EXTRA]
    stp     xzr, xzr, [x19, #(ENGS_WORK_EXTRA + 16)]
    mov     x0, x20
    mov     x1, x22
    mov     x2, x21
    mov     x3, sp
    bl      SYM(mako_exec_eng_parse_attrs_core)
    cbnz    x0, .Lfba_bad
    mov     x0, x20
    mov     x1, x22
    mov     x2, x21
    mov     x3, sp
    mov     x4, x19
    bl      SYM(mako_exec_eng_parse_attrs_op)
    cbnz    x0, .Lfba_bad
    ldr     x2, [x19, #ENGS_BLOCKS]
    mov     x3, #ENGBLK_SIZE
    mul     x1, x23, x3
    add     x23, x2, x1                     /* head_blk */
    ldr     x4, [sp, #PATTR_TIMESTAMP]
    ldr     x5, [x23, #(ENGBLK_HDR + HDR_TIMESTAMP)]
    cmp     x4, x5
    b.ls    .Lfba_bad
    mov     x0, x19
    add     x1, x23, #ENGBLK_HDR
    mov     x2, sp
    add     x3, sp, #256
    bl      SYM(mako_exec_eng_build_and_cache)
    cbnz    x0, .Lfba_bad
    mov     x0, x25
    mov     x1, #MAKO_ENG_STATUS_VALID
    mov     x2, x24
    mov     x3, #0
    mov     x4, #0
    mov     x5, #1
    ldr     x6, [sp, #256]
    bl      SYM(mako_exec_eng_write_fcu_result)
    b       .Lfba_ret
.Lfba_bad:
    movz    x0, #38003
    neg     x0, x0
.Lfba_ret:
    add     sp, sp, #272
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_fcu_build_attrs

/* 15b. i64 mako_exec_eng_exec_fcu_v3(MakoEngineServer *srv, const u8 *buf, u64 len,
 *                                    const MakoRpcReq *req, MakoJsonWriter *res_w)
 *        -> MAKO_OK or negative RPC / Engine error code. */
FN_BEGIN mako_exec_eng_exec_fcu_v3
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0..31]=params[2], [sp,#32..127]=fcu(96), [sp,#128]=head_idx */
    sub     sp, sp, #144
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* buf */
    mov     x21, x2                         /* len */
    mov     x22, x4                         /* res_w */
    ldr     x5, [x3, #RPC_REQ_FLAGS]
    tbz     x5, #1, .Lfcu_bad_p
    ldp     x1, x2, [x3, #RPC_REQ_PARAMS_OFF]
    mov     x0, x20
    mov     x3, x21
    mov     x4, #2
    mov     x5, sp
    bl      SYM(mako_exec_eng_extract_params)
    cbnz    x0, .Lfcu_ret
    mov     x0, x20
    ldr     x1, [sp, #0]
    mov     x2, x21
    add     x3, sp, #32
    bl      SYM(mako_exec_eng_parse_fcu_state)
    cbnz    x0, .Lfcu_bad_p
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #128
    bl      SYM(mako_exec_eng_validate_fcu_hashes)
    tbnz    x0, #63, .Lfcu_ret              /* -38002 */
    cbz     x0, .Lfcu_syncing
    ldp     x1, x2, [sp, #16]               /* param[1]: attrs or null */
    add     x0, x20, x1
    mov     x1, x2
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lfcu_no_attrs
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [sp, #16]
    ldr     x4, [sp, #128]
    add     x5, sp, #(32 + FCU_HEAD_HASH)
    mov     x6, x22
    bl      SYM(mako_exec_eng_fcu_build_attrs)
    b       .Lfcu_ret
.Lfcu_no_attrs:
    mov     x0, x22
    mov     x1, #MAKO_ENG_STATUS_VALID
    add     x2, sp, #(32 + FCU_HEAD_HASH)
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_exec_eng_write_fcu_result)
    b       .Lfcu_ret
.Lfcu_syncing:
    mov     x0, x22
    mov     x1, #MAKO_ENG_STATUS_SYNCING
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_exec_eng_write_fcu_result)
    b       .Lfcu_ret
.Lfcu_bad_p:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lfcu_ret:
    add     sp, sp, #144
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_exec_fcu_v3

/* 16. i64 mako_exec_eng_exec_get_payload(MakoEngineServer *srv, u64 ver, const u8 *buf,
 *                                        u64 len, const MakoRpcReq *req,
 *                                        MakoJsonWriter *res_w)
 *       -> MAKO_OK, RPC_ERR_INVALID_PARAMS, ENG_ERR_UNKNOWN_PAYLOAD (-38001), or BOUNDS. */
FN_BEGIN mako_exec_eng_exec_get_payload
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* param0=[sp,#48..63], pid=[sp,#64] */
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* buf */
    mov     x22, x5                         /* res_w */
    ldr     x6, [x4, #RPC_REQ_FLAGS]
    tbz     x6, #1, .Lgp_inv
    ldp     x1, x2, [x4, #RPC_REQ_PARAMS_OFF]
    mov     x0, x21
    mov     x4, #1
    add     x5, sp, #48
    bl      SYM(mako_exec_eng_extract_params)
    cbnz    x0, .Lgp_ret
    ldp     x1, x2, [sp, #48]
    add     x0, x21, x1
    mov     x1, x2
    add     x2, sp, #64
    bl      SYM(mako_eng_parse_b64_quoted)
    cbnz    x0, .Lgp_inv
    mov     x0, x19
    ldr     x1, [sp, #64]
    bl      SYM(mako_exec_eng_find_job)
    tbnz    x0, #63, .Lgp_unk
    ldr     x1, [x19, #ENGS_JOBS]
    mov     x3, #ENGJOB_SIZE
    mul     x2, x0, x3
    add     x2, x1, x2
    mov     x0, x22
    mov     x1, x20
    ldr     x3, [x19, #ENGS_JOB_TX_SLICES]
    bl      SYM(mako_exec_eng_write_get_payload)
    b       .Lgp_ret
.Lgp_unk:
    movz    x0, #38001
    neg     x0, x0
    b       .Lgp_ret
.Lgp_inv:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lgp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_exec_get_payload

/* 17. i64 mako_exec_eng_run_new_payload(MakoEngineServer *srv, const Header *parent_hdr,
 *                                       const Header *hdr, u64 tx_cnt, u64 *blk_status_out)
 *       -> MAKO_OK (valid & committed), 1 (invalid block -> DB untouched), or <0 error. */
FN_BEGIN mako_exec_eng_run_new_payload
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#0..63]=bcfg(64), [sp,#64..591]=bout(528) */
    sub     sp, sp, #592
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* parent_hdr */
    mov     x21, x2                         /* hdr */
    mov     x22, x3                         /* tx_cnt */
    mov     x23, x4                         /* blk_status_out */
    ldr     x0, [x19, #ENGS_WORK_DB]
    ldr     x1, [x19, #ENGS_DB]
    bl      SYM(mako_exec_eng_clone_db)
    cbnz    x0, .Lrnp_ret
    mov     x0, sp
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x1, [x19, #ENGS_UPG_ID]
    ldr     x2, [x19, #ENGS_CHAIN_ID]
    str     x1, [sp, #BCFG_UPG_ID]
    str     x2, [sp, #BCFG_CHAIN_ID]
    ldr     x1, [x19, #ENGS_FLAGS]
    lsr     x1, x1, #1
    and     x1, x1, #7
    orr     x1, x1, #(BLK_F_CHECK_HASH | BLK_F_RECOVER_SENDER)
    str     x1, [sp, #BCFG_FLAGS]
    ldr     x1, [x19, #ENGS_L1_FEE_PARAMS]
    str     x1, [sp, #BCFG_L1_FEE_PARAMS]
    ldr     x1, [x19, #ENGS_EVM_ARENA]
    str     x1, [sp, #BCFG_EVM_ARENA]
    add     x0, sp, #64
    mov     x1, #BOUT_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x1, [x19, #ENGS_RCPT_SLICES]
    ldp     x2, x3, [x19, #ENGS_RCPT_ARENA]
    ldr     x4, [x19, #ENGS_WORK_TX_CAP]
    str     x1, [sp, #(64 + BOUT_RCPT_SLICES)]
    stp     x2, x3, [sp, #(64 + BOUT_RCPT_ARENA)]
    str     x4, [sp, #(64 + BOUT_TX_CAP)]
    mov     x0, x21
    ldr     x1, [x19, #ENGS_WORK_TX_SLICES]
    mov     x2, x22
    ldr     x3, [x19, #ENGS_PSCR]
    bl      SYM(mako_exec_eng_fill_txs_root)
    cbnz    x0, .Lrnp_ret
    str     xzr, [x19, #ENGS_LAST_TX_CNT]   /* invalidate previous tx count until commit */
    ldr     x0, [x19, #ENGS_WORK_DB]
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x19, #ENGS_WORK_TX_SLICES]
    mov     x4, x22
    mov     x5, sp
    add     x6, sp, #64
    ldr     x7, [x19, #ENGS_PSCR]
    bl      SYM(mako_block_execute)
    ldr     x1, [sp, #(64 + BOUT_ERR_CODE)]
    str     x1, [x23]
    cbnz    x0, .Lrnp_invalid
    cbnz    x1, .Lrnp_invalid
    ldr     x0, [x19, #ENGS_DB]
    ldr     x1, [x19, #ENGS_WORK_DB]
    bl      SYM(mako_exec_eng_clone_db)
    cbnz    x0, .Lrnp_ret
    mov     x0, x19
    mov     x1, x21
    add     x2, x21, #HDR_HASH
    bl      SYM(mako_exec_eng_store_block)
    tbnz    x0, #63, .Lrnp_ret
    str     x22, [x19, #ENGS_LAST_TX_CNT]   /* publish tx count for Engine->RPC sync */
    mov     x0, #MAKO_OK
    b       .Lrnp_ret
.Lrnp_invalid:
    mov     x0, #1
.Lrnp_ret:
    add     sp, sp, #592
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_run_new_payload

/* 17b. i64 mako_exec_eng_fill_txs_root(Header *hdr, const Slice *txs, u64 tx_cnt,
 *                                      const MakoPayloadScratch *scr) -> MAKO_OK or err. */
FN_BEGIN mako_exec_eng_fill_txs_root
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #HDR_TXS_ROOT
    ldr     x3, [x3, #PSCR_TRIE_BLD]
    bl      SYM(mako_payload_ordered_trie_root)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_exec_eng_fill_txs_root

/* 18a. i64 mako_exec_eng_parse_new_payload(MakoEngineServer *srv, u64 ver, const u8 *buf,
 *                                          u64 len, const Slice *params, Header *hdr,
 *                                          u64 *tx_cnt_out)
 *        -> MAKO_OK, RPC_ERR_INVALID_PARAMS (-32602), or ENG_ERR_TOO_LARGE_REQUEST (-38004). */
FN_BEGIN mako_exec_eng_parse_new_payload
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* voff=[sp,#80], vlen=[sp,#88] */
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* buf */
    mov     x22, x3                         /* len */
    mov     x23, x4                         /* params */
    mov     x24, x5                         /* hdr */
    mov     x25, x6                         /* tx_cnt_out */
    mov     x0, x21
    ldr     x1, [x23, #16]                  /* param[1]: expectedBlobVersionedHashes == [] */
    mov     x2, x22
    bl      SYM(mako_exec_eng_check_empty_arr)
    cbnz    x0, .Lpnp_inv
    cmp     x20, #MAKO_ENG_API_V4
    b.ne    .Lpnp_hdr
    mov     x0, x21
    ldr     x1, [x23, #48]                  /* param[3]: executionRequests == [] */
    mov     x2, x22
    bl      SYM(mako_exec_eng_check_empty_arr)
    cbnz    x0, .Lpnp_inv
.Lpnp_hdr:
    mov     x0, x21
    ldr     x1, [x23, #0]
    mov     x2, x22
    mov     x3, x24
    bl      SYM(mako_exec_eng_parse_payload_hdr1)
    cbnz    x0, .Lpnp_inv
    mov     x0, x21
    ldr     x1, [x23, #0]
    mov     x2, x22
    mov     x3, x24
    add     x4, x19, #ENGS_WORK_EXTRA
    bl      SYM(mako_exec_eng_parse_payload_hdr2)
    cbnz    x0, .Lpnp_inv
    mov     x0, x21
    ldr     x1, [x23, #0]
    mov     x2, x22
    mov     x3, x24
    mov     x4, x20
    bl      SYM(mako_exec_eng_parse_payload_ext)
    cbnz    x0, .Lpnp_inv
    ldp     x1, x2, [x23, #32]              /* param[2]: parentBeaconBlockRoot */
    add     x0, x21, x1
    mov     x1, x2
    add     x2, x24, #HDR_BEACON_ROOT
    bl      SYM(mako_eng_parse_b256_quoted)
    cbnz    x0, .Lpnp_inv
    mov     x0, x21
    ldr     x1, [x23, #0]
    mov     x2, x22
    ADR_PAGE(x3, SYM(mako_xeng_s_k_txs))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_txs))
    mov     x4, #12
    add     x5, sp, #80
    add     x6, sp, #88
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpnp_inv
    mov     x0, x21
    ldr     x1, [sp, #80]
    mov     x2, x22
    ldp     x3, x4, [x19, #ENGS_WORK_TX_SLICES]
    ldp     x5, x6, [x19, #ENGS_WORK_TX_ARENA]
    mov     x7, x25
    bl      SYM(mako_exec_eng_parse_tx_array)
    cmn     x0, #4                          /* MAKO_ERR_BOUNDS -> -38004 */
    b.eq    .Lpnp_big
    cbz     x0, .Lpnp_ret
.Lpnp_inv:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    b       .Lpnp_ret
.Lpnp_big:
    movz    x0, #38004
    neg     x0, x0
.Lpnp_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_exec_eng_parse_new_payload

/* 18b. i64 mako_exec_eng_write_np_status(MakoJsonWriter *res_w, i64 run_rc, u64 blk_st,
 *                                        const Header *hdr) -> MAKO_OK or BOUNDS. */
FN_BEGIN mako_exec_eng_write_np_status
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbnz    x1, .Lwns_bad
    mov     x1, #MAKO_ENG_STATUS_VALID
    add     x2, x3, #HDR_HASH
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_exec_eng_write_payload_status)
    b       .Lwns_ret
.Lwns_bad:
    cmp     x2, #BLK_ERR_BLOCK_HASH
    b.eq    .Lwns_hash
    mov     x1, #MAKO_ENG_STATUS_INVALID
    add     x2, x3, #HDR_PARENT_HASH
    ADR_PAGE(x3, SYM(mako_xeng_s_ve_exec))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_ve_exec))
    mov     x4, #22
    bl      SYM(mako_exec_eng_write_payload_status)
    b       .Lwns_ret
.Lwns_hash:
    mov     x1, #MAKO_ENG_STATUS_INVALID
    mov     x2, #0
    ADR_PAGE(x3, SYM(mako_xeng_s_ve_hash))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_ve_hash))
    mov     x4, #19
    bl      SYM(mako_exec_eng_write_payload_status)
.Lwns_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_exec_eng_write_np_status

/* 18c. i64 mako_exec_eng_exec_new_payload(MakoEngineServer *srv, u64 ver, const u8 *buf,
 *                                         u64 len, const MakoRpcReq *req,
 *                                         MakoJsonWriter *res_w)
 *        -> MAKO_OK or negative RPC / Engine error code. */
FN_BEGIN mako_exec_eng_exec_new_payload
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#0..63]=params[4], [sp,#64..783]=hdr(720), [sp,#784]=tx_cnt, [sp,#792]=blk_st */
    sub     sp, sp, #800
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* ver (3 or 4) */
    mov     x21, x2                         /* buf */
    mov     x22, x3                         /* len */
    mov     x23, x5                         /* res_w */
    ldr     x6, [x4, #RPC_REQ_FLAGS]
    tbz     x6, #1, .Lnp_inv
    ldp     x1, x2, [x4, #RPC_REQ_PARAMS_OFF]
    mov     x0, x21
    mov     x3, x22
    mov     x4, x20                         /* V3 takes 3 params, V4 takes 4 params */
    mov     x5, sp
    bl      SYM(mako_exec_eng_extract_params)
    cbnz    x0, .Lnp_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, sp
    add     x5, sp, #64
    add     x6, sp, #784
    bl      SYM(mako_exec_eng_parse_new_payload)
    cbnz    x0, .Lnp_ret
    mov     x0, x19
    add     x1, sp, #(64 + HDR_PARENT_HASH)
    bl      SYM(mako_exec_eng_find_block)
    tbnz    x0, #63, .Lnp_syncing
    ldr     x2, [x19, #ENGS_BLOCKS]
    mov     x3, #ENGBLK_SIZE
    mul     x1, x0, x3
    add     x1, x2, x1                      /* parent_blk */
    mov     x0, x19
    add     x1, x1, #ENGBLK_HDR
    add     x2, sp, #64
    ldr     x3, [sp, #784]
    add     x4, sp, #792
    bl      SYM(mako_exec_eng_run_new_payload)
    tbnz    x0, #63, .Lnp_ret
    mov     x1, x0
    mov     x0, x23
    ldr     x2, [sp, #792]
    add     x3, sp, #64
    bl      SYM(mako_exec_eng_write_np_status)
    b       .Lnp_ret
.Lnp_syncing:
    mov     x0, x23
    mov     x1, #MAKO_ENG_STATUS_SYNCING
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_exec_eng_write_payload_status)
    b       .Lnp_ret
.Lnp_inv:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lnp_ret:
    add     sp, sp, #800
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_exec_new_payload

/* 19. i64 mako_exec_eng_dispatch(MakoEngineServer *srv, u64 mid, const u8 *buf, u64 len,
 *                                const MakoRpcReq *req, MakoJsonWriter *res_w)
 *       -> MAKO_OK or negative RPC / Engine error code. */
FN_BEGIN mako_exec_eng_dispatch
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #ENG_MID_EXCHANGE_CAPS
    b.eq    .Led_caps
    cmp     x1, #ENG_MID_FCU_V3
    b.eq    .Led_fcu3
    cmp     x1, #ENG_MID_NEW_PAYLOAD_V3
    b.eq    .Led_np3
    cmp     x1, #ENG_MID_NEW_PAYLOAD_V4
    b.eq    .Led_np4
    cmp     x1, #ENG_MID_GET_PAYLOAD_V3
    b.eq    .Led_gp3
    cmp     x1, #ENG_MID_GET_PAYLOAD_V4
    b.eq    .Led_gp4
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Led_ret
.Led_caps:
    mov     x0, x2
    mov     x1, x3
    mov     x2, x4
    mov     x3, x5
    bl      SYM(mako_exec_eng_exec_caps)
    b       .Led_ret
.Led_fcu3:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_exec_eng_exec_fcu_v3)
    b       .Led_ret
.Led_np3:
    mov     x1, #MAKO_ENG_API_V3
    bl      SYM(mako_exec_eng_exec_new_payload)
    b       .Led_ret
.Led_np4:
    mov     x1, #MAKO_ENG_API_V4
    bl      SYM(mako_exec_eng_exec_new_payload)
    b       .Led_ret
.Led_gp3:
    mov     x1, #MAKO_ENG_API_V3
    bl      SYM(mako_exec_eng_exec_get_payload)
    b       .Led_ret
.Led_gp4:
    mov     x1, #MAKO_ENG_API_V4
    bl      SYM(mako_exec_eng_exec_get_payload)
.Led_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_exec_eng_dispatch

/* 20. i64 mako_exec_eng_handle_rpc(MakoEngineServer *srv, const u8 *body, u64 body_len,
 *                                  u8 *resp_buf, u64 resp_cap, u8 *tmp_buf, u64 tmp_cap)
 *       -> JSON response bytes written (>= 0) or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_exec_eng_handle_rpc
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..63]=MakoRpcReq, [sp,#64..87]=out_w(24), [sp,#88..111]=res_w(24) */
    sub     sp, sp, #112
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* body */
    mov     x21, x2                         /* body_len */
    mov     x22, x5                         /* tmp_buf */
    mov     x23, x6                         /* tmp_cap */
    add     x0, sp, #64
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #88
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    mov     x3, sp
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lhr_err_noid
    ldp     x24, x25, [sp, #RPC_REQ_ID_OFF]
    ldr     x1, [sp, #RPC_REQ_FLAGS]
    tst     x1, #RPC_FLAG_HAS_ID
    csel    x25, x25, xzr, ne
    add     x24, x20, x24
    csel    x24, x24, xzr, ne
    ldp     x1, x2, [sp, #RPC_REQ_METHOD_OFF]
    add     x0, x20, x1
    mov     x1, x2
    bl      SYM(mako_exec_eng_route_method)
    tbnz    x0, #63, .Lhr_m_nf
    mov     x1, x0                          /* mid */
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, sp
    add     x5, sp, #88
    bl      SYM(mako_exec_eng_dispatch)
    cbnz    x0, .Lhr_err_id
    add     x0, sp, #64
    mov     x1, x24
    mov     x2, x25
    mov     x3, x22
    ldr     x4, [sp, #(88 + JSON_W_LEN)]
    bl      SYM(mako_rpc_write_result)
    b       .Lhr_fin
.Lhr_m_nf:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
.Lhr_err_id:
    mov     x3, x0
    add     x0, sp, #64
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_exec_eng_write_rpc_err)
    b       .Lhr_fin
.Lhr_err_noid:
    mov     x3, x0
    add     x0, sp, #64
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_exec_eng_write_rpc_err)
.Lhr_fin:
    cbnz    x0, .Lhr_ret
    ldr     x0, [sp, #(64 + JSON_W_LEN)]
.Lhr_ret:
    add     sp, sp, #112
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_handle_rpc

/* 21a. i64 mako_exec_eng_check_jwt(const MakoEngineServer *srv, const u8 *raw_req,
 *                                  const MakoHttpReq *hreq, u64 now_secs)
 *        -> MAKO_OK or MAKO_ERR_INVALID. Checks HS256 JWT ±60s when ENG_F_REQUIRE_JWT set. */
FN_BEGIN mako_exec_eng_check_jwt
    ldr     x4, [x0, #ENGS_FLAGS]
    tbz     x4, #0, .Lcj_ok
    ldr     x5, [x2, #HTTP_REQ_FLAGS]
    tbz     x5, #1, .Lcj_fail               /* HTTP_FLAG_HAS_BEARER */
    ldp     x6, x7, [x2, #HTTP_REQ_AUTH_OFF]
    cbz     x7, .Lcj_fail
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    /* iat_out=[sp,#16] */
    ldr     x2, [x0, #ENGS_JWT_SECRET]
    add     x0, x1, x6
    mov     x1, x7
    add     x4, sp, #16
    bl      SYM(mako_jwt_verify_hs256)
    ldp     x29, x30, [sp], #32
    cbnz    x0, .Lcj_fail
.Lcj_ok:
    mov     x0, #MAKO_OK
    ret
.Lcj_fail:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_eng_check_jwt

/* 21b. i64 mako_exec_eng_handle_http(MakoEngineServer *srv, const u8 *raw_req, u64 req_len,
 *                                    u64 now_secs, u8 *http_out, u64 http_cap,
 *                                    u8 *tmp_buf, u64 tmp_cap)
 *        -> HTTP response bytes written (>= 0), MAKO_ERR_NOT_FOUND (incomplete), or BOUNDS. */
FN_BEGIN mako_exec_eng_handle_http
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..79]=MakoHttpReq */
    sub     sp, sp, #80
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* raw_req */
    mov     x21, x3                         /* now_secs */
    mov     x22, x4                         /* http_out */
    mov     x23, x5                         /* http_cap */
    mov     x24, x6                         /* tmp_buf */
    mov     x25, x7                         /* tmp_cap */
    mov     x0, x20
    mov     x1, x2
    mov     x2, sp
    bl      SYM(mako_http_parse_request)
    cmn     x0, #13
    b.eq    .Lhh_ret                        /* incomplete HTTP request */
    cbnz    x0, .Lhh_400
    ldr     x1, [sp, #HTTP_REQ_METHOD]
    cmp     x1, #HTTP_METHOD_POST
    b.ne    .Lhh_405
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    mov     x3, x21
    bl      SYM(mako_exec_eng_check_jwt)
    cbnz    x0, .Lhh_401
    lsr     x26, x25, #1                    /* split tmp_buf into json_resp | rpc_tmp */
    mov     x0, x19
    ldp     x1, x2, [sp, #HTTP_REQ_BODY_OFF]
    add     x1, x20, x1
    mov     x3, x24
    mov     x4, x26
    add     x5, x24, x26
    sub     x6, x25, x26
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lhh_ret
    mov     x4, x0                          /* json_len */
    mov     x0, x22
    mov     x1, x23
    mov     x2, #200
    mov     x3, x24
    bl      SYM(mako_http_write_response)
    b       .Lhh_ret
.Lhh_400:
    mov     x0, x22
    mov     x1, x23
    mov     x2, #400
    ADR_PAGE(x3, SYM(mako_xeng_s_http_bad))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_http_bad))
    mov     x4, #23
    bl      SYM(mako_http_write_response)
    b       .Lhh_ret
.Lhh_401:
    mov     x0, x22
    mov     x1, x23
    mov     x2, #401
    ADR_PAGE(x3, SYM(mako_xeng_s_http_unauth))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_http_unauth))
    mov     x4, #24
    bl      SYM(mako_http_write_response)
    b       .Lhh_ret
.Lhh_405:
    mov     x0, x22
    mov     x1, x23
    mov     x2, #405
    ADR_PAGE(x3, SYM(mako_xeng_s_http_mna))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_http_mna))
    mov     x4, #30
    bl      SYM(mako_http_write_response)
.Lhh_ret:
    add     sp, sp, #80
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_handle_http

/* 22. void mako_exec_eng_bind_evm_arena(MakoEngineServer *srv, const MakoBlockEvmArena *ar)
 *     Binds an optional MakoBlockEvmArena for full EVM bytecode execution in FCU & newPayload. */
FN_BEGIN mako_exec_eng_bind_evm_arena
    str     x1, [x0, #ENGS_EVM_ARENA]
    ret
FN_END mako_exec_eng_bind_evm_arena
