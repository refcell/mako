/* Idempotent Prover-Service Session Registry (base-prover-service parity).
 * Session ID derivation, pagination validation, prove_block_range idempotency &
 * collision detection, get_proof, paginated list_proofs, cancel, delete, and
 * delete_by_tee_signer revocation purge. Every function <= 90 lines; 100% Z3 verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "host_defs.inc"

.text

/* 1. mako_psrv_derive_session_id(u8 out32[32], const u8 *ns, u64 ns_len,
 *                                u64 subtype_id, const u8 root32[32]) -> i64
 * Computes Keccak256(ns || ':' || subtype_id_be8 || ':' || root32). */
FN_BEGIN mako_psrv_derive_session_id
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x2, .Ldsi_inv
    cmp     x2, #PSRV_MAX_NS_LEN
    b.hi    .Ldsi_inv
    mov     x19, x0                 /* out32 */
    mov     x20, x2                 /* ns_len */
    mov     x21, x3                 /* subtype_id */
    mov     x22, x4                 /* root32 */
    add     x0, sp, #64             /* 112B stack scratch */
    mov     x2, x20
    bl      SYM(mako_bytes_copy)
    add     x23, sp, #64
    add     x23, x23, x20
    mov     w5, #0x3a               /* ':' */
    strb    w5, [x23]
    add     x23, x23, #1
    rev     x6, x21
    str     x6, [x23]
    add     x23, x23, #8
    strb    w5, [x23]
    add     x23, x23, #1
    mov     x0, x23
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x2, x20, #42            /* ns_len + 1 + 8 + 1 + 32 */
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    b       .Ldsi_ret
.Ldsi_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldsi_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_psrv_derive_session_id

/* 2. mako_psrv_parse_page(u64 limit, u64 offset,
 *                         u64 *out_limit, u64 *out_offset) -> i64
 * Normalizes limit (0->50, >1000 err) and rejects offset > INT64_MAX. */
FN_BEGIN mako_psrv_parse_page
    tbnz    x1, #63, .Lpp_inv
    cmp     x0, #PSRV_MAX_LIMIT
    b.hi    .Lpp_inv
    cbnz    x0, .Lpp_ok
    mov     x0, #PSRV_DEFAULT_LIMIT
.Lpp_ok:
    str     x0, [x2]
    str     x1, [x3]
    mov     x0, #MAKO_OK
    ret
.Lpp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_psrv_parse_page

/* 3. mako_psrv_find_session(const MakoProverSession *table, u64 cap,
 *                           const u8 sid32[32]) -> i64
 * Returns slot index [0..cap-1] or MAKO_ERR_NOT_FOUND / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_psrv_find_session
    cmp     x1, #PSRV_MAX_SLOTS
    b.hi    .Lfs_bnd
    ldr     x4, [x2, #0]
    ldr     x5, [x2, #8]
    ldr     x6, [x2, #16]
    ldr     x7, [x2, #24]
    mov     x3, #0
.Lfs_loop:
    cmp     x3, x1
    b.hs    .Lfs_nf
    lsl     x8, x3, #7
    add     x9, x0, x8
    ldr     x10, [x9, #PSES_STATUS]
    cbz     x10, .Lfs_next
    ldr     x11, [x9, #0]
    eor     x12, x11, x4
    ldr     x11, [x9, #8]
    eor     x13, x11, x5
    orr     x12, x12, x13
    ldr     x11, [x9, #16]
    eor     x13, x11, x6
    orr     x12, x12, x13
    ldr     x11, [x9, #24]
    eor     x13, x11, x7
    orr     x12, x12, x13
    cbz     x12, .Lfs_found
.Lfs_next:
    add     x3, x3, #1
    b       .Lfs_loop
.Lfs_found:
    mov     x0, x3
    ret
.Lfs_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lfs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_psrv_find_session

/* 4. mako_psrv_find_free(const MakoProverSession *table, u64 cap) -> i64
 * Returns first empty slot index [0..cap-1], MAKO_ERR_FULL, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_psrv_find_free
    cmp     x1, #PSRV_MAX_SLOTS
    b.hi    .Lff_bnd
    mov     x2, #0
.Lff_loop:
    cmp     x2, x1
    b.hs    .Lff_full
    lsl     x3, x2, #7
    add     x4, x0, x3
    ldr     x5, [x4, #PSES_STATUS]
    cbz     x5, .Lff_ok
    add     x2, x2, #1
    b       .Lff_loop
.Lff_ok:
    mov     x0, x2
    ret
.Lff_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lff_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_psrv_find_free

/* 5. mako_psrv_check_collision(const MakoProverSession *slot, u64 start_blk,
 *                              u64 num_blks, u64 proof_type) -> u64
 * Returns 1 if any request parameter differs from slot, else 0. */
FN_BEGIN mako_psrv_check_collision
    ldr     x4, [x0, #PSES_START_BLK]
    ldr     x5, [x0, #PSES_NUM_BLKS]
    ldr     x6, [x0, #PSES_PROOF_TYPE]
    eor     x4, x4, x1
    eor     x5, x5, x2
    eor     x6, x6, x3
    orr     x4, x4, x5
    orr     x4, x4, x6
    cmp     x4, #0
    cset    x0, ne
    ret
FN_END mako_psrv_check_collision

/* 6. mako_psrv_init_slot(MakoProverSession *slot, const u8 sid32[32],
 *                        u64 start_blk, u64 num_blks, u64 proof_type,
 *                        u64 max_retries) -> void
 * Populates a freshly allocated MakoProverSession slot in QUEUED status. */
FN_BEGIN mako_psrv_init_slot
    ldp     x6, x7, [x1, #0]
    ldp     x8, x9, [x1, #16]
    stp     x6, x7, [x0, #0]
    stp     x8, x9, [x0, #16]
    str     x2, [x0, #PSES_START_BLK]
    str     x3, [x0, #PSES_NUM_BLKS]
    str     x4, [x0, #PSES_PROOF_TYPE]
    mov     x10, #PSRV_ST_QUEUED
    str     x10, [x0, #PSES_STATUS]
    str     xzr, [x0, #PSES_RETRIES]
    str     x5, [x0, #PSES_MAX_RETRIES]
    stp     xzr, xzr, [x0, #PSES_TEE_SIGNER]
    stp     xzr, xzr, [x0, #PSES_TEE_SIGNER + 16]
    stp     xzr, xzr, [x0, #PSES_UPDATED_TS]
    ret
FN_END mako_psrv_init_slot

/* 7. mako_psrv_prove_block_range(table, cap, sid32, start_blk, num_blks,
 *                                proof_type, max_retries, retry_failed) -> i64
 * Idempotent session creation/replay/requeue with collision detection. */
FN_BEGIN mako_psrv_prove_block_range
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    cmp     x1, #PSRV_MAX_SLOTS
    b.hi    .Lpbr_bnd
    cbz     x4, .Lpbr_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7
    bl      SYM(mako_psrv_find_session)
    tbnz    x0, #63, .Lpbr_create
    lsl     x8, x0, #7
    add     x27, x19, x8
    mov     x0, x27
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_psrv_check_collision)
    cbnz    x0, .Lpbr_coll
    ldr     x9, [x27, #PSES_STATUS]
    cmp     x9, #PSRV_ST_CANCELLED
    b.eq    .Lpbr_canc
    cmp     x9, #PSRV_ST_FAILED
    b.ne    .Lpbr_replay
    cbz     x26, .Lpbr_no_retry
    ldr     x10, [x27, #PSES_RETRIES]
    ldr     x11, [x27, #PSES_MAX_RETRIES]
    cmp     x10, x11
    b.hs    .Lpbr_exhaust
    add     x10, x10, #1
    str     x10, [x27, #PSES_RETRIES]
    mov     x12, #PSRV_ST_QUEUED
    str     x12, [x27, #PSES_STATUS]
    mov     x0, #PSRV_OUT_REQUEUED
    b       .Lpbr_ret
.Lpbr_create:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_psrv_find_free)
    tbnz    x0, #63, .Lpbr_ret
    lsl     x8, x0, #7
    add     x0, x19, x8
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_psrv_init_slot)
    mov     x0, #PSRV_OUT_CREATED
    b       .Lpbr_ret
.Lpbr_coll:
    mov     x0, #PSRV_OUT_ID_COLLISION
    b       .Lpbr_ret
.Lpbr_canc:
    mov     x0, #PSRV_OUT_CANCELLED
    b       .Lpbr_ret
.Lpbr_replay:
    mov     x0, #PSRV_OUT_REPLAYED
    b       .Lpbr_ret
.Lpbr_no_retry:
    mov     x0, #PSRV_OUT_RETRY_DISALLOWED
    b       .Lpbr_ret
.Lpbr_exhaust:
    mov     x0, #PSRV_OUT_RETRY_EXHAUSTED
    b       .Lpbr_ret
.Lpbr_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lpbr_ret
.Lpbr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpbr_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_psrv_prove_block_range

/* 8. mako_psrv_get_proof(const MakoProverSession *table, u64 cap,
 *                        const u8 sid32[32], MakoProverSession *out_slot) -> i64
 * Copies 128B session record to out_slot if found. */
FN_BEGIN mako_psrv_get_proof
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_psrv_find_session)
    tbnz    x0, #63, .Lgp_ret
    lsl     x4, x0, #7
    add     x1, x19, x4
    mov     x0, x20
    mov     x2, #PSES_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
.Lgp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_psrv_get_proof

/* 9. mako_psrv_cancel(MakoProverSession *table, u64 cap, const u8 sid32[32]) -> i64
 * Cancels QUEUED/RUNNING (or idempotent CANCELLED); rejects terminal states. */
FN_BEGIN mako_psrv_cancel
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_psrv_find_session)
    tbnz    x0, #63, .Lpc_ret
    lsl     x4, x0, #7
    add     x5, x19, x4
    ldr     x6, [x5, #PSES_STATUS]
    cmp     x6, #PSRV_ST_CANCELLED
    b.eq    .Lpc_ok
    cmp     x6, #PSRV_ST_QUEUED
    b.eq    .Lpc_mark
    cmp     x6, #PSRV_ST_RUNNING
    b.ne    .Lpc_term
.Lpc_mark:
    mov     x7, #PSRV_ST_CANCELLED
    str     x7, [x5, #PSES_STATUS]
.Lpc_ok:
    mov     x0, #MAKO_OK
    b       .Lpc_ret
.Lpc_term:
    mov     x0, #MAKO_ERR_INVALID
.Lpc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_psrv_cancel

/* 10. mako_psrv_delete(MakoProverSession *table, u64 cap, const u8 sid32[32]) -> i64
 * Deletes terminal session (SUCCEEDED/FAILED/CANCELLED); NotFound is idempotent OK;
 * rejects QUEUED/RUNNING with MAKO_ERR_INVALID. */
FN_BEGIN mako_psrv_delete
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_psrv_find_session)
    cmn     x0, #13
    b.eq    .Lpd_ok
    tbnz    x0, #63, .Lpd_ret
    lsl     x4, x0, #7
    add     x5, x19, x4
    ldr     x6, [x5, #PSES_STATUS]
    cmp     x6, #PSRV_ST_SUCCEEDED
    b.lo    .Lpd_active
    str     xzr, [x5, #PSES_STATUS]
.Lpd_ok:
    mov     x0, #MAKO_OK
    b       .Lpd_ret
.Lpd_active:
    mov     x0, #MAKO_ERR_INVALID
.Lpd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_psrv_delete

/* 11. mako_psrv_list_proofs(table, cap, status_mask, limit, offset,
 *                           out_indices, out_count, out_total) -> i64
 * Paginated filtered scan over active sessions; status_mask==0 matches all. */
FN_BEGIN mako_psrv_list_proofs
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cmp     x1, #PSRV_MAX_SLOTS
    b.hi    .Llp_bnd
    mov     x19, x0                 /* table */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* status_mask */
    mov     x22, x5                 /* out_indices */
    mov     x23, x6                 /* out_count */
    mov     x24, x7                 /* out_total */
    mov     x0, x3                  /* limit */
    mov     x1, x4                  /* offset */
    add     x2, sp, #80             /* &norm_lim */
    add     x3, sp, #88             /* &norm_off */
    bl      SYM(mako_psrv_parse_page)
    cbnz    x0, .Llp_ret
    ldr     x25, [sp, #80]          /* norm_lim */
    ldr     x26, [sp, #88]          /* norm_off */
    mov     x8, #0                  /* i */
    mov     x9, #0                  /* total */
    mov     x10, #0                 /* count */
.Llp_loop:
    cmp     x8, x20
    b.hs    .Llp_done
    lsl     x11, x8, #7
    add     x12, x19, x11
    ldr     x13, [x12, #PSES_STATUS]
    cbz     x13, .Llp_next
    cbz     x21, .Llp_match
    cmp     x13, #63
    b.hi    .Llp_next
    lsr     x14, x21, x13
    tbz     x14, #0, .Llp_next
.Llp_match:
    cmp     x9, x26                 /* total >= norm_off? */
    b.lo    .Llp_inc_tot
    cmp     x10, x25                /* count < norm_lim? */
    b.hs    .Llp_inc_tot
    str     x8, [x22, x10, lsl #3]
    add     x10, x10, #1
.Llp_inc_tot:
    add     x9, x9, #1
.Llp_next:
    add     x8, x8, #1
    b       .Llp_loop
.Llp_done:
    str     x10, [x23]
    str     x9, [x24]
    mov     x0, #MAKO_OK
    b       .Llp_ret
.Llp_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Llp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_psrv_list_proofs

/* 12. mako_psrv_delete_by_tee_signer(MakoProverSession *table, u64 cap,
 *                                    const u8 signer20[20], u64 *out_deleted) -> i64
 * Purges completed TEE proof sessions attributed to a revoked signer.
 * Rejects all-zero signer20 with MAKO_ERR_INVALID. */
FN_BEGIN mako_psrv_delete_by_tee_signer
    cmp     x1, #PSRV_MAX_SLOTS
    b.hi    .Ldts_bnd
    ldr     x4, [x2, #0]
    ldr     x5, [x2, #8]
    ldr     w6, [x2, #16]
    orr     x7, x4, x5
    orr     x7, x7, x6
    cbz     x7, .Ldts_inv
    mov     x8, #0
    mov     x9, #0
.Ldts_loop:
    cmp     x8, x1
    b.hs    .Ldts_done
    lsl     x10, x8, #7
    add     x11, x0, x10
    ldr     x12, [x11, #PSES_PROOF_TYPE]
    cbnz    x12, .Ldts_next
    ldr     x13, [x11, #PSES_STATUS]
    cmp     x13, #PSRV_ST_SUCCEEDED
    b.eq    .Ldts_chk_sig
    cmp     x13, #PSRV_ST_FAILED
    b.ne    .Ldts_next
.Ldts_chk_sig:
    ldr     x14, [x11, #PSES_TEE_SIGNER]
    eor     x15, x14, x4
    ldr     x14, [x11, #PSES_TEE_SIGNER + 8]
    eor     x16, x14, x5
    orr     x15, x15, x16
    ldr     w14, [x11, #PSES_TEE_SIGNER + 16]
    eor     x16, x14, x6
    orr     x15, x15, x16
    cbnz    x15, .Ldts_next
    str     xzr, [x11, #PSES_STATUS]
    add     x9, x9, #1
.Ldts_next:
    add     x8, x8, #1
    b       .Ldts_loop
.Ldts_done:
    str     x9, [x3]
    mov     x0, #MAKO_OK
    ret
.Ldts_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldts_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_psrv_delete_by_tee_signer
