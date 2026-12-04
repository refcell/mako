/* AWS Nitro Enclave vsock framed binary protocol & host enclave pool scheduler.
 * Parity with base-proof-tee/nitro-enclave ({protocol,transport}.rs) and
 * base-proof-tee/nitro-host ({pool,health,registration}.rs). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text

/* 1. u64 mako_nitro_vsock_next_chunk(u64 remaining) -> min(remaining, 28672)
 * Caps vsock writes to 28 KiB to avoid Linux virtio_vsock nonlinear SKB bug. */
FN_BEGIN mako_nitro_vsock_next_chunk
    mov     x1, #NITRO_MAX_WRITE_CHUNK
    cmp     x0, x1
    csel    x0, x0, x1, lo
    ret
FN_END mako_nitro_vsock_next_chunk

/* 2. i64 mako_nitro_req_validate(u64 req_kind, u64 user_data_len, u64 nonce_len) -> i64
 * Validates EnclaveRequest variant and NSM attestation 512-byte bounds. */
FN_BEGIN mako_nitro_req_validate
    cmp     x0, #NITRO_REQ_SIGNER_ATTEST
    b.hi    .Lnrv_inv
    b.lo    .Lnrv_ok
    cmp     x1, #NITRO_MAX_USER_DATA
    b.hi    .Lnrv_bnd
    cmp     x2, #NITRO_MAX_NONCE
    b.hi    .Lnrv_bnd
.Lnrv_ok:
    mov     x0, #MAKO_OK
    ret
.Lnrv_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lnrv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_nitro_req_validate

/* 3. i64 mako_nitro_frame_encode_req(u8 *out, u64 cap, u64 req_kind,
 *        const u8 *payload, u64 payload_len) -> total_bytes (>= 12) or MAKO_ERR_*.
 * Wire format: [8B BE (4 + payload_len)][4B LE req_kind][payload]. */
FN_BEGIN mako_nitro_frame_encode_req
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    cmp     x2, #NITRO_REQ_SIGNER_ATTEST
    b.hi    .Lnfe_inv
    movz    x5, #0x0000
    movk    x5, #0x0010, lsl #16            /* 1048576 = NITRO_MAX_FRAME_PAYLOAD */
    cmp     x4, x5
    b.hi    .Lnfe_bnd
    add     x19, x4, #12                    /* total wire len */
    cmp     x1, x19
    b.lo    .Lnfe_bnd
    add     x6, x4, #4                      /* frame_len = 4 + payload_len */
    rev     x6, x6
    str     x6, [x0, #0]
    str     w2, [x0, #8]
    cbz     x4, .Lnfe_done
    add     x0, x0, #12
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_bytes_copy)
.Lnfe_done:
    mov     x0, x19
    b       .Lnfe_ret
.Lnfe_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lnfe_ret
.Lnfe_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lnfe_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_nitro_frame_encode_req

/* 4. i64 mako_nitro_frame_decode_resp(const u8 *buf, u64 buf_len, u64 *out_kind,
 *        u64 *out_body_off, u64 *out_body_len) -> MAKO_OK or MAKO_ERR_*.
 * Parses [8B BE frame_len][4B LE resp_kind][body] with overflow-safe checks. */
FN_BEGIN mako_nitro_frame_decode_resp
    cmp     x1, #12
    b.lo    .Lnfd_bnd
    ldr     x5, [x0, #0]
    rev     x5, x5                          /* frame_len */
    cmp     x5, #4
    b.lo    .Lnfd_inv
    sub     x6, x1, #8                      /* buf_len - 8 */
    cmp     x5, x6
    b.hi    .Lnfd_bnd
    ldr     w7, [x0, #8]                    /* resp_kind (u32 LE) */
    cmp     w7, #NITRO_RESP_FAILURE
    b.hi    .Lnfd_inv
    sub     x8, x5, #4                      /* body_len */
    mov     x9, #12
    str     x7, [x2, #0]
    str     x9, [x3, #0]
    str     x8, [x4, #0]
    mov     x0, #MAKO_OK
    ret
.Lnfd_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lnfd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_nitro_frame_decode_resp

/* 5. i64 mako_nitro_attest_encode_req(u8 *out, u64 cap, const u8 *user_data,
 *        u64 ud_len, const u8 *nonce, u64 nonce_len) -> total_bytes (>= 20) or ERR.
 * Encodes [8B BE (12+ud+nonce)][4B LE 2][4B LE ud_len][ud][4B LE nonce_len][nonce]. */
FN_BEGIN mako_nitro_attest_encode_req
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x3, #NITRO_MAX_USER_DATA
    b.hi    .Lnae_bnd
    cmp     x5, #NITRO_MAX_NONCE
    b.hi    .Lnae_bnd
    add     x19, x3, x5
    add     x20, x19, #20                   /* total_bytes */
    cmp     x1, x20
    b.lo    .Lnae_bnd
    mov     x21, x0                         /* out */
    mov     x22, x3                         /* ud_len */
    mov     x23, x4                         /* nonce */
    mov     x24, x5                         /* nonce_len */
    add     x6, x19, #12                    /* frame_len */
    rev     x6, x6
    str     x6, [x21, #0]
    mov     w7, #NITRO_REQ_SIGNER_ATTEST
    str     w7, [x21, #8]
    str     w22, [x21, #12]
    cbz     x22, .Lnae_nonce
    add     x0, x21, #16
    mov     x1, x2
    mov     x2, x22
    bl      SYM(mako_bytes_copy)
.Lnae_nonce:
    add     x8, x21, #16
    add     x8, x8, x22
    str     w24, [x8, #0]
    cbz     x24, .Lnae_ok
    add     x0, x8, #4
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bytes_copy)
.Lnae_ok:
    mov     x0, x20
    b       .Lnae_ret
.Lnae_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lnae_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_nitro_attest_encode_req

/* 6. i64 mako_nitro_pool_init(MakoNitroPool *pool, MakoNitroEnclave *enclaves,
 *        u64 count) -> MAKO_OK / MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_nitro_pool_init
    cbz     x2, .Lnpi_inv
    cmp     x2, #NITRO_MAX_ENCLAVES
    b.hi    .Lnpi_bnd
    str     x1, [x0, #NPOOL_ENCLAVES]
    str     x2, [x0, #NPOOL_COUNT]
    str     xzr, [x0, #NPOOL_HEALTH_LATCHED]
    str     xzr, [x0, #NPOOL_HAS_PENDING]
    stp     xzr, xzr, [x0, #NPOOL_PENDING_HASH]
    stp     xzr, xzr, [x0, #(NPOOL_PENDING_HASH + 16)]
    mov     x0, #MAKO_OK
    ret
.Lnpi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lnpi_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_nitro_pool_init

/* 7. i64 mako_nitro_pool_set_pending_hash(MakoNitroPool *pool,
 *        const u8 pending_hash[32]) -> MAKO_OK / MAKO_ERR_INVALID.
 * Rejects all-zero pending TEE image hash (RegistrationChecker parity). */
FN_BEGIN mako_nitro_pool_set_pending_hash
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    mov     x1, #32
    bl      SYM(mako_bytes_is_zero)
    cbnz    x0, .Lnsp_inv
    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    stp     x2, x3, [x19, #NPOOL_PENDING_HASH]
    stp     x4, x5, [x19, #(NPOOL_PENDING_HASH + 16)]
    mov     x6, #1
    str     x6, [x19, #NPOOL_HAS_PENDING]
    mov     x0, #MAKO_OK
    b       .Lnsp_ret
.Lnsp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lnsp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_nitro_pool_set_pending_hash

/* 8. i64 mako_nitro_pool_validate_checker(const MakoNitroPool *pool,
 *        const u64 *checker_ids, u64 checker_count, u64 *out_mismatch_idx) -> i64.
 * Ensures pool enclaves and registration checker list match 1:1 in exact order. */
FN_BEGIN mako_nitro_pool_validate_checker
    ldr     x4, [x0, #NPOOL_COUNT]
    cbz     x4, .Lnpv_inv
    cmp     x4, #NITRO_MAX_ENCLAVES
    b.hi    .Lnpv_inv
    cmp     x2, x4
    b.ne    .Lnpv_len_err
    ldr     x5, [x0, #NPOOL_ENCLAVES]
    mov     x6, #0
.Lnpv_loop:
    cmp     x6, x4
    b.hs    .Lnpv_ok
    add     x7, x5, x6, lsl #7
    ldr     x8, [x7, #NENC_ENCLAVE_ID]
    ldr     x9, [x1, x6, lsl #3]
    cmp     x8, x9
    b.ne    .Lnpv_mismatch
    add     x6, x6, #1
    b       .Lnpv_loop
.Lnpv_ok:
    mov     x10, #-1
    str     x10, [x3, #0]
    mov     x0, #MAKO_OK
    ret
.Lnpv_mismatch:
    str     x6, [x3, #0]
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lnpv_len_err:
    mov     x10, #-1
    str     x10, [x3, #0]
.Lnpv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_nitro_pool_validate_checker

/* 9. i64 mako_nitro_pool_check_health(MakoNitroPool *pool) -> 1 / 0 / MAKO_ERR_INVALID.
 * Latches healthy forever once any enclave is valid on-chain or matches nonzero
 * pending_image_hash; returns MAKO_ERR_INVALID if none matched and an RPC failed. */
FN_BEGIN mako_nitro_pool_check_health
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ldr     x1, [x0, #NPOOL_HEALTH_LATCHED]
    cbnz    x1, .Lnph_healthy
    ldr     x20, [x0, #NPOOL_COUNT]
    cbz     x20, .Lnph_err
    cmp     x20, #NITRO_MAX_ENCLAVES
    b.hi    .Lnph_err
    mov     x19, x0                         /* pool */
    ldr     x21, [x0, #NPOOL_ENCLAVES]
    ldr     x22, [x0, #NPOOL_HAS_PENDING]
    mov     x23, #0                         /* i */
    mov     x24, #0                         /* any_rpc_err */
.Lnph_loop:
    cmp     x23, x20
    b.hs    .Lnph_done
    add     x4, x21, x23, lsl #7
    ldr     x5, [x4, #NENC_IS_VALID]
    cbnz    x5, .Lnph_latch
    ldr     x6, [x4, #NENC_RPC_ERR]
    orr     x24, x24, x6
    cbz     x22, .Lnph_next
    add     x0, x4, #NENC_IMAGE_HASH
    add     x1, x19, #NPOOL_PENDING_HASH
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lnph_latch
.Lnph_next:
    add     x23, x23, #1
    b       .Lnph_loop
.Lnph_latch:
    mov     x7, #1
    str     x7, [x19, #NPOOL_HEALTH_LATCHED]
.Lnph_healthy:
    mov     x0, #1
    b       .Lnph_ret
.Lnph_done:
    cbnz    x24, .Lnph_err
    mov     x0, #0
    b       .Lnph_ret
.Lnph_err:
    mov     x0, #MAKO_ERR_INVALID
.Lnph_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_nitro_pool_check_health

/* 10. i64 mako_nitro_pool_acquire(MakoNitroPool *pool, u64 l2_block, u64 now_ts,
 *         u64 *out_idx) -> MAKO_OK / MAKO_ERR_FULL (Busy) / MAKO_ERR_NOT_FOUND.
 * Strictly requires is_valid_onchain != 0, in_flight == 0, now_ts >= cooldown_until.
 * Never routes proving to pending_image_hash or unhealthy/deregistered enclaves. */
FN_BEGIN mako_nitro_pool_acquire
    ldr     x4, [x0, #NPOOL_COUNT]
    cbz     x4, .Lnpa_inv
    cmp     x4, #NITRO_MAX_ENCLAVES
    b.hi    .Lnpa_inv
    ldr     x5, [x0, #NPOOL_ENCLAVES]
    mov     x6, #0                          /* i */
    mov     x7, #0                          /* any_valid */
.Lnpa_loop:
    cmp     x6, x4
    b.hs    .Lnpa_none
    add     x8, x5, x6, lsl #7
    ldr     x9, [x8, #NENC_IS_VALID]
    cbz     x9, .Lnpa_next
    mov     x7, #1
    ldr     x10, [x8, #NENC_IN_FLIGHT]
    cbnz    x10, .Lnpa_next
    ldr     x11, [x8, #NENC_COOLDOWN_UNTIL]
    cmp     x2, x11
    b.lo    .Lnpa_next
    mov     x12, #1
    str     x12, [x8, #NENC_IN_FLIGHT]
    str     x1, [x8, #NENC_LAST_LEASE_L2]
    str     x6, [x3, #0]
    mov     x0, #MAKO_OK
    ret
.Lnpa_next:
    add     x6, x6, #1
    b       .Lnpa_loop
.Lnpa_none:
    cbnz    x7, .Lnpa_busy
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lnpa_busy:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lnpa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_nitro_pool_acquire

/* 11. i64 mako_nitro_pool_release(MakoNitroPool *pool, u64 idx, u64 succeeded,
 *         u64 now_ts, u64 max_consec_fail, u64 cooldown_s) -> MAKO_OK / ERR.
 * Releases in_flight permit; updates proved count or trips saturating circuit breaker. */
FN_BEGIN mako_nitro_pool_release
    ldr     x6, [x0, #NPOOL_COUNT]
    cbz     x6, .Lnpr_inv
    cmp     x6, #NITRO_MAX_ENCLAVES
    b.hi    .Lnpr_inv
    cmp     x1, x6
    b.hs    .Lnpr_bnd
    ldr     x7, [x0, #NPOOL_ENCLAVES]
    add     x8, x7, x1, lsl #7
    ldr     x9, [x8, #NENC_IN_FLIGHT]
    cbz     x9, .Lnpr_inv
    str     xzr, [x8, #NENC_IN_FLIGHT]
    cbz     x2, .Lnpr_fail
    str     xzr, [x8, #NENC_CONSEC_FAIL]
    str     xzr, [x8, #NENC_COOLDOWN_UNTIL]
    ldr     x10, [x8, #NENC_TOTAL_PROVED]
    add     x10, x10, #1
    str     x10, [x8, #NENC_TOTAL_PROVED]
    mov     x0, #MAKO_OK
    ret
.Lnpr_fail:
    ldr     x10, [x8, #NENC_CONSEC_FAIL]
    add     x10, x10, #1
    str     x10, [x8, #NENC_CONSEC_FAIL]
    cbz     x4, .Lnpr_ok
    cmp     x10, x4
    b.lo    .Lnpr_ok
    adds    x11, x3, x5
    mov     x12, #-1
    csel    x11, x12, x11, cs               /* saturating now_ts + cooldown_s */
    str     x11, [x8, #NENC_COOLDOWN_UNTIL]
.Lnpr_ok:
    mov     x0, #MAKO_OK
    ret
.Lnpr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lnpr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_nitro_pool_release
