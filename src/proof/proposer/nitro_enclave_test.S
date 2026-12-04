/* Unit, vector, and deterministic fuzz tests for Nitro Enclave protocol & pool. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text

FN_BEGIN mako_test_proposer_nitro_enclave
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #960
    /* Stack layout:
     *  [0..127]    wire frame buf (128B)
     *  [128..191]  MakoNitroPool (64B)
     *  [192..575]  MakoNitroEnclave[3] (384B)
     *  [576..607]  pending_hash[32] / zero32
     *  [608..631]  checker_ids[3] (24B)
     *  [640..671]  u64 outs (kind, off, len, idx)
     *  [672..703]  payload / user_data / nonce (32B) */

    /* 1. Vsock 28 KiB chunk cap. */
    mov     x0, #100
    bl      SYM(mako_nitro_vsock_next_chunk)
    cmp     x0, #100
    b.ne    .Lfail
    movz    x0, #0x0000
    movk    x0, #0x0001, lsl #16            /* 65536 */
    bl      SYM(mako_nitro_vsock_next_chunk)
    cmp     x0, #NITRO_MAX_WRITE_CHUNK
    b.ne    .Lfail

    /* 2. Request validation (512B NSM limits). */
    mov     x0, #NITRO_REQ_SIGNER_ATTEST
    mov     x1, #512
    mov     x2, #512
    bl      SYM(mako_nitro_req_validate)
    cbnz    x0, .Lfail
    mov     x0, #NITRO_REQ_SIGNER_ATTEST
    mov     x1, #513
    mov     x2, #0
    bl      SYM(mako_nitro_req_validate)
    cmn     x0, #(-MAKO_ERR_BOUNDS)
    b.ne    .Lfail
    mov     x0, #3
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_nitro_req_validate)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail

    /* 3. Frame encode req + decode resp roundtrip. */
    movz    x5, #0x4433
    movk    x5, #0x2211, lsl #16
    str     x5, [sp, #672]
    add     x0, sp, #0
    mov     x1, #128
    mov     x2, #NITRO_REQ_PROVE
    add     x3, sp, #672
    mov     x4, #8
    bl      SYM(mako_nitro_frame_encode_req)
    cmp     x0, #20
    b.ne    .Lfail
    /* Decode the same 20B frame as a response (kind=0 -> NITRO_RESP_PROVE). */
    add     x0, sp, #0
    mov     x1, #20
    add     x2, sp, #640
    add     x3, sp, #648
    add     x4, sp, #656
    bl      SYM(mako_nitro_frame_decode_resp)
    cbnz    x0, .Lfail
    ldr     x6, [sp, #640]
    cbnz    x6, .Lfail
    ldr     x6, [sp, #648]
    cmp     x6, #12
    b.ne    .Lfail
    ldr     x6, [sp, #656]
    cmp     x6, #8
    b.ne    .Lfail
    /* Truncated buffer rejected. */
    add     x0, sp, #0
    mov     x1, #19
    add     x2, sp, #640
    add     x3, sp, #648
    add     x4, sp, #656
    bl      SYM(mako_nitro_frame_decode_resp)
    cmn     x0, #(-MAKO_ERR_BOUNDS)
    b.ne    .Lfail

    /* 4. Attestation request encoding. */
    add     x0, sp, #0
    mov     x1, #128
    add     x2, sp, #672
    mov     x3, #8
    add     x4, sp, #672
    mov     x5, #4
    bl      SYM(mako_nitro_attest_encode_req)
    cmp     x0, #32                         /* 20 + 8 + 4 */
    b.ne    .Lfail
    ldr     w6, [sp, #8]
    cmp     w6, #NITRO_REQ_SIGNER_ATTEST
    b.ne    .Lfail

    /* 5. Pool init, pending hash zero rejection, checker validation. */
    add     x0, sp, #192
    mov     x1, #384
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #128
    add     x1, sp, #192
    mov     x2, #3
    bl      SYM(mako_nitro_pool_init)
    cbnz    x0, .Lfail
    /* Zero pending hash rejected. */
    add     x0, sp, #576
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #128
    add     x1, sp, #576
    bl      SYM(mako_nitro_pool_set_pending_hash)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail
    /* Nonzero pending hash accepted. */
    mov     w5, #0x5a
    strb    w5, [sp, #576]
    add     x0, sp, #128
    add     x1, sp, #576
    bl      SYM(mako_nitro_pool_set_pending_hash)
    cbnz    x0, .Lfail

    /* Populate enclave IDs 101, 102, 103. */
    mov     x5, #101
    str     x5, [sp, #(192 + NENC_ENCLAVE_ID)]
    mov     x5, #102
    str     x5, [sp, #(320 + NENC_ENCLAVE_ID)]
    mov     x5, #103
    str     x5, [sp, #(448 + NENC_ENCLAVE_ID)]
    mov     x5, #101
    str     x5, [sp, #608]
    mov     x5, #102
    str     x5, [sp, #616]
    mov     x5, #103
    str     x5, [sp, #624]
    add     x0, sp, #128
    add     x1, sp, #608
    mov     x2, #3
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_validate_checker)
    cbnz    x0, .Lfail
    /* Mismatch at index 1 detected. */
    mov     x5, #999
    str     x5, [sp, #616]
    add     x0, sp, #128
    add     x1, sp, #608
    mov     x2, #3
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_validate_checker)
    cmn     x0, #(-MAKO_ERR_CRYPTO)
    b.ne    .Lfail
    ldr     x6, [sp, #640]
    cmp     x6, #1
    b.ne    .Lfail

    /* 6. Health latch via pending hash DOES NOT allow proving acquire! */
    mov     w5, #0x5a
    strb    w5, [sp, #(320 + NENC_IMAGE_HASH)]  /* enclave 1 matches pending_hash */
    add     x0, sp, #128
    bl      SYM(mako_nitro_pool_check_health)
    cmp     x0, #1
    b.ne    .Lfail
    /* Clear image hash & inject rpc_err: health MUST stay latched! */
    strb    wzr, [sp, #(320 + NENC_IMAGE_HASH)]
    mov     x5, #1
    str     x5, [sp, #(192 + NENC_RPC_ERR)]
    add     x0, sp, #128
    bl      SYM(mako_nitro_pool_check_health)
    cmp     x0, #1
    b.ne    .Lfail
    /* Acquire must still return NOT_FOUND (no valid on-chain signer). */
    add     x0, sp, #128
    mov     x1, #500
    mov     x2, #1000
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_acquire)
    cmn     x0, #(-MAKO_ERR_NOT_FOUND)
    b.ne    .Lfail

    /* 7. Mark enclave 2 valid -> acquire succeeds, second acquire returns Busy (FULL). */
    mov     x5, #1
    str     x5, [sp, #(448 + NENC_IS_VALID)]
    add     x0, sp, #128
    mov     x1, #500
    mov     x2, #1000
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_acquire)
    cbnz    x0, .Lfail
    ldr     x6, [sp, #640]
    cmp     x6, #2
    b.ne    .Lfail
    add     x0, sp, #128
    mov     x1, #501
    mov     x2, #1001
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_acquire)
    cmn     x0, #(-MAKO_ERR_FULL)
    b.ne    .Lfail

    /* 8. Release failure trips circuit breaker after 1 failure (cooldown=60s). */
    add     x0, sp, #128
    mov     x1, #2
    mov     x2, #0                          /* failed */
    mov     x3, #1000                       /* now_ts */
    mov     x4, #1                          /* max_consec_fail = 1 */
    mov     x5, #60                         /* cooldown_s = 60 */
    bl      SYM(mako_nitro_pool_release)
    cbnz    x0, .Lfail
    /* At t=1059 still in cooldown -> FULL; at t=1060 eligible -> OK! */
    add     x0, sp, #128
    mov     x1, #502
    mov     x2, #1059
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_acquire)
    cmn     x0, #(-MAKO_ERR_FULL)
    b.ne    .Lfail
    add     x0, sp, #128
    mov     x1, #502
    mov     x2, #1060
    add     x3, sp, #640
    bl      SYM(mako_nitro_pool_acquire)
    cbnz    x0, .Lfail
    /* Release with success resets consec_failures and bumps total_proved. */
    add     x0, sp, #128
    mov     x1, #2
    mov     x2, #1
    mov     x3, #1065
    mov     x4, #1
    mov     x5, #60
    bl      SYM(mako_nitro_pool_release)
    cbnz    x0, .Lfail
    ldr     x6, [sp, #(448 + NENC_TOTAL_PROVED)]
    cmp     x6, #1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #960
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proposer_nitro_enclave
