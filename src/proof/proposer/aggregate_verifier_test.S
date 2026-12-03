/* Tests for AggregateVerifier & TEEProverRegistry ABI and ProofEncoder codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_proposer_aggregate_verifier
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #768
    /* Stack layout:
     *   [0..64]    sig[65] (aligned to 80)
     *   [80..111]  l1_hash[32]
     *   [112..143] root[32]
     *   [144..287] proof_buf[144]
     *   [288..671] call_buf[384]
     *   [672..703] signer[20]
     *   [704..751] query_buf[48] */

    /* 1. normalize_v vectors: 0->27, 1->28, 27->27, 28->28, 5->ERR_CRYPTO. */
    mov     x0, #0
    bl      SYM(mako_av_normalize_v)
    cmp     x0, #27
    b.ne    .Lfail
    mov     x0, #1
    bl      SYM(mako_av_normalize_v)
    cmp     x0, #28
    b.ne    .Lfail
    mov     x0, #27
    bl      SYM(mako_av_normalize_v)
    cmp     x0, #27
    b.ne    .Lfail
    mov     x0, #28
    bl      SYM(mako_av_normalize_v)
    cmp     x0, #28
    b.ne    .Lfail
    mov     x0, #5
    bl      SYM(mako_av_normalize_v)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lfail

    /* 2. supports_fork_intervals: (0,2)->0, (0,3)->1, (1,0)->1. */
    mov     x0, #0
    mov     x1, #2
    bl      SYM(mako_av_supports_fork_intervals)
    cbnz    x0, .Lfail
    mov     x0, #0
    mov     x1, #3
    bl      SYM(mako_av_supports_fork_intervals)
    cmp     x0, #1
    b.ne    .Lfail
    mov     x0, #1
    mov     x1, #0
    bl      SYM(mako_av_supports_fork_intervals)
    cmp     x0, #1
    b.ne    .Lfail

    /* 3. encode_tee_init_proof: matches ProofEncoder::encode_proof_bytes (130B). */
    mov     x0, sp
    mov     x1, #64
    mov     w2, #0xab
.Lfill_sig:
    strb    w2, [x0], #1
    subs    x1, x1, #1
    b.ne    .Lfill_sig
    mov     w2, #0
    strb    w2, [sp, #64]
    add     x0, sp, #80
    mov     x1, #32
    mov     w2, #0xcc
.Lfill_h:
    strb    w2, [x0], #1
    subs    x1, x1, #1
    b.ne    .Lfill_h

    add     x0, sp, #144
    mov     x1, sp
    add     x2, sp, #80
    movz    x3, #12345
    bl      SYM(mako_av_encode_tee_init_proof)
    cmp     x0, #130
    b.ne    .Lfail
    ldrb    w1, [sp, #144]
    cbnz    w1, .Lfail
    ldrb    w1, [sp, #145]
    cmp     w1, #0xcc
    b.ne    .Lfail
    /* l1_num = 12345 = 0x3039 at bytes 63..64 of proof (sp + 144 + 63 = sp + 207). */
    ldrb    w1, [sp, #207]
    cmp     w1, #0x30
    b.ne    .Lfail
    ldrb    w1, [sp, #208]
    cmp     w1, #0x39
    b.ne    .Lfail
    /* Normalized v at byte 129 (sp + 273) must be 27. */
    ldrb    w1, [sp, #273]
    cmp     w1, #27
    b.ne    .Lfail

    /* 4. encode_tee_dispute_proof (66B) + invalid v rejection. */
    mov     w2, #1
    strb    w2, [sp, #64]
    add     x0, sp, #144
    mov     x1, sp
    bl      SYM(mako_av_encode_tee_dispute_proof)
    cmp     x0, #66
    b.ne    .Lfail
    ldrb    w1, [sp, #209]
    cmp     w1, #28
    b.ne    .Lfail
    mov     w2, #9
    strb    w2, [sp, #64]
    add     x0, sp, #144
    mov     x1, sp
    bl      SYM(mako_av_encode_tee_dispute_proof)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lfail

    /* 5. encode_zk_dispute_proof + verifyProposalProof calldata (0xcfcf984b). */
    add     x0, sp, #144
    mov     x1, #144
    add     x2, sp, #80
    mov     x3, #32
    bl      SYM(mako_av_encode_zk_dispute_proof)
    cmp     x0, #33
    b.ne    .Lfail
    ldrb    w1, [sp, #144]
    cmp     w1, #1
    b.ne    .Lfail

    add     x0, sp, #288
    mov     x1, #384
    add     x2, sp, #144
    mov     x3, #33
    bl      SYM(mako_av_encode_verify_proposal_call)
    cmp     x0, #132        /* 68 + pad32(33)=64 */
    b.ne    .Lfail
    ldrb    w1, [sp, #288]
    cmp     w1, #0xcf
    b.ne    .Lfail
    ldrb    w1, [sp, #291]
    cmp     w1, #0x4b
    b.ne    .Lfail
    ldrb    w1, [sp, #355]  /* length byte at +67 */
    cmp     w1, #33
    b.ne    .Lfail

    /* 6. encode_dispute_call: challenge (ZK ok, TEE rejected) & nullify (TEE ok). */
    add     x0, sp, #112
    mov     x1, #32
    mov     w2, #0x5a
.Lfill_r:
    strb    w2, [x0], #1
    subs    x1, x1, #1
    b.ne    .Lfill_r

    add     x0, sp, #288
    mov     x1, #384
    mov     x2, #1          /* challenge */
    add     x3, sp, #144    /* ZK proof (len 33) */
    mov     x4, #33
    mov     x5, #7          /* root_idx */
    add     x6, sp, #112
    bl      SYM(mako_av_encode_dispute_call)
    cmp     x0, #196        /* 132 + 64 */
    b.ne    .Lfail
    ldrb    w1, [sp, #288]
    cmp     w1, #0xe4
    b.ne    .Lfail
    ldrb    w1, [sp, #355]  /* root_idx low byte at +67 */
    cmp     w1, #7
    b.ne    .Lfail
    ldrb    w1, [sp, #356]  /* root[0] at +68 */
    cmp     w1, #0x5a
    b.ne    .Lfail

    /* TEE proof rejected for challenge, accepted for nullify. */
    strb    wzr, [sp, #144]
    add     x0, sp, #288
    mov     x1, #384
    mov     x2, #1
    add     x3, sp, #144
    mov     x4, #66
    mov     x5, #2
    add     x6, sp, #112
    bl      SYM(mako_av_encode_dispute_call)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    add     x0, sp, #288
    mov     x1, #384
    mov     x2, #0
    add     x3, sp, #144
    mov     x4, #66
    mov     x5, #2
    add     x6, sp, #112
    bl      SYM(mako_av_encode_dispute_call)
    cmp     x0, #228        /* 132 + pad32(66)=96 */
    b.ne    .Lfail
    ldrb    w1, [sp, #288]
    cmp     w1, #0xb9
    b.ne    .Lfail

    /* 7. TEEProverRegistry signer queries (0..3 + invalid 4). */
    mov     w1, #0xde
    strb    w1, [sp, #672]
    mov     w1, #0xad
    strb    w1, [sp, #691]
    add     x0, sp, #704
    mov     x1, #AV_REG_IS_VALID_SIGNER
    add     x2, sp, #672
    bl      SYM(mako_av_encode_signer_query)
    cmp     x0, #36
    b.ne    .Lfail
    ldrb    w1, [sp, #704]
    cmp     w1, #0xd5
    b.ne    .Lfail
    ldrb    w1, [sp, #720]
    cmp     w1, #0xde
    b.ne    .Lfail
    ldrb    w1, [sp, #739]
    cmp     w1, #0xad
    b.ne    .Lfail
    add     x0, sp, #704
    mov     x1, #4
    add     x2, sp, #672
    bl      SYM(mako_av_encode_signer_query)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 8. Revert classifier: InvalidProof (0x09bde339) -> 1, InvalidParentGame (0x346119f7) -> 14,
     * short len -> 0. */
    movz    w1, #0xbd09
    movk    w1, #0x39e3, lsl #16
    str     w1, [sp, #704]
    add     x0, sp, #704
    mov     x1, #4
    bl      SYM(mako_av_classify_revert)
    cmp     x0, #AV_ERR_INVALID_PROOF
    b.ne    .Lfail
    movz    w1, #0x6134
    movk    w1, #0xf719, lsl #16
    str     w1, [sp, #704]
    add     x0, sp, #704
    mov     x1, #36
    bl      SYM(mako_av_classify_revert)
    cmp     x0, #AV_ERR_INVALID_PARENT
    b.ne    .Lfail
    add     x0, sp, #704
    mov     x1, #3
    bl      SYM(mako_av_classify_revert)
    cbnz    x0, .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #768
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proposer_aggregate_verifier
