/* Native AArch64 E2E tests for real secp256k1 P2P envelope sign/verify + SeenCache. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
/* Public Ethereum dev mnemonic ("test ... junk") account 0 keypair:
 * address = 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266 */
L_p2p_dev0_priv:
    .byte 0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3
    .byte 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38, 0xff, 0x94
    .byte 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc
    .byte 0xae, 0x78, 0x4d, 0x7b, 0xf4, 0xf2, 0xff, 0x80
L_p2p_dev0_addr:
    .byte 0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce
    .byte 0x6a, 0xb8, 0x82, 0x72, 0x79, 0xcf, 0xff, 0xb9, 0x22, 0x66
L_p2p_wrong_addr:
    .fill 20, 1, 0x42
L_p2p_nonce_k:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
    .byte 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09
    .byte 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20
L_p2p_payload:
    .ascii "base-l2-unsafe-payload-200ms"

SECTION_BSS
.p2align 4
L_p2p_seen:
    .space SEEN_SIZE
L_p2p_raw_env:
    .space 128
L_p2p_snappy_wire:
    .space 192
L_p2p_decomp:
    .space 128

/* Test: Full E2E secp256k1 sign -> Snappy frame -> decode -> ecrecover verify + SeenCache. */
FN_BEGIN mako_test_consensus_p2p_secp_auth
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* env_view=[sp,#32](24B), hash=[sp,#64](32B) */
    ADR_PAGE(x19, L_p2p_raw_env)
    ADD_PAGEOFF(x19, L_p2p_raw_env)

    /* 1. Sign L_p2p_payload (28B) for Base Mainnet (8453) directly into raw_env[0..65]. */
    mov     x0, x19
    movz    x1, #8453
    ADR_PAGE(x2, L_p2p_payload)
    ADD_PAGEOFF(x2, L_p2p_payload)
    mov     x3, #28
    ADR_PAGE(x4, L_p2p_dev0_priv)
    ADD_PAGEOFF(x4, L_p2p_dev0_priv)
    ADR_PAGE(x5, L_p2p_nonce_k)
    ADD_PAGEOFF(x5, L_p2p_nonce_k)
    bl      SYM(mako_p2p_sign_envelope)
    cbnz    x0, .Lpsa_fail

    /* Copy 28B payload to raw_env[65..93], Snappy-encode -> Snappy-decode -> split envelope! */
    add     x0, x19, #65
    ADR_PAGE(x1, L_p2p_payload)
    ADD_PAGEOFF(x1, L_p2p_payload)
    mov     x2, #28
    bl      SYM(mako_batcher_memcpy)

    ADR_PAGE(x0, L_p2p_snappy_wire)
    ADD_PAGEOFF(x0, L_p2p_snappy_wire)
    mov     x1, #192
    mov     x2, x19
    mov     x3, #93
    bl      SYM(mako_snappy_encode_literal)
    tbnz    x0, #63, .Lpsa_fail
    mov     x3, x0

    ADR_PAGE(x0, L_p2p_decomp)
    ADD_PAGEOFF(x0, L_p2p_decomp)
    mov     x1, #128
    ADR_PAGE(x2, L_p2p_snappy_wire)
    ADD_PAGEOFF(x2, L_p2p_snappy_wire)
    bl      SYM(mako_snappy_decode_raw)
    cmp     x0, #93
    b.ne    .Lpsa_fail

    add     x0, sp, #32
    ADR_PAGE(x1, L_p2p_decomp)
    ADD_PAGEOFF(x1, L_p2p_decomp)
    mov     x2, #93
    bl      SYM(mako_p2p_envelope_split)
    cbnz    x0, .Lpsa_fail

    /* 2. Verify recovered signer == dev0_addr on Base Mainnet (8453) -> MAKO_OK! */
    ldr     x0, [sp, #(32 + P2PENV_SIG_PTR)]
    movz    x1, #8453
    ldr     x2, [sp, #(32 + P2PENV_PAYLOAD_PTR)]
    ldr     x3, [sp, #(32 + P2PENV_PAYLOAD_LEN)]
    ADR_PAGE(x4, L_p2p_dev0_addr)
    ADD_PAGEOFF(x4, L_p2p_dev0_addr)
    bl      SYM(mako_p2p_verify_envelope)
    cbnz    x0, .Lpsa_fail

    /* 3. Wrong chain_id (8454) -> MUST fail with MAKO_ERR_CRYPTO (-15)! */
    ldr     x0, [sp, #(32 + P2PENV_SIG_PTR)]
    movz    x1, #8454
    ldr     x2, [sp, #(32 + P2PENV_PAYLOAD_PTR)]
    ldr     x3, [sp, #(32 + P2PENV_PAYLOAD_LEN)]
    ADR_PAGE(x4, L_p2p_dev0_addr)
    ADD_PAGEOFF(x4, L_p2p_dev0_addr)
    bl      SYM(mako_p2p_verify_envelope)
    cmn     x0, #15
    b.ne    .Lpsa_fail

    /* 4. Wrong expected signer -> MUST fail with MAKO_ERR_CRYPTO (-15)! */
    ldr     x0, [sp, #(32 + P2PENV_SIG_PTR)]
    movz    x1, #8453
    ldr     x2, [sp, #(32 + P2PENV_PAYLOAD_PTR)]
    ldr     x3, [sp, #(32 + P2PENV_PAYLOAD_LEN)]
    ADR_PAGE(x4, L_p2p_wrong_addr)
    ADD_PAGEOFF(x4, L_p2p_wrong_addr)
    bl      SYM(mako_p2p_verify_envelope)
    cmn     x0, #15
    b.ne    .Lpsa_fail

    /* 5. SeenCache: 5 distinct hashes at height 100 accepted; duplicate -> -1; 6th -> -14! */
    ADR_PAGE(x19, L_p2p_seen)
    ADD_PAGEOFF(x19, L_p2p_seen)
    mov     x0, x19
    bl      SYM(mako_p2p_seen_init)
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x20, #1
.Lpsa_seen5:
    str     x20, [sp, #64]
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #64
    bl      SYM(mako_p2p_seen_check_and_insert)
    cbnz    x0, .Lpsa_fail
    add     x20, x20, #1
    cmp     x20, #6
    b.lo    .Lpsa_seen5

    /* Duplicate hash #1 -> MAKO_ERR_INVALID (-1) */
    mov     x0, #1
    str     x0, [sp, #64]
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #64
    bl      SYM(mako_p2p_seen_check_and_insert)
    cmn     x0, #1
    b.ne    .Lpsa_fail

    /* 6th distinct hash at height 100 -> MAKO_ERR_FULL (-14, TooManyBlocks) */
    mov     x0, #6
    str     x0, [sp, #64]
    mov     x0, x19
    mov     x1, #100
    add     x2, sp, #64
    bl      SYM(mako_p2p_seen_check_and_insert)
    cmn     x0, #14
    b.ne    .Lpsa_fail

    /* Hash #6 at height 101 -> ACCEPTED! */
    mov     x0, x19
    mov     x1, #101
    add     x2, sp, #64
    bl      SYM(mako_p2p_seen_check_and_insert)
    cbnz    x0, .Lpsa_fail

    mov     x0, #0
    b       .Lpsa_done
.Lpsa_fail:
    mov     x0, #1
.Lpsa_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_consensus_p2p_secp_auth
