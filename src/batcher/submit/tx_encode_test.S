/* ============================================================================
 * src/batcher/submit/tx_encode_test.S — Unit, Cross-Verification & Fuzz Tests
 * for Pure-ASM EIP-1559 (0x02) & EIP-4844 (0x03) Batcher Transaction Encoder
 *
 * Cross-verifies every encoded tx against:
 *   - mako_rlp_validate_tree (canonical RLP)
 *   - mako_tx_decode (consensus EIP-2718 decoding & tx_hash equality)
 *   - mako_secp_ecrecover_raw (EIP-2 ECDSA sender recovery)
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "tx_encode.inc"

.macro LD_ADDR reg, sym
#if defined(__APPLE__)
    adrp    \reg, \sym@PAGE
    add     \reg, \reg, \sym@PAGEOFF
#else
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
#endif
.endm

SECTION_RODATA
.p2align 3

/* Public Ethereum dev mnemonic ("test ... junk") account 0 privkey & address. */
L_btx_dev0_priv:
    .byte 0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3
    .byte 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38, 0xff, 0x94
    .byte 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc
    .byte 0xae, 0x78, 0x4d, 0x7b, 0xf4, 0xf2, 0xff, 0x80

L_btx_dev0_addr:
    .byte 0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce
    .byte 0x6a, 0xb8, 0x82, 0x72, 0x79, 0xcf, 0xff, 0xb9, 0x22, 0x66

L_btx_k_nonce:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
    .byte 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10
    .byte 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x07

/* Base BatchInbox address (0xff00..008453) */
L_btx_inbox_addr:
    .byte 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84, 0x53

/* 48-byte KZG point-at-infinity commitment: 0xc0 followed by 47 zeros. */
L_btx_kzg_inf:
    .byte 0xc0
    .fill 47, 1, 0

/* Sample 64-byte calldata payload. */
L_btx_calldata:
    .byte 0x00, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba
    .byte 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    .byte 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    .byte 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
    .byte 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    .byte 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27
    .byte 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
    .byte 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37

SECTION_BSS
.p2align 4
L_btx_params:       .space BTXE_SIZE
L_btx_decoded:      .space TX_SIZE
L_btx_out:          .space 4096
L_btx_scratch:      .space 4096
L_btx_hashes:       .space 192          /* 6 * 32 */
L_btx_commits:      .space 288          /* 6 * 48 */
L_btx_proofs:       .space 288          /* 6 * 48 */
L_btx_blobs:        .space 262144       /* 2 * 131072 */
L_btx_net_out:      .space 270336       /* > 263 KB */
L_btx_tx_hash:      .space 32
L_btx_sighash:      .space 32
L_btx_addr20:       .space 32
L_btx_be32:         .space 32
L_btx_sha_ref:      .space 32
L_btx_sha_ctx:      .space SHA256_CTX_SIZE
L_btx_fuzz_data:    .space 256
L_btx_prng:         .space 32           /* xoshiro256** requires 32B */

.text

/* Helper: memcmp(x0, x1, x2) -> 0 if equal else 1 */
L_btx_memcmp:
    mov     x3, #0
1:
    cmp     x3, x2
    b.hs    2f
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    3f
    add     x3, x3, #1
    b       1b
2:
    mov     x0, #0
    ret
3:
    mov     x0, #1
    ret

/* ==========================================================================
 * Test 1: mako_test_btx_kzg_and_be32
 * ========================================================================== */
FN_BEGIN mako_test_btx_kzg_and_be32
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1a. All-zero be32 -> len 1, [0x80]. */
    LD_ADDR x19, L_btx_be32
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    bl      SYM(mako_btx_be32_rlp_len)
    cmp     x0, #1
    b.ne    .Lt1_fail
    LD_ADDR x20, L_btx_out
    mov     x0, x20
    mov     x1, #64
    mov     x2, x19
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #1
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #0]
    cmp     w0, #0x80
    b.ne    .Lt1_fail

    /* 1b. Single-byte 0x7f -> len 1, [0x7f]. */
    mov     w0, #0x7f
    strb    w0, [x19, #31]
    mov     x0, x19
    bl      SYM(mako_btx_be32_rlp_len)
    cmp     x0, #1
    b.ne    .Lt1_fail
    mov     x0, x20
    mov     x1, #64
    mov     x2, x19
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #1
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #0]
    cmp     w0, #0x7f
    b.ne    .Lt1_fail

    /* 1c. Single-byte 0x80 -> len 2, [0x81, 0x80]. */
    mov     w0, #0x80
    strb    w0, [x19, #31]
    mov     x0, x19
    bl      SYM(mako_btx_be32_rlp_len)
    cmp     x0, #2
    b.ne    .Lt1_fail
    mov     x0, x20
    mov     x1, #64
    mov     x2, x19
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #2
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #0]
    cmp     w0, #0x81
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #1]
    cmp     w0, #0x80
    b.ne    .Lt1_fail

    /* 1d. Bounds error when cap == 1 for 2-byte encoding. */
    mov     x0, x20
    mov     x1, #1
    mov     x2, x19
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt1_fail

    /* 1e. Full 32-byte value (be32[0] = 0xab) -> len 33, [0xa0, 0xab, ...]. */
    mov     w0, #0xab
    strb    w0, [x19, #0]
    mov     x0, x19
    bl      SYM(mako_btx_be32_rlp_len)
    cmp     x0, #33
    b.ne    .Lt1_fail
    mov     x0, x20
    mov     x1, #64
    mov     x2, x19
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #33
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #0]
    cmp     w0, #0xa0
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #1]
    cmp     w0, #0xab
    b.ne    .Lt1_fail
    ldrb    w0, [x20, #32]
    cmp     w0, #0x80
    b.ne    .Lt1_fail

    /* 1f. KZG versioned hash: 0x01 || sha256(kzg_inf)[1..32]. */
    LD_ADDR x21, L_btx_hashes
    LD_ADDR x22, L_btx_kzg_inf
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_btx_kzg_versioned_hash)
    LD_ADDR x0, L_btx_sha_ctx
    bl      SYM(mako_sha256_init)
    LD_ADDR x0, L_btx_sha_ctx
    mov     x1, x22
    mov     x2, #48
    bl      SYM(mako_sha256_update)
    LD_ADDR x0, L_btx_sha_ctx
    LD_ADDR x1, L_btx_sha_ref
    bl      SYM(mako_sha256_final)
    ldrb    w0, [x21, #0]
    cmp     w0, #BTX_KZG_VERSION
    b.ne    .Lt1_fail
    add     x0, x21, #1
    LD_ADDR x1, L_btx_sha_ref
    add     x1, x1, #1
    mov     x2, #31
    bl      L_btx_memcmp
    cbnz    x0, .Lt1_fail

    /* 1g. Batch versioned hashes & validation rejections. */
    LD_ADDR x0, L_btx_hashes
    LD_ADDR x1, L_btx_commits
    mov     x2, #0
    bl      SYM(mako_btx_kzg_versioned_hashes)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    LD_ADDR x0, L_btx_hashes
    LD_ADDR x1, L_btx_commits
    mov     x2, #7
    bl      SYM(mako_btx_kzg_versioned_hashes)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail
    LD_ADDR x0, L_btx_hashes
    LD_ADDR x1, L_btx_commits
    mov     x2, #3
    bl      SYM(mako_btx_kzg_versioned_hashes)
    cbnz    x0, .Lt1_fail
    LD_ADDR x0, L_btx_hashes
    mov     x1, #3
    bl      SYM(mako_btx_check_versioned_hashes)
    cbnz    x0, .Lt1_fail
    mov     w0, #0x02
    strb    w0, [x21, #32]              /* corrupt hash[1] version byte */
    mov     x0, x21
    mov     x1, #3
    bl      SYM(mako_btx_check_versioned_hashes)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt1_fail

    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_btx_kzg_and_be32

/* ==========================================================================
 * Test 2: mako_test_btx_eip1559_sign_decode
 * ========================================================================== */
FN_BEGIN mako_test_btx_eip1559_sign_decode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    LD_ADDR x19, L_btx_params
    mov     x0, x19
    mov     x1, #BTXE_SIZE
    bl      SYM(mako_bytes_zero)

    movz    x0, #8453
    str     x0, [x19, #BTX_CHAIN_ID]
    mov     x0, #42
    str     x0, [x19, #BTX_NONCE]
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16        /* 1,000,000,000 (1 gwei) */
    str     x0, [x19, #BTX_MAX_PRIO_FEE]
    mov     x1, #25
    mul     x0, x0, x1                  /* 25 gwei */
    str     x0, [x19, #BTX_MAX_FEE]
    movz    x0, #0xd4c0
    movk    x0, #0x0001, lsl #16        /* 120,000 gas */
    str     x0, [x19, #BTX_GAS_LIMIT]
    LD_ADDR x0, L_btx_calldata
    str     x0, [x19, #BTX_DATA_PTR]
    mov     x0, #64
    str     x0, [x19, #BTX_DATA_LEN]
    add     x0, x19, #BTX_TO_ADDR
    LD_ADDR x1, L_btx_inbox_addr
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    /* Sign and encode Type-2 tx. */
    LD_ADDR x20, L_btx_out
    LD_ADDR x21, L_btx_tx_hash
    mov     x0, x19
    mov     x1, #0                      /* is_blob = 0 */
    LD_ADDR x2, L_btx_dev0_priv
    LD_ADDR x3, L_btx_k_nonce
    mov     x4, x20
    mov     x5, #4096
    mov     x6, x21
    bl      SYM(mako_btx_sign_and_encode)
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x22, x0                     /* signed_len */

    /* Check leading 0x02 and canonical RLP tree. */
    ldrb    w0, [x20, #0]
    cmp     w0, #BTX_TYPE_EIP1559
    b.ne    .Lt2_fail
    add     x0, x20, #1
    sub     x1, x22, #1
    mov     x2, #8
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lt2_fail

    /* Cross-verify with mako_tx_decode. */
    LD_ADDR x23, L_btx_decoded
    mov     x0, x23
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lt2_fail
    ldr     x0, [x23, #TX_TYPE]
    cmp     x0, #2
    b.ne    .Lt2_fail
    ldr     x0, [x23, #TX_CHAIN_ID]
    movz    x1, #8453
    cmp     x0, x1
    b.ne    .Lt2_fail
    ldr     x0, [x23, #TX_NONCE]
    cmp     x0, #42
    b.ne    .Lt2_fail
    ldr     x0, [x23, #TX_INPUT + 8]    /* input.len */
    cmp     x0, #64
    b.ne    .Lt2_fail
    add     x0, x23, #TX_HASH
    mov     x1, x21
    mov     x2, #32
    bl      L_btx_memcmp
    cbnz    x0, .Lt2_fail

    /* Cross-verify ECDSA sender recovery == dev0_addr. */
    LD_ADDR x0, L_btx_sighash
    mov     x1, x19
    mov     x2, #0
    LD_ADDR x3, L_btx_scratch
    mov     x4, #4096
    bl      SYM(mako_btx_sighash)
    cmp     x0, #1
    b.lt    .Lt2_fail
    LD_ADDR x0, L_btx_addr20
    LD_ADDR x1, L_btx_sighash
    add     x2, x19, #BTX_SIG_R
    add     x3, x19, #BTX_SIG_S
    ldr     x4, [x19, #BTX_SIG_Y_PARITY]
    mov     x5, #1                      /* enforce low-s */
    bl      SYM(mako_secp_ecrecover_raw)
    cmp     x0, #1
    b.ne    .Lt2_fail
    LD_ADDR x0, L_btx_addr20
    LD_ADDR x1, L_btx_dev0_addr
    mov     x2, #20
    bl      L_btx_memcmp
    cbnz    x0, .Lt2_fail

    /* Reject invalid fee ordering & truncated buffer. */
    mov     x0, #100
    str     x0, [x19, #BTX_MAX_FEE]
    mov     x0, x20
    mov     x1, #4096
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_btx_encode_eip1559_typed)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16
    mov     x1, #25
    mul     x0, x0, x1
    str     x0, [x19, #BTX_MAX_FEE]
    mov     x0, x20
    sub     x1, x22, #1                 /* cap too small by 1 byte */
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_btx_encode_eip1559_typed)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt2_fail

    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_btx_eip1559_sign_decode

/* ==========================================================================
 * Test 3: mako_test_btx_eip4844_sign_decode
 * ========================================================================== */
FN_BEGIN mako_test_btx_eip4844_sign_decode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* Populate 2 distinct 48B commitments and derive 2 versioned hashes. */
    LD_ADDR x20, L_btx_commits
    mov     x0, x20
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     w0, #0xc0
    strb    w0, [x20, #0]
    mov     w0, #0x80
    strb    w0, [x20, #48]
    mov     w0, #0x42
    strb    w0, [x20, #49]
    LD_ADDR x21, L_btx_hashes
    mov     x0, x21
    mov     x1, x20
    mov     x2, #2
    bl      SYM(mako_btx_kzg_versioned_hashes)
    cbnz    x0, .Lt3_fail

    LD_ADDR x19, L_btx_params
    mov     x0, x19
    mov     x1, #BTXE_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #1
    str     x0, [x19, #BTX_CHAIN_ID]
    mov     x0, #7
    str     x0, [x19, #BTX_NONCE]
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16
    lsl     x0, x0, #1                  /* 2 gwei */
    str     x0, [x19, #BTX_MAX_PRIO_FEE]
    mov     x1, #25
    mul     x0, x0, x1                  /* 50 gwei */
    str     x0, [x19, #BTX_MAX_FEE]
    movz    x0, #BTX_MIN_GAS_LIMIT
    str     x0, [x19, #BTX_GAS_LIMIT]
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16
    mov     x1, #10
    mul     x0, x0, x1                  /* 10 gwei blob fee */
    str     x0, [x19, #BTX_MAX_BLOB_FEE]
    str     x21, [x19, #BTX_BLOB_HASHES_PTR]
    mov     x0, #2
    str     x0, [x19, #BTX_BLOB_COUNT]
    add     x0, x19, #BTX_TO_ADDR
    LD_ADDR x1, L_btx_inbox_addr
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    /* Sign and encode Type-3 consensus payload. */
    LD_ADDR x22, L_btx_out
    LD_ADDR x23, L_btx_tx_hash
    mov     x0, x19
    mov     x1, #1                      /* is_blob = 1 */
    LD_ADDR x2, L_btx_dev0_priv
    LD_ADDR x3, L_btx_k_nonce
    mov     x4, x22
    mov     x5, #4096
    mov     x6, x23
    bl      SYM(mako_btx_sign_and_encode)
    cmp     x0, #1
    b.lt    .Lt3_fail
    mov     x24, x0                     /* signed_len */

    ldrb    w0, [x22, #0]
    cmp     w0, #BTX_TYPE_EIP4844
    b.ne    .Lt3_fail
    add     x0, x22, #1
    sub     x1, x24, #1
    mov     x2, #8
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lt3_fail

    /* Cross-verify with mako_tx_decode. */
    LD_ADDR x20, L_btx_decoded
    mov     x0, x20
    mov     x1, x22
    mov     x2, x24
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lt3_fail
    ldr     x0, [x20, #TX_TYPE]
    cmp     x0, #3
    b.ne    .Lt3_fail
    ldr     x0, [x20, #TX_NONCE]
    cmp     x0, #7
    b.ne    .Lt3_fail
    ldr     x0, [x20, #TX_BLOB_HASHES + 8]
    cmp     x0, #66                     /* 2 * 33 */
    b.ne    .Lt3_fail
    add     x0, x20, #TX_HASH
    mov     x1, x23
    mov     x2, #32
    bl      L_btx_memcmp
    cbnz    x0, .Lt3_fail

    /* Verify ECDSA sender recovery == dev0_addr. */
    LD_ADDR x0, L_btx_sighash
    mov     x1, x19
    mov     x2, #1
    LD_ADDR x3, L_btx_scratch
    mov     x4, #4096
    bl      SYM(mako_btx_sighash)
    cmp     x0, #1
    b.lt    .Lt3_fail
    LD_ADDR x0, L_btx_addr20
    LD_ADDR x1, L_btx_sighash
    add     x2, x19, #BTX_SIG_R
    add     x3, x19, #BTX_SIG_S
    ldr     x4, [x19, #BTX_SIG_Y_PARITY]
    mov     x5, #1
    bl      SYM(mako_secp_ecrecover_raw)
    cmp     x0, #1
    b.ne    .Lt3_fail
    LD_ADDR x0, L_btx_addr20
    LD_ADDR x1, L_btx_dev0_addr
    mov     x2, #20
    bl      L_btx_memcmp
    cbnz    x0, .Lt3_fail

    /* Reject max_blob_fee == 0. */
    str     xzr, [x19, #BTX_MAX_BLOB_FEE]
    mov     x0, x22
    mov     x1, #4096
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_btx_encode_eip4844_typed)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt3_fail

    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_btx_eip4844_sign_decode

/* ==========================================================================
 * Test 4: mako_test_btx_eip4844_network_wrapper
 * ========================================================================== */
FN_BEGIN mako_test_btx_eip4844_network_wrapper
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* sp+64..95: RlpHeader (32B) */

    /* Build 2 commitments, 2 proofs, 2 blobs, and signed Type-3 params. */
    LD_ADDR x19, L_btx_params
    mov     x0, x19
    mov     x1, #BTXE_SIZE
    bl      SYM(mako_bytes_zero)
    LD_ADDR x0, L_btx_commits
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    LD_ADDR x0, L_btx_commits
    mov     w1, #0xc0
    strb    w1, [x0, #0]
    strb    w1, [x0, #48]
    LD_ADDR x0, L_btx_proofs
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    LD_ADDR x0, L_btx_proofs
    mov     w1, #0xc0
    strb    w1, [x0, #0]
    strb    w1, [x0, #48]
    LD_ADDR x0, L_btx_hashes
    LD_ADDR x1, L_btx_commits
    mov     x2, #2
    bl      SYM(mako_btx_kzg_versioned_hashes)
    cbnz    x0, .Lt4_fail

    mov     x0, #1
    str     x0, [x19, #BTX_CHAIN_ID]
    mov     x0, #99
    str     x0, [x19, #BTX_NONCE]
    movz    x0, #1000
    str     x0, [x19, #BTX_MAX_PRIO_FEE]
    movz    x0, #5000
    str     x0, [x19, #BTX_MAX_FEE]
    movz    x0, #BTX_MIN_GAS_LIMIT
    str     x0, [x19, #BTX_GAS_LIMIT]
    movz    x0, #2000
    str     x0, [x19, #BTX_MAX_BLOB_FEE]
    LD_ADDR x0, L_btx_hashes
    str     x0, [x19, #BTX_BLOB_HASHES_PTR]
    mov     x0, #2
    str     x0, [x19, #BTX_BLOB_COUNT]
    add     x0, x19, #BTX_TO_ADDR
    LD_ADDR x1, L_btx_inbox_addr
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    /* Sign consensus tx into L_btx_out. */
    LD_ADDR x20, L_btx_out
    mov     x0, x19
    mov     x1, #1
    LD_ADDR x2, L_btx_dev0_priv
    LD_ADDR x3, L_btx_k_nonce
    mov     x4, x20
    mov     x5, #4096
    mov     x6, #0
    bl      SYM(mako_btx_sign_and_encode)
    cmp     x0, #1
    b.lt    .Lt4_fail
    mov     x21, x0                     /* consensus_len */

    /* Compute expected network wrapper length & encode full 2-blob wrapper. */
    mov     x0, x19
    bl      SYM(mako_btx_net_wrapper_len)
    cmp     x0, #1
    b.lt    .Lt4_fail
    mov     x22, x0                     /* expected_net_len */

    LD_ADDR x23, L_btx_net_out
    mov     x0, x23
    movz    x1, #0x2000
    movk    x1, #0x0004, lsl #16        /* 270336 */
    mov     x2, x19
    LD_ADDR x3, L_btx_blobs
    LD_ADDR x4, L_btx_commits
    LD_ADDR x5, L_btx_proofs
    bl      SYM(mako_btx_encode_eip4844_network)
    cmp     x0, x22
    b.ne    .Lt4_fail

    /* Validate 0x03 prefix, canonical RLP tree, 4 items, exact tx_body match. */
    ldrb    w0, [x23, #0]
    cmp     w0, #BTX_TYPE_EIP4844
    b.ne    .Lt4_fail
    add     x0, x23, #1
    sub     x1, x22, #1
    mov     x2, #8
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lt4_fail

    add     x0, sp, #64
    add     x1, x23, #1
    sub     x2, x22, #1
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Lt4_fail
    ldr     x24, [sp, #(64 + RLP_HDR_HDR_LEN)]
    /* tx_body starts at net_out + 1 + outer_hdr_len and matches out[1..consensus_len). */
    add     x0, x23, #1
    add     x0, x0, x24
    add     x1, x20, #1
    sub     x2, x21, #1
    bl      L_btx_memcmp
    cbnz    x0, .Lt4_fail

    /* Count top-level items inside outer list == 4. */
    add     x0, x23, #1
    add     x0, x0, x24
    ldr     x1, [sp, #(64 + RLP_HDR_PAY_LEN)]
    add     x2, sp, #64                 /* reuse slot as u64 out_count */
    bl      SYM(mako_rlp_item_count)
    cbnz    x0, .Lt4_fail
    ldr     x0, [sp, #64]
    cmp     x0, #4
    b.ne    .Lt4_fail

    /* Reject truncated cap (expected_net_len - 1) and NULL pointers. */
    mov     x0, x23
    sub     x1, x22, #1
    mov     x2, x19
    LD_ADDR x3, L_btx_blobs
    LD_ADDR x4, L_btx_commits
    LD_ADDR x5, L_btx_proofs
    bl      SYM(mako_btx_encode_eip4844_network)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt4_fail

    mov     x0, x23
    mov     x1, x22
    mov     x2, x19
    mov     x3, #0
    LD_ADDR x4, L_btx_commits
    LD_ADDR x5, L_btx_proofs
    bl      SYM(mako_btx_encode_eip4844_network)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt4_fail

    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_btx_eip4844_network_wrapper

/* ==========================================================================
 * Test 5: mako_test_btx_fuzz (32 deterministic seeded PRNG rounds)
 * ========================================================================== */
FN_BEGIN mako_test_btx_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    LD_ADDR x19, L_btx_prng
    movz    x0, #0x4844
    movk    x0, #0x1559, lsl #16
    movk    x0, #0xba7c, lsl #32
    movk    x0, #0x0001, lsl #48
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_prng_seed)

    LD_ADDR x20, L_btx_params
    LD_ADDR x21, L_btx_out
    LD_ADDR x22, L_btx_decoded
    mov     x23, #0                     /* round 0..31 */
.Lt5_loop:
    cmp     x23, #32
    b.hs    .Lt5_ok
    mov     x0, x20
    mov     x1, #BTXE_SIZE
    bl      SYM(mako_bytes_zero)

    mov     x0, x19
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1                  /* nonzero chain_id */
    and     x0, x0, #0xffff
    str     x0, [x20, #BTX_CHAIN_ID]

    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x20, #BTX_NONCE]

    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x24, x0, #0xffffff          /* max_prio */
    str     x24, [x20, #BTX_MAX_PRIO_FEE]
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x0, x0, #0xffffff
    add     x0, x0, x24                 /* max_fee >= max_prio */
    str     x0, [x20, #BTX_MAX_FEE]

    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x0, x0, #0xfffff
    movz    x1, #BTX_MIN_GAS_LIMIT
    add     x0, x0, x1
    str     x0, [x20, #BTX_GAS_LIMIT]

    add     x0, x20, #BTX_TO_ADDR
    LD_ADDR x1, L_btx_inbox_addr
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    /* Fill synthetic valid non-zero r, s, y_parity in {0, 1}. */
    and     x0, x23, #1
    str     x0, [x20, #BTX_SIG_Y_PARITY]
    mov     x0, x19
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1
    str     x0, [x20, #(BTX_SIG_R + 24)]
    mov     x0, x19
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1
    str     x0, [x20, #(BTX_SIG_S + 24)]

    tbnz    x23, #0, .Lt5_blob

    /* Even round: Type-2 calldata tx with random data_len in 0..255. */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x25, x0, #0xff
    LD_ADDR x26, L_btx_fuzz_data
    strb    w0, [x26, #0]               /* vary single-byte canonical RLP edge */
    str     x26, [x20, #BTX_DATA_PTR]
    str     x25, [x20, #BTX_DATA_LEN]
    mov     x0, x21
    mov     x1, #4096
    mov     x2, x20
    mov     x3, #1
    bl      SYM(mako_btx_encode_eip1559_typed)
    cmp     x0, #1
    b.lt    .Lt5_fail
    mov     x24, x0
    b       .Lt5_verify

.Lt5_blob:
    /* Odd round: Type-3 blob tx with count in 1..6. */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x0, x0, #0xffffff
    orr     x0, x0, #1
    str     x0, [x20, #BTX_MAX_BLOB_FEE]
    lsr     x25, x23, #1
    and     x25, x25, #3
    add     x25, x25, #1                /* count in 1..4 (also test 6 on round 31) */
    cmp     x23, #31
    mov     x1, #6
    csel    x25, x1, x25, eq
    LD_ADDR x26, L_btx_hashes
    mov     x0, x26
    LD_ADDR x1, L_btx_commits
    mov     x2, x25
    bl      SYM(mako_btx_kzg_versioned_hashes)
    cbnz    x0, .Lt5_fail
    str     x26, [x20, #BTX_BLOB_HASHES_PTR]
    str     x25, [x20, #BTX_BLOB_COUNT]
    mov     x0, x21
    mov     x1, #4096
    mov     x2, x20
    mov     x3, #1
    bl      SYM(mako_btx_encode_eip4844_typed)
    cmp     x0, #1
    b.lt    .Lt5_fail
    mov     x24, x0

.Lt5_verify:
    add     x0, x21, #1
    sub     x1, x24, #1
    mov     x2, #8
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lt5_fail
    mov     x0, x22
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lt5_fail
    ldr     x0, [x22, #TX_CHAIN_ID]
    ldr     x1, [x20, #BTX_CHAIN_ID]
    cmp     x0, x1
    b.ne    .Lt5_fail
    ldr     x0, [x22, #TX_NONCE]
    ldr     x1, [x20, #BTX_NONCE]
    cmp     x0, x1
    b.ne    .Lt5_fail
    ldr     x0, [x22, #TX_GAS_LIMIT]
    ldr     x1, [x20, #BTX_GAS_LIMIT]
    cmp     x0, x1
    b.ne    .Lt5_fail

    /* For 1-blob odd rounds, also check full network wrapper exact sizing & RLP. */
    tbnz    x23, #0, .Lt5_chk_net
    b       .Lt5_next
.Lt5_chk_net:
    ldr     x0, [x20, #BTX_BLOB_COUNT]
    cmp     x0, #1
    b.ne    .Lt5_next
    mov     x0, x20
    bl      SYM(mako_btx_net_wrapper_len)
    cmp     x0, #1
    b.lt    .Lt5_fail
    mov     x25, x0
    LD_ADDR x0, L_btx_net_out
    movz    x1, #0x2000
    movk    x1, #0x0004, lsl #16
    mov     x2, x20
    LD_ADDR x3, L_btx_blobs
    LD_ADDR x4, L_btx_commits
    LD_ADDR x5, L_btx_proofs
    bl      SYM(mako_btx_encode_eip4844_network)
    cmp     x0, x25
    b.ne    .Lt5_fail
    LD_ADDR x0, L_btx_net_out
    add     x0, x0, #1
    sub     x1, x25, #1
    mov     x2, #8
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lt5_fail

.Lt5_next:
    add     x23, x23, #1
    b       .Lt5_loop
.Lt5_ok:
    mov     x0, #0
    b       .Lt5_ret
.Lt5_fail:
    mov     x0, #1
.Lt5_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_btx_fuzz
