/* ============================================================================
 * src/batcher/submit/tx_encode.S — Pure-ASM EIP-4844 (0x03) & EIP-1559 (0x02)
 * Batcher Transaction RLP, Signing-Hash, ECDSA Signer & Network-Wrapper Codec
 *
 * Reuses verified src/common/{rlp,crypto} primitives:
 *   - mako_rlp_header_len, mako_rlp_u64_len, mako_rlp_bytes_len
 *   - mako_rlp_encode_list_header, mako_rlp_encode_u64, mako_rlp_encode_addr
 *   - mako_rlp_encode_b256, mako_rlp_encode_bytes
 *   - mako_sha256_init, mako_sha256_update, mako_sha256_final
 *   - mako_keccak256, mako_secp_ecdsa_sign, mako_bytes_copy
 *   - mako_channel_load_u64, mako_channel_store_u64, mako_batcher_load_u8/store_u8
 *
 * Exports (24 formally verified functions):
 *   1.  mako_btx_be32_rlp_len
 *   2.  mako_btx_encode_be32_uint
 *   3.  mako_btx_kzg_versioned_hash
 *   4.  mako_btx_kzg_versioned_hashes
 *   5.  mako_btx_check_versioned_hashes
 *   6.  mako_btx_validate_common
 *   7.  mako_btx_sig_payload_len
 *   8.  mako_btx_base_fields_len
 *   9.  mako_btx_blob_extra_len
 *   10. mako_btx_write_base_fields
 *   11. mako_btx_write_blob_hashes_list
 *   12. mako_btx_write_sig_fields
 *   13. mako_btx_encode_eip1559_body
 *   14. mako_btx_encode_eip4844_body
 *   15. mako_btx_encode_eip1559_typed
 *   16. mako_btx_encode_eip4844_typed
 *   17. mako_btx_sighash
 *   18. mako_btx_store_sig65
 *   19. mako_btx_sign_and_encode
 *   20. mako_btx_write_fixed_items_list
 *   21. mako_btx_net_outer_payload_len
 *   22. mako_btx_net_wrapper_len
 *   23. mako_btx_encode_eip4844_network
 *   24. mako_btx_write_sidecar_lists
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "tx_encode.inc"

.text

/* --------------------------------------------------------------------------
 * 1. u64 mako_btx_be32_rlp_len(const u8 be32[32]) -> 1..33
 *    Canonical RLP byte length of a big-endian 256-bit unsigned integer.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_be32_rlp_len
    mov     x1, #0                      /* i = 0..31 */
.Lb32l_scan:
    cmp     x1, #32
    b.hs    .Lb32l_one
    ldrb    w2, [x0, x1]
    cbnz    w2, .Lb32l_found
    add     x1, x1, #1
    b       .Lb32l_scan
.Lb32l_found:
    cmp     x1, #31
    b.ne    .Lb32l_multi
    cmp     w2, #0x80
    b.lo    .Lb32l_one
.Lb32l_multi:
    mov     x3, #33
    sub     x0, x3, x1                  /* (32 - i) + 1 in 2..33 */
    ret
.Lb32l_one:
    mov     x0, #1
    ret
FN_END mako_btx_be32_rlp_len

/* --------------------------------------------------------------------------
 * 2. i64 mako_btx_encode_be32_uint(u8 *dst, u64 cap, const u8 be32[32])
 *    Canonical RLP encoder for big-endian 256-bit unsigned integer (r / s).
 *    Returns bytes written (1..33) or MAKO_ERR_BOUNDS. dst and be32 disjoint.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_encode_be32_uint
    mov     x3, #0                      /* i = 0..31 */
.Lb32e_scan:
    cmp     x3, #32
    b.hs    .Lb32e_zero
    ldrb    w4, [x2, x3]
    cbnz    w4, .Lb32e_found
    add     x3, x3, #1
    b       .Lb32e_scan
.Lb32e_zero:
    cmp     x1, #1
    b.lo    .Lb32e_bounds
    mov     w4, #0x80
    strb    w4, [x0, #0]
    mov     x0, #1
    ret
.Lb32e_found:
    cmp     x3, #31
    b.ne    .Lb32e_multi
    cmp     w4, #0x80
    b.hs    .Lb32e_multi
    cmp     x1, #1
    b.lo    .Lb32e_bounds
    strb    w4, [x0, #0]
    mov     x0, #1
    ret
.Lb32e_multi:
    mov     x5, #32
    sub     x5, x5, x3                  /* n = 32 - i in 1..32 */
    add     x6, x5, #1                  /* tot = n + 1 in 2..33 */
    cmp     x1, x6
    b.lo    .Lb32e_bounds
    add     x7, x5, #0x80
    strb    w7, [x0, #0]
    mov     x7, #0                      /* j = 0..n-1 */
.Lb32e_copy:
    cmp     x7, x5
    b.hs    .Lb32e_done
    add     x8, x3, x7
    ldrb    w4, [x2, x8]
    add     x8, x7, #1
    strb    w4, [x0, x8]
    add     x7, x7, #1
    b       .Lb32e_copy
.Lb32e_done:
    mov     x0, x6
    ret
.Lb32e_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_btx_encode_be32_uint

/* --------------------------------------------------------------------------
 * 3. void mako_btx_kzg_versioned_hash(u8 out32[32], const u8 commitment[48])
 *    EIP-4844: out32 = 0x01 || sha256(commitment[0..48))[1..32].
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_kzg_versioned_hash
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* out32 */
    mov     x20, x1                     /* commitment */
    add     x0, sp, #32                 /* Sha256Ctx (112B at sp+32..144) */
    bl      SYM(mako_sha256_init)
    add     x0, sp, #32
    mov     x1, x20
    mov     x2, #BTX_KZG_BYTES
    bl      SYM(mako_sha256_update)
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_sha256_final)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #BTX_KZG_VERSION
    bl      SYM(mako_batcher_store_u8)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_btx_kzg_versioned_hash

/* --------------------------------------------------------------------------
 * 4. i64 mako_btx_kzg_versioned_hashes(u8 *out_hashes,
 *        const u8 *commitments, u64 count) -> MAKO_OK or MAKO_ERR_INVALID
 *    Computes count (1..6) versioned hashes from 48B KZG commitments.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_kzg_versioned_hashes
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x2, .Lvh_bad
    cmp     x2, #BTX_MAX_BLOBS
    b.hi    .Lvh_bad
    mov     x19, x0                     /* out_hashes */
    mov     x20, x1                     /* commitments */
    mov     x21, x2                     /* count */
    mov     x22, #0                     /* idx */
.Lvh_loop:
    cmp     x22, x21
    b.hs    .Lvh_ok
    lsl     x0, x22, #5                 /* idx * 32 */
    add     x0, x19, x0
    add     x1, x22, x22, lsl #1        /* idx * 3 */
    lsl     x1, x1, #4                  /* idx * 48 */
    add     x1, x20, x1
    bl      SYM(mako_btx_kzg_versioned_hash)
    add     x22, x22, #1
    b       .Lvh_loop
.Lvh_ok:
    mov     x0, #MAKO_OK
    b       .Lvh_ret
.Lvh_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lvh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_kzg_versioned_hashes

/* --------------------------------------------------------------------------
 * 5. i64 mako_btx_check_versioned_hashes(const u8 *hashes, u64 count)
 *    Validates 1 <= count <= 6 and hashes[i*32] == 0x01 for all i < count.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_check_versioned_hashes
    cbz     x1, .Lcvh_bad
    cmp     x1, #BTX_MAX_BLOBS
    b.hi    .Lcvh_bad
    mov     x2, #0
.Lcvh_loop:
    cmp     x2, x1
    b.hs    .Lcvh_ok
    lsl     x3, x2, #5
    ldrb    w4, [x0, x3]
    cmp     w4, #BTX_KZG_VERSION
    b.ne    .Lcvh_bad
    add     x2, x2, #1
    b       .Lcvh_loop
.Lcvh_ok:
    mov     x0, #MAKO_OK
    ret
.Lcvh_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_check_versioned_hashes

/* --------------------------------------------------------------------------
 * 6. i64 mako_btx_validate_common(const BatcherTxParams *p, u64 is_blob)
 *    Validates chain_id, gas_limit, fee ordering, data_len cap, and blob
 *    fields (count in 1..6, max_blob_fee > 0, 0x01 versioned-hash prefix).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_validate_common
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* is_blob */
    mov     x1, #BTX_CHAIN_ID
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lvc_bad
    mov     x0, x19
    mov     x1, #BTX_GAS_LIMIT
    bl      SYM(mako_channel_load_u64)
    movz    x2, #BTX_MIN_GAS_LIMIT
    cmp     x0, x2
    b.lo    .Lvc_bad
    mov     x0, x19
    mov     x1, #BTX_MAX_PRIO_FEE
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BTX_MAX_FEE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x21
    b.lo    .Lvc_bad
    mov     x0, x19
    mov     x1, #BTX_DATA_LEN
    bl      SYM(mako_channel_load_u64)
    movz    x2, #(BTX_MAX_DATA_LEN >> 16), lsl #16
    cmp     x0, x2
    b.hi    .Lvc_bad
    cbz     x20, .Lvc_calldata
    mov     x0, x19
    mov     x1, #BTX_MAX_BLOB_FEE
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lvc_bad
    mov     x0, x19
    mov     x1, #BTX_BLOB_HASHES_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    cbz     x21, .Lvc_bad
    mov     x0, x19
    mov     x1, #BTX_BLOB_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x21
    bl      SYM(mako_btx_check_versioned_hashes)
    b       .Lvc_ret
.Lvc_calldata:
    mov     x0, x19
    mov     x1, #BTX_BLOB_COUNT
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lvc_bad
    mov     x0, #MAKO_OK
    b       .Lvc_ret
.Lvc_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lvc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_validate_common

/* --------------------------------------------------------------------------
 * 7. u64 mako_btx_sig_payload_len(const BatcherTxParams *p) -> 3..67
 *    Exact RLP byte length of [y_parity (1B), r (1..33B), s (1..33B)].
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_sig_payload_len
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x0, x19, #BTX_SIG_R
    bl      SYM(mako_btx_be32_rlp_len)
    add     x20, x0, #1                 /* 1 (y_parity) + len(r) */
    add     x0, x19, #BTX_SIG_S
    bl      SYM(mako_btx_be32_rlp_len)
    add     x0, x20, x0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_btx_sig_payload_len

/* --------------------------------------------------------------------------
 * 8. u64 mako_btx_base_fields_len(const BatcherTxParams *p)
 *    Exact RLP payload length of the 9 shared EIP-1559/EIP-4844 fields:
 *    [chain_id, nonce, max_prio, max_fee, gas_limit, to(21), 0(1), data, [](1)].
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_base_fields_len
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, #BTX_FIXED_BASE_OVERHEAD
    mov     x1, #BTX_CHAIN_ID
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x20, x20, x0
    mov     x0, x19
    mov     x1, #BTX_NONCE
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x20, x20, x0
    mov     x0, x19
    mov     x1, #BTX_MAX_PRIO_FEE
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x20, x20, x0
    mov     x0, x19
    mov     x1, #BTX_MAX_FEE
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x20, x20, x0
    mov     x0, x19
    mov     x1, #BTX_GAS_LIMIT
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x20, x20, x0
    mov     x0, x19
    mov     x1, #BTX_DATA_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #BTX_DATA_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x21
    bl      SYM(mako_rlp_bytes_len)
    add     x0, x20, x0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_base_fields_len

/* --------------------------------------------------------------------------
 * 9. u64 mako_btx_blob_extra_len(const BatcherTxParams *p)
 *    Exact RLP length of [max_fee_per_blob_gas, rlp(blob_versioned_hashes)].
 *    Requires blob_count <= BTX_MAX_BLOBS (6).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_blob_extra_len
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x1, #BTX_MAX_BLOB_FEE
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    mov     x20, x0
    mov     x0, x19
    mov     x1, #BTX_BLOB_COUNT
    bl      SYM(mako_channel_load_u64)
    add     x21, x0, x0, lsl #5         /* count * 33 */
    mov     x0, x21
    bl      SYM(mako_rlp_header_len)
    add     x0, x0, x21
    add     x0, x0, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_blob_extra_len

/* --------------------------------------------------------------------------
 * 10. i64 mako_btx_write_base_fields(u8 *dst, u64 cap,
 *         const BatcherTxParams *p) -> bytes written or MAKO_ERR_BOUNDS
 *     Encodes the 9 shared RLP fields in canonical EIP-1559/4844 order.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_write_base_fields
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* p */
    mov     x22, #0                     /* total written */
    mov     x23, #0                     /* field offset 0,8,16,24,32 */
.Lwbf_u64_loop:
    cmp     x23, #40
    b.hs    .Lwbf_to
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #0
    b.lt    .Lwbf_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x22, x22, x0
    add     x23, x23, #8
    b       .Lwbf_u64_loop
.Lwbf_to:
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #BTX_TO_ADDR
    bl      SYM(mako_rlp_encode_addr)
    cmp     x0, #0
    b.lt    .Lwbf_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x22, x22, x0
    cbz     x20, .Lwbf_bounds
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0x80                   /* value = 0 */
    bl      SYM(mako_batcher_store_u8)
    add     x19, x19, #1
    sub     x20, x20, #1
    add     x22, x22, #1
    mov     x0, x21
    mov     x1, #BTX_DATA_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x21
    mov     x1, #BTX_DATA_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #0
    b.lt    .Lwbf_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x22, x22, x0
    cbz     x20, .Lwbf_bounds
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0xc0                   /* accessList = [] */
    bl      SYM(mako_batcher_store_u8)
    add     x0, x22, #1
    b       .Lwbf_ret
.Lwbf_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lwbf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_write_base_fields

/* --------------------------------------------------------------------------
 * 11. i64 mako_btx_write_blob_hashes_list(u8 *dst, u64 cap,
 *         const u8 *hashes, u64 count) -> bytes written or err
 *     Writes canonical RLP list of count (1..6) 32-byte versioned hashes.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_write_blob_hashes_list
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x3, .Lwbh_bad
    cmp     x3, #BTX_MAX_BLOBS
    b.hi    .Lwbh_bad
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* hashes */
    mov     x22, x3                     /* count */
    add     x2, x22, x22, lsl #5        /* count * 33 */
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Lwbh_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    mov     x23, x0                     /* total */
    mov     x24, #0                     /* i */
.Lwbh_loop:
    cmp     x24, x22
    b.hs    .Lwbh_done
    mov     x0, x19
    mov     x1, x20
    lsl     x2, x24, #5
    add     x2, x21, x2
    bl      SYM(mako_rlp_encode_b256)
    cmp     x0, #0
    b.lt    .Lwbh_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x23, x23, x0
    add     x24, x24, #1
    b       .Lwbh_loop
.Lwbh_done:
    mov     x0, x23
    b       .Lwbh_ret
.Lwbh_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lwbh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_write_blob_hashes_list

/* --------------------------------------------------------------------------
 * 12. i64 mako_btx_write_sig_fields(u8 *dst, u64 cap,
 *         const BatcherTxParams *p) -> bytes written (3..67) or err
 *     Writes canonical RLP [y_parity, r, s]; rejects y_parity > 1.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_write_sig_fields
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* p */
    mov     x0, x21
    mov     x1, #BTX_SIG_Y_PARITY
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #1
    b.hi    .Lwsf_bad
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #0
    b.lt    .Lwsf_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    mov     x22, x0
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #BTX_SIG_R
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #0
    b.lt    .Lwsf_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x22, x22, x0
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #BTX_SIG_S
    bl      SYM(mako_btx_encode_be32_uint)
    cmp     x0, #0
    b.lt    .Lwsf_ret
    add     x0, x22, x0
    b       .Lwsf_ret
.Lwsf_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lwsf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_write_sig_fields

/* --------------------------------------------------------------------------
 * 13. i64 mako_btx_encode_eip1559_body(u8 *dst, u64 cap,
 *         const BatcherTxParams *p, u64 include_sig) -> bytes written or err
 *     Writes RLP list [...] for EIP-1559 (without leading 0x02 type byte).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_encode_eip1559_body
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* p */
    mov     x22, x3                     /* include_sig */
    mov     x0, x21
    bl      SYM(mako_btx_base_fields_len)
    mov     x23, x0                     /* payload_len */
    cbz     x22, .Le2b_hdr
    mov     x0, x21
    bl      SYM(mako_btx_sig_payload_len)
    add     x23, x23, x0
.Le2b_hdr:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Le2b_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    mov     x24, x0                     /* total */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_btx_write_base_fields)
    cmp     x0, #0
    b.lt    .Le2b_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x24, x24, x0
    cbz     x22, .Le2b_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_btx_write_sig_fields)
    cmp     x0, #0
    b.lt    .Le2b_ret
    add     x24, x24, x0
.Le2b_done:
    mov     x0, x24
.Le2b_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_encode_eip1559_body

/* --------------------------------------------------------------------------
 * 14. i64 mako_btx_encode_eip4844_body(u8 *dst, u64 cap,
 *         const BatcherTxParams *p, u64 include_sig) -> bytes written or err
 *     Writes RLP list [...] for EIP-4844 (without leading 0x03 type byte).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_encode_eip4844_body
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* p */
    mov     x22, x3                     /* include_sig */
    mov     x0, x21
    bl      SYM(mako_btx_base_fields_len)
    mov     x23, x0
    mov     x0, x21
    bl      SYM(mako_btx_blob_extra_len)
    add     x23, x23, x0
    cbz     x22, .Le3b_hdr
    mov     x0, x21
    bl      SYM(mako_btx_sig_payload_len)
    add     x23, x23, x0
.Le3b_hdr:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Le3b_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    mov     x24, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_btx_write_base_fields)
    cmp     x0, #0
    b.lt    .Le3b_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x24, x24, x0
    mov     x0, x21
    mov     x1, #BTX_MAX_BLOB_FEE
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #0
    b.lt    .Le3b_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x24, x24, x0
    mov     x0, x21
    mov     x1, #BTX_BLOB_HASHES_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x21
    mov     x1, #BTX_BLOB_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_btx_write_blob_hashes_list)
    cmp     x0, #0
    b.lt    .Le3b_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x24, x24, x0
    cbz     x22, .Le3b_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_btx_write_sig_fields)
    cmp     x0, #0
    b.lt    .Le3b_ret
    add     x24, x24, x0
.Le3b_done:
    mov     x0, x24
.Le3b_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_encode_eip4844_body

/* --------------------------------------------------------------------------
 * 15. i64 mako_btx_encode_eip1559_typed(u8 *dst, u64 cap,
 *         const BatcherTxParams *p, u64 include_sig) -> bytes written or err
 *     Writes 0x02 || rlp([...]) after validating Type-2 params.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_encode_eip1559_typed
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_btx_validate_common)
    cbnz    x0, .Le2t_ret
    cbz     x20, .Le2t_bounds
    mov     x0, x19
    mov     x1, #0
    mov     x2, #BTX_TYPE_EIP1559
    bl      SYM(mako_batcher_store_u8)
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_btx_encode_eip1559_body)
    cmp     x0, #0
    b.lt    .Le2t_ret
    add     x0, x0, #1
    b       .Le2t_ret
.Le2t_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Le2t_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_encode_eip1559_typed

/* --------------------------------------------------------------------------
 * 16. i64 mako_btx_encode_eip4844_typed(u8 *dst, u64 cap,
 *         const BatcherTxParams *p, u64 include_sig) -> bytes written or err
 *     Writes 0x03 || rlp([...]) consensus payload after validating Type-3.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_encode_eip4844_typed
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x21
    mov     x1, #1
    bl      SYM(mako_btx_validate_common)
    cbnz    x0, .Le3t_ret
    cbz     x20, .Le3t_bounds
    mov     x0, x19
    mov     x1, #0
    mov     x2, #BTX_TYPE_EIP4844
    bl      SYM(mako_batcher_store_u8)
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_btx_encode_eip4844_body)
    cmp     x0, #0
    b.lt    .Le3t_ret
    add     x0, x0, #1
    b       .Le3t_ret
.Le3t_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Le3t_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_encode_eip4844_typed

/* --------------------------------------------------------------------------
 * 17. i64 mako_btx_sighash(u8 hash_out[32], const BatcherTxParams *p,
 *         u64 is_blob, u8 *scratch, u64 scap) -> unsigned len or err
 *     Computes EIP-2718 signing hash keccak256(type || rlp(unsigned_fields)).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_sighash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* hash_out */
    mov     x20, x3                     /* scratch */
    mov     x21, x1                     /* p */
    mov     x22, x2                     /* is_blob */
    mov     x0, x20
    mov     x1, x4                      /* scap */
    mov     x2, x21
    mov     x3, #0                      /* include_sig = 0 */
    cbz     x22, .Lsh_1559
    bl      SYM(mako_btx_encode_eip4844_typed)
    b       .Lsh_hash
.Lsh_1559:
    bl      SYM(mako_btx_encode_eip1559_typed)
.Lsh_hash:
    cmp     x0, #0
    b.lt    .Lsh_ret
    mov     x21, x0                     /* unsigned_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    mov     x0, x21
.Lsh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_sighash

/* --------------------------------------------------------------------------
 * 18. i64 mako_btx_store_sig65(BatcherTxParams *p, const u8 sig65[65])
 *     Stores EIP-2 sig65 = BE(r)||BE(s)||v (v in {27, 28}) into p.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_store_sig65
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* sig65 */
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_load_u8)
    sub     x2, x0, #27
    cmp     x2, #1
    b.hi    .Lss_bad
    mov     x0, x19
    mov     x1, #BTX_SIG_Y_PARITY
    bl      SYM(mako_channel_store_u64)
    add     x0, x19, #BTX_SIG_R
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #BTX_SIG_S
    add     x1, x20, #32
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Lss_ret
.Lss_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lss_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_btx_store_sig65

/* --------------------------------------------------------------------------
 * 19. i64 mako_btx_sign_and_encode(BatcherTxParams *p, u64 is_blob,
 *         const u8 priv32[32], const u8 k32[32], u8 *out, u64 cap,
 *         u8 tx_hash_out[32]) -> signed consensus bytes or err
 *     End-to-end: sighash -> EIP-2 ECDSA sign -> store sig -> encode typed
 *     consensus tx -> optional keccak256(signed_tx) into tx_hash_out.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_sign_and_encode
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* sp+80..112: sighash[32]; sp+112..177: sig65[65] */
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* is_blob */
    mov     x21, x2                     /* priv32 */
    mov     x22, x3                     /* k32 */
    mov     x23, x4                     /* out */
    mov     x24, x5                     /* cap */
    mov     x25, x6                     /* tx_hash_out (nullable) */
    add     x0, sp, #80
    mov     x1, x19
    mov     x2, x20
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_btx_sighash)
    cmp     x0, #0
    b.lt    .Lsae_ret
    add     x0, sp, #112
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_secp_ecdsa_sign)
    cbz     x0, .Lsae_bad
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_btx_store_sig65)
    cbnz    x0, .Lsae_ret
    mov     x0, x23
    mov     x1, x24
    mov     x2, x19
    mov     x3, #1                      /* include_sig = 1 */
    cbz     x20, .Lsae_1559
    bl      SYM(mako_btx_encode_eip4844_typed)
    b       .Lsae_hash
.Lsae_1559:
    bl      SYM(mako_btx_encode_eip1559_typed)
.Lsae_hash:
    cmp     x0, #0
    b.lt    .Lsae_ret
    mov     x26, x0
    cbz     x25, .Lsae_ok
    mov     x0, x25
    mov     x1, x23
    mov     x2, x26
    bl      SYM(mako_keccak256)
.Lsae_ok:
    mov     x0, x26
    b       .Lsae_ret
.Lsae_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lsae_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_btx_sign_and_encode

/* --------------------------------------------------------------------------
 * 20. i64 mako_btx_write_fixed_items_list(u8 *dst, u64 cap,
 *         const u8 *items, u64 count, u64 item_len) -> bytes written or err
 *     Writes canonical RLP list of count (1..6) byte strings of equal length
 *     item_len (2..131072, e.g. 48B KZG or 131072B blob).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_write_fixed_items_list
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cbz     x3, .Lwfi_bad
    cmp     x3, #BTX_MAX_BLOBS
    b.hi    .Lwfi_bad
    cmp     x4, #2
    b.lo    .Lwfi_bad
    movz    x5, #(BTX_BLOB_BYTES >> 16), lsl #16
    cmp     x4, x5
    b.hi    .Lwfi_bad
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* items */
    mov     x22, x3                     /* count */
    mov     x23, x4                     /* item_len */
    mov     x0, x23
    bl      SYM(mako_rlp_header_len)
    add     x0, x0, x23                 /* item_rlp_len */
    mul     x2, x0, x22                 /* payload_len = count * item_rlp_len */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Lwfi_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    mov     x24, x0                     /* total */
    mov     x25, #0                     /* i */
.Lwfi_loop:
    cmp     x25, x22
    b.hs    .Lwfi_done
    mov     x0, x19
    mov     x1, x20
    mul     x26, x25, x23
    add     x2, x21, x26
    mov     x3, x23
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #0
    b.lt    .Lwfi_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x24, x24, x0
    add     x25, x25, #1
    b       .Lwfi_loop
.Lwfi_done:
    mov     x0, x24
    b       .Lwfi_ret
.Lwfi_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lwfi_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_btx_write_fixed_items_list

/* --------------------------------------------------------------------------
 * 21. i64 mako_btx_net_outer_payload_len(const BatcherTxParams *p)
 *     Computes exact outer RLP list payload length of the signed EIP-4844
 *     network wrapper [tx_body, blobs, commitments, proofs] or MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_net_outer_payload_len
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x1, #1
    bl      SYM(mako_btx_validate_common)
    cbnz    x0, .Lnop_ret
    mov     x0, x19
    bl      SYM(mako_btx_base_fields_len)
    mov     x20, x0
    mov     x0, x19
    bl      SYM(mako_btx_blob_extra_len)
    add     x20, x20, x0
    mov     x0, x19
    bl      SYM(mako_btx_sig_payload_len)
    add     x20, x20, x0                /* tx_body_payload */
    mov     x0, x20
    bl      SYM(mako_rlp_header_len)
    add     x21, x20, x0                /* tx_body_len */
    mov     x0, x19
    mov     x1, #BTX_BLOB_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* count (1..6) */
    movz    x23, #(BTX_BLOB_RLP_BYTES & 0xffff)
    movk    x23, #(BTX_BLOB_RLP_BYTES >> 16), lsl #16
    mul     x23, x22, x23               /* blobs_payload = count * 131076 */
    mov     x0, x23
    bl      SYM(mako_rlp_header_len)
    add     x21, x21, x0
    add     x21, x21, x23               /* + blobs_list_len */
    mov     x24, #BTX_KZG_RLP_BYTES
    mul     x24, x22, x24               /* kzg_payload = count * 49 */
    mov     x0, x24
    bl      SYM(mako_rlp_header_len)
    add     x0, x0, x24                 /* kzg_list_len */
    add     x0, x21, x0, lsl #1         /* + commitments_list + proofs_list */
.Lnop_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_net_outer_payload_len

/* --------------------------------------------------------------------------
 * 22. i64 mako_btx_net_wrapper_len(const BatcherTxParams *p)
 *     Exact byte length of 0x03 || rlp([tx_body, blobs, commitments, proofs]).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_net_wrapper_len
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      SYM(mako_btx_net_outer_payload_len)
    cmp     x0, #0
    b.lt    .Lnwl_ret
    mov     x19, x0
    bl      SYM(mako_rlp_header_len)
    add     x0, x0, x19
    add     x0, x0, #1
.Lnwl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_btx_net_wrapper_len

/* --------------------------------------------------------------------------
 * 23. i64 mako_btx_encode_eip4844_network(u8 *dst, u64 cap,
 *         const BatcherTxParams *p, const u8 *blobs,
 *         const u8 *commitments, const u8 *proofs) -> total bytes or err
 *     Zero-copy single-pass EIP-4844 pooled transaction encoder:
 *     0x03 || rlp([tx_body, blobs, commitments, proofs]).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_encode_eip4844_network
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cbz     x3, .Len_bad
    cbz     x4, .Len_bad
    cbz     x5, .Len_bad
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* p */
    mov     x22, x3                     /* blobs */
    mov     x23, x4                     /* commitments */
    mov     x24, x5                     /* proofs */
    mov     x0, x21
    bl      SYM(mako_btx_net_outer_payload_len)
    cmp     x0, #0
    b.lt    .Len_ret
    mov     x25, x0                     /* outer_payload */
    cbz     x20, .Len_bounds
    mov     x0, x19
    mov     x1, #0
    mov     x2, #BTX_TYPE_EIP4844
    bl      SYM(mako_batcher_store_u8)
    add     x19, x19, #1
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, x20
    mov     x2, x25
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Len_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x26, x0, #1                 /* total */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #1                      /* include_sig = 1 */
    bl      SYM(mako_btx_encode_eip4844_body)
    cmp     x0, #0
    b.lt    .Len_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x26, x26, x0
    mov     x0, x21
    mov     x1, #BTX_BLOB_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0                      /* count */
    mov     x0, x19
    mov     x1, x20
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_btx_write_sidecar_lists)
    cmp     x0, #0
    b.lt    .Len_ret
    add     x0, x26, x0
    b       .Len_ret
.Len_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Len_ret
.Len_bad:
    mov     x0, #MAKO_ERR_INVALID
.Len_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_btx_encode_eip4844_network

/* --------------------------------------------------------------------------
 * 24. i64 mako_btx_write_sidecar_lists(u8 *dst, u64 cap, u64 count,
 *         const u8 *blobs, const u8 *commitments, const u8 *proofs)
 *     Writes RLP [blobs], [commitments], [proofs] sequentially.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_write_sidecar_lists
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* cur */
    mov     x20, x1                     /* rem */
    mov     x21, x2                     /* count */
    mov     x22, x4                     /* commitments */
    mov     x23, x5                     /* proofs */
    mov     x2, x3                      /* blobs */
    mov     x3, x21
    movz    x4, #(BTX_BLOB_BYTES >> 16), lsl #16
    bl      SYM(mako_btx_write_fixed_items_list)
    cmp     x0, #0
    b.lt    .Lwsl_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    mov     x24, x0                     /* total */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x21
    mov     x4, #BTX_KZG_BYTES
    bl      SYM(mako_btx_write_fixed_items_list)
    cmp     x0, #0
    b.lt    .Lwsl_ret
    add     x19, x19, x0
    sub     x20, x20, x0
    add     x24, x24, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x21
    mov     x4, #BTX_KZG_BYTES
    bl      SYM(mako_btx_write_fixed_items_list)
    cmp     x0, #0
    b.lt    .Lwsl_ret
    add     x0, x24, x0
.Lwsl_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_btx_write_sidecar_lists
