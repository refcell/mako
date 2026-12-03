/* EIP-4844 Blob preimage hint codec ("l1-blob"), versioned-hash verifier, and
 * 4096-element blob preimage store feeder/reconstructor (base-proof/host parity). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

.text
.p2align 2

/* void mako_blob_versioned_hash(u8 out_vhash[32], const u8 commitment[48]).
 * EIP-4844 kzg_to_versioned_hash: 0x01 || sha256(commitment)[1..31]. */
FN_BEGIN mako_blob_versioned_hash
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x2, #BLOB_COMMITMENT_LEN
    bl      SYM(mako_sha256)
    mov     w0, #BLOB_VHASH_VERSION
    strb    w0, [x19, #0]
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_blob_versioned_hash

/* i64 mako_blob_verify_versioned_hash(const u8 commitment[48], const u8 expected[32])
 *   -> MAKO_OK if 0x01 || sha256(commitment)[1..31] == expected, else MAKO_ERR_INVALID. */
FN_BEGIN mako_blob_verify_versioned_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..63] = computed_vhash[32] */
    mov     x19, x1
    mov     x1, x0
    add     x0, sp, #32
    bl      SYM(mako_blob_versioned_hash)
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_b256_eq)
    mov     x1, #MAKO_OK
    mov     x2, #MAKO_ERR_INVALID
    cmp     x0, #0
    csel    x0, x1, x2, ne
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_blob_verify_versioned_hash

/* u64 mako_blob_hint_encode(u8 out_hint[88], const u8 vhash[32], u64 timestamp) -> 88.
 * Wire format: "l1-blob " (8B) || hex(vhash[32] || be64(timestamp)) (80B). */
FN_BEGIN mako_blob_hint_encode
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    /* [sp,#16..55] = meta[40] */
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [sp, #16]
    stp     x5, x6, [sp, #32]
    rev     x7, x2
    str     x7, [sp, #48]
    /* Write "l1-blob " = 0x20626f6c622d316c little-endian. */
    movz    x8, #0x316c
    movk    x8, #0x622d, lsl #16
    movk    x8, #0x6f6c, lsl #32
    movk    x8, #0x2062, lsl #48
    str     x8, [x0, #0]
    add     x0, x0, #8
    add     x1, sp, #16
    mov     x2, #BLOB_HINT_META_LEN
    bl      SYM(mako_hex_encode)
    mov     x0, #BLOB_HINT_WIRE_LEN
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_blob_hint_encode

/* i64 mako_blob_hint_decode(const u8 *hint, u64 hint_len, u8 out_vhash[32], u64 *out_ts)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_blob_hint_decode
    cmp     x1, #BLOB_HINT_WIRE_LEN
    b.ne    .Lbhd_inv
    ldr     x4, [x0, #0]
    movz    x5, #0x316c
    movk    x5, #0x622d, lsl #16
    movk    x5, #0x6f6c, lsl #32
    movk    x5, #0x2062, lsl #48
    cmp     x4, x5
    b.ne    .Lbhd_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..71] = meta[40] */
    mov     x19, x2                     /* out_vhash */
    mov     x20, x3                     /* out_ts */
    add     x1, x0, #8
    add     x0, sp, #32
    mov     x2, #80
    bl      SYM(mako_hex_decode)
    cmp     x0, #BLOB_HINT_META_LEN
    b.ne    .Lbhd_err
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    stp     x4, x5, [x19, #0]
    stp     x6, x7, [x19, #16]
    ldr     x8, [sp, #64]
    rev     x8, x8
    str     x8, [x20]
    mov     x0, #MAKO_OK
    b       .Lbhd_ret
.Lbhd_err:
    mov     x0, #MAKO_ERR_INVALID
.Lbhd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbhd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_hint_decode

/* void mako_blob_field_key(u8 out_pkey[32], const u8 commitment[48], const u8 z_be32[32]).
 * Computes PreimageKey(keccak256(commitment[48] || z_be32[32]), PREIMAGE_KEY_BLOB). */
FN_BEGIN mako_blob_field_key
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..111] = blob_key[80], [sp,#112..143] = hash[32] */
    mov     x19, x0
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x1, #32]
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    stp     x7, x8, [sp, #64]
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [sp, #80]
    stp     x5, x6, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #32
    mov     x2, #BLOB_FIELD_KEY_LEN
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #PREIMAGE_KEY_BLOB
    bl      SYM(mako_preimage_key_encode)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_blob_field_key

/* i64 mako_blob_host_seed_commitment(MakoWitnessStore *store, const u8 commitment[48],
 *                                    u8 out_vhash[32]) -> MAKO_OK or error. */
FN_BEGIN mako_blob_host_seed_commitment
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..79] = pkey[32] */
    mov     x19, x0                     /* store */
    mov     x20, x1                     /* commitment48 */
    mov     x21, x2                     /* out_vhash32 */
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_blob_versioned_hash)
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, #PREIMAGE_KEY_SHA256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    mov     x3, #BLOB_COMMITMENT_LEN
    bl      SYM(mako_mpt_store_put)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_blob_host_seed_commitment

/* i64 mako_blob_host_seed_elements(MakoWitnessStore *store, const u8 commitment[48],
 *     const u8 *z_points, const u8 *blob_fe, u64 count) -> MAKO_OK or error.
 * Seeds count <= 4096 blob field elements under PreimageKeyType::Blob. */
FN_BEGIN mako_blob_host_seed_elements
    cmp     x4, #BLOB_FIELD_ELEMENTS
    b.hi    .Lbse_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..95] = pkey[32] */
    mov     x19, x0                     /* store */
    mov     x20, x1                     /* commitment */
    mov     x21, x2                     /* z_points */
    mov     x22, x3                     /* blob_fe */
    mov     x23, x4                     /* count */
    mov     x24, #0                     /* i */
.Lbse_loop:
    cmp     x24, x23
    b.hs    .Lbse_ok
    add     x0, sp, #64
    mov     x1, x20
    lsl     x8, x24, #5
    add     x2, x21, x8
    bl      SYM(mako_blob_field_key)
    mov     x0, x19
    add     x1, sp, #64
    lsl     x8, x24, #5
    add     x2, x22, x8
    mov     x3, #BLOB_FE_BYTES
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lbse_ret
    add     x24, x24, #1
    b       .Lbse_loop
.Lbse_ok:
    mov     x0, #MAKO_OK
.Lbse_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lbse_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_host_seed_elements

/* i64 mako_blob_client_reconstruct(const MakoWitnessStore *store, const u8 commitment[48],
 *     const u8 *z_points, u8 *out_blob, u64 count) -> MAKO_OK or error. */
FN_BEGIN mako_blob_client_reconstruct
    cmp     x4, #BLOB_FIELD_ELEMENTS
    b.hi    .Lbcr_inv
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..95] = pkey[32], [sp,#96..103] = val_ptr, [sp,#104..111] = val_len */
    mov     x19, x0                     /* store */
    mov     x20, x1                     /* commitment */
    mov     x21, x2                     /* z_points */
    mov     x22, x3                     /* out_blob */
    mov     x23, x4                     /* count */
    mov     x24, #0                     /* i */
.Lbcr_loop:
    cmp     x24, x23
    b.hs    .Lbcr_ok
    add     x0, sp, #64
    mov     x1, x20
    lsl     x8, x24, #5
    add     x2, x21, x8
    bl      SYM(mako_blob_field_key)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #104
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lbcr_ret
    ldr     x9, [sp, #104]
    cmp     x9, #BLOB_FE_BYTES
    b.ne    .Lbcr_bad_len
    lsl     x8, x24, #5
    add     x0, x22, x8
    ldr     x1, [sp, #96]
    mov     x2, #BLOB_FE_BYTES
    bl      SYM(mako_bytes_copy)
    add     x24, x24, #1
    b       .Lbcr_loop
.Lbcr_bad_len:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbcr_ret
.Lbcr_ok:
    mov     x0, #MAKO_OK
.Lbcr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lbcr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_client_reconstruct
