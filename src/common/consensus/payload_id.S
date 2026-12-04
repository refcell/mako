/* Engine API BasePayloadAttributes PayloadId (v1..v4 SHA-256), Holocene/Jovian extraData
 * derivation, P2P PayloadHash / signature_message, and Base ExecutionPayload V1..V5 protocol
 * bounds validators in pure AArch64 assembly. Zero heap allocation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* void mako_pattr_encode_be64_update(Sha256Ctx *ctx, u64 val).
 * Streams big-endian 8-byte encoding of `val` into an active SHA-256 context. */
FN_BEGIN mako_pattr_encode_be64_update
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    rev     x1, x1
    str     x1, [sp, #16]
    add     x1, sp, #16
    mov     x2, #8
    bl      SYM(mako_sha256_update)
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_pattr_encode_be64_update

/* i64 mako_pattr_hash_txs(Sha256Ctx *ctx, const Slice *txs, u64 count) -> MAKO_OK or err.
 * Hashes each forced transaction's keccak256 digest (32B) into `ctx`. */
FN_BEGIN mako_pattr_hash_txs
    mov     x3, #MAKO_MAX_TXS_PER_PAYLOAD
    cmp     x2, x3
    b.hi    .Lpht_bounds
    cbz     x2, .Lpht_empty
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* ctx */
    mov     x20, x1                 /* cur Slice * */
    mov     x21, x2                 /* remaining */
    mov     x22, #0                 /* unused */
.Lpht_loop:
    cbz     x21, .Lpht_done
    ldp     x1, x2, [x20, #0]       /* tx.ptr, tx.len */
    add     x0, sp, #48             /* tx_hash[32] */
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_sha256_update)
    add     x20, x20, #SLICE_SIZE
    sub     x21, x21, #1
    b       .Lpht_loop
.Lpht_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
.Lpht_empty:
    mov     x0, #MAKO_OK
    ret
.Lpht_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_pattr_hash_txs

/* void mako_pattr_hash_head(Sha256Ctx *ctx, const u8 parent[32], const MakoPayloadAttrs *a).
 * Hashes parent[32], be64(timestamp), prev_randao[32], fee_recipient[20], optional
 * RLP(withdrawals) (0xc0 if empty), and optional parent_beacon_block_root[32]. */
FN_BEGIN mako_pattr_hash_head
    ldr     x3, [x2, #BPATTR_FLAGS]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* ctx */
    mov     x20, x2                 /* attrs */
    mov     x21, x3                 /* flags */
    mov     x22, #0
    /* 1. parent[32] */
    mov     x2, #32
    bl      SYM(mako_sha256_update)
    /* 2. be64(timestamp) */
    mov     x0, x19
    ldr     x1, [x20, #BPATTR_TIMESTAMP]
    bl      SYM(mako_pattr_encode_be64_update)
    /* 3. prev_randao[32] */
    mov     x0, x19
    add     x1, x20, #BPATTR_PREV_RANDAO
    mov     x2, #32
    bl      SYM(mako_sha256_update)
    /* 4. suggested_fee_recipient[20] */
    mov     x0, x19
    add     x1, x20, #BPATTR_FEE_RECIPIENT
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_sha256_update)
    /* 5. optional withdrawals RLP (empty list -> 0xc0) */
    tbz     x21, #0, .Lphh_beacon
    ldr     x1, [x20, #BPATTR_WD_RLP_PTR]
    ldr     x2, [x20, #BPATTR_WD_RLP_LEN]
    cbnz    x2, .Lphh_wd_upd
    mov     w3, #0xc0
    strb    w3, [sp, #48]
    add     x1, sp, #48
    mov     x2, #1
.Lphh_wd_upd:
    mov     x0, x19
    bl      SYM(mako_sha256_update)
.Lphh_beacon:
    /* 6. optional parent_beacon_block_root[32] */
    tbz     x21, #1, .Lphh_done
    mov     x0, x19
    add     x1, x20, #BPATTR_BEACON_ROOT
    mov     x2, #32
    bl      SYM(mako_sha256_update)
.Lphh_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_pattr_hash_head

/* i64 mako_pattr_hash_tail(Sha256Ctx *ctx, const MakoPayloadAttrs *a) -> MAKO_OK or err.
 * Hashes optional [no_tx_pool, be64(txs_len), keccak(tx)...], optional be64(gas_limit),
 * optional eip_1559_params[8], and optional be64(min_base_fee). */
FN_BEGIN mako_pattr_hash_tail
    ldr     x2, [x1, #BPATTR_FLAGS]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* ctx */
    mov     x20, x1                 /* attrs */
    mov     x21, x2                 /* flags */
    mov     x22, #0
    /* 7. if no_tx_pool || txs_count != 0 */
    tst     x21, #BPATTR_F_NO_TX_POOL
    cset    x3, ne
    ldr     x4, [x20, #BPATTR_TXS_COUNT]
    orr     x5, x3, x4
    cbz     x5, .Lphtl_gas
    strb    w3, [sp, #48]
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_sha256_update)
    mov     x0, x19
    ldr     x1, [x20, #BPATTR_TXS_COUNT]
    bl      SYM(mako_pattr_encode_be64_update)
    mov     x0, x19
    ldr     x1, [x20, #BPATTR_TXS_PTR]
    ldr     x2, [x20, #BPATTR_TXS_COUNT]
    bl      SYM(mako_pattr_hash_txs)
    cbnz    x0, .Lphtl_ret
.Lphtl_gas:
    /* 8. optional gas_limit */
    tbz     x21, #3, .Lphtl_eip1559
    mov     x0, x19
    ldr     x1, [x20, #BPATTR_GAS_LIMIT]
    bl      SYM(mako_pattr_encode_be64_update)
.Lphtl_eip1559:
    /* 9. optional eip_1559_params[8] */
    tbz     x21, #4, .Lphtl_minbf
    mov     x0, x19
    add     x1, x20, #BPATTR_EIP1559_PARAMS
    mov     x2, #8
    bl      SYM(mako_sha256_update)
.Lphtl_minbf:
    /* 10. optional min_base_fee */
    tbz     x21, #5, .Lphtl_ok
    mov     x0, x19
    ldr     x1, [x20, #BPATTR_MIN_BASE_FEE]
    bl      SYM(mako_pattr_encode_be64_update)
.Lphtl_ok:
    mov     x0, #MAKO_OK
.Lphtl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_pattr_hash_tail

/* i64 mako_pattr_payload_id(u8 out_id[8], const u8 parent[32],
 *                           const MakoPayloadAttrs *attrs, u64 payload_version) -> MAKO_OK|err.
 * Computes the op-geth / Base Engine API 8-byte PayloadId with digest[0] = payload_version. */
FN_BEGIN mako_pattr_payload_id
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out_id */
    mov     x20, x1                 /* parent */
    mov     x21, x2                 /* attrs */
    mov     x22, x3                 /* payload_version */
    /* Sha256Ctx[112] at [sp,#48..#159], digest[32] at [sp,#160..#191] */
    add     x0, sp, #48
    bl      SYM(mako_sha256_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_pattr_hash_head)
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_pattr_hash_tail)
    cbnz    x0, .Lppid_err
    add     x0, sp, #48
    add     x1, sp, #160
    bl      SYM(mako_sha256_final)
    /* Patch byte 0 (LSB of LE u64) with payload_version & 0xff, then restore & store. */
    ldr     x3, [sp, #160]
    bic     x3, x3, #0xff
    and     x4, x22, #0xff
    orr     x3, x3, x4
    mov     x1, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    str     x3, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lppid_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_pattr_payload_id

/* u64 mako_pattr_id_to_u64(const u8 id[8]) -> big-endian u64 PayloadId. */
FN_BEGIN mako_pattr_id_to_u64
    ldr     x0, [x0, #0]
    rev     x0, x0
    ret
FN_END mako_pattr_id_to_u64

/* i64 mako_pattr_encode_eip1559_params(u8 dst[9], const u8 eip1559[8],
 *                                      u64 def_denom, u64 def_elast) -> MAKO_OK or err.
 * Exact EIP1559ParamEncoder::encode: writes dst[1..9] from explicit B64 or u32 defaults. */
FN_BEGIN mako_pattr_encode_eip1559_params
    ldr     x4, [x1, #0]
    cbnz    x4, .Lpe1559_explicit
    lsr     x5, x2, #32
    cbnz    x5, .Lpe1559_ovf
    lsr     x6, x3, #32
    cbnz    x6, .Lpe1559_ovf
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    lsr     x3, x3, #32
    stur    w2, [x0, #1]
    stur    w3, [x0, #5]
    mov     x0, #MAKO_OK
    ret
.Lpe1559_explicit:
    stur    x4, [x0, #1]
    mov     x0, #MAKO_OK
    ret
.Lpe1559_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_pattr_encode_eip1559_params

/* i64 mako_pattr_holocene_extra_data(u8 dst[9], const MakoPayloadAttrs *attrs,
 *                                    u64 def_denom, u64 def_elast) -> 9 or < 0.
 * Exact BasePayloadAttributes::get_holocene_extra_data: rejects min_base_fee, requires
 * eip_1559_params, writes [0x00, be32(denom), be32(elast)]. */
FN_BEGIN mako_pattr_holocene_extra_data
    ldr     x4, [x1, #BPATTR_FLAGS]
    tbnz    x4, #5, .Lphed_inv      /* min_base_fee must be None before Jovian */
    tbz     x4, #4, .Lphed_inv      /* eip_1559_params must be Some */
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    strb    wzr, [x0, #0]           /* Holocene version byte = 0 */
    add     x1, x1, #BPATTR_EIP1559_PARAMS
    bl      SYM(mako_pattr_encode_eip1559_params)
    cbnz    x0, .Lphed_ret
    mov     x0, #9
.Lphed_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lphed_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pattr_holocene_extra_data

/* i64 mako_pattr_jovian_extra_data(u8 dst[17], const MakoPayloadAttrs *attrs,
 *                                  u64 def_denom, u64 def_elast) -> 17 or < 0.
 * Exact BasePayloadAttributes::get_jovian_extra_data: requires min_base_fee & eip_1559_params,
 * writes [0x01, be32(denom), be32(elast), be64(min_base_fee)]. */
FN_BEGIN mako_pattr_jovian_extra_data
    ldr     x4, [x1, #BPATTR_FLAGS]
    tbz     x4, #5, .Lpjed_inv      /* min_base_fee must be Some in Jovian */
    tbz     x4, #4, .Lpjed_inv      /* eip_1559_params must be Some */
    ldr     x5, [x1, #BPATTR_MIN_BASE_FEE]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x5
    mov     w6, #1
    strb    w6, [x0, #0]            /* Jovian version byte = 1 */
    add     x1, x1, #BPATTR_EIP1559_PARAMS
    bl      SYM(mako_pattr_encode_eip1559_params)
    cbnz    x0, .Lpjed_err
    mov     x1, x19
    rev     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stur    x2, [x1, #9]
    mov     x0, #17
    ret
.Lpjed_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lpjed_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pattr_jovian_extra_data

/* void mako_payload_hash_from_ssz(u8 out[32], const u8 *ssz_bytes, u64 len).
 * Exact PayloadHash::from(&[u8]) = keccak256(ssz_bytes). */
FN_BEGIN mako_payload_hash_from_ssz
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_payload_hash_from_ssz

/* void mako_payload_hash_sig_msg(u8 out[32], const u8 payload_hash[32], u64 chain_id).
 * Exact PayloadHash::signature_message(chain_id):
 * keccak256(0x00*32 || left_pad_32(be64(chain_id)) || payload_hash[32]). */
FN_BEGIN mako_payload_hash_sig_msg
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    /* [sp,#32..#127]: 96-byte preimage */
    stp     xzr, xzr, [sp, #32]     /* domain[0..15] */
    stp     xzr, xzr, [sp, #48]     /* domain[16..31] */
    stp     xzr, xzr, [sp, #64]     /* chain_id[0..15] */
    str     xzr, [sp, #80]          /* chain_id[16..23] */
    rev     x2, x2
    str     x2, [sp, #88]           /* chain_id[24..31] */
    stp     x4, x5, [sp, #96]       /* payload_hash[0..15] */
    stp     x6, x7, [sp, #112]      /* payload_hash[16..31] */
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #96
    bl      SYM(mako_keccak256)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_payload_hash_sig_msg

/* i64 mako_payload_validate_base_bounds(u64 version, u64 tx_count, u64 wd_count,
 *     u64 blob_hash_count, u64 el_req_count, u64 decomp_bytes) -> MAKO_OK or err.
 * Enforces Base ExecutionPayload V1..V5 protocol invariants:
 *   version in 1..=5, tx_count <= 2^20, decomp_bytes <= 10 MiB,
 *   V2+: wd_count == 0, V3+: blob_hash_count == 0, V4+: el_req_count == 0. */
FN_BEGIN mako_payload_validate_base_bounds
    cbz     x0, .Lpvb_inv
    cmp     x0, #5
    b.hi    .Lpvb_inv
    mov     x6, #MAKO_MAX_TXS_PER_PAYLOAD
    cmp     x1, x6
    b.hi    .Lpvb_bounds
    mov     x7, #MAKO_MAX_DECOMP_ENVELOPE_BYTES
    cmp     x5, x7
    b.hi    .Lpvb_bounds
    cmp     x0, #2
    b.lo    .Lpvb_ok
    cbnz    x2, .Lpvb_inv
    cmp     x0, #3
    b.lo    .Lpvb_ok
    cbnz    x3, .Lpvb_inv
    cmp     x0, #4
    b.lo    .Lpvb_ok
    cbnz    x4, .Lpvb_inv
.Lpvb_ok:
    mov     x0, #MAKO_OK
    ret
.Lpvb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lpvb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_payload_validate_base_bounds

/* i64 mako_payload_tx_is_blob(const u8 *tx, u64 len) -> MAKO_OK or MAKO_ERR_INVALID.
 * Rejects empty raw txs or EIP-4844 blob transactions (type byte 0x03). */
FN_BEGIN mako_payload_tx_is_blob
    cbz     x1, .Lptb_inv
    ldrb    w2, [x0, #0]
    cmp     w2, #3
    b.eq    .Lptb_inv
    mov     x0, #MAKO_OK
    ret
.Lptb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_payload_tx_is_blob

/* i64 mako_payload_check_no_blob_txs(const Slice *txs, u64 count) -> MAKO_OK or err.
 * Scans up to MAKO_MAX_TXS_PER_PAYLOAD raw tx slices, rejecting empty or EIP-4844 txs. */
FN_BEGIN mako_payload_check_no_blob_txs
    mov     x2, #MAKO_MAX_TXS_PER_PAYLOAD
    cmp     x1, x2
    b.hi    .Lpnb_bounds
    cbz     x1, .Lpnb_empty
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* cur Slice * */
    mov     x20, x1                 /* remaining */
.Lpnb_loop:
    cbz     x20, .Lpnb_ok
    ldp     x0, x1, [x19, #0]
    bl      SYM(mako_payload_tx_is_blob)
    cbnz    x0, .Lpnb_ret
    add     x19, x19, #SLICE_SIZE
    sub     x20, x20, #1
    b       .Lpnb_loop
.Lpnb_ok:
    mov     x0, #MAKO_OK
.Lpnb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lpnb_empty:
    mov     x0, #MAKO_OK
    ret
.Lpnb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_payload_check_no_blob_txs
