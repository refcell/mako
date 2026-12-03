/* Multi-blob EIP-4844 DA Egress Packer & Calldata-vs-Blob Economic Selector (AArch64).
 *
 * Matches base/base crates/batcher/encoder/src/egress.rs:
 *   - BLOB_CAPACITY = 130,043 bytes (130,044 - 1B DerivationVersion0 prefix)
 *   - Up to 6 EIP-4844 blobs per L1 tx (780,258 bytes max per blob tx)
 *   - Overflow-safe 128-bit EIP-1559 calldata vs EIP-4844 blob fee comparison
 *
 * Exports:
 *   u64 mako_egress_calldata_gas(const u8 *data, u64 len) -> intrinsic + calldata gas
 *   (x0=lo, x1=hi) mako_egress_u64_mul128(u64 a, u64 b)
 *   u64 mako_egress_u128_le(u64 lo1, u64 hi1, u64 lo2, u64 hi2) -> 1 if u128_1 <= u128_2 else 0
 *   i64 mako_egress_blobs_needed(u64 payload_bytes, u64 max_blobs) -> 0..6 | MAKO_ERR_FULL
 *   u64 mako_egress_choose_da_type(payload_bytes, cd_gas, gas_price, blob_fee, max_blobs) -> 0|1
 *   i64 mako_egress_pack_multi_blob(frames, flen, blobs_out, max_blobs, scratch) -> nblobs|err
 *   i64 mako_egress_unpack_multi_blob(blobs_in, nblobs, out, ocap, scratch) -> flen|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

#define EGRESS_BLOB_CAP         130043
#define EGRESS_BLOB_BYTES       131072
#define EGRESS_BLOB_RAW_SIZE    130048
#define EGRESS_MAX_BLOBS        6
#define EGRESS_TX_BASE_GAS      21000
#define EGRESS_DA_CALLDATA      0
#define EGRESS_DA_BLOB          1

/* u64 mako_egress_calldata_gas(const u8 *data, u64 len) -> 21000 + 4*z + 16*nz. */
FN_BEGIN mako_egress_calldata_gas
    movz    x2, #EGRESS_TX_BASE_GAS
    mov     x3, #0
.Lecdg_loop:
    cmp     x3, x1
    b.hs    .Lecdg_done
    ldrb    w4, [x0, x3]
    mov     x5, #4
    mov     x6, #16
    cmp     w4, #0
    csel    x5, x5, x6, eq
    add     x2, x2, x5
    add     x3, x3, #1
    b       .Lecdg_loop
.Lecdg_done:
    mov     x0, x2
    ret
FN_END mako_egress_calldata_gas

/* (x0=lo, x1=hi) mako_egress_u64_mul128(u64 a, u64 b) -> exact 128-bit product a * b. */
FN_BEGIN mako_egress_u64_mul128
    mul     x2, x0, x1
    umulh   x1, x0, x1
    mov     x0, x2
    ret
FN_END mako_egress_u64_mul128

/* u64 mako_egress_u128_le(lo1, hi1, lo2, hi2) -> 1 iff (hi1:lo1) <= (hi2:lo2). */
FN_BEGIN mako_egress_u128_le
    cmp     x1, x3
    b.ne    .Le128_done
    cmp     x0, x2
.Le128_done:
    cset    x0, ls
    ret
FN_END mako_egress_u128_le

/* i64 mako_egress_blobs_needed(u64 payload_bytes, u64 max_blobs) -> 0..max_blobs | err.
 * Pre: max_blobs in [1, 6]. Computes ceil(payload_bytes / 130043) via bounded loop. */
FN_BEGIN mako_egress_blobs_needed
    cbz     x1, .Lebn_inv
    cmp     x1, #EGRESS_MAX_BLOBS
    b.hi    .Lebn_inv
    cbz     x0, .Lebn_zero
    movz    x2, #0xfbfb
    movk    x2, #0x0001, lsl #16        /* 130043 */
    mov     x3, #1                      /* n = 1..max_blobs */
    mov     x4, x2                      /* cap = 130043 */
.Lebn_loop:
    cmp     x0, x4
    b.ls    .Lebn_ok
    cmp     x3, x1
    b.hs    .Lebn_full
    add     x3, x3, #1
    add     x4, x4, x2
    b       .Lebn_loop
.Lebn_ok:
    mov     x0, x3
    ret
.Lebn_zero:
    mov     x0, #0
    ret
.Lebn_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lebn_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_egress_blobs_needed

/* u64 mako_egress_choose_da_type(pay_bytes, cd_gas, gas_price, blob_fee, max_blobs) -> 0|1.
 * Returns EGRESS_DA_BLOB (1) iff 21000*gas_price + (n_blobs<<17)*blob_fee <= cd_gas*gas_price
 * (exact 128-bit unsigned cost comparison, zero overflow). */
FN_BEGIN mako_egress_choose_da_type
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x4, .Lecda_cd
    mov     x19, x1                     /* cd_gas */
    mov     x20, x2                     /* gas_price */
    mov     x21, x3                     /* blob_fee */
    mov     x1, x4                      /* max_blobs */
    bl      SYM(mako_egress_blobs_needed)
    cmp     x0, #0
    b.le    .Lecda_cd
    mov     x22, x0                     /* n_blobs in [1, 6] */
    /* base_cost = 21000 * gas_price */
    movz    x0, #EGRESS_TX_BASE_GAS
    mov     x1, x20
    bl      SYM(mako_egress_u64_mul128)
    mov     x23, x0                     /* blob_lo */
    mov     x24, x1                     /* blob_hi */
    /* blob_data_cost = (n_blobs << 17) * blob_fee */
    lsl     x0, x22, #17
    mov     x1, x21
    bl      SYM(mako_egress_u64_mul128)
    adds    x23, x23, x0
    adc     x24, x24, x1
    /* cd_cost = cd_gas * gas_price */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_egress_u64_mul128)
    /* Compare blob_cost (x23, x24) <= cd_cost (x0, x1) */
    mov     x2, x0
    mov     x3, x1
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_egress_u128_le)
    b       .Lecda_ret
.Lecda_cd:
    mov     x0, #EGRESS_DA_CALLDATA
.Lecda_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_egress_choose_da_type

/* i64 mako_egress_pack_multi_blob(frames, flen, blobs_out, max_blobs, scratch131k) -> n|err.
 * Splits frames across N = ceil(flen / 130043) <= max_blobs EIP-4844 blobs (each with v0). */
FN_BEGIN mako_egress_pack_multi_blob
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* frames */
    mov     x20, x1                     /* flen */
    mov     x21, x2                     /* blobs_out */
    mov     x22, x3                     /* max_blobs */
    mov     x23, x4                     /* scratch (131072B) */
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_egress_blobs_needed)
    cmp     x0, #0
    b.le    .Lepmb_ret                  /* 0 if empty, or <0 err */
    mov     x24, #0                     /* fpos */
    mov     x25, #0                     /* bidx */
.Lepmb_loop:
    cmp     x24, x20
    b.hs    .Lepmb_done
    cmp     x25, x22
    b.hs    .Lepmb_full
    sub     x3, x20, x24
    movz    x5, #0xfbfb
    movk    x5, #0x0001, lsl #16        /* 130043 */
    cmp     x3, x5
    csel    x26, x5, x3, hi             /* chunk in [1, 130043] */
    mov     x0, x23
    movz    x1, #0xfbfc
    movk    x1, #0x0001, lsl #16        /* 130044 */
    add     x2, x19, x24
    mov     x3, x26
    bl      SYM(mako_channel_encode_v0_tx)
    cmp     x0, #0
    b.lt    .Lepmb_ret
    mov     x1, x0                      /* chunk + 1 <= 130044 */
    mov     x0, x23
    add     x2, x21, x25, lsl #17       /* blobs_out + bidx * 131072 */
    bl      SYM(mako_batcher_blob_encode)
    cmp     x0, #0
    b.lt    .Lepmb_ret
    add     x24, x24, x26
    add     x25, x25, #1
    b       .Lepmb_loop
.Lepmb_done:
    mov     x0, x25
    b       .Lepmb_ret
.Lepmb_full:
    mov     x0, #MAKO_ERR_FULL
.Lepmb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_egress_pack_multi_blob

/* i64 mako_egress_unpack_multi_blob(blobs_in, nblobs, out, ocap, scratch131k) -> flen|err.
 * Decodes nblobs (1..6) EIP-4844 blobs via consensus mako_blob_decode, verifies v0 prefix. */
FN_BEGIN mako_egress_unpack_multi_blob
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cbz     x1, .Leumb_inv
    cmp     x1, #EGRESS_MAX_BLOBS
    b.hi    .Leumb_inv
    mov     x19, x0                     /* blobs_in */
    mov     x20, x1                     /* nblobs */
    mov     x21, x2                     /* out */
    mov     x22, x3                     /* ocap */
    mov     x23, x4                     /* scratch (131072B) */
    mov     x24, #0                     /* bidx */
    mov     x25, #0                     /* opos */
.Leumb_loop:
    cmp     x24, x20
    b.hs    .Leumb_done
    mov     x0, x23
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16        /* 130048 */
    add     x2, x19, x24, lsl #17
    bl      SYM(mako_blob_decode)
    cmp     x0, #2                      /* at least 1B v0 + 1B data */
    b.lt    .Leumb_inv
    mov     x26, x0                     /* v0_len <= 130044 */
    mov     x0, x23
    mov     x1, #4
    bl      SYM(mako_batcher_load_u8)
    cbnz    x0, .Leumb_inv              /* byte 0 of payload must be DerivationVersion0 (0x00) */
    sub     x26, x26, #1                /* frame chunk len */
    sub     x5, x22, x25
    cmp     x26, x5
    b.hi    .Leumb_full
    add     x0, x21, x25
    add     x1, x23, #5                 /* payload starts at scratch[4], frame data at +5 */
    mov     x2, x26
    bl      SYM(mako_batcher_memcpy)
    add     x25, x25, x26
    add     x24, x24, #1
    b       .Leumb_loop
.Leumb_done:
    mov     x0, x25
    b       .Leumb_ret
.Leumb_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Leumb_ret
.Leumb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Leumb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_egress_unpack_multi_blob
