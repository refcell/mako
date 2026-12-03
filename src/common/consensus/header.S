/* Ethereum & OP Stack Block Header (Bedrock..Jovian/Prague) RLP & ExtraData codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* i64 mako_header_encode_core(Slice *w, const MakoHeader *hdr) -> MAKO_OK or err.
 * Encodes fields 1..8: parent, ommers, beneficiary, state, txs, receipts, bloom, diff. */
FN_BEGIN mako_header_encode_core
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    add     x1, x20, #HDR_PARENT_HASH
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_OMMERS_HASH
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_BENEFICIARY
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_STATE_ROOT
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_TXS_ROOT
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_RECEIPTS_ROOT
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lhec_err
    mov     x0, x19
    add     x1, x20, #HDR_DIFFICULTY
    bl      SYM(mako_rlp_w_u256)
.Lhec_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_header_encode_core

/* i64 mako_header_encode_meta(Slice *w, const MakoHeader *hdr) -> MAKO_OK or err.
 * Encodes fields 9..15: number, gas_limit, gas_used, timestamp, extra, mix_hash, nonce. */
FN_BEGIN mako_header_encode_meta
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #HDR_NUMBER]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lhem_err
    mov     x0, x19
    ldr     x1, [x20, #HDR_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lhem_err
    mov     x0, x19
    ldr     x1, [x20, #HDR_GAS_USED]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lhem_err
    mov     x0, x19
    ldr     x1, [x20, #HDR_TIMESTAMP]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lhem_err
    mov     x0, x19
    ldp     x1, x2, [x20, #HDR_EXTRA_DATA]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lhem_err
    mov     x0, x19
    add     x1, x20, #HDR_MIX_HASH
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lhem_err
    mov     x0, x19
    add     x1, x20, #HDR_NONCE
    mov     x2, #8
    bl      SYM(mako_rlp_w_bytes)
.Lhem_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_header_encode_meta

/* i64 mako_header_encode_opt(Slice *w, const MakoHeader *hdr) -> MAKO_OK or err.
 * Encodes optional fields 16..21 per HDR_FLAGS bits 0..5. */
FN_BEGIN mako_header_encode_opt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x20, #HDR_FLAGS]

    tbz     x21, #0, .Lheo_ok
    mov     x0, x19
    ldr     x1, [x20, #HDR_BASE_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lheo_err

    tbz     x21, #1, .Lheo_ok
    mov     x0, x19
    add     x1, x20, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lheo_err

    tbz     x21, #2, .Lheo_ok
    mov     x0, x19
    ldr     x1, [x20, #HDR_BLOB_GAS_USED]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lheo_err

    tbz     x21, #3, .Lheo_ok
    mov     x0, x19
    ldr     x1, [x20, #HDR_EXCESS_BLOB_GAS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lheo_err

    tbz     x21, #4, .Lheo_ok
    mov     x0, x19
    add     x1, x20, #HDR_BEACON_ROOT
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lheo_err

    tbz     x21, #5, .Lheo_ok
    mov     x0, x19
    add     x1, x20, #HDR_REQUESTS_HASH
    bl      SYM(mako_rlp_w_b256)
    b       .Lheo_err
.Lheo_ok:
    mov     x0, #MAKO_OK
.Lheo_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_header_encode_opt

/* i64 mako_header_encode(u8 *dst, u64 cap, const MakoHeader *hdr,
 *                        u8 *scratch, u64 scratch_cap) -> encoded len or err. */
FN_BEGIN mako_header_encode
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* hdr */
    mov     x22, x3                 /* scratch */
    mov     x23, x4                 /* scratch_cap */
    /* writer w[16] at [sp,#64..#79] */
    stp     x22, x23, [sp, #64]

    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_header_encode_core)
    cbnz    x0, .Lhe_ret
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_header_encode_meta)
    cbnz    x0, .Lhe_ret
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_header_encode_opt)
    cbnz    x0, .Lhe_ret

    ldr     x3, [sp, #72]           /* w.rem */
    sub     x3, x23, x3             /* fields_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_rlp_encode_list)
.Lhe_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_header_encode

/* i64 mako_header_decode_core(MakoHeader *hdr, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_header_decode_core
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* bloom_sl[16] at [sp,#32..#47] */

    add     x0, x19, #HDR_PARENT_HASH
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdc_err
    add     x0, x19, #HDR_OMMERS_HASH
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdc_err
    add     x0, x19, #HDR_BENEFICIARY
    mov     x1, x20
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Lhdc_err
    add     x0, x19, #HDR_STATE_ROOT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdc_err
    add     x0, x19, #HDR_TXS_ROOT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdc_err
    add     x0, x19, #HDR_RECEIPTS_ROOT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdc_err

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lhdc_err
    ldp     x1, x2, [sp, #32]
    cmp     x2, #BLOOM_SIZE
    b.ne    .Lhdc_syntax
    add     x0, x19, #HDR_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)

    add     x0, x19, #HDR_DIFFICULTY
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    b       .Lhdc_err
.Lhdc_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lhdc_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_header_decode_core

/* i64 mako_header_decode_meta(MakoHeader *hdr, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_header_decode_meta
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* nonce_sl[16] at [sp,#32..#47] */

    add     x0, x19, #HDR_NUMBER
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdm_err
    add     x0, x19, #HDR_GAS_LIMIT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdm_err
    add     x0, x19, #HDR_GAS_USED
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdm_err
    add     x0, x19, #HDR_TIMESTAMP
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdm_err
    add     x0, x19, #HDR_EXTRA_DATA
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lhdm_err
    add     x0, x19, #HDR_MIX_HASH
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdm_err

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lhdm_err
    ldp     x1, x2, [sp, #32]
    cmp     x2, #8
    b.ne    .Lhdm_syntax
    add     x0, x19, #HDR_NONCE
    mov     x2, #8
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Lhdm_err
.Lhdm_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lhdm_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_header_decode_meta

/* i64 mako_header_decode_opt(MakoHeader *hdr, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_header_decode_opt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, #0                 /* flags */

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lhdo_done
    add     x0, x19, #HDR_BASE_FEE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdo_err
    orr     x21, x21, #HDR_FLAG_BASE_FEE

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lhdo_done
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdo_err
    orr     x21, x21, #HDR_FLAG_WITHDRAWALS

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lhdo_done
    add     x0, x19, #HDR_BLOB_GAS_USED
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdo_err
    orr     x21, x21, #HDR_FLAG_BLOB_GAS

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lhdo_done
    add     x0, x19, #HDR_EXCESS_BLOB_GAS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lhdo_err
    orr     x21, x21, #HDR_FLAG_EXCESS_BLOB

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lhdo_done
    add     x0, x19, #HDR_BEACON_ROOT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdo_err
    orr     x21, x21, #HDR_FLAG_BEACON_ROOT

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lhdo_done
    add     x0, x19, #HDR_REQUESTS_HASH
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lhdo_err
    orr     x21, x21, #HDR_FLAG_REQUESTS_HASH

.Lhdo_done:
    str     x21, [x19, #HDR_FLAGS]
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
.Lhdo_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_header_decode_opt

/* i64 mako_header_decode(MakoHeader *hdr, const u8 *src, u64 len) -> MAKO_OK or err.
 * Decodes canonical RLP block header and computes HDR_HASH = keccak256(src, len). */
FN_BEGIN mako_header_decode
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* hdr */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    /* outer_cur[16]=[sp,#48], list_cur[16]=[sp,#64] */

    mov     x0, x19
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)

    stp     x20, x21, [sp, #48]
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lhd_err
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lhd_err

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_header_decode_core)
    cbnz    x0, .Lhd_err
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_header_decode_meta)
    cbnz    x0, .Lhd_err
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_header_decode_opt)
    cbnz    x0, .Lhd_err

    add     x0, x19, #HDR_HASH
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lhd_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_header_decode

/* u64 mako_header_encode_holocene_extra(u8 dst[9], u32 denom, u32 elast) -> 9.
 * Format: [0x00, be32(denom), be32(elast)]. */
FN_BEGIN mako_header_encode_holocene_extra
    mov     w3, #0
    strb    w3, [x0, #0]
    and     x1, x1, #0xffffffff
    rev     x1, x1
    lsr     x1, x1, #32
    stur    w1, [x0, #1]
    and     x2, x2, #0xffffffff
    rev     x2, x2
    lsr     x2, x2, #32
    stur    w2, [x0, #5]
    mov     x0, #9
    ret
FN_END mako_header_encode_holocene_extra

/* i64 mako_header_decode_holocene_extra(u32 *denom, u32 *elast, const u8 *src, u64 len). */
FN_BEGIN mako_header_decode_holocene_extra
    cmp     x3, #9
    b.ne    .Ldhe_err
    ldrb    w4, [x2, #0]
    cbnz    w4, .Ldhe_err
    ldur    w5, [x2, #1]
    ldur    w6, [x2, #5]
    rev     x5, x5
    lsr     x5, x5, #32
    rev     x6, x6
    lsr     x6, x6, #32
    str     w5, [x0, #0]
    str     w6, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Ldhe_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_header_decode_holocene_extra

/* u64 mako_header_encode_jovian_extra(u8 dst[17], u32 denom, u32 elast, u64 min_bf) -> 17.
 * Format: [0x01, be32(denom), be32(elast), be64(min_base_fee)]. */
FN_BEGIN mako_header_encode_jovian_extra
    mov     w4, #1
    strb    w4, [x0, #0]
    and     x1, x1, #0xffffffff
    rev     x1, x1
    lsr     x1, x1, #32
    stur    w1, [x0, #1]
    and     x2, x2, #0xffffffff
    rev     x2, x2
    lsr     x2, x2, #32
    stur    w2, [x0, #5]
    rev     x3, x3
    stur    x3, [x0, #9]
    mov     x0, #17
    ret
FN_END mako_header_encode_jovian_extra

/* i64 mako_header_decode_jovian_extra(u32 *denom, u32 *elast, u64 *min_bf,
 *                                     const u8 *src, u64 len) -> MAKO_OK or err. */
FN_BEGIN mako_header_decode_jovian_extra
    cmp     x4, #17
    b.ne    .Ldje_err
    ldrb    w5, [x3, #0]
    cmp     w5, #1
    b.ne    .Ldje_err
    ldur    w6, [x3, #1]
    ldur    w7, [x3, #5]
    ldur    x8, [x3, #9]
    rev     x6, x6
    lsr     x6, x6, #32
    rev     x7, x7
    lsr     x7, x7, #32
    rev     x8, x8
    str     w6, [x0, #0]
    str     w7, [x1, #0]
    str     x8, [x2, #0]
    mov     x0, #MAKO_OK
    ret
.Ldje_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_header_decode_jovian_extra
