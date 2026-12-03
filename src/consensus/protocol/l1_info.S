/* OP Stack L1BlockInfo system deposit tx (0x7e) calldata & envelope codecs in AArch64.
 * Supports Bedrock (260B), Ecotone (164B), Isthmus (176B), and Jovian (178B). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_l1info_copy64(u8 *dst, const u8 *src) -> 0 (zero-spill, load-all-then-store-all). */
FN_BEGIN mako_l1info_copy64
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    mov     x0, #0
    ret
FN_END mako_l1info_copy64

/* u64 mako_l1info_encode_bedrock_head(u8 *dst, const L1BlockInfoData *info) -> 196.
 * Zero-spill leaf writing Bedrock selector + first 6 ABI words (dst[0..196]). */
FN_BEGIN mako_l1info_encode_bedrock_head
    /* Hoist ALL reads from info before any store to dst. */
    ldr     x3, [x1, #L1INFO_NUMBER]
    ldr     x4, [x1, #L1INFO_TIME]
    ldr     x5, [x1, #L1INFO_BASE_FEE]
    ldr     x6, [x1, #L1INFO_SEQ_NUM]
    ldp     x7, x8, [x1, #L1INFO_BLOCK_HASH]
    ldp     x9, x10, [x1, #(L1INFO_BLOCK_HASH + 16)]
    add     x14, x1, #L1INFO_BATCHER_ADDR
    ldp     x11, x12, [x14, #0]
    ldr     w13, [x14, #16]
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    /* Commit all 196 bytes to dst. */
    movz    w14, #0x5d01
    movk    w14, #0xb98e, lsl #16
    str     w14, [x0, #0]
    add     x15, x0, #4
    stp     xzr, xzr, [x15, #0]
    stp     xzr, x3, [x15, #16]
    stp     xzr, xzr, [x15, #32]
    stp     xzr, x4, [x15, #48]
    stp     xzr, xzr, [x15, #64]
    stp     xzr, x5, [x15, #80]
    stp     x7, x8, [x15, #96]
    stp     x9, x10, [x15, #112]
    stp     xzr, xzr, [x15, #128]
    stp     xzr, x6, [x15, #144]
    str     xzr, [x15, #160]
    str     wzr, [x15, #168]
    add     x15, x15, #172
    stp     x11, x12, [x15, #0]
    str     w13, [x15, #16]
    mov     x0, #196
    ret
FN_END mako_l1info_encode_bedrock_head

/* i64 mako_l1info_encode_bedrock(u8 *dst, u64 cap, const L1BlockInfoData *info) -> 260 or -4. */
FN_BEGIN mako_l1info_encode_bedrock
    cmp     x1, #MAKO_L1INFO_BEDROCK_LEN
    b.lo    .Lleb_bounds
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    mov     x1, x20
    bl      SYM(mako_l1info_encode_bedrock_head)
    add     x0, x19, #196
    add     x1, x20, #L1INFO_OVERHEAD
    bl      SYM(mako_l1info_copy64)
    mov     x0, #MAKO_L1INFO_BEDROCK_LEN
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lleb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_l1info_encode_bedrock

/* u64 mako_l1info_encode_ecotone_body(u8 *dst_body, const L1BlockInfoData *info) -> 160.
 * Zero-spill load-hoisted leaf writing Ecotone+ body into dst_body[0..160]. */
FN_BEGIN mako_l1info_encode_ecotone_body
    /* Hoist ALL 13 loads from info into x2..x16 before writing to dst_body. */
    ldr     w2, [x1, #L1INFO_BASE_FEE_SCALAR]
    ldr     w3, [x1, #L1INFO_BLOB_BASE_FEE_SCALAR]
    ldr     x4, [x1, #L1INFO_SEQ_NUM]
    ldr     x5, [x1, #L1INFO_TIME]
    ldr     x6, [x1, #L1INFO_NUMBER]
    ldr     x7, [x1, #L1INFO_BASE_FEE]
    ldp     x8, x9, [x1, #L1INFO_BLOB_BASE_FEE_HI]
    ldp     x10, x11, [x1, #L1INFO_BLOCK_HASH]
    ldp     x12, x13, [x1, #(L1INFO_BLOCK_HASH + 16)]
    add     x17, x1, #L1INFO_BATCHER_ADDR
    ldp     x14, x15, [x17, #0]
    ldr     w16, [x17, #16]
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    lsr     x3, x3, #32
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    /* Commit all 160 bytes cleanly. */
    str     w2, [x0, #0]
    str     w3, [x0, #4]
    str     x4, [x0, #8]
    str     x5, [x0, #16]
    str     x6, [x0, #24]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, x7, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     x8, x9, [x0, #80]
    stp     x10, x11, [x0, #96]
    stp     x12, x13, [x0, #112]
    str     xzr, [x0, #128]
    str     wzr, [x0, #136]
    add     x17, x0, #140
    stp     x14, x15, [x17, #0]
    str     w16, [x17, #16]
    mov     x0, #160
    ret
FN_END mako_l1info_encode_ecotone_body

/* i64 mako_l1info_encode_calldata(u8 *dst, u64 cap, const L1BlockInfoData *info) -> len or < 0.
 * Dispatches Bedrock (260B), Ecotone (164B), Isthmus (176B), and Jovian (178B). */
FN_BEGIN mako_l1info_encode_calldata
    ldrb    w3, [x2, #L1INFO_VARIANT]
    cbz     w3, .Llec_bedrock
    cmp     w3, #MAKO_L1INFO_JOVIAN
    b.hi    .Llec_invalid
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    cmp     w3, #MAKO_L1INFO_ECOTONE
    b.eq    .Llec_eco
    cmp     w3, #MAKO_L1INFO_ISTHMUS
    b.eq    .Llec_ist
    cmp     x1, #MAKO_L1INFO_JOVIAN_LEN
    b.lo    .Llec_bounds
    movz    w4, #0xb63d
    movk    w4, #0x2bbe, lsl #16
    b       .Llec_body
.Llec_eco:
    cmp     x1, #MAKO_L1INFO_ECOTONE_LEN
    b.lo    .Llec_bounds
    movz    w4, #0x0a44
    movk    w4, #0x205e, lsl #16
    b       .Llec_body
.Llec_ist:
    cmp     x1, #MAKO_L1INFO_ISTHMUS_LEN
    b.lo    .Llec_bounds
    movz    w4, #0x8909
    movk    w4, #0xbe99, lsl #16
.Llec_body:
    str     w4, [x19, #0]
    add     x0, x19, #4
    mov     x1, x20
    bl      SYM(mako_l1info_encode_ecotone_body)
    mov     x5, x19
    mov     x6, x20
    mov     x7, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    cmp     x7, #MAKO_L1INFO_ECOTONE
    b.eq    .Llec_ret_eco
    ldr     w2, [x6, #L1INFO_OP_FEE_SCALAR]
    ldr     x3, [x6, #L1INFO_OP_FEE_CONST]
    ldrh    w4, [x6, #L1INFO_DA_FOOTPRINT_SCALAR]
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    str     w2, [x5, #164]
    str     x3, [x5, #168]
    cmp     x7, #MAKO_L1INFO_ISTHMUS
    b.eq    .Llec_ret_ist
    rev16   w4, w4
    strh    w4, [x5, #176]
    mov     x0, #MAKO_L1INFO_JOVIAN_LEN
    ret
.Llec_ret_eco:
    mov     x0, #MAKO_L1INFO_ECOTONE_LEN
    ret
.Llec_ret_ist:
    mov     x0, #MAKO_L1INFO_ISTHMUS_LEN
    ret
.Llec_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Llec_bedrock:
    stp     x29, x30, [sp, #-16]!
    bl      SYM(mako_l1info_encode_bedrock)
    ldp     x29, x30, [sp], #16
    ret
.Llec_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1info_encode_calldata

/* u64 mako_l1info_decode_bedrock_head(L1BlockInfoData *out, const u8 *buf) -> 0.
 * Zero-spill load-hoisted leaf decoding Bedrock buf[0..196] and clearing post-Bedrock fields. */
FN_BEGIN mako_l1info_decode_bedrock_head
    ldr     x2, [x1, #28]
    ldr     x3, [x1, #60]
    ldr     x4, [x1, #92]
    ldr     x5, [x1, #156]
    add     x14, x1, #100
    ldp     x6, x7, [x14, #0]
    ldp     x8, x9, [x14, #16]
    add     x14, x1, #176
    ldp     x10, x11, [x14, #0]
    ldr     w12, [x14, #16]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x6, x7, [x0, #L1INFO_BLOCK_HASH]
    stp     x8, x9, [x0, #(L1INFO_BLOCK_HASH + 16)]
    stp     x2, x3, [x0, #L1INFO_NUMBER]
    stp     x4, x5, [x0, #L1INFO_BASE_FEE]
    stp     xzr, xzr, [x0, #L1INFO_BLOB_BASE_FEE_HI]
    str     xzr, [x0, #L1INFO_OP_FEE_CONST]
    add     x15, x0, #L1INFO_BATCHER_ADDR
    stp     x10, x11, [x15, #0]
    str     w12, [x15, #16]
    str     wzr, [x0, #L1INFO_BASE_FEE_SCALAR]
    str     wzr, [x0, #L1INFO_BLOB_BASE_FEE_SCALAR]
    str     wzr, [x0, #L1INFO_OP_FEE_SCALAR]
    strh    wzr, [x0, #L1INFO_DA_FOOTPRINT_SCALAR]
    strb    wzr, [x0, #L1INFO_VARIANT]
    mov     x0, #0
    ret
FN_END mako_l1info_decode_bedrock_head

/* u64 mako_l1info_decode_bedrock(L1BlockInfoData *out, const u8 *buf) -> 0 (260B Bedrock). */
FN_BEGIN mako_l1info_decode_bedrock
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_l1info_decode_bedrock_head)
    add     x0, x19, #L1INFO_OVERHEAD
    add     x1, x20, #196
    bl      SYM(mako_l1info_copy64)
    mov     x0, #MAKO_L1INFO_BEDROCK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_l1info_decode_bedrock

/* u64 mako_l1info_decode_ecotone_body(L1BlockInfoData *out, const u8 *buf) -> 0.
 * Zero-spill load-hoisted leaf decoding shared 164-byte Ecotone+ prefix. */
FN_BEGIN mako_l1info_decode_ecotone_body
    ldr     w2, [x1, #4]
    ldr     w3, [x1, #8]
    ldr     x4, [x1, #12]
    ldr     x5, [x1, #20]
    ldr     x6, [x1, #28]
    ldr     x7, [x1, #60]
    ldr     x8, [x1, #84]
    ldr     x9, [x1, #92]
    add     x17, x1, #100
    ldp     x10, x11, [x17, #0]
    ldp     x12, x13, [x17, #16]
    add     x17, x1, #144
    ldp     x14, x15, [x17, #0]
    ldr     w16, [x17, #16]
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    lsr     x3, x3, #32
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    stp     x10, x11, [x0, #L1INFO_BLOCK_HASH]
    stp     x12, x13, [x0, #(L1INFO_BLOCK_HASH + 16)]
    stp     x6, x5, [x0, #L1INFO_NUMBER]
    stp     x7, x4, [x0, #L1INFO_BASE_FEE]
    stp     x8, x9, [x0, #L1INFO_BLOB_BASE_FEE_HI]
    add     x17, x0, #L1INFO_BATCHER_ADDR
    stp     x14, x15, [x17, #0]
    str     w16, [x17, #16]
    str     w2, [x0, #L1INFO_BASE_FEE_SCALAR]
    str     w3, [x0, #L1INFO_BLOB_BASE_FEE_SCALAR]
    mov     x0, #0
    ret
FN_END mako_l1info_decode_ecotone_body

/* i64 mako_l1info_decode_calldata(L1BlockInfoData *out, const u8 *buf, u64 len) -> variant or <0.
 * Dispatches by 4-byte selector, checks exact length, normalizes Jovian da_footprint 0 -> 400. */
FN_BEGIN mako_l1info_decode_calldata
    cmp     x2, #4
    b.lo    .Lldc_bounds
    ldr     w3, [x1, #0]
    movz    w4, #0x5d01
    movk    w4, #0xb98e, lsl #16
    cmp     w3, w4
    b.eq    .Lldc_bed
    movz    w4, #0x0a44
    movk    w4, #0x205e, lsl #16
    cmp     w3, w4
    b.eq    .Lldc_eco
    movz    w4, #0x8909
    movk    w4, #0xbe99, lsl #16
    cmp     w3, w4
    b.eq    .Lldc_ist
    movz    w4, #0xb63d
    movk    w4, #0x2bbe, lsl #16
    cmp     w3, w4
    b.ne    .Lldc_invalid
    cmp     x2, #MAKO_L1INFO_JOVIAN_LEN
    b.ne    .Lldc_bounds
    mov     x3, #MAKO_L1INFO_JOVIAN
    b       .Lldc_eco_plus
.Lldc_bed:
    cmp     x2, #MAKO_L1INFO_BEDROCK_LEN
    b.ne    .Lldc_bounds
    stp     x29, x30, [sp, #-16]!
    bl      SYM(mako_l1info_decode_bedrock)
    ldp     x29, x30, [sp], #16
    ret
.Lldc_eco:
    cmp     x2, #MAKO_L1INFO_ECOTONE_LEN
    b.ne    .Lldc_bounds
    mov     x3, #MAKO_L1INFO_ECOTONE
    b       .Lldc_eco_plus
.Lldc_ist:
    cmp     x2, #MAKO_L1INFO_ISTHMUS_LEN
    b.ne    .Lldc_bounds
    mov     x3, #MAKO_L1INFO_ISTHMUS
.Lldc_eco_plus:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x3
    bl      SYM(mako_l1info_decode_ecotone_body)
    mov     x5, x19
    mov     x6, x20
    mov     x7, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    cmp     x7, #MAKO_L1INFO_ECOTONE
    b.eq    .Lldc_store_var
    ldr     w2, [x6, #164]
    ldr     x3, [x6, #168]
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    cmp     x7, #MAKO_L1INFO_ISTHMUS
    b.eq    .Lldc_store_ist
    ldrh    w4, [x6, #176]
    rev16   w4, w4
    uxth    w4, w4
    mov     w8, #MAKO_DA_FOOTPRINT_DEFAULT
    cmp     w4, #0
    csel    w4, w8, w4, eq
    strh    w4, [x5, #L1INFO_DA_FOOTPRINT_SCALAR]
.Lldc_store_ist:
    str     w2, [x5, #L1INFO_OP_FEE_SCALAR]
    str     x3, [x5, #L1INFO_OP_FEE_CONST]
.Lldc_store_var:
    strb    w7, [x5, #L1INFO_VARIANT]
    mov     x0, x7
    ret
.Lldc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lldc_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1info_decode_calldata

/* u64 mako_deposit_source_hash(u8 out[32], u64 domain, const u8 l1_hash[32], u64 seq_or_idx).
 * OP Stack source hash: keccak256(u256_be(domain) || keccak256(l1_hash || u256_be(seq_or_idx))). */
FN_BEGIN mako_deposit_source_hash
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    rev     x3, x3
    str     x3, [sp, #88]
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    stp     xzr, xzr, [sp, #32]
    str     xzr, [sp, #48]
    rev     x20, x20
    str     x20, [sp, #56]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_deposit_source_hash

/* u64 mako_l1info_write_tx_prefix(u8 *dst, const u8 src_hash[32], u64 cd_len, u64 is_regolith).
 * Zero-spill load-hoisted leaf writing 0x7e + RLP headers + deposit fields. */
FN_BEGIN mako_l1info_write_tx_prefix
    /* Hoist src_hash reads before ANY store to dst. */
    ldp     x12, x13, [x1, #0]
    ldp     x14, x15, [x1, #16]
    mov     w4, #MAKO_DEPOSIT_TX_TYPE
    strb    w4, [x0, #0]
    cmp     x3, #0
    cset    x5, eq
    add     x5, x5, #82
    cmp     x2, #256
    cset    x6, hs
    add     x6, x6, #2
    add     x7, x5, x6
    add     x7, x7, x2
    cmp     x7, #256
    b.hs    .Lwtp_l2
    mov     w8, #0xf8
    strb    w8, [x0, #1]
    strb    w7, [x0, #2]
    add     x9, x0, #3
    b       .Lwtp_fields
.Lwtp_l2:
    mov     w8, #0xf9
    strb    w8, [x0, #1]
    lsr     x10, x7, #8
    strb    w10, [x0, #2]
    strb    w7, [x0, #3]
    add     x9, x0, #4
.Lwtp_fields:
    mov     w8, #0xa0
    strb    w8, [x9], #1
    stp     x12, x13, [x9, #0]
    stp     x14, x15, [x9, #16]
    add     x9, x9, #32
    mov     w8, #0x94
    strb    w8, [x9], #1
    movz    x10, #0xadde
    movk    x10, #0xadde, lsl #16
    movk    x10, #0xadde, lsl #32
    movk    x10, #0xadde, lsl #48
    stp     x10, x10, [x9, #0]
    movz    w11, #0xadde
    movk    w11, #0x0100, lsl #16
    str     w11, [x9, #16]
    add     x9, x9, #20
    strb    w8, [x9], #1
    stp     xzr, xzr, [x9, #0]
    str     wzr, [x9, #16]
    mov     w10, #0x42
    strb    w10, [x9, #0]
    mov     w10, #0x15
    strb    w10, [x9, #19]
    add     x9, x9, #20
    mov     w10, #0x80
    strb    w10, [x9, #0]
    strb    w10, [x9, #1]
    add     x9, x9, #2
    cbz     x3, .Lwtp_bed_gas
    movz    w11, #0x0f83
    movk    w11, #0x4042, lsl #16
    str     w11, [x9, #0]
    strb    w10, [x9, #4]
    add     x9, x9, #5
    b       .Lwtp_cd_hdr
.Lwtp_bed_gas:
    mov     w11, #0x84
    strb    w11, [x9, #0]
    movz    w11, #0xf008
    movk    w11, #0x80d1, lsl #16
    str     w11, [x9, #1]
    mov     w11, #0x01
    strb    w11, [x9, #5]
    add     x9, x9, #6
.Lwtp_cd_hdr:
    cmp     x2, #256
    b.hs    .Lwtp_cd2
    mov     w11, #0xb8
    strb    w11, [x9, #0]
    strb    w2, [x9, #1]
    add     x9, x9, #2
    sub     x0, x9, x0
    ret
.Lwtp_cd2:
    mov     w11, #0xb9
    strb    w11, [x9, #0]
    lsr     x12, x2, #8
    strb    w12, [x9, #1]
    strb    w2, [x9, #2]
    add     x9, x9, #3
    sub     x0, x9, x0
    ret
FN_END mako_l1info_write_tx_prefix

/* i64 mako_l1info_build_deposit_tx(u8 *dst, u64 cap, const L1BlockInfoData *info, u64 is_regolith).
 * Builds full EIP-2718 0x7e L1BlockInfo system deposit tx. Returns total tx bytes or < 0. */
FN_BEGIN mako_l1info_build_deposit_tx
    ldrb    w4, [x2, #L1INFO_VARIANT]
    cmp     w4, #MAKO_L1INFO_JOVIAN
    b.hi    .Lbdt_invalid
    mov     x5, #MAKO_L1INFO_BEDROCK_LEN
    mov     x6, #MAKO_L1INFO_ECOTONE_LEN
    cmp     w4, #MAKO_L1INFO_ECOTONE
    csel    x5, x6, x5, eq
    mov     x6, #MAKO_L1INFO_ISTHMUS_LEN
    cmp     w4, #MAKO_L1INFO_ISTHMUS
    csel    x5, x6, x5, eq
    mov     x6, #MAKO_L1INFO_JOVIAN_LEN
    cmp     w4, #MAKO_L1INFO_JOVIAN
    csel    x5, x6, x5, eq
    cmp     x3, #0
    cset    x6, eq
    add     x6, x6, #82
    cmp     x5, #256
    cset    x7, hs
    add     x7, x7, #2
    add     x6, x6, x7
    add     x6, x6, x5
    cmp     x6, #256
    cset    x7, hs
    add     x7, x7, #3
    add     x7, x7, x6
    cmp     x1, x7
    b.lo    .Lbdt_bounds
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x5
    mov     x23, x7
    add     x0, sp, #64
    mov     x1, #MAKO_DEPOSIT_DOMAIN_L1INFO
    add     x2, x20, #L1INFO_BLOCK_HASH
    ldr     x3, [x20, #L1INFO_SEQ_NUM]
    bl      SYM(mako_deposit_source_hash)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    mov     x3, x21
    bl      SYM(mako_l1info_write_tx_prefix)
    mov     x24, x0
    add     x0, x19, x24
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_l1info_encode_calldata)
    tbnz    x0, #63, .Lbdt_ret
    mov     x0, x23
.Lbdt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lbdt_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lbdt_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1info_build_deposit_tx
