/* End-to-end verified devnet batcher -> EIP-4844 blob -> consensus verifier pipeline.
 *
 * Bridges batcher compression + OP Stack framing + EIP-4844 blob encoding with the
 * consensus lane's mako_blob_decode and mako_frame_parse_v0 in pure AArch64 assembly.
 *
 * Exports:
 *   u64 mako_devnet_verify_roots(seq_root, ver_root, seq_hash, ver_hash) -> 1 if eq else 0
 *   i64 mako_devnet_pack_blob_batch(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err
 *   i64 mako_devnet_unpack_blob_batch(blob_in, out_raw, out_cap, scratch, scap) -> len|err
 *   i64 mako_devnet_pack_zlib_blob(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err
 *   i64 mako_devnet_pack_brotli_huff_blob(id16, raw, rlen, blob, scratch, scap) -> 131072|err
 *   i64 mako_devnet_pack_zlib_dyn_blob(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err
 *   i64 mako_devnet_unpack_channel_auto(blob_in, out_raw, out_cap, scratch, scap) -> len|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../channel/channel.inc"
#include "../../consensus/consensus.inc"

/* u64 mako_devnet_verify_roots(seq_root[32], ver_root[32], seq_hash[32], ver_hash[32]) -> 0|1.
 * Constant-time 64-byte equality check proving identical L2 state root and block hash. */
FN_BEGIN mako_devnet_verify_roots
    ldp     x4, x5, [x0, #0]
    ldp     x6, x7, [x1, #0]
    eor     x8, x4, x6
    eor     x9, x5, x7
    orr     x8, x8, x9
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x1, #16]
    eor     x9, x4, x6
    orr     x8, x8, x9
    eor     x9, x5, x7
    orr     x8, x8, x9
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x3, #0]
    eor     x9, x4, x6
    orr     x8, x8, x9
    eor     x9, x5, x7
    orr     x8, x8, x9
    ldp     x4, x5, [x2, #16]
    ldp     x6, x7, [x3, #16]
    eor     x9, x4, x6
    orr     x8, x8, x9
    eor     x9, x5, x7
    orr     x8, x8, x9
    cmp     x8, #0
    cset    x0, eq
    ret
FN_END mako_devnet_verify_roots

/* i64 mako_devnet_pack_blob_batch(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err.
 * Compresses raw via Brotli (0x01), frames with channel_id + DerivationVersion0 (0x00),
 * and encodes into 131,072B EIP-4844 blob (all 4096 FEs < BLS12-381 r).
 * Requires scratch_cap >= 262144 (128K comp + 128K v0-frame). */
FN_BEGIN mako_devnet_pack_blob_batch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movz    x7, #0x0004, lsl #16        /* 262144 */
    cmp     x5, x7
    b.lo    .Ldpb_full
    mov     x19, x0                     /* id16 */
    mov     x20, x3                     /* blob_out */
    mov     x21, x4                     /* scratch: [0..131072)=comp, [131072..262144)=v0 */
    /* 1. Compress raw[0..raw_len) -> scratch[0..130020) via Brotli 0x01 channel */
    mov     x0, x1
    mov     x1, x2
    mov     x2, x21
    movz    x3, #0xfbe4
    movk    x3, #0x0001, lsl #16        /* 130020 = 130044 - 24 */
    bl      SYM(mako_brotli_channel_compress)
    cmp     x0, #0
    b.lt    .Ldpb_ret
    mov     x22, x0                     /* comp_len <= 130020 */
    /* 2. Write DerivationVersion0 (0x00) at scratch[131072] + OP Stack frame at +1 */
    add     x23, x21, #0x20000
    mov     x0, x23
    mov     x1, #0
    mov     x2, #CH_DERIVATION_V0
    bl      SYM(mako_batcher_store_u8)
    add     x0, x23, #1
    mov     x1, x19                     /* id16 */
    mov     x2, #0                      /* frame_number = 0 */
    mov     x3, x21                     /* comp data */
    mov     x4, x22                     /* dlen */
    mov     x5, #1                      /* is_last = 1 */
    bl      SYM(mako_channel_encode_frame_raw)
    add     x1, x0, #1                  /* v0_len = 1 + comp_len + 23 <= 130044 */
    /* 3. Encode v0_tx into 131,072B EIP-4844 blob */
    mov     x0, x23
    mov     x2, x20
    bl      SYM(mako_batcher_blob_encode)
    b       .Ldpb_ret
.Ldpb_full:
    mov     x0, #MAKO_ERR_FULL
.Ldpb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_devnet_pack_blob_batch

/* i64 mako_devnet_unpack_blob_batch(blob_in, out_raw, out_cap, scratch, scap) -> len|err.
 * Decodes 131,072B EIP-4844 blob via consensus mako_blob_decode, parses v0 frame via
 * consensus mako_frame_parse_v0, and decompresses Brotli 0x01 channel into out_raw.
 * Requires scratch_cap >= 131072 (130048B blob raw + FrameView[4]). */
FN_BEGIN mako_devnet_unpack_blob_batch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movz    x5, #0x0002, lsl #16        /* 131072 */
    cmp     x4, x5
    b.lo    .Ldub_full
    mov     x19, x1                     /* out_raw */
    mov     x20, x2                     /* out_cap */
    mov     x21, x3                     /* scratch: [0..130048)=raw, [130048..130208)=fv[4] */
    /* 1. Consensus lane EIP-4844 blob decode -> payload at scratch[4 .. 4 + plen] */
    mov     x2, x0                      /* blob_in */
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16        /* 130048 */
    bl      SYM(mako_blob_decode)
    cmp     x0, #0
    b.lt    .Ldub_ret
    mov     x22, x0                     /* v0_len <= 130044 */
    /* 2. Consensus lane v0 frame parse -> FrameView at scratch + 130048 */
    movz    x23, #0xfc00
    movk    x23, #0x0001, lsl #16       /* 130048 */
    add     x0, x21, x23                /* FrameView *out */
    mov     x1, #4                      /* max_frames */
    add     x2, x21, #4                 /* v0 payload */
    mov     x3, x22                     /* v0_len */
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, #1
    b.ne    .Ldub_inv
    /* 3. Load frame[0].data_ptr and data_len via leaf helper and Brotli-decompress */
    mov     x0, x21
    add     x1, x23, #FRAME_DATA_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* data_ptr */
    mov     x0, x21
    add     x1, x23, #FRAME_DATA_LEN
    bl      SYM(mako_channel_load_u64)
    and     x1, x0, #0xffffffff         /* data_len (u32) */
    mov     x0, x24
    mov     x2, x19
    mov     x3, x20
    bl      SYM(mako_brotli_channel_decompress)
    b       .Ldub_ret
.Ldub_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Ldub_ret
.Ldub_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldub_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_devnet_unpack_blob_batch

/* i64 mako_devnet_pack_zlib_blob(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err.
 * Compresses raw via O(1) 32KiB hash-table RFC 1950 zlib, frames with DerivationVersion0,
 * and encodes into 131,072B EIP-4844 blob. Requires scap >= 327680 (64K HT + 128K + 128K). */
FN_BEGIN mako_devnet_pack_zlib_blob
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movz    x7, #0x0005, lsl #16        /* 327680 */
    cmp     x5, x7
    b.lo    .Ldpz_full
    mov     x19, x0                     /* id16 */
    mov     x20, x3                     /* blob_out */
    mov     x21, x4                     /* scratch: [0..64K)=ht,[64K..192K)=comp,[192K..320K)=v0 */
    /* 1. Compress raw -> scratch[65536..195556) using 32KiB hash-table zlib */
    mov     x0, x1
    mov     x1, x2
    add     x2, x21, #0x10000
    movz    x3, #0xfbe4
    movk    x3, #0x0001, lsl #16        /* 130020 */
    mov     x4, x21                     /* ht[16384] */
    bl      SYM(mako_zlib_compress_ht)
    cmp     x0, #0
    b.lt    .Ldpz_ret
    mov     x22, x0
    /* 2. Write DerivationVersion0 (0x00) at scratch[196608] + OP Stack frame at +1 */
    add     x23, x21, #0x30000
    mov     x0, x23
    mov     x1, #0
    mov     x2, #CH_DERIVATION_V0
    bl      SYM(mako_batcher_store_u8)
    add     x0, x23, #1
    mov     x1, x19
    mov     x2, #0
    add     x3, x21, #0x10000
    mov     x4, x22
    mov     x5, #1
    bl      SYM(mako_channel_encode_frame_raw)
    add     x1, x0, #1
    /* 3. Encode v0_tx into 131,072B EIP-4844 blob */
    mov     x0, x23
    mov     x2, x20
    bl      SYM(mako_batcher_blob_encode)
    b       .Ldpz_ret
.Ldpz_full:
    mov     x0, #MAKO_ERR_FULL
.Ldpz_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_devnet_pack_zlib_blob

/* i64 mako_devnet_unpack_channel_auto(blob_in, out_raw, out_cap, scratch, scap) -> len|err.
 * Decodes EIP-4844 blob -> v0 frame, auto-detects Brotli (0x01: full RFC 7932 Huffman when
 * scap >= 147456, else static) vs RFC 1950 zlib (including BTYPE=2 Dynamic Huffman). */
FN_BEGIN mako_devnet_unpack_channel_auto
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    movz    x5, #0x0002, lsl #16        /* 131072 */
    cmp     x4, x5
    b.lo    .Ldua_full
    mov     x19, x1                     /* out_raw */
    mov     x20, x2                     /* out_cap */
    mov     x21, x3                     /* scratch */
    mov     x26, x4                     /* scap */
    mov     x2, x0
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16        /* 130048 */
    bl      SYM(mako_blob_decode)
    cmp     x0, #0
    b.lt    .Ldua_ret
    mov     x22, x0
    movz    x23, #0xfc00
    movk    x23, #0x0001, lsl #16
    add     x0, x21, x23
    mov     x1, #4
    add     x2, x21, #4
    mov     x3, x22
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, #1
    b.ne    .Ldua_inv
    mov     x0, x21
    add     x1, x23, #FRAME_DATA_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* data_ptr */
    mov     x0, x21
    add     x1, x23, #FRAME_DATA_LEN
    bl      SYM(mako_channel_load_u64)
    and     x25, x0, #0xffffffff        /* data_len */
    cbz     x25, .Ldua_inv
    mov     x0, x24
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #CH_COMP_BROTLI
    mov     x0, x24
    mov     x1, x25
    mov     x2, x19
    mov     x3, x20
    b.ne    .Ldua_zlib
    movz    x5, #0x4000
    movk    x5, #0x0002, lsl #16        /* 147456 = 131072 + 16384 */
    cmp     x26, x5
    b.lo    .Ldua_bh_static
    add     x4, x21, #0x20000           /* ws[16384] */
    bl      SYM(mako_brotli_channel_decompress_huff)
    b       .Ldua_ret
.Ldua_bh_static:
    bl      SYM(mako_brotli_channel_decompress)
    b       .Ldua_ret
.Ldua_zlib:
    bl      SYM(mako_zlib_decompress)
    b       .Ldua_ret
.Ldua_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Ldua_ret
.Ldua_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldua_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_devnet_unpack_channel_auto

/* i64 mako_devnet_pack_brotli_huff_blob(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err.
 * Compresses raw via RFC 7932 Brotli Huffman (0x01), frames with DerivationVersion0, and
 * encodes into 131,072B EIP-4844 blob. Requires scap >= 327680 (ws@0, comp@64K, v0@192K). */
FN_BEGIN mako_devnet_pack_brotli_huff_blob
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movz    x7, #0x0005, lsl #16        /* 327680 */
    cmp     x5, x7
    b.lo    .Ldpbh_full
    mov     x19, x0                     /* id16 */
    mov     x20, x3                     /* blob_out */
    mov     x21, x4                     /* scratch: [0..16K)=ws,[64K..192K)=comp,[192K..320K)=v0 */
    /* 1. Compress raw -> scratch[65536..195556) via RFC 7932 Brotli Huffman 0x01 channel */
    mov     x0, x1
    mov     x1, x2
    add     x2, x21, #0x10000
    movz    x3, #0xfbe4
    movk    x3, #0x0001, lsl #16        /* 130020 */
    mov     x4, x21                     /* ws[16384] */
    bl      SYM(mako_brotli_channel_compress_huff)
    cmp     x0, #0
    b.lt    .Ldpbh_ret
    mov     x22, x0
    /* 2. Write DerivationVersion0 (0x00) at scratch[196608] + OP Stack frame at +1 */
    add     x23, x21, #0x30000
    mov     x0, x23
    mov     x1, #0
    mov     x2, #CH_DERIVATION_V0
    bl      SYM(mako_batcher_store_u8)
    add     x0, x23, #1
    mov     x1, x19
    mov     x2, #0
    add     x3, x21, #0x10000
    mov     x4, x22
    mov     x5, #1
    bl      SYM(mako_channel_encode_frame_raw)
    add     x1, x0, #1
    /* 3. Encode v0_tx into 131,072B EIP-4844 blob */
    mov     x0, x23
    mov     x2, x20
    bl      SYM(mako_batcher_blob_encode)
    b       .Ldpbh_ret
.Ldpbh_full:
    mov     x0, #MAKO_ERR_FULL
.Ldpbh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_devnet_pack_brotli_huff_blob

/* i64 mako_devnet_pack_zlib_dyn_blob(id16, raw, raw_len, blob_out, scratch, scap) -> 131072|err.
 * Compresses raw via optimal RFC 1951 Dynamic Huffman (BTYPE=2) zlib, frames with v0, and
 * encodes into 131,072B EIP-4844 blob. Requires scap >= 393216 (ht@0,ws@64K,comp@128K,v0@256K). */
FN_BEGIN mako_devnet_pack_zlib_dyn_blob
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movz    x7, #0x0006, lsl #16        /* 393216 */
    cmp     x5, x7
    b.lo    .Ldpzd_full
    mov     x19, x0                     /* id16 */
    mov     x20, x3                     /* blob_out */
    mov     x21, x4                     /* [0..64K)=ht,[64K..75K)=ws,[128K)=comp,[256K)=v0 */
    /* 1. Compress raw -> scratch[131072..261092) using Dynamic Huffman (BTYPE=2) zlib */
    mov     x0, x1
    mov     x1, x2
    add     x2, x21, #0x20000
    movz    x3, #0xfbe4
    movk    x3, #0x0001, lsl #16        /* 130020 */
    mov     x4, x21                     /* ht[65536] */
    add     x5, x21, #0x10000           /* ws[11008] */
    bl      SYM(mako_zlib_compress_dyn)
    cmp     x0, #0
    b.lt    .Ldpzd_ret
    mov     x22, x0
    /* 2. Write DerivationVersion0 (0x00) at scratch[262144] + OP Stack frame at +1 */
    add     x23, x21, #0x40000
    mov     x0, x23
    mov     x1, #0
    mov     x2, #CH_DERIVATION_V0
    bl      SYM(mako_batcher_store_u8)
    add     x0, x23, #1
    mov     x1, x19
    mov     x2, #0
    add     x3, x21, #0x20000
    mov     x4, x22
    mov     x5, #1
    bl      SYM(mako_channel_encode_frame_raw)
    add     x1, x0, #1
    /* 3. Encode v0_tx into 131,072B EIP-4844 blob */
    mov     x0, x23
    mov     x2, x20
    bl      SYM(mako_batcher_blob_encode)
    b       .Ldpzd_ret
.Ldpzd_full:
    mov     x0, #MAKO_ERR_FULL
.Ldpzd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_devnet_pack_zlib_dyn_blob
