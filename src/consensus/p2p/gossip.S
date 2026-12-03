/* OP Stack P2P unsafe L2 block envelope hashing/sig validation, Snappy raw framing codec,
 * and bounded fixed-point peer table & scoring in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

/* u64 mako_p2p_signing_hash(u8 out_hash[32], u64 chain_id, const u8 payload_hash[32]) -> 0.
 * OP Stack P2P block digest: keccak256(0x00*32 || be256(chain_id) || payload_hash[32]). */
FN_BEGIN mako_p2p_signing_hash
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    /* buf[96] at [sp, #16..112] */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    str     xzr, [sp, #64]
    rev     x1, x1
    str     x1, [sp, #72]
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    stp     x4, x5, [sp, #80]
    stp     x6, x7, [sp, #96]
    add     x1, sp, #16
    mov     x2, #96
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_p2p_signing_hash

/* u64 mako_p2p_payload_signing_hash(u8 out_hash[32], u64 chain_id,
 *                                   const u8 *payload, u64 payload_len) -> 0.
 * Computes payload_hash = sha256(payload), then OP Stack P2P signing digest. */
FN_BEGIN mako_p2p_payload_signing_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* payload_hash[32] at [sp, #32..64] */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_sha256)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_p2p_signing_hash)
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_p2p_payload_signing_hash

/* i64 mako_p2p_check_sig_canon(const u8 sig[65]) -> MAKO_OK or MAKO_ERR_CRYPTO.
 * Enforces secp256k1 compact sig rules: v in {0,1}, 0 < r < n, 0 < s <= n/2 (EIP-2 low-S). */
FN_BEGIN mako_p2p_check_sig_canon
    ldrb    w1, [x0, #64]
    cmp     w1, #1
    b.hi    .Lpsc_bad_fast
    /* Load r[0..32] and s[32..64] BE -> LE U256 on stack, checking r != 0 and s != 0. */
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    orr     x6, x2, x3
    orr     x7, x4, x5
    orr     x6, x6, x7
    cbz     x6, .Lpsc_bad_fast
    ldp     x8, x9, [x0, #32]
    ldp     x10, x11, [x0, #48]
    orr     x6, x8, x9
    orr     x7, x10, x11
    orr     x6, x6, x7
    cbz     x6, .Lpsc_bad_fast
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x8, x8
    rev     x9, x9
    rev     x10, x10
    rev     x11, x11
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    /* r_le=[sp,#16..48], s_le=[sp,#48..80] */
    stp     x5, x4, [sp, #16]
    stp     x3, x2, [sp, #32]
    stp     x11, x10, [sp, #48]
    stp     x9, x8, [sp, #64]
    add     x0, sp, #16
    bl      SYM(mako_secp_fn_is_canonical)
    cbz     x0, .Lpsc_bad
    add     x0, sp, #48
    bl      SYM(mako_secp_fn_is_canonical)
    cbz     x0, .Lpsc_bad
    add     x0, sp, #48
    bl      SYM(mako_secp_fn_is_high)
    cbnz    x0, .Lpsc_bad
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #80
    ret
.Lpsc_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ldp     x29, x30, [sp], #80
    ret
.Lpsc_bad_fast:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_p2p_check_sig_canon

/* i64 mako_p2p_check_block_time(u64 blk_ts, u64 now_ts) -> MAKO_OK or MAKO_ERR_INVALID.
 * OP Stack P2P window: now - 60 <= blk_ts <= now + 5 (overflow-safe). */
FN_BEGIN mako_p2p_check_block_time
    cmp     x0, x1
    b.hi    .Lpbt_future
    sub     x2, x1, x0
    cmp     x2, #MAKO_P2P_MAX_PAST_SEC
    b.hi    .Lpbt_invalid
    mov     x0, #MAKO_OK
    ret
.Lpbt_future:
    sub     x2, x0, x1
    cmp     x2, #MAKO_P2P_MAX_FUTURE_SEC
    b.hi    .Lpbt_invalid
    mov     x0, #MAKO_OK
    ret
.Lpbt_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_p2p_check_block_time

/* i64 mako_p2p_envelope_split(P2pEnvelopeView *out, const u8 *decomp, u64 len) -> MAKO_OK or <0. */
FN_BEGIN mako_p2p_envelope_split
    cmp     x2, #66
    b.lo    .Lpes_bounds
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x20
    bl      SYM(mako_p2p_check_sig_canon)
    tbnz    x0, #63, .Lpes_err
    mov     x3, x19
    mov     x4, x20
    add     x5, x20, #MAKO_P2P_SIG_LEN
    sub     x6, x21, #MAKO_P2P_SIG_LEN
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x4, x5, [x3, #P2PENV_SIG_PTR]
    str     x6, [x3, #P2PENV_PAYLOAD_LEN]
    mov     x0, #MAKO_OK
    ret
.Lpes_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpes_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_p2p_envelope_split

/* i64 mako_snappy_declared_len(const u8 *buf, u64 buf_len, u64 *out_len) -> hdr_bytes or < 0.
 * O(1) Snappy preamble zip-bomb guard: enforces declared_len <= 10 MiB (10485760). */
FN_BEGIN mako_snappy_declared_len
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x2
    mov     x2, x1
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Lsdl_ret
    ldr     x3, [x19, #0]
    movz    x4, #0x00a0, lsl #16        /* 10_485_760 = 0x00a00000 */
    cmp     x3, x4
    b.hi    .Lsdl_bounds
.Lsdl_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lsdl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lsdl_ret
FN_END mako_snappy_declared_len

/* i64 mako_snappy_copy_lz(u8 *dst, u64 out_pos, u64 decl_len, u64 offset, u64 copy_len) -> pos'.
 * Overlapping Snappy LZ77 back-reference copy; strictly bounds-checked. */
FN_BEGIN mako_snappy_copy_lz
    cbz     x3, .Lscl_invalid
    cmp     x3, x1
    b.hi    .Lscl_invalid
    sub     x5, x2, x1
    cmp     x4, x5
    b.hi    .Lscl_bounds
    add     x4, x1, x4                  /* end_pos = out_pos + copy_len <= decl_len */
.Lscl_loop:
    cmp     x1, x4
    b.hs    .Lscl_done
    sub     x7, x1, x3
    ldrb    w8, [x0, x7]
    strb    w8, [x0, x1]
    add     x1, x1, #1
    b       .Lscl_loop
.Lscl_done:
    mov     x0, x1
    ret
.Lscl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lscl_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_snappy_copy_lz

/* u64 mako_snappy_put_u8(u8 *dst, u64 off, u8 val) -> 0 (zero-spill leaf). */
FN_BEGIN mako_snappy_put_u8
    strb    w2, [x0, x1]
    mov     x0, #0
    ret
FN_END mako_snappy_put_u8


/* i64 mako_snappy_encode_literal(u8 *dst, u64 dst_cap, const u8 *src, u64 src_len) -> len or <0.
 * Emits wire-valid Snappy raw block (uvarint len + 60-byte short literal chunks). */
FN_BEGIN mako_snappy_encode_literal
    movz    x4, #0x00a0, lsl #16        /* max 10 MiB */
    cmp     x3, x4
    b.hi    .Lsel_bounds_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dst_cap */
    mov     x21, x2                     /* src */
    mov     x22, x3                     /* src_len */
    mov     x2, x3
    bl      SYM(mako_uvarint_encode)
    tbnz    x0, #63, .Lsel_ret
    mov     x23, x0                     /* out_pos */
    mov     x24, #0                     /* in_pos */
.Lsel_chunk:
    cmp     x24, x22
    b.hs    .Lsel_done
    sub     x25, x22, x24
    mov     x5, #60
    cmp     x25, x5
    csel    x25, x5, x25, hi            /* chunk = min(60, rem) in 1..60 */
    sub     x6, x20, x23
    add     x7, x25, #1
    cmp     x6, x7
    b.lo    .Lsel_bounds
    mov     x0, x19
    mov     x1, x23
    sub     x2, x25, #1
    lsl     x2, x2, #2
    bl      SYM(mako_snappy_put_u8)
    add     x23, x23, #1
    add     x0, x19, x23
    add     x1, x21, x24
    mov     x2, x25
    bl      SYM(mako_batcher_memcpy)
    add     x23, x23, x25
    add     x24, x24, x25
    b       .Lsel_chunk
.Lsel_done:
    mov     x0, x23
    b       .Lsel_ret
.Lsel_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsel_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lsel_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_snappy_encode_literal

/* i64 mako_snappy_decode_tag(const u8 *src, u64 in_pos, u64 src_len,
 *                            u64 *out_kind_len, u64 *out_off) -> new_in_pos or < 0.
 * Decodes one Snappy tag: out_kind_len = (is_copy << 63) | len, out_off = copy_offset. */
FN_BEGIN mako_snappy_decode_tag
    cmp     x1, x2
    b.hs    .Lsdt_bounds
    ldrb    w5, [x0, x1]
    add     x1, x1, #1
    and     w6, w5, #3
    cbz     w6, .Lsdt_lit
    cmp     w6, #1
    b.eq    .Lsdt_c1
    cmp     w6, #2
    b.eq    .Lsdt_c2
    /* Copy-4: 4-byte LE offset, len = (tag >> 2) + 1 */
    sub     x7, x2, x1
    cmp     x7, #4
    b.lo    .Lsdt_bounds
    ldr     w8, [x0, x1]
    add     x1, x1, #4
    lsr     x9, x5, #2
    add     x9, x9, #1
    orr     x9, x9, #(1 << 63)
    str     x9, [x3, #0]
    str     x8, [x4, #0]
    mov     x0, x1
    ret
.Lsdt_c2:
    sub     x7, x2, x1
    cmp     x7, #2
    b.lo    .Lsdt_bounds
    ldrh    w8, [x0, x1]
    add     x1, x1, #2
    lsr     x9, x5, #2
    add     x9, x9, #1
    orr     x9, x9, #(1 << 63)
    str     x9, [x3, #0]
    str     x8, [x4, #0]
    mov     x0, x1
    ret
.Lsdt_c1:
    cmp     x1, x2
    b.hs    .Lsdt_bounds
    ldrb    w8, [x0, x1]
    add     x1, x1, #1
    and     x7, x5, #0xe0
    orr     x8, x8, x7, lsl #3
    lsr     x9, x5, #2
    and     x9, x9, #7
    add     x9, x9, #4
    orr     x9, x9, #(1 << 63)
    str     x9, [x3, #0]
    str     x8, [x4, #0]
    mov     x0, x1
    ret
.Lsdt_lit:
    lsr     x7, x5, #2
    cmp     x7, #60
    b.lo    .Lsdt_lit_short
    sub     x8, x7, #59                 /* extra bytes in 1..4 */
    sub     x9, x2, x1
    cmp     x9, x8
    b.lo    .Lsdt_bounds
    mov     x7, #0
    mov     x10, #0
.Lsdt_lit_ext:
    ldrb    w11, [x0, x1]
    add     x1, x1, #1
    lsl     x11, x11, x10
    orr     x7, x7, x11
    add     x10, x10, #8
    subs    x8, x8, #1
    b.ne    .Lsdt_lit_ext
.Lsdt_lit_short:
    add     x7, x7, #1
    str     x7, [x3, #0]
    str     xzr, [x4, #0]
    mov     x0, x1
    ret
.Lsdt_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_snappy_decode_tag

/* i64 mako_snappy_decode_raw(u8 *dst, u64 dst_cap, const u8 *src, u64 src_len) -> out_len or <0.
 * Full bounded Snappy raw block decoder (literal + copy-1/2/4, <= 10 MiB cap). */
FN_BEGIN mako_snappy_decode_raw
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* locals: decl_len=[sp,#80], kind_len=[sp,#88], off=[sp,#72] */
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dst_cap */
    mov     x21, x2                     /* src */
    mov     x22, x3                     /* src_len */
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #80
    bl      SYM(mako_snappy_declared_len)
    tbnz    x0, #63, .Lsdr_ret
    ldr     x23, [sp, #80]              /* decl_len <= 10 MiB */
    cmp     x20, x23
    b.lo    .Lsdr_bounds
    mov     x24, x0                     /* in_pos */
    mov     x25, #0                     /* out_pos */
.Lsdr_loop:
    cmp     x24, x22
    b.hs    .Lsdr_done
    mov     x0, x21
    mov     x1, x24
    mov     x2, x22
    add     x3, sp, #88
    add     x4, sp, #72
    bl      SYM(mako_snappy_decode_tag)
    tbnz    x0, #63, .Lsdr_ret
    mov     x24, x0
    ldr     x5, [sp, #88]
    ldr     x6, [sp, #72]
    tbnz    x5, #63, .Lsdr_copy
    /* Literal: check src & dst bounds, copy bytes. */
    sub     x7, x22, x24
    cmp     x5, x7
    b.hi    .Lsdr_bounds
    sub     x7, x23, x25
    cmp     x5, x7
    b.hi    .Lsdr_bounds
    add     x0, x19, x25
    add     x1, x21, x24
    mov     x2, x5
    stp     x5, xzr, [sp, #-16]!
    bl      SYM(mako_batcher_memcpy)
    ldp     x5, xzr, [sp], #16
    add     x24, x24, x5
    add     x25, x25, x5
    b       .Lsdr_loop
.Lsdr_copy:
    bic     x4, x5, #(1 << 63)
    mov     x0, x19
    mov     x1, x25
    mov     x2, x23
    mov     x3, x6
    bl      SYM(mako_snappy_copy_lz)
    tbnz    x0, #63, .Lsdr_ret
    mov     x25, x0
    b       .Lsdr_loop
.Lsdr_done:
    cmp     x25, x23
    b.ne    .Lsdr_invalid
    mov     x0, x23
    b       .Lsdr_ret
.Lsdr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lsdr_ret
.Lsdr_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lsdr_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_snappy_decode_raw

/* u64 mako_peer_table_init(PeerTable *pt) -> 0. */
FN_BEGIN mako_peer_table_init
    stp     xzr, xzr, [x0, #PT_COUNT]
    mov     x1, #0
    mov     x2, #PEER_ENTRY_SIZE
    add     x3, x0, #PT_ENTRIES
.Lpti_loop:
    cmp     x1, #MAKO_PEER_CAP
    b.hs    .Lpti_done
    mul     x4, x1, x2
    add     x4, x3, x4
    str     xzr, [x4, #PEER_ACTIVE]
    add     x1, x1, #1
    b       .Lpti_loop
.Lpti_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_peer_table_init

/* i64 mako_peer_table_upsert(PeerTable *pt, const u8 peer_id[16]) -> slot (0..31) or -14. */
FN_BEGIN mako_peer_table_upsert
    ldp     x2, x3, [x1, #0]
    add     x4, x0, #PT_ENTRIES
    mov     x5, #PEER_ENTRY_SIZE
    mov     x6, #0
    mov     x7, #-1                     /* first_free */
.Lptu_loop:
    cmp     x6, #MAKO_PEER_CAP
    b.hs    .Lptu_insert
    mul     x8, x6, x5
    add     x8, x4, x8
    ldr     x9, [x8, #PEER_ACTIVE]
    cbnz    x9, .Lptu_cmp
    cmn     x7, #1
    csel    x7, x6, x7, eq
    b       .Lptu_next
.Lptu_cmp:
    ldp     x10, x11, [x8, #PEER_ID]
    eor     x10, x10, x2
    eor     x11, x11, x3
    orr     x10, x10, x11
    cbz     x10, .Lptu_found
.Lptu_next:
    add     x6, x6, #1
    b       .Lptu_loop
.Lptu_insert:
    cmn     x7, #1
    b.eq    .Lptu_full
    mul     x8, x7, x5
    add     x8, x4, x8
    stp     x2, x3, [x8, #PEER_ID]
    stp     xzr, xzr, [x8, #PEER_SCORE]
    mov     x9, #1
    stp     xzr, x9, [x8, #PEER_VALID_MSGS]
    ldr     x10, [x0, #PT_COUNT]
    add     x10, x10, #1
    str     x10, [x0, #PT_COUNT]
    mov     x0, x7
    ret
.Lptu_found:
    mov     x0, x6
    ret
.Lptu_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_peer_table_upsert

/* i64 mako_peer_apply_score(PeerTable *pt, u64 slot, i64 delta) -> clamped score or -4.
 * Clamps score to [-1_000_000, +34_000], tracks valid/invalid counts and graylisted count. */
FN_BEGIN mako_peer_apply_score
    cmp     x1, #MAKO_PEER_CAP
    b.hs    .Lpas_bounds
    mov     x3, #PEER_ENTRY_SIZE
    mul     x4, x1, x3
    add     x4, x0, x4
    add     x4, x4, #PT_ENTRIES
    ldr     x5, [x4, #PEER_ACTIVE]
    cbz     x5, .Lpas_bounds
    ldr     x6, [x4, #PEER_SCORE]
    /* Overflow-safe signed clamp of (x6 + x2) to [MIN_SCORE, MAX_SCORE]. */
    movz    x7, #0x4240
    movk    x7, #0x000f, lsl #16
    neg     x7, x7                      /* -1_000_000 */
    movz    x8, #34000                  /* +34_000 */
    adds    x9, x6, x2
    b.vc    .Lpas_clamp
    cmp     x2, #0
    csel    x9, x7, x8, lt
.Lpas_clamp:
    cmp     x9, x7
    csel    x9, x7, x9, lt
    cmp     x9, x8
    csel    x9, x8, x9, gt
    str     x9, [x4, #PEER_SCORE]
    /* Update valid/invalid counters. */
    ldp     x10, x11, [x4, #PEER_INVALID_MSGS]
    cmp     x2, #0
    b.lt    .Lpas_inv_msg
    add     x11, x11, #1
    b       .Lpas_cnt_done
.Lpas_inv_msg:
    add     x10, x10, #1
.Lpas_cnt_done:
    stp     x10, x11, [x4, #PEER_INVALID_MSGS]
    /* Track graylist transitions across -40_000 threshold. */
    movz    x12, #40000
    neg     x12, x12
    cmp     x6, x12
    cset    x13, lt                     /* was_gray */
    cmp     x9, x12
    cset    x14, lt                     /* now_gray */
    cmp     x13, x14
    b.eq    .Lpas_ret
    ldr     x15, [x0, #PT_GRAYLISTED]
    cbnz    x14, .Lpas_inc_gray
    cmp     x15, #0
    cset    x13, ne
    sub     x15, x15, x13
    b       .Lpas_st_gray
.Lpas_inc_gray:
    add     x15, x15, #1
.Lpas_st_gray:
    str     x15, [x0, #PT_GRAYLISTED]
.Lpas_ret:
    mov     x0, x9
    ret
.Lpas_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_peer_apply_score

/* u64 mako_peer_is_allowed(const PeerTable *pt, u64 slot) -> 1 if active && score >= -40000. */
FN_BEGIN mako_peer_is_allowed
    cmp     x1, #MAKO_PEER_CAP
    b.hs    .Lpia_no
    mov     x2, #PEER_ENTRY_SIZE
    mul     x3, x1, x2
    add     x3, x0, x3
    add     x3, x3, #PT_ENTRIES
    ldr     x4, [x3, #PEER_ACTIVE]
    cbz     x4, .Lpia_no
    ldr     x5, [x3, #PEER_SCORE]
    movz    x6, #40000
    neg     x6, x6
    cmp     x5, x6
    cset    x0, ge
    ret
.Lpia_no:
    mov     x0, #0
    ret
FN_END mako_peer_is_allowed
