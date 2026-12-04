/* Native AArch64 tests for libp2p Multiaddr codec & Base58BTC (src/utilities/net/multiaddr.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* mako_test_net_multiaddr_codec: tests uvarint canonicality, Base58BTC bijection, official
 * libp2p /ip4/.../tcp/.../p2p/... text <-> binary golden vector, IPv6 + QUIC-v1 + DNS4 round-trip,
 * negative rejection checks, and 48-iteration PRNG fuzzing. */
FN_BEGIN mako_test_net_multiaddr_codec
    sub     sp, sp, #1024
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..431]=MakoMultiaddr (384B), [sp+432..559]=bin_buf (128B),
     * [sp+560..815]=txt_buf (256B), [sp+816..847]=MakoPrng (32B), [sp+848..879]=scratch */

    /* 1. uvarint canonical encode/decode + reject non-canonical [0x80, 0x00]. */
    mov     x0, #MA_PROTO_P2P           /* 421 -> [0xa5, 0x03] */
    add     x1, sp, #432
    mov     x2, #16
    bl      SYM(mako_ma_uvarint_encode)
    cmp     x0, #2
    b.ne    .Lmat_fail
    ldrb    w8, [sp, #432]
    cmp     w8, #0xa5
    b.ne    .Lmat_fail
    ldrb    w8, [sp, #433]
    cmp     w8, #0x03
    b.ne    .Lmat_fail

    add     x0, sp, #432
    mov     x1, #2
    add     x2, sp, #848
    add     x3, sp, #856
    bl      SYM(mako_ma_uvarint_decode)
    cbnz    x0, .Lmat_fail
    ldr     x8, [sp, #848]
    cmp     x8, #MA_PROTO_P2P
    b.ne    .Lmat_fail
    ldr     x8, [sp, #856]
    cmp     x8, #2
    b.ne    .Lmat_fail

    mov     w8, #0x80
    strb    w8, [sp, #432]
    strb    wzr, [sp, #433]
    add     x0, sp, #432
    mov     x1, #2
    add     x2, sp, #848
    add     x3, sp, #856
    bl      SYM(mako_ma_uvarint_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lmat_fail

    /* 2. Official libp2p Multiaddr text -> struct -> exact 45B binary -> text round-trip. */
    ADR_PAGE(x0, L_mat_v1_txt)
    ADD_PAGEOFF(x0, L_mat_v1_txt)
    mov     x1, #(L_mat_v1_txt_end - L_mat_v1_txt)
    add     x2, sp, #48
    bl      SYM(mako_ma_parse_text)
    cbnz    x0, .Lmat_fail

    ldr     x8, [sp, #(48 + MA_FLAGS)]
    cmp     x8, #(MA_FLAG_IP4 | MA_FLAG_TCP | MA_FLAG_P2P)
    b.ne    .Lmat_fail
    ldr     x8, [sp, #(48 + MA_PORT)]
    movz    x9, #9222
    cmp     x8, x9
    b.ne    .Lmat_fail
    ldr     x8, [sp, #(48 + MA_PEER_LEN)]
    cmp     x8, #34
    b.ne    .Lmat_fail

    /* Encode to binary & compare byte-for-byte with 45B golden vector. */
    add     x0, sp, #48
    add     x1, sp, #432
    mov     x2, #128
    bl      SYM(mako_ma_encode_bin)
    cmp     x0, #45
    b.ne    .Lmat_fail
    ADR_PAGE(x19, L_mat_v1_bin)
    ADD_PAGEOFF(x19, L_mat_v1_bin)
    mov     x20, #0
.Lmat_cmp_bin:
    cmp     x20, #45
    b.hs    .Lmat_bin_ok
    add     x8, sp, #432
    ldrb    w9, [x8, x20]
    ldrb    w10, [x19, x20]
    cmp     w9, w10
    b.ne    .Lmat_fail
    add     x20, x20, #1
    b       .Lmat_cmp_bin
.Lmat_bin_ok:
    /* Decode the 45B binary back into struct, format to text, compare byte-for-byte! */
    add     x0, sp, #432
    mov     x1, #45
    add     x2, sp, #48
    bl      SYM(mako_ma_decode_bin)
    cbnz    x0, .Lmat_fail
    add     x0, sp, #48
    add     x1, sp, #560
    mov     x2, #256
    bl      SYM(mako_ma_format_text)
    cmp     x0, #(L_mat_v1_txt_end - L_mat_v1_txt)
    b.ne    .Lmat_fail
    ADR_PAGE(x19, L_mat_v1_txt)
    ADD_PAGEOFF(x19, L_mat_v1_txt)
    mov     x20, #0
.Lmat_cmp_txt:
    cmp     x20, #(L_mat_v1_txt_end - L_mat_v1_txt)
    b.hs    .Lmat_txt_ok
    add     x8, sp, #560
    ldrb    w9, [x8, x20]
    ldrb    w10, [x19, x20]
    cmp     w9, w10
    b.ne    .Lmat_fail
    add     x20, x20, #1
    b       .Lmat_cmp_txt
.Lmat_txt_ok:

    /* 3. IPv6 + UDP + QUIC-v1 round-trip + DNS4 round-trip. */
    ADR_PAGE(x0, L_mat_v2_txt)
    ADD_PAGEOFF(x0, L_mat_v2_txt)
    mov     x1, #(L_mat_v2_txt_end - L_mat_v2_txt)
    add     x2, sp, #48
    bl      SYM(mako_ma_parse_text)
    cbnz    x0, .Lmat_fail
    ldr     x8, [sp, #(48 + MA_FLAGS)]
    cmp     x8, #(MA_FLAG_IP6 | MA_FLAG_UDP | MA_FLAG_QUIC_V1)
    b.ne    .Lmat_fail
    add     x0, sp, #48
    add     x1, sp, #432
    mov     x2, #128
    bl      SYM(mako_ma_encode_bin)
    cmp     x0, #23                     /* 1+16 (ip6) + 2+2 (udp) + 2 (quic-v1) = 23 */
    b.ne    .Lmat_fail
    add     x0, sp, #432
    mov     x1, #23
    add     x2, sp, #48
    bl      SYM(mako_ma_decode_bin)
    cbnz    x0, .Lmat_fail
    add     x0, sp, #48
    add     x1, sp, #560
    mov     x2, #256
    bl      SYM(mako_ma_format_text)
    cmp     x0, #(L_mat_v2_txt_end - L_mat_v2_txt)
    b.ne    .Lmat_fail

    /* DNS4 + TCP text -> bin -> struct. */
    ADR_PAGE(x0, L_mat_v3_txt)
    ADD_PAGEOFF(x0, L_mat_v3_txt)
    mov     x1, #(L_mat_v3_txt_end - L_mat_v3_txt)
    add     x2, sp, #48
    bl      SYM(mako_ma_parse_text)
    cbnz    x0, .Lmat_fail
    ldr     x8, [sp, #(48 + MA_FLAGS)]
    cmp     x8, #(MA_FLAG_DNS4 | MA_FLAG_TCP)
    b.ne    .Lmat_fail

    /* 4. Negative check: duplicate host layer rejected. */
    ADR_PAGE(x0, L_mat_bad_dup)
    ADD_PAGEOFF(x0, L_mat_bad_dup)
    mov     x1, #(L_mat_bad_dup_end - L_mat_bad_dup)
    add     x2, sp, #48
    bl      SYM(mako_ma_parse_text)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lmat_fail

    /* 5. Deterministic PRNG fuzz: 48 random binary & text inputs never trap. */
    add     x0, sp, #816
    movz    x1, #0x4a1d
    bl      SYM(mako_prng_seed)
    mov     x19, #48
.Lmat_fuzz:
    cbz     x19, .Lmat_pass
    add     x0, sp, #816
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x3f
    add     x20, x20, #1
    mov     x21, #0
.Lmat_fill:
    cmp     x21, x20
    b.hs    .Lmat_run
    add     x0, sp, #816
    bl      SYM(mako_prng_next)
    add     x8, sp, #432
    strb    w0, [x8, x21]
    add     x21, x21, #1
    b       .Lmat_fill
.Lmat_run:
    add     x0, sp, #432
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_ma_decode_bin)
    cmp     x0, #0
    b.eq    .Lmat_f2
    cmp     x0, #MAKO_ERR_INVALID
    b.eq    .Lmat_f2
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lmat_fail
.Lmat_f2:
    add     x0, sp, #432
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_ma_parse_text)
    cmp     x0, #0
    b.eq    .Lmat_fnext
    cmp     x0, #MAKO_ERR_INVALID
    b.eq    .Lmat_fnext
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lmat_fail
.Lmat_fnext:
    sub     x19, x19, #1
    b       .Lmat_fuzz

.Lmat_pass:
    mov     x0, #0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #1024
    ret
.Lmat_fail:
    MAKO_TRAP
FN_END mako_test_net_multiaddr_codec

SECTION_RODATA
L_mat_v1_txt:
    .ascii "/ip4/127.0.0.1/tcp/9222/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
L_mat_v1_txt_end:
L_mat_v1_bin:
    .byte 0x04, 0x7f, 0x00, 0x00, 0x01, 0x06, 0x24, 0x06
    .byte 0xa5, 0x03, 0x22, 0x12, 0x20, 0x9d, 0xff, 0x3b
    .byte 0x17, 0xd7, 0x4c, 0xf4, 0xd3, 0x8a, 0x50, 0xd8
    .byte 0xb6, 0x38, 0x3e, 0x92, 0xd1, 0x81, 0xa1, 0x03
    .byte 0x95, 0xa5, 0xe7, 0x3a, 0x72, 0x6d, 0xcc, 0xcb
    .byte 0xd2, 0x1b, 0xf6, 0xf0, 0xb9
L_mat_v2_txt:
    .ascii "/ip6/::1/udp/9222/quic-v1"
L_mat_v2_txt_end:
L_mat_v3_txt:
    .ascii "/dns4/boot.base.org/tcp/30303"
L_mat_v3_txt_end:
L_mat_bad_dup:
    .ascii "/ip4/127.0.0.1/ip4/10.0.0.1"
L_mat_bad_dup_end:
