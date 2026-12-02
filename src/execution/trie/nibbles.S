/* MPT nibble unpacking, common prefix length, and Hex-Prefix (HP) compact codec.
 *
 * Implements Ethereum Yellow Paper Appendix C (Hex-Prefix Encoding) and core
 * nibble path primitives in pure AArch64 assembly with zero heap allocation
 * and compositional verified helpers.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* u64 mako_trie_key_to_nibbles(u8 *dst, const u8 *src, u64 src_len) -> 2 * src_len.
 * Unpacks each byte src[i] into high nibble dst[2*i] and low nibble dst[2*i+1].
 * Caller guarantees dst[0..2*src_len) and src[0..src_len) are disjoint. */
FN_BEGIN mako_trie_key_to_nibbles
    mov     x3, #0
.Lnib_unpack_loop:
    cmp     x3, x2
    b.hs    .Lnib_unpack_done
    ldrb    w4, [x1, x3]
    lsr     w5, w4, #4
    and     w6, w4, #0xf
    lsl     x7, x3, #1
    strb    w5, [x0, x7]
    add     x7, x7, #1
    strb    w6, [x0, x7]
    add     x3, x3, #1
    b       .Lnib_unpack_loop
.Lnib_unpack_done:
    lsl     x0, x2, #1
    ret
FN_END mako_trie_key_to_nibbles

/* i64 mako_trie_nibbles_to_key(u8 *dst, const u8 *nibbles, u64 nib_len) -> nib_len/2 or err.
 * Packs even-length nibble array (each byte < 16) into dst[0..nib_len/2).
 * Returns MAKO_ERR_INVALID if nib_len is odd or any nibble >= 16. */
FN_BEGIN mako_trie_nibbles_to_key
    tst     x2, #1
    b.ne    .Ln2k_invalid
    lsr     x3, x2, #1
    mov     x4, #0
.Ln2k_loop:
    cmp     x4, x3
    b.hs    .Ln2k_done
    lsl     x5, x4, #1
    ldrb    w6, [x1, x5]
    add     x5, x5, #1
    ldrb    w7, [x1, x5]
    orr     w8, w6, w7
    tst     w8, #0xf0
    b.ne    .Ln2k_invalid
    lsl     w6, w6, #4
    orr     w6, w6, w7
    strb    w6, [x0, x4]
    add     x4, x4, #1
    b       .Ln2k_loop
.Ln2k_done:
    mov     x0, x3
    ret
.Ln2k_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_nibbles_to_key

/* u64 mako_trie_common_prefix(const u8 *a, u64 a_len, const u8 *b, u64 b_len) -> prefix_len.
 * Returns k <= min(a_len, b_len) with a[0..k) == b[0..k) and (k == min || a[k] != b[k]). */
FN_BEGIN mako_trie_common_prefix
    cmp     x1, x3
    csel    x4, x1, x3, lo
    mov     x5, #0
.Lcp_loop:
    cmp     x5, x4
    b.hs    .Lcp_done
    ldrb    w6, [x0, x5]
    ldrb    w7, [x2, x5]
    cmp     w6, w7
    b.ne    .Lcp_done
    add     x5, x5, #1
    b       .Lcp_loop
.Lcp_done:
    mov     x0, x5
    ret
FN_END mako_trie_common_prefix

/* i64 mako_trie_hp_encode(u8 *dst, const u8 *nibbles, u64 nib_len, u64 is_leaf) -> len or err.
 * Compact Hex-Prefix encoding (Yellow Paper Appendix C), delegating pair packing
 * to mako_trie_nibbles_to_key. Returns MAKO_ERR_INVALID if any nibble >= 16. */
FN_BEGIN mako_trie_hp_encode
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x3, #0
    mov     x4, #0x20
    csel    x4, x4, xzr, ne
    and     x5, x2, #1
    cbz     x5, .Lhp_enc_even
    ldrb    w6, [x1]
    tst     w6, #0xf0
    b.ne    .Lhp_enc_invalid
    orr     w4, w4, #0x10
    orr     w4, w4, w6
.Lhp_enc_even:
    strb    w4, [x0]
    add     x0, x0, #1
    add     x1, x1, x5
    sub     x2, x2, x5
    bl      SYM(mako_trie_nibbles_to_key)
    cmn     x0, #1
    b.eq    .Lhp_enc_done
    add     x0, x0, #1
.Lhp_enc_done:
    ldp     x29, x30, [sp], #16
    ret
.Lhp_enc_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_hp_encode

/* i64 mako_trie_hp_decode(u8 *dst, u8 *out_is_leaf, const u8 *src, u64 src_len) -> nibs or err.
 * Canonical Hex-Prefix decoding (Yellow Paper Appendix C), delegating byte unpacking
 * to mako_trie_key_to_nibbles. Rejects src_len == 0, hi > 3, or non-zero even lo nibble.
 * Never modifies dst or *out_is_leaf on error. */
FN_BEGIN mako_trie_hp_decode
    cbz     x3, .Lhp_dec_invalid
    ldrb    w4, [x2]
    lsr     w5, w4, #4
    cmp     w5, #3
    b.hi    .Lhp_dec_invalid
    and     w6, w4, #0xf
    and     x7, x5, #1
    cbnz    x7, .Lhp_dec_valid
    cbnz    w6, .Lhp_dec_invalid
.Lhp_dec_valid:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x7
    lsr     w8, w5, #1
    strb    w8, [x1]
    cbz     x19, .Lhp_dec_even
    strb    w6, [x0]
.Lhp_dec_even:
    add     x0, x0, x19
    add     x1, x2, #1
    sub     x2, x3, #1
    bl      SYM(mako_trie_key_to_nibbles)
    add     x0, x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lhp_dec_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_hp_decode
