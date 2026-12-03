/* MPT node RLP encoding and node reference hashing (Yellow Paper Appendix D).
 *
 * Implements Empty, Leaf, Extension, and Branch-16+value canonical RLP encoders
 * plus the MPT child-reference rule (< 32 bytes inlined, >= 32 bytes hashed via
 * injected Keccak-256 callback with 0xa0 RLP 32-byte string prefix).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

/* u64 mako_trie_memcpy(u8 *dst, const u8 *src, u64 len) -> len.
 * Copies len bytes from src to dst. Caller guarantees disjoint buffers. */
FN_BEGIN mako_trie_memcpy
    mov     x3, #0
.Ltcpy_loop:
    cmp     x3, x2
    b.hs    .Ltcpy_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Ltcpy_loop
.Ltcpy_done:
    mov     x0, x2
    ret
FN_END mako_trie_memcpy

/* void mako_trie_empty_root(u8 out[32]).
 * Writes Ethereum EMPTY_TRIE_ROOT = keccak256(0x80):
 * 56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421. */
FN_BEGIN mako_trie_empty_root
    movz    x1, #0xe856
    movk    x1, #0x171f, lsl #16
    movk    x1, #0xcc1b, lsl #32
    movk    x1, #0xa655, lsl #48
    movz    x2, #0x83ff
    movk    x2, #0xe645, lsl #16
    movk    x2, #0xc092, lsl #32
    movk    x2, #0x6ef8, lsl #48
    stp     x1, x2, [x0, #0]
    movz    x1, #0x485b
    movk    x1, #0x1be0, lsl #16
    movk    x1, #0x6c99, lsl #32
    movk    x1, #0xc0ad, lsl #48
    movz    x2, #0x6201
    movk    x2, #0xb52f, lsl #16
    movk    x2, #0x63e3, lsl #32
    movk    x2, #0x21b4, lsl #48
    stp     x1, x2, [x0, #16]
    ret
FN_END mako_trie_empty_root

/* u64 mako_trie_rlp_hdr_len(u64 payload_len) -> header bytes (1..9). */
FN_BEGIN mako_trie_rlp_hdr_len
    cmp     x0, #55
    b.ls    .Lrlp_hlen_short
    clz     x1, x0
    mov     x2, #71
    sub     x2, x2, x1
    lsr     x2, x2, #3
    add     x0, x2, #1
    ret
.Lrlp_hlen_short:
    mov     x0, #1
    ret
FN_END mako_trie_rlp_hdr_len

/* u64 mako_trie_rlp_bytes_len(const u8 *src, u64 src_len) -> exact RLP byte-string length. */
FN_BEGIN mako_trie_rlp_bytes_len
    cmp     x1, #1
    b.ne    .Lrlp_blen_not1
    ldrb    w2, [x0]
    cmp     w2, #0x80
    b.hs    .Lrlp_blen_short
    mov     x0, #1
    ret
.Lrlp_blen_not1:
    cmp     x1, #55
    b.hi    .Lrlp_blen_long
.Lrlp_blen_short:
    add     x0, x1, #1
    ret
.Lrlp_blen_long:
    clz     x2, x1
    mov     x3, #71
    sub     x3, x3, x2
    lsr     x3, x3, #3
    add     x3, x3, #1
    add     x0, x1, x3
    ret
FN_END mako_trie_rlp_bytes_len

/* u64 mako_trie_rlp_write_hdr(u8 *dst, u64 payload_len, u64 short_base) -> header bytes (1..9).
 * Writes canonical short/long RLP header (short_base = 0x80 for string, 0xc0 for list). */
FN_BEGIN mako_trie_rlp_write_hdr
    cmp     x1, #55
    b.hi    .Lrlp_whdr_long
    add     x3, x2, x1
    strb    w3, [x0]
    mov     x0, #1
    ret
.Lrlp_whdr_long:
    clz     x3, x1
    mov     x4, #71
    sub     x4, x4, x3
    lsr     x4, x4, #3
    add     x5, x2, #55
    add     x5, x5, x4
    strb    w5, [x0]
    mov     x6, #8
    sub     x6, x6, x4
    lsl     x6, x6, #3
    lsl     x7, x1, x6
    mov     x8, #1
.Lrlp_whdr_loop:
    ror     x7, x7, #56
    strb    w7, [x0, x8]
    add     x8, x8, #1
    cmp     x8, x4
    b.ls    .Lrlp_whdr_loop
    add     x0, x4, #1
    ret
FN_END mako_trie_rlp_write_hdr

/* i64 mako_trie_rlp_encode_bytes(u8 *dst, u64 dst_cap, const u8 *src, u64 src_len) -> len|err.
 * Canonical RLP byte-string encoder. Returns MAKO_ERR_BOUNDS if dst_cap is insufficient. */
FN_BEGIN mako_trie_rlp_encode_bytes
    cmp     x3, #1
    b.ne    .Lrlp_eb_hdr
    ldrb    w4, [x2]
    cmp     w4, #0x80
    b.hs    .Lrlp_eb_hdr
    cbz     x1, .Lrlp_eb_bounds_leaf
    strb    w4, [x0]
    mov     x0, #1
    ret
.Lrlp_eb_bounds_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lrlp_eb_hdr:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x22
    bl      SYM(mako_trie_rlp_hdr_len)
    add     x23, x0, x22
    cmp     x20, x23
    b.lo    .Lrlp_eb_bounds
    mov     x0, x19
    mov     x1, x22
    mov     x2, #0x80
    bl      SYM(mako_trie_rlp_write_hdr)
    add     x0, x19, x0
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
    mov     x0, x23
    b       .Lrlp_eb_ret
.Lrlp_eb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrlp_eb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_rlp_encode_bytes

/* i64 mako_trie_encode_empty(u8 *dst, u64 dst_cap) -> 1 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_trie_encode_empty
    cbz     x1, .Lemp_bounds
    mov     w2, #0x80
    strb    w2, [x0]
    mov     x0, #1
    ret
.Lemp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_encode_empty

/* i64 mako_trie_node_ref(u8 *dst, u64 dst_cap, const u8 *node_rlp, u64 node_len,
 *                        void (*hash_fn)(u8 out[32], const u8 *in, u64 len)) -> ref_len|err.
 * Yellow Paper Appendix D child-reference rule:
 *   node_len == 0:        writes [0x80], returns 1
 *   1 <= node_len < 32:   inlines raw node_rlp verbatim, returns node_len
 *   node_len >= 32:       writes [0xa0 || hash_fn(node_rlp, node_len)], returns 33. */
FN_BEGIN mako_trie_node_ref
    cbnz    x3, .Lnref_nonempty
    cbz     x1, .Lnref_bounds_leaf
    mov     w5, #0x80
    strb    w5, [x0]
    mov     x0, #1
    ret
.Lnref_nonempty:
    cmp     x3, #TRIE_RLP_INLINE_LIMIT
    b.hs    .Lnref_hash
    cmp     x1, x3
    b.lo    .Lnref_bounds_leaf
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldp     x29, x30, [sp], #16
    ret
.Lnref_hash:
    cmp     x1, #TRIE_MAX_REF_BYTES
    b.lo    .Lnref_bounds_leaf
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     w5, #0xa0
    strb    w5, [x0]
    mov     x5, x4
    add     x0, x0, #1
    mov     x1, x2
    mov     x2, x3
    blr     x5
    mov     x0, #TRIE_MAX_REF_BYTES
    ldp     x29, x30, [sp], #16
    ret
.Lnref_bounds_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_node_ref

/* i64 mako_trie_encode_leaf(u8 *dst, u64 dst_cap, const u8 *nibbles, u64 nib_len,
 *                           const u8 *val, u64 val_len) -> rlp_len or err.
 * Encodes MPT Leaf node: RLP([hp(nibbles, leaf=1), val]). */
FN_BEGIN mako_trie_encode_leaf
    cmp     x3, #TRIE_MAX_NIBBLES
    b.hi    .Lleaf_invalid_fast
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80..#127]: hp_buf (48B; max HP len for 64 nibbles is 33B). */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x22, x5
    add     x0, sp, #80
    mov     x1, x2
    mov     x2, x3
    mov     x3, #1
    bl      SYM(mako_trie_hp_encode)
    tbnz    x0, #63, .Lleaf_invalid
    mov     x23, x0                  /* x23 = hp_len (1..33) */
    add     x0, sp, #80
    mov     x1, x23
    bl      SYM(mako_trie_rlp_bytes_len)
    mov     x24, x0                  /* x24 = hp_rlp_len */
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_trie_rlp_bytes_len)
    mov     x25, x0                  /* x25 = val_rlp_len */
    add     x26, x24, x25            /* x26 = payload_len */
    mov     x0, x26
    bl      SYM(mako_trie_rlp_hdr_len)
    add     x9, x0, x26              /* total = lhdr + payload */
    cmp     x20, x9
    b.lo    .Lleaf_bounds
    mov     x20, x9                  /* save total in x20 */
    mov     x0, x19
    mov     x1, x26
    mov     x2, #0xc0
    bl      SYM(mako_trie_rlp_write_hdr)
    add     x19, x19, x0
    mov     x0, x19
    mov     x1, x24
    add     x2, sp, #80
    mov     x3, x23
    bl      SYM(mako_trie_rlp_encode_bytes)
    add     x0, x19, x24
    mov     x1, x25
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_trie_rlp_encode_bytes)
    mov     x0, x20
    b       .Lleaf_ret
.Lleaf_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lleaf_ret
.Lleaf_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lleaf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lleaf_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_encode_leaf

/* i64 mako_trie_encode_ext(u8 *dst, u64 dst_cap, const u8 *nibbles, u64 nib_len,
 *                          const u8 *child_ref, u64 ref_len) -> rlp_len or err.
 * Encodes MPT Extension node: RLP([hp(nibbles, leaf=0), raw_child_ref]).
 * Requires 1 <= nib_len <= 64 and 1 <= ref_len <= 33. */
FN_BEGIN mako_trie_encode_ext
    cbz     x3, .Lext_invalid_fast
    cmp     x3, #TRIE_MAX_NIBBLES
    b.hi    .Lext_invalid_fast
    cbz     x5, .Lext_invalid_fast
    cmp     x5, #TRIE_MAX_REF_BYTES
    b.hi    .Lext_invalid_fast
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x22, x5
    add     x0, sp, #80
    mov     x1, x2
    mov     x2, x3
    mov     x3, #0
    bl      SYM(mako_trie_hp_encode)
    tbnz    x0, #63, .Lext_invalid
    mov     x23, x0                  /* x23 = hp_len */
    add     x0, sp, #80
    mov     x1, x23
    bl      SYM(mako_trie_rlp_bytes_len)
    mov     x24, x0                  /* x24 = hp_rlp_len */
    add     x26, x24, x22            /* x26 = payload_len = hp_rlp + ref_len */
    mov     x0, x26
    bl      SYM(mako_trie_rlp_hdr_len)
    add     x25, x0, x26             /* x25 = total */
    cmp     x20, x25
    b.lo    .Lext_bounds
    mov     x0, x19
    mov     x1, x26
    mov     x2, #0xc0
    bl      SYM(mako_trie_rlp_write_hdr)
    add     x19, x19, x0
    mov     x0, x19
    mov     x1, x24
    add     x2, sp, #80
    mov     x3, x23
    bl      SYM(mako_trie_rlp_encode_bytes)
    add     x0, x19, x24
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
    mov     x0, x25
    b       .Lext_ret
.Lext_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lext_ret
.Lext_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lext_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lext_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_encode_ext

/* i64 mako_trie_branch_4slots_len(const MakoBranchSlot slots[4]) -> len (4..132) or err.
 * Validates 4 consecutive slots (len <= 33) and returns sum(max(1, len)). */
FN_BEGIN mako_trie_branch_4slots_len
    mov     x1, #0
    mov     x2, #4
.Lb4len_loop:
    ldrb    w3, [x0, #TRIE_SLOT_LEN]
    cmp     x3, #TRIE_MAX_REF_BYTES
    b.hi    .Lb4len_invalid
    cmp     x3, #0
    mov     x4, #1
    csel    x3, x4, x3, eq
    add     x1, x1, x3
    add     x0, x0, #TRIE_SLOT_SIZE
    subs    x2, x2, #1
    b.ne    .Lb4len_loop
    mov     x0, x1
    ret
.Lb4len_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_branch_4slots_len

/* i64 mako_trie_branch_slots_len(const MakoBranchSlot slots[16]) -> total_len (16..528) or err.
 * Validates all 16 children in 4 compositional 4-slot groups and returns sum(max(1, len)). */
FN_BEGIN mako_trie_branch_slots_len
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_trie_branch_4slots_len)
    tbnz    x0, #63, .Lbslen_err
    mov     x20, x0
    add     x0, x19, #(4 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_branch_4slots_len)
    tbnz    x0, #63, .Lbslen_err
    add     x20, x20, x0
    add     x0, x19, #(8 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_branch_4slots_len)
    tbnz    x0, #63, .Lbslen_err
    add     x20, x20, x0
    add     x0, x19, #(12 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_branch_4slots_len)
    tbnz    x0, #63, .Lbslen_err
    add     x0, x20, x0
    b       .Lbslen_ret
.Lbslen_err:
    mov     x0, #MAKO_ERR_INVALID
.Lbslen_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_trie_branch_slots_len

/* u64 mako_trie_write_slot_ref(u8 *dst, const MakoBranchSlot *slot) -> bytes written (1..33).
 * Writes 0x80 if slot->len == 0, else copies slot->data[0..slot->len) verbatim. */
FN_BEGIN mako_trie_write_slot_ref
    ldrb    w2, [x1, #TRIE_SLOT_LEN]
    cbnz    x2, .Lwslot_copy
    mov     w3, #0x80
    strb    w3, [x0]
    mov     x0, #1
    ret
.Lwslot_copy:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x1, #TRIE_SLOT_DATA
    bl      SYM(mako_trie_memcpy)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_write_slot_ref

/* u64 mako_trie_write_4slots(u8 *dst, const MakoBranchSlot slots[4]) -> bytes written (4..132).
 * Sequentially writes 4 branch slot refs into dst and returns total bytes written. */
FN_BEGIN mako_trie_write_4slots
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_trie_write_slot_ref)
    mov     x21, x0
    add     x0, x19, x21
    add     x1, x20, #(1 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_write_slot_ref)
    add     x21, x21, x0
    add     x0, x19, x21
    add     x1, x20, #(2 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_write_slot_ref)
    add     x21, x21, x0
    add     x0, x19, x21
    add     x1, x20, #(3 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_write_slot_ref)
    add     x0, x21, x0
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_write_4slots

/* i64 mako_trie_encode_branch(u8 *dst, u64 dst_cap, const MakoBranchSlot slots[16],
 *                             const u8 *val, u64 val_len) -> rlp_len or err.
 * Encodes MPT 17-element Branch node: RLP([ref_0, ..., ref_15, rlp_bytes(val)]). */
FN_BEGIN mako_trie_encode_branch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x21
    bl      SYM(mako_trie_branch_slots_len)
    tbnz    x0, #63, .Lbr_invalid
    mov     x24, x0                  /* x24 = slots_len (16..528) */
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_trie_rlp_bytes_len)
    mov     x26, x0                  /* x26 = val_rlp_len */
    add     x24, x24, x26            /* x24 = payload_len */
    mov     x0, x24
    bl      SYM(mako_trie_rlp_hdr_len)
    add     x25, x0, x24             /* x25 = total_len */
    cmp     x20, x25
    b.lo    .Lbr_bounds
    mov     x0, x19
    mov     x1, x24
    mov     x2, #0xc0
    bl      SYM(mako_trie_rlp_write_hdr)
    add     x24, x19, x0             /* x24 = cursor */
    mov     x0, x24
    mov     x1, x21
    bl      SYM(mako_trie_write_4slots)
    add     x24, x24, x0
    mov     x0, x24
    add     x1, x21, #(4 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_write_4slots)
    add     x24, x24, x0
    mov     x0, x24
    add     x1, x21, #(8 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_write_4slots)
    add     x24, x24, x0
    mov     x0, x24
    add     x1, x21, #(12 * TRIE_SLOT_SIZE)
    bl      SYM(mako_trie_write_4slots)
    add     x24, x24, x0
    mov     x0, x24
    mov     x1, x26
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_trie_rlp_encode_bytes)
    mov     x0, x25
    b       .Lbr_ret
.Lbr_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbr_ret
.Lbr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_trie_encode_branch
