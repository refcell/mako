/* Native AArch64 unit, Ethereum vector, and seeded fuzz tests for MPT node RLP & hashing. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

SECTION_RODATA
/* Ethereum EMPTY_TRIE_ROOT = keccak256(0x80) */
L_empty_root_exp:
    .byte 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6
    .byte 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e
    .byte 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0
    .byte 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21

/* Leaf("do" -> "verb"): nibbles=[6,4,6,15], hp=[0x20,0x64,0x6f], val="verb"
 * RLP = [0xc9, 0x83, 0x20, 0x64, 0x6f, 0x84, 0x76, 0x65, 0x72, 0x62] (10 bytes). */
L_leaf_do_nibs: .byte 6, 4, 6, 15
L_leaf_do_val:  .ascii "verb"
L_leaf_do_exp:  .byte 0xc9, 0x83, 0x20, 0x64, 0x6f, 0x84, 0x76, 0x65, 0x72, 0x62

/* Extension([1, 2, 3], inline_child=[0xc2, 0x01, 0x02]):
 * hp = [0x11, 0x23] -> rlp = [0x82, 0x11, 0x23] (3B), child_ref = [0xc2, 0x01, 0x02] (3B)
 * RLP = [0xc6, 0x82, 0x11, 0x23, 0xc2, 0x01, 0x02] (7 bytes). */
L_ext_nibs:     .byte 1, 2, 3
L_ext_child:    .byte 0xc2, 0x01, 0x02
L_ext_exp:      .byte 0xc6, 0x82, 0x11, 0x23, 0xc2, 0x01, 0x02

L_single_lo:    .byte 0x7f
L_single_hi:    .byte 0x80
L_single_hi_e:  .byte 0x81, 0x80

/* Deterministic mock 32-byte hash for testing node_ref >= 32 vs < 32 threshold.
 * Writes out[i] = (u8)((len + i) ^ 0x5a) for i in 0..31. */
FN_LOCAL .Lmock_hash32
    mov     x3, #0
.Lmh_loop:
    cmp     x3, #32
    b.hs    .Lmh_done
    add     x4, x2, x3
    mov     x5, #0x5a
    eor     x4, x4, x5
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lmh_loop
.Lmh_done:
    ret

/* Trap mock hash: must NEVER be called for node_len < 32. */
FN_LOCAL .Ltrap_hash32
    MAKO_TRAP
    ret

FN_LOCAL .Lnode_cmp
    mov     x3, #0
.Lnc_loop:
    cmp     x3, x2
    b.hs    .Lnc_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lnc_ne
    add     x3, x3, #1
    b       .Lnc_loop
.Lnc_eq:
    mov     x0, #0
    ret
.Lnc_ne:
    mov     x0, #1
    ret

/* Test 1: EMPTY_TRIE_ROOT, canonical RLP edge cases, Leaf, Ext, Branch, node_ref threshold. */
FN_BEGIN mako_test_trie_node_vectors
    sub     sp, sp, #1440
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]    root (32B)
     * [sp,#64..#383]   out_buf (320B)
     * [sp,#384..#447]  in_buf (64B)
     * [sp,#448..#1215] branch_slots (768B = 16 * 48B)
     * [sp,#1216..#1439] ref_buf (224B)
     */

    /* 1. EMPTY_TRIE_ROOT check */
    add     x0, sp, #32
    bl      SYM(mako_trie_empty_root)
    add     x0, sp, #32
    ADR_PAGE(x1, L_empty_root_exp)
    ADD_PAGEOFF(x1, L_empty_root_exp)
    mov     x2, #32
    bl      .Lnode_cmp
    cbnz    x0, .Lnv_fail

    /* 2. RLP byte-string edge cases: empty, single <0x80, single >=0x80, 56 bytes (0xb8 0x38) */
    add     x0, sp, #64
    mov     x1, #320
    add     x2, sp, #384
    mov     x3, #0
    bl      SYM(mako_trie_rlp_encode_bytes)
    cmp     x0, #1
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #64]
    cmp     w0, #0x80
    b.ne    .Lnv_fail

    add     x0, sp, #64
    mov     x1, #320
    ADR_PAGE(x2, L_single_lo)
    ADD_PAGEOFF(x2, L_single_lo)
    mov     x3, #1
    bl      SYM(mako_trie_rlp_encode_bytes)
    cmp     x0, #1
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #64]
    cmp     w0, #0x7f
    b.ne    .Lnv_fail

    add     x0, sp, #64
    mov     x1, #320
    ADR_PAGE(x2, L_single_hi)
    ADD_PAGEOFF(x2, L_single_hi)
    mov     x3, #1
    bl      SYM(mako_trie_rlp_encode_bytes)
    cmp     x0, #2
    b.ne    .Lnv_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_single_hi_e)
    ADD_PAGEOFF(x1, L_single_hi_e)
    mov     x2, #2
    bl      .Lnode_cmp
    cbnz    x0, .Lnv_fail

    /* 56-byte string -> header [0xb8, 0x38], total 58 bytes */
    mov     x0, #56
    bl      SYM(mako_trie_rlp_hdr_len)
    cmp     x0, #2
    b.ne    .Lnv_fail
    add     x0, sp, #64
    mov     x1, #320
    add     x2, sp, #384
    mov     x3, #56
    bl      SYM(mako_trie_rlp_encode_bytes)
    cmp     x0, #58
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #64]
    cmp     w0, #0xb8
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #65]
    cmp     w0, #56
    b.ne    .Lnv_fail

    /* 3. Leaf("do" -> "verb") exact Ethereum RLP vector */
    add     x0, sp, #64
    mov     x1, #320
    ADR_PAGE(x2, L_leaf_do_nibs)
    ADD_PAGEOFF(x2, L_leaf_do_nibs)
    mov     x3, #4
    ADR_PAGE(x4, L_leaf_do_val)
    ADD_PAGEOFF(x4, L_leaf_do_val)
    mov     x5, #4
    bl      SYM(mako_trie_encode_leaf)
    cmp     x0, #10
    b.ne    .Lnv_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_leaf_do_exp)
    ADD_PAGEOFF(x1, L_leaf_do_exp)
    mov     x2, #10
    bl      .Lnode_cmp
    cbnz    x0, .Lnv_fail

    /* 4. Extension([1,2,3], inline [0xc2,0x01,0x02]) exact vector */
    add     x0, sp, #64
    mov     x1, #320
    ADR_PAGE(x2, L_ext_nibs)
    ADD_PAGEOFF(x2, L_ext_nibs)
    mov     x3, #3
    ADR_PAGE(x4, L_ext_child)
    ADD_PAGEOFF(x4, L_ext_child)
    mov     x5, #3
    bl      SYM(mako_trie_encode_ext)
    cmp     x0, #7
    b.ne    .Lnv_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_ext_exp)
    ADD_PAGEOFF(x1, L_ext_exp)
    mov     x2, #7
    bl      .Lnode_cmp
    cbnz    x0, .Lnv_fail

    /* 5. node_ref threshold: 0 -> [0x80], 31 -> inline (no hash!), 32 -> 0xa0||hash(33B) */
    add     x0, sp, #1216
    mov     x1, #64
    add     x2, sp, #384
    mov     x3, #0
    ADR_PAGE(x4, .Ltrap_hash32)
    ADD_PAGEOFF(x4, .Ltrap_hash32)
    bl      SYM(mako_trie_node_ref)
    cmp     x0, #1
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #1216]
    cmp     w0, #0x80
    b.ne    .Lnv_fail

    /* Fill in_buf[0..31] with pattern 0xaa */
    mov     x1, #0
    mov     w2, #0xaa
.Lnv_fill32:
    strb    w2, [sp, #384]
    add     x3, sp, #384
    strb    w2, [x3, x1]
    add     x1, x1, #1
    cmp     x1, #32
    b.lo    .Lnv_fill32

    /* 31 bytes -> inline verbatim (must NOT invoke trap_hash32) */
    add     x0, sp, #1216
    mov     x1, #64
    add     x2, sp, #384
    mov     x3, #31
    ADR_PAGE(x4, .Ltrap_hash32)
    ADD_PAGEOFF(x4, .Ltrap_hash32)
    bl      SYM(mako_trie_node_ref)
    cmp     x0, #31
    b.ne    .Lnv_fail
    add     x0, sp, #1216
    add     x1, sp, #384
    mov     x2, #31
    bl      .Lnode_cmp
    cbnz    x0, .Lnv_fail

    /* 32 bytes -> 0xa0 || mock_hash32 (33 bytes) */
    add     x0, sp, #1216
    mov     x1, #64
    add     x2, sp, #384
    mov     x3, #32
    ADR_PAGE(x4, .Lmock_hash32)
    ADD_PAGEOFF(x4, .Lmock_hash32)
    bl      SYM(mako_trie_node_ref)
    cmp     x0, #33
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #1216]
    cmp     w0, #0xa0
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #1217]
    mov     w1, #(32 ^ 0x5a)
    cmp     w0, w1
    b.ne    .Lnv_fail

    /* 6. Branch node: zero all 16 slots -> 16*1 + 1 (empty val) = 17B payload -> 18B total */
    add     x0, sp, #448
    mov     x1, #0
.Lnv_zslots:
    str     xzr, [x0, x1]
    add     x1, x1, #8
    cmp     x1, #TRIE_BRANCH_SLOTS_SIZE
    b.lo    .Lnv_zslots

    add     x0, sp, #64
    mov     x1, #320
    add     x2, sp, #448
    add     x3, sp, #384
    mov     x4, #0
    bl      SYM(mako_trie_encode_branch)
    cmp     x0, #18
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #64]
    cmp     w0, #(0xc0 + 17)
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #81]
    cmp     w0, #0x80
    b.ne    .Lnv_fail

    /* Put 33-byte hashed ref in slot 5 and inline 3-byte ref in slot 10, val="verb" (5B)
     * payload = 14*1 + 33 + 3 + 5 = 55 bytes -> short list 0xc0+55 = 0xf7, total = 56 bytes! */
    add     x19, sp, #448
    mov     x0, #5
    mov     x1, #TRIE_SLOT_SIZE
    mul     x0, x0, x1
    add     x0, x19, x0
    mov     x1, #33
    str     x1, [x0, #TRIE_SLOT_LEN]
    add     x0, x0, #TRIE_SLOT_DATA
    add     x1, sp, #1216
    mov     x2, #33
    bl      SYM(mako_trie_memcpy)

    mov     x0, #10
    mov     x1, #TRIE_SLOT_SIZE
    mul     x0, x0, x1
    add     x0, x19, x0
    mov     x1, #3
    str     x1, [x0, #TRIE_SLOT_LEN]
    add     x0, x0, #TRIE_SLOT_DATA
    ADR_PAGE(x1, L_ext_child)
    ADD_PAGEOFF(x1, L_ext_child)
    mov     x2, #3
    bl      SYM(mako_trie_memcpy)

    add     x0, sp, #64
    mov     x1, #320
    add     x2, sp, #448
    ADR_PAGE(x3, L_leaf_do_val)
    ADD_PAGEOFF(x3, L_leaf_do_val)
    mov     x4, #4
    bl      SYM(mako_trie_encode_branch)
    cmp     x0, #56
    b.ne    .Lnv_fail
    ldrb    w0, [sp, #64]
    cmp     w0, #0xf7
    b.ne    .Lnv_fail

    /* Bounds error check: dst_cap = 55 must return MAKO_ERR_BOUNDS */
    add     x0, sp, #64
    mov     x1, #55
    add     x2, sp, #448
    ADR_PAGE(x3, L_leaf_do_val)
    ADD_PAGEOFF(x3, L_leaf_do_val)
    mov     x4, #4
    bl      SYM(mako_trie_encode_branch)
    cmn     x0, #4
    b.ne    .Lnv_fail

    mov     x0, #0
    b       .Lnv_ret
.Lnv_fail:
    mov     x0, #1
.Lnv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1440
    ret
FN_END mako_test_trie_node_vectors

/* Test 2: seeded fuzz over 512 random Leaf/Ext/node_ref cases checking length & bounds. */
FN_BEGIN mako_test_trie_node_fuzz
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]   prng (32B)
     * [sp,#80..#143]  nibs (64B)
     * [sp,#144..#207] val  (64B)
     * [sp,#208..#367] rlp  (160B)
     * [sp,#368..#431] ref  (64B)
     */
    add     x0, sp, #48
    movz    x1, #0x4e4f
    movk    x1, #0x4445, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #512
.Ltnf_loop:
    cbz     x19, .Ltnf_ok
    sub     x19, x19, #1

    /* Generate 64 random nibbles (masked to 0..15) and 64 random value bytes */
    mov     x20, #0
.Ltnf_gen:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #144
    str     x0, [x1, x20]
    and     x2, x0, #0x0f0f0f0f0f0f0f0f
    add     x1, sp, #80
    str     x2, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #64
    b.lo    .Ltnf_gen

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #63             /* nib_len in 0..63 */
    lsr     x21, x0, #8
    and     x21, x21, #63            /* val_len in 0..63 */

    /* Encode leaf */
    add     x0, sp, #208
    mov     x1, #160
    add     x2, sp, #80
    mov     x3, x20
    add     x4, sp, #144
    mov     x5, x21
    bl      SYM(mako_trie_encode_leaf)
    tbnz    x0, #63, .Ltnf_fail
    mov     x22, x0                  /* x22 = leaf_rlp_len */

    /* Check exact-tight cap fails at len-1 with MAKO_ERR_BOUNDS */
    add     x0, sp, #208
    sub     x1, x22, #1
    add     x2, sp, #80
    mov     x3, x20
    add     x4, sp, #144
    mov     x5, x21
    bl      SYM(mako_trie_encode_leaf)
    cmn     x0, #4
    b.ne    .Ltnf_fail

    /* Compute node_ref on leaf_rlp -> check 33B if >=32 else leaf_rlp_len */
    add     x0, sp, #368
    mov     x1, #64
    add     x2, sp, #208
    mov     x3, x22
    ADR_PAGE(x4, .Lmock_hash32)
    ADD_PAGEOFF(x4, .Lmock_hash32)
    bl      SYM(mako_trie_node_ref)
    cmp     x22, #32
    mov     x1, #33
    csel    x1, x1, x22, hs
    cmp     x0, x1
    b.ne    .Ltnf_fail

    /* If nib_len >= 1, encode Extension wrapping this child_ref */
    cbz     x20, .Ltnf_loop
    mov     x22, x0                  /* ref_len */
    add     x0, sp, #208
    mov     x1, #160
    add     x2, sp, #80
    mov     x3, x20
    add     x4, sp, #368
    mov     x5, x22
    bl      SYM(mako_trie_encode_ext)
    tbnz    x0, #63, .Ltnf_fail
    b       .Ltnf_loop

.Ltnf_ok:
    mov     x0, #0
    b       .Ltnf_done
.Ltnf_fail:
    mov     x0, #1
.Ltnf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_trie_node_fuzz
