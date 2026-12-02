/* Native AArch64 unit, Yellow Paper Appendix C vector, and seeded fuzz tests for MPT nibbles. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* Yellow Paper Appendix C test vectors:
 * V1: nibbles=[1,2,3,4,5], leaf=0  -> [0x11, 0x23, 0x45]
 * V2: nibbles=[0,1,2,3,4,5], leaf=0 -> [0x00, 0x01, 0x23, 0x45]
 * V3: nibbles=[0,1,2,3,4,5], leaf=1 -> [0x20, 0x01, 0x23, 0x45]
 * V4: nibbles=[15,1,12,11,8], leaf=1 -> [0x3f, 0x1c, 0xb8]
 */
L_v1_nib: .byte 1, 2, 3, 4, 5
L_v1_enc: .byte 0x11, 0x23, 0x45
L_v2_nib: .byte 0, 1, 2, 3, 4, 5
L_v2_enc: .byte 0x00, 0x01, 0x23, 0x45
L_v3_enc: .byte 0x20, 0x01, 0x23, 0x45
L_v4_nib: .byte 15, 1, 12, 11, 8
L_v4_enc: .byte 0x3f, 0x1c, 0xb8

L_bad_even_lo: .byte 0x01, 0xab
L_bad_leaf_lo: .byte 0x2f, 0xcd
L_bad_hi4:     .byte 0x40
L_bad_nib:     .byte 1, 2, 16, 4

L_cp_a: .byte 1, 2, 3, 4, 5, 6
L_cp_b: .byte 1, 2, 3, 9, 5, 6

/* Helper: compare two byte buffers (x0=a, x1=b, x2=len) -> 0 if equal, 1 otherwise. */
FN_LOCAL .Lcmp_bytes
    mov     x3, #0
.Lcmp_bytes_loop:
    cmp     x3, x2
    b.hs    .Lcmp_bytes_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lcmp_bytes_ne
    add     x3, x3, #1
    b       .Lcmp_bytes_loop
.Lcmp_bytes_eq:
    mov     x0, #0
    ret
.Lcmp_bytes_ne:
    mov     x0, #1
    ret

/* Test 1: Yellow Paper Appendix C HP vectors + invalid/canonical rejection + common prefix. */
FN_BEGIN mako_test_trie_hp_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* enc=[sp,#16..#63], dec=[sp,#64..#127], leaf=[sp,#128] */

    /* V1: [1,2,3,4,5], leaf=0 -> [0x11, 0x23, 0x45] */
    add     x0, sp, #16
    ADR_PAGE(x1, L_v1_nib)
    ADD_PAGEOFF(x1, L_v1_nib)
    mov     x2, #5
    mov     x3, #0
    bl      SYM(mako_trie_hp_encode)
    cmp     x0, #3
    b.ne    .Lhp_vec_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_v1_enc)
    ADD_PAGEOFF(x1, L_v1_enc)
    mov     x2, #3
    bl      .Lcmp_bytes
    cbnz    x0, .Lhp_vec_fail

    /* Decode V1 */
    add     x0, sp, #64
    add     x1, sp, #128
    add     x2, sp, #16
    mov     x3, #3
    bl      SYM(mako_trie_hp_decode)
    cmp     x0, #5
    b.ne    .Lhp_vec_fail
    ldrb    w0, [sp, #128]
    cbnz    w0, .Lhp_vec_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_v1_nib)
    ADD_PAGEOFF(x1, L_v1_nib)
    mov     x2, #5
    bl      .Lcmp_bytes
    cbnz    x0, .Lhp_vec_fail

    /* V2: [0,1,2,3,4,5], leaf=0 -> [0x00, 0x01, 0x23, 0x45] */
    add     x0, sp, #16
    ADR_PAGE(x1, L_v2_nib)
    ADD_PAGEOFF(x1, L_v2_nib)
    mov     x2, #6
    mov     x3, #0
    bl      SYM(mako_trie_hp_encode)
    cmp     x0, #4
    b.ne    .Lhp_vec_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_v2_enc)
    ADD_PAGEOFF(x1, L_v2_enc)
    mov     x2, #4
    bl      .Lcmp_bytes
    cbnz    x0, .Lhp_vec_fail

    /* V3: [0,1,2,3,4,5], leaf=1 -> [0x20, 0x01, 0x23, 0x45] */
    add     x0, sp, #16
    ADR_PAGE(x1, L_v2_nib)
    ADD_PAGEOFF(x1, L_v2_nib)
    mov     x2, #6
    mov     x3, #1
    bl      SYM(mako_trie_hp_encode)
    cmp     x0, #4
    b.ne    .Lhp_vec_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_v3_enc)
    ADD_PAGEOFF(x1, L_v3_enc)
    mov     x2, #4
    bl      .Lcmp_bytes
    cbnz    x0, .Lhp_vec_fail

    /* V4: [15,1,12,11,8], leaf=1 -> [0x3f, 0x1c, 0xb8] */
    add     x0, sp, #16
    ADR_PAGE(x1, L_v4_nib)
    ADD_PAGEOFF(x1, L_v4_nib)
    mov     x2, #5
    mov     x3, #1
    bl      SYM(mako_trie_hp_encode)
    cmp     x0, #3
    b.ne    .Lhp_vec_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_v4_enc)
    ADD_PAGEOFF(x1, L_v4_enc)
    mov     x2, #3
    bl      .Lcmp_bytes
    cbnz    x0, .Lhp_vec_fail
    add     x0, sp, #64
    add     x1, sp, #128
    add     x2, sp, #16
    mov     x3, #3
    bl      SYM(mako_trie_hp_decode)
    cmp     x0, #5
    b.ne    .Lhp_vec_fail
    ldrb    w0, [sp, #128]
    cmp     w0, #1
    b.ne    .Lhp_vec_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_v4_nib)
    ADD_PAGEOFF(x1, L_v4_nib)
    mov     x2, #5
    bl      .Lcmp_bytes
    cbnz    x0, .Lhp_vec_fail

    /* Empty path: leaf=0 -> [0x00], leaf=1 -> [0x20] */
    add     x0, sp, #16
    add     x1, sp, #64
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_trie_hp_encode)
    cmp     x0, #1
    b.ne    .Lhp_vec_fail
    ldrb    w0, [sp, #16]
    cbnz    w0, .Lhp_vec_fail

    add     x0, sp, #16
    add     x1, sp, #64
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_trie_hp_encode)
    cmp     x0, #1
    b.ne    .Lhp_vec_fail
    ldrb    w0, [sp, #16]
    cmp     w0, #0x20
    b.ne    .Lhp_vec_fail

    /* Reject invalid HP decode inputs: empty, non-zero even lo, hi > 3 */
    add     x0, sp, #64
    add     x1, sp, #128
    add     x2, sp, #16
    mov     x3, #0
    bl      SYM(mako_trie_hp_decode)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    add     x0, sp, #64
    add     x1, sp, #128
    ADR_PAGE(x2, L_bad_even_lo)
    ADD_PAGEOFF(x2, L_bad_even_lo)
    mov     x3, #2
    bl      SYM(mako_trie_hp_decode)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    add     x0, sp, #64
    add     x1, sp, #128
    ADR_PAGE(x2, L_bad_leaf_lo)
    ADD_PAGEOFF(x2, L_bad_leaf_lo)
    mov     x3, #2
    bl      SYM(mako_trie_hp_decode)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    add     x0, sp, #64
    add     x1, sp, #128
    ADR_PAGE(x2, L_bad_hi4)
    ADD_PAGEOFF(x2, L_bad_hi4)
    mov     x3, #1
    bl      SYM(mako_trie_hp_decode)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    /* Reject nibble >= 16 in hp_encode and nibbles_to_key, odd len in nibbles_to_key */
    add     x0, sp, #16
    ADR_PAGE(x1, L_bad_nib)
    ADD_PAGEOFF(x1, L_bad_nib)
    mov     x2, #4
    mov     x3, #0
    bl      SYM(mako_trie_hp_encode)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_bad_nib)
    ADD_PAGEOFF(x1, L_bad_nib)
    mov     x2, #4
    bl      SYM(mako_trie_nibbles_to_key)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_v1_nib)
    ADD_PAGEOFF(x1, L_v1_nib)
    mov     x2, #5
    bl      SYM(mako_trie_nibbles_to_key)
    cmn     x0, #1
    b.ne    .Lhp_vec_fail

    /* Common prefix checks */
    ADR_PAGE(x0, L_cp_a)
    ADD_PAGEOFF(x0, L_cp_a)
    mov     x1, #6
    ADR_PAGE(x2, L_cp_b)
    ADD_PAGEOFF(x2, L_cp_b)
    mov     x3, #6
    bl      SYM(mako_trie_common_prefix)
    cmp     x0, #3
    b.ne    .Lhp_vec_fail

    ADR_PAGE(x0, L_cp_a)
    ADD_PAGEOFF(x0, L_cp_a)
    mov     x1, #2
    ADR_PAGE(x2, L_cp_b)
    ADD_PAGEOFF(x2, L_cp_b)
    mov     x3, #6
    bl      SYM(mako_trie_common_prefix)
    cmp     x0, #2
    b.ne    .Lhp_vec_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #144
    ret
.Lhp_vec_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_hp_vectors

/* Test 2: seeded fuzz over 1024 random inputs verifying nibble unpack/pack & HP bijections. */
FN_BEGIN mako_test_trie_nibbles_fuzz
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout on stack:
     *   [sp, #48..#79]   prng (32B)
     *   [sp, #80..#111]  raw_key (32B)
     *   [sp, #112..#175] nibs_a (64B)
     *   [sp, #176..#239] nibs_b (64B)
     *   [sp, #240..#287] hp_buf (48B)
     *   [sp, #288..#319] key_rt (32B)
     *   [sp, #320]       out_leaf (1B)
     */
    add     x0, sp, #48
    movz    x1, #0x5452
    movk    x1, #0x4945, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
.Lnf_loop:
    cbz     x19, .Lnf_ok
    sub     x19, x19, #1

    /* Fill 32 random bytes into raw_key. */
    add     x20, sp, #80
    mov     x21, #4
.Lnf_fill:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [x20], #8
    subs    x21, x21, #1
    b.ne    .Lnf_fill

    /* Choose random key_len in 0..32 (mod 33) and is_leaf in 0..1. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x22, x0, #1              /* x22 = is_leaf */
    lsr     x0, x0, #8
    mov     x1, #33
    udiv    x2, x0, x1
    msub    x20, x2, x1, x0          /* x20 = key_len in 0..32 */

    /* 1. key_to_nibbles -> nibbles_to_key round-trip */
    add     x0, sp, #112
    add     x1, sp, #80
    mov     x2, x20
    bl      SYM(mako_trie_key_to_nibbles)
    lsl     x21, x20, #1             /* x21 = nib_len */
    cmp     x0, x21
    b.ne    .Lnf_fail

    add     x0, sp, #288
    add     x1, sp, #112
    mov     x2, x21
    bl      SYM(mako_trie_nibbles_to_key)
    cmp     x0, x20
    b.ne    .Lnf_fail

    add     x0, sp, #80
    add     x1, sp, #288
    mov     x2, x20
    bl      .Lcmp_bytes
    cbnz    x0, .Lnf_fail

    /* Also test odd nibble length by dropping 1 nibble when nib_len > 0 & PRNG bit set */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    tst     x0, #1
    b.eq    .Lnf_hp_test
    cbz     x21, .Lnf_hp_test
    sub     x21, x21, #1
.Lnf_hp_test:
    /* 2. hp_encode -> hp_decode round-trip */
    add     x0, sp, #240
    add     x1, sp, #112
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_trie_hp_encode)
    lsr     x1, x21, #1
    add     x1, x1, #1
    cmp     x0, x1
    b.ne    .Lnf_fail
    mov     x20, x0                  /* x20 = enc_len */

    add     x0, sp, #176
    add     x1, sp, #320
    add     x2, sp, #240
    mov     x3, x20
    bl      SYM(mako_trie_hp_decode)
    cmp     x0, x21
    b.ne    .Lnf_fail
    ldrb    w1, [sp, #320]
    cmp     x1, x22
    b.ne    .Lnf_fail

    /* Verify common_prefix(nibs_a, nibs_b) == nib_len */
    add     x0, sp, #112
    mov     x1, x21
    add     x2, sp, #176
    mov     x3, x21
    bl      SYM(mako_trie_common_prefix)
    cmp     x0, x21
    b.ne    .Lnf_fail

    b       .Lnf_loop

.Lnf_ok:
    mov     x0, #0
    b       .Lnf_done
.Lnf_fail:
    mov     x0, #1
.Lnf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_trie_nibbles_fuzz
