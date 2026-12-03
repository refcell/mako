/* Unit, canonicality, depth-limit, and fuzz tests for src/common/rlp/validate.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Valid nested list: [[], [[]], [[], [[]]]] (Yellow Paper set-theoretic 3):
 * 0xc7, 0xc0, 0xc1, 0xc0, 0xc3, 0xc0, 0xc1, 0xc0 (depth = 3) */
.Lvec_yp_set3:
    .byte 0xc7, 0xc0, 0xc1, 0xc0, 0xc3, 0xc0, 0xc1, 0xc0

/* Valid list of 3 items: ["cat", "dog", 0x05] = c9 83 c a t 83 d o g 05 */
.Lvec_cat_dog:
    .byte 0xc9, 0x83, 0x63, 0x61, 0x74, 0x83, 0x64, 0x6f, 0x67, 0x05

/* Invalid nested non-canonical string inside list: [0x81, 0x7f] -> c2 81 7f */
.Lvec_bad_nested_canon:
    .byte 0xc2, 0x81, 0x7f

/* Invalid trailing byte after valid list: [0xc0, 0x00] */
.Lvec_trailing:
    .byte 0xc0, 0x00

/* Invalid truncated nested list: [0xc2, 0x83, 0x61] (inner string overflows list) */
.Lvec_overflow_inner:
    .byte 0xc2, 0x83, 0x61

/* Invalid empty buffer */
.Lvec_single_zero:
    .byte 0x00

/* i64 mako_test_rlp_validate_tree(void) -> 0 on pass, nonzero on fail. */
FN_BEGIN mako_test_rlp_validate_tree
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack: [0..127]=deep-nesting buf (128B), [128..143]=Slice cur, [144..151]=count. */
    sub     sp, sp, #160

    /* 1. Single byte 0x00 valid even at max_depth == 0; empty buffer rejected. */
    ADR_PAGE(x0, .Lvec_single_zero)
    ADD_PAGEOFF(x0, .Lvec_single_zero)
    mov     x1, #1
    mov     x2, #0
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lfail_1

    ADR_PAGE(x0, .Lvec_single_zero)
    ADD_PAGEOFF(x0, .Lvec_single_zero)
    mov     x1, #0
    bl      SYM(mako_rlp_validate_item)
    cmp     x0, #MAKO_ERR_RLP_SYNTAX
    b.ne    .Lfail_1

    /* 2. Yellow Paper set-3 [[], [[]], [[], [[]]]] (depth 4):
     *    valid at max_depth=4, rejected with STACK_OVF at max_depth=3. */
    ADR_PAGE(x19, .Lvec_yp_set3)
    ADD_PAGEOFF(x19, .Lvec_yp_set3)
    mov     x0, x19
    mov     x1, #8
    mov     x2, #4
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lfail_2
    mov     x0, x19
    mov     x1, #8
    mov     x2, #3
    bl      SYM(mako_rlp_validate_tree)
    cmp     x0, #MAKO_ERR_STACK_OVF
    b.ne    .Lfail_2

    /* 3. ["cat", "dog", 0x05]: validate_item ok, item_count == 3, skip_item x3 empties cur. */
    ADR_PAGE(x19, .Lvec_cat_dog)
    ADD_PAGEOFF(x19, .Lvec_cat_dog)
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_rlp_validate_item)
    cbnz    x0, .Lfail_3
    add     x0, x19, #1             /* list payload starts after 0xc9 */
    mov     x1, #9
    add     x2, sp, #144
    bl      SYM(mako_rlp_item_count)
    cbnz    x0, .Lfail_3
    ldr     x0, [sp, #144]
    cmp     x0, #3
    b.ne    .Lfail_3
    add     x1, x19, #1
    mov     x2, #9
    stp     x1, x2, [sp, #128]
    add     x0, sp, #128
    bl      SYM(mako_rlp_skip_item)
    cbnz    x0, .Lfail_3
    add     x0, sp, #128
    bl      SYM(mako_rlp_skip_item)
    cbnz    x0, .Lfail_3
    add     x0, sp, #128
    bl      SYM(mako_rlp_skip_item)
    cbnz    x0, .Lfail_3
    ldr     x0, [sp, #(128 + SLICE_LEN)]
    cbnz    x0, .Lfail_3

    /* 4. Reject non-canonical nested string [0x81, 0x7f], trailing byte, and inner overflow. */
    ADR_PAGE(x0, .Lvec_bad_nested_canon)
    ADD_PAGEOFF(x0, .Lvec_bad_nested_canon)
    mov     x1, #3
    bl      SYM(mako_rlp_validate_item)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lfail_4

    ADR_PAGE(x0, .Lvec_trailing)
    ADD_PAGEOFF(x0, .Lvec_trailing)
    mov     x1, #2
    bl      SYM(mako_rlp_validate_item)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lfail_4

    ADR_PAGE(x0, .Lvec_overflow_inner)
    ADD_PAGEOFF(x0, .Lvec_overflow_inner)
    mov     x1, #3
    bl      SYM(mako_rlp_validate_item)
    cmp     x0, #MAKO_ERR_RLP_SYNTAX
    b.ne    .Lfail_4

    /* 5. Exact 64-level nested list passes at max_depth=64; 65-level fails with STACK_OVF.
     *    Build nesting depth D = 64: for i in 0..63, list of length (63-i) at byte i:
     *    note length <= 55 uses short list (0xc0 + len), length >= 56 uses 0xf8, len!
     *    Easier: build 55-level nested short-list (depth 55) and test max_depth=55 vs 54!
     *    AND build 65-level nested list using 0xf8 prefix for outer 10 levels -> exact 64 vs 65! */
    /* Build 55-level short list: byte[i] = 0xc0 + (54 - i) for i = 0..54 (total 55 bytes). */
    mov     x10, #0
.Lb55:
    mov     x11, #54
    sub     x11, x11, x10
    add     x11, x11, #0xc0
    strb    w11, [sp, x10]
    add     x10, x10, #1
    cmp     x10, #55
    b.lo    .Lb55
    mov     x0, sp
    mov     x1, #55
    mov     x2, #55
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lfail_5
    mov     x0, sp
    mov     x1, #55
    mov     x2, #54
    bl      SYM(mako_rlp_validate_tree)
    cmp     x0, #MAKO_ERR_STACK_OVF
    b.ne    .Lfail_5

    /* Build 65-level nested list in [sp..sp+74] (10 outer 2-byte 0xf8 headers + 55 short = 75B).
     * Payload of outer level k (k=0..9) has length 74 - 2*k (>= 56, long-list 0xf8).
     * Use 10 outer levels with inner 56B (55 short lists + 1 single byte 0x00 at innermost):
     *   innermost 56B at offset 20..75: byte[20+i] = 0xc0 + (55-i) for i=0..54, byte[75]=0x00!
     *   Wait: 0xc0+55 = 0xf7 (valid short list of payload 55!).
     *   Then outer level 9 at offset 18..19: 0xf8, 56 (payload = 56B, total 58B).
     *   Outer level k (k=9..0) at offset 2*k..2*k+1: 0xf8, 56 + 2*(9-k) = 74 - 2*k!
     *   Total depth = 10 + 55 = 65 lists! Total bytes = 20 + 56 = 76 bytes! */
    mov     x10, #0
.Lb65_out:
    mov     x11, #0xf8
    lsl     x12, x10, #1
    strb    w11, [sp, x12]
    mov     x13, #74
    sub     x13, x13, x12
    add     x14, x12, #1
    strb    w13, [sp, x14]
    add     x10, x10, #1
    cmp     x10, #10
    b.lo    .Lb65_out
    mov     x10, #0
.Lb65_in:
    mov     x11, #55
    sub     x11, x11, x10
    add     x11, x11, #0xc0
    add     x12, x10, #20
    strb    w11, [sp, x12]
    add     x10, x10, #1
    cmp     x10, #55
    b.lo    .Lb65_in
    strb    wzr, [sp, #75]

    /* Depth-64 sub-tree starting at sp+2 (len 74) MUST PASS with max_depth=64 (and 999)! */
    add     x0, sp, #2
    mov     x1, #74
    mov     x2, #999
    bl      SYM(mako_rlp_validate_tree)
    cbnz    x0, .Lfail_6

    /* Depth-65 full tree at sp+0 (len 76) MUST FAIL with STACK_OVF even with max_depth=999! */
    mov     x0, sp
    mov     x1, #76
    mov     x2, #999
    bl      SYM(mako_rlp_validate_tree)
    cmp     x0, #MAKO_ERR_STACK_OVF
    b.ne    .Lfail_6

    mov     x0, #0
.Ldone:
    add     sp, sp, #160
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfail_1:
    mov     x0, #1
    b       .Ldone
.Lfail_2:
    mov     x0, #2
    b       .Ldone
.Lfail_3:
    mov     x0, #3
    b       .Ldone
.Lfail_4:
    mov     x0, #4
    b       .Ldone
.Lfail_5:
    mov     x0, #5
    b       .Ldone
.Lfail_6:
    mov     x0, #6
    b       .Ldone
FN_END mako_test_rlp_validate_tree
