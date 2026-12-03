/* Depth-bounded, recursive-free canonical RLP tree validator and item helpers
 * in pure AArch64 assembly.
 *
 * Uses an explicit fixed 64-slot stack of parent end-offsets (zero recursion,
 * bounded stack frame, strictly decreasing termination variant 2*(len-pos)+depth). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* i64 mako_rlp_skip_item(Slice *cur) -> MAKO_OK or MAKO_ERR_RLP_{SYNTAX,CANON}.
 * Advances cur past one canonical top-level RLP item (string or list). */
FN_BEGIN mako_rlp_skip_item
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* cur */
    add     x0, sp, #32             /* &hdr (32B at sp+32..63) */
    ldp     x1, x2, [x19, #SLICE_PTR]
    bl      SYM(mako_rlp_decode_header)
    tbnz    x0, #63, .Lsi_err
    ldr     x4, [sp, #(32 + RLP_HDR_HDR_LEN)]
    ldr     x5, [sp, #(32 + RLP_HDR_PAY_LEN)]
    add     x6, x4, x5              /* item_len */
    mov     x3, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldp     x1, x2, [x3, #SLICE_PTR]
    add     x1, x1, x6
    sub     x2, x2, x6
    stp     x1, x2, [x3, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lsi_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rlp_skip_item

/* i64 mako_rlp_item_count(const u8 *pay, u64 pay_len, u64 *out_count) -> MAKO_OK or err.
 * Counts canonical top-level RLP items inside a list payload slice. */
FN_BEGIN mako_rlp_item_count
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* ptr */
    mov     x20, x1                 /* rem */
    mov     x21, x2                 /* out_count */
    mov     x22, #0                 /* count */
.Lic_loop:
    cbz     x20, .Lic_ok
    add     x0, sp, #48             /* &hdr (32B at sp+48..79) */
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_rlp_decode_header)
    tbnz    x0, #63, .Lic_err
    ldr     x4, [sp, #(48 + RLP_HDR_HDR_LEN)]
    ldr     x5, [sp, #(48 + RLP_HDR_PAY_LEN)]
    add     x6, x4, x5
    add     x19, x19, x6
    sub     x20, x20, x6
    add     x22, x22, #1
    b       .Lic_loop
.Lic_ok:
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lic_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_item_count

/* i64 mako_rlp_validate_list_body(const u8 *buf, u64 total_len, u64 start_pos, u64 max_depth)
 * Iteratively validates canonical RLP contents of a top-level list [start_pos..total_len)
 * using an explicit 64-slot end-offset stack (max_depth clamped to 64). */
FN_BEGIN mako_rlp_validate_list_body
    cmp     x2, x1
    b.hi    .Llb_early_syn
    cbz     x3, .Llb_early_ovf
    mov     x4, #64
    cmp     x3, x4
    csel    x3, x4, x3, hi
    /* Frame: [0..63] saved regs, [64..95] RlpHeader, [96..607] end_stack[64]. */
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* buf */
    mov     x20, x1                 /* total_len */
    mov     x21, x2                 /* pos */
    mov     x22, x1                 /* cur_end = total_len */
    mov     x23, #0                 /* depth (active level = depth + 1) */
    mov     x24, x3                 /* max_depth in [1..64] */
.Llb_loop:
    cmp     x21, x22
    b.eq    .Llb_end_scope
    add     x0, sp, #64
    add     x1, x19, x21
    sub     x2, x22, x21
    bl      SYM(mako_rlp_decode_header)
    tbnz    x0, #63, .Llb_ret
    ldp     x3, x4, [sp, #64]       /* is_list, hdr_len */
    ldr     x5, [sp, #80]           /* pay_len */
    add     x6, x4, x5              /* item_len = hdr_len + pay_len */
    cbnz    x3, .Llb_push
    add     x21, x21, x6
    b       .Llb_loop
.Llb_push:
    add     x7, x23, #1
    cmp     x7, x24
    b.hs    .Llb_ovf
    add     x8, sp, #96
    str     x22, [x8, x23, lsl #3]
    mov     x23, x7
    add     x22, x21, x6
    add     x21, x21, x4
    b       .Llb_loop
.Llb_end_scope:
    cbz     x23, .Llb_ok
    sub     x23, x23, #1
    add     x8, sp, #96
    ldr     x22, [x8, x23, lsl #3]
    cmp     x22, x21
    b.lo    .Llb_syn
    cmp     x22, x20
    b.hi    .Llb_syn
    b       .Llb_loop
.Llb_ok:
    mov     x0, #MAKO_OK
    b       .Llb_ret
.Llb_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    b       .Llb_ret
.Llb_ovf:
    mov     x0, #MAKO_ERR_STACK_OVF
.Llb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
.Llb_early_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Llb_early_ovf:
    mov     x0, #MAKO_ERR_STACK_OVF
    ret
FN_END mako_rlp_validate_list_body

/* i64 mako_rlp_validate_tree(const u8 *buf, u64 len, u64 max_depth) -> MAKO_OK or err.
 * Validates that buf[0..len) is exactly one canonical RLP item with depth <= min(max_depth, 64)
 * and zero trailing bytes. */
FN_BEGIN mako_rlp_validate_tree
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* buf */
    mov     x20, x1                 /* len */
    mov     x21, x2                 /* max_depth */
    add     x0, sp, #48             /* &hdr (32B at sp+48..79) */
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_rlp_decode_header)
    tbnz    x0, #63, .Lvt_ret
    ldp     x3, x4, [sp, #48]       /* is_list, hdr_len */
    ldr     x5, [sp, #64]           /* pay_len */
    add     x6, x4, x5
    cmp     x6, x20
    b.ne    .Lvt_trailing
    cbz     x3, .Lvt_ok
    cbz     x21, .Lvt_ovf
    mov     x0, x19
    mov     x1, x20
    mov     x2, x4
    mov     x3, x21
    bl      SYM(mako_rlp_validate_list_body)
    b       .Lvt_ret
.Lvt_ok:
    mov     x0, #MAKO_OK
    b       .Lvt_ret
.Lvt_trailing:
    mov     x0, #MAKO_ERR_RLP_CANON
    b       .Lvt_ret
.Lvt_ovf:
    mov     x0, #MAKO_ERR_STACK_OVF
.Lvt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_validate_tree

/* i64 mako_rlp_validate_item(const u8 *buf, u64 len) -> MAKO_OK or err.
 * Convenience wrapper validating one canonical RLP tree up to default max depth 64. */
FN_BEGIN mako_rlp_validate_item
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, #64
    bl      SYM(mako_rlp_validate_tree)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rlp_validate_item
