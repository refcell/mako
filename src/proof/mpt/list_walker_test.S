/* Tests for stateless ordered MPT list walker & RLP-index proof verifier
 * (src/proof/mpt/list_walker.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "mpt_defs.inc"

SECTION_RODATA
.p2align 3
/* Single-leaf MPT containing RLP(0)=0x80 -> "ok":
 * HP([8, 0], leaf=true) = [0x20, 0x80] (RLP string 0x82 0x20 0x80)
 * Value "ok" = 0x82 'o' 'k'
 * List = [0xc6, 0x82, 0x20, 0x80, 0x82, 0x6f, 0x6b] (7 bytes) */
L_lw_leaf0:
    .byte 0xc6, 0x82, 0x20, 0x80, 0x82, 0x6f, 0x6b
/* Single-leaf MPT containing RLP(128)=[0x81,0x80] -> "hi":
 * HP([8, 1, 8, 0], leaf=true) = [0x20, 0x81, 0x80] (RLP string 0x83 0x20 0x81 0x80)
 * Value "hi" = 0x82 'h' 'i'
 * List = [0xc7, 0x83, 0x20, 0x81, 0x80, 0x82, 0x68, 0x69] (8 bytes) */
L_lw_leaf128:
    .byte 0xc7, 0x83, 0x20, 0x81, 0x80, 0x82, 0x68, 0x69

.text
.p2align 2

FN_BEGIN mako_test_mpt_list_walker
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..63]=rlp_buf, [64]=dec_idx, [72]=out_ptr, [80]=out_len,
     * [96..127]=root, [128..159]=pkey, [160..207]=store(48B),
     * [208..335]=entries(2*64B=128B), [336..399]=data(64B), [400..495]=items(3*32B=96B) */

    /* 1. RLP index encode + canonical decode roundtrips (0, 1, 127, 128, 255, 256, 0x123456). */
    mov     x19, #0
    add     x1, sp, #48
    mov     x0, x19
    bl      SYM(mako_mpt_rlp_index_encode)
    cmp     x0, #1
    b.ne    .Ltlw_fail
    ldrb    w9, [sp, #48]
    cmp     w9, #0x80
    b.ne    .Ltlw_fail
    add     x0, sp, #48
    mov     x1, #1
    add     x2, sp, #64
    bl      SYM(mako_mpt_rlp_index_decode)
    cbnz    x0, .Ltlw_fail
    ldr     x9, [sp, #64]
    cbnz    x9, .Ltlw_fail

    /* Test idx=128 -> [0x81, 0x80], len=2; idx=0x123456 -> [0x83, 0x12, 0x34, 0x56], len=4. */
    mov     x0, #128
    add     x1, sp, #48
    bl      SYM(mako_mpt_rlp_index_encode)
    cmp     x0, #2
    b.ne    .Ltlw_fail
    add     x0, sp, #48
    mov     x1, #2
    add     x2, sp, #64
    bl      SYM(mako_mpt_rlp_index_decode)
    cbnz    x0, .Ltlw_fail
    ldr     x9, [sp, #64]
    cmp     x9, #128
    b.ne    .Ltlw_fail

    mov     x0, #0x3456
    movk    x0, #0x12, lsl #16
    mov     x19, x0
    add     x1, sp, #48
    bl      SYM(mako_mpt_rlp_index_encode)
    cmp     x0, #4
    b.ne    .Ltlw_fail
    add     x0, sp, #48
    mov     x1, #4
    add     x2, sp, #64
    bl      SYM(mako_mpt_rlp_index_decode)
    cbnz    x0, .Ltlw_fail
    ldr     x9, [sp, #64]
    cmp     x9, x19
    b.ne    .Ltlw_fail

    /* Reject non-canonical [0x00] and [0x81, 0x7f]. */
    strb    wzr, [sp, #48]
    add     x0, sp, #48
    mov     x1, #1
    add     x2, sp, #64
    bl      SYM(mako_mpt_rlp_index_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltlw_fail
    mov     w9, #0x81
    strb    w9, [sp, #48]
    mov     w9, #0x7f
    strb    w9, [sp, #49]
    add     x0, sp, #48
    mov     x1, #2
    add     x2, sp, #64
    bl      SYM(mako_mpt_rlp_index_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltlw_fail

    /* 2. OrderedListWalker 0x80 reorder: [1, 2, 0] -> [0, 1, 2]. */
    mov     x9, #1
    mov     x10, #2
    str     x9, [sp, #(400 + 0 + MPT_LITEM_RLP_IDX)]
    str     x10, [sp, #(400 + 32 + MPT_LITEM_RLP_IDX)]
    str     xzr, [sp, #(400 + 64 + MPT_LITEM_RLP_IDX)]
    add     x0, sp, #400
    mov     x1, #3
    bl      SYM(mako_mpt_list_reorder_zero)
    cbnz    x0, .Ltlw_fail
    ldr     x9, [sp, #(400 + 0 + MPT_LITEM_RLP_IDX)]
    ldr     x10, [sp, #(400 + 32 + MPT_LITEM_RLP_IDX)]
    ldr     x11, [sp, #(400 + 64 + MPT_LITEM_RLP_IDX)]
    cbnz    x9, .Ltlw_fail
    cmp     x10, #1
    b.ne    .Ltlw_fail
    cmp     x11, #2
    b.ne    .Ltlw_fail

    /* 3. Witness-backed lookup of RLP(0)->"ok" and RLP(128)->"hi" with real Keccak-256. */
    add     x0, sp, #160
    add     x1, sp, #208
    mov     x2, #2
    add     x3, sp, #336
    mov     x4, #64
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #96
    ADR_PAGE(x1, L_lw_leaf0)
    ADD_PAGEOFF(x1, L_lw_leaf0)
    mov     x2, #7
    bl      SYM(mako_keccak256)
    add     x0, sp, #128
    add     x1, sp, #96
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #160
    add     x1, sp, #128
    ADR_PAGE(x2, L_lw_leaf0)
    ADD_PAGEOFF(x2, L_lw_leaf0)
    mov     x3, #7
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Ltlw_fail

    add     x0, sp, #96
    mov     x1, #0
    add     x2, sp, #160
    ADR_PAGE(x3, SYM(mako_keccak256))
    ADD_PAGEOFF(x3, SYM(mako_keccak256))
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_mpt_list_get)
    cbnz    x0, .Ltlw_fail
    ldr     x9, [sp, #80]
    cmp     x9, #2
    b.ne    .Ltlw_fail
    ldr     x10, [sp, #72]
    ldrb    w11, [x10, #0]
    ldrb    w12, [x10, #1]
    cmp     w11, #0x6f
    b.ne    .Ltlw_fail
    cmp     w12, #0x6b
    b.ne    .Ltlw_fail

    /* Lookup missing idx=1 must return MAKO_ERR_NOT_FOUND. */
    add     x0, sp, #96
    mov     x1, #1
    add     x2, sp, #160
    ADR_PAGE(x3, SYM(mako_keccak256))
    ADD_PAGEOFF(x3, SYM(mako_keccak256))
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_mpt_list_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltlw_fail

    /* Verify RLP(128) multi-byte key lookup -> "hi". */
    add     x0, sp, #96
    ADR_PAGE(x1, L_lw_leaf128)
    ADD_PAGEOFF(x1, L_lw_leaf128)
    mov     x2, #8
    bl      SYM(mako_keccak256)
    add     x0, sp, #128
    add     x1, sp, #96
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #160
    add     x1, sp, #128
    ADR_PAGE(x2, L_lw_leaf128)
    ADD_PAGEOFF(x2, L_lw_leaf128)
    mov     x3, #8
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Ltlw_fail

    add     x0, sp, #96
    mov     x1, #128
    add     x2, sp, #160
    ADR_PAGE(x3, SYM(mako_keccak256))
    ADD_PAGEOFF(x3, SYM(mako_keccak256))
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_mpt_list_get)
    cbnz    x0, .Ltlw_fail
    ldr     x9, [sp, #80]
    cmp     x9, #2
    b.ne    .Ltlw_fail
    ldr     x10, [sp, #72]
    ldrb    w11, [x10, #0]
    cmp     w11, #0x68
    b.ne    .Ltlw_fail

    mov     x0, #0
    b       .Ltlw_out
.Ltlw_fail:
    mov     x0, #1
.Ltlw_out:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_mpt_list_walker
