/* Native AArch64 vectors, boundary tests & differential fuzz for block_roots.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

#define BR_MAX_ITEMS    264
#define BR_ITEM_STRIDE  208
#define BR_MAX_NODES    768

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_RODATA
.p2align 3
L_br_empty_root:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21

/* Single item "dog" at rlp(0)=0x80 -> RLP leaf [0x2080, "dog"] = c7 82 20 80 83 64 6f 67. */
L_br_single_rlp:
    .byte 0xc7,0x82,0x20,0x80,0x83,0x64,0x6f,0x67
L_br_dog:
    .byte 0x64,0x6f,0x67

/* Boundary sizes covering 0, 1, 2, 127, 128, 129, 255, 256, 260 (all RLP key transitions). */
.p2align 3
L_br_sizes:
    .quad 0, 1, 2, 127, 128, 129, 255, 256, 260
L_br_probe_idxs:
    .quad 0, 1, 127, 128, 129, 255, 256

SECTION_BSS
.p2align 4
L_br_builder:    .space TRIE_BLD_SIZE
.p2align 4
L_br_mpt:        .space MPT_SIZE
.p2align 4
L_br_nodes:      .space BR_MAX_NODES * MPT_NODE_SIZE
.p2align 4
L_br_items:      .space BR_MAX_ITEMS * SLICE_SIZE
.p2align 4
L_br_payloads:   .space BR_MAX_ITEMS * BR_ITEM_STRIDE
.p2align 4
L_br_proof_sl:   .space TRIE_MAX_DEPTH * SLICE_SIZE
.p2align 4
L_br_arena:      .space 65536
.p2align 4
L_br_out_val:    .space 256
.p2align 4
L_br_prng:       .space 32

.text

/* Helper: fill count deterministic items into L_br_items / L_br_payloads with tag in x1. */
FN_LOCAL .Lbr_fill_items
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* count */
    mov     x20, x1                  /* salt */
    LOAD_ADDR x21, L_br_items
    LOAD_ADDR x22, L_br_payloads
    mov     x9, #0
.Lbfi_loop:
    cmp     x9, x19
    b.hs    .Lbfi_done
    mov     x10, #BR_ITEM_STRIDE
    mul     x11, x9, x10
    add     x11, x22, x11            /* payload ptr */
    /* Deterministic length in [8, 47] bytes */
    eor     x12, x9, x20
    and     x12, x12, #31
    add     x12, x12, #8
    lsl     x13, x9, #4
    add     x13, x21, x13
    stp     x11, x12, [x13, #SLICE_PTR]
    mov     x14, #0
.Lbfi_bytes:
    cmp     x14, x12
    b.hs    .Lbfi_next
    add     x15, x9, x14
    eor     x15, x15, x20
    add     x15, x15, #0x31
    strb    w15, [x11, x14]
    add     x14, x14, #1
    b       .Lbfi_bytes
.Lbfi_next:
    add     x9, x9, #1
    b       .Lbfi_loop
.Lbfi_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END .Lbr_fill_items

/* Test 1: Canonical vectors (empty, single item "dog"), all RLP boundary sizes (0..260)
 * differential-checked vs MakoMpt, plus inclusion/exclusion/tamper ordered Merkle proofs. */
FN_BEGIN mako_test_trie_block_roots_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: root_a[32]; [sp,#96..#127]: root_b[32] */

    /* 1. Verify mako_trie_rlp_index_order key edge points directly */
    mov     x0, #0
    mov     x1, #1
    bl      SYM(mako_trie_rlp_index_order)
    cbnz    x0, .Lbrv_fail

    mov     x0, #126
    mov     x1, #128
    bl      SYM(mako_trie_rlp_index_order)
    cmp     x0, #127
    b.ne    .Lbrv_fail

    mov     x0, #127
    mov     x1, #128
    bl      SYM(mako_trie_rlp_index_order)
    cbnz    x0, .Lbrv_fail

    mov     x0, #127
    mov     x1, #260
    bl      SYM(mako_trie_rlp_index_order)
    cbnz    x0, .Lbrv_fail

    mov     x0, #128
    mov     x1, #260
    bl      SYM(mako_trie_rlp_index_order)
    cmp     x0, #128
    b.ne    .Lbrv_fail

    /* 2. Empty ordered trie -> EMPTY_TRIE_ROOT */
    add     x0, sp, #64
    LOAD_ADDR x1, L_br_items
    mov     x2, #0
    LOAD_ADDR x3, L_br_builder
    bl      SYM(mako_trie_ordered_root)
    cbnz    x0, .Lbrv_fail
    add     x0, sp, #64
    LOAD_ADDR x1, L_br_empty_root
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbrv_fail

    /* 3. Single item "dog" at index 0 -> exact keccak256([c7,82,20,80,83,'d','o','g']) */
    LOAD_ADDR x19, L_br_items
    LOAD_ADDR x9, L_br_dog
    mov     x10, #3
    stp     x9, x10, [x19, #SLICE_PTR]
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, #1
    LOAD_ADDR x3, L_br_builder
    bl      SYM(mako_trie_ordered_root)
    cbnz    x0, .Lbrv_fail
    add     x0, sp, #96
    LOAD_ADDR x1, L_br_single_rlp
    mov     x2, #8
    bl      SYM(mako_keccak256)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbrv_fail

    /* 4. Boundary sizes [0, 1, 2, 127, 128, 129, 255, 256, 260]:
     *    mako_trie_ordered_root (HashBuilder) == mako_trie_ordered_build_mpt + mako_mpt_root */
    LOAD_ADDR x20, L_br_sizes
    mov     x21, #0
.Lbrv_sz_loop:
    cmp     x21, #9
    b.hs    .Lbrv_proofs
    ldr     x22, [x20, x21, lsl #3]  /* count */
    mov     x0, x22
    add     x1, x21, #0x42
    bl      .Lbr_fill_items

    /* Fast streaming HashBuilder root */
    add     x0, sp, #64
    LOAD_ADDR x1, L_br_items
    mov     x2, x22
    LOAD_ADDR x3, L_br_builder
    bl      SYM(mako_trie_ordered_root)
    cbnz    x0, .Lbrv_fail

    /* Dynamic MakoMpt root (inserted in numeric 0..count-1 order) */
    LOAD_ADDR x0, L_br_mpt
    LOAD_ADDR x1, L_br_nodes
    mov     x2, #BR_MAX_NODES
    bl      SYM(mako_mpt_init)
    LOAD_ADDR x0, L_br_mpt
    LOAD_ADDR x1, L_br_items
    mov     x2, x22
    bl      SYM(mako_trie_ordered_build_mpt)
    cbnz    x0, .Lbrv_fail
    LOAD_ADDR x0, L_br_mpt
    add     x1, sp, #96
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lbrv_fail

    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbrv_fail

    add     x21, x21, #1
    b       .Lbrv_sz_loop

.Lbrv_proofs:
    /* 5. MakoMpt currently holds 260 items (root in [sp,#64..#95]).
     *    Verify inclusion proofs at indices [0, 1, 127, 128, 129, 255, 256] */
    LOAD_ADDR x20, L_br_probe_idxs
    mov     x21, #0
.Lbrv_pr_loop:
    cmp     x21, #7
    b.hs    .Lbrv_excl
    ldr     x22, [x20, x21, lsl #3]  /* probe idx */
    LOAD_ADDR x0, L_br_mpt
    mov     x1, x22
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, #TRIE_MAX_DEPTH
    LOAD_ADDR x4, L_br_arena
    mov     x5, #65536
    bl      SYM(mako_trie_gen_ordered_proof)
    cmp     x0, #1
    b.lt    .Lbrv_fail
    mov     x23, x0                  /* proof node count */

    add     x0, sp, #64
    mov     x1, x22
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, x23
    LOAD_ADDR x4, L_br_out_val
    mov     x5, #256
    bl      SYM(mako_trie_verify_ordered_proof)
    /* Must equal exact item length and bytes */
    LOAD_ADDR x9, L_br_items
    lsl     x10, x22, #4
    add     x9, x9, x10
    ldp     x24, x11, [x9, #SLICE_PTR]
    cmp     x0, x11
    b.ne    .Lbrv_fail
    LOAD_ADDR x12, L_br_out_val
    mov     x13, #0
.Lbrv_cmp_b:
    cmp     x13, x11
    b.hs    .Lbrv_pr_next
    ldrb    w14, [x12, x13]
    ldrb    w15, [x24, x13]
    cmp     w14, w15
    b.ne    .Lbrv_fail
    add     x13, x13, #1
    b       .Lbrv_cmp_b
.Lbrv_pr_next:
    add     x21, x21, #1
    b       .Lbrv_pr_loop

.Lbrv_excl:
    /* 6. Exclusion proof for out-of-range index 260 -> verify returns 0 */
    LOAD_ADDR x0, L_br_mpt
    mov     x1, #260
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, #TRIE_MAX_DEPTH
    LOAD_ADDR x4, L_br_arena
    mov     x5, #65536
    bl      SYM(mako_trie_gen_ordered_proof)
    cmp     x0, #1
    b.lt    .Lbrv_fail
    mov     x23, x0
    add     x0, sp, #64
    mov     x1, #260
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, x23
    LOAD_ADDR x4, L_br_out_val
    mov     x5, #256
    bl      SYM(mako_trie_verify_ordered_proof)
    cbnz    x0, .Lbrv_fail

    /* 7. Tampered root must reject valid proof for index 128 */
    LOAD_ADDR x0, L_br_mpt
    mov     x1, #128
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, #TRIE_MAX_DEPTH
    LOAD_ADDR x4, L_br_arena
    mov     x5, #65536
    bl      SYM(mako_trie_gen_ordered_proof)
    cmp     x0, #1
    b.lt    .Lbrv_fail
    mov     x23, x0
    ldrb    w9, [sp, #64]
    eor     w9, w9, #0x01
    strb    w9, [sp, #64]
    add     x0, sp, #64
    mov     x1, #128
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, x23
    LOAD_ADDR x4, L_br_out_val
    mov     x5, #256
    bl      SYM(mako_trie_verify_ordered_proof)
    cmp     x0, #0
    b.ge    .Lbrv_fail

    mov     x0, #0
    b       .Lbrv_ret
.Lbrv_fail:
    mov     x0, #1
.Lbrv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_block_roots_vectors

/* Test 2: Seeded fuzz across 24 random block sizes (0..180 txs) checking HashBuilder == MakoMpt
 * and verifying a random inclusion proof per non-empty block. */
FN_BEGIN mako_test_trie_block_roots_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: root_a[32]; [sp,#96..#127]: root_b[32] */

    LOAD_ADDR x19, L_br_prng
    mov     x0, x19
    movz    x1, #0xb10c
    movk    x1, #0x7200, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x20, #0
.Lbrf_round:
    cmp     x20, #24
    b.hs    .Lbrf_pass
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x9, #181
    udiv    x10, x0, x9
    msub    x21, x10, x9, x0         /* count in [0, 180] */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x22, x0                  /* salt */
    mov     x0, x21
    mov     x1, x22
    bl      .Lbr_fill_items

    /* Streaming ordered root */
    add     x0, sp, #64
    LOAD_ADDR x1, L_br_items
    mov     x2, x21
    LOAD_ADDR x3, L_br_builder
    bl      SYM(mako_trie_ordered_root)
    cbnz    x0, .Lbrf_fail

    /* Dynamic MakoMpt ordered root */
    LOAD_ADDR x0, L_br_mpt
    LOAD_ADDR x1, L_br_nodes
    mov     x2, #BR_MAX_NODES
    bl      SYM(mako_mpt_init)
    LOAD_ADDR x0, L_br_mpt
    LOAD_ADDR x1, L_br_items
    mov     x2, x21
    bl      SYM(mako_trie_ordered_build_mpt)
    cbnz    x0, .Lbrf_fail
    LOAD_ADDR x0, L_br_mpt
    add     x1, sp, #96
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lbrf_fail

    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbrf_fail

    /* If non-empty, generate & verify random inclusion proof */
    cbz     x21, .Lbrf_next
    mov     x0, x19
    bl      SYM(mako_prng_next)
    udiv    x10, x0, x21
    msub    x23, x10, x21, x0        /* probe idx in [0, count-1] */
    LOAD_ADDR x0, L_br_mpt
    mov     x1, x23
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, #TRIE_MAX_DEPTH
    LOAD_ADDR x4, L_br_arena
    mov     x5, #65536
    bl      SYM(mako_trie_gen_ordered_proof)
    cmp     x0, #1
    b.lt    .Lbrf_fail
    mov     x24, x0
    add     x0, sp, #64
    mov     x1, x23
    LOAD_ADDR x2, L_br_proof_sl
    mov     x3, x24
    LOAD_ADDR x4, L_br_out_val
    mov     x5, #256
    bl      SYM(mako_trie_verify_ordered_proof)
    LOAD_ADDR x9, L_br_items
    lsl     x10, x23, #4
    add     x9, x9, x10
    ldr     x11, [x9, #SLICE_LEN]
    cmp     x0, x11
    b.ne    .Lbrf_fail
.Lbrf_next:
    add     x20, x20, #1
    b       .Lbrf_round

.Lbrf_pass:
    mov     x0, #0
    b       .Lbrf_ret
.Lbrf_fail:
    mov     x0, #1
.Lbrf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_block_roots_fuzz
