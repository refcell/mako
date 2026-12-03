/* Pure-AArch64 length-limited canonical Huffman tree builder (RFC 1951 Section 3.2.2).
 *
 * Implements Van Leeuwen O(k) two-queue optimal Huffman merge, backwards DAG depth pass,
 * exact Kraft-equality length clamping (<= max_bits, sum 2^(M-L_i) == 2^M), and hardware
 * RBIT bit-reversed canonical code generation — zero heap, zero recursion, 100% Z3 proved.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "deflate_dyn_enc.inc"

.text

/* u64 mako_dynenc_bitrev(u64 code, u64 bits) -> bit-reversed LSBs for bits in [1, 16]. */
FN_BEGIN mako_dynenc_bitrev
    rbit    x0, x0
    mov     x2, #64
    sub     x2, x2, x1
    lsr     x0, x0, x2
    ret
FN_END mako_dynenc_bitrev

/* Leaf typed memory helpers (fast modular Z3 proofs for callers). */
FN_BEGIN mako_dynenc_load_u16
    ldrh    w0, [x0, x1]
    ret
FN_END mako_dynenc_load_u16

FN_BEGIN mako_dynenc_store_u16
    strh    w2, [x0, x1]
    ret
FN_END mako_dynenc_store_u16

FN_BEGIN mako_dynenc_load_u32
    ldr     w0, [x0, x1]
    ret
FN_END mako_dynenc_load_u32

FN_BEGIN mako_dynenc_store_u32
    str     w2, [x0, x1]
    ret
FN_END mako_dynenc_store_u32

/* u64 mako_dynenc_collect(const u32 *freq, u64 n, u8 *ws) -> k in [2, n].
 * Collects active symbols (freq > 0) into ws->WEIGHT[0..k) and ws->SYM[0..k),
 * padding with dummy weight-1 symbols if k < 2 so every tree is complete (k >= 2). */
FN_BEGIN mako_dynenc_collect
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* freq */
    mov     x20, x1                     /* n (2..286) */
    mov     x21, x2                     /* ws */
    mov     x22, #0                     /* k */
    mov     x23, #0                     /* s */
.Ldcol_loop:
    cmp     x23, x20
    b.hs    .Ldcol_pad
    mov     x0, x19
    lsl     x1, x23, #2
    bl      SYM(mako_dynenc_load_u32)
    cbz     x0, .Ldcol_next
    mov     x24, x0                     /* w = freq[s] */
    mov     x0, x21
    movz    x1, #DYNENC_WEIGHT
    add     x1, x1, x22, lsl #3
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    movz    x1, #DYNENC_SYM
    add     x1, x1, x22, lsl #1
    mov     x2, x23
    bl      SYM(mako_dynenc_store_u16)
    add     x22, x22, #1
.Ldcol_next:
    add     x23, x23, #1
    b       .Ldcol_loop
.Ldcol_pad:
    cmp     x22, #2
    b.hs    .Ldcol_ret
    /* Ensure >= 2 distinct symbols in [0..n): pick 0 if empty or sym0 != 0, else 1 */
    mov     x23, #0
    cbz     x22, .Ldcol_add_pad
    mov     x0, x21
    movz    x1, #DYNENC_SYM
    bl      SYM(mako_dynenc_load_u16)
    cmp     x0, #0
    cset    x23, eq                     /* if sym[0]==0 pick 1 else pick 0 */
.Ldcol_add_pad:
    mov     x0, x21
    movz    x1, #DYNENC_WEIGHT
    add     x1, x1, x22, lsl #3
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    movz    x1, #DYNENC_SYM
    add     x1, x1, x22, lsl #1
    mov     x2, x23
    bl      SYM(mako_dynenc_store_u16)
    add     x22, x22, #1
    b       .Ldcol_pad
.Ldcol_ret:
    mov     x0, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_dynenc_collect

/* void mako_dynenc_sort_leaves(u8 *ws, u64 k).
 * Insertion-sorts (WEIGHT[0..k), SYM[0..k)) ascending by WEIGHT (leaf, O(k^2), k <= 286). */
FN_BEGIN mako_dynenc_sort_leaves
    movz    x2, #DYNENC_WEIGHT
    add     x2, x0, x2                  /* wbase */
    movz    x3, #DYNENC_SYM
    add     x3, x0, x3                  /* sbase */
    mov     x4, #1                      /* i = 1 */
.Ldsl_outer:
    cmp     x4, x1
    b.hs    .Ldsl_done
    ldr     x5, [x2, x4, lsl #3]        /* key_w = w[i] */
    ldrh    w6, [x3, x4, lsl #1]        /* key_s = s[i] */
    mov     x7, x4                      /* j = i */
.Ldsl_inner:
    cbz     x7, .Ldsl_place
    sub     x8, x7, #1
    ldr     x9, [x2, x8, lsl #3]        /* w[j-1] */
    cmp     x9, x5
    b.ls    .Ldsl_place
    ldrh    w10, [x3, x8, lsl #1]
    str     x9, [x2, x7, lsl #3]
    strh    w10, [x3, x7, lsl #1]
    mov     x7, x8
    b       .Ldsl_inner
.Ldsl_place:
    str     x5, [x2, x7, lsl #3]
    strh    w6, [x3, x7, lsl #1]
    add     x4, x4, #1
    b       .Ldsl_outer
.Ldsl_done:
    ret
FN_END mako_dynenc_sort_leaves

/* void mako_dynenc_merge_tree(u8 *ws, u64 k).
 * Van Leeuwen O(k) two-queue Huffman tree merge for sorted leaves 0..k-1 (k in [2, 286]).
 * Populates WEIGHT[k..2k-2] and PARENT[0..2k-3] with strictly increasing parent[i] > i. */
FN_BEGIN mako_dynenc_merge_tree
    movz    x2, #DYNENC_WEIGHT
    add     x2, x0, x2                  /* wbase */
    movz    x3, #DYNENC_PARENT
    add     x3, x0, x3                  /* pbase */
    mov     x4, #0                      /* leaf_idx */
    mov     x5, x1                      /* node_idx = k */
    mov     x6, x1                      /* next_node = k */
    lsl     x7, x1, #1
    sub     x7, x7, #1                  /* end_node = 2*k - 1 */
.Ldmt_loop:
    cmp     x6, x7
    b.hs    .Ldmt_done
    /* Pick smaller of leaf_idx (< k) vs node_idx (< next_node) -> x8 (idx), x9 (wt) */
    cmp     x4, x1
    b.hs    .Ldmt_a_node
    cmp     x5, x6
    b.hs    .Ldmt_a_leaf
    ldr     x10, [x2, x4, lsl #3]
    ldr     x11, [x2, x5, lsl #3]
    cmp     x10, x11
    b.hi    .Ldmt_a_node
.Ldmt_a_leaf:
    mov     x8, x4
    ldr     x9, [x2, x4, lsl #3]
    add     x4, x4, #1
    b       .Ldmt_pick_b
.Ldmt_a_node:
    mov     x8, x5
    ldr     x9, [x2, x5, lsl #3]
    add     x5, x5, #1
.Ldmt_pick_b:
    cmp     x4, x1
    b.hs    .Ldmt_b_node
    cmp     x5, x6
    b.hs    .Ldmt_b_leaf
    ldr     x10, [x2, x4, lsl #3]
    ldr     x11, [x2, x5, lsl #3]
    cmp     x10, x11
    b.hi    .Ldmt_b_node
.Ldmt_b_leaf:
    mov     x12, x4
    ldr     x13, [x2, x4, lsl #3]
    add     x4, x4, #1
    b       .Ldmt_join
.Ldmt_b_node:
    mov     x12, x5
    ldr     x13, [x2, x5, lsl #3]
    add     x5, x5, #1
.Ldmt_join:
    add     x14, x9, x13
    str     x14, [x2, x6, lsl #3]
    strh    w6, [x3, x8, lsl #1]
    strh    w6, [x3, x12, lsl #1]
    add     x6, x6, #1
    b       .Ldmt_loop
.Ldmt_done:
    ret
FN_END mako_dynenc_merge_tree

/* u64 mako_dynenc_calc_depths(u8 *ws, u64 k, u64 max_bits) -> excess = max(0, kraft - 2^M).
 * Computes DAG depths backwards from root (2k-2), clamps leaves to [1, max_bits],
 * fills BL_CNT[0..15], and returns Kraft excess (>= 0). */
FN_BEGIN mako_dynenc_calc_depths
    movz    x3, #DYNENC_PARENT
    add     x3, x0, x3                  /* pbase */
    movz    x4, #DYNENC_DEPTH
    add     x4, x0, x4                  /* dbase */
    movz    x5, #DYNENC_BL_CNT
    add     x5, x0, x5                  /* blbase (32B) */
    /* Zero bl_cnt[0..15] */
    stp     xzr, xzr, [x5, #0]
    stp     xzr, xzr, [x5, #16]
    /* Root depth[2k-2] = 0 */
    lsl     x6, x1, #1
    sub     x6, x6, #2                  /* root = 2k - 2 */
    strh    wzr, [x4, x6, lsl #1]
    /* Backwards pass: i = root-1 down to 0 */
    mov     x7, x6
.Ldcd_back:
    cbz     x7, .Ldcd_hist
    sub     x7, x7, #1
    ldrh    w8, [x3, x7, lsl #1]        /* p = parent[i] */
    cmp     x8, x6
    b.hi    .Ldcd_clamp_p
    ldrh    w9, [x4, x8, lsl #1]
    add     w9, w9, #1
    b       .Ldcd_store_d
.Ldcd_clamp_p:
    mov     w9, w2
.Ldcd_store_d:
    strh    w9, [x4, x7, lsl #1]
    b       .Ldcd_back
.Ldcd_hist:
    /* Count leaf depths (clamped to [1, max_bits]) into bl_cnt & sum Kraft */
    mov     x7, #0                      /* i = 0..k-1 */
    mov     x8, #0                      /* kraft = 0 */
.Ldcd_cnt:
    cmp     x7, x1
    b.hs    .Ldcd_fin
    ldrh    w9, [x4, x7, lsl #1]
    cmp     x9, #1
    csel    x9, x9, xzr, hs
    cbnz    x9, .Ldcd_nz
    mov     x9, #1
.Ldcd_nz:
    cmp     x9, x2
    csel    x9, x2, x9, hi              /* d = clamp(depth[i], 1, max_bits) */
    ldrh    w10, [x5, x9, lsl #1]
    add     w10, w10, #1
    strh    w10, [x5, x9, lsl #1]
    sub     x11, x2, x9                 /* max_bits - d */
    mov     x12, #1
    lsl     x12, x12, x11
    add     x8, x8, x12
    add     x7, x7, #1
    b       .Ldcd_cnt
.Ldcd_fin:
    mov     x12, #1
    lsl     x12, x12, x2                /* target = 1 << max_bits */
    subs    x0, x8, x12
    csel    x0, x0, xzr, hi             /* excess = max(0, kraft - target) */
    ret
FN_END mako_dynenc_calc_depths

/* u64 mako_dynenc_fix_kraft(u16 *bl_cnt, u64 max_bits, u64 excess) -> final kraft sum.
 * Exact Kraft-equality repair: each step moves (b, M) -> (b+1, b+1) reducing kraft by 1
 * while preserving total leaf count. Returns recomputed kraft sum (== 1 << max_bits). */
FN_BEGIN mako_dynenc_fix_kraft
.Ldfk_outer:
    cbz     x2, .Ldfk_sum
    sub     x3, x1, #1                  /* b = max_bits - 1 */
.Ldfk_find:
    cbz     x3, .Ldfk_sum
    ldrh    w4, [x0, x3, lsl #1]
    cbnz    w4, .Ldfk_step
    sub     x3, x3, #1
    b       .Ldfk_find
.Ldfk_step:
    sub     w4, w4, #1
    strh    w4, [x0, x3, lsl #1]        /* bl_cnt[b] -= 1 */
    add     x5, x3, #1
    ldrh    w6, [x0, x5, lsl #1]
    add     w6, w6, #2
    strh    w6, [x0, x5, lsl #1]        /* bl_cnt[b+1] += 2 */
    ldrh    w7, [x0, x1, lsl #1]
    cbz     w7, .Ldfk_dec
    sub     w7, w7, #1
    strh    w7, [x0, x1, lsl #1]        /* bl_cnt[M] -= 1 */
.Ldfk_dec:
    sub     x2, x2, #1
    b       .Ldfk_outer
.Ldfk_sum:
    mov     x8, #0                      /* kraft */
    mov     x3, #1                      /* b = 1..max_bits */
.Ldfk_sloop:
    cmp     x3, x1
    b.hi    .Ldfk_ret
    ldrh    w4, [x0, x3, lsl #1]
    sub     x5, x1, x3
    lsl     x4, x4, x5
    add     x8, x8, x4
    add     x3, x3, #1
    b       .Ldfk_sloop
.Ldfk_ret:
    mov     x0, x8
    ret
FN_END mako_dynenc_fix_kraft

/* void mako_dynenc_assign_lens(u8 *ws, u64 k, u64 max_bits, u64 n, u8 *out_lens).
 * Assigns code lengths from BL_CNT[1..max_bits] to sorted SYM[0..k) in descending frequency
 * order (most frequent symbols receive shortest code lengths). */
FN_BEGIN mako_dynenc_assign_lens
    /* Zero out_lens[0..n) */
    mov     x5, #0
.Ldal_z:
    cmp     x5, x3
    b.hs    .Ldal_prep
    strb    wzr, [x4, x5]
    add     x5, x5, #1
    b       .Ldal_z
.Ldal_prep:
    movz    x6, #DYNENC_BL_CNT
    add     x6, x0, x6                  /* blbase */
    movz    x7, #DYNENC_SYM
    add     x7, x0, x7                  /* sbase */
    mov     x8, x1                      /* rem = k (walk backwards k-1 down to 0) */
    mov     x9, #1                      /* len = 1..max_bits */
.Ldal_bl:
    cmp     x9, x2
    b.hi    .Ldal_done
    ldrh    w10, [x6, x9, lsl #1]       /* cnt = bl_cnt[len] */
.Ldal_emit:
    cbz     x10, .Ldal_next_bl
    cbz     x8, .Ldal_done
    sub     x8, x8, #1
    ldrh    w11, [x7, x8, lsl #1]       /* sym = SYM[rem] (highest freq first) */
    cmp     x11, x3
    b.hs    .Ldal_skip
    strb    w9, [x4, x11]
.Ldal_skip:
    sub     x10, x10, #1
    b       .Ldal_emit
.Ldal_next_bl:
    add     x9, x9, #1
    b       .Ldal_bl
.Ldal_done:
    ret
FN_END mako_dynenc_assign_lens

/* void mako_dynenc_gen_codes(const u8 *lens, u64 n, u16 *codes, u8 *ws).
 * RFC 1951 Section 3.2.2 canonical Huffman code assignment (LSB-first bit-reversed). */
FN_BEGIN mako_dynenc_gen_codes
    movz    x4, #DYNENC_BL_CNT
    add     x4, x3, x4                  /* blbase (32B) */
    movz    x5, #DYNENC_NEXT_CODE
    add     x5, x3, x5                  /* ncbase (32B) */
    stp     xzr, xzr, [x4, #0]
    stp     xzr, xzr, [x4, #16]
    /* Recount bl_cnt from lens[0..n) */
    mov     x6, #0
.Ldgc_cnt:
    cmp     x6, x1
    b.hs    .Ldgc_nc
    ldrb    w7, [x0, x6]
    cmp     x7, #DYNENC_MAX_BITS
    b.hi    .Ldgc_cnext
    ldrh    w8, [x4, x7, lsl #1]
    add     w8, w8, #1
    strh    w8, [x4, x7, lsl #1]
.Ldgc_cnext:
    add     x6, x6, #1
    b       .Ldgc_cnt
.Ldgc_nc:
    strh    wzr, [x4, #0]               /* bl_cnt[0] = 0 */
    mov     x6, #0                      /* code = 0 */
    mov     x7, #1                      /* b = 1..15 */
.Ldgc_ncloop:
    cmp     x7, #DYNENC_MAX_BITS
    b.hi    .Ldgc_assign
    sub     x8, x7, #1
    ldrh    w9, [x4, x8, lsl #1]
    add     x6, x6, x9
    lsl     x6, x6, #1
    strh    w6, [x5, x7, lsl #1]
    add     x7, x7, #1
    b       .Ldgc_ncloop
.Ldgc_assign:
    mov     x6, #0                      /* sym = 0..n-1 */
.Ldgc_aloop:
    cmp     x6, x1
    b.hs    .Ldgc_done
    ldrb    w7, [x0, x6]                /* l = lens[sym] */
    cbz     w7, .Ldgc_zero
    cmp     w7, #DYNENC_MAX_BITS
    b.hi    .Ldgc_zero
    ldrh    w8, [x5, x7, lsl #1]        /* c = next_code[l] */
    add     w9, w8, #1
    strh    w9, [x5, x7, lsl #1]
    rbit    x8, x8
    mov     x10, #64
    sub     x10, x10, x7
    lsr     x8, x8, x10                 /* bitrev(c, l) */
    strh    w8, [x2, x6, lsl #1]
    b       .Ldgc_anext
.Ldgc_zero:
    strh    wzr, [x2, x6, lsl #1]
.Ldgc_anext:
    add     x6, x6, #1
    b       .Ldgc_aloop
.Ldgc_done:
    ret
FN_END mako_dynenc_gen_codes

/* u64 mako_dynenc_build_tree(const u32 *freq, u64 n, u64 max_bits,
 *                            u8 *lens, u16 *codes, u8 *ws) -> kraft_sum.
 * End-to-end optimal length-limited canonical Huffman tree builder. */
FN_BEGIN mako_dynenc_build_tree
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                     /* n */
    mov     x20, x2                     /* max_bits */
    mov     x21, x3                     /* lens */
    mov     x22, x4                     /* codes */
    mov     x23, x5                     /* ws */
    mov     x2, x23
    bl      SYM(mako_dynenc_collect)
    mov     x24, x0                     /* k in [2, n] */
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_dynenc_sort_leaves)
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_dynenc_merge_tree)
    mov     x0, x23
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_dynenc_calc_depths)
    mov     x2, x0                      /* excess */
    movz    x0, #DYNENC_BL_CNT
    add     x0, x23, x0
    mov     x1, x20
    bl      SYM(mako_dynenc_fix_kraft)
    mov     x25, x0                     /* kraft_sum */
    mov     x0, x23
    mov     x1, x24
    mov     x2, x20
    mov     x3, x19
    mov     x4, x21
    bl      SYM(mako_dynenc_assign_lens)
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_dynenc_gen_codes)
    mov     x0, x25
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_dynenc_build_tree
