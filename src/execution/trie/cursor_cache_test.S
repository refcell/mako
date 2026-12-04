/*
 * mako — Cursor Cache & Block-Bound Cursor Factory Tests (AArch64)
 *
 * Tests:
 *   1. mako_test_trie_cursor_cache_vectors:
 *      - Cross-block cache rejection & reset re-binding
 *      - Historical ProofWindow binding via mako_trie_cfac_bind_history
 *      - Shared cache hits/misses, lazy sync across hit->miss transitions,
 *        cached None seek_exact -> unpositioned next() parity, FIFO eviction,
 *        metrics flush, NULL passthrough, and HashedAccount/HashedStorage + is_empty
 *   2. mako_test_trie_cursor_cache_fuzz:
 *      - 12 PRNG worlds x 40 ops/cursor differential parity under tiny eviction-heavy
 *        caches comparing cached vs uncached TrieCursor, HashedAccCursor, HashedStorCursor.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

/* ============================================================================
 * BSS test arenas (16-byte aligned, zero dynamic allocation)
 * ============================================================================ */
.bss
.p2align 4
Lcc_thist_hdr:   .skip THIST_SIZE
Lcc_thist_ents:  .skip (THIST_ENT_SIZE * 32)
Lcc_bcache_hdr:  .skip BC_SIZE
Lcc_bcache_ents: .skip (BC_ENT_SIZE * 32)
Lcc_hbase_hdr:   .skip HSTATE_SIZE
Lcc_hbase_accs:  .skip (HACC_ENT_SIZE * 24)
Lcc_hbase_slots: .skip (HSTOR_ENT_SIZE * 48)
Lcc_hov_hdr:     .skip HSTATE_SIZE
Lcc_hov_accs:    .skip (HACC_ENT_SIZE * 24)
Lcc_hov_slots:   .skip (HSTOR_ENT_SIZE * 48)
Lcc_cache:       .skip CC_SIZE
Lcc_t_ents:      .skip (CC_TENT_SIZE * 8)
Lcc_a_ents:      .skip (CC_AENT_SIZE * 8)
Lcc_s_ents:      .skip (CC_SENT_SIZE * 8)
Lcc_e_ents:      .skip (CC_EENT_SIZE * 4)
Lcc_fac:         .skip CFAC_SIZE
Lcc_fac_null:    .skip CFAC_SIZE
Lcc_ctcur1:      .skip CTCUR_SIZE
Lcc_ctcur2:      .skip CTCUR_SIZE
Lcc_rtcur:       .skip TCUR_SIZE
Lcc_chacur1:     .skip CHACUR_SIZE
Lcc_chacur2:     .skip CHACUR_SIZE
Lcc_rhacur:      .skip HACUR_SIZE
Lcc_chscur1:     .skip CHSCUR_SIZE
Lcc_chscur2:     .skip CHSCUR_SIZE
Lcc_rhscur:      .skip HSCUR_SIZE
Lcc_ent_a:       .skip BC_ENT_SIZE
Lcc_ent_b:       .skip BC_ENT_SIZE
Lcc_hacc_a:      .skip HACC_ENT_SIZE
Lcc_hacc_b:      .skip HACC_ENT_SIZE
Lcc_hstor_a:     .skip HSTOR_ENT_SIZE
Lcc_hstor_b:     .skip HSTOR_ENT_SIZE
Lcc_tmp_node:    .skip BNODE_SIZE
Lcc_prng:        .skip 32
Lcc_addrs:       .skip (32 * 4)
Lcc_keys:        .skip (32 * 8)
Lcc_path_buf:    .skip 64
Lcc_val_buf:     .skip 32

.text

/* Helper: memeq(a, b, len) -> 1 if equal else 0 */
FN_LOCAL Lcc_memeq
    mov     x9, #0
1:  cmp     x9, x2
    b.hs    2f
    ldrb    w10, [x0, x9]
    ldrb    w11, [x1, x9]
    cmp     w10, w11
    b.ne    3f
    add     x9, x9, #1
    b       1b
2:  mov     x0, #1
    ret
3:  mov     x0, #0
    ret

/* Helper: fill32(dst, tag_byte) -> dst[0..30]=0, dst[31]=tag_byte (canonical big-endian) */
FN_LOCAL Lcc_fill32
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    strb    w1, [x0, #31]
    ret

/* Helper: make_bnode(dst, seed_u16) */
FN_LOCAL Lcc_make_bnode
    mov     x9, #0
1:  cmp     x9, #BNODE_SIZE
    b.hs    2f
    add     x10, x0, x9
    stp     xzr, xzr, [x10]
    add     x9, x9, #16
    b       1b
2:  mov     w10, #1
    strh    w10, [x0, #BNODE_STATE_MASK]
    strh    w10, [x0, #BNODE_HASH_MASK]
    mov     w11, #1
    strb    w11, [x0, #BNODE_HAS_ROOT]
    strb    w11, [x0, #BNODE_HASH_COUNT]
    strb    w1, [x0, #BNODE_ROOT_HASH]
    strb    w1, [x0, #BNODE_HASHES]
    ret

/* Helper: compare two MakoBranchCacheEntry structs (plen, flags, addr, path, node) -> 1|0 */
FN_LOCAL Lcc_bcent_eq
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x19, #BC_ENT_PLEN]
    ldr     x9, [x20, #BC_ENT_PLEN]
    cmp     x21, x9
    b.ne    1f
    ldr     x10, [x19, #BC_ENT_FLAGS]
    ldr     x11, [x20, #BC_ENT_FLAGS]
    cmp     x10, x11
    b.ne    1f
    add     x0, x19, #BC_ENT_ADDR
    add     x1, x20, #BC_ENT_ADDR
    mov     x2, #32
    bl      Lcc_memeq
    cbz     x0, 1f
    cbz     x21, 2f
    add     x0, x19, #BC_ENT_PATH
    add     x1, x20, #BC_ENT_PATH
    mov     x2, x21
    bl      Lcc_memeq
    cbz     x0, 1f
2:  add     x0, x19, #BC_ENT_NODE
    add     x1, x20, #BC_ENT_NODE
    mov     x2, #BNODE_SIZE
    bl      Lcc_memeq
    b       3f
1:  mov     x0, #0
3:  ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: compare two MakoHashedAccEntry structs (key, nonce, flags, balance, code_hash) -> 1|0 */
FN_LOCAL Lcc_hacc_eq
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, #32
    bl      Lcc_memeq
    cbz     x0, 1f
    ldr     x9, [x19, #HACC_ENT_NONCE]
    ldr     x10, [x20, #HACC_ENT_NONCE]
    cmp     x9, x10
    b.ne    1f
    add     x0, x19, #HACC_ENT_BALANCE
    add     x1, x20, #HACC_ENT_BALANCE
    mov     x2, #32
    bl      Lcc_memeq
    cbz     x0, 1f
    add     x0, x19, #HACC_ENT_CHASH
    add     x1, x20, #HACC_ENT_CHASH
    mov     x2, #32
    bl      Lcc_memeq
    b       2f
1:  mov     x0, #0
2:  ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: compare two MakoHashedStorEntry structs (addr, slot, val) -> 1|0 */
FN_LOCAL Lcc_hstor_eq
    mov     x2, #96
    b       Lcc_memeq

/* Helper: setup shared cache bound to x0=block, x1=t_cap, x2=a_cap, x3=s_cap, x4=e_cap */
FN_LOCAL Lcc_setup_cache
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x0
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    mov     x1, x23
    bl      SYM(mako_trie_ccache_init)
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    ADR_PAGE(x1, Lcc_t_ents)
    ADD_PAGEOFF(x1, Lcc_t_ents)
    mov     x2, x19
    bl      SYM(mako_trie_ccache_bind_trie_buf)
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    ADR_PAGE(x1, Lcc_a_ents)
    ADD_PAGEOFF(x1, Lcc_a_ents)
    mov     x2, x20
    bl      SYM(mako_trie_ccache_bind_acc_buf)
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    ADR_PAGE(x1, Lcc_s_ents)
    ADD_PAGEOFF(x1, Lcc_s_ents)
    mov     x2, x21
    bl      SYM(mako_trie_ccache_bind_stor_buf)
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    ADR_PAGE(x1, Lcc_e_ents)
    ADD_PAGEOFF(x1, Lcc_e_ents)
    mov     x2, x22
    bl      SYM(mako_trie_ccache_bind_empty_buf)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* ============================================================================
 * Test 1: Deterministic vectors for MakoCursorCache + MakoCursorFactory
 * ============================================================================ */
FN_BEGIN mako_test_trie_cursor_cache_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Build MakoTrieHistory over blocks 10..12 with 3 account trie nodes + 2 storage nodes */
    ADR_PAGE(x19, Lcc_thist_hdr)
    ADD_PAGEOFF(x19, Lcc_thist_hdr)
    ADR_PAGE(x1, Lcc_thist_ents)
    ADD_PAGEOFF(x1, Lcc_thist_ents)
    mov     x0, x19
    mov     x2, #32
    bl      SYM(mako_trie_hist_init)

    ADR_PAGE(x20, Lcc_bcache_hdr)
    ADD_PAGEOFF(x20, Lcc_bcache_hdr)
    ADR_PAGE(x1, Lcc_bcache_ents)
    ADD_PAGEOFF(x1, Lcc_bcache_ents)
    mov     x0, x20
    mov     x2, #32
    bl      SYM(mako_trie_bcache_init)

    ADR_PAGE(x21, Lcc_addrs)
    ADD_PAGEOFF(x21, Lcc_addrs)
    mov     x0, x21
    mov     w1, #0x11
    bl      Lcc_fill32
    add     x0, x21, #32
    mov     w1, #0x22
    bl      Lcc_fill32
    add     x0, x21, #64
    mov     w1, #0x33
    bl      Lcc_fill32

    ADR_PAGE(x22, Lcc_path_buf)
    ADD_PAGEOFF(x22, Lcc_path_buf)
    ADR_PAGE(x23, Lcc_tmp_node)
    ADD_PAGEOFF(x23, Lcc_tmp_node)

    /* Block 10: account paths [1], [3], [5] and storage(0x11) paths [2], [7] */
    mov     w9, #1
    strb    w9, [x22, #0]
    mov     x0, x23
    mov     w1, #0x10
    bl      Lcc_make_bnode
    mov     x0, x19
    mov     x1, #10
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    mov     x6, x23
    bl      SYM(mako_trie_hist_append)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    mov     w9, #3
    strb    w9, [x22, #0]
    mov     x0, x23
    mov     w1, #0x30
    bl      Lcc_make_bnode
    mov     x0, x19
    mov     x1, #10
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    mov     x6, x23
    bl      SYM(mako_trie_hist_append)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    mov     w9, #5
    strb    w9, [x22, #0]
    mov     x0, x23
    mov     w1, #0x50
    bl      Lcc_make_bnode
    mov     x0, x19
    mov     x1, #10
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    mov     x6, x23
    bl      SYM(mako_trie_hist_append)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    mov     w9, #2
    strb    w9, [x22, #0]
    mov     x0, x23
    mov     w1, #0x21
    bl      Lcc_make_bnode
    mov     x0, x19
    mov     x1, #10
    mov     x2, #1
    mov     x3, x21
    mov     x4, x22
    mov     x5, #1
    mov     x6, x23
    bl      SYM(mako_trie_hist_append)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    /* Block 11: update account path [3] -> seed 0x31; block 12: delete account path [5] */
    mov     w9, #3
    strb    w9, [x22, #0]
    mov     x0, x23
    mov     w1, #0x31
    bl      Lcc_make_bnode
    mov     x0, x19
    mov     x1, #11
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    mov     x6, x23
    bl      SYM(mako_trie_hist_append)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    mov     w9, #5
    strb    w9, [x22, #0]
    mov     x0, x19
    mov     x1, #12
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    mov     x6, xzr
    bl      SYM(mako_trie_hist_append)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    /* 2. Init cache bound to block 10 -> bind_history for block 11 MUST reject cross-block */
    mov     x0, #10
    mov     x1, #8
    mov     x2, #8
    mov     x3, #8
    mov     x4, #4
    bl      Lcc_setup_cache

    ADR_PAGE(x24, Lcc_fac)
    ADD_PAGEOFF(x24, Lcc_fac)
    mov     x0, x24
    mov     x1, x19
    mov     x2, #11
    mov     x3, x20
    mov     x4, xzr
    mov     x5, xzr
    ADR_PAGE(x6, Lcc_cache)
    ADD_PAGEOFF(x6, Lcc_cache)
    bl      SYM(mako_trie_cfac_bind_history)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lv_fail

    /* Out-of-window block 9 MUST fail with MAKO_ERR_BOUNDS */
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    mov     x1, #9
    bl      SYM(mako_trie_ccache_reset)
    mov     x0, x24
    mov     x1, x19
    mov     x2, #9
    mov     x3, x20
    mov     x4, xzr
    mov     x5, xzr
    ADR_PAGE(x6, Lcc_cache)
    ADD_PAGEOFF(x6, Lcc_cache)
    bl      SYM(mako_trie_cfac_bind_history)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lv_fail

    /* 3. Prepare hbase + hoverlay and bind factory to block 11 */
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    ADR_PAGE(x1, Lcc_hbase_accs)
    ADD_PAGEOFF(x1, Lcc_hbase_accs)
    mov     x2, #24
    ADR_PAGE(x3, Lcc_hbase_slots)
    ADD_PAGEOFF(x3, Lcc_hbase_slots)
    mov     x4, #48
    bl      SYM(mako_trie_hstate_init)

    ADR_PAGE(x0, Lcc_hov_hdr)
    ADD_PAGEOFF(x0, Lcc_hov_hdr)
    ADR_PAGE(x1, Lcc_hov_accs)
    ADD_PAGEOFF(x1, Lcc_hov_accs)
    mov     x2, #24
    ADR_PAGE(x3, Lcc_hov_slots)
    ADD_PAGEOFF(x3, Lcc_hov_slots)
    mov     x4, #48
    bl      SYM(mako_trie_hstate_init)

    /* Base: addr 0x11 (nonce 7) with slot 0x05=0xaa; addr 0x22 (nonce 8) with slot 0x09=0xbb */
    ADR_PAGE(x10, Lcc_val_buf)
    ADD_PAGEOFF(x10, Lcc_val_buf)
    mov     x0, x10
    mov     w1, #0xaa
    bl      Lcc_fill32
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    mov     x1, x21                          /* addr 0x11 */
    mov     x2, #7                           /* nonce */
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, x3                           /* code_hash */
    mov     x5, #0                           /* flags */
    bl      SYM(mako_trie_hstate_put_account)
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    add     x1, x21, #32                     /* addr 0x22 */
    mov     x2, #8
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, x3
    mov     x5, #0
    bl      SYM(mako_trie_hstate_put_account)

    ADR_PAGE(x0, Lcc_keys)
    ADD_PAGEOFF(x0, Lcc_keys)
    mov     w1, #0x05
    bl      Lcc_fill32
    ADR_PAGE(x0, Lcc_keys)
    ADD_PAGEOFF(x0, Lcc_keys)
    add     x0, x0, #32
    mov     w1, #0x09
    bl      Lcc_fill32
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    mov     x1, x21                          /* addr 0x11 */
    ADR_PAGE(x2, Lcc_keys)
    ADD_PAGEOFF(x2, Lcc_keys)
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    add     x1, x21, #32                     /* addr 0x22 */
    ADR_PAGE(x2, Lcc_keys)
    ADD_PAGEOFF(x2, Lcc_keys)
    add     x2, x2, #32                      /* slot 0x09 */
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)

    /* Overlay: wipe addr 0x22 storage (becomes empty!), add addr 0x33 (nonce 9, no storage) */
    ADR_PAGE(x0, Lcc_hov_hdr)
    ADD_PAGEOFF(x0, Lcc_hov_hdr)
    add     x1, x21, #32                     /* addr 0x22 */
    mov     x2, #88
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, x3
    mov     x5, #HACC_ENT_F_WIPED
    bl      SYM(mako_trie_hstate_put_account)
    ADR_PAGE(x0, Lcc_hov_hdr)
    ADD_PAGEOFF(x0, Lcc_hov_hdr)
    add     x1, x21, #64                     /* addr 0x33 */
    mov     x2, #9
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, x3
    mov     x5, #0
    bl      SYM(mako_trie_hstate_put_account)

    /* Reset cache to block 11 and bind history + hashed states */
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    mov     x1, #11
    bl      SYM(mako_trie_ccache_reset)
    mov     x0, x24
    mov     x1, x19
    mov     x2, #11
    mov     x3, x20
    ADR_PAGE(x4, Lcc_hbase_hdr)
    ADD_PAGEOFF(x4, Lcc_hbase_hdr)
    ADR_PAGE(x5, Lcc_hov_hdr)
    ADD_PAGEOFF(x5, Lcc_hov_hdr)
    ADR_PAGE(x6, Lcc_cache)
    ADD_PAGEOFF(x6, Lcc_cache)
    bl      SYM(mako_trie_cfac_bind_history)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    /* 4. Open 2 cached account trie cursors sharing Lcc_cache */
    mov     x0, x24
    ADR_PAGE(x1, Lcc_ctcur1)
    ADD_PAGEOFF(x1, Lcc_ctcur1)
    bl      SYM(mako_trie_cfac_account_trie_cursor)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    /* cur1: seek([1]) -> [1] (miss), next -> [3] (0x31, miss), next -> [5] (miss) */
    mov     w9, #1
    strb    w9, [x22, #0]
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    mov     x1, x22
    mov     x2, #1
    ADR_PAGE(x3, Lcc_ent_a)
    ADD_PAGEOFF(x3, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_seek)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x9, Lcc_ent_a)
    ADD_PAGEOFF(x9, Lcc_ent_a)
    ldrb    w10, [x9, #BC_ENT_PATH]
    cmp     w10, #1
    b.ne    .Lv_fail

    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    ADR_PAGE(x1, Lcc_ent_a)
    ADD_PAGEOFF(x1, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_next)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x9, Lcc_ent_a)
    ADD_PAGEOFF(x9, Lcc_ent_a)
    ldrb    w10, [x9, #BC_ENT_PATH]
    cmp     w10, #3
    b.ne    .Lv_fail
    /* Must see block-11 value 0x31, not block-10 0x30 */
    ldrb    w11, [x9, #(BC_ENT_NODE + BNODE_ROOT_HASH)]
    cmp     w11, #0x31
    b.ne    .Lv_fail

    /* cur2: seek([1]) -> HIT, next -> HIT ([3]), next -> MISS (triggers lazy sync -> [5]!) */
    mov     x0, x24
    ADR_PAGE(x1, Lcc_ctcur2)
    ADD_PAGEOFF(x1, Lcc_ctcur2)
    bl      SYM(mako_trie_cfac_account_trie_cursor)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail

    ADR_PAGE(x0, Lcc_ctcur2)
    ADD_PAGEOFF(x0, Lcc_ctcur2)
    mov     x1, x22
    mov     x2, #1
    ADR_PAGE(x3, Lcc_ent_b)
    ADD_PAGEOFF(x3, Lcc_ent_b)
    bl      SYM(mako_trie_ccur_trie_seek)
    cmp     x0, #1
    b.ne    .Lv_fail

    ADR_PAGE(x0, Lcc_ctcur2)
    ADD_PAGEOFF(x0, Lcc_ctcur2)
    ADR_PAGE(x1, Lcc_ent_b)
    ADD_PAGEOFF(x1, Lcc_ent_b)
    bl      SYM(mako_trie_ccur_trie_next)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x0, Lcc_ent_a)
    ADD_PAGEOFF(x0, Lcc_ent_a)
    ADR_PAGE(x1, Lcc_ent_b)
    ADD_PAGEOFF(x1, Lcc_ent_b)
    bl      Lcc_bcent_eq
    cmp     x0, #1
    b.ne    .Lv_fail

    /* Now next() on cur2 is a MISS after 2 lazy HITs: must sync inner to [3] and yield [5] */
    ADR_PAGE(x0, Lcc_ctcur2)
    ADD_PAGEOFF(x0, Lcc_ctcur2)
    ADR_PAGE(x1, Lcc_ent_b)
    ADD_PAGEOFF(x1, Lcc_ent_b)
    bl      SYM(mako_trie_ccur_trie_next)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x9, Lcc_ent_b)
    ADD_PAGEOFF(x9, Lcc_ent_b)
    ldrb    w10, [x9, #BC_ENT_PATH]
    cmp     w10, #5
    b.ne    .Lv_fail
    /* Verify cur2 saw 2 hits and 1 miss */
    ADR_PAGE(x9, Lcc_ctcur2)
    ADD_PAGEOFF(x9, Lcc_ctcur2)
    ldp     x10, x11, [x9, #CTCUR_HITS]
    cmp     x10, #2
    b.ne    .Lv_fail
    cmp     x11, #1
    b.ne    .Lv_fail

    /* 5. Cached None seek_exact([2]) -> unpositioned next() must yield [3] via sync()! */
    mov     w9, #2
    strb    w9, [x22, #0]
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    mov     x1, x22
    mov     x2, #1
    ADR_PAGE(x3, Lcc_ent_a)
    ADD_PAGEOFF(x3, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_seek_exact)
    cbnz    x0, .Lv_fail
    /* Second seek_exact([2]) on cur2 hits cached None, then next() syncs & yields [3] */
    ADR_PAGE(x0, Lcc_ctcur2)
    ADD_PAGEOFF(x0, Lcc_ctcur2)
    mov     x1, x22
    mov     x2, #1
    ADR_PAGE(x3, Lcc_ent_b)
    ADD_PAGEOFF(x3, Lcc_ent_b)
    bl      SYM(mako_trie_ccur_trie_seek_exact)
    cbnz    x0, .Lv_fail
    ADR_PAGE(x0, Lcc_ctcur2)
    ADD_PAGEOFF(x0, Lcc_ctcur2)
    ADR_PAGE(x1, Lcc_ent_b)
    ADD_PAGEOFF(x1, Lcc_ent_b)
    bl      SYM(mako_trie_ccur_trie_next)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x9, Lcc_ent_b)
    ADD_PAGEOFF(x9, Lcc_ent_b)
    ldrb    w10, [x9, #BC_ENT_PATH]
    cmp     w10, #3
    b.ne    .Lv_fail

    /* Flush cur1 & cur2 -> verify shared cache hits==3, misses==4, flushes==2 */
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    bl      SYM(mako_trie_ccur_trie_flush)
    ADR_PAGE(x0, Lcc_ctcur2)
    ADD_PAGEOFF(x0, Lcc_ctcur2)
    bl      SYM(mako_trie_ccur_trie_flush)
    ADR_PAGE(x9, Lcc_cache)
    ADD_PAGEOFF(x9, Lcc_cache)
    ldp     x10, x11, [x9, #CC_HITS]
    ldr     x12, [x9, #CC_FLUSHES]
    cmp     x10, #3
    b.ne    .Lv_fail
    cmp     x11, #4
    b.ne    .Lv_fail
    cmp     x12, #2
    b.ne    .Lv_fail

    /* 6. Cached HashedAccount + HashedStorage + is_empty memoization */
    mov     x0, x24
    ADR_PAGE(x1, Lcc_chacur1)
    ADD_PAGEOFF(x1, Lcc_chacur1)
    bl      SYM(mako_trie_cfac_hashed_account_cursor)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail
    ADR_PAGE(x0, Lcc_chacur1)
    ADD_PAGEOFF(x0, Lcc_chacur1)
    mov     x1, x21                          /* seek addr 0x11 */
    ADR_PAGE(x2, Lcc_hacc_a)
    ADD_PAGEOFF(x2, Lcc_hacc_a)
    bl      SYM(mako_trie_ccur_hacc_seek)
    cmp     x0, #1
    b.ne    .Lv_fail
    /* next() -> addr 0x22 with overlay nonce 88! */
    ADR_PAGE(x0, Lcc_chacur1)
    ADD_PAGEOFF(x0, Lcc_chacur1)
    ADR_PAGE(x1, Lcc_hacc_a)
    ADD_PAGEOFF(x1, Lcc_hacc_a)
    bl      SYM(mako_trie_ccur_hacc_next)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x9, Lcc_hacc_a)
    ADD_PAGEOFF(x9, Lcc_hacc_a)
    ldr     x10, [x9, #HACC_ENT_NONCE]
    cmp     x10, #88
    b.ne    .Lv_fail

    /* Storage is_empty: addr 0x11 -> 0; addr 0x22 (wiped) -> 1; 2nd call hits cache */
    mov     x0, x24
    mov     x1, x21
    ADR_PAGE(x2, Lcc_chscur1)
    ADD_PAGEOFF(x2, Lcc_chscur1)
    bl      SYM(mako_trie_cfac_hashed_storage_cursor)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_is_empty)
    cbnz    x0, .Lv_fail
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_is_empty)
    cbnz    x0, .Lv_fail
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    add     x1, x21, #32                     /* addr 0x22 (wiped) */
    bl      SYM(mako_trie_ccur_hstor_set_addr)
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_is_empty)
    cmp     x0, #1
    b.ne    .Lv_fail
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_is_empty)
    cmp     x0, #1
    b.ne    .Lv_fail
    /* Must have 2 misses + 2 hits on Lcc_chscur1 */
    ADR_PAGE(x9, Lcc_chscur1)
    ADD_PAGEOFF(x9, Lcc_chscur1)
    ldp     x10, x11, [x9, #CHSCUR_HITS]
    cmp     x10, #2
    b.ne    .Lv_fail
    cmp     x11, #2
    b.ne    .Lv_fail

    /* 7. FIFO eviction test with tiny t_cap=2: 5 distinct puts -> t_len=2, evictions=3 */
    mov     x0, #11
    mov     x1, #2
    mov     x2, #2
    mov     x3, #2
    mov     x4, #2
    bl      Lcc_setup_cache
    mov     x23, #0
.Lv_evict_loop:
    cmp     x23, #5
    b.hs    .Lv_evict_chk
    strb    w23, [x22, #0]
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    mov     x1, #CC_OP_SEEK
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    mov     x6, xzr
    bl      SYM(mako_trie_ccache_trie_put)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail
    add     x23, x23, #1
    b       .Lv_evict_loop
.Lv_evict_chk:
    ADR_PAGE(x9, Lcc_cache)
    ADD_PAGEOFF(x9, Lcc_cache)
    ldr     x10, [x9, #CC_T_LEN]
    ldr     x11, [x9, #CC_EVICTIONS]
    cmp     x10, #2
    b.ne    .Lv_fail
    cmp     x11, #3
    b.ne    .Lv_fail
    /* Key [0] evicted -> miss (-1); keys [3],[4] still resident -> hit (>= 0) */
    mov     w12, #0
    strb    w12, [x22, #0]
    mov     x0, x9
    mov     x1, #CC_OP_SEEK
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    bl      SYM(mako_trie_ccache_trie_find)
    cmp     x0, #0
    b.ge    .Lv_fail
    mov     w12, #4
    strb    w12, [x22, #0]
    ADR_PAGE(x0, Lcc_cache)
    ADD_PAGEOFF(x0, Lcc_cache)
    mov     x1, #CC_OP_SEEK
    mov     x2, #0
    mov     x3, xzr
    mov     x4, x22
    mov     x5, #1
    bl      SYM(mako_trie_ccache_trie_find)
    cmp     x0, #0
    b.lt    .Lv_fail

    /* 8. NULL cache passthrough factory test */
    ADR_PAGE(x0, Lcc_fac_null)
    ADD_PAGEOFF(x0, Lcc_fac_null)
    mov     x1, #11
    mov     x2, x20
    ADR_PAGE(x3, Lcc_hbase_hdr)
    ADD_PAGEOFF(x3, Lcc_hbase_hdr)
    ADR_PAGE(x4, Lcc_hov_hdr)
    ADD_PAGEOFF(x4, Lcc_hov_hdr)
    mov     x5, xzr                          /* NULL cache */
    bl      SYM(mako_trie_cfac_init)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail
    ADR_PAGE(x0, Lcc_fac_null)
    ADD_PAGEOFF(x0, Lcc_fac_null)
    ADR_PAGE(x1, Lcc_ctcur1)
    ADD_PAGEOFF(x1, Lcc_ctcur1)
    bl      SYM(mako_trie_cfac_account_trie_cursor)
    cmp     x0, #MAKO_OK
    b.ne    .Lv_fail
    mov     w9, #1
    strb    w9, [x22, #0]
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    mov     x1, x22
    mov     x2, #1
    ADR_PAGE(x3, Lcc_ent_a)
    ADD_PAGEOFF(x3, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_seek)
    cmp     x0, #1
    b.ne    .Lv_fail

    mov     x0, #0
    b       .Lv_ret
.Lv_fail:
    mov     x0, #1
.Lv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_trie_cursor_cache_vectors

/* ============================================================================
 * Test 2: Seeded Differential Fuzz — Cached vs Uncached Cursors Under Eviction
 * 12 worlds x 40 random ops per cursor (Trie, HashedAcc, HashedStor) with small
 * ring caches (t_cap=4, a_cap=4, s_cap=4, e_cap=2) stressing lazy sync & FIFO.
 * ============================================================================ */
FN_BEGIN mako_test_trie_cursor_cache_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    ADR_PAGE(x19, Lcc_prng)
    ADD_PAGEOFF(x19, Lcc_prng)
    mov     x0, x19
    movz    x1, #0xcafe
    movk    x1, #0x64cc, lsl #16
    bl      SYM(mako_prng_seed)

    /* Prepare 4 canonical addresses & 8 canonical keys */
    ADR_PAGE(x20, Lcc_addrs)
    ADD_PAGEOFF(x20, Lcc_addrs)
    mov     x21, #0
.Lf_init_addrs:
    cmp     x21, #4
    b.hs    .Lf_init_keys
    add     x0, x20, x21, lsl #5
    add     w1, w21, #0x10
    bl      Lcc_fill32
    add     x21, x21, #1
    b       .Lf_init_addrs
.Lf_init_keys:
    ADR_PAGE(x22, Lcc_keys)
    ADD_PAGEOFF(x22, Lcc_keys)
    mov     x21, #0
.Lf_init_keys_lp:
    cmp     x21, #8
    b.hs    .Lf_world_start
    add     x0, x22, x21, lsl #5
    lsl     w1, w21, #2
    add     w1, w1, #1
    bl      Lcc_fill32
    add     x21, x21, #1
    b       .Lf_init_keys_lp

.Lf_world_start:
    mov     x23, #0                          /* world = 0..11 */
.Lf_world_loop:
    cmp     x23, #12
    b.hs    .Lf_pass

    /* Reset BranchCache, hbase, hoverlay, and tiny eviction-heavy cache */
    ADR_PAGE(x0, Lcc_bcache_hdr)
    ADD_PAGEOFF(x0, Lcc_bcache_hdr)
    ADR_PAGE(x1, Lcc_bcache_ents)
    ADD_PAGEOFF(x1, Lcc_bcache_ents)
    mov     x2, #32
    bl      SYM(mako_trie_bcache_init)

    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    ADR_PAGE(x1, Lcc_hbase_accs)
    ADD_PAGEOFF(x1, Lcc_hbase_accs)
    mov     x2, #24
    ADR_PAGE(x3, Lcc_hbase_slots)
    ADD_PAGEOFF(x3, Lcc_hbase_slots)
    mov     x4, #48
    bl      SYM(mako_trie_hstate_init)

    ADR_PAGE(x0, Lcc_hov_hdr)
    ADD_PAGEOFF(x0, Lcc_hov_hdr)
    ADR_PAGE(x1, Lcc_hov_accs)
    ADD_PAGEOFF(x1, Lcc_hov_accs)
    mov     x2, #24
    ADR_PAGE(x3, Lcc_hov_slots)
    ADD_PAGEOFF(x3, Lcc_hov_slots)
    mov     x4, #48
    bl      SYM(mako_trie_hstate_init)

    /* Populate 16 random branch nodes (account & storage) */
    mov     x24, #0
.Lf_pop_bc:
    cmp     x24, #16
    b.hs    .Lf_pop_hs
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x25, x0
    and     x26, x25, #1                     /* is_stor */
    lsr     x11, x25, #3
    and     x11, x11, #7                     /* nibble 0..7 */
    ADR_PAGE(x13, Lcc_path_buf)
    ADD_PAGEOFF(x13, Lcc_path_buf)
    strb    w11, [x13, #0]
    lsr     x14, x25, #8
    and     x14, x14, #7
    strb    w14, [x13, #1]
    ADR_PAGE(x0, Lcc_tmp_node)
    ADD_PAGEOFF(x0, Lcc_tmp_node)
    lsr     x1, x25, #16
    and     w1, w1, #0xff
    bl      Lcc_make_bnode
    lsr     x9, x25, #1
    and     x9, x9, #3                       /* addr_idx 0..3 */
    add     x10, x20, x9, lsl #5
    lsr     x12, x25, #6
    and     x12, x12, #1
    add     x12, x12, #1                     /* plen 1..2 */
    ADR_PAGE(x0, Lcc_bcache_hdr)
    ADD_PAGEOFF(x0, Lcc_bcache_hdr)
    mov     x1, x26
    cmp     x26, #0
    csel    x2, x10, xzr, ne
    ADR_PAGE(x3, Lcc_path_buf)
    ADD_PAGEOFF(x3, Lcc_path_buf)
    mov     x4, x12
    ADR_PAGE(x5, Lcc_tmp_node)
    ADD_PAGEOFF(x5, Lcc_tmp_node)
    bl      SYM(mako_trie_bcache_upsert)
    add     x24, x24, #1
    b       .Lf_pop_bc

    /* Populate random accounts & storage slots into hbase & hoverlay */
.Lf_pop_hs:
    mov     x24, #0
.Lf_pop_acc:
    cmp     x24, #12
    b.hs    .Lf_pop_slot
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_val_buf)
    ADD_PAGEOFF(x0, Lcc_val_buf)
    lsr     x1, x25, #8
    and     w1, w1, #0xff
    bl      Lcc_fill32
    and     x9, x25, #7                      /* key_idx 0..7 */
    lsr     x10, x25, #3
    and     x10, x10, #1                     /* 0=base, 1=overlay */
    lsr     x11, x25, #4
    and     x11, x11, #3                     /* flags selector */
    mov     x12, #0
    cmp     x11, #3
    mov     x13, #HACC_ENT_F_DELETED
    csel    x12, x13, x12, eq
    cmp     x11, #2
    mov     x13, #HACC_ENT_F_WIPED
    csel    x12, x13, x12, eq
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    ADR_PAGE(x14, Lcc_hov_hdr)
    ADD_PAGEOFF(x14, Lcc_hov_hdr)
    cmp     x10, #0
    csel    x0, x14, x0, ne
    add     x1, x22, x9, lsl #5              /* key */
    lsr     x2, x25, #16
    and     x2, x2, #0xfff                   /* nonce */
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, x3
    mov     x5, x12
    bl      SYM(mako_trie_hstate_put_account)
    add     x24, x24, #1
    b       .Lf_pop_acc

.Lf_pop_slot:
    mov     x24, #0
.Lf_pop_slot_lp:
    cmp     x24, #20
    b.hs    .Lf_bind_world
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_val_buf)
    ADD_PAGEOFF(x0, Lcc_val_buf)
    lsr     x1, x25, #8
    and     w1, w1, #0x7f
    add     w1, w1, #1                       /* non-zero unless deleted */
    bl      Lcc_fill32
    and     x9, x25, #3                      /* addr_idx 0..3 */
    lsr     x10, x25, #2
    and     x10, x10, #7                     /* slot_idx 0..7 */
    lsr     x11, x25, #5
    and     x11, x11, #1                     /* 0=base, 1=ov */
    lsr     x12, x25, #6
    and     x12, x12, #3
    cmp     x12, #3
    cset    x26, eq                          /* deleted (25% chance) */
    ADR_PAGE(x0, Lcc_hbase_hdr)
    ADD_PAGEOFF(x0, Lcc_hbase_hdr)
    ADR_PAGE(x14, Lcc_hov_hdr)
    ADD_PAGEOFF(x14, Lcc_hov_hdr)
    cmp     x11, #0
    csel    x0, x14, x0, ne
    add     x1, x20, x9, lsl #5              /* addr */
    add     x2, x22, x10, lsl #5             /* slot */
    ADR_PAGE(x3, Lcc_val_buf)
    ADD_PAGEOFF(x3, Lcc_val_buf)
    mov     x4, x26
    bl      SYM(mako_trie_hstate_put_slot)
    add     x24, x24, #1
    b       .Lf_pop_slot_lp

.Lf_bind_world:
    mov     x0, x23
    mov     x1, #4                           /* tiny t_cap=4 */
    mov     x2, #4                           /* tiny a_cap=4 */
    mov     x3, #4                           /* tiny s_cap=4 */
    mov     x4, #2                           /* tiny e_cap=2 */
    bl      Lcc_setup_cache

    ADR_PAGE(x0, Lcc_fac)
    ADD_PAGEOFF(x0, Lcc_fac)
    mov     x1, x23
    ADR_PAGE(x2, Lcc_bcache_hdr)
    ADD_PAGEOFF(x2, Lcc_bcache_hdr)
    ADR_PAGE(x3, Lcc_hbase_hdr)
    ADD_PAGEOFF(x3, Lcc_hbase_hdr)
    ADR_PAGE(x4, Lcc_hov_hdr)
    ADD_PAGEOFF(x4, Lcc_hov_hdr)
    ADR_PAGE(x5, Lcc_cache)
    ADD_PAGEOFF(x5, Lcc_cache)
    bl      SYM(mako_trie_cfac_init)
    cmp     x0, #MAKO_OK
    b.ne    .Lf_fail

    /* --- 1. Differential TrieCursor fuzz (40 ops, account + storage) --- */
    ADR_PAGE(x0, Lcc_fac)
    ADD_PAGEOFF(x0, Lcc_fac)
    ADR_PAGE(x1, Lcc_ctcur1)
    ADD_PAGEOFF(x1, Lcc_ctcur1)
    bl      SYM(mako_trie_cfac_account_trie_cursor)
    ADR_PAGE(x0, Lcc_rtcur)
    ADD_PAGEOFF(x0, Lcc_rtcur)
    ADR_PAGE(x1, Lcc_bcache_hdr)
    ADD_PAGEOFF(x1, Lcc_bcache_hdr)
    mov     x2, #0
    mov     x3, xzr
    bl      SYM(mako_trie_cursor_init)

    mov     x24, #0
.Lf_trie_ops:
    cmp     x24, #40
    b.hs    .Lf_hacc_fuzz
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x25, x0
    and     x26, x25, #7                     /* op selector 0..7 */
    lsr     x9, x25, #3
    and     x9, x9, #7
    ADR_PAGE(x13, Lcc_path_buf)
    ADD_PAGEOFF(x13, Lcc_path_buf)
    strb    w9, [x13, #0]
    lsr     x10, x25, #6
    and     x10, x10, #7
    strb    w10, [x13, #1]
    lsr     x11, x25, #9
    and     x11, x11, #1
    add     x11, x11, #1                     /* plen 1..2 */

    cmp     x26, #3
    b.lo    .Lf_t_next                       /* 0,1,2 -> next (37.5%) */
    cmp     x26, #5
    b.lo    .Lf_t_seek                       /* 3,4 -> seek (25%) */
    cmp     x26, #6
    b.eq    .Lf_t_exact                      /* 6 -> seek_exact (12.5%) */
    /* 5 -> reset, 7 -> switch storage addr */
    cmp     x26, #5
    b.eq    .Lf_t_reset
    lsr     x12, x25, #12
    and     x12, x12, #3
    add     x26, x20, x12, lsl #5
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    mov     x1, x26
    bl      SYM(mako_trie_ccur_trie_set_addr)
    ADR_PAGE(x0, Lcc_rtcur)
    ADD_PAGEOFF(x0, Lcc_rtcur)
    ADR_PAGE(x1, Lcc_bcache_hdr)
    ADD_PAGEOFF(x1, Lcc_bcache_hdr)
    mov     x2, #1
    mov     x3, x26
    bl      SYM(mako_trie_cursor_init)
    b       .Lf_t_step_done
.Lf_t_reset:
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    bl      SYM(mako_trie_ccur_trie_reset)
    ADR_PAGE(x0, Lcc_rtcur)
    ADD_PAGEOFF(x0, Lcc_rtcur)
    str     xzr, [x0, #TCUR_POS]
    b       .Lf_t_step_done
.Lf_t_seek:
    sub     sp, sp, #16
    mov     x26, x11                         /* preserve plen across call */
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    mov     x1, x13
    mov     x2, x26
    ADR_PAGE(x3, Lcc_ent_a)
    ADD_PAGEOFF(x3, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_seek)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rtcur)
    ADD_PAGEOFF(x0, Lcc_rtcur)
    ADR_PAGE(x1, Lcc_path_buf)
    ADD_PAGEOFF(x1, Lcc_path_buf)
    mov     x2, x26
    mov     x3, sp
    bl      SYM(mako_trie_cursor_seek)
    cmp     x0, x25
    b.ne    .Lf_fail_sp16
    cbz     x0, .Lf_t_seek_ok
    ADR_PAGE(x0, Lcc_ent_a)
    ADD_PAGEOFF(x0, Lcc_ent_a)
    ldr     x1, [sp]
    bl      Lcc_bcent_eq
    cmp     x0, #1
    b.ne    .Lf_fail_sp16
.Lf_t_seek_ok:
    add     sp, sp, #16
    b       .Lf_t_step_done
.Lf_t_exact:
    sub     sp, sp, #16
    mov     x26, x11                         /* preserve plen across call */
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    mov     x1, x13
    mov     x2, x26
    ADR_PAGE(x3, Lcc_ent_a)
    ADD_PAGEOFF(x3, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_seek_exact)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rtcur)
    ADD_PAGEOFF(x0, Lcc_rtcur)
    ADR_PAGE(x1, Lcc_path_buf)
    ADD_PAGEOFF(x1, Lcc_path_buf)
    mov     x2, x26
    mov     x3, sp
    bl      SYM(mako_trie_cursor_seek_exact)
    cmp     x0, x25
    b.ne    .Lf_fail_sp16
    cbz     x0, .Lf_t_exact_ok
    ADR_PAGE(x0, Lcc_ent_a)
    ADD_PAGEOFF(x0, Lcc_ent_a)
    ldr     x1, [sp]
    bl      Lcc_bcent_eq
    cmp     x0, #1
    b.ne    .Lf_fail_sp16
.Lf_t_exact_ok:
    add     sp, sp, #16
    b       .Lf_t_step_done
.Lf_t_next:
    sub     sp, sp, #16
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    ADR_PAGE(x1, Lcc_ent_a)
    ADD_PAGEOFF(x1, Lcc_ent_a)
    bl      SYM(mako_trie_ccur_trie_next)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rtcur)
    ADD_PAGEOFF(x0, Lcc_rtcur)
    mov     x1, sp
    bl      SYM(mako_trie_cursor_next)
    cmp     x0, x25
    b.ne    .Lf_fail_sp16
    cbz     x0, .Lf_t_next_ok
    ADR_PAGE(x0, Lcc_ent_a)
    ADD_PAGEOFF(x0, Lcc_ent_a)
    ldr     x1, [sp]
    bl      Lcc_bcent_eq
    cmp     x0, #1
    b.ne    .Lf_fail_sp16
.Lf_t_next_ok:
    add     sp, sp, #16
.Lf_t_step_done:
    add     x24, x24, #1
    b       .Lf_trie_ops

    /* --- 2. Differential HashedAccCursor fuzz (40 ops) --- */
.Lf_hacc_fuzz:
    ADR_PAGE(x0, Lcc_fac)
    ADD_PAGEOFF(x0, Lcc_fac)
    ADR_PAGE(x1, Lcc_chacur1)
    ADD_PAGEOFF(x1, Lcc_chacur1)
    bl      SYM(mako_trie_cfac_hashed_account_cursor)
    ADR_PAGE(x0, Lcc_rhacur)
    ADD_PAGEOFF(x0, Lcc_rhacur)
    ADR_PAGE(x1, Lcc_hbase_hdr)
    ADD_PAGEOFF(x1, Lcc_hbase_hdr)
    ADR_PAGE(x2, Lcc_hov_hdr)
    ADD_PAGEOFF(x2, Lcc_hov_hdr)
    bl      SYM(mako_trie_hcur_acc_init)

    mov     x24, #0
.Lf_hacc_ops:
    cmp     x24, #40
    b.hs    .Lf_hstor_fuzz
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x25, x0
    and     x26, x25, #7
    cmp     x26, #4
    b.lo    .Lf_ha_next                      /* 0..3 -> next (50%) */
    cmp     x26, #7
    b.eq    .Lf_ha_reset                     /* 7 -> reset */
    /* 4..6 -> seek */
    lsr     x9, x25, #4
    and     x9, x9, #7
    add     x26, x22, x9, lsl #5
    ADR_PAGE(x0, Lcc_chacur1)
    ADD_PAGEOFF(x0, Lcc_chacur1)
    mov     x1, x26
    ADR_PAGE(x2, Lcc_hacc_a)
    ADD_PAGEOFF(x2, Lcc_hacc_a)
    bl      SYM(mako_trie_ccur_hacc_seek)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rhacur)
    ADD_PAGEOFF(x0, Lcc_rhacur)
    mov     x1, x26
    ADR_PAGE(x2, Lcc_hacc_b)
    ADD_PAGEOFF(x2, Lcc_hacc_b)
    bl      SYM(mako_trie_hcur_acc_seek)
    cmp     x0, x25
    b.ne    .Lf_fail
    cbz     x0, .Lf_ha_done
    ADR_PAGE(x0, Lcc_hacc_a)
    ADD_PAGEOFF(x0, Lcc_hacc_a)
    ADR_PAGE(x1, Lcc_hacc_b)
    ADD_PAGEOFF(x1, Lcc_hacc_b)
    bl      Lcc_hacc_eq
    cmp     x0, #1
    b.ne    .Lf_fail
    b       .Lf_ha_done
.Lf_ha_next:
    ADR_PAGE(x0, Lcc_chacur1)
    ADD_PAGEOFF(x0, Lcc_chacur1)
    ADR_PAGE(x1, Lcc_hacc_a)
    ADD_PAGEOFF(x1, Lcc_hacc_a)
    bl      SYM(mako_trie_ccur_hacc_next)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rhacur)
    ADD_PAGEOFF(x0, Lcc_rhacur)
    ADR_PAGE(x1, Lcc_hacc_b)
    ADD_PAGEOFF(x1, Lcc_hacc_b)
    bl      SYM(mako_trie_hcur_acc_next)
    cmp     x0, x25
    b.ne    .Lf_fail
    cbz     x0, .Lf_ha_done
    ADR_PAGE(x0, Lcc_hacc_a)
    ADD_PAGEOFF(x0, Lcc_hacc_a)
    ADR_PAGE(x1, Lcc_hacc_b)
    ADD_PAGEOFF(x1, Lcc_hacc_b)
    bl      Lcc_hacc_eq
    cmp     x0, #1
    b.ne    .Lf_fail
    b       .Lf_ha_done
.Lf_ha_reset:
    ADR_PAGE(x0, Lcc_chacur1)
    ADD_PAGEOFF(x0, Lcc_chacur1)
    bl      SYM(mako_trie_ccur_hacc_reset)
    ADR_PAGE(x0, Lcc_rhacur)
    ADD_PAGEOFF(x0, Lcc_rhacur)
    stp     xzr, xzr, [x0, #HACUR_BASE_POS]
.Lf_ha_done:
    add     x24, x24, #1
    b       .Lf_hacc_ops

    /* --- 3. Differential HashedStorCursor fuzz (40 ops) --- */
.Lf_hstor_fuzz:
    ADR_PAGE(x0, Lcc_fac)
    ADD_PAGEOFF(x0, Lcc_fac)
    mov     x1, x20
    ADR_PAGE(x2, Lcc_chscur1)
    ADD_PAGEOFF(x2, Lcc_chscur1)
    bl      SYM(mako_trie_cfac_hashed_storage_cursor)
    ADR_PAGE(x0, Lcc_rhscur)
    ADD_PAGEOFF(x0, Lcc_rhscur)
    ADR_PAGE(x1, Lcc_hbase_hdr)
    ADD_PAGEOFF(x1, Lcc_hbase_hdr)
    ADR_PAGE(x2, Lcc_hov_hdr)
    ADD_PAGEOFF(x2, Lcc_hov_hdr)
    mov     x3, x20
    bl      SYM(mako_trie_hcur_stor_init)

    mov     x24, #0
.Lf_hstor_ops:
    cmp     x24, #40
    b.hs    .Lf_world_next
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x25, x0
    and     x26, x25, #7
    cmp     x26, #3
    b.lo    .Lf_hs_next                      /* 0..2 -> next */
    cmp     x26, #5
    b.lo    .Lf_hs_seek                      /* 3..4 -> seek */
    cmp     x26, #5
    b.eq    .Lf_hs_empty                     /* 5 -> is_empty */
    cmp     x26, #6
    b.eq    .Lf_hs_reset                     /* 6 -> reset */
    /* 7 -> set_addr */
    lsr     x9, x25, #4
    and     x9, x9, #3
    add     x26, x20, x9, lsl #5
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    mov     x1, x26
    bl      SYM(mako_trie_ccur_hstor_set_addr)
    ADR_PAGE(x0, Lcc_rhscur)
    ADD_PAGEOFF(x0, Lcc_rhscur)
    mov     x1, x26
    bl      SYM(mako_trie_hcur_stor_set_addr)
    b       .Lf_hs_done
.Lf_hs_reset:
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_reset)
    ADR_PAGE(x0, Lcc_rhscur)
    ADD_PAGEOFF(x0, Lcc_rhscur)
    add     x1, x0, #HSCUR_ADDR
    bl      SYM(mako_trie_hcur_stor_set_addr)
    b       .Lf_hs_done
.Lf_hs_empty:
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_is_empty)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rhscur)
    ADD_PAGEOFF(x0, Lcc_rhscur)
    bl      SYM(mako_trie_hcur_stor_is_empty)
    cmp     x0, x25
    b.ne    .Lf_fail
    b       .Lf_hs_done
.Lf_hs_seek:
    lsr     x9, x25, #4
    and     x9, x9, #7
    add     x26, x22, x9, lsl #5
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    mov     x1, x26
    ADR_PAGE(x2, Lcc_hstor_a)
    ADD_PAGEOFF(x2, Lcc_hstor_a)
    bl      SYM(mako_trie_ccur_hstor_seek)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rhscur)
    ADD_PAGEOFF(x0, Lcc_rhscur)
    mov     x1, x26
    ADR_PAGE(x2, Lcc_hstor_b)
    ADD_PAGEOFF(x2, Lcc_hstor_b)
    bl      SYM(mako_trie_hcur_stor_seek)
    cmp     x0, x25
    b.ne    .Lf_fail
    cbz     x0, .Lf_hs_done
    ADR_PAGE(x0, Lcc_hstor_a)
    ADD_PAGEOFF(x0, Lcc_hstor_a)
    ADR_PAGE(x1, Lcc_hstor_b)
    ADD_PAGEOFF(x1, Lcc_hstor_b)
    bl      Lcc_hstor_eq
    cmp     x0, #1
    b.ne    .Lf_fail
    b       .Lf_hs_done
.Lf_hs_next:
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    ADR_PAGE(x1, Lcc_hstor_a)
    ADD_PAGEOFF(x1, Lcc_hstor_a)
    bl      SYM(mako_trie_ccur_hstor_next)
    mov     x25, x0
    ADR_PAGE(x0, Lcc_rhscur)
    ADD_PAGEOFF(x0, Lcc_rhscur)
    ADR_PAGE(x1, Lcc_hstor_b)
    ADD_PAGEOFF(x1, Lcc_hstor_b)
    bl      SYM(mako_trie_hcur_stor_next)
    cmp     x0, x25
    b.ne    .Lf_fail
    cbz     x0, .Lf_hs_done
    ADR_PAGE(x0, Lcc_hstor_a)
    ADD_PAGEOFF(x0, Lcc_hstor_a)
    ADR_PAGE(x1, Lcc_hstor_b)
    ADD_PAGEOFF(x1, Lcc_hstor_b)
    bl      Lcc_hstor_eq
    cmp     x0, #1
    b.ne    .Lf_fail
.Lf_hs_done:
    add     x24, x24, #1
    b       .Lf_hstor_ops

.Lf_world_next:
    ADR_PAGE(x0, Lcc_ctcur1)
    ADD_PAGEOFF(x0, Lcc_ctcur1)
    bl      SYM(mako_trie_ccur_trie_flush)
    ADR_PAGE(x0, Lcc_chacur1)
    ADD_PAGEOFF(x0, Lcc_chacur1)
    bl      SYM(mako_trie_ccur_hacc_flush)
    ADR_PAGE(x0, Lcc_chscur1)
    ADD_PAGEOFF(x0, Lcc_chscur1)
    bl      SYM(mako_trie_ccur_hstor_flush)
    add     x23, x23, #1
    b       .Lf_world_loop

.Lf_pass:
    mov     x0, #0
    b       .Lf_ret
.Lf_fail_sp16:
    add     sp, sp, #16
.Lf_fail:
    mov     x0, #1
.Lf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_trie_cursor_cache_fuzz
