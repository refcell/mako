/* Unit, vector, and deterministic fuzz tests for src/execution/trie/trie_history.S (Phase 5.1). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

.text

/* Helper: compare two MakoBranchCache instances for exact equality -> 1 equal, 0 diff. */
FN_BEGIN thist_test_cache_eq
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    ldr     x19, [x0, #BC_ENTRIES]
    ldr     x20, [x0, #BC_LEN]
    ldr     x21, [x1, #BC_ENTRIES]
    ldr     x22, [x1, #BC_LEN]
    cmp     x20, x22
    b.ne    .Lttce_no
    mov     x23, #0
.Lttce_loop:
    cmp     x23, x20
    b.hs    .Lttce_yes
    add     x24, x19, x23, lsl #BC_ENT_SHIFT
    add     x25, x21, x23, lsl #BC_ENT_SHIFT
    ldp     x9, x10, [x25, #BC_ENT_PLEN]
    lsr     x10, x10, #1
    and     x10, x10, #1
    mov     x0, x24
    mov     x1, x10
    add     x2, x25, #BC_ENT_ADDR
    add     x3, x25, #BC_ENT_PATH
    mov     x4, x9
    bl      SYM(mako_trie_bcache_entry_cmp)
    cbnz    x0, .Lttce_no
    add     x0, x24, #BC_ENT_NODE
    add     x1, x25, #BC_ENT_NODE
    bl      SYM(mako_trie_bnode_eq)
    cbz     x0, .Lttce_no
    add     x23, x23, #1
    b       .Lttce_loop
.Lttce_yes:
    mov     x0, #1
    b       .Lttce_ret
.Lttce_no:
    mov     x0, #0
.Lttce_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END thist_test_cache_eq

/* Helper: insert (keccak(seed), val_u64) into MakoMpt. */
FN_BEGIN thist_test_mpt_put_u64
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]: seed(8), [sp,#40]: val(8), [sp,#48..#79]: key32 */
    mov     x19, x0                          /* mpt */
    str     x1, [sp, #32]
    str     x2, [sp, #40]
    add     x0, sp, #48
    add     x1, sp, #32
    mov     x2, #8
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #32
    add     x3, sp, #40
    mov     x4, #8
    bl      SYM(mako_mpt_insert)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END thist_test_mpt_put_u64

/* Helper: delete keccak(seed) from MakoMpt. */
FN_BEGIN thist_test_mpt_del_u64
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    str     x1, [sp, #32]
    add     x0, sp, #48
    add     x1, sp, #32
    mov     x2, #8
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_mpt_delete)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END thist_test_mpt_del_u64

/* Helper: copy cache src -> dst (dst must have cap >= src->len). */
FN_BEGIN thist_test_cache_copy
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* dst */
    ldr     x20, [x1, #BC_LEN]
    str     x20, [x19, #BC_LEN]
    cbz     x20, .Lttcc_done
    ldr     x0, [x19, #BC_ENTRIES]
    ldr     x1, [x1, #BC_ENTRIES]
    lsl     x2, x20, #BC_ENT_SHIFT
    bl      SYM(mako_trie_memcpy)
.Lttcc_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END thist_test_cache_copy

/* Test 1: wire codec, ProofWindow bounds, diff archival, materialize, unwind & baseline prune. */
FN_BEGIN mako_test_trie_history_vectors
    sub     sp, sp, #1440
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Stack:
     *   [sp,#64..#639]:   wire_buf[576]
     *   [sp,#640..#1215]: dec_node(576)
     *   [sp,#1216]:       out_blk(8), [sp,#1224]: out_del(8)
     *   [sp,#1232..#1263]: addr_a[32]
     *   [sp,#1264..#1295]: zero32[32]
     *   [sp,#1296..#1359]: MakoTrieHistory h (64B)
     *   [sp,#1360..#1423]: MakoMpt acc_mpt(32B) + stor_mpt(32B)
     */
    ADR_PAGE(x19, L_thist_ents)
    ADD_PAGEOFF(x19, L_thist_ents)
    ADR_PAGE(x20, L_thist_c10)
    ADD_PAGEOFF(x20, L_thist_c10)
    ADR_PAGE(x21, L_thist_c12)
    ADD_PAGEOFF(x21, L_thist_c12)
    ADR_PAGE(x22, L_thist_cmat)
    ADD_PAGEOFF(x22, L_thist_cmat)

    /* Initialize addr_a and zero32. */
    add     x9, sp, #1264
    stp     xzr, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    mov     x0, #0x42
    str     x0, [sp, #1216]
    add     x0, sp, #1232
    add     x1, sp, #1216
    mov     x2, #8
    bl      SYM(mako_keccak256)

    /* 1. Versioned wire codec: tombstone + bounds + invalid checks. */
    add     x0, sp, #64
    mov     x1, #7
    mov     x2, #99
    mov     x3, #0
    bl      SYM(mako_trie_hist_encode_versioned)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lthv_fail

    add     x0, sp, #64
    mov     x1, #576
    movz    x2, #0x1234
    movk    x2, #0x5678, lsl #16
    mov     x3, #0                           /* NULL tombstone */
    bl      SYM(mako_trie_hist_encode_versioned)
    cmp     x0, #8
    b.ne    .Lthv_fail

    add     x0, sp, #64
    mov     x1, #8
    add     x2, sp, #1216
    add     x3, sp, #1224
    add     x4, sp, #640
    bl      SYM(mako_trie_hist_decode_versioned)
    cbnz    x0, .Lthv_fail
    ldr     x9, [sp, #1216]
    movz    x10, #0x1234
    movk    x10, #0x5678, lsl #16
    cmp     x9, x10
    b.ne    .Lthv_fail
    ldr     x9, [sp, #1224]
    cmp     x9, #1                           /* deleted == 1 */
    b.ne    .Lthv_fail

    /* Short wire rejected. */
    add     x0, sp, #64
    mov     x1, #7
    add     x2, sp, #1216
    add     x3, sp, #1224
    add     x4, sp, #640
    bl      SYM(mako_trie_hist_decode_versioned)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lthv_fail

    /* 2. Init history store; empty window queries fail with BOUNDS. */
    add     x0, sp, #1296
    mov     x1, x19
    mov     x2, #256
    bl      SYM(mako_trie_hist_init)

    ADR_PAGE(x23, L_thist_caches)
    ADD_PAGEOFF(x23, L_thist_caches)
    /* caches[0]=c10 (+0), caches[1]=c12 (+32), caches[2]=cmat (+64), caches[3]=c13 (+96) */
    mov     x0, x23
    mov     x1, x20
    mov     x2, #64
    bl      SYM(mako_trie_bcache_init)
    add     x0, x23, #32
    mov     x1, x21
    mov     x2, #64
    bl      SYM(mako_trie_bcache_init)
    add     x0, x23, #64
    mov     x1, x22
    mov     x2, #64
    bl      SYM(mako_trie_bcache_init)

    add     x0, sp, #1296
    mov     x1, #10
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lthv_fail

    /* 3. Build live Account MPT (4 entries) + Storage MPT (3 entries) for block 10. */
    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    ADR_PAGE(x1, L_thist_mpt_a)
    ADD_PAGEOFF(x1, L_thist_mpt_a)
    mov     x2, #64
    bl      SYM(mako_mpt_init)

    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    ADR_PAGE(x1, L_thist_mpt_s)
    ADD_PAGEOFF(x1, L_thist_mpt_s)
    mov     x2, #64
    bl      SYM(mako_mpt_init)

    mov     x24, #1
.Lthv_ins_a10:
    cmp     x24, #5
    b.hs    .Lthv_ins_s10
    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    mov     x1, x24
    lsl     x2, x24, #4
    bl      SYM(thist_test_mpt_put_u64)
    tbnz    x0, #63, .Lthv_fail
    add     x24, x24, #1
    b       .Lthv_ins_a10
.Lthv_ins_s10:
    mov     x24, #101
.Lthv_ins_s10_l:
    cmp     x24, #104
    b.hs    .Lthv_ext10
    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    mov     x1, x24
    add     x2, x24, #500
    bl      SYM(thist_test_mpt_put_u64)
    tbnz    x0, #63, .Lthv_fail
    add     x24, x24, #1
    b       .Lthv_ins_s10_l

.Lthv_ext10:
    mov     x0, x23                          /* c10 */
    ADR_PAGE(x1, L_thist_acc_mpt)
    ADD_PAGEOFF(x1, L_thist_acc_mpt)
    mov     x2, #0
    add     x3, sp, #1264
    bl      SYM(mako_trie_bcache_extract_mpt)
    cmp     x0, #1
    b.lt    .Lthv_fail

    mov     x0, x23                          /* c10 */
    ADR_PAGE(x1, L_thist_stor_mpt)
    ADD_PAGEOFF(x1, L_thist_stor_mpt)
    mov     x2, #1
    add     x3, sp, #1232                    /* addr_a */
    bl      SYM(mako_trie_bcache_extract_mpt)
    cmp     x0, #1
    b.lt    .Lthv_fail

    /* Wire-encode/decode roundtrip on c10[0].node. */
    add     x0, sp, #64
    mov     x1, #576
    mov     x2, #10
    add     x3, x20, #BC_ENT_NODE
    bl      SYM(mako_trie_hist_encode_versioned)
    cmp     x0, #14
    b.lt    .Lthv_fail
    mov     x1, x0
    add     x0, sp, #64
    add     x2, sp, #1216
    add     x3, sp, #1224
    add     x4, sp, #640
    bl      SYM(mako_trie_hist_decode_versioned)
    cbnz    x0, .Lthv_fail
    ldr     x9, [sp, #1216]
    cmp     x9, #10
    b.ne    .Lthv_fail
    ldr     x9, [sp, #1224]
    cbnz    x9, .Lthv_fail
    add     x0, x20, #BC_ENT_NODE
    add     x1, sp, #640
    bl      SYM(mako_trie_bnode_eq)
    cmp     x0, #1
    b.ne    .Lthv_fail

    /* 4. Archive block 10 diff (prev=NULL) -> equals c10->len. */
    add     x0, sp, #1296
    mov     x1, #10
    mov     x2, #0
    mov     x3, x23
    bl      SYM(mako_trie_hist_store_cache_diff)
    ldr     x9, [x23, #BC_LEN]
    cmp     x0, x9
    b.ne    .Lthv_fail

    /* 5. Archive idle block 11 (same c10) -> 0 diffs emitted, window [10..11]. */
    add     x0, sp, #1296
    mov     x1, #11
    mov     x2, x23
    mov     x3, x23
    bl      SYM(mako_trie_hist_store_cache_diff)
    cbnz    x0, .Lthv_fail

    /* Reject non-monotonic block 10 after 11. */
    add     x0, sp, #1296
    mov     x1, #10
    mov     x2, x23
    mov     x3, x23
    bl      SYM(mako_trie_hist_store_cache_diff)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lthv_fail

    /* 6. Mutate tries for block 12: add 2 accounts, delete 2 storage slots (collapsing storage). */
    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    mov     x1, #6
    mov     x2, #600
    bl      SYM(thist_test_mpt_put_u64)
    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    mov     x1, #7
    mov     x2, #700
    bl      SYM(thist_test_mpt_put_u64)
    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    mov     x1, #101
    bl      SYM(thist_test_mpt_del_u64)
    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    mov     x1, #102
    bl      SYM(thist_test_mpt_del_u64)

    /* Extract c12 (storage now has only 1 leaf -> 0 storage branch nodes -> tombstone!). */
    add     x0, x23, #32
    ADR_PAGE(x1, L_thist_acc_mpt)
    ADD_PAGEOFF(x1, L_thist_acc_mpt)
    mov     x2, #0
    add     x3, sp, #1264
    bl      SYM(mako_trie_bcache_extract_mpt)
    tbnz    x0, #63, .Lthv_fail
    add     x0, x23, #32
    ADR_PAGE(x1, L_thist_stor_mpt)
    ADD_PAGEOFF(x1, L_thist_stor_mpt)
    mov     x2, #1
    add     x3, sp, #1232
    bl      SYM(mako_trie_bcache_extract_mpt)
    cbnz    x0, .Lthv_fail                   /* 1-leaf storage trie has 0 branch nodes */

    add     x0, sp, #1296
    mov     x1, #12
    mov     x2, x23                          /* prev = c10 */
    add     x3, x23, #32                     /* next = c12 */
    bl      SYM(mako_trie_hist_store_cache_diff)
    cmp     x0, #1
    b.lt    .Lthv_fail

    /* Verify storage root branch: present at block 10/11, tombstone (0) at block 12! */
    add     x0, sp, #1296
    mov     x1, #10
    mov     x2, #1
    add     x3, sp, #1232
    add     x4, sp, #1264
    mov     x5, #0
    add     x6, sp, #640
    bl      SYM(mako_trie_hist_get_at)
    cmp     x0, #1
    b.ne    .Lthv_fail

    add     x0, sp, #1296
    mov     x1, #12
    mov     x2, #1
    add     x3, sp, #1232
    add     x4, sp, #1264
    mov     x5, #0
    add     x6, sp, #640
    bl      SYM(mako_trie_hist_get_at)
    cbnz    x0, .Lthv_fail                   /* 0 == MaybeDeleted::None tombstone */

    /* Materialize block 10, 11, 12 and verify exact equality. */
    add     x0, sp, #1296
    mov     x1, #10
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthv_fail
    add     x0, x23, #64
    mov     x1, x23
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthv_fail

    add     x0, sp, #1296
    mov     x1, #11
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthv_fail
    add     x0, x23, #64
    mov     x1, x23
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthv_fail

    add     x0, sp, #1296
    mov     x1, #12
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthv_fail
    add     x0, x23, #64
    add     x1, x23, #32
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthv_fail

    /* 7. Reorg unwind_above(11) removes block 12 and clamps latest=11. */
    add     x0, sp, #1296
    mov     x1, #11
    bl      SYM(mako_trie_hist_unwind_above)
    cmp     x0, #1
    b.lt    .Lthv_fail
    add     x0, sp, #1296
    mov     x1, #12
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lthv_fail
    add     x0, sp, #1296
    mov     x1, #11
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthv_fail
    add     x0, x23, #64
    mov     x1, x23
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthv_fail

    /* 8. Re-archive block 12 and prune_before(12): preserves block 12 exactness! */
    add     x0, sp, #1296
    mov     x1, #12
    mov     x2, x23
    add     x3, x23, #32
    bl      SYM(mako_trie_hist_store_cache_diff)
    cmp     x0, #1
    b.lt    .Lthv_fail

    add     x0, sp, #1296
    mov     x1, #12
    bl      SYM(mako_trie_hist_prune_before)
    cmp     x0, #1
    b.lt    .Lthv_fail

    /* Block 11 now out of window; block 12 still materializes identically to c12. */
    add     x0, sp, #1296
    mov     x1, #11
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lthv_fail

    add     x0, sp, #1296
    mov     x1, #12
    add     x2, x23, #64
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthv_fail
    add     x0, x23, #64
    add     x1, x23, #32
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthv_fail

    mov     x0, #0
    b       .Lthv_ret
.Lthv_fail:
    mov     x0, #1
.Lthv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1440
    ret
FN_END mako_test_trie_history_vectors

/* Test 2: 16-block PRNG-seeded fuzz with mutations, deletions, reorg unwind & baseline prune. */
FN_BEGIN mako_test_trie_history_fuzz
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* Stack:
     *   [sp,#96..#159]:  MakoTrieHistory h (64B)
     *   [sp,#160..#191]: prng_state[4] (32B)
     *   [sp,#224..#255]: addr_s[32]
     *   [sp,#256..#287]: zero32[32]
     *   [sp,#296..#327]: MakoBranchCache mat_cache (32B)
     */
    add     x0, sp, #160
    movz    x1, #0x51a7
    movk    x1, #0x9e37, lsl #16
    bl      SYM(mako_prng_seed)
    stp     xzr, xzr, [sp, #256]
    stp     xzr, xzr, [sp, #272]
    add     x0, sp, #224
    add     x1, sp, #160
    mov     x2, #8
    bl      SYM(mako_keccak256)

    ADR_PAGE(x19, L_thf_ents)
    ADD_PAGEOFF(x19, L_thf_ents)
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, #1024
    bl      SYM(mako_trie_hist_init)

    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    ADR_PAGE(x1, L_thist_mpt_a)
    ADD_PAGEOFF(x1, L_thist_mpt_a)
    mov     x2, #64
    bl      SYM(mako_mpt_init)
    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    ADR_PAGE(x1, L_thist_mpt_s)
    ADD_PAGEOFF(x1, L_thist_mpt_s)
    mov     x2, #64
    bl      SYM(mako_mpt_init)

    ADR_PAGE(x20, L_thf_snap_hdrs)
    ADD_PAGEOFF(x20, L_thf_snap_hdrs)
    ADR_PAGE(x21, L_thf_snap_ents)
    ADD_PAGEOFF(x21, L_thf_snap_ents)
    ADR_PAGE(x22, L_thist_cmat)
    ADD_PAGEOFF(x22, L_thist_cmat)
    add     x0, sp, #296
    mov     x1, x22
    mov     x2, #64
    bl      SYM(mako_trie_bcache_init)

    /* Run 16 blocks: blk = 100 + i (i = 0..15). */
    mov     x23, #0                          /* i = 0..15 */
.Lthf_blk_loop:
    cmp     x23, #16
    b.hs    .Lthf_verify_all
    /* Initialize snapshot cache i: hdr at x20 + i*32, entries at x21 + i*32*1024. */
    lsl     x24, x23, #5
    add     x24, x20, x24                    /* snap_hdr[i] */
    lsl     x25, x23, #15                    /* i * 32 * 1024 */
    add     x25, x21, x25
    mov     x0, x24
    mov     x1, x25
    mov     x2, #32
    bl      SYM(mako_trie_bcache_init)

    /* Perform 3 PRNG mutations (skip on i == 5 for idle-block test). */
    cmp     x23, #5
    b.eq    .Lthf_extract
    mov     x26, #0
.Lthf_mut_loop:
    cmp     x26, #3
    b.hs    .Lthf_extract
    add     x0, sp, #160
    bl      SYM(mako_prng_next)
    mov     x27, x0                          /* rnd */
    and     x28, x27, #7                     /* key_id 0..7 */
    add     x28, x28, #1                     /* 1..8 */
    tbnz    x27, #3, .Lthf_mut_stor
    /* Account MPT: bit 4 -> delete, else put */
    tbnz    x27, #4, .Lthf_del_a
    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    mov     x1, x28
    lsr     x2, x27, #8
    bl      SYM(thist_test_mpt_put_u64)
    b       .Lthf_mut_next
.Lthf_del_a:
    ADR_PAGE(x0, L_thist_acc_mpt)
    ADD_PAGEOFF(x0, L_thist_acc_mpt)
    mov     x1, x28
    bl      SYM(thist_test_mpt_del_u64)
    b       .Lthf_mut_next
.Lthf_mut_stor:
    tbnz    x27, #4, .Lthf_del_s
    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    mov     x1, x28
    lsr     x2, x27, #8
    bl      SYM(thist_test_mpt_put_u64)
    b       .Lthf_mut_next
.Lthf_del_s:
    ADR_PAGE(x0, L_thist_stor_mpt)
    ADD_PAGEOFF(x0, L_thist_stor_mpt)
    mov     x1, x28
    bl      SYM(thist_test_mpt_del_u64)
.Lthf_mut_next:
    add     x26, x26, #1
    b       .Lthf_mut_loop

.Lthf_extract:
    mov     x0, x24
    ADR_PAGE(x1, L_thist_acc_mpt)
    ADD_PAGEOFF(x1, L_thist_acc_mpt)
    mov     x2, #0
    add     x3, sp, #256
    bl      SYM(mako_trie_bcache_extract_mpt)
    tbnz    x0, #63, .Lthf_fail
    mov     x0, x24
    ADR_PAGE(x1, L_thist_stor_mpt)
    ADD_PAGEOFF(x1, L_thist_stor_mpt)
    mov     x2, #1
    add     x3, sp, #224
    bl      SYM(mako_trie_bcache_extract_mpt)
    tbnz    x0, #63, .Lthf_fail

    /* Archive diff vs prev snapshot (NULL for i == 0). */
    mov     x2, #0
    cbz     x23, .Lthf_do_store
    sub     x9, x23, #1
    lsl     x9, x9, #5
    add     x2, x20, x9
.Lthf_do_store:
    add     x0, sp, #96
    add     x1, x23, #100
    mov     x3, x24
    bl      SYM(mako_trie_hist_store_cache_diff)
    tbnz    x0, #63, .Lthf_fail

    add     x23, x23, #1
    b       .Lthf_blk_loop

.Lthf_verify_all:
    /* Verify materialize_at for ALL 16 blocks 100..115 against ground truth. */
    mov     x23, #0
.Lthf_v1_loop:
    cmp     x23, #16
    b.hs    .Lthf_prune_step
    add     x0, sp, #96
    add     x1, x23, #100
    add     x2, sp, #296
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthf_fail
    lsl     x9, x23, #5
    add     x1, x20, x9
    add     x0, sp, #296
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthf_fail
    add     x23, x23, #1
    b       .Lthf_v1_loop

.Lthf_prune_step:
    /* Baseline-preserving prune_before(108): blocks 108..115 MUST stay identical! */
    add     x0, sp, #96
    mov     x1, #108
    bl      SYM(mako_trie_hist_prune_before)
    tbnz    x0, #63, .Lthf_fail

    mov     x23, #8
.Lthf_v2_loop:
    cmp     x23, #16
    b.hs    .Lthf_unwind_step
    add     x0, sp, #96
    add     x1, x23, #100
    add     x2, sp, #296
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthf_fail
    lsl     x9, x23, #5
    add     x1, x20, x9
    add     x0, sp, #296
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthf_fail
    add     x23, x23, #1
    b       .Lthf_v2_loop

.Lthf_unwind_step:
    /* Reorg unwind_above(112): blocks 108..112 remain identical, 113 -> BOUNDS! */
    add     x0, sp, #96
    mov     x1, #112
    bl      SYM(mako_trie_hist_unwind_above)
    add     x0, sp, #96
    mov     x1, #113
    add     x2, sp, #296
    bl      SYM(mako_trie_hist_materialize_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lthf_fail

    mov     x23, #8
.Lthf_v3_loop:
    cmp     x23, #13
    b.hs    .Lthf_ok
    add     x0, sp, #96
    add     x1, x23, #100
    add     x2, sp, #296
    bl      SYM(mako_trie_hist_materialize_at)
    tbnz    x0, #63, .Lthf_fail
    lsl     x9, x23, #5
    add     x1, x20, x9
    add     x0, sp, #296
    bl      SYM(thist_test_cache_eq)
    cmp     x0, #1
    b.ne    .Lthf_fail
    add     x23, x23, #1
    b       .Lthf_v3_loop

.Lthf_ok:
    mov     x0, #0
    b       .Lthf_ret
.Lthf_fail:
    mov     x0, #1
.Lthf_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_trie_history_fuzz

.bss
.p2align 4
L_thist_ents:      .skip (256 * THIST_ENT_SIZE)
L_thist_c10:       .skip (64 * BC_ENT_SIZE)
L_thist_c12:       .skip (64 * BC_ENT_SIZE)
L_thist_cmat:      .skip (64 * BC_ENT_SIZE)
L_thist_caches:    .skip (4 * BC_SIZE)
L_thist_acc_mpt:   .skip MPT_SIZE
L_thist_stor_mpt:  .skip MPT_SIZE
L_thist_mpt_a:     .skip (64 * MPT_NODE_SIZE)
L_thist_mpt_s:     .skip (64 * MPT_NODE_SIZE)
L_thf_ents:        .skip (1024 * THIST_ENT_SIZE)
L_thf_snap_hdrs:   .skip (16 * BC_SIZE)
L_thf_snap_ents:   .skip (16 * 32 * BC_ENT_SIZE)
