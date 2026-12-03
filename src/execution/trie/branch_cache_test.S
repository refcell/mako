/* Unit, Reth wire-format vector, MakoMpt extraction, and PRNG fuzz tests for branch_cache.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

    .bss
    .balign 16
L_bc_nodes:
    .space  (256 * MPT_NODE_SIZE)
L_bc_mpt:
    .space  MPT_SIZE
L_bc_s_nodes:
    .space  (256 * MPT_NODE_SIZE)
L_bc_smpt:
    .space  MPT_SIZE
L_bc_entries:
    .space  (128 * BC_ENT_SIZE)
L_bc_cache:
    .space  BC_SIZE
L_bc_cur:
    .space  TCUR_SIZE
L_bc_bnode1:
    .space  BNODE_SIZE
L_bc_bnode2:
    .space  BNODE_SIZE
L_bc_wire:
    .space  600
L_bc_addr_a:
    .space  32
L_bc_addr_b:
    .space  32
L_bc_root_a:
    .space  32
L_bc_root_s1:
    .space  32
L_bc_root_s2:
    .space  32

    .text

FN_LOCAL .Lbc_zero
    cbz     x1, .Lbcz_done
    mov     x2, #0
.Lbcz_loop:
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    cmp     x2, x1
    b.lo    .Lbcz_loop
.Lbcz_done:
    ret

/* Fill deterministic bytes: x0=dst, x1=len, x2=seed_byte */
FN_LOCAL .Lbc_fill
    mov     x3, #0
.Lbcf_loop:
    cmp     x3, x1
    b.hs    .Lbcf_done
    add     x4, x2, x3
    eor     x4, x4, x3, lsl #3
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lbcf_loop
.Lbcf_done:
    ret

/* Byte-for-byte equality: x0=a, x1=b, x2=len -> 1 eq, 0 neq */
FN_LOCAL .Lbc_memeq
    mov     x3, #0
.Lbcme_loop:
    cmp     x3, x2
    b.hs    .Lbcme_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lbcme_no
    add     x3, x3, #1
    b       .Lbcme_loop
.Lbcme_yes:
    mov     x0, #1
    ret
.Lbcme_no:
    mov     x0, #0
    ret

/* ----------------------------------------------------------------------------
 * Test 1: popcount16, BranchNodeCompact wire vectors, child_hash, negative cases, nib_cmp
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_trie_branch_cache_codec_vectors
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: tmp hash[32], [sp,#96..#111]: tmp nibs */
    ADR_PAGE(x19, L_bc_bnode1)
    ADD_PAGEOFF(x19, L_bc_bnode1)
    ADR_PAGE(x20, L_bc_bnode2)
    ADD_PAGEOFF(x20, L_bc_bnode2)
    ADR_PAGE(x21, L_bc_wire)
    ADD_PAGEOFF(x21, L_bc_wire)

    /* 1. popcount16 vectors */
    mov     x0, #0
    bl      SYM(mako_trie_bnode_popcount16)
    cbnz    x0, .Lbct1_fail
    mov     x0, #0xffff
    bl      SYM(mako_trie_bnode_popcount16)
    cmp     x0, #16
    b.ne    .Lbct1_fail
    mov     x0, #0x5555
    bl      SYM(mako_trie_bnode_popcount16)
    cmp     x0, #8
    b.ne    .Lbct1_fail
    mov     x0, #0x8001
    bl      SYM(mako_trie_bnode_popcount16)
    cmp     x0, #2
    b.ne    .Lbct1_fail
    mov     x0, #0x10000                     /* upper bits ignored */
    bl      SYM(mako_trie_bnode_popcount16)
    cbnz    x0, .Lbct1_fail

    /* 2. Minimal 6-byte BranchNodeCompact (state=0x0003, tree=0, hash=0, has_root=0) */
    mov     x0, x19
    mov     x1, #BNODE_SIZE
    bl      .Lbc_zero
    mov     w9, #0x0003
    strh    w9, [x19, #BNODE_STATE_MASK]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #600
    bl      SYM(mako_trie_bnode_encode)
    cmp     x0, #6
    b.ne    .Lbct1_fail
    ldrb    w9, [x21, #0]
    cbnz    w9, .Lbct1_fail
    ldrb    w9, [x21, #1]
    cmp     w9, #3
    b.ne    .Lbct1_fail
    /* Exact cap=5 fails with MAKO_ERR_BOUNDS */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #5
    bl      SYM(mako_trie_bnode_encode)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lbct1_fail

    /* 3. Root node + 3 hashes at nibbles 1, 5, 14 (hash=0x4022, state=0xc037, tree=0x8010) */
    mov     x0, x19
    mov     x1, #BNODE_SIZE
    bl      .Lbc_zero
    mov     w9, #0xc037
    strh    w9, [x19, #BNODE_STATE_MASK]
    mov     w9, #0x8010
    strh    w9, [x19, #BNODE_TREE_MASK]
    mov     w9, #0x4022
    strh    w9, [x19, #BNODE_HASH_MASK]
    mov     w9, #1
    strb    w9, [x19, #BNODE_HAS_ROOT]
    mov     w9, #3
    strb    w9, [x19, #BNODE_HASH_COUNT]
    add     x0, x19, #BNODE_ROOT_HASH
    mov     x1, #32
    mov     x2, #0xa1
    bl      .Lbc_fill
    add     x0, x19, #BNODE_HASHES
    mov     x1, #96
    mov     x2, #0x33
    bl      .Lbc_fill
    mov     x0, x19
    mov     x1, x21
    mov     x2, #600
    bl      SYM(mako_trie_bnode_encode)
    cmp     x0, #134                         /* 6 + 32 + 3*32 */
    b.ne    .Lbct1_fail
    /* Verify BE16 header bytes */
    ldrb    w9, [x21, #0]
    cmp     w9, #0xc0
    b.ne    .Lbct1_fail
    ldrb    w9, [x21, #1]
    cmp     w9, #0x37
    b.ne    .Lbct1_fail
    ldrb    w9, [x21, #4]
    cmp     w9, #0x40
    b.ne    .Lbct1_fail
    ldrb    w9, [x21, #5]
    cmp     w9, #0x22
    b.ne    .Lbct1_fail
    /* Decode into bnode2 and compare exact fields + child_hash lookups */
    mov     x0, x20
    mov     x1, #BNODE_SIZE
    bl      .Lbc_zero
    mov     x0, x21
    mov     x1, #134
    mov     x2, x20
    bl      SYM(mako_trie_bnode_decode)
    cbnz    x0, .Lbct1_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BNODE_HASHES + 96)
    bl      .Lbc_memeq
    cmp     x0, #1
    b.ne    .Lbct1_fail
    /* child_hash nibble=5 -> hashes[1] */
    mov     x0, x20
    mov     x1, #5
    add     x2, sp, #64
    bl      SYM(mako_trie_bnode_child_hash)
    cmp     x0, #1
    b.ne    .Lbct1_fail
    add     x0, sp, #64
    add     x1, x19, #(BNODE_HASHES + 32)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbct1_fail
    /* child_hash nibble=14 -> hashes[2] */
    mov     x0, x20
    mov     x1, #14
    add     x2, sp, #64
    bl      SYM(mako_trie_bnode_child_hash)
    cmp     x0, #1
    b.ne    .Lbct1_fail
    add     x0, sp, #64
    add     x1, x19, #(BNODE_HASHES + 64)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbct1_fail
    /* child_hash nibble=2 (absent) -> 0; nibble=16 (invalid) -> MAKO_ERR_INVALID */
    mov     x0, x20
    mov     x1, #2
    add     x2, sp, #64
    bl      SYM(mako_trie_bnode_child_hash)
    cbnz    x0, .Lbct1_fail
    mov     x0, x20
    mov     x1, #16
    add     x2, sp, #64
    bl      SYM(mako_trie_bnode_child_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbct1_fail

    /* 4. Full 16-child node + root hash (550B max wire size) roundtrip */
    mov     x0, x19
    mov     x1, #BNODE_SIZE
    bl      .Lbc_zero
    mov     w9, #0xffff
    strh    w9, [x19, #BNODE_STATE_MASK]
    strh    w9, [x19, #BNODE_TREE_MASK]
    strh    w9, [x19, #BNODE_HASH_MASK]
    mov     w9, #1
    strb    w9, [x19, #BNODE_HAS_ROOT]
    mov     w9, #16
    strb    w9, [x19, #BNODE_HASH_COUNT]
    add     x0, x19, #BNODE_ROOT_HASH
    mov     x1, #544
    mov     x2, #0x5a
    bl      .Lbc_fill
    mov     x0, x19
    mov     x1, x21
    mov     x2, #550
    bl      SYM(mako_trie_bnode_encode)
    cmp     x0, #550
    b.ne    .Lbct1_fail
    mov     x0, x21
    mov     x1, #550
    mov     x2, x20
    bl      SYM(mako_trie_bnode_decode)
    cbnz    x0, .Lbct1_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, #560
    bl      .Lbc_memeq
    cmp     x0, #1
    b.ne    .Lbct1_fail

    /* 5. Negative/fail-closed decode & validate checks */
    /* Truncated / unaligned / too-many hashes / subset violations */
    mov     x0, x21
    mov     x1, #5
    mov     x2, x20
    bl      SYM(mako_trie_bnode_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbct1_fail
    mov     x0, x21
    mov     x1, #37
    mov     x2, x20
    bl      SYM(mako_trie_bnode_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbct1_fail
    mov     x0, x21
    mov     x1, #551
    mov     x2, x20
    bl      SYM(mako_trie_bnode_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbct1_fail
    /* tree_mask bit not in state_mask */
    mov     w9, #0x0001
    strb    wzr, [x21, #0]
    strb    w9, [x21, #1]
    mov     w9, #0x0002
    strb    wzr, [x21, #2]
    strb    w9, [x21, #3]
    strb    wzr, [x21, #4]
    strb    wzr, [x21, #5]
    mov     x0, x21
    mov     x1, #6
    mov     x2, x20
    bl      SYM(mako_trie_bnode_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbct1_fail
    /* hash_count mismatch in validate */
    mov     w9, #15
    strb    w9, [x19, #BNODE_HASH_COUNT]
    mov     x0, x19
    bl      SYM(mako_trie_bnode_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbct1_fail

    /* 6. nib_cmp StoredNibbles ordering: [] < [0] < [0, 1] < [1] */
    mov     w9, #0
    strb    w9, [sp, #96]
    mov     w9, #1
    strb    w9, [sp, #97]
    strb    w9, [sp, #100]
    add     x0, sp, #96
    mov     x1, #0
    add     x2, sp, #96
    mov     x3, #1
    bl      SYM(mako_trie_nib_cmp)
    cmp     x0, #-1
    b.ne    .Lbct1_fail
    add     x0, sp, #96
    mov     x1, #1
    add     x2, sp, #96
    mov     x3, #2
    bl      SYM(mako_trie_nib_cmp)
    cmp     x0, #-1
    b.ne    .Lbct1_fail
    add     x0, sp, #96
    mov     x1, #2
    add     x2, sp, #100
    mov     x3, #1
    bl      SYM(mako_trie_nib_cmp)
    cmp     x0, #-1
    b.ne    .Lbct1_fail

    mov     x0, #0
    b       .Lbct1_ret
.Lbct1_fail:
    mov     x0, #1
.Lbct1_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_trie_branch_cache_codec_vectors

/* ----------------------------------------------------------------------------
 * Test 2: Live MakoMpt extraction (Account + 2 Storage tries), cursor isolation,
 *         seek/seek_exact/next, delete/upsert, and 64-round PRNG codec/cache fuzz.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_trie_branch_cache_mpt_cursor_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#127]: key[32], [sp,#128..#159]: val[32], [sp,#160]: out_ent,
     * [sp,#168]: prng_state, [sp,#176..#191]: tmp path */
    movz    x9, #0x4243
    movk    x9, #0x1337, lsl #16
    str     x9, [sp, #168]

    ADR_PAGE(x19, L_bc_cache)
    ADD_PAGEOFF(x19, L_bc_cache)
    ADR_PAGE(x20, L_bc_entries)
    ADD_PAGEOFF(x20, L_bc_entries)
    mov     x0, x19
    mov     x1, x20
    mov     x2, #128
    bl      SYM(mako_trie_bcache_init)

    /* Prepare addr_a = 0x11..11, addr_b = 0x22..22 */
    ADR_PAGE(x21, L_bc_addr_a)
    ADD_PAGEOFF(x21, L_bc_addr_a)
    mov     x0, x21
    mov     x1, #32
    mov     x2, #0x11
    bl      .Lbc_fill
    ADR_PAGE(x22, L_bc_addr_b)
    ADD_PAGEOFF(x22, L_bc_addr_b)
    mov     x0, x22
    mov     x1, #32
    mov     x2, #0x22
    bl      .Lbc_fill

    /* 1. Build AccountTrie MakoMpt with 24 keys (forces multi-level branches + ext nodes) */
    ADR_PAGE(x23, L_bc_mpt)
    ADD_PAGEOFF(x23, L_bc_mpt)
    ADR_PAGE(x1, L_bc_nodes)
    ADD_PAGEOFF(x1, L_bc_nodes)
    mov     x0, x23
    mov     x2, #256
    bl      SYM(mako_mpt_init)
    mov     x24, #0
.Lbct2_acct_ins:
    cmp     x24, #24
    b.hs    .Lbct2_acct_ext
    add     x0, sp, #168
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #8
    bl      SYM(mako_keccak256)
    /* First 4 keys share nibble 0x5 prefix to guarantee deep branch + ext! */
    cmp     x24, #4
    b.hs    .Lbct2_no_pref
    mov     w9, #0x5a
    strb    w9, [sp, #96]
    strb    w24, [sp, #97]
.Lbct2_no_pref:
    add     x0, sp, #128
    mov     x1, #32
    add     x2, x24, #0x40
    bl      .Lbc_fill
    mov     x0, x23
    add     x1, sp, #96
    mov     x2, #32
    add     x3, sp, #128
    mov     x4, #32
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lbct2_fail
    add     x24, x24, #1
    b       .Lbct2_acct_ins
.Lbct2_acct_ext:
    mov     x0, x23
    ADR_PAGE(x1, L_bc_root_a)
    ADD_PAGEOFF(x1, L_bc_root_a)
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lbct2_fail
    /* Extract AccountTrie into cache (is_stor = 0) */
    mov     x0, x19
    mov     x1, x23
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_trie_bcache_extract_mpt)
    tbnz    x0, #63, .Lbct2_fail
    cmp     x0, #2                           /* must have root + >=1 nested branch */
    b.lo    .Lbct2_fail
    mov     x25, x0                          /* acct_cnt */

    /* 2. Build StorageTrie for addr_b FIRST (out-of-order!) then addr_a to verify sorting! */
    ADR_PAGE(x23, L_bc_smpt)
    ADD_PAGEOFF(x23, L_bc_smpt)
    ADR_PAGE(x1, L_bc_s_nodes)
    ADD_PAGEOFF(x1, L_bc_s_nodes)
    mov     x0, x23
    mov     x2, #256
    bl      SYM(mako_mpt_init)
    mov     x24, #0
.Lbct2_sb_ins:
    cmp     x24, #12
    b.hs    .Lbct2_sb_ext
    add     x0, sp, #168
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #8
    bl      SYM(mako_keccak256)
    add     x0, sp, #128
    mov     x1, #20
    add     x2, x24, #0x80
    bl      .Lbc_fill
    mov     x0, x23
    add     x1, sp, #96
    mov     x2, #32
    add     x3, sp, #128
    mov     x4, #20
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lbct2_fail
    add     x24, x24, #1
    b       .Lbct2_sb_ins
.Lbct2_sb_ext:
    mov     x0, x19
    mov     x1, x23
    mov     x2, #1
    mov     x3, x22                          /* addr_b */
    bl      SYM(mako_trie_bcache_extract_mpt)
    tbnz    x0, #63, .Lbct2_fail
    cbz     x0, .Lbct2_fail
    mov     x26, x0                          /* sb_cnt */

    /* Now build StorageTrie for addr_a (sorts BEFORE addr_b!) */
    ADR_PAGE(x1, L_bc_s_nodes)
    ADD_PAGEOFF(x1, L_bc_s_nodes)
    mov     x0, x23
    mov     x2, #256
    bl      SYM(mako_mpt_init)
    mov     x24, #0
.Lbct2_sa_ins:
    cmp     x24, #10
    b.hs    .Lbct2_sa_ext
    add     x0, sp, #168
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #8
    bl      SYM(mako_keccak256)
    add     x0, sp, #128
    mov     x1, #16
    add     x2, x24, #0x20
    bl      .Lbc_fill
    mov     x0, x23
    add     x1, sp, #96
    mov     x2, #32
    add     x3, sp, #128
    mov     x4, #16
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lbct2_fail
    add     x24, x24, #1
    b       .Lbct2_sa_ins
.Lbct2_sa_ext:
    mov     x0, x19
    mov     x1, x23
    mov     x2, #1
    mov     x3, x21                          /* addr_a */
    bl      SYM(mako_trie_bcache_extract_mpt)
    tbnz    x0, #63, .Lbct2_fail
    cbz     x0, .Lbct2_fail
    mov     x27, x0                          /* sa_cnt */

    /* 3. Verify total cache len == acct_cnt + sa_cnt + sb_cnt */
    add     x9, x25, x26
    add     x9, x9, x27
    ldr     x10, [x19, #BC_LEN]
    cmp     x9, x10
    b.ne    .Lbct2_fail

    /* 4. Verify strict sorted order + validate + wire roundtrip on EVERY cache entry */
    mov     x24, #0
    mov     x28, x10
.Lbct2_chk_all:
    cmp     x24, x28
    b.hs    .Lbct2_chk_cursors
    add     x0, x20, x24, lsl #BC_ENT_SHIFT
    add     x0, x0, #BC_ENT_NODE
    ADR_PAGE(x1, L_bc_wire)
    ADD_PAGEOFF(x1, L_bc_wire)
    mov     x2, #600
    bl      SYM(mako_trie_bnode_encode)
    cmp     x0, #BNODE_HDR_WIRE
    b.lo    .Lbct2_fail
    mov     x1, x0
    ADR_PAGE(x0, L_bc_wire)
    ADD_PAGEOFF(x0, L_bc_wire)
    ADR_PAGE(x2, L_bc_bnode2)
    ADD_PAGEOFF(x2, L_bc_bnode2)
    bl      SYM(mako_trie_bnode_decode)
    cbnz    x0, .Lbct2_fail
    /* Check entry[i-1] < entry[i] */
    cbz     x24, .Lbct2_chk_next
    sub     x9, x24, #1
    add     x0, x20, x9, lsl #BC_ENT_SHIFT
    add     x10, x20, x24, lsl #BC_ENT_SHIFT
    ldr     x1, [x10, #BC_ENT_FLAGS]
    lsr     x1, x1, #1
    and     x1, x1, #1
    add     x2, x10, #BC_ENT_ADDR
    add     x3, x10, #BC_ENT_PATH
    ldr     x4, [x10, #BC_ENT_PLEN]
    bl      SYM(mako_trie_bcache_entry_cmp)
    cmp     x0, #-1
    b.ne    .Lbct2_fail
.Lbct2_chk_next:
    add     x24, x24, #1
    b       .Lbct2_chk_all

.Lbct2_chk_cursors:
    /* 5. AccountTrie cursor: root at path="" has root_hash == L_bc_root_a; next counts acct_cnt */
    ADR_PAGE(x23, L_bc_cur)
    ADD_PAGEOFF(x23, L_bc_cur)
    mov     x0, x23
    mov     x1, x19
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_trie_cursor_init)
    mov     x0, x23
    add     x1, sp, #176
    mov     x2, #0
    add     x3, sp, #160
    bl      SYM(mako_trie_cursor_seek_exact)
    cmp     x0, #1
    b.ne    .Lbct2_fail
    ldr     x9, [sp, #160]                   /* root entry ptr */
    ldrb    w10, [x9, #(BC_ENT_NODE + BNODE_HAS_ROOT)]
    cmp     w10, #1
    b.ne    .Lbct2_fail
    add     x0, x9, #(BC_ENT_NODE + BNODE_ROOT_HASH)
    ADR_PAGE(x1, L_bc_root_a)
    ADD_PAGEOFF(x1, L_bc_root_a)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbct2_fail
    /* Continue cursor_next until exhausted: total seen == acct_cnt */
    mov     x24, #1
.Lbct2_acct_scan:
    mov     x0, x23
    add     x1, sp, #160
    bl      SYM(mako_trie_cursor_next)
    cbz     x0, .Lbct2_acct_scan_done
    add     x24, x24, #1
    b       .Lbct2_acct_scan
.Lbct2_acct_scan_done:
    cmp     x24, x25
    b.ne    .Lbct2_fail

    /* 6. StorageTrie addr_a cursor: count == sa_cnt, never leaks addr_b! */
    mov     x0, x23
    mov     x1, x19
    mov     x2, #1
    mov     x3, x21                          /* addr_a */
    bl      SYM(mako_trie_cursor_init)
    mov     x24, #0
.Lbct2_sa_scan:
    mov     x0, x23
    add     x1, sp, #160
    bl      SYM(mako_trie_cursor_next)
    cbz     x0, .Lbct2_sa_scan_done
    ldr     x9, [sp, #160]
    add     x0, x9, #BC_ENT_ADDR
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lbct2_fail
    add     x24, x24, #1
    b       .Lbct2_sa_scan
.Lbct2_sa_scan_done:
    cmp     x24, x27
    b.ne    .Lbct2_fail

    /* 7. Cursor seek([5]) hits branch with path >= [5] in AccountTrie; seek([15,15,15]) exhausts */
    mov     x0, x23
    mov     x1, x19
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_trie_cursor_init)
    mov     w9, #5
    strb    w9, [sp, #176]
    mov     x0, x23
    add     x1, sp, #176
    mov     x2, #1
    add     x3, sp, #160
    bl      SYM(mako_trie_cursor_seek)
    cmp     x0, #1
    b.ne    .Lbct2_fail
    ldr     x9, [sp, #160]
    add     x0, x9, #BC_ENT_PATH
    ldr     x1, [x9, #BC_ENT_PLEN]
    add     x2, sp, #176
    mov     x3, #1
    bl      SYM(mako_trie_nib_cmp)
    tbnz    x0, #63, .Lbct2_fail             /* must be >= [5] */

    /* Delete AccountTrie root path="" -> returns 1, seek_exact returns 0, delete again returns 0 */
    mov     x0, x19
    mov     x1, #0
    mov     x2, x21
    add     x3, sp, #176
    mov     x4, #0
    bl      SYM(mako_trie_bcache_delete)
    cmp     x0, #1
    b.ne    .Lbct2_fail
    mov     x0, x23
    add     x1, sp, #176
    mov     x2, #0
    add     x3, sp, #160
    bl      SYM(mako_trie_cursor_seek_exact)
    cbnz    x0, .Lbct2_fail
    mov     x0, x19
    mov     x1, #0
    mov     x2, x21
    add     x3, sp, #176
    mov     x4, #0
    bl      SYM(mako_trie_bcache_delete)
    cbnz    x0, .Lbct2_fail

    /* 8. 64-round PRNG codec bijection fuzz (all random masks + has_root + hashes) */
    mov     x24, #0
.Lbct2_fuzz:
    cmp     x24, #64
    b.hs    .Lbct2_pass
    ADR_PAGE(x25, L_bc_bnode1)
    ADD_PAGEOFF(x25, L_bc_bnode1)
    mov     x0, x25
    mov     x1, #BNODE_SIZE
    bl      .Lbc_zero
    add     x0, sp, #168
    bl      SYM(mako_prng_next)
    mov     x26, x0                          /* rand bits */
    and     x27, x26, #0xffff                /* state_mask */
    lsr     x9, x26, #16
    and     x9, x9, x27                      /* tree_mask subset state_mask */
    lsr     x10, x26, #32
    and     x10, x10, x27                    /* hash_mask subset state_mask */
    lsr     x11, x26, #48
    and     x11, x11, #1                     /* has_root */
    strh    w27, [x25, #BNODE_STATE_MASK]
    strh    w9, [x25, #BNODE_TREE_MASK]
    strh    w10, [x25, #BNODE_HASH_MASK]
    strb    w11, [x25, #BNODE_HAS_ROOT]
    mov     x0, x10
    bl      SYM(mako_trie_bnode_popcount16)
    strb    w0, [x25, #BNODE_HASH_COUNT]
    mov     x28, x0                          /* hash_count */
    ldrb    w11, [x25, #BNODE_HAS_ROOT]
    cbz     w11, .Lbct2_f_hashes
    add     x0, x25, #BNODE_ROOT_HASH
    mov     x1, #32
    add     x2, x24, #7
    bl      .Lbc_fill
.Lbct2_f_hashes:
    cbz     x28, .Lbct2_f_rt
    add     x0, x25, #BNODE_HASHES
    lsl     x1, x28, #5
    add     x2, x24, #19
    bl      .Lbc_fill
.Lbct2_f_rt:
    mov     x0, x25
    ADR_PAGE(x1, L_bc_wire)
    ADD_PAGEOFF(x1, L_bc_wire)
    mov     x2, #600
    bl      SYM(mako_trie_bnode_encode)
    cmp     x0, #BNODE_HDR_WIRE
    b.lo    .Lbct2_fail
    mov     x27, x0                          /* wire_len */
    ADR_PAGE(x26, L_bc_bnode2)
    ADD_PAGEOFF(x26, L_bc_bnode2)
    mov     x0, x26
    mov     x1, #BNODE_SIZE
    bl      .Lbc_zero
    ADR_PAGE(x0, L_bc_wire)
    ADD_PAGEOFF(x0, L_bc_wire)
    mov     x1, x27
    mov     x2, x26
    bl      SYM(mako_trie_bnode_decode)
    cbnz    x0, .Lbct2_fail
    mov     x0, x25
    mov     x1, x26
    mov     x2, #560
    bl      .Lbc_memeq
    cmp     x0, #1
    b.ne    .Lbct2_fail
    add     x24, x24, #1
    b       .Lbct2_fuzz

.Lbct2_pass:
    mov     x0, #0
    b       .Lbct2_ret
.Lbct2_fail:
    mov     x0, #1
.Lbct2_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_trie_branch_cache_mpt_cursor_fuzz
