/* Native AArch64 tests & 256-op differential fuzzing of mutable MPT vs sorted-root oracle. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

#define TEST_MAX_NODES 256

SECTION_BSS
.p2align 4
L_mpt_hdr:      .space MPT_SIZE
L_mpt_nodes:    .space (TEST_MAX_NODES * MPT_NODE_SIZE)
L_oracle_bld:   .space TRIE_BLD_SIZE
L_oracle_ents:  .space (16 * TRIE_ENT_SIZE)
/* Reference map: 16 slots, each { u64 live, u64 klen, u64 vlen, u8 key[8], u8 val[32] } = 64B */
L_ref_map:      .space (16 * 64)

SECTION_RODATA
L_m_exp_empty:
    .byte 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6
    .byte 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e
    .byte 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0
    .byte 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21

L_m_exp_puppy:
    .byte 0x59, 0x91, 0xbb, 0x8c, 0x65, 0x14, 0x14, 0x8a
    .byte 0x29, 0xdb, 0x67, 0x6a, 0x14, 0xac, 0x50, 0x6c
    .byte 0xd2, 0xcd, 0x57, 0x75, 0xac, 0xe6, 0x3c, 0x30
    .byte 0xa4, 0xfe, 0x45, 0x77, 0x15, 0xe9, 0xac, 0x84

L_m_exp_doggle:
    .byte 0x8a, 0xad, 0x78, 0x9d, 0xff, 0x2f, 0x53, 0x8b
    .byte 0xca, 0x5d, 0x8e, 0xa5, 0x6e, 0x8a, 0xbe, 0x10
    .byte 0xf4, 0xc7, 0xba, 0x3a, 0x5d, 0xea, 0x95, 0xfe
    .byte 0xa4, 0xcd, 0x6e, 0x7c, 0x3a, 0x11, 0x68, 0xd3

L_mk_do:       .ascii "do"
L_mv_verb:     .ascii "verb"
L_mk_dog:      .ascii "dog"
L_mv_puppy:    .ascii "puppy"
L_mk_doge:     .ascii "doge"
L_mv_coin:     .ascii "coin"
L_mk_horse:    .ascii "horse"
L_mv_stallion: .ascii "stallion"
L_mk_doe:      .ascii "doe"
L_mv_reindeer: .ascii "reindeer"
L_mk_doggle:   .ascii "dogglesworth"
L_mv_cat:      .ascii "cat"
L_mv_alt:      .ascii "updated_val"

/* 16 fixed prefix-heavy test keys (sorted lexicographically by byte!) for differential fuzzing:
 *   0: "" (0B)         1: [0x01] (1B)      2: [0x01,0x00]     3: [0x01,0x02]
 *   4: [0x01,0x02,0x34] 5: [0x01,0x02,0x35] 6: [0x01,0x0f]    7: [0x02]
 *   8: [0x64]          9: [0x64,0x6f]     10: [0x64,0x6f,0x65] 11: [0x64,0x6f,0x67]
 *  12: [0x64,0x6f,0x67,0x65] 13: [0x68,0x6f] 14: [0xaa,0xbb,0xcc,0xdd] 15: [0xff,0xfe]
 * Table stride = 8 bytes: byte 0 = len, bytes 1..7 = key bytes. */
L_fuzz_ktbl:
    .byte 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 1, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 2, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 2, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 3, 0x01, 0x02, 0x34, 0x00, 0x00, 0x00, 0x00
    .byte 3, 0x01, 0x02, 0x35, 0x00, 0x00, 0x00, 0x00
    .byte 2, 0x01, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 1, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 1, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 2, 0x64, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 3, 0x64, 0x6f, 0x65, 0x00, 0x00, 0x00, 0x00
    .byte 3, 0x64, 0x6f, 0x67, 0x00, 0x00, 0x00, 0x00
    .byte 4, 0x64, 0x6f, 0x67, 0x65, 0x00, 0x00, 0x00
    .byte 2, 0x68, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 4, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00
    .byte 2, 0xff, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00

FN_LOCAL .Lmpt_cmp
    mov     x3, #0
.Lmpt_c_loop:
    cmp     x3, x2
    b.hs    .Lmpt_c_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lmpt_c_ne
    add     x3, x3, #1
    b       .Lmpt_c_loop
.Lmpt_c_eq:
    mov     x0, #0
    ret
.Lmpt_c_ne:
    mov     x0, #1
    ret

/* Test 1: Unordered insert, get, update, delete, full freelist reclaim, Ethereum vectors. */
FN_BEGIN mako_test_trie_mpt_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]  root_out (32B)
     * [sp,#64..#127] val_out (64B) */
    ADR_PAGE(x19, L_mpt_hdr)
    ADD_PAGEOFF(x19, L_mpt_hdr)
    ADR_PAGE(x20, L_mpt_nodes)
    ADD_PAGEOFF(x20, L_mpt_nodes)

    mov     x0, x19
    mov     x1, x20
    mov     x2, #TEST_MAX_NODES
    bl      SYM(mako_mpt_init)

    /* Empty root check */
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_exp_empty)
    ADD_PAGEOFF(x1, L_m_exp_empty)
    mov     x2, #32
    bl      .Lmpt_cmp
    cbnz    x0, .Lmv_fail

    /* Insert "puppy" vector in REVERSE order: horse, doge, dog, do */
    mov     x0, x19
    ADR_PAGE(x1, L_mk_horse)
    ADD_PAGEOFF(x1, L_mk_horse)
    mov     x2, #5
    ADR_PAGE(x3, L_mv_stallion)
    ADD_PAGEOFF(x3, L_mv_stallion)
    mov     x4, #8
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_doge)
    ADD_PAGEOFF(x1, L_mk_doge)
    mov     x2, #4
    ADR_PAGE(x3, L_mv_coin)
    ADD_PAGEOFF(x3, L_mv_coin)
    mov     x4, #4
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_dog)
    ADD_PAGEOFF(x1, L_mk_dog)
    mov     x2, #3
    ADR_PAGE(x3, L_mv_puppy)
    ADD_PAGEOFF(x3, L_mv_puppy)
    mov     x4, #5
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_do)
    ADD_PAGEOFF(x1, L_mk_do)
    mov     x2, #2
    ADR_PAGE(x3, L_mv_verb)
    ADD_PAGEOFF(x3, L_mv_verb)
    mov     x4, #4
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    /* Verify exact puppy root hash (uncached + cached second call) */
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_exp_puppy)
    ADD_PAGEOFF(x1, L_m_exp_puppy)
    mov     x2, #32
    bl      .Lmpt_cmp
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_exp_puppy)
    ADD_PAGEOFF(x1, L_m_exp_puppy)
    mov     x2, #32
    bl      .Lmpt_cmp
    cbnz    x0, .Lmv_fail

    /* Verify get("dog") == "puppy" and get("doe") == NOT_FOUND */
    mov     x0, x19
    ADR_PAGE(x1, L_mk_dog)
    ADD_PAGEOFF(x1, L_mk_dog)
    mov     x2, #3
    add     x3, sp, #64
    mov     x4, #64
    bl      SYM(mako_mpt_get)
    cmp     x0, #5
    b.ne    .Lmv_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_mv_puppy)
    ADD_PAGEOFF(x1, L_mv_puppy)
    mov     x2, #5
    bl      .Lmpt_cmp
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_doe)
    ADD_PAGEOFF(x1, L_mk_doe)
    mov     x2, #3
    add     x3, sp, #64
    mov     x4, #64
    bl      SYM(mako_mpt_get)
    cmn     x0, #13
    b.ne    .Lmv_fail

    /* Delete all 4 keys -> must return EMPTY_TRIE_ROOT and reclaim all arena nodes! */
    mov     x0, x19
    ADR_PAGE(x1, L_mk_dog)
    ADD_PAGEOFF(x1, L_mk_dog)
    mov     x2, #3
    bl      SYM(mako_mpt_delete)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_do)
    ADD_PAGEOFF(x1, L_mk_do)
    mov     x2, #2
    bl      SYM(mako_mpt_delete)
    cbnz    x0, .Lmv_fail

    /* Insert with val_len=0 must delete "doge" */
    mov     x0, x19
    ADR_PAGE(x1, L_mk_doge)
    ADD_PAGEOFF(x1, L_mk_doge)
    mov     x2, #4
    ADR_PAGE(x3, L_mv_coin)
    ADD_PAGEOFF(x3, L_mv_coin)
    mov     x4, #0
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_horse)
    ADD_PAGEOFF(x1, L_mk_horse)
    mov     x2, #5
    bl      SYM(mako_mpt_delete)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_exp_empty)
    ADD_PAGEOFF(x1, L_m_exp_empty)
    mov     x2, #32
    bl      .Lmpt_cmp
    cbnz    x0, .Lmv_fail

    /* Check full arena reclamation: avail_nodes == TEST_MAX_NODES and count == 0 */
    mov     x0, x19
    bl      SYM(mako_mpt_avail_nodes)
    cmp     x0, #TEST_MAX_NODES
    b.ne    .Lmv_fail
    ldr     x0, [x19, #MPT_COUNT]
    cbnz    x0, .Lmv_fail

    /* Build "dogglesworth" out of order, overwrite "dog", restore "dog", check root */
    mov     x0, x19
    ADR_PAGE(x1, L_mk_doggle)
    ADD_PAGEOFF(x1, L_mk_doggle)
    mov     x2, #12
    ADR_PAGE(x3, L_mv_cat)
    ADD_PAGEOFF(x3, L_mv_cat)
    mov     x4, #3
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_doe)
    ADD_PAGEOFF(x1, L_mk_doe)
    mov     x2, #3
    ADR_PAGE(x3, L_mv_reindeer)
    ADD_PAGEOFF(x3, L_mv_reindeer)
    mov     x4, #8
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_dog)
    ADD_PAGEOFF(x1, L_mk_dog)
    mov     x2, #3
    ADR_PAGE(x3, L_mv_alt)
    ADD_PAGEOFF(x3, L_mv_alt)
    mov     x4, #11
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_mk_dog)
    ADD_PAGEOFF(x1, L_mk_dog)
    mov     x2, #3
    ADR_PAGE(x3, L_mv_puppy)
    ADD_PAGEOFF(x3, L_mv_puppy)
    mov     x4, #5
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmv_fail

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_exp_doggle)
    ADD_PAGEOFF(x1, L_m_exp_doggle)
    mov     x2, #32
    bl      .Lmpt_cmp
    cbnz    x0, .Lmv_fail

    mov     x0, #0
    b       .Lmv_ret
.Lmv_fail:
    mov     x0, #1
.Lmv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_mpt_vectors

/* Test 2: 256-op seeded differential fuzz comparing mutable MPT against sorted-root oracle! */
FN_BEGIN mako_test_trie_mpt_fuzz_vs_sorted
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]  prng (32B)
     * [sp,#112..#143] mpt_root (32B)
     * [sp,#144..#175] oracle_root (32B)
     * [sp,#176..#223] get_buf (48B) */
    add     x0, sp, #80
    movz    x1, #0x4d50
    movk    x1, #0x5431, lsl #16
    bl      SYM(mako_prng_seed)

    ADR_PAGE(x19, L_mpt_hdr)
    ADD_PAGEOFF(x19, L_mpt_hdr)
    ADR_PAGE(x20, L_mpt_nodes)
    ADD_PAGEOFF(x20, L_mpt_nodes)
    ADR_PAGE(x21, L_ref_map)
    ADD_PAGEOFF(x21, L_ref_map)
    ADR_PAGE(x22, L_fuzz_ktbl)
    ADD_PAGEOFF(x22, L_fuzz_ktbl)

    mov     x0, x19
    mov     x1, x20
    mov     x2, #TEST_MAX_NODES
    bl      SYM(mako_mpt_init)

    /* Zero L_ref_map (16 * 64 = 1024B). */
    mov     x0, #0
.Lmf_zmap:
    str     xzr, [x21, x0]
    add     x0, x0, #8
    cmp     x0, #1024
    b.lo    .Lmf_zmap

    mov     x23, #256
.Lmf_step:
    cbz     x23, .Lmf_ok
    sub     x23, x23, #1

    /* Pick random slot s in 0..15 and op (0..1 = insert/update, 2 = delete). */
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    and     x24, x0, #15             /* slot s (0..15) */
    lsr     x25, x0, #4
    and     x25, x25, #3             /* op: 3 -> delete, 0..2 -> insert/update */

    /* Lookup key (kptr = ktbl + s*8 + 1, klen = ktbl[s*8]) and ref entry (ref_map + s*64). */
    add     x9, x22, x24, lsl #3
    ldrb    w26, [x9, #0]            /* klen */
    add     x1, x9, #1               /* kptr */
    add     x10, x21, x24, lsl #6    /* ref_slot ptr */

    cmp     x25, #3
    b.eq    .Lmf_do_del

    /* Generate random val_len in 1..32 and fill ref_slot.val (offset +32). */
    lsr     x11, x0, #8
    and     x11, x11, #31
    add     x11, x11, #1             /* vlen in 1..32 */
    mov     x12, #1
    str     x12, [x10, #0]           /* live = 1 */
    str     x26, [x10, #8]           /* klen */
    str     x11, [x10, #16]          /* vlen */
    str     x0, [x10, #32]
    eor     x13, x0, x23
    str     x13, [x10, #40]
    add     x14, x0, x24
    str     x14, [x10, #48]
    ror     x15, x0, #17
    str     x15, [x10, #56]

    mov     x0, x19
    /* x1 = kptr */
    mov     x2, x26
    add     x3, x10, #32
    mov     x4, x11
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmf_fail
    b       .Lmf_verify

.Lmf_do_del:
    str     xzr, [x10, #0]           /* live = 0 */
    mov     x0, x19
    /* x1 = kptr */
    mov     x2, x26
    bl      SYM(mako_mpt_delete)
    cbnz    x0, .Lmf_fail

.Lmf_verify:
    /* Build sorted oracle entries from live slots 0..15 (ktbl is already sorted!) + check get(). */
    ADR_PAGE(x24, L_oracle_ents)
    ADD_PAGEOFF(x24, L_oracle_ents)
    mov     x25, #0                  /* live_count */
    mov     x26, #0                  /* s = 0..15 */
.Lmf_chk_slot:
    cmp     x26, #16
    b.hs    .Lmf_chk_root
    add     x9, x22, x26, lsl #3
    ldrb    w2, [x9, #0]             /* klen */
    add     x1, x9, #1               /* kptr */
    add     x10, x21, x26, lsl #6    /* ref_slot */
    ldr     x11, [x10, #0]           /* live */
    stp     x1, x2, [sp, #224]
    mov     x0, x19
    add     x3, sp, #176
    mov     x4, #48
    bl      SYM(mako_mpt_get)
    add     x10, x21, x26, lsl #6
    ldr     x11, [x10, #0]
    cbz     x11, .Lmf_expect_nf
    /* Expect live: len == vlen and bytes match */
    ldr     x12, [x10, #16]
    cmp     x0, x12
    b.ne    .Lmf_fail
    add     x0, sp, #176
    add     x1, x10, #32
    mov     x2, x12
    bl      .Lmpt_cmp
    cbnz    x0, .Lmf_fail
    /* Append to oracle entries[live_count] */
    ldp     x1, x2, [sp, #224]
    add     x10, x21, x26, lsl #6
    add     x3, x10, #32
    ldr     x4, [x10, #16]
    add     x13, x24, x25, lsl #5
    stp     x1, x2, [x13, #TRIE_ENT_KEY_PTR]
    stp     x3, x4, [x13, #TRIE_ENT_VAL_PTR]
    add     x25, x25, #1
    b       .Lmf_next_slot
.Lmf_expect_nf:
    cmn     x0, #13
    b.ne    .Lmf_fail
.Lmf_next_slot:
    add     x26, x26, #1
    b       .Lmf_chk_slot

.Lmf_chk_root:
    /* Compare mpt->count == live_count */
    ldr     x0, [x19, #MPT_COUNT]
    cmp     x0, x25
    b.ne    .Lmf_fail

    /* Compute mutable MPT root */
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmf_fail

    /* Compute naive sorted-root oracle */
    add     x0, sp, #144
    mov     x1, x24
    mov     x2, x25
    ADR_PAGE(x3, L_oracle_bld)
    ADD_PAGEOFF(x3, L_oracle_bld)
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lmf_fail

    /* Require BIT-FOR-BIT EQUALITY of all 32 root hash bytes! */
    add     x0, sp, #112
    add     x1, sp, #144
    mov     x2, #32
    bl      .Lmpt_cmp
    cbnz    x0, .Lmf_fail
    b       .Lmf_step

.Lmf_ok:
    mov     x0, #0
    b       .Lmf_ret
.Lmf_fail:
    mov     x0, #1
.Lmf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_trie_mpt_fuzz_vs_sorted
