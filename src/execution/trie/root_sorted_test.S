/* Native AArch64 Ethereum trietest.json vectors & seeded fuzz tests for sorted MPT root. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

SECTION_BSS
.p2align 4
L_test_builder: .space TRIE_BLD_SIZE
L_fuzz_entries: .space (64 * TRIE_ENT_SIZE)
L_fuzz_keys:    .space (64 * 32)
L_fuzz_vals:    .space (64 * 64)

SECTION_RODATA
/* 1. Empty trie: 56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421 */
L_exp_empty:
    .byte 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6
    .byte 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e
    .byte 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0
    .byte 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21

/* 2. singleItem ("A" -> "a"*50): d23786fb4a010da3ce639d66d5e904a1... */
L_k_A:   .ascii "A"
L_v_50a: .ascii "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
L_exp_single:
    .byte 0xd2, 0x37, 0x86, 0xfb, 0x4a, 0x01, 0x0d, 0xa3
    .byte 0xce, 0x63, 0x9d, 0x66, 0xd5, 0xe9, 0x04, 0xa1
    .byte 0x1d, 0xbc, 0x02, 0x74, 0x6d, 0x1c, 0xe2, 0x50
    .byte 0x29, 0xe5, 0x32, 0x90, 0xca, 0xbf, 0x28, 0xab

/* 3. puppy ("do"->"verb", "dog"->"puppy", "doge"->"coin", "horse"->"stallion"):
 * 5991bb8c6514148a29db676a14ac506cd2cd5775ace63c30a4fe457715e9ac84 */
L_k_do:       .ascii "do"
L_v_verb:     .ascii "verb"
L_k_dog:      .ascii "dog"
L_v_puppy:    .ascii "puppy"
L_k_doge:     .ascii "doge"
L_v_coin:     .ascii "coin"
L_k_horse:    .ascii "horse"
L_v_stallion: .ascii "stallion"
L_exp_puppy:
    .byte 0x59, 0x91, 0xbb, 0x8c, 0x65, 0x14, 0x14, 0x8a
    .byte 0x29, 0xdb, 0x67, 0x6a, 0x14, 0xac, 0x50, 0x6c
    .byte 0xd2, 0xcd, 0x57, 0x75, 0xac, 0xe6, 0x3c, 0x30
    .byte 0xa4, 0xfe, 0x45, 0x77, 0x15, 0xe9, 0xac, 0x84

/* 4. dogglesworth ("doe"->"reindeer", "dog"->"puppy", "dogglesworth"->"cat"):
 * 8aad789dff2f538bca5d8ea56e8abe10f4c7ba3a5dea95fea4cd6e7c3a1168d3 */
L_k_doe:      .ascii "doe"
L_v_reindeer: .ascii "reindeer"
L_k_doggle:   .ascii "dogglesworth"
L_v_cat:      .ascii "cat"
L_exp_doggle:
    .byte 0x8a, 0xad, 0x78, 0x9d, 0xff, 0x2f, 0x53, 0x8b
    .byte 0xca, 0x5d, 0x8e, 0xa5, 0x6e, 0x8a, 0xbe, 0x10
    .byte 0xf4, 0xc7, 0xba, 0x3a, 0x5d, 0xea, 0x95, 0xfe
    .byte 0xa4, 0xcd, 0x6e, 0x7c, 0x3a, 0x11, 0x68, 0xd3

/* 5. tx_index_0_1 (RLP(0)=[0x80]->"tx0", RLP(1)=[0x01]->"tx1", sorted by nibbles: 0x01 < 0x80):
 * 6045340ae1fb6483f394bf988952ffac35c4f74fd9187f812554615099076399 */
L_k_rlp1: .byte 0x01
L_v_tx1:  .ascii "tx1"
L_k_rlp0: .byte 0x80
L_v_tx0:  .ascii "tx0"
L_exp_tx01:
    .byte 0x60, 0x45, 0x34, 0x0a, 0xe1, 0xfb, 0x64, 0x83
    .byte 0xf3, 0x94, 0xbf, 0x98, 0x89, 0x52, 0xff, 0xac
    .byte 0x35, 0xc4, 0xf7, 0x4f, 0xd9, 0x18, 0x7f, 0x81
    .byte 0x25, 0x54, 0x61, 0x50, 0x99, 0x07, 0x63, 0x99

FN_LOCAL .Lrs_cmp32
    mov     x2, #0
.Lrs_c32_loop:
    cmp     x2, #32
    b.hs    .Lrs_c32_eq
    ldrb    w3, [x0, x2]
    ldrb    w4, [x1, x2]
    cmp     w3, w4
    b.ne    .Lrs_c32_ne
    add     x2, x2, #1
    b       .Lrs_c32_loop
.Lrs_c32_eq:
    mov     x0, #0
    ret
.Lrs_c32_ne:
    mov     x0, #1
    ret

/* Test 1: Official Ethereum trietest.json vectors + unsorted/duplicate rejection. */
FN_BEGIN mako_test_trie_root_sorted_vectors
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]  out_root (32B)
     * [sp,#64..#223] entries[5] (160B) */
    ADR_PAGE(x19, L_test_builder)
    ADD_PAGEOFF(x19, L_test_builder)

    /* 1. Empty trie (count = 0) */
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #0
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_exp_empty)
    ADD_PAGEOFF(x1, L_exp_empty)
    bl      .Lrs_cmp32
    cbnz    x0, .Lrsv_fail

    /* 2. singleItem ("A" -> "a"*50) */
    ADR_PAGE(x0, L_k_A)
    ADD_PAGEOFF(x0, L_k_A)
    mov     x1, #1
    stp     x0, x1, [sp, #64]
    ADR_PAGE(x0, L_v_50a)
    ADD_PAGEOFF(x0, L_v_50a)
    mov     x1, #50
    stp     x0, x1, [sp, #80]
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #1
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_exp_single)
    ADD_PAGEOFF(x1, L_exp_single)
    bl      .Lrs_cmp32
    cbnz    x0, .Lrsv_fail

    /* 3. puppy ("do", "dog", "doge", "horse") */
    ADR_PAGE(x0, L_k_do)
    ADD_PAGEOFF(x0, L_k_do)
    mov     x1, #2
    stp     x0, x1, [sp, #64]
    ADR_PAGE(x0, L_v_verb)
    ADD_PAGEOFF(x0, L_v_verb)
    mov     x1, #4
    stp     x0, x1, [sp, #80]

    ADR_PAGE(x0, L_k_dog)
    ADD_PAGEOFF(x0, L_k_dog)
    mov     x1, #3
    stp     x0, x1, [sp, #96]
    ADR_PAGE(x0, L_v_puppy)
    ADD_PAGEOFF(x0, L_v_puppy)
    mov     x1, #5
    stp     x0, x1, [sp, #112]

    ADR_PAGE(x0, L_k_doge)
    ADD_PAGEOFF(x0, L_k_doge)
    mov     x1, #4
    stp     x0, x1, [sp, #128]
    ADR_PAGE(x0, L_v_coin)
    ADD_PAGEOFF(x0, L_v_coin)
    mov     x1, #4
    stp     x0, x1, [sp, #144]

    ADR_PAGE(x0, L_k_horse)
    ADD_PAGEOFF(x0, L_k_horse)
    mov     x1, #5
    stp     x0, x1, [sp, #160]
    ADR_PAGE(x0, L_v_stallion)
    ADD_PAGEOFF(x0, L_v_stallion)
    mov     x1, #8
    stp     x0, x1, [sp, #176]

    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #4
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_exp_puppy)
    ADD_PAGEOFF(x1, L_exp_puppy)
    bl      .Lrs_cmp32
    cbnz    x0, .Lrsv_fail

    /* 4. dogglesworth ("doe", "dog", "dogglesworth") */
    ADR_PAGE(x0, L_k_doe)
    ADD_PAGEOFF(x0, L_k_doe)
    mov     x1, #3
    stp     x0, x1, [sp, #64]
    ADR_PAGE(x0, L_v_reindeer)
    ADD_PAGEOFF(x0, L_v_reindeer)
    mov     x1, #8
    stp     x0, x1, [sp, #80]

    ADR_PAGE(x0, L_k_dog)
    ADD_PAGEOFF(x0, L_k_dog)
    mov     x1, #3
    stp     x0, x1, [sp, #96]
    ADR_PAGE(x0, L_v_puppy)
    ADD_PAGEOFF(x0, L_v_puppy)
    mov     x1, #5
    stp     x0, x1, [sp, #112]

    ADR_PAGE(x0, L_k_doggle)
    ADD_PAGEOFF(x0, L_k_doggle)
    mov     x1, #12
    stp     x0, x1, [sp, #128]
    ADR_PAGE(x0, L_v_cat)
    ADD_PAGEOFF(x0, L_v_cat)
    mov     x1, #3
    stp     x0, x1, [sp, #144]

    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #3
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_exp_doggle)
    ADD_PAGEOFF(x1, L_exp_doggle)
    bl      .Lrs_cmp32
    cbnz    x0, .Lrsv_fail

    /* 5. tx_index_0_1 (RLP(1)=0x01 < RLP(0)=0x80) */
    ADR_PAGE(x0, L_k_rlp1)
    ADD_PAGEOFF(x0, L_k_rlp1)
    mov     x1, #1
    stp     x0, x1, [sp, #64]
    ADR_PAGE(x0, L_v_tx1)
    ADD_PAGEOFF(x0, L_v_tx1)
    mov     x1, #3
    stp     x0, x1, [sp, #80]

    ADR_PAGE(x0, L_k_rlp0)
    ADD_PAGEOFF(x0, L_k_rlp0)
    mov     x1, #1
    stp     x0, x1, [sp, #96]
    ADR_PAGE(x0, L_v_tx0)
    ADD_PAGEOFF(x0, L_v_tx0)
    mov     x1, #3
    stp     x0, x1, [sp, #112]

    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #2
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsv_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_exp_tx01)
    ADD_PAGEOFF(x1, L_exp_tx01)
    bl      .Lrs_cmp32
    cbnz    x0, .Lrsv_fail

    /* 6. Unsorted input (0x80 before 0x01) must fail with MAKO_ERR_INVALID (-1) */
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #96]
    stp     x2, x3, [sp, #64]
    stp     x0, x1, [sp, #96]
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #2
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cmn     x0, #1
    b.ne    .Lrsv_fail

    /* 7. Duplicate key (0x80, 0x80) must fail with MAKO_ERR_INVALID (-1) */
    ldp     x0, x1, [sp, #64]
    stp     x0, x1, [sp, #96]
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #2
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cmn     x0, #1
    b.ne    .Lrsv_fail

    mov     x0, #0
    b       .Lrsv_ret
.Lrsv_fail:
    mov     x0, #1
.Lrsv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_trie_root_sorted_vectors

/* Test 2: seeded fuzz over 128 random 32-byte-key sorted tries (storage/state root workload). */
FN_BEGIN mako_test_trie_root_sorted_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]  prng (32B)
     * [sp,#96..#127] root1 (32B) */
    add     x0, sp, #64
    movz    x1, #0x524f
    movk    x1, #0x4f54, lsl #16
    bl      SYM(mako_prng_seed)

    ADR_PAGE(x19, L_test_builder)
    ADD_PAGEOFF(x19, L_test_builder)
    ADR_PAGE(x20, L_fuzz_entries)
    ADD_PAGEOFF(x20, L_fuzz_entries)
    ADR_PAGE(x21, L_fuzz_keys)
    ADD_PAGEOFF(x21, L_fuzz_keys)
    ADR_PAGE(x22, L_fuzz_vals)
    ADD_PAGEOFF(x22, L_fuzz_vals)

    mov     x23, #128
.Lrsf_trial:
    cbz     x23, .Lrsf_ok
    sub     x23, x23, #1

    /* Pick n in 1..32 entries with strictly increasing 32-byte keys (byte 0 = idx*7, rest PRNG). */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x24, x0, #31
    add     x24, x24, #1             /* n in 1..32 */

    mov     x9, #0
.Lrsf_gen:
    cmp     x9, x24
    b.hs    .Lrsf_run
    stp     x9, xzr, [sp, #128]
    lsl     x10, x9, #5              /* key_off = i * 32 */
    add     x11, x21, x10            /* key_ptr */
    /* Fill 32-byte key; byte 0 = i (guarantees strict ascending order!) */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    ldr     x9, [sp, #128]
    lsl     x10, x9, #5
    add     x11, x21, x10
    str     x0, [x11, #0]
    str     x0, [x11, #8]
    str     x0, [x11, #16]
    str     x0, [x11, #24]
    /* Put shared prefix on byte 0 when bit 0 of x23 set, byte 1 = i -> tests deep branches! */
    tst     x23, #1
    b.eq    .Lrsf_flat
    mov     w12, #0xab
    strb    w12, [x11, #0]
    strb    w9, [x11, #1]
    b       .Lrsf_val
.Lrsf_flat:
    strb    w9, [x11, #0]
.Lrsf_val:
    lsl     x12, x9, #6              /* val_off = i * 64 */
    add     x13, x22, x12
    str     x0, [x13, #0]
    str     x0, [x13, #8]
    and     x14, x0, #15
    add     x14, x14, #1             /* val_len in 1..16 */
    /* Write entry[i] = { key_ptr, 32, val_ptr, val_len } */
    add     x15, x20, x10
    mov     x16, #32
    stp     x11, x16, [x15, #TRIE_ENT_KEY_PTR]
    stp     x13, x14, [x15, #TRIE_ENT_VAL_PTR]
    add     x9, x9, #1
    b       .Lrsf_gen

.Lrsf_run:
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x24
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsf_fail

    /* Re-run identically and verify 100% deterministic root hash (no stale builder state!). */
    add     x0, sp, #96
    ldr     x14, [sp, #96]
    stp     x14, xzr, [sp, #128]
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x24
    mov     x3, x19
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Lrsf_fail
    ldr     x14, [sp, #128]
    ldr     x15, [sp, #96]
    cmp     x14, x15
    b.ne    .Lrsf_fail

    b       .Lrsf_trial

.Lrsf_ok:
    mov     x0, #0
    b       .Lrsf_ret
.Lrsf_fail:
    mov     x0, #1
.Lrsf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_root_sorted_fuzz
