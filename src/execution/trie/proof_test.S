/* Native AArch64 tests & 256-trial fuzzing for MPT Merkle inclusion & exclusion proofs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

#define PTEST_MAX_NODES 256

SECTION_BSS
.p2align 4
L_pt_mpt:       .space MPT_SIZE
L_pt_nodes:     .space (PTEST_MAX_NODES * MPT_NODE_SIZE)
L_pt_slices:    .space (65 * SLICE_SIZE)
L_pt_arena:     .space 16384
L_pt_ref_map:   .space (16 * 64)

SECTION_RODATA
L_pk_do:       .ascii "do"
L_pv_verb:     .ascii "verb"
L_pk_dog:      .ascii "dog"
L_pv_puppy:    .ascii "puppy"
L_pk_doge:     .ascii "doge"
L_pv_coin:     .ascii "coin"
L_pk_horse:    .ascii "horse"
L_pv_stallion: .ascii "stallion"
L_pk_absent1:  .ascii "doe"
L_pk_absent2:  .ascii "doges"
L_pk_absent3:  .ascii "zebra"
L_pk_short:    .ascii "a"
L_pv_short:    .ascii "b"

/* 16 prefix-heavy keys (stride 8B: byte 0 = len, bytes 1..7 = key). */
L_pt_ktbl:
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

FN_LOCAL .Lpt_cmp
    mov     x3, #0
.Lptc_loop:
    cmp     x3, x2
    b.hs    .Lptc_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lptc_ne
    add     x3, x3, #1
    b       .Lptc_loop
.Lptc_eq:
    mov     x0, #0
    ret
.Lptc_ne:
    mov     x0, #1
    ret

/* Test 1: Inclusion, exclusion, inline-child, empty-trie, and tampered-proof rejection. */
FN_BEGIN mako_test_trie_proof_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: root[32], [sp,#80..#143]: out_val[64] */
    ADR_PAGE(x19, L_pt_mpt)
    ADD_PAGEOFF(x19, L_pt_mpt)
    ADR_PAGE(x20, L_pt_nodes)
    ADD_PAGEOFF(x20, L_pt_nodes)
    ADR_PAGE(x21, L_pt_slices)
    ADD_PAGEOFF(x21, L_pt_slices)
    ADR_PAGE(x22, L_pt_arena)
    ADD_PAGEOFF(x22, L_pt_arena)

    /* 1. Empty trie exclusion proof (count == 0) + wrong-root rejection */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #PTEST_MAX_NODES
    bl      SYM(mako_mpt_init)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pk_do)
    ADD_PAGEOFF(x1, L_pk_do)
    mov     x2, #2
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cbnz    x0, .Ltpv_fail

    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_do)
    ADD_PAGEOFF(x1, L_pk_do)
    mov     x2, #2
    mov     x3, x21
    mov     x4, #0
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cbnz    x0, .Ltpv_fail           /* 0 == exclusion proven */

    /* Tamper root byte -> empty proof must be REJECTED (-1)! */
    ldrb    w9, [sp, #48]
    eor     w9, w9, #1
    strb    w9, [sp, #48]
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_do)
    ADD_PAGEOFF(x1, L_pk_do)
    mov     x2, #2
    mov     x3, x21
    mov     x4, #0
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cmn     x0, #1
    b.ne    .Ltpv_fail

    /* 2. Build "puppy" trie (tests inline <32B leaves, branches with values, extensions!) */
    mov     x0, x19
    ADR_PAGE(x1, L_pk_do)
    ADD_PAGEOFF(x1, L_pk_do)
    mov     x2, #2
    ADR_PAGE(x3, L_pv_verb)
    ADD_PAGEOFF(x3, L_pv_verb)
    mov     x4, #4
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pk_dog)
    ADD_PAGEOFF(x1, L_pk_dog)
    mov     x2, #3
    ADR_PAGE(x3, L_pv_puppy)
    ADD_PAGEOFF(x3, L_pv_puppy)
    mov     x4, #5
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pk_doge)
    ADD_PAGEOFF(x1, L_pk_doge)
    mov     x2, #4
    ADR_PAGE(x3, L_pv_coin)
    ADD_PAGEOFF(x3, L_pv_coin)
    mov     x4, #4
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pk_horse)
    ADD_PAGEOFF(x1, L_pk_horse)
    mov     x2, #5
    ADR_PAGE(x3, L_pv_stallion)
    ADD_PAGEOFF(x3, L_pv_stallion)
    mov     x4, #8
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Ltpv_fail

    /* 2a. Inclusion proof for "dog" (branch value!) -> returns 5, "puppy" */
    mov     x0, x19
    ADR_PAGE(x1, L_pk_dog)
    ADD_PAGEOFF(x1, L_pk_dog)
    mov     x2, #3
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cmp     x0, #1
    b.lt    .Ltpv_fail
    mov     x4, x0
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_dog)
    ADD_PAGEOFF(x1, L_pk_dog)
    mov     x2, #3
    mov     x3, x21
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cmp     x0, #5
    b.ne    .Ltpv_fail
    add     x0, sp, #80
    ADR_PAGE(x1, L_pv_puppy)
    ADD_PAGEOFF(x1, L_pv_puppy)
    mov     x2, #5
    bl      .Lpt_cmp
    cbnz    x0, .Ltpv_fail

    /* 2b. Inclusion proof for "doge" (inline <32B leaf!) -> returns 4, "coin" */
    mov     x0, x19
    ADR_PAGE(x1, L_pk_doge)
    ADD_PAGEOFF(x1, L_pk_doge)
    mov     x2, #4
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cmp     x0, #1
    b.lt    .Ltpv_fail
    mov     x4, x0
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_doge)
    ADD_PAGEOFF(x1, L_pk_doge)
    mov     x2, #4
    mov     x3, x21
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cmp     x0, #4
    b.ne    .Ltpv_fail
    add     x0, sp, #80
    ADR_PAGE(x1, L_pv_coin)
    ADD_PAGEOFF(x1, L_pv_coin)
    mov     x2, #4
    bl      .Lpt_cmp
    cbnz    x0, .Ltpv_fail

    /* 2c. Exclusion proofs: "doe" (ext diverge), "doges" (leaf mismatch), "zebra" (root ext) */
    mov     x0, x19
    ADR_PAGE(x1, L_pk_absent1)
    ADD_PAGEOFF(x1, L_pk_absent1)
    mov     x2, #3
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cmp     x0, #1
    b.lt    .Ltpv_fail
    mov     x4, x0
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_absent1)
    ADD_PAGEOFF(x1, L_pk_absent1)
    mov     x2, #3
    mov     x3, x21
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pk_absent2)
    ADD_PAGEOFF(x1, L_pk_absent2)
    mov     x2, #5
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cmp     x0, #1
    b.lt    .Ltpv_fail
    mov     x4, x0
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_absent2)
    ADD_PAGEOFF(x1, L_pk_absent2)
    mov     x2, #5
    mov     x3, x21
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cbnz    x0, .Ltpv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pk_absent3)
    ADD_PAGEOFF(x1, L_pk_absent3)
    mov     x2, #5
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cmp     x0, #1
    b.lt    .Ltpv_fail
    mov     x4, x0
    /* Verify "zebra" exclusion succeeds, then flip a bit in proof[0] -> MUST REJECT (-1)! */
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_absent3)
    ADD_PAGEOFF(x1, L_pk_absent3)
    mov     x2, #5
    mov     x3, x21
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cbnz    x0, .Ltpv_fail

    ldr     x9, [x21, #SLICE_PTR]
    ldrb    w10, [x9]
    eor     w10, w10, #1
    strb    w10, [x9]
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_absent3)
    ADD_PAGEOFF(x1, L_pk_absent3)
    mov     x2, #5
    mov     x3, x21
    mov     x4, #1
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cmn     x0, #1
    b.ne    .Ltpv_fail

    /* 3. Single tiny leaf (< 32B root) inclusion + exclusion */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #PTEST_MAX_NODES
    bl      SYM(mako_mpt_init)
    mov     x0, x19
    ADR_PAGE(x1, L_pk_short)
    ADD_PAGEOFF(x1, L_pk_short)
    mov     x2, #1
    ADR_PAGE(x3, L_pv_short)
    ADD_PAGEOFF(x3, L_pv_short)
    mov     x4, #1
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Ltpv_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Ltpv_fail
    mov     x0, x19
    ADR_PAGE(x1, L_pk_short)
    ADD_PAGEOFF(x1, L_pk_short)
    mov     x2, #1
    mov     x3, x21
    mov     x4, #65
    mov     x5, x22
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    cmp     x0, #1
    b.ne    .Ltpv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_pk_short)
    ADD_PAGEOFF(x1, L_pk_short)
    mov     x2, #1
    mov     x3, x21
    mov     x4, #1
    add     x5, sp, #80
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    cmp     x0, #1
    b.ne    .Ltpv_fail
    ldrb    w0, [sp, #80]
    cmp     w0, #'b'
    b.ne    .Ltpv_fail

    mov     x0, #0
    b       .Ltpv_ret
.Ltpv_fail:
    mov     x0, #1
.Ltpv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_proof_vectors

/* Test 2: 128-mutation fuzz generating & verifying inclusion+exclusion proofs on all 16 keys. */
FN_BEGIN mako_test_trie_proof_fuzz
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: prng(32B), [sp,#112..#143]: root(32B), [sp,#144..#207]: val_buf(64B) */
    add     x0, sp, #80
    movz    x1, #0x5052
    movk    x1, #0x4f46, lsl #16
    bl      SYM(mako_prng_seed)

    ADR_PAGE(x19, L_pt_mpt)
    ADD_PAGEOFF(x19, L_pt_mpt)
    ADR_PAGE(x20, L_pt_nodes)
    ADD_PAGEOFF(x20, L_pt_nodes)
    ADR_PAGE(x21, L_pt_ref_map)
    ADD_PAGEOFF(x21, L_pt_ref_map)
    ADR_PAGE(x22, L_pt_ktbl)
    ADD_PAGEOFF(x22, L_pt_ktbl)

    mov     x0, x19
    mov     x1, x20
    mov     x2, #PTEST_MAX_NODES
    bl      SYM(mako_mpt_init)

    mov     x0, #0
.Lpfz_zmap:
    str     xzr, [x21, x0]
    add     x0, x0, #8
    cmp     x0, #1024
    b.lo    .Lpfz_zmap

    mov     x23, #128
.Lpfz_step:
    cbz     x23, .Lpfz_ok
    sub     x23, x23, #1

    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    and     x24, x0, #15
    lsr     x25, x0, #4
    and     x25, x25, #3
    add     x9, x22, x24, lsl #3
    ldrb    w26, [x9, #0]
    add     x1, x9, #1
    add     x10, x21, x24, lsl #6

    cmp     x25, #3
    b.eq    .Lpfz_del
    lsr     x11, x0, #8
    and     x11, x11, #31
    add     x11, x11, #1             /* val_len 1..32 (mixes inline & hashed nodes!) */
    mov     x12, #1
    str     x12, [x10, #0]
    str     x11, [x10, #16]
    str     x0, [x10, #32]
    eor     x13, x0, x23
    str     x13, [x10, #40]
    add     x14, x0, x24
    str     x14, [x10, #48]
    ror     x15, x0, #13
    str     x15, [x10, #56]
    mov     x0, x19
    mov     x2, x26
    add     x3, x10, #32
    mov     x4, x11
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lpfz_fail
    b       .Lpfz_verify
.Lpfz_del:
    str     xzr, [x10, #0]
    mov     x0, x19
    mov     x2, x26
    bl      SYM(mako_mpt_delete)
    cbnz    x0, .Lpfz_fail

.Lpfz_verify:
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lpfz_fail

    /* Generate AND verify Merkle proof for ALL 16 keys (both included and excluded)! */
    mov     x26, #0
.Lpfz_chk:
    cmp     x26, #16
    b.hs    .Lpfz_step
    add     x9, x22, x26, lsl #3
    ldrb    w2, [x9, #0]
    add     x1, x9, #1
    stp     x1, x2, [sp, #208]
    mov     x0, x19
    ADR_PAGE(x3, L_pt_slices)
    ADD_PAGEOFF(x3, L_pt_slices)
    mov     x4, #65
    ADR_PAGE(x5, L_pt_arena)
    ADD_PAGEOFF(x5, L_pt_arena)
    mov     x6, #16384
    bl      SYM(mako_trie_generate_proof)
    tbnz    x0, #63, .Lpfz_fail
    mov     x4, x0                   /* proof_count */
    add     x0, sp, #112
    ldp     x1, x2, [sp, #208]
    ADR_PAGE(x3, L_pt_slices)
    ADD_PAGEOFF(x3, L_pt_slices)
    add     x5, sp, #144
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    add     x10, x21, x26, lsl #6
    ldr     x11, [x10, #0]
    cbz     x11, .Lpfz_expect_excl
    ldr     x12, [x10, #16]
    cmp     x0, x12
    b.ne    .Lpfz_fail
    add     x0, sp, #144
    add     x1, x10, #32
    mov     x2, x12
    bl      .Lpt_cmp
    cbnz    x0, .Lpfz_fail
    b       .Lpfz_next
.Lpfz_expect_excl:
    cbnz    x0, .Lpfz_fail
.Lpfz_next:
    add     x26, x26, #1
    b       .Lpfz_chk

.Lpfz_ok:
    mov     x0, #0
    b       .Lpfz_ret
.Lpfz_fail:
    mov     x0, #1
.Lpfz_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_trie_proof_fuzz
