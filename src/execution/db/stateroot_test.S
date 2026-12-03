/* Native AArch64 Ethereum state-root, EIP-161 pruning, and rollback-root invariance tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"

#define SR_TEST_NODES 128

SECTION_BSS
.p2align 4
L_sr_db:         .space DB_STATE_SIZE
L_sr_accs:       .space (16 * DB_ACC_SIZE)
L_sr_slots:      .space (32 * DB_SLOT_SIZE)
L_sr_ts:         .space (16 * DB_TS_SIZE)
L_sr_codes:      .space (16 * DB_CODE_SIZE)
L_sr_cbuf:       .space 1024
L_sr_jrn:        .space (128 * DB_JRN_SIZE)
L_sr_acct_mpt:   .space MPT_SIZE
L_sr_acct_nodes: .space (SR_TEST_NODES * MPT_NODE_SIZE)
L_sr_stor_mpt:   .space MPT_SIZE
L_sr_stor_nodes: .space (SR_TEST_NODES * MPT_NODE_SIZE)
L_sr_scratch:    .space DB_SR_SIZE

SECTION_RODATA
L_sr_alice:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa
    .byte 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05
L_sr_bob:
    .byte 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33
    .byte 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x01, 0x02, 0x03
L_sr_charlie:
    .byte 0xde, 0xad, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
L_sr_code:
    .byte 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3

/* V1: single EOA Alice (nonce=1, bal=1000) */
L_sr_exp_v1:
    .byte 0x6f, 0x28, 0x17, 0x8d, 0xca, 0xb3, 0x43, 0xa0
    .byte 0xd8, 0x2b, 0xf9, 0x0c, 0x65, 0x5d, 0x6e, 0x46
    .byte 0x14, 0x6b, 0x9d, 0xc2, 0x8f, 0x3b, 0x27, 0xe6
    .byte 0x05, 0x38, 0xa6, 0x91, 0xba, 0xf4, 0xa4, 0x4d

/* V2: Bob storage root (slot 1 -> 0x2a, slot 2 -> 0x1234) */
L_sr_exp_bob_stor:
    .byte 0xfb, 0xd4, 0xff, 0x07, 0x56, 0x91, 0xde, 0x6f
    .byte 0x57, 0x31, 0xb8, 0xaa, 0xfd, 0x80, 0x63, 0x01
    .byte 0x2c, 0xdf, 0x17, 0x75, 0xe8, 0x42, 0x9a, 0x15
    .byte 0x38, 0x0e, 0x02, 0x22, 0x90, 0x2e, 0x5d, 0xac

/* V2: Alice + Bob contract state root */
L_sr_exp_v2:
    .byte 0x04, 0xf3, 0xa2, 0xc9, 0xd5, 0x04, 0x48, 0x81
    .byte 0xed, 0x7d, 0xa1, 0x12, 0x54, 0xac, 0xa0, 0xd6
    .byte 0x7a, 0xd6, 0x0a, 0xcb, 0x30, 0x57, 0x4c, 0x2e
    .byte 0x13, 0xc5, 0x4c, 0x48, 0xad, 0x0f, 0xfe, 0x13

/* Test 1: Exact Ethereum state roots (EOA, contract storage, EIP-161 pruning, EIP-6780 revert). */
FN_BEGIN mako_test_db_stateroot_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: root[32], [sp,#80..#111]: w1[32], [sp,#112..#143]: w2[32] */
    ADR_PAGE(x19, L_sr_db)
    ADD_PAGEOFF(x19, L_sr_db)
    ADR_PAGE(x20, L_sr_scratch)
    ADD_PAGEOFF(x20, L_sr_scratch)

    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_sr_accs)
    ADD_PAGEOFF(x1, L_sr_accs)
    mov     x2, #16
    ADR_PAGE(x3, L_sr_slots)
    ADD_PAGEOFF(x3, L_sr_slots)
    mov     x4, #32
    ADR_PAGE(x5, L_sr_ts)
    ADD_PAGEOFF(x5, L_sr_ts)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_sr_codes)
    ADD_PAGEOFF(x1, L_sr_codes)
    mov     x2, #16
    ADR_PAGE(x3, L_sr_cbuf)
    ADD_PAGEOFF(x3, L_sr_cbuf)
    mov     x4, #1024
    ADR_PAGE(x5, L_sr_jrn)
    ADD_PAGEOFF(x5, L_sr_jrn)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)

    /* Populate MakoStateRootScratch */
    ADR_PAGE(x1, L_sr_acct_mpt)
    ADD_PAGEOFF(x1, L_sr_acct_mpt)
    ADR_PAGE(x2, L_sr_acct_nodes)
    ADD_PAGEOFF(x2, L_sr_acct_nodes)
    mov     x3, #SR_TEST_NODES
    stp     x1, x2, [x20, #DB_SR_ACCT_MPT]
    str     x3, [x20, #DB_SR_ACCT_MAX]
    ADR_PAGE(x1, L_sr_stor_mpt)
    ADD_PAGEOFF(x1, L_sr_stor_mpt)
    ADR_PAGE(x2, L_sr_stor_nodes)
    ADD_PAGEOFF(x2, L_sr_stor_nodes)
    stp     x1, x2, [x20, #DB_SR_STOR_MPT]
    str     x3, [x20, #DB_SR_STOR_MAX]

    /* 1. Empty StateDB -> EMPTY_TRIE_ROOT */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lsrv_fail
    add     x0, sp, #80
    bl      SYM(mako_trie_empty_root)
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsrv_fail

    /* 2. Vector 1: Alice EOA (nonce=1, bal=1000) */
    mov     x0, x19
    ADR_PAGE(x1, L_sr_alice)
    ADD_PAGEOFF(x1, L_sr_alice)
    mov     x2, #1
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Lsrv_fail

    mov     x1, #1000
    stp     x1, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    ADR_PAGE(x1, L_sr_alice)
    ADD_PAGEOFF(x1, L_sr_alice)
    add     x2, sp, #80
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Lsrv_fail

    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lsrv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_sr_exp_v1)
    ADD_PAGEOFF(x1, L_sr_exp_v1)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsrv_fail

    /* 3. Vector 2: Add Bob contract + storage slot 1=0x2a, slot 2=0x1234, slot 3=0 (pruned!) */
    mov     x0, x19
    ADR_PAGE(x1, L_sr_bob)
    ADD_PAGEOFF(x1, L_sr_bob)
    ADR_PAGE(x2, L_sr_code)
    ADD_PAGEOFF(x2, L_sr_code)
    mov     x3, #10
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lsrv_fail

    mov     x1, #1
    stp     x1, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x1, #0x2a
    stp     x1, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    mov     x0, x19
    ADR_PAGE(x1, L_sr_bob)
    ADD_PAGEOFF(x1, L_sr_bob)
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lsrv_fail

    mov     x1, #2
    stp     x1, xzr, [sp, #80]
    movz    x1, #0x1234
    stp     x1, xzr, [sp, #112]
    mov     x0, x19
    ADR_PAGE(x1, L_sr_bob)
    ADD_PAGEOFF(x1, L_sr_bob)
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lsrv_fail

    /* Slot 3 = 0 must NOT affect Bob's storage root! */
    mov     x1, #3
    stp     x1, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #112]
    mov     x0, x19
    ADR_PAGE(x1, L_sr_bob)
    ADD_PAGEOFF(x1, L_sr_bob)
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lsrv_fail

    /* 4. EIP-161 empty-account pruning: touch Charlie (nonce=0, bal=0, empty code) -> prune! */
    mov     x0, x19
    ADR_PAGE(x1, L_sr_charlie)
    ADD_PAGEOFF(x1, L_sr_charlie)
    mov     x2, #0
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Lsrv_fail

    /* Verify exact V2 state root AND exact Bob storage root! */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lsrv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_sr_exp_v2)
    ADD_PAGEOFF(x1, L_sr_exp_v2)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsrv_fail

    /* Check Bob's updated storage_root (Bob is account index 1) matches L_sr_exp_bob_stor */
    ADR_PAGE(x21, L_sr_accs)
    ADD_PAGEOFF(x21, L_sr_accs)
    add     x0, x21, #(1 * DB_ACC_SIZE + DB_ACC_SROOT)
    ADR_PAGE(x1, L_sr_exp_bob_stor)
    ADD_PAGEOFF(x1, L_sr_exp_bob_stor)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsrv_fail

    /* 5. Snapshot -> EIP-6780 selfdestruct Bob -> state root == EXACT V1 -> revert -> EXACT V2! */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x22, x0

    mov     x0, x19
    ADR_PAGE(x1, L_sr_bob)
    ADD_PAGEOFF(x1, L_sr_bob)
    bl      SYM(mako_db_j_selfdestruct)
    cbnz    x0, .Lsrv_fail

    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lsrv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_sr_exp_v1)
    ADD_PAGEOFF(x1, L_sr_exp_v1)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsrv_fail

    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_revert)
    cbnz    x0, .Lsrv_fail

    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lsrv_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_sr_exp_v2)
    ADD_PAGEOFF(x1, L_sr_exp_v2)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsrv_fail

    mov     x0, #0
    b       .Lsrv_ret
.Lsrv_fail:
    mov     x0, #1
.Lsrv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_stateroot_vectors
