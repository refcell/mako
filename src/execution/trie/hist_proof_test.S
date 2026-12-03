/* Unit vectors & seeded differential fuzz tests for historical EIP-1186 eth_getProof. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"
#include "../db/db.inc"

.macro HP_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
L_hp_db:            .space DB_STATE_SIZE
L_hp_accs:          .space (64 * DB_ACC_SIZE)
L_hp_slots:         .space (256 * DB_SLOT_SIZE)
L_hp_ts:            .space (64 * DB_TS_SIZE)
L_hp_code_meta:     .space (16 * DB_CMETA_SIZE)
L_hp_code_buf:      .space 1024
L_hp_jrn:           .space (256 * DB_JRN_SIZE)
L_hp_snaps:         .space (32 * 8)

/* Reference state-root scratch */
L_hp_ref_scr:       .space DB_SR_SIZE
L_hp_ref_ampt:      .space MPT_SIZE
L_hp_ref_smpt:      .space MPT_SIZE
L_hp_ref_anodes:    .space (256 * MPT_NODE_SIZE)
L_hp_ref_snodes:    .space (128 * MPT_NODE_SIZE)

/* ProofHistory (512 entries = 128 KiB) */
L_hp_hist:          .space HIST_STORE_SIZE
L_hp_hents:         .space (512 * HIST_ENT_SIZE)

/* Historical MPT workspaces */
L_hp_ampt:          .space MPT_SIZE
L_hp_smpt:          .space MPT_SIZE
L_hp_anodes:        .space (256 * MPT_NODE_SIZE)
L_hp_snodes:        .space (128 * MPT_NODE_SIZE)

/* EIP-1186 Account + 3 Storage proof bundles */
L_hp_ap:            .space EP_ACC_SIZE
L_hp_ap_nodes:      .space (64 * 16)
L_hp_ap_arena:      .space 8192
L_hp_sp:            .space (3 * EP_STOR_SIZE)
L_hp_sp_nodes:      .space (3 * 64 * 16)
L_hp_sp_arena:      .space (3 * 8192)

/* Ground-truth state roots (up to 16 blocks) + scratch */
L_hp_roots:         .space (16 * 32)
L_hp_got_root:      .space 32
L_hp_empty_root:    .space 32
L_hp_empty_code:    .space 32
L_hp_addr:          .space 32
L_hp_key:           .space 32
L_hp_val:           .space 32
L_hp_prng:          .space 32

.text

/* Helper: initialize StateDB, ref scratch, ProofHistory, and historical MPTs. */
L_hp_setup_all:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    HP_ADDR x19, L_hp_db
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    HP_ADDR x1, L_hp_accs
    mov     x2, #64
    HP_ADDR x3, L_hp_slots
    mov     x4, #256
    HP_ADDR x5, L_hp_ts
    mov     x6, #64
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    HP_ADDR x1, L_hp_code_meta
    mov     x2, #16
    HP_ADDR x3, L_hp_code_buf
    mov     x4, #1024
    HP_ADDR x5, L_hp_jrn
    mov     x6, #256
    HP_ADDR x7, L_hp_snaps
    mov     x8, #32
    sub     sp, sp, #16
    str     x8, [sp]
    bl      SYM(mako_db_bind_code_journal)
    add     sp, sp, #16
    /* Reference StateRootScratch */
    HP_ADDR x9, L_hp_ref_scr
    HP_ADDR x10, L_hp_ref_ampt
    HP_ADDR x11, L_hp_ref_anodes
    mov     x12, #256
    HP_ADDR x13, L_hp_ref_smpt
    HP_ADDR x14, L_hp_ref_snodes
    mov     x15, #128
    stp     x10, x11, [x9, #DB_SR_ACCT_MPT]
    stp     x12, x13, [x9, #DB_SR_ACCT_MAX]
    stp     x14, x15, [x9, #DB_SR_STOR_NODES]
    /* ProofHistory */
    HP_ADDR x0, L_hp_hist
    HP_ADDR x1, L_hp_hents
    mov     x2, #512
    bl      SYM(mako_hist_init)
    /* Historical MPTs */
    HP_ADDR x0, L_hp_ampt
    HP_ADDR x1, L_hp_anodes
    mov     x2, #256
    bl      SYM(mako_mpt_init)
    HP_ADDR x0, L_hp_smpt
    HP_ADDR x1, L_hp_snodes
    mov     x2, #128
    bl      SYM(mako_mpt_init)
    /* Empty root & empty code hash constants */
    HP_ADDR x0, L_hp_empty_root
    bl      SYM(mako_trie_empty_root)
    HP_ADDR x0, L_hp_empty_code
    bl      SYM(mako_db_empty_code_hash)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: make deterministic address into L_hp_addr from x0 = id. */
L_hp_mk_addr:
    HP_ADDR x9, L_hp_addr
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    orr     x10, x0, #0x40
    strb    w10, [x9, #0]
    add     x11, x0, #0x91
    strb    w11, [x9, #19]
    ret

/* Helper: set L_hp_key = u256(x0), L_hp_val = u256(x1). */
L_hp_mk_kv:
    HP_ADDR x9, L_hp_key
    stp     x0, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    HP_ADDR x10, L_hp_val
    stp     x1, xzr, [x10]
    stp     xzr, xzr, [x10, #16]
    ret

/* Helper: prepare L_hp_ap (for addr id x0) and L_hp_sp[0..2] (keys x1, x2, x3). */
L_hp_prep_bundle:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    bl      L_hp_mk_addr
    HP_ADDR x0, L_hp_ap
    HP_ADDR x1, L_hp_addr
    bl      SYM(mako_db_copy20)
    HP_ADDR x9, L_hp_ap
    HP_ADDR x10, L_hp_ap_nodes
    mov     x11, #64
    HP_ADDR x12, L_hp_ap_arena
    mov     x13, #8192
    stp     x10, x11, [x9, #EP_ACC_PNODES]
    stp     x12, x13, [x9, #EP_ACC_ARENA]
    /* Slot 0 */
    HP_ADDR x9, L_hp_sp
    stp     x19, xzr, [x9, #EP_STOR_KEY]
    stp     xzr, xzr, [x9, #(EP_STOR_KEY + 16)]
    HP_ADDR x10, L_hp_sp_nodes
    HP_ADDR x12, L_hp_sp_arena
    stp     x10, x11, [x9, #EP_STOR_PNODES]
    stp     x12, x13, [x9, #EP_STOR_ARENA]
    /* Slot 1 */
    add     x9, x9, #EP_STOR_SIZE
    stp     x20, xzr, [x9, #EP_STOR_KEY]
    stp     xzr, xzr, [x9, #(EP_STOR_KEY + 16)]
    add     x10, x10, #(64 * 16)
    add     x12, x12, #8192
    stp     x10, x11, [x9, #EP_STOR_PNODES]
    stp     x12, x13, [x9, #EP_STOR_ARENA]
    /* Slot 2 */
    add     x9, x9, #EP_STOR_SIZE
    stp     x21, xzr, [x9, #EP_STOR_KEY]
    stp     xzr, xzr, [x9, #(EP_STOR_KEY + 16)]
    add     x10, x10, #(64 * 16)
    add     x12, x12, #8192
    stp     x10, x11, [x9, #EP_STOR_PNODES]
    stp     x12, x13, [x9, #EP_STOR_ARENA]
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: call mako_trie_hist_get_proof(L_hp_hist, x0=target_blk, ..., x1=slot_count). */
L_hp_query:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x6, x1                          /* slot_count */
    mov     x1, x0                          /* target_block */
    HP_ADDR x0, L_hp_hist
    HP_ADDR x2, L_hp_ampt
    HP_ADDR x3, L_hp_smpt
    HP_ADDR x4, L_hp_ap
    HP_ADDR x5, L_hp_sp
    HP_ADDR x7, L_hp_got_root
    bl      SYM(mako_trie_hist_get_proof)
    ldp     x29, x30, [sp], #16
    ret

/* Helper: compute full ref state root into L_hp_roots[x0*32], archive into L_hp_hist
 * at block_num=x1 with dirty_only=x2, then run end_tx + finalize_block. */
L_hp_commit_block:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* root_slot_idx */
    mov     x20, x1                         /* block_num */
    mov     x21, x2                         /* dirty_only */
    HP_ADDR x0, L_hp_db
    HP_ADDR x1, L_hp_roots
    add     x1, x1, x19, lsl #5
    HP_ADDR x2, L_hp_ref_scr
    bl      SYM(mako_db_compute_state_root)
    tbnz    x0, #63, .Lhpcb_ret
    HP_ADDR x0, L_hp_hist
    mov     x1, x20
    HP_ADDR x2, L_hp_db
    mov     x3, x21
    bl      SYM(mako_db_hist_archive_block)
    tbnz    x0, #63, .Lhpcb_ret
    HP_ADDR x0, L_hp_db
    bl      SYM(mako_db_end_tx)
    HP_ADDR x0, L_hp_db
    bl      SYM(mako_db_finalize_block)
    mov     x0, #0
.Lhpcb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: assert L_hp_got_root == L_hp_roots[x0*32] -> 0 if match, 1 if mismatch. */
L_hp_assert_root:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    HP_ADDR x1, L_hp_roots
    add     x1, x1, x0, lsl #5
    HP_ADDR x0, L_hp_got_root
    bl      SYM(mako_trie_eq32)
    eor     x0, x0, #1
    ldp     x29, x30, [sp], #16
    ret

/* =========================================================================
 * Test 1: Deterministic 5-block history (blocks 10..14), dirty-only storage
 *         block, slot deletion, SELFDESTRUCT, window bounds, prune & reorg!
 * ========================================================================= */
FN_BEGIN mako_test_trie_hist_proof_vectors
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_hp_setup_all
    HP_ADDR x19, L_hp_db

    /* --- Block 10 (baseline, dirty_only=0): A(nonce=1,bal=1000,s1=0xaa,s2=0xbb),
     *     B(nonce=2,bal=2000,s5=0x55). --- */
    mov     x0, #1
    bl      L_hp_mk_addr
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    mov     x2, #1
    bl      SYM(mako_db_set_nonce)
    mov     x0, #1
    mov     x1, #1000
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_val
    bl      SYM(mako_db_set_balance)
    mov     x0, #1
    mov     x1, #0xaa
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)
    mov     x0, #2
    mov     x1, #0xbb
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)

    mov     x0, #2
    bl      L_hp_mk_addr
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    mov     x2, #2
    bl      SYM(mako_db_set_nonce)
    mov     x0, #5
    mov     x1, #2000
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_val
    bl      SYM(mako_db_set_balance)
    mov     x0, #5
    mov     x1, #0x55
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)

    mov     x0, #0                          /* root[0] = blk 10 */
    mov     x1, #10
    mov     x2, #0                          /* dirty_only = 0 */
    bl      L_hp_commit_block
    cbnz    x0, .Lhpv_fail

    /* --- Block 11 (dirty_only=1, storage-ONLY mutation on A!): s1=0x1111, s3=0x3333. --- */
    mov     x0, #1
    bl      L_hp_mk_addr
    mov     x0, #1
    mov     x1, #0x1111
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)
    mov     x0, #3
    mov     x1, #0x3333
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)

    mov     x0, #1                          /* root[1] = blk 11 */
    mov     x1, #11
    mov     x2, #1                          /* dirty_only = 1 */
    bl      L_hp_commit_block
    cbnz    x0, .Lhpv_fail

    /* --- Block 12 (dirty_only=1): A deletes s2=0; C created (nonce=5,bal=5000,s9=0x99). --- */
    mov     x0, #1
    bl      L_hp_mk_addr
    mov     x0, #2
    mov     x1, #0
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)
    mov     x0, #3
    bl      L_hp_mk_addr
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    mov     x2, #5
    bl      SYM(mako_db_set_nonce)
    mov     x0, #9
    mov     x1, #5000
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_val
    bl      SYM(mako_db_set_balance)
    mov     x0, #9
    mov     x1, #0x99
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)

    mov     x0, #2                          /* root[2] = blk 12 */
    mov     x1, #12
    mov     x2, #1
    bl      L_hp_commit_block
    cbnz    x0, .Lhpv_fail

    /* --- Block 13 (dirty_only=1): B SELFDESTRUCT. --- */
    mov     x0, #2
    bl      L_hp_mk_addr
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lhpv_fail
    HP_ADDR x9, L_hp_accs
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    mov     w11, #(DB_ACC_F_DESTROYED | DB_ACC_F_TOUCHED)
    orr     w10, w10, w11
    strb    w10, [x9, #DB_ACC_FLAGS]

    mov     x0, #3                          /* root[3] = blk 13 */
    mov     x1, #13
    mov     x2, #1
    bl      L_hp_commit_block
    cbnz    x0, .Lhpv_fail

    /* --- Block 14 (dirty_only=1): A bal=9999; B recreated (bal=777, no slots!). --- */
    mov     x0, #1
    bl      L_hp_mk_addr
    mov     x0, #0
    mov     x1, #9999
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_val
    bl      SYM(mako_db_set_balance)
    mov     x0, #2
    bl      L_hp_mk_addr
    mov     x0, #0
    mov     x1, #777
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_val
    bl      SYM(mako_db_set_balance)

    mov     x0, #4                          /* root[4] = blk 14 */
    mov     x1, #14
    mov     x2, #1
    bl      L_hp_commit_block
    cbnz    x0, .Lhpv_fail

    /* --- Check out-of-window bounds: blk 9 and blk 15 must return MAKO_ERR_BOUNDS --- */
    mov     x0, #1
    mov     x1, #1
    mov     x2, #2
    mov     x3, #3
    bl      L_hp_prep_bundle
    mov     x0, #9
    mov     x1, #3
    bl      L_hp_query
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhpv_fail
    mov     x0, #15
    mov     x1, #3
    bl      L_hp_query
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhpv_fail

    /* --- Query Block 10: A(nonce=1,bal=1000, s1=0xaa, s2=0xbb, s3=excl) --- */
    mov     x0, #10
    mov     x1, #3
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #0
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_ap
    ldr     x10, [x9, #EP_ACC_EXISTS]
    cmp     x10, #1
    b.ne    .Lhpv_fail
    ldr     x10, [x9, #EP_ACC_NONCE]
    cmp     x10, #1
    b.ne    .Lhpv_fail
    ldr     x10, [x9, #EP_ACC_BALANCE]
    cmp     x10, #1000
    b.ne    .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    ldr     x10, [x9, #EP_STOR_EXISTS]
    cmp     x10, #1
    b.ne    .Lhpv_fail
    ldr     x10, [x9, #EP_STOR_VAL]
    cmp     x10, #0xaa
    b.ne    .Lhpv_fail
    add     x9, x9, #EP_STOR_SIZE
    ldr     x10, [x9, #EP_STOR_VAL]
    cmp     x10, #0xbb
    b.ne    .Lhpv_fail
    add     x9, x9, #EP_STOR_SIZE
    ldr     x10, [x9, #EP_STOR_EXISTS]      /* s3 did not exist at blk 10! */
    cbnz    x10, .Lhpv_fail

    /* --- Query Block 10: C excluded (exists=0, shash=EMPTY_TRIE_ROOT, chash=KECCAK_EMPTY) --- */
    mov     x0, #3
    mov     x1, #9
    mov     x2, #1
    mov     x3, #2
    bl      L_hp_prep_bundle
    mov     x0, #10
    mov     x1, #1
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_ap
    ldr     x10, [x9, #EP_ACC_EXISTS]
    cbnz    x10, .Lhpv_fail
    add     x0, x9, #EP_ACC_SHASH
    HP_ADDR x1, L_hp_empty_root
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lhpv_fail
    HP_ADDR x9, L_hp_ap
    add     x0, x9, #EP_ACC_CHASH
    HP_ADDR x1, L_hp_empty_code
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    ldr     x10, [x9, #EP_STOR_EXISTS]
    cbnz    x10, .Lhpv_fail

    /* --- Query Block 11 (dirty_only storage-only block!): A s1=0x1111, s2=0xbb, s3=0x3333 --- */
    mov     x0, #1
    mov     x1, #1
    mov     x2, #2
    mov     x3, #3
    bl      L_hp_prep_bundle
    mov     x0, #11
    mov     x1, #3
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #1
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    ldr     x10, [x9, #EP_STOR_VAL]
    mov     x11, #0x1111
    cmp     x10, x11
    b.ne    .Lhpv_fail
    add     x9, x9, #(2 * EP_STOR_SIZE)
    ldr     x10, [x9, #EP_STOR_VAL]
    mov     x11, #0x3333
    cmp     x10, x11
    b.ne    .Lhpv_fail

    /* --- Query Block 12: A s2 deleted (exists=0) --- */
    mov     x0, #12
    mov     x1, #3
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #2
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    add     x9, x9, #EP_STOR_SIZE
    ldr     x10, [x9, #EP_STOR_EXISTS]
    cbnz    x10, .Lhpv_fail

    /* --- Query Block 13: B destroyed (exists=0, s5 excluded) --- */
    mov     x0, #2
    mov     x1, #5
    mov     x2, #1
    mov     x3, #2
    bl      L_hp_prep_bundle
    mov     x0, #13
    mov     x1, #1
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #3
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_ap
    ldr     x10, [x9, #EP_ACC_EXISTS]
    cbnz    x10, .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    ldr     x10, [x9, #EP_STOR_EXISTS]
    cbnz    x10, .Lhpv_fail

    /* --- Query Block 14: B recreated (bal=777, OLD pre-destroy s5 MUST NOT resurrect!) --- */
    mov     x0, #14
    mov     x1, #1
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #4
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_ap
    ldr     x10, [x9, #EP_ACC_EXISTS]
    cmp     x10, #1
    b.ne    .Lhpv_fail
    ldr     x10, [x9, #EP_ACC_BALANCE]
    cmp     x10, #777
    b.ne    .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    ldr     x10, [x9, #EP_STOR_EXISTS]      /* s5 wiped by blk 13 SELFDESTRUCT! */
    cbnz    x10, .Lhpv_fail

    /* --- Prune before block 12: blk 11 -> BOUNDS, blk 12 still matches root[2] --- */
    HP_ADDR x0, L_hp_hist
    mov     x1, #12
    bl      SYM(mako_hist_prune_before)
    tbnz    x0, #63, .Lhpv_fail
    mov     x0, #11
    mov     x1, #1
    bl      L_hp_query
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhpv_fail
    mov     x0, #12
    mov     x1, #1
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #2
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail
    HP_ADDR x9, L_hp_ap
    ldr     x10, [x9, #EP_ACC_BALANCE]
    cmp     x10, #2000                      /* B still alive at blk 12! */
    b.ne    .Lhpv_fail
    HP_ADDR x9, L_hp_sp
    ldr     x10, [x9, #EP_STOR_VAL]
    cmp     x10, #0x55
    b.ne    .Lhpv_fail

    /* --- Reorg unwind above block 12: blk 13 -> BOUNDS, blk 12 intact --- */
    HP_ADDR x0, L_hp_hist
    mov     x1, #12
    bl      SYM(mako_db_hist_unwind_above)
    tbnz    x0, #63, .Lhpv_fail
    mov     x0, #13
    mov     x1, #1
    bl      L_hp_query
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhpv_fail
    mov     x0, #12
    mov     x1, #1
    bl      L_hp_query
    cbnz    x0, .Lhpv_fail
    mov     x0, #2
    bl      L_hp_assert_root
    cbnz    x0, .Lhpv_fail

    mov     x0, #0
    b       .Lhpv_ret
.Lhpv_fail:
    mov     x0, #1
.Lhpv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_trie_hist_proof_vectors

/* =========================================================================
 * Test 2: 12-block seeded differential fuzz (blocks 100..111) across 6
 *         accounts x 4 slots + 36 random historical eth_getProof queries!
 * ========================================================================= */
FN_BEGIN mako_test_trie_hist_proof_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    bl      L_hp_setup_all
    HP_ADDR x19, L_hp_db
    HP_ADDR x20, L_hp_prng
    mov     x0, x20
    mov     x1, #0x7001
    movk    x1, #0xbeef, lsl #16
    movk    x1, #0x4242, lsl #32
    bl      SYM(mako_prng_seed)

    /* Run 12 blocks (b = 0..11, block_num = 100 + b), 5 random ops per block. */
    mov     x21, #0                         /* b */
.Lhpf_blk:
    cmp     x21, #12
    b.hs    .Lhpf_queries
    mov     x22, #0                         /* op */
.Lhpf_op:
    cmp     x22, #5
    b.hs    .Lhpf_commit
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x23, x0
    and     x0, x23, #7
    cmp     x0, #6
    b.lo    .Lhpf_addr_ok
    sub     x0, x0, #6                      /* addr id in 0..5 */
.Lhpf_addr_ok:
    bl      L_hp_mk_addr
    lsr     x24, x23, #3
    and     x24, x24, #3                    /* action in 0..3 */
    cmp     x24, #0
    b.eq    .Lhpf_act_bal
    cmp     x24, #1
    b.eq    .Lhpf_act_nonce
    cmp     x24, #2
    b.eq    .Lhpf_act_sstore
    /* Action 3: destroy account if live */
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lhpf_op_next
    HP_ADDR x9, L_hp_accs
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    mov     w11, #(DB_ACC_F_DESTROYED | DB_ACC_F_TOUCHED)
    orr     w10, w10, w11
    strb    w10, [x9, #DB_ACC_FLAGS]
    b       .Lhpf_op_next
.Lhpf_act_bal:
    lsr     x1, x23, #8
    and     x1, x1, #0xfff                  /* balance 0..4095 */
    mov     x0, #0
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_val
    bl      SYM(mako_db_set_balance)
    b       .Lhpf_op_next
.Lhpf_act_nonce:
    lsr     x2, x23, #8
    and     x2, x2, #31                     /* nonce 0..31 */
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    bl      SYM(mako_db_set_nonce)
    b       .Lhpf_op_next
.Lhpf_act_sstore:
    lsr     x0, x23, #8
    and     x0, x0, #3                      /* slot key 0..3 */
    lsr     x1, x23, #12
    and     x1, x1, #0x3ff
    tst     x23, #(1 << 24)
    csel    x1, xzr, x1, ne                 /* ~50% zeroing deletes */
    bl      L_hp_mk_kv
    mov     x0, x19
    HP_ADDR x1, L_hp_addr
    HP_ADDR x2, L_hp_key
    HP_ADDR x3, L_hp_val
    bl      SYM(mako_db_sstore)
.Lhpf_op_next:
    add     x22, x22, #1
    b       .Lhpf_op
.Lhpf_commit:
    mov     x0, x21
    add     x1, x21, #100
    cmp     x21, #0
    cset    x2, ne                          /* blk 0 full baseline, blks 1..11 dirty_only=1 */
    bl      L_hp_commit_block
    cbnz    x0, .Lhpf_fail
    add     x21, x21, #1
    b       .Lhpf_blk

    /* 36 random historical eth_getProof queries across blocks 100..111 & all 6 addrs! */
.Lhpf_queries:
    mov     x21, #0                         /* q */
.Lhpf_qloop:
    cmp     x21, #36
    b.hs    .Lhpf_ok
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x23, x0
    /* target idx = q % 12 (ensures every single block 100..111 is hit 3x!) */
    mov     x9, #12
    udiv    x10, x21, x9
    msub    x22, x10, x9, x21               /* blk_idx in 0..11 */
    and     x0, x23, #7
    cmp     x0, #6
    b.lo    .Lhpf_qa_ok
    sub     x0, x0, #6                      /* addr id in 0..5 */
.Lhpf_qa_ok:
    lsr     x1, x23, #4
    and     x1, x1, #3                      /* slot0 in 0..3 */
    lsr     x2, x23, #8
    and     x2, x2, #3                      /* slot1 in 0..3 */
    mov     x3, #0
    bl      L_hp_prep_bundle
    add     x0, x22, #100                   /* target_block */
    mov     x1, #2                          /* 2 storage proofs per query */
    bl      L_hp_query
    cbnz    x0, .Lhpf_fail
    /* Must match ground-truth historical state_root bit-for-bit! */
    mov     x0, x22
    bl      L_hp_assert_root
    cbnz    x0, .Lhpf_fail
    /* Independent re-verification against ground-truth L_hp_roots[blk_idx]! */
    HP_ADDR x0, L_hp_roots
    add     x0, x0, x22, lsl #5
    HP_ADDR x1, L_hp_ap
    HP_ADDR x2, L_hp_sp
    mov     x3, #2
    bl      SYM(mako_trie_verify_eth_proof)
    cbnz    x0, .Lhpf_fail
    add     x21, x21, #1
    b       .Lhpf_qloop

.Lhpf_ok:
    mov     x0, #0
    b       .Lhpf_ret
.Lhpf_fail:
    mov     x0, #1
.Lhpf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_trie_hist_proof_fuzz
