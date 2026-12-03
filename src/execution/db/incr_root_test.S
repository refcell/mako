/* Unit, edge-case, and 24-block multi-tx differential fuzz tests for incremental StateDB root. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"
#include "../trie/trie.inc"

.macro IR_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
L_ir_db:            .space DB_STATE_SIZE
L_ir_accs:          .space (DB_ACC_SIZE * 64)
L_ir_slots:         .space (DB_SLOT_SIZE * 256)
L_ir_ts:            .space (DB_TS_SIZE * 32)
L_ir_codes:         .space (DB_CODE_SIZE * 16)
L_ir_code_buf:      .space 4096
L_ir_jrn:           .space (DB_JRN_SIZE * 256)

/* Incremental state trie buffers */
L_ir_incr:          .space DB_INCR_SIZE
L_ir_acct_mpt:      .space MPT_SIZE
L_ir_acct_nodes:    .space (MPT_NODE_SIZE * 512)
L_ir_stor_scr:      .space MPT_SIZE
L_ir_stors:         .space (DB_INCR_S_SIZE * 32)
L_ir_stor_nodes:    .space (MPT_NODE_SIZE * 32 * 64)

/* Reference full state-root scratch buffers */
L_ir_ref_scr:       .space DB_SR_SIZE
L_ir_ref_ampt:      .space MPT_SIZE
L_ir_ref_anodes:    .space (MPT_NODE_SIZE * 512)
L_ir_ref_smpt:      .space MPT_SIZE
L_ir_ref_snodes:    .space (MPT_NODE_SIZE * 256)

L_ir_root_incr:     .space 32
L_ir_root_ref:      .space 32
L_ir_empty_root:    .space 32
L_ir_addr:          .space 20
L_ir_addr_b:        .space 20
L_ir_addr_c:        .space 20
L_ir_u256_a:        .space 32
L_ir_u256_b:        .space 32
L_ir_code_hash:     .space 32
L_ir_prng:          .space 32

.text

/* Helper: initialize L_ir_db, L_ir_incr, and L_ir_ref_scr cleanly. */
L_ir_setup_all:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    IR_ADDR x19, L_ir_db
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    IR_ADDR x1, L_ir_accs
    mov     x2, #64
    IR_ADDR x3, L_ir_slots
    mov     x4, #256
    IR_ADDR x5, L_ir_ts
    mov     x6, #32
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    IR_ADDR x1, L_ir_codes
    mov     x2, #16
    IR_ADDR x3, L_ir_code_buf
    mov     x4, #4096
    IR_ADDR x5, L_ir_jrn
    mov     x6, #256
    bl      SYM(mako_db_bind_code_journal)

    /* Init incremental trie */
    IR_ADDR x0, L_ir_incr
    IR_ADDR x1, L_ir_acct_mpt
    IR_ADDR x2, L_ir_acct_nodes
    mov     x3, #512
    IR_ADDR x4, L_ir_stor_scr
    bl      SYM(mako_db_incr_init)
    IR_ADDR x0, L_ir_incr
    IR_ADDR x1, L_ir_stors
    mov     x2, #32
    IR_ADDR x3, L_ir_stor_nodes
    mov     x4, #64
    bl      SYM(mako_db_incr_bind_stor)

    /* Init reference StateRootScratch */
    IR_ADDR x20, L_ir_ref_scr
    IR_ADDR x9, L_ir_ref_ampt
    IR_ADDR x10, L_ir_ref_anodes
    mov     x11, #512
    stp     x9, x10, [x20, #DB_SR_ACCT_MPT]
    str     x11, [x20, #DB_SR_ACCT_MAX]
    IR_ADDR x9, L_ir_ref_smpt
    IR_ADDR x10, L_ir_ref_snodes
    mov     x11, #256
    stp     x9, x10, [x20, #DB_SR_STOR_MPT]
    str     x11, [x20, #DB_SR_STOR_MAX]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: fill addr[20] from u8 tag in x1. */
L_ir_mk_addr:
    stp     xzr, xzr, [x0, #0]
    str     wzr, [x0, #16]
    strb    w1, [x0, #0]
    add     w2, w1, #0x41
    strb    w2, [x0, #19]
    ret

/* Helper: set u256 at x0 = u64 val in x1 (LE). */
L_ir_set_u256:
    stp     x1, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret

/* Helper: sync incremental root (x0 = full_mode), compute reference root, compare 32B.
 * Returns 0 on exact match, nonzero error code on mismatch/error. */
L_ir_check_match:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                  /* full_mode */
    IR_ADDR x0, L_ir_incr
    IR_ADDR x1, L_ir_db
    mov     x2, x19
    IR_ADDR x3, L_ir_root_incr
    bl      SYM(mako_db_incr_sync_root)
    cbnz    x0, .Lircm_err1
    IR_ADDR x0, L_ir_db
    IR_ADDR x1, L_ir_root_ref
    IR_ADDR x2, L_ir_ref_scr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lircm_err2
    IR_ADDR x0, L_ir_root_incr
    IR_ADDR x1, L_ir_root_ref
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lircm_mismatch
    mov     x0, #0
    b       .Lircm_ret
.Lircm_err1:
    mov     x0, #1
    b       .Lircm_ret
.Lircm_err2:
    mov     x0, #2
    b       .Lircm_ret
.Lircm_mismatch:
    mov     x0, #3
.Lircm_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 1: Deterministic edge-case vectors:
 *   1. Empty DB -> EMPTY_TRIE_ROOT.
 *   2. Block 1: 3 accounts + storage slots -> dirty sync matches full oracle.
 *   3. Block 2: storage-only mutation on untouched account (DB_ACC_F_TOUCHED=0, slot DIRTY=1!)
 *      + zeroing an existing slot -> matches full oracle AND dirty_updates stays minimal!
 *   4. Block 3: EIP-6780 SELFDESTRUCT an account with non-empty storage -> storage dropped,
 *      account deleted -> matches full oracle!
 *   5. Block 4: recreate destroyed address with new balance & new slot -> reuses freed stor
 *      slot (stor_len does not grow!) -> matches full oracle!
 *   6. Block 5: EIP-161 empty-account pruning + full_mode=1 cold resync -> matches oracle! */
FN_BEGIN mako_test_db_incr_root_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    bl      L_ir_setup_all
    IR_ADDR x19, L_ir_db

    /* 1. Empty DB matches EMPTY_TRIE_ROOT */
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail1
    IR_ADDR x0, L_ir_empty_root
    bl      SYM(mako_trie_empty_root)
    IR_ADDR x0, L_ir_root_incr
    IR_ADDR x1, L_ir_empty_root
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lirv_fail1

    /* Prepare 3 addresses: A (0x01), B (0x02), C (0x03) */
    IR_ADDR x0, L_ir_addr
    mov     x1, #1
    bl      L_ir_mk_addr
    IR_ADDR x0, L_ir_addr_b
    mov     x1, #2
    bl      L_ir_mk_addr
    IR_ADDR x0, L_ir_addr_c
    mov     x1, #3
    bl      L_ir_mk_addr

    /* 2. Block 1: populate A (bal=100, s7=42, s8=99), B (n=5, bal=200), C (bal=300, s1=11) */
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    mov     x2, #1
    bl      SYM(mako_db_set_nonce)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #100
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    IR_ADDR x2, L_ir_u256_a
    bl      SYM(mako_db_set_balance)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #7
    bl      L_ir_set_u256
    IR_ADDR x0, L_ir_u256_b
    mov     x1, #42
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    IR_ADDR x2, L_ir_u256_a
    IR_ADDR x3, L_ir_u256_b
    bl      SYM(mako_db_sstore)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #8
    bl      L_ir_set_u256
    IR_ADDR x0, L_ir_u256_b
    mov     x1, #99
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    IR_ADDR x2, L_ir_u256_a
    IR_ADDR x3, L_ir_u256_b
    bl      SYM(mako_db_sstore)

    mov     x0, x19
    IR_ADDR x1, L_ir_addr_b
    mov     x2, #5
    bl      SYM(mako_db_set_nonce)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #200
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_b
    IR_ADDR x2, L_ir_u256_a
    bl      SYM(mako_db_set_balance)

    IR_ADDR x0, L_ir_u256_a
    mov     x1, #300
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_c
    IR_ADDR x2, L_ir_u256_a
    bl      SYM(mako_db_set_balance)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #1
    bl      L_ir_set_u256
    IR_ADDR x0, L_ir_u256_b
    mov     x1, #11
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_c
    IR_ADDR x2, L_ir_u256_a
    IR_ADDR x3, L_ir_u256_b
    bl      SYM(mako_db_sstore)

    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail2
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* 3. Block 2: mutate ONLY slot 7 -> 0 on A (A itself NOT touched!) -> verify minimal updates */
    IR_ADDR x20, L_ir_incr
    ldr     x21, [x20, #DB_INCR_UPDATES]
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #7
    bl      L_ir_set_u256
    IR_ADDR x0, L_ir_u256_b
    mov     x1, #0
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    IR_ADDR x2, L_ir_u256_a
    IR_ADDR x3, L_ir_u256_b
    bl      SYM(mako_db_sstore)
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail3
    /* Verify only 1 slot update + 1 account update (= +2), NOT all 3 accounts! */
    ldr     x22, [x20, #DB_INCR_UPDATES]
    sub     x22, x22, x21
    cmp     x22, #2
    b.ne    .Lirv_fail3
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* 4. Block 3: SELFDESTRUCT C (has non-empty storage) -> must drop storage & delete C */
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_c
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lirv_fail4
    IR_ADDR x9, L_ir_accs
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    orr     w10, w10, #DB_ACC_F_DESTROYED
    strb    w10, [x9, #DB_ACC_FLAGS]
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail4
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* 5. Block 4: recreate C with balance=555 and slot 2=77 -> must reuse freed stor entry */
    ldr     x21, [x20, #DB_INCR_STOR_LEN]
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #555
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_c
    IR_ADDR x2, L_ir_u256_a
    bl      SYM(mako_db_set_balance)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #2
    bl      L_ir_set_u256
    IR_ADDR x0, L_ir_u256_b
    mov     x1, #77
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_c
    IR_ADDR x2, L_ir_u256_a
    IR_ADDR x3, L_ir_u256_b
    bl      SYM(mako_db_sstore)
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail5
    /* Verify dead storage header was reused (stor_len unchanged == 2)! */
    ldr     x22, [x20, #DB_INCR_STOR_LEN]
    cmp     x22, x21
    b.ne    .Lirv_fail5
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* 6. Block 5: EIP-161 empty-account pruning on B (nonce=0, bal=0) + cold resync (full=1) */
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_b
    mov     x2, #0
    bl      SYM(mako_db_set_nonce)
    IR_ADDR x0, L_ir_u256_a
    mov     x1, #0
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr_b
    IR_ADDR x2, L_ir_u256_a
    bl      SYM(mako_db_set_balance)
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail6
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)
    /* Full cold resync (full_mode=1) must produce identical state root */
    mov     x0, #1
    bl      L_ir_check_match
    cbnz    x0, .Lirv_fail6

    mov     x0, #0
    b       .Lirv_ret
.Lirv_fail1:
    mov     x0, #101
    b       .Lirv_ret
.Lirv_fail2:
    mov     x0, #102
    b       .Lirv_ret
.Lirv_fail3:
    mov     x0, #103
    b       .Lirv_ret
.Lirv_fail4:
    mov     x0, #104
    b       .Lirv_ret
.Lirv_fail5:
    mov     x0, #105
    b       .Lirv_ret
.Lirv_fail6:
    mov     x0, #106
.Lirv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_db_incr_root_vectors

/* Test 2: 24-block multi-tx differential fuzz comparing mako_db_incr_sync_root against full
 * mako_db_compute_state_root across random nonces, balances, sstore/zero-sstore, snapshot
 * reverts, EIP-6780 selfdestructs, account recreations, and mako_db_finalize_block compactions. */
FN_BEGIN mako_test_db_incr_root_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    bl      L_ir_setup_all
    IR_ADDR x19, L_ir_db
    IR_ADDR x20, L_ir_prng
    mov     x0, x20
    mov     x1, #0x2026
    movk    x1, #0x4952, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x21, #0                  /* blk = 0..23 */
.Lirf_blk:
    cmp     x21, #24
    b.hs    .Lirf_pass

    /* 3 transactions per block, each with 3 random mutations (+ occasional revert). */
    mov     x22, #0                  /* tx = 0..2 */
.Lirf_tx:
    cmp     x22, #3
    b.hs    .Lirf_blk_done

    /* Take a snapshot before tx if (blk+tx) % 5 == 4 so we also test reverted tx deltas! */
    add     x9, x21, x22
    and     x24, x9, #7              /* revert_tx = (x24 == 7) */
    cmp     x24, #7
    b.ne    .Lirf_ops_start
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x23, x0                  /* snap_id */

.Lirf_ops_start:
    mov     x24, #0                  /* op_i = 0..3 */
.Lirf_op:
    cmp     x24, #4
    b.hs    .Lirf_tx_end

    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x1, x0, #15              /* addr tag in 0..15 */
    add     x1, x1, #1
    IR_ADDR x0, L_ir_addr
    bl      L_ir_mk_addr

    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x9, x0, #7               /* action in 0..7 */
    lsr     x10, x0, #8

    cmp     x9, #1
    b.hi    .Lirf_act_bal
    /* Action 0..1: set_nonce */
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    and     x2, x10, #63
    bl      SYM(mako_db_set_nonce)
    b       .Lirf_op_next

.Lirf_act_bal:
    cmp     x9, #3
    b.hi    .Lirf_act_sstore
    /* Action 2..3: set_balance (sometimes 0 to exercise EIP-161 pruning) */
    and     x1, x10, #0x3ff
    tst     x10, #0x400
    csel    x1, xzr, x1, ne
    IR_ADDR x0, L_ir_u256_a
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    IR_ADDR x2, L_ir_u256_a
    bl      SYM(mako_db_set_balance)
    b       .Lirf_op_next

.Lirf_act_sstore:
    cmp     x9, #6
    b.hi    .Lirf_act_destroy
    /* Action 4..6: sstore (slot in 0..7, value 0 ~33% of time to exercise deletes) */
    and     x1, x10, #7
    IR_ADDR x0, L_ir_u256_a
    bl      L_ir_set_u256
    lsr     x1, x10, #4
    and     x1, x1, #0xff
    tst     x10, #0x1000
    csel    x1, xzr, x1, ne
    IR_ADDR x0, L_ir_u256_b
    bl      L_ir_set_u256
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    IR_ADDR x2, L_ir_u256_a
    IR_ADDR x3, L_ir_u256_b
    bl      SYM(mako_db_sstore)
    b       .Lirf_op_next

.Lirf_act_destroy:
    /* Action 7: mark existing account DESTROYED (EIP-6780) */
    mov     x0, x19
    IR_ADDR x1, L_ir_addr
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lirf_op_next
    IR_ADDR x9, L_ir_accs
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    orr     w10, w10, #DB_ACC_F_DESTROYED
    strb    w10, [x9, #DB_ACC_FLAGS]

.Lirf_op_next:
    add     x24, x24, #1
    b       .Lirf_op

.Lirf_tx_end:
    add     x9, x21, x22
    and     x9, x9, #7
    cmp     x9, #7
    b.ne    .Lirf_tx_sync
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_db_revert)

.Lirf_tx_sync:
    /* Sync incremental deltas BEFORE mako_db_end_tx clears dirty flags! */
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirf_fail
    mov     x0, x19
    bl      SYM(mako_db_end_tx)

    add     x22, x22, #1
    b       .Lirf_tx

.Lirf_blk_done:
    /* Compact StateDB at block end and verify root still matches! */
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)
    mov     x0, #0
    bl      L_ir_check_match
    cbnz    x0, .Lirf_fail
    add     x21, x21, #1
    b       .Lirf_blk

.Lirf_pass:
    mov     x0, #0
    b       .Lirf_ret
.Lirf_fail:
    add     x0, x21, #200
.Lirf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_db_incr_root_fuzz
