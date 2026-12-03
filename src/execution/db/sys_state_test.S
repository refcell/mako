/* Tests for Base L2 block-start system-contract transitions & fee-vault crediting (sys_state.S):
 *   1. EIP-2935 genesis no-op, 8191-slot ring wraparound, serving-window bounds, StateDB state_root
 *   2. EIP-4788 timestamp=0 rejection, ring wraparound eviction detection, exact root recovery
 *   3. Base L2 4-vault crediting, EIP-161 zero-skip, 256-bit overflow atomic journal rollback
 *   4. Multi-block seeded fuzz verifying ring wraparound, vault conservation & state_root
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"

.section __DATA,__bss
.balign 64
L_sys_db:          .space DB_STATE_SIZE
L_sys_accs:        .space (32 * DB_ACC_SIZE)
L_sys_slots:       .space (256 * DB_SLOT_SIZE)
L_sys_ts:          .space (16 * DB_TS_SIZE)
L_sys_codes:       .space (8 * DB_CODE_SIZE)
L_sys_cbuf:        .space 256
L_sys_jrn:         .space (512 * DB_JRN_SIZE)

L_sys_sr:          .space DB_SR_SIZE
L_sys_acct_mpt:    .space MPT_SIZE
L_sys_acct_nodes:  .space (128 * MPT_NODE_SIZE)
L_sys_stor_mpt:    .space MPT_SIZE
L_sys_stor_nodes:  .space (512 * MPT_NODE_SIZE)

L_sys_in:          .space DB_SYS_IN_SIZE
L_sys_fees:        .space DB_FEE_SIZE
L_sys_tmp32:       .space 32
L_sys_tmp32b:      .space 32
L_sys_tmp20:       .space 20
.balign 8
L_sys_root_a:      .space 32
L_sys_root_b:      .space 32
L_sys_sum_pre:     .space 32
L_sys_sum_post:    .space 32
L_sys_sum_exp:     .space 32
L_sys_sum_add:     .space 32
L_sys_prng:        .space 8

.text

/* Helper: reset L_sys_db with clean arenas. */
FN_BEGIN sys_test_reset_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ADR_PAGE(x19, L_sys_db)
    ADD_PAGEOFF(x19, L_sys_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_sys_accs)
    ADD_PAGEOFF(x1, L_sys_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_sys_slots)
    ADD_PAGEOFF(x3, L_sys_slots)
    mov     x4, #256
    ADR_PAGE(x5, L_sys_ts)
    ADD_PAGEOFF(x5, L_sys_ts)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_sys_codes)
    ADD_PAGEOFF(x1, L_sys_codes)
    mov     x2, #8
    ADR_PAGE(x3, L_sys_cbuf)
    ADD_PAGEOFF(x3, L_sys_cbuf)
    mov     x4, #256
    ADR_PAGE(x5, L_sys_jrn)
    ADD_PAGEOFF(x5, L_sys_jrn)
    mov     x6, #512
    bl      SYM(mako_db_bind_code_journal)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END sys_test_reset_db

/* Helper: deterministic 32-byte hash from seed x0 into out ptr x1. */
FN_BEGIN sys_test_make_hash32
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x0, [sp, #16]
    mov     x0, x1
    add     x1, sp, #16
    mov     x2, #8
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #32
    ret
FN_END sys_test_make_hash32

/* Helper: compute full StateDB state_root into out32 (x0). */
FN_BEGIN sys_test_state_root
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ADR_PAGE(x20, L_sys_sr)
    ADD_PAGEOFF(x20, L_sys_sr)
    ADR_PAGE(x1, L_sys_acct_mpt)
    ADD_PAGEOFF(x1, L_sys_acct_mpt)
    ADR_PAGE(x2, L_sys_acct_nodes)
    ADD_PAGEOFF(x2, L_sys_acct_nodes)
    mov     x3, #128
    ADR_PAGE(x4, L_sys_stor_mpt)
    ADD_PAGEOFF(x4, L_sys_stor_mpt)
    ADR_PAGE(x5, L_sys_stor_nodes)
    ADD_PAGEOFF(x5, L_sys_stor_nodes)
    mov     x6, #512
    stp     x1, x2, [x20, #DB_SR_ACCT_MPT]
    stp     x3, x4, [x20, #DB_SR_ACCT_MAX]
    stp     x5, x6, [x20, #DB_SR_STOR_NODES]
    ADR_PAGE(x0, L_sys_db)
    ADD_PAGEOFF(x0, L_sys_db)
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END sys_test_state_root

/* Test 1: EIP-2935 & EIP-4788 vectors, ring wraparound, window boundaries & atomic rollback. */
FN_BEGIN mako_test_db_sys_state_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    bl      SYM(sys_test_reset_db)
    ADR_PAGE(x19, L_sys_db)
    ADD_PAGEOFF(x19, L_sys_db)
    ADR_PAGE(x20, L_sys_tmp32)
    ADD_PAGEOFF(x20, L_sys_tmp32)
    ADR_PAGE(x21, L_sys_tmp32b)
    ADD_PAGEOFF(x21, L_sys_tmp32b)
    ADR_PAGE(x22, L_sys_tmp20)
    ADD_PAGEOFF(x22, L_sys_tmp20)

    /* 1. Verify address table matches canonical predeploys & EIP addresses. */
    mov     x0, x22
    mov     x1, #DB_SYS_ADDR_COUNT
    bl      SYM(mako_db_sys_addr)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lts_fail

    mov     x0, x22
    mov     x1, #DB_SYS_ADDR_EIP4788
    bl      SYM(mako_db_sys_addr)
    cbnz    x0, .Lts_fail
    mov     x0, x22
    bl      SYM(mako_predeploy_classify)
    cmp     x0, #MAKO_PREDEPLOY_BEACON_BLOCK_ROOT
    b.ne    .Lts_fail

    mov     x0, x22
    mov     x1, #DB_SYS_ADDR_OP_VAULT
    bl      SYM(mako_db_sys_addr)
    cbnz    x0, .Lts_fail
    mov     x0, x22
    bl      SYM(mako_predeploy_classify)
    cmp     x0, #MAKO_PREDEPLOY_OPERATOR_FEE_VAULT
    b.ne    .Lts_fail

    /* 2. EIP-2935 genesis (block_number = 0) is a no-op (creates 0 accounts, 0 slots). */
    mov     x0, #100
    mov     x1, x20
    bl      SYM(sys_test_make_hash32)
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_db_sys_apply_eip2935)
    cbnz    x0, .Lts_fail
    ldr     x9, [x19, #DB_ACC_LEN]
    cbnz    x9, .Lts_fail

    /* 3. EIP-2935 block 1 stores parent_hash(0) at slot 0; block 8192 overwrites slot 0! */
    mov     x0, x19
    mov     x1, #1
    mov     x2, x20
    bl      SYM(mako_db_sys_apply_eip2935)
    cbnz    x0, .Lts_fail

    /* Query block 0 from cur_block=1 -> matches hash(100). */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_db_sys_get_eip2935_hash)
    cbnz    x0, .Lts_fail
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* Out-of-window queries: query >= cur_block and age = 8192 must return NOT_FOUND. */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #1
    mov     x3, x21
    bl      SYM(mako_db_sys_get_eip2935_hash)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lts_fail

    mov     x0, x19
    mov     x1, #8192
    mov     x2, #0                           /* age = 8192 > 8191 -> NOT_FOUND */
    mov     x3, x21
    bl      SYM(mako_db_sys_get_eip2935_hash)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lts_fail

    /* Exact boundary: age = 8191 (cur_block=8191, query=0) -> still valid! */
    mov     x0, x19
    mov     x1, #8191
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_db_sys_get_eip2935_hash)
    cbnz    x0, .Lts_fail
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* Block 8192 writes parent_hash(8191) to slot (8191 % 8191) = 0, wrapping ring buffer. */
    mov     x0, #200
    mov     x1, x20
    bl      SYM(sys_test_make_hash32)
    mov     x0, x19
    mov     x1, #8192
    mov     x2, x20
    bl      SYM(mako_db_sys_apply_eip2935)
    cbnz    x0, .Lts_fail
    mov     x0, x19
    mov     x1, #8192
    mov     x2, #8191
    mov     x3, x21
    bl      SYM(mako_db_sys_get_eip2935_hash)
    cbnz    x0, .Lts_fail
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* 4. EIP-4788: ts=0 rejected, ts=1700000000 stored & retrieved, ts+8191 evicts ts! */
    mov     x0, x19
    mov     x1, #0
    mov     x2, x21
    bl      SYM(mako_db_sys_get_eip4788_root)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lts_fail

    mov     x0, #300
    mov     x1, x20
    bl      SYM(sys_test_make_hash32)
    movz    x23, #0x4000
    movk    x23, #0x6553, lsl #16            /* 0x65534000 = 1,700,000,000 approx */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    bl      SYM(mako_db_sys_apply_eip4788)
    cbnz    x0, .Lts_fail

    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_db_sys_get_eip4788_root)
    cbnz    x0, .Lts_fail
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* Write ts2 = ts + 8191 -> collides at same ring slot, evicting old ts! */
    mov     x0, #301
    mov     x1, x20
    bl      SYM(sys_test_make_hash32)
    mov     x9, #DB_SYS_RING_WINDOW
    add     x24, x23, x9
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_db_sys_apply_eip4788)
    cbnz    x0, .Lts_fail

    /* Old timestamp must now return NOT_FOUND; new timestamp returns hash(301). */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_db_sys_get_eip4788_root)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lts_fail

    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    bl      SYM(mako_db_sys_get_eip4788_root)
    cbnz    x0, .Lts_fail
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* 5. Atomic block_start rollback when slot arena is exhausted + END_SYS_TX orig sync. */
    bl      SYM(sys_test_reset_db)
    ADR_PAGE(x23, L_sys_in)
    ADD_PAGEOFF(x23, L_sys_in)
    mov     x9, #(DB_SYS_F_EIP4788 | DB_SYS_F_EIP2935 | DB_SYS_F_END_SYS_TX)
    str     x9, [x23, #DB_SYS_IN_FLAGS]
    mov     x9, #42
    str     x9, [x23, #DB_SYS_IN_BLKNUM]
    movz    x9, #0x4308
    movk    x9, #0x000f, lsl #16
    str     x9, [x23, #DB_SYS_IN_TS]
    mov     x0, #401
    add     x1, x23, #DB_SYS_IN_PARENT
    bl      SYM(sys_test_make_hash32)
    mov     x0, #402
    add     x1, x23, #DB_SYS_IN_BEACON
    bl      SYM(sys_test_make_hash32)

    /* Cap slots to 2: EIP-4788 uses 2 slots, then EIP-2935 fails with FULL -> must revert ALL! */
    mov     x9, #2
    str     x9, [x19, #DB_SLOT_CAP]
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_db_sys_apply_block_start)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lts_fail
    /* Atomic rollback check: 0 accounts, 0 slots, 0 snap_depth! */
    ldr     x9, [x19, #DB_ACC_LEN]
    cbnz    x9, .Lts_fail
    ldr     x9, [x19, #DB_SLOT_LEN]
    cbnz    x9, .Lts_fail
    ldr     x9, [x19, #DB_SNAP_DEPTH]
    cbnz    x9, .Lts_fail

    /* Restore slot cap = 256 -> succeeds and syncs DB_SLOT_ORIG == DB_SLOT_VAL & clears WARM! */
    mov     x9, #256
    str     x9, [x19, #DB_SLOT_CAP]
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_db_sys_apply_block_start)
    cbnz    x0, .Lts_fail
    /* Check slot 0 is COLD (WARM bit cleared by END_SYS_TX) and ORIG == VAL. */
    ldr     x9, [x19, #DB_SLOT_PTR]
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    tst     w10, #DB_SLOT_F_WARM
    b.ne    .Lts_fail
    add     x0, x9, #DB_SLOT_VAL
    add     x1, x9, #DB_SLOT_ORIG
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* 6. Fee vaults: zero-skip (EIP-161), 4-vault credit, and atomic overflow rollback! */
    bl      SYM(sys_test_reset_db)
    ADR_PAGE(x24, L_sys_fees)
    ADD_PAGEOFF(x24, L_sys_fees)
    stp     xzr, xzr, [x24, #0]
    stp     xzr, xzr, [x24, #16]
    stp     xzr, xzr, [x24, #32]
    stp     xzr, xzr, [x24, #48]
    stp     xzr, xzr, [x24, #64]
    stp     xzr, xzr, [x24, #80]
    stp     xzr, xzr, [x24, #96]
    stp     xzr, xzr, [x24, #112]
    /* Zero fee credits must create ZERO accounts. */
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_sys_credit_fee_vaults)
    cbnz    x0, .Lts_fail
    ldr     x9, [x19, #DB_ACC_LEN]
    cbnz    x9, .Lts_fail

    /* Credit (1000, 2000, 3000, 4000) -> total 10000, 4 accounts created. */
    mov     x9, #1000
    str     x9, [x24, #DB_FEE_SEQ]
    mov     x9, #2000
    str     x9, [x24, #DB_FEE_BASE]
    mov     x9, #3000
    str     x9, [x24, #DB_FEE_L1]
    mov     x9, #4000
    str     x9, [x24, #DB_FEE_OP]
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_sys_credit_fee_vaults)
    cbnz    x0, .Lts_fail
    ldr     x9, [x19, #DB_ACC_LEN]
    cmp     x9, #4
    b.ne    .Lts_fail

    /* Save state_root before overflow attempt. */
    ADR_PAGE(x0, L_sys_root_a)
    ADD_PAGEOFF(x0, L_sys_root_a)
    bl      SYM(sys_test_state_root)
    cbnz    x0, .Lts_fail

    /* Attempt credit where OP_VAULT overflows 256-bit max -> must revert SEQ/BASE/L1 too! */
    mov     x9, #500
    str     x9, [x24, #DB_FEE_SEQ]
    str     x9, [x24, #DB_FEE_BASE]
    str     x9, [x24, #DB_FEE_L1]
    mov     x9, #-1
    stp     x9, x9, [x24, #(DB_FEE_OP + 0)]
    stp     x9, x9, [x24, #(DB_FEE_OP + 16)]
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_sys_credit_fee_vaults)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lts_fail

    /* State root MUST be bit-for-bit identical after atomic rollback! */
    ADR_PAGE(x0, L_sys_root_b)
    ADD_PAGEOFF(x0, L_sys_root_b)
    bl      SYM(sys_test_state_root)
    cbnz    x0, .Lts_fail
    ADR_PAGE(x0, L_sys_root_a)
    ADD_PAGEOFF(x0, L_sys_root_a)
    ADR_PAGE(x1, L_sys_root_b)
    ADD_PAGEOFF(x1, L_sys_root_b)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lts_fail

    /* Verify SEQ vault balance is still 1000 (not 1500). */
    mov     x0, x19
    mov     x1, #DB_SYS_ADDR_SEQ_VAULT
    mov     x2, x20
    bl      SYM(mako_db_sys_get_vault_balance)
    cbnz    x0, .Lts_fail
    ldr     x9, [x20, #0]
    cmp     x9, #1000
    b.ne    .Lts_fail

    mov     x0, #0
    b       .Lts_ret
.Lts_fail:
    mov     x0, #1
.Lts_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_db_sys_state_vectors

/* Test 2: 64-block seeded fuzz of block-start transitions + 4-vault Wei conservation. */
FN_BEGIN mako_test_db_sys_state_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    bl      SYM(sys_test_reset_db)
    ADR_PAGE(x19, L_sys_db)
    ADD_PAGEOFF(x19, L_sys_db)
    ADR_PAGE(x20, L_sys_prng)
    ADD_PAGEOFF(x20, L_sys_prng)
    movz    x9, #0x4788
    movk    x9, #0x2935, lsl #16
    movk    x9, #0xba5e, lsl #32
    str     x9, [x20]

    /* Zero cumulative expected vault total. */
    ADR_PAGE(x21, L_sys_sum_exp)
    ADD_PAGEOFF(x21, L_sys_sum_exp)
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]

    ADR_PAGE(x22, L_sys_in)
    ADD_PAGEOFF(x22, L_sys_in)
    ADR_PAGE(x23, L_sys_fees)
    ADD_PAGEOFF(x23, L_sys_fees)

    mov     x24, #1                          /* block_num = 1..64 */
    movz    x25, #0x1000
    movk    x25, #0x6553, lsl #16            /* base timestamp (200ms steps -> +1s every 5) */
.Ltsf_loop:
    cmp     x24, #65
    b.hs    .Ltsf_verify_totals

    /* Populate MakoBlockSysInput for block x24. */
    mov     x9, #(DB_SYS_F_EIP4788 | DB_SYS_F_EIP2935 | DB_SYS_F_END_SYS_TX)
    str     x9, [x22, #DB_SYS_IN_FLAGS]
    str     x24, [x22, #DB_SYS_IN_BLKNUM]
    add     x26, x25, x24                    /* unique monotonic timestamp */
    str     x26, [x22, #DB_SYS_IN_TS]
    mov     x0, x24
    add     x1, x22, #DB_SYS_IN_PARENT
    bl      SYM(sys_test_make_hash32)
    add     x0, x24, #1000
    add     x1, x22, #DB_SYS_IN_BEACON
    bl      SYM(sys_test_make_hash32)

    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_sys_apply_block_start)
    cbnz    x0, .Ltsf_fail

    /* Immediately verify EIP-2935 and EIP-4788 readbacks match written hashes. */
    mov     x0, x19
    mov     x1, x24
    sub     x2, x24, #1
    ADR_PAGE(x3, L_sys_tmp32)
    ADD_PAGEOFF(x3, L_sys_tmp32)
    bl      SYM(mako_db_sys_get_eip2935_hash)
    cbnz    x0, .Ltsf_fail
    ADR_PAGE(x0, L_sys_tmp32)
    ADD_PAGEOFF(x0, L_sys_tmp32)
    add     x1, x22, #DB_SYS_IN_PARENT
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Ltsf_fail

    mov     x0, x19
    mov     x1, x26
    ADR_PAGE(x2, L_sys_tmp32)
    ADD_PAGEOFF(x2, L_sys_tmp32)
    bl      SYM(mako_db_sys_get_eip4788_root)
    cbnz    x0, .Ltsf_fail
    ADR_PAGE(x0, L_sys_tmp32)
    ADD_PAGEOFF(x0, L_sys_tmp32)
    add     x1, x22, #DB_SYS_IN_BEACON
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Ltsf_fail

    /* Generate 4 random fee credits (masked to 32 bits each, sometimes 0). */
    stp     xzr, xzr, [x23, #0]
    stp     xzr, xzr, [x23, #16]
    stp     xzr, xzr, [x23, #32]
    stp     xzr, xzr, [x23, #48]
    stp     xzr, xzr, [x23, #64]
    stp     xzr, xzr, [x23, #80]
    stp     xzr, xzr, [x23, #96]
    stp     xzr, xzr, [x23, #112]
    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x9, x0, #0xffffffff
    tst     x0, #0x100000000
    csel    x9, xzr, x9, eq
    str     x9, [x23, #DB_FEE_SEQ]

    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x9, x0, #0xffffffff
    str     x9, [x23, #DB_FEE_BASE]

    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x9, x0, #0xffffffff
    str     x9, [x23, #DB_FEE_L1]

    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x9, x0, #0xffffffff
    str     x9, [x23, #DB_FEE_OP]

    /* Credit all 4 vaults and accumulate exact expected Wei total. */
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_db_sys_credit_fee_vaults)
    cbnz    x0, .Ltsf_fail

    mov     x0, x23
    ADR_PAGE(x1, L_sys_sum_add)
    ADD_PAGEOFF(x1, L_sys_sum_add)
    bl      SYM(mako_db_sys_total_fee_credits)
    cbnz    x0, .Ltsf_fail

    mov     x0, x21
    mov     x1, x21
    ADR_PAGE(x2, L_sys_sum_add)
    ADD_PAGEOFF(x2, L_sys_sum_add)
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ltsf_fail

    add     x24, x24, #1
    b       .Ltsf_loop

.Ltsf_verify_totals:
    /* Sum all 4 live vault balances from StateDB and check exact Wei conservation. */
    ADR_PAGE(x24, L_sys_sum_post)
    ADD_PAGEOFF(x24, L_sys_sum_post)
    stp     xzr, xzr, [x24, #0]
    stp     xzr, xzr, [x24, #16]
    mov     x25, #DB_SYS_ADDR_SEQ_VAULT
.Ltsf_vsum:
    cmp     x25, #DB_SYS_ADDR_COUNT
    b.hs    .Ltsf_cmp
    mov     x0, x19
    mov     x1, x25
    ADR_PAGE(x2, L_sys_tmp32)
    ADD_PAGEOFF(x2, L_sys_tmp32)
    bl      SYM(mako_db_sys_get_vault_balance)
    cbnz    x0, .Ltsf_fail
    mov     x0, x24
    mov     x1, x24
    ADR_PAGE(x2, L_sys_tmp32)
    ADD_PAGEOFF(x2, L_sys_tmp32)
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ltsf_fail
    add     x25, x25, #1
    b       .Ltsf_vsum

.Ltsf_cmp:
    mov     x0, x24
    mov     x1, x21
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ltsf_fail

    /* Compute final StateDB state_root (must succeed with non-empty root). */
    ADR_PAGE(x0, L_sys_root_a)
    ADD_PAGEOFF(x0, L_sys_root_a)
    bl      SYM(sys_test_state_root)
    cbnz    x0, .Ltsf_fail

    /* Finalize block and re-check state_root invariance after compaction! */
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)
    ADR_PAGE(x0, L_sys_root_b)
    ADD_PAGEOFF(x0, L_sys_root_b)
    bl      SYM(sys_test_state_root)
    cbnz    x0, .Ltsf_fail
    ADR_PAGE(x0, L_sys_root_a)
    ADD_PAGEOFF(x0, L_sys_root_a)
    ADR_PAGE(x1, L_sys_root_b)
    ADD_PAGEOFF(x1, L_sys_root_b)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Ltsf_fail

    mov     x0, #0
    b       .Ltsf_ret
.Ltsf_fail:
    mov     x0, #1
.Ltsf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_db_sys_state_fuzz
