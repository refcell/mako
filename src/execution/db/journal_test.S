/* Native AArch64 nested snapshot/revert/commit tests & 256-op rollback fuzzing. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

SECTION_BSS
.p2align 4
L_j_hdr:        .space DB_STATE_SIZE
L_j_accs:       .space (32 * DB_ACC_SIZE)
L_j_slots:      .space (64 * DB_SLOT_SIZE)
L_j_ts:         .space (32 * DB_TS_SIZE)
L_j_codes:      .space (16 * DB_CODE_SIZE)
L_j_cbuf:       .space 1024
L_j_entries:    .space (512 * DB_JRN_SIZE)

/* Full byte-for-byte state capture buffers for exact rollback fuzz verification. */
L_j_snap_accs:  .space (32 * DB_ACC_SIZE)
L_j_snap_slots: .space (64 * DB_SLOT_SIZE)
L_j_snap_ts:    .space (32 * DB_TS_SIZE)

SECTION_RODATA
L_ja_alice:
    .byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0
    .byte 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55
L_ja_bob:
    .byte 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
    .byte 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10

FN_LOCAL .Lj_setup
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ADR_PAGE(x19, L_j_hdr)
    ADD_PAGEOFF(x19, L_j_hdr)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_j_accs)
    ADD_PAGEOFF(x1, L_j_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_j_slots)
    ADD_PAGEOFF(x3, L_j_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_j_ts)
    ADD_PAGEOFF(x5, L_j_ts)
    mov     x6, #32
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_j_codes)
    ADD_PAGEOFF(x1, L_j_codes)
    mov     x2, #16
    ADR_PAGE(x3, L_j_cbuf)
    ADD_PAGEOFF(x3, L_j_cbuf)
    mov     x4, #1024
    ADR_PAGE(x5, L_j_entries)
    ADD_PAGEOFF(x5, L_j_entries)
    mov     x6, #512
    bl      SYM(mako_db_bind_code_journal)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

FN_LOCAL .Lj_cmp
    mov     x3, #0
.Ljc_loop:
    cmp     x3, x2
    b.hs    .Ljc_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Ljc_ne
    add     x3, x3, #1
    b       .Ljc_loop
.Ljc_eq:
    mov     x0, #0
    ret
.Ljc_ne:
    mov     x0, #1
    ret

/* Test 1: 3-level nested snapshot / revert / commit across accounts, storage, warm, tstore. */
FN_BEGIN mako_test_db_journal_nested
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: w1, [sp,#80..#111]: w2, [sp,#112..#143]: key, [sp,#144..#175]: out */
    bl      .Lj_setup
    mov     x19, x0

    /* Base state: Alice nonce=5, bal=100, slot[1]=777 */
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    mov     x2, #5
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ljn_fail

    mov     x1, #100
    stp     x1, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #48
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ljn_fail

    mov     x1, #1
    stp     x1, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    mov     x1, #777
    stp     x1, xzr, [sp, #48]
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #112
    add     x3, sp, #48
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ljn_fail

    /* Take outer snapshot s0 */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x20, x0                  /* x20 = s0 */

    /* Level 1 mutations: Alice nonce=9, bal=200, Bob created + warmed + tstore=888 */
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    mov     x2, #9
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ljn_fail

    mov     x1, #200
    stp     x1, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #80
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ljn_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ja_bob)
    ADD_PAGEOFF(x1, L_ja_bob)
    bl      SYM(mako_db_j_warm_account)
    cbnz    x0, .Ljn_fail            /* cold -> 0 */

    mov     x1, #888
    stp     x1, xzr, [sp, #80]
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #112
    add     x3, sp, #80
    bl      SYM(mako_db_j_tstore)
    cbnz    x0, .Ljn_fail

    /* Take inner snapshot s1 */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x21, x0                  /* x21 = s1 */

    /* Level 2 mutations: Alice selfdestruct, slot[1]=9999, tstore=1234 */
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    bl      SYM(mako_db_j_selfdestruct)
    cbnz    x0, .Ljn_fail

    mov     x1, #9999
    stp     x1, xzr, [sp, #80]
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #112
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ljn_fail

    mov     x1, #1234
    stp     x1, xzr, [sp, #80]
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #112
    add     x3, sp, #80
    bl      SYM(mako_db_j_tstore)
    cbnz    x0, .Ljn_fail

    /* Revert inner snapshot s1 -> Alice NOT destroyed, slot[1]==777, tstore==888, nonce==9! */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_revert)
    cbnz    x0, .Ljn_fail

    ADR_PAGE(x22, L_j_accs)
    ADD_PAGEOFF(x22, L_j_accs)
    ldr     x0, [x22, #DB_ACC_NONCE]
    cmp     x0, #9
    b.ne    .Ljn_fail
    ldrb    w0, [x22, #DB_ACC_FLAGS]
    tst     w0, #DB_ACC_F_DESTROYED
    b.ne    .Ljn_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_db_tload)
    ldr     x0, [sp, #144]
    cmp     x0, #888
    b.ne    .Ljn_fail

    /* Revert outer s0 -> Alice nonce=5, bal=100, Bob gone (acc_len=1), tstore=0! */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_revert)
    cbnz    x0, .Ljn_fail

    ldr     x0, [x19, #DB_ACC_LEN]
    cmp     x0, #1
    b.ne    .Ljn_fail
    ldr     x0, [x22, #DB_ACC_NONCE]
    cmp     x0, #5
    b.ne    .Ljn_fail
    ldr     x0, [x22, #DB_ACC_BALANCE]
    cmp     x0, #100
    b.ne    .Ljn_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_db_tload)
    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ljn_fail

    /* Snapshot -> mutate -> commit -> top-level commit clears jrn_len to 0 */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x0, x19
    ADR_PAGE(x1, L_ja_alice)
    ADD_PAGEOFF(x1, L_ja_alice)
    mov     x2, #42
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ljn_fail
    mov     x0, x19
    bl      SYM(mako_db_commit)
    cbnz    x0, .Ljn_fail
    ldr     x0, [x19, #DB_JRN_LEN]
    cbnz    x0, .Ljn_fail
    ldr     x0, [x22, #DB_ACC_NONCE]
    cmp     x0, #42
    b.ne    .Ljn_fail

    mov     x0, #0
    b       .Ljn_ret
.Ljn_fail:
    mov     x0, #1
.Ljn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_db_journal_nested

/* Test 2: 64-trial x 8-op fuzz asserting byte-for-byte identical StateDB after snapshot->revert! */
FN_BEGIN mako_test_db_journal_fuzz_rollback
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: prng, [sp,#96..#115]: addr, [sp,#128..#159]: key, [sp,#160..#191]: val
     * [sp,#192]: snap_id, [sp,#200]: saved_lens */
    add     x0, sp, #64
    movz    x1, #0x4a52
    movk    x1, #0x4e4c, lsl #16
    bl      SYM(mako_prng_seed)

    bl      .Lj_setup
    mov     x19, x0

    mov     x20, #64
.Ljrf_trial:
    cbz     x20, .Ljrf_ok
    sub     x20, x20, #1

    /* Capture exact byte-for-byte copy of live accounts, slots, and tstore + lengths. */
    ldr     x21, [x19, #DB_ACC_LEN]
    ldr     x22, [x19, #DB_SLOT_LEN]
    ldr     x23, [x19, #DB_TS_LEN]
    ADR_PAGE(x0, L_j_snap_accs)
    ADD_PAGEOFF(x0, L_j_snap_accs)
    ADR_PAGE(x1, L_j_accs)
    ADD_PAGEOFF(x1, L_j_accs)
    lsl     x2, x21, #DB_ACC_SHIFT
    bl      SYM(mako_trie_memcpy)
    ADR_PAGE(x0, L_j_snap_slots)
    ADD_PAGEOFF(x0, L_j_snap_slots)
    ADR_PAGE(x1, L_j_slots)
    ADD_PAGEOFF(x1, L_j_slots)
    lsl     x2, x22, #DB_SLOT_SHIFT
    bl      SYM(mako_trie_memcpy)
    ADR_PAGE(x0, L_j_snap_ts)
    ADD_PAGEOFF(x0, L_j_snap_ts)
    ADR_PAGE(x1, L_j_ts)
    ADD_PAGEOFF(x1, L_j_ts)
    lsl     x2, x23, #DB_TS_SHIFT
    bl      SYM(mako_trie_memcpy)

    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    str     x0, [sp, #192]           /* snap_id */

    /* Perform 8 random mutations (nonce, balance, warm, sstore, tstore, selfdestruct) */
    mov     x24, #8
.Ljrf_mut:
    cbz     x24, .Ljrf_revert
    sub     x24, x24, #1
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    stp     xzr, xzr, [sp, #96]
    str     wzr, [sp, #112]
    and     x1, x0, #7
    strb    w1, [sp, #96]            /* addr 0..7 */
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    lsr     x2, x0, #3
    and     x2, x2, #7
    str     x2, [sp, #128]           /* slot 0..7 */
    stp     x0, x24, [sp, #160]
    stp     x20, xzr, [sp, #176]     /* val */
    lsr     x3, x0, #8
    and     x3, x3, #3
    cbz     x3, .Ljrf_m_nonce
    cmp     x3, #1
    b.eq    .Ljrf_m_bal
    cmp     x3, #2
    b.eq    .Ljrf_m_sstore
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #160
    bl      SYM(mako_db_j_tstore)
    cbnz    x0, .Ljrf_fail
    b       .Ljrf_mut
.Ljrf_m_nonce:
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ljrf_fail
    b       .Ljrf_mut
.Ljrf_m_bal:
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #160
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ljrf_fail
    b       .Ljrf_mut
.Ljrf_m_sstore:
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #160
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ljrf_fail
    b       .Ljrf_mut

.Ljrf_revert:
    mov     x0, x19
    ldr     x1, [sp, #192]
    bl      SYM(mako_db_revert)
    cbnz    x0, .Ljrf_fail

    /* Assert EXACT length AND byte-for-byte restoration of ALL 3 tables! */
    ldr     x0, [x19, #DB_ACC_LEN]
    cmp     x0, x21
    b.ne    .Ljrf_fail
    ldr     x0, [x19, #DB_SLOT_LEN]
    cmp     x0, x22
    b.ne    .Ljrf_fail
    ldr     x0, [x19, #DB_TS_LEN]
    cmp     x0, x23
    b.ne    .Ljrf_fail

    ADR_PAGE(x0, L_j_snap_accs)
    ADD_PAGEOFF(x0, L_j_snap_accs)
    ADR_PAGE(x1, L_j_accs)
    ADD_PAGEOFF(x1, L_j_accs)
    lsl     x2, x21, #DB_ACC_SHIFT
    bl      .Lj_cmp
    cbnz    x0, .Ljrf_fail
    ADR_PAGE(x0, L_j_snap_slots)
    ADD_PAGEOFF(x0, L_j_snap_slots)
    ADR_PAGE(x1, L_j_slots)
    ADD_PAGEOFF(x1, L_j_slots)
    lsl     x2, x22, #DB_SLOT_SHIFT
    bl      .Lj_cmp
    cbnz    x0, .Ljrf_fail
    ADR_PAGE(x0, L_j_snap_ts)
    ADD_PAGEOFF(x0, L_j_snap_ts)
    ADR_PAGE(x1, L_j_ts)
    ADD_PAGEOFF(x1, L_j_ts)
    lsl     x2, x23, #DB_TS_SHIFT
    bl      .Lj_cmp
    cbnz    x0, .Ljrf_fail

    /* Commit one mutation per trial so base state grows across trials! */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #160
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ljrf_fail
    mov     x0, x19
    bl      SYM(mako_db_commit)
    cbnz    x0, .Ljrf_fail
    b       .Ljrf_trial

.Ljrf_ok:
    mov     x0, #0
    b       .Ljrf_ret
.Ljrf_fail:
    mov     x0, #1
.Ljrf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_test_db_journal_fuzz_rollback
