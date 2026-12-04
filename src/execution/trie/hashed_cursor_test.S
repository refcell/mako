/* Unit, vector, and differential-vs-StateDB fuzz tests for src/execution/trie/hashed_cursor.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"
#include "../db/db.inc"

.section __DATA,__bss
.p2align 4
L_hc_base_accs:     .space (32 * HACC_ENT_SIZE)
L_hc_base_slots:    .space (64 * HSTOR_ENT_SIZE)
L_hc_ov_accs:       .space (32 * HACC_ENT_SIZE)
L_hc_ov_slots:      .space (64 * HSTOR_ENT_SIZE)
L_hc_acc_hb:        .space TRIE_BLD_SIZE
L_hc_stor_hb:       .space TRIE_BLD_SIZE

/* StateDB oracle arenas for differential state_root equivalence checks */
L_hc_db:            .space DB_STATE_SIZE
L_hc_db_accs:       .space (32 * DB_ACC_SIZE)
L_hc_db_slots:      .space (128 * DB_SLOT_SIZE)
L_hc_db_ts:         .space (16 * DB_TS_SIZE)
L_hc_db_codes:      .space (8 * DB_CODE_SIZE)
L_hc_db_cbuf:       .space 256
L_hc_db_jrn:        .space (64 * DB_JRN_SIZE)
L_hc_sr_ampt:       .space MPT_SIZE
L_hc_sr_anodes:     .space (128 * MPT_NODE_SIZE)
L_hc_sr_smpt:       .space MPT_SIZE
L_hc_sr_snodes:     .space (128 * MPT_NODE_SIZE)

/* Precomputed deterministic 8 addresses (20B each), addr_hashes (32B),
 * 8 slot keys (32B LE), and slot_hashes (32B). */
L_hc_addrs20:       .space (8 * 32)
L_hc_addr_hashes:   .space (8 * 32)
L_hc_slots_le:      .space (8 * 32)
L_hc_slot_hashes:   .space (8 * 32)
L_hc_empty_code:    .space 32
L_hc_empty_root:    .space 32

.text

/* Helper: populate deterministic tables L_hc_addrs20, L_hc_addr_hashes,
 * L_hc_slots_le, L_hc_slot_hashes, L_hc_empty_code, L_hc_empty_root. */
FN_BEGIN L_hc_init_tables
    sub     sp, sp, #112
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..#95]: tmp32 */
    ADR_PAGE(x0, L_hc_empty_code)
    ADD_PAGEOFF(x0, L_hc_empty_code)
    bl      SYM(mako_db_empty_code_hash)
    ADR_PAGE(x0, L_hc_empty_root)
    ADD_PAGEOFF(x0, L_hc_empty_root)
    bl      SYM(mako_trie_empty_root)

    ADR_PAGE(x19, L_hc_addrs20)
    ADD_PAGEOFF(x19, L_hc_addrs20)
    ADR_PAGE(x20, L_hc_addr_hashes)
    ADD_PAGEOFF(x20, L_hc_addr_hashes)
    ADR_PAGE(x21, L_hc_slots_le)
    ADD_PAGEOFF(x21, L_hc_slots_le)
    ADR_PAGE(x22, L_hc_slot_hashes)
    ADD_PAGEOFF(x22, L_hc_slot_hashes)
    mov     x23, #0
.Lhcit_loop:
    cmp     x23, #8
    b.hs    .Lhcit_done
    lsl     x24, x23, #5
    /* addr20[i]: 19 zero bytes + (0x11 + i) at byte 19, plus tag byte 0xA0 at byte 0. */
    add     x9, x19, x24
    stp     xzr, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    mov     w10, #0xa0
    strb    w10, [x9, #0]
    add     w10, w23, #0x11
    strb    w10, [x9, #19]
    add     x0, x20, x24
    mov     x1, x9
    mov     x2, #20
    bl      SYM(mako_keccak256)
    /* slot_le[i]: U256 = 1 + i (LE word 0). */
    add     x9, x21, x24
    add     x10, x23, #1
    stp     x10, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    add     x0, sp, #64
    mov     x1, x9
    bl      SYM(mako_u256_to_be)
    add     x0, x22, x24
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_keccak256)
    add     x23, x23, #1
    b       .Lhcit_loop
.Lhcit_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #112
    ret
FN_END L_hc_init_tables

/* Helper: reset MakoStateDb L_hc_db and populate MakoStateRootScratch at x0. */
FN_BEGIN L_hc_reset_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* scratch */
    ADR_PAGE(x20, L_hc_db)
    ADD_PAGEOFF(x20, L_hc_db)
    mov     x0, x20
    bl      SYM(mako_db_init)
    mov     x0, x20
    ADR_PAGE(x1, L_hc_db_accs)
    ADD_PAGEOFF(x1, L_hc_db_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_hc_db_slots)
    ADD_PAGEOFF(x3, L_hc_db_slots)
    mov     x4, #128
    ADR_PAGE(x5, L_hc_db_ts)
    ADD_PAGEOFF(x5, L_hc_db_ts)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x20
    ADR_PAGE(x1, L_hc_db_codes)
    ADD_PAGEOFF(x1, L_hc_db_codes)
    mov     x2, #8
    ADR_PAGE(x3, L_hc_db_cbuf)
    ADD_PAGEOFF(x3, L_hc_db_cbuf)
    mov     x4, #256
    ADR_PAGE(x5, L_hc_db_jrn)
    ADD_PAGEOFF(x5, L_hc_db_jrn)
    mov     x6, #64
    bl      SYM(mako_db_bind_code_journal)
    ADR_PAGE(x9, L_hc_sr_ampt)
    ADD_PAGEOFF(x9, L_hc_sr_ampt)
    ADR_PAGE(x10, L_hc_sr_anodes)
    ADD_PAGEOFF(x10, L_hc_sr_anodes)
    mov     x11, #128
    stp     x9, x10, [x19, #DB_SR_ACCT_MPT]
    str     x11, [x19, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, L_hc_sr_smpt)
    ADD_PAGEOFF(x9, L_hc_sr_smpt)
    ADR_PAGE(x10, L_hc_sr_snodes)
    ADD_PAGEOFF(x10, L_hc_sr_snodes)
    stp     x9, x10, [x19, #DB_SR_STOR_MPT]
    str     x11, [x19, #DB_SR_STOR_MAX]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END L_hc_reset_db

/* Helper: clear all storage slots for addr20 in L_hc_db (simulates WIPED/SELFDESTRUCT). */
FN_BEGIN L_hc_db_wipe_slots
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* addr20 */
    ADR_PAGE(x20, L_hc_db)
    ADD_PAGEOFF(x20, L_hc_db)
    ldr     x21, [x20, #DB_SLOT_PTR]
    ldr     x22, [x20, #DB_SLOT_LEN]
    mov     x20, #0
.Lhcdw_loop:
    cmp     x20, x22
    b.hs    .Lhcdw_done
    add     x0, x21, x20, lsl #DB_SLOT_SHIFT
    ldrb    w9, [x0, #DB_SLOT_FLAGS]
    tbz     w9, #0, .Lhcdw_next
    mov     x1, x19
    bl      SYM(mako_db_addr_eq)
    cbz     x0, .Lhcdw_next
    add     x9, x21, x20, lsl #DB_SLOT_SHIFT
    strb    wzr, [x9, #DB_SLOT_FLAGS]
.Lhcdw_next:
    add     x20, x20, #1
    b       .Lhcdw_loop
.Lhcdw_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END L_hc_db_wipe_slots

/* Helper: mark addr20 destroyed (and wipe its slots) in L_hc_db. */
FN_BEGIN L_hc_db_delete_acc
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(L_hc_db_wipe_slots)
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    mov     x1, x19
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lhcda_done
    ADR_PAGE(x9, L_hc_db)
    ADD_PAGEOFF(x9, L_hc_db)
    ldr     x10, [x9, #DB_ACC_PTR]
    add     x10, x10, x0, lsl #DB_ACC_SHIFT
    ldrb    w11, [x10, #DB_ACC_FLAGS]
    orr     w11, w11, #DB_ACC_F_DESTROYED
    strb    w11, [x10, #DB_ACC_FLAGS]
.Lhcda_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END L_hc_db_delete_acc

/* Helper: set live account (addr20, nonce, bal_u64, chash32) in L_hc_db (clears DESTROYED). */
FN_BEGIN L_hc_db_set_acc
    sub     sp, sp, #80
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#79]: bal32 */
    mov     x19, x0                          /* addr20 */
    mov     x20, x1                          /* nonce */
    mov     x21, x3                          /* chash32 */
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ADR_PAGE(x22, L_hc_db)
    ADD_PAGEOFF(x22, L_hc_db)
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lhcdsa_done
    ldr     x9, [x22, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     w10, #(DB_ACC_F_LIVE | DB_ACC_F_TOUCHED)
    strb    w10, [x9, #DB_ACC_FLAGS]
    str     x20, [x9, #DB_ACC_NONCE]
    add     x0, x9, #DB_ACC_BALANCE
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_db_find_account)
    ldr     x9, [x22, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    add     x0, x9, #DB_ACC_CHASH
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lhcdsa_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #80
    ret
FN_END L_hc_db_set_acc

/* ---------------------------------------------------------------------------
 * Test 1: Vectors for sorted HashedPostState, merged HashedAccount/HashedStorage
 * cursors (shadowing, deletion, WIPED, seek, is_empty), and exact StateDB parity.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_test_trie_hashed_cursor_vectors
    sub     sp, sp, #672
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Stack:
     *   [sp, #64..#127]:  MakoHashedState base (64B)
     *   [sp, #128..#191]: MakoHashedState ov   (64B)
     *   [sp, #192..#223]: MakoHashedAccCursor acur (32B)
     *   [sp, #224..#303]: MakoHashedStorCursor scur (80B)
     *   [sp, #304..#431]: MakoHashedAccEntry / MakoHashedStorEntry tmp (128B)
     *   [sp, #432..#463]: u8 root_cur[32]
     *   [sp, #464..#495]: u8 root_db[32]
     *   [sp, #496..#543]: MakoStateRootScratch sr (48B)
     *   [sp, #544..#575]: u8 bal[32]
     *   [sp, #576..#607]: u8 prev_key[32]
     *   [sp, #608..#639]: u8 val[32]
     *   [sp, #640..#671]: u8 code_h[32]
     */
    bl      SYM(L_hc_init_tables)
    ADR_PAGE(x19, L_hc_addr_hashes)
    ADD_PAGEOFF(x19, L_hc_addr_hashes)
    ADR_PAGE(x20, L_hc_slot_hashes)
    ADD_PAGEOFF(x20, L_hc_slot_hashes)
    ADR_PAGE(x21, L_hc_empty_code)
    ADD_PAGEOFF(x21, L_hc_empty_code)
    ADR_PAGE(x22, L_hc_addrs20)
    ADD_PAGEOFF(x22, L_hc_addrs20)
    ADR_PAGE(x23, L_hc_slots_le)
    ADD_PAGEOFF(x23, L_hc_slots_le)

    /* Initialize base and overlay HashedState. */
    add     x0, sp, #64
    ADR_PAGE(x1, L_hc_base_accs)
    ADD_PAGEOFF(x1, L_hc_base_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_hc_base_slots)
    ADD_PAGEOFF(x3, L_hc_base_slots)
    mov     x4, #64
    bl      SYM(mako_trie_hstate_init)

    add     x0, sp, #128
    ADR_PAGE(x1, L_hc_ov_accs)
    ADD_PAGEOFF(x1, L_hc_ov_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_hc_ov_slots)
    ADD_PAGEOFF(x3, L_hc_ov_slots)
    mov     x4, #64
    bl      SYM(mako_trie_hstate_init)

    /* 1. NULL/NULL state_root must equal EMPTY_TRIE_ROOT. */
    mov     x0, #0
    mov     x1, #0
    add     x2, sp, #432
    ADR_PAGE(x3, L_hc_acc_hb)
    ADD_PAGEOFF(x3, L_hc_acc_hb)
    ADR_PAGE(x4, L_hc_stor_hb)
    ADD_PAGEOFF(x4, L_hc_stor_hb)
    bl      SYM(mako_trie_hcur_state_root)
    cbnz    x0, .Lhcv_fail
    add     x0, sp, #432
    ADR_PAGE(x1, L_hc_empty_root)
    ADD_PAGEOFF(x1, L_hc_empty_root)
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lhcv_fail

    /* 2. Populate base with accounts 0, 1, 2 (out of order: 2, 0, 1) + slots. */
    add     x9, sp, #544
    stp     xzr, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    mov     x9, #100
    str     x9, [sp, #544]
    add     x0, sp, #64
    add     x1, x19, #(2 * 32)
    mov     x2, #2
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)
    cbnz    x0, .Lhcv_fail

    mov     x9, #10
    str     x9, [sp, #544]
    add     x0, sp, #64
    add     x1, x19, #(0 * 32)
    mov     x2, #1
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)
    cbnz    x0, .Lhcv_fail

    mov     x9, #50
    str     x9, [sp, #544]
    add     x0, sp, #64
    add     x1, x19, #(1 * 32)
    mov     x2, #5
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)
    cbnz    x0, .Lhcv_fail

    /* Overwrite acc 1 nonce 5 -> 6 (in-place: acc_len stays 3). */
    add     x0, sp, #64
    add     x1, x19, #(1 * 32)
    mov     x2, #6
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)
    cbnz    x0, .Lhcv_fail
    ldr     x9, [sp, #(64 + HSTATE_ACC_LEN)]
    cmp     x9, #3
    b.ne    .Lhcv_fail

    /* Base slots for acc 0: s0=11, s1=22, s2=33; for acc 1: s0=77, s1=88. */
    add     x9, sp, #608
    stp     xzr, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    mov     x9, #11
    str     x9, [sp, #608]
    add     x0, sp, #64
    add     x1, x19, #0
    add     x2, x20, #0
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    mov     x9, #22
    str     x9, [sp, #608]
    add     x0, sp, #64
    add     x1, x19, #0
    add     x2, x20, #32
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    mov     x9, #33
    str     x9, [sp, #608]
    add     x0, sp, #64
    add     x1, x19, #0
    add     x2, x20, #64
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    mov     x9, #77
    str     x9, [sp, #608]
    add     x0, sp, #64
    add     x1, x19, #32
    add     x2, x20, #0
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    mov     x9, #88
    str     x9, [sp, #608]
    add     x0, sp, #64
    add     x1, x19, #32
    add     x2, x20, #32
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)

    /* 3. Populate overlay:
     *   - acc 0: live shadow (nonce=9, bal=999), slots: s1=222 (shadow), s2=0 (del), s3=444 (new)
     *   - acc 1: WIPED + recreated (nonce=1, bal=555), overlay slot s2=500 only (s0/s1 wiped!)
     *   - acc 2: DELETED tombstone (hides base acc 2!)
     *   - acc 3: overlay-only new contract with non-empty code_hash
     *   - acc 4: EIP-161 empty account (nonce=0, bal=0, KECCAK_EMPTY -> pruned in state_root!)
     */
    mov     x9, #999
    str     x9, [sp, #544]
    add     x0, sp, #128
    add     x1, x19, #0
    mov     x2, #9
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)

    mov     x9, #222
    str     x9, [sp, #608]
    add     x0, sp, #128
    add     x1, x19, #0
    add     x2, x20, #32
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    str     xzr, [sp, #608]
    add     x0, sp, #128
    add     x1, x19, #0
    add     x2, x20, #64
    add     x3, sp, #608
    mov     x4, #0                           /* zero val auto-marks DELETED */
    bl      SYM(mako_trie_hstate_put_slot)
    mov     x9, #444
    str     x9, [sp, #608]
    add     x0, sp, #128
    add     x1, x19, #0
    add     x2, x20, #96
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)

    /* acc 1 WIPED + recreated with only s2=500. */
    mov     x9, #555
    str     x9, [sp, #544]
    add     x0, sp, #128
    add     x1, x19, #32
    mov     x2, #1
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #(HACC_ENT_F_LIVE | HACC_ENT_F_WIPED)
    bl      SYM(mako_trie_hstate_put_account)
    mov     x9, #500
    str     x9, [sp, #608]
    add     x0, sp, #128
    add     x1, x19, #32
    add     x2, x20, #64
    add     x3, sp, #608
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)

    /* acc 2 DELETED. */
    str     xzr, [sp, #544]
    add     x0, sp, #128
    add     x1, x19, #64
    mov     x2, #0
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #(HACC_ENT_F_LIVE | HACC_ENT_F_DELETED)
    bl      SYM(mako_trie_hstate_put_account)

    /* acc 3 new contract (code_h = keccak("code3") = hash of addr 3). */
    add     x0, sp, #640
    add     x1, x19, #96
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x9, #0
    str     x9, [sp, #544]
    add     x0, sp, #128
    add     x1, x19, #96
    mov     x2, #0
    add     x3, sp, #544
    add     x4, sp, #640
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)

    /* acc 4 EIP-161 empty. */
    add     x0, sp, #128
    add     x1, x19, #128
    mov     x2, #0
    add     x3, sp, #544
    mov     x4, x21
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)

    /* 4. Walk merged account cursor: 4 live entries (0,1,3,4) in strict ascending order. */
    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_trie_hcur_acc_init)
    mov     x24, #0
.Lhcv_awalk:
    add     x0, sp, #192
    add     x1, sp, #304
    bl      SYM(mako_trie_hcur_acc_next)
    cbz     x0, .Lhcv_awalk_done
    cbz     x24, .Lhcv_asave
    add     x0, sp, #576
    add     x1, sp, #304
    bl      SYM(mako_trie_hstate_cmp32)
    cmp     x0, #-1                          /* strict ascending: prev < cur */
    b.ne    .Lhcv_fail
.Lhcv_asave:
    add     x0, sp, #576
    add     x1, sp, #304
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x24, x24, #1
    b       .Lhcv_awalk
.Lhcv_awalk_done:
    cmp     x24, #4
    b.ne    .Lhcv_fail

    /* 5. Test acc_seek(acc 0) returns acc 0 with shadowed nonce=9. */
    add     x0, sp, #192
    add     x1, x19, #0
    add     x2, sp, #304
    bl      SYM(mako_trie_hcur_acc_seek)
    cmp     x0, #1
    b.ne    .Lhcv_fail
    ldr     x9, [sp, #(304 + HACC_ENT_NONCE)]
    cmp     x9, #9
    b.ne    .Lhcv_fail

    /* 6. Storage cursor on acc 0 (not wiped): 3 live slots (s0=11,s1=222,s3=444), sum=677. */
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #128
    add     x3, x19, #0
    bl      SYM(mako_trie_hcur_stor_init)
    add     x0, sp, #224
    bl      SYM(mako_trie_hcur_stor_is_empty)
    cbnz    x0, .Lhcv_fail
    mov     x24, #0                          /* count */
    mov     x11, #0                          /* sum — wait: x11 is caller-saved! use stack! */
    str     xzr, [sp, #608]
.Lhcv_s0_walk:
    add     x0, sp, #224
    add     x1, sp, #304
    bl      SYM(mako_trie_hcur_stor_next)
    cbz     x0, .Lhcv_s0_done
    ldr     x9, [sp, #(304 + HSTOR_ENT_VAL)]
    ldr     x10, [sp, #608]
    add     x10, x10, x9
    str     x10, [sp, #608]
    add     x24, x24, #1
    b       .Lhcv_s0_walk
.Lhcv_s0_done:
    cmp     x24, #3
    b.ne    .Lhcv_fail
    ldr     x9, [sp, #608]
    cmp     x9, #677
    b.ne    .Lhcv_fail

    /* 7. Re-scope storage cursor to acc 1 (WIPED): only 1 live slot (s2=500), base s0/s1 gone! */
    add     x0, sp, #224
    add     x1, x19, #32
    bl      SYM(mako_trie_hcur_stor_set_addr)
    add     x0, sp, #224
    bl      SYM(mako_trie_hcur_stor_is_empty)
    cbnz    x0, .Lhcv_fail
    add     x0, sp, #224
    add     x1, sp, #304
    bl      SYM(mako_trie_hcur_stor_next)
    cmp     x0, #1
    b.ne    .Lhcv_fail
    ldr     x9, [sp, #(304 + HSTOR_ENT_VAL)]
    cmp     x9, #500
    b.ne    .Lhcv_fail
    add     x0, sp, #224
    add     x1, sp, #304
    bl      SYM(mako_trie_hcur_stor_next)
    cbnz    x0, .Lhcv_fail

    /* 8. Re-scope storage cursor to acc 2 (DELETED -> wiped): must report is_empty == 1! */
    add     x0, sp, #224
    add     x1, x19, #64
    bl      SYM(mako_trie_hcur_stor_set_addr)
    add     x0, sp, #224
    bl      SYM(mako_trie_hcur_stor_is_empty)
    cmp     x0, #1
    b.ne    .Lhcv_fail

    /* 9. Compute cursor-driven state_root and compare bit-for-bit against StateDB oracle! */
    add     x0, sp, #64
    add     x1, sp, #128
    add     x2, sp, #432
    ADR_PAGE(x3, L_hc_acc_hb)
    ADD_PAGEOFF(x3, L_hc_acc_hb)
    ADR_PAGE(x4, L_hc_stor_hb)
    ADD_PAGEOFF(x4, L_hc_stor_hb)
    bl      SYM(mako_trie_hcur_state_root)
    cbnz    x0, .Lhcv_fail

    /* Build exact post-overlay state in StateDB L_hc_db. */
    add     x0, sp, #496
    bl      SYM(L_hc_reset_db)
    /* acc 0: nonce=9, bal=999, chash=empty, slots s0=11, s1=222, s3=444 */
    add     x0, x22, #0
    mov     x1, #9
    mov     x2, #999
    mov     x3, x21
    bl      SYM(L_hc_db_set_acc)
    add     x9, sp, #608
    stp     xzr, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    mov     x9, #11
    str     x9, [sp, #608]
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x22, #0
    add     x2, x23, #0
    add     x3, sp, #608
    bl      SYM(mako_db_sstore)
    mov     x9, #222
    str     x9, [sp, #608]
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x22, #0
    add     x2, x23, #32
    add     x3, sp, #608
    bl      SYM(mako_db_sstore)
    mov     x9, #444
    str     x9, [sp, #608]
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x22, #0
    add     x2, x23, #96
    add     x3, sp, #608
    bl      SYM(mako_db_sstore)

    /* acc 1: nonce=1, bal=555, chash=empty, slot s2=500 */
    add     x0, x22, #32
    mov     x1, #1
    mov     x2, #555
    mov     x3, x21
    bl      SYM(L_hc_db_set_acc)
    mov     x9, #500
    str     x9, [sp, #608]
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x22, #32
    add     x2, x23, #64
    add     x3, sp, #608
    bl      SYM(mako_db_sstore)

    /* acc 3: nonce=0, bal=0, chash=code_h */
    add     x0, x22, #96
    mov     x1, #0
    mov     x2, #0
    add     x3, sp, #640
    bl      SYM(L_hc_db_set_acc)

    /* acc 4: EIP-161 empty (must also be pruned identically). */
    add     x0, x22, #128
    mov     x1, #0
    mov     x2, #0
    mov     x3, x21
    bl      SYM(L_hc_db_set_acc)

    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, sp, #464
    add     x2, sp, #496
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhcv_fail

    add     x0, sp, #432
    add     x1, sp, #464
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lhcv_fail

    mov     x0, #0
    b       .Lhcv_ret
.Lhcv_fail:
    mov     x0, #1
.Lhcv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #672
    ret
FN_END mako_test_trie_hashed_cursor_vectors

/* ---------------------------------------------------------------------------
 * Test 2: 24-round PRNG-seeded differential fuzz comparing merged (base, overlay)
 * HashedPostState cursor state_root directly against MakoStateDb state_root
 * across account updates, deletions, WIPED recreations, zero-slot deletions,
 * EIP-161 empty accounts, and storage emptiness invariants.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_test_trie_hashed_cursor_fuzz
    sub     sp, sp, #544
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* Stack:
     *   [sp, #96..#127]:  prng_state[4] (32B)
     *   [sp, #128..#191]: MakoHashedState base (64B)
     *   [sp, #192..#255]: MakoHashedState ov   (64B)
     *   [sp, #256..#303]: MakoStateRootScratch sr (48B)
     *   [sp, #304..#335]: root_cur[32]
     *   [sp, #336..#367]: root_db[32]
     *   [sp, #368..#399]: bal[32]
     *   [sp, #400..#431]: val[32]
     *   [sp, #432..#511]: MakoHashedStorCursor scur (80B)
     *   [sp, #512..#543]: sroot[32]
     */
    bl      SYM(L_hc_init_tables)
    add     x0, sp, #96
    movz    x1, #0x42d1
    movk    x1, #0x7f4a, lsl #16
    bl      SYM(mako_prng_seed)

    ADR_PAGE(x19, L_hc_addr_hashes)
    ADD_PAGEOFF(x19, L_hc_addr_hashes)
    ADR_PAGE(x20, L_hc_slot_hashes)
    ADD_PAGEOFF(x20, L_hc_slot_hashes)
    ADR_PAGE(x21, L_hc_addrs20)
    ADD_PAGEOFF(x21, L_hc_addrs20)
    ADR_PAGE(x22, L_hc_slots_le)
    ADD_PAGEOFF(x22, L_hc_slots_le)
    ADR_PAGE(x23, L_hc_empty_code)
    ADD_PAGEOFF(x23, L_hc_empty_code)

    mov     x24, #0                          /* round 0..23 */
.Lhcf_round:
    cmp     x24, #24
    b.hs    .Lhcf_pass

    add     x0, sp, #128
    ADR_PAGE(x1, L_hc_base_accs)
    ADD_PAGEOFF(x1, L_hc_base_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_hc_base_slots)
    ADD_PAGEOFF(x3, L_hc_base_slots)
    mov     x4, #64
    bl      SYM(mako_trie_hstate_init)

    add     x0, sp, #192
    ADR_PAGE(x1, L_hc_ov_accs)
    ADD_PAGEOFF(x1, L_hc_ov_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_hc_ov_slots)
    ADD_PAGEOFF(x3, L_hc_ov_slots)
    mov     x4, #64
    bl      SYM(mako_trie_hstate_init)

    add     x0, sp, #256
    bl      SYM(L_hc_reset_db)

    /* Phase A: 10 random base mutations applied to BOTH base and StateDB. */
    mov     x25, #0
.Lhcf_base_loop:
    cmp     x25, #10
    b.hs    .Lhcf_ov_phase
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    mov     x26, x0                          /* rnd */
    and     x27, x26, #7                     /* acc_id 0..7 */
    lsr     x28, x26, #3
    and     x28, x28, #7                     /* slot_id 0..7 */
    tbnz    x26, #6, .Lhcf_base_slot
    /* Upsert base account (nonce = (rnd>>8)&3, bal = (rnd>>10)&15). */
    lsr     x9, x26, #8
    and     x9, x9, #3
    lsr     x10, x26, #10
    and     x10, x10, #15
    stp     x10, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    add     x0, sp, #128
    add     x1, x19, x27, lsl #5
    mov     x2, x9
    add     x3, sp, #368
    mov     x4, x23
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)
    cbnz    x0, .Lhcf_fail
    lsr     x1, x26, #8
    and     x1, x1, #3
    lsr     x2, x26, #10
    and     x2, x2, #15
    add     x0, x21, x27, lsl #5
    mov     x3, x23
    bl      SYM(L_hc_db_set_acc)
    b       .Lhcf_base_next
.Lhcf_base_slot:
    /* Ensure account exists in both (nonce=1, bal=1) before writing slot. */
    mov     x9, #1
    stp     x9, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    add     x0, sp, #128
    add     x1, x19, x27, lsl #5
    mov     x2, #1
    add     x3, sp, #368
    mov     x4, x23
    mov     x5, #HACC_ENT_F_LIVE
    bl      SYM(mako_trie_hstate_put_account)
    add     x0, x21, x27, lsl #5
    mov     x1, #1
    mov     x2, #1
    mov     x3, x23
    bl      SYM(L_hc_db_set_acc)
    lsr     x9, x26, #14
    and     x9, x9, #15                      /* val 0..15 (0 = delete) */
    stp     x9, xzr, [sp, #400]
    stp     xzr, xzr, [sp, #416]
    add     x0, sp, #128
    add     x1, x19, x27, lsl #5
    add     x2, x20, x28, lsl #5
    add     x3, sp, #400
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x21, x27, lsl #5
    add     x2, x22, x28, lsl #5
    add     x3, sp, #400
    bl      SYM(mako_db_sstore)
.Lhcf_base_next:
    add     x25, x25, #1
    b       .Lhcf_base_loop

    /* Phase B: 8 random overlay ops (shadow, delete, wipe+recreate, slot put/zero). */
.Lhcf_ov_phase:
    mov     x25, #0
.Lhcf_ov_loop:
    cmp     x25, #8
    b.hs    .Lhcf_check
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    mov     x26, x0
    and     x27, x26, #7                     /* acc_id 0..7 */
    lsr     x28, x26, #3
    and     x28, x28, #7                     /* slot_id 0..7 */
    lsr     x9, x26, #6
    and     x9, x9, #3                       /* op: 0=shadow, 1=del, 2=wipe+recreate, 3=slot */
    cbz     x9, .Lhcf_ov_shadow
    cmp     x9, #1
    b.eq    .Lhcf_ov_del
    cmp     x9, #2
    b.eq    .Lhcf_ov_wipe
    /* op 3: write/zero slot on acc_id (only if live in db so DB & cursor match). */
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x21, x27, lsl #5
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lhcf_ov_next
    ADR_PAGE(x9, L_hc_db)
    ADD_PAGEOFF(x9, L_hc_db)
    ldr     x10, [x9, #DB_ACC_PTR]
    add     x10, x10, x0, lsl #DB_ACC_SHIFT
    ldrb    w11, [x10, #DB_ACC_FLAGS]
    tst     w11, #DB_ACC_F_DESTROYED
    b.ne    .Lhcf_ov_next
    lsr     x9, x26, #14
    and     x9, x9, #15
    stp     x9, xzr, [sp, #400]
    stp     xzr, xzr, [sp, #416]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    add     x2, x20, x28, lsl #5
    add     x3, sp, #400
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x21, x27, lsl #5
    add     x2, x22, x28, lsl #5
    add     x3, sp, #400
    bl      SYM(mako_db_sstore)
    b       .Lhcf_ov_next
.Lhcf_ov_shadow:
    /* Preserve WIPED flag if overlay already wiped this account earlier in this round! */
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    bl      SYM(mako_trie_hstate_acc_is_wiped)
    mov     x5, #HACC_ENT_F_LIVE
    cbz     x0, .Lhcf_os_nowipe
    orr     x5, x5, #HACC_ENT_F_WIPED
.Lhcf_os_nowipe:
    lsr     x9, x26, #8
    and     x9, x9, #3
    lsr     x10, x26, #10
    and     x10, x10, #15
    stp     x10, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    mov     x2, x9
    add     x3, sp, #368
    mov     x4, x23
    bl      SYM(mako_trie_hstate_put_account)
    lsr     x1, x26, #8
    and     x1, x1, #3
    lsr     x2, x26, #10
    and     x2, x2, #15
    add     x0, x21, x27, lsl #5
    mov     x3, x23
    bl      SYM(L_hc_db_set_acc)
    b       .Lhcf_ov_next
.Lhcf_ov_del:
    stp     xzr, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    mov     x2, #0
    add     x3, sp, #368
    mov     x4, x23
    mov     x5, #(HACC_ENT_F_LIVE | HACC_ENT_F_DELETED | HACC_ENT_F_WIPED)
    bl      SYM(mako_trie_hstate_put_account)
    /* Clear any prior overlay slots for acc_id too so recreate/delete is clean. */
    mov     x28, #0
.Lhcf_od_clr:
    cmp     x28, #8
    b.hs    .Lhcf_od_db
    stp     xzr, xzr, [sp, #400]
    stp     xzr, xzr, [sp, #416]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    add     x2, x20, x28, lsl #5
    add     x3, sp, #400
    mov     x4, #1
    bl      SYM(mako_trie_hstate_put_slot)
    add     x28, x28, #1
    b       .Lhcf_od_clr
.Lhcf_od_db:
    add     x0, x21, x27, lsl #5
    bl      SYM(L_hc_db_delete_acc)
    b       .Lhcf_ov_next
.Lhcf_ov_wipe:
    /* Wipe existing storage + recreate account with 1 fresh non-zero slot. */
    mov     x28, #0
.Lhcf_ow_clr:
    cmp     x28, #8
    b.hs    .Lhcf_ow_set
    stp     xzr, xzr, [sp, #400]
    stp     xzr, xzr, [sp, #416]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    add     x2, x20, x28, lsl #5
    add     x3, sp, #400
    mov     x4, #1
    bl      SYM(mako_trie_hstate_put_slot)
    add     x28, x28, #1
    b       .Lhcf_ow_clr
.Lhcf_ow_set:
    add     x0, x21, x27, lsl #5
    bl      SYM(L_hc_db_wipe_slots)
    mov     x9, #77
    stp     x9, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    mov     x2, #2
    add     x3, sp, #368
    mov     x4, x23
    mov     x5, #(HACC_ENT_F_LIVE | HACC_ENT_F_WIPED)
    bl      SYM(mako_trie_hstate_put_account)
    add     x0, x21, x27, lsl #5
    mov     x1, #2
    mov     x2, #77
    mov     x3, x23
    bl      SYM(L_hc_db_set_acc)
    lsr     x28, x26, #3
    and     x28, x28, #7
    add     x9, x24, #1
    stp     x9, xzr, [sp, #400]
    stp     xzr, xzr, [sp, #416]
    add     x0, sp, #192
    add     x1, x19, x27, lsl #5
    add     x2, x20, x28, lsl #5
    add     x3, sp, #400
    mov     x4, #0
    bl      SYM(mako_trie_hstate_put_slot)
    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, x21, x27, lsl #5
    add     x2, x22, x28, lsl #5
    add     x3, sp, #400
    bl      SYM(mako_db_sstore)
.Lhcf_ov_next:
    add     x25, x25, #1
    b       .Lhcf_ov_loop

    /* Phase C: Differential check — cursor state_root MUST equal StateDB state_root! */
.Lhcf_check:
    add     x0, sp, #128
    add     x1, sp, #192
    add     x2, sp, #304
    ADR_PAGE(x3, L_hc_acc_hb)
    ADD_PAGEOFF(x3, L_hc_acc_hb)
    ADR_PAGE(x4, L_hc_stor_hb)
    ADD_PAGEOFF(x4, L_hc_stor_hb)
    bl      SYM(mako_trie_hcur_state_root)
    cbnz    x0, .Lhcf_fail

    ADR_PAGE(x0, L_hc_db)
    ADD_PAGEOFF(x0, L_hc_db)
    add     x1, sp, #336
    add     x2, sp, #256
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhcf_fail

    add     x0, sp, #304
    add     x1, sp, #336
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lhcf_fail

    /* Phase D: Verify is_storage_empty iff storage_root == EMPTY_TRIE_ROOT across all 8 addrs. */
    mov     x25, #0
.Lhcf_emp_loop:
    cmp     x25, #8
    b.hs    .Lhcf_next_round
    add     x0, sp, #432
    add     x1, sp, #128
    add     x2, sp, #192
    add     x3, x19, x25, lsl #5
    bl      SYM(mako_trie_hcur_stor_init)
    add     x0, sp, #432
    bl      SYM(mako_trie_hcur_stor_is_empty)
    mov     x26, x0                          /* is_empty */
    add     x0, sp, #128
    add     x1, sp, #192
    add     x2, x19, x25, lsl #5
    add     x3, sp, #512
    ADR_PAGE(x4, L_hc_stor_hb)
    ADD_PAGEOFF(x4, L_hc_stor_hb)
    bl      SYM(mako_trie_hcur_storage_root)
    cbnz    x0, .Lhcf_fail
    add     x0, sp, #512
    ADR_PAGE(x1, L_hc_empty_root)
    ADD_PAGEOFF(x1, L_hc_empty_root)
    bl      SYM(mako_trie_eq32)
    cmp     x0, x26
    b.ne    .Lhcf_fail
    add     x25, x25, #1
    b       .Lhcf_emp_loop

.Lhcf_next_round:
    add     x24, x24, #1
    b       .Lhcf_round

.Lhcf_pass:
    mov     x0, #0
    b       .Lhcf_ret
.Lhcf_fail:
    mov     x0, #1
.Lhcf_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
FN_END mako_test_trie_hashed_cursor_fuzz
