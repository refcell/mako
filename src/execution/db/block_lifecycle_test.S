/* Native AArch64 EIP-1153/2929/2200/161/6780 lifecycle & multi-block compaction fuzz tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"
#include "../trie/trie.inc"

#define BLC_ACC_CAP     16
#define BLC_SLOT_CAP    32
#define BLC_TS_CAP      16
#define BLC_CODE_CAP    16
#define BLC_CBUF_CAP    4096
#define BLC_JRN_CAP     128
#define BLC_MPT_NODES   256

.macro BLC_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_RODATA
.p2align 3
L_blc_addr_a:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
L_blc_addr_b:
    .byte 0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb
    .byte 0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05,0x06
L_blc_addr_c:
    .byte 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc
    .byte 0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05,0x06,0x07
L_blc_code:
    .byte 0x60,0x42,0x60,0x00,0x55,0x00

SECTION_BSS
.p2align 4
L_blc_db:       .space DB_STATE_SIZE
.p2align 4
L_blc_accs:     .space BLC_ACC_CAP * DB_ACC_SIZE
.p2align 4
L_blc_slots:    .space BLC_SLOT_CAP * DB_SLOT_SIZE
.p2align 4
L_blc_ts:       .space BLC_TS_CAP * DB_TS_SIZE
.p2align 4
L_blc_codes:    .space BLC_CODE_CAP * DB_CODE_SIZE
.p2align 4
L_blc_cbuf:     .space BLC_CBUF_CAP
.p2align 4
L_blc_jrn:      .space BLC_JRN_CAP * DB_JRN_SIZE
.p2align 4
L_blc_sr:       .space DB_SR_SIZE
.p2align 4
L_blc_ampt:     .space MPT_SIZE
.p2align 4
L_blc_anodes:   .space BLC_MPT_NODES * MPT_NODE_SIZE
.p2align 4
L_blc_smpt:     .space MPT_SIZE
.p2align 4
L_blc_snodes:   .space BLC_MPT_NODES * MPT_NODE_SIZE
.p2align 4
L_blc_prng:     .space 32

.text

/* Helper: reset L_blc_db & L_blc_sr to a clean empty StateDB. */
FN_LOCAL .Lblc_init_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    BLC_ADDR x19, L_blc_db
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    BLC_ADDR x1, L_blc_accs
    mov     x2, #BLC_ACC_CAP
    BLC_ADDR x3, L_blc_slots
    mov     x4, #BLC_SLOT_CAP
    BLC_ADDR x5, L_blc_ts
    mov     x6, #BLC_TS_CAP
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    BLC_ADDR x1, L_blc_codes
    mov     x2, #BLC_CODE_CAP
    BLC_ADDR x3, L_blc_cbuf
    mov     x4, #BLC_CBUF_CAP
    BLC_ADDR x5, L_blc_jrn
    mov     x6, #BLC_JRN_CAP
    bl      SYM(mako_db_bind_code_journal)
    BLC_ADDR x9, L_blc_sr
    BLC_ADDR x10, L_blc_ampt
    BLC_ADDR x11, L_blc_anodes
    mov     x12, #BLC_MPT_NODES
    str     x10, [x9, #DB_SR_ACCT_MPT]
    str     x11, [x9, #DB_SR_ACCT_NODES]
    str     x12, [x9, #DB_SR_ACCT_MAX]
    BLC_ADDR x10, L_blc_smpt
    BLC_ADDR x11, L_blc_snodes
    str     x10, [x9, #DB_SR_STOR_MPT]
    str     x11, [x9, #DB_SR_STOR_NODES]
    str     x12, [x9, #DB_SR_STOR_MAX]
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END .Lblc_init_db

/* Test 1: EIP-1153 transient clear, EIP-2929 warm clear, EIP-2200 orig_value sync,
 * EIP-161 touched-empty pruning, EIP-6780 selfdestruct slot purge & state_root invariance. */
FN_BEGIN mako_test_db_lifecycle_eips
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: w32_a; [sp,#80..#111]: w32_b;
     * [sp,#112..#143]: root_before[32]; [sp,#144..#175]: root_after[32] */

    bl      .Lblc_init_db
    mov     x19, x0                  /* db */

    /* Account A: live contract with balance=100, nonce=3, code, 2 slots (slot1=77, slot2=0) */
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lble_fail
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    mov     x2, #3
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Lble_fail
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x9, #100
    str     x9, [sp, #48]
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    add     x2, sp, #48
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Lble_fail
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    BLC_ADDR x2, L_blc_code
    mov     x3, #6
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lble_fail
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Lble_fail

    /* Slot 1 = 77 (live non-zero); Slot 2 = 99 then cleared to 0 */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x9, #1
    str     x9, [sp, #48]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x9, #77
    str     x9, [sp, #80]
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lble_fail

    mov     x9, #2
    str     x9, [sp, #48]
    mov     x9, #99
    str     x9, [sp, #80]
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lble_fail
    str     xzr, [sp, #80]
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lble_fail

    /* EIP-1153 transient storage write on Account A */
    mov     x9, #5
    str     x9, [sp, #48]
    mov     x9, #555
    str     x9, [sp, #80]
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_tstore)
    cbnz    x0, .Lble_fail

    /* Account B: contract with storage slot, then SELFDESTRUCTed (EIP-6780) */
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_b
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lble_fail
    mov     x9, #9
    str     x9, [sp, #48]
    mov     x9, #888
    str     x9, [sp, #80]
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_b
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lble_fail
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_b
    bl      SYM(mako_db_j_selfdestruct)
    cbnz    x0, .Lble_fail

    /* Account C: touched EIP-161 empty account (nonce=0, bal=0, empty code) */
    mov     x0, x19
    BLC_ADDR x1, L_blc_addr_c
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lble_fail
    mov     x20, x0
    BLC_ADDR x9, L_blc_accs
    lsl     x10, x20, #DB_ACC_SHIFT
    add     x9, x9, x10
    ldrb    w11, [x9, #DB_ACC_FLAGS]
    orr     w11, w11, #DB_ACC_F_TOUCHED
    strb    w11, [x9, #DB_ACC_FLAGS]

    /* Compute state_root BEFORE finalize_block */
    mov     x0, x19
    add     x1, sp, #112
    BLC_ADDR x2, L_blc_sr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lble_fail

    /* Run full end-of-block lifecycle + compaction */
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* Verify: ts_len == 0, jrn_len == 0, snap_depth == 0 */
    ldr     x9, [x19, #DB_TS_LEN]
    cbnz    x9, .Lble_fail
    ldr     x9, [x19, #DB_JRN_LEN]
    cbnz    x9, .Lble_fail
    ldr     x9, [x19, #DB_SNAP_DEPTH]
    cbnz    x9, .Lble_fail

    /* Verify compaction reclaimed Account B (destroyed) and C (EIP-161 empty): acc_len == 1 */
    ldr     x9, [x19, #DB_ACC_LEN]
    cmp     x9, #1
    b.ne    .Lble_fail

    /* Verify compaction reclaimed A's zeroed slot2 & B's destroyed slot: slot_len == 1 */
    ldr     x9, [x19, #DB_SLOT_LEN]
    cmp     x9, #1
    b.ne    .Lble_fail

    /* Verify Account A has ONLY DB_ACC_F_LIVE (warm/created/touched cleared!) */
    BLC_ADDR x9, L_blc_accs
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    cmp     w10, #DB_ACC_F_LIVE
    b.ne    .Lble_fail

    /* Verify surviving Slot 1 has ONLY DB_SLOT_F_LIVE and orig_value == value (77) */
    BLC_ADDR x9, L_blc_slots
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    cmp     w10, #DB_SLOT_F_LIVE
    b.ne    .Lble_fail
    ldr     x11, [x9, #DB_SLOT_VAL]
    ldr     x12, [x9, #DB_SLOT_ORIG]
    cmp     x11, #77
    b.ne    .Lble_fail
    cmp     x12, #77
    b.ne    .Lble_fail

    /* Compute state_root AFTER finalize_block -> MUST match bit-for-bit! */
    mov     x0, x19
    add     x1, sp, #144
    BLC_ADDR x2, L_blc_sr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lble_fail
    add     x0, sp, #112
    add     x1, sp, #144
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lble_fail

    mov     x0, #0
    b       .Lble_ret
.Lble_fail:
    mov     x0, #1
.Lble_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_test_db_lifecycle_eips

/* Test 2: 32-block seeded fuzz on bounded 16-acct / 32-slot arenas verifying zero table
 * exhaustion and exact state_root invariance across every block finalization. */
FN_BEGIN mako_test_db_lifecycle_multi_block_fuzz
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: addr[20]+pad; [sp,#96..#127]: key32; [sp,#128..#159]: val32;
     * [sp,#160..#191]: root_before[32]; [sp,#192..#223]: root_after[32] */

    bl      .Lblc_init_db
    mov     x19, x0                  /* db */
    BLC_ADDR x20, L_blc_prng
    mov     x0, x20
    movz    x1, #0x11fe
    movk    x1, #0xc7c1, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x21, #0                  /* block = 0..31 */
.Lblf_block:
    cmp     x21, #32
    b.hs    .Lblf_pass

    /* Perform 6 random ops per block (bounded to <= 8 live accounts so capacity never exceeded) */
    mov     x22, #0
.Lblf_op:
    cmp     x22, #6
    b.hs    .Lblf_finalize
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x23, x0                  /* rnd */

    /* Build deterministic address from 8-account pool (id = rnd & 7) */
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    and     x9, x23, #7
    add     x9, x9, #0x40
    strb    w9, [sp, #64]
    lsr     x10, x23, #3
    and     x10, x10, #3             /* action in 0..3 */

    /* Action 0: create/update balance & nonce + warm */
    cbnz    x10, .Lblf_act1
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lblf_fail
    mov     x0, x19
    add     x1, sp, #64
    lsr     x2, x23, #8
    and     x2, x2, #0xff
    add     x2, x2, #1
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Lblf_fail
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    lsr     x9, x23, #16
    and     x9, x9, #0xffff
    str     x9, [sp, #128]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Lblf_fail
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Lblf_fail
    b       .Lblf_next_op

.Lblf_act1:
    /* Action 1: SSTORE (50% non-zero, 50% zero clear) on slot id in 0..2 */
    cmp     x10, #1
    b.ne    .Lblf_act2
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lblf_fail
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    lsr     x9, x23, #6
    and     x9, x9, #3
    str     x9, [sp, #96]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    tbnz    x23, #10, .Lblf_do_sstore
    lsr     x9, x23, #12
    and     x9, x9, #0xfff
    add     x9, x9, #1
    str     x9, [sp, #128]
.Lblf_do_sstore:
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Lblf_fail
    b       .Lblf_next_op

.Lblf_act2:
    /* Action 2: TSTORE ephemeral value */
    cmp     x10, #2
    b.ne    .Lblf_act3
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    str     x22, [sp, #96]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    str     x23, [sp, #128]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_j_tstore)
    cbnz    x0, .Lblf_fail
    b       .Lblf_next_op

.Lblf_act3:
    /* Action 3: SELFDESTRUCT if present */
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lblf_next_op
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_j_selfdestruct)
    cbnz    x0, .Lblf_fail

.Lblf_next_op:
    add     x22, x22, #1
    b       .Lblf_op

.Lblf_finalize:
    /* Compute state_root BEFORE finalize_block */
    mov     x0, x19
    add     x1, sp, #160
    BLC_ADDR x2, L_blc_sr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lblf_fail

    /* Finalize block (clears transient, purges destroyed/empty, syncs orig_value, compacts) */
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* Compute state_root AFTER finalize_block -> MUST match bit-for-bit */
    mov     x0, x19
    add     x1, sp, #192
    BLC_ADDR x2, L_blc_sr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lblf_fail
    add     x0, sp, #160
    add     x1, sp, #192
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lblf_fail

    /* Verify post-block invariants: ts_len==0, jrn_len==0, all slots non-zero & synced */
    ldr     x9, [x19, #DB_TS_LEN]
    cbnz    x9, .Lblf_fail
    ldr     x9, [x19, #DB_JRN_LEN]
    cbnz    x9, .Lblf_fail
    ldr     x24, [x19, #DB_SLOT_LEN]
    BLC_ADDR x23, L_blc_slots
    mov     x22, #0
.Lblf_chk_slots:
    cmp     x22, x24
    b.hs    .Lblf_next_blk
    lsl     x9, x22, #DB_SLOT_SHIFT
    add     x9, x23, x9
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    cmp     w10, #DB_SLOT_F_LIVE
    b.ne    .Lblf_fail
    add     x0, x9, #DB_SLOT_VAL
    add     x1, x9, #DB_SLOT_ORIG
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lblf_fail
    add     x22, x22, #1
    b       .Lblf_chk_slots

.Lblf_next_blk:
    add     x21, x21, #1
    b       .Lblf_block

.Lblf_pass:
    mov     x0, #0
    b       .Lblf_ret
.Lblf_fail:
    mov     x0, #1
.Lblf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_db_lifecycle_multi_block_fuzz
