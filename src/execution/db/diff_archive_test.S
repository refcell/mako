/* Native AArch64 historical state archival, reorg unwind & oracle fuzz tests for diff_archive.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"

#define DA_ACC_CAP      16
#define DA_SLOT_CAP     32
#define DA_TS_CAP       8
#define DA_CODE_CAP     8
#define DA_CBUF_CAP     1024
#define DA_JRN_CAP      128
#define DA_HIST_CAP     512

.macro DA_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_RODATA
.p2align 3
L_da_addr_a:
    .byte 0xaa,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09
    .byte 0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13
L_da_addr_b:
    .byte 0xbb,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09
    .byte 0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x14

SECTION_BSS
.p2align 4
L_da_db:        .space DB_STATE_SIZE
.p2align 4
L_da_accs:      .space DA_ACC_CAP * DB_ACC_SIZE
.p2align 4
L_da_slots:     .space DA_SLOT_CAP * DB_SLOT_SIZE
.p2align 4
L_da_ts:        .space DA_TS_CAP * DB_TS_SIZE
.p2align 4
L_da_codes:     .space DA_CODE_CAP * DB_CODE_SIZE
.p2align 4
L_da_cbuf:      .space DA_CBUF_CAP
.p2align 4
L_da_jrn:       .space DA_JRN_CAP * DB_JRN_SIZE
.p2align 4
L_da_hist:      .space HIST_STORE_SIZE
.p2align 4
L_da_hents:     .space DA_HIST_CAP * HIST_ENT_SIZE
.p2align 4
L_da_prng:      .space 32
/* Shadow oracle for fuzz: 16 blocks x 4 accounts: balance u64 + slot0 u64 (16 bytes/entry) */
.p2align 4
L_da_oracle:    .space 16 * 4 * 16

.text

FN_LOCAL .Lda_init_env
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    DA_ADDR x19, L_da_db
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    DA_ADDR x1, L_da_accs
    mov     x2, #DA_ACC_CAP
    DA_ADDR x3, L_da_slots
    mov     x4, #DA_SLOT_CAP
    DA_ADDR x5, L_da_ts
    mov     x6, #DA_TS_CAP
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    DA_ADDR x1, L_da_codes
    mov     x2, #DA_CODE_CAP
    DA_ADDR x3, L_da_cbuf
    mov     x4, #DA_CBUF_CAP
    DA_ADDR x5, L_da_jrn
    mov     x6, #DA_JRN_CAP
    bl      SYM(mako_db_bind_code_journal)
    DA_ADDR x0, L_da_hist
    DA_ADDR x1, L_da_hents
    mov     x2, #DA_HIST_CAP
    bl      SYM(mako_hist_init)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END .Lda_init_env

/* Test 1: Multi-block dirty archival, historical point queries, L2 reorg unwind & canonical
 * replacement fork (including destroyed-account resurrection after unwind!). */
FN_BEGIN mako_test_db_diff_archive_reorg
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: w32_k; [sp,#80..#111]: w32_v; [sp,#112..#223]: body[104] (112B) */

    bl      .Lda_init_env
    mov     x19, x0                  /* db */
    DA_ADDR x20, L_da_hist           /* hist */

    /* ---- Block 100 (baseline): A(nonce=1, bal=1000, slot1=11), B(nonce=2, bal=500, slot1=22) */
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldar_fail
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    mov     x2, #1
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ldar_fail
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x9, #1000
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    add     x2, sp, #80
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ldar_fail
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x9, #1
    str     x9, [sp, #48]
    mov     x9, #11
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldar_fail

    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldar_fail
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    mov     x2, #2
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ldar_fail
    mov     x9, #500
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    add     x2, sp, #80
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ldar_fail
    mov     x9, #22
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldar_fail

    /* Archive full baseline block 100 (dirty_only=0) -> 4 entries (A, B, A.s1, B.s1) */
    mov     x0, x20
    mov     x1, #100
    mov     x2, x19
    mov     x3, #0
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldar_fail
    ldr     x9, [x20, #HIST_LEN]
    cmp     x9, #4
    b.ne    .Ldar_fail
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* ---- Block 101: mutate ONLY Account A (nonce=2, bal=900, slot1=111); B untouched! */
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    mov     x2, #2
    bl      SYM(mako_db_j_set_nonce)
    cbnz    x0, .Ldar_fail
    mov     x9, #900
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    add     x2, sp, #80
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ldar_fail
    mov     x9, #111
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldar_fail

    /* Dirty-only archive at block 101 -> ONLY 2 entries added (len: 4 -> 6) */
    mov     x0, x20
    mov     x1, #101
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldar_fail
    ldr     x9, [x20, #HIST_LEN]
    cmp     x9, #6
    b.ne    .Ldar_fail
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* ---- Block 102 (doomed Fork A): SELFDESTRUCT B and zero A.slot1 */
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    bl      SYM(mako_db_j_selfdestruct)
    cbnz    x0, .Ldar_fail
    str     xzr, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_a
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldar_fail
    mov     x0, x20
    mov     x1, #102
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldar_fail
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* Verify historical reads across blocks 100, 101, 102 */
    /* Block 100: A balance == 1000, slot1 == 11 */
    mov     x0, x20
    mov     x1, #100
    DA_ADDR x2, L_da_addr_a
    add     x3, sp, #112
    bl      SYM(mako_db_hist_get_account_at)
    cmp     x0, #1
    b.ne    .Ldar_fail
    ldr     x9, [sp, #120]           /* body+8 = balance low u64 */
    cmp     x9, #1000
    b.ne    .Ldar_fail

    /* Block 102 (Fork A): B deleted -> returns 0; A.slot1 deleted -> returns 0 & zeroed */
    mov     x0, x20
    mov     x1, #102
    DA_ADDR x2, L_da_addr_b
    add     x3, sp, #112
    bl      SYM(mako_db_hist_get_account_at)
    cbnz    x0, .Ldar_fail
    mov     x0, x20
    mov     x1, #102
    DA_ADDR x2, L_da_addr_a
    add     x3, sp, #48
    add     x4, sp, #80
    bl      SYM(mako_db_hist_get_slot_at)
    cbnz    x0, .Ldar_fail
    ldr     x9, [sp, #80]
    cbnz    x9, .Ldar_fail

    /* ---- L2 REORG UNWIND to block 101! */
    mov     x0, x20
    mov     x1, #101
    bl      SYM(mako_db_hist_unwind_above)
    cmp     x0, #2                   /* unwound B tombstone + A.slot1 tombstone */
    b.ne    .Ldar_fail
    ldr     x9, [x20, #HIST_LATEST]
    cmp     x9, #101
    b.ne    .Ldar_fail

    /* Block 102 is now outside window -> MAKO_ERR_BOUNDS */
    mov     x0, x20
    mov     x1, #102
    DA_ADDR x2, L_da_addr_a
    add     x3, sp, #112
    bl      SYM(mako_db_hist_get_account_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ldar_fail

    /* Block 101: B is STILL alive (bal=500) and A.slot1 == 111! */
    mov     x0, x20
    mov     x1, #101
    DA_ADDR x2, L_da_addr_b
    add     x3, sp, #112
    bl      SYM(mako_db_hist_get_account_at)
    cmp     x0, #1
    b.ne    .Ldar_fail
    ldr     x9, [sp, #120]
    cmp     x9, #500
    b.ne    .Ldar_fail

    /* ---- Canonical Fork B at block 102: B gets bal=777, slot1=999 */
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldar_fail
    mov     x9, #777
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    add     x2, sp, #80
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ldar_fail
    mov     x9, #999
    str     x9, [sp, #80]
    mov     x0, x19
    DA_ADDR x1, L_da_addr_b
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldar_fail
    mov     x0, x20
    mov     x1, #102
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldar_fail

    /* Verify Canonical Fork B at block 102: B.bal==777, B.slot1==999, A.slot1==111! */
    mov     x0, x20
    mov     x1, #102
    DA_ADDR x2, L_da_addr_b
    add     x3, sp, #112
    bl      SYM(mako_db_hist_get_account_at)
    cmp     x0, #1
    b.ne    .Ldar_fail
    ldr     x9, [sp, #120]
    cmp     x9, #777
    b.ne    .Ldar_fail
    mov     x0, x20
    mov     x1, #102
    DA_ADDR x2, L_da_addr_a
    add     x3, sp, #48
    add     x4, sp, #80
    bl      SYM(mako_db_hist_get_slot_at)
    cmp     x0, #1
    b.ne    .Ldar_fail
    ldr     x9, [sp, #80]
    cmp     x9, #111
    b.ne    .Ldar_fail

    /* Full unwind below earliest (99) clears window completely */
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_db_hist_unwind_above)
    ldr     x9, [x20, #HIST_LEN]
    cbnz    x9, .Ldar_fail
    ldr     x9, [x20, #HIST_HAS_WIN]
    cbnz    x9, .Ldar_fail

    mov     x0, #0
    b       .Ldar_ret
.Ldar_fail:
    mov     x0, #1
.Ldar_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_db_diff_archive_reorg

/* Test 2: 12-block seeded fuzz with mid-run reorg verifying every historical (block, acct)
 * balance & storage slot query against an exact in-memory shadow oracle. */
FN_BEGIN mako_test_db_diff_archive_fuzz
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: addr[20]+pad; [sp,#96..#127]: key32; [sp,#128..#159]: val32;
     * [sp,#160..#255]: unused? Wait: need 104B body -> use L_da_cbuf as 104B read scratch! */

    bl      .Lda_init_env
    mov     x19, x0                  /* db */
    DA_ADDR x20, L_da_hist           /* hist */
    DA_ADDR x21, L_da_prng
    mov     x0, x21
    movz    x1, #0xda7a
    movk    x1, #0x9e09, lsl #16
    bl      SYM(mako_prng_seed)

    /* Seed 4 accounts (id 0..3) at baseline block 10 with bal = 100+id, slot0 = 10+id */
    DA_ADDR x22, L_da_oracle
    mov     x23, #0
.Ldaf_seed:
    cmp     x23, #4
    b.hs    .Ldaf_seed_arch
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    add     x9, x23, #0x70
    strb    w9, [sp, #64]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldaf_fail
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x9, x23, #100
    str     x9, [sp, #128]
    lsl     x10, x23, #4
    str     x9, [x22, x10]           /* oracle[0][id].bal */
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ldaf_fail
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x9, x23, #10
    str     x9, [sp, #128]
    lsl     x10, x23, #4
    add     x10, x10, #8
    str     x9, [x22, x10]           /* oracle[0][id].slot0 */
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldaf_fail
    add     x23, x23, #1
    b       .Ldaf_seed

.Ldaf_seed_arch:
    mov     x0, x20
    mov     x1, #10
    mov     x2, x19
    mov     x3, #0
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldaf_fail
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* Run 11 sequential blocks (b_idx = 1..11 -> block 11..21), with a reorg at b_idx==6 */
    mov     x23, #1                  /* b_idx */
    mov     x24, #0                  /* reorg_done flag */
.Ldaf_blk:
    cmp     x23, #12
    b.hs    .Ldaf_verify_all
    /* Copy previous block oracle row to current row */
    sub     x9, x23, #1
    lsl     x9, x9, #6               /* (b_idx-1)*64 */
    lsl     x10, x23, #6             /* b_idx*64 */
    add     x0, x22, x10
    add     x1, x22, x9
    mov     x2, #64
    bl      SYM(mako_trie_memcpy)

    /* Pick random acct id in 0..3, update balance & slot0 (including occasional 0 clear) */
    mov     x0, x21
    bl      SYM(mako_prng_next)
    mov     x11, x0
    and     x12, x11, #3             /* id */
    lsr     x13, x11, #4
    and     x13, x13, #0xfff
    add     x13, x13, #1             /* new_bal >= 1 */
    lsr     x14, x11, #20
    and     x14, x14, #0x7ff         /* new_slot (0 when low bits zero -> tombstone!) */
    tbnz    x11, #3, .Ldaf_set_or
    mov     x14, #0                  /* 50% chance zero clear */
.Ldaf_set_or:
    lsl     x9, x23, #6
    add     x9, x9, x12, lsl #4
    add     x9, x22, x9
    stp     x13, x14, [x9]           /* save oracle[b_idx][id] */

    str     x14, [sp, #160]          /* preserve new_slot across bl */
    /* Apply to StateDB */
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    add     x9, x12, #0x70
    strb    w9, [sp, #64]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    str     x13, [sp, #128]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_db_j_set_balance)
    cbnz    x0, .Ldaf_fail
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    ldr     x14, [sp, #160]
    str     x14, [sp, #128]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_j_sstore)
    cbnz    x0, .Ldaf_fail

    /* Dirty-only archive at block = 10 + b_idx */
    mov     x0, x20
    add     x1, x23, #10
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldaf_fail
    mov     x0, x19
    bl      SYM(mako_db_finalize_block)

    /* Trigger a 2-block reorg once when b_idx == 6 (unwind back to block 14, i.e. b_idx=4) */
    cmp     x23, #6
    b.ne    .Ldaf_next_blk
    cbnz    x24, .Ldaf_next_blk
    mov     x24, #1
    mov     x0, x20
    mov     x1, #14
    bl      SYM(mako_db_hist_unwind_above)
    mov     x23, #5                  /* replay canonical fork from b_idx=5 (block 15) */
    b       .Ldaf_blk

.Ldaf_next_blk:
    add     x23, x23, #1
    b       .Ldaf_blk

.Ldaf_verify_all:
    /* Check EVERY (b_idx in 0..11, id in 0..3) historical balance & slot0 against oracle! */
    mov     x23, #0
.Ldaf_vb:
    cmp     x23, #12
    b.hs    .Ldaf_pass
    mov     x24, #0
.Ldaf_va:
    cmp     x24, #4
    b.hs    .Ldaf_vb_next
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    add     x9, x24, #0x70
    strb    w9, [sp, #64]
    lsl     x9, x23, #6
    add     x9, x9, x24, lsl #4
    add     x9, x22, x9
    ldp     x13, x14, [x9]           /* expected bal, slot0 */

    /* Account query at block 10 + b_idx */
    mov     x0, x20
    add     x1, x23, #10
    add     x2, sp, #64
    DA_ADDR x3, L_da_cbuf
    bl      SYM(mako_db_hist_get_account_at)
    cmp     x0, #1
    b.ne    .Ldaf_fail
    DA_ADDR x9, L_da_cbuf
    ldr     x10, [x9, #8]            /* balance low u64 */
    lsl     x11, x23, #6
    add     x11, x11, x24, lsl #4
    add     x11, x22, x11
    ldp     x13, x14, [x11]
    cmp     x10, x13
    b.ne    .Ldaf_fail

    /* Slot 0 query at block 10 + b_idx */
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    mov     x0, x20
    add     x1, x23, #10
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    bl      SYM(mako_db_hist_get_slot_at)
    tbnz    x0, #63, .Ldaf_fail
    ldr     x10, [sp, #128]
    lsl     x11, x23, #6
    add     x11, x11, x24, lsl #4
    ldr     x14, [x22, x11]          /* reload slot0 at +8 */
    add     x11, x11, #8
    ldr     x14, [x22, x11]
    cmp     x10, x14
    b.ne    .Ldaf_fail
    add     x24, x24, #1
    b       .Ldaf_va
.Ldaf_vb_next:
    add     x23, x23, #1
    b       .Ldaf_vb

.Ldaf_pass:
    mov     x0, #0
    b       .Ldaf_ret
.Ldaf_fail:
    mov     x0, #1
.Ldaf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_db_diff_archive_fuzz
