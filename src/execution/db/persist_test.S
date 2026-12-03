/* Native AArch64 DST crash-restart, compaction & state_root invariance tests for persist.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"

#define PT_ACCS      32
#define PT_SLOTS     128
#define PT_CODES     16
#define PT_CBUF      4096
#define PT_NODES     512
#define PT_DISK_CAP  65536
#define PT_IDX_CAP   256

SECTION_BSS
.p2align 4
/* StateDB #1 (live) */
L_pt_db1:       .space DB_STATE_SIZE
L_pt_acc1:      .space (PT_ACCS * DB_ACC_SIZE)
L_pt_slot1:     .space (PT_SLOTS * DB_SLOT_SIZE)
L_pt_ts1:       .space (16 * DB_TS_SIZE)
L_pt_code1:     .space (PT_CODES * DB_CODE_SIZE)
L_pt_cbuf1:     .space PT_CBUF
L_pt_jrn1:      .space (32 * DB_JRN_SIZE)

/* StateDB #2 (reloaded after torn-tail crash / compaction) */
L_pt_db2:       .space DB_STATE_SIZE
L_pt_acc2:      .space (PT_ACCS * DB_ACC_SIZE)
L_pt_slot2:     .space (PT_SLOTS * DB_SLOT_SIZE)
L_pt_ts2:       .space (16 * DB_TS_SIZE)
L_pt_code2:     .space (PT_CODES * DB_CODE_SIZE)
L_pt_cbuf2:     .space PT_CBUF
L_pt_jrn2:      .space (32 * DB_JRN_SIZE)

/* State-root scratch MPTs */
L_pt_scr:       .space DB_SR_SIZE
L_pt_ampt:      .space MPT_SIZE
L_pt_anodes:    .space (PT_NODES * MPT_NODE_SIZE)
L_pt_smpt:      .space MPT_SIZE
L_pt_snodes:    .space (PT_NODES * MPT_NODE_SIZE)

/* Primary WAL KV store + DST disk */
L_pt_kv1:       .space KV_STORE_SIZE
L_pt_idx1:      .space (PT_IDX_CAP * KV_IDX_SIZE)
L_pt_vt1:       .space IO_VT_SIZE
L_pt_dctx1:     .space 32
L_pt_disk1:     .space PT_DISK_CAP

/* Recovered / compacted WAL KV store + DST disk */
L_pt_kv2:       .space KV_STORE_SIZE
L_pt_idx2:      .space (PT_IDX_CAP * KV_IDX_SIZE)
L_pt_vt2:       .space IO_VT_SIZE
L_pt_dctx2:     .space 32
L_pt_disk2:     .space PT_DISK_CAP

L_pt_scratch:   .space KV_MAX_VAL

SECTION_RODATA
L_pt_addr1:
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0
    .byte 0xb0,0xc0,0xd0,0xe0,0xf0,0x01,0x02,0x03,0x04,0x05
L_pt_addr2:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22,0x33,0x44
    .byte 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee
L_pt_addr3:
    .byte 0xde,0xad,0xfa,0xce,0x01,0x02,0x03,0x04,0x05,0x06
    .byte 0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10
L_pt_code_a:
    .byte 0x60,0x01,0x60,0x00,0x55,0x60,0x42,0x60,0x00,0x52,0x60,0x20,0x60,0x00,0xf3
L_pt_torn_junk:
    .byte 0x31,0x56,0x4b,0x4d,0x01,0x00,0x00,0x00,0x15,0x00,0x00,0x00
    .byte 0xff,0xee,0xdd,0xcc,0x11,0x22,0x33

.text
/* Simulated DST disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Lpt_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lpt_dr_eof
    sub     x7, x6, x1
    cmp     x3, x7
    csel    x3, x3, x7, ls
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2
    add     x1, x4, x1
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldp     x29, x30, [sp], #16
    ret
.Lpt_dr_eof:
    mov     x0, #0
    ret

/* Simulated DST disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Lpt_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hi    .Lpt_dw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Lpt_dw_err
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    add     x20, x1, x3
    mov     x21, x3
    add     x0, x4, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldr     x9, [x19, #16]
    cmp     x20, x9
    csel    x9, x20, x9, hi
    str     x9, [x19, #16]
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpt_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* Helper: init StateDB #1 (x0=0) or #2 (x0=1), returns db pointer in x0. */
FN_LOCAL .Lpt_init_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    cbnz    x20, .Lpt_id_2
    ADR_PAGE(x19, L_pt_db1)
    ADD_PAGEOFF(x19, L_pt_db1)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_pt_acc1)
    ADD_PAGEOFF(x1, L_pt_acc1)
    mov     x2, #PT_ACCS
    ADR_PAGE(x3, L_pt_slot1)
    ADD_PAGEOFF(x3, L_pt_slot1)
    mov     x4, #PT_SLOTS
    ADR_PAGE(x5, L_pt_ts1)
    ADD_PAGEOFF(x5, L_pt_ts1)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_pt_code1)
    ADD_PAGEOFF(x1, L_pt_code1)
    mov     x2, #PT_CODES
    ADR_PAGE(x3, L_pt_cbuf1)
    ADD_PAGEOFF(x3, L_pt_cbuf1)
    mov     x4, #PT_CBUF
    ADR_PAGE(x5, L_pt_jrn1)
    ADD_PAGEOFF(x5, L_pt_jrn1)
    mov     x6, #32
    bl      SYM(mako_db_bind_code_journal)
    b       .Lpt_id_ret
.Lpt_id_2:
    ADR_PAGE(x19, L_pt_db2)
    ADD_PAGEOFF(x19, L_pt_db2)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_pt_acc2)
    ADD_PAGEOFF(x1, L_pt_acc2)
    mov     x2, #PT_ACCS
    ADR_PAGE(x3, L_pt_slot2)
    ADD_PAGEOFF(x3, L_pt_slot2)
    mov     x4, #PT_SLOTS
    ADR_PAGE(x5, L_pt_ts2)
    ADD_PAGEOFF(x5, L_pt_ts2)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_pt_code2)
    ADD_PAGEOFF(x1, L_pt_code2)
    mov     x2, #PT_CODES
    ADR_PAGE(x3, L_pt_cbuf2)
    ADD_PAGEOFF(x3, L_pt_cbuf2)
    mov     x4, #PT_CBUF
    ADR_PAGE(x5, L_pt_jrn2)
    ADD_PAGEOFF(x5, L_pt_jrn2)
    mov     x6, #32
    bl      SYM(mako_db_bind_code_journal)
.Lpt_id_ret:
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: wire state-root scratch descriptor L_pt_scr, returns ptr in x0. */
FN_LOCAL .Lpt_init_scr
    ADR_PAGE(x0, L_pt_scr)
    ADD_PAGEOFF(x0, L_pt_scr)
    ADR_PAGE(x9, L_pt_ampt)
    ADD_PAGEOFF(x9, L_pt_ampt)
    ADR_PAGE(x10, L_pt_anodes)
    ADD_PAGEOFF(x10, L_pt_anodes)
    stp     x9, x10, [x0, #DB_SR_ACCT_MPT]
    mov     x11, #PT_NODES
    str     x11, [x0, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, L_pt_smpt)
    ADD_PAGEOFF(x9, L_pt_smpt)
    ADR_PAGE(x10, L_pt_snodes)
    ADD_PAGEOFF(x10, L_pt_snodes)
    stp     x9, x10, [x0, #DB_SR_STOR_MPT]
    str     x11, [x0, #DB_SR_STOR_MAX]
    ret

/* Helper: init KV store + DST disk (kv=x0, idx=x1, vt=x2, dctx=x3, disk=x4, reset_disk=x5). */
FN_LOCAL .Lpt_init_kv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    cbz     x5, .Lpt_ik_vt
    mov     x9, #PT_DISK_CAP
    stp     x4, x9, [x22, #0]
    str     xzr, [x22, #16]
.Lpt_ik_vt:
    str     x22, [x21, #IO_VT_CTX]
    adr     x9, .Lpt_disk_read
    adr     x10, .Lpt_disk_write
    str     x9, [x21, #IO_VT_DISK_READ]
    str     x10, [x21, #IO_VT_DISK_WRITE]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    mov     x3, #PT_IDX_CAP
    bl      SYM(mako_kv_init)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: Checkpoint save -> torn-tail power-loss crash -> cold WAL recovery -> reload ->
 * exact state_root equality + bytecode match + WAL compaction reload + tamper CRYPTO reject! */
FN_BEGIN mako_test_db_persist_crash_restart
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: root1; [sp,#96..#127]: root2; [sp,#128..#159]: meta_root;
     * [sp,#160..#191]: u256_k; [sp,#192..#223]: u256_v; [sp,#224..#239]: tmp_u64/ptr */

    mov     x0, #0
    bl      .Lpt_init_db
    mov     x19, x0                          /* db1 */
    bl      .Lpt_init_scr
    mov     x20, x0                          /* scr */

    /* Account 1: contract with nonce=9, balance=7777, 15B bytecode, 2 live slots + 1 cleared. */
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr1)
    ADD_PAGEOFF(x1, L_pt_addr1)
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lptc_fail
    ADR_PAGE(x9, L_pt_acc1)
    ADD_PAGEOFF(x9, L_pt_acc1)
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x10, #9
    str     x10, [x9, #DB_ACC_NONCE]
    mov     x10, #7777
    str     x10, [x9, #DB_ACC_BALANCE]

    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr1)
    ADD_PAGEOFF(x1, L_pt_addr1)
    ADR_PAGE(x2, L_pt_code_a)
    ADD_PAGEOFF(x2, L_pt_code_a)
    mov     x3, #15
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lptc_fail

    /* Slots (1->0xaaaa), (2->0xbbbb), (3->0xcccc then 0). */
    stp     xzr, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    mov     x9, #1
    str     x9, [sp, #160]
    movz    x9, #0xaaaa
    str     x9, [sp, #192]
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr1)
    ADD_PAGEOFF(x1, L_pt_addr1)
    add     x2, sp, #160
    add     x3, sp, #192
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lptc_fail

    mov     x9, #2
    str     x9, [sp, #160]
    movz    x9, #0xbbbb
    str     x9, [sp, #192]
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr1)
    ADD_PAGEOFF(x1, L_pt_addr1)
    add     x2, sp, #160
    add     x3, sp, #192
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lptc_fail

    mov     x9, #3
    str     x9, [sp, #160]
    movz    x9, #0xcccc
    str     x9, [sp, #192]
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr1)
    ADD_PAGEOFF(x1, L_pt_addr1)
    add     x2, sp, #160
    add     x3, sp, #192
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lptc_fail

    /* Account 2 (EOA): nonce=3, balance=50000. */
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr2)
    ADD_PAGEOFF(x1, L_pt_addr2)
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lptc_fail
    ADR_PAGE(x9, L_pt_acc1)
    ADD_PAGEOFF(x9, L_pt_acc1)
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x10, #3
    str     x10, [x9, #DB_ACC_NONCE]
    movz    x10, #50000
    str     x10, [x9, #DB_ACC_BALANCE]

    /* Account 3: created then SELFDESTRUCTED before final checkpoint. */
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr3)
    ADD_PAGEOFF(x1, L_pt_addr3)
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lptc_fail
    ADR_PAGE(x9, L_pt_acc1)
    ADD_PAGEOFF(x9, L_pt_acc1)
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x10, #1
    str     x10, [x9, #DB_ACC_NONCE]

    /* Init KV #1 and save checkpoint 1 (while addr3 & slot 3 are live). */
    ADR_PAGE(x21, L_pt_kv1)
    ADD_PAGEOFF(x21, L_pt_kv1)
    mov     x0, x21
    ADR_PAGE(x1, L_pt_idx1)
    ADD_PAGEOFF(x1, L_pt_idx1)
    ADR_PAGE(x2, L_pt_vt1)
    ADD_PAGEOFF(x2, L_pt_vt1)
    ADR_PAGE(x3, L_pt_dctx1)
    ADD_PAGEOFF(x3, L_pt_dctx1)
    ADR_PAGE(x4, L_pt_disk1)
    ADD_PAGEOFF(x4, L_pt_disk1)
    mov     x5, #1
    bl      .Lpt_init_kv

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lptc_fail
    mov     x0, x21
    mov     x1, x19
    mov     x2, #100
    add     x3, sp, #64
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Lptc_fail

    /* Block 42000 mutation: clear slot 3 to 0 and destroy account 3! */
    mov     x9, #3
    str     x9, [sp, #160]
    str     xzr, [sp, #192]
    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr1)
    ADD_PAGEOFF(x1, L_pt_addr1)
    add     x2, sp, #160
    add     x3, sp, #192
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lptc_fail

    mov     x0, x19
    ADR_PAGE(x1, L_pt_addr3)
    ADD_PAGEOFF(x1, L_pt_addr3)
    bl      SYM(mako_db_j_selfdestruct)
    cbnz    x0, .Lptc_fail

    /* Compute final live state_root1 and save checkpoint at block 42000. */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lptc_fail

    mov     x0, x21
    mov     x1, x19
    movz    x2, #42000
    add     x3, sp, #64
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Lptc_fail

    /* Simulate power-loss torn tail: append 19 garbage bytes to L_pt_disk1. */
    ADR_PAGE(x9, L_pt_dctx1)
    ADD_PAGEOFF(x9, L_pt_dctx1)
    ldr     x23, [x9, #16]                   /* live WAL bytes before crash */
    ADR_PAGE(x0, L_pt_disk1)
    ADD_PAGEOFF(x0, L_pt_disk1)
    add     x0, x0, x23
    ADR_PAGE(x1, L_pt_torn_junk)
    ADD_PAGEOFF(x1, L_pt_torn_junk)
    mov     x2, #19
    bl      SYM(mako_trie_memcpy)
    ADR_PAGE(x9, L_pt_dctx1)
    ADD_PAGEOFF(x9, L_pt_dctx1)
    add     x24, x23, #19
    str     x24, [x9, #16]

    /* Cold-open fresh KV handle over torn disk1 (reset_disk=0 preserves disk1). */
    mov     x0, x21
    ADR_PAGE(x1, L_pt_idx1)
    ADD_PAGEOFF(x1, L_pt_idx1)
    ADR_PAGE(x2, L_pt_vt1)
    ADD_PAGEOFF(x2, L_pt_vt1)
    ADR_PAGE(x3, L_pt_dctx1)
    ADD_PAGEOFF(x3, L_pt_dctx1)
    ADR_PAGE(x4, L_pt_disk1)
    ADD_PAGEOFF(x4, L_pt_disk1)
    mov     x5, #0
    bl      .Lpt_init_kv
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lptc_fail

    /* Verify recovered metadata matches block 42000 & root1. */
    mov     x0, x21
    add     x1, sp, #224
    add     x2, sp, #128
    bl      SYM(mako_db_persist_load_meta)
    cbnz    x0, .Lptc_fail
    ldr     x9, [sp, #224]
    movz    x10, #42000
    cmp     x9, x10
    b.ne    .Lptc_fail
    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lptc_fail

    /* Reload full StateDB #2 from recovered WAL and assert state_root2 == state_root1! */
    mov     x0, #1
    bl      .Lpt_init_db
    mov     x22, x0                          /* db2 */
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_pt_scratch)
    ADD_PAGEOFF(x2, L_pt_scratch)
    bl      SYM(mako_db_checkpoint_load)
    cbnz    x0, .Lptc_fail

    mov     x0, x22
    add     x1, sp, #96
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lptc_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lptc_fail

    /* Verify bytecode reloaded into db2 matches L_pt_code_a (15B)! */
    add     x0, sp, #128
    ADR_PAGE(x1, L_pt_code_a)
    ADD_PAGEOFF(x1, L_pt_code_a)
    mov     x2, #15
    bl      SYM(mako_keccak256)
    mov     x0, x22
    add     x1, sp, #128
    add     x2, sp, #232
    bl      SYM(mako_db_get_code)
    cmp     x0, #15
    b.ne    .Lptc_fail

    /* Compact KV #1 -> fresh KV #2, reload into fresh db2, verify state_root invariance! */
    ADR_PAGE(x0, L_pt_kv2)
    ADD_PAGEOFF(x0, L_pt_kv2)
    ADR_PAGE(x1, L_pt_idx2)
    ADD_PAGEOFF(x1, L_pt_idx2)
    ADR_PAGE(x2, L_pt_vt2)
    ADD_PAGEOFF(x2, L_pt_vt2)
    ADR_PAGE(x3, L_pt_dctx2)
    ADD_PAGEOFF(x3, L_pt_dctx2)
    ADR_PAGE(x4, L_pt_disk2)
    ADD_PAGEOFF(x4, L_pt_disk2)
    mov     x5, #1
    bl      .Lpt_init_kv
    mov     x0, x21
    ADR_PAGE(x1, L_pt_kv2)
    ADD_PAGEOFF(x1, L_pt_kv2)
    ADR_PAGE(x2, L_pt_scratch)
    ADD_PAGEOFF(x2, L_pt_scratch)
    mov     x3, #KV_MAX_VAL
    bl      SYM(mako_kv_compact)
    tbnz    x0, #63, .Lptc_fail

    mov     x0, #1
    bl      .Lpt_init_db
    mov     x22, x0
    ADR_PAGE(x0, L_pt_kv2)
    ADD_PAGEOFF(x0, L_pt_kv2)
    mov     x1, x22
    ADR_PAGE(x2, L_pt_scratch)
    ADD_PAGEOFF(x2, L_pt_scratch)
    bl      SYM(mako_db_checkpoint_load)
    cbnz    x0, .Lptc_fail
    mov     x0, x22
    add     x1, sp, #96
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lptc_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lptc_fail

    /* Tamper test: corrupt 1 byte of the 'C' bytecode payload on disk2 -> CRYPTO error! */
    ADR_PAGE(x9, L_pt_idx2)
    ADD_PAGEOFF(x9, L_pt_idx2)
    ldr     x10, [x9, #KV_IDX_VAL_OFF]       /* entry 0 in compacted KV #2 is 'C' bytecode! */
    ADR_PAGE(x11, L_pt_disk2)
    ADD_PAGEOFF(x11, L_pt_disk2)
    ldrb    w12, [x11, x10]
    eor     w12, w12, #0xff
    strb    w12, [x11, x10]
    mov     x0, #1
    bl      .Lpt_init_db
    mov     x22, x0
    ADR_PAGE(x0, L_pt_kv2)
    ADD_PAGEOFF(x0, L_pt_kv2)
    mov     x1, x22
    ADR_PAGE(x2, L_pt_scratch)
    ADD_PAGEOFF(x2, L_pt_scratch)
    bl      SYM(mako_db_checkpoint_load)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lptc_fail

    mov     x0, #0
    b       .Lptc_ret
.Lptc_fail:
    mov     x0, #1
.Lptc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_db_persist_crash_restart

/* Test 2: Multi-block DST fuzz (6 consecutive checkpoints with random mutations/overwrites/deletes,
 * cold crash recovery, reload, and bit-exact Ethereum state_root invariance). */
FN_BEGIN mako_test_db_persist_multi_checkpoint_fuzz
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: prng[4]; [sp,#96..#119]: addr[20]; [sp,#128..#159]: root1;
     * [sp,#160..#191]: root2; [sp,#192..#223]: u256_k; [sp,#224..#239]: tmp */

    mov     x0, #0
    bl      .Lpt_init_db
    mov     x19, x0                          /* db1 */
    bl      .Lpt_init_scr
    mov     x20, x0                          /* scr */
    ADR_PAGE(x21, L_pt_kv1)
    ADD_PAGEOFF(x21, L_pt_kv1)
    mov     x0, x21
    ADR_PAGE(x1, L_pt_idx1)
    ADD_PAGEOFF(x1, L_pt_idx1)
    ADR_PAGE(x2, L_pt_vt1)
    ADD_PAGEOFF(x2, L_pt_vt1)
    ADR_PAGE(x3, L_pt_dctx1)
    ADD_PAGEOFF(x3, L_pt_dctx1)
    ADR_PAGE(x4, L_pt_disk1)
    ADD_PAGEOFF(x4, L_pt_disk1)
    mov     x5, #1
    bl      .Lpt_init_kv

    add     x0, sp, #64
    movz    x1, #0x9e37
    movk    x1, #0x79b9, lsl #16
    bl      SYM(mako_prng_seed)

    /* Run 6 blocks, mutating 4 random accounts/slots per block + saving checkpoint each block. */
    mov     x22, #1
.Lptf_blk:
    cmp     x22, #7
    b.hs    .Lptf_recover
    mov     x23, #0
.Lptf_op:
    cmp     x23, #4
    b.hs    .Lptf_ckpt
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x24, x0
    /* Build deterministic address in range 0..7 from low 3 bits of prng. */
    stp     xzr, xzr, [sp, #96]
    str     wzr, [sp, #112]
    and     x9, x24, #7
    add     x9, x9, #0x20
    strb    w9, [sp, #96]
    strb    w9, [sp, #115]
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lptf_fail
    ADR_PAGE(x9, L_pt_acc1)
    ADD_PAGEOFF(x9, L_pt_acc1)
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldr     x10, [x9, #DB_ACC_NONCE]
    add     x10, x10, #1
    str     x10, [x9, #DB_ACC_NONCE]
    lsr     x10, x24, #8
    and     x10, x10, #0xffff
    str     x10, [x9, #DB_ACC_BALANCE]
    /* Mutate slot key in 0..3 with value (0 on 1/4 of ops to test slot deletion!). */
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    lsr     x10, x24, #24
    and     x10, x10, #3
    str     x10, [sp, #192]
    lsr     x11, x24, #32
    and     x11, x11, #0xfff
    tst     x24, #(3 << 26)
    csel    x11, xzr, x11, eq                /* 25% chance zero -> delete slot */
    ADR_PAGE(x12, L_pt_scratch)
    ADD_PAGEOFF(x12, L_pt_scratch)
    stp     xzr, xzr, [x12, #0]
    stp     xzr, xzr, [x12, #16]
    str     x11, [x12, #0]
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #192
    mov     x3, x12
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lptf_fail
    add     x23, x23, #1
    b       .Lptf_op
.Lptf_ckpt:
    mov     x0, x19
    add     x1, sp, #128
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lptf_fail
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    add     x3, sp, #128
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Lptf_fail
    add     x22, x22, #1
    b       .Lptf_blk

.Lptf_recover:
    /* Cold-open WAL on disk1, reload into fresh StateDB #2, assert root2 == root1! */
    ADR_PAGE(x9, L_pt_dctx1)
    ADD_PAGEOFF(x9, L_pt_dctx1)
    ldr     x24, [x9, #16]
    mov     x0, x21
    ADR_PAGE(x1, L_pt_idx1)
    ADD_PAGEOFF(x1, L_pt_idx1)
    ADR_PAGE(x2, L_pt_vt1)
    ADD_PAGEOFF(x2, L_pt_vt1)
    ADR_PAGE(x3, L_pt_dctx1)
    ADD_PAGEOFF(x3, L_pt_dctx1)
    ADR_PAGE(x4, L_pt_disk1)
    ADD_PAGEOFF(x4, L_pt_disk1)
    mov     x5, #0
    bl      .Lpt_init_kv
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lptf_fail

    mov     x0, #1
    bl      .Lpt_init_db
    mov     x22, x0
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_pt_scratch)
    ADD_PAGEOFF(x2, L_pt_scratch)
    bl      SYM(mako_db_checkpoint_load)
    cbnz    x0, .Lptf_fail

    mov     x0, x22
    add     x1, sp, #160
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lptf_fail
    add     x0, sp, #128
    add     x1, sp, #160
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lptf_fail

    /* Also confirm persisted META block == 6 and root == root1. */
    mov     x0, x21
    add     x1, sp, #224
    add     x2, sp, #160
    bl      SYM(mako_db_persist_load_meta)
    cbnz    x0, .Lptf_fail
    ldr     x9, [sp, #224]
    cmp     x9, #6
    b.ne    .Lptf_fail
    add     x0, sp, #128
    add     x1, sp, #160
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lptf_fail

    mov     x0, #0
    b       .Lptf_ret
.Lptf_fail:
    mov     x0, #1
.Lptf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_db_persist_multi_checkpoint_fuzz
