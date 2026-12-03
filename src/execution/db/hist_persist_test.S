/* Native AArch64 DST crash-recovery, disk-level pruning, WAL compaction, reorg unwind,
 * and deterministic fuzz tests for src/execution/db/hist_persist.S.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"

#define HP_HENTS     256
#define HP_DISK_CAP  131072
#define HP_IDX_CAP   512
#define HP_ACCS      16
#define HP_SLOTS     64
#define HP_NODES     256

SECTION_BSS
.p2align 4
L_hp_h1:        .space HIST_STORE_SIZE
L_hp_he1:       .space (HP_HENTS * HIST_ENT_SIZE)
L_hp_h2:        .space HIST_STORE_SIZE
L_hp_he2:       .space (HP_HENTS * HIST_ENT_SIZE)

L_hp_kv1:       .space KV_STORE_SIZE
L_hp_idx1:      .space (HP_IDX_CAP * KV_IDX_SIZE)
L_hp_vt1:       .space IO_VT_SIZE
L_hp_dctx1:     .space 32
L_hp_disk1:     .space HP_DISK_CAP

L_hp_kv2:       .space KV_STORE_SIZE
L_hp_idx2:      .space (HP_IDX_CAP * KV_IDX_SIZE)
L_hp_vt2:       .space IO_VT_SIZE
L_hp_dctx2:     .space 32
L_hp_disk2:     .space HP_DISK_CAP

L_hp_scratch:   .space KV_MAX_VAL
L_hp_prng:      .space 32

/* StateDB + MPT scratch for end-to-end historical eth_getProof roundtrip */
L_hp_db:        .space DB_STATE_SIZE
L_hp_acc:       .space (HP_ACCS * DB_ACC_SIZE)
L_hp_slot:      .space (HP_SLOTS * DB_SLOT_SIZE)
L_hp_ts:        .space (8 * DB_TS_SIZE)
L_hp_code:      .space (8 * DB_CODE_SIZE)
L_hp_cbuf:      .space 512
L_hp_jrn:       .space (32 * DB_JRN_SIZE)

L_hp_scr:       .space DB_SR_SIZE
L_hp_ampt:      .space MPT_SIZE
L_hp_anodes:    .space (HP_NODES * MPT_NODE_SIZE)
L_hp_smpt:      .space MPT_SIZE
L_hp_snodes:    .space (HP_NODES * MPT_NODE_SIZE)

L_hp_eproof:    .space EP_ACC_SIZE
L_hp_sproof:    .space EP_STOR_SIZE
L_hp_ap_sl:     .space (64 * 16)
L_hp_sp_sl:     .space (64 * 16)
L_hp_anbuf:     .space 8192
L_hp_snbuf:     .space 8192
L_hp_sroots:    .space (8 * 32)
L_hp_got_root:  .space 32

/* Fuzz table: 6 keys x 64B, klen[6], val scratch */
L_hp_fkeys:     .space (6 * 64)
L_hp_fklens:    .space (6 * 8)
L_hp_vbuf1:     .space 128
L_hp_vbuf2:     .space 128

SECTION_RODATA
L_hp_addr1:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
L_hp_addr2:
    .byte 0xaa,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09
    .byte 0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x20,0x30,0x40
L_hp_torn:
    .byte 0x31,0x56,0x4b,0x4d,0x01,0x00,0x00,0x00,0x29,0x00,0x00,0x00
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba

.text
/* Simulated DST disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Lhp_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lhp_dr_eof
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
.Lhp_dr_eof:
    mov     x0, #0
    ret

/* Simulated DST disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Lhp_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hi    .Lhp_dw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Lhp_dw_err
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
.Lhp_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* Local byte zero helper: x0=dst, x1=len */
FN_LOCAL .Lhp_zero
    cbz     x1, .Lhp_z_done
    mov     x2, #0
.Lhp_z_loop:
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    cmp     x2, x1
    b.lo    .Lhp_z_loop
.Lhp_z_done:
    ret

/* Setup DST disk + IoVtable + KV store:
 * x0=vt, x1=dctx, x2=disk, x3=kv, x4=idx, x5=reset_disk(0|1). */
FN_LOCAL .Lhp_setup_kv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* vt */
    mov     x20, x3                          /* kv */
    mov     x21, x4                          /* idx */
    mov     x22, x1                          /* dctx */
    str     x2, [x22, #0]                    /* disk ptr */
    mov     x9, #HP_DISK_CAP
    str     x9, [x22, #8]                    /* cap */
    cbz     x5, .Lhp_sk_vt
    str     xzr, [x22, #16]                  /* used = 0 */
.Lhp_sk_vt:
    mov     x0, x19
    mov     x1, #IO_VT_SIZE
    bl      .Lhp_zero
    str     x22, [x19, #IO_VT_CTX]
    ADR_PAGE(x9, .Lhp_disk_read)
    ADD_PAGEOFF(x9, .Lhp_disk_read)
    str     x9, [x19, #IO_VT_DISK_READ]
    ADR_PAGE(x9, .Lhp_disk_write)
    ADD_PAGEOFF(x9, .Lhp_disk_write)
    str     x9, [x19, #IO_VT_DISK_WRITE]
    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    mov     x3, #HP_IDX_CAP
    bl      SYM(mako_kv_init)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Setup fresh StateDB + scratch MPT descriptor */
FN_LOCAL .Lhp_setup_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ADR_PAGE(x19, L_hp_db)
    ADD_PAGEOFF(x19, L_hp_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_hp_acc)
    ADD_PAGEOFF(x1, L_hp_acc)
    mov     x2, #HP_ACCS
    ADR_PAGE(x3, L_hp_slot)
    ADD_PAGEOFF(x3, L_hp_slot)
    mov     x4, #HP_SLOTS
    ADR_PAGE(x5, L_hp_ts)
    ADD_PAGEOFF(x5, L_hp_ts)
    mov     x6, #8
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_hp_code)
    ADD_PAGEOFF(x1, L_hp_code)
    mov     x2, #8
    ADR_PAGE(x3, L_hp_cbuf)
    ADD_PAGEOFF(x3, L_hp_cbuf)
    mov     x4, #512
    ADR_PAGE(x5, L_hp_jrn)
    ADD_PAGEOFF(x5, L_hp_jrn)
    mov     x6, #32
    bl      SYM(mako_db_bind_code_journal)
    ADR_PAGE(x0, L_hp_ampt)
    ADD_PAGEOFF(x0, L_hp_ampt)
    ADR_PAGE(x1, L_hp_anodes)
    ADD_PAGEOFF(x1, L_hp_anodes)
    mov     x2, #HP_NODES
    bl      SYM(mako_mpt_init)
    ADR_PAGE(x0, L_hp_smpt)
    ADD_PAGEOFF(x0, L_hp_smpt)
    ADR_PAGE(x1, L_hp_snodes)
    ADD_PAGEOFF(x1, L_hp_snodes)
    mov     x2, #HP_NODES
    bl      SYM(mako_mpt_init)
    ADR_PAGE(x0, L_hp_scr)
    ADD_PAGEOFF(x0, L_hp_scr)
    ADR_PAGE(x9, L_hp_ampt)
    ADD_PAGEOFF(x9, L_hp_ampt)
    ADR_PAGE(x10, L_hp_anodes)
    ADD_PAGEOFF(x10, L_hp_anodes)
    mov     x11, #HP_NODES
    ADR_PAGE(x12, L_hp_smpt)
    ADD_PAGEOFF(x12, L_hp_smpt)
    ADR_PAGE(x13, L_hp_snodes)
    ADD_PAGEOFF(x13, L_hp_snodes)
    stp     x9, x10, [x0, #DB_SR_ACCT_MPT]
    stp     x11, x12, [x0, #DB_SR_ACCT_MAX]
    stp     x13, x11, [x0, #DB_SR_STOR_NODES]
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: generate & verify EIP-1186 eth_getProof for (h, blk, addr, slot_key) against exp_root.
 * x0=h, x1=blk, x2=addr, x3=slot_key, x4=exp_root -> MAKO_OK or !=0. */
FN_LOCAL .Lhp_check_proof
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* blk */
    mov     x21, x2                          /* addr */
    mov     x22, x3                          /* slot_key */
    mov     x23, x4                          /* exp_root */
    ADR_PAGE(x24, L_hp_eproof)
    ADD_PAGEOFF(x24, L_hp_eproof)
    mov     x0, x24
    mov     x1, #EP_ACC_SIZE
    bl      .Lhp_zero
    ADR_PAGE(x0, L_hp_sproof)
    ADD_PAGEOFF(x0, L_hp_sproof)
    mov     x1, #EP_STOR_SIZE
    bl      .Lhp_zero
    mov     x0, x24
    mov     x1, x21
    bl      SYM(mako_db_copy20)
    ADR_PAGE(x9, L_hp_ap_sl)
    ADD_PAGEOFF(x9, L_hp_ap_sl)
    mov     x10, #64
    ADR_PAGE(x11, L_hp_anbuf)
    ADD_PAGEOFF(x11, L_hp_anbuf)
    mov     x12, #8192
    stp     x9, x10, [x24, #EP_ACC_PNODES]
    stp     x11, x12, [x24, #EP_ACC_ARENA]
    ADR_PAGE(x0, L_hp_sproof)
    ADD_PAGEOFF(x0, L_hp_sproof)
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x13, L_hp_sproof)
    ADD_PAGEOFF(x13, L_hp_sproof)
    ADR_PAGE(x9, L_hp_sp_sl)
    ADD_PAGEOFF(x9, L_hp_sp_sl)
    ADR_PAGE(x11, L_hp_snbuf)
    ADD_PAGEOFF(x11, L_hp_snbuf)
    stp     x9, x10, [x13, #EP_STOR_PNODES]
    stp     x11, x12, [x13, #EP_STOR_ARENA]
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_hp_ampt)
    ADD_PAGEOFF(x2, L_hp_ampt)
    ADR_PAGE(x3, L_hp_smpt)
    ADD_PAGEOFF(x3, L_hp_smpt)
    mov     x4, x24
    ADR_PAGE(x5, L_hp_sproof)
    ADD_PAGEOFF(x5, L_hp_sproof)
    mov     x6, #1
    ADR_PAGE(x7, L_hp_got_root)
    ADD_PAGEOFF(x7, L_hp_got_root)
    bl      SYM(mako_trie_hist_get_proof)
    cbnz    x0, .Lhp_cp_ret
    ADR_PAGE(x0, L_hp_got_root)
    ADD_PAGEOFF(x0, L_hp_got_root)
    mov     x1, x23
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lhp_cp_bad
    mov     x0, x23
    mov     x1, x24
    ADR_PAGE(x2, L_hp_sproof)
    ADD_PAGEOFF(x2, L_hp_sproof)
    mov     x3, #1
    bl      SYM(mako_trie_verify_eth_proof)
    b       .Lhp_cp_ret
.Lhp_cp_bad:
    mov     x0, #1
.Lhp_cp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test 1: Crash recovery, torn WAL tail, uncommitted future-block residue, disk-level pruning,
 * WAL compaction space reclamation, post-prune L2 reorg unwind, and tampered-key CRYPTO fail. */
FN_BEGIN mako_test_db_hist_persist_crash_prune_reorg
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: u256 slot/val; [sp,#112..#143]: u256 val2 */
    ADR_PAGE(x19, L_hp_kv1)
    ADD_PAGEOFF(x19, L_hp_kv1)
    ADR_PAGE(x20, L_hp_h1)
    ADD_PAGEOFF(x20, L_hp_h1)
    ADR_PAGE(x21, L_hp_h2)
    ADD_PAGEOFF(x21, L_hp_h2)
    ADR_PAGE(x22, L_hp_db)
    ADD_PAGEOFF(x22, L_hp_db)
    ADR_PAGE(x23, L_hp_addr1)
    ADD_PAGEOFF(x23, L_hp_addr1)
    ADR_PAGE(x24, L_hp_addr2)
    ADD_PAGEOFF(x24, L_hp_addr2)
    ADR_PAGE(x25, L_hp_sroots)
    ADD_PAGEOFF(x25, L_hp_sroots)

    /* 1. Fresh empty KV store -> persist_load returns MAKO_OK with empty window */
    ADR_PAGE(x0, L_hp_vt1)
    ADD_PAGEOFF(x0, L_hp_vt1)
    ADR_PAGE(x1, L_hp_dctx1)
    ADD_PAGEOFF(x1, L_hp_dctx1)
    ADR_PAGE(x2, L_hp_disk1)
    ADD_PAGEOFF(x2, L_hp_disk1)
    mov     x3, x19
    ADR_PAGE(x4, L_hp_idx1)
    ADD_PAGEOFF(x4, L_hp_idx1)
    mov     x5, #1
    bl      .Lhp_setup_kv
    mov     x0, x20
    ADR_PAGE(x1, L_hp_he1)
    ADD_PAGEOFF(x1, L_hp_he1)
    mov     x2, #HP_HENTS
    bl      SYM(mako_hist_init)
    mov     x0, x21
    ADR_PAGE(x1, L_hp_he2)
    ADD_PAGEOFF(x1, L_hp_he2)
    mov     x2, #HP_HENTS
    bl      SYM(mako_hist_init)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lhp_t1_fail
    ldr     x9, [x21, #HIST_HAS_WIN]
    cbnz    x9, .Lhp_t1_fail

    /* 2. Build blocks 1..5 in StateDB, archive to h1, record state_root[1..5] */
    bl      .Lhp_setup_db
    /* Block 1: addr1 bal=100, slot0=0xaa; addr2 bal=500 (baseline stays untouched!) */
    add     x0, sp, #80
    mov     x1, #64
    bl      .Lhp_zero
    mov     x9, #100
    str     x9, [sp, #80]
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lhp_t1_fail
    mov     x9, #0xaa
    str     x9, [sp, #112]
    mov     x9, #1
    str     x9, [sp, #80]                    /* slot key = 1 */
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lhp_t1_fail
    mov     x9, #500
    str     x9, [sp, #112]
    mov     x0, x22
    mov     x1, x24
    add     x2, sp, #112
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x22
    add     x1, x25, #(1 * 32)
    ADR_PAGE(x2, L_hp_scr)
    ADD_PAGEOFF(x2, L_hp_scr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x20
    mov     x1, #1
    mov     x2, x22
    mov     x3, #0                           /* baseline full archive */
    bl      SYM(mako_db_hist_archive_block)
    tbnz    x0, #63, .Lhp_t1_fail
    mov     x0, x22
    bl      SYM(mako_db_end_tx)

    /* Block 2: addr1 nonce++, slot1=0xbb (dirty-only archive) */
    mov     x0, x22
    mov     x1, x23
    mov     x2, #1
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lhp_t1_fail
    mov     x9, #0xbb
    str     x9, [sp, #112]
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x22
    add     x1, x25, #(2 * 32)
    ADR_PAGE(x2, L_hp_scr)
    ADD_PAGEOFF(x2, L_hp_scr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x20
    mov     x1, #2
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    tbnz    x0, #63, .Lhp_t1_fail
    mov     x0, x22
    bl      SYM(mako_db_end_tx)

    /* Block 3: addr1 bal+=50, slot1=0xcc */
    mov     x9, #150
    str     x9, [sp, #112]
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #112
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lhp_t1_fail
    mov     x9, #0xcc
    str     x9, [sp, #112]
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x22
    add     x1, x25, #(3 * 32)
    ADR_PAGE(x2, L_hp_scr)
    ADD_PAGEOFF(x2, L_hp_scr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x20
    mov     x1, #3
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    tbnz    x0, #63, .Lhp_t1_fail
    mov     x0, x22
    bl      SYM(mako_db_end_tx)

    /* Block 4: addr1 slot1=0xdd */
    mov     x9, #0xdd
    str     x9, [sp, #112]
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x22
    add     x1, x25, #(4 * 32)
    ADR_PAGE(x2, L_hp_scr)
    ADD_PAGEOFF(x2, L_hp_scr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x20
    mov     x1, #4
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    tbnz    x0, #63, .Lhp_t1_fail
    mov     x0, x22
    bl      SYM(mako_db_end_tx)

    /* Block 5: addr1 slot1=0xee */
    mov     x9, #0xee
    str     x9, [sp, #112]
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x22
    add     x1, x25, #(5 * 32)
    ADR_PAGE(x2, L_hp_scr)
    ADD_PAGEOFF(x2, L_hp_scr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x20
    mov     x1, #5
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_db_hist_archive_block)
    tbnz    x0, #63, .Lhp_t1_fail

    /* 3. Persist h1 + co-located StateDB checkpoint to SAME kv1 (zero tag collision!) */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_persist_save)
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x19
    mov     x1, x22
    mov     x2, #5
    add     x3, x25, #(5 * 32)
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Lhp_t1_fail

    /* 4. Simulate crash mid-block 99: uncommitted 'V' entry (no HWIN) + torn tail */
    sub     sp, sp, #64
    mov     x0, sp                           /* kv_key[41] */
    mov     x1, #99                          /* uncommitted future block */
    mov     x2, x23
    mov     x3, #20
    bl      SYM(mako_db_hist_make_kv_key)
    cbnz    x0, .Lhp_t1_fail_sp
    mov     x9, #20
    mov     x10, #0
    stp     x9, x10, [sp, #48]               /* dummy val header */
    mov     x0, x19
    mov     x1, sp
    mov     x2, #DB_HP_ENT_KLEN
    add     x3, sp, #48
    mov     x4, #16
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lhp_t1_fail_sp
    add     sp, sp, #64
    /* Append 19B torn garbage record directly to disk1 */
    ADR_PAGE(x9, L_hp_dctx1)
    ADD_PAGEOFF(x9, L_hp_dctx1)
    ldr     x10, [x9, #16]                   /* cur disk used */
    ADR_PAGE(x0, L_hp_disk1)
    ADD_PAGEOFF(x0, L_hp_disk1)
    add     x0, x0, x10
    ADR_PAGE(x1, L_hp_torn)
    ADD_PAGEOFF(x1, L_hp_torn)
    mov     x2, #19
    bl      SYM(mako_trie_memcpy)
    ADR_PAGE(x9, L_hp_dctx1)
    ADD_PAGEOFF(x9, L_hp_dctx1)
    ldr     x10, [x9, #16]
    add     x10, x10, #19
    str     x10, [x9, #16]

    /* 5. Cold reboot: reopen kv2 on disk1 via mako_kv_recover and reload h2 */
    ADR_PAGE(x0, L_hp_vt2)
    ADD_PAGEOFF(x0, L_hp_vt2)
    ADR_PAGE(x1, L_hp_dctx1)
    ADD_PAGEOFF(x1, L_hp_dctx1)
    ADR_PAGE(x2, L_hp_disk1)
    ADD_PAGEOFF(x2, L_hp_disk1)
    ADR_PAGE(x3, L_hp_kv2)
    ADD_PAGEOFF(x3, L_hp_kv2)
    ADR_PAGE(x4, L_hp_idx2)
    ADD_PAGEOFF(x4, L_hp_idx2)
    mov     x5, #0                           /* keep disk1 contents! */
    bl      .Lhp_setup_kv
    ADR_PAGE(x0, L_hp_kv2)
    ADD_PAGEOFF(x0, L_hp_kv2)
    ADR_PAGE(x9, L_hp_dctx1)
    ADD_PAGEOFF(x9, L_hp_dctx1)
    ldr     x1, [x9, #16]
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lhp_t1_fail
    ADR_PAGE(x0, L_hp_kv2)
    ADD_PAGEOFF(x0, L_hp_kv2)
    mov     x1, x21
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lhp_t1_fail
    /* Verify ProofWindow == [1..5] and EIP-1186 proofs pass at every block 1..5 */
    ldp     x9, x10, [x21, #HIST_EARLIEST]
    cmp     x9, #1
    b.ne    .Lhp_t1_fail
    cmp     x10, #5
    b.ne    .Lhp_t1_fail
    mov     x26, #1
.Lhp_t1_chk_all:
    cmp     x26, #5
    b.hi    .Lhp_t1_prune
    mov     x0, x21
    mov     x1, x26
    mov     x2, x23
    add     x3, sp, #80
    add     x4, x25, x26, lsl #5
    bl      .Lhp_check_proof
    cbnz    x0, .Lhp_t1_fail
    add     x26, x26, #1
    b       .Lhp_t1_chk_all

.Lhp_t1_prune:
    /* 6. Disk-level baseline-preserving prune_before(min_block=3) on kv2 + h2 */
    ADR_PAGE(x0, L_hp_kv2)
    ADD_PAGEOFF(x0, L_hp_kv2)
    mov     x1, x21
    mov     x2, #3
    bl      SYM(mako_db_hist_persist_prune_before)
    tbnz    x0, #63, .Lhp_t1_fail
    cbz     x0, .Lhp_t1_fail                 /* must prune >= 1 superseded entry */
    mov     x26, x0                          /* pruned_count */
    /* Compact kv2 -> fresh disk2 (reusing kv1 slot on disk2!) and assert WAL shrank */
    ADR_PAGE(x0, L_hp_vt1)
    ADD_PAGEOFF(x0, L_hp_vt1)
    ADR_PAGE(x1, L_hp_dctx2)
    ADD_PAGEOFF(x1, L_hp_dctx2)
    ADR_PAGE(x2, L_hp_disk2)
    ADD_PAGEOFF(x2, L_hp_disk2)
    mov     x3, x19
    ADR_PAGE(x4, L_hp_idx1)
    ADD_PAGEOFF(x4, L_hp_idx1)
    mov     x5, #1                           /* fresh disk2 */
    bl      .Lhp_setup_kv
    ADR_PAGE(x0, L_hp_kv2)
    ADD_PAGEOFF(x0, L_hp_kv2)
    mov     x1, x19
    ADR_PAGE(x2, L_hp_scratch)
    ADD_PAGEOFF(x2, L_hp_scratch)
    mov     x3, #KV_MAX_VAL
    bl      SYM(mako_kv_compact)
    tbnz    x0, #63, .Lhp_t1_fail
    ADR_PAGE(x9, L_hp_kv2)
    ADD_PAGEOFF(x9, L_hp_kv2)
    ldr     x10, [x9, #KV_WAL_OFF]
    ldr     x11, [x19, #KV_WAL_OFF]
    cmp     x11, x10
    b.hs    .Lhp_t1_fail                     /* compacted WAL must be strictly smaller */
    /* Reload h1 from compacted disk2 and check window [3..5], blocks 1-2 BOUNDS, blocks 3-5 OK */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lhp_t1_fail
    ldp     x9, x10, [x20, #HIST_EARLIEST]
    cmp     x9, #3
    b.ne    .Lhp_t1_fail
    cmp     x10, #5
    b.ne    .Lhp_t1_fail
    ldr     x11, [x20, #HIST_PRUNED]
    cmp     x11, x26
    b.ne    .Lhp_t1_fail
    /* Block 2 must fail with MAKO_ERR_BOUNDS */
    mov     x0, x20
    mov     x1, #2
    mov     x2, x23
    add     x3, sp, #80
    add     x4, x25, #(2 * 32)
    bl      .Lhp_check_proof
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhp_t1_fail
    /* Blocks 3, 4, 5 pass EIP-1186 verification (addr2 baseline at block 1 survived pruning!) */
    mov     x26, #3
.Lhp_t1_chk_pruned:
    cmp     x26, #5
    b.hi    .Lhp_t1_reorg
    mov     x0, x20
    mov     x1, x26
    mov     x2, x23
    add     x3, sp, #80
    add     x4, x25, x26, lsl #5
    bl      .Lhp_check_proof
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x20
    mov     x1, x26
    mov     x2, x24                          /* addr2 untouched since block 1! */
    add     x3, sp, #80
    add     x4, x25, x26, lsl #5
    bl      .Lhp_check_proof
    cbnz    x0, .Lhp_t1_fail
    add     x26, x26, #1
    b       .Lhp_t1_chk_pruned

.Lhp_t1_reorg:
    /* 7. Post-prune L2 reorg unwind_above(keep_block=4): preserves earliest=3, latest=4 */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #4
    bl      SYM(mako_db_hist_persist_unwind_above)
    tbnz    x0, #63, .Lhp_t1_fail
    cbz     x0, .Lhp_t1_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lhp_t1_fail
    ldp     x9, x10, [x21, #HIST_EARLIEST]
    cmp     x9, #3                           /* pruned floor preserved! */
    b.ne    .Lhp_t1_fail
    cmp     x10, #4
    b.ne    .Lhp_t1_fail
    mov     x0, x21
    mov     x1, #4
    mov     x2, x23
    add     x3, sp, #80
    add     x4, x25, #(4 * 32)
    bl      .Lhp_check_proof
    cbnz    x0, .Lhp_t1_fail
    mov     x0, x21
    mov     x1, #5
    mov     x2, x23
    add     x3, sp, #80
    add     x4, x25, #(5 * 32)
    bl      .Lhp_check_proof
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhp_t1_fail

    /* 8. Tampered key payload (keccak256 mismatch) must fail closed with MAKO_ERR_CRYPTO */
    sub     sp, sp, #96
    mov     x0, sp                           /* kv_key[41] */
    mov     x1, #4                           /* within window [3..4] */
    mov     x2, x23
    mov     x3, #20
    bl      SYM(mako_db_hist_make_kv_key)
    cbnz    x0, .Lhp_t1_fail_sp96
    mov     x9, #20
    mov     x10, #0
    stp     x9, x10, [sp, #48]               /* klen=20, vlen=0 */
    add     x0, sp, #64
    mov     x1, x24                          /* WRONG key bytes (addr2 instead of addr1)! */
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, sp
    mov     x2, #DB_HP_ENT_KLEN
    add     x3, sp, #48
    mov     x4, #36
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lhp_t1_fail_sp96
    add     sp, sp, #96
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_hist_persist_load)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lhp_t1_fail

    mov     x0, #0
    b       .Lhp_t1_ret
.Lhp_t1_fail_sp96:
    add     sp, sp, #96
    b       .Lhp_t1_fail
.Lhp_t1_fail_sp:
    add     sp, sp, #64
.Lhp_t1_fail:
    mov     x0, #1
.Lhp_t1_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_hist_persist_crash_prune_reorg

/* Helper: verify h1 and h2 agree on ALL 6 fuzz keys across EVERY block in [earliest..latest]. */
FN_LOCAL .Lhp_verify_equiv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* h1 */
    mov     x20, x1                          /* h2 */
    ldp     x9, x10, [x19, #HIST_EARLIEST]
    ldp     x11, x12, [x20, #HIST_EARLIEST]
    cmp     x9, x11
    b.ne    .Lhp_ve_fail
    cmp     x10, x12
    b.ne    .Lhp_ve_fail
    ldr     x13, [x19, #HIST_HAS_WIN]
    ldr     x14, [x20, #HIST_HAS_WIN]
    cmp     x13, x14
    b.ne    .Lhp_ve_fail
    cbz     x13, .Lhp_ve_ok
    mov     x21, x9                          /* blk = earliest */
    mov     x22, x10                         /* latest */
    ADR_PAGE(x23, L_hp_fkeys)
    ADD_PAGEOFF(x23, L_hp_fkeys)
    ADR_PAGE(x24, L_hp_fklens)
    ADD_PAGEOFF(x24, L_hp_fklens)
.Lhp_ve_blk:
    cmp     x21, x22
    b.hi    .Lhp_ve_ok
    mov     x25, #0                          /* k = 0..5 */
.Lhp_ve_key:
    cmp     x25, #6
    b.hs    .Lhp_ve_next_blk
    ldr     x26, [x24, x25, lsl #3]          /* klen */
    mov     x0, x19
    mov     x1, x21
    add     x2, x23, x25, lsl #6
    mov     x3, x26
    ADR_PAGE(x4, L_hp_vbuf1)
    ADD_PAGEOFF(x4, L_hp_vbuf1)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    mov     x15, x0                          /* r1 (saved across next call? save in stack!) */
    stp     x15, xzr, [sp, #-16]!
    mov     x0, x20
    mov     x1, x21
    add     x2, x23, x25, lsl #6
    mov     x3, x26
    ADR_PAGE(x4, L_hp_vbuf2)
    ADD_PAGEOFF(x4, L_hp_vbuf2)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    ldp     x15, xzr, [sp], #16
    cmp     x0, x15
    b.ne    .Lhp_ve_fail
    tbnz    x0, #63, .Lhp_ve_next_key
    cbz     x0, .Lhp_ve_next_key
    mov     x2, x0
    ADR_PAGE(x0, L_hp_vbuf1)
    ADD_PAGEOFF(x0, L_hp_vbuf1)
    ADR_PAGE(x1, L_hp_vbuf2)
    ADD_PAGEOFF(x1, L_hp_vbuf2)
    bl      SYM(mako_kv_bytes_eq)
    cbz     x0, .Lhp_ve_fail
.Lhp_ve_next_key:
    add     x25, x25, #1
    b       .Lhp_ve_key
.Lhp_ve_next_blk:
    add     x21, x21, #1
    b       .Lhp_ve_blk
.Lhp_ve_ok:
    mov     x0, #0
    b       .Lhp_ve_ret
.Lhp_ve_fail:
    mov     x0, #1
.Lhp_ve_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test 2: Deterministic DST fuzz across 12 blocks x 6 keys (21B..64B keys, writes/tombstones/
 * same-block duplicates): exact equivalence across crash/recover, prune, compact, reorg. */
FN_BEGIN mako_test_db_hist_persist_dst_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#191]: 96B value scratch */
    ADR_PAGE(x19, L_hp_prng)
    ADD_PAGEOFF(x19, L_hp_prng)
    mov     x0, x19
    movz    x1, #0x4850
    movk    x1, #0x465a, lsl #16
    bl      SYM(mako_prng_seed)

    /* Generate 6 deterministic keys with lengths 17, 21, 33, 45, 53, 64 */
    ADR_PAGE(x20, L_hp_fkeys)
    ADD_PAGEOFF(x20, L_hp_fkeys)
    ADR_PAGE(x21, L_hp_fklens)
    ADD_PAGEOFF(x21, L_hp_fklens)
    mov     x9, #17
    str     x9, [x21, #0]
    mov     x9, #21
    str     x9, [x21, #8]
    mov     x9, #33
    str     x9, [x21, #16]
    mov     x9, #45
    str     x9, [x21, #24]
    mov     x9, #53
    str     x9, [x21, #32]
    mov     x9, #64
    str     x9, [x21, #40]
    mov     x22, #0
.Lhp_f_genk:
    cmp     x22, #48
    b.hs    .Lhp_f_init
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x20, x22, lsl #3]
    add     x22, x22, #1
    b       .Lhp_f_genk

.Lhp_f_init:
    ADR_PAGE(x22, L_hp_kv1)
    ADD_PAGEOFF(x22, L_hp_kv1)
    ADR_PAGE(x23, L_hp_h1)
    ADD_PAGEOFF(x23, L_hp_h1)
    ADR_PAGE(x24, L_hp_h2)
    ADD_PAGEOFF(x24, L_hp_h2)
    ADR_PAGE(x0, L_hp_vt1)
    ADD_PAGEOFF(x0, L_hp_vt1)
    ADR_PAGE(x1, L_hp_dctx1)
    ADD_PAGEOFF(x1, L_hp_dctx1)
    ADR_PAGE(x2, L_hp_disk1)
    ADD_PAGEOFF(x2, L_hp_disk1)
    mov     x3, x22
    ADR_PAGE(x4, L_hp_idx1)
    ADD_PAGEOFF(x4, L_hp_idx1)
    mov     x5, #1
    bl      .Lhp_setup_kv
    mov     x0, x23
    ADR_PAGE(x1, L_hp_he1)
    ADD_PAGEOFF(x1, L_hp_he1)
    mov     x2, #HP_HENTS
    bl      SYM(mako_hist_init)
    mov     x0, x24
    ADR_PAGE(x1, L_hp_he2)
    ADD_PAGEOFF(x1, L_hp_he2)
    mov     x2, #HP_HENTS
    bl      SYM(mako_hist_init)

    /* Stream 12 blocks (blocks 1..12) with 3..5 random writes/tombstones per block */
    mov     x25, #1                          /* blk = 1..12 */
.Lhp_f_blk:
    cmp     x25, #12
    b.hi    .Lhp_f_done
    mov     x26, #0                          /* op = 0..3 */
.Lhp_f_op:
    cmp     x26, #4
    b.hs    .Lhp_f_chk_blk
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x27, x0
    /* key_idx = rand % 6 */
    mov     x9, #6
    udiv    x10, x27, x9
    msub    x28, x10, x9, x27                /* x28 = kidx in 0..5 */
    /* vlen: 25% tombstone (0), else (8..64) */
    lsr     x11, x27, #8
    and     x12, x11, #3
    cbz     x12, .Lhp_f_tomb
    and     x12, x11, #63
    add     x12, x12, #8                     /* vlen in 8..71 */
    b       .Lhp_f_fillv
.Lhp_f_tomb:
    mov     x12, #0
.Lhp_f_fillv:
    str     x27, [sp, #96]
    eor     x13, x27, x25
    str     x13, [sp, #104]
    str     x26, [sp, #112]
    str     x28, [sp, #120]
    str     x12, [sp, #128]
    str     x27, [sp, #136]
    str     x13, [sp, #144]
    str     x25, [sp, #152]
    str     x28, [sp, #160]
    mov     x0, x22                          /* kv1 */
    mov     x1, x23                          /* h1 */
    mov     x2, x25                          /* blk */
    add     x3, x20, x28, lsl #6             /* key */
    ldr     x4, [x21, x28, lsl #3]           /* klen */
    add     x5, sp, #96                      /* val */
    mov     x6, x12                          /* vlen */
    bl      SYM(mako_db_hist_persist_append)
    cbnz    x0, .Lhp_f_fail
    add     x26, x26, #1
    b       .Lhp_f_op

.Lhp_f_chk_blk:
    /* At block 6: disk-level prune_before(4) */
    cmp     x25, #6
    b.ne    .Lhp_f_chk_blk9
    mov     x0, x22
    mov     x1, x23
    mov     x2, #4
    bl      SYM(mako_db_hist_persist_prune_before)
    tbnz    x0, #63, .Lhp_f_fail
.Lhp_f_chk_blk9:
    /* At block 9: prune_before(6) + crash-recover check on disk1 */
    cmp     x25, #9
    b.ne    .Lhp_f_chk_blk12
    mov     x0, x22
    mov     x1, x23
    mov     x2, #6
    bl      SYM(mako_db_hist_persist_prune_before)
    tbnz    x0, #63, .Lhp_f_fail
    b       .Lhp_f_reload_cmp
.Lhp_f_chk_blk12:
    cmp     x25, #12
    b.ne    .Lhp_f_next_blk
    /* At block 12: reorg unwind_above(10), then crash-recover + compact + verify */
    mov     x0, x22
    mov     x1, x23
    mov     x2, #10
    bl      SYM(mako_db_hist_persist_unwind_above)
    tbnz    x0, #63, .Lhp_f_fail
.Lhp_f_reload_cmp:
    /* Reopen disk1 into kv2 via mako_kv_recover, load h2, assert 100% key-block equivalence */
    ADR_PAGE(x0, L_hp_vt2)
    ADD_PAGEOFF(x0, L_hp_vt2)
    ADR_PAGE(x1, L_hp_dctx1)
    ADD_PAGEOFF(x1, L_hp_dctx1)
    ADR_PAGE(x2, L_hp_disk1)
    ADD_PAGEOFF(x2, L_hp_disk1)
    ADR_PAGE(x3, L_hp_kv2)
    ADD_PAGEOFF(x3, L_hp_kv2)
    ADR_PAGE(x4, L_hp_idx2)
    ADD_PAGEOFF(x4, L_hp_idx2)
    mov     x5, #0
    bl      .Lhp_setup_kv
    ADR_PAGE(x0, L_hp_kv2)
    ADD_PAGEOFF(x0, L_hp_kv2)
    ADR_PAGE(x9, L_hp_dctx1)
    ADD_PAGEOFF(x9, L_hp_dctx1)
    ldr     x1, [x9, #16]
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lhp_f_fail
    ADR_PAGE(x0, L_hp_kv2)
    ADD_PAGEOFF(x0, L_hp_kv2)
    mov     x1, x24
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lhp_f_fail
    mov     x0, x23
    mov     x1, x24
    bl      .Lhp_verify_equiv
    cbnz    x0, .Lhp_f_fail
.Lhp_f_next_blk:
    add     x25, x25, #1
    b       .Lhp_f_blk

.Lhp_f_done:
    mov     x0, #0
    b       .Lhp_f_ret
.Lhp_f_fail:
    mov     x0, #1
.Lhp_f_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_db_hist_persist_dst_fuzz
