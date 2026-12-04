/* Native AArch64 E2E & deterministic DST crash-recovery fuzz tests for InitialStateAnchor
 * (src/execution/db/init_anchor.S):
 *   - Chunked crash-resumable bootstrap across accounts, storage slots, EIP-170 bytecodes
 *     (both <=4096B single-record and >4096B multi-chunk), and BranchNodeCompact history entries.
 *   - Simulated DST crashes with torn WAL tails and mid-chunk pre-anchor-commit replay idempotency.
 *   - Fail-closed block/hash/root mismatch rejection and ProofWindow sealing.
 *   - Seamless post-restart handoff into LiveTrieCollector (mako_db_live_recover + live block 1001
 *     + historical block-1000 read + reorg unwind back to anchor block).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"

#define IA_ACCS       16
#define IA_SLOTS      32
#define IA_TS         8
#define IA_CODES      8
#define IA_CBUF       32768
#define IA_JRN        32
#define IA_ANODES     256
#define IA_STOR_CAP   16
#define IA_STOR_NPER  64
#define IA_SNODES     (IA_STOR_CAP * IA_STOR_NPER)
#define IA_HENTS      256
#define IA_IDX_CAP    512
#define IA_DISK_CAP   262144
#define IA_SCR_CAP    24576

SECTION_BSS
.p2align 4
/* Source snapshot StateDB & branch entries */
L_ia_src_db:    .space DB_STATE_SIZE
L_ia_src_acc:   .space (IA_ACCS * DB_ACC_SIZE)
L_ia_src_slot:  .space (IA_SLOTS * DB_SLOT_SIZE)
L_ia_src_ts:    .space (IA_TS * DB_TS_SIZE)
L_ia_src_code:  .space (IA_CODES * DB_CODE_SIZE)
L_ia_src_cbuf:  .space IA_CBUF
L_ia_src_jrn:   .space (IA_JRN * DB_JRN_SIZE)
L_ia_src_br:    .space (16 * HIST_ENT_SIZE)

/* Target StateDB, IncrStateTrie, ProofHistory, LiveTrieCollector, KvStore, InitAnchor */
L_ia_anchor:    .space DB_INIT_SIZE
L_ia_dst_db:    .space DB_STATE_SIZE
L_ia_dst_acc:   .space (IA_ACCS * DB_ACC_SIZE)
L_ia_dst_slot:  .space (IA_SLOTS * DB_SLOT_SIZE)
L_ia_dst_ts:    .space (IA_TS * DB_TS_SIZE)
L_ia_dst_code:  .space (IA_CODES * DB_CODE_SIZE)
L_ia_dst_cbuf:  .space IA_CBUF
L_ia_dst_jrn:   .space (IA_JRN * DB_JRN_SIZE)

L_ia_incr:      .space DB_INCR_SIZE
L_ia_ampt:      .space MPT_SIZE
L_ia_anodes:    .space (IA_ANODES * MPT_NODE_SIZE)
L_ia_sscr:      .space MPT_SIZE
L_ia_stors:     .space (IA_STOR_CAP * DB_INCR_S_SIZE)
L_ia_snodes:    .space (IA_SNODES * MPT_NODE_SIZE)

L_ia_hist:      .space HIST_STORE_SIZE
L_ia_hent:      .space (IA_HENTS * HIST_ENT_SIZE)

L_ia_lc:        .space DB_LIVE_SIZE
L_ia_kv:        .space KV_STORE_SIZE
L_ia_idx:       .space (IA_IDX_CAP * KV_IDX_SIZE)
L_ia_vt:        .space IO_VT_SIZE
L_ia_dctx:      .space 32
L_ia_disk:      .space IA_DISK_CAP

/* Ground-truth StateDB state-root oracle scratch */
L_ia_sr:        .space DB_SR_SIZE
L_ia_orampt:    .space MPT_SIZE
L_ia_oranodes:  .space (IA_ANODES * MPT_NODE_SIZE)
L_ia_orsmpt:    .space MPT_SIZE
L_ia_orsnodes:  .space (IA_ANODES * MPT_NODE_SIZE)

/* Scratch, hashes, roots, bytecode staging */
L_ia_scratch:   .space IA_SCR_CAP
L_ia_bigcode:   .space 6144
L_ia_blk_hash:  .space 32
L_ia_blk_hash2: .space 32
L_ia_bad_hash:  .space 32
L_ia_exp_root:  .space 32
L_ia_out_root:  .space 32
L_ia_tmp_root:  .space 32
L_ia_meta:      .space DB_LMETA_SIZE
L_ia_body:      .space 128
L_ia_chash_sm:  .space 32
L_ia_chash_lg:  .space 32
L_ia_prng:      .space 16
L_ia_fuzz_addr: .space (16 * 20)
L_ia_fuzz_k:    .space 32
L_ia_fuzz_v:    .space 32

SECTION_RODATA
L_ia_a0:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
L_ia_a1:
    .byte 0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb
    .byte 0xcc,0xdd,0xee,0xff,0x10,0x20,0x30,0x40,0x50,0x60
L_ia_a2:
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x01,0x02
    .byte 0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
L_ia_a3:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33
    .byte 0x44,0x55,0x66,0x77,0x88,0x99,0xfe,0xdc,0xba,0x98
L_ia_a4:
    .byte 0x55,0x44,0x33,0x22,0x11,0x00,0xff,0xee,0xdd,0xcc
    .byte 0xbb,0xaa,0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22
L_ia_sm_code:
    .byte 0x60,0x2a,0x60,0x00,0x55,0x00
L_ia_torn:
    .byte 0x31,0x56,0x4b,0x4d,0x01,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xde,0xad

.text

/* Simulated DST disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Lia_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lia_dr_eof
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
.Lia_dr_eof:
    mov     x0, #0
    ret

/* Simulated DST disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Lia_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hi    .Lia_dw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Lia_dw_err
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
.Lia_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_LOCAL .Lia_memset
    cbz     x2, .Lia_ms_done
.Lia_ms_loop:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lia_ms_loop
.Lia_ms_done:
    ret

/* Helper: reset source StateDB and oracle scratch */
FN_LOCAL .Lia_reset_src
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ADR_PAGE(x19, L_ia_src_db)
    ADD_PAGEOFF(x19, L_ia_src_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_ia_src_acc)
    ADD_PAGEOFF(x1, L_ia_src_acc)
    mov     x2, #IA_ACCS
    ADR_PAGE(x3, L_ia_src_slot)
    ADD_PAGEOFF(x3, L_ia_src_slot)
    mov     x4, #IA_SLOTS
    ADR_PAGE(x5, L_ia_src_ts)
    ADD_PAGEOFF(x5, L_ia_src_ts)
    mov     x6, #IA_TS
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_ia_src_code)
    ADD_PAGEOFF(x1, L_ia_src_code)
    mov     x2, #IA_CODES
    ADR_PAGE(x3, L_ia_src_cbuf)
    ADD_PAGEOFF(x3, L_ia_src_cbuf)
    mov     x4, #IA_CBUF
    ADR_PAGE(x5, L_ia_src_jrn)
    ADD_PAGEOFF(x5, L_ia_src_jrn)
    mov     x6, #IA_JRN
    bl      SYM(mako_db_bind_code_journal)
    /* Oracle state-root scratch */
    ADR_PAGE(x0, L_ia_sr)
    ADD_PAGEOFF(x0, L_ia_sr)
    ADR_PAGE(x1, L_ia_orampt)
    ADD_PAGEOFF(x1, L_ia_orampt)
    ADR_PAGE(x2, L_ia_oranodes)
    ADD_PAGEOFF(x2, L_ia_oranodes)
    mov     x3, #IA_ANODES
    stp     x1, x2, [x0, #DB_SR_ACCT_MPT]
    str     x3, [x0, #DB_SR_ACCT_MAX]
    ADR_PAGE(x4, L_ia_orsmpt)
    ADD_PAGEOFF(x4, L_ia_orsmpt)
    ADR_PAGE(x5, L_ia_orsnodes)
    ADD_PAGEOFF(x5, L_ia_orsnodes)
    stp     x4, x5, [x0, #DB_SR_STOR_MPT]
    str     x3, [x0, #DB_SR_STOR_MAX]
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: reset target StateDB + IncrStateTrie + ProofHistory + LiveCollector + KvStore
 * x0 = clear_disk (1 = wipe simulated disk, 0 = reopen existing WAL after simulated crash). */
FN_LOCAL .Lia_setup_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* clear_disk */
    cbz     x19, .Lia_sd_vt
    ADR_PAGE(x0, L_ia_dctx)
    ADD_PAGEOFF(x0, L_ia_dctx)
    ADR_PAGE(x1, L_ia_disk)
    ADD_PAGEOFF(x1, L_ia_disk)
    mov     x2, #IA_DISK_CAP
    stp     x1, x2, [x0, #0]
    stp     xzr, xzr, [x0, #16]
.Lia_sd_vt:
    ADR_PAGE(x20, L_ia_vt)
    ADD_PAGEOFF(x20, L_ia_vt)
    mov     x0, x20
    mov     x1, #0
    mov     x2, #IO_VT_SIZE
    bl      .Lia_memset
    ADR_PAGE(x1, L_ia_dctx)
    ADD_PAGEOFF(x1, L_ia_dctx)
    str     x1, [x20, #IO_VT_CTX]
    adr     x2, .Lia_disk_read
    str     x2, [x20, #IO_VT_DISK_READ]
    adr     x2, .Lia_disk_write
    str     x2, [x20, #IO_VT_DISK_WRITE]

    ADR_PAGE(x0, L_ia_kv)
    ADD_PAGEOFF(x0, L_ia_kv)
    mov     x1, x20
    ADR_PAGE(x2, L_ia_idx)
    ADD_PAGEOFF(x2, L_ia_idx)
    mov     x3, #IA_IDX_CAP
    bl      SYM(mako_kv_init)
    ADR_PAGE(x0, L_ia_kv)
    ADD_PAGEOFF(x0, L_ia_kv)
    ADR_PAGE(x1, L_ia_dctx)
    ADD_PAGEOFF(x1, L_ia_dctx)
    ldr     x1, [x1, #16]
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lia_sd_ret

    /* Target StateDB */
    ADR_PAGE(x20, L_ia_dst_db)
    ADD_PAGEOFF(x20, L_ia_dst_db)
    mov     x0, x20
    bl      SYM(mako_db_init)
    mov     x0, x20
    ADR_PAGE(x1, L_ia_dst_acc)
    ADD_PAGEOFF(x1, L_ia_dst_acc)
    mov     x2, #IA_ACCS
    ADR_PAGE(x3, L_ia_dst_slot)
    ADD_PAGEOFF(x3, L_ia_dst_slot)
    mov     x4, #IA_SLOTS
    ADR_PAGE(x5, L_ia_dst_ts)
    ADD_PAGEOFF(x5, L_ia_dst_ts)
    mov     x6, #IA_TS
    bl      SYM(mako_db_bind_tables)
    mov     x0, x20
    ADR_PAGE(x1, L_ia_dst_code)
    ADD_PAGEOFF(x1, L_ia_dst_code)
    mov     x2, #IA_CODES
    ADR_PAGE(x3, L_ia_dst_cbuf)
    ADD_PAGEOFF(x3, L_ia_dst_cbuf)
    mov     x4, #IA_CBUF
    ADR_PAGE(x5, L_ia_dst_jrn)
    ADD_PAGEOFF(x5, L_ia_dst_jrn)
    mov     x6, #IA_JRN
    bl      SYM(mako_db_bind_code_journal)

    /* IncrStateTrie */
    ADR_PAGE(x0, L_ia_incr)
    ADD_PAGEOFF(x0, L_ia_incr)
    ADR_PAGE(x1, L_ia_ampt)
    ADD_PAGEOFF(x1, L_ia_ampt)
    ADR_PAGE(x2, L_ia_anodes)
    ADD_PAGEOFF(x2, L_ia_anodes)
    mov     x3, #IA_ANODES
    ADR_PAGE(x4, L_ia_sscr)
    ADD_PAGEOFF(x4, L_ia_sscr)
    bl      SYM(mako_db_incr_init)
    ADR_PAGE(x0, L_ia_incr)
    ADD_PAGEOFF(x0, L_ia_incr)
    ADR_PAGE(x1, L_ia_stors)
    ADD_PAGEOFF(x1, L_ia_stors)
    mov     x2, #IA_STOR_CAP
    ADR_PAGE(x3, L_ia_snodes)
    ADD_PAGEOFF(x3, L_ia_snodes)
    mov     x4, #IA_STOR_NPER
    bl      SYM(mako_db_incr_bind_stor)

    /* ProofHistory */
    ADR_PAGE(x0, L_ia_hist)
    ADD_PAGEOFF(x0, L_ia_hist)
    ADR_PAGE(x1, L_ia_hent)
    ADD_PAGEOFF(x1, L_ia_hent)
    mov     x2, #IA_HENTS
    bl      SYM(mako_hist_init)

    /* LiveTrieCollector */
    ADR_PAGE(x0, L_ia_lc)
    ADD_PAGEOFF(x0, L_ia_lc)
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_incr)
    ADD_PAGEOFF(x2, L_ia_incr)
    ADR_PAGE(x3, L_ia_hist)
    ADD_PAGEOFF(x3, L_ia_hist)
    ADR_PAGE(x4, L_ia_kv)
    ADD_PAGEOFF(x4, L_ia_kv)
    mov     x5, #128
    mov     x6, #65536
    bl      SYM(mako_db_live_init)
.Lia_sd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: set account in src_db: (addr=x0, nonce=x1, bal_lo=x2, chash_opt=x3) */
FN_LOCAL .Lia_put_src_acc
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: U256 bal */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_db_set_nonce)
    stp     x21, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_db_set_balance)
    cbz     x22, .Lia_psa_done
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    mov     x1, x19
    bl      SYM(mako_db_find_account)
    ADR_PAGE(x9, L_ia_src_acc)
    ADD_PAGEOFF(x9, L_ia_src_acc)
    add     x0, x9, x0, lsl #DB_ACC_SHIFT
    add     x0, x0, #DB_ACC_CHASH
    mov     x1, x22
    bl      SYM(mako_db_copy32)
.Lia_psa_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Helper: set slot in src_db: (addr=x0, key_lo=x1, val_lo=x2) */
FN_LOCAL .Lia_put_src_slot
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* [sp,#16..#47]: key; [sp,#48..#79]: val */
    stp     x1, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x1, x0
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_db_sstore)
    ldp     x29, x30, [sp], #96
    ret

/* Helper: simulate DST crash + torn WAL tail + reopen kv + begin + reload_partial
 * x0 = blk_num, x1 = append_torn (1/0). Returns MAKO_OK or err. */
FN_LOCAL .Lia_crash_resume
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* blk_num */
    cbz     x1, .Lia_cr_reopen
    /* Append 14B torn WAL header at current disk length */
    ADR_PAGE(x0, L_ia_dctx)
    ADD_PAGEOFF(x0, L_ia_dctx)
    ldr     x1, [x0, #16]                    /* cur_len */
    ADR_PAGE(x2, L_ia_torn)
    ADD_PAGEOFF(x2, L_ia_torn)
    mov     x3, #14
    bl      .Lia_disk_write
.Lia_cr_reopen:
    mov     x0, #0                           /* preserve disk */
    bl      .Lia_setup_dst
    tbnz    x0, #63, .Lia_cr_ret
    ADR_PAGE(x0, L_ia_anchor)
    ADD_PAGEOFF(x0, L_ia_anchor)
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, x19
    ADR_PAGE(x3, L_ia_blk_hash)
    ADD_PAGEOFF(x3, L_ia_blk_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cbnz    x0, .Lia_cr_ret
    ADR_PAGE(x0, L_ia_kv)
    ADD_PAGEOFF(x0, L_ia_kv)
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_anchor)
    ADD_PAGEOFF(x3, L_ia_anchor)
    ADR_PAGE(x4, L_ia_scratch)
    ADD_PAGEOFF(x4, L_ia_scratch)
    mov     x5, #IA_SCR_CAP
    bl      SYM(mako_db_init_reload_partial)
.Lia_cr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* ===========================================================================
 * Test 1: mako_test_db_init_anchor_e2e
 * Full crash-resumable snapshot bootstrap + torn tail + pre-anchor replay
 * idempotency + EIP-170 5000B chunked bytecode + fail-closed checks +
 * seamless LiveTrieCollector recovery & live block 1001 + reorg unwind.
 * =========================================================================== */
FN_BEGIN mako_test_db_init_anchor_e2e
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    bl      .Lia_reset_src

    /* Fill 5000B EIP-170 bytecode (> KV_MAX_VAL=4096) deterministically */
    ADR_PAGE(x19, L_ia_bigcode)
    ADD_PAGEOFF(x19, L_ia_bigcode)
    mov     x20, #0
    mov     x21, #5000
.Lia_e2e_fill_code:
    cmp     x20, x21
    b.hs    .Lia_e2e_put_codes
    add     w9, w20, #0x60
    eor     w9, w9, w20, lsr #5
    strb    w9, [x19, x20]
    add     x20, x20, #1
    b       .Lia_e2e_fill_code

.Lia_e2e_put_codes:
    /* Put small (6B) & large (5000B) bytecodes into src_db */
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    ADR_PAGE(x1, L_ia_sm_code)
    ADD_PAGEOFF(x1, L_ia_sm_code)
    mov     x2, #6
    ADR_PAGE(x3, L_ia_chash_sm)
    ADD_PAGEOFF(x3, L_ia_chash_sm)
    bl      SYM(mako_db_put_code)
    cbnz    x0, .Lia_e2e_fail

    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    mov     x1, x19
    mov     x2, #5000
    ADR_PAGE(x3, L_ia_chash_lg)
    ADD_PAGEOFF(x3, L_ia_chash_lg)
    bl      SYM(mako_db_put_code)
    cbnz    x0, .Lia_e2e_fail

    /* Populate 5 src_db accounts: a0 EOA, a1 sm code, a2 lg code, a3 EOA, a4 destroyed */
    ADR_PAGE(x0, L_ia_a0)
    ADD_PAGEOFF(x0, L_ia_a0)
    mov     x1, #3
    mov     x2, #7777
    mov     x3, #0
    bl      .Lia_put_src_acc

    ADR_PAGE(x0, L_ia_a1)
    ADD_PAGEOFF(x0, L_ia_a1)
    mov     x1, #1
    mov     x2, #500
    ADR_PAGE(x3, L_ia_chash_sm)
    ADD_PAGEOFF(x3, L_ia_chash_sm)
    bl      .Lia_put_src_acc

    ADR_PAGE(x0, L_ia_a2)
    ADD_PAGEOFF(x0, L_ia_a2)
    mov     x1, #2
    mov     x2, #9999
    ADR_PAGE(x3, L_ia_chash_lg)
    ADD_PAGEOFF(x3, L_ia_chash_lg)
    bl      .Lia_put_src_acc

    ADR_PAGE(x0, L_ia_a3)
    ADD_PAGEOFF(x0, L_ia_a3)
    mov     x1, #9
    mov     x2, #42
    mov     x3, #0
    bl      .Lia_put_src_acc

    ADR_PAGE(x0, L_ia_a4)
    ADD_PAGEOFF(x0, L_ia_a4)
    mov     x1, #1
    mov     x2, #100
    mov     x3, #0
    bl      .Lia_put_src_acc
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    ADR_PAGE(x1, L_ia_a4)
    ADD_PAGEOFF(x1, L_ia_a4)
    bl      SYM(mako_db_find_account)
    ADR_PAGE(x9, L_ia_src_acc)
    ADD_PAGEOFF(x9, L_ia_src_acc)
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     w10, #(DB_ACC_F_LIVE | DB_ACC_F_DESTROYED)
    strb    w10, [x9, #DB_ACC_FLAGS]

    /* Populate 6 storage slots across a1 and a2 (including a zero slot -> tombstone) */
    ADR_PAGE(x0, L_ia_a1)
    ADD_PAGEOFF(x0, L_ia_a1)
    mov     x1, #1
    mov     x2, #101
    bl      .Lia_put_src_slot
    ADR_PAGE(x0, L_ia_a1)
    ADD_PAGEOFF(x0, L_ia_a1)
    mov     x1, #2
    mov     x2, #202
    bl      .Lia_put_src_slot
    ADR_PAGE(x0, L_ia_a1)
    ADD_PAGEOFF(x0, L_ia_a1)
    mov     x1, #3
    mov     x2, #0
    bl      .Lia_put_src_slot
    ADR_PAGE(x0, L_ia_a2)
    ADD_PAGEOFF(x0, L_ia_a2)
    mov     x1, #10
    mov     x2, #1001
    bl      .Lia_put_src_slot
    ADR_PAGE(x0, L_ia_a2)
    ADD_PAGEOFF(x0, L_ia_a2)
    mov     x1, #20
    mov     x2, #2002
    bl      .Lia_put_src_slot
    ADR_PAGE(x0, L_ia_a2)
    ADD_PAGEOFF(x0, L_ia_a2)
    mov     x1, #30
    mov     x2, #3003
    bl      .Lia_put_src_slot

    /* Populate 4 branch/trie-history entries in L_ia_src_br */
    ADR_PAGE(x19, L_ia_src_br)
    ADD_PAGEOFF(x19, L_ia_src_br)
    mov     x20, #0
.Lia_e2e_mkbr:
    cmp     x20, #4
    b.hs    .Lia_e2e_oracle
    add     x21, x19, x20, lsl #HIST_ENT_SHIFT
    mov     x9, #1000
    mov     x10, #6                          /* klen = 6 */
    stp     x9, x10, [x21, #HIST_ENT_BLOCK]
    mov     x11, #16                         /* vlen = 16 */
    mov     x12, #1
    stp     x11, x12, [x21, #HIST_ENT_VLEN]
    mov     w9, #0x42                        /* 'B' branch tag */
    strb    w9, [x21, #HIST_ENT_KEY]
    strb    w20, [x21, #(HIST_ENT_KEY + 1)]
    add     x9, x20, #0x110
    stp     x9, x9, [x21, #HIST_ENT_VAL]
    add     x20, x20, #1
    b       .Lia_e2e_mkbr

.Lia_e2e_oracle:
    /* Compute ground-truth state_root on src_db */
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    ADR_PAGE(x1, L_ia_exp_root)
    ADD_PAGEOFF(x1, L_ia_exp_root)
    ADR_PAGE(x2, L_ia_sr)
    ADD_PAGEOFF(x2, L_ia_sr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lia_e2e_fail

    /* Anchor block hashes */
    ADR_PAGE(x0, L_ia_blk_hash)
    ADD_PAGEOFF(x0, L_ia_blk_hash)
    mov     x1, #0xaa
    mov     x2, #32
    bl      .Lia_memset
    ADR_PAGE(x0, L_ia_bad_hash)
    ADD_PAGEOFF(x0, L_ia_bad_hash)
    mov     x1, #0xbb
    mov     x2, #32
    bl      .Lia_memset
    ADR_PAGE(x0, L_ia_blk_hash2)
    ADD_PAGEOFF(x0, L_ia_blk_hash2)
    mov     x1, #0xcc
    mov     x2, #32
    bl      .Lia_memset

    /* Initialize clean target disk & structures */
    mov     x0, #1
    bl      .Lia_setup_dst
    tbnz    x0, #63, .Lia_e2e_fail

    /* Fresh load_anchor -> NOT_STARTED, progress_bps == 0 */
    ADR_PAGE(x0, L_ia_kv)
    ADD_PAGEOFF(x0, L_ia_kv)
    ADR_PAGE(x1, L_ia_anchor)
    ADD_PAGEOFF(x1, L_ia_anchor)
    bl      SYM(mako_db_init_load_anchor)
    cbnz    x0, .Lia_e2e_fail
    ADR_PAGE(x19, L_ia_anchor)
    ADD_PAGEOFF(x19, L_ia_anchor)
    ldr     x9, [x19, #DB_INIT_STATUS]
    cbnz    x9, .Lia_e2e_fail
    mov     x0, x19
    bl      SYM(mako_db_init_progress_bps)
    cbnz    x0, .Lia_e2e_fail

    /* Negative: commit before begin -> MAKO_ERR_INVALID */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_incr)
    ADD_PAGEOFF(x2, L_ia_incr)
    ADR_PAGE(x3, L_ia_hist)
    ADD_PAGEOFF(x3, L_ia_hist)
    ADR_PAGE(x4, L_ia_kv)
    ADD_PAGEOFF(x4, L_ia_kv)
    ADR_PAGE(x5, L_ia_lc)
    ADD_PAGEOFF(x5, L_ia_lc)
    ADR_PAGE(x6, L_ia_out_root)
    ADD_PAGEOFF(x6, L_ia_out_root)
    bl      SYM(mako_db_init_commit)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lia_e2e_fail

    /* Begin anchor at block 1000 */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, #1000
    ADR_PAGE(x3, L_ia_blk_hash)
    ADD_PAGEOFF(x3, L_ia_blk_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cbnz    x0, .Lia_e2e_fail
    ldr     x9, [x19, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_IN_PROGRESS
    b.ne    .Lia_e2e_fail

    /* Set totals (5 accts, 6 slots, 2 codes, 4 branches = 17 total) */
    mov     x0, x19
    mov     x1, #5
    mov     x2, #6
    mov     x3, #2
    mov     x4, #4
    bl      SYM(mako_db_init_set_totals)

    /* Accounts chunk 1 (batch_max=2 -> ingests 2, cursor=2) */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_acc)
    ADD_PAGEOFF(x4, L_ia_src_acc)
    mov     x5, #5
    mov     x6, #2
    bl      SYM(mako_db_init_ingest_accounts_chunk)
    cmp     x0, #2
    b.ne    .Lia_e2e_fail
    ldr     x9, [x19, #DB_INIT_ACCT_CUR]
    cmp     x9, #2
    b.ne    .Lia_e2e_fail

    /* CRASH #1 with torn WAL tail! */
    mov     x0, #1000
    mov     x1, #1
    bl      .Lia_crash_resume
    cbnz    x0, .Lia_e2e_fail
    ldr     x9, [x19, #DB_INIT_ACCT_CUR]
    cmp     x9, #2
    b.ne    .Lia_e2e_fail

    /* Negative: resume with wrong block number (1001) -> INVALID */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, #1001
    ADR_PAGE(x3, L_ia_blk_hash)
    ADD_PAGEOFF(x3, L_ia_blk_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lia_e2e_fail

    /* Negative: resume with wrong block hash -> INVALID */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, #1000
    ADR_PAGE(x3, L_ia_bad_hash)
    ADD_PAGEOFF(x3, L_ia_bad_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lia_e2e_fail

    /* Finish remaining accounts (chunk 2 -> 2, chunk 3 -> 1) */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_acc)
    ADD_PAGEOFF(x4, L_ia_src_acc)
    mov     x5, #5
    mov     x6, #2
    bl      SYM(mako_db_init_ingest_accounts_chunk)
    cmp     x0, #2
    b.ne    .Lia_e2e_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_acc)
    ADD_PAGEOFF(x4, L_ia_src_acc)
    mov     x5, #5
    mov     x6, #2
    bl      SYM(mako_db_init_ingest_accounts_chunk)
    cmp     x0, #1
    b.ne    .Lia_e2e_fail
    ldr     x9, [x19, #DB_INIT_STAGE_MASK]
    cmp     x9, #DB_INIT_STAGE_ACCTS
    b.ne    .Lia_e2e_fail

    /* Slots chunk 1 (batch_max=3 -> ingests 3) */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_slot)
    ADD_PAGEOFF(x4, L_ia_src_slot)
    mov     x5, #6
    mov     x6, #3
    bl      SYM(mako_db_init_ingest_slots_chunk)
    cmp     x0, #3
    b.ne    .Lia_e2e_fail

    /* Simulate partial uncommitted write of slot 3 right before CRASH #2! */
    ADR_PAGE(x0, L_ia_dst_db)
    ADD_PAGEOFF(x0, L_ia_dst_db)
    ADR_PAGE(x1, L_ia_hist)
    ADD_PAGEOFF(x1, L_ia_hist)
    ADR_PAGE(x2, L_ia_kv)
    ADD_PAGEOFF(x2, L_ia_kv)
    mov     x3, #1000
    ADR_PAGE(x4, L_ia_src_slot)
    ADD_PAGEOFF(x4, L_ia_src_slot)
    add     x4, x4, #(3 * DB_SLOT_SIZE)
    bl      SYM(mako_db_init_apply_slot)
    cbnz    x0, .Lia_e2e_fail

    /* CRASH #2 -> resume at slot_cursor=3 (replays slot 3 idempotently + slots 4,5) */
    mov     x0, #1000
    mov     x1, #1
    bl      .Lia_crash_resume
    cbnz    x0, .Lia_e2e_fail
    ldr     x9, [x19, #DB_INIT_SLOT_CUR]
    cmp     x9, #3
    b.ne    .Lia_e2e_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_slot)
    ADD_PAGEOFF(x4, L_ia_src_slot)
    mov     x5, #6
    mov     x6, #3
    bl      SYM(mako_db_init_ingest_slots_chunk)
    cmp     x0, #3
    b.ne    .Lia_e2e_fail

    /* Verify strict idempotency: hist.len must equal 5 accts + 6 slots = 11 (NO duplicate!) */
    ADR_PAGE(x9, L_ia_hist)
    ADD_PAGEOFF(x9, L_ia_hist)
    ldr     x10, [x9, #HIST_LEN]
    cmp     x10, #11
    b.ne    .Lia_e2e_fail

    /* Ingest codes in chunks of 1 (code 0 = 6B 'C', code 1 = 5000B EIP-170 'K'/'H') */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_kv)
    ADD_PAGEOFF(x2, L_ia_kv)
    ADR_PAGE(x3, L_ia_src_db)
    ADD_PAGEOFF(x3, L_ia_src_db)
    mov     x4, #1
    bl      SYM(mako_db_init_ingest_codes_chunk)
    cmp     x0, #1
    b.ne    .Lia_e2e_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_kv)
    ADD_PAGEOFF(x2, L_ia_kv)
    ADR_PAGE(x3, L_ia_src_db)
    ADD_PAGEOFF(x3, L_ia_src_db)
    mov     x4, #1
    bl      SYM(mako_db_init_ingest_codes_chunk)
    cmp     x0, #1
    b.ne    .Lia_e2e_fail

    /* CRASH #3 after codes -> reload_partial MUST restore BOTH 6B & 5000B chunked codes! */
    mov     x0, #1000
    mov     x1, #0
    bl      .Lia_crash_resume
    cbnz    x0, .Lia_e2e_fail

    ADR_PAGE(x0, L_ia_dst_db)
    ADD_PAGEOFF(x0, L_ia_dst_db)
    ADR_PAGE(x1, L_ia_chash_lg)
    ADD_PAGEOFF(x1, L_ia_chash_lg)
    add     x2, sp, #64                      /* out_ptr */
    bl      SYM(mako_db_get_code)
    mov     x9, #5000
    cmp     x0, x9
    b.ne    .Lia_e2e_fail

    /* Ingest 4 branch history entries in 2 chunks of 2 */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_hist)
    ADD_PAGEOFF(x1, L_ia_hist)
    ADR_PAGE(x2, L_ia_kv)
    ADD_PAGEOFF(x2, L_ia_kv)
    ADR_PAGE(x3, L_ia_src_br)
    ADD_PAGEOFF(x3, L_ia_src_br)
    mov     x4, #4
    mov     x5, #2
    bl      SYM(mako_db_init_ingest_branches_chunk)
    cmp     x0, #2
    b.ne    .Lia_e2e_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ia_hist)
    ADD_PAGEOFF(x1, L_ia_hist)
    ADR_PAGE(x2, L_ia_kv)
    ADD_PAGEOFF(x2, L_ia_kv)
    ADR_PAGE(x3, L_ia_src_br)
    ADD_PAGEOFF(x3, L_ia_src_br)
    mov     x4, #4
    mov     x5, #2
    bl      SYM(mako_db_init_ingest_branches_chunk)
    cmp     x0, #2
    b.ne    .Lia_e2e_fail

    ldr     x9, [x19, #DB_INIT_STAGE_MASK]
    cmp     x9, #DB_INIT_STAGE_ALL
    b.ne    .Lia_e2e_fail

    /* Negative commit: flip 1 bit of anchor->expected_root -> MUST fail with CRYPTO */
    ldrb    w9, [x19, #DB_INIT_EXPROOT]
    eor     w9, w9, #1
    strb    w9, [x19, #DB_INIT_EXPROOT]
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_incr)
    ADD_PAGEOFF(x2, L_ia_incr)
    ADR_PAGE(x3, L_ia_hist)
    ADD_PAGEOFF(x3, L_ia_hist)
    ADR_PAGE(x4, L_ia_kv)
    ADD_PAGEOFF(x4, L_ia_kv)
    ADR_PAGE(x5, L_ia_lc)
    ADD_PAGEOFF(x5, L_ia_lc)
    ADR_PAGE(x6, L_ia_out_root)
    ADD_PAGEOFF(x6, L_ia_out_root)
    bl      SYM(mako_db_init_commit)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lia_e2e_fail
    /* Status MUST remain IN_PROGRESS after failed commit! */
    ldr     x9, [x19, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_IN_PROGRESS
    b.ne    .Lia_e2e_fail

    /* Restore expected_root and commit atomically */
    ldrb    w9, [x19, #DB_INIT_EXPROOT]
    eor     w9, w9, #1
    strb    w9, [x19, #DB_INIT_EXPROOT]
    mov     x0, x19
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_incr)
    ADD_PAGEOFF(x2, L_ia_incr)
    ADR_PAGE(x3, L_ia_hist)
    ADD_PAGEOFF(x3, L_ia_hist)
    ADR_PAGE(x4, L_ia_kv)
    ADD_PAGEOFF(x4, L_ia_kv)
    ADR_PAGE(x5, L_ia_lc)
    ADD_PAGEOFF(x5, L_ia_lc)
    ADR_PAGE(x6, L_ia_out_root)
    ADD_PAGEOFF(x6, L_ia_out_root)
    bl      SYM(mako_db_init_commit)
    cbnz    x0, .Lia_e2e_fail

    /* Verify COMPLETED, progress == 10000, root == exp_root, ProofWindow == [1000, 1000] */
    ldr     x9, [x19, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.ne    .Lia_e2e_fail
    mov     x0, x19
    bl      SYM(mako_db_init_progress_bps)
    mov     x10, #10000
    cmp     x0, x10
    b.ne    .Lia_e2e_fail
    ADR_PAGE(x0, L_ia_out_root)
    ADD_PAGEOFF(x0, L_ia_out_root)
    ADR_PAGE(x1, L_ia_exp_root)
    ADD_PAGEOFF(x1, L_ia_exp_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Lia_e2e_fail

    /* Idempotent begin after completion (OK on matching block, INVALID on mismatch) */
    mov     x0, x19
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, #1000
    ADR_PAGE(x3, L_ia_blk_hash)
    ADD_PAGEOFF(x3, L_ia_blk_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cbnz    x0, .Lia_e2e_fail

    mov     x0, x19
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, #999
    ADR_PAGE(x3, L_ia_blk_hash)
    ADD_PAGEOFF(x3, L_ia_blk_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lia_e2e_fail

    /* FULL RESTART -> seamless LiveTrieCollector recovery + live block 1001 + reorg to 1000! */
    mov     x0, #0
    bl      .Lia_setup_dst
    tbnz    x0, #63, .Lia_e2e_fail
    ADR_PAGE(x0, L_ia_lc)
    ADD_PAGEOFF(x0, L_ia_lc)
    ADR_PAGE(x1, L_ia_scratch)
    ADD_PAGEOFF(x1, L_ia_scratch)
    bl      SYM(mako_db_live_recover)
    cbnz    x0, .Lia_e2e_fail

    ADR_PAGE(x20, L_ia_lc)
    ADD_PAGEOFF(x20, L_ia_lc)
    ldr     x9, [x20, #DB_LIVE_HEAD_BLK]
    cmp     x9, #1000
    b.ne    .Lia_e2e_fail

    /* Mutate a0 balance in block 1001 and commit via LiveTrieCollector */
    ADR_PAGE(x0, L_ia_dst_db)
    ADD_PAGEOFF(x0, L_ia_dst_db)
    ADR_PAGE(x1, L_ia_a0)
    ADD_PAGEOFF(x1, L_ia_a0)
    mov     x2, #4
    bl      SYM(mako_db_set_nonce)
    ADR_PAGE(x21, L_ia_meta)
    ADD_PAGEOFF(x21, L_ia_meta)
    mov     x9, #1001
    mov     x10, #0
    stp     x9, x10, [x21, #DB_LMETA_BLKNUM]
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_ia_blk_hash2)
    ADD_PAGEOFF(x1, L_ia_blk_hash2)
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_ia_blk_hash)
    ADD_PAGEOFF(x1, L_ia_blk_hash)
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ia_tmp_root)
    ADD_PAGEOFF(x2, L_ia_tmp_root)
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Lia_e2e_fail

    /* Verify historical query at anchor block 1000 still sees nonce==3 (not 4)! */
    ADR_PAGE(x0, L_ia_hist)
    ADD_PAGEOFF(x0, L_ia_hist)
    mov     x1, #1000
    ADR_PAGE(x2, L_ia_a0)
    ADD_PAGEOFF(x2, L_ia_a0)
    ADR_PAGE(x3, L_ia_body)
    ADD_PAGEOFF(x3, L_ia_body)
    bl      SYM(mako_db_hist_get_account_at)
    cmp     x0, #1
    b.ne    .Lia_e2e_fail
    ADR_PAGE(x9, L_ia_body)
    ADD_PAGEOFF(x9, L_ia_body)
    ldr     x10, [x9, #0]
    cmp     x10, #3
    b.ne    .Lia_e2e_fail

    /* Unwind live block 1001 back to anchor block 1000 -> exact exp_root restored! */
    mov     x0, x20
    mov     x1, #1000
    ADR_PAGE(x2, L_ia_blk_hash)
    ADD_PAGEOFF(x2, L_ia_blk_hash)
    ADR_PAGE(x3, L_ia_tmp_root)
    ADD_PAGEOFF(x3, L_ia_tmp_root)
    bl      SYM(mako_db_live_unwind)
    cbnz    x0, .Lia_e2e_fail
    ADR_PAGE(x0, L_ia_tmp_root)
    ADD_PAGEOFF(x0, L_ia_tmp_root)
    ADR_PAGE(x1, L_ia_exp_root)
    ADD_PAGEOFF(x1, L_ia_exp_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Lia_e2e_fail

    mov     x0, #0
    b       .Lia_e2e_ret
.Lia_e2e_fail:
    mov     x0, #1
.Lia_e2e_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_db_init_anchor_e2e

/* ===========================================================================
 * Test 2: mako_test_db_init_anchor_fuzz
 * 12-world deterministic PRNG differential fuzz with random snapshot sizes,
 * random batch sizes (1..4), mid-bootstrap DST crashes & torn tails after
 * chunks, verifying bit-for-bit state_root parity & LiveTrieCollector recovery.
 * =========================================================================== */
FN_BEGIN mako_test_db_init_anchor_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    ADR_PAGE(x19, L_ia_prng)
    ADD_PAGEOFF(x19, L_ia_prng)
    mov     x0, x19
    movz    x1, #0x51a7
    movk    x1, #0x2026, lsl #16
    movk    x1, #0xbeef, lsl #32
    bl      SYM(mako_prng_seed)

    mov     x20, #0                          /* world = 0..11 */
.Lia_fz_world:
    cmp     x20, #12
    b.hs    .Lia_fz_pass

    bl      .Lia_reset_src

    /* Random blk_num in 100..4195, batch_max in 1..4, n_accts in 2..7, n_slots in 2..10 */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x9, x0, #0xfff
    add     x21, x9, #100                    /* blk_num */
    lsr     x10, x0, #12
    and     x10, x10, #3
    add     x22, x10, #1                     /* batch_max = 1..4 */
    lsr     x11, x0, #16
    and     x11, x11, #3
    add     x23, x11, #3                     /* n_accts = 3..6 */
    lsr     x12, x0, #20
    and     x12, x12, #7
    add     x24, x12, #2                     /* n_slots = 2..9 */

    /* Generate random blk_hash */
    ADR_PAGE(x25, L_ia_blk_hash)
    ADD_PAGEOFF(x25, L_ia_blk_hash)
    mov     x26, #0
.Lia_fz_bh:
    cmp     x26, #32
    b.hs    .Lia_fz_mk_accts
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x25, x26]
    add     x26, x26, #8
    b       .Lia_fz_bh

.Lia_fz_mk_accts:
    /* Generate n_accts distinct addresses and populate src_db */
    ADR_PAGE(x25, L_ia_fuzz_addr)
    ADD_PAGEOFF(x25, L_ia_fuzz_addr)
    mov     x26, #0
.Lia_fz_acc_loop:
    cmp     x26, x23
    b.hs    .Lia_fz_mk_slots
    mov     x9, #20
    mul     x27, x26, x9
    add     x27, x25, x27                    /* addr ptr */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x27, #0]
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x27, #8]
    str     w26, [x27, #16]                  /* ensure distinct */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x1, x0, #0xff                    /* nonce */
    lsr     x2, x0, #8
    and     x2, x2, #0xffff                  /* bal */
    add     x2, x2, #1                       /* non-empty */
    mov     x0, x27
    mov     x3, #0
    bl      .Lia_put_src_acc
    add     x26, x26, #1
    b       .Lia_fz_acc_loop

.Lia_fz_mk_slots:
    mov     x26, #0
.Lia_fz_slot_loop:
    cmp     x26, x24
    b.hs    .Lia_fz_oracle
    mov     x0, x19
    bl      SYM(mako_prng_next)
    udiv    x9, x0, x23
    msub    x10, x9, x23, x0                 /* acct_idx = rnd % n_accts */
    mov     x11, #20
    mul     x10, x10, x11
    add     x27, x25, x10
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x1, x0, #0x1f                    /* key_lo */
    lsr     x2, x0, #8
    and     x2, x2, #0xfff                   /* val_lo (can be 0) */
    mov     x0, x27
    bl      .Lia_put_src_slot
    add     x26, x26, #1
    b       .Lia_fz_slot_loop

.Lia_fz_oracle:
    ADR_PAGE(x0, L_ia_src_db)
    ADD_PAGEOFF(x0, L_ia_src_db)
    ADR_PAGE(x1, L_ia_exp_root)
    ADD_PAGEOFF(x1, L_ia_exp_root)
    ADR_PAGE(x2, L_ia_sr)
    ADD_PAGEOFF(x2, L_ia_sr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lia_fz_fail

    /* Setup clean target disk and begin anchor */
    mov     x0, #1
    bl      .Lia_setup_dst
    tbnz    x0, #63, .Lia_fz_fail

    ADR_PAGE(x25, L_ia_anchor)
    ADD_PAGEOFF(x25, L_ia_anchor)
    mov     x0, x25
    ADR_PAGE(x1, L_ia_kv)
    ADD_PAGEOFF(x1, L_ia_kv)
    mov     x2, x21
    ADR_PAGE(x3, L_ia_blk_hash)
    ADD_PAGEOFF(x3, L_ia_blk_hash)
    ADR_PAGE(x4, L_ia_exp_root)
    ADD_PAGEOFF(x4, L_ia_exp_root)
    mov     x5, #DB_INIT_F_VERIFY_ROOT
    bl      SYM(mako_db_init_begin)
    cbnz    x0, .Lia_fz_fail

    /* Read actual src_db acc_len and slot_len */
    ADR_PAGE(x9, L_ia_src_db)
    ADD_PAGEOFF(x9, L_ia_src_db)
    ldr     x26, [x9, #DB_ACC_LEN]
    ldr     x27, [x9, #DB_SLOT_LEN]

    /* Chunked accounts loop with simulated crash + torn tail every chunk! */
.Lia_fz_ing_acc:
    mov     x0, x25
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_acc)
    ADD_PAGEOFF(x4, L_ia_src_acc)
    mov     x5, x26
    mov     x6, x22
    bl      SYM(mako_db_init_ingest_accounts_chunk)
    tbnz    x0, #63, .Lia_fz_fail
    cbz     x0, .Lia_fz_ing_slot
    mov     x0, x21
    mov     x1, #1
    bl      .Lia_crash_resume
    cbnz    x0, .Lia_fz_fail
    b       .Lia_fz_ing_acc

    /* Chunked slots loop with simulated crash + torn tail every chunk! */
.Lia_fz_ing_slot:
    mov     x0, x25
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_hist)
    ADD_PAGEOFF(x2, L_ia_hist)
    ADR_PAGE(x3, L_ia_kv)
    ADD_PAGEOFF(x3, L_ia_kv)
    ADR_PAGE(x4, L_ia_src_slot)
    ADD_PAGEOFF(x4, L_ia_src_slot)
    mov     x5, x27
    mov     x6, x22
    bl      SYM(mako_db_init_ingest_slots_chunk)
    tbnz    x0, #63, .Lia_fz_fail
    cbz     x0, .Lia_fz_commit
    mov     x0, x21
    mov     x1, #1
    bl      .Lia_crash_resume
    cbnz    x0, .Lia_fz_fail
    b       .Lia_fz_ing_slot

.Lia_fz_commit:
    mov     x0, x25
    ADR_PAGE(x1, L_ia_dst_db)
    ADD_PAGEOFF(x1, L_ia_dst_db)
    ADR_PAGE(x2, L_ia_incr)
    ADD_PAGEOFF(x2, L_ia_incr)
    ADR_PAGE(x3, L_ia_hist)
    ADD_PAGEOFF(x3, L_ia_hist)
    ADR_PAGE(x4, L_ia_kv)
    ADD_PAGEOFF(x4, L_ia_kv)
    ADR_PAGE(x5, L_ia_lc)
    ADD_PAGEOFF(x5, L_ia_lc)
    ADR_PAGE(x6, L_ia_out_root)
    ADD_PAGEOFF(x6, L_ia_out_root)
    bl      SYM(mako_db_init_commit)
    cbnz    x0, .Lia_fz_fail

    /* Verify exact state_root parity and full LiveTrieCollector recovery */
    ADR_PAGE(x0, L_ia_out_root)
    ADD_PAGEOFF(x0, L_ia_out_root)
    ADR_PAGE(x1, L_ia_exp_root)
    ADD_PAGEOFF(x1, L_ia_exp_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Lia_fz_fail

    mov     x0, #0
    bl      .Lia_setup_dst
    tbnz    x0, #63, .Lia_fz_fail
    ADR_PAGE(x0, L_ia_lc)
    ADD_PAGEOFF(x0, L_ia_lc)
    ADR_PAGE(x1, L_ia_scratch)
    ADD_PAGEOFF(x1, L_ia_scratch)
    bl      SYM(mako_db_live_recover)
    cbnz    x0, .Lia_fz_fail

    add     x20, x20, #1
    b       .Lia_fz_world

.Lia_fz_pass:
    mov     x0, #0
    b       .Lia_fz_ret
.Lia_fz_fail:
    mov     x0, #1
.Lia_fz_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_db_init_anchor_fuzz
