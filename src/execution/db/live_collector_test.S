/* Native AArch64 E2E & deterministic fuzz tests for LiveTrieCollector
 * (src/execution/db/live_collector.S): canonical block streaming, parent continuity &
 * fail-closed state-root verification, deep L2 reorg unwind & fork replacement, DST WAL crash
 * recovery with torn tails & tamper rejection, retention-window pruning, and WAL compaction.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"

#define LC_ACCS       16
#define LC_SLOTS      64
#define LC_TS         8
#define LC_CODES      8
#define LC_CBUF       1024
#define LC_JRN        32
#define LC_ANODES     256
#define LC_STOR_CAP   16
#define LC_STOR_NPER  64
#define LC_SNODES     (LC_STOR_CAP * LC_STOR_NPER)
#define LC_HENTS      512
#define LC_IDX_CAP    512
#define LC_DISK_CAP   262144

SECTION_BSS
.p2align 4
/* Primary LiveTrieCollector + StateDB + IncrStateTrie + ProofHistory + KvStore */
L_lc_ctx1:      .space DB_LIVE_SIZE
L_lc_db1:       .space DB_STATE_SIZE
L_lc_acc1:      .space (LC_ACCS * DB_ACC_SIZE)
L_lc_slot1:     .space (LC_SLOTS * DB_SLOT_SIZE)
L_lc_ts1:       .space (LC_TS * DB_TS_SIZE)
L_lc_code1:     .space (LC_CODES * DB_CODE_SIZE)
L_lc_cbuf1:     .space LC_CBUF
L_lc_jrn1:      .space (LC_JRN * DB_JRN_SIZE)

L_lc_incr1:     .space DB_INCR_SIZE
L_lc_ampt1:     .space MPT_SIZE
L_lc_anodes1:   .space (LC_ANODES * MPT_NODE_SIZE)
L_lc_sscr1:     .space MPT_SIZE
L_lc_stors1:    .space (LC_STOR_CAP * DB_INCR_S_SIZE)
L_lc_snodes1:   .space (LC_SNODES * MPT_NODE_SIZE)

L_lc_hist1:     .space HIST_STORE_SIZE
L_lc_hent1:     .space (LC_HENTS * HIST_ENT_SIZE)

L_lc_kv1:       .space KV_STORE_SIZE
L_lc_idx1:      .space (LC_IDX_CAP * KV_IDX_SIZE)
L_lc_vt1:       .space IO_VT_SIZE
L_lc_dctx1:     .space 32
L_lc_disk1:     .space LC_DISK_CAP

/* Secondary instances for crash-recovery & WAL compaction verification */
L_lc_ctx2:      .space DB_LIVE_SIZE
L_lc_db2:       .space DB_STATE_SIZE
L_lc_acc2:      .space (LC_ACCS * DB_ACC_SIZE)
L_lc_slot2:     .space (LC_SLOTS * DB_SLOT_SIZE)
L_lc_ts2:       .space (LC_TS * DB_TS_SIZE)
L_lc_code2:     .space (LC_CODES * DB_CODE_SIZE)
L_lc_cbuf2:     .space LC_CBUF
L_lc_jrn2:      .space (LC_JRN * DB_JRN_SIZE)

L_lc_incr2:     .space DB_INCR_SIZE
L_lc_ampt2:     .space MPT_SIZE
L_lc_anodes2:   .space (LC_ANODES * MPT_NODE_SIZE)
L_lc_sscr2:     .space MPT_SIZE
L_lc_stors2:    .space (LC_STOR_CAP * DB_INCR_S_SIZE)
L_lc_snodes2:   .space (LC_SNODES * MPT_NODE_SIZE)

L_lc_hist2:     .space HIST_STORE_SIZE
L_lc_hent2:     .space (LC_HENTS * HIST_ENT_SIZE)

L_lc_kv2:       .space KV_STORE_SIZE
L_lc_idx2:      .space (LC_IDX_CAP * KV_IDX_SIZE)
L_lc_vt2:       .space IO_VT_SIZE
L_lc_dctx2:     .space 32
L_lc_disk2:     .space LC_DISK_CAP

/* Full state_root oracle scratch */
L_lc_sr:        .space DB_SR_SIZE
L_lc_orampt:    .space MPT_SIZE
L_lc_oranodes:  .space (LC_ANODES * MPT_NODE_SIZE)
L_lc_orsmpt:    .space MPT_SIZE
L_lc_orsnodes:  .space (LC_ANODES * MPT_NODE_SIZE)

/* Scratch buffers, saved roots/hashes (32 blocks), meta, PRNG */
L_lc_scratch:   .space KV_MAX_VAL
L_lc_scratch2:  .space KV_MAX_VAL
L_lc_meta:      .space DB_LMETA_SIZE
L_lc_roots:     .space (32 * 32)
L_lc_hashes:    .space (32 * 32)
L_lc_tmp_root:  .space 32
L_lc_ora_root:  .space 32
L_lc_body:      .space 128
L_lc_val:       .space 32
L_lc_slotk:     .space 32
L_lc_prng:      .space 32

SECTION_RODATA
L_lc_addr0:
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0
    .byte 0xb0,0xc0,0xd0,0xe0,0xf0,0x01,0x02,0x03,0x04,0x05
L_lc_addr1:
    .byte 0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb
    .byte 0xcc,0xdd,0xee,0xff,0x11,0x12,0x13,0x14,0x15,0x16
L_lc_addr2:
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x01,0x02
    .byte 0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
L_lc_addr3:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33
    .byte 0x44,0x55,0x66,0x77,0x88,0x99,0xfe,0xdc,0xba,0x98
L_lc_code_sample:
    .byte 0x60,0x2a,0x60,0x00,0x55,0x00
L_lc_torn:
    .byte 0x31,0x56,0x4b,0x4d,0x01,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xaa,0xbb

.text

/* Simulated DST disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Llc_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Llc_dr_eof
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
.Llc_dr_eof:
    mov     x0, #0
    ret

/* Simulated DST disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Llc_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hi    .Llc_dw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Llc_dw_err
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
.Llc_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* Simulated DST disk_sync(ctx) -> 0 */
FN_LOCAL .Llc_disk_sync
    mov     x0, #0
    ret

/* Helper: init primary DST disk + kv1 + db1 + incr1 + hist1 + lc1 (retention=x0, cthr=x1) */
FN_LOCAL .Llc_setup1
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* retention */
    mov     x20, x1                          /* compact_thr */

    /* Disk 1 */
    ADR_PAGE(x0, L_lc_dctx1)
    ADD_PAGEOFF(x0, L_lc_dctx1)
    ADR_PAGE(x1, L_lc_disk1)
    ADD_PAGEOFF(x1, L_lc_disk1)
    mov     x2, #LC_DISK_CAP
    stp     x1, x2, [x0, #0]
    stp     xzr, xzr, [x0, #16]

    ADR_PAGE(x3, L_lc_vt1)
    ADD_PAGEOFF(x3, L_lc_vt1)
    str     x0, [x3, #IO_VT_CTX]
    adr     x4, .Llc_disk_read
    str     x4, [x3, #IO_VT_DISK_READ]
    adr     x4, .Llc_disk_write
    str     x4, [x3, #IO_VT_DISK_WRITE]

    ADR_PAGE(x0, L_lc_kv1)
    ADD_PAGEOFF(x0, L_lc_kv1)
    mov     x1, x3
    ADR_PAGE(x2, L_lc_idx1)
    ADD_PAGEOFF(x2, L_lc_idx1)
    mov     x3, #LC_IDX_CAP
    bl      SYM(mako_kv_init)

    /* DB 1 */
    ADR_PAGE(x0, L_lc_db1)
    ADD_PAGEOFF(x0, L_lc_db1)
    bl      SYM(mako_db_init)
    ADR_PAGE(x0, L_lc_db1)
    ADD_PAGEOFF(x0, L_lc_db1)
    ADR_PAGE(x1, L_lc_acc1)
    ADD_PAGEOFF(x1, L_lc_acc1)
    mov     x2, #LC_ACCS
    ADR_PAGE(x3, L_lc_slot1)
    ADD_PAGEOFF(x3, L_lc_slot1)
    mov     x4, #LC_SLOTS
    ADR_PAGE(x5, L_lc_ts1)
    ADD_PAGEOFF(x5, L_lc_ts1)
    mov     x6, #LC_TS
    bl      SYM(mako_db_bind_tables)
    ADR_PAGE(x0, L_lc_db1)
    ADD_PAGEOFF(x0, L_lc_db1)
    ADR_PAGE(x1, L_lc_code1)
    ADD_PAGEOFF(x1, L_lc_code1)
    mov     x2, #LC_CODES
    ADR_PAGE(x3, L_lc_cbuf1)
    ADD_PAGEOFF(x3, L_lc_cbuf1)
    mov     x4, #LC_CBUF
    ADR_PAGE(x5, L_lc_jrn1)
    ADD_PAGEOFF(x5, L_lc_jrn1)
    mov     x6, #LC_JRN
    bl      SYM(mako_db_bind_code_journal)

    /* Incr 1 */
    ADR_PAGE(x0, L_lc_ampt1)
    ADD_PAGEOFF(x0, L_lc_ampt1)
    ADR_PAGE(x0, L_lc_incr1)
    ADD_PAGEOFF(x0, L_lc_incr1)
    ADR_PAGE(x1, L_lc_ampt1)
    ADD_PAGEOFF(x1, L_lc_ampt1)
    ADR_PAGE(x2, L_lc_anodes1)
    ADD_PAGEOFF(x2, L_lc_anodes1)
    mov     x3, #LC_ANODES
    ADR_PAGE(x4, L_lc_sscr1)
    ADD_PAGEOFF(x4, L_lc_sscr1)
    bl      SYM(mako_db_incr_init)
    ADR_PAGE(x0, L_lc_incr1)
    ADD_PAGEOFF(x0, L_lc_incr1)
    ADR_PAGE(x1, L_lc_stors1)
    ADD_PAGEOFF(x1, L_lc_stors1)
    mov     x2, #LC_STOR_CAP
    ADR_PAGE(x3, L_lc_snodes1)
    ADD_PAGEOFF(x3, L_lc_snodes1)
    mov     x4, #LC_STOR_NPER
    bl      SYM(mako_db_incr_bind_stor)

    /* Hist 1 */
    ADR_PAGE(x0, L_lc_hist1)
    ADD_PAGEOFF(x0, L_lc_hist1)
    ADR_PAGE(x1, L_lc_hent1)
    ADD_PAGEOFF(x1, L_lc_hent1)
    mov     x2, #LC_HENTS
    bl      SYM(mako_hist_init)

    /* LiveCollector 1 */
    ADR_PAGE(x0, L_lc_ctx1)
    ADD_PAGEOFF(x0, L_lc_ctx1)
    ADR_PAGE(x1, L_lc_db1)
    ADD_PAGEOFF(x1, L_lc_db1)
    ADR_PAGE(x2, L_lc_incr1)
    ADD_PAGEOFF(x2, L_lc_incr1)
    ADR_PAGE(x3, L_lc_hist1)
    ADD_PAGEOFF(x3, L_lc_hist1)
    ADR_PAGE(x4, L_lc_kv1)
    ADD_PAGEOFF(x4, L_lc_kv1)
    mov     x5, x19
    mov     x6, x20
    bl      SYM(mako_db_live_init)

    /* Oracle scratch */
    ADR_PAGE(x0, L_lc_sr)
    ADD_PAGEOFF(x0, L_lc_sr)
    ADR_PAGE(x1, L_lc_orampt)
    ADD_PAGEOFF(x1, L_lc_orampt)
    str     x1, [x0, #DB_SR_ACCT_MPT]
    ADR_PAGE(x1, L_lc_oranodes)
    ADD_PAGEOFF(x1, L_lc_oranodes)
    str     x1, [x0, #DB_SR_ACCT_NODES]
    mov     x1, #LC_ANODES
    str     x1, [x0, #DB_SR_ACCT_MAX]
    ADR_PAGE(x1, L_lc_orsmpt)
    ADD_PAGEOFF(x1, L_lc_orsmpt)
    str     x1, [x0, #DB_SR_STOR_MPT]
    ADR_PAGE(x1, L_lc_orsnodes)
    ADD_PAGEOFF(x1, L_lc_orsnodes)
    str     x1, [x0, #DB_SR_STOR_NODES]
    mov     x1, #LC_ANODES
    str     x1, [x0, #DB_SR_STOR_MAX]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: init secondary db2+incr2+hist2+lc2 bound to kv_ptr=x0 (empty disk2 if x0==0) */
FN_LOCAL .Llc_setup2
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                          /* kv_ptr (or 0 to init fresh kv2 on disk2) */
    cbnz    x19, .Llcs2_db

    ADR_PAGE(x0, L_lc_dctx2)
    ADD_PAGEOFF(x0, L_lc_dctx2)
    ADR_PAGE(x1, L_lc_disk2)
    ADD_PAGEOFF(x1, L_lc_disk2)
    mov     x2, #LC_DISK_CAP
    stp     x1, x2, [x0, #0]
    stp     xzr, xzr, [x0, #16]

    ADR_PAGE(x3, L_lc_vt2)
    ADD_PAGEOFF(x3, L_lc_vt2)
    str     x0, [x3, #IO_VT_CTX]
    adr     x4, .Llc_disk_read
    str     x4, [x3, #IO_VT_DISK_READ]
    adr     x4, .Llc_disk_write
    str     x4, [x3, #IO_VT_DISK_WRITE]

    ADR_PAGE(x19, L_lc_kv2)
    ADD_PAGEOFF(x19, L_lc_kv2)
    mov     x0, x19
    mov     x1, x3
    ADR_PAGE(x2, L_lc_idx2)
    ADD_PAGEOFF(x2, L_lc_idx2)
    mov     x3, #LC_IDX_CAP
    bl      SYM(mako_kv_init)

.Llcs2_db:
    ADR_PAGE(x0, L_lc_db2)
    ADD_PAGEOFF(x0, L_lc_db2)
    bl      SYM(mako_db_init)
    ADR_PAGE(x0, L_lc_db2)
    ADD_PAGEOFF(x0, L_lc_db2)
    ADR_PAGE(x1, L_lc_acc2)
    ADD_PAGEOFF(x1, L_lc_acc2)
    mov     x2, #LC_ACCS
    ADR_PAGE(x3, L_lc_slot2)
    ADD_PAGEOFF(x3, L_lc_slot2)
    mov     x4, #LC_SLOTS
    ADR_PAGE(x5, L_lc_ts2)
    ADD_PAGEOFF(x5, L_lc_ts2)
    mov     x6, #LC_TS
    bl      SYM(mako_db_bind_tables)
    ADR_PAGE(x0, L_lc_db2)
    ADD_PAGEOFF(x0, L_lc_db2)
    ADR_PAGE(x1, L_lc_code2)
    ADD_PAGEOFF(x1, L_lc_code2)
    mov     x2, #LC_CODES
    ADR_PAGE(x3, L_lc_cbuf2)
    ADD_PAGEOFF(x3, L_lc_cbuf2)
    mov     x4, #LC_CBUF
    ADR_PAGE(x5, L_lc_jrn2)
    ADD_PAGEOFF(x5, L_lc_jrn2)
    mov     x6, #LC_JRN
    bl      SYM(mako_db_bind_code_journal)

    ADR_PAGE(x0, L_lc_incr2)
    ADD_PAGEOFF(x0, L_lc_incr2)
    ADR_PAGE(x1, L_lc_ampt2)
    ADD_PAGEOFF(x1, L_lc_ampt2)
    ADR_PAGE(x2, L_lc_anodes2)
    ADD_PAGEOFF(x2, L_lc_anodes2)
    mov     x3, #LC_ANODES
    ADR_PAGE(x4, L_lc_sscr2)
    ADD_PAGEOFF(x4, L_lc_sscr2)
    bl      SYM(mako_db_incr_init)
    ADR_PAGE(x0, L_lc_incr2)
    ADD_PAGEOFF(x0, L_lc_incr2)
    ADR_PAGE(x1, L_lc_stors2)
    ADD_PAGEOFF(x1, L_lc_stors2)
    mov     x2, #LC_STOR_CAP
    ADR_PAGE(x3, L_lc_snodes2)
    ADD_PAGEOFF(x3, L_lc_snodes2)
    mov     x4, #LC_STOR_NPER
    bl      SYM(mako_db_incr_bind_stor)

    ADR_PAGE(x0, L_lc_hist2)
    ADD_PAGEOFF(x0, L_lc_hist2)
    ADR_PAGE(x1, L_lc_hent2)
    ADD_PAGEOFF(x1, L_lc_hent2)
    mov     x2, #LC_HENTS
    bl      SYM(mako_hist_init)

    ADR_PAGE(x0, L_lc_ctx2)
    ADD_PAGEOFF(x0, L_lc_ctx2)
    ADR_PAGE(x1, L_lc_db2)
    ADD_PAGEOFF(x1, L_lc_db2)
    ADR_PAGE(x2, L_lc_incr2)
    ADD_PAGEOFF(x2, L_lc_incr2)
    ADR_PAGE(x3, L_lc_hist2)
    ADD_PAGEOFF(x3, L_lc_hist2)
    mov     x4, x19
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_db_live_init)

    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: deterministic 32B block hash from (blk_num=x0, fork_tag=x1) -> dst=x2 */
FN_LOCAL .Llc_make_hash
    stp     x0, x1, [x2, #0]
    eor     x3, x0, x1, lsl #17
    add     x4, x0, #0x5a5
    stp     x3, x4, [x2, #16]
    ret

/* Helper: make U256 LE word = x0 at dst=x1 */
FN_LOCAL .Llc_make_u256
    stp     x0, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    ret

/* Helper: compute full oracle root of db=x0 into L_lc_ora_root */
FN_LOCAL .Llc_oracle_root
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x1, L_lc_ora_root)
    ADD_PAGEOFF(x1, L_lc_ora_root)
    ADR_PAGE(x2, L_lc_sr)
    ADD_PAGEOFF(x2, L_lc_sr)
    bl      SYM(mako_db_compute_state_root)
    ldp     x29, x30, [sp], #16
    ret

/* ---------------------------------------------------------------------------
 * Test 1: End-to-end LiveTrieCollector vectors
 * (init guards, genesis, canonical stream, parent/root fail-closed checks,
 *  deep L2 reorg unwind + fork replacement, DST WAL crash recovery + tamper
 *  rejection, retention-window pruning, and verified WAL compaction).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_test_db_live_collector_e2e
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* --- A. Negative init & pre-bootstrap guards --- */
    ADR_PAGE(x0, L_lc_ctx1)
    ADD_PAGEOFF(x0, L_lc_ctx1)
    mov     x1, #0
    ADR_PAGE(x2, L_lc_incr1)
    ADD_PAGEOFF(x2, L_lc_incr1)
    ADR_PAGE(x3, L_lc_hist1)
    ADD_PAGEOFF(x3, L_lc_hist1)
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_db_live_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Llce_fail1

    /* Setup with retention=0, compact_thr=256 */
    mov     x0, #0
    mov     x1, #256
    bl      .Llc_setup1

    /* Validate before genesis must fail */
    ADR_PAGE(x0, L_lc_ctx1)
    ADD_PAGEOFF(x0, L_lc_ctx1)
    ADR_PAGE(x1, L_lc_meta)
    ADD_PAGEOFF(x1, L_lc_meta)
    bl      SYM(mako_db_live_validate_next)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Llce_fail2

    /* --- B. Populate genesis block 10 and bootstrap --- */
    ADR_PAGE(x19, L_lc_db1)
    ADD_PAGEOFF(x19, L_lc_db1)
    ADR_PAGE(x20, L_lc_ctx1)
    ADD_PAGEOFF(x20, L_lc_ctx1)

    /* Account 0: nonce=1, bal=1000, code=sample, slot[1]=0x1111 */
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    mov     x2, #1
    bl      SYM(mako_db_set_nonce)
    mov     x0, #1000
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    ADR_PAGE(x2, L_lc_val)
    ADD_PAGEOFF(x2, L_lc_val)
    bl      SYM(mako_db_set_balance)
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    ADR_PAGE(x2, L_lc_code_sample)
    ADD_PAGEOFF(x2, L_lc_code_sample)
    mov     x3, #6
    bl      SYM(mako_db_set_account_code)
    mov     x0, #1
    ADR_PAGE(x1, L_lc_slotk)
    ADD_PAGEOFF(x1, L_lc_slotk)
    bl      .Llc_make_u256
    mov     x0, #0x1111
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    ADR_PAGE(x2, L_lc_slotk)
    ADD_PAGEOFF(x2, L_lc_slotk)
    ADR_PAGE(x3, L_lc_val)
    ADD_PAGEOFF(x3, L_lc_val)
    bl      SYM(mako_db_sstore)

    /* Account 1: nonce=5, bal=2500 */
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr1)
    ADD_PAGEOFF(x1, L_lc_addr1)
    mov     x2, #5
    bl      SYM(mako_db_set_nonce)
    mov     x0, #2500
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr1)
    ADD_PAGEOFF(x1, L_lc_addr1)
    ADR_PAGE(x2, L_lc_val)
    ADD_PAGEOFF(x2, L_lc_val)
    bl      SYM(mako_db_set_balance)

    /* Save hash[0] (block 10) and bootstrap */
    mov     x0, #10
    mov     x1, #1
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    bl      .Llc_make_hash

    mov     x0, x20
    mov     x1, #10
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    ADR_PAGE(x3, L_lc_roots)
    ADD_PAGEOFF(x3, L_lc_roots)
    bl      SYM(mako_db_live_bootstrap_genesis)
    cbnz    x0, .Llce_fail3

    /* Second bootstrap must fail */
    mov     x0, x20
    mov     x1, #10
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    ADR_PAGE(x3, L_lc_tmp_root)
    ADD_PAGEOFF(x3, L_lc_tmp_root)
    bl      SYM(mako_db_live_bootstrap_genesis)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Llce_fail4

    /* Check oracle root parity at genesis 10 */
    mov     x0, x19
    bl      .Llc_oracle_root
    ADR_PAGE(x0, L_lc_roots)
    ADD_PAGEOFF(x0, L_lc_roots)
    ADR_PAGE(x1, L_lc_ora_root)
    ADD_PAGEOFF(x1, L_lc_ora_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llce_fail5

    /* --- C. Block 11: verify negative guards (gap, parent mismatch, bad expected root) --- */
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    mov     x2, #2
    bl      SYM(mako_db_set_nonce)
    mov     x0, #0x2222
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    ADR_PAGE(x2, L_lc_slotk)
    ADD_PAGEOFF(x2, L_lc_slotk)
    ADR_PAGE(x3, L_lc_val)
    ADD_PAGEOFF(x3, L_lc_val)
    bl      SYM(mako_db_sstore)

    /* Prepare meta with gap block_number=12 -> MAKO_ERR_BOUNDS */
    ADR_PAGE(x21, L_lc_meta)
    ADD_PAGEOFF(x21, L_lc_meta)
    mov     x9, #12
    str     x9, [x21, #DB_LMETA_BLKNUM]
    str     xzr, [x21, #DB_LMETA_FLAGS]
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_tmp_root)
    ADD_PAGEOFF(x2, L_lc_tmp_root)
    bl      SYM(mako_db_live_commit_block)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Llce_fail6

    /* Fix blknum=11, wrong parent hash -> MAKO_ERR_INVALID */
    mov     x9, #11
    str     x9, [x21, #DB_LMETA_BLKNUM]
    mov     x0, #99
    mov     x1, #99
    add     x2, x21, #DB_LMETA_PARENT
    bl      .Llc_make_hash
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_tmp_root)
    ADD_PAGEOFF(x2, L_lc_tmp_root)
    bl      SYM(mako_db_live_commit_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Llce_fail7

    /* Fix parent=hash[0], hash=hash[1], VERIFY_ROOT with wrong expected_root -> CRYPTO */
    mov     x0, #11
    mov     x1, #1
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, #32
    bl      .Llc_make_hash
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #32
    bl      SYM(mako_db_copy32)
    mov     x9, #DB_LIVE_F_VERIFY_ROOT
    str     x9, [x21, #DB_LMETA_FLAGS]
    mov     x0, #0xbad
    add     x1, x21, #DB_LMETA_ROOT
    bl      .Llc_make_u256
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_tmp_root)
    ADD_PAGEOFF(x2, L_lc_tmp_root)
    bl      SYM(mako_db_live_commit_block)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Llce_fail8
    /* Head must still be 10 after fail-closed root mismatch */
    ldr     x9, [x20, #DB_LIVE_HEAD_BLK]
    cmp     x9, #10
    b.ne    .Llce_fail8

    /* Now supply exact expected_root from oracle and commit block 11! */
    mov     x0, x19
    bl      .Llc_oracle_root
    add     x0, x21, #DB_LMETA_ROOT
    ADR_PAGE(x1, L_lc_ora_root)
    ADD_PAGEOFF(x1, L_lc_ora_root)
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)
    add     x2, x2, #32                      /* roots[1] = block 11 */
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Llce_fail9

    /* --- D. Block 12: create addr2 (bal=777, slot[2]=0x3333) --- */
    mov     x0, #777
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr2)
    ADD_PAGEOFF(x1, L_lc_addr2)
    ADR_PAGE(x2, L_lc_val)
    ADD_PAGEOFF(x2, L_lc_val)
    bl      SYM(mako_db_set_balance)
    mov     x0, #2
    ADR_PAGE(x1, L_lc_slotk)
    ADD_PAGEOFF(x1, L_lc_slotk)
    bl      .Llc_make_u256
    mov     x0, #0x3333
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr2)
    ADD_PAGEOFF(x1, L_lc_addr2)
    ADR_PAGE(x2, L_lc_slotk)
    ADD_PAGEOFF(x2, L_lc_slotk)
    ADR_PAGE(x3, L_lc_val)
    ADD_PAGEOFF(x3, L_lc_val)
    bl      SYM(mako_db_sstore)

    mov     x0, #12
    mov     x1, #1
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, #64                      /* hashes[2] = block 12 */
    bl      .Llc_make_hash
    mov     x9, #12
    str     x9, [x21, #DB_LMETA_BLKNUM]
    str     xzr, [x21, #DB_LMETA_FLAGS]
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #32
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #64
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)
    add     x2, x2, #64                      /* roots[2] = block 12 */
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Llce_fail10

    /* --- E. Block 13: destroy addr1 (SELFDESTRUCT) & create addr3 (bal=9999) --- */
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr1)
    ADD_PAGEOFF(x1, L_lc_addr1)
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Llce_fail11
    ldr     x9, [x19, #DB_ACC_PTR]
    add     x10, x9, x0, lsl #DB_ACC_SHIFT
    ldrb    w11, [x10, #DB_ACC_FLAGS]
    mov     w12, #(DB_ACC_F_DESTROYED | DB_ACC_F_TOUCHED)
    orr     w11, w11, w12
    strb    w11, [x10, #DB_ACC_FLAGS]

    mov     x0, #9999
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr3)
    ADD_PAGEOFF(x1, L_lc_addr3)
    ADR_PAGE(x2, L_lc_val)
    ADD_PAGEOFF(x2, L_lc_val)
    bl      SYM(mako_db_set_balance)

    mov     x0, #13
    mov     x1, #1
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, #96                      /* hashes[3] = block 13 */
    bl      .Llc_make_hash
    mov     x9, #13
    str     x9, [x21, #DB_LMETA_BLKNUM]
    str     xzr, [x21, #DB_LMETA_FLAGS]
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #64
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #96
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)
    add     x2, x2, #96                      /* roots[3] = block 13 */
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Llce_fail11

    /* Verify oracle matches block 13 root (addr1 gone, addr3 present) */
    mov     x0, x19
    bl      .Llc_oracle_root
    ADR_PAGE(x0, L_lc_roots)
    ADD_PAGEOFF(x0, L_lc_roots)
    add     x0, x0, #96
    ADR_PAGE(x1, L_lc_ora_root)
    ADD_PAGEOFF(x1, L_lc_ora_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llce_fail11

    /* --- F. Deep L2 Reorg Unwind 13 -> 11 (resurrects addr1, removes addr2 & addr3!) --- */
    /* Out-of-window unwind bounds checks */
    mov     x0, x20
    mov     x1, #14
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    ADR_PAGE(x3, L_lc_tmp_root)
    ADD_PAGEOFF(x3, L_lc_tmp_root)
    bl      SYM(mako_db_live_unwind)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Llce_fail12

    mov     x0, x20
    mov     x1, #9
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    ADR_PAGE(x3, L_lc_tmp_root)
    ADD_PAGEOFF(x3, L_lc_tmp_root)
    bl      SYM(mako_db_live_unwind)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Llce_fail12

    /* Actual unwind to block 11! */
    mov     x0, x20
    mov     x1, #11
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, #32
    ADR_PAGE(x3, L_lc_tmp_root)
    ADD_PAGEOFF(x3, L_lc_tmp_root)
    bl      SYM(mako_db_live_unwind)
    cbnz    x0, .Llce_fail13

    /* Unwound state_root MUST equal saved roots[1] (block 11) bit-for-bit! */
    ADR_PAGE(x0, L_lc_tmp_root)
    ADD_PAGEOFF(x0, L_lc_tmp_root)
    ADR_PAGE(x1, L_lc_roots)
    ADD_PAGEOFF(x1, L_lc_roots)
    add     x1, x1, #32
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llce_fail13

    /* Commit replacement fork block 12' (addr1 nonce=77) */
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr1)
    ADD_PAGEOFF(x1, L_lc_addr1)
    mov     x2, #77
    bl      SYM(mako_db_set_nonce)
    mov     x0, #12
    mov     x1, #2                           /* fork tag = 2 */
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, #128                     /* hashes[4] = block 12' */
    bl      .Llc_make_hash
    mov     x9, #12
    str     x9, [x21, #DB_LMETA_BLKNUM]
    str     xzr, [x21, #DB_LMETA_FLAGS]
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #32
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #128
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)
    add     x2, x2, #128                     /* roots[4] = block 12' */
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Llce_fail14

    /* New fork root[12'] must differ from orphaned root[12] and match oracle */
    ADR_PAGE(x0, L_lc_roots)
    ADD_PAGEOFF(x0, L_lc_roots)
    add     x0, x0, #128
    ADR_PAGE(x1, L_lc_roots)
    ADD_PAGEOFF(x1, L_lc_roots)
    add     x1, x1, #64
    bl      SYM(mako_db_live_eq32)
    cbnz    x0, .Llce_fail14
    mov     x0, x19
    bl      .Llc_oracle_root
    ADR_PAGE(x0, L_lc_roots)
    ADD_PAGEOFF(x0, L_lc_roots)
    add     x0, x0, #128
    ADR_PAGE(x1, L_lc_ora_root)
    ADD_PAGEOFF(x1, L_lc_ora_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llce_fail14

    /* --- G. Crash Recovery over torn WAL + Tamper Detection --- */
    /* Append torn bytes to disk1 */
    ADR_PAGE(x0, L_lc_dctx1)
    ADD_PAGEOFF(x0, L_lc_dctx1)
    ldr     x1, [x0, #16]                    /* cur_size */
    ADR_PAGE(x2, L_lc_torn)
    ADD_PAGEOFF(x2, L_lc_torn)
    mov     x3, #14
    bl      .Llc_disk_write

    /* Reopen fresh kv2 on SAME disk1 vt1 and recover lc2 */
    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    ADR_PAGE(x1, L_lc_vt1)
    ADD_PAGEOFF(x1, L_lc_vt1)
    ADR_PAGE(x2, L_lc_idx2)
    ADD_PAGEOFF(x2, L_lc_idx2)
    mov     x3, #LC_IDX_CAP
    bl      SYM(mako_kv_init)
    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    ADR_PAGE(x1, L_lc_dctx1)
    ADD_PAGEOFF(x1, L_lc_dctx1)
    ldr     x1, [x1, #16]
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Llce_fail15

    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    bl      .Llc_setup2

    ADR_PAGE(x0, L_lc_ctx2)
    ADD_PAGEOFF(x0, L_lc_ctx2)
    ADR_PAGE(x1, L_lc_scratch)
    ADD_PAGEOFF(x1, L_lc_scratch)
    bl      SYM(mako_db_live_recover)
    cbnz    x0, .Llce_fail15

    /* Recovered head_block == 12, head_root == roots[4] (12') */
    ADR_PAGE(x22, L_lc_ctx2)
    ADD_PAGEOFF(x22, L_lc_ctx2)
    ldr     x9, [x22, #DB_LIVE_HEAD_BLK]
    cmp     x9, #12
    b.ne    .Llce_fail15
    add     x0, x22, #DB_LIVE_HEAD_ROOT
    ADR_PAGE(x1, L_lc_roots)
    ADD_PAGEOFF(x1, L_lc_roots)
    add     x1, x1, #128
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llce_fail15

    /* --- H. Retention-window auto-prune & WAL compaction --- */
    /* Enable retention=1 on lc1 and commit block 13' -> prunes < 12! */
    mov     x9, #1
    str     x9, [x20, #DB_LIVE_RETENTION]
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    mov     x2, #9
    bl      SYM(mako_db_set_nonce)
    mov     x0, #13
    mov     x1, #2
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, #160                     /* hashes[5] = block 13' */
    bl      .Llc_make_hash
    mov     x9, #13
    str     x9, [x21, #DB_LMETA_BLKNUM]
    str     xzr, [x21, #DB_LMETA_FLAGS]
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #128
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, #160
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)
    add     x2, x2, #160                     /* roots[5] = block 13' */
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Llce_fail16

    /* ProofHistory earliest should now be 12 (min_block = 13 - 1) */
    ADR_PAGE(x23, L_lc_hist1)
    ADD_PAGEOFF(x23, L_lc_hist1)
    ldr     x9, [x23, #HIST_EARLIEST]
    cmp     x9, #12
    b.ne    .Llce_fail16

    /* Dead bytes > 256 -> needs_compact == 1 */
    mov     x0, x20
    bl      SYM(mako_db_live_needs_compact)
    cmp     x0, #1
    b.ne    .Llce_fail17

    /* Prepare fresh kv2 on disk2 and compact lc1->kv into kv2 */
    mov     x0, #0
    bl      .Llc_setup2
    mov     x0, x20
    ADR_PAGE(x1, L_lc_kv2)
    ADD_PAGEOFF(x1, L_lc_kv2)
    ADR_PAGE(x2, L_lc_scratch)
    ADD_PAGEOFF(x2, L_lc_scratch)
    ADR_PAGE(x3, L_lc_scratch2)
    ADD_PAGEOFF(x3, L_lc_scratch2)
    mov     x4, #KV_MAX_VAL
    bl      SYM(mako_db_live_compact)
    tbnz    x0, #63, .Llce_fail17
    cbz     x0, .Llce_fail17

    /* After compaction, dead bytes == 0 -> needs_compact == 0 */
    mov     x0, x20
    bl      SYM(mako_db_live_needs_compact)
    cbnz    x0, .Llce_fail17

    /* Full crash-recover lc2 from the COMPACTED WAL kv2! */
    ADR_PAGE(x0, L_lc_ctx2)
    ADD_PAGEOFF(x0, L_lc_ctx2)
    ADR_PAGE(x1, L_lc_scratch)
    ADD_PAGEOFF(x1, L_lc_scratch)
    bl      SYM(mako_db_live_recover)
    cbnz    x0, .Llce_fail18
    add     x0, x22, #DB_LIVE_HEAD_ROOT
    ADR_PAGE(x1, L_lc_roots)
    ADD_PAGEOFF(x1, L_lc_roots)
    add     x1, x1, #160
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llce_fail18

    /* Tamper "META" in kv2 -> recover MUST fail closed with MAKO_ERR_CRYPTO */
    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    mov     x1, #13
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)              /* wrong root (block 10 instead of 13') */
    bl      SYM(mako_db_persist_save_meta)
    cbnz    x0, .Llce_fail19
    ADR_PAGE(x0, L_lc_ctx2)
    ADD_PAGEOFF(x0, L_lc_ctx2)
    ADR_PAGE(x1, L_lc_scratch)
    ADD_PAGEOFF(x1, L_lc_scratch)
    bl      SYM(mako_db_live_recover)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Llce_fail19

    mov     x0, #0
    b       .Llce_ret
.Llce_fail1:  mov x0, #1;  b .Llce_ret
.Llce_fail2:  mov x0, #2;  b .Llce_ret
.Llce_fail3:  mov x0, #3;  b .Llce_ret
.Llce_fail4:  mov x0, #4;  b .Llce_ret
.Llce_fail5:  mov x0, #5;  b .Llce_ret
.Llce_fail6:  mov x0, #6;  b .Llce_ret
.Llce_fail7:  mov x0, #7;  b .Llce_ret
.Llce_fail8:  mov x0, #8;  b .Llce_ret
.Llce_fail9:  mov x0, #9;  b .Llce_ret
.Llce_fail10: mov x0, #10; b .Llce_ret
.Llce_fail11: mov x0, #11; b .Llce_ret
.Llce_fail12: mov x0, #12; b .Llce_ret
.Llce_fail13: mov x0, #13; b .Llce_ret
.Llce_fail14: mov x0, #14; b .Llce_ret
.Llce_fail15: mov x0, #15; b .Llce_ret
.Llce_fail16: mov x0, #16; b .Llce_ret
.Llce_fail17: mov x0, #17; b .Llce_ret
.Llce_fail18: mov x0, #18; b .Llce_ret
.Llce_fail19: mov x0, #19
.Llce_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_db_live_collector_e2e

/* ---------------------------------------------------------------------------
 * Test 2: Deterministic PRNG-seeded 12-block fuzz with reorg unwinds & crash recoveries.
 * Asserts bit-for-bit root parity against full mako_db_compute_state_root on every block,
 * exact historical root restoration on every reorg unwind, and crash-recovery parity.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_test_db_live_collector_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* Seed PRNG */
    ADR_PAGE(x0, L_lc_prng)
    ADD_PAGEOFF(x0, L_lc_prng)
    movz    x1, #0x51a7
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)

    /* Setup collector (retention=0 during reorg checks) */
    mov     x0, #0
    mov     x1, #0
    bl      .Llc_setup1

    ADR_PAGE(x19, L_lc_db1)
    ADD_PAGEOFF(x19, L_lc_db1)
    ADR_PAGE(x20, L_lc_ctx1)
    ADD_PAGEOFF(x20, L_lc_ctx1)
    ADR_PAGE(x21, L_lc_meta)
    ADD_PAGEOFF(x21, L_lc_meta)

    /* Genesis block 0: seed addr0 bal=100 */
    mov     x0, #100
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    ADR_PAGE(x1, L_lc_addr0)
    ADD_PAGEOFF(x1, L_lc_addr0)
    ADR_PAGE(x2, L_lc_val)
    ADD_PAGEOFF(x2, L_lc_val)
    bl      SYM(mako_db_set_balance)

    mov     x0, #0
    mov     x1, #1
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    bl      .Llc_make_hash
    mov     x0, x20
    mov     x1, #0
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    ADR_PAGE(x3, L_lc_roots)
    ADD_PAGEOFF(x3, L_lc_roots)
    bl      SYM(mako_db_live_bootstrap_genesis)
    cbnz    x0, .Llcf_fail

    mov     x22, #1                          /* cur_blk = 1 */
    mov     x23, #1                          /* fork_id = 1 */
    mov     x24, #0                          /* step = 0..11 */
.Llcf_step:
    cmp     x24, #12
    b.hs    .Llcf_ok

    /* Apply 3 random mutations on 4 addresses */
    mov     x25, #0
.Llcf_mut:
    cmp     x25, #3
    b.hs    .Llcf_commit
    ADR_PAGE(x0, L_lc_prng)
    ADD_PAGEOFF(x0, L_lc_prng)
    bl      SYM(mako_prng_next)
    mov     x26, x0
    and     x9, x26, #3                      /* addr idx 0..3 */
    ADR_PAGE(x10, L_lc_addr0)
    ADD_PAGEOFF(x10, L_lc_addr0)
    mov     x11, #20
    mul     x9, x9, x11
    add     x10, x10, x9                     /* x10 = addr ptr */
    lsr     x12, x26, #2
    and     x12, x12, #3                     /* op 0..3 */
    cmp     x12, #0
    b.eq    .Llcf_op_nonce
    cmp     x12, #1
    b.eq    .Llcf_op_bal
    /* op 2/3: sstore (slot 0..3, val = (op==3 ? 0 : rand&0xffff)) */
    lsr     x0, x26, #8
    and     x0, x0, #3
    ADR_PAGE(x1, L_lc_slotk)
    ADD_PAGEOFF(x1, L_lc_slotk)
    bl      .Llc_make_u256
    lsr     x0, x26, #16
    and     x0, x0, #0xffff
    cmp     x12, #3
    csel    x0, xzr, x0, eq                  /* op 3 zeroes slot */
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    mov     x1, x10
    ADR_PAGE(x2, L_lc_slotk)
    ADD_PAGEOFF(x2, L_lc_slotk)
    ADR_PAGE(x3, L_lc_val)
    ADD_PAGEOFF(x3, L_lc_val)
    bl      SYM(mako_db_sstore)
    b       .Llcf_mut_next
.Llcf_op_nonce:
    mov     x0, x19
    mov     x1, x10
    lsr     x2, x26, #8
    and     x2, x2, #0xff
    bl      SYM(mako_db_set_nonce)
    b       .Llcf_mut_next
.Llcf_op_bal:
    lsr     x0, x26, #8
    and     x0, x0, #0xffff
    ADR_PAGE(x1, L_lc_val)
    ADD_PAGEOFF(x1, L_lc_val)
    bl      .Llc_make_u256
    mov     x0, x19
    mov     x1, x10
    ADR_PAGE(x2, L_lc_val)
    ADD_PAGEOFF(x2, L_lc_val)
    bl      SYM(mako_db_set_balance)
.Llcf_mut_next:
    add     x25, x25, #1
    b       .Llcf_mut

.Llcf_commit:
    /* Build hash[cur_blk] with fork_id and commit block */
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, x22, lsl #5
    bl      .Llc_make_hash

    str     x22, [x21, #DB_LMETA_BLKNUM]
    str     xzr, [x21, #DB_LMETA_FLAGS]
    sub     x9, x22, #1
    add     x0, x21, #DB_LMETA_PARENT
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, x9, lsl #5
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_LMETA_HASH
    ADR_PAGE(x1, L_lc_hashes)
    ADD_PAGEOFF(x1, L_lc_hashes)
    add     x1, x1, x22, lsl #5
    bl      SYM(mako_db_copy32)

    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_lc_roots)
    ADD_PAGEOFF(x2, L_lc_roots)
    add     x2, x2, x22, lsl #5
    bl      SYM(mako_db_live_commit_block)
    cbnz    x0, .Llcf_fail

    /* Differential check vs full mako_db_compute_state_root */
    mov     x0, x19
    bl      .Llc_oracle_root
    ADR_PAGE(x0, L_lc_roots)
    ADD_PAGEOFF(x0, L_lc_roots)
    add     x0, x0, x22, lsl #5
    ADR_PAGE(x1, L_lc_ora_root)
    ADD_PAGEOFF(x1, L_lc_ora_root)
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llcf_fail

    /* Every 4th step (steps 3 & 7), unwind 2 blocks back and assert exact saved root! */
    and     x9, x24, #3
    cmp     x9, #3
    b.ne    .Llcf_adv
    sub     x22, x22, #2                     /* keep_block */
    add     x23, x23, #1                     /* new fork_id */
    mov     x0, x20
    mov     x1, x22
    ADR_PAGE(x2, L_lc_hashes)
    ADD_PAGEOFF(x2, L_lc_hashes)
    add     x2, x2, x22, lsl #5
    ADR_PAGE(x3, L_lc_tmp_root)
    ADD_PAGEOFF(x3, L_lc_tmp_root)
    bl      SYM(mako_db_live_unwind)
    cbnz    x0, .Llcf_fail
    ADR_PAGE(x0, L_lc_tmp_root)
    ADD_PAGEOFF(x0, L_lc_tmp_root)
    ADR_PAGE(x1, L_lc_roots)
    ADD_PAGEOFF(x1, L_lc_roots)
    add     x1, x1, x22, lsl #5
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llcf_fail

    /* Also crash-recover after reorg and verify bit-for-bit root match! */
    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    ADR_PAGE(x1, L_lc_vt1)
    ADD_PAGEOFF(x1, L_lc_vt1)
    ADR_PAGE(x2, L_lc_idx2)
    ADD_PAGEOFF(x2, L_lc_idx2)
    mov     x3, #LC_IDX_CAP
    bl      SYM(mako_kv_init)
    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    ADR_PAGE(x1, L_lc_dctx1)
    ADD_PAGEOFF(x1, L_lc_dctx1)
    ldr     x1, [x1, #16]
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Llcf_fail
    ADR_PAGE(x0, L_lc_kv2)
    ADD_PAGEOFF(x0, L_lc_kv2)
    bl      .Llc_setup2
    ADR_PAGE(x0, L_lc_ctx2)
    ADD_PAGEOFF(x0, L_lc_ctx2)
    ADR_PAGE(x1, L_lc_scratch)
    ADD_PAGEOFF(x1, L_lc_scratch)
    bl      SYM(mako_db_live_recover)
    cbnz    x0, .Llcf_fail
    ADR_PAGE(x0, L_lc_ctx2)
    ADD_PAGEOFF(x0, L_lc_ctx2)
    add     x0, x0, #DB_LIVE_HEAD_ROOT
    ADR_PAGE(x1, L_lc_roots)
    ADD_PAGEOFF(x1, L_lc_roots)
    add     x1, x1, x22, lsl #5
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Llcf_fail

.Llcf_adv:
    add     x22, x22, #1
    add     x24, x24, #1
    b       .Llcf_step

.Llcf_ok:
    mov     x0, #0
    b       .Llcf_ret
.Llcf_fail:
    mov     x0, #1
.Llcf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_db_live_collector_fuzz
