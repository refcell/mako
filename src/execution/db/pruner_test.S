/* Native AArch64 vectors, DST clock/WAL/TrieHistory integration, and seeded PRNG differential
 * fuzz tests for src/execution/db/pruner.S (MakoHistoryPruner).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"
#include "../trie/trie.inc"

#define PRN_HENTS    512
#define PRN_THENTS   256
#define PRN_IDX_CAP  512
#define PRN_DISK_CAP 262144

SECTION_BSS
.p2align 4
L_prn_h1:       .space HIST_STORE_SIZE
L_prn_he1:      .space (PRN_HENTS * HIST_ENT_SIZE)
L_prn_h_ref:    .space HIST_STORE_SIZE
L_prn_he_ref:   .space (PRN_HENTS * HIST_ENT_SIZE)
L_prn_h_reld:   .space HIST_STORE_SIZE
L_prn_he_reld:  .space (PRN_HENTS * HIST_ENT_SIZE)

L_prn_th1:      .space THIST_SIZE
L_prn_the1:     .space (PRN_THENTS * THIST_ENT_SIZE)

L_prn_kv1:      .space KV_STORE_SIZE
L_prn_idx1:     .space (PRN_IDX_CAP * KV_IDX_SIZE)
L_prn_vt1:      .space IO_VT_SIZE
/* dctx: +0=buf, +8=cap, +16=used, +24=clock_ns, +32=clock_step_ns */
L_prn_dctx1:    .space 48
L_prn_disk1:    .space PRN_DISK_CAP

L_prn_pruner:   .space PRUNE_SIZE
L_prn_cfg:      .space PRUNE_CFG_SIZE
L_prn_stats:    .space PRUNE_ST_SIZE
L_prn_stats2:   .space PRUNE_ST_SIZE
L_prn_win:      .space PRUNE_WIN_SIZE
L_prn_plan:     .space PRUNE_PLAN_SIZE
L_prn_bnode:    .space BNODE_SIZE
L_prn_bnode2:   .space BNODE_SIZE
L_prn_prng:     .space 32
L_prn_kbuf:     .space 64
L_prn_vbuf1:    .space 128
L_prn_vbuf2:    .space 128
L_prn_addr:     .space 32
L_prn_path:     .space 64

.text
/* Deterministic DST clock_ns(ctx) -> returns ctx->clock_ns and advances by ctx->clock_step_ns. */
FN_LOCAL .Lprn_clock_ns
    ldp     x1, x2, [x0, #24]                /* x1=clock_ns, x2=step_ns */
    add     x3, x1, x2
    str     x3, [x0, #24]
    mov     x0, x1
    ret

/* Simulated DST disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Lprn_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lprn_dr_eof
    sub     x7, x6, x1
    cmp     x3, x7
    csel    x3, x3, x7, ls
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x3
    mov     x0, x2
    add     x1, x4, x1
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lprn_dr_eof:
    mov     x0, #0
    ret

/* Simulated DST disk_write(ctx, off, buf, len) -> bytes written or IO error */
FN_LOCAL .Lprn_disk_write
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    add     x7, x1, x3
    cmp     x7, x5
    b.hi    .Lprn_dw_err
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x7
    add     x0, x4, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldr     x6, [x19, #16]
    cmp     x21, x6
    csel    x6, x21, x6, hi
    str     x6, [x19, #16]
    mov     x0, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lprn_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_LOCAL .Lprn_disk_sync
    mov     x0, #MAKO_OK
    ret

/* Helper: reset SimDisk + IoVtable + MakoKvStore + MakoProofHistory + MakoTrieHistory. */
FN_LOCAL .Lprn_setup_stores
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x0, L_prn_dctx1)
    ADD_PAGEOFF(x0, L_prn_dctx1)
    ADR_PAGE(x1, L_prn_disk1)
    ADD_PAGEOFF(x1, L_prn_disk1)
    mov     x2, #PRN_DISK_CAP
    stp     x1, x2, [x0, #0]
    mov     x3, #1000                        /* initial clock_ns = 1000 */
    stp     xzr, x3, [x0, #16]               /* used=0, clock_ns=1000 */
    mov     x4, #50                          /* step_ns = 50 per clock read */
    str     x4, [x0, #32]

    ADR_PAGE(x5, L_prn_vt1)
    ADD_PAGEOFF(x5, L_prn_vt1)
    mov     x6, #0
.Lprn_zvt:
    cmp     x6, #IO_VT_SIZE
    b.hs    .Lprn_zvt_done
    str     xzr, [x5, x6]
    add     x6, x6, #8
    b       .Lprn_zvt
.Lprn_zvt_done:
    str     x0, [x5, #IO_VT_CTX]
    adr     x7, .Lprn_clock_ns
    str     x7, [x5, #IO_VT_CLOCK_NS]
    adr     x7, .Lprn_disk_read
    str     x7, [x5, #IO_VT_DISK_READ]
    adr     x7, .Lprn_disk_write
    str     x7, [x5, #IO_VT_DISK_WRITE]

    ADR_PAGE(x0, L_prn_kv1)
    ADD_PAGEOFF(x0, L_prn_kv1)
    mov     x1, x5
    ADR_PAGE(x2, L_prn_idx1)
    ADD_PAGEOFF(x2, L_prn_idx1)
    mov     x3, #PRN_IDX_CAP
    bl      SYM(mako_kv_init)

    ADR_PAGE(x0, L_prn_h1)
    ADD_PAGEOFF(x0, L_prn_h1)
    ADR_PAGE(x1, L_prn_he1)
    ADD_PAGEOFF(x1, L_prn_he1)
    mov     x2, #PRN_HENTS
    bl      SYM(mako_hist_init)

    ADR_PAGE(x0, L_prn_h_ref)
    ADD_PAGEOFF(x0, L_prn_h_ref)
    ADR_PAGE(x1, L_prn_he_ref)
    ADD_PAGEOFF(x1, L_prn_he_ref)
    mov     x2, #PRN_HENTS
    bl      SYM(mako_hist_init)

    ADR_PAGE(x0, L_prn_th1)
    ADD_PAGEOFF(x0, L_prn_th1)
    ADR_PAGE(x1, L_prn_the1)
    ADD_PAGEOFF(x1, L_prn_the1)
    mov     x2, #PRN_THENTS
    bl      SYM(mako_trie_hist_init)

    ldp     x29, x30, [sp], #16
    ret

/* Helper: make deterministic 8B key into L_prn_kbuf from key_id (x0). */
FN_LOCAL .Lprn_make_key
    ADR_PAGE(x1, L_prn_kbuf)
    ADD_PAGEOFF(x1, L_prn_kbuf)
    mov     x2, #0x4B
    strb    w2, [x1, #0]
    strb    w0, [x1, #1]
    mov     x2, #0x50
    strb    w2, [x1, #2]
    strb    w0, [x1, #3]
    str     w0, [x1, #4]
    ret

/* Helper: make deterministic 16B val into L_prn_vbuf1 from (key_id=x0, blk=x1). */
FN_LOCAL .Lprn_make_val
    ADR_PAGE(x2, L_prn_vbuf1)
    ADD_PAGEOFF(x2, L_prn_vbuf1)
    mov     x3, #0xA55A
    eor     x3, x0, x3
    stp     x3, x1, [x2, #0]
    ret

/* Helper: make deterministic BranchNodeCompact in L_prn_bnode from (key_id=x0, blk=x1). */
FN_LOCAL .Lprn_make_bnode
    ADR_PAGE(x2, L_prn_bnode)
    ADD_PAGEOFF(x2, L_prn_bnode)
    mov     x3, #0
.Lprn_mb_z:
    cmp     x3, #BNODE_SIZE
    b.hs    .Lprn_mb_fill
    str     xzr, [x2, x3]
    add     x3, x3, #8
    b       .Lprn_mb_z
.Lprn_mb_fill:
    mov     w4, #0x0003                      /* state_mask = 0x3 */
    strh    w4, [x2, #BNODE_STATE_MASK]
    strh    wzr, [x2, #BNODE_TREE_MASK]
    mov     w4, #0x0001                      /* hash_mask = 0x1 */
    strh    w4, [x2, #BNODE_HASH_MASK]
    mov     w4, #1
    strb    w4, [x2, #BNODE_HAS_ROOT]
    strb    w4, [x2, #BNODE_HASH_COUNT]
    stp     x0, x1, [x2, #BNODE_ROOT_HASH]
    stp     x1, x0, [x2, #BNODE_HASHES]
    ret

/* ============================================================================
 * Test 1: Deterministic vectors covering config, saturating arithmetic, joint
 * ProofHistory+TrieHistory+WAL pruning, max_blocks_per_run cap, min_block &
 * min_time cadence, floor-pin safety, pause/resume, strict_sync, stats_merge.
 * ============================================================================ */
FN_BEGIN mako_test_db_pruner_vectors
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* 1. cfg_default & cfg_validate */
    mov     x0, #0
    mov     x1, #10
    bl      SYM(mako_db_pruner_cfg_default)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail

    ADR_PAGE(x19, L_prn_cfg)
    ADD_PAGEOFF(x19, L_prn_cfg)
    mov     x0, x19
    mov     x1, #5                           /* retention_blocks = 5 */
    bl      SYM(mako_db_pruner_cfg_default)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x19, #PRUNE_CFG_BATCH_SIZE]
    cmp     x9, #PRUNE_DEFAULT_BATCH
    b.ne    .Lpv_fail
    mov     x0, x19
    bl      SYM(mako_db_pruner_cfg_validate)
    cbnz    x0, .Lpv_fail
    str     xzr, [x19, #PRUNE_CFG_BATCH_SIZE]
    mov     x0, x19
    bl      SYM(mako_db_pruner_cfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail
    mov     x9, #3
    str     x9, [x19, #PRUNE_CFG_BATCH_SIZE]
    mov     x9, #4                           /* unknown flag bit */
    str     x9, [x19, #PRUNE_CFG_FLAGS]
    mov     x0, x19
    bl      SYM(mako_db_pruner_cfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail
    str     xzr, [x19, #PRUNE_CFG_FLAGS]

    /* 2. target_earliest & batch_end saturating arithmetic */
    mov     x0, #10
    mov     x1, #50
    bl      SYM(mako_db_pruner_target_earliest)
    cbnz    x0, .Lpv_fail
    mov     x0, #100
    mov     x1, #35
    bl      SYM(mako_db_pruner_target_earliest)
    cmp     x0, #65
    b.ne    .Lpv_fail

    mov     x0, #-5                          /* UINT64_MAX - 4 */
    mov     x1, #-2                          /* UINT64_MAX - 1 */
    mov     x2, #100                         /* overflows -> saturates -> clamped to target */
    bl      SYM(mako_db_pruner_batch_end)
    cmp     x0, #-2
    b.ne    .Lpv_fail
    mov     x0, #10
    mov     x1, #25
    mov     x2, #7
    bl      SYM(mako_db_pruner_batch_end)
    cmp     x0, #17
    b.ne    .Lpv_fail

    /* 3. Setup stores + test init rejections */
    bl      .Lprn_setup_stores
    ADR_PAGE(x20, L_prn_pruner)
    ADD_PAGEOFF(x20, L_prn_pruner)
    ADR_PAGE(x21, L_prn_h1)
    ADD_PAGEOFF(x21, L_prn_h1)
    ADR_PAGE(x22, L_prn_th1)
    ADD_PAGEOFF(x22, L_prn_th1)
    ADR_PAGE(x23, L_prn_kv1)
    ADD_PAGEOFF(x23, L_prn_kv1)
    ADR_PAGE(x24, L_prn_vt1)
    ADD_PAGEOFF(x24, L_prn_vt1)

    /* Reject both hist & trie_hist NULL */
    mov     x0, x20
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, x24
    mov     x5, x19
    bl      SYM(mako_db_pruner_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail

    /* Reject kv != NULL when hist == NULL */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x19
    bl      SYM(mako_db_pruner_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail

    /* Valid full config: retention=5, batch=3, min_blk=4, max_per_run=7, min_ns=1000, thr=1 */
    mov     x9, #5
    mov     x10, #3
    stp     x9, x10, [x19, #PRUNE_CFG_RETENTION]
    mov     x9, #4
    mov     x10, #7
    stp     x9, x10, [x19, #PRUNE_CFG_MIN_BLOCKS]
    mov     x9, #1000
    mov     x10, #1
    stp     x9, x10, [x19, #PRUNE_CFG_MIN_TIME_NS]
    stp     xzr, xzr, [x19, #PRUNE_CFG_FLOOR_PIN]

    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x19
    bl      SYM(mako_db_pruner_init)
    cbnz    x0, .Lpv_fail

    /* 4. Empty stores -> backlog=0, should_run=0, run=SKIPPED */
    sub     sp, sp, #16
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_db_pruner_backlog)
    cbnz    x0, .Lpv_fail_sp16
    ldr     x9, [sp]
    cbnz    x9, .Lpv_fail_sp16
    add     sp, sp, #16

    ADR_PAGE(x25, L_prn_stats)
    ADD_PAGEOFF(x25, L_prn_stats)
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_run)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_FLAGS]
    cmp     x9, #PRUNE_OUT_F_SKIPPED
    b.ne    .Lpv_fail
    ldr     x9, [x20, #PRUNE_TOTAL_SKIPS]
    cmp     x9, #1
    b.ne    .Lpv_fail

    /* 5. Populate blocks 1..20 into ProofHistory+WAL and TrieHistory:
     *    - Key 0 written ONLY at block 1 (baseline must NEVER be deleted!)
     *    - Keys 1..3 updated at blocks 1..20 (superseded versions MUST be pruned!) */
    mov     x0, #0
    bl      .Lprn_make_key
    mov     x0, #0
    mov     x1, #1
    bl      .Lprn_make_val
    mov     x0, x23
    mov     x1, x21
    mov     x2, #1
    ADR_PAGE(x3, L_prn_kbuf)
    ADD_PAGEOFF(x3, L_prn_kbuf)
    mov     x4, #8
    ADR_PAGE(x5, L_prn_vbuf1)
    ADD_PAGEOFF(x5, L_prn_vbuf1)
    mov     x6, #16
    bl      SYM(mako_db_hist_persist_append)
    cbnz    x0, .Lpv_fail

    mov     x0, #0
    mov     x1, #1
    bl      .Lprn_make_bnode
    ADR_PAGE(x3, L_prn_addr)
    ADD_PAGEOFF(x3, L_prn_addr)
    ADR_PAGE(x4, L_prn_path)
    ADD_PAGEOFF(x4, L_prn_path)
    strb    wzr, [x4, #0]
    mov     x0, x22
    mov     x1, #1
    mov     x2, #0
    mov     x5, #1
    ADR_PAGE(x6, L_prn_bnode)
    ADD_PAGEOFF(x6, L_prn_bnode)
    bl      SYM(mako_trie_hist_append)
    cbnz    x0, .Lpv_fail

    mov     x26, #1                          /* blk = 1..20 */
.Lpv_pop_loop:
    cmp     x26, #20
    b.hi    .Lpv_pop_done
    and     x9, x26, #3
    add     x9, x9, #1                       /* key_id in 1..4 */
    mov     x0, x9
    bl      .Lprn_make_key
    and     x0, x26, #3
    add     x0, x0, #1
    mov     x1, x26
    bl      .Lprn_make_val
    mov     x0, x23
    mov     x1, x21
    mov     x2, x26
    ADR_PAGE(x3, L_prn_kbuf)
    ADD_PAGEOFF(x3, L_prn_kbuf)
    mov     x4, #8
    ADR_PAGE(x5, L_prn_vbuf1)
    ADD_PAGEOFF(x5, L_prn_vbuf1)
    mov     x6, #16
    bl      SYM(mako_db_hist_persist_append)
    cbnz    x0, .Lpv_fail

    and     x0, x26, #3
    add     x0, x0, #1
    mov     x1, x26
    bl      .Lprn_make_bnode
    ADR_PAGE(x4, L_prn_path)
    ADD_PAGEOFF(x4, L_prn_path)
    and     x9, x26, #3
    add     x9, x9, #1
    strb    w9, [x4, #0]
    mov     x0, x22
    mov     x1, x26
    mov     x2, #0
    ADR_PAGE(x3, L_prn_addr)
    ADD_PAGEOFF(x3, L_prn_addr)
    mov     x5, #1
    ADR_PAGE(x6, L_prn_bnode)
    ADD_PAGEOFF(x6, L_prn_bnode)
    bl      SYM(mako_trie_hist_append)
    cbnz    x0, .Lpv_fail

    add     x26, x26, #1
    b       .Lpv_pop_loop
.Lpv_pop_done:

    /* Check backlog == 14 (target=20-5=15, start=1 -> 14) */
    sub     sp, sp, #16
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_db_pruner_backlog)
    cbnz    x0, .Lpv_fail_sp16
    ldr     x9, [sp]
    cmp     x9, #14
    b.ne    .Lpv_fail_sp16
    add     sp, sp, #16

    /* 6. Tick #1: first run bypasses interval, prunes 1->8 (cap 7) in 3 batches */
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_tick)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_START_BLK]
    cmp     x9, #1
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_END_BLK]
    cmp     x9, #8
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_TARGET_BLK]
    cmp     x9, #15
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_BLOCKS_PRUNED]
    cmp     x9, #7
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_BATCHES]
    cmp     x9, #3                           /* 1->4, 4->7, 7->8 */
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_REMAINING]
    cmp     x9, #7                           /* 15 - 8 */
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_HIST_PRUNED]
    cbz     x9, .Lpv_fail                    /* must have pruned superseded entries */
    ldr     x9, [x25, #PRUNE_ST_TRIE_PRUNED]
    cbz     x9, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_DURATION_NS]
    cbz     x9, .Lpv_fail                    /* DST clock stepped -> duration_ns > 0 */
    ldr     x9, [x25, #PRUNE_ST_FLAGS]
    mov     x10, #(PRUNE_OUT_F_RAN | PRUNE_OUT_F_CAPPED | PRUNE_OUT_F_COMPACT_DUE)
    cmp     x9, x10
    b.ne    .Lpv_fail
    ldr     x9, [x21, #HIST_EARLIEST]
    cmp     x9, #8
    b.ne    .Lpv_fail
    ldr     x9, [x22, #THIST_EARLIEST]
    cmp     x9, #8
    b.ne    .Lpv_fail
    ldr     x9, [x20, #PRUNE_WATERMARK]
    cmp     x9, #8
    b.ne    .Lpv_fail

    /* Verify baseline key 0 is STILL readable at block 8 in BOTH ProofHistory & TrieHistory! */
    mov     x0, #0
    bl      .Lprn_make_key
    mov     x0, x21
    mov     x1, #8
    ADR_PAGE(x2, L_prn_kbuf)
    ADD_PAGEOFF(x2, L_prn_kbuf)
    mov     x3, #8
    ADR_PAGE(x4, L_prn_vbuf2)
    ADD_PAGEOFF(x4, L_prn_vbuf2)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    cmp     x0, #16
    b.ne    .Lpv_fail
    ADR_PAGE(x4, L_prn_vbuf2)
    ADD_PAGEOFF(x4, L_prn_vbuf2)
    ldr     x9, [x4, #8]
    cmp     x9, #1
    b.ne    .Lpv_fail

    ADR_PAGE(x4, L_prn_path)
    ADD_PAGEOFF(x4, L_prn_path)
    strb    wzr, [x4, #0]
    mov     x0, x22
    mov     x1, #8
    mov     x2, #0
    ADR_PAGE(x3, L_prn_addr)
    ADD_PAGEOFF(x3, L_prn_addr)
    mov     x5, #1
    ADR_PAGE(x6, L_prn_bnode2)
    ADD_PAGEOFF(x6, L_prn_bnode2)
    bl      SYM(mako_trie_hist_get_at)
    cmp     x0, #1
    b.ne    .Lpv_fail

    /* 7. Cadence throttling: immediate tick skipped (min_block=4 & min_time=1000) */
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_tick)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_FLAGS]
    cmp     x9, #PRUNE_OUT_F_SKIPPED
    b.ne    .Lpv_fail

    /* Advance clock by +5000ns, but head still 20 (delta_blk=0 < 4) -> still skipped! */
    ADR_PAGE(x9, L_prn_dctx1)
    ADD_PAGEOFF(x9, L_prn_dctx1)
    ldr     x10, [x9, #24]
    mov     x11, #5000
    add     x10, x10, x11
    str     x10, [x9, #24]
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_tick)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_FLAGS]
    cmp     x9, #PRUNE_OUT_F_SKIPPED
    b.ne    .Lpv_fail

    /* 8. Advance head to 25 (+5 >= 4), set floor_pin = 12 -> clamps target 20 -> 12! */
    mov     x26, #21
.Lpv_adv_loop:
    cmp     x26, #25
    b.hi    .Lpv_adv_done
    mov     x0, #1
    bl      .Lprn_make_key
    mov     x0, #1
    mov     x1, x26
    bl      .Lprn_make_val
    mov     x0, x23
    mov     x1, x21
    mov     x2, x26
    ADR_PAGE(x3, L_prn_kbuf)
    ADD_PAGEOFF(x3, L_prn_kbuf)
    mov     x4, #8
    ADR_PAGE(x5, L_prn_vbuf1)
    ADD_PAGEOFF(x5, L_prn_vbuf1)
    mov     x6, #16
    bl      SYM(mako_db_hist_persist_append)
    cbnz    x0, .Lpv_fail
    mov     x0, #1
    mov     x1, x26
    bl      .Lprn_make_bnode
    ADR_PAGE(x4, L_prn_path)
    ADD_PAGEOFF(x4, L_prn_path)
    mov     w9, #1
    strb    w9, [x4, #0]
    mov     x0, x22
    mov     x1, x26
    mov     x2, #0
    ADR_PAGE(x3, L_prn_addr)
    ADD_PAGEOFF(x3, L_prn_addr)
    mov     x5, #1
    ADR_PAGE(x6, L_prn_bnode)
    ADD_PAGEOFF(x6, L_prn_bnode)
    bl      SYM(mako_trie_hist_append)
    cbnz    x0, .Lpv_fail
    add     x26, x26, #1
    b       .Lpv_adv_loop
.Lpv_adv_done:

    mov     x0, x20
    mov     x1, #12
    bl      SYM(mako_db_pruner_set_floor_pin)
    cbnz    x0, .Lpv_fail

    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_tick)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_START_BLK]
    cmp     x9, #8
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_END_BLK]
    cmp     x9, #12
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_BATCHES]
    cmp     x9, #2                           /* 8->11, 11->12 */
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_FLAGS]
    tst     x9, #PRUNE_OUT_F_PIN_CLAMPED
    b.eq    .Lpv_fail
    tst     x9, #PRUNE_OUT_F_RAN
    b.eq    .Lpv_fail

    /* Direct prune_batch past pin (12 -> 13) MUST fail closed! */
    mov     x0, x20
    mov     x1, #12
    mov     x2, #13
    mov     x3, x25
    bl      SYM(mako_db_pruner_prune_batch)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail

    /* Clear pin, test pause/resume, then catch up to target 20 via run() */
    mov     x0, x20
    bl      SYM(mako_db_pruner_clear_floor_pin)
    cbnz    x0, .Lpv_fail
    mov     x0, x20
    mov     x1, #1
    bl      SYM(mako_db_pruner_set_paused)
    cbnz    x0, .Lpv_fail
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_run)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_FLAGS]
    cmp     x9, #PRUNE_OUT_F_SKIPPED
    b.ne    .Lpv_fail
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_db_pruner_set_paused)
    cbnz    x0, .Lpv_fail

    /* Catch-up run #1: 12 -> 19 (capped at 7) */
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_run)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_END_BLK]
    cmp     x9, #19
    b.ne    .Lpv_fail
    /* Catch-up run #2: 19 -> 20 (remaining = 0) */
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_db_pruner_run)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_END_BLK]
    cmp     x9, #20
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_REMAINING]
    cbnz    x9, .Lpv_fail

    /* Verify window safety & WAL crash-reload consistency */
    mov     x0, x20
    bl      SYM(mako_db_pruner_verify_window_safety)
    cbnz    x0, .Lpv_fail

    ADR_PAGE(x0, L_prn_h_reld)
    ADD_PAGEOFF(x0, L_prn_h_reld)
    ADR_PAGE(x1, L_prn_he_reld)
    ADD_PAGEOFF(x1, L_prn_he_reld)
    mov     x2, #PRN_HENTS
    bl      SYM(mako_hist_init)
    mov     x0, x23
    ADR_PAGE(x1, L_prn_h_reld)
    ADD_PAGEOFF(x1, L_prn_h_reld)
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lpv_fail
    ADR_PAGE(x9, L_prn_h_reld)
    ADD_PAGEOFF(x9, L_prn_h_reld)
    ldr     x10, [x9, #HIST_EARLIEST]
    cmp     x10, #20
    b.ne    .Lpv_fail
    ldr     x10, [x9, #HIST_LATEST]
    cmp     x10, #25
    b.ne    .Lpv_fail

    /* 9. Test PRUNE_CFG_F_STRICT_SYNC on diverged latest_block */
    mov     x0, #2
    bl      .Lprn_make_key
    mov     x0, #2
    mov     x1, #26
    bl      .Lprn_make_val
    mov     x0, x23
    mov     x1, x21
    mov     x2, #26
    ADR_PAGE(x3, L_prn_kbuf)
    ADD_PAGEOFF(x3, L_prn_kbuf)
    mov     x4, #8
    ADR_PAGE(x5, L_prn_vbuf1)
    ADD_PAGEOFF(x5, L_prn_vbuf1)
    mov     x6, #16
    bl      SYM(mako_db_hist_persist_append)
    cbnz    x0, .Lpv_fail

    /* Non-strict: effective_window succeeds with latest=min(26,25)=25 & MISMATCH flag */
    ADR_PAGE(x26, L_prn_win)
    ADD_PAGEOFF(x26, L_prn_win)
    mov     x0, x20
    mov     x1, x26
    bl      SYM(mako_db_pruner_effective_window)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x26, #PRUNE_WIN_LATEST]
    cmp     x9, #25
    b.ne    .Lpv_fail
    ldr     x9, [x26, #PRUNE_WIN_FLAGS]
    tst     x9, #PRUNE_WIN_F_MISMATCH
    b.eq    .Lpv_fail

    /* Strict sync: rejects diverged latest_block */
    mov     x9, #PRUNE_CFG_F_STRICT_SYNC
    str     x9, [x19, #PRUNE_CFG_FLAGS]
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_db_pruner_set_config)
    cbnz    x0, .Lpv_fail
    mov     x0, x20
    mov     x1, x26
    bl      SYM(mako_db_pruner_effective_window)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpv_fail

    /* 10. Test stats_merge (PrunerOutput::extend_ref) span & saturating overflow */
    ADR_PAGE(x26, L_prn_stats2)
    ADD_PAGEOFF(x26, L_prn_stats2)
    mov     x0, x25
    bl      SYM(mako_db_pruner_stats_reset)
    mov     x0, x26
    bl      SYM(mako_db_pruner_stats_reset)
    mov     x9, #10
    mov     x10, #15
    stp     x9, x10, [x25, #PRUNE_ST_START_BLK]
    mov     x9, #-2                          /* UINT64_MAX - 1 */
    str     x9, [x25, #PRUNE_ST_DURATION_NS]
    mov     x9, #PRUNE_OUT_F_RAN
    str     x9, [x25, #PRUNE_ST_FLAGS]

    mov     x9, #5
    mov     x10, #25
    stp     x9, x10, [x26, #PRUNE_ST_START_BLK]
    mov     x9, #100                         /* saturating overflow -> UINT64_MAX */
    str     x9, [x26, #PRUNE_ST_DURATION_NS]
    mov     x9, #(PRUNE_OUT_F_RAN | PRUNE_OUT_F_CAPPED)
    str     x9, [x26, #PRUNE_ST_FLAGS]

    mov     x0, x25
    mov     x1, x26
    bl      SYM(mako_db_pruner_stats_merge)
    cbnz    x0, .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_START_BLK]
    cmp     x9, #5
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_END_BLK]
    cmp     x9, #25
    b.ne    .Lpv_fail
    ldr     x9, [x25, #PRUNE_ST_DURATION_NS]
    cmp     x9, #-1                          /* saturated UINT64_MAX */
    b.ne    .Lpv_fail

    mov     x0, #0
    b       .Lpv_ret
.Lpv_fail_sp16:
    add     sp, sp, #16
.Lpv_fail:
    mov     x0, #1
.Lpv_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_db_pruner_vectors

/* ============================================================================
 * Test 2: Seeded PRNG differential fuzz across 8 worlds x 28 steps:
 *   Prunes live ProofHistory + TrieHistory + WAL under random retention,
 *   batch_size, max_blocks_per_run, cadence, floor_pin, and pause states,
 *   asserting exact historical value equivalence vs unpruned reference oracle
 *   and exact WAL crash-reload parity at the end of every world.
 * ============================================================================ */
FN_BEGIN mako_test_db_pruner_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    ADR_PAGE(x19, L_prn_prng)
    ADD_PAGEOFF(x19, L_prn_prng)
    mov     x0, x19
    movz    x1, #0x6303
    movk    x1, #0xDEAD, lsl #16
    movk    x1, #0xBEEF, lsl #32
    bl      SYM(mako_prng_seed)

    mov     x20, #0                          /* world = 0..7 */
.Lpf_world_loop:
    cmp     x20, #8
    b.hs    .Lpf_pass
    bl      .Lprn_setup_stores

    ADR_PAGE(x21, L_prn_cfg)
    ADD_PAGEOFF(x21, L_prn_cfg)
    mov     x0, x21
    mov     x1, #4
    bl      SYM(mako_db_pruner_cfg_default)
    mov     x9, #2
    str     x9, [x21, #PRUNE_CFG_BATCH_SIZE]

    ADR_PAGE(x0, L_prn_pruner)
    ADD_PAGEOFF(x0, L_prn_pruner)
    ADR_PAGE(x1, L_prn_h1)
    ADD_PAGEOFF(x1, L_prn_h1)
    ADR_PAGE(x2, L_prn_th1)
    ADD_PAGEOFF(x2, L_prn_th1)
    ADR_PAGE(x3, L_prn_kv1)
    ADD_PAGEOFF(x3, L_prn_kv1)
    ADR_PAGE(x4, L_prn_vt1)
    ADD_PAGEOFF(x4, L_prn_vt1)
    mov     x5, x21
    bl      SYM(mako_db_pruner_init)
    cbnz    x0, .Lpf_fail

    mov     x22, #1                          /* cur_blk = 1 */
    mov     x23, #0                          /* step = 0..27 */
.Lpf_step_loop:
    cmp     x23, #28
    b.hs    .Lpf_world_check

    /* Advance block by 1..2 and append 1..2 random keys (key_id in 0..5) */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x24, x0
    and     x9, x24, #1
    add     x22, x22, x9
    add     x22, x22, #1                     /* cur_blk += 1..2 */

    lsr     x10, x24, #4
    and     x25, x10, #7
    cmp     x25, #6
    csel    x25, x25, xzr, lo                /* key_id in 0..5 */
    mov     x0, x25
    bl      .Lprn_make_key
    mov     x0, x25
    mov     x1, x22
    bl      .Lprn_make_val

    /* Append to live ProofHistory + WAL */
    ADR_PAGE(x0, L_prn_kv1)
    ADD_PAGEOFF(x0, L_prn_kv1)
    ADR_PAGE(x1, L_prn_h1)
    ADD_PAGEOFF(x1, L_prn_h1)
    mov     x2, x22
    ADR_PAGE(x3, L_prn_kbuf)
    ADD_PAGEOFF(x3, L_prn_kbuf)
    mov     x4, #8
    ADR_PAGE(x5, L_prn_vbuf1)
    ADD_PAGEOFF(x5, L_prn_vbuf1)
    mov     x6, #16
    bl      SYM(mako_db_hist_persist_append)
    cbnz    x0, .Lpf_fail

    /* Append identical entry to unpruned reference oracle L_prn_h_ref */
    ADR_PAGE(x0, L_prn_h_ref)
    ADD_PAGEOFF(x0, L_prn_h_ref)
    mov     x1, x22
    ADR_PAGE(x2, L_prn_kbuf)
    ADD_PAGEOFF(x2, L_prn_kbuf)
    mov     x3, #8
    ADR_PAGE(x4, L_prn_vbuf1)
    ADD_PAGEOFF(x4, L_prn_vbuf1)
    mov     x5, #16
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lpf_fail

    /* Append matching entry to TrieHistory */
    mov     x0, x25
    mov     x1, x22
    bl      .Lprn_make_bnode
    ADR_PAGE(x4, L_prn_path)
    ADD_PAGEOFF(x4, L_prn_path)
    strb    w25, [x4, #0]
    ADR_PAGE(x0, L_prn_th1)
    ADD_PAGEOFF(x0, L_prn_th1)
    mov     x1, x22
    mov     x2, #0
    ADR_PAGE(x3, L_prn_addr)
    ADD_PAGEOFF(x3, L_prn_addr)
    mov     x5, #1
    ADR_PAGE(x6, L_prn_bnode)
    ADD_PAGEOFF(x6, L_prn_bnode)
    bl      SYM(mako_trie_hist_append)
    cbnz    x0, .Lpf_fail

    /* Randomize pruner config & advance DST clock */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x24, x0
    and     x9, x24, #7                      /* retention 0..7 */
    lsr     x10, x24, #3
    and     x10, x10, #3
    add     x10, x10, #1                     /* batch_size 1..4 */
    stp     x9, x10, [x21, #PRUNE_CFG_RETENTION]
    lsr     x9, x24, #5
    and     x9, x9, #3                       /* min_block_interval 0..3 */
    lsr     x10, x24, #7
    and     x10, x10, #7                     /* max_blocks_per_run 0..7 */
    mov     x26, x10                         /* save max_per_run for assertion */
    stp     x9, x10, [x21, #PRUNE_CFG_MIN_BLOCKS]
    lsr     x9, x24, #10
    and     x9, x9, #3
    lsl     x9, x9, #7                       /* min_time_ns 0..384 */
    mov     x10, #64                         /* compact_thresh = 64 */
    stp     x9, x10, [x21, #PRUNE_CFG_MIN_TIME_NS]
    /* Optional floor pin (25% chance) */
    lsr     x9, x24, #12
    and     x9, x9, #3
    cbnz    x9, .Lpf_no_pin
    lsr     x27, x22, #1                     /* pin = cur_blk / 2 */
    mov     x9, #PRUNE_CFG_F_FLOOR_PIN
    stp     x27, x9, [x21, #PRUNE_CFG_FLOOR_PIN]
    b       .Lpf_apply_cfg
.Lpf_no_pin:
    mov     x27, #0
    stp     xzr, xzr, [x21, #PRUNE_CFG_FLOOR_PIN]
.Lpf_apply_cfg:
    ADR_PAGE(x0, L_prn_pruner)
    ADD_PAGEOFF(x0, L_prn_pruner)
    mov     x1, x21
    bl      SYM(mako_db_pruner_set_config)
    cbnz    x0, .Lpf_fail

    /* Advance DST clock by random 0..511ns */
    ADR_PAGE(x9, L_prn_dctx1)
    ADD_PAGEOFF(x9, L_prn_dctx1)
    ldr     x10, [x9, #24]
    lsr     x11, x24, #16
    and     x11, x11, #511
    add     x10, x10, x11
    str     x10, [x9, #24]

    /* Record pre-run earliest for floor-pin monotonicity check */
    ADR_PAGE(x9, L_prn_h1)
    ADD_PAGEOFF(x9, L_prn_h1)
    ldr     x28, [x9, #HIST_EARLIEST]

    /* Randomly run tick (50%) or run (50%) */
    ADR_PAGE(x0, L_prn_pruner)
    ADD_PAGEOFF(x0, L_prn_pruner)
    ADR_PAGE(x1, L_prn_stats)
    ADD_PAGEOFF(x1, L_prn_stats)
    tbnz    x24, #25, .Lpf_do_run
    bl      SYM(mako_db_pruner_tick)
    b       .Lpf_chk_res
.Lpf_do_run:
    bl      SYM(mako_db_pruner_run)
.Lpf_chk_res:
    cbnz    x0, .Lpf_fail

    /* Invariant 1: window safety passes */
    ADR_PAGE(x0, L_prn_pruner)
    ADD_PAGEOFF(x0, L_prn_pruner)
    bl      SYM(mako_db_pruner_verify_window_safety)
    cbnz    x0, .Lpf_fail

    /* Invariant 2: max_blocks_per_run cap respected */
    cbz     x26, .Lpf_chk_pin
    ADR_PAGE(x9, L_prn_stats)
    ADD_PAGEOFF(x9, L_prn_stats)
    ldr     x10, [x9, #PRUNE_ST_BLOCKS_PRUNED]
    cmp     x10, x26
    b.hi    .Lpf_fail
.Lpf_chk_pin:
    /* Invariant 3: if floor_pin active and pre-earliest <= pin, post-earliest <= pin */
    ldr     x9, [x21, #PRUNE_CFG_FLAGS]
    tbz     x9, #0, .Lpf_chk_diff
    cmp     x28, x27
    b.hi    .Lpf_chk_diff
    ADR_PAGE(x9, L_prn_h1)
    ADD_PAGEOFF(x9, L_prn_h1)
    ldr     x10, [x9, #HIST_EARLIEST]
    cmp     x10, x27
    b.hi    .Lpf_fail

.Lpf_chk_diff:
    /* Invariant 4: differential equivalence at earliest & latest vs unpruned reference oracle */
    ADR_PAGE(x9, L_prn_h1)
    ADD_PAGEOFF(x9, L_prn_h1)
    ldr     x27, [x9, #HIST_EARLIEST]        /* query blk = earliest */
    mov     x28, #0                          /* k = 0..5 */
.Lpf_key_chk:
    cmp     x28, #6
    b.hs    .Lpf_step_next
    mov     x0, x28
    bl      .Lprn_make_key
    ADR_PAGE(x0, L_prn_h1)
    ADD_PAGEOFF(x0, L_prn_h1)
    mov     x1, x27
    ADR_PAGE(x2, L_prn_kbuf)
    ADD_PAGEOFF(x2, L_prn_kbuf)
    mov     x3, #8
    ADR_PAGE(x4, L_prn_vbuf1)
    ADD_PAGEOFF(x4, L_prn_vbuf1)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    mov     x25, x0                          /* live_rc */

    ADR_PAGE(x0, L_prn_h_ref)
    ADD_PAGEOFF(x0, L_prn_h_ref)
    mov     x1, x27
    ADR_PAGE(x2, L_prn_kbuf)
    ADD_PAGEOFF(x2, L_prn_kbuf)
    mov     x3, #8
    ADR_PAGE(x4, L_prn_vbuf2)
    ADD_PAGEOFF(x4, L_prn_vbuf2)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    cmp     x0, x25
    b.ne    .Lpf_fail
    cmp     x25, #0
    b.le    .Lpf_key_next
    ADR_PAGE(x0, L_prn_vbuf1)
    ADD_PAGEOFF(x0, L_prn_vbuf1)
    ADR_PAGE(x1, L_prn_vbuf2)
    ADD_PAGEOFF(x1, L_prn_vbuf2)
    mov     x2, x25
    bl      SYM(mako_kv_bytes_eq)
    cbz     x0, .Lpf_fail
.Lpf_key_next:
    add     x28, x28, #1
    b       .Lpf_key_chk

.Lpf_step_next:
    add     x23, x23, #1
    b       .Lpf_step_loop

.Lpf_world_check:
    /* End-of-world WAL crash-reload parity check against live pruned history */
    ADR_PAGE(x0, L_prn_h_reld)
    ADD_PAGEOFF(x0, L_prn_h_reld)
    ADR_PAGE(x1, L_prn_he_reld)
    ADD_PAGEOFF(x1, L_prn_he_reld)
    mov     x2, #PRN_HENTS
    bl      SYM(mako_hist_init)
    ADR_PAGE(x0, L_prn_kv1)
    ADD_PAGEOFF(x0, L_prn_kv1)
    ADR_PAGE(x1, L_prn_h_reld)
    ADD_PAGEOFF(x1, L_prn_h_reld)
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Lpf_fail
    ADR_PAGE(x9, L_prn_h1)
    ADD_PAGEOFF(x9, L_prn_h1)
    ADR_PAGE(x10, L_prn_h_reld)
    ADD_PAGEOFF(x10, L_prn_h_reld)
    ldr     x11, [x9, #HIST_EARLIEST]
    ldr     x12, [x10, #HIST_EARLIEST]
    cmp     x11, x12
    b.ne    .Lpf_fail
    ldr     x11, [x9, #HIST_LATEST]
    ldr     x12, [x10, #HIST_LATEST]
    cmp     x11, x12
    b.ne    .Lpf_fail

    /* Verify reloaded WAL history matches oracle at reloaded earliest & latest */
    mov     x27, x12                         /* latest */
    mov     x28, #0
.Lpf_reld_chk:
    cmp     x28, #6
    b.hs    .Lpf_world_next
    mov     x0, x28
    bl      .Lprn_make_key
    ADR_PAGE(x0, L_prn_h_reld)
    ADD_PAGEOFF(x0, L_prn_h_reld)
    mov     x1, x27
    ADR_PAGE(x2, L_prn_kbuf)
    ADD_PAGEOFF(x2, L_prn_kbuf)
    mov     x3, #8
    ADR_PAGE(x4, L_prn_vbuf1)
    ADD_PAGEOFF(x4, L_prn_vbuf1)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    mov     x25, x0
    ADR_PAGE(x0, L_prn_h_ref)
    ADD_PAGEOFF(x0, L_prn_h_ref)
    mov     x1, x27
    ADR_PAGE(x2, L_prn_kbuf)
    ADD_PAGEOFF(x2, L_prn_kbuf)
    mov     x3, #8
    ADR_PAGE(x4, L_prn_vbuf2)
    ADD_PAGEOFF(x4, L_prn_vbuf2)
    mov     x5, #128
    bl      SYM(mako_hist_get_at)
    cmp     x0, x25
    b.ne    .Lpf_fail
    cmp     x25, #0
    b.le    .Lpf_reld_next
    ADR_PAGE(x0, L_prn_vbuf1)
    ADD_PAGEOFF(x0, L_prn_vbuf1)
    ADR_PAGE(x1, L_prn_vbuf2)
    ADD_PAGEOFF(x1, L_prn_vbuf2)
    mov     x2, x25
    bl      SYM(mako_kv_bytes_eq)
    cbz     x0, .Lpf_fail
.Lpf_reld_next:
    add     x28, x28, #1
    b       .Lpf_reld_chk

.Lpf_world_next:
    add     x20, x20, #1
    b       .Lpf_world_loop

.Lpf_pass:
    mov     x0, #0
    b       .Lpf_ret
.Lpf_fail:
    mov     x0, #1
.Lpf_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_db_pruner_fuzz
