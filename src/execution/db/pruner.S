/* Bounded incremental history pruner & watermark scheduler for Base Proofs History.
 *
 * Pure AArch64, zero dynamic allocation, zero direct OS syscalls (100% DST-compatible via
 * IoVtable::clock_ns). Matches base/base crates/execution/trie/src/prune/{pruner.rs,error.rs,
 * task.rs} with step-bounded retention pruning across MakoProofHistory, MakoTrieHistory, and
 * optional MakoKvStore WAL, respecting min_block_interval, min_time_interval_ns,
 * max_blocks_per_run, ProofWindow floor-pin safety, and structured MakoPruneRunStats telemetry.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"
#include "../trie/trie.inc"

/* 1. i64 mako_db_pruner_cfg_default(MakoPruneConfig *cfg, u64 retention_blocks) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_cfg_default
    cbz     x0, .Lpcd_inv
    mov     x2, #PRUNE_DEFAULT_BATCH
    stp     x1, x2, [x0, #PRUNE_CFG_RETENTION]
    stp     xzr, xzr, [x0, #PRUNE_CFG_MIN_BLOCKS]
    stp     xzr, xzr, [x0, #PRUNE_CFG_MIN_TIME_NS]
    stp     xzr, xzr, [x0, #PRUNE_CFG_FLOOR_PIN]
    mov     x0, #MAKO_OK
    ret
.Lpcd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_cfg_default

/* 2. i64 mako_db_pruner_cfg_validate(const MakoPruneConfig *cfg) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_cfg_validate
    cbz     x0, .Lpcv_inv
    ldr     x1, [x0, #PRUNE_CFG_BATCH_SIZE]
    cbz     x1, .Lpcv_inv
    ldr     x2, [x0, #PRUNE_CFG_FLAGS]
    bic     x3, x2, #PRUNE_CFG_F_VALID_MASK
    cbnz    x3, .Lpcv_inv
    mov     x0, #MAKO_OK
    ret
.Lpcv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_cfg_validate

/* 3. i64 mako_db_pruner_stats_reset(MakoPruneRunStats *st) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_stats_reset
    cbz     x0, .Lpsr_inv
    stp     xzr, xzr, [x0, #PRUNE_ST_START_BLK]
    stp     xzr, xzr, [x0, #PRUNE_ST_TARGET_BLK]
    stp     xzr, xzr, [x0, #PRUNE_ST_BATCHES]
    stp     xzr, xzr, [x0, #PRUNE_ST_TRIE_PRUNED]
    stp     xzr, xzr, [x0, #PRUNE_ST_DURATION_NS]
    stp     xzr, xzr, [x0, #PRUNE_ST_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lpsr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_stats_reset

/* 4. i64 mako_db_pruner_stats_merge(MakoPruneRunStats *dst, const MakoPruneRunStats *b)
 *      -> OK|INVALID. Exact parity with base/base PrunerOutput::extend_ref(&mut self, other). */
FN_BEGIN mako_db_pruner_stats_merge
    cbz     x0, .Lpsm_inv
    cbz     x1, .Lpsm_inv
    ldr     x2, [x0, #PRUNE_ST_FLAGS]
    ldr     x3, [x1, #PRUNE_ST_FLAGS]
    tbz     x3, #0, .Lpsm_after_span         /* batch did not run -> preserve dst span */
    ldp     x4, x5, [x1, #PRUNE_ST_START_BLK]
    tbz     x2, #0, .Lpsm_set_span           /* dst not yet run -> adopt batch span */
    ldp     x6, x7, [x0, #PRUNE_ST_START_BLK]
    cmp     x6, x4
    csel    x4, x6, x4, ls                   /* min(dst.start, b.start) */
    cmp     x7, x5
    csel    x5, x7, x5, hs                   /* max(dst.end, b.end) */
.Lpsm_set_span:
    stp     x4, x5, [x0, #PRUNE_ST_START_BLK]
.Lpsm_after_span:
    ldp     x4, x5, [x0, #PRUNE_ST_TARGET_BLK]
    ldp     x6, x7, [x1, #PRUNE_ST_TARGET_BLK]
    cmp     x4, x6
    csel    x4, x4, x6, hs                   /* max(target_block) */
    adds    x5, x5, x7
    csinv   x5, x5, xzr, cc                  /* sat_add(blocks_pruned) */
    stp     x4, x5, [x0, #PRUNE_ST_TARGET_BLK]
    ldp     x4, x5, [x0, #PRUNE_ST_BATCHES]
    ldp     x6, x7, [x1, #PRUNE_ST_BATCHES]
    adds    x4, x4, x6
    csinv   x4, x4, xzr, cc                  /* sat_add(batches_executed) */
    adds    x5, x5, x7
    csinv   x5, x5, xzr, cc                  /* sat_add(hist_entries_pruned) */
    stp     x4, x5, [x0, #PRUNE_ST_BATCHES]
    ldp     x4, x5, [x0, #PRUNE_ST_TRIE_PRUNED]
    ldp     x6, x7, [x1, #PRUNE_ST_TRIE_PRUNED]
    adds    x4, x4, x6
    csinv   x4, x4, xzr, cc                  /* sat_add(trie_entries_pruned) */
    adds    x5, x5, x7
    csinv   x5, x5, xzr, cc                  /* sat_add(total_entries_pruned) */
    stp     x4, x5, [x0, #PRUNE_ST_TRIE_PRUNED]
    ldr     x4, [x0, #PRUNE_ST_DURATION_NS]
    ldp     x6, x7, [x1, #PRUNE_ST_DURATION_NS]
    adds    x4, x4, x6
    csinv   x4, x4, xzr, cc                  /* sat_add(duration_ns) */
    stp     x4, x7, [x0, #PRUNE_ST_DURATION_NS] /* duration_ns, latest dead_wal_bytes */
    orr     x2, x2, x3                       /* dst.flags |= batch.flags */
    ldr     x9, [x1, #PRUNE_ST_REMAINING]
    stp     x2, x9, [x0, #PRUNE_ST_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lpsm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_stats_merge

/* 5. i64 mako_db_pruner_init(MakoHistoryPruner *p, MakoProofHistory *hist,
 *                            MakoTrieHistory *trie_hist, MakoKvStore *kv,
 *                            const IoVtable *io, const MakoPruneConfig *cfg) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_init
    cbz     x0, .Lpri_inv_fast
    cbz     x5, .Lpri_inv_fast
    orr     x9, x1, x2
    cbz     x9, .Lpri_inv_fast               /* at least one of hist or trie_hist required */
    cbz     x3, .Lpri_kv_ok
    cbz     x1, .Lpri_inv_fast               /* kv WAL backing requires hist != NULL */
.Lpri_kv_ok:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* p */
    mov     x20, x1                          /* hist */
    mov     x21, x2                          /* trie_hist */
    mov     x22, x3                          /* kv */
    mov     x23, x4                          /* io */
    mov     x24, x5                          /* cfg */
    mov     x0, x24
    bl      SYM(mako_db_pruner_cfg_validate)
    cbnz    x0, .Lpri_ret
    stp     x20, x21, [x19, #PRUNE_HIST]
    stp     x22, x23, [x19, #PRUNE_KV]
    ldp     x9, x10, [x24, #PRUNE_CFG_RETENTION]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_RETENTION)]
    ldp     x9, x10, [x24, #PRUNE_CFG_MIN_BLOCKS]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_MIN_BLOCKS)]
    ldp     x9, x10, [x24, #PRUNE_CFG_MIN_TIME_NS]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_MIN_TIME_NS)]
    ldp     x9, x10, [x24, #PRUNE_CFG_FLOOR_PIN]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_FLOOR_PIN)]
    stp     xzr, xzr, [x19, #PRUNE_HAS_RUN]
    stp     xzr, xzr, [x19, #PRUNE_LAST_NS]
    stp     xzr, xzr, [x19, #PRUNE_TOTAL_RUNS]
    stp     xzr, xzr, [x19, #PRUNE_TOTAL_BLOCKS]
    stp     xzr, xzr, [x19, #PRUNE_TOTAL_TRIE]
    stp     xzr, xzr, [x19, #PRUNE_PAUSED]
    mov     x0, #MAKO_OK
.Lpri_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lpri_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_init

/* 6. i64 mako_db_pruner_set_floor_pin(MakoHistoryPruner *p, u64 pin_block) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_set_floor_pin
    cbz     x0, .Lpfp_inv
    ldr     x2, [x0, #(PRUNE_CFG + PRUNE_CFG_FLAGS)]
    orr     x2, x2, #PRUNE_CFG_F_FLOOR_PIN
    stp     x1, x2, [x0, #(PRUNE_CFG + PRUNE_CFG_FLOOR_PIN)]
    mov     x0, #MAKO_OK
    ret
.Lpfp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_set_floor_pin

/* 7. i64 mako_db_pruner_clear_floor_pin(MakoHistoryPruner *p) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_clear_floor_pin
    cbz     x0, .Lpcf_inv
    ldr     x2, [x0, #(PRUNE_CFG + PRUNE_CFG_FLAGS)]
    bic     x2, x2, #PRUNE_CFG_F_FLOOR_PIN
    stp     xzr, x2, [x0, #(PRUNE_CFG + PRUNE_CFG_FLOOR_PIN)]
    mov     x0, #MAKO_OK
    ret
.Lpcf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_clear_floor_pin

/* 8. i64 mako_db_pruner_set_paused(MakoHistoryPruner *p, u64 paused) -> OK|INVALID. */
FN_BEGIN mako_db_pruner_set_paused
    cbz     x0, .Lpsp_inv
    cmp     x1, #0
    cset    x2, ne
    str     x2, [x0, #PRUNE_PAUSED]
    mov     x0, #MAKO_OK
    ret
.Lpsp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_set_paused

/* 9. i64 mako_db_pruner_set_config(MakoHistoryPruner *p, const MakoPruneConfig *cfg) -> OK|INV. */
FN_BEGIN mako_db_pruner_set_config
    cbz     x0, .Lpsc_inv_fast
    cbz     x1, .Lpsc_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    bl      SYM(mako_db_pruner_cfg_validate)
    cbnz    x0, .Lpsc_ret
    ldp     x9, x10, [x20, #PRUNE_CFG_RETENTION]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_RETENTION)]
    ldp     x9, x10, [x20, #PRUNE_CFG_MIN_BLOCKS]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_MIN_BLOCKS)]
    ldp     x9, x10, [x20, #PRUNE_CFG_MIN_TIME_NS]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_MIN_TIME_NS)]
    ldp     x9, x10, [x20, #PRUNE_CFG_FLOOR_PIN]
    stp     x9, x10, [x19, #(PRUNE_CFG + PRUNE_CFG_FLOOR_PIN)]
    mov     x0, #MAKO_OK
.Lpsc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lpsc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_set_config

/* 10. u64 mako_db_pruner_now_ns(const MakoHistoryPruner *p) -> deterministic ns (0 if no io). */
FN_BEGIN mako_db_pruner_now_ns
    cbz     x0, .Lpn_zero
    ldr     x9, [x0, #PRUNE_IO]
    cbz     x9, .Lpn_zero
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9
    bl      SYM(mako_io_clock_ns)
    ldp     x29, x30, [sp], #16
    ret
.Lpn_zero:
    mov     x0, #0
    ret
FN_END mako_db_pruner_now_ns

/* 11. i64 mako_db_pruner_effective_window(const MakoHistoryPruner *p, MakoPruneWindow *out)
 *       -> OK|INVALID. Computes joint safe ProofWindow across attached hist & trie_hist. */
FN_BEGIN mako_db_pruner_effective_window
    cbz     x0, .Lpew_inv
    cbz     x1, .Lpew_inv
    ldp     x2, x3, [x0, #PRUNE_HIST]        /* x2=hist, x3=trie_hist */
    orr     x4, x2, x3
    cbz     x4, .Lpew_inv
    ldr     x4, [x0, #(PRUNE_CFG + PRUNE_CFG_FLAGS)]
    mov     x5, #0                           /* h_earl */
    mov     x6, #0                           /* h_lat */
    mov     x7, #0                           /* h_has */
    cbz     x2, .Lpew_read_trie
    ldr     x5, [x2, #HIST_EARLIEST]
    ldp     x6, x7, [x2, #HIST_LATEST]       /* x6=h_lat, x7=h_has */
    cbz     x7, .Lpew_read_trie
    cmp     x5, x6
    b.hi    .Lpew_inv
.Lpew_read_trie:
    mov     x9, #0                           /* t_earl */
    mov     x10, #0                          /* t_lat */
    mov     x11, #0                          /* t_has */
    cbz     x3, .Lpew_combine
    ldp     x9, x10, [x3, #THIST_EARLIEST]   /* x9=t_earl, x10=t_lat */
    ldr     x11, [x3, #THIST_HAS_WIN]        /* x11=t_has */
    cbz     x11, .Lpew_combine
    cmp     x9, x10
    b.hi    .Lpew_inv
.Lpew_combine:
    cbz     x7, .Lpew_no_hist
    cbz     x11, .Lpew_hist_only
    /* Both hist and trie_hist have active windows. */
    cmp     x5, x9
    csel    x12, x5, x9, ls                  /* earliest = min(h_earl, t_earl) */
    cmp     x6, x10
    csel    x13, x6, x10, ls                 /* latest = min(h_lat, t_lat) */
    cmp     x12, x13
    b.hi    .Lpew_inv                        /* disjoint windows */
    mov     x14, #(PRUNE_WIN_F_HIST | PRUNE_WIN_F_TRIE)
    cmp     x5, x9
    b.ne    .Lpew_mark_mm
    cmp     x6, x10
    b.eq    .Lpew_chk_strict
.Lpew_mark_mm:
    orr     x14, x14, #PRUNE_WIN_F_MISMATCH
.Lpew_chk_strict:
    tbz     x4, #1, .Lpew_store_yes          /* PRUNE_CFG_F_STRICT_SYNC bit 1 */
    cmp     x6, x10
    b.ne    .Lpew_inv
    b       .Lpew_store_yes
.Lpew_hist_only:
    cbz     x3, .Lpew_ho_ok
    tbnz    x4, #1, .Lpew_inv                /* strict sync: trie attached but uninitialized */
.Lpew_ho_ok:
    mov     x12, x5
    mov     x13, x6
    mov     x14, #PRUNE_WIN_F_HIST
    b       .Lpew_store_yes
.Lpew_no_hist:
    cbz     x11, .Lpew_empty
    cbz     x2, .Lpew_to_ok
    tbnz    x4, #1, .Lpew_inv                /* strict sync: hist attached but uninitialized */
.Lpew_to_ok:
    mov     x12, x9
    mov     x13, x10
    mov     x14, #PRUNE_WIN_F_TRIE
.Lpew_store_yes:
    mov     x15, #1
    stp     x12, x13, [x1, #PRUNE_WIN_EARLIEST]
    stp     x15, x14, [x1, #PRUNE_WIN_HAS]
    mov     x0, #MAKO_OK
    ret
.Lpew_empty:
    stp     xzr, xzr, [x1, #PRUNE_WIN_EARLIEST]
    stp     xzr, xzr, [x1, #PRUNE_WIN_HAS]
    mov     x0, #MAKO_OK
    ret
.Lpew_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_effective_window

/* 12. u64 mako_db_pruner_target_earliest(u64 latest_block, u64 retention_blocks)
 *       -> saturating_sub(latest_block, retention_blocks). Pure leaf. */
FN_BEGIN mako_db_pruner_target_earliest
    subs    x2, x0, x1
    csel    x0, x2, xzr, hs
    ret
FN_END mako_db_pruner_target_earliest

/* 13. u64 mako_db_pruner_batch_end(u64 current_earliest, u64 target_block, u64 batch_size)
 *       -> min(saturating_add(current_earliest, batch_size), target_block). Pure leaf. */
FN_BEGIN mako_db_pruner_batch_end
    adds    x3, x0, x2
    csinv   x3, x3, xzr, cc                  /* sat_add(cur, batch_size) */
    cmp     x3, x1
    csel    x0, x3, x1, ls
    ret
FN_END mako_db_pruner_batch_end

/* 14. i64 mako_db_pruner_plan(const MakoHistoryPruner *p, MakoPrunePlan *plan) -> OK|INVALID.
 *     Computes bounded target, floor-pin clamp, and max_blocks_per_run cap without mutation. */
FN_BEGIN mako_db_pruner_plan
    cbz     x0, .Lpp_inv_fast
    cbz     x1, .Lpp_inv_fast
    ldr     x9, [x0, #(PRUNE_CFG + PRUNE_CFG_RETENTION)]
    ldr     x10, [x0, #(PRUNE_CFG + PRUNE_CFG_MAX_PER_RUN)]
    ldp     x11, x12, [x0, #(PRUNE_CFG + PRUNE_CFG_FLOOR_PIN)] /* x11=pin, x12=cfg_flags */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: MakoPruneWindow win (32B) */
    mov     x19, x1                          /* plan */
    mov     x20, x9                          /* retention */
    mov     x21, x10                         /* max_per_run */
    mov     x22, x11                         /* floor_pin */
    mov     x23, x12                         /* cfg_flags */
    add     x1, sp, #64
    bl      SYM(mako_db_pruner_effective_window)
    cbnz    x0, .Lpp_ret
    ldp     x9, x10, [sp, #(64 + PRUNE_WIN_EARLIEST)] /* x9=earl, x10=lat */
    ldr     x11, [sp, #(64 + PRUNE_WIN_HAS)]
    cbz     x11, .Lpp_empty
    mov     x24, x9                          /* save earl across leaf helper */
    mov     x0, x10                          /* latest */
    mov     x1, x20                          /* retention */
    bl      SYM(mako_db_pruner_target_earliest)
    /* x0 = raw_target; restore x10=lat from win (or compute before) */
    ldr     x10, [sp, #(64 + PRUNE_WIN_LATEST)]
    mov     x12, #0                          /* plan_flags */
    tbz     x23, #0, .Lpp_no_pin             /* PRUNE_CFG_F_FLOOR_PIN */
    cmp     x0, x22
    b.ls    .Lpp_no_pin
    mov     x0, x22                          /* full_target = floor_pin */
    orr     x12, x12, #PRUNE_OUT_F_PIN_CLAMPED
.Lpp_no_pin:
    /* x24=earl, x0=full_target, x10=latest, x12=plan_flags */
    cmp     x24, x0
    b.hs    .Lpp_up_to_date
    mov     x13, x0                          /* run_end = full_target */
    mov     x14, #0                          /* remaining = 0 */
    cbz     x21, .Lpp_needed
    adds    x15, x24, x21
    csinv   x15, x15, xzr, cc                /* sat_add(earl, max_per_run) */
    cmp     x15, x0
    b.hs    .Lpp_needed
    mov     x13, x15                         /* run_end = capped */
    sub     x14, x0, x15                     /* remaining = full_target - run_end */
    orr     x12, x12, #PRUNE_OUT_F_CAPPED
.Lpp_needed:
    orr     x12, x12, #PRUNE_PLAN_F_NEEDED
    stp     x24, x13, [x19, #PRUNE_PLAN_START]
    stp     x0, x10, [x19, #PRUNE_PLAN_FULL_TARGET]
    stp     x14, x12, [x19, #PRUNE_PLAN_REMAINING]
    mov     x0, #MAKO_OK
    b       .Lpp_ret
.Lpp_up_to_date:
    stp     x24, x24, [x19, #PRUNE_PLAN_START]
    stp     x0, x10, [x19, #PRUNE_PLAN_FULL_TARGET]
    stp     xzr, x12, [x19, #PRUNE_PLAN_REMAINING]
    mov     x0, #MAKO_OK
    b       .Lpp_ret
.Lpp_empty:
    stp     xzr, xzr, [x19, #PRUNE_PLAN_START]
    stp     xzr, xzr, [x19, #PRUNE_PLAN_FULL_TARGET]
    stp     xzr, xzr, [x19, #PRUNE_PLAN_REMAINING]
    mov     x0, #MAKO_OK
.Lpp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lpp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_plan

/* 15. i64 mako_db_pruner_should_run(const MakoHistoryPruner *p, u64 now_ns)
 *       -> 1 (should run) | 0 (skip) | INVALID. Enforces pause, backlog, block & time cadence. */
FN_BEGIN mako_db_pruner_should_run
    cbz     x0, .Lpsr2_inv_fast
    ldr     x9, [x0, #PRUNE_PAUSED]
    cbnz    x9, .Lpsr2_no_fast
    ldr     x10, [x0, #(PRUNE_CFG + PRUNE_CFG_MIN_BLOCKS)]
    ldr     x11, [x0, #(PRUNE_CFG + PRUNE_CFG_MIN_TIME_NS)]
    ldp     x12, x13, [x0, #PRUNE_HAS_RUN]   /* x12=has_run, x13=last_head */
    ldr     x14, [x0, #PRUNE_LAST_NS]        /* x14=last_ns */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#111]: MakoPrunePlan plan (48B) */
    mov     x19, x1                          /* now_ns */
    mov     x20, x10                         /* min_blocks */
    mov     x21, x11                         /* min_time_ns */
    mov     x22, x12                         /* has_run */
    mov     x23, x13                         /* last_head */
    mov     x24, x14                         /* last_ns */
    add     x1, sp, #64
    bl      SYM(mako_db_pruner_plan)
    cbnz    x0, .Lpsr2_ret
    ldr     x9, [sp, #(64 + PRUNE_PLAN_FLAGS)]
    tbz     x9, #0, .Lpsr2_no                /* PRUNE_PLAN_F_NEEDED == 0 */
    cbz     x22, .Lpsr2_yes                  /* first run bypasses interval throttle */
    cbz     x20, .Lpsr2_chk_time
    ldr     x10, [sp, #(64 + PRUNE_PLAN_LATEST)]
    subs    x11, x10, x23
    csel    x11, x11, xzr, hs                /* sat_sub(latest, last_head) */
    cmp     x11, x20
    b.lo    .Lpsr2_no
.Lpsr2_chk_time:
    cbz     x21, .Lpsr2_yes
    subs    x11, x19, x24
    csel    x11, x11, xzr, hs                /* sat_sub(now_ns, last_ns) */
    cmp     x11, x21
    b.lo    .Lpsr2_no
.Lpsr2_yes:
    mov     x0, #1
    b       .Lpsr2_ret
.Lpsr2_no:
    mov     x0, #0
.Lpsr2_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lpsr2_no_fast:
    mov     x0, #0
    ret
.Lpsr2_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_should_run

/* 16. i64 mako_db_pruner_prune_hist_step(MakoHistoryPruner *p, u64 batch_end)
 *       -> entries_pruned (>= 0) or < 0 error. Uses WAL-backed pruner when kv != NULL. */
FN_BEGIN mako_db_pruner_prune_hist_step
    cbz     x0, .Lphs_inv_fast
    ldr     x9, [x0, #PRUNE_HIST]
    ldr     x10, [x0, #PRUNE_KV]
    cbz     x9, .Lphs_zero_fast
    ldr     x11, [x9, #HIST_HAS_WIN]
    cbz     x11, .Lphs_zero_fast
    ldr     x12, [x9, #HIST_EARLIEST]
    cmp     x1, x12
    b.ls    .Lphs_zero_fast
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x10, .Lphs_mem_only
    mov     x2, x1                           /* min_block */
    mov     x1, x9                           /* h */
    mov     x0, x10                          /* kv */
    bl      SYM(mako_db_hist_persist_prune_before)
    b       .Lphs_ret
.Lphs_mem_only:
    mov     x0, x9                           /* h */
    bl      SYM(mako_hist_prune_before)
.Lphs_ret:
    ldp     x29, x30, [sp], #16
    ret
.Lphs_zero_fast:
    mov     x0, #0
    ret
.Lphs_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_prune_hist_step

/* 17. i64 mako_db_pruner_prune_trie_step(MakoHistoryPruner *p, u64 batch_end)
 *       -> entries_pruned (>= 0) or < 0 error. Prunes attached MakoTrieHistory if behind. */
FN_BEGIN mako_db_pruner_prune_trie_step
    cbz     x0, .Lpts_inv_fast
    ldr     x9, [x0, #PRUNE_TRIE_HIST]
    cbz     x9, .Lpts_zero_fast
    ldr     x11, [x9, #THIST_HAS_WIN]
    cbz     x11, .Lpts_zero_fast
    ldr     x12, [x9, #THIST_EARLIEST]
    cmp     x1, x12
    b.ls    .Lpts_zero_fast
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9                           /* h */
    bl      SYM(mako_trie_hist_prune_before)
    ldp     x29, x30, [sp], #16
    ret
.Lpts_zero_fast:
    mov     x0, #0
    ret
.Lpts_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_prune_trie_step

/* 18. i64 mako_db_pruner_prune_batch(MakoHistoryPruner *p, u64 start_block, u64 end_block,
 *                                    MakoPruneRunStats *out) -> OK|err.
 *     Executes one bounded prune batch across hist (and kv) + trie_hist with safety checks. */
FN_BEGIN mako_db_pruner_prune_batch
    cbz     x0, .Lppb_inv_fast
    cbz     x3, .Lppb_inv_fast
    cmp     x2, x1
    b.ls    .Lppb_inv_fast                   /* require end_block > start_block */
    ldp     x9, x10, [x0, #(PRUNE_CFG + PRUNE_CFG_FLOOR_PIN)]
    tbz     x10, #0, .Lppb_pin_ok
    cmp     x2, x9
    b.hi    .Lppb_inv_fast                   /* safety: refuse pruning past floor_pin */
.Lppb_pin_ok:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#111]: MakoPruneWindow win (32B) */
    mov     x19, x0                          /* p */
    mov     x20, x1                          /* start_block */
    mov     x21, x2                          /* end_block */
    mov     x22, x3                          /* out */
    add     x1, sp, #80
    bl      SYM(mako_db_pruner_effective_window)
    cbnz    x0, .Lppb_ret
    ldr     x9, [sp, #(80 + PRUNE_WIN_HAS)]
    cbz     x9, .Lppb_inv
    ldr     x10, [sp, #(80 + PRUNE_WIN_LATEST)]
    cmp     x21, x10
    b.hi    .Lppb_inv                        /* safety: refuse pruning past effective latest */
    mov     x0, x19
    bl      SYM(mako_db_pruner_now_ns)
    mov     x23, x0                          /* t0 */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_pruner_prune_hist_step)
    cmp     x0, #0
    b.lt    .Lppb_ret
    mov     x24, x0                          /* hist_pruned */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_pruner_prune_trie_step)
    cmp     x0, #0
    b.lt    .Lppb_ret
    mov     x25, x0                          /* trie_pruned */
    mov     x0, x19
    bl      SYM(mako_db_pruner_now_ns)
    subs    x9, x0, x23
    csel    x9, x9, xzr, hs                  /* duration_ns = sat_sub(t1, t0) */
    sub     x10, x21, x20                    /* blocks_pruned = end - start */
    mov     x11, #1                          /* batches = 1 */
    adds    x12, x24, x25
    csinv   x12, x12, xzr, cc                /* total_entries = sat_add(h, t) */
    mov     x13, #PRUNE_OUT_F_RAN
    stp     x20, x21, [x22, #PRUNE_ST_START_BLK]
    stp     x21, x10, [x22, #PRUNE_ST_TARGET_BLK]
    stp     x11, x24, [x22, #PRUNE_ST_BATCHES]
    stp     x25, x12, [x22, #PRUNE_ST_TRIE_PRUNED]
    stp     x9, xzr, [x22, #PRUNE_ST_DURATION_NS]
    stp     x13, xzr, [x22, #PRUNE_ST_FLAGS]
    ldr     x14, [x19, #PRUNE_WATERMARK]
    cmp     x14, x21
    csel    x14, x14, x21, hs
    str     x14, [x19, #PRUNE_WATERMARK]
    mov     x0, #MAKO_OK
    b       .Lppb_ret
.Lppb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lppb_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lppb_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_prune_batch

/* 19. i64 mako_db_pruner_check_compaction(const MakoHistoryPruner *p, u64 *dead_bytes_out)
 *       -> 1 (compaction due) | 0 (not due) | INVALID. */
FN_BEGIN mako_db_pruner_check_compaction
    cbz     x0, .Lpcc_inv_fast
    ldr     x9, [x0, #PRUNE_KV]
    ldr     x10, [x0, #(PRUNE_CFG + PRUNE_CFG_COMPACT_THR)]
    cbz     x9, .Lpcc_none_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                          /* dead_bytes_out */
    mov     x20, x10                         /* compact_thresh */
    mov     x0, x9                           /* kv */
    bl      SYM(mako_kv_dead_bytes)
    cbz     x19, .Lpcc_no_store
    str     x0, [x19]
.Lpcc_no_store:
    cbz     x20, .Lpcc_no
    cmp     x0, x20
    cset    x0, hs
    b       .Lpcc_ret
.Lpcc_no:
    mov     x0, #0
.Lpcc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lpcc_none_fast:
    cbz     x1, .Lpcc_zero_ret
    str     xzr, [x1]
.Lpcc_zero_ret:
    mov     x0, #0
    ret
.Lpcc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_check_compaction

/* 20. i64 mako_db_pruner_record_run(MakoHistoryPruner *p, const MakoPruneRunStats *st,
 *                                   u64 latest_block, u64 now_ns) -> OK|INVALID. Pure leaf. */
FN_BEGIN mako_db_pruner_record_run
    cbz     x0, .Lprr_inv
    cbz     x1, .Lprr_inv
    mov     x4, #1
    stp     x4, x2, [x0, #PRUNE_HAS_RUN]     /* has_run=1, last_run_head=latest */
    ldr     x5, [x0, #PRUNE_WATERMARK]
    ldr     x6, [x1, #PRUNE_ST_END_BLK]
    cmp     x5, x6
    csel    x5, x5, x6, hs                   /* watermark = max(watermark, end_block) */
    stp     x3, x5, [x0, #PRUNE_LAST_NS]     /* last_run_ns=now_ns, last_watermark */
    ldp     x7, x9, [x0, #PRUNE_TOTAL_RUNS]  /* x7=total_runs, x9=total_batches */
    ldr     x10, [x1, #PRUNE_ST_BATCHES]
    adds    x7, x7, #1
    csinv   x7, x7, xzr, cc
    adds    x9, x9, x10
    csinv   x9, x9, xzr, cc
    stp     x7, x9, [x0, #PRUNE_TOTAL_RUNS]
    ldp     x7, x9, [x0, #PRUNE_TOTAL_BLOCKS]
    ldr     x10, [x1, #PRUNE_ST_BLOCKS_PRUNED]
    ldr     x11, [x1, #PRUNE_ST_HIST_PRUNED]
    adds    x7, x7, x10
    csinv   x7, x7, xzr, cc
    adds    x9, x9, x11
    csinv   x9, x9, xzr, cc
    stp     x7, x9, [x0, #PRUNE_TOTAL_BLOCKS]
    ldr     x7, [x0, #PRUNE_TOTAL_TRIE]
    ldr     x10, [x1, #PRUNE_ST_TRIE_PRUNED]
    adds    x7, x7, x10
    csinv   x7, x7, xzr, cc
    str     x7, [x0, #PRUNE_TOTAL_TRIE]
    mov     x0, #MAKO_OK
    ret
.Lprr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_record_run

/* 21. i64 mako_db_pruner_exec_batches(MakoHistoryPruner *p, u64 cur, u64 run_end,
 *                                     u64 batch_size, MakoPruneRunStats *out) -> OK|err.
 *     Bounded loop advancing cur -> run_end in increments of <= batch_size (batch_size >= 1). */
FN_BEGIN mako_db_pruner_exec_batches
    cbz     x0, .Lpeb_inv_fast
    cbz     x3, .Lpeb_inv_fast
    cbz     x4, .Lpeb_inv_fast
    cmp     x1, x2
    b.hi    .Lpeb_inv_fast
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#159]: MakoPruneRunStats batch_st (96B) */
    mov     x19, x0                          /* p */
    mov     x20, x1                          /* cur */
    mov     x21, x2                          /* run_end */
    mov     x22, x3                          /* batch_size (>= 1) */
    mov     x23, x4                          /* out */
.Lpeb_loop:
    cmp     x20, x21
    b.hs    .Lpeb_ok
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_db_pruner_batch_end)
    mov     x24, x0                          /* batch_end (cur < batch_end <= run_end) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    add     x3, sp, #64
    bl      SYM(mako_db_pruner_prune_batch)
    cbnz    x0, .Lpeb_ret
    mov     x0, x23
    add     x1, sp, #64
    bl      SYM(mako_db_pruner_stats_merge)
    cbnz    x0, .Lpeb_ret
    mov     x20, x24
    b       .Lpeb_loop
.Lpeb_ok:
    mov     x0, #MAKO_OK
.Lpeb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lpeb_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_exec_batches

/* 22a. i64 mako_db_pruner_apply_compaction_flag(const MakoHistoryPruner *p, MakoPruneRunStats *out)
 *        -> OK|err. Populates out->dead_wal_bytes and sets PRUNE_OUT_F_COMPACT_DUE if >= thresh. */
FN_BEGIN mako_db_pruner_apply_compaction_flag
    cbz     x0, .Lpac_inv_fast
    cbz     x1, .Lpac_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32]: u64 dead_bytes */
    mov     x19, x1                          /* out */
    add     x1, sp, #32
    bl      SYM(mako_db_pruner_check_compaction)
    cmp     x0, #0
    b.lt    .Lpac_ret
    ldr     x9, [sp, #32]
    str     x9, [x19, #PRUNE_ST_DEAD_WAL]
    cbz     x0, .Lpac_ok
    ldr     x10, [x19, #PRUNE_ST_FLAGS]
    orr     x10, x10, #PRUNE_OUT_F_COMPACT_DUE
    str     x10, [x19, #PRUNE_ST_FLAGS]
.Lpac_ok:
    mov     x0, #MAKO_OK
.Lpac_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpac_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_apply_compaction_flag

/* 22b. i64 mako_db_pruner_run(MakoHistoryPruner *p, MakoPruneRunStats *out) -> OK|err.
 *      Executes one bounded retention prune pass matching base/base BaseProofStoragePruner. */
FN_BEGIN mako_db_pruner_run
    cbz     x0, .Lpr_inv_fast
    cbz     x1, .Lpr_inv_fast
    ldr     x9, [x0, #PRUNE_PAUSED]
    ldr     x10, [x0, #(PRUNE_CFG + PRUNE_CFG_BATCH_SIZE)]
    cbz     x10, .Lpr_inv_fast
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#143]: MakoPrunePlan plan (48B) */
    mov     x19, x0                          /* p */
    mov     x20, x1                          /* out */
    mov     x21, x9                          /* paused */
    mov     x22, x10                         /* batch_size (>= 1) */
    mov     x0, x20
    bl      SYM(mako_db_pruner_stats_reset)
    cbnz    x0, .Lpr_ret
    cbnz    x21, .Lpr_skip_paused
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_db_pruner_plan)
    cbnz    x0, .Lpr_ret
    ldp     x23, x24, [sp, #(96 + PRUNE_PLAN_START)]       /* x23=start, x24=run_end */
    ldp     x25, x26, [sp, #(96 + PRUNE_PLAN_FULL_TARGET)] /* x25=full_target, x26=latest */
    ldp     x27, x28, [sp, #(96 + PRUNE_PLAN_REMAINING)]   /* x27=remaining, x28=plan_flags */
    tbz     x28, #0, .Lpr_skip_plan
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, x22
    mov     x4, x20
    bl      SYM(mako_db_pruner_exec_batches)
    cbnz    x0, .Lpr_ret
    mov     x11, #(PRUNE_OUT_F_CAPPED | PRUNE_OUT_F_PIN_CLAMPED)
    and     x11, x28, x11
    str     x25, [x20, #PRUNE_ST_TARGET_BLK]
    str     x27, [x20, #PRUNE_ST_REMAINING]
    ldr     x12, [x20, #PRUNE_ST_FLAGS]
    orr     x12, x12, x11
    str     x12, [x20, #PRUNE_ST_FLAGS]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_pruner_apply_compaction_flag)
    cbnz    x0, .Lpr_ret
    mov     x0, x19
    bl      SYM(mako_db_pruner_now_ns)
    mov     x3, x0                           /* now_ns */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x26                          /* latest */
    bl      SYM(mako_db_pruner_record_run)
    b       .Lpr_ret
.Lpr_skip_plan:
    and     x9, x28, #PRUNE_OUT_F_PIN_CLAMPED
    orr     x9, x9, #PRUNE_OUT_F_SKIPPED
    stp     x23, x23, [x20, #PRUNE_ST_START_BLK]
    str     x25, [x20, #PRUNE_ST_TARGET_BLK]
    str     x9, [x20, #PRUNE_ST_FLAGS]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_pruner_apply_compaction_flag)
    cbnz    x0, .Lpr_ret
    b       .Lpr_bump_skip
.Lpr_skip_paused:
    mov     x9, #PRUNE_OUT_F_SKIPPED
    str     x9, [x20, #PRUNE_ST_FLAGS]
.Lpr_bump_skip:
    ldr     x10, [x19, #PRUNE_TOTAL_SKIPS]
    adds    x10, x10, #1
    csinv   x10, x10, xzr, cc
    str     x10, [x19, #PRUNE_TOTAL_SKIPS]
    mov     x0, #MAKO_OK
.Lpr_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lpr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_run

/* 23. i64 mako_db_pruner_tick(MakoHistoryPruner *p, MakoPruneRunStats *out) -> OK|err.
 *     Periodic / block-event scheduler tick matching base/base BaseProofStoragePrunerTask. */
FN_BEGIN mako_db_pruner_tick
    cbz     x0, .Lptk_inv_fast
    cbz     x1, .Lptk_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* p */
    mov     x20, x1                          /* out */
    bl      SYM(mako_db_pruner_now_ns)
    mov     x1, x0                           /* now_ns */
    mov     x0, x19
    bl      SYM(mako_db_pruner_should_run)
    cmp     x0, #0
    b.lt    .Lptk_ret
    cbz     x0, .Lptk_skip
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_pruner_run)
    b       .Lptk_ret
.Lptk_skip:
    mov     x0, x20
    bl      SYM(mako_db_pruner_stats_reset)
    cbnz    x0, .Lptk_ret
    mov     x9, #PRUNE_OUT_F_SKIPPED
    str     x9, [x20, #PRUNE_ST_FLAGS]
    ldr     x10, [x19, #PRUNE_TOTAL_SKIPS]
    adds    x10, x10, #1
    csinv   x10, x10, xzr, cc
    str     x10, [x19, #PRUNE_TOTAL_SKIPS]
    mov     x0, #MAKO_OK
.Lptk_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lptk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_tick

/* 24. i64 mako_db_pruner_verify_window_safety(const MakoHistoryPruner *p) -> OK|INVALID.
 *     Audits config validity, store capacity/window bounds, and watermark monotonicity. */
FN_BEGIN mako_db_pruner_verify_window_safety
    cbz     x0, .Lpvs_inv_fast
    ldp     x9, x10, [x0, #PRUNE_HIST]       /* x9=hist, x10=trie_hist */
    cbz     x9, .Lpvs_chk_trie_fast
    ldp     x14, x15, [x9, #HIST_CAP]        /* x14=cap, x15=len */
    cmp     x15, x14
    b.hi    .Lpvs_inv_fast
.Lpvs_chk_trie_fast:
    cbz     x10, .Lpvs_chk_body
    ldp     x14, x15, [x10, #THIST_CAP]      /* x14=cap, x15=len */
    cmp     x15, x14
    b.hi    .Lpvs_inv_fast
.Lpvs_chk_body:
    ldr     x11, [x0, #PRUNE_HAS_RUN]        /* x11=has_run */
    ldr     x13, [x0, #PRUNE_WATERMARK]      /* x13=watermark */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#79]: MakoPruneWindow win (32B) */
    mov     x19, x0                          /* p */
    mov     x20, x11                         /* has_run */
    mov     x21, x13                         /* watermark */
    add     x0, x19, #PRUNE_CFG
    bl      SYM(mako_db_pruner_cfg_validate)
    cbnz    x0, .Lpvs_ret
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_db_pruner_effective_window)
    cbnz    x0, .Lpvs_ret
    ldr     x9, [sp, #(48 + PRUNE_WIN_HAS)]
    cbz     x9, .Lpvs_ok
    cbz     x20, .Lpvs_ok
    ldr     x10, [sp, #(48 + PRUNE_WIN_LATEST)]
    cmp     x21, x10
    b.hi    .Lpvs_inv                        /* watermark must never exceed effective latest */
.Lpvs_ok:
    mov     x0, #MAKO_OK
    b       .Lpvs_ret
.Lpvs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpvs_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpvs_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_verify_window_safety

/* 25. i64 mako_db_pruner_backlog(const MakoHistoryPruner *p, u64 *backlog_out) -> OK|INVALID.
 *     Returns total blocks currently eligible to be pruned (sat_sub(full_target, start)). */
FN_BEGIN mako_db_pruner_backlog
    cbz     x0, .Lpbl_inv_fast
    cbz     x1, .Lpbl_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#79]: MakoPrunePlan plan (48B) */
    mov     x19, x1                          /* backlog_out */
    add     x1, sp, #32
    bl      SYM(mako_db_pruner_plan)
    cbnz    x0, .Lpbl_ret
    ldr     x9, [sp, #(32 + PRUNE_PLAN_START)]
    ldr     x10, [sp, #(32 + PRUNE_PLAN_FULL_TARGET)]
    subs    x11, x10, x9
    csel    x11, x11, xzr, hs
    str     x11, [x19]
    mov     x0, #MAKO_OK
.Lpbl_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpbl_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_pruner_backlog
