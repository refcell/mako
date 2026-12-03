/* Unit & fuzz tests for stateful BatchQueue / BatchMux (src/consensus/derive/batch_queue.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

/* Frame layout on stack (8192 bytes, 16-byte aligned):
 *   [sp +   64]: BatchQueue bq (7040B -> ends at 7104)
 *   [sp + 7104]: RollupConfig cfg (320B -> ends at 7424)
 *   [sp + 7424]: L2BlockInfo parent (128B -> ends at 7552)
 *   [sp + 7552]: BlockInfo l1_a (80B -> ends at 7632)
 *   [sp + 7632]: BlockInfo l1_b (80B -> ends at 7712)
 *   [sp + 7712]: BlockInfo l1_c (80B -> ends at 7792)
 *   [sp + 7792]: SingleBatchView sb_in (96B -> ends at 7888)
 *   [sp + 7888]: SingleBatchView sb_out (96B -> ends at 7984)
 *   [sp + 7984]: PRNG state (32B -> ends at 8016)
 */
#define TF_CFG      0
#define TF_PAR      320
#define TF_L1A      448
#define TF_L1B      528
#define TF_L1C      608
#define TF_SBIN     688
#define TF_SBOUT    784
#define TF_PRNG     880
#define TF_BQ       1024
#define TF_SIZE     8192

FN_BEGIN mako_test_consensus_batch_queue
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    sub     sp, sp, #TF_SIZE

    /* Zero working area */
    mov     x0, sp
    mov     x1, #TF_SIZE
    bl      SYM(mako_bytes_zero)

    /* Setup RollupConfig: block_time=2, seq_window=4, max_seq_drift=600,
     * Holocene at ts=5000, Denim at ts=9000. */
    add     x19, sp, #TF_CFG
    mov     x0, #2
    str     x0, [x19, #RCFG_BLOCK_TIME]
    mov     x0, #4
    str     x0, [x19, #RCFG_SEQ_WINDOW_SIZE]
    mov     x0, #600
    str     x0, [x19, #RCFG_MAX_SEQ_DRIFT]
    mov     x0, #-1
    str     x0, [x19, #RCFG_FJORD_TIME]
    str     x0, [x19, #RCFG_GRANITE_TIME]
    str     x0, [x19, #RCFG_ISTHMUS_TIME]
    str     x0, [x19, #RCFG_JOVIAN_TIME]
    mov     x0, #5000
    str     x0, [x19, #RCFG_HOLOCENE_TIME]
    mov     x0, #9000
    str     x0, [x19, #RCFG_DENIM_TIME]

    /* Setup L1 blocks: l1_a(#10, ts=1000), l1_b(#11, ts=1012), l1_c(#15, ts=5000) */
    add     x20, sp, #TF_L1A
    mov     x0, #0xA1
    str     x0, [x20, #BINFO_HASH]
    mov     x0, #10
    str     x0, [x20, #BINFO_NUMBER]
    mov     x0, #1000
    str     x0, [x20, #BINFO_TIMESTAMP]

    add     x21, sp, #TF_L1B
    mov     x0, #0xB2
    str     x0, [x21, #BINFO_HASH]
    mov     x0, #11
    str     x0, [x21, #BINFO_NUMBER]
    mov     x0, #1012
    str     x0, [x21, #BINFO_TIMESTAMP]

    add     x22, sp, #TF_L1C
    mov     x0, #0xC3
    str     x0, [x22, #BINFO_HASH]
    mov     x0, #15
    str     x0, [x22, #BINFO_NUMBER]
    mov     x0, #5000
    str     x0, [x22, #BINFO_TIMESTAMP]

    /* Setup L2 parent: #100, ts=1000, hash=0x55, l1_origin=(#10, 0xA1) */
    add     x8, sp, #TF_PAR
    mov     x0, #0x55
    str     x0, [x8, #L2BINFO_HASH]
    mov     x0, #100
    str     x0, [x8, #L2BINFO_NUMBER]
    mov     x0, #1000
    str     x0, [x8, #L2BINFO_TIMESTAMP]
    mov     x0, #0xA1
    str     x0, [x8, #L2BINFO_L1_HASH]
    mov     x0, #10
    str     x0, [x8, #L2BINFO_L1_NUMBER]

    /* Test 1: init + mux_update fails before origin set, then reset seeds l1_blocks[0] */
    add     x0, sp, #TF_BQ
    bl      SYM(mako_bq_init)
    add     x0, sp, #TF_BQ
    mov     x1, x19
    bl      SYM(mako_bq_mux_update)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lfail

    add     x0, sp, #TF_BQ
    mov     x1, x20
    bl      SYM(mako_bq_reset)
    add     x0, sp, #TF_BQ
    mov     x1, x19
    bl      SYM(mako_bq_mux_update)
    cbnz    x0, .Lfail                      /* pre-Holocene => mode 0 */

    /* Test 2: add FUTURE batch (ts=1004, next_ts=1002) -> buffered (count=1) */
    add     x8, sp, #TF_SBIN
    mov     x0, #0x55
    str     x0, [x8, #SBATCH_PARENT_HASH]
    mov     x0, #0xA1
    str     x0, [x8, #SBATCH_EPOCH_HASH]
    mov     x0, #10
    str     x0, [x8, #SBATCH_EPOCH_NUM]
    mov     x0, #1004
    str     x0, [x8, #SBATCH_TIMESTAMP]
    add     x0, sp, #TF_BQ
    add     x1, sp, #TF_SBIN
    mov     x2, x19
    add     x3, sp, #TF_PAR
    bl      SYM(mako_bq_add_batch)
    cmp     x0, #MAKO_BATCH_FUTURE
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_BATCH_COUNT]
    cmp     x0, #1
    b.ne    .Lfail

    /* Test 3: add matching ACCEPT batch (ts=1002) -> count=2, then pop_next pops ts=1002
     * and retains ts=1004 in slot 0! */
    add     x8, sp, #TF_SBIN
    mov     x0, #1002
    str     x0, [x8, #SBATCH_TIMESTAMP]
    add     x0, sp, #TF_BQ
    add     x1, sp, #TF_SBIN
    mov     x2, x19
    add     x3, sp, #TF_PAR
    bl      SYM(mako_bq_add_batch)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lfail

    add     x0, sp, #TF_BQ
    mov     x1, x19
    add     x2, sp, #TF_PAR
    mov     x3, #0
    add     x4, sp, #TF_SBOUT
    bl      SYM(mako_bq_pop_next)
    cbnz    x0, .Lfail
    add     x8, sp, #TF_SBOUT
    ldr     x0, [x8, #SBATCH_TIMESTAMP]
    cmp     x0, #1002
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_BATCH_COUNT]
    cmp     x0, #1
    b.ne    .Lfail

    /* Test 4: advance parent to ts=1002 -> pop_next now accepts buffered ts=1004! */
    add     x8, sp, #TF_PAR
    mov     x0, #1002
    str     x0, [x8, #L2BINFO_TIMESTAMP]
    add     x0, sp, #TF_BQ
    mov     x1, x19
    add     x2, sp, #TF_PAR
    mov     x3, #0
    add     x4, sp, #TF_SBOUT
    bl      SYM(mako_bq_pop_next)
    cbnz    x0, .Lfail
    add     x8, sp, #TF_SBOUT
    ldr     x0, [x8, #SBATCH_TIMESTAMP]
    cmp     x0, #1004
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_BATCH_COUNT]
    cbnz    x0, .Lfail

    /* Test 5: Holocene mux transition retains l1_blocks, clears buffered batches,
     * drops FUTURE with need_flush=1, drops PAST without flush! */
    add     x8, sp, #TF_SBIN
    mov     x0, #1008
    str     x0, [x8, #SBATCH_TIMESTAMP]
    add     x0, sp, #TF_BQ
    add     x1, sp, #TF_SBIN
    mov     x2, x19
    add     x3, sp, #TF_PAR
    bl      SYM(mako_bq_add_batch)
    cmp     x0, #MAKO_BATCH_FUTURE
    b.ne    .Lfail
    /* Advance origin to l1_b (#11) then l1_c (#15, ts=5000 -> Holocene!) */
    add     x0, sp, #TF_BQ
    mov     x1, x21
    mov     x2, #10
    bl      SYM(mako_bq_advance_origin)
    cbnz    x0, .Lfail
    add     x0, sp, #TF_BQ
    mov     x1, x22
    mov     x2, #10
    bl      SYM(mako_bq_advance_origin)
    cbnz    x0, .Lfail
    add     x0, sp, #TF_BQ
    mov     x1, x19
    bl      SYM(mako_bq_mux_update)
    cmp     x0, #1
    b.ne    .Lfail                          /* switched to Holocene strict! */
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_BATCH_COUNT]
    cbnz    x0, .Lfail                      /* buffered batches cleared */
    ldr     x0, [x8, #BQ_L1_COUNT]
    cmp     x0, #3
    b.ne    .Lfail                          /* l1_blocks retained! */

    /* Holocene FUTURE -> DROP + need_flush=1 */
    add     x0, sp, #TF_BQ
    add     x1, sp, #TF_SBIN
    mov     x2, x19
    add     x3, sp, #TF_PAR
    bl      SYM(mako_bq_add_batch)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_NEED_FLUSH]
    cmp     x0, #1
    b.ne    .Lfail
    str     xzr, [x8, #BQ_NEED_FLUSH]

    /* Holocene PAST (ts=1000 < next_ts=1004) -> PAST without need_flush */
    add     x8, sp, #TF_SBIN
    mov     x0, #1000
    str     x0, [x8, #SBATCH_TIMESTAMP]
    add     x0, sp, #TF_BQ
    add     x1, sp, #TF_SBIN
    mov     x2, x19
    add     x3, sp, #TF_PAR
    bl      SYM(mako_bq_add_batch)
    cmp     x0, #MAKO_BATCH_PAST
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_NEED_FLUSH]
    cbnz    x0, .Lfail

    /* Test 6: sequencing-window expiry (epoch=10, seq_win=4, origin=15 > 14):
     * pop_next generates empty batch (ts=1004 < l1_b.ts=1012), then when parent_ts=1010
     * (next_ts=1012 >= l1_b.ts=1012), advances epoch (drops l1_a -> l1_count=2)! */
    add     x0, sp, #TF_BQ
    mov     x1, x19
    add     x2, sp, #TF_PAR
    mov     x3, #1
    add     x4, sp, #TF_SBOUT
    bl      SYM(mako_bq_pop_next)
    cbnz    x0, .Lfail
    add     x8, sp, #TF_SBOUT
    ldr     x0, [x8, #SBATCH_TIMESTAMP]
    cmp     x0, #1004
    b.ne    .Lfail
    ldr     x0, [x8, #SBATCH_EPOCH_NUM]
    cmp     x0, #10
    b.ne    .Lfail
    ldr     x0, [x8, #SBATCH_TXS_LEN]
    cbnz    x0, .Lfail

    add     x8, sp, #TF_PAR
    mov     x0, #1010
    str     x0, [x8, #L2BINFO_TIMESTAMP]
    add     x0, sp, #TF_BQ
    mov     x1, x19
    add     x2, sp, #TF_PAR
    mov     x3, #1
    add     x4, sp, #TF_SBOUT
    bl      SYM(mako_bq_pop_next)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_L1_COUNT]
    cmp     x0, #2
    b.ne    .Lfail
    ldr     x0, [x8, #(BQ_L1_BLOCKS + BINFO_NUMBER)]
    cmp     x0, #11
    b.ne    .Lfail

    /* Test 7: origin_behind clears l1_blocks and returns MAKO_BQ_ORIGIN_BEHIND */
    add     x0, sp, #TF_BQ
    mov     x1, x20                         /* #10 < parent_l1=12 */
    mov     x2, #12
    bl      SYM(mako_bq_advance_origin)
    cmp     x0, #MAKO_BQ_ORIGIN_BEHIND
    b.ne    .Lfail
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_L1_COUNT]
    cbnz    x0, .Lfail

    /* Test 8: 128-iter PRNG fuzz on mako_bq_check_empty_cond + mako_bq_apply_mask */
    add     x0, sp, #TF_PRNG
    movz    x1, #0xB007
    movk    x1, #0xCAFE, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #128
.Lfuzz:
    add     x0, sp, #TF_PRNG
    bl      SYM(mako_prng_next)
    mov     x21, x0
    /* Fuzz check_empty_cond invariants: result always in {0, 1, 2} */
    and     x0, x21, #0xFF                  /* epoch */
    lsr     x1, x21, #8
    and     x1, x1, #0xF                    /* seq_win */
    lsr     x2, x21, #12
    and     x2, x2, #0x1FF                  /* origin */
    lsr     x3, x21, #21
    and     x3, x3, #1                      /* is_empty */
    sub     x4, x0, #1                      /* parent_l1 */
    lsr     x5, x21, #24
    and     x5, x5, #0xFF                   /* next_ts */
    lsr     x6, x21, #32
    and     x6, x6, #0xFF                   /* next_epoch_ts */
    lsr     x7, x21, #40
    and     x7, x7, #1                      /* same_second */
    bl      SYM(mako_bq_check_empty_cond)
    cmp     x0, #MAKO_BQ_EMPTY_ADVANCE
    b.hi    .Lfail
    /* Fuzz apply_mask: count becomes popcount(mask & ((1<<n)-1)) */
    add     x8, sp, #TF_BQ
    and     x23, x21, #15
    add     x23, x23, #1                    /* n in [1..16] */
    str     x23, [x8, #BQ_BATCH_COUNT]
    lsr     x22, x21, #44                   /* mask */
    mov     x0, x8
    mov     x1, x22
    bl      SYM(mako_bq_apply_mask)
    add     x8, sp, #TF_BQ
    ldr     x0, [x8, #BQ_BATCH_COUNT]
    cmp     x0, x23
    b.hi    .Lfail
    subs    x20, x20, #1
    b.ne    .Lfuzz

    mov     x0, #0
    b       .Lout
.Lfail:
    mov     x0, #1
.Lout:
    add     sp, sp, #TF_SIZE
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_batch_queue
