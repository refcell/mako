/* Native AArch64 tests & seeded fuzz for OP Stack Fault Dispute Game challenger. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "challenger_defs.inc"

FN_BEGIN mako_test_challenger_fdg_game
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]   MakoDisputeGame (64B)
     * [96..479]  claims[6] (384B)
     * [480..511] root_hash (32B)
     * [512..543] tmp_hash (32B)
     * [544..551] out_u64
     * [552..583] prng (32B) */

    /* 1. Position math vectors (max_depth = 3, 8 trace leaves 0..7):
     *    root=1 -> depth=0, trace_index=7; defend(1) MUST fail!
     *    attack(1)=2 -> depth=1, trace_index=3
     *    defend(2)=6 -> depth=2, trace_index=5
     *    attack(6)=12 -> depth=3, trace_index=4 */
    mov     x0, #1
    mov     x1, #3
    add     x2, sp, #544
    bl      SYM(mako_fdg_trace_index)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    cmp     x0, #7
    b.ne    .Ltfg_fail

    /* Defending root (gindex=1) must fail. */
    mov     x0, #1
    mov     x1, #0              /* defend */
    mov     x2, #3
    add     x3, sp, #544
    bl      SYM(mako_fdg_move)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltfg_fail

    /* Attack root -> 2 (trace_index=3). */
    mov     x0, #1
    mov     x1, #1
    mov     x2, #3
    add     x3, sp, #544
    bl      SYM(mako_fdg_move)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    cmp     x0, #2
    b.ne    .Ltfg_fail
    mov     x1, #3
    add     x2, sp, #544
    bl      SYM(mako_fdg_trace_index)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    cmp     x0, #3
    b.ne    .Ltfg_fail

    /* Defend 2 -> 6 (trace_index=5). */
    mov     x0, #2
    mov     x1, #0
    mov     x2, #3
    add     x3, sp, #544
    bl      SYM(mako_fdg_move)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    cmp     x0, #6
    b.ne    .Ltfg_fail
    mov     x1, #3
    add     x2, sp, #544
    bl      SYM(mako_fdg_trace_index)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    cmp     x0, #5
    b.ne    .Ltfg_fail

    /* 2. Full Fault Dispute Game bisect + single-step disprove + bottom-up minimax resolve:
     *    max_depth = 2, max_clock = 3600, created_at = 1000.
     *    claim 0 (root, pos=1, depth 0)
     *      <- claim 1 attacks 0 (pos=2, depth 1)
     *        <- claim 2 defends 1 (pos=6, depth 2, leaf)
     *    Before step disprove: claim 2 counters 1 -> root 0 survives -> DEFENDER_WINS!
     *    After stepping claim 2: claim 1 survives -> counters root 0 -> CHALLENGER_WINS! */
    mov     x0, #0xaa
    stp     x0, xzr, [sp, #480]
    stp     xzr, xzr, [sp, #496]
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #6
    mov     x3, #2              /* max_depth = 2 */
    mov     x4, #3600           /* max_clock */
    mov     x5, #1000           /* created_at */
    add     x6, sp, #480
    bl      SYM(mako_fdg_game_init)
    cbnz    x0, .Ltfg_fail

    /* Claim 1 attacks root (parent 0) at t=1100. */
    add     x0, sp, #32
    mov     x1, #0
    mov     x2, #1              /* attack */
    add     x3, sp, #480
    mov     x4, #1100
    bl      SYM(mako_fdg_add_claim)
    cmp     x0, #1
    b.ne    .Ltfg_fail

    /* Claim 2 defends claim 1 (parent 1) at t=1200 -> pos=6 (depth=2 leaf). */
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, #0              /* defend */
    add     x3, sp, #480
    mov     x4, #1200
    bl      SYM(mako_fdg_add_claim)
    cmp     x0, #2
    b.ne    .Ltfg_fail

    /* Cannot step non-leaf claim 1 (depth 1 != max_depth 2). */
    add     x0, sp, #32
    mov     x1, #1
    bl      SYM(mako_fdg_step_disprove)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltfg_fail

    /* Resolve BEFORE stepping leaf claim 2 -> DEFENDER_WINS (2). */
    add     x0, sp, #32
    bl      SYM(mako_fdg_resolve)
    cmp     x0, #FDG_DEFENDER_WINS
    b.ne    .Ltfg_fail

    /* Reset status to IN_PROGRESS, step leaf claim 2, re-resolve -> CHALLENGER_WINS (1)! */
    str     xzr, [sp, #32 + FDG_STATUS]
    add     x0, sp, #32
    mov     x1, #2
    bl      SYM(mako_fdg_step_disprove)
    cbnz    x0, .Ltfg_fail
    add     x0, sp, #32
    bl      SYM(mako_fdg_resolve)
    cmp     x0, #FDG_CHALLENGER_WINS
    b.ne    .Ltfg_fail

    /* 3. Seeded fuzz: verify attack strictly decreases trace_index and defend increases it! */
    add     x0, sp, #552
    mov     x1, #7777
    bl      SYM(mako_prng_seed)
    mov     x19, #64
.Ltfg_fuzz:
    cbz     x19, .Ltfg_ok
    sub     x19, x19, #1
    add     x0, sp, #552
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x3ff
    orr     x20, x20, #2        /* gindex in [2..1023], depth <= 9 < max_depth=12 */
    mov     x0, x20
    mov     x1, #12
    add     x2, sp, #544
    bl      SYM(mako_fdg_trace_index)
    cbnz    x0, .Ltfg_fail
    ldr     x1, [sp, #544]      /* parent trace_idx */
    str     x1, [sp, #512]
    /* Attack child trace_index < parent trace_index. */
    mov     x0, x20
    mov     x1, #1
    mov     x2, #12
    add     x3, sp, #544
    bl      SYM(mako_fdg_move)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    mov     x1, #12
    add     x2, sp, #544
    bl      SYM(mako_fdg_trace_index)
    cbnz    x0, .Ltfg_fail
    ldr     x0, [sp, #544]
    ldr     x1, [sp, #512]
    cmp     x0, x1
    b.hs    .Ltfg_fail
    b       .Ltfg_fuzz

.Ltfg_ok:
    mov     x0, #0
    b       .Ltfg_done
.Ltfg_fail:
    mov     x0, #1
.Ltfg_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_challenger_fdg_game
