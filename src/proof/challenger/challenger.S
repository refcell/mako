/* OP Stack Fault Dispute Game (FDG) position math and bisect/resolve state machine. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "challenger_defs.inc"

/* i64 mako_fdg_depth(u64 gindex) -> depth in [0..63] or MAKO_ERR_INVALID if gindex == 0. */
FN_BEGIN mako_fdg_depth
    cbz     x0, .Lfdgd_bad
    clz     x1, x0
    mov     x2, #63
    sub     x0, x2, x1
    ret
.Lfdgd_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_depth

/* i64 mako_fdg_move(gindex, is_attack, max_depth, *out_child) -> 0 / MAKO_ERR_INVALID.
 * OP Stack LibPosition: attack(g) = g << 1; defend(g) = (g + 1) << 1 if (g & (g + 1)) != 0. */
FN_BEGIN mako_fdg_move
    cbz     x0, .Lfdgm_bad
    sub     x4, x2, #1
    cmp     x4, #61             /* max_depth in [1..62] */
    b.hi    .Lfdgm_bad
    clz     x4, x0
    mov     x5, #63
    sub     x4, x5, x4          /* depth = 63 - clz(gindex) */
    cmp     x4, x2
    b.hs    .Lfdgm_bad          /* cannot move below max_depth */
    cbnz    x1, .Lfdgm_atk
    add     x5, x0, #1
    tst     x0, x5              /* rightmost iff (g & (g + 1)) == 0 */
    b.eq    .Lfdgm_bad
    lsl     x5, x5, #1          /* defend = (g + 1) << 1 */
    b       .Lfdgm_ok
.Lfdgm_atk:
    lsl     x5, x0, #1          /* attack = g << 1 */
.Lfdgm_ok:
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret
.Lfdgm_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_move

/* i64 mako_fdg_trace_index(gindex, max_depth, *out_idx) -> 0 / MAKO_ERR_INVALID.
 * OP Stack LibPosition.traceIndex: ((index_at_depth(g) + 1) << (max_depth - depth(g))) - 1. */
FN_BEGIN mako_fdg_trace_index
    cbz     x0, .Lfdgt_bad
    sub     x3, x1, #1
    cmp     x3, #61             /* max_depth in [1..62] */
    b.hi    .Lfdgt_bad
    clz     x3, x0
    mov     x4, #63
    sub     x3, x4, x3          /* depth */
    cmp     x3, x1
    b.hi    .Lfdgt_bad          /* depth <= max_depth */
    mov     x4, #1
    lsl     x5, x4, x3          /* 1 << depth */
    sub     x5, x0, x5          /* index_at_depth = g - (1 << depth) */
    add     x5, x5, #1          /* index_at_depth + 1 */
    sub     x6, x1, x3          /* rem = max_depth - depth */
    lsl     x5, x5, x6          /* (index_at_depth + 1) << rem */
    sub     x5, x5, #1          /* trace_index */
    str     x5, [x2]
    mov     x0, #MAKO_OK
    ret
.Lfdgt_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_trace_index

/* i64 mako_fdg_game_init(game, claims, cap, max_depth, max_clock, now, root_claim[32]). */
FN_BEGIN mako_fdg_game_init
    cbz     x2, .Lfdgi_bad
    sub     x7, x3, #1
    cmp     x7, #61
    b.hi    .Lfdgi_bad
    mov     x7, #1
    stp     x1, x2, [x0, #FDG_CLAIMS]
    stp     x7, x3, [x0, #FDG_CLAIMS_LEN]
    stp     x4, x5, [x0, #FDG_MAX_CLOCK]
    stp     xzr, xzr, [x0, #FDG_STATUS]
    /* Populate root claim 0 at position 1, parent ~0, clock 0, flags 0. */
    ldp     x8, x9, [x6, #0]
    ldp     x10, x11, [x6, #16]
    stp     x8, x9, [x1, #CLAIM_HASH]
    stp     x10, x11, [x1, #CLAIM_HASH + 16]
    mov     x8, #-1
    stp     x7, x8, [x1, #CLAIM_POSITION]
    stp     xzr, xzr, [x1, #CLAIM_CLOCK]
    mov     x0, #MAKO_OK
    ret
.Lfdgi_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_game_init

/* i64 mako_fdg_add_claim(game, parent_idx, is_attack, claim_hash[32], now) -> new_idx / ERR. */
FN_BEGIN mako_fdg_add_claim
    ldr     x5, [x0, #FDG_STATUS]
    cbnz    x5, .Lfdga_bad
    ldr     x5, [x0, #FDG_CLAIMS_LEN]
    ldr     x6, [x0, #FDG_CLAIMS_CAP]
    cmp     x1, x5
    b.hs    .Lfdga_bad
    cmp     x5, x6
    b.hs    .Lfdga_full
    ldr     x6, [x0, #FDG_CREATED_AT]
    cmp     x4, x6
    b.lo    .Lfdga_bad
    sub     x7, x4, x6          /* elapsed */
    ldr     x6, [x0, #FDG_MAX_CLOCK]
    cmp     x7, x6
    b.hi    .Lfdga_bad
    ldr     x6, [x0, #FDG_CLAIMS]
    add     x8, x6, x1, lsl #6  /* parent ptr */
    ldr     x9, [x8, #CLAIM_POSITION]
    cbz     x9, .Lfdga_bad
    ldr     x10, [x0, #FDG_MAX_DEPTH]
    sub     x11, x10, #1
    cmp     x11, #61
    b.hi    .Lfdga_bad
    clz     x11, x9
    mov     x12, #63
    sub     x11, x12, x11       /* depth */
    cmp     x11, x10
    b.hs    .Lfdga_bad
    cbnz    x2, .Lfdga_atk
    add     x11, x9, #1
    tst     x9, x11
    b.eq    .Lfdga_bad
    lsl     x11, x11, #1        /* defend = (g + 1) << 1 */
    b       .Lfdga_write
.Lfdga_atk:
    lsl     x11, x9, #1         /* attack = g << 1 */
.Lfdga_write:
    ldr     x12, [x8, #CLAIM_FLAGS]
    ldp     x13, x14, [x3, #0]
    ldp     x15, x16, [x3, #16]
    orr     x12, x12, #CLAIM_FLAG_COUNTERED
    str     x12, [x8, #CLAIM_FLAGS]
    add     x8, x6, x5, lsl #6  /* new claim ptr */
    stp     x13, x14, [x8, #CLAIM_HASH]
    stp     x15, x16, [x8, #CLAIM_HASH + 16]
    stp     x11, x1, [x8, #CLAIM_POSITION]
    cmp     x2, #0
    mov     x12, #CLAIM_FLAG_ATTACK
    csel    x12, x12, xzr, ne
    stp     x7, x12, [x8, #CLAIM_CLOCK]
    add     x12, x5, #1
    str     x12, [x0, #FDG_CLAIMS_LEN]
    mov     x0, x5
    ret
.Lfdga_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lfdga_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_fdg_add_claim

/* i64 mako_fdg_step_disprove(MakoDisputeGame *game, u64 claim_idx) -> 0 / MAKO_ERR_INVALID.
 * Marks a max-depth leaf claim disproved by a verified single-step fault proof. */
FN_BEGIN mako_fdg_step_disprove
    ldr     x2, [x0, #FDG_STATUS]
    cbnz    x2, .Lfdgs_bad
    ldr     x2, [x0, #FDG_CLAIMS_LEN]
    cmp     x1, x2
    b.hs    .Lfdgs_bad
    ldr     x3, [x0, #FDG_CLAIMS]
    add     x3, x3, x1, lsl #6
    ldr     x4, [x3, #CLAIM_POSITION]
    cbz     x4, .Lfdgs_bad
    clz     x5, x4
    mov     x6, #63
    sub     x5, x6, x5          /* depth */
    ldr     x6, [x0, #FDG_MAX_DEPTH]
    cmp     x5, x6
    b.ne    .Lfdgs_bad          /* only max-depth leaves can be stepped */
    ldr     x5, [x3, #CLAIM_FLAGS]
    orr     x5, x5, #CLAIM_FLAG_DISPROVED
    str     x5, [x3, #CLAIM_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lfdgs_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_step_disprove

/* i64 mako_fdg_resolve(MakoDisputeGame *game) -> FDG_CHALLENGER_WINS(1) / FDG_DEFENDER_WINS(2).
 * Exact bottom-up O(N) minimax game-tree resolution (zero recursion, zero stack frame). */
FN_BEGIN mako_fdg_resolve
    ldr     x1, [x0, #FDG_CLAIMS]
    ldr     x2, [x0, #FDG_CLAIMS_LEN]
    cbz     x2, .Lfdgr_bad
    /* Pass 1: reset dynamic countered bit (bit 0), preserving step-disproved bit (bit 2). */
    mov     x3, #0
.Lfdgr_clr:
    cmp     x3, x2
    b.hs    .Lfdgr_up_init
    add     x4, x1, x3, lsl #6
    ldr     x5, [x4, #CLAIM_FLAGS]
    and     x5, x5, #~CLAIM_FLAG_COUNTERED
    str     x5, [x4, #CLAIM_FLAGS]
    add     x3, x3, #1
    b       .Lfdgr_clr
.Lfdgr_up_init:
    sub     x3, x2, #1          /* i = claims_len - 1 down to 1 */
.Lfdgr_up:
    cbz     x3, .Lfdgr_root
    add     x4, x1, x3, lsl #6
    ldr     x5, [x4, #CLAIM_FLAGS]
    tst     x5, #(CLAIM_FLAG_COUNTERED | CLAIM_FLAG_DISPROVED)
    b.ne    .Lfdgr_next
    ldr     x6, [x4, #CLAIM_PARENT_IDX]
    cmp     x6, x3
    b.hs    .Lfdgr_bad          /* acyclic DAG invariant: parent_idx < i */
    add     x7, x1, x6, lsl #6
    ldr     x8, [x7, #CLAIM_FLAGS]
    orr     x8, x8, #CLAIM_FLAG_COUNTERED
    str     x8, [x7, #CLAIM_FLAGS]
.Lfdgr_next:
    sub     x3, x3, #1
    b       .Lfdgr_up
.Lfdgr_root:
    ldr     x5, [x1, #CLAIM_FLAGS]
    tst     x5, #(CLAIM_FLAG_COUNTERED | CLAIM_FLAG_DISPROVED)
    mov     x6, #FDG_CHALLENGER_WINS
    mov     x7, #FDG_DEFENDER_WINS
    csel    x5, x6, x7, ne
    str     x5, [x0, #FDG_STATUS]
    mov     x0, x5
    ret
.Lfdgr_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_resolve
