/* Native AArch64 tests & fuzz for FDG bond curve, grandfather clock, and bond conservation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"

FN_BEGIN mako_test_challenger_bonds
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..71]   MakoBondLedger (40B)
     * [80..207]  entries[4] (128B)
     * [208..215] out1
     * [216..223] out2 */

    /* 1. Required bond monotonicity & overflow protection. */
    mov     x0, #1000
    mov     x1, #0
    mov     x2, #60
    add     x3, sp, #208
    bl      SYM(mako_fdg_required_bond)
    cbnz    x0, .Ltcb_fail
    ldr     x0, [sp, #208]
    cmp     x0, #1000
    b.ne    .Ltcb_fail

    /* Depth 8 -> shift = 2 -> 4000. */
    mov     x0, #1000
    mov     x1, #8
    mov     x2, #60
    add     x3, sp, #208
    bl      SYM(mako_fdg_required_bond)
    cbnz    x0, .Ltcb_fail
    ldr     x0, [sp, #208]
    cmp     x0, #4000
    b.ne    .Ltcb_fail

    /* Overflow when base_bond has MSB set and depth >= 4 -> MAKO_ERR_OVERFLOW. */
    mov     x0, #1
    lsl     x0, x0, #63
    mov     x1, #4
    mov     x2, #60
    add     x3, sp, #208
    bl      SYM(mako_fdg_required_bond)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltcb_fail

    /* 2. Grandfather chess clock accumulation & expiry. */
    mov     x0, #120            /* gp_accum = 120s */
    mov     x1, #1000           /* parent_ts */
    mov     x2, #1080           /* now_ts -> delta = 80s -> total 200s <= 300s */
    mov     x3, #300            /* max_clock */
    add     x4, sp, #208
    bl      SYM(mako_fdg_clock_accumulate)
    cbnz    x0, .Ltcb_fail
    ldr     x0, [sp, #208]
    cmp     x0, #200
    b.ne    .Ltcb_fail

    /* Expired clock (120 + 200 = 320 > 300) -> MAKO_ERR_BOUNDS. */
    mov     x0, #120
    mov     x1, #1000
    mov     x2, #1200
    mov     x3, #300
    add     x4, sp, #208
    bl      SYM(mako_fdg_clock_accumulate)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltcb_fail

    /* 3. Bond ledger: deposit, slash loser -> winner, settle, reject double-settle, audit! */
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #4
    bl      SYM(mako_fdg_bond_init)

    /* Alice (id=1) deposits 1000; Bob (id=2) deposits 4000. */
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, #1000
    bl      SYM(mako_fdg_bond_deposit)
    cbnz    x0, .Ltcb_fail

    add     x0, sp, #32
    mov     x1, #2
    mov     x2, #4000
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #1
    b.ne    .Ltcb_fail

    /* Audit passes: escrowed == 5000, credited == 0. */
    add     x0, sp, #32
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Ltcb_fail

    /* Bob wins dispute -> slashes Alice's entry 0 so recipient becomes Bob (2)! */
    add     x0, sp, #32
    mov     x1, #0
    mov     x2, #2
    bl      SYM(mako_fdg_bond_slash)
    cbnz    x0, .Ltcb_fail

    /* Settle entry 0 -> recipient == 2, amount == 1000. */
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #208
    add     x3, sp, #216
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Ltcb_fail
    ldr     x0, [sp, #208]
    cmp     x0, #2
    b.ne    .Ltcb_fail
    ldr     x0, [sp, #216]
    cmp     x0, #1000
    b.ne    .Ltcb_fail

    /* Double-settle entry 0 MUST fail! */
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #208
    add     x3, sp, #216
    bl      SYM(mako_fdg_bond_settle)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcb_fail

    /* Settle entry 1 -> total_credited == total_escrowed == 5000, audit passes! */
    add     x0, sp, #32
    mov     x1, #1
    add     x2, sp, #208
    add     x3, sp, #216
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Ltcb_fail
    add     x0, sp, #32
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Ltcb_fail

    mov     x0, #0
    b       .Ltcb_done
.Ltcb_fail:
    mov     x0, #1
.Ltcb_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_test_challenger_bonds
