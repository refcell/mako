/* OP Stack Fault Dispute Game bond curve, grandfather chess clock, and ETH conservation ledger. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "challenger_defs.inc"

/* i64 mako_fdg_required_bond(base_bond, depth, max_depth, *out_bond) -> 0 / ERR.
 * Monotonic exponential depth-scaled bond: base_bond << (depth >> 2) with overflow check. */
FN_BEGIN mako_fdg_required_bond
    cbz     x0, .Lfrb_bad
    cmp     x2, #62
    b.hi    .Lfrb_bad
    cmp     x1, x2
    b.hi    .Lfrb_bad
    lsr     x4, x1, #2          /* shift in [0..15] */
    clz     x5, x0
    cmp     x4, x5
    b.hi    .Lfrb_ovf           /* shifting left by x4 would drop top set bit */
    lsl     x5, x0, x4
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret
.Lfrb_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lfrb_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_fdg_required_bond

/* i64 mako_fdg_clock_accumulate(gp_accum, parent_ts, now_ts, max_clock, *out_accum) -> 0 / ERR.
 * OP Stack grandfather chess-clock rule: next = gp_accum + (now_ts - parent_ts) <= max_clock. */
FN_BEGIN mako_fdg_clock_accumulate
    cmp     x2, x1
    b.lo    .Lfca_bad           /* now_ts < parent_ts */
    sub     x5, x2, x1          /* elapsed delta */
    adds    x5, x0, x5          /* next_accum = gp_accum + delta */
    b.cs    .Lfca_ovf
    cmp     x5, x3
    b.hi    .Lfca_bounds        /* chess clock expired */
    str     x5, [x4]
    mov     x0, #MAKO_OK
    ret
.Lfca_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lfca_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lfca_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_fdg_clock_accumulate

/* void mako_fdg_bond_init(MakoBondLedger *l, MakoBondEntry *entries, u64 cap). */
FN_BEGIN mako_fdg_bond_init
    stp     x1, x2, [x0, #BLED_ENTRIES]
    stp     xzr, xzr, [x0, #BLED_LEN]
    str     xzr, [x0, #BLED_CREDITED]
    ret
FN_END mako_fdg_bond_init

/* i64 mako_fdg_bond_deposit(MakoBondLedger *l, u64 claimant_id, u64 amount) -> idx / ERR.
 * Deposits positive bond into escrow, preserving exact total_escrowed conservation. */
FN_BEGIN mako_fdg_bond_deposit
    cbz     x2, .Lfbd_bad
    ldr     x3, [x0, #BLED_LEN]
    ldr     x4, [x0, #BLED_CAP]
    cmp     x3, x4
    b.hs    .Lfbd_full
    ldr     x4, [x0, #BLED_ESCROWED]
    adds    x5, x4, x2
    b.cs    .Lfbd_ovf
    ldr     x6, [x0, #BLED_ENTRIES]
    add     x7, x6, x3, lsl #5  /* &entries[len] */
    stp     x1, x2, [x7, #BENT_CLAIMANT]
    stp     x1, xzr, [x7, #BENT_RECIPIENT]
    add     x8, x3, #1
    str     x8, [x0, #BLED_LEN]
    str     x5, [x0, #BLED_ESCROWED]
    mov     x0, x3
    ret
.Lfbd_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lfbd_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lfbd_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_fdg_bond_deposit

/* i64 mako_fdg_bond_slash(MakoBondLedger *l, u64 idx, u64 winner_id) -> 0 / ERR.
 * Reassigns an unsettled bond's recipient to the dispute winner without altering escrow totals. */
FN_BEGIN mako_fdg_bond_slash
    ldr     x3, [x0, #BLED_LEN]
    cmp     x1, x3
    b.hs    .Lfbs_bad
    ldr     x4, [x0, #BLED_ENTRIES]
    add     x4, x4, x1, lsl #5
    ldr     x5, [x4, #BENT_PAID]
    cbnz    x5, .Lfbs_bad       /* already settled */
    str     x2, [x4, #BENT_RECIPIENT]
    mov     x0, #MAKO_OK
    ret
.Lfbs_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_bond_slash

/* i64 mako_fdg_bond_settle(l, idx, *out_recipient, *out_amount) -> 0 / ERR.
 * Credits one unsettled bond once, enforcing strict solvency (total_credited <= total_escrowed). */
FN_BEGIN mako_fdg_bond_settle
    ldr     x4, [x0, #BLED_LEN]
    cmp     x1, x4
    b.hs    .Lfbt_bad
    ldr     x5, [x0, #BLED_ENTRIES]
    add     x5, x5, x1, lsl #5
    ldr     x6, [x5, #BENT_PAID]
    cbnz    x6, .Lfbt_bad       /* double-spend guard */
    ldr     x6, [x5, #BENT_AMOUNT]
    ldr     x7, [x5, #BENT_RECIPIENT]
    ldr     x8, [x0, #BLED_CREDITED]
    ldr     x9, [x0, #BLED_ESCROWED]
    adds    x10, x8, x6
    b.cs    .Lfbt_ovf
    cmp     x10, x9
    b.hi    .Lfbt_ovf           /* solvency: total_credited' <= total_escrowed */
    mov     x11, #1
    str     x11, [x5, #BENT_PAID]
    str     x7, [x2]
    str     x6, [x3]
    str     x10, [x0, #BLED_CREDITED]
    mov     x0, #MAKO_OK
    ret
.Lfbt_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lfbt_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_fdg_bond_settle

/* i64 mako_fdg_bond_audit(const MakoBondLedger *l) -> 0 / MAKO_ERR_INVALID.
 * Audits all entries in O(N): sum_all == escrowed and sum_paid == credited <= escrowed. */
FN_BEGIN mako_fdg_bond_audit
    ldr     x1, [x0, #BLED_ENTRIES]
    ldr     x2, [x0, #BLED_LEN]
    ldr     x3, [x0, #BLED_ESCROWED]
    ldr     x4, [x0, #BLED_CREDITED]
    cmp     x4, x3
    b.hi    .Lfba_bad
    mov     x5, #0              /* i */
    mov     x6, #0              /* sum_all */
    mov     x7, #0              /* sum_paid */
.Lfba_loop:
    cmp     x5, x2
    b.hs    .Lfba_check
    add     x8, x1, x5, lsl #5
    ldr     x9, [x8, #BENT_AMOUNT]
    ldr     x10, [x8, #BENT_PAID]
    adds    x6, x6, x9
    b.cs    .Lfba_bad
    cbz     x10, .Lfba_next
    adds    x7, x7, x9
    b.cs    .Lfba_bad
.Lfba_next:
    add     x5, x5, #1
    b       .Lfba_loop
.Lfba_check:
    cmp     x6, x3
    b.ne    .Lfba_bad
    cmp     x7, x4
    b.ne    .Lfba_bad
    mov     x0, #MAKO_OK
    ret
.Lfba_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fdg_bond_audit
