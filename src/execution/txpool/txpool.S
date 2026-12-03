/* Static-capacity nonce-ordered transaction pool in pure AArch64 assembly.
 * Supports EIP-2028/3860/7623 intrinsic gas validation, +10% Replace-By-Fee,
 * nonce-ordered best effective-tip selection, and post-block sender-nonce eviction.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "txpool.inc"

/* void mako_txpool_copy_tx(x0=MakoPoolTx *dst, x1=const MakoPoolTx *src).
 * Copies one 64-byte MakoPoolTx slot (alias-safe when dst == src or disjoint). */
FN_BEGIN mako_txpool_copy_tx
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_txpool_copy_tx

/* u64 mako_txpool_sender_eq(x0=const MakoPoolTx *a, x1=const MakoPoolTx *b) -> 1 or 0.
 * Branchless constant-time 20-byte sender equality check. */
FN_BEGIN mako_txpool_sender_eq
    ldp     x2, x3, [x0, #PTX_SENDER_W0]
    ldp     x4, x5, [x1, #PTX_SENDER_W0]
    ldr     w6, [x0, #PTX_SENDER_W2]
    ldr     w7, [x1, #PTX_SENDER_W2]
    eor     x2, x2, x4
    eor     x3, x3, x5
    eor     x6, x6, x7
    orr     x2, x2, x3
    orr     x2, x2, x6
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_txpool_sender_eq

/* i64 mako_txpool_init(x0=MakoTxPool *pool, x1=MakoPoolTx *slots, x2=u64 cap, x3=u64 base_fee).
 * Validates 1 <= cap <= MAKO_TXPOOL_MAX_CAP, initializes pool header and clears all slots. */
FN_BEGIN mako_txpool_init
    cbz     x2, .Linit_inv
    cmp     x2, #MAKO_TXPOOL_MAX_CAP
    b.hi    .Linit_inv
    mov     x4, #0
.Linit_loop:
    cmp     x4, x2
    b.hs    .Linit_done
    lsl     x5, x4, #PTX_SHIFT
    add     x5, x1, x5
    str     wzr, [x5, #PTX_STATE]
    add     x4, x4, #1
    b       .Linit_loop
.Linit_done:
    stp     x1, x2, [x0, #POOL_SLOTS]
    stp     xzr, x3, [x0, #POOL_COUNT]
    mov     x0, #MAKO_OK
    ret
.Linit_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txpool_init

/* u64 mako_txpool_count_calldata_tokens(x0=const u8 *data, x1=u64 data_len) -> tokens.
 * EIP-7623 calldata token count: 1 per zero byte, 4 per non-zero byte. Precond: data_len < 2^52. */
FN_BEGIN mako_txpool_count_calldata_tokens
    mov     x5, #0
    mov     x6, #0
.Lct_loop:
    cmp     x5, x1
    b.hs    .Lct_done
    ldrb    w7, [x0, x5]
    mov     x8, #1
    mov     x9, #4
    cmp     w7, #0
    csel    x8, x8, x9, eq
    add     x6, x6, x8
    add     x5, x5, #1
    b       .Lct_loop
.Lct_done:
    mov     x0, x6
    ret
FN_END mako_txpool_count_calldata_tokens

/* i64 mako_txpool_validate_intrinsic_gas(x0=const u8 *data, x1=u64 data_len,
 *     x2=u64 gas_limit, x3=u64 is_create, x4=u64 is_prague) -> MAKO_OK or MAKO_ERR_OUT_OF_GAS.
 * Computes Yellow Paper + EIP-2028 + EIP-3860 + EIP-7623 (Prague/Isthmus) intrinsic gas.
 * Precondition: data_len < (1 << 52). */
FN_BEGIN mako_txpool_validate_intrinsic_gas
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                             /* data_len */
    mov     x20, x2                             /* gas_limit */
    mov     x21, x3                             /* is_create */
    mov     x22, x4                             /* is_prague */
    bl      SYM(mako_txpool_count_calldata_tokens)
    /* x0=tokens; std_gas = 21000 + tokens*4 + (is_create ? 32000 + 2*ceil(len/32) : 0). */
    mov     x7, #TX_GAS_BASE
    lsl     x8, x0, #2
    add     x7, x7, x8
    cbz     x21, .Lig_prague
    mov     x8, #TX_GAS_CREATE
    add     x7, x7, x8
    add     x8, x19, #31
    lsr     x8, x8, #5
    lsl     x8, x8, #1
    add     x7, x7, x8
.Lig_prague:
    cbz     x22, .Lig_cmp
    /* EIP-7623 calldata floor: 21000 + tokens * 10 = 21000 + (tokens << 3) + (tokens << 1). */
    mov     x8, #TX_GAS_BASE
    lsl     x9, x0, #3
    add     x8, x8, x9
    lsl     x9, x0, #1
    add     x8, x8, x9
    cmp     x7, x8
    csel    x7, x8, x7, lo
.Lig_cmp:
    cmp     x20, x7
    mov     x8, #MAKO_OK
    mov     x9, #MAKO_ERR_OUT_OF_GAS
    csel    x0, x8, x9, hs
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_txpool_validate_intrinsic_gas

/* i64 mako_txpool_rbf_check(x0=old_max_fee, x1=old_max_prio, x2=new_max_fee, x3=new_max_prio)
 * -> MAKO_OK if both fees meet >= +10% ceiling bump, else MAKO_ERR_INVALID / MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_txpool_rbf_check
    mov     x8, #10
    udiv    x4, x0, x8
    msub    x5, x4, x8, x0
    cmp     x5, #0
    cset    x6, ne
    add     x4, x4, x6
    adds    x4, x0, x4
    b.cs    .Lrbf_ovf
    cmp     x2, x4
    b.lo    .Lrbf_inv
    udiv    x4, x1, x8
    msub    x5, x4, x8, x1
    cmp     x5, #0
    cset    x6, ne
    add     x4, x4, x6
    adds    x4, x1, x4
    b.cs    .Lrbf_ovf
    cmp     x3, x4
    b.lo    .Lrbf_inv
    mov     x0, #MAKO_OK
    ret
.Lrbf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lrbf_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_txpool_rbf_check

/* u64 mako_txpool_tx_better(x0=const MakoPoolTx *cand, x1=const MakoPoolTx *best, x2=u64 base_fee)
 * -> 1 iff cand strictly beats best by (effective_tip DESC, nonce ASC, tx_id ASC).
 * Preconditions: cand->max_fee >= base_fee and best->max_fee >= base_fee. */
FN_BEGIN mako_txpool_tx_better
    ldp     x3, x4, [x0, #PTX_MAX_FEE]
    sub     x5, x3, x2
    cmp     x4, x5
    csel    x4, x4, x5, lo
    ldp     x5, x6, [x1, #PTX_MAX_FEE]
    sub     x7, x5, x2
    cmp     x6, x7
    csel    x6, x6, x7, lo
    cmp     x4, x6
    b.hi    .Lbet_yes
    b.lo    .Lbet_no
    ldr     x4, [x0, #PTX_NONCE]
    ldr     x6, [x1, #PTX_NONCE]
    cmp     x4, x6
    b.lo    .Lbet_yes
    b.hi    .Lbet_no
    ldr     x4, [x0, #PTX_TX_ID]
    ldr     x6, [x1, #PTX_TX_ID]
    cmp     x4, x6
    cset    x0, lo
    ret
.Lbet_yes:
    mov     x0, #1
    ret
.Lbet_no:
    mov     x0, #0
    ret
FN_END mako_txpool_tx_better

/* i64 mako_txpool_find_slot(x0=const MakoTxPool *pool, x1=const MakoPoolTx *tx,
 *     x2=u64 *out_free_idx) -> matching active slot index >= 0 or MAKO_ERR_NOT_FOUND (-13).
 * Zero-frame leaf scan: also records first empty slot index (or cap if none) in *out_free_idx. */
FN_BEGIN mako_txpool_find_slot
    ldp     x3, x4, [x0, #POOL_SLOTS]           /* x3=slots, x4=cap */
    ldr     x5, [x1, #PTX_NONCE]                /* x5=tx.nonce */
    ldp     x6, x7, [x1, #PTX_SENDER_W0]        /* x6=w0, x7=w1 */
    ldr     w8, [x1, #PTX_SENDER_W2]            /* x8=w2 */
    mov     x9, x4                              /* x9=free_idx (cap = none yet) */
    mov     x10, #0                             /* x10=i */
.Lfs_loop:
    cmp     x10, x4
    b.hs    .Lfs_notfound
    lsl     x11, x10, #PTX_SHIFT
    add     x11, x3, x11
    ldr     w12, [x11, #PTX_STATE]
    cbnz    w12, .Lfs_active
    cmp     x9, x4
    csel    x9, x10, x9, eq
    b       .Lfs_next
.Lfs_active:
    ldr     x12, [x11, #PTX_NONCE]
    cmp     x12, x5
    b.ne    .Lfs_next
    ldp     x12, x13, [x11, #PTX_SENDER_W0]
    ldr     w14, [x11, #PTX_SENDER_W2]
    eor     x12, x12, x6
    eor     x13, x13, x7
    eor     x14, x14, x8
    orr     x12, x12, x13
    orr     x12, x12, x14
    cbz     x12, .Lfs_found
.Lfs_next:
    add     x10, x10, #1
    b       .Lfs_loop
.Lfs_found:
    str     x9, [x2]
    mov     x0, x10
    ret
.Lfs_notfound:
    str     x9, [x2]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_txpool_find_slot

/* u64 mako_txpool_has_lower_nonce(x0=const MakoTxPool *pool, x1=const MakoPoolTx *tx) -> 1 or 0.
 * Zero-frame leaf scan: returns 1 iff pool holds an active tx with same sender and lower nonce. */
FN_BEGIN mako_txpool_has_lower_nonce
    ldp     x2, x3, [x0, #POOL_SLOTS]           /* x2=slots, x3=cap */
    ldr     x4, [x1, #PTX_NONCE]                /* x4=tx.nonce */
    ldp     x5, x6, [x1, #PTX_SENDER_W0]
    ldr     w7, [x1, #PTX_SENDER_W2]
    mov     x8, #0                              /* i = 0 */
.Lhln_loop:
    cmp     x8, x3
    b.hs    .Lhln_no
    lsl     x9, x8, #PTX_SHIFT
    add     x9, x2, x9
    ldr     w10, [x9, #PTX_STATE]
    cbz     w10, .Lhln_next
    ldr     x10, [x9, #PTX_NONCE]
    cmp     x10, x4
    b.hs    .Lhln_next
    ldp     x10, x11, [x9, #PTX_SENDER_W0]
    ldr     w12, [x9, #PTX_SENDER_W2]
    eor     x10, x10, x5
    eor     x11, x11, x6
    eor     x12, x12, x7
    orr     x10, x10, x11
    orr     x10, x10, x12
    cbz     x10, .Lhln_yes
.Lhln_next:
    add     x8, x8, #1
    b       .Lhln_loop
.Lhln_yes:
    mov     x0, #1
    ret
.Lhln_no:
    mov     x0, #0
    ret
FN_END mako_txpool_has_lower_nonce

/* i64 mako_txpool_insert(x0=MakoTxPool *pool, x1=const MakoPoolTx *tx) -> MAKO_OK, FULL, INVALID.
 * Inserts tx or performs +10% RBF on matching (sender, nonce); preserves count <= cap. */
FN_BEGIN mako_txpool_insert
    ldp     x4, x5, [x0, #POOL_SLOTS]           /* x4=slots, x5=cap */
    ldr     x6, [x0, #POOL_COUNT]               /* x6=count */
    cmp     x6, x5
    b.hi    .Lins_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                             /* pool */
    mov     x20, x1                             /* tx */
    mov     x21, x4                             /* slots */
    mov     x22, x5                             /* cap */
    mov     x23, x6                             /* count */
    /* free_idx at [sp, #64]. */
    add     x2, sp, #64
    bl      SYM(mako_txpool_find_slot)
    cmp     x0, x22
    b.hs    .Lins_new
    /* Existing slot at idx=x0: check +10% RBF bump. */
    lsl     x24, x0, #PTX_SHIFT
    add     x24, x21, x24
    ldp     x0, x1, [x24, #PTX_MAX_FEE]
    ldp     x2, x3, [x20, #PTX_MAX_FEE]
    bl      SYM(mako_txpool_rbf_check)
    cbnz    x0, .Lins_ret
    mov     x12, x24
    mov     x13, x20
    mov     x15, x19
    mov     x16, x23
    b       .Lins_commit
.Lins_new:
    cmp     x23, x22
    b.hs    .Lins_full
    ldr     x24, [sp, #64]
    cmp     x24, x22
    b.hs    .Lins_full
    lsl     x24, x24, #PTX_SHIFT
    add     x12, x21, x24
    mov     x13, x20
    mov     x14, #1
    mov     x15, x19
    add     x16, x23, #1
.Lins_commit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ldp     x2, x3, [x13, #0]
    ldp     x4, x5, [x13, #16]
    ldp     x6, x7, [x13, #32]
    ldp     x8, x9, [x13, #48]
    stp     x2, x3, [x12, #0]
    stp     x4, x5, [x12, #16]
    stp     x6, x7, [x12, #32]
    stp     x8, x9, [x12, #48]
    mov     w2, #TXPOOL_STATE_PENDING
    str     w2, [x12, #PTX_STATE]
    str     x16, [x15, #POOL_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lins_full:
    mov     x0, #MAKO_ERR_FULL
.Lins_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lins_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txpool_insert

/* u64 mako_txpool_find_best_idx(x0=const MakoTxPool *pool, x1=u64 base_fee) -> idx <= cap.
 * Read-only scan returning best executable lowest-nonce slot index, or cap if none. */
FN_BEGIN mako_txpool_find_best_idx
    ldp     x4, x5, [x0, #POOL_SLOTS]           /* x4=slots, x5=cap */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                             /* pool */
    mov     x20, x1                             /* base_fee */
    mov     x21, x4                             /* slots */
    mov     x22, x5                             /* cap */
    mov     x23, x5                             /* best_idx = cap (none) */
    mov     x24, #0                             /* i = 0 */
.Lfbi_loop:
    cmp     x24, x22
    b.hs    .Lfbi_done
    lsl     x25, x24, #PTX_SHIFT
    add     x25, x21, x25
    ldr     w4, [x25, #PTX_STATE]
    cbz     w4, .Lfbi_next
    ldr     x4, [x25, #PTX_MAX_FEE]
    cmp     x4, x20
    b.lo    .Lfbi_next
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_txpool_has_lower_nonce)
    cbnz    x0, .Lfbi_next
    cmp     x23, x22
    b.eq    .Lfbi_take
    mov     x0, x25
    lsl     x1, x23, #PTX_SHIFT
    add     x1, x21, x1
    mov     x2, x20
    bl      SYM(mako_txpool_tx_better)
    cbz     x0, .Lfbi_next
.Lfbi_take:
    mov     x23, x24
.Lfbi_next:
    add     x24, x24, #1
    b       .Lfbi_loop
.Lfbi_done:
    mov     x0, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_txpool_find_best_idx

/* i64 mako_txpool_pop_best_by_effective_tip(x0=MakoTxPool *pool, x1=u64 base_fee,
 *     x2=MakoPoolTx *out_tx) -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Pops highest effective-tip executable tx with no lower pending nonce for its sender. */
FN_BEGIN mako_txpool_pop_best_by_effective_tip
    ldp     x4, x5, [x0, #POOL_SLOTS]           /* x4=slots, x5=cap */
    ldr     x6, [x0, #POOL_COUNT]
    cbz     x6, .Lpop_nf_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                             /* pool */
    mov     x20, x1                             /* base_fee */
    mov     x21, x2                             /* out_tx */
    mov     x22, x4                             /* slots */
    mov     x23, x5                             /* cap */
    mov     x24, x6                             /* old_count */
    bl      SYM(mako_txpool_find_best_idx)
    cmp     x0, x23
    b.hs    .Lpop_nf
    lsl     x12, x0, #PTX_SHIFT
    add     x12, x22, x12
    ldr     x4, [x12, #PTX_MAX_FEE]
    cmp     x4, x20
    b.lo    .Lpop_nf
    mov     x11, x21
    mov     x13, x19
    sub     x14, x24, #1
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldp     x2, x3, [x12, #0]
    ldp     x4, x5, [x12, #16]
    ldp     x6, x7, [x12, #32]
    ldp     x8, x9, [x12, #48]
    str     wzr, [x12, #PTX_STATE]
    stp     x2, x3, [x11, #0]
    stp     x4, x5, [x11, #16]
    stp     x6, x7, [x11, #32]
    stp     x8, x9, [x11, #48]
    str     x14, [x13, #POOL_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lpop_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lpop_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_txpool_pop_best_by_effective_tip

/* u64 mako_txpool_evict_on_block(x0=MakoTxPool *pool, x1=const u8 *sender_20,
 *     x2=u64 confirmed_nonce) -> number of evicted transactions.
 * Zero-frame leaf scan: evicts all pending txs of sender_20 with nonce <= confirmed_nonce. */
FN_BEGIN mako_txpool_evict_on_block
    ldp     x3, x4, [x0, #POOL_SLOTS]           /* x3=slots, x4=cap */
    ldr     x5, [x0, #POOL_COUNT]               /* x5=count */
    ldp     x6, x7, [x1, #0]                    /* sender w0, w1 */
    ldr     w8, [x1, #16]                       /* sender w2 */
    mov     x9, #0                              /* i = 0 */
    mov     x10, #0                             /* evicted = 0 */
.Lev_loop:
    cmp     x9, x4
    b.hs    .Lev_done
    lsl     x11, x9, #PTX_SHIFT
    add     x11, x3, x11
    ldr     w12, [x11, #PTX_STATE]
    cbz     w12, .Lev_next
    ldr     x12, [x11, #PTX_NONCE]
    cmp     x12, x2
    b.hi    .Lev_next
    ldp     x12, x13, [x11, #PTX_SENDER_W0]
    ldr     w14, [x11, #PTX_SENDER_W2]
    eor     x12, x12, x6
    eor     x13, x13, x7
    eor     x14, x14, x8
    orr     x12, x12, x13
    orr     x12, x12, x14
    cbnz    x12, .Lev_next
    str     wzr, [x11, #PTX_STATE]
    add     x10, x10, #1
    subs    x12, x5, #1
    csel    x5, xzr, x12, lo
.Lev_next:
    add     x9, x9, #1
    b       .Lev_loop
.Lev_done:
    str     x5, [x0, #POOL_COUNT]
    mov     x0, x10
    ret
FN_END mako_txpool_evict_on_block
