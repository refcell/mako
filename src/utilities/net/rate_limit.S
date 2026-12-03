/* Deterministic IoVtable-clock token-bucket rate limiter & bounded LRU peer quota table
 * for Base L2 JSON-RPC & P2P anti-DoS in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* 1. u64 mako_rl_div_u64(u64 a, u64 b) -> a / b (precond: b > 0). Pure leaf. */
FN_BEGIN mako_rl_div_u64
    udiv    x0, x0, x1
    ret
FN_END mako_rl_div_u64

/* 2. u64 mako_rl_sat_mul(u64 a, u64 b) -> min(a * b, UINT64_MAX). Pure leaf. */
FN_BEGIN mako_rl_sat_mul
    mul     x2, x0, x1
    umulh   x3, x0, x1
    cmp     x3, #0
    csinv   x0, x2, xzr, eq
    ret
FN_END mako_rl_sat_mul

/* 3. i64 mako_rl_init(MakoTokenBucket *b, u64 cap, u64 refill_amt, u64 interval_ms, u64 now_ms)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_rl_init
    cbz     x1, .Lrl_in_inv
    cbz     x2, .Lrl_in_inv
    cbz     x3, .Lrl_in_inv
    mov     x8, #1
    lsl     x8, x8, #40                 /* RL_MAX_CAP = 1 << 40 */
    cmp     x1, x8
    b.hi    .Lrl_in_inv
    cmp     x2, x8
    b.hi    .Lrl_in_inv
    stp     x1, x2, [x0, #RL_CAP]
    stp     x3, x1, [x0, #RL_INTERVAL_MS]   /* interval_ms, tokens = cap */
    stp     x4, xzr, [x0, #RL_LAST_MS]      /* last_ms = now_ms, denied = 0 */
    mov     x0, #MAKO_OK
    ret
.Lrl_in_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rl_init

/* 4. u64 mako_rl_refill(MakoTokenBucket *b, u64 now_ms) -> updated tokens (0..=cap).
 * Advances last_ms by exact integer ticks so sub-interval remainder is preserved. */
FN_BEGIN mako_rl_refill
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* b */
    mov     x20, x1                     /* now_ms */
    ldp     x21, x22, [x19, #RL_CAP]        /* cap, refill_amt */
    ldp     x23, x24, [x19, #RL_INTERVAL_MS]/* interval_ms, tokens */
    ldr     x8, [x19, #RL_LAST_MS]
    cbz     x23, .Lrl_rf_same
    cmp     x20, x8
    b.ls    .Lrl_rf_same                /* clock unchanged or skewed backward */
    sub     x0, x20, x8                 /* elapsed = now_ms - last_ms */
    mov     x1, x23
    bl      SYM(mako_rl_div_u64)
    cbz     x0, .Lrl_rf_same            /* < 1 interval elapsed */
    mov     x20, x0                     /* ticks > 0 */
    /* advance_ms = sat_mul(ticks, interval_ms) */
    mov     x1, x23
    bl      SYM(mako_rl_sat_mul)
    mov     x23, x0                     /* advance_ms */
    /* added_tokens = sat_mul(ticks, refill_amt) */
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_rl_sat_mul)
    /* new_tokens = min(cap, sat_add(tokens, added)) */
    adds    x9, x24, x0
    csinv   x9, x9, xzr, cc
    cmp     x9, x21
    csel    x9, x21, x9, hi
    ldr     x8, [x19, #RL_LAST_MS]
    adds    x10, x8, x23
    csinv   x10, x10, xzr, cc
    mov     x1, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x9, x10, [x1, #RL_TOKENS]
    mov     x0, x9
    ret
.Lrl_rf_same:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rl_refill

/* 5. i64 mako_rl_try_acquire(MakoTokenBucket *b, u64 cost, u64 now_ms)
 *      -> MAKO_OK, MAKO_ERR_FULL (rate limited), or MAKO_ERR_INVALID (cost == 0 or > cap). */
FN_BEGIN mako_rl_try_acquire
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* b */
    mov     x20, x1                     /* cost */
    ldr     x21, [x19, #RL_CAP]
    cbz     x20, .Lrl_ta_inv
    cmp     x20, x21
    b.hi    .Lrl_ta_inv
    mov     x1, x2                      /* now_ms */
    bl      SYM(mako_rl_refill)         /* x0 = tokens <= cap */
    cmp     x0, x20
    b.lo    .Lrl_ta_deny
    sub     x8, x0, x20                 /* remaining tokens */
    mov     x1, x19
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x8, [x1, #RL_TOKENS]
    mov     x0, #MAKO_OK
    ret
.Lrl_ta_deny:
    ldr     x8, [x19, #RL_DENIED]
    adds    x9, x8, #1
    csinv   x9, x9, xzr, cc             /* saturating denied++ */
    mov     x1, x19
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x9, [x1, #RL_DENIED]
    mov     x0, #MAKO_ERR_FULL
    ret
.Lrl_ta_inv:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rl_try_acquire

/* 6. u64 mako_rl_retry_after_ms(const MakoTokenBucket *b, u64 cost, u64 now_ms)
 *      -> minimum ms to wait until `cost` tokens are available (0 if already available). */
FN_BEGIN mako_rl_retry_after_ms
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                     /* cost */
    mov     x20, x2                     /* now_ms */
    ldr     x21, [x0, #RL_REFILL_AMT]
    ldp     x22, x23, [x0, #RL_INTERVAL_MS] /* interval_ms, tokens */
    ldr     x24, [x0, #RL_LAST_MS]
    cmp     x19, x23
    b.ls    .Lrl_ra_zero
    cbz     x21, .Lrl_ra_zero
    sub     x8, x19, x23                /* deficit = cost - tokens */
    sub     x9, x21, #1
    adds    x0, x8, x9                  /* ceil num = sat_add(deficit, refill - 1) */
    csinv   x0, x0, xzr, cc
    mov     x1, x21
    bl      SYM(mako_rl_div_u64)        /* ticks_needed */
    mov     x1, x22
    bl      SYM(mako_rl_sat_mul)        /* wait_from_last = sat_mul(ticks, interval_ms) */
    adds    x8, x24, x0                 /* wake_ms = sat_add(last_ms, wait_from_last) */
    csinv   x8, x8, xzr, cc
    cmp     x8, x20
    b.ls    .Lrl_ra_zero
    sub     x0, x8, x20
    b       .Lrl_ra_ret
.Lrl_ra_zero:
    mov     x0, #0
.Lrl_ra_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rl_retry_after_ms

/* 7. i64 mako_rl_acquire_vt(MakoTokenBucket *b, u64 cost, const MakoIoVtable *vt)
 *      -> MAKO_OK, MAKO_ERR_FULL, or MAKO_ERR_INVALID using IoVtable deterministic clock. */
FN_BEGIN mako_rl_acquire_vt
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* b */
    mov     x20, x1                     /* cost */
    mov     x0, x2                      /* vt */
    bl      SYM(mako_io_clock_ns)       /* x0 = now_ns */
    movz    x1, #0x4240                 /* 1_000_000 = 0x000F4240 */
    movk    x1, #0x000F, lsl #16
    bl      SYM(mako_rl_div_u64)        /* x0 = now_ms */
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rl_try_acquire)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rl_acquire_vt

/* 8. i64 mako_rl_table_find_or_alloc(const MakoPeerQuotaEntry *tbl, u64 cap_slots,
 *                                    u64 peer_key, u64 *slot_out)
 *      -> 1 (existing peer), 0 (empty or LRU-evicted slot), or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_rl_table_find_or_alloc
    cbz     x1, .Lrl_tf_inv
    cmp     x1, #RL_MAX_PEERS
    b.hi    .Lrl_tf_inv
    cbz     x2, .Lrl_tf_inv             /* peer_key == 0 reserved */
    mov     x4, #0                      /* i = 0..cap_slots */
    mov     x5, #RL_MAX_PEERS           /* first_empty = sentinel 64 */
    mov     x6, #0                      /* lru_idx = 0 */
    movn    x7, #0                      /* lru_ms = UINT64_MAX */
.Lrl_tf_loop:
    cmp     x4, x1
    b.hs    .Lrl_tf_done
    lsl     x8, x4, #6                  /* byte_off = i * 64 */
    add     x9, x0, x8
    ldp     x10, x11, [x9, #RL_PEER_KEY]/* key, in_use */
    cbz     x11, .Lrl_tf_empty
    cmp     x10, x2
    b.eq    .Lrl_tf_hit
    ldr     x12, [x9, #(RL_PEER_BUCKET + RL_LAST_MS)]
    cmp     x12, x7
    b.hs    .Lrl_tf_next
    mov     x7, x12
    mov     x6, x4
    b       .Lrl_tf_next
.Lrl_tf_empty:
    cmp     x5, #RL_MAX_PEERS
    b.lo    .Lrl_tf_next
    mov     x5, x4                      /* record first empty slot */
.Lrl_tf_next:
    add     x4, x4, #1
    b       .Lrl_tf_loop
.Lrl_tf_hit:
    str     x4, [x3]
    mov     x0, #1
    ret
.Lrl_tf_done:
    cmp     x5, #RL_MAX_PEERS
    csel    x6, x5, x6, lo              /* prefer empty slot, else LRU slot */
    str     x6, [x3]
    mov     x0, #0
    ret
.Lrl_tf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rl_table_find_or_alloc

/* 9. i64 mako_rl_table_allow(MakoPeerQuotaEntry *tbl, u64 cap_slots, u64 peer_key,
 *                            u64 cost, u64 now_ms, const MakoTokenBucket *tmpl)
 *      -> MAKO_OK, MAKO_ERR_FULL, or MAKO_ERR_INVALID. */
FN_BEGIN mako_rl_table_allow
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=slot */
    mov     x19, x0                     /* tbl */
    mov     x20, x2                     /* peer_key */
    mov     x21, x3                     /* cost */
    mov     x22, x4                     /* now_ms */
    mov     x23, x5                     /* tmpl */
    add     x3, sp, #64
    bl      SYM(mako_rl_table_find_or_alloc)
    cmp     x0, #0
    b.lt    .Lrl_tl_ret
    ldr     x8, [sp, #64]               /* slot in 0..cap_slots-1 */
    lsl     x8, x8, #6                  /* slot * 64 */
    add     x24, x19, x8                /* entry ptr */
    cbnz    x0, .Lrl_tl_acq             /* existing peer */
    /* Initialize newly allocated / evicted peer slot */
    mov     x9, #1
    stp     x20, x9, [x24, #RL_PEER_KEY]
    add     x0, x24, #RL_PEER_BUCKET
    ldp     x1, x2, [x23, #RL_CAP]      /* cap, refill_amt */
    ldr     x3, [x23, #RL_INTERVAL_MS]
    mov     x4, x22                     /* now_ms */
    bl      SYM(mako_rl_init)
    cbnz    x0, .Lrl_tl_ret
.Lrl_tl_acq:
    add     x0, x24, #RL_PEER_BUCKET
    mov     x1, x21                     /* cost */
    mov     x2, x22                     /* now_ms */
    bl      SYM(mako_rl_try_acquire)
.Lrl_tl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rl_table_allow
