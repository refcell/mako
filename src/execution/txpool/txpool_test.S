/* Native AArch64 unit, spec vector, and seeded fuzz tests for src/execution/txpool/txpool.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "txpool.inc"

SECTION_RODATA
L_calldata_mix:
    .byte 0x00, 0xAB, 0x00, 0xCD, 0xEF
L_sender_a:
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    .byte 0x11, 0x11, 0x11, 0x11
L_sender_b:
    .byte 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
    .byte 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
    .byte 0x22, 0x22, 0x22, 0x22

/* Test 1: EIP-2028 / EIP-3860 / EIP-7623 intrinsic gas & +10% RBF bump vectors. */
FN_BEGIN mako_test_txpool_intrinsic_and_rbf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp

    /* Simple ETH transfer (0 bytes): exact 21000 passes, 20999 fails. */
    ADR_PAGE(x0, L_calldata_mix)
    ADD_PAGEOFF(x0, L_calldata_mix)
    mov     x1, #0
    mov     x2, #21000
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cbnz    x0, .Lir_fail

    ADR_PAGE(x0, L_calldata_mix)
    ADD_PAGEOFF(x0, L_calldata_mix)
    mov     x1, #0
    mov     x2, #20999
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cmn     x0, #7                      /* MAKO_ERR_OUT_OF_GAS == -7 */
    b.ne    .Lir_fail

    /* 5 bytes {0, AB, 0, CD, EF}: 2 zeros + 3 nonzeros = 14 tokens.
     * Pre-Prague: 21000 + 14*4 = 21056. Prague EIP-7623 floor: 21000 + 14*10 = 21140. */
    ADR_PAGE(x0, L_calldata_mix)
    ADD_PAGEOFF(x0, L_calldata_mix)
    mov     x1, #5
    mov     x2, #21056
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cbnz    x0, .Lir_fail

    ADR_PAGE(x0, L_calldata_mix)
    ADD_PAGEOFF(x0, L_calldata_mix)
    mov     x1, #5
    mov     x2, #21139
    mov     x3, #0
    mov     x4, #1
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cmn     x0, #7
    b.ne    .Lir_fail

    ADR_PAGE(x0, L_calldata_mix)
    ADD_PAGEOFF(x0, L_calldata_mix)
    mov     x1, #5
    mov     x2, #21140
    mov     x3, #0
    mov     x4, #1
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cbnz    x0, .Lir_fail

    /* Create with 5-byte initcode: 21000 + 32000 + 56 + 2 = 53058. */
    ADR_PAGE(x0, L_calldata_mix)
    ADD_PAGEOFF(x0, L_calldata_mix)
    mov     x1, #5
    movz    x2, #53058
    mov     x3, #1
    mov     x4, #0
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cbnz    x0, .Lir_fail

    /* RBF +10% bump: old=(100, 20) -> new=(110, 22) passes, (109, 22) and (110, 21) fail. */
    mov     x0, #100
    mov     x1, #20
    mov     x2, #110
    mov     x3, #22
    bl      SYM(mako_txpool_rbf_check)
    cbnz    x0, .Lir_fail

    mov     x0, #100
    mov     x1, #20
    mov     x2, #109
    mov     x3, #22
    bl      SYM(mako_txpool_rbf_check)
    cmn     x0, #1
    b.ne    .Lir_fail

    mov     x0, #100
    mov     x1, #20
    mov     x2, #110
    mov     x3, #21
    bl      SYM(mako_txpool_rbf_check)
    cmn     x0, #1
    b.ne    .Lir_fail

    /* Ceiling bump on 101 -> requires 112 (111 fails). */
    mov     x0, #101
    mov     x1, #0
    mov     x2, #111
    mov     x3, #0
    bl      SYM(mako_txpool_rbf_check)
    cmn     x0, #1
    b.ne    .Lir_fail

    mov     x0, #101
    mov     x1, #0
    mov     x2, #112
    mov     x3, #0
    bl      SYM(mako_txpool_rbf_check)
    cbnz    x0, .Lir_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #32
    ret
.Lir_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_txpool_intrinsic_and_rbf

/* Test 2: Nonce ordering, effective-tip priority, RBF replacement, capacity limit, & eviction. */
FN_BEGIN mako_test_txpool_ordering_and_evict
    stp     x29, x30, [sp, #-432]!
    mov     x29, sp
    /* pool=[sp,#16..47], slots[4]=[sp,#48..303], tx=[sp,#304..367], out=[sp,#368..431]. */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #4
    mov     x3, #100                    /* base_fee = 100 */
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Loe_fail

    /* Insert sender A nonce=1 with huge tip=500 (blocked behind nonce=0!). */
    mov     x4, #1
    str     x4, [sp, #(304 + PTX_NONCE)]
    mov     x4, #1000
    str     x4, [sp, #(304 + PTX_MAX_FEE)]
    mov     x4, #500
    str     x4, [sp, #(304 + PTX_MAX_PRIO)]
    mov     x4, #21000
    str     x4, [sp, #(304 + PTX_GAS_LIMIT)]
    mov     x4, #101
    str     x4, [sp, #(304 + PTX_TX_ID)]
    mov     x4, #0x1111
    str     x4, [sp, #(304 + PTX_SENDER_W0)]
    str     x4, [sp, #(304 + PTX_SENDER_W1)]
    str     w4, [sp, #(304 + PTX_SENDER_W2)]
    add     x0, sp, #16
    add     x1, sp, #304
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Loe_fail

    /* Insert sender A nonce=0 with lower tip=50 (tx_id=100). */
    str     xzr, [sp, #(304 + PTX_NONCE)]
    mov     x4, #200
    str     x4, [sp, #(304 + PTX_MAX_FEE)]
    mov     x4, #50
    str     x4, [sp, #(304 + PTX_MAX_PRIO)]
    mov     x4, #100
    str     x4, [sp, #(304 + PTX_TX_ID)]
    add     x0, sp, #16
    add     x1, sp, #304
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Loe_fail

    /* Insert sender B nonce=0 with tip=80 (tx_id=200). */
    mov     x4, #300
    str     x4, [sp, #(304 + PTX_MAX_FEE)]
    mov     x4, #80
    str     x4, [sp, #(304 + PTX_MAX_PRIO)]
    mov     x4, #200
    str     x4, [sp, #(304 + PTX_TX_ID)]
    mov     x4, #0x2222
    str     x4, [sp, #(304 + PTX_SENDER_W0)]
    str     x4, [sp, #(304 + PTX_SENDER_W1)]
    str     w4, [sp, #(304 + PTX_SENDER_W2)]
    add     x0, sp, #16
    add     x1, sp, #304
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Loe_fail

    /* RBF bump sender B nonce=0 to (400, 100, tx_id=201) -> replaces in-place, count stays 3! */
    mov     x4, #400
    str     x4, [sp, #(304 + PTX_MAX_FEE)]
    mov     x4, #100
    str     x4, [sp, #(304 + PTX_MAX_PRIO)]
    mov     x4, #201
    str     x4, [sp, #(304 + PTX_TX_ID)]
    add     x0, sp, #16
    add     x1, sp, #304
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Loe_fail
    ldr     x4, [sp, #(16 + POOL_COUNT)]
    cmp     x4, #3
    b.ne    .Loe_fail

    /* Pop best at base_fee=100: MUST pick sender B nonce=0 (tip=100, tx_id=201), NOT A nonce=1! */
    add     x0, sp, #16
    mov     x1, #100
    add     x2, sp, #368
    bl      SYM(mako_txpool_pop_best_by_effective_tip)
    cbnz    x0, .Loe_fail
    ldr     x4, [sp, #(368 + PTX_TX_ID)]
    cmp     x4, #201
    b.ne    .Loe_fail

    /* Pop next: MUST pick sender A nonce=0 (tx_id=100), unblocking A nonce=1! */
    add     x0, sp, #16
    mov     x1, #100
    add     x2, sp, #368
    bl      SYM(mako_txpool_pop_best_by_effective_tip)
    cbnz    x0, .Loe_fail
    ldr     x4, [sp, #(368 + PTX_TX_ID)]
    cmp     x4, #100
    b.ne    .Loe_fail

    /* Evict sender A up to confirmed_nonce=1: evicts remaining A nonce=1, count becomes 0! */
    mov     x4, #0x1111
    str     x4, [sp, #368]
    str     x4, [sp, #376]
    str     w4, [sp, #384]
    add     x0, sp, #16
    add     x1, sp, #368
    mov     x2, #1
    bl      SYM(mako_txpool_evict_on_block)
    cmp     x0, #1
    b.ne    .Loe_fail
    ldr     x4, [sp, #(16 + POOL_COUNT)]
    cbnz    x4, .Loe_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #432
    ret
.Loe_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #432
    ret
FN_END mako_test_txpool_ordering_and_evict

/* Test 3: Seeded fuzz over 512 random pool operations asserting capacity & ordering invariants. */
FN_BEGIN mako_test_txpool_fuzz
    sub     sp, sp, #736
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], pool=[sp,#64], slots[8]=[sp,#96], tx=[sp,#608], out=[sp,#672]. */
    add     x0, sp, #32
    movz    x1, #0x7001
    movk    x1, #0x8453, lsl #16
    bl      SYM(mako_prng_seed)

    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #8
    mov     x3, #50
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Ltf_fail

    mov     x19, #512
.Ltf_loop:
    cbz     x19, .Ltf_ok
    sub     x19, x19, #1

    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    mov     x20, x0
    tst     x20, #3
    b.eq    .Ltf_pop

    /* Insert random tx (4 senders, nonces 0..3). */
    and     x4, x20, #3
    str     x4, [sp, #(608 + PTX_NONCE)]
    lsr     x4, x20, #4
    and     x4, x4, #0x3FF
    add     x4, x4, #50
    str     x4, [sp, #(608 + PTX_MAX_FEE)]
    lsr     x5, x20, #16
    and     x5, x5, #0xFF
    str     x5, [sp, #(608 + PTX_MAX_PRIO)]
    mov     x4, #21000
    str     x4, [sp, #(608 + PTX_GAS_LIMIT)]
    str     x19, [sp, #(608 + PTX_TX_ID)]
    lsr     x4, x20, #28
    and     x4, x4, #3
    str     x4, [sp, #(608 + PTX_SENDER_W0)]
    str     xzr, [sp, #(608 + PTX_SENDER_W1)]
    str     wzr, [sp, #(608 + PTX_SENDER_W2)]
    add     x0, sp, #64
    add     x1, sp, #608
    bl      SYM(mako_txpool_insert)
    b       .Ltf_chk_cap

.Ltf_pop:
    add     x0, sp, #64
    mov     x1, #50
    add     x2, sp, #672
    bl      SYM(mako_txpool_pop_best_by_effective_tip)
    cbnz    x0, .Ltf_chk_cap
    /* Popped tx MUST satisfy max_fee >= base_fee (50) and have no lower nonce left for sender. */
    ldr     x4, [sp, #(672 + PTX_MAX_FEE)]
    cmp     x4, #50
    b.lo    .Ltf_fail
    add     x0, sp, #64
    add     x1, sp, #672
    bl      SYM(mako_txpool_has_lower_nonce)
    cbnz    x0, .Ltf_fail

.Ltf_chk_cap:
    /* Capacity invariant: count <= cap (8) ALWAYS holds. */
    ldr     x4, [sp, #(64 + POOL_COUNT)]
    cmp     x4, #8
    b.hi    .Ltf_fail
    b       .Ltf_loop

.Ltf_ok:
    mov     x0, #0
    b       .Ltf_done
.Ltf_fail:
    mov     x0, #1
.Ltf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #736
    ret
FN_END mako_test_txpool_fuzz
