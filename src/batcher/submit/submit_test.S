/* Native AArch64 tests for BatcherSubmitter over deterministic mock IoVtable. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "submit.inc"

SECTION_RODATA
L_sub_pay1: .ascii "v0-batch-frame-payload-1"
L_sub_pay2: .ascii "v0-batch-frame-payload-2"

/* Mock IoVtable context (32 bytes):
 *   [ctx+0]  = fake_clock_ns
 *   [ctx+8]  = send_calls
 *   [ctx+16] = last_send_len
 *   [ctx+24] = force_fail (0=ok, 1=return MAKO_ERR_IO) */
.text
.p2align 2
L_mock_clock_ns:
    ldr     x0, [x0, #0]
    ret

.p2align 2
L_mock_net_send:
    /* x0=ctx, x1=handle, x2=buf, x3=len */
    ldr     x4, [x0, #24]
    cbnz    x4, .Lmns_fail
    ldr     x4, [x0, #8]
    add     x4, x4, #1
    str     x4, [x0, #8]
    str     x3, [x0, #16]
    mov     x0, x3
    ret
.Lmns_fail:
    mov     x0, #MAKO_ERR_IO
    ret

/* Test full L1 submission lifecycle: enqueue -> send -> stall bump -> receipt confirm
 * -> safe head advance -> L1 reorg requeue + safe head rollback -> resend -> finalize GC. */
FN_BEGIN mako_test_batcher_submit_lifecycle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch (2048B): [sp+0..31]=mock_ctx, [sp+32..95]=IoVtable(64B), [sp+112..1759]=sub(1648B) */
    sub     sp, sp, #2048

    /* Init mock_ctx & IoVtable */
    mov     x19, sp                 /* mock_ctx */
    movz    x0, #1000
    str     x0, [x19, #0]           /* clock_ns = 1000 */
    str     xzr, [x19, #8]          /* send_calls = 0 */
    str     xzr, [x19, #16]
    str     xzr, [x19, #24]         /* force_fail = 0 */

    add     x20, sp, #32            /* IoVtable */
    str     x19, [x20, #IO_VT_CTX]
    ADR_PAGE(x1, L_mock_clock_ns)
    ADD_PAGEOFF(x1, L_mock_clock_ns)
    str     x1, [x20, #IO_VT_CLOCK_NS]
    str     xzr, [x20, #IO_VT_WRITE]
    str     xzr, [x20, #IO_VT_READ]
    ADR_PAGE(x1, L_mock_net_send)
    ADD_PAGEOFF(x1, L_mock_net_send)
    str     x1, [x20, #IO_VT_NET_SEND]
    str     xzr, [x20, #IO_VT_NET_RECV]
    str     xzr, [x20, #IO_VT_DISK_READ]
    str     xzr, [x20, #IO_VT_DISK_WRITE]

    add     x21, sp, #112           /* BatcherSubmitter */

    /* 1. Init submitter: max_pending=2, stall_ns=500, base_gas=100, base_blob=16, cap=500 */
    mov     x0, x21
    mov     x1, x20
    mov     x2, #7                  /* net handle */
    mov     x3, #2                  /* max_pending */
    mov     x4, #500                /* stall_ns */
    mov     x5, #100                /* base_gas */
    mov     x6, #16                 /* base_blob */
    mov     x7, #500                /* fee_cap */
    bl      SYM(mako_submit_init)
    cbnz    x0, .Lbst_fail

    /* 2. Enqueue 2 submissions (slot 0 -> l2_end=10, slot 1 -> l2_end=20) */
    mov     x0, x21
    mov     x1, #SUB_DA_BLOB
    ADR_PAGE(x2, L_sub_pay1)
    ADD_PAGEOFF(x2, L_sub_pay1)
    mov     x3, #24
    mov     x4, #10
    bl      SYM(mako_submit_enqueue)
    cbnz    x0, .Lbst_fail          /* slot 0 */

    mov     x0, x21
    mov     x1, #SUB_DA_CALLDATA
    ADR_PAGE(x2, L_sub_pay2)
    ADD_PAGEOFF(x2, L_sub_pay2)
    mov     x3, #24
    mov     x4, #20
    bl      SYM(mako_submit_enqueue)
    cmp     x0, #1
    b.ne    .Lbst_fail              /* slot 1 */

    /* 3. Send slot 0 & slot 1 over mock IoVtable */
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_submit_send_slot)
    cmp     x0, #24
    b.ne    .Lbst_fail
    mov     x0, x21
    mov     x1, #1
    bl      SYM(mako_submit_send_slot)
    cmp     x0, #24
    b.ne    .Lbst_fail
    ldr     x0, [x19, #8]           /* send_calls == 2 */
    cmp     x0, #2
    b.ne    .Lbst_fail

    /* 4. Check not stalled at t=1400 (elapsed 400 < 500), then stalled at t=1600! */
    mov     x0, #1400
    str     x0, [x19, #0]
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_submit_bump_if_stalled)
    cbnz    x0, .Lbst_fail

    mov     x0, #1600
    str     x0, [x19, #0]
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_submit_bump_if_stalled)
    cmp     x0, #1
    b.ne    .Lbst_fail
    /* Gas price bumped from 100 -> 112 (100 + 100>>3 = 112), send_calls == 3 */
    ldr     x0, [x21, #(SUB_SLOTS_OFF + SUB_TX_GAS_PRICE)]
    cmp     x0, #112
    b.ne    .Lbst_fail
    ldr     x0, [x19, #8]
    cmp     x0, #3
    b.ne    .Lbst_fail

    /* 5. Confirm slot 0 at L1 block 50 (safe_l2 -> 10) & slot 1 at L1 block 52 (safe_l2 -> 20) */
    mov     x0, x21
    mov     x1, #0
    mov     x2, #1
    mov     x3, #50
    bl      SYM(mako_submit_on_receipt)
    cmp     x0, #10
    b.ne    .Lbst_fail

    mov     x0, x21
    mov     x1, #1
    mov     x2, #1
    mov     x3, #52
    bl      SYM(mako_submit_on_receipt)
    cmp     x0, #20
    b.ne    .Lbst_fail

    /* 6. L1 reorg back to L1 block 51! Slot 1 (incl 52 > 51) MUST requeue, safe_l2 -> 10! */
    mov     x0, x21
    mov     x1, #51
    bl      SYM(mako_submit_on_l1_reorg)
    cmp     x0, #1
    b.ne    .Lbst_fail
    ldr     x0, [x21, #SUB_SAFE_L2_HEAD]
    cmp     x0, #10
    b.ne    .Lbst_fail
    ldr     x0, [x21, #(SUB_SLOTS_OFF + SUB_TX_SIZE + SUB_TX_STATE)]
    cmp     x0, #SUB_STATE_QUEUED
    b.ne    .Lbst_fail

    /* 7. Re-send requeued slot 1, confirm at L1 block 53 -> safe_l2 -> 20, then GC at 53 */
    mov     x0, x21
    mov     x1, #1
    bl      SYM(mako_submit_send_slot)
    cmp     x0, #24
    b.ne    .Lbst_fail
    mov     x0, x21
    mov     x1, #1
    mov     x2, #1
    mov     x3, #53
    bl      SYM(mako_submit_on_receipt)
    cmp     x0, #20
    b.ne    .Lbst_fail
    mov     x0, x21
    mov     x1, #53
    bl      SYM(mako_submit_gc_finalized)
    cmp     x0, #2
    b.ne    .Lbst_fail

    mov     x0, #0
    b       .Lbst_end
.Lbst_fail:
    mov     x0, #1
.Lbst_end:
    add     sp, sp, #2048
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_submit_lifecycle

/* Seeded PRNG fuzz over mako_submit_bump_fee monotonicity/cap & stall predicate. */
FN_BEGIN mako_test_batcher_submit_fee_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #32

    mov     x0, sp
    movz    x1, #0x1559
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Lsff_loop:
    cmp     x19, #256
    b.hs    .Lsff_ok
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x20, x0                 /* cur_fee */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x21, x0                 /* cap */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_submit_bump_fee)
    /* Must satisfy ret <= cap always, and if cur < cap then ret > cur */
    cmp     x0, x21
    b.hi    .Lsff_fail
    cmp     x20, x21
    b.hs    .Lsff_next
    cmp     x0, x20
    b.ls    .Lsff_fail
.Lsff_next:
    add     x19, x19, #1
    b       .Lsff_loop
.Lsff_ok:
    mov     x0, #0
    b       .Lsff_end
.Lsff_fail:
    mov     x0, #1
.Lsff_end:
    add     sp, sp, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_batcher_submit_fee_fuzz
