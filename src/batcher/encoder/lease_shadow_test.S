/* Unit & seeded PRNG fuzz tests for DaArtifactLedger and ShadowEstimator. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "lease_shadow.inc"

/* int mako_test_batcher_lease_shadow(void) -> 0 on pass, nonzero fail code. */
FN_BEGIN mako_test_batcher_lease_shadow
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* Stack arena (36864B):
     *   [0..1584)      DaArtifactLedger (1584B)
     *   [1600..1664)   ShadowEstimator (64B)
     *   [1664..1728)   out_ids[6] (48B) + out_sub_id (8B)
     *   [1728..2240)   tx buffer (512B)
     *   [2240..35008)  FastLZ htab[8192] (32768B)
     */
    sub     sp, sp, #36864
    mov     x19, sp                     /* ledger */
    add     x20, sp, #1600              /* shadow */
    add     x21, sp, #1664              /* out_ids[6] */
    add     x22, sp, #1712              /* out_sub_id */
    add     x23, sp, #1728              /* tx_buf */
    add     x24, sp, #2240              /* htab */

    /* 1. Init ledger + push blobs without channel end: waits until max_blobs=6 */
    mov     x0, x19
    bl      SYM(mako_blease_init)
    cbnz    x0, .Lfail1

    mov     x25, #0
.Lpush5:
    cmp     x25, #5
    b.hs    .Lpush5_done
    mov     x0, x19
    mov     x1, #101                    /* chan_tag = 101 */
    mov     x2, #0                      /* BLOB, not last */
    mov     x3, #2                      /* 2 frames */
    mov     x4, #10000
    bl      SYM(mako_blease_push)
    cmp     x0, x25
    b.ne    .Lfail2
    add     x25, x25, #1
    b       .Lpush5
.Lpush5_done:
    /* 5 open blobs with max_blobs=6 -> NOT leased yet (exact artifact.rs!) */
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cbnz    x0, .Lfail3

    /* Push 6th blob (not last) -> now leases all 6! */
    mov     x0, x19
    mov     x1, #101
    mov     x2, #0
    mov     x3, #2
    mov     x4, #10000
    bl      SYM(mako_blease_push)
    cmp     x0, #5
    b.ne    .Lfail4
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cmp     x0, #6
    b.ne    .Lfail5
    ldr     x26, [x22]                  /* sub_id = 0 */
    cbnz    x26, .Lfail6
    ldr     x0, [x19, #BLEA_PENDING]
    cmp     x0, #6
    b.ne    .Lfail7

    /* 2. Requeue sub_id=0 -> returns 12 frames (6*2) to READY, pending=0 */
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_blease_requeue_sub)
    cmp     x0, #12
    b.ne    .Lfail8
    ldr     x0, [x19, #BLEA_READY_BLOBS]
    cmp     x0, #6
    b.ne    .Lfail9
    ldr     x0, [x19, #BLEA_PENDING]
    cbnz    x0, .Lfail10

    /* 3. Re-lease + confirm + all_confirmed_for + prune */
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cmp     x0, #6
    b.ne    .Lfail11
    ldr     x26, [x22]                  /* sub_id = 1 */
    cmp     x26, #1
    b.ne    .Lfail12
    mov     x0, x19
    mov     x1, #101
    bl      SYM(mako_blease_all_confirmed_for)
    cbnz    x0, .Lfail13
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_blease_confirm_sub)
    cmp     x0, #6
    b.ne    .Lfail14
    mov     x0, x19
    mov     x1, #101
    bl      SYM(mako_blease_all_confirmed_for)
    cmp     x0, #1
    b.ne    .Lfail15

    /* 4. HAS_LAST cut & CALLDATA barrier test (exact artifact.rs) */
    mov     x0, x19
    mov     x1, #202                    /* chan 202 blob 0 */
    mov     x2, #0
    mov     x3, #1
    mov     x4, #5000
    bl      SYM(mako_blease_push)
    mov     x0, x19
    mov     x1, #202                    /* chan 202 blob 1 HAS_LAST */
    mov     x2, #BLEA_FLAG_HAS_LAST
    mov     x3, #1
    mov     x4, #5000
    bl      SYM(mako_blease_push)
    mov     x0, x19
    mov     x1, #303                    /* chan 303 blob 0 (must wait!) */
    mov     x2, #0
    mov     x3, #1
    mov     x4, #5000
    bl      SYM(mako_blease_push)
    /* Lease should cut right after chan 202 HAS_LAST -> 2 blobs */
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cmp     x0, #2
    b.ne    .Lfail16
    /* Next lease with only chan 303 open blob -> 0 */
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cbnz    x0, .Lfail17
    /* Push calldata barrier after chan 303 -> now chan 303 blob leases (1), then calldata (1) */
    mov     x0, x19
    mov     x1, #303
    mov     x2, #BLEA_FLAG_CALLDATA
    mov     x3, #1
    mov     x4, #400
    bl      SYM(mako_blease_push)
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cmp     x0, #1
    b.ne    .Lfail18
    mov     x0, x19
    mov     x1, #6
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_blease_lease)
    cmp     x0, #1
    b.ne    .Lfail19

    /* Prune chan 101 (6 entries removed), verify clear preserves NEXT_ID */
    mov     x0, x19
    mov     x1, #101
    bl      SYM(mako_blease_prune_channel)
    cmp     x0, #6
    b.ne    .Lfail20
    ldr     x0, [x19, #BLEA_COUNT]
    cmp     x0, #4
    b.ne    .Lfail21
    ldr     x27, [x19, #BLEA_NEXT_ID]
    mov     x0, x19
    bl      SYM(mako_blease_clear)
    ldr     x0, [x19, #BLEA_COUNT]
    cbnz    x0, .Lfail22
    ldr     x0, [x19, #BLEA_NEXT_ID]
    cmp     x0, x27
    b.ne    .Lfail23

    /* 5. ShadowEstimator + Fjord FastLZ tx_da_bytes (deposit exempt vs user tx) */
    mov     x0, x23
    mov     x1, #512
    bl      SYM(mako_batcher_memzero)
    mov     w0, #0x7e                   /* Deposit tx -> 0 DA bytes! */
    strb    w0, [x23, #0]
    mov     x0, x23
    mov     x1, #512
    mov     x2, x24
    bl      SYM(mako_bshd_tx_da_bytes)
    cbnz    x0, .Lfail24

    /* Highly compressible user tx (type 0x02 + 511 zeros) -> >= 100 (Fjord floor) and < 200 */
    mov     w0, #0x02
    strb    w0, [x23, #0]
    mov     x0, x23
    mov     x1, #512
    mov     x2, x24
    bl      SYM(mako_bshd_tx_da_bytes)
    cmp     x0, #100
    b.lo    .Lfail25
    cmp     x0, #200
    b.hi    .Lfail26

    /* 6. ShadowEstimator lifecycle: init, add blocks, should_close, EWMA record_actual */
    mov     x0, x20
    mov     x1, #1000                   /* target_out = 1000 */
    mov     x2, #0                      /* default ratio = 19661 (~0.60) */
    bl      SYM(mako_bshd_init)
    cbnz    x0, .Lfail27
    mov     x0, x20
    bl      SYM(mako_bshd_should_close)
    cbnz    x0, .Lfail28

    /* Add block: raw=1000, user_da=400 -> est_da=470, ratio_est=601 -> max=601 < 1000 */
    mov     x0, x20
    mov     x1, #1000
    mov     x2, #400
    bl      SYM(mako_bshd_add_block)
    cmp     x0, #601
    b.ne    .Lfail29
    mov     x0, x20
    bl      SYM(mako_bshd_should_close)
    cbnz    x0, .Lfail30

    /* Add second block: raw=1000 -> total raw=2000 -> ratio_est=1201 >= 1000 -> should_close=1 */
    mov     x0, x20
    mov     x1, #1000
    mov     x2, #400
    bl      SYM(mako_bshd_add_block)
    cmp     x0, #1200
    b.lo    .Lfail31
    mov     x0, x20
    bl      SYM(mako_bshd_should_close)
    cmp     x0, #1
    b.ne    .Lfail32

    /* Record actual compression: raw=2000, comp=500 (0.25 = 8192 Q15).
     * EWMA: (3*19661 + 8192 + 2) >> 2 = 67177 >> 2 = 16794. */
    mov     x0, x20
    mov     x1, #2000
    mov     x2, #500
    bl      SYM(mako_bshd_record_actual)
    mov     x1, #16794
    cmp     x0, x1
    b.ne    .Lfail33
    ldr     x0, [x20, #BSHD_BLOCKS]
    cbnz    x0, .Lfail34

    /* 7. Fuzz EWMA bounds across 64 random ratios -> always in [BSHD_RATIO_MIN, BSHD_RATIO_MAX] */
    movz    x25, #0x1337
    str     x25, [x22, #8]
    mov     x26, #0
.Lfuzz_ewma:
    cmp     x26, #64
    b.hs    .Lfuzz_done
    add     x0, x22, #8
    bl      SYM(mako_prng_next)
    and     x1, x0, #0xffff
    add     x1, x1, #1                  /* actual_raw in [1, 65536] */
    lsr     x2, x0, #16
    and     x2, x2, #0x1ffff            /* actual_comp in [0, 131071] */
    mov     x0, x20
    bl      SYM(mako_bshd_record_actual)
    cmp     x0, #BSHD_RATIO_MIN
    b.lo    .Lfail35
    mov     x1, #BSHD_RATIO_MAX
    cmp     x0, x1
    b.hi    .Lfail36
    add     x26, x26, #1
    b       .Lfuzz_ewma
.Lfuzz_done:
    mov     x0, #0
    b       .Ldone

.Lfail1:  mov x0, #1;  b .Ldone
.Lfail2:  mov x0, #2;  b .Ldone
.Lfail3:  mov x0, #3;  b .Ldone
.Lfail4:  mov x0, #4;  b .Ldone
.Lfail5:  mov x0, #5;  b .Ldone
.Lfail6:  mov x0, #6;  b .Ldone
.Lfail7:  mov x0, #7;  b .Ldone
.Lfail8:  mov x0, #8;  b .Ldone
.Lfail9:  mov x0, #9;  b .Ldone
.Lfail10: mov x0, #10; b .Ldone
.Lfail11: mov x0, #11; b .Ldone
.Lfail12: mov x0, #12; b .Ldone
.Lfail13: mov x0, #13; b .Ldone
.Lfail14: mov x0, #14; b .Ldone
.Lfail15: mov x0, #15; b .Ldone
.Lfail16: mov x0, #16; b .Ldone
.Lfail17: mov x0, #17; b .Ldone
.Lfail18: mov x0, #18; b .Ldone
.Lfail19: mov x0, #19; b .Ldone
.Lfail20: mov x0, #20; b .Ldone
.Lfail21: mov x0, #21; b .Ldone
.Lfail22: mov x0, #22; b .Ldone
.Lfail23: mov x0, #23; b .Ldone
.Lfail24: mov x0, #24; b .Ldone
.Lfail25: mov x0, #25; b .Ldone
.Lfail26: mov x0, #26; b .Ldone
.Lfail27: mov x0, #27; b .Ldone
.Lfail28: mov x0, #28; b .Ldone
.Lfail29: mov x0, #29; b .Ldone
.Lfail30: mov x0, #30; b .Ldone
.Lfail31: mov x0, #31; b .Ldone
.Lfail32: mov x0, #32; b .Ldone
.Lfail33: mov x0, #33; b .Ldone
.Lfail34: mov x0, #34; b .Ldone
.Lfail35: mov x0, #35; b .Ldone
.Lfail36: mov x0, #36
.Ldone:
    add     sp, sp, #36864
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_batcher_lease_shadow
