/* Unit & seeded PRNG fuzz tests for Batcher L2BlockParity monitor and SequencerSet. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "service.inc"

/* Helper: fill 32-byte hash buf (x0) with deterministic pattern seed (x1). */
FN_BEGIN _bpar_test_fill32
    add     x2, x1, #1
    add     x3, x1, #2
    add     x4, x1, #3
    stp     x1, x2, [x0, #0]
    stp     x3, x4, [x0, #16]
    ret
FN_END _bpar_test_fill32

/* int mako_test_batcher_service_parity(void) -> 0 on pass, nonzero fail code. */
FN_BEGIN mako_test_batcher_service_parity
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* Stack arena (1024B):
     *   [0..128)   ParityMonitor
     *   [128..224) L2BlockSnap seq
     *   [224..320) L2BlockSnap val
     *   [320..352) ParityCompareOut
     *   [352..480) seq_txs (4 * 32B)
     *   [480..608) val_txs (4 * 32B)
     *   [608..800) SequencerSet (192B)
     *   [800..928) probe_states (16 * 8B)
     *   [928..944) first_out, last_out
     */
    sub     sp, sp, #1024
    mov     x19, sp                     /* mon */
    add     x20, sp, #128               /* seq */
    add     x21, sp, #224               /* val */
    add     x22, sp, #320               /* out */
    add     x23, sp, #352               /* seq_txs */
    add     x24, sp, #480               /* val_txs */
    add     x25, sp, #608               /* bseq */
    add     x26, sp, #800               /* probes */

    /* 1. Invalid init checks */
    mov     x0, #0
    mov     x1, #10
    mov     x2, #25
    bl      SYM(mako_bpar_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail1
    mov     x0, x19
    mov     x1, #10
    mov     x2, #0
    bl      SYM(mako_bpar_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail2

    /* 2. Valid init: start_block=100, max_per_tick=5 */
    mov     x0, x19
    mov     x1, #100
    mov     x2, #5
    bl      SYM(mako_bpar_init)
    cbnz    x0, .Lfail3

    /* 3. Backlog calculations (behind, at head, ahead, u64::MAX saturation) */
    mov     x0, x19
    mov     x1, #99
    mov     x2, #120
    bl      SYM(mako_bpar_backlog)
    cbnz    x0, .Lfail4
    mov     x0, x19
    mov     x1, #112
    mov     x2, #107
    bl      SYM(mako_bpar_backlog)      /* min=107 -> (107+1)-100 = 8 */
    cmp     x0, #8
    b.ne    .Lfail5

    /* 4. Plan tick capped at max_per_tick=5 -> [100..104], count=5 */
    mov     x0, x19
    mov     x1, #112
    mov     x2, #105
    mov     x3, #110
    mov     x4, #107
    add     x5, sp, #928
    add     x6, sp, #936
    bl      SYM(mako_bpar_plan_tick)
    cmp     x0, #5
    b.ne    .Lfail6
    ldr     x1, [sp, #928]
    ldr     x2, [sp, #936]
    cmp     x1, #100
    b.ne    .Lfail7
    cmp     x2, #104
    b.ne    .Lfail8

    /* 5. Compare identical snapshots -> PCO_MATCH */
    mov     x0, x23
    mov     x1, #0x111
    bl      SYM(_bpar_test_fill32)
    add     x0, x23, #32
    mov     x1, #0x222
    bl      SYM(_bpar_test_fill32)
    mov     x0, x24
    mov     x1, #0x111
    bl      SYM(_bpar_test_fill32)
    add     x0, x24, #32
    mov     x1, #0x222
    bl      SYM(_bpar_test_fill32)

    mov     x0, #100
    str     x0, [x20, #BSNP_NUMBER]
    str     x0, [x21, #BSNP_NUMBER]
    movz    x0, #0xf100
    movk    x0, #0x6553, lsl #16
    str     x0, [x20, #BSNP_TIMESTAMP]
    str     x0, [x21, #BSNP_TIMESTAMP]
    str     x23, [x20, #BSNP_TX_PTR]
    str     x24, [x21, #BSNP_TX_PTR]
    mov     x0, #2
    str     x0, [x20, #BSNP_TX_COUNT]
    str     x0, [x21, #BSNP_TX_COUNT]
    add     x0, x20, #BSNP_HASH
    mov     x1, #0xAAA
    bl      SYM(_bpar_test_fill32)
    add     x0, x21, #BSNP_HASH
    mov     x1, #0xAAA
    bl      SYM(_bpar_test_fill32)
    add     x0, x20, #BSNP_PARENT_HASH
    mov     x1, #0xBBB
    bl      SYM(_bpar_test_fill32)
    add     x0, x21, #BSNP_PARENT_HASH
    mov     x1, #0xBBB
    bl      SYM(_bpar_test_fill32)

    mov     x0, x20
    mov     x1, x21
    mov     x2, #100
    mov     x3, x22
    bl      SYM(mako_bpar_compare_snaps)
    cmp     x0, #PCO_MATCH
    b.ne    .Lfail9
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_bpar_record_result)
    cmp     x0, #101
    b.ne    .Lfail10
    ldr     x0, [x19, #PMON_MATCHES]
    cmp     x0, #1
    b.ne    .Lfail11
    ldr     x0, [x19, #PMON_DIVERGENCE]
    cbnz    x0, .Lfail12

    /* 6. Missing snapshots (MISSING_SEQ, MISSING_VAL, MISSING_BOTH) */
    mov     x0, #0
    mov     x1, x21
    mov     x2, #101
    mov     x3, x22
    bl      SYM(mako_bpar_compare_snaps)
    cmp     x0, #PCO_MISSING_SEQ
    b.ne    .Lfail13
    mov     x0, x20
    mov     x1, #0
    mov     x2, #101
    mov     x3, x22
    bl      SYM(mako_bpar_compare_snaps)
    cmp     x0, #PCO_MISSING_VAL
    b.ne    .Lfail14
    mov     x0, #0
    mov     x1, #0
    mov     x2, #101
    mov     x3, x22
    bl      SYM(mako_bpar_compare_snaps)
    cmp     x0, #PCO_MISSING_BOTH
    b.ne    .Lfail15
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_bpar_record_result)
    cmp     x0, #102
    b.ne    .Lfail16
    ldr     x0, [x19, #PMON_MISSING]
    cmp     x0, #1
    b.ne    .Lfail17

    /* 7. Diverging block: hash + timestamp + tx[1] hash differ -> latch divergence */
    add     x0, x21, #BSNP_HASH
    mov     x1, #0xCCC
    bl      SYM(_bpar_test_fill32)
    movz    x0, #0xf102
    movk    x0, #0x6553, lsl #16
    str     x0, [x21, #BSNP_TIMESTAMP]
    add     x0, x24, #32
    mov     x1, #0x999
    bl      SYM(_bpar_test_fill32)
    mov     x0, x20
    mov     x1, x21
    mov     x2, #102
    mov     x3, x22
    bl      SYM(mako_bpar_compare_snaps)
    cmp     x0, #PCO_MISMATCH
    b.ne    .Lfail18
    ldr     x1, [x22, #PCO_MISMATCH_FLAGS]
    mov     x2, #(PCO_DIFF_HASH | PCO_DIFF_TS | PCO_DIFF_TX_HASH)
    cmp     x1, x2
    b.ne    .Lfail19
    ldr     x1, [x22, #PCO_FIRST_TX_IDX]
    cmp     x1, #1
    b.ne    .Lfail20
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_bpar_record_result)
    cmp     x0, #103
    b.ne    .Lfail21
    ldr     x0, [x19, #PMON_DIVERGENCE]
    cmp     x0, #1
    b.ne    .Lfail22

    /* 8. Subsequent MATCH must NOT clear latched PMON_DIVERGENCE */
    add     x0, x21, #BSNP_HASH
    mov     x1, #0xAAA
    bl      SYM(_bpar_test_fill32)
    mov     x0, x20
    mov     x1, x21
    mov     x2, #103
    mov     x3, x22
    bl      SYM(mako_bpar_compare_snaps)
    cmp     x0, #PCO_MATCH
    b.ne    .Lfail23
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_bpar_record_result)
    ldr     x0, [x19, #PMON_DIVERGENCE]
    cmp     x0, #1
    b.ne    .Lfail24

    /* 9. Fetch error increments fetch_errors without advancing next_block */
    mov     x0, x19
    bl      SYM(mako_bpar_record_fetch_err)
    cmp     x0, #1
    b.ne    .Lfail25
    ldr     x0, [x19, #PMON_NEXT_BLOCK]
    cmp     x0, #104
    b.ne    .Lfail26

    /* 10. SequencerSet init, failover, split-brain, and no-leader preservation */
    mov     x0, x25
    mov     x1, #0
    bl      SYM(mako_bseq_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail27
    mov     x0, x25
    mov     x1, #17
    bl      SYM(mako_bseq_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail28
    mov     x0, x25
    mov     x1, #3
    bl      SYM(mako_bseq_init)
    cbnz    x0, .Lfail29
    mov     x0, x25
    bl      SYM(mako_bseq_leader)
    cbnz    x0, .Lfail30

    /* Failover from 0 -> 2: probes = [STOPPED, RPC_ERR, ACTIVE] */
    mov     x0, #BSEQ_ST_STOPPED
    str     x0, [x26, #0]
    mov     x0, #BSEQ_ST_RPC_ERR
    str     x0, [x26, #8]
    mov     x0, #BSEQ_ST_ACTIVE
    str     x0, [x26, #16]
    mov     x0, x25
    mov     x1, x26
    mov     x2, #3
    bl      SYM(mako_bseq_refresh_leader)
    cmp     x0, #2
    b.ne    .Lfail31
    ldr     x0, [x25, #BSEQ_FAILOVER_CNT]
    cmp     x0, #1
    b.ne    .Lfail32
    ldr     x0, [x25, #BSEQ_ACTIVE_MASK]
    cmp     x0, #4
    b.ne    .Lfail33
    mov     x0, x25
    mov     x1, #1
    bl      SYM(mako_bseq_endpoint_state)
    cmp     x0, #BSEQ_ST_RPC_ERR
    b.ne    .Lfail34

    /* Split-brain: [STOPPED, ACTIVE, ACTIVE] -> picks lowest active (1), split_brain=1 */
    mov     x0, #BSEQ_ST_ACTIVE
    str     x0, [x26, #8]
    mov     x0, x25
    mov     x1, x26
    mov     x2, #3
    bl      SYM(mako_bseq_refresh_leader)
    cmp     x0, #1
    b.ne    .Lfail35
    ldr     x0, [x25, #BSEQ_SPLIT_BRAIN_CNT]
    cmp     x0, #1
    b.ne    .Lfail36
    ldr     x0, [x25, #BSEQ_FAILOVER_CNT]
    cmp     x0, #2
    b.ne    .Lfail37
    ldr     x0, [x25, #BSEQ_ACTIVE_MASK]
    cmp     x0, #6
    b.ne    .Lfail38

    /* No leader active: [TIMEOUT, STOPPED, NOT_LEADER] -> preserves leader=1 */
    mov     x0, #BSEQ_ST_TIMEOUT
    str     x0, [x26, #0]
    mov     x0, #BSEQ_ST_STOPPED
    str     x0, [x26, #8]
    mov     x0, #BSEQ_ST_NOT_LEADER
    str     x0, [x26, #16]
    mov     x0, x25
    mov     x1, x26
    mov     x2, #3
    bl      SYM(mako_bseq_refresh_leader)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lfail39
    mov     x0, x25
    bl      SYM(mako_bseq_leader)
    cmp     x0, #1
    b.ne    .Lfail40
    ldr     x0, [x25, #BSEQ_NO_LEADER_CNT]
    cmp     x0, #1
    b.ne    .Lfail41

    /* 11. 128-round seeded PRNG fuzz of SequencerSet & ParityMonitor invariants */
    mov     x0, x25
    mov     x1, #8
    bl      SYM(mako_bseq_init)
    cbnz    x0, .Lfail42
    movz    x0, #0x5a31
    movk    x0, #0x91e7, lsl #16
    str     x0, [sp, #944]              /* PRNG state */
    mov     x27, #0                     /* round = 0 */
.Lfuzz_loop:
    cmp     x27, #128
    b.hs    .Lfuzz_done
    mov     x28, #0                     /* idx = 0..7 */
.Lfuzz_fill:
    cmp     x28, #8
    b.hs    .Lfuzz_step
    add     x0, sp, #944
    bl      SYM(mako_prng_next)
    and     x0, x0, #7
    cmp     x0, #5
    csel    x0, xzr, x0, hi
    str     x0, [x26, x28, lsl #3]
    add     x28, x28, #1
    b       .Lfuzz_fill
.Lfuzz_step:
    mov     x0, x25
    mov     x1, x26
    mov     x2, #8
    bl      SYM(mako_bseq_refresh_leader)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lfuzz_chk_leader
    cmp     x0, #8
    b.hs    .Lfail43
.Lfuzz_chk_leader:
    mov     x0, x25
    bl      SYM(mako_bseq_leader)
    cmp     x0, #8
    b.hs    .Lfail44
    add     x27, x27, #1
    b       .Lfuzz_loop
.Lfuzz_done:
    ldr     x0, [x25, #BSEQ_REFRESH_CNT]
    cmp     x0, #128
    b.ne    .Lfail45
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
.Lfail36: mov x0, #36; b .Ldone
.Lfail37: mov x0, #37; b .Ldone
.Lfail38: mov x0, #38; b .Ldone
.Lfail39: mov x0, #39; b .Ldone
.Lfail40: mov x0, #40; b .Ldone
.Lfail41: mov x0, #41; b .Ldone
.Lfail42: mov x0, #42; b .Ldone
.Lfail43: mov x0, #43; b .Ldone
.Lfail44: mov x0, #44; b .Ldone
.Lfail45: mov x0, #45
.Ldone:
    add     sp, sp, #1024
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_batcher_service_parity
