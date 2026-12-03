/* Native unit, Byzantine-rejection, WAL torn-tail, and 8-seed swarm tests for partition_dst.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

/* i64 mako_test_sim_partition_dst(void) -> 0 on pass. */
FN_BEGIN mako_test_sim_partition_dst
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #640
    /* [0..127]=node, [128..383]=wal[256], [384..391]=wal_len,
     * [392..399]=replayed, [400..407]=dig1, [408..415]=dig2, [416..423]=swarm_xor */
    mov     x19, sp

    /* 1. WAL append + corruption + torn-tail recovery test. */
    mov     x0, x19
    mov     x1, #16
    bl      SYM(mako_sim_zero_u64s)
    mov     x4, #10
    mov     x5, #8
    stp     x4, x5, [x19, #SIMN_SAFE]
    mov     x4, #0x1234
    str     x4, [x19, #SIMN_STATE_ROOT]
    str     xzr, [x19, #384]
    add     x0, x19, #128
    mov     x1, #256
    add     x2, x19, #384
    mov     x3, x19
    mov     x4, #1
    bl      SYM(mako_sim_wal_append)
    cbnz    x0, .Ltpd_fail
    /* Append ckpt 2 (safe=12, fin=10). */
    mov     x4, #12
    mov     x5, #10
    stp     x4, x5, [x19, #SIMN_SAFE]
    add     x0, x19, #128
    mov     x1, #256
    add     x2, x19, #384
    mov     x3, x19
    mov     x4, #2
    bl      SYM(mako_sim_wal_append)
    cbnz    x0, .Ltpd_fail
    /* Append ckpt 3, then flip a bit in ckpt 3 checksum -> recovery must stop at 2! */
    mov     x4, #14
    mov     x5, #12
    stp     x4, x5, [x19, #SIMN_SAFE]
    add     x0, x19, #128
    mov     x1, #256
    add     x2, x19, #384
    mov     x3, x19
    mov     x4, #3
    bl      SYM(mako_sim_wal_append)
    cbnz    x0, .Ltpd_fail
    ldr     x4, [x19, #128 + 128]              /* rec[2].checksum */
    eor     x4, x4, #1
    str     x4, [x19, #128 + 128]
    /* Wipe node and recover -> must replay exactly 2 records (safe=12, fin=10). */
    mov     x0, x19
    mov     x1, #16
    bl      SYM(mako_sim_zero_u64s)
    add     x0, x19, #128
    ldr     x1, [x19, #384]
    mov     x2, x19
    add     x3, x19, #392
    bl      SYM(mako_sim_wal_recover)
    cbnz    x0, .Ltpd_fail
    ldr     x4, [x19, #392]
    cmp     x4, #2
    b.ne    .Ltpd_fail
    ldp     x4, x5, [x19, #SIMN_SAFE]
    cmp     x4, #12
    b.ne    .Ltpd_fail
    cmp     x5, #10
    b.ne    .Ltpd_fail

    /* 2. Determinism check: same seed => identical digest! */
    mov     x0, #42
    add     x1, x19, #400
    bl      SYM(mako_sim_partition_scenario)
    cbnz    x0, .Ltpd_fail
    mov     x0, #42
    add     x1, x19, #408
    bl      SYM(mako_sim_partition_scenario)
    cbnz    x0, .Ltpd_fail
    ldp     x4, x5, [x19, #400]
    cmp     x4, x5
    b.ne    .Ltpd_fail

    /* 3. 8-seed deterministic swarm covering asymmetric partitions, Byzantine gossip & WAL. */
    mov     x0, #1
    mov     x1, #8
    add     x2, x19, #416
    bl      SYM(mako_sim_partition_swarm)
    cbnz    x0, .Ltpd_fail

    mov     x0, #0
    b       .Ltpd_ret
.Ltpd_fail:
    mov     x0, #1
.Ltpd_ret:
    add     sp, sp, #640
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_sim_partition_dst
