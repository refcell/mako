/* Multi-node Base L2 200ms DST scenario driver (sequencer, verifiers, fault/crash injection). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

/* void mako_sim_chain_root(u8 out_root[32], const u8 parent_root[32], u64 block_num).
 * Computes deterministic Keccak-256 chain root = keccak256(parent_root[32] || block_num). */
FN_BEGIN mako_sim_chain_root
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* [sp,#16..55] = 40-byte preimage */
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [sp, #16]
    stp     x5, x6, [sp, #32]
    str     x2, [sp, #48]
    add     x1, sp, #16
    mov     x2, #40
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_chain_root

/* void mako_sim_seq_advance(MakoSimNode *node0, u8 out_msg[48]).
 * Advances node0 heads by 1 L2 block, chains Keccak-256 root, and fills 48B gossip msg. */
FN_BEGIN mako_sim_seq_advance
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0             /* node0 */
    mov     x20, x1             /* out_msg[48] */
    ldr     x1, [x19, #SIMN_UNSAFE]
    add     x1, x1, #1
    str     x1, [x19, #SIMN_UNSAFE]
    str     x1, [x19, #SIMN_SAFE]
    cmp     x1, #2
    sub     x2, x1, #2
    csel    x2, x2, xzr, hs
    str     x2, [x19, #SIMN_FINALIZED]
    stp     x1, x2, [x20, #0]
    add     x0, x20, #16
    mov     x2, x1
    add     x1, x19, #SIMN_STATE_ROOT
    bl      SYM(mako_sim_chain_root)
    ldp     x3, x4, [x20, #16]
    ldp     x5, x6, [x20, #32]
    stp     x3, x4, [x19, #SIMN_STATE_ROOT]
    stp     x5, x6, [x19, #SIMN_STATE_ROOT + 16]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sim_seq_advance

/* i64 mako_sim_tick_sequencer(MakoSimWorld *w) -> 0 / ERR. */
FN_BEGIN mako_sim_tick_sequencer
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..95] = 48-byte L2 gossip msg */
    mov     x19, x0             /* world */
    ldr     x20, [x19, #SIMW_NODES]
    ldr     x21, [x19, #SIMW_NODE_CNT]
    cbz     x21, .Lsts_bad
    mov     x0, x20
    add     x1, sp, #48
    bl      SYM(mako_sim_seq_advance)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_sim_disk_persist)
    mov     x22, #1             /* dst = 1 .. node_cnt - 1 */
.Lsts_bcast:
    cmp     x22, x21
    b.hs    .Lsts_ok
    mov     x0, x19
    mov     x1, #0
    mov     x2, x22
    add     x3, sp, #48
    mov     x4, #48
    bl      SYM(mako_sim_net_send)
    add     x22, x22, #1
    b       .Lsts_bcast
.Lsts_ok:
    mov     x0, #MAKO_OK
    b       .Lsts_ret
.Lsts_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lsts_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_sim_tick_sequencer

/* u64 mako_sim_apply_block(MakoSimNode *node, const u8 msg[48]) -> 1 if applied else 0. */
FN_BEGIN mako_sim_apply_block
    ldr     x2, [x1, #0]        /* msg.block_num */
    ldr     x3, [x0, #SIMN_SAFE]
    cmp     x2, x3
    b.ls    .Lsab_skip
    ldr     x4, [x1, #8]        /* msg.fin_num */
    cmp     x4, x2
    csel    x4, x2, x4, hi
    ldr     x5, [x0, #SIMN_FINALIZED]
    cmp     x4, x5
    csel    x4, x4, x5, hi
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x1, #32]
    ldr     x9, [x0, #SIMN_RX_COUNT]
    add     x9, x9, #1
    str     x2, [x0, #SIMN_UNSAFE]
    str     x2, [x0, #SIMN_SAFE]
    str     x4, [x0, #SIMN_FINALIZED]
    stp     x5, x6, [x0, #SIMN_STATE_ROOT]
    stp     x7, x8, [x0, #SIMN_STATE_ROOT + 16]
    str     x9, [x0, #SIMN_RX_COUNT]
    mov     x0, #1
    ret
.Lsab_skip:
    mov     x0, #0
    ret
FN_END mako_sim_apply_block

/* void mako_sim_step_verifier(MakoSimWorld *w, u64 node_id).
 * Polls one ready message for verifier node_id, applies block, and injects crash/restart. */
FN_BEGIN mako_sim_step_verifier
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=out_src, [sp,#56..103]=msg_buf[48] */
    mov     x19, x0             /* world */
    mov     x20, x1             /* node_id */
    ldr     x21, [x19, #SIMW_NODES]
    add     x21, x21, x20, lsl #7
    ldr     x0, [x21, #SIMN_ALIVE]
    cbnz    x0, .Lssv_alive
    /* Crashed verifier restarts with 50% chance per slot (PRNG bit 0). */
    add     x0, x19, #SIMW_PRNG
    bl      SYM(mako_prng_next)
    tbz     x0, #0, .Lssv_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_sim_node_restart)
    b       .Lssv_ret
.Lssv_alive:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    mov     x4, #48
    bl      SYM(mako_sim_net_recv)
    cmp     x0, #48
    b.ne    .Lssv_crash_chk
    mov     x0, x21
    add     x1, sp, #56
    bl      SYM(mako_sim_apply_block)
    cbz     x0, .Lssv_crash_chk
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_sim_disk_persist)
.Lssv_crash_chk:
    ldr     x22, [x19, #SIMW_FAULTS + SIMF_CRASH_PPM]
    cbz     x22, .Lssv_ret
    add     x0, x19, #SIMW_PRNG
    bl      SYM(mako_prng_next)
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16
    udiv    x2, x0, x1
    msub    x2, x2, x1, x0
    cmp     x2, x22
    b.hs    .Lssv_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_sim_node_crash)
.Lssv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_sim_step_verifier

/* i64 mako_sim_tick_all(MakoSimWorld *w) -> 0 / ERR.
 * Advances clock by 200ms, steps sequencer + all verifiers, checks invariants, mixes digest. */
FN_BEGIN mako_sim_tick_all
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    movz    x1, #(SIM_SLOT_NS & 0xffff)
    movk    x1, #(SIM_SLOT_NS >> 16), lsl #16
    bl      SYM(mako_sim_clock_advance)
    cbnz    x0, .Lsta_ret
    mov     x0, x19
    bl      SYM(mako_sim_tick_sequencer)
    cbnz    x0, .Lsta_ret
    ldr     x20, [x19, #SIMW_NODE_CNT]
    cmp     x20, #SIM_MAX_NODES
    b.hi    .Lsta_inv
    mov     x21, #1
.Lsta_vloop:
    cmp     x21, x20
    b.hs    .Lsta_inv
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_sim_step_verifier)
    add     x21, x21, #1
    b       .Lsta_vloop
.Lsta_inv:
    mov     x0, x19
    bl      SYM(mako_sim_check_invariants)
    cbnz    x0, .Lsta_ret
    mov     x0, x19
    bl      SYM(mako_sim_mix_digest)
    mov     x0, #MAKO_OK
.Lsta_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_tick_all

/* void mako_sim_mix_digest(MakoSimWorld *w). Mixes world telemetry into deterministic digest. */
FN_BEGIN mako_sim_mix_digest
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    add     x0, x19, #SIMW_PRNG
    bl      SYM(mako_prng_next)
    ldr     x1, [x19, #SIMW_DIGEST]
    ldr     x2, [x19, #SIMW_NOW_NS]
    ldr     x3, [x19, #SIMW_SENT_TOT]
    ldr     x4, [x19, #SIMW_DELIV_TOT]
    ldr     x5, [x19, #SIMW_DROP_TOT]
    eor     x1, x1, x0
    eor     x1, x1, x2
    eor     x1, x1, x3, lsl #7
    eor     x1, x1, x4, lsl #17
    eor     x1, x1, x5, lsl #29
    mov     x6, x19
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x1, [x6, #SIMW_DIGEST]
    ret
FN_END mako_sim_mix_digest

/* i64 mako_sim_run_scenario(MakoSimWorld *w, u64 steps) -> 0 / ERR. */
FN_BEGIN mako_sim_run_scenario
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
.Lsrs_loop:
    cbz     x20, .Lsrs_ok
    sub     x20, x20, #1
    mov     x0, x19
    bl      SYM(mako_sim_tick_all)
    cbnz    x0, .Lsrs_ret
    b       .Lsrs_loop
.Lsrs_ok:
    mov     x0, #MAKO_OK
.Lsrs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sim_run_scenario
