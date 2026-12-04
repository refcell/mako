/* Unit, Multi-Node mako-sim DST, and Seeded Chaos Fuzz tests for Sequencer Conductor,
 * Recovery-Mode / PoolActivation, PayloadSealer, and 3-node consensus convergence. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"
#include "../../testing/sim/sim_defs.inc"

.data
.align 4
L_cfg:
    .space RCFG_SIZE, 0
L_cond:
    .space COND_SIZE, 0
L_ext_rpc:
    .space OPRPC_EXT_SIZE, 0
L_world:
    .space SIMW_SIZE, 0
L_sim_nodes:
    .space (SIMN_SIZE * 3), 0
L_sim_queue:
    .space (SIMM_SIZE * 64), 0
L_sim_io0:
    .space SIMIO_SIZE, 0
L_sim_io1:
    .space SIMIO_SIZE, 0
L_sim_io2:
    .space SIMIO_SIZE, 0
L_l1_100:
    .space BINFO_SIZE, 0
L_l1_reorg:
    .space BINFO_SIZE, 0
L_blk_tmp:
    .space L2BINFO_SIZE, 0
L_pkt_tmp:
    .space CDST_PKT_SIZE, 0
L_hash_tmp:
    .space 32, 0
L_no_tx_pool:
    .quad 0
L_prng:
    .space 32, 0
L_safe_hist:
    .space (L2BINFO_SIZE * 32), 0

.align 4
L_node_seq:
    .space CNODE_SIZE, 0
.align 4
L_node_v1:
    .space CNODE_SIZE, 0
.align 4
L_node_v2:
    .space CNODE_SIZE, 0

.text

/* Helper: L_init_rollup_cfg(RollupConfig *cfg) -> sets Base-like fork times + 600s drift. */
L_init_rollup_cfg:
    mov     x1, #0
.Lirc_z:
    cmp     x1, #RCFG_SIZE
    b.hs    .Lirc_s
    add     x2, x0, x1
    stp     xzr, xzr, [x2, #0]
    add     x1, x1, #16
    b       .Lirc_z
.Lirc_s:
    mov     x1, #100
    str     x1, [x0, #RCFG_GENESIS_L1_NUM]
    mov     x1, #1000
    str     x1, [x0, #RCFG_GENESIS_L2_TIME]
    mov     x1, #2
    str     x1, [x0, #RCFG_BLOCK_TIME]
    mov     x1, #600
    str     x1, [x0, #RCFG_MAX_SEQ_DRIFT]
    mov     x1, #3600
    str     x1, [x0, #RCFG_SEQ_WINDOW_SIZE]
    mov     x1, #8453
    str     x1, [x0, #RCFG_L2_CHAIN_ID]
    /* Stagger hardforks so PoolActivation can test every upgrade activation block cleanly. */
    mov     x1, #1000
    str     x1, [x0, #RCFG_REGOLITH_TIME]
    str     x1, [x0, #RCFG_CANYON_TIME]
    str     x1, [x0, #RCFG_DELTA_TIME]
    mov     x1, #2000
    str     x1, [x0, #RCFG_ECOTONE_TIME]
    mov     x1, #3000
    str     x1, [x0, #RCFG_FJORD_TIME]
    mov     x1, #4000
    str     x1, [x0, #RCFG_GRANITE_TIME]
    mov     x1, #5000
    str     x1, [x0, #RCFG_HOLOCENE_TIME]
    mov     x1, #6000
    str     x1, [x0, #RCFG_ISTHMUS_TIME]
    mov     x1, #7000
    str     x1, [x0, #RCFG_JOVIAN_TIME]
    mov     x1, #-1
    str     x1, [x0, #RCFG_DENIM_TIME]
    ret

/* Helper: L_make_l2_blk(L2BlockInfo *dst, u64 num, u64 ts_sec, u64 l1_num, u64 salt). */
L_make_l2_blk:
    mov     x5, #0
.Lmlb_z:
    cmp     x5, #L2BINFO_SIZE
    b.hs    .Lmlb_s
    add     x6, x0, x5
    stp     xzr, xzr, [x6, #0]
    add     x5, x5, #16
    b       .Lmlb_z
.Lmlb_s:
    /* Canonical 32B hash = (num ^ salt, 0, 0, 0); parent = (num==1 ? 0 : (num-1)^salt, 0, 0, 0). */
    eor     x5, x1, x4
    str     x5, [x0, #L2BINFO_HASH]
    sub     x7, x1, #1
    eor     x6, x7, x4
    cmp     x1, #1
    csel    x7, xzr, x6, eq
    str     x7, [x0, #L2BINFO_PARENT_HASH]
    stp     x1, x2, [x0, #L2BINFO_NUMBER]
    mov     x8, #0x1100
    add     x8, x8, x3
    str     x8, [x0, #L2BINFO_L1_HASH]
    stp     x3, xzr, [x0, #L2BINFO_L1_NUMBER]
    ret

/* Helper: L_init_3node_cluster(u64 seed) -> sets up MakoSimWorld + Seq + V1 + V2 at t=1000s. */
L_init_3node_cluster:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* seed */
    ADR_PAGE(x0, L_cfg)
    ADD_PAGEOFF(x0, L_cfg)
    bl      L_init_rollup_cfg
    /* Seed initial L1 block 100 at ts=1000. */
    ADR_PAGE(x20, L_l1_100)
    ADD_PAGEOFF(x20, L_l1_100)
    mov     x1, #0
.Li3c_z1:
    cmp     x1, #BINFO_SIZE
    b.hs    .Li3c_s1
    add     x2, x20, x1
    stp     xzr, xzr, [x2, #0]
    add     x1, x1, #16
    b       .Li3c_z1
.Li3c_s1:
    mov     x1, #0x1164
    str     x1, [x20, #BINFO_HASH]
    mov     x1, #100
    mov     x2, #1000
    stp     x1, x2, [x20, #BINFO_NUMBER]
    /* Init MakoSimWorld with 3 nodes and 64-slot network queue. */
    ADR_PAGE(x0, L_world)
    ADD_PAGEOFF(x0, L_world)
    mov     x1, x19
    ADR_PAGE(x2, L_sim_nodes)
    ADD_PAGEOFF(x2, L_sim_nodes)
    mov     x3, #3
    ADR_PAGE(x4, L_sim_queue)
    ADD_PAGEOFF(x4, L_sim_queue)
    mov     x5, #64
    bl      SYM(mako_sim_world_init)
    /* Advance simulated clock to genesis_ns = 1_000_000_000_000 (1000s). */
    movz    x1, #0xd400
    movk    x1, #0xe8d4, lsl #16
    movk    x1, #0x00e8, lsl #32            /* 1000 * 1e9 = 0x0000_00e8_d4a5_1000 -> fix below */
    movz    x21, #0x1000
    movk    x21, #0xd4a5, lsl #16
    movk    x21, #0x00e8, lsl #32           /* exact 1_000_000_000_000 ns */
    ADR_PAGE(x0, L_world)
    ADD_PAGEOFF(x0, L_world)
    mov     x1, x21
    bl      SYM(mako_sim_clock_advance)
    /* Bind IoVtables for node 0, 1, 2 to MakoSimWorld. */
    ADR_PAGE(x22, L_world)
    ADD_PAGEOFF(x22, L_world)
    ADR_PAGE(x0, L_sim_io0)
    ADD_PAGEOFF(x0, L_sim_io0)
    mov     x1, x22
    mov     x2, #0
    bl      SYM(mako_sim_bind_io)
    ADR_PAGE(x0, L_sim_io1)
    ADD_PAGEOFF(x0, L_sim_io1)
    mov     x1, x22
    mov     x2, #1
    bl      SYM(mako_sim_bind_io)
    ADR_PAGE(x0, L_sim_io2)
    ADD_PAGEOFF(x0, L_sim_io2)
    mov     x1, x22
    mov     x2, #2
    bl      SYM(mako_sim_bind_io)
    /* Init Node 0 (Sequencer), Node 1 (Validator A), Node 2 (Validator B). */
    ADR_PAGE(x0, L_node_seq)
    ADD_PAGEOFF(x0, L_node_seq)
    ADR_PAGE(x1, L_cfg)
    ADD_PAGEOFF(x1, L_cfg)
    ADR_PAGE(x2, L_sim_io0)
    ADD_PAGEOFF(x2, L_sim_io0)
    mov     x3, x20
    mov     x4, #MAKO_NODE_MODE_SEQUENCER
    mov     x5, x21
    bl      SYM(mako_cnode_init)
    ADR_PAGE(x0, L_node_v1)
    ADD_PAGEOFF(x0, L_node_v1)
    ADR_PAGE(x1, L_cfg)
    ADD_PAGEOFF(x1, L_cfg)
    ADR_PAGE(x2, L_sim_io1)
    ADD_PAGEOFF(x2, L_sim_io1)
    mov     x3, x20
    mov     x4, #MAKO_NODE_MODE_VALIDATOR
    mov     x5, x21
    bl      SYM(mako_cnode_init)
    ADR_PAGE(x0, L_node_v2)
    ADD_PAGEOFF(x0, L_node_v2)
    ADR_PAGE(x1, L_cfg)
    ADD_PAGEOFF(x1, L_cfg)
    ADR_PAGE(x2, L_sim_io2)
    ADD_PAGEOFF(x2, L_sim_io2)
    mov     x3, x20
    mov     x4, #MAKO_NODE_MODE_VALIDATOR
    mov     x5, x21
    bl      SYM(mako_cnode_init)
    /* Init Conductor enabled with 5s lease timeout, leader at term=1. */
    ADR_PAGE(x0, L_cond)
    ADD_PAGEOFF(x0, L_cond)
    mov     x1, #1
    movz    x2, #0x0200
    movk    x2, #0x2a05, lsl #16
    movk    x2, #0x0001, lsl #32            /* 5_000_000_000 ns = 0x1_2a05_f200 */
    movz    x2, #0xf200
    movk    x2, #0x2a05, lsl #16
    movk    x2, #0x0001, lsl #32
    bl      SYM(mako_cond_init)
    ADR_PAGE(x0, L_cond)
    ADD_PAGEOFF(x0, L_cond)
    mov     x1, #1
    mov     x2, #1
    mov     x3, x21
    bl      SYM(mako_cond_set_leader)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: Conductor HA leadership, term fencing, lease expiry, override, Sealer & Pool. */
FN_BEGIN mako_test_consensus_conductor_lifecycle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_PAGE(x19, L_cond)
    ADD_PAGEOFF(x19, L_cond)
    ADR_PAGE(x20, L_cfg)
    ADD_PAGEOFF(x20, L_cfg)
    mov     x0, x20
    bl      L_init_rollup_cfg
    /* Init conductor enabled with 500 ms lease timeout. */
    mov     x0, x19
    mov     x1, #1
    movz    x2, #0x6500
    movk    x2, #0x1dcd, lsl #16            /* 500_000_000 ns */
    bl      SYM(mako_cond_init)
    cbnz    x0, .Lcl_fail
    /* Follower cannot sequence and commit fails with NOT_LEADER. */
    mov     x0, x19
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16            /* 1_000_000_000 ns */
    mov     x21, x1
    bl      SYM(mako_cond_can_sequence)
    cbnz    x0, .Lcl_fail
    ADR_PAGE(x22, L_hash_tmp)
    ADD_PAGEOFF(x22, L_hash_tmp)
    mov     x4, #0xaa55
    str     x4, [x22, #0]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #10
    mov     x3, x22
    bl      SYM(mako_cond_commit_unsafe)
    cmp     x0, #MAKO_COND_ERR_NOT_LEADER
    b.ne    .Lcl_fail
    /* Elect leader at term=1, now=1s -> can sequence & lease is LEADER. */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #1
    mov     x3, x21
    bl      SYM(mako_cond_set_leader)
    cbnz    x0, .Lcl_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_cond_can_sequence)
    cmp     x0, #1
    b.ne    .Lcl_fail
    /* Stale term=0 must be rejected with MAKO_ERR_INVALID. */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_cond_set_leader)
    cmn     x0, #1
    b.ne    .Lcl_fail
    /* Advance past 500 ms lease -> DEGRADED and clears is_leader. */
    mov     x0, x19
    movz    x1, #0x0800
    movk    x1, #0x5f5e, lsl #16            /* 1_600_000_000 ns */
    bl      SYM(mako_cond_check_lease)
    cmp     x0, #MAKO_COND_ROLE_DEGRADED
    b.ne    .Lcl_fail
    ldr     x4, [x19, #COND_IS_LEADER]
    cbnz    x4, .Lcl_fail
    /* Override leader allows sequencing and mirrors into OpRpcExtCtx. */
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_cond_override_leader)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_cond_can_sequence)
    cmp     x0, #1
    b.ne    .Lcl_fail
    ADR_PAGE(x1, L_ext_rpc)
    ADD_PAGEOFF(x1, L_ext_rpc)
    mov     x0, x19
    bl      SYM(mako_cond_sync_rpc_ext)
    ADR_PAGE(x1, L_ext_rpc)
    ADD_PAGEOFF(x1, L_ext_rpc)
    ldp     x2, x3, [x1, #OPRPC_EXT_COND_EN]
    cmp     x2, #1
    b.ne    .Lcl_fail
    cmp     x3, #1
    b.ne    .Lcl_fail
    /* Disable override, re-elect term=2, verify inactive conductor rejects commit. */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cond_override_leader)
    mov     x0, x19
    mov     x1, #1
    mov     x2, #2
    mov     x3, x21
    bl      SYM(mako_cond_set_leader)
    cbnz    x0, .Lcl_fail
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cond_set_active)
    mov     x0, x19
    mov     x1, x21
    mov     x2, #11
    mov     x3, x22
    bl      SYM(mako_cond_commit_unsafe)
    cmp     x0, #MAKO_COND_ERR_INACTIVE
    b.ne    .Lcl_fail
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_cond_set_active)
    /* PayloadSealer: Sealed -> retry -> Committed -> Gossiped -> Inserted + pending_stop. */
    mov     x0, x19
    mov     x1, #42
    mov     x2, x22
    mov     x3, #0
    bl      SYM(mako_cond_sealer_begin)
    cbnz    x0, .Lcl_fail
    /* Second begin while active must fail. */
    mov     x0, x19
    mov     x1, #43
    mov     x2, x22
    mov     x3, #0
    bl      SYM(mako_cond_sealer_begin)
    cmn     x0, #1
    b.ne    .Lcl_fail
    /* Request stop while sealer active -> deferred (returns 1). */
    ADR_PAGE(x1, L_node_seq)
    ADD_PAGEOFF(x1, L_node_seq)
    add     x1, x1, #CNODE_SEQ
    mov     x0, x19
    bl      SYM(mako_cond_request_stop)
    cmp     x0, #1
    b.ne    .Lcl_fail
    /* Step 1 failure -> RETRY; Step 1 success -> PENDING (COMMITTED). */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #0
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_RETRY
    b.ne    .Lcl_fail
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_PENDING
    b.ne    .Lcl_fail
    /* Step 2 (gossip) -> PENDING; Step 3 (insert) -> INSERTED (pending_stop preserved). */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_PENDING
    b.ne    .Lcl_fail
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_INSERTED
    b.ne    .Lcl_fail
    ldr     x4, [x19, #COND_PENDING_STOP]
    cmp     x4, #1
    b.ne    .Lcl_fail
    /* Private sealer completes in 1 step. */
    mov     x0, x19
    mov     x1, #44
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_cond_sealer_begin)
    cbnz    x0, .Lcl_fail
    mov     x0, x19
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_INSERTED
    b.ne    .Lcl_fail
    /* PoolActivation: normal=1, recovery=0, drift=0, and all 6 hardfork activations=0. */
    mov     x0, x20
    mov     x1, #0
    mov     x2, #1000
    mov     x3, #1000
    mov     x4, #1002
    bl      SYM(mako_seq_pool_enabled)
    cmp     x0, #1
    b.ne    .Lcl_fail
    mov     x0, x20
    mov     x1, #1                          /* recovery_mode = 1 -> pool disabled */
    mov     x2, #1000
    mov     x3, #1000
    mov     x4, #1002
    bl      SYM(mako_seq_pool_enabled)
    cbnz    x0, .Lcl_fail
    mov     x0, x20
    mov     x1, #0
    mov     x2, #1000
    mov     x3, #1599
    mov     x4, #1601                       /* > 1000 + 600 drift -> pool disabled */
    bl      SYM(mako_seq_pool_enabled)
    cbnz    x0, .Lcl_fail
    /* Ecotone(2000), Fjord(3000), Granite(4000), Holocene(5000), Isthmus(6000), Jovian(7000). */
    mov     x22, #2000
.Lcl_fork_loop:
    mov     x5, #7000
    cmp     x22, x5
    b.hi    .Lcl_pass
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    sub     x3, x22, #2
    mov     x4, x22                         /* exact activation block -> 0 */
    bl      SYM(mako_seq_pool_enabled)
    cbnz    x0, .Lcl_fail
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    mov     x3, x22
    add     x4, x22, #2                     /* block after activation -> 1 */
    bl      SYM(mako_seq_pool_enabled)
    cmp     x0, #1
    b.ne    .Lcl_fail
    add     x22, x22, #1000
    b       .Lcl_fork_loop
.Lcl_pass:
    mov     x0, #0
    b       .Lcl_ret
.Lcl_fail:
    mov     x0, #1
.Lcl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_consensus_conductor_lifecycle

/* Test 2: Multi-node deterministic mako-sim DST: Sequencer + 2 Validators under jitter/loss,
 * asymmetric partition & heal, L1 reorg reset, Conductor failover, Recovery Mode & convergence. */
FN_BEGIN mako_test_consensus_multinode_dst_partition_reorg
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    movz    x0, #0x5678
    movk    x0, #0x1234, lsl #16
    movk    x0, #0xbabe, lsl #32
    movk    x0, #0xcafe, lsl #48
    bl      L_init_3node_cluster
    ADR_PAGE(x19, L_world)
    ADD_PAGEOFF(x19, L_world)
    ADR_PAGE(x20, L_node_seq)
    ADD_PAGEOFF(x20, L_node_seq)
    ADR_PAGE(x21, L_node_v1)
    ADD_PAGEOFF(x21, L_node_v1)
    ADR_PAGE(x22, L_node_v2)
    ADD_PAGEOFF(x22, L_node_v2)
    /* Set realistic simulated network latency (10 ms) & jitter (15 ms). */
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16            /* 10_000_000 ns */
    movz    x2, #0xe1c0
    movk    x2, #0x00e4, lsl #16            /* 15_000_000 ns */
    str     x1, [x19, #(SIMW_FAULTS + SIMF_MIN_LATENCY)]
    str     x2, [x19, #(SIMW_FAULTS + SIMF_MAX_JITTER)]
    /* Phase A: Sequence & consolidate 4 blocks at 200 ms cadence across all 3 nodes. */
    mov     x23, #1                         /* blk_num = 1..4 */
.Ldpr_phase_a:
    cmp     x23, #4
    b.hi    .Ldpr_phase_b
    mov     x0, x20
    ADR_PAGE(x1, L_cond)
    ADD_PAGEOFF(x1, L_cond)
    ADR_PAGE(x2, L_no_tx_pool)
    ADD_PAGEOFF(x2, L_no_tx_pool)
    bl      SYM(mako_cnode_step_conducted)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_BUILD
    b.ne    .Ldpr_fail
    /* Advance 150 ms -> seal deadline triggers ACT_SEQ_SEAL. */
    mov     x0, x19
    movz    x1, #0xd180
    movk    x1, #0x08f0, lsl #16            /* 150_000_000 ns */
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x20
    ADR_PAGE(x1, L_cond)
    ADD_PAGEOFF(x1, L_cond)
    ADR_PAGE(x2, L_no_tx_pool)
    ADD_PAGEOFF(x2, L_no_tx_pool)
    bl      SYM(mako_cnode_step_conducted)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_SEAL
    b.ne    .Ldpr_fail
    /* Produce L2 block, seal & publish on Sequencer, drive Sealer, gossip UNSAFE & L1_SAFE. */
    ADR_PAGE(x0, L_blk_tmp)
    ADD_PAGEOFF(x0, L_blk_tmp)
    mov     x1, x23
    add     x2, x23, #1000
    mov     x3, #100
    mov     x4, #0x7777
    bl      L_make_l2_blk
    add     x0, x20, #CNODE_SEQ
    add     x1, x20, #CNODE_ENG
    ADR_PAGE(x2, L_blk_tmp)
    ADD_PAGEOFF(x2, L_blk_tmp)
    bl      SYM(mako_seq_seal_and_handover)
    tbnz    x0, #63, .Ldpr_fail
    /* Drive PayloadSealer: begin -> commit -> gossip -> insert. */
    ADR_PAGE(x24, L_cond)
    ADD_PAGEOFF(x24, L_cond)
    mov     x0, x24
    mov     x1, x23
    ADR_PAGE(x2, L_blk_tmp)
    ADD_PAGEOFF(x2, L_blk_tmp)
    mov     x3, #0
    bl      SYM(mako_cond_sealer_begin)
    cbnz    x0, .Ldpr_fail
    mov     x0, x24
    ldr     x1, [x19, #SIMW_NOW_NS]
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_PENDING
    b.ne    .Ldpr_fail
    mov     x0, x24
    ldr     x1, [x19, #SIMW_NOW_NS]
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_PENDING
    b.ne    .Ldpr_fail
    mov     x0, x24
    ldr     x1, [x19, #SIMW_NOW_NS]
    mov     x2, #1
    bl      SYM(mako_cond_sealer_step)
    cmp     x0, #MAKO_SEAL_OUT_INSERTED
    b.ne    .Ldpr_fail
    /* Broadcast UNSAFE_BLK and L1_SAFE over MakoSimWorld; commit safe on Sequencer. */
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_UNSAFE_BLK
    mov     x2, #1
    ADR_PAGE(x3, L_blk_tmp)
    ADD_PAGEOFF(x3, L_blk_tmp)
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    bl      SYM(mako_cdst_broadcast_block)
    cmp     x0, #2
    b.ne    .Ldpr_fail
    mov     x0, x20
    ADR_PAGE(x1, L_blk_tmp)
    ADD_PAGEOFF(x1, L_blk_tmp)
    bl      SYM(mako_cnode_commit_safe_block)
    tbnz    x0, #63, .Ldpr_fail
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_L1_SAFE
    mov     x2, #1
    ADR_PAGE(x3, L_blk_tmp)
    ADD_PAGEOFF(x3, L_blk_tmp)
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    bl      SYM(mako_cdst_broadcast_block)
    /* Advance 50 ms to finish 200 ms slot and deliver all delayed packets. */
    mov     x0, x19
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16            /* 50_000_000 ns */
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    mov     x1, #1
    mov     x2, x21
    mov     x3, #1
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_cdst_drain_node_net)
    add     x23, x23, #1
    b       .Ldpr_phase_a
.Ldpr_phase_b:
    /* Verify 3-node convergence at safe_head == 4. */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_cdst_check_convergence)
    cmp     x0, #1
    b.ne    .Ldpr_fail
    ldr     x4, [x22, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x4, #4
    b.ne    .Ldpr_fail
    /* Phase B: Asymmetric partition 0 -> 2; produce & consolidate blocks 5..6. */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    mov     x3, #1
    bl      SYM(mako_sim_set_partition)
    mov     x23, #5
.Ldpr_part_loop:
    cmp     x23, #6
    b.hi    .Ldpr_check_div
    ADR_PAGE(x0, L_blk_tmp)
    ADD_PAGEOFF(x0, L_blk_tmp)
    mov     x1, x23
    add     x2, x23, #1000
    mov     x3, #100
    mov     x4, #0x7777
    bl      L_make_l2_blk
    add     x0, x20, #CNODE_ENG
    ADR_PAGE(x1, L_blk_tmp)
    ADD_PAGEOFF(x1, L_blk_tmp)
    bl      SYM(mako_engine_promote_unsafe)
    mov     x0, x20
    ADR_PAGE(x1, L_blk_tmp)
    ADD_PAGEOFF(x1, L_blk_tmp)
    bl      SYM(mako_cnode_commit_safe_block)
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_L1_SAFE
    mov     x2, #1
    ADR_PAGE(x3, L_blk_tmp)
    ADD_PAGEOFF(x3, L_blk_tmp)
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    bl      SYM(mako_cdst_broadcast_block)
    mov     x0, x19
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    mov     x1, #1
    mov     x2, x21
    mov     x3, #1
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_cdst_drain_node_net)
    add     x23, x23, #1
    b       .Ldpr_part_loop
.Ldpr_check_div:
    /* V1 caught up to safe=6, V2 stayed at safe=4 -> cluster must report diverged (0). */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_cdst_check_convergence)
    cbnz    x0, .Ldpr_fail
    /* Heal partition 0 -> 2, re-deliver L1_SAFE 5..6 -> all 3 nodes converge at safe=6! */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    mov     x3, #0
    bl      SYM(mako_sim_set_partition)
    mov     x23, #5
.Ldpr_heal_loop:
    cmp     x23, #6
    b.hi    .Ldpr_phase_c
    ADR_PAGE(x0, L_blk_tmp)
    ADD_PAGEOFF(x0, L_blk_tmp)
    mov     x1, x23
    add     x2, x23, #1000
    mov     x3, #100
    mov     x4, #0x7777
    bl      L_make_l2_blk
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_L1_SAFE
    mov     x2, #1
    ADR_PAGE(x3, L_blk_tmp)
    ADD_PAGEOFF(x3, L_blk_tmp)
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    mov     x4, #CDST_PKT_SIZE
    bl      SYM(mako_sim_net_send)
    mov     x0, x19
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, #1
    bl      SYM(mako_cdst_drain_node_net)
    add     x23, x23, #1
    b       .Ldpr_heal_loop
.Ldpr_phase_c:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_cdst_check_convergence)
    cmp     x0, #1
    b.ne    .Ldpr_fail
    /* Phase C: L1 reorg -> ACT_RESET aborts sealer; coordinated reset; failover; recovery. */
    ADR_PAGE(x24, L_l1_reorg)
    ADD_PAGEOFF(x24, L_l1_reorg)
    mov     x1, #0x9999
    str     x1, [x24, #BINFO_HASH]
    mov     x1, #0xdead
    str     x1, [x24, #BINFO_PARENT_HASH]   /* wrong parent -> triggers L1 reorg */
    mov     x1, #101
    mov     x2, #1012
    stp     x1, x2, [x24, #BINFO_NUMBER]
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_cnode_on_l1_head)
    cmn     x0, #1
    b.ne    .Ldpr_fail
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_cnode_on_l1_head)
    mov     x0, x22
    mov     x1, x24
    bl      SYM(mako_cnode_on_l1_head)
    /* Start a sealer on cond; mako_cnode_step_conducted MUST abort it and return ACT_RESET. */
    ADR_PAGE(x0, L_cond)
    ADD_PAGEOFF(x0, L_cond)
    mov     x1, #7
    ADR_PAGE(x2, L_blk_tmp)
    ADD_PAGEOFF(x2, L_blk_tmp)
    mov     x3, #0
    bl      SYM(mako_cond_sealer_begin)
    mov     x0, x20
    ADR_PAGE(x1, L_cond)
    ADD_PAGEOFF(x1, L_cond)
    ADR_PAGE(x2, L_no_tx_pool)
    ADD_PAGEOFF(x2, L_no_tx_pool)
    bl      SYM(mako_cnode_step_conducted)
    cmp     x0, #MAKO_CNODE_ACT_RESET
    b.ne    .Ldpr_fail
    ADR_PAGE(x4, L_cond)
    ADD_PAGEOFF(x4, L_cond)
    ldr     x5, [x4, #COND_SEAL_STATE]
    cbnz    x5, .Ldpr_fail                  /* sealer aborted back to IDLE */
    /* Coordinated reset across all 3 nodes back to L1=100, safe=blk 6, fin=genesis. */
    ADR_PAGE(x1, L_l1_100)
    ADD_PAGEOFF(x1, L_l1_100)
    add     x2, x20, #CNODE_SAFE_ANCHOR
    add     x3, x20, #CNODE_FIN_ANCHOR
    mov     x0, x20
    bl      SYM(mako_cnode_reset)
    cbnz    x0, .Ldpr_fail
    ADR_PAGE(x1, L_l1_100)
    ADD_PAGEOFF(x1, L_l1_100)
    add     x2, x21, #CNODE_SAFE_ANCHOR
    add     x3, x21, #CNODE_FIN_ANCHOR
    mov     x0, x21
    bl      SYM(mako_cnode_reset)
    cbnz    x0, .Ldpr_fail
    ADR_PAGE(x1, L_l1_100)
    ADD_PAGEOFF(x1, L_l1_100)
    add     x2, x22, #CNODE_SAFE_ANCHOR
    add     x3, x22, #CNODE_FIN_ANCHOR
    mov     x0, x22
    bl      SYM(mako_cnode_reset)
    cbnz    x0, .Ldpr_fail
    /* Conductor failover to term=2: stale term=1 packet rejected by V1. */
    ADR_PAGE(x0, L_cond)
    ADD_PAGEOFF(x0, L_cond)
    mov     x1, #1
    mov     x2, #2
    ldr     x3, [x19, #SIMW_NOW_NS]
    bl      SYM(mako_cond_set_leader)
    mov     x0, x21
    ADR_PAGE(x1, L_pkt_tmp)
    ADD_PAGEOFF(x1, L_pkt_tmp)
    mov     x2, #2                          /* min_term = 2, pkt.term = 1 -> reject */
    bl      SYM(mako_cdst_apply_pkt)
    cmn     x0, #1
    b.ne    .Ldpr_fail
    /* Recovery Mode: enable -> next 200 ms build forces no_tx_pool=1 & recovery_blocks=1. */
    add     x0, x20, #CNODE_SEQ
    mov     x1, #1
    bl      SYM(mako_seq_set_recovery_mode)
    /* Advance 200 ms so we sit cleanly at start of a new 200 ms BUILD phase. */
    mov     x0, x19
    movz    x1, #0xc200
    movk    x1, #0x0beb, lsl #16            /* 200_000_000 ns */
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x20
    ADR_PAGE(x1, L_cond)
    ADD_PAGEOFF(x1, L_cond)
    ADR_PAGE(x2, L_no_tx_pool)
    ADD_PAGEOFF(x2, L_no_tx_pool)
    bl      SYM(mako_cnode_step_conducted)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_BUILD
    b.ne    .Ldpr_fail
    ADR_PAGE(x4, L_no_tx_pool)
    ADD_PAGEOFF(x4, L_no_tx_pool)
    ldr     x5, [x4, #0]
    cmp     x5, #1
    b.ne    .Ldpr_fail
    ldr     x5, [x20, #(CNODE_SEQ + SEQ_NEXT_NO_TX_POOL)]
    cmp     x5, #1
    b.ne    .Ldpr_fail
    ADR_PAGE(x4, L_cond)
    ADD_PAGEOFF(x4, L_cond)
    ldr     x5, [x4, #COND_RECOVERY_BLOCKS]
    cmp     x5, #1
    b.ne    .Ldpr_fail
    /* Finalize blk 6 across all 3 nodes and verify 3-node convergence + sim invariants. */
    mov     x0, x20
    ADR_PAGE(x1, L_l1_100)
    ADD_PAGEOFF(x1, L_l1_100)
    bl      SYM(mako_cnode_on_l1_finalized)
    mov     x0, x21
    ADR_PAGE(x1, L_l1_100)
    ADD_PAGEOFF(x1, L_l1_100)
    bl      SYM(mako_cnode_on_l1_finalized)
    mov     x0, x22
    ADR_PAGE(x1, L_l1_100)
    ADD_PAGEOFF(x1, L_l1_100)
    bl      SYM(mako_cnode_on_l1_finalized)
    mov     x0, x20
    add     x1, x20, #CNODE_SAFE_ANCHOR
    bl      SYM(mako_cnode_promote_finalized)
    mov     x0, x21
    add     x1, x21, #CNODE_SAFE_ANCHOR
    bl      SYM(mako_cnode_promote_finalized)
    mov     x0, x22
    add     x1, x22, #CNODE_SAFE_ANCHOR
    bl      SYM(mako_cnode_promote_finalized)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_cdst_check_convergence)
    cmp     x0, #1
    b.ne    .Ldpr_fail
    mov     x0, x19
    bl      SYM(mako_sim_check_invariants)
    cbnz    x0, .Ldpr_fail
    mov     x0, #0
    b       .Ldpr_ret
.Ldpr_fail:
    mov     x0, #1
.Ldpr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_multinode_dst_partition_reorg

/* Test 3: 64-round seeded chaos DST over Sequencer + 2 Validators with random packet loss,
 * partitions, conductor failovers, recovery mode toggles, and final convergence proof. */
FN_BEGIN mako_test_consensus_multinode_dst_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    movz    x0, #0xe123
    movk    x0, #0xc0a5, lsl #16
    movk    x0, #0x2026, lsl #32
    movk    x0, #0x5eed, lsl #48
    bl      L_init_3node_cluster
    ADR_PAGE(x0, L_prng)
    ADD_PAGEOFF(x0, L_prng)
    movz    x1, #0x9988
    movk    x1, #0x7766, lsl #16
    bl      SYM(mako_prng_seed)
    ADR_PAGE(x19, L_world)
    ADD_PAGEOFF(x19, L_world)
    ADR_PAGE(x20, L_node_seq)
    ADD_PAGEOFF(x20, L_node_seq)
    ADR_PAGE(x21, L_node_v1)
    ADD_PAGEOFF(x21, L_node_v1)
    ADR_PAGE(x22, L_node_v2)
    ADD_PAGEOFF(x22, L_node_v2)
    /* Inject 20% packet loss + 5 ms latency + 25 ms jitter for chaos rounds. */
    movz    x1, #0x0d40
    movk    x1, #0x0003, lsl #16            /* 200_000 ppm = 20% drop */
    str     x1, [x19, #(SIMW_FAULTS + SIMF_DROP_PPM)]
    movz    x1, #0x4b40
    movk    x1, #0x004c, lsl #16            /* 5_000_000 ns */
    movz    x2, #0x7840
    movk    x2, #0x017d, lsl #16            /* 25_000_000 ns */
    str     x1, [x19, #(SIMW_FAULTS + SIMF_MIN_LATENCY)]
    str     x2, [x19, #(SIMW_FAULTS + SIMF_MAX_JITTER)]
    mov     x23, #0                         /* round = 0..63 */
    mov     x24, #0                         /* safe_count (0..31) */
    mov     x25, #1                         /* current conductor term */
.Lfz_loop:
    cmp     x23, #64
    b.hs    .Lfz_heal
    ADR_PAGE(x0, L_prng)
    ADD_PAGEOFF(x0, L_prng)
    bl      SYM(mako_prng_next)
    mov     x26, x0                         /* r */
    /* Randomly toggle partition on link 0 -> (1 + (r & 1)). */
    mov     x0, x19
    mov     x1, #0
    and     x2, x26, #1
    add     x2, x2, #1
    lsr     x3, x26, #1
    and     x3, x3, #1
    bl      SYM(mako_sim_set_partition)
    /* Randomly toggle recovery mode and occasionally bump conductor term. */
    add     x0, x20, #CNODE_SEQ
    lsr     x1, x26, #2
    and     x1, x1, #1
    bl      SYM(mako_seq_set_recovery_mode)
    tst     x26, #0x18
    b.ne    .Lfz_step_seq
    add     x25, x25, #1
    ADR_PAGE(x0, L_cond)
    ADD_PAGEOFF(x0, L_cond)
    mov     x1, #1
    mov     x2, x25
    ldr     x3, [x19, #SIMW_NOW_NS]
    bl      SYM(mako_cond_set_leader)
.Lfz_step_seq:
    /* Advance clock by 40 ms and step conducted sequencer. */
    mov     x0, x19
    movz    x1, #0x5a00
    movk    x1, #0x0262, lsl #16            /* 40_000_000 ns */
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x20
    ADR_PAGE(x1, L_cond)
    ADD_PAGEOFF(x1, L_cond)
    ADR_PAGE(x2, L_no_tx_pool)
    ADD_PAGEOFF(x2, L_no_tx_pool)
    bl      SYM(mako_cnode_step_conducted)
    /* Every 4th round (up to 16 blocks), advance canonical safe chain on Sequencer & broadcast. */
    tst     x23, #3
    b.ne    .Lfz_drain
    cmp     x24, #16
    b.hs    .Lfz_drain
    add     x24, x24, #1
    ADR_PAGE(x0, L_safe_hist)
    ADD_PAGEOFF(x0, L_safe_hist)
    sub     x1, x24, #1
    add     x0, x0, x1, lsl #7              /* &L_safe_hist[safe_count - 1] */
    mov     x1, x24
    add     x2, x24, #1000
    mov     x3, #100
    mov     x4, #0x9a3c
    bl      L_make_l2_blk
    ADR_PAGE(x1, L_safe_hist)
    ADD_PAGEOFF(x1, L_safe_hist)
    sub     x2, x24, #1
    add     x26, x1, x2, lsl #7
    add     x0, x20, #CNODE_ENG
    mov     x1, x26
    bl      SYM(mako_engine_promote_unsafe)
    mov     x0, x20
    mov     x1, x26
    bl      SYM(mako_cnode_commit_safe_block)
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_UNSAFE_BLK
    mov     x2, x25
    mov     x3, x26
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    bl      SYM(mako_cdst_broadcast_block)
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_L1_SAFE
    mov     x2, x25
    mov     x3, x26
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    bl      SYM(mako_cdst_broadcast_block)
.Lfz_drain:
    mov     x0, x19
    mov     x1, #1
    mov     x2, x21
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    /* Assert head monotonicity on all 3 nodes + sim world invariants EVERY round! */
    mov     x0, x20
    bl      SYM(mako_cdst_node_heads_valid)
    cmp     x0, #1
    b.ne    .Lfz_fail
    mov     x0, x21
    bl      SYM(mako_cdst_node_heads_valid)
    cmp     x0, #1
    b.ne    .Lfz_fail
    mov     x0, x22
    bl      SYM(mako_cdst_node_heads_valid)
    cmp     x0, #1
    b.ne    .Lfz_fail
    mov     x0, x19
    bl      SYM(mako_sim_check_invariants)
    cbnz    x0, .Lfz_fail
    add     x23, x23, #1
    b       .Lfz_loop
.Lfz_heal:
    /* Heal all partitions, disable drop, replay canonical L1 DA safe log -> full convergence! */
    str     xzr, [x19, #(SIMW_FAULTS + SIMF_PART_MASK)]
    str     xzr, [x19, #(SIMW_FAULTS + SIMF_DROP_PPM)]
    mov     x23, #0
.Lfz_replay:
    cmp     x23, x24
    b.hs    .Lfz_verify
    ADR_PAGE(x3, L_safe_hist)
    ADD_PAGEOFF(x3, L_safe_hist)
    add     x3, x3, x23, lsl #7
    ADR_PAGE(x0, L_pkt_tmp)
    ADD_PAGEOFF(x0, L_pkt_tmp)
    mov     x1, #MAKO_CDST_KIND_L1_SAFE
    mov     x2, x25
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_pkt_tmp)
    ADD_PAGEOFF(x3, L_pkt_tmp)
    bl      SYM(mako_cdst_broadcast_block)
    mov     x0, x19
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16            /* 50 ms */
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    mov     x1, #1
    mov     x2, x21
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    add     x23, x23, #1
    b       .Lfz_replay
.Lfz_verify:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_cdst_check_convergence)
    cmp     x0, #1
    b.ne    .Lfz_fail
    ldr     x4, [x21, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x4, x24
    b.ne    .Lfz_fail
    mov     x0, #0
    b       .Lfz_ret
.Lfz_fail:
    mov     x0, #1
.Lfz_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_consensus_multinode_dst_fuzz
