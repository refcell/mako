/* Core discrete-event DST simulator over IoVtable: clock, fault queue, crash/disk, invariants. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

/* void mako_sim_zero_u64s(u64 *dst, u64 count). Zeroes count 8-byte words. */
FN_BEGIN mako_sim_zero_u64s
    mov     x2, #0
.Lszu_loop:
    cmp     x2, x1
    b.hs    .Lszu_done
    str     xzr, [x0, x2, lsl #3]
    add     x2, x2, #1
    b       .Lszu_loop
.Lszu_done:
    ret
FN_END mako_sim_zero_u64s

/* void mako_sim_init_nodes(MakoSimNode *nodes, u64 cnt). Sets node_id=i, alive=1. */
FN_BEGIN mako_sim_init_nodes
    mov     x2, #0
    mov     x3, #1
.Lsin_loop:
    cmp     x2, x1
    b.hs    .Lsin_done
    add     x4, x0, x2, lsl #7
    stp     x2, x3, [x4, #SIMN_ID]
    add     x2, x2, #1
    b       .Lsin_loop
.Lsin_done:
    ret
FN_END mako_sim_init_nodes

/* i64 mako_sim_store_msg(msg, deliver_ns, src, dst, len, buf) -> 0. Zero-frame tail-call. */
FN_BEGIN mako_sim_store_msg
    stp     x1, x2, [x0, #SIMM_DELIVER_NS]
    stp     x3, x4, [x0, #SIMM_DST]
    mov     x6, #1
    str     x6, [x0, #SIMM_IN_USE]
    add     x0, x0, #SIMM_PAYLOAD
    mov     x1, x5
    mov     x2, x4
    mov     x3, #MAKO_OK
    b       SYM(mako_preimage_copy_ret)
FN_END mako_sim_store_msg

/* i64 mako_sim_take_msg(msg, *out_src, buf, cap) -> payload_len / ERR_BOUNDS. */
FN_BEGIN mako_sim_take_msg
    ldr     x4, [x0, #SIMM_LEN]
    cmp     x4, #SIM_MAX_PAYLOAD
    b.hi    .Lstm_bounds
    cmp     x4, x3
    b.hi    .Lstm_bounds
    ldr     x5, [x0, #SIMM_SRC]
    str     x5, [x1]
    str     xzr, [x0, #SIMM_IN_USE]
    add     x1, x0, #SIMM_PAYLOAD
    mov     x0, x2
    mov     x2, x4
    mov     x3, x4
    b       SYM(mako_preimage_copy_ret)
.Lstm_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sim_take_msg

/* i64 mako_sim_world_init(world, seed, nodes, node_cnt, queue, queue_cap) -> 0 / ERR. */
FN_BEGIN mako_sim_world_init
    cbz     x3, .Lswi_bad
    cmp     x3, #SIM_MAX_NODES
    b.hi    .Lswi_bad
    cbz     x5, .Lswi_bad
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0             /* world */
    mov     x20, x1             /* seed */
    mov     x21, x2             /* nodes */
    mov     x22, x3             /* node_cnt */
    mov     x23, x4             /* queue */
    mov     x24, x5             /* queue_cap */
    mov     x1, #20             /* 160 / 8 */
    bl      SYM(mako_sim_zero_u64s)
    str     x20, [x19, #SIMW_SEED]
    stp     x21, x22, [x19, #SIMW_NODES]
    stp     x23, x24, [x19, #SIMW_QUEUE]
    add     x0, x19, #SIMW_PRNG
    mov     x1, x20
    bl      SYM(mako_prng_seed)
    mov     x0, x21
    lsl     x1, x22, #4         /* node_cnt * 16 u64s */
    bl      SYM(mako_sim_zero_u64s)
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_sim_init_nodes)
    mov     x0, x23
    lsl     x1, x24, #4         /* queue_cap * 16 u64s */
    bl      SYM(mako_sim_zero_u64s)
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lswi_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_world_init

/* i64 mako_sim_clock_advance(MakoSimWorld *w, u64 delta_ns) -> 0 / MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_sim_clock_advance
    ldr     x2, [x0, #SIMW_NOW_NS]
    adds    x2, x2, x1
    b.cs    .Lsca_ovf
    str     x2, [x0, #SIMW_NOW_NS]
    mov     x0, #MAKO_OK
    ret
.Lsca_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_sim_clock_advance

/* void mako_sim_set_partition(MakoSimWorld *w, u64 src, u64 dst, u64 on). */
FN_BEGIN mako_sim_set_partition
    cmp     x1, #SIM_MAX_NODES
    b.hs    .Lssp_done
    cmp     x2, #SIM_MAX_NODES
    b.hs    .Lssp_done
    lsl     x4, x1, #3
    add     x4, x4, x2          /* bit index in [0..63] */
    mov     x5, #1
    lsl     x5, x5, x4
    ldr     x6, [x0, #SIMW_FAULTS + SIMF_PART_MASK]
    orr     x7, x6, x5
    bic     x8, x6, x5
    cmp     x3, #0
    csel    x6, x7, x8, ne
    str     x6, [x0, #SIMW_FAULTS + SIMF_PART_MASK]
.Lssp_done:
    ret
FN_END mako_sim_set_partition

/* i64 mako_sim_find_free_slot(const MakoSimMsg *queue, u64 cap) -> idx or -14 (FULL). */
FN_BEGIN mako_sim_find_free_slot
    mov     x2, #0
.Lsff_loop:
    cmp     x2, x1
    b.hs    .Lsff_full
    add     x3, x0, x2, lsl #7
    ldr     x4, [x3, #SIMM_IN_USE]
    cbz     x4, .Lsff_found
    add     x2, x2, #1
    b       .Lsff_loop
.Lsff_found:
    mov     x0, x2
    ret
.Lsff_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_sim_find_free_slot

/* i64 mako_sim_net_send(world, src, dst, buf, len) -> 0 / ERR.
 * Applies partition matrix, probabilistic drop, latency/jitter/reorder, enqueues msg. */
FN_BEGIN mako_sim_net_send
    ldr     x5, [x0, #SIMW_NODE_CNT]
    cmp     x1, x5
    b.hs    .Lsns_bad
    cmp     x2, x5
    b.hs    .Lsns_bad
    cmp     x4, #SIM_MAX_PAYLOAD
    b.hi    .Lsns_bounds
    /* Check partition bit (src * 8 + dst). */
    lsl     x5, x1, #3
    add     x5, x5, x2
    ldr     x6, [x0, #SIMW_FAULTS + SIMF_PART_MASK]
    lsr     x6, x6, x5
    tbnz    x6, #0, .Lsns_drop
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0             /* world */
    mov     x20, x1             /* src */
    mov     x21, x2             /* dst */
    mov     x22, x3             /* buf */
    mov     x23, x4             /* len */
    /* Draw PRNG for drop check (r % 1_000_000 < drop_ppm). */
    add     x0, x19, #SIMW_PRNG
    bl      SYM(mako_prng_next)
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16 /* 1_000_000 */
    udiv    x2, x0, x1
    msub    x2, x2, x1, x0
    ldr     x3, [x19, #SIMW_FAULTS + SIMF_DROP_PPM]
    cmp     x2, x3
    b.lo    .Lsns_fdrop
    /* Compute deliver_ns = now + min_latency + jitter_sample. */
    add     x0, x19, #SIMW_PRNG
    bl      SYM(mako_prng_next)
    ldr     x24, [x19, #SIMW_NOW_NS]
    ldr     x1, [x19, #SIMW_FAULTS + SIMF_MIN_LATENCY]
    adds    x24, x24, x1
    mov     x2, #-1
    csel    x24, x2, x24, cs
    ldr     x1, [x19, #SIMW_FAULTS + SIMF_MAX_JITTER]
    cbz     x1, .Lsns_slot
    udiv    x2, x0, x1
    msub    x2, x2, x1, x0
    adds    x24, x24, x2
    mov     x3, #-1
    csel    x24, x3, x24, cs
.Lsns_slot:
    ldr     x0, [x19, #SIMW_QUEUE]
    ldr     x1, [x19, #SIMW_QUEUE_CAP]
    bl      SYM(mako_sim_find_free_slot)
    cmp     x0, #0
    b.lt    .Lsns_ret
    ldr     x1, [x19, #SIMW_QUEUE]
    add     x0, x1, x0, lsl #7
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    mov     x4, x23
    mov     x5, x22
    bl      SYM(mako_sim_store_msg)
    ldr     x1, [x19, #SIMW_SENT_TOT]
    add     x1, x1, #1
    str     x1, [x19, #SIMW_SENT_TOT]
    mov     x0, #MAKO_OK
    b       .Lsns_ret
.Lsns_fdrop:
    ldr     x1, [x19, #SIMW_DROP_TOT]
    add     x1, x1, #1
    str     x1, [x19, #SIMW_DROP_TOT]
    mov     x0, #MAKO_OK
.Lsns_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lsns_drop:
    ldr     x1, [x0, #SIMW_DROP_TOT]
    add     x1, x1, #1
    str     x1, [x0, #SIMW_DROP_TOT]
    mov     x0, #MAKO_OK
    ret
.Lsns_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsns_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sim_net_send

/* i64 mako_sim_find_ready_msg(queue, cap, dst, now_ns) -> best_idx or MAKO_ERR_NOT_FOUND.
 * Selects earliest ready message (smallest deliver_ns <= now_ns) for dst. */
FN_BEGIN mako_sim_find_ready_msg
    mov     x4, #0              /* i */
    mov     x5, #-1             /* best_idx */
    mov     x6, #-1             /* best_time */
.Lsfr_loop:
    cmp     x4, x1
    b.hs    .Lsfr_done
    add     x7, x0, x4, lsl #7
    ldr     x8, [x7, #SIMM_IN_USE]
    cbz     x8, .Lsfr_next
    ldr     x8, [x7, #SIMM_DST]
    cmp     x8, x2
    b.ne    .Lsfr_next
    ldr     x8, [x7, #SIMM_DELIVER_NS]
    cmp     x8, x3
    b.hi    .Lsfr_next
    cmp     x5, #-1
    b.eq    .Lsfr_pick
    cmp     x8, x6
    b.hs    .Lsfr_next
.Lsfr_pick:
    mov     x5, x4
    mov     x6, x8
.Lsfr_next:
    add     x4, x4, #1
    b       .Lsfr_loop
.Lsfr_done:
    cmp     x5, #-1
    mov     x7, #MAKO_ERR_NOT_FOUND
    csel    x0, x7, x5, eq
    ret
FN_END mako_sim_find_ready_msg

/* i64 mako_sim_net_recv(world, dst, *out_src, buf, cap) -> payload_len >= 0 / ERR. */
FN_BEGIN mako_sim_net_recv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0             /* world */
    mov     x20, x2             /* out_src */
    mov     x21, x3             /* buf */
    mov     x22, x4             /* cap */
    mov     x2, x1              /* dst */
    ldr     x0, [x19, #SIMW_QUEUE]
    ldr     x1, [x19, #SIMW_QUEUE_CAP]
    ldr     x3, [x19, #SIMW_NOW_NS]
    bl      SYM(mako_sim_find_ready_msg)
    cmp     x0, #0
    b.lt    .Lsnr_ret
    ldr     x1, [x19, #SIMW_QUEUE]
    add     x0, x1, x0, lsl #7
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_sim_take_msg)
    cmp     x0, #0
    b.lt    .Lsnr_ret
    ldr     x1, [x19, #SIMW_DELIV_TOT]
    add     x1, x1, #1
    str     x1, [x19, #SIMW_DELIV_TOT]
    b       .Lsnr_ret
.Lsnr_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_net_recv

/* i64 mako_sim_disk_persist(MakoSimWorld *w, u64 node_id) -> 0 / ERR. */
FN_BEGIN mako_sim_disk_persist
    ldr     x2, [x0, #SIMW_NODE_CNT]
    cmp     x1, x2
    b.hs    .Lsdp_bad
    ldr     x2, [x0, #SIMW_NODES]
    add     x2, x2, x1, lsl #7
    ldr     x3, [x2, #SIMN_ALIVE]
    cbz     x3, .Lsdp_bad
    ldr     x3, [x2, #SIMN_SAFE]
    str     x3, [x2, #SIMN_PERSISTED]
    ldp     x4, x5, [x2, #SIMN_STATE_ROOT]
    ldp     x6, x7, [x2, #SIMN_STATE_ROOT + 16]
    stp     x4, x5, [x2, #SIMN_DISK_ROOT]
    stp     x6, x7, [x2, #SIMN_DISK_ROOT + 16]
    mov     x0, #MAKO_OK
    ret
.Lsdp_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_disk_persist

/* i64 mako_sim_node_crash(MakoSimWorld *w, u64 node_id) -> 0 / ERR.
 * Simulates abrupt power loss: wipes volatile heads & state root to disk checkpoint. */
FN_BEGIN mako_sim_node_crash
    ldr     x2, [x0, #SIMW_NODE_CNT]
    cmp     x1, x2
    b.hs    .Lsnc_bad
    ldr     x2, [x0, #SIMW_NODES]
    add     x2, x2, x1, lsl #7
    str     xzr, [x2, #SIMN_ALIVE]
    ldr     x3, [x2, #SIMN_PERSISTED]
    str     x3, [x2, #SIMN_UNSAFE]
    str     x3, [x2, #SIMN_SAFE]
    ldr     x4, [x2, #SIMN_FINALIZED]
    cmp     x4, x3
    csel    x4, x3, x4, hi
    str     x4, [x2, #SIMN_FINALIZED]
    ldp     x4, x5, [x2, #SIMN_DISK_ROOT]
    ldp     x6, x7, [x2, #SIMN_DISK_ROOT + 16]
    stp     x4, x5, [x2, #SIMN_STATE_ROOT]
    stp     x6, x7, [x2, #SIMN_STATE_ROOT + 16]
    mov     x0, #MAKO_OK
    ret
.Lsnc_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_node_crash

/* i64 mako_sim_node_restart(MakoSimWorld *w, u64 node_id) -> 0 / ERR. */
FN_BEGIN mako_sim_node_restart
    ldr     x2, [x0, #SIMW_NODE_CNT]
    cmp     x1, x2
    b.hs    .Lsnr2_bad
    ldr     x2, [x0, #SIMW_NODES]
    add     x2, x2, x1, lsl #7
    mov     x3, #1
    str     x3, [x2, #SIMN_ALIVE]
    ldr     x3, [x2, #SIMN_RESTARTS]
    add     x3, x3, #1
    str     x3, [x2, #SIMN_RESTARTS]
    mov     x0, #MAKO_OK
    ret
.Lsnr2_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_node_restart

/* i64 mako_sim_check_invariants(const MakoSimWorld *w) -> 0 / MAKO_ERR_INVALID.
 * Verifies finalized <= safe <= unsafe, persisted <= safe on every node, AND
 * verifier.state_root == sequencer.state_root whenever alive heads match. */
FN_BEGIN mako_sim_check_invariants
    ldr     x1, [x0, #SIMW_NODES]
    ldr     x2, [x0, #SIMW_NODE_CNT]
    cbz     x2, .Lsci_bad
    cmp     x2, #SIM_MAX_NODES
    b.hi    .Lsci_bad
    ldr     x3, [x1, #SIMN_SAFE]        /* seq safe head */
    ldp     x4, x5, [x1, #SIMN_STATE_ROOT]
    ldp     x6, x7, [x1, #SIMN_STATE_ROOT + 16]
    mov     x8, #0                      /* i = 0 */
.Lsci_loop:
    cmp     x8, x2
    b.hs    .Lsci_ok
    add     x9, x1, x8, lsl #7
    ldr     x10, [x9, #SIMN_FINALIZED]
    ldr     x11, [x9, #SIMN_SAFE]
    ldr     x12, [x9, #SIMN_UNSAFE]
    ldr     x13, [x9, #SIMN_PERSISTED]
    cmp     x10, x11
    b.hi    .Lsci_bad                   /* finalized > safe */
    cmp     x11, x12
    b.hi    .Lsci_bad                   /* safe > unsafe */
    cmp     x13, x11
    b.hi    .Lsci_bad                   /* persisted > safe */
    cbz     x8, .Lsci_next
    ldr     x10, [x9, #SIMN_ALIVE]
    cbz     x10, .Lsci_next
    cmp     x11, x3
    b.ne    .Lsci_next
    /* Safe head matches sequencer: state roots MUST be bit-identical! */
    ldp     x10, x11, [x9, #SIMN_STATE_ROOT]
    eor     x10, x10, x4
    eor     x11, x11, x5
    orr     x14, x10, x11
    ldp     x10, x11, [x9, #SIMN_STATE_ROOT + 16]
    eor     x10, x10, x6
    eor     x11, x11, x7
    orr     x10, x10, x11
    orr     x14, x14, x10
    cbnz    x14, .Lsci_bad
.Lsci_next:
    add     x8, x8, #1
    b       .Lsci_loop
.Lsci_ok:
    mov     x0, #MAKO_OK
    ret
.Lsci_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_check_invariants

/* --- IoVtable callbacks backed by MakoSimWorld --- */

/* u64 mako_sim_vt_clock_ns(void *nio_ctx) -> simulated now_ns. */
FN_BEGIN mako_sim_vt_clock_ns
    ldr     x1, [x0, #SIMIO_WORLD]
    ldr     x0, [x1, #SIMW_NOW_NS]
    ret
FN_END mako_sim_vt_clock_ns

/* i64 mako_sim_vt_net_send(void *nio_ctx, u64 peer_id, const u8 *buf, u64 len) -> 0 / ERR. */
FN_BEGIN mako_sim_vt_net_send
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x3              /* len */
    mov     x3, x2              /* buf */
    mov     x2, x1              /* dst = peer_id */
    ldr     x1, [x0, #SIMIO_NODE_ID]
    ldr     x0, [x0, #SIMIO_WORLD]
    bl      SYM(mako_sim_net_send)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sim_vt_net_send

/* i64 mako_sim_vt_net_recv(void *nio_ctx, u64 *out_peer, u8 *buf, u64 cap) -> len / ERR. */
FN_BEGIN mako_sim_vt_net_recv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x3              /* cap */
    mov     x3, x2              /* buf */
    mov     x2, x1              /* out_peer */
    ldr     x1, [x0, #SIMIO_NODE_ID]
    ldr     x0, [x0, #SIMIO_WORLD]
    bl      SYM(mako_sim_net_recv)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sim_vt_net_recv

/* void mako_sim_bind_io(MakoSimNodeIo *nio, MakoSimWorld *w, u64 node_id). */
FN_BEGIN mako_sim_bind_io
    stp     x0, xzr, [x0, #IO_VT_CTX]
    ADR_PAGE(x3, SYM(mako_sim_vt_clock_ns))
    ADD_PAGEOFF(x3, SYM(mako_sim_vt_clock_ns))
    str     x3, [x0, #IO_VT_CLOCK_NS]
    stp     xzr, xzr, [x0, #IO_VT_WRITE]
    ADR_PAGE(x3, SYM(mako_sim_vt_net_send))
    ADD_PAGEOFF(x3, SYM(mako_sim_vt_net_send))
    ADR_PAGE(x4, SYM(mako_sim_vt_net_recv))
    ADD_PAGEOFF(x4, SYM(mako_sim_vt_net_recv))
    stp     x3, x4, [x0, #IO_VT_NET_SEND]
    stp     xzr, xzr, [x0, #IO_VT_DISK_READ]
    stp     x1, x2, [x0, #SIMIO_WORLD]
    ret
FN_END mako_sim_bind_io
