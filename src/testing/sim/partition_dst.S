/* Asymmetric network-partition, Byzantine-gossip rejection, and checksummed WAL
 * torn-tail crash/recovery DST scenario in pure AArch64 assembly.
 *
 * Exact packed 64-byte WAL record layout (1 << 6, zero truncation of state_root):
 *   +0:  u64 checksum   (low 64b of keccak256(rec[8..64], 56 bytes))
 *   +8:  u32 magic      (0x4D535731 = "MSW1")
 *   +12: u32 seq        (strictly monotonic 1, 2, ...)
 *   +16: u64 safe       (persisted safe/unsafe head)
 *   +24: u64 finalized  (finalized <= safe)
 *   +32: u8  root[32]   (full 256-bit state root) */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

#define SIM_WAL_REC_SIZE 64
#define SIM_WAL_MAGIC_LO 0x5731
#define SIM_WAL_MAGIC_HI 0x4d53

SECTION_RODATA
/* Minimal canonical low-S secp256k1 compact signature (r=1, s=1, v=0) for honest-sig tests. */
L_part_canon_sig:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
    .byte 0

.text
.p2align 2

/* i64 mako_sim_apply_asym_partition(MakoSimWorld *w, u64 victim, u64 on) -> 0 / ERR_INVALID.
 * Isolates victim asymmetrically from sequencer 0 and peer 1 outbound (0->v, 1->v blocked;
 * reverse paths v->0, v->1 remain open). When on == 0, clears the directional cut. */
FN_BEGIN mako_sim_apply_asym_partition
    ldr     x3, [x0, #SIMW_NODE_CNT]
    cmp     x3, #3
    b.lo    .Laap_bad
    cmp     x3, #SIM_MAX_NODES
    b.hi    .Laap_bad
    cmp     x1, #2
    b.lo    .Laap_bad
    cmp     x1, x3
    b.hs    .Laap_bad
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                            /* world */
    mov     x20, x1                            /* victim */
    mov     x21, x2                            /* on */
    mov     x1, #0                             /* src = sequencer 0 */
    mov     x2, x20                            /* dst = victim */
    mov     x3, x21
    bl      SYM(mako_sim_set_partition)
    mov     x0, x19
    mov     x1, #1                             /* src = peer 1 */
    mov     x2, x20                            /* dst = victim */
    mov     x3, x21
    bl      SYM(mako_sim_set_partition)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_OK
    ret
.Laap_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_apply_asym_partition

/* i64 mako_sim_verify_gossip_msg(const MakoSimNode *node, const u8 msg[48],
 *                                u64 blk_ts, u64 now_ts, const u8 sig[65]) -> 0 / ERR.
 * Enforces OP Stack P2P window, EIP-2 canonical low-S signature, head monotonicity, and
 * exact Keccak-256 chain-root transition when msg.block_num == node.safe + 1. */
FN_BEGIN mako_sim_verify_gossip_msg
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = expected_root[32] */
    mov     x19, x0                            /* node */
    mov     x20, x1                            /* msg[48] */
    mov     x21, x4                            /* sig[65] */
    mov     x0, x2                             /* blk_ts */
    mov     x1, x3                             /* now_ts */
    bl      SYM(mako_p2p_check_block_time)
    cbnz    x0, .Lvgm_inv
    mov     x0, x21
    bl      SYM(mako_p2p_check_sig_canon)
    cbnz    x0, .Lvgm_crypto
    ldp     x2, x3, [x20, #0]                  /* msg.block_num, msg.fin_num */
    ldp     x4, x5, [x19, #SIMN_SAFE]          /* node.safe, node.finalized */
    cmp     x2, x4
    b.ls    .Lvgm_inv
    cmp     x3, x2
    b.hi    .Lvgm_inv
    cmp     x3, x5
    b.lo    .Lvgm_inv
    add     x6, x4, #1
    cmp     x2, x6
    b.ne    .Lvgm_ok
    add     x0, sp, #48
    add     x1, x19, #SIMN_STATE_ROOT
    bl      SYM(mako_sim_chain_root)
    add     x0, sp, #48
    add     x1, x20, #16
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Lvgm_crypto
.Lvgm_ok:
    mov     x0, #MAKO_OK
    b       .Lvgm_ret
.Lvgm_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lvgm_ret
.Lvgm_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lvgm_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_verify_gossip_msg

/* i64 mako_sim_wal_append(u8 *wal_buf, u64 wal_cap, u64 *wal_len,
 *                         const MakoSimNode *node, u64 seq) -> 0 / ERR_FULL / ERR_INVALID.
 * Appends one 64-byte Keccak-256 checksummed checkpoint record to wal_buf. */
FN_BEGIN mako_sim_wal_append
    cbz     x4, .Lswa_inv
    lsr     x5, x4, #32
    cbnz    x5, .Lswa_inv                      /* seq must fit u32 and be >= 1 */
    ldr     x5, [x2]                           /* cur_len */
    cmp     x5, x1
    b.hi    .Lswa_full
    sub     x6, x1, x5                         /* avail = wal_cap - cur_len */
    cmp     x6, #SIM_WAL_REC_SIZE
    b.lo    .Lswa_full
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..111]=rec[64], [sp,#112..143]=digest[32] */
    add     x19, x0, x5                        /* dst = wal_buf + cur_len */
    mov     x20, x2                            /* wal_len ptr */
    add     x21, x5, #SIM_WAL_REC_SIZE         /* new_len */
    movz    w6, #SIM_WAL_MAGIC_LO
    movk    w6, #SIM_WAL_MAGIC_HI, lsl #16
    stp     w6, w4, [sp, #48 + 8]              /* magic, seq */
    ldp     x6, x7, [x3, #SIMN_SAFE]           /* safe, finalized */
    stp     x6, x7, [sp, #48 + 16]
    ldp     x6, x7, [x3, #SIMN_STATE_ROOT]
    ldp     x8, x9, [x3, #SIMN_STATE_ROOT + 16]
    stp     x6, x7, [sp, #48 + 32]
    stp     x8, x9, [sp, #48 + 48]
    add     x0, sp, #112
    add     x1, sp, #48 + 8
    mov     x2, #56
    bl      SYM(mako_keccak256)
    ldr     x6, [sp, #112]
    str     x6, [sp, #48]                      /* checksum = low 64b of keccak256 */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #SIM_WAL_REC_SIZE
    mov     x3, #MAKO_OK
    bl      SYM(mako_preimage_copy_ret)
    mov     x1, x20
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lswa_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lswa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_wal_append

/* i64 mako_sim_wal_verify_rec(const u8 rec[64], u64 expected_seq, MakoSimNode *node) -> 0 / ERR.
 * Validates WAL magic, monotonic seq, finalized <= safe, finalized monotonicity, and
 * Keccak-256 64-bit checksum; restores node heads & roots only when valid. */
FN_BEGIN mako_sim_wal_verify_rec
    ldp     w3, w4, [x0, #8]                   /* magic, seq */
    movz    w5, #SIM_WAL_MAGIC_LO
    movk    w5, #SIM_WAL_MAGIC_HI, lsl #16
    cmp     w3, w5
    b.ne    .Lwvr_bad
    cmp     x4, x1
    b.ne    .Lwvr_bad
    ldp     x5, x6, [x0, #16]                  /* safe, finalized */
    cmp     x6, x5
    b.hi    .Lwvr_bad
    ldr     x7, [x2, #SIMN_FINALIZED]
    cmp     x6, x7
    b.lo    .Lwvr_bad
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = digest[32] */
    mov     x19, x0                            /* rec */
    mov     x20, x2                            /* node */
    add     x0, sp, #32
    add     x1, x19, #8
    mov     x2, #56
    bl      SYM(mako_keccak256)
    ldr     x3, [sp, #32]
    ldr     x4, [x19, #0]
    cmp     x3, x4
    b.ne    .Lwvr_crypto
    ldp     x5, x6, [x19, #16]                 /* safe, finalized */
    ldp     x7, x8, [x19, #32]                 /* root[0..15] */
    ldp     x9, x10, [x19, #48]                /* root[16..31] */
    mov     x11, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x5, [x11, #SIMN_UNSAFE]
    stp     x5, x6, [x11, #SIMN_SAFE]
    str     x5, [x11, #SIMN_PERSISTED]
    stp     x7, x8, [x11, #SIMN_STATE_ROOT]
    stp     x9, x10, [x11, #SIMN_STATE_ROOT + 16]
    stp     x7, x8, [x11, #SIMN_DISK_ROOT]
    stp     x9, x10, [x11, #SIMN_DISK_ROOT + 16]
    mov     x0, #MAKO_OK
    ret
.Lwvr_crypto:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lwvr_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_wal_verify_rec

/* i64 mako_sim_wal_recover(const u8 *wal_buf, u64 wal_len, MakoSimNode *node,
 *                          u64 *out_replayed) -> 0.
 * Replays complete 64-byte WAL records sequentially, stopping cleanly at EOF or torn tail. */
FN_BEGIN mako_sim_wal_recover
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                            /* wal_buf */
    lsr     x20, x1, #6                        /* max_recs = wal_len / 64 */
    mov     x21, x2                            /* node */
    mov     x22, x3                            /* out_replayed */
    mov     x23, #0                            /* idx = 0 */
.Lswr_loop:
    cmp     x23, x20
    b.hs    .Lswr_done
    add     x0, x19, x23, lsl #6
    add     x1, x23, #1                        /* expected_seq = idx + 1 */
    mov     x2, x21
    bl      SYM(mako_sim_wal_verify_rec)
    cbnz    x0, .Lswr_done
    add     x23, x23, #1
    b       .Lswr_loop
.Lswr_done:
    mov     x1, x22
    mov     x2, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
FN_END mako_sim_wal_recover

/* i64 mako_sim_inject_byzantine_pair(const MakoSimNode *node, u64 now_ts) -> 0 / ERR_INVALID.
 * Tests two Byzantine gossip vectors against node: (1) forged chain root -> ERR_CRYPTO,
 * (2) expired block timestamp -> ERR_INVALID. Returns MAKO_OK iff both are rejected. */
FN_BEGIN mako_sim_inject_byzantine_pair
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..79] = forged_msg[48] */
    mov     x19, x0                            /* node */
    mov     x20, x1                            /* now_ts */
    ldp     x2, x3, [x19, #SIMN_SAFE]          /* safe, finalized */
    add     x2, x2, #1                         /* next block_num */
    stp     x2, x3, [sp, #32]
    /* Compute honest next root, then flip bit 0 to forge a Byzantine root. */
    add     x0, sp, #32 + 16
    add     x1, x19, #SIMN_STATE_ROOT
    bl      SYM(mako_sim_chain_root)
    ldr     x4, [sp, #32 + 16]
    eor     x4, x4, #1
    str     x4, [sp, #32 + 16]
    /* Vector 1: forged state root with valid timestamp & canonical sig -> ERR_CRYPTO. */
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    mov     x3, x20
    ADR_PAGE(x4, L_part_canon_sig)
    ADD_PAGEOFF(x4, L_part_canon_sig)
    bl      SYM(mako_sim_verify_gossip_msg)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Libp_fail
    /* Vector 2: restore valid root, inject future timestamp (now_ts + 100) -> ERR_INVALID. */
    ldr     x4, [sp, #32 + 16]
    eor     x4, x4, #1
    str     x4, [sp, #32 + 16]
    mov     x0, x19
    add     x1, sp, #32
    add     x2, x20, #100
    mov     x3, x20
    ADR_PAGE(x4, L_part_canon_sig)
    ADD_PAGEOFF(x4, L_part_canon_sig)
    bl      SYM(mako_sim_verify_gossip_msg)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Libp_fail
    mov     x0, #MAKO_OK
    b       .Libp_ret
.Libp_fail:
    mov     x0, #MAKO_ERR_INVALID
.Libp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_sim_inject_byzantine_pair

/* i64 mako_sim_partition_phase_crash(MakoSimWorld *w, u8 wal[256], u64 *wal_len,
 *                                    MakoSimNode *victim, u64 *out_replayed) -> 0 / ERR.
 * Appends ckpt 2, injects a 37-byte torn tail, crashes victim, recovers WAL, and restarts. */
FN_BEGIN mako_sim_partition_phase_crash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                            /* world */
    mov     x20, x1                            /* wal[256] */
    mov     x21, x2                            /* wal_len ptr */
    mov     x22, x3                            /* victim */
    mov     x23, x4                            /* out_replayed */
    mov     x0, x20
    mov     x1, #256
    mov     x2, x21
    mov     x3, x22
    mov     x4, #2
    bl      SYM(mako_sim_wal_append)
    cbnz    x0, .Lspc_ret
    /* Append a 37-byte torn tail (bad magic & truncated) after 128B of valid WAL. */
    mov     x1, #0xdead
    str     x1, [x20, #128]
    mov     x1, #165
    str     x1, [x21]
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_sim_node_crash)
    str     xzr, [x22, #SIMN_FINALIZED]
    mov     x0, x20
    ldr     x1, [x21]
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_sim_wal_recover)
    cbnz    x0, .Lspc_ret
    ldr     x1, [x23]
    cmp     x1, #2
    b.ne    .Lspc_bad
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_sim_node_restart)
    mov     x0, #MAKO_OK
    b       .Lspc_ret
.Lspc_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lspc_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_partition_phase_crash

/* i64 mako_sim_partition_scenario(u64 seed, u64 *out_digest) -> 0 / ERR.
 * 4-node Base L2 DST: 12 pre-partition slots -> WAL ckpt 1 -> asym partition node 2 ->
 * 10 partitioned slots + Byzantine gossip attacks -> WAL ckpt 2 + torn tail + crash/recover ->
 * heal partition -> 16 recovery slots -> full safety & convergence check. */
FN_BEGIN mako_sim_partition_scenario
    sub     sp, sp, #3136
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..55]=wal_len, [56..63]=replayed, [64..319]=wal_buf[256],
     * [320..479]=world(160B), [480..991]=nodes[4](512B), [992..3039]=queue[16](2048B) */
    mov     x19, x0                            /* seed */
    mov     x20, x1                            /* out_digest */
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #320
    mov     x1, x19
    add     x2, sp, #480
    mov     x3, #4
    add     x4, sp, #992
    mov     x5, #16
    bl      SYM(mako_sim_world_init)
    cbnz    x0, .Lsps_ret
    /* Realistic fault profile: 10ms lat, 20ms jitter, 5% drop. */
    add     x21, sp, #320                      /* world */
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16               /* 10_000_000 ns */
    str     x1, [x21, #SIMW_FAULTS + SIMF_MIN_LATENCY]
    lsl     x1, x1, #1                         /* 20_000_000 ns */
    str     x1, [x21, #SIMW_FAULTS + SIMF_MAX_JITTER]
    mov     x1, #50000
    str     x1, [x21, #SIMW_FAULTS + SIMF_DROP_PPM]
    /* Phase 1: 12 healthy slots + WAL ckpt 1 for node 2. */
    mov     x0, x21
    mov     x1, #12
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Lsps_ret
    add     x22, sp, #480 + 2 * 128            /* &nodes[2] */
    add     x0, sp, #64
    mov     x1, #256
    add     x2, sp, #48
    mov     x3, x22
    mov     x4, #1
    bl      SYM(mako_sim_wal_append)
    cbnz    x0, .Lsps_ret
    /* Phase 2: Asymmetric partition isolating node 2 + 10 slots + Byzantine attack. */
    mov     x0, x21
    mov     x1, #2
    mov     x2, #1
    bl      SYM(mako_sim_apply_asym_partition)
    cbnz    x0, .Lsps_ret
    mov     x0, x21
    mov     x1, #10
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Lsps_ret
    mov     x0, x22
    mov     x1, #1000
    bl      SYM(mako_sim_inject_byzantine_pair)
    cbnz    x0, .Lsps_ret
    /* Phase 3: WAL ckpt 2 + torn tail + crash node 2 + recover WAL + restart. */
    mov     x0, x21
    add     x1, sp, #64
    add     x2, sp, #48
    mov     x3, x22
    add     x4, sp, #56
    bl      SYM(mako_sim_partition_phase_crash)
    cbnz    x0, .Lsps_ret
    /* Phase 4: Heal partition, run 16 convergence slots, check invariants. */
    mov     x0, x21
    mov     x1, #2
    mov     x2, #0
    bl      SYM(mako_sim_apply_asym_partition)
    cbnz    x0, .Lsps_ret
    mov     x0, x21
    mov     x1, #16
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Lsps_ret
    mov     x0, x21
    bl      SYM(mako_sim_check_invariants)
    cbnz    x0, .Lsps_ret
    ldr     x1, [x21, #SIMW_DIGEST]
    ldr     x2, [sp, #56]
    eor     x1, x1, x2, lsl #17
    mov     x3, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #3136
    str     x1, [x3]
    mov     x0, #MAKO_OK
    ret
.Lsps_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #3136
    ret
FN_END mako_sim_partition_scenario

/* i64 mako_sim_partition_swarm(u64 first_seed, u64 count, u64 *out_xor) -> 0 / ERR.
 * Runs count >= 1 deterministic partition+Byzantine+WAL-crash scenarios and XORs digests. */
FN_BEGIN mako_sim_partition_swarm
    cbz     x1, .Lspsw_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..55] = tmp_digest */
    mov     x19, x0                            /* seed */
    mov     x20, x1                            /* rem */
    mov     x21, x2                            /* out_xor */
    mov     x22, #0                            /* acc */
.Lspsw_loop:
    cbz     x20, .Lspsw_done
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_sim_partition_scenario)
    cbnz    x0, .Lspsw_ret
    ldr     x3, [sp, #48]
    eor     x22, x22, x3
    add     x19, x19, #1
    sub     x20, x20, #1
    b       .Lspsw_loop
.Lspsw_done:
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lspsw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lspsw_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_partition_swarm
