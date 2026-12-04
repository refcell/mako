/* OP Stack Discv5 Kademlia 256-bit XOR metric, bounded ENR BootStore w/ chain_id
 * filtering, and PeerMonitoring score decay / automatic timed-ban manager in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* u64 mako_kademlia_xor_dist(u8 out[32], const u8 a[32], const u8 b[32]) -> 0.
 * Computes 256-bit XOR distance out = a ^ b; loads all words first (aliasing-safe). */
FN_BEGIN mako_kademlia_xor_dist
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #0]
    ldp     x9, x10, [x2, #16]
    eor     x3, x3, x7
    eor     x4, x4, x8
    eor     x5, x5, x9
    eor     x6, x6, x10
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_kademlia_xor_dist

/* u64 mako_kademlia_log2_dist(const u8 a[32], const u8 b[32]) -> 0..256.
 * Discv5 log2distance over big-endian 256-bit NodeIds: 0 iff a == b, else 256 - clz(a ^ b). */
FN_BEGIN mako_kademlia_log2_dist
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    cbnz    x2, .Lkld_w0
    eor     x3, x3, x5
    cbnz    x3, .Lkld_w1
    ldp     x6, x7, [x0, #16]
    ldp     x8, x9, [x1, #16]
    eor     x6, x6, x8
    cbnz    x6, .Lkld_w2
    eor     x7, x7, x9
    cbnz    x7, .Lkld_w3
    mov     x0, #0
    ret
.Lkld_w0:
    rev     x2, x2
    clz     x2, x2
    mov     x0, #256
    sub     x0, x0, x2
    ret
.Lkld_w1:
    rev     x3, x3
    clz     x3, x3
    mov     x0, #192
    sub     x0, x0, x3
    ret
.Lkld_w2:
    rev     x6, x6
    clz     x6, x6
    mov     x0, #128
    sub     x0, x0, x6
    ret
.Lkld_w3:
    rev     x7, x7
    clz     x7, x7
    mov     x0, #64
    sub     x0, x0, x7
    ret
FN_END mako_kademlia_log2_dist

/* i64 mako_kademlia_cmp_dist(const u8 target[32], const u8 a[32], const u8 b[32]) -> -1|0|+1.
 * Compares 256-bit BE XOR distances: -1 if (target^a) < (target^b), +1 if >, 0 if equal. */
FN_BEGIN mako_kademlia_cmp_dist
    ldp     x3, x4, [x0, #0]
    ldp     x5, x6, [x1, #0]
    ldp     x7, x8, [x2, #0]
    eor     x9, x3, x5
    eor     x10, x3, x7
    rev     x9, x9
    rev     x10, x10
    cmp     x9, x10
    b.lo    .Lkcd_lt
    b.hi    .Lkcd_gt
    eor     x9, x4, x6
    eor     x10, x4, x8
    rev     x9, x9
    rev     x10, x10
    cmp     x9, x10
    b.lo    .Lkcd_lt
    b.hi    .Lkcd_gt
    ldp     x3, x4, [x0, #16]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #16]
    eor     x9, x3, x5
    eor     x10, x3, x7
    rev     x9, x9
    rev     x10, x10
    cmp     x9, x10
    b.lo    .Lkcd_lt
    b.hi    .Lkcd_gt
    eor     x9, x4, x6
    eor     x10, x4, x8
    rev     x9, x9
    rev     x10, x10
    cmp     x9, x10
    b.lo    .Lkcd_lt
    b.hi    .Lkcd_gt
    mov     x0, #0
    ret
.Lkcd_lt:
    mov     x0, #-1
    ret
.Lkcd_gt:
    mov     x0, #1
    ret
FN_END mako_kademlia_cmp_dist

/* u64 mako_disc_node_id_from_pubkey(u8 out_id[32], const u8 pubkey64[64]) -> 0.
 * Canonical Discv5 NodeId = keccak256(uncompressed_secp256k1_pubkey_64B). */
FN_BEGIN mako_disc_node_id_from_pubkey
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, #64
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_disc_node_id_from_pubkey

/* u64 mako_disc_verify_advertised_ip(const MakoIpAddr *adv, const MakoIpAddr *obs) -> 0|1.
 * Mirrors Discv5Driver::should_verify_advertised_socket (canonical family + bytes match). */
FN_BEGIN mako_disc_verify_advertised_ip
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                         /* obs */
    bl      SYM(mako_ip_load_norm)
    cbz     x0, .Ldvai_no
    mov     x20, x1                         /* adv fam */
    mov     x21, x2                         /* adv hi */
    mov     x22, x3                         /* adv lo */
    mov     x0, x19
    bl      SYM(mako_ip_load_norm)
    cbz     x0, .Ldvai_no
    eor     x1, x1, x20
    eor     x2, x2, x21
    eor     x3, x3, x22
    orr     x1, x1, x2
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    b       .Ldvai_ret
.Ldvai_no:
    mov     x0, #0
.Ldvai_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_disc_verify_advertised_ip

/* u64 mako_bootstore_copy_rec(DiscPeerRec *dst, const DiscPeerRec *src) -> 0.
 * Copies all 112 bytes (14 x 8B); loads every word before storing (overlap-safe). */
FN_BEGIN mako_bootstore_copy_rec
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    ldp     x10, x11, [x1, #64]
    ldp     x12, x13, [x1, #80]
    ldp     x14, x15, [x1, #96]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    stp     x10, x11, [x0, #64]
    stp     x12, x13, [x0, #80]
    stp     x14, x15, [x0, #96]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bootstore_copy_rec

/* u64 mako_bootstore_init(BootStore *bs, u64 chain_id) -> 0. */
FN_BEGIN mako_bootstore_init
    stp     x1, xzr, [x0, #BSTORE_CHAIN_ID]
    stp     xzr, xzr, [x0, #BSTORE_COUNT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_bootstore_init

/* i64 mako_bootstore_find(const BootStore *bs, const u8 node_id[32]) -> slot (0..31) or -1.
 * Scans active FIFO window [head .. head+count) mod 32 for exact 256-bit NodeId match. */
FN_BEGIN mako_bootstore_find
    ldp     x2, x3, [x0, #BSTORE_HEAD]      /* head, count */
    cmp     x2, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbsf_none
    cmp     x3, #MAKO_BOOTSTORE_CAP
    b.hi    .Lbsf_none
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    add     x8, x0, #BSTORE_RECS
    mov     x9, #DPEER_SIZE
    mov     x10, #0                         /* i */
.Lbsf_loop:
    cmp     x10, x3
    b.hs    .Lbsf_none
    add     x11, x2, x10
    and     x11, x11, #31                   /* slot */
    mul     x12, x11, x9
    add     x12, x8, x12
    ldp     x13, x14, [x12, #0]
    ldp     x15, x16, [x12, #16]
    eor     x13, x13, x4
    eor     x14, x14, x5
    eor     x15, x15, x6
    eor     x16, x16, x7
    orr     x13, x13, x14
    orr     x15, x15, x16
    orr     x13, x13, x15
    cbz     x13, .Lbsf_hit
    add     x10, x10, #1
    b       .Lbsf_loop
.Lbsf_hit:
    mov     x0, x11
    ret
.Lbsf_none:
    mov     x0, #-1
    ret
FN_END mako_bootstore_find

/* i64 mako_bootstore_add(BootStore *bs, const DiscPeerRec *rec,
 *                        const u8 *opstack_rlp, u64 opstack_len) -> MAKO_OK or MAKO_ERR_INVALID.
 * Validates ENR opstack field against bs->chain_id; enforces monotonic enr_seq on updates;
 * rotates oldest FIFO entry out on overflow (exact BootStore::add_enr semantics). */
FN_BEGIN mako_bootstore_add
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* bs */
    mov     x20, x1                         /* rec */
    ldp     x4, x5, [x19, #BSTORE_HEAD]
    cmp     x4, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbsa_inv
    cmp     x5, #MAKO_BOOTSTORE_CAP
    b.hi    .Lbsa_inv
    ldr     x21, [x19, #BSTORE_CHAIN_ID]
    mov     x0, x2
    mov     x1, x3
    mov     x2, x21
    bl      SYM(mako_enr_opstack_validate)
    cbnz    x0, .Lbsa_inv
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bootstore_find)
    tbnz    x0, #63, .Lbsa_new
    /* Existing peer at slot x0: update only if rec->enr_seq > existing->enr_seq. */
    mov     x1, #DPEER_SIZE
    mul     x22, x0, x1
    add     x22, x19, x22
    add     x22, x22, #BSTORE_RECS
    ldr     x2, [x22, #DPEER_ENR_SEQ]
    ldr     x3, [x20, #DPEER_ENR_SEQ]
    cmp     x3, x2
    b.ls    .Lbsa_ok
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_bootstore_copy_rec)
    str     x21, [x22, #DPEER_CHAIN_ID]
    b       .Lbsa_ok
.Lbsa_new:
    ldp     x4, x5, [x19, #BSTORE_HEAD]     /* head, count */
    cmp     x5, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbsa_evict
    add     x23, x4, x5
    and     x23, x23, #31                   /* slot */
    add     x5, x5, #1
    str     x5, [x19, #BSTORE_COUNT]
    b       .Lbsa_store
.Lbsa_evict:
    mov     x23, x4                         /* overwrite oldest head */
    add     x4, x4, #1
    and     x4, x4, #31
    str     x4, [x19, #BSTORE_HEAD]
    ldr     x6, [x19, #BSTORE_EVICTED]
    add     x6, x6, #1
    str     x6, [x19, #BSTORE_EVICTED]
.Lbsa_store:
    mov     x1, #DPEER_SIZE
    mul     x22, x23, x1
    add     x22, x19, x22
    add     x22, x22, #BSTORE_RECS
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_bootstore_copy_rec)
    str     x21, [x22, #DPEER_CHAIN_ID]
.Lbsa_ok:
    mov     x0, #MAKO_OK
    b       .Lbsa_ret
.Lbsa_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbsa_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bootstore_add

/* u64 mako_bootstore_filter_chain(const BootStore *bs, u64 chain_id,
 *                                 u64 *out_slots, u64 cap) -> written.
 * Writes physical slot indices of active records matching chain_id (up to cap). */
FN_BEGIN mako_bootstore_filter_chain
    ldp     x4, x5, [x0, #BSTORE_HEAD]      /* head, count */
    cmp     x4, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbsfc_zero
    cmp     x5, #MAKO_BOOTSTORE_CAP
    b.hi    .Lbsfc_zero
    add     x6, x0, #BSTORE_RECS
    mov     x7, #DPEER_SIZE
    mov     x8, #0                          /* i */
    mov     x9, #0                          /* written */
.Lbsfc_loop:
    cmp     x8, x5
    b.hs    .Lbsfc_done
    cmp     x9, x3
    b.hs    .Lbsfc_done
    add     x10, x4, x8
    and     x10, x10, #31
    mul     x11, x10, x7
    add     x11, x6, x11
    ldr     x12, [x11, #DPEER_CHAIN_ID]
    cmp     x12, x1
    b.ne    .Lbsfc_next
    str     x10, [x2, x9, lsl #3]
    add     x9, x9, #1
.Lbsfc_next:
    add     x8, x8, #1
    b       .Lbsfc_loop
.Lbsfc_done:
    mov     x0, x9
    ret
.Lbsfc_zero:
    mov     x0, #0
    ret
FN_END mako_bootstore_filter_chain

/* i64 mako_bootstore_find_nearest_unvisited(const BootStore *bs, const u8 target[32],
 *                                           u64 visited_mask) -> slot (0..31) or -1.
 * Linear pass selecting the unvisited active peer with smallest Kademlia XOR distance. */
FN_BEGIN mako_bootstore_find_nearest_unvisited
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    ldp     x22, x23, [x0, #BSTORE_HEAD]    /* head, count */
    cmp     x22, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbfn_none
    cmp     x23, #MAKO_BOOTSTORE_CAP
    b.hi    .Lbfn_none
    add     x19, x0, #BSTORE_RECS           /* recs base */
    mov     x20, x1                         /* target */
    mov     x21, x2                         /* visited_mask */
    mov     x24, #0                         /* i */
    mov     x25, #-1                        /* best_slot */
    mov     x26, #0                         /* best_ptr */
.Lbfn_loop:
    cmp     x24, x23
    b.hs    .Lbfn_done
    add     x3, x22, x24
    and     x3, x3, #31                     /* slot */
    lsr     x4, x21, x3
    tbnz    x4, #0, .Lbfn_next
    mov     x5, #DPEER_SIZE
    mul     x6, x3, x5
    add     x6, x19, x6                     /* cand_ptr */
    tbnz    x25, #63, .Lbfn_take
    stp     x3, x6, [sp, #-16]!
    mov     x0, x20
    mov     x1, x6
    mov     x2, x26
    bl      SYM(mako_kademlia_cmp_dist)
    ldp     x3, x6, [sp], #16
    tbz     x0, #63, .Lbfn_next
.Lbfn_take:
    mov     x25, x3
    mov     x26, x6
.Lbfn_next:
    add     x24, x24, #1
    b       .Lbfn_loop
.Lbfn_done:
    mov     x0, x25
    b       .Lbfn_ret
.Lbfn_none:
    mov     x0, #-1
.Lbfn_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bootstore_find_nearest_unvisited

/* u64 mako_bootstore_closest(const BootStore *bs, const u8 target[32],
 *                            u64 *out_slots, u64 k) -> written.
 * Selects up to min(k, count) peers sorted in ascending Kademlia XOR distance from target. */
FN_BEGIN mako_bootstore_closest
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    ldp     x4, x5, [x0, #BSTORE_HEAD]
    cmp     x4, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbcl_zero
    cmp     x5, #MAKO_BOOTSTORE_CAP
    b.hi    .Lbcl_zero
    cmp     x3, x5
    csel    x22, x3, x5, lo                 /* limit = min(k, count) */
    mov     x19, x0                         /* bs */
    mov     x20, x1                         /* target */
    mov     x21, x2                         /* out_slots */
    mov     x23, #0                         /* visited_mask */
    mov     x24, #0                         /* written */
    mov     x25, #1
.Lbcl_loop:
    cmp     x24, x22
    b.hs    .Lbcl_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_bootstore_find_nearest_unvisited)
    tbnz    x0, #63, .Lbcl_done
    cmp     x0, #MAKO_BOOTSTORE_CAP
    b.hs    .Lbcl_done
    str     x0, [x21, x24, lsl #3]
    lsl     x6, x25, x0
    orr     x23, x23, x6
    add     x24, x24, #1
    b       .Lbcl_loop
.Lbcl_done:
    mov     x0, x24
    b       .Lbcl_ret
.Lbcl_zero:
    mov     x0, #0
.Lbcl_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bootstore_closest

/* u64 mako_pmon_init(PeerMonitor *pmon, i64 ban_thresh, u64 ban_dur_ns,
 *                    u64 decay_q16, u64 decay_interval_ns) -> 0. */
FN_BEGIN mako_pmon_init
    stp     x1, x2, [x0, #PMON_BAN_THRESH]
    mov     x5, #MAKO_PMON_DEFAULT_EPS
    stp     x3, x5, [x0, #PMON_DECAY_Q16]
    stp     x4, xzr, [x0, #PMON_DECAY_INTERVAL_NS]
    stp     xzr, xzr, [x0, #PMON_TOTAL_BANS]
    stp     xzr, xzr, [x0, #PMON_ACTIVE_BANS]
    add     x6, x0, #PMON_BANS
    mov     x7, #0
.Lpmi_loop:
    cmp     x7, #MAKO_PMON_BAN_CAP
    b.hs    .Lpmi_done
    lsl     x8, x7, #5                      /* * PBAN_SIZE (32) */
    add     x8, x6, x8
    str     xzr, [x8, #PBAN_ACTIVE]
    add     x7, x7, #1
    b       .Lpmi_loop
.Lpmi_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_pmon_init

/* i64 mako_pmon_decay_score(i64 score, u64 decay_q16, u64 eps) -> i64.
 * Exact overflow-free Q16 fixed-point decay toward 0: floor(|score|*decay_q16/65536),
 * snapping magnitudes < eps to 0 (matches PeerScoreLevel::DECAY_TO_ZERO). */
FN_BEGIN mako_pmon_decay_score
    movz    x3, #1, lsl #16                 /* 65536 = MAKO_SCORE_Q16 */
    cmp     x1, x3
    b.hs    .Lpds_ret
    mov     x4, #0
    mov     x5, x0
    tbz     x0, #63, .Lpds_mul
    mov     x4, #1
    neg     x5, x0                          /* mag = |score| (unsigned, safe for INT64_MIN) */
.Lpds_mul:
    mul     x6, x5, x1                      /* lo */
    umulh   x7, x5, x1                      /* hi (< 65536 since decay_q16 < 65536) */
    lsr     x6, x6, #16
    orr     x6, x6, x7, lsl #48             /* floor(mag * decay_q16 / 65536) */
    cmp     x6, x2
    csel    x6, xzr, x6, lo                 /* snap < eps to 0 */
    neg     x7, x6
    cbz     x4, .Lpds_pos
    mov     x0, x7
    ret
.Lpds_pos:
    mov     x0, x6
.Lpds_ret:
    ret
FN_END mako_pmon_decay_score

/* u64 mako_pmon_is_banned(const PeerMonitor *pmon, const u8 peer_id[16], u64 now_ns) -> 0|1. */
FN_BEGIN mako_pmon_is_banned
    ldp     x3, x4, [x1, #0]
    add     x5, x0, #PMON_BANS
    mov     x6, #0
.Lpmib_loop:
    cmp     x6, #MAKO_PMON_BAN_CAP
    b.hs    .Lpmib_no
    lsl     x7, x6, #5
    add     x7, x5, x7
    ldr     x8, [x7, #PBAN_ACTIVE]
    cbz     x8, .Lpmib_next
    ldp     x9, x10, [x7, #PBAN_PEER_ID]
    eor     x9, x9, x3
    eor     x10, x10, x4
    orr     x9, x9, x10
    cbnz    x9, .Lpmib_next
    ldr     x11, [x7, #PBAN_UNTIL_NS]
    cmp     x2, x11
    cset    x0, lo
    ret
.Lpmib_next:
    add     x6, x6, #1
    b       .Lpmib_loop
.Lpmib_no:
    mov     x0, #0
    ret
FN_END mako_pmon_is_banned

/* i64 mako_pmon_ban_peer(PeerMonitor *pmon, MakoPeerGater *gater,
 *                        const u8 peer_id[16], u64 now_ns) -> BAN_NEW|REFRESHED|PROTECTED|-14.
 * Protected peers are never auto-banned; otherwise inserts/extends timed ban and blocks peer. */
FN_BEGIN mako_pmon_ban_peer
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* pmon */
    mov     x20, x1                         /* gater */
    mov     x21, x2                         /* peer_id */
    mov     x22, x3                         /* now_ns */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_gater_is_peer_protected)
    cbnz    x0, .Lpmbp_prot
    ldr     x4, [x19, #PMON_BAN_DURATION_NS]
    adds    x23, x22, x4
    mov     x5, #-1
    csel    x23, x5, x23, cs                /* saturating until_ns */
    ldp     x24, x25, [x21, #0]
    add     x6, x19, #PMON_BANS
    mov     x7, #0
    mov     x8, #-1                         /* first_free */
.Lpmbp_loop:
    cmp     x7, #MAKO_PMON_BAN_CAP
    b.hs    .Lpmbp_insert
    lsl     x9, x7, #5
    add     x9, x6, x9
    ldr     x10, [x9, #PBAN_ACTIVE]
    cbnz    x10, .Lpmbp_cmp
    cmn     x8, #1
    csel    x8, x7, x8, eq
    b       .Lpmbp_next
.Lpmbp_cmp:
    ldp     x11, x12, [x9, #PBAN_PEER_ID]
    eor     x11, x11, x24
    eor     x12, x12, x25
    orr     x11, x11, x12
    cbz     x11, .Lpmbp_hit
.Lpmbp_next:
    add     x7, x7, #1
    b       .Lpmbp_loop
.Lpmbp_hit:
    ldr     x13, [x9, #PBAN_UNTIL_NS]
    cmp     x13, x23
    csel    x13, x13, x23, hi
    str     x13, [x9, #PBAN_UNTIL_NS]
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_gater_block_peer)
    mov     x0, #MAKO_PMON_BAN_REFRESHED
    b       .Lpmbp_ret
.Lpmbp_insert:
    cmn     x8, #1
    b.eq    .Lpmbp_full
    lsl     x9, x8, #5
    add     x9, x6, x9
    stp     x24, x25, [x9, #PBAN_PEER_ID]
    mov     x10, #1
    stp     x23, x10, [x9, #PBAN_UNTIL_NS]
    ldr     x11, [x19, #PMON_TOTAL_BANS]
    add     x11, x11, #1
    str     x11, [x19, #PMON_TOTAL_BANS]
    ldr     x12, [x19, #PMON_ACTIVE_BANS]
    add     x12, x12, #1
    str     x12, [x19, #PMON_ACTIVE_BANS]
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_gater_block_peer)
    mov     x0, #MAKO_PMON_BAN_NEW
    b       .Lpmbp_ret
.Lpmbp_prot:
    mov     x0, #MAKO_PMON_BAN_PROTECTED
    b       .Lpmbp_ret
.Lpmbp_full:
    mov     x0, #MAKO_ERR_FULL
.Lpmbp_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_pmon_ban_peer

/* u64 mako_pmon_expire_bans(PeerMonitor *pmon, MakoPeerGater *gater, u64 now_ns) -> expired.
 * Clears every active timed ban with now_ns >= until_ns and unblocks peer in MakoPeerGater. */
FN_BEGIN mako_pmon_expire_bans
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* pmon */
    mov     x20, x1                         /* gater */
    mov     x21, x2                         /* now_ns */
    add     x22, x19, #PMON_BANS
    mov     x23, #0                         /* i */
    mov     x24, #0                         /* expired */
.Lpmeb_loop:
    cmp     x23, #MAKO_PMON_BAN_CAP
    b.hs    .Lpmeb_done
    lsl     x3, x23, #5
    add     x3, x22, x3
    ldr     x4, [x3, #PBAN_ACTIVE]
    cbz     x4, .Lpmeb_next
    ldr     x5, [x3, #PBAN_UNTIL_NS]
    cmp     x21, x5
    b.lo    .Lpmeb_next
    str     xzr, [x3, #PBAN_ACTIVE]
    ldr     x6, [x19, #PMON_ACTIVE_BANS]
    cmp     x6, #0
    cset    x7, ne
    sub     x6, x6, x7
    str     x6, [x19, #PMON_ACTIVE_BANS]
    ldr     x8, [x19, #PMON_TOTAL_UNBANS]
    add     x8, x8, #1
    str     x8, [x19, #PMON_TOTAL_UNBANS]
    add     x24, x24, #1
    mov     x0, x20
    mov     x1, x3                          /* PBAN_PEER_ID == 0 */
    bl      SYM(mako_gater_unblock_peer)
.Lpmeb_next:
    add     x23, x23, #1
    b       .Lpmeb_loop
.Lpmeb_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_pmon_expire_bans

/* u64 mako_pmon_decay_table(PeerMonitor *pmon, PeerTable *pt, u64 now_ns) -> decayed_count.
 * Applies Q16 decay to all active PeerTable scores once per decay_interval_ns and keeps
 * PT_GRAYLISTED synchronized when a decayed negative score rises back >= -40_000. */
FN_BEGIN mako_pmon_decay_table
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    ldp     x3, x4, [x0, #PMON_DECAY_INTERVAL_NS] /* interval, last_decay */
    cmp     x2, x4
    b.lo    .Lpmdt_zero
    sub     x5, x2, x4
    cmp     x5, x3
    b.lo    .Lpmdt_zero
    str     x2, [x0, #PMON_LAST_DECAY_NS]
    ldp     x21, x22, [x0, #PMON_DECAY_Q16] /* decay_q16, eps */
    mov     x19, x1                         /* pt */
    add     x20, x1, #PT_ENTRIES
    mov     x23, #0                         /* i */
    mov     x24, #0                         /* decayed */
    movz    x25, #40000
    neg     x25, x25                        /* MAKO_PEER_GRAYLIST_THRESH = -40000 */
.Lpmdt_loop:
    cmp     x23, #MAKO_PEER_CAP
    b.hs    .Lpmdt_done
    mov     x6, #PEER_ENTRY_SIZE
    mul     x26, x23, x6
    add     x26, x20, x26
    ldr     x7, [x26, #PEER_ACTIVE]
    cbz     x7, .Lpmdt_next
    ldr     x8, [x26, #PEER_SCORE]
    stp     x8, xzr, [sp, #-16]!
    mov     x0, x8
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_pmon_decay_score)
    ldp     x8, xzr, [sp], #16
    str     x0, [x26, #PEER_SCORE]
    add     x24, x24, #1
    cmp     x8, x25
    b.ge    .Lpmdt_next
    cmp     x0, x25
    b.lt    .Lpmdt_next
    ldr     x9, [x19, #PT_GRAYLISTED]
    cmp     x9, #0
    cset    x10, ne
    sub     x9, x9, x10
    str     x9, [x19, #PT_GRAYLISTED]
.Lpmdt_next:
    add     x23, x23, #1
    b       .Lpmdt_loop
.Lpmdt_done:
    mov     x0, x24
    b       .Lpmdt_ret
.Lpmdt_zero:
    mov     x0, #0
.Lpmdt_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_pmon_decay_table

/* u64 mako_pmon_sweep(PeerMonitor *pmon, PeerTable *pt,
 *                     MakoPeerGater *gater, u64 now_ns) -> newly_banned.
 * Full PeerMonitoring tick: expire old bans -> decay scores -> auto-ban peers < ban_thresh. */
FN_BEGIN mako_pmon_sweep
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* pmon */
    mov     x20, x1                         /* pt */
    mov     x21, x2                         /* gater */
    mov     x22, x3                         /* now_ns */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_pmon_expire_bans)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_pmon_decay_table)
    ldr     x25, [x19, #PMON_BAN_THRESH]
    add     x26, x20, #PT_ENTRIES
    mov     x23, #0                         /* i */
    mov     x24, #0                         /* newly_banned */
.Lpms_loop:
    cmp     x23, #MAKO_PEER_CAP
    b.hs    .Lpms_done
    mov     x4, #PEER_ENTRY_SIZE
    mul     x5, x23, x4
    add     x5, x26, x5
    ldr     x6, [x5, #PEER_ACTIVE]
    cbz     x6, .Lpms_next
    ldr     x7, [x5, #PEER_SCORE]
    cmp     x7, x25
    b.ge    .Lpms_next
    mov     x0, x19
    mov     x1, x21
    mov     x2, x5                          /* PEER_ID == 0 */
    mov     x3, x22
    bl      SYM(mako_pmon_ban_peer)
    cmp     x0, #MAKO_PMON_BAN_NEW
    cset    x8, eq
    add     x24, x24, x8
.Lpms_next:
    add     x23, x23, #1
    b       .Lpms_loop
.Lpms_done:
    mov     x0, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_pmon_sweep

/* i64 mako_pmon_gossip_thresholds(u64 level, i64 out5[5]) -> MAKO_OK or MAKO_ERR_INVALID.
 * Canonical OP Stack PeerScoreThresholds (x1000 fixed-point: gossip, publish, graylist,
 * accept_px, opportunistic_graft) matching PeerScoreLevel::DEFAULT_PEER_SCORE_THRESHOLDS. */
FN_BEGIN mako_pmon_gossip_thresholds
    cbz     x0, .Lpgt_off
    cmp     x0, #MAKO_PSCORE_LIGHT
    b.ne    .Lpgt_inv
    movz    x2, #10000
    neg     x2, x2                          /* -10.0 */
    movz    x3, #40000
    neg     x3, x3                          /* -40.0 */
    movz    x4, #20000                      /* +20.0 */
    movz    x5, #50                         /* +0.05 */
    stp     x2, x3, [x1, #0]
    stp     x3, x4, [x1, #16]
    str     x5, [x1, #32]
    mov     x0, #MAKO_OK
    ret
.Lpgt_off:
    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    str     xzr, [x1, #32]
    mov     x0, #MAKO_OK
    ret
.Lpgt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pmon_gossip_thresholds
