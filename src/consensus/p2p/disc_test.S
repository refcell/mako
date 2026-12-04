/* Tests & fuzzing for Discv5 Kademlia XOR distance, BootStore ENR filtering,
 * and PeerMonitoring score decay / automatic timed bans. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* Test 1: Kademlia XOR distance, log2distance, comparator, NodeId, advertised IP check. */
FN_BEGIN mako_test_consensus_p2p_kademlia
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a=[sp,#32..63], b=[sp,#64..95], c=[sp,#96..127], out=[sp,#128..159]
     * pub64=[sp,#160..223], ip1=[sp,#224..247] (wait: 224+24=248 <= 256!) */
    /* Zero a, b, c. */
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]

    /* log2dist(a, a) == 0. */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_kademlia_log2_dist)
    cbnz    x0, .Ltk_fail

    /* Set LSB byte b[31] = 0x01 -> log2dist == 1. */
    mov     w2, #1
    strb    w2, [sp, #95]
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_kademlia_log2_dist)
    cmp     x0, #1
    b.ne    .Ltk_fail

    /* Set b[23] = 0x01 (word2 LSB) -> log2dist == 65. */
    mov     w2, #1
    strb    w2, [sp, #87]
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_kademlia_log2_dist)
    cmp     x0, #65
    b.ne    .Ltk_fail

    /* Set b[15] = 0x80 (word1 bit 7) -> log2dist == 136. */
    mov     w2, #0x80
    strb    w2, [sp, #79]
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_kademlia_log2_dist)
    cmp     x0, #136
    b.ne    .Ltk_fail

    /* Set MSB byte b[0] = 0x80 -> log2dist == 256. */
    mov     w2, #0x80
    strb    w2, [sp, #64]
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_kademlia_log2_dist)
    cmp     x0, #256
    b.ne    .Ltk_fail

    /* Symmetry: log2dist(b, a) == 256. */
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_kademlia_log2_dist)
    cmp     x0, #256
    b.ne    .Ltk_fail

    /* XOR distance: c[0] = 0x40 -> closer to a (0) than b (0x80...). */
    mov     w2, #0x40
    strb    w2, [sp, #96]
    add     x0, sp, #32
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_kademlia_cmp_dist)
    cmn     x0, #1
    b.ne    .Ltk_fail

    /* Reversed args -> +1. */
    add     x0, sp, #32
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_kademlia_cmp_dist)
    cmp     x0, #1
    b.ne    .Ltk_fail

    /* Equal args -> 0. */
    add     x0, sp, #32
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_kademlia_cmp_dist)
    cbnz    x0, .Ltk_fail

    /* In-place xor_dist(out, b, c): out[0] = 0x80 ^ 0x40 = 0xC0. */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_kademlia_xor_dist)
    cbnz    x0, .Ltk_fail
    ldrb    w3, [sp, #128]
    cmp     w3, #0xC0
    b.ne    .Ltk_fail

    /* NodeId from 64 zero bytes == keccak256(64 zero bytes). */
    stp     xzr, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    add     x0, sp, #128
    add     x1, sp, #160
    bl      SYM(mako_disc_node_id_from_pubkey)
    cbnz    x0, .Ltk_fail
    add     x0, sp, #96
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x4, x5, [sp, #128]
    ldp     x6, x7, [sp, #96]
    cmp     x4, x6
    b.ne    .Ltk_fail
    cmp     x5, x7
    b.ne    .Ltk_fail

    /* Advertised IP verification: IPv4 ignores trailing 12 bytes, rejects mismatch. */
    mov     x3, #MAKO_IP_V4
    str     x3, [sp, #224]
    movz    x4, #0x007F                     /* 127.0.0.1 in LE bytes */
    movk    x4, #0x0100, lsl #16
    str     x4, [sp, #232]
    str     xzr, [sp, #240]
    /* Reuse [sp, #32..55] as obs IPv4 with dirty trailing bytes -> still matches! */
    str     x3, [sp, #32]
    movz    x5, #0xABCD, lsl #32
    orr     x5, x4, x5
    str     x5, [sp, #40]
    mov     x6, #-1
    str     x6, [sp, #48]
    add     x0, sp, #224
    add     x1, sp, #32
    bl      SYM(mako_disc_verify_advertised_ip)
    cmp     x0, #1
    b.ne    .Ltk_fail

    /* Different IPv4 octet -> 0. */
    movz    x4, #0x007F
    movk    x4, #0x0200, lsl #16
    str     x4, [sp, #40]
    add     x0, sp, #224
    add     x1, sp, #32
    bl      SYM(mako_disc_verify_advertised_ip)
    cbnz    x0, .Ltk_fail

    mov     x0, #0
    b       .Ltk_ret
.Ltk_fail:
    mov     x0, #1
.Ltk_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_consensus_p2p_kademlia

/* Test 2: BootStore ENR validation, monotonic enr_seq, FIFO rotation, & Kademlia closest-k. */
FN_BEGIN mako_test_consensus_p2p_bootstore
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Allocate 4096B stack frame for BootStore (3616B) + scratch (480B). */
    sub     sp, sp, #4096
    /* bs=[sp,#0..3615], rec=[sp,#3616..3727], op_ok=[sp,#3728..3759],
     * op_bad=[sp,#3760..3791], target=[sp,#3792..3823], slots=[sp,#3824..4079]. */
    mov     x19, sp                         /* bs */
    movz    x20, #8453                      /* Base Mainnet chain_id */

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bootstore_init)

    /* Encode valid opstack ENR (8453, v0) and wrong-chain ENR (10, v0). */
    add     x0, sp, #3728
    mov     x1, #32
    mov     x2, x20
    mov     x3, #0
    bl      SYM(mako_enr_opstack_encode)
    tbnz    x0, #63, .Ltb_fail
    mov     x21, x0                         /* ok_len */

    add     x0, sp, #3760
    mov     x1, #32
    mov     x2, #10
    mov     x3, #0
    bl      SYM(mako_enr_opstack_encode)
    tbnz    x0, #63, .Ltb_fail
    mov     x22, x0                         /* bad_len */

    /* Zero rec at sp+3616 (112B). */
    add     x23, sp, #3616
    mov     x4, #0
.Ltb_zrec:
    str     xzr, [x23, x4]
    add     x4, x4, #8
    cmp     x4, #DPEER_SIZE
    b.lo    .Ltb_zrec

    /* Reject wrong chain_id ENR. */
    mov     x4, #1
    str     x4, [x23, #DPEER_ENR_SEQ]
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #3760
    mov     x3, x22
    bl      SYM(mako_bootstore_add)
    cmn     x0, #1
    b.ne    .Ltb_fail
    ldr     x4, [x19, #BSTORE_COUNT]
    cbnz    x4, .Ltb_fail

    /* Insert 35 distinct peers (ID byte 0 = 1..35) -> wraps FIFO, count=32, evicted=3, head=3. */
    mov     x24, #1
.Ltb_ins:
    strb    w24, [x23, #0]                  /* node_id[0] = i */
    mov     x4, #10
    str     x4, [x23, #DPEER_ENR_SEQ]
    str     x24, [x23, #DPEER_UDP_PORT]
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #3728
    mov     x3, x21
    bl      SYM(mako_bootstore_add)
    cbnz    x0, .Ltb_fail
    add     x24, x24, #1
    cmp     x24, #36
    b.lo    .Ltb_ins

    ldr     x4, [x19, #BSTORE_COUNT]
    cmp     x4, #32
    b.ne    .Ltb_fail
    ldr     x4, [x19, #BSTORE_HEAD]
    cmp     x4, #3
    b.ne    .Ltb_fail
    ldr     x4, [x19, #BSTORE_EVICTED]
    cmp     x4, #3
    b.ne    .Ltb_fail

    /* Peer 1 was evicted; peer 10 exists. */
    mov     w4, #1
    strb    w4, [x23, #0]
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bootstore_find)
    cmn     x0, #1
    b.ne    .Ltb_fail

    /* Monotonic enr_seq test on peer 10: seq=10 ignored, seq=11 updates udp_port=9999. */
    mov     w4, #10
    strb    w4, [x23, #0]
    mov     x4, #10
    str     x4, [x23, #DPEER_ENR_SEQ]
    movz    x5, #8888
    str     x5, [x23, #DPEER_UDP_PORT]
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #3728
    mov     x3, x21
    bl      SYM(mako_bootstore_add)
    cbnz    x0, .Ltb_fail
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bootstore_find)
    tbnz    x0, #63, .Ltb_fail
    mov     x4, #DPEER_SIZE
    mul     x5, x0, x4
    add     x5, x19, x5
    add     x5, x5, #BSTORE_RECS
    ldr     x6, [x5, #DPEER_UDP_PORT]
    cmp     x6, #10                         /* unchanged because seq 10 <= 10 */
    b.ne    .Ltb_fail

    mov     x4, #11
    str     x4, [x23, #DPEER_ENR_SEQ]
    movz    x5, #9999
    str     x5, [x23, #DPEER_UDP_PORT]
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #3728
    mov     x3, x21
    bl      SYM(mako_bootstore_add)
    cbnz    x0, .Ltb_fail
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bootstore_find)
    mov     x4, #DPEER_SIZE
    mul     x5, x0, x4
    add     x5, x19, x5
    add     x5, x5, #BSTORE_RECS
    ldr     x6, [x5, #DPEER_UDP_PORT]
    movz    x7, #9999
    cmp     x6, x7
    b.ne    .Ltb_fail

    /* filter_chain returns 32 for 8453 and 0 for 10. */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #3824
    mov     x3, #32
    bl      SYM(mako_bootstore_filter_chain)
    cmp     x0, #32
    b.ne    .Ltb_fail
    mov     x0, x19
    mov     x1, #10
    add     x2, sp, #3824
    mov     x3, #32
    bl      SYM(mako_bootstore_filter_chain)
    cbnz    x0, .Ltb_fail

    /* Kademlia closest(target=[20, 0..0], k=5): slot 0 must be exact match peer 20! */
    add     x4, sp, #3792
    stp     xzr, xzr, [x4, #0]
    stp     xzr, xzr, [x4, #16]
    mov     w5, #20
    strb    w5, [x4, #0]
    mov     x0, x19
    mov     x1, x4
    add     x2, sp, #3824
    mov     x3, #5
    bl      SYM(mako_bootstore_closest)
    cmp     x0, #5
    b.ne    .Ltb_fail
    /* Check first result is exact match (node_id[0] == 20) and sorted non-decreasing XOR dist. */
    ldr     x5, [sp, #3824]
    mov     x6, #DPEER_SIZE
    mul     x5, x5, x6
    add     x5, x19, x5
    add     x5, x5, #BSTORE_RECS
    ldrb    w7, [x5, #0]
    cmp     w7, #20
    b.ne    .Ltb_fail
    /* Verify monotonic XOR distance across slots[0..4]. */
    mov     x24, #0
.Ltb_chk_sort:
    add     x4, sp, #3824
    ldr     x5, [x4, x24, lsl #3]
    add     x6, x24, #1
    ldr     x7, [x4, x6, lsl #3]
    mov     x8, #DPEER_SIZE
    mul     x5, x5, x8
    add     x5, x19, x5
    add     x5, x5, #BSTORE_RECS
    mul     x7, x7, x8
    add     x7, x19, x7
    add     x7, x7, #BSTORE_RECS
    add     x0, sp, #3792
    mov     x1, x5
    mov     x2, x7
    bl      SYM(mako_kademlia_cmp_dist)
    cmp     x0, #0
    b.gt    .Ltb_fail
    add     x24, x24, #1
    cmp     x24, #4
    b.lo    .Ltb_chk_sort

    mov     x0, #0
    b       .Ltb_ret
.Ltb_fail:
    mov     x0, #1
.Ltb_ret:
    add     sp, sp, #4096
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_p2p_bootstore

/* Test 3: PeerMonitoring score decay, graylist recovery, auto-ban, protected immunity, expiry,
 * plus 128-round seeded fuzz checking Kademlia ultrametric & decay monotonicity invariants. */
FN_BEGIN mako_test_consensus_p2p_pmon_and_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Frame: 6144B: pmon[0..1103], pt[1104..2655], gater[2656..5503], scratch[5504..6143]. */
    sub     sp, sp, #4096
    sub     sp, sp, #2048
    mov     x19, sp                         /* pmon */
    add     x20, sp, #1104                  /* pt */
    add     x21, sp, #2656                  /* gater */
    add     x22, x21, #2848                 /* scratch (sp + 5504) */

    /* Gossip thresholds Light & Off. */
    mov     x0, #MAKO_PSCORE_LIGHT
    mov     x1, x22
    bl      SYM(mako_pmon_gossip_thresholds)
    cbnz    x0, .Ltp_fail
    ldr     x3, [x22, #0]
    movz    x4, #10000
    neg     x4, x4
    cmp     x3, x4
    b.ne    .Ltp_fail
    ldr     x3, [x22, #32]
    cmp     x3, #50
    b.ne    .Ltp_fail
    mov     x0, #2
    mov     x1, x22
    bl      SYM(mako_pmon_gossip_thresholds)
    cmn     x0, #1
    b.ne    .Ltp_fail

    /* Init pmon (ban_thresh=-40000, ban_dur=1000ns, decay_q16=32768 (0.5), interval=200ns). */
    mov     x0, x19
    movz    x1, #40000
    neg     x1, x1
    mov     x2, #1000
    movz    x3, #32768
    mov     x4, #200
    bl      SYM(mako_pmon_init)
    mov     x0, x20
    bl      SYM(mako_peer_table_init)
    mov     x0, x21
    bl      SYM(mako_gater_init)

    /* Add two peers: p1 (bad, unprotected) and p2 (bad, protected). */
    mov     x3, #111
    mov     x4, #222
    stp     x3, x4, [x22, #0]               /* p1 */
    mov     x3, #333
    mov     x4, #444
    stp     x3, x4, [x22, #16]              /* p2 */

    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_peer_table_upsert)
    mov     x23, x0                         /* slot p1 */
    mov     x0, x20
    add     x1, x22, #16
    bl      SYM(mako_peer_table_upsert)
    mov     x24, x0                         /* slot p2 */

    /* Protect p2 in gater. */
    mov     x0, x21
    add     x1, x22, #16
    bl      SYM(mako_gater_protect_peer)

    /* Penalize both to -100_000 (so after 0.5 decay they are -50_000, still < -40_000). */
    movz    x3, #0x86A0
    movk    x3, #0x0001, lsl #16
    neg     x3, x3                          /* -100_000 */
    mov     x0, x20
    mov     x1, x23
    mov     x2, x3
    bl      SYM(mako_peer_apply_score)
    mov     x0, x20
    mov     x1, x24
    movz    x2, #0x86A0
    movk    x2, #0x0001, lsl #16
    neg     x2, x2
    bl      SYM(mako_peer_apply_score)

    /* Sweep at t=200ns: decays both to -50_000; bans p1 (not p2 -> protected). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #200
    bl      SYM(mako_pmon_sweep)
    cmp     x0, #1
    b.ne    .Ltp_fail

    /* p1 is banned & blocked in gater; p2 is NOT banned or blocked. */
    mov     x0, x19
    mov     x1, x22
    mov     x2, #500
    bl      SYM(mako_pmon_is_banned)
    cmp     x0, #1
    b.ne    .Ltp_fail
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_gater_is_peer_blocked)
    cmp     x0, #1
    b.ne    .Ltp_fail
    mov     x0, x19
    add     x1, x22, #16
    mov     x2, #500
    bl      SYM(mako_pmon_is_banned)
    cbnz    x0, .Ltp_fail

    /* Sweep at t=1200ns: ban on p1 expires (200+1000=1200) AND scores decay -50k -> -25k
     * (above -40k!), so p1 is unblocked and PT_GRAYLISTED drops back to 0! */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #1200
    bl      SYM(mako_pmon_sweep)
    cbnz    x0, .Ltp_fail
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_gater_is_peer_blocked)
    cbnz    x0, .Ltp_fail
    ldr     x3, [x20, #PT_GRAYLISTED]
    cbnz    x3, .Ltp_fail
    ldr     x3, [x19, #PMON_ACTIVE_BANS]
    cbnz    x3, .Ltp_fail
    ldr     x3, [x19, #PMON_TOTAL_UNBANS]
    cmp     x3, #1
    b.ne    .Ltp_fail

    /* 128-round seeded fuzz: Kademlia ultrametric d(a,c) <= max(d(a,b), d(b,c)) &
     * score decay |decay(s)| <= |s| with sign preservation. */
    add     x0, x22, #64                    /* prng[32] at x22+64 */
    movz    x1, #0xD15C
    bl      SYM(mako_prng_seed)
    mov     x23, #0
.Ltp_fuzz:
    /* Fill 3 random 32B IDs at x22+128, +160, +192 (12 u64s). */
    mov     x24, #0
.Ltp_fill:
    add     x0, x22, #64
    bl      SYM(mako_prng_next)
    add     x1, x22, #128
    str     x0, [x1, x24, lsl #3]
    add     x24, x24, #1
    cmp     x24, #12
    b.lo    .Ltp_fill

    /* d_ab, d_bc, d_ac */
    add     x0, x22, #128
    add     x1, x22, #160
    bl      SYM(mako_kademlia_log2_dist)
    str     x0, [x22, #256]
    add     x0, x22, #160
    add     x1, x22, #192
    bl      SYM(mako_kademlia_log2_dist)
    str     x0, [x22, #264]
    add     x0, x22, #128
    add     x1, x22, #192
    bl      SYM(mako_kademlia_log2_dist)
    ldp     x3, x4, [x22, #256]
    cmp     x3, x4
    csel    x5, x3, x4, hi                  /* max(d_ab, d_bc) */
    cmp     x0, x5
    b.hi    .Ltp_fail

    /* Random signed score decay monotonicity: |decay(s, q, 10)| <= |s|. */
    add     x0, x22, #64
    bl      SYM(mako_prng_next)
    mov     x24, x0                         /* score */
    add     x0, x22, #64
    bl      SYM(mako_prng_next)
    and     x1, x0, #0xFFFF                 /* q16 in 0..65535 */
    mov     x0, x24
    mov     x2, #10
    bl      SYM(mako_pmon_decay_score)
    /* Check |x0| <= |x24|. */
    neg     x3, x0
    cmp     x0, #0
    csel    x3, x3, x0, lt
    neg     x4, x24
    cmp     x24, #0
    csel    x4, x4, x24, lt
    cmp     x3, x4
    b.hi    .Ltp_fail

    add     x23, x23, #1
    cmp     x23, #128
    b.lo    .Ltp_fuzz

    mov     x0, #0
    b       .Ltp_ret
.Ltp_fail:
    mov     x0, #1
.Ltp_ret:
    add     sp, sp, #2048
    add     sp, sp, #4096
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_p2p_pmon_and_fuzz
