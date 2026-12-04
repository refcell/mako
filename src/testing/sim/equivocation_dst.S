/* Multi-sequencer equivocation, double-proposal slashing, and TEE/ZK disagreement DST.
 *
 * Exercises mako_tee_verify_dual_proof (TEE+ZK dual-proof arbiter) alongside
 * mako_fdg_bond_* (deposit, slash, settle, audit) across deterministic seeded rounds.
 * Safety invariants: bad_finalized == 0 and 100% ETH bond conservation on every round.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "sim_defs.inc"

.text
.p2align 2

/* void mako_sim_eq_init(MakoEquivState *st, u64 seed). */
FN_BEGIN mako_sim_eq_init
    stp     x1, xzr, [x0, #EQST_SEED]
    stp     xzr, xzr, [x0, #EQST_EQUIV]
    stp     xzr, xzr, [x0, #EQST_DISAGREE]
    stp     xzr, xzr, [x0, #EQST_BAD_FINAL]
    ret
FN_END mako_sim_eq_init

/* u64 mako_sim_eq_detect_conflict(const MakoEquivProposal *a,
 *                                 const MakoEquivProposal *b) -> EQ_NONE/EQUIVOCATION/COMPETING. */
FN_BEGIN mako_sim_eq_detect_conflict
    ldr     x2, [x0, #EQPR_L2_BLOCK]
    ldr     x3, [x1, #EQPR_L2_BLOCK]
    cmp     x2, x3
    b.ne    .Lsec_none
    /* Same L2 block: compare 32B output_root constant-time. */
    ldp     x4, x5, [x0, #EQPR_ROOT]
    ldp     x6, x7, [x0, #EQPR_ROOT + 16]
    ldp     x8, x9, [x1, #EQPR_ROOT]
    ldp     x10, x11, [x1, #EQPR_ROOT + 16]
    eor     x4, x4, x8
    eor     x5, x5, x9
    eor     x6, x6, x10
    eor     x7, x7, x11
    orr     x4, x4, x5
    orr     x6, x6, x7
    orr     x4, x4, x6
    cbz     x4, .Lsec_none
    /* Roots differ at same block: same proposer => EQUIVOCATION(1), else COMPETING(2). */
    ldr     x12, [x0, #EQPR_PROPOSER]
    ldr     x13, [x1, #EQPR_PROPOSER]
    cmp     x12, x13
    mov     x14, #EQ_EQUIVOCATION
    mov     x15, #EQ_COMPETING
    csel    x0, x14, x15, eq
    ret
.Lsec_none:
    mov     x0, #EQ_NONE
    ret
FN_END mako_sim_eq_detect_conflict

/* void mako_sim_eq_fill_prop(MakoEquivProposal *prop, u8 *zk_root,
 *                            u64 base_l2, u64 idx, u64 rnd).
 * Leaf helper populating one seeded proposal + zk_root (0..2 honest, 3..4 equivocation,
 * 5 competing proposer, 6 TEE/ZK disagreement, 7 both proofs invalid). */
FN_BEGIN mako_sim_eq_fill_prop
    /* Zero upper 24 bytes of prop->output_root and zk_root[8..31]. */
    stp     xzr, xzr, [x0, #8]
    str     xzr, [x0, #24]
    stp     xzr, xzr, [x1, #8]
    str     xzr, [x1, #24]
    mov     x14, x4                     /* prop root[0..7] */
    mov     x15, x4                     /* zk root[0..7] */
    add     x8, x3, #1
    add     x8, x2, x8, lsl #4          /* default l2_block = base_l2 + (idx+1)*16 */
    and     x10, x3, #1
    add     x10, x10, #1                /* default proposer = 1 or 2 */
    mov     x11, #1                     /* tee_valid */
    mov     x12, #1                     /* zk_valid */
    cbz     x3, .Lsef_store             /* slot 0 is honest anchor at base_l2 + 16 */
    and     x13, x4, #7
    cmp     x13, #3
    b.lo    .Lsef_store
    cmp     x13, #5
    b.lo    .Lsef_equiv
    cmp     x13, #6
    b.lo    .Lsef_comp
    b.eq    .Lsef_disagree
    mov     x11, #0
    mov     x12, #0
    b       .Lsef_store
.Lsef_equiv:
    add     x8, x2, #16
    mov     x10, #1
    eor     x14, x4, #0x0f
    b       .Lsef_store
.Lsef_comp:
    add     x8, x2, #16
    mov     x10, #2
    eor     x14, x4, #0x3f
    mov     x12, #0
    b       .Lsef_store
.Lsef_disagree:
    eor     x15, x4, #0xff
.Lsef_store:
    str     x14, [x0, #EQPR_ROOT]
    str     x15, [x1, #0]
    stp     x8, x10, [x0, #EQPR_L2_BLOCK]
    stp     x11, x12, [x0, #EQPR_TEE_VALID]
    ret
FN_END mako_sim_eq_fill_prop

/* void mako_sim_eq_build_round(u64 *prng, u64 base_l2, MakoEquivProposal *props,
 *                              u8 *zk_roots, u64 count). Generates <= 8 seeded proposals. */
FN_BEGIN mako_sim_eq_build_round
    cmp     x4, #8
    b.hi    .Lseb_ret0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* prng */
    mov     x20, x1                     /* base_l2 */
    mov     x21, x2                     /* props */
    mov     x22, x3                     /* zk_roots */
    mov     x23, x4                     /* count */
    mov     x24, #0                     /* i */
.Lseb_loop:
    cmp     x24, x23
    b.hs    .Lseb_done
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x4, x0
    add     x0, x21, x24, lsl #6        /* &props[i] */
    add     x1, x22, x24, lsl #5        /* &zk_roots[i*32] */
    mov     x2, x20                     /* base_l2 */
    mov     x3, x24                     /* idx */
    bl      SYM(mako_sim_eq_fill_prop)
    add     x24, x24, #1
    b       .Lseb_loop
.Lseb_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lseb_ret0:
    ret
FN_END mako_sim_eq_build_round

/* i64 mako_sim_eq_adjudicate_one(MakoEquivState *st, const MakoEquivProposal *anchor,
 *     const MakoEquivProposal *prop, const u8 *zk_root, MakoBondLedger *l, u64 idx) -> 0/ERR. */
FN_BEGIN mako_sim_eq_adjudicate_one
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96]=recip, [sp,#104]=amt */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* anchor */
    mov     x21, x2                     /* prop */
    mov     x22, x3                     /* zk_root */
    mov     x23, x4                     /* ledger */
    mov     x24, x5                     /* idx */
    /* 1. Post proposer bond (1000 wei). */
    mov     x0, x23
    ldr     x1, [x21, #EQPR_PROPOSER]
    mov     x2, #1000
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #0
    b.lt    .Lseo_ret
    mov     x25, x0                     /* bond_idx */
    /* 2. Run AggregateVerifier TEE+ZK dual-proof arbiter. */
    mov     x0, x21
    mov     x1, x22
    ldp     x2, x3, [x21, #EQPR_TEE_VALID]
    bl      SYM(mako_tee_verify_dual_proof)
    mov     x26, x0                     /* verdict */
    /* 3. Detect equivocation / competing proposal vs anchor when idx > 0. */
    mov     x27, #EQ_NONE
    cbz     x24, .Lseo_triage
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_sim_eq_detect_conflict)
    mov     x27, x0                     /* conf */
.Lseo_triage:
    cbz     x27, .Lseo_chk_v
    ldr     x8, [x19, #EQST_EQUIV]
    add     x8, x8, #1
    str     x8, [x19, #EQST_EQUIV]
.Lseo_chk_v:
    cmp     x26, #AV_DUAL_DISAGREE
    b.ne    .Lseo_not_dis
    ldr     x8, [x19, #EQST_DISAGREE]
    add     x8, x8, #1
    str     x8, [x19, #EQST_DISAGREE]
    b       .Lseo_slash
.Lseo_not_dis:
    cmp     x26, #0
    b.lt    .Lseo_slash
    cbnz    x27, .Lseo_slash
    cmp     x26, #AV_DUAL_VERIFIED
    b.ne    .Lseo_settle
    ldr     x8, [x19, #EQST_VERIFIED]
    add     x8, x8, #1
    str     x8, [x19, #EQST_VERIFIED]
    b       .Lseo_settle
.Lseo_slash:
    mov     x0, x23
    mov     x1, x25
    mov     x2, #99                     /* challenger treasury id */
    bl      SYM(mako_fdg_bond_slash)
    cbnz    x0, .Lseo_ret
    ldr     x8, [x19, #EQST_SLASHED]
    add     x8, x8, #1
    str     x8, [x19, #EQST_SLASHED]
.Lseo_settle:
    mov     x0, x23
    mov     x1, x25
    add     x2, sp, #96
    add     x3, sp, #104
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lseo_ret
    /* Mix counters & verdict into rolling deterministic digest. */
    ldr     x8, [x19, #EQST_SEEN]
    add     x8, x8, #1
    str     x8, [x19, #EQST_SEEN]
    ldr     x9, [x19, #EQST_DIGEST]
    ldr     x10, [x21, #EQPR_L2_BLOCK]
    ror     x9, x9, #7
    eor     x9, x9, x26
    eor     x9, x9, x27, lsl #8
    eor     x9, x9, x10, lsl #12
    str     x9, [x19, #EQST_DIGEST]
    mov     x0, #MAKO_OK
.Lseo_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_sim_eq_adjudicate_one

/* i64 mako_sim_eq_adjudicate_round(MakoEquivState *st, const MakoEquivProposal *props,
 *     const u8 *zk_roots, u64 count, MakoBondLedger *ledger) -> MAKO_OK / ERR. */
FN_BEGIN mako_sim_eq_adjudicate_round
    cmp     x3, #8
    b.hi    .Lser_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* props */
    mov     x21, x2                     /* zk_roots */
    mov     x22, x3                     /* count */
    mov     x23, x4                     /* ledger */
    mov     x24, #0                     /* i */
.Lser_loop:
    cmp     x24, x22
    b.hs    .Lser_audit
    mov     x0, x19
    mov     x1, x20
    add     x2, x20, x24, lsl #6
    add     x3, x21, x24, lsl #5
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_sim_eq_adjudicate_one)
    cbnz    x0, .Lser_ret
    add     x24, x24, #1
    b       .Lser_loop
.Lser_audit:
    mov     x0, x23
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Lser_ret
    ldr     x8, [x19, #EQST_BAD_FINAL]
    cbnz    x8, .Lser_bad
    mov     x0, #MAKO_OK
    b       .Lser_ret
.Lser_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lser_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lser_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_eq_adjudicate_round

/* i64 mako_sim_eq_run_seed(u64 seed, u64 rounds, u64 *out_digest) -> MAKO_OK / ERR.
 * Runs `rounds` (1..32) seeded multi-sequencer equivocation & TEE/ZK arbiter rounds. */
FN_BEGIN mako_sim_eq_run_seed
    cbz     x1, .Lseq_inv
    cmp     x1, #32
    b.hi    .Lseq_inv
    sub     sp, sp, #1280
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     * [48..79]    prng (32B)
     * [80..143]   st (64B)
     * [144..655]  props[8] (512B)
     * [656..911]  zk_roots[8] (256B)
     * [912..959]  ledger (48B)
     * [960..1215] entries[8] (256B) */
    mov     x19, x1                     /* rounds */
    mov     x20, x2                     /* out_digest */
    mov     x21, #0                     /* r */
    mov     x22, x0                     /* seed */
    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_prng_seed)
    add     x0, sp, #80
    mov     x1, x22
    bl      SYM(mako_sim_eq_init)
.Lseq_loop:
    cmp     x21, x19
    b.hs    .Lseq_ok
    add     x0, sp, #912
    add     x1, sp, #960
    mov     x2, #8
    bl      SYM(mako_fdg_bond_init)
    add     x0, sp, #48
    lsl     x1, x21, #8                 /* base_l2 = r * 256 */
    add     x2, sp, #144
    add     x3, sp, #656
    mov     x4, #8
    bl      SYM(mako_sim_eq_build_round)
    add     x0, sp, #80
    add     x1, sp, #144
    add     x2, sp, #656
    mov     x3, #8
    add     x4, sp, #912
    bl      SYM(mako_sim_eq_adjudicate_round)
    cbnz    x0, .Lseq_ret
    add     x21, x21, #1
    b       .Lseq_loop
.Lseq_ok:
    ldr     x8, [sp, #80 + EQST_DIGEST]
    str     x8, [x20]
    mov     x0, #MAKO_OK
.Lseq_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1280
    ret
.Lseq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_eq_run_seed

/* i64 mako_sim_equivocation_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR. */
FN_BEGIN mako_sim_equivocation_swarm
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=cur_dig */
    mov     x19, x0                     /* cur_seed */
    mov     x3, #1024
    cmp     x1, x3
    csel    x20, x1, x3, ls             /* remaining */
    mov     x21, x2                     /* out_xor_digest */
    mov     x22, #0                     /* xor_acc */
.Lses_loop:
    cbz     x20, .Lses_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #4
    add     x2, sp, #48
    bl      SYM(mako_sim_eq_run_seed)
    cbnz    x0, .Lses_ret
    ldr     x8, [sp, #48]
    eor     x22, x22, x8
    add     x19, x19, #1
    b       .Lses_loop
.Lses_ok:
    str     x22, [x21]
    mov     x0, #MAKO_OK
.Lses_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_equivocation_swarm
