/* End-to-end DST fault-proof dispute scenario uniting DST, Proposer, Client, FDG, and Bonds. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../proof/client/client_defs.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "sim_defs.inc"

/* i64 mako_sim_dispute_settle_game(game, ledger, expected_winner, loser_entry, winner_id) -> 0/ERR.
 * Resolves FDG, checks expected winner, slashes loser bond, settles all 3 bonds, audits ledger. */
FN_BEGIN mako_sim_dispute_settle_game
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=out_rec, [sp,#56]=out_amt */
    mov     x19, x1             /* ledger */
    mov     x20, x2             /* expected_winner */
    mov     x21, x3             /* loser_entry */
    mov     x22, x4             /* winner_id */
    bl      SYM(mako_fdg_resolve)
    cmp     x0, x20
    b.ne    .Lsdsg_bad
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_fdg_bond_slash)
    cbnz    x0, .Lsdsg_bad
    mov     x21, #0
.Lsdsg_settle:
    cmp     x21, #3
    b.hs    .Lsdsg_audit
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lsdsg_bad
    add     x21, x21, #1
    b       .Lsdsg_settle
.Lsdsg_audit:
    mov     x0, x19
    bl      SYM(mako_fdg_bond_audit)
    b       .Lsdsg_ret
.Lsdsg_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lsdsg_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_dispute_settle_game

/* i64 mako_sim_dispute_round(u64 seed, u64 is_dishonest, u64 *out_winner) -> 0 / ERR.
 * Runs seeded L2 DST -> computes OutputV0 -> plays depth-2 FDG + bond settlement.
 * Guarantees honest challenger defeats dishonest root & honest defender beats griefing attack. */
FN_BEGIN mako_sim_dispute_round
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     *  [48..55]   sim_digest
     *  [64..95]   true_root[32]
     *  [96..127]  claimed_root[32]
     *  [128..191] MakoDisputeGame (64B)
     *  [192..383] claims[3] (192B)
     *  [384..423] MakoBondLedger (40B)
     *  [432..527] bond_entries[3] (96B)
     *  [528..559] state_seed[32] */
    mov     x19, x0             /* seed */
    mov     x20, x1             /* is_dishonest */
    mov     x21, x2             /* out_winner */
    /* 1. Run 8-slot 4-node Base L2 DST to produce deterministic L2 state digest. */
    mov     x1, #8
    add     x2, sp, #48
    bl      SYM(mako_sim_run_seed)
    cbnz    x0, .Lsdr_ret
    /* 2. Derive real Keccak-256 OutputV0 root from DST digest. */
    ldr     x0, [sp, #48]
    add     x2, sp, #528
    stp     x0, x19, [x2, #0]
    stp     x19, x0, [x2, #16]
    add     x0, sp, #64
    add     x1, sp, #528
    add     x2, sp, #528
    add     x3, sp, #528
    bl      SYM(mako_proof_output_root_v0)
    /* Copy true_root -> claimed_root; corrupt 1 byte if Byzantine (is_dishonest != 0). */
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #80]
    eor     x4, x0, #1
    cmp     x20, #0
    csel    x0, x4, x0, ne
    stp     x0, x1, [sp, #96]
    stp     x2, x3, [sp, #112]
    /* 3. Initialize depth-2 FDG & 3-entry BondLedger and play bisect claims. */
    add     x0, sp, #128
    add     x1, sp, #192
    add     x2, sp, #384
    add     x3, sp, #432
    add     x4, sp, #64
    add     x5, sp, #96
    bl      SYM(mako_sim_dispute_play_claims)
    cbnz    x0, .Lsdr_bad
    /* 4. Client proof check: if claimed != true, challenger disproves leaf claim 2! */
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_preimage_key_eq)
    cbnz    x0, .Lsdr_honest
    add     x0, sp, #128
    mov     x1, #2
    bl      SYM(mako_fdg_step_disprove)
    cbnz    x0, .Lsdr_bad
    mov     x22, #FDG_CHALLENGER_WINS
    mov     x3, #0              /* slash Byzantine proposer entry 0 */
    mov     x4, #2              /* winner = challenger (2) */
    b       .Lsdr_settle
.Lsdr_honest:
    mov     x22, #FDG_DEFENDER_WINS
    mov     x3, #1              /* slash griefing challenger entry 1 */
    mov     x4, #1              /* winner = defender (1) */
.Lsdr_settle:
    add     x0, sp, #128
    add     x1, sp, #384
    mov     x2, x22
    bl      SYM(mako_sim_dispute_settle_game)
    cbnz    x0, .Lsdr_ret
    str     x22, [x21]
    mov     x0, #MAKO_OK
    b       .Lsdr_ret
.Lsdr_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lsdr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_sim_dispute_round

/* i64 mako_sim_dispute_play_claims(game, claims3, ledger, bentries3, true_root, claimed_root). */
FN_BEGIN mako_sim_dispute_play_claims
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0             /* game */
    mov     x20, x2             /* ledger */
    mov     x23, x3             /* bentries3 */
    mov     x21, x4             /* true_root */
    mov     x22, x5             /* claimed_root */
    mov     x2, #3
    mov     x3, #2
    mov     x4, #3600
    mov     x5, #1000
    mov     x6, x22
    bl      SYM(mako_fdg_game_init)
    cbnz    x0, .Lsdpc_bad
    mov     x0, x20
    mov     x1, x23
    mov     x2, #3
    bl      SYM(mako_fdg_bond_init)
    mov     x0, x20
    mov     x1, #1
    mov     x2, #1000
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #0
    b.lt    .Lsdpc_bad
    mov     x0, x19
    mov     x1, #0
    mov     x2, #1
    mov     x3, x21
    mov     x4, #1100
    bl      SYM(mako_fdg_add_claim)
    cmp     x0, #1
    b.ne    .Lsdpc_bad
    mov     x0, x20
    mov     x1, #2
    mov     x2, #2000
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #0
    b.lt    .Lsdpc_bad
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, x22
    mov     x4, #1200
    bl      SYM(mako_fdg_add_claim)
    cmp     x0, #2
    b.ne    .Lsdpc_bad
    mov     x0, x20
    mov     x1, #1
    mov     x2, #4000
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #0
    b.lt    .Lsdpc_bad
    mov     x0, #MAKO_OK
    b       .Lsdpc_ret
.Lsdpc_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lsdpc_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_dispute_play_claims

/* i64 mako_sim_dispute_swarm(u64 first_seed, u64 count) -> 0 / ERR.
 * Verifies BOTH honest-defender and Byzantine-proposer games across count consecutive seeds. */
FN_BEGIN mako_sim_dispute_swarm
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32] = out_winner */
    mov     x19, x0             /* cur_seed */
    mov     x2, #10000
    cmp     x1, x2
    csel    x20, x1, x2, ls     /* rem */
.Lsds_loop:
    cbz     x20, .Lsds_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #0              /* honest proposer -> DEFENDER_WINS */
    add     x2, sp, #32
    bl      SYM(mako_sim_dispute_round)
    cbnz    x0, .Lsds_ret
    mov     x0, x19
    mov     x1, #1              /* Byzantine proposer -> CHALLENGER_WINS */
    add     x2, sp, #32
    bl      SYM(mako_sim_dispute_round)
    cbnz    x0, .Lsds_ret
    add     x19, x19, #1
    b       .Lsds_loop
.Lsds_ok:
    mov     x0, #MAKO_OK
.Lsds_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_dispute_swarm
