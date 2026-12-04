/* Unit, safety-invariant, fault-injection, and determinism tests for l2_e2e_dst.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../proof/client/client_defs.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "sim_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_sim_l2_e2e_dst
    sub     sp, sp, #832
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [64..191]=st(128B), [192..223]=prng(32B), [224..351]=l1_cur(128B),
     * [352..399]=pcur(48B), [400..655]=tips[4](256B), [656..783]=game(128B),
     * [784..815]=root(32B), [816..823]=dig1, [824..831]=dig2 */

    /* 1. mako_sim_e2e_init sets initial L1 height/ts and zeroes bad_finalized. */
    add     x0, sp, #64
    mov     x1, #42
    bl      SYM(mako_sim_e2e_init)
    ldr     x0, [sp, #64 + E2E_SEED]
    cmp     x0, #42
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_L1_BLOCK]
    cmp     x0, #1000
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_BAD_FINAL]
    cbnz    x0, .Lfail

    /* 2. mako_sim_e2e_commit_epoch rejects Byzantine proposal that was NOT slashed! */
    add     x0, sp, #224
    mov     x1, #L1REF_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #1001
    movz    x5, #0xf10c
    movk    x5, #0x6553, lsl #16
    stp     x4, x5, [sp, #224 + L1REF_NUMBER]
    add     x0, sp, #64
    add     x1, sp, #224
    mov     x2, #4                          /* next_l2 */
    mov     x3, #0x1234
    mov     x4, #0                          /* reorg */
    mov     x5, #2                          /* prop_kind = Byzantine */
    mov     x6, #1                          /* settle_rc = 1 (ILLEGAL: unslashed!) */
    mov     x7, #0
    bl      SYM(mako_sim_e2e_commit_epoch)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_BAD_FINAL]
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_ANCHOR_L2]
    cbnz    x0, .Lfail                      /* anchor MUST NOT advance */

    /* 3. mako_sim_e2e_commit_epoch accepts caught Byzantine proposal without advancing anchor. */
    add     x0, sp, #64
    mov     x1, #7
    bl      SYM(mako_sim_e2e_init)
    add     x0, sp, #64
    add     x1, sp, #224
    mov     x2, #4
    mov     x3, #0xabcd
    mov     x4, #1                          /* reorg = 1 */
    mov     x5, #2                          /* Byzantine */
    mov     x6, #2                          /* slashed */
    mov     x7, #1                          /* zk_fb = 1 */
    bl      SYM(mako_sim_e2e_commit_epoch)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #64 + E2E_ANCHOR_L2]
    cbnz    x0, .Lfail
    ldr     x0, [sp, #64 + E2E_PROP_BAD]
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_ZK_FB]
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_REORGS]
    cmp     x0, #1
    b.ne    .Lfail

    /* 4. mako_sim_e2e_drive_dispute: TEE success path (rnd=0) and TEE->ZK fallback (rnd=1). */
    mov     x0, #100
    movz    x1, #0xf100
    movk    x1, #0x6553, lsl #16
    mov     x2, #0
    add     x3, sp, #816
    bl      SYM(mako_sim_e2e_drive_dispute)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #816]
    cbnz    x0, .Lfail
    mov     x0, #104
    movz    x1, #0xf100
    movk    x1, #0x6553, lsl #16
    mov     x2, #1
    add     x3, sp, #816
    bl      SYM(mako_sim_e2e_drive_dispute)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #816]
    cmp     x0, #1
    b.ne    .Lfail

    /* 5. Multi-epoch run exercises all fault classes (reorgs, Byzantine roots, ZK fallbacks)
     *    with bad_finalized == 0 and strictly monotonic anchor_l2 <= l2_safe_head. */
    add     x0, sp, #64
    mov     x1, #1337
    bl      SYM(mako_sim_e2e_init)
    add     x0, sp, #192
    mov     x1, #1337
    bl      SYM(mako_prng_seed)
    add     x0, sp, #224
    mov     x1, #L1REF_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #1000
    movz    x5, #0xf100
    movk    x5, #0x6553, lsl #16
    mov     x6, #1337
    str     x6, [sp, #224 + L1REF_HASH]
    stp     x4, x5, [sp, #224 + L1REF_NUMBER]
    mov     x6, #6
    str     x6, [sp, #224 + L1REF_MAX_BLOBS]
    add     x0, sp, #352
    add     x1, sp, #400
    mov     x2, #4
    bl      SYM(mako_pcur_init)
    cbnz    x0, .Lfail
    mov     x19, #32                        /* 32 epochs */
    mov     x20, #0                         /* prev_anchor */
.Lt_ep_loop:
    cbz     x19, .Lt_ep_done
    sub     x19, x19, #1
    add     x0, sp, #64
    add     x1, sp, #192
    add     x2, sp, #224
    add     x3, sp, #352
    bl      SYM(mako_sim_e2e_run_epoch)
    cbnz    x0, .Lfail
    ldr     x4, [sp, #64 + E2E_ANCHOR_L2]
    cmp     x4, x20
    b.lo    .Lfail                          /* anchor MUST be monotonically non-decreasing */
    mov     x20, x4
    ldr     x5, [sp, #64 + E2E_L2_SAFE]
    cmp     x4, x5
    b.hi    .Lfail                          /* anchor <= l2_safe */
    b       .Lt_ep_loop
.Lt_ep_done:
    ldr     x0, [sp, #64 + E2E_EPOCHS]
    cmp     x0, #32
    b.ne    .Lfail
    ldr     x0, [sp, #64 + E2E_BAD_FINAL]
    cbnz    x0, .Lfail
    ldr     x0, [sp, #64 + E2E_PROP_OK]
    cbz     x0, .Lfail
    ldr     x0, [sp, #64 + E2E_PROP_BAD]
    cbz     x0, .Lfail
    ldr     x0, [sp, #64 + E2E_ZK_FB]
    cbz     x0, .Lfail
    ldr     x0, [sp, #64 + E2E_REORGS]
    cbz     x0, .Lfail
    ldr     x0, [sp, #64 + E2E_SETTLED]
    cmp     x0, #32
    b.ne    .Lfail

    /* 6. Seeded determinism: two runs with seed=77 yield identical digest; seed=78 differs. */
    mov     x0, #77
    mov     x1, #16
    add     x2, sp, #816
    bl      SYM(mako_sim_e2e_run_seed)
    cbnz    x0, .Lfail
    mov     x0, #77
    mov     x1, #16
    add     x2, sp, #824
    bl      SYM(mako_sim_e2e_run_seed)
    cbnz    x0, .Lfail
    ldr     x4, [sp, #816]
    ldr     x5, [sp, #824]
    cmp     x4, x5
    b.ne    .Lfail
    mov     x0, #78
    mov     x1, #16
    add     x2, sp, #824
    bl      SYM(mako_sim_e2e_run_seed)
    cbnz    x0, .Lfail
    ldr     x5, [sp, #824]
    cmp     x4, x5
    b.eq    .Lfail

    /* 7. 16-seed swarm passes with deterministic XOR digest. */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #816
    bl      SYM(mako_sim_e2e_swarm)
    cbnz    x0, .Lfail
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #824
    bl      SYM(mako_sim_e2e_swarm)
    cbnz    x0, .Lfail
    ldr     x4, [sp, #816]
    ldr     x5, [sp, #824]
    cmp     x4, x5
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #832
    ret
FN_END mako_test_sim_l2_e2e_dst
