/* Native unit, negative, and end-to-end tests for src/proof/client/l2_transition.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "client_defs.inc"

SECTION_RODATA
/* Minimal valid L2ToL1MessagePasser account RLP (nonce=0, bal=0, storage=empty, code=empty). */
L_tr_l2mp_addr:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x16
L_tr_proposer:
    .byte 0xde,0xad,0xbe,0xef,0x01,0x02,0x03,0x04,0x05,0x06
    .byte 0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10

.text
.p2align 2

/* Deterministic derive callback: advances block_num+1, timestamp+2, l1_origin+(num&1), gas=21000.
 * If ctx[0] == 1, injects bad timestamp (+3) to test transition validator rejection. */
L_tr_mock_derive:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                            /* ctx */
    mov     x20, x2                            /* prev_tr */
    mov     x21, x3                            /* next_tr */
    mov     x0, x21
    mov     x1, x20
    mov     x2, #L2TR_SIZE
    mov     x3, #MAKO_OK
    bl      SYM(mako_preimage_copy_ret)
    ldp     x4, x5, [x20, #L2TR_BLOCK_NUM]     /* prev.num, prev.ts */
    add     x4, x4, #1
    ldr     x8, [x19, #0]                      /* fault_mode */
    mov     x9, #2
    cmp     x8, #1
    csinc   x9, x9, x9, ne                     /* 2 normally, 3 when fault_mode == 1 */
    add     x5, x5, x9
    stp     x4, x5, [x21, #L2TR_BLOCK_NUM]
    ldr     x6, [x20, #L2TR_L1_ORIGIN_NUM]
    and     x7, x4, #1
    add     x6, x6, x7
    mov     x7, #21000
    stp     x6, x7, [x21, #L2TR_L1_ORIGIN_NUM]
    /* Deterministically perturb state/withdraw/block hashes using block_num. */
    ldr     x8, [x21, #L2TR_STATE_ROOT]
    eor     x8, x8, x4
    str     x8, [x21, #L2TR_STATE_ROOT]
    ldr     x8, [x21, #L2TR_BLOCK_HASH]
    add     x8, x8, x4
    str     x8, [x21, #L2TR_BLOCK_HASH]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

L_tr_mock_exec:
    mov     x0, #MAKO_OK
    ret

/* Mock IoVtable read/write backed by WitnessStore via in-memory key-capture pipe.
 * ctx layout (40 bytes): [0]=store*, [8..39]=last_key[32]. */
L_tr_mock_write:
    /* Expect 32-byte preimage key request. */
    cmp     x2, #32
    b.ne    .Ltmw_err
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    stp     x4, x5, [x0, #8]
    stp     x6, x7, [x0, #24]
    mov     x0, #32
    ret
.Ltmw_err:
    mov     x0, #MAKO_ERR_IO
    ret

L_tr_mock_read:
    /* len == 8 -> return BE length; else return value bytes from store. */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                            /* ctx */
    mov     x20, x1                            /* dst */
    mov     x21, x2                            /* len */
    ldr     x0, [x19, #0]                      /* store */
    add     x1, x19, #8                        /* last_key */
    add     x2, sp, #48                        /* out_ptr */
    add     x3, sp, #56                        /* out_len */
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Ltmr_err
    ldp     x4, x5, [sp, #48]                  /* val_ptr, val_len */
    cmp     x21, #8
    b.ne    .Ltmr_body
    /* If caller reads 8B header, distinguish length prefix vs 8B body by ctx[40]. */
    ldr     x6, [x19, #40]
    cbnz    x6, .Ltmr_body
    mov     x6, #1
    str     x6, [x19, #40]
    rev     x5, x5
    str     x5, [x20]
    mov     x0, #8
    b       .Ltmr_ret
.Ltmr_body:
    str     xzr, [x19, #40]
    cmp     x21, x5
    b.hi    .Ltmr_err
    mov     x0, x20
    mov     x1, x4
    mov     x2, x21
    mov     x3, x21
    bl      SYM(mako_preimage_copy_ret)
    b       .Ltmr_ret
.Ltmr_err:
    mov     x0, #MAKO_ERR_IO
.Ltmr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* i64 mako_test_proof_l2_transition(void) -> 0 on pass. */
FN_BEGIN mako_test_proof_l2_transition
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #3072
    sub     sp, sp, #1024                      /* 4096B workspace */

    /* Layout inside workspace:
     * +0..127     prev_tr (128B)
     * +128..255   next_tr (128B)
     * +256..383   boot_in (128B) / boot_out
     * +384..511   trrun (128B)
     * +512..575   oracle_vt (64B)
     * +576..623   io_ctx (48B: store*, last_key[32], phase)
     * +624..647   callbacks (24B)
     * +648..655   cb_ctx (8B: fault_mode)
     * +656..687   schedule_id (32B)
     * +688..719   final_root (32B)
     * +720..751   journal_out (32B)
     * +752..783   journal_exp (32B)
     * +784..791   interm_cnt (8B)
     * +800..927   agreed_preimage (128B)
     * +928..959   agreed_root (32B)
     * +960..991   claimed_root (32B)
     * +992..1119  interm_roots (4 * 32B)
     * +1120..1151 w_tmp (32B)
     * +1152..1183 pkey_tmp (32B)
     * +1184..1215 l1_head (32B)
     * +1216..1231 u64_be_tmp (16B)
     * +1280..1311 witness_store (32B)
     * +1312..2591 entries (16 * 80B = 1280B)
     * +2592..4095 arena (1504B) */
    mov     x19, sp

    /* 1. Validate step positive + negative cases. */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #256
    bl      SYM(mako_test_tr_zero)
    mov     x4, #100
    movz    x5, #0xf100
    movk    x5, #0x6553, lsl #16               /* 1700000000 */
    mov     x6, #500
    stp     x4, x5, [x19, #L2TR_BLOCK_NUM]
    stp     x6, xzr, [x19, #L2TR_L1_ORIGIN_NUM]
    add     x20, x19, #128                     /* next_tr */
    mov     x4, #101
    add     x5, x5, #2                         /* 1700000002 */
    mov     x6, #500
    movz    x7, #0xc380
    movk    x7, #0x01c9, lsl #16               /* 30000000 */
    stp     x4, x5, [x20, #L2TR_BLOCK_NUM]
    stp     x6, x7, [x20, #L2TR_L1_ORIGIN_NUM]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #2
    mov     x3, x7
    bl      SYM(mako_proof_tr_validate_step)
    cbnz    x0, .Ltplt_fail
    /* Reject gas_used > gas_limit. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #2
    movz    x3, #0xc37f
    movk    x3, #0x01c9, lsl #16               /* 29999999 */
    bl      SYM(mako_proof_tr_validate_step)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltplt_fail
    /* Reject regressed l1_origin_num. */
    mov     x6, #499
    str     x6, [x20, #L2TR_L1_ORIGIN_NUM]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #2
    movz    x3, #0xc380
    movk    x3, #0x01c9, lsl #16               /* 30000000 */
    bl      SYM(mako_proof_tr_validate_step)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltplt_fail

    /* 2. Test mako_proof_tr_verify_output with empty-trie L2ToL1MessagePasser exclusion. */
    add     x21, x19, #1280                    /* store (48B) */
    mov     x0, x21
    add     x1, x19, #1344                     /* entries (16 * 64B = 1024B) */
    mov     x2, #16
    add     x3, x19, #2368                     /* arena (1728B) */
    mov     x4, #1728
    bl      SYM(mako_mpt_store_init)
    add     x0, x19, #L2TR_STATE_ROOT
    bl      SYM(mako_trie_empty_root)
    add     x0, x19, #L2TR_WITHDRAW_ROOT
    bl      SYM(mako_trie_empty_root)
    mov     x0, x19
    mov     x1, x21
    add     x2, x19, #1120
    bl      SYM(mako_proof_tr_verify_output)
    cbnz    x0, .Ltplt_fail
    /* Tamper withdraw_root -> must return MAKO_ERR_CRYPTO. */
    ldr     x4, [x19, #L2TR_WITHDRAW_ROOT]
    eor     x4, x4, #1
    str     x4, [x19, #L2TR_WITHDRAW_ROOT]
    mov     x0, x19
    mov     x1, x21
    add     x2, x19, #1120
    bl      SYM(mako_proof_tr_verify_output)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltplt_fail
    /* Restore withdraw_root. */
    add     x0, x19, #L2TR_WITHDRAW_ROOT
    bl      SYM(mako_trie_empty_root)

    /* 3. End-to-end mako_proof_tr_prove_journal across 4 L2 blocks (interval=2 => 2 roots). */
    /* Build agreed OutputV0 preimage (blocks at 100 -> 104). */
    add     x0, x19, #800                      /* agreed_preimage */
    mov     x1, #0
    mov     x2, #128
    bl      SYM(mako_test_tr_zero)
    add     x0, x19, #800 + OUTV0_STATE_ROOT
    add     x1, x19, #L2TR_STATE_ROOT
    mov     x2, #96
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    add     x0, x19, #928                      /* agreed_root */
    add     x1, x19, #800
    mov     x2, #128
    bl      SYM(mako_keccak256)
    /* Seed agreed OutputV0 preimage in WitnessStore under KECCAK256 key. */
    mov     x0, x21
    add     x1, x19, #800
    mov     x2, #128
    add     x3, x19, #1152
    bl      SYM(mako_proof_host_put_keccak)
    cbnz    x0, .Ltplt_fail

    /* Pre-compute expected claimed_root after 4 deterministic transitions (101,102,103,104). */
    add     x22, x19, #128                     /* scratch tr = copy of safe tr */
    mov     x0, x22
    mov     x1, x19
    mov     x2, #L2TR_SIZE
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    /* Set up callbacks (cb_ctx fault_mode = 0). */
    add     x23, x19, #624                     /* cb */
    add     x4, x19, #648
    str     xzr, [x4]
    str     x4, [x23, #CLICB_CTX]
    ADR_PAGE(x4, L_tr_mock_derive)
    ADD_PAGEOFF(x4, L_tr_mock_derive)
    str     x4, [x23, #CLICB_DERIVE]
    ADR_PAGE(x4, L_tr_mock_exec)
    ADD_PAGEOFF(x4, L_tr_mock_exec)
    str     x4, [x23, #CLICB_EXEC]
    mov     x24, #4
.Ltplt_pre:
    mov     x0, x23
    add     x1, x19, #256
    mov     x2, x22
    mov     x3, #2
    movz    x4, #0xc380
    movk    x4, #0x01c9, lsl #16
    add     x5, x19, #960                      /* claimed_root */
    bl      SYM(mako_proof_tr_apply_batch)
    cbnz    x0, .Ltplt_fail
    subs    x24, x24, #1
    b.ne    .Ltplt_pre

    /* Seed BootInfo local preimages (chain_id=8453, claimed_block=104) via MakoBootInfo. */
    add     x22, x19, #256                     /* boot_seed (128B) */
    mov     x0, x22
    mov     x1, #0
    mov     x2, #BOOT_SIZE
    bl      SYM(mako_test_tr_zero)
    mov     x4, #0x42
    strb    w4, [x22, #BOOT_L1_HEAD]
    add     x0, x22, #BOOT_AGREED_OUT_ROOT
    add     x1, x19, #928
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    add     x0, x22, #BOOT_CLAIMED_OUT_ROOT
    add     x1, x19, #960
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    mov     x4, #104
    movz    x5, #BASE_MAINNET_CHAIN_ID
    stp     x4, x5, [x22, #BOOT_CLAIMED_BLOCK]
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_proof_host_seed_boot)
    cbnz    x0, .Ltplt_fail

    /* Set up IoVtable -> mock pipe over WitnessStore. */
    add     x22, x19, #576                     /* io_ctx */
    str     x21, [x22, #0]
    str     xzr, [x22, #40]
    add     x24, x19, #512                     /* oracle_vt */
    str     x22, [x24, #IO_VT_CTX]
    ADR_PAGE(x4, L_tr_mock_write)
    ADD_PAGEOFF(x4, L_tr_mock_write)
    str     x4, [x24, #IO_VT_WRITE]
    ADR_PAGE(x4, L_tr_mock_read)
    ADD_PAGEOFF(x4, L_tr_mock_read)
    str     x4, [x24, #IO_VT_READ]

    /* Populate MakoTransitionRun. */
    add     x22, x19, #384                     /* run */
    str     x24, [x22, #TRRUN_ORACLE_VT]
    str     x23, [x22, #TRRUN_CB]
    add     x4, x19, #256
    str     x4, [x22, #TRRUN_BOOT]
    add     x4, x19, #656                      /* schedule_id */
    stp     xzr, xzr, [x4, #0]
    stp     xzr, xzr, [x4, #16]
    str     x4, [x22, #TRRUN_SCHEDULE_ID]
    ADR_PAGE(x4, L_tr_proposer)
    ADD_PAGEOFF(x4, L_tr_proposer)
    str     x4, [x22, #TRRUN_PROPOSER]
    add     x4, x19, #992                      /* interm_roots */
    str     x4, [x22, #TRRUN_INTERM_ROOTS]
    mov     x4, #4
    str     x4, [x22, #TRRUN_INTERM_CAP]
    mov     x4, #2
    str     x4, [x22, #TRRUN_INTERM_INTERVAL]
    mov     x4, #100
    str     x4, [x22, #TRRUN_SAFE_BLOCK]
    movz    x4, #0x4600
    movk    x4, #0x6553, lsl #16               /* 1700000000? use ldr from [x19,#L2TR_TIMESTAMP] */
    ldr     x4, [x19, #L2TR_TIMESTAMP]
    str     x4, [x22, #TRRUN_SAFE_TIMESTAMP]
    mov     x4, #500
    str     x4, [x22, #TRRUN_SAFE_L1_ORIGIN]
    mov     x4, #16
    str     x4, [x22, #TRRUN_MAX_BLOCKS]
    mov     x4, #2
    str     x4, [x22, #TRRUN_BLOCK_TIME_S]
    movz    x4, #0xc380
    movk    x4, #0x01c9, lsl #16
    str     x4, [x22, #TRRUN_GAS_LIMIT]

    /* Run full end-to-end mako_proof_tr_prove_journal! */
    mov     x0, x22
    add     x1, x19, #688                      /* out_final_root */
    add     x2, x19, #720                      /* out_journal */
    add     x3, x19, #784                      /* out_interm_cnt */
    bl      SYM(mako_proof_tr_prove_journal)
    cbnz    x0, .Ltplt_fail
    /* Check interm_cnt == 2 (4 blocks / interval 2). */
    ldr     x4, [x19, #784]
    cmp     x4, #2
    b.ne    .Ltplt_fail
    /* Check final_root == claimed_root. */
    add     x0, x19, #688
    add     x1, x19, #960
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Ltplt_fail
    /* Check journal matches independent mako_proof_journal_hash call. */
    add     x0, x19, #752                      /* journal_exp */
    add     x1, x19, #256                      /* boot */
    add     x2, x19, #656                      /* schedule_id */
    ADR_PAGE(x3, L_tr_proposer)
    ADD_PAGEOFF(x3, L_tr_proposer)
    add     x4, x19, #992                      /* interm_roots */
    mov     x5, #2
    bl      SYM(mako_proof_journal_hash)
    add     x0, x19, #720
    add     x1, x19, #752
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Ltplt_fail

    /* 4. Inject bad timestamp cadence (fault_mode = 1) -> must fail with MAKO_ERR_INVALID. */
    mov     x4, #1
    str     x4, [x19, #648]
    mov     x0, x22
    add     x1, x19, #688
    add     x2, x19, #720
    add     x3, x19, #784
    bl      SYM(mako_proof_tr_prove_journal)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltplt_fail

    mov     x0, #0
    b       .Ltplt_done
.Ltplt_fail:
    mov     x0, #1
.Ltplt_done:
    add     sp, sp, #1024
    add     sp, sp, #3072
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_proof_l2_transition

/* Local zero helper (test-only). */
SYM(mako_test_tr_zero):
    cbz     x2, .Lttz_done
.Lttz_lp:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lttz_lp
.Lttz_done:
    ret
