/* Native AArch64 tests for OP Stack fault-proof client (BootInfo, OutputV0, driver, epilogue). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "client_defs.inc"

/* Mock oracle stream backed by MakoWitnessStore (32B req -> 8B BE len + payload).
 * Ctx layout (40 bytes):
 *   [0]  store_ptr (MakoWitnessStore*)
 *   [8]  key_buf[32] (staged request key) — actually 80B ctx:
 *   [0]  store_ptr
 *   [8]  resp_ptr
 *   [16] resp_len
 *   [24] resp_pos
 *   [32] hdr_buf (8B BE len)
 *   [40] req_pos (0..32)
 *   [48] req_key[32] */
#define MCTX_STORE    0
#define MCTX_RESP_PTR 8
#define MCTX_RESP_LEN 16
#define MCTX_RESP_POS 24
#define MCTX_HDR      32
#define MCTX_REQ_POS  40
#define MCTX_REQ_KEY  48

FN_LOCAL L_cli_mock_write
    /* Client writes 32-byte PreimageKey; immediately look up response in WitnessStore. */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x21, #32
    b.ne    .Lcmw_err
    ldr     x0, [x19, #MCTX_STORE]
    mov     x1, x20
    add     x2, x19, #MCTX_RESP_PTR
    add     x3, x19, #MCTX_RESP_LEN
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lcmw_err
    ldr     x0, [x19, #MCTX_RESP_LEN]
    rev     x0, x0
    str     x0, [x19, #MCTX_HDR]
    str     xzr, [x19, #MCTX_RESP_POS]
    mov     x0, #32
    b       .Lcmw_ret
.Lcmw_err:
    mov     x0, #MAKO_ERR_IO
.Lcmw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

FN_LOCAL L_cli_mock_read
    /* Serves 8-byte BE length header first (pos 0..7), then resp payload (pos 8..8+len). */
    ldr     x3, [x0, #MCTX_RESP_POS]
    cmp     x3, #8
    b.hs    .Lcmr_body
    sub     x4, x4, x4
    mov     x4, #8
    sub     x4, x4, x3
    cmp     x2, x4
    csel    x2, x2, x4, lo
    add     x5, x0, #MCTX_HDR
    add     x5, x5, x3
    b       .Lcmr_copy
.Lcmr_body:
    sub     x4, x3, #8
    ldr     x5, [x0, #MCTX_RESP_LEN]
    cmp     x4, x5
    b.hs    .Lcmr_eof
    sub     x5, x5, x4
    cmp     x2, x5
    csel    x2, x2, x5, lo
    ldr     x5, [x0, #MCTX_RESP_PTR]
    add     x5, x5, x4
.Lcmr_copy:
    mov     x6, #0
.Lcmr_loop:
    cmp     x6, x2
    b.hs    .Lcmr_done
    ldrb    w7, [x5, x6]
    strb    w7, [x1, x6]
    add     x6, x6, #1
    b       .Lcmr_loop
.Lcmr_done:
    add     x3, x3, x2
    str     x3, [x0, #MCTX_RESP_POS]
    mov     x0, x2
    ret
.Lcmr_eof:
    mov     x0, #0
    ret

/* Deterministic L2 transition derive hook: block_num += 1, keccak256-chains state/withdraw/hash. */
FN_LOCAL L_cli_derive_step
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2             /* cur_tr */
    mov     x20, x3             /* next_tr */
    /* next.state_root = keccak256(cur.state_root, 32) */
    add     x0, x20, #L2TR_STATE_ROOT
    add     x1, x19, #L2TR_STATE_ROOT
    mov     x2, #32
    bl      SYM(mako_keccak256)
    /* next.withdraw_root = keccak256(cur.withdraw_root, 32) */
    add     x0, x20, #L2TR_WITHDRAW_ROOT
    add     x1, x19, #L2TR_WITHDRAW_ROOT
    mov     x2, #32
    bl      SYM(mako_keccak256)
    /* next.block_hash = keccak256(cur.block_hash, 32) */
    add     x0, x20, #L2TR_BLOCK_HASH
    add     x1, x19, #L2TR_BLOCK_HASH
    mov     x2, #32
    bl      SYM(mako_keccak256)
    ldr     x0, [x19, #L2TR_BLOCK_NUM]
    add     x0, x0, #1
    str     x0, [x20, #L2TR_BLOCK_NUM]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

FN_LOCAL L_cli_exec_noop
    mov     x0, #MAKO_OK
    ret

/* End-to-end fault-proof client test using real mako_keccak256 over IoVtable preimage oracle. */
FN_BEGIN mako_test_proof_client_e2e
    sub     sp, sp, #1792
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout:
     *  [32..95]     IoVtable (64B)
     *  [96..175]    MockCtx (80B)
     *  [176..223]   MakoWitnessStore (48B)
     *  [224..735]   entries[8] (512B)
     *  [736..1247]  data_arena (512B)
     *  [1248..1375] boot_out (128B)
     *  [1376..1407] computed_root (32B)
     *  [1408..1439] pkey (32B)
     *  [1440..1567] init_outv0 (128B)
     *  [1568..1599] agreed_root (32B)
     *  [1600..1727] sim_tr (128B)
     *  [1728..1759] claimed_root (32B)
     *  [1760..1783] callbacks (24B) */

    /* 1. Verify Base chain ID allowlist. */
    movz    x0, #BASE_MAINNET_CHAIN_ID
    bl      SYM(mako_proof_valid_chain_id)
    cmp     x0, #1
    b.ne    .Lpce_fail
    movz    x0, #(BASE_SEPOLIA_CHAIN_ID & 0xffff)
    movk    x0, #(BASE_SEPOLIA_CHAIN_ID >> 16), lsl #16
    bl      SYM(mako_proof_valid_chain_id)
    cmp     x0, #1
    b.ne    .Lpce_fail
    mov     x0, #1              /* Ethereum L1 mainnet is NOT a Base L2 chain */
    bl      SYM(mako_proof_valid_chain_id)
    cbnz    x0, .Lpce_fail

    /* 2. Init witness store + mock oracle IoVtable. */
    add     x0, sp, #176
    add     x1, sp, #224
    mov     x2, #8
    add     x3, sp, #736
    mov     x4, #512
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #176
    str     x0, [sp, #96 + MCTX_STORE]
    add     x0, sp, #96
    str     x0, [sp, #32 + IO_VT_CTX]
    adr     x0, L_cli_mock_write
    str     x0, [sp, #32 + IO_VT_WRITE]
    adr     x0, L_cli_mock_read
    str     x0, [sp, #32 + IO_VT_READ]

    /* 3. Build initial OutputV0 preimage (block 100) and compute agreed_root = keccak256(V0). */
    add     x1, sp, #1440
    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    mov     x0, #0x11
    stp     x0, xzr, [x1, #32]
    stp     xzr, xzr, [x1, #48]
    mov     x0, #0x22
    stp     x0, xzr, [x1, #64]
    stp     xzr, xzr, [x1, #80]
    mov     x0, #0x33
    stp     x0, xzr, [x1, #96]
    stp     xzr, xzr, [x1, #112]

    add     x0, sp, #1568
    add     x1, sp, #1472
    add     x2, sp, #1504
    add     x3, sp, #1536
    bl      SYM(mako_proof_output_root_v0)

    /* Compute expected OutputV0 root after 3 L2 blocks (100 -> 103). */
    add     x0, sp, #1600
    add     x1, sp, #1472
    mov     x2, #96
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    mov     x0, #100
    str     x0, [sp, #1600 + L2TR_BLOCK_NUM]

    str     xzr, [sp, #1760 + CLICB_CTX]
    adr     x0, L_cli_derive_step
    str     x0, [sp, #1760 + CLICB_DERIVE]
    adr     x0, L_cli_exec_noop
    str     x0, [sp, #1760 + CLICB_EXEC]

    mov     x19, #3
.Lpce_sim3:
    cbz     x19, .Lpce_sim_done
    sub     x19, x19, #1
    add     x0, sp, #1760
    add     x1, sp, #1248
    add     x2, sp, #1600
    bl      SYM(mako_proof_client_step)
    cbnz    x0, .Lpce_fail
    b       .Lpce_sim3

.Lpce_sim_done:
    add     x0, sp, #1728
    add     x1, sp, #1600 + L2TR_STATE_ROOT
    add     x2, sp, #1600 + L2TR_WITHDRAW_ROOT
    add     x3, sp, #1600 + L2TR_BLOCK_HASH
    bl      SYM(mako_proof_output_root_v0)

    /* 4. Populate WitnessStore with BootInfo local keys + agreed OutputV0 keccak preimage. */
    /* LOCAL 1: L1 head (32B) */
    add     x0, sp, #1408
    mov     x1, #LOCAL_IDENT_L1_HEAD
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #176
    add     x1, sp, #1408
    add     x2, sp, #1472
    mov     x3, #32
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lpce_fail

    /* LOCAL 2: agreed_l2_output_root */
    add     x0, sp, #1408
    mov     x1, #LOCAL_IDENT_L2_OUTPUT_ROOT
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #176
    add     x1, sp, #1408
    add     x2, sp, #1568
    mov     x3, #32
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lpce_fail

    /* LOCAL 3: claimed_l2_output_root */
    add     x0, sp, #1408
    mov     x1, #LOCAL_IDENT_L2_CLAIM
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #176
    add     x1, sp, #1408
    add     x2, sp, #1728
    mov     x3, #32
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lpce_fail

    /* LOCAL 4: claimed_l2_block_number = 103 (BE u64) */
    mov     x0, #103
    rev     x0, x0
    str     x0, [sp, #1376]
    add     x0, sp, #1408
    mov     x1, #LOCAL_IDENT_L2_CLAIM_BLOCK
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #176
    add     x1, sp, #1408
    add     x2, sp, #1376
    mov     x3, #8
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lpce_fail

    /* LOCAL 5: chain_id = 8453 (Base Mainnet, BE u64) */
    movz    x0, #BASE_MAINNET_CHAIN_ID
    rev     x0, x0
    str     x0, [sp, #1376]
    add     x0, sp, #1408
    mov     x1, #LOCAL_IDENT_L2_CHAIN_ID
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #176
    add     x1, sp, #1408
    add     x2, sp, #1376
    mov     x3, #8
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lpce_fail

    /* KECCAK256(agreed_root) -> init_outv0 (128 bytes) */
    add     x0, sp, #1408
    add     x1, sp, #1568
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #176
    add     x1, sp, #1408
    add     x2, sp, #1440
    mov     x3, #128
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lpce_fail

    /* 5. Run full stateless fault-proof client (safe_block=100 -> claimed=103)! */
    add     x0, sp, #32         /* vt */
    add     x1, sp, #1760       /* callbacks */
    mov     x2, #100            /* safe_block */
    mov     x3, #16             /* max_blocks */
    add     x4, sp, #1248       /* out_boot */
    add     x5, sp, #1376       /* out_computed_root */
    bl      SYM(mako_proof_client_run)
    cbnz    x0, .Lpce_fail

    /* Confirm computed_root == claimed_root. */
    add     x0, sp, #1376
    add     x1, sp, #1728
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Lpce_fail

    /* 6. Flip 1 bit in claimed root -> epilogue MUST reject with MAKO_ERR_INVALID! */
    ldrb    w0, [sp, #1248 + BOOT_CLAIMED_OUT_ROOT]
    eor     w0, w0, #1
    strb    w0, [sp, #1248 + BOOT_CLAIMED_OUT_ROOT]
    mov     x0, #103
    add     x1, sp, #1376
    add     x2, sp, #1248
    bl      SYM(mako_proof_epilogue_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpce_fail

    mov     x0, #0
    b       .Lpce_done
.Lpce_fail:
    mov     x0, #1
.Lpce_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1792
    ret
FN_END mako_test_proof_client_e2e
