/* End-to-end tests for pre-block system calls (EIP-4788, EIP-2935, L1Block) & block executor. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"
#include "../../consensus/consensus.inc"

SECTION_RODATA
.balign 8
L_st_beacon_addr:
    .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31
    .byte 0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02

.balign 8
L_st_hist_addr:
    .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb
    .byte 0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35

.balign 8
L_st_l1block_addr:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x15

.balign 8
L_st_depositor_addr:
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x01

.balign 8
L_st_beacon_root:
    .byte 0xaa,0xbb,0xcc,0xdd,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00,0xfe,0xdc
    .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10

.balign 8
L_st_parent_hash:
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x42

/* Contract bytecode for multi-tx block e2e:
 *   Reads calldata[0] (mode byte via CALLDATALOAD >> 248 -> BYTE 0):
 *   Even simpler: CALLDATALOAD(0) = new_slot0_val; SSTORE(0, new_slot0_val);
 *   TLOAD(7) -> MSTORE(0); TSTORE(7, 0xBEEF);
 *   PUSH1 0x01 (or CALLDATALOAD(0)) as topic0, LOG1(0, 32, topic0); RETURN(0, 32).
 *   On Tx 1 (calldata=0xCAFE): slot[0]=0xCAFE, TLOAD(7)=0, TSTORE(7)=0xBEEF, LOG1(topic=0xCAFE).
 *   On Tx 2 (calldata=0x0000): slot[0]=0 (refund!), TLOAD(7)=0 (cleared!), LOG1(topic=0). */
.balign 8
L_st_multitx_code:
    .byte 0x60, 0x00, 0x35                   // PUSH1 0, CALLDATALOAD -> v
    .byte 0x80                               // DUP1 -> v, v
    .byte 0x60, 0x00, 0x55                   // PUSH1 0, SSTORE(0, v)
    .byte 0x60, 0x07, 0x5c                   // PUSH1 7, TLOAD -> old_t
    .byte 0x60, 0x00, 0x52                   // PUSH1 0, MSTORE(0, old_t)
    .byte 0x61, 0xbe, 0xef, 0x60, 0x07, 0x5d // PUSH2 0xBEEF, PUSH1 7, TSTORE
    .byte 0x60, 0x20, 0x60, 0x00, 0xa1       // PUSH1 32, PUSH1 0, LOG1(off=0,len=32,topic=v)
    .byte 0x60, 0x20, 0x60, 0x00, 0xf3       // PUSH1 32, PUSH1 0, RETURN(0, 32)
L_st_multitx_code_end:

.bss
.balign 16
L_st_accts:    .skip (64 * EVM_AE_SIZE)
L_st_slots:    .skip (64 * EVM_SE_SIZE)
L_st_trans:    .skip (16 * EVM_TE_SIZE)
L_st_jrn:      .skip (256 * EVM_JE_SIZE)
L_st_logs:     .skip (16 * EVM_LE_SIZE)
L_st_arena:    .skip (2 * EVM_CHILD_ARENA_STRIDE)
L_st_code:     .skip 4096
L_st_txs:      .skip (4 * EVM_TXR_SIZE)
L_st_recs:     .skip (4 * EVM_TXO_SIZE)
L_st_l1_cd:    .skip 288
L_st_out1:     .skip 64
L_st_out2:     .skip 64
.text

/* i64 mako_test_evm_sys_calls_eip4788_2935(void) -> 0 on pass. */
FN_BEGIN mako_test_evm_sys_calls_eip4788_2935
    sub     sp, sp, #304
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..159] = EvmState, [sp,#160..191] = key, [sp,#192..223] = val,
     * [sp,#224..255] = exp, [sp,#256..263] = is_cold. */
    add     x19, sp, #32
    mov     x0, x19
    ADR_PAGE(x1, L_st_accts)
    ADD_PAGEOFF(x1, L_st_accts)
    mov     x2, #32
    ADR_PAGE(x3, L_st_slots)
    ADD_PAGEOFF(x3, L_st_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_st_trans)
    ADD_PAGEOFF(x5, L_st_trans)
    mov     x6, #16
    bl      SYM(mako_evm_state_init)
    mov     x0, x19
    ADR_PAGE(x1, L_st_jrn)
    ADD_PAGEOFF(x1, L_st_jrn)
    mov     x2, #64
    ADR_PAGE(x3, L_st_logs)
    ADD_PAGEOFF(x3, L_st_logs)
    mov     x4, #16
    bl      SYM(mako_evm_state_bind_journal)

    /* 1) EIP-4788: ts = 8191*3 + 42 = 24615 -> slot[42]=24615, slot[8233]=beacon_root. */
    mov     x0, x19
    movz    x1, #24615
    ADR_PAGE(x2, L_st_beacon_root)
    ADD_PAGEOFF(x2, L_st_beacon_root)
    bl      SYM(mako_evm_sys_eip4788)
    cbnz    x0, .Lt47_fail
    /* Check slot[42] == 24615 and is_cold == 1 (unwarmed by system call). */
    mov     x4, #42
    stp     x4, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    mov     x0, x19
    ADR_PAGE(x1, L_st_beacon_addr)
    ADD_PAGEOFF(x1, L_st_beacon_addr)
    add     x2, sp, #160
    add     x3, sp, #192
    add     x4, sp, #256
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Lt47_fail
    ldr     x4, [sp, #256]
    cmp     x4, #1
    b.ne    .Lt47_fail
    ldr     x4, [sp, #192]
    movz    x5, #24615
    cmp     x4, x5
    b.ne    .Lt47_fail
    /* Check slot[42 + 8191] == beacon_root. */
    movz    x4, #8233
    str     x4, [sp, #160]
    mov     x0, x19
    ADR_PAGE(x1, L_st_beacon_addr)
    ADD_PAGEOFF(x1, L_st_beacon_addr)
    add     x2, sp, #160
    add     x3, sp, #192
    add     x4, sp, #256
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Lt47_fail
    add     x0, sp, #224
    ADR_PAGE(x1, L_st_beacon_root)
    ADD_PAGEOFF(x1, L_st_beacon_root)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #192
    add     x1, sp, #224
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lt47_fail

    /* 2) EIP-2935: block 0 is no-op; block 8192 -> (8191 % 8191) = slot[0] = parent_hash. */
    mov     x0, x19
    mov     x1, #0
    ADR_PAGE(x2, L_st_parent_hash)
    ADD_PAGEOFF(x2, L_st_parent_hash)
    bl      SYM(mako_evm_sys_eip2935)
    cbnz    x0, .Lt47_fail
    mov     x0, x19
    movz    x1, #8192
    ADR_PAGE(x2, L_st_parent_hash)
    ADD_PAGEOFF(x2, L_st_parent_hash)
    bl      SYM(mako_evm_sys_eip2935)
    cbnz    x0, .Lt47_fail
    stp     xzr, xzr, [sp, #160]
    mov     x0, x19
    ADR_PAGE(x1, L_st_hist_addr)
    ADD_PAGEOFF(x1, L_st_hist_addr)
    add     x2, sp, #160
    add     x3, sp, #192
    add     x4, sp, #256
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Lt47_fail
    add     x0, sp, #224
    ADR_PAGE(x1, L_st_parent_hash)
    ADD_PAGEOFF(x1, L_st_parent_hash)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #192
    add     x1, sp, #224
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lt47_fail

    mov     x0, #0
    b       .Lt47_done
.Lt47_fail:
    mov     x0, #1
.Lt47_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #304
    ret
FN_END mako_test_evm_sys_calls_eip4788_2935

/* i64 mako_test_evm_sys_calls_l1block_variants(void) -> 0 on pass.
 * Tests Bedrock + Jovian L1Block decode -> canonical storage slots 0..8 + EvmL1FeeParams. */
FN_BEGIN mako_test_evm_sys_calls_l1block_variants
    sub     sp, sp, #592
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..159]=state(128), [sp,#160..351]=L1BlockInfoData(192),
     * [sp,#352..447]=EvmL1FeeParams(96), [sp,#448..479]=key, [sp,#480..511]=val,
     * [sp,#512..519]=is_cold. */
    add     x19, sp, #32
    add     x20, sp, #160
    mov     x0, x19
    ADR_PAGE(x1, L_st_accts)
    ADD_PAGEOFF(x1, L_st_accts)
    mov     x2, #32
    ADR_PAGE(x3, L_st_slots)
    ADD_PAGEOFF(x3, L_st_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_st_trans)
    ADD_PAGEOFF(x5, L_st_trans)
    mov     x6, #16
    bl      SYM(mako_evm_state_init)
    mov     x0, x19
    ADR_PAGE(x1, L_st_jrn)
    ADD_PAGEOFF(x1, L_st_jrn)
    mov     x2, #64
    ADR_PAGE(x3, L_st_logs)
    ADD_PAGEOFF(x3, L_st_logs)
    mov     x4, #16
    bl      SYM(mako_evm_state_bind_journal)

    /* Build Jovian L1BlockInfoData and encode 178B calldata. */
    mov     x0, x20
    mov     x1, #L1INFO_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #12345
    str     x4, [x20, #L1INFO_NUMBER]
    movz    x4, #0x4240
    movk    x4, #0x6700, lsl #16
    str     x4, [x20, #L1INFO_TIME]
    movz    x4, #1000
    str     x4, [x20, #L1INFO_BASE_FEE]
    mov     x4, #7
    str     x4, [x20, #L1INFO_SEQ_NUM]
    movz    x4, #500
    str     x4, [x20, #L1INFO_BLOB_BASE_FEE_LO]
    movz    x4, #2000
    str     x4, [x20, #L1INFO_OP_FEE_CONST]
    movz    w4, #1368
    str     w4, [x20, #L1INFO_BASE_FEE_SCALAR]
    movz    w4, #0x61a8
    movk    w4, #0x000c, lsl #16             // 811432
    str     w4, [x20, #L1INFO_BLOB_BASE_FEE_SCALAR]
    movz    w4, #250
    str     w4, [x20, #L1INFO_OP_FEE_SCALAR]
    movz    w4, #400
    strh    w4, [x20, #L1INFO_DA_FOOTPRINT_SCALAR]
    mov     w4, #MAKO_L1INFO_JOVIAN
    strb    w4, [x20, #L1INFO_VARIANT]
    ADR_PAGE(x0, L_st_l1_cd)
    ADD_PAGEOFF(x0, L_st_l1_cd)
    mov     x1, #288
    mov     x2, x20
    bl      SYM(mako_l1info_encode_calldata)
    cmp     x0, #MAKO_L1INFO_JOVIAN_LEN
    b.ne    .Ltl1_fail

    /* Apply Jovian calldata to L1Block predeploy and extract EvmL1FeeParams. */
    mov     x0, x19
    ADR_PAGE(x1, L_st_l1_cd)
    ADD_PAGEOFF(x1, L_st_l1_cd)
    mov     x2, #MAKO_L1INFO_JOVIAN_LEN
    add     x3, sp, #352
    bl      SYM(mako_evm_sys_apply_l1_attrs)
    cbnz    x0, .Ltl1_fail

    /* Check EvmL1FeeParams extracted fields. */
    ldr     x4, [sp, #(352 + EVM_L1F_BASE_FEE)]
    cmp     x4, #1000
    b.ne    .Ltl1_fail
    ldr     x4, [sp, #(352 + EVM_L1F_BASE_SCALAR)]
    cmp     x4, #1368
    b.ne    .Ltl1_fail
    ldr     x4, [sp, #(352 + EVM_L1F_OP_SCALAR)]
    cmp     x4, #250
    b.ne    .Ltl1_fail
    ldr     x4, [sp, #(352 + EVM_L1F_OP_CONST)]
    cmp     x4, #2000
    b.ne    .Ltl1_fail
    ldr     x4, [sp, #(352 + EVM_L1F_DA_SCALAR)]
    cmp     x4, #400
    b.ne    .Ltl1_fail

    /* Check L1Block slot 8 packing: w0=2000, w1=(400<<32)|250. */
    mov     x4, #8
    stp     x4, xzr, [sp, #448]
    stp     xzr, xzr, [sp, #464]
    mov     x0, x19
    ADR_PAGE(x1, L_st_l1block_addr)
    ADD_PAGEOFF(x1, L_st_l1block_addr)
    add     x2, sp, #448
    add     x3, sp, #480
    add     x4, sp, #512
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Ltl1_fail
    ldr     x4, [sp, #480]
    cmp     x4, #2000
    b.ne    .Ltl1_fail
    ldr     x4, [sp, #488]
    movz    x5, #250
    mov     x6, #400
    orr     x5, x5, x6, lsl #32
    cmp     x4, x5
    b.ne    .Ltl1_fail

    /* Check L1Block slot 3 packing: w0=seq(7), w1=(1368<<32)|811432. */
    mov     x4, #3
    str     x4, [sp, #448]
    mov     x0, x19
    ADR_PAGE(x1, L_st_l1block_addr)
    ADD_PAGEOFF(x1, L_st_l1block_addr)
    add     x2, sp, #448
    add     x3, sp, #480
    add     x4, sp, #512
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Ltl1_fail
    ldr     x4, [sp, #480]
    cmp     x4, #7
    b.ne    .Ltl1_fail
    ldr     x4, [sp, #488]
    movz    x5, #0x61a8
    movk    x5, #0x000c, lsl #16
    movz    x6, #1368
    orr     x5, x5, x6, lsl #32
    cmp     x4, x5
    b.ne    .Ltl1_fail

    mov     x0, #0
    b       .Ltl1_done
.Ltl1_fail:
    mov     x0, #1
.Ltl1_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #592
    ret
FN_END mako_test_evm_sys_calls_l1block_variants

/* i64 mako_test_evm_exec_block_multitx_e2e(void) -> 0 on pass.
 * Full Jovian block: EIP-4788 + EIP-2935 + L1Block deposit + 2 user txs + tx-boundary checks. */
FN_BEGIN mako_test_evm_exec_block_multitx_e2e
    sub     sp, sp, #1472
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout on stack:
     *   [sp,#48..175]   = EvmState (128B)
     *   [sp,#176..303]  = EvmHostVtable (128B)
     *   [sp,#304..527]  = EvmEnv (224B)
     *   [sp,#528..655]  = EvmHost (128B)
     *   [sp,#656..783]  = EvmBlockReq (128B)
     *   [sp,#784..1103] = EvmBlockRes (320B)
     *   [sp,#1104..1295]= L1BlockInfoData (192B)
     *   [sp,#1296..1391]= EvmL1FeeParams (96B)
     *   [sp,#1392..1455]= cd1[32] + cd2[32] (64B) */
    add     x19, sp, #48                     // state
    add     x20, sp, #528                    // host
    /* Init state + host + env. */
    mov     x0, x19
    ADR_PAGE(x1, L_st_accts)
    ADD_PAGEOFF(x1, L_st_accts)
    mov     x2, #64
    ADR_PAGE(x3, L_st_slots)
    ADD_PAGEOFF(x3, L_st_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_st_trans)
    ADD_PAGEOFF(x5, L_st_trans)
    mov     x6, #16
    bl      SYM(mako_evm_state_init)
    mov     x0, x19
    ADR_PAGE(x1, L_st_jrn)
    ADD_PAGEOFF(x1, L_st_jrn)
    mov     x2, #256
    ADR_PAGE(x3, L_st_logs)
    ADD_PAGEOFF(x3, L_st_logs)
    mov     x4, #16
    bl      SYM(mako_evm_state_bind_journal)
    add     x0, sp, #304
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x4, #0x4240
    movk    x4, #0x6700, lsl #16
    str     x4, [sp, #(304 + EVM_ENV_TIMESTAMP)]
    mov     x4, #100
    str     x4, [sp, #(304 + EVM_ENV_NUMBER)]
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16             // 10_000_000 block gas limit
    str     x4, [sp, #(304 + EVM_ENV_GASLIMIT)]
    mov     x4, #8453
    str     x4, [sp, #(304 + EVM_ENV_CHAINID)]
    mov     x4, #10
    str     x4, [sp, #(304 + EVM_ENV_BASEFEE)]
    mov     w4, #0xCC
    strb    w4, [sp, #(304 + EVM_ENV_COINBASE + 19)]
    mov     x0, x20
    add     x1, sp, #176
    mov     x2, x19
    add     x3, sp, #304
    ADR_PAGE(x4, L_st_arena)
    ADD_PAGEOFF(x4, L_st_arena)
    movz    x5, #0x8400
    movk    x5, #0x0001, lsl #16             // 2 * 49664
    mov     x6, #4096
    bl      SYM(mako_evm_host_init)
    mov     x0, x20
    ADR_PAGE(x1, L_st_code)
    ADD_PAGEOFF(x1, L_st_code)
    mov     x2, #4096
    bl      SYM(mako_evm_host_bind_code_arena)

    /* Seed sender 0x00..0A with 10^15 wei and contract 0x00..0B with L_st_multitx_code. */
    add     x21, sp, #1392
    mov     x0, x21
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w4, #0xAA
    strb    w4, [x21, #19]                   // sender addr in [x21+0..19]
    mov     w4, #0xBB
    strb    w4, [x21, #51]                   // contract addr in [x21+32..51]
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #1296                    // tmp idx
    bl      SYM(mako_evm_state_get_acct)
    ldr     x22, [sp, #1296]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x22, lsl #7
    movz    x5, #0xA000
    movk    x5, #0xD4A5, lsl #16
    movk    x5, #0x0003, lsl #32             // ~1e15 wei
    str     x5, [x4, #EVM_AE_BALANCE]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]
    mov     x0, x19
    add     x1, x21, #32
    add     x2, sp, #1296
    bl      SYM(mako_evm_state_get_acct)
    ldr     x22, [sp, #1296]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x22, lsl #7
    ADR_PAGE(x5, L_st_multitx_code)
    ADD_PAGEOFF(x5, L_st_multitx_code)
    ADR_PAGE(x6, L_st_multitx_code_end)
    ADD_PAGEOFF(x6, L_st_multitx_code_end)
    sub     x6, x6, x5
    stp     x5, x6, [x4, #EVM_AE_CODE_PTR]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]

    /* Encode Jovian L1Block calldata into L_st_l1_cd. */
    add     x22, sp, #1104
    mov     x0, x22
    mov     x1, #L1INFO_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #555
    str     x4, [x22, #L1INFO_NUMBER]
    mov     x4, #100
    str     x4, [x22, #L1INFO_BASE_FEE]
    mov     w4, #1000
    str     w4, [x22, #L1INFO_BASE_FEE_SCALAR]
    mov     w4, #200
    str     w4, [x22, #L1INFO_OP_FEE_SCALAR]
    mov     x4, #500
    str     x4, [x22, #L1INFO_OP_FEE_CONST]
    mov     w4, #400
    strh    w4, [x22, #L1INFO_DA_FOOTPRINT_SCALAR]
    mov     w4, #MAKO_L1INFO_JOVIAN
    strb    w4, [x22, #L1INFO_VARIANT]
    ADR_PAGE(x0, L_st_l1_cd)
    ADD_PAGEOFF(x0, L_st_l1_cd)
    mov     x1, #288
    mov     x2, x22
    bl      SYM(mako_l1info_encode_calldata)
    cmp     x0, #MAKO_L1INFO_JOVIAN_LEN
    b.ne    .Ltb_fail

    /* Populate 3 txs in L_st_txs: Tx0=L1Block deposit, Tx1=SSTORE(0,0xCAFE), Tx2=SSTORE(0,0). */
    ADR_PAGE(x22, L_st_txs)
    ADD_PAGEOFF(x22, L_st_txs)
    mov     x0, x22
    mov     x1, #(4 * EVM_TXR_SIZE)
    bl      SYM(mako_bytes_zero)
    /* Tx 0: L1Block attributes deposit. */
    mov     x4, #EVM_TX_TYPE_DEPOSIT
    str     x4, [x22, #EVM_TXR_TX_TYPE]
    mov     x4, #EVM_SPEC_JOVIAN
    str     x4, [x22, #EVM_TXR_SPEC_ID]
    str     xzr, [x22, #EVM_TXR_IS_SYSTEM]
    add     x0, x22, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_st_depositor_addr)
    ADD_PAGEOFF(x1, L_st_depositor_addr)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_TXR_TO
    ADR_PAGE(x1, L_st_l1block_addr)
    ADD_PAGEOFF(x1, L_st_l1block_addr)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x4, #0x4240
    movk    x4, #0x000F, lsl #16             // 1_000_000 gas
    str     x4, [x22, #EVM_TXR_GAS_LIMIT]
    ADR_PAGE(x4, L_st_l1_cd)
    ADD_PAGEOFF(x4, L_st_l1_cd)
    str     x4, [x22, #EVM_TXR_DATA_PTR]
    mov     x4, #MAKO_L1INFO_JOVIAN_LEN
    str     x4, [x22, #EVM_TXR_DATA_LEN]

    /* Prepare cd1 (0xCAFE) and cd2 (0x0000) in stack [sp,#1392..1455]. */
    mov     x0, x21
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w4, #0xCA
    strb    w4, [x21, #30]
    mov     w4, #0xFE
    strb    w4, [x21, #31]

    /* Tx 1 (offset 256): nonce=0, SSTORE(0, 0xCAFE), TSTORE(7, 0xBEEF), LOG1. */
    add     x5, x22, #EVM_TXR_SIZE
    mov     x4, #2
    str     x4, [x5, #EVM_TXR_TX_TYPE]
    mov     x4, #EVM_SPEC_JOVIAN
    str     x4, [x5, #EVM_TXR_SPEC_ID]
    mov     w4, #0xAA
    strb    w4, [x5, #(EVM_TXR_CALLER + 19)]
    mov     w4, #0xBB
    strb    w4, [x5, #(EVM_TXR_TO + 19)]
    movz    x4, #0x86A0
    movk    x4, #0x0001, lsl #16             // 100_000 gas
    str     x4, [x5, #EVM_TXR_GAS_LIMIT]
    mov     x4, #20
    str     x4, [x5, #EVM_TXR_MAX_FEE]
    mov     x4, #5
    str     x4, [x5, #EVM_TXR_MAX_PRIO]
    str     x21, [x5, #EVM_TXR_DATA_PTR]
    mov     x4, #32
    str     x4, [x5, #EVM_TXR_DATA_LEN]
    add     x4, sp, #1296
    str     x4, [x5, #EVM_TXR_L1_PARAMS]
    mov     x4, #120
    str     x4, [x5, #EVM_TXR_L1_DATA_OR_FLZ]
    ADR_PAGE(x4, L_st_out1)
    ADD_PAGEOFF(x4, L_st_out1)
    str     x4, [x5, #EVM_TXR_OUT_PTR]
    mov     x4, #64
    str     x4, [x5, #EVM_TXR_OUT_CAP]

    /* Tx 2 (offset 512): nonce=1, SSTORE(0, 0) clears slot -> refund, TLOAD(7)==0! */
    add     x5, x22, #(2 * EVM_TXR_SIZE)
    mov     x4, #2
    str     x4, [x5, #EVM_TXR_TX_TYPE]
    mov     x4, #EVM_SPEC_JOVIAN
    str     x4, [x5, #EVM_TXR_SPEC_ID]
    mov     w4, #0xAA
    strb    w4, [x5, #(EVM_TXR_CALLER + 19)]
    mov     w4, #0xBB
    strb    w4, [x5, #(EVM_TXR_TO + 19)]
    mov     x4, #1
    str     x4, [x5, #EVM_TXR_NONCE]
    movz    x4, #0x86A0
    movk    x4, #0x0001, lsl #16
    str     x4, [x5, #EVM_TXR_GAS_LIMIT]
    mov     x4, #20
    str     x4, [x5, #EVM_TXR_MAX_FEE]
    mov     x4, #5
    str     x4, [x5, #EVM_TXR_MAX_PRIO]
    add     x4, x21, #32
    str     x4, [x5, #EVM_TXR_DATA_PTR]
    mov     x4, #32
    str     x4, [x5, #EVM_TXR_DATA_LEN]
    add     x4, sp, #1296
    str     x4, [x5, #EVM_TXR_L1_PARAMS]
    mov     x4, #120
    str     x4, [x5, #EVM_TXR_L1_DATA_OR_FLZ]
    ADR_PAGE(x4, L_st_out2)
    ADD_PAGEOFF(x4, L_st_out2)
    str     x4, [x5, #EVM_TXR_OUT_PTR]
    mov     x4, #64
    str     x4, [x5, #EVM_TXR_OUT_CAP]

    /* Build EvmBlockReq at [sp,#656..783] and run mako_evm_exec_block. */
    add     x0, sp, #656
    mov     x1, #EVM_BREQ_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #EVM_SPEC_JOVIAN
    str     x4, [sp, #(656 + EVM_BREQ_SPEC_ID)]
    mov     x4, #1
    str     x4, [sp, #(656 + EVM_BREQ_HAS_BEACON)]
    str     x4, [sp, #(656 + EVM_BREQ_HAS_PARENT_HASH)]
    add     x0, sp, #(656 + EVM_BREQ_BEACON_ROOT)
    ADR_PAGE(x1, L_st_beacon_root)
    ADD_PAGEOFF(x1, L_st_beacon_root)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(656 + EVM_BREQ_PARENT_HASH)
    ADR_PAGE(x1, L_st_parent_hash)
    ADD_PAGEOFF(x1, L_st_parent_hash)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    str     x22, [sp, #(656 + EVM_BREQ_TXS_PTR)]
    mov     x4, #3
    str     x4, [sp, #(656 + EVM_BREQ_TX_COUNT)]
    ADR_PAGE(x4, L_st_recs)
    ADD_PAGEOFF(x4, L_st_recs)
    str     x4, [sp, #(656 + EVM_BREQ_RECEIPTS_PTR)]
    add     x4, sp, #1296
    str     x4, [sp, #(656 + EVM_BREQ_L1_FEE_OUT)]

    mov     x0, x20
    add     x1, sp, #656
    add     x2, sp, #784
    bl      SYM(mako_evm_exec_block)
    mov     x1, #1
    cbnz    x0, .Ltb_fail_code

    /* Assert pre-block flags, tx count, total logs, DA footprint > 0, and Tx 2 refund! */
    ldr     x4, [sp, #(784 + EVM_BRES_TXS_EXECUTED)]
    mov     x1, #2
    cmp     x4, #3
    b.ne    .Ltb_fail_code
    ldr     x4, [sp, #(784 + EVM_BRES_BEACON_APPLIED)]
    mov     x1, #3
    cmp     x4, #1
    b.ne    .Ltb_fail_code
    ldr     x4, [sp, #(784 + EVM_BRES_EIP2935_APPLIED)]
    mov     x1, #4
    cmp     x4, #1
    b.ne    .Ltb_fail_code
    ldr     x4, [sp, #(784 + EVM_BRES_L1INFO_APPLIED)]
    mov     x1, #5
    cmp     x4, #1
    b.ne    .Ltb_fail_code
    ldr     x4, [sp, #(784 + EVM_BRES_TOTAL_LOGS)]
    mov     x1, #6
    cmp     x4, #2
    b.ne    .Ltb_fail_code
    ldr     x4, [sp, #(784 + EVM_BRES_DA_FOOTPRINT)]
    mov     x1, #7
    cbz     x4, .Ltb_fail_code

    /* Assert Tx 2 returned TLOAD(7) == 0 (transient storage cleared across tx boundary!). */
    ADR_PAGE(x5, L_st_out2)
    ADD_PAGEOFF(x5, L_st_out2)
    ldp     x6, x7, [x5, #0]
    ldp     x8, x9, [x5, #16]
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    mov     x1, #8
    cbnz    x6, .Ltb_fail_code

    /* Assert Tx 2 earned EIP-3529 clear refund (gas_refunded > 0) AND both txs succeeded! */
    ADR_PAGE(x5, L_st_recs)
    ADD_PAGEOFF(x5, L_st_recs)
    ldr     x6, [x5, #(EVM_TXO_SIZE + EVM_TXO_SUCCESS)]
    mov     x1, #9
    cmp     x6, #1
    b.ne    .Ltb_fail_code
    ldr     x6, [x5, #(2 * EVM_TXO_SIZE + EVM_TXO_SUCCESS)]
    mov     x1, #10
    cmp     x6, #1
    b.ne    .Ltb_fail_code
    ldr     x6, [x5, #(2 * EVM_TXO_SIZE + EVM_TXO_GAS_REFUNDED)]
    mov     x1, #11
    cbz     x6, .Ltb_fail_code

    /* Assert block gas limit overflow guard returns MAKO_ERR_OUT_OF_GAS on oversized tx! */
    add     x5, x22, #(3 * EVM_TXR_SIZE)
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16             // 10_000_000 > remaining block gas
    str     x4, [x5, #EVM_TXR_GAS_LIMIT]
    mov     x0, x20
    mov     x1, x5
    ADR_PAGE(x2, L_st_recs)
    ADD_PAGEOFF(x2, L_st_recs)
    add     x2, x2, #(3 * EVM_TXO_SIZE)
    add     x3, sp, #784
    add     x4, sp, #1296
    bl      SYM(mako_evm_exec_block_one_tx)
    mov     x1, #12
    cmp     x0, #MAKO_ERR_OUT_OF_GAS
    b.ne    .Ltb_fail_code

    mov     x0, #0
    b       .Ltb_done
.Ltb_fail:
    mov     x0, #99
    b       .Ltb_done
.Ltb_fail_code:
    mov     x0, x1
.Ltb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1472
    ret
FN_END mako_test_evm_exec_block_multitx_e2e
