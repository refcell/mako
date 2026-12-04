/* Pre-block system calls (EIP-4788, EIP-2935, OP-Stack L1Block) & multi-tx block executor.
 * Pure AArch64, static-arena, non-recursive, 100% Z3 formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"
#include "../../consensus/consensus.inc"

SECTION_RODATA
.balign 8
/* EIP-4788 BEACON_ROOTS_ADDRESS: 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02. */
L_evm_addr_beacon_root:
    .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31
    .byte 0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02

.balign 8
/* EIP-2935 HISTORY_STORAGE_ADDRESS: 0x0000F90827F1C53a10cb7A02335B175320002935. */
L_evm_addr_history_storage:
    .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb
    .byte 0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35

.balign 8
/* OP-Stack L1Block predeploy: 0x4200000000000000000000000000000000000015. */
L_evm_addr_l1block:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x15

.balign 8
/* OP-Stack System DEPOSITOR_ACCOUNT: 0xDeaDDEaDDeAdDeAdDEAdDEaddeAddEAdDEAd0001. */
L_evm_addr_depositor:
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x01
.text

/* void mako_evm_slot_set_committed(EvmSlotEntry *se, const U256 *val).
 * Writes val to both se->original and se->current, keeping se->flags cold (0). */
FN_BEGIN mako_evm_slot_set_committed
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    str     xzr, [x0, #EVM_SE_FLAGS]
    stp     x2, x3, [x0, #EVM_SE_ORIGINAL]
    stp     x4, x5, [x0, #(EVM_SE_ORIGINAL + 16)]
    stp     x2, x3, [x0, #EVM_SE_CURRENT]
    stp     x4, x5, [x0, #(EVM_SE_CURRENT + 16)]
    ret
FN_END mako_evm_slot_set_committed

/* void mako_evm_acct_mark_exists(EvmAcctEntry *ae). Sets EVM_AF_EXISTS without warming. */
FN_BEGIN mako_evm_acct_mark_exists
    ldr     x1, [x0, #EVM_AE_FLAGS]
    orr     x1, x1, #EVM_AF_EXISTS
    str     x1, [x0, #EVM_AE_FLAGS]
    ret
FN_END mako_evm_acct_mark_exists

/* i64 mako_evm_sys_ensure_acct(EvmState *st, const u8 addr[20]) -> MAKO_OK | err. */
FN_BEGIN mako_evm_sys_ensure_acct
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x2, sp, #32
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lsea_ret
    ldr     x1, [sp, #32]
    ldr     x2, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x2, x1, lsl #7
    bl      SYM(mako_evm_acct_mark_exists)
    mov     x0, #MAKO_OK
.Lsea_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_sys_ensure_acct

/* i64 mako_evm_sys_set_slot(EvmState *st, const u8 addr[20], const U256 *k, const U256 *v). */
FN_BEGIN mako_evm_sys_set_slot
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    add     x3, sp, #32
    bl      SYM(mako_evm_state_get_slot)
    cbnz    x0, .Lsss_ret
    ldr     x1, [sp, #32]
    ldr     x2, [x19, #EVM_ST_SLOTS_PTR]
    add     x0, x2, x1, lsl #7
    mov     x1, x20
    bl      SYM(mako_evm_slot_set_committed)
    mov     x0, #MAKO_OK
.Lsss_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_sys_set_slot

/* i64 mako_evm_sys_eip4788(EvmState *st, u64 timestamp, const u8 beacon_root[32]) -> err.
 * Writes BEACON_ROOTS ring slots: [ts % 8191] = ts, [(ts % 8191) + 8191] = beacon_root. */
FN_BEGIN mako_evm_sys_eip4788
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = key U256, [sp,#80..111] = val U256. */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x1, L_evm_addr_beacon_root)
    ADD_PAGEOFF(x1, L_evm_addr_beacon_root)
    bl      SYM(mako_evm_sys_ensure_acct)
    cbnz    x0, .L4788_ret
    mov     x3, #EVM_SYS_RING_WINDOW
    udiv    x4, x20, x3
    msub    x22, x4, x3, x20                 // x22 = ts % 8191
    stp     x22, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     x20, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    ADR_PAGE(x1, L_evm_addr_beacon_root)
    ADD_PAGEOFF(x1, L_evm_addr_beacon_root)
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .L4788_ret
    mov     x3, #EVM_SYS_RING_WINDOW
    add     x22, x22, x3
    str     x22, [sp, #48]
    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    ADR_PAGE(x1, L_evm_addr_beacon_root)
    ADD_PAGEOFF(x1, L_evm_addr_beacon_root)
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
.L4788_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_sys_eip4788

/* i64 mako_evm_sys_eip2935(EvmState *st, u64 block_number, const u8 parent_hash[32]) -> err.
 * If block_number > 0, writes HISTORY_STORAGE slot[(block_number - 1) % 8191] = parent_hash. */
FN_BEGIN mako_evm_sys_eip2935
    cbz     x1, .L2935_zero
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    sub     x20, x1, #1
    mov     x21, x2
    ADR_PAGE(x1, L_evm_addr_history_storage)
    ADD_PAGEOFF(x1, L_evm_addr_history_storage)
    bl      SYM(mako_evm_sys_ensure_acct)
    cbnz    x0, .L2935_ret
    mov     x3, #EVM_SYS_RING_WINDOW
    udiv    x4, x20, x3
    msub    x5, x4, x3, x20                  // x5 = (block_number - 1) % 8191
    stp     x5, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    ADR_PAGE(x1, L_evm_addr_history_storage)
    ADD_PAGEOFF(x1, L_evm_addr_history_storage)
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
.L2935_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.L2935_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_sys_eip2935

/* i64 mako_evm_sys_l1block_write_core(
 *     EvmState *st, const u8 l1addr[20], const L1BlockInfoData *info, u64 variant) -> err.
 * Writes canonical OP-Stack L1Block slots 0..4 (num|time, basefee, hash, seq|scalars, batcher). */
FN_BEGIN mako_evm_sys_l1block_write_core
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = key, [sp,#80..111] = val, [sp,#112..143] = scratch32. */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    /* Slot 0: w0=number, w1=time. */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ldp     x4, x5, [x21, #L1INFO_NUMBER]
    stp     x4, x5, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ll1c_ret
    /* Slot 1: basefee. */
    mov     x4, #1
    str     x4, [sp, #48]
    ldr     x5, [x21, #L1INFO_BASE_FEE]
    stp     x5, xzr, [sp, #80]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ll1c_ret
    /* Slot 2: block_hash (BE -> U256). */
    mov     x4, #2
    str     x4, [sp, #48]
    add     x0, sp, #80
    add     x1, x21, #L1INFO_BLOCK_HASH
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ll1c_ret
    /* Slot 3: w0=seq_num, w1=(base_scalar<<32)|blob_scalar if Ecotone+, else 0. */
    mov     x4, #3
    str     x4, [sp, #48]
    ldr     x5, [x21, #L1INFO_SEQ_NUM]
    mov     x6, #0
    cbz     x22, .Ll1c_s3_store
    ldr     w7, [x21, #L1INFO_BASE_FEE_SCALAR]
    ldr     w8, [x21, #L1INFO_BLOB_BASE_FEE_SCALAR]
    orr     x6, x8, x7, lsl #32
.Ll1c_s3_store:
    stp     x5, x6, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ll1c_ret
    /* Slot 4: batcherHash = 0x00*12 || batcher_addr[20] (BE -> U256). */
    mov     x4, #4
    str     x4, [sp, #48]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #124
    add     x1, x21, #L1INFO_BATCHER_ADDR
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
.Ll1c_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_sys_l1block_write_core

/* i64 mako_evm_sys_l1block_write_fees(
 *     EvmState *st, const u8 l1addr[20], const L1BlockInfoData *info, u64 variant) -> err.
 * Writes Bedrock slots 5/6 or Ecotone+ slot 7 and Isthmus/Jovian packed slot 8. */
FN_BEGIN mako_evm_sys_l1block_write_fees
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = key, [sp,#80..111] = val. */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    cbnz    x22, .Ll1f_eco_plus
    /* Bedrock: slot 5 = overhead, slot 6 = scalar. */
    mov     x4, #5
    str     x4, [sp, #48]
    add     x0, sp, #80
    add     x1, x21, #L1INFO_OVERHEAD
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ll1f_ret
    mov     x4, #6
    str     x4, [sp, #48]
    add     x0, sp, #80
    add     x1, x21, #L1INFO_SCALAR
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    b       .Ll1f_ret
.Ll1f_eco_plus:
    /* Ecotone+: slot 7 = blobBaseFee (w0=lo, w1=hi). */
    mov     x4, #7
    str     x4, [sp, #48]
    ldp     x5, x6, [x21, #L1INFO_BLOB_BASE_FEE_HI]  // x5=hi, x6=lo
    stp     x6, x5, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ll1f_ret
    cmp     x22, #MAKO_L1INFO_ISTHMUS
    b.lo    .Ll1f_ret
    /* Isthmus/Jovian: slot 8 = opConst (w0) | opScalar (w1[31:0]) | daScalar (w1[47:32]). */
    mov     x4, #8
    str     x4, [sp, #48]
    ldr     x5, [x21, #L1INFO_OP_FEE_CONST]
    ldr     w6, [x21, #L1INFO_OP_FEE_SCALAR]
    mov     x7, #0
    cmp     x22, #MAKO_L1INFO_JOVIAN
    b.lo    .Ll1f_s8_pack
    ldrh    w7, [x21, #L1INFO_DA_FOOTPRINT_SCALAR]
.Ll1f_s8_pack:
    orr     x6, x6, x7, lsl #32
    stp     x5, x6, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_sys_set_slot)
.Ll1f_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_sys_l1block_write_fees

/* void mako_evm_l1info_to_fee_params(
 *     const L1BlockInfoData *info, u64 variant, EvmL1FeeParams *out).
 * Pure zero-spill leaf translating decoded L1BlockInfoData into EvmL1FeeParams (88B). */
FN_BEGIN mako_evm_l1info_to_fee_params
    /* Hoist ALL loads from info before writing to out. */
    ldr     x3, [x0, #L1INFO_BASE_FEE]
    cbnz    x1, .Lltf_eco
    ldr     x4, [x0, #(L1INFO_OVERHEAD + 24)]
    ldr     x5, [x0, #(L1INFO_SCALAR + 24)]
    rev     x4, x4
    rev     x5, x5
    stp     x3, x4, [x2, #EVM_L1F_BASE_FEE]
    stp     x5, xzr, [x2, #EVM_L1F_BASE_SCALAR]
    stp     xzr, xzr, [x2, #EVM_L1F_BLOB_SCALAR]
    stp     xzr, xzr, [x2, #EVM_L1F_OP_CONST]
    stp     xzr, xzr, [x2, #EVM_L1F_EMPTY_ECOTONE]
    str     xzr, [x2, #80]
    ret
.Lltf_eco:
    ldr     w5, [x0, #L1INFO_BASE_FEE_SCALAR]
    ldr     x6, [x0, #L1INFO_BLOB_BASE_FEE_LO]
    ldr     w7, [x0, #L1INFO_BLOB_BASE_FEE_SCALAR]
    mov     x8, #0
    mov     x9, #0
    mov     x10, #0
    cmp     x1, #MAKO_L1INFO_ISTHMUS
    b.lo    .Lltf_store
    ldr     w8, [x0, #L1INFO_OP_FEE_SCALAR]
    ldr     x9, [x0, #L1INFO_OP_FEE_CONST]
    cmp     x1, #MAKO_L1INFO_JOVIAN
    b.lo    .Lltf_store
    ldrh    w10, [x0, #L1INFO_DA_FOOTPRINT_SCALAR]
.Lltf_store:
    orr     x11, x5, x7
    cmp     x11, #0
    cset    x11, eq
    stp     x3, xzr, [x2, #EVM_L1F_BASE_FEE]
    stp     x5, x6, [x2, #EVM_L1F_BASE_SCALAR]
    stp     x7, x8, [x2, #EVM_L1F_BLOB_SCALAR]
    stp     x9, x10, [x2, #EVM_L1F_OP_CONST]
    stp     x11, xzr, [x2, #EVM_L1F_EMPTY_ECOTONE]
    str     xzr, [x2, #80]
    ret
FN_END mako_evm_l1info_to_fee_params

/* i64 mako_evm_sys_apply_l1_attrs(
 *     EvmState *st, const u8 *cd, u64 cd_len, EvmL1FeeParams *fee_out) -> MAKO_OK | err. */
FN_BEGIN mako_evm_sys_apply_l1_attrs
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..239] = L1BlockInfoData (192B). */
    mov     x19, x0
    mov     x20, x3
    add     x0, sp, #48
    bl      SYM(mako_l1info_decode_calldata)
    tbnz    x0, #63, .Lala_ret
    mov     x21, x0                          // variant (0..3)
    mov     x0, x19
    ADR_PAGE(x1, L_evm_addr_l1block)
    ADD_PAGEOFF(x1, L_evm_addr_l1block)
    bl      SYM(mako_evm_sys_ensure_acct)
    cbnz    x0, .Lala_ret
    mov     x0, x19
    ADR_PAGE(x1, L_evm_addr_l1block)
    ADD_PAGEOFF(x1, L_evm_addr_l1block)
    add     x2, sp, #48
    mov     x3, x21
    bl      SYM(mako_evm_sys_l1block_write_core)
    cbnz    x0, .Lala_ret
    mov     x0, x19
    ADR_PAGE(x1, L_evm_addr_l1block)
    ADD_PAGEOFF(x1, L_evm_addr_l1block)
    add     x2, sp, #48
    mov     x3, x21
    bl      SYM(mako_evm_sys_l1block_write_fees)
    cbnz    x0, .Lala_ret
    cbz     x20, .Lala_ok
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_evm_l1info_to_fee_params)
.Lala_ok:
    mov     x0, #MAKO_OK
.Lala_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_evm_sys_apply_l1_attrs

/* void mako_evm_state_reset_accts_tx(EvmState *st).
 * Clears per-tx account flags (WARM/CREATED/SELFDESTRUCT), preserving EVM_AF_EXISTS. */
FN_BEGIN mako_evm_state_reset_accts_tx
    ldr     x1, [x0, #EVM_ST_ACCTS_PTR]
    ldr     x2, [x0, #EVM_ST_ACCTS_LEN]
    mov     x3, #0
.Lrat_loop:
    cmp     x3, x2
    b.hs    .Lrat_done
    add     x4, x1, x3, lsl #7
    ldr     x5, [x4, #EVM_AE_FLAGS]
    and     x5, x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]
    add     x3, x3, #1
    b       .Lrat_loop
.Lrat_done:
    ret
FN_END mako_evm_state_reset_accts_tx

/* void mako_evm_state_reset_slots_tx(EvmState *st).
 * Commits slots[i].current -> slots[i].original and clears EIP-2929 WARM flag. */
FN_BEGIN mako_evm_state_reset_slots_tx
    ldr     x1, [x0, #EVM_ST_SLOTS_PTR]
    ldr     x2, [x0, #EVM_ST_SLOTS_LEN]
    mov     x3, #0
.Lrst_loop:
    cmp     x3, x2
    b.hs    .Lrst_done
    add     x4, x1, x3, lsl #7
    ldp     x5, x6, [x4, #EVM_SE_CURRENT]
    ldp     x7, x8, [x4, #(EVM_SE_CURRENT + 16)]
    str     xzr, [x4, #EVM_SE_FLAGS]
    stp     x5, x6, [x4, #EVM_SE_ORIGINAL]
    stp     x7, x8, [x4, #(EVM_SE_ORIGINAL + 16)]
    add     x3, x3, #1
    b       .Lrst_loop
.Lrst_done:
    ret
FN_END mako_evm_state_reset_slots_tx

/* void mako_evm_state_commit_tx(EvmState *st).
 * Finalizes per-tx boundary: clears journal & EIP-1153 transient storage, resets warm/orig. */
FN_BEGIN mako_evm_state_commit_tx
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_evm_state_reset_accts_tx)
    mov     x0, x19
    bl      SYM(mako_evm_state_reset_slots_tx)
    mov     x1, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x1, #EVM_ST_TRANS_LEN]
    str     xzr, [x1, #EVM_ST_JRN_LEN]
    ret
FN_END mako_evm_state_commit_tx

/* void mako_evm_bloom_or_inplace(u8 dst[256], const u8 src[256]).
 * Bitwise-ORs 256-byte LogsBloom src into dst (32 x 8-byte words). */
FN_BEGIN mako_evm_bloom_or_inplace
    mov     x2, #0
.Lbo_loop:
    cmp     x2, #32
    b.hs    .Lbo_done
    ldr     x3, [x0, x2, lsl #3]
    ldr     x4, [x1, x2, lsl #3]
    orr     x3, x3, x4
    str     x3, [x0, x2, lsl #3]
    add     x2, x2, #1
    b       .Lbo_loop
.Lbo_done:
    ret
FN_END mako_evm_bloom_or_inplace

/* u64 mako_evm_is_l1_info_tx(const EvmTxExecReq *tx) -> 1 if OP-Stack L1Block attrs deposit. */
FN_BEGIN mako_evm_is_l1_info_tx
    ldr     x1, [x0, #EVM_TXR_TX_TYPE]
    cmp     x1, #EVM_TX_TYPE_DEPOSIT
    b.ne    .Lili_no
    ldr     x1, [x0, #EVM_TXR_IS_CREATE]
    cbnz    x1, .Lili_no
    ldr     x1, [x0, #EVM_TXR_DATA_LEN]
    cmp     x1, #4
    b.lo    .Lili_no
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x0, x19, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_evm_addr_depositor)
    ADD_PAGEOFF(x1, L_evm_addr_depositor)
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lili_ret0
    add     x0, x19, #EVM_TXR_TO
    ADR_PAGE(x1, L_evm_addr_l1block)
    ADD_PAGEOFF(x1, L_evm_addr_l1block)
    bl      SYM(mako_addr_eq)
    b       .Lili_done
.Lili_ret0:
    mov     x0, #0
.Lili_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lili_no:
    mov     x0, #0
    ret
FN_END mako_evm_is_l1_info_tx

/* i64 mako_evm_exec_pre_block(EvmHost *host, const EvmBlockReq *breq, EvmBlockRes *bres).
 * Applies EIP-4788 (Ecotone+) and EIP-2935 (Isthmus+) pre-block system contract updates. */
FN_BEGIN mako_evm_exec_pre_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // breq
    mov     x21, x2                          // bres
    mov     x23, #0                          // beacon_applied
    mov     x24, #0                          // eip2935_applied
    ldr     x22, [x20, #EVM_BREQ_SPEC_ID]
    ldr     x2, [x20, #EVM_BREQ_UPGRADE_FLAGS]
    cbz     x2, .Lepb_4788
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    mov     x1, x22
    bl      SYM(mako_evm_apply_upgrade_transitions)
    cbnz    x0, .Lepb_err
.Lepb_4788:
    cmp     x22, #EVM_SPEC_ECOTONE
    b.lo    .Lepb_2935
    ldr     x3, [x20, #EVM_BREQ_HAS_BEACON]
    cbz     x3, .Lepb_2935
    ldr     x4, [x19, #EVM_H_ENV_PTR]
    ldr     x1, [x4, #EVM_ENV_NUMBER]
    cbz     x1, .Lepb_2935
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    ldr     x1, [x4, #EVM_ENV_TIMESTAMP]
    add     x2, x20, #EVM_BREQ_BEACON_ROOT
    bl      SYM(mako_evm_sys_eip4788)
    cbnz    x0, .Lepb_err
    mov     x23, #1
.Lepb_2935:
    cmp     x22, #EVM_SPEC_ISTHMUS
    b.lo    .Lepb_ok
    ldr     x3, [x20, #EVM_BREQ_HAS_PARENT_HASH]
    cbz     x3, .Lepb_ok
    ldr     x4, [x19, #EVM_H_ENV_PTR]
    ldr     x1, [x4, #EVM_ENV_NUMBER]
    cbz     x1, .Lepb_ok
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    add     x2, x20, #EVM_BREQ_PARENT_HASH
    bl      SYM(mako_evm_sys_eip2935)
    cbnz    x0, .Lepb_err
    mov     x24, #1
.Lepb_ok:
    mov     x1, x21
    mov     x2, x23
    mov     x3, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x2, x3, [x1, #EVM_BRES_BEACON_APPLIED]
    mov     x0, #MAKO_OK
    ret
.Lepb_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_exec_pre_block

/* i64 mako_evm_block_acct_tx(
 *     EvmHost *host, const EvmTxExecReq *tx, const EvmTxExecRes *rec,
 *     EvmBlockRes *bres, const EvmL1FeeParams *l1_out) -> MAKO_OK | MAKO_ERR_OUT_OF_GAS. */
FN_BEGIN mako_evm_block_acct_tx
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // tx
    mov     x21, x2                          // rec
    mov     x22, x3                          // bres
    mov     x23, x4                          // l1_out
    /* Jovian DA footprint accounting for non-deposit txs when l1_out != NULL. */
    mov     x10, #0                          // tx_da_fp
    cbz     x23, .Lbat_commit
    ldr     x3, [x20, #EVM_TXR_SPEC_ID]
    cmp     x3, #EVM_SPEC_JOVIAN
    b.lo    .Lbat_commit
    ldr     x4, [x20, #EVM_TXR_TX_TYPE]
    cmp     x4, #EVM_TX_TYPE_DEPOSIT
    b.eq    .Lbat_commit
    ldr     x0, [x20, #EVM_TXR_L1_DATA_OR_FLZ]
    ldr     x1, [x23, #EVM_L1F_DA_SCALAR]
    bl      SYM(mako_evm_jovian_da_footprint)
    mov     x10, x0
.Lbat_commit:
    /* Validate DA footprint against block gas limit BEFORE mutating bres (incl. bloom). */
    ldr     x2, [x22, #EVM_BRES_DA_FOOTPRINT]
    adds    x24, x2, x10
    b.cs    .Lbat_oog
    ldr     x3, [x19, #EVM_H_ENV_PTR]
    ldr     x4, [x3, #EVM_ENV_GASLIMIT]
    cmp     x24, x4
    b.hi    .Lbat_oog
    /* Safe to commit: OR tx receipt bloom into block bloom, then update counters. */
    add     x0, x22, #EVM_BRES_BLOOM
    add     x1, x21, #EVM_TXO_BLOOM
    bl      SYM(mako_evm_bloom_or_inplace)
    ldr     x5, [x22, #EVM_BRES_TXS_EXECUTED]
    add     x5, x5, #1
    ldr     x6, [x22, #EVM_BRES_GAS_USED]
    ldr     x7, [x21, #EVM_TXO_GAS_USED]
    add     x6, x6, x7
    ldr     x8, [x22, #EVM_BRES_TOTAL_LOGS]
    ldr     x9, [x21, #EVM_TXO_LOG_COUNT]
    add     x8, x8, x9
    mov     x1, x22
    mov     x2, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x5, x6, [x1, #EVM_BRES_TXS_EXECUTED]
    stp     x2, x8, [x1, #EVM_BRES_DA_FOOTPRINT]
    mov     x0, #MAKO_OK
    ret
.Lbat_oog:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_block_acct_tx

/* i64 mako_evm_exec_block_one_tx(
 *     EvmHost *host, const EvmTxExecReq *tx, EvmTxExecRes *rec,
 *     EvmBlockRes *bres, EvmL1FeeParams *l1_out) -> MAKO_OK | err. */
FN_BEGIN mako_evm_exec_block_one_tx
    ldr     x5, [x3, #EVM_BRES_GAS_USED]
    ldr     x6, [x1, #EVM_TXR_GAS_LIMIT]
    adds    x5, x5, x6
    b.cs    .Lbot_oog
    ldr     x7, [x0, #EVM_H_ENV_PTR]
    ldr     x8, [x7, #EVM_ENV_GASLIMIT]
    cmp     x5, x8
    b.hi    .Lbot_oog
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // tx
    mov     x21, x2                          // rec
    mov     x22, x3                          // bres
    mov     x23, x4                          // l1_out
    mov     x24, #0                          // is_l1info
    mov     x0, x20
    bl      SYM(mako_evm_is_l1_info_tx)
    cbz     x0, .Lbot_run_tx
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    ldr     x1, [x20, #EVM_TXR_DATA_PTR]
    ldr     x2, [x20, #EVM_TXR_DATA_LEN]
    mov     x3, x23
    bl      SYM(mako_evm_sys_apply_l1_attrs)
    cbnz    x0, .Lbot_ret
    mov     x24, #1
.Lbot_run_tx:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lbot_ret
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_state_commit_tx)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_evm_block_acct_tx)
    cbnz    x0, .Lbot_ret
    cbz     x24, .Lbot_ret
    mov     x1, x22
    mov     x2, #1
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1, #EVM_BRES_L1INFO_APPLIED]
    mov     x0, #MAKO_OK
    ret
.Lbot_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbot_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_exec_block_one_tx

/* i64 mako_evm_exec_block(EvmHost *host, const EvmBlockReq *breq, EvmBlockRes *bres) -> err.
 * Executes pre-block system calls (EIP-4788, EIP-2935), OP-Stack L1Block sync, and all txs. */
FN_BEGIN mako_evm_exec_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          // host
    mov     x20, x1                          // breq
    mov     x21, x2                          // bres
    mov     x0, x21
    mov     x1, #EVM_BRES_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_exec_pre_block)
    cbnz    x0, .Leb_ret
    ldr     x22, [x20, #EVM_BREQ_TX_COUNT]
    ldr     x23, [x20, #EVM_BREQ_TXS_PTR]
    ldr     x24, [x20, #EVM_BREQ_RECEIPTS_PTR]
    ldr     x25, [x20, #EVM_BREQ_L1_FEE_OUT]
    mov     x26, #0
.Leb_loop:
    cmp     x26, x22
    b.hs    .Leb_ok
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, x21
    mov     x4, x25
    bl      SYM(mako_evm_exec_block_one_tx)
    cbnz    x0, .Leb_ret
    add     x23, x23, #EVM_TXR_SIZE
    add     x24, x24, #EVM_TXO_SIZE
    add     x26, x26, #1
    b       .Leb_loop
.Leb_ok:
    mov     x0, #MAKO_OK
.Leb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_exec_block
