/*
 * src/common/consensus/base_tx.S — Base AA transaction (type 0x79 / EIP-8430)
 * intrinsic gas (EIP-2028/3860/7623/8430) & ERC-7201 2D nonce manager slots.
 *
 * Matches base/base crates/common/base-tx/src/{schedule,intrinsic,nonce}.rs.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

        .balign 8
/* ERC-7201 root for "base.nonce_manager" (field 0):
 * 0x9d3ea32ad25774a46482ebbae019e8da4242109d164d324a59aa787515b9fe00 */
.globl SYM(mako_btx_nonces_base_slot)
SYM(mako_btx_nonces_base_slot):
        .byte 0x9d, 0x3e, 0xa3, 0x2a, 0xd2, 0x57, 0x74, 0xa4
        .byte 0x64, 0x82, 0xeb, 0xba, 0xe0, 0x19, 0xe8, 0xda
        .byte 0x42, 0x42, 0x10, 0x9d, 0x16, 0x4d, 0x32, 0x4a
        .byte 0x59, 0xaa, 0x78, 0x75, 0x15, 0xb9, 0xfe, 0x00

        .balign 8
/* ERC-7201 field 1 (expiring_nonce_seen): root + 1. */
.globl SYM(mako_btx_expiring_base_slot)
SYM(mako_btx_expiring_base_slot):
        .byte 0x9d, 0x3e, 0xa3, 0x2a, 0xd2, 0x57, 0x74, 0xa4
        .byte 0x64, 0x82, 0xeb, 0xba, 0xe0, 0x19, 0xe8, 0xda
        .byte 0x42, 0x42, 0x10, 0x9d, 0x16, 0x4d, 0x32, 0x4a
        .byte 0x59, 0xaa, 0x78, 0x75, 0x15, 0xb9, 0xfe, 0x01

.text

/* --------------------------------------------------------------------------
 * mako_btx_count_zero_bytes(const u8 *buf, u64 len) -> u64
 * Counts exact number of 0x00 bytes in buf[0..len).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_count_zero_bytes
        mov     x2, #0                  /* idx */
        mov     x3, #0                  /* zeros */
.Lbtx_cz_loop:
        cmp     x2, x1
        b.hs    .Lbtx_cz_done
        ldrb    w4, [x0, x2]
        cmp     w4, #0
        cinc    x3, x3, eq
        add     x2, x2, #1
        b       .Lbtx_cz_loop
.Lbtx_cz_done:
        mov     x0, x3
        ret
FN_END mako_btx_count_zero_bytes

/* --------------------------------------------------------------------------
 * mako_btx_data_costs(u64 *out_std, u64 *out_floor, u64 zeros, u64 nonzeros)
 * Exact IntrinsicGas::data_costs_of_counts:
 *   std   = sat_add(sat_mul(zeros, 4), sat_mul(nonzeros, 16))
 *   toks  = sat_add(zeros, sat_mul(nonzeros, 4))
 *   floor = sat_mul(toks, 10)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_data_costs
        stp     x29, x30, [sp, #-64]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        stp     x23, x24, [sp, #48]
        mov     x19, x0                 /* out_std */
        mov     x20, x1                 /* out_floor */
        mov     x21, x2                 /* zeros */
        mov     x22, x3                 /* nonzeros */

        mov     x0, x21
        mov     x1, #MAKO_BTX_DATA_ZERO
        bl      SYM(mako_sat_mul_u64)
        mov     x23, x0                 /* sat_mul(zeros, 4) */

        mov     x0, x22
        mov     x1, #MAKO_BTX_DATA_NONZERO
        bl      SYM(mako_sat_mul_u64)
        adds    x23, x23, x0
        csinv   x23, x23, xzr, cc       /* standard */

        mov     x0, x22
        mov     x1, #MAKO_BTX_DATA_ZERO
        bl      SYM(mako_sat_mul_u64)
        adds    x0, x21, x0
        csinv   x0, x0, xzr, cc         /* tokens */
        mov     x1, #MAKO_BTX_FLOOR_PER_TOKEN
        bl      SYM(mako_sat_mul_u64)   /* floor */

        str     x23, [x19]
        str     x0, [x20]
        ldp     x23, x24, [sp, #48]
        ldp     x21, x22, [sp, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #64
        ret
FN_END mako_btx_data_costs

/* --------------------------------------------------------------------------
 * mako_btx_nonce_key_cost(const u8 *nonce_key_u256, u64 nonce_seq) -> u64
 * Exact Base AA nonce_key_cost table:
 *   key == 0           -> 0     (PROTOCOL_NONCE_COST)
 *   key == U256::MAX   -> 13000 (NONCE_FREE_COST)
 *   nonce_seq == 0     -> 22100 (NONCE_KEY_FIRST_USE_COST)
 *   else               -> 5000  (NONCE_KEY_EXISTING_COST)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_nonce_key_cost
        ldp     x2, x3, [x0, #0]
        ldp     x4, x5, [x0, #16]
        orr     x6, x2, x3
        orr     x7, x4, x5
        orr     x6, x6, x7
        cbz     x6, .Lbtx_nkc_proto
        and     x6, x2, x3
        and     x7, x4, x5
        and     x6, x6, x7
        mvn     x6, x6
        cbz     x6, .Lbtx_nkc_free
        cbz     x1, .Lbtx_nkc_first
        mov     x0, #MAKO_BTX_NONCE_EXISTING_COST
        ret
.Lbtx_nkc_proto:
        mov     x0, #0
        ret
.Lbtx_nkc_free:
        mov     x0, #MAKO_BTX_NONCE_FREE_COST
        ret
.Lbtx_nkc_first:
        mov     x0, #MAKO_BTX_NONCE_FIRST_USE_COST
        ret
FN_END mako_btx_nonce_key_cost

/* --------------------------------------------------------------------------
 * mako_btx_sender_intrinsic(const MakoBaseTxIntrinsic *g) -> u64
 * Saturating sum of base + payload + nonce_key + value_transfer +
 * account_changes + sender_auth + first_call + sender_account.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_sender_intrinsic
        ldr     x1, [x0, #BTX_GAS_BASE]
        ldr     x2, [x0, #BTX_GAS_PAYLOAD]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_NONCE_KEY]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_VALUE_TRANSFER]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_ACCOUNT_CHANGES]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_SENDER_AUTH]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_FIRST_CALL]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_SENDER_ACCOUNT]
        adds    x0, x1, x2
        csinv   x0, x0, xzr, cc
        ret
FN_END mako_btx_sender_intrinsic

/* --------------------------------------------------------------------------
 * mako_btx_sender_floor(const MakoBaseTxIntrinsic *g) -> u64
 * Exact EIP-7623 sender-side floor: saturating sum of
 * base + sender_auth + first_call + sender_account + value_transfer +
 * payload_floor.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_sender_floor
        ldr     x1, [x0, #BTX_GAS_BASE]
        ldr     x2, [x0, #BTX_GAS_SENDER_AUTH]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_FIRST_CALL]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_SENDER_ACCOUNT]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_VALUE_TRANSFER]
        adds    x1, x1, x2
        csinv   x1, x1, xzr, cc
        ldr     x2, [x0, #BTX_GAS_PAYLOAD_FLOOR]
        adds    x0, x1, x2
        csinv   x0, x0, xzr, cc
        ret
FN_END mako_btx_sender_floor

/* --------------------------------------------------------------------------
 * mako_btx_exec_gas_available(u64 *out_avail, const MakoBaseTxIntrinsic *g,
 *                             u64 gas_limit) -> i64
 * Checked gas_limit - sender_intrinsic(g). Returns MAKO_OK or MAKO_ERR_UNDERFLOW.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_exec_gas_available
        stp     x29, x30, [sp, #-32]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        mov     x19, x0
        mov     x20, x2
        mov     x0, x1
        bl      SYM(mako_btx_sender_intrinsic)
        cmp     x20, x0
        b.lo    .Lbtx_ega_uf
        sub     x1, x20, x0
        str     x1, [x19]
        mov     x0, #MAKO_OK
        b       .Lbtx_ega_ret
.Lbtx_ega_uf:
        mov     x0, #MAKO_ERR_UNDERFLOW
.Lbtx_ega_ret:
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #32
        ret
FN_END mako_btx_exec_gas_available

/* --------------------------------------------------------------------------
 * mako_btx_initcode_gas(u64 *out_gas, u64 initcode_len) -> i64
 * EIP-3860 initcode word gas: rejects len > 49152 with MAKO_ERR_BOUNDS, else
 * writes ceil(len / 32) * 2 to *out_gas and returns MAKO_OK.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_initcode_gas
        movz    x2, #MAKO_EIP3860_MAX_INITCODE
        cmp     x1, x2
        b.hi    .Lbtx_ic_oob
        add     x3, x1, #31
        lsr     x3, x3, #5
        lsl     x3, x3, #1
        str     x3, [x0]
        mov     x0, #MAKO_OK
        ret
.Lbtx_ic_oob:
        mov     x0, #MAKO_ERR_BOUNDS
        ret
FN_END mako_btx_initcode_gas

/* --------------------------------------------------------------------------
 * mako_btx_nonce_manager_addr(u8 *out20) -> void
 * Writes NonceManagerSlots::ADDRESS (0x81300000...0000aa01) to out20.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_nonce_manager_addr
        movz    x1, #0x3081
        str     x1, [x0, #0]
        str     xzr, [x0, #8]
        movz    w2, #0x01aa, lsl #16
        str     w2, [x0, #16]
        ret
FN_END mako_btx_nonce_manager_addr

/* --------------------------------------------------------------------------
 * mako_btx_slot_mapping(u8 *out32, const u8 *key32, const u8 *base32) -> void
 * Solidity mapping slot: keccak256(key32[0..32] || base32[0..32]) -> out32.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_slot_mapping
        ldp     x3, x4, [x1, #0]
        ldp     x5, x6, [x1, #16]
        ldp     x7, x8, [x2, #0]
        ldp     x9, x10, [x2, #16]
        stp     x29, x30, [sp, #-96]!
        mov     x29, sp
        stp     x3, x4, [sp, #32]
        stp     x5, x6, [sp, #48]
        stp     x7, x8, [sp, #64]
        stp     x9, x10, [sp, #80]
        add     x1, sp, #32
        mov     x2, #64
        bl      SYM(mako_keccak256)
        ldp     x29, x30, [sp], #96
        ret
FN_END mako_btx_slot_mapping

/* --------------------------------------------------------------------------
 * mako_btx_nonce_slot(u8 *out32, const u8 *account20,
 *                     const u8 *nonce_key_be32) -> i64
 * Matches NonceManagerSlots::nonce_slot(account, nonce_key):
 *   returns MAKO_ERR_INVALID when nonce_key == 0 (protocol nonce in account),
 *   else computes keccak256(nonce_key || keccak256(pad32(account) || BASE0)).
 * Frame (96B): [sp+0..15]=fp/lr, [sp+16..31]=x19,x20,
 *              [sp+32..63]=pad32(account), [sp+64..95]=inner_slot.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_nonce_slot
        ldp     x3, x4, [x2, #0]
        ldp     x5, x6, [x2, #16]
        orr     x3, x3, x4
        orr     x5, x5, x6
        orr     x3, x3, x5
        cbz     x3, .Lbtx_ns_proto
        ldr     x4, [x1, #0]
        ldr     x5, [x1, #8]
        ldr     w6, [x1, #16]
        stp     x29, x30, [sp, #-96]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        mov     x19, x0                 /* out32 */
        mov     x20, x2                 /* nonce_key_be32 */
        str     xzr, [sp, #32]
        str     wzr, [sp, #40]
        str     x4, [sp, #44]
        str     x5, [sp, #52]
        str     w6, [sp, #60]
        add     x0, sp, #64
        add     x1, sp, #32
        ADR_PAGE(x2, SYM(mako_btx_nonces_base_slot))
        ADD_PAGEOFF(x2, SYM(mako_btx_nonces_base_slot))
        bl      SYM(mako_btx_slot_mapping)
        mov     x0, x19
        mov     x1, x20
        add     x2, sp, #64
        bl      SYM(mako_btx_slot_mapping)
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #96
        mov     x0, #MAKO_OK
        ret
.Lbtx_ns_proto:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_btx_nonce_slot

/* --------------------------------------------------------------------------
 * mako_btx_expiring_nonce_slot(u8 *out32, const u8 *replay_id32) -> void
 * Matches NonceManagerSlots::expiring_nonce_seen_slot(replay_id):
 *   keccak256(replay_id32 || EXPIRING_NONCE_SEEN_BASE_SLOT) -> out32.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_btx_expiring_nonce_slot
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        ADR_PAGE(x2, SYM(mako_btx_expiring_base_slot))
        ADD_PAGEOFF(x2, SYM(mako_btx_expiring_base_slot))
        bl      SYM(mako_btx_slot_mapping)
        ldp     x29, x30, [sp], #16
        ret
FN_END mako_btx_expiring_nonce_slot
