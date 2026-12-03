/*
 * src/common/consensus/base_tx_test.S — Unit, ERC-7201 derivation, boundary,
 * and seeded fuzz tests for Base AA intrinsic gas and 2D nonce manager slots.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

        .balign 8
.Lbtx_ns_str:
        .ascii "base.nonce_manager"
        /* length = 18 */

        .balign 8
.Lbtx_addr_a:
        .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa

        .balign 8
.Lbtx_addr_b:
        .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
        .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11

        .balign 8
.Lbtx_sample_bytes:
        .byte 0x00, 0x01, 0x00, 0x00, 0xff, 0x00, 0x42, 0x00
        /* 5 zeros, 3 nonzeros */

        .balign 8
.Lbtx_expect_nm_addr:
        .byte 0x81,0x30,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa,0x01

.text

/* --------------------------------------------------------------------------
 * mako_test_base_tx_intrinsic_and_nonce() -> 0 on pass, nonzero fail code.
 * Frame (384B):
 *   [sp+32..111]   MakoBaseTxIntrinsic (80B)
 *   [sp+112..143]  slot_a (32B)
 *   [sp+144..175]  slot_b (32B)
 *   [sp+176..207]  slot_c (32B)
 *   [sp+208..239]  key32 / u256 (32B)
 *   [sp+240..271]  tmp32 (32B)
 *   [sp+272..295]  addr20 (24B)
 *   [sp+296..311]  out_std, out_floor (16B)
 *   [sp+312..343]  MakoPrng (32B)
 *   [sp+344..375]  fuzz_buf (32B)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_test_base_tx_intrinsic_and_nonce
        sub     sp, sp, #384
        stp     x29, x30, [sp, #0]
        mov     x29, sp
        stp     x19, x20, [sp, #16]

        /* 1. count_zero_bytes on 8-byte sample (5 zeros, 3 nonzeros). */
        ADR_PAGE(x0, .Lbtx_sample_bytes)
        ADD_PAGEOFF(x0, .Lbtx_sample_bytes)
        mov     x1, #8
        bl      SYM(mako_btx_count_zero_bytes)
        cmp     x0, #5
        b.ne    .Ltbx_fail1

        /* 2. data_costs(5, 3): std = 5*4 + 3*16 = 68, floor = (5+12)*10 = 170. */
        add     x0, sp, #296
        add     x1, sp, #304
        mov     x2, #5
        mov     x3, #3
        bl      SYM(mako_btx_data_costs)
        ldr     x0, [sp, #296]
        ldr     x1, [sp, #304]
        cmp     x0, #68
        b.ne    .Ltbx_fail2
        cmp     x1, #170
        b.ne    .Ltbx_fail2

        /* Saturation check: data_costs(U64_MAX, U64_MAX) -> (U64_MAX, U64_MAX). */
        add     x0, sp, #296
        add     x1, sp, #304
        mov     x2, #-1
        mov     x3, #-1
        bl      SYM(mako_btx_data_costs)
        ldr     x0, [sp, #296]
        ldr     x1, [sp, #304]
        cmp     x0, #-1
        b.ne    .Ltbx_fail2
        cmp     x1, #-1
        b.ne    .Ltbx_fail2

        /* 3. nonce_key_cost for all 4 cases: 0, U256::MAX, key=1 seq=0, seq=7. */
        add     x19, sp, #208
        stp     xzr, xzr, [x19, #0]
        stp     xzr, xzr, [x19, #16]
        mov     x0, x19
        mov     x1, #0
        bl      SYM(mako_btx_nonce_key_cost)
        cbnz    x0, .Ltbx_fail3

        mov     x2, #-1
        stp     x2, x2, [x19, #0]
        stp     x2, x2, [x19, #16]
        mov     x0, x19
        mov     x1, #99
        bl      SYM(mako_btx_nonce_key_cost)
        mov     x1, #MAKO_BTX_NONCE_FREE_COST
        cmp     x0, x1
        b.ne    .Ltbx_fail3

        mov     x2, #1
        stp     x2, xzr, [x19, #0]
        stp     xzr, xzr, [x19, #16]
        mov     x0, x19
        mov     x1, #0
        bl      SYM(mako_btx_nonce_key_cost)
        mov     x1, #MAKO_BTX_NONCE_FIRST_USE_COST
        cmp     x0, x1
        b.ne    .Ltbx_fail3

        mov     x0, x19
        mov     x1, #7
        bl      SYM(mako_btx_nonce_key_cost)
        mov     x1, #MAKO_BTX_NONCE_EXISTING_COST
        cmp     x0, x1
        b.ne    .Ltbx_fail3

        /* 4. sender_intrinsic, sender_floor, exec_gas_available. */
        add     x19, sp, #32
        mov     x0, #MAKO_BTX_AA_BASE_COST
        str     x0, [x19, #BTX_GAS_BASE]
        mov     x0, #68
        str     x0, [x19, #BTX_GAS_PAYLOAD]
        mov     x0, #170
        str     x0, [x19, #BTX_GAS_PAYLOAD_FLOOR]
        mov     x0, #MAKO_BTX_COLD_ACCOUNT
        str     x0, [x19, #BTX_GAS_FIRST_CALL]
        str     xzr, [x19, #BTX_GAS_SENDER_ACCOUNT]
        mov     x0, #MAKO_BTX_NONCE_EXISTING_COST
        str     x0, [x19, #BTX_GAS_NONCE_KEY]
        mov     x0, #MAKO_BTX_VALUE_COST
        str     x0, [x19, #BTX_GAS_VALUE_TRANSFER]
        mov     x0, #MAKO_BTX_DELEGATION_DEPOSIT_COST
        str     x0, [x19, #BTX_GAS_ACCOUNT_CHANGES]
        mov     x0, #MAKO_BTX_K1_AUTH_COST
        str     x0, [x19, #BTX_GAS_SENDER_AUTH]
        str     xzr, [x19, #BTX_GAS_PAYER_AUTH]

        /* sender_intrinsic = 12000+68+5000+6000+4600+5100+2600+0 = 35368 */
        mov     x0, x19
        bl      SYM(mako_btx_sender_intrinsic)
        mov     x1, #35368
        cmp     x0, x1
        b.ne    .Ltbx_fail4

        /* sender_floor = 12000+5100+2600+0+6000+170 = 25870 */
        mov     x0, x19
        bl      SYM(mako_btx_sender_floor)
        mov     x1, #25870
        cmp     x0, x1
        b.ne    .Ltbx_fail4

        /* exec_gas_available(40000) -> OK, 4632; exec_gas_available(35367) -> UNDERFLOW. */
        add     x0, sp, #296
        mov     x1, x19
        mov     x2, #40000
        bl      SYM(mako_btx_exec_gas_available)
        cbnz    x0, .Ltbx_fail4
        ldr     x0, [sp, #296]
        mov     x1, #4632
        cmp     x0, x1
        b.ne    .Ltbx_fail4

        add     x0, sp, #296
        mov     x1, x19
        mov     x2, #35367
        bl      SYM(mako_btx_exec_gas_available)
        cmp     x0, #MAKO_ERR_UNDERFLOW
        b.ne    .Ltbx_fail4

        /* 5. EIP-3860 initcode_gas boundary: 0->0, 33->4, 49152->3072, 49153->BOUNDS. */
        add     x0, sp, #296
        mov     x1, #33
        bl      SYM(mako_btx_initcode_gas)
        cbnz    x0, .Ltbx_fail5
        ldr     x0, [sp, #296]
        cmp     x0, #4
        b.ne    .Ltbx_fail5

        add     x0, sp, #296
        movz    x1, #MAKO_EIP3860_MAX_INITCODE
        bl      SYM(mako_btx_initcode_gas)
        cbnz    x0, .Ltbx_fail5
        ldr     x0, [sp, #296]
        cmp     x0, #3072
        b.ne    .Ltbx_fail5

        add     x0, sp, #296
        movz    x1, #(MAKO_EIP3860_MAX_INITCODE + 1)
        bl      SYM(mako_btx_initcode_gas)
        cmp     x0, #MAKO_ERR_BOUNDS
        b.ne    .Ltbx_fail5

        /* 6. NonceManagerSlots::ADDRESS check. */
        add     x0, sp, #272
        bl      SYM(mako_btx_nonce_manager_addr)
        add     x0, sp, #272
        ADR_PAGE(x1, .Lbtx_expect_nm_addr)
        ADD_PAGEOFF(x1, .Lbtx_expect_nm_addr)
        mov     x2, #20
        bl      SYM(mako_bytes_eq)
        cmp     x0, #1
        b.ne    .Ltbx_fail6

        /* 7. Runtime ERC-7201 derivation check:
         *    root = keccak256(be32(u256(keccak256("base.nonce_manager")) - 1)) & ~0xff
         *    must equal mako_btx_nonces_base_slot! */
        add     x0, sp, #240
        ADR_PAGE(x1, .Lbtx_ns_str)
        ADD_PAGEOFF(x1, .Lbtx_ns_str)
        mov     x2, #18
        bl      SYM(mako_keccak256)
        /* Convert BE -> U256, subtract 1, convert back to BE. */
        add     x0, sp, #208
        add     x1, sp, #240
        bl      SYM(mako_u256_from_be)
        mov     x1, #1
        stp     x1, xzr, [sp, #112]
        stp     xzr, xzr, [sp, #128]
        add     x0, sp, #208
        add     x1, sp, #208
        add     x2, sp, #112
        bl      SYM(mako_u256_sub)
        add     x0, sp, #240
        add     x1, sp, #208
        bl      SYM(mako_u256_to_be)
        add     x0, sp, #112
        add     x1, sp, #240
        mov     x2, #32
        bl      SYM(mako_keccak256)
        /* Mask off lowest byte (& ~0xff) -> slot_a[31] = 0. */
        strb    wzr, [sp, #(112 + 31)]
        add     x0, sp, #112
        ADR_PAGE(x1, SYM(mako_btx_nonces_base_slot))
        ADD_PAGEOFF(x1, SYM(mako_btx_nonces_base_slot))
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cmp     x0, #1
        b.ne    .Ltbx_fail7

        /* 8. nonce_slot: key=0 -> ERR_INVALID; (A,1) != (A,2) != (B,1); expiring slot. */
        stp     xzr, xzr, [sp, #208]
        stp     xzr, xzr, [sp, #224]
        add     x0, sp, #112
        ADR_PAGE(x1, .Lbtx_addr_a)
        ADD_PAGEOFF(x1, .Lbtx_addr_a)
        add     x2, sp, #208
        bl      SYM(mako_btx_nonce_slot)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbx_fail8

        mov     w1, #1
        strb    w1, [sp, #(208 + 31)]
        add     x0, sp, #112
        ADR_PAGE(x1, .Lbtx_addr_a)
        ADD_PAGEOFF(x1, .Lbtx_addr_a)
        add     x2, sp, #208
        bl      SYM(mako_btx_nonce_slot)
        cbnz    x0, .Ltbx_fail8

        add     x0, sp, #144
        ADR_PAGE(x1, .Lbtx_addr_b)
        ADD_PAGEOFF(x1, .Lbtx_addr_b)
        add     x2, sp, #208
        bl      SYM(mako_btx_nonce_slot)
        cbnz    x0, .Ltbx_fail8

        mov     w1, #2
        strb    w1, [sp, #(208 + 31)]
        add     x0, sp, #176
        ADR_PAGE(x1, .Lbtx_addr_a)
        ADD_PAGEOFF(x1, .Lbtx_addr_a)
        add     x2, sp, #208
        bl      SYM(mako_btx_nonce_slot)
        cbnz    x0, .Ltbx_fail8

        add     x0, sp, #112
        add     x1, sp, #144
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cbnz    x0, .Ltbx_fail8

        add     x0, sp, #112
        add     x1, sp, #176
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cbnz    x0, .Ltbx_fail8

        /* expiring_nonce_slot differs from nonce_slot with same key. */
        add     x0, sp, #240
        add     x1, sp, #208
        bl      SYM(mako_btx_expiring_nonce_slot)
        add     x0, sp, #240
        add     x1, sp, #176
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cbnz    x0, .Ltbx_fail8

        /* 9. 128-iter PRNG fuzz: floor >= std always for bounded payload bytes. */
        add     x0, sp, #312
        movz    x1, #0x8430
        bl      SYM(mako_prng_seed)
        mov     x19, #0
.Ltbx_fuzz:
        cmp     x19, #128
        b.hs    .Ltbx_pass
        add     x0, sp, #312
        bl      SYM(mako_prng_next)
        str     x0, [sp, #344]
        add     x0, sp, #312
        bl      SYM(mako_prng_next)
        str     x0, [sp, #352]
        add     x0, sp, #344
        mov     x1, #16
        bl      SYM(mako_btx_count_zero_bytes)
        cmp     x0, #16
        b.hi    .Ltbx_fail9
        mov     x2, x0
        mov     x3, #16
        sub     x3, x3, x2
        add     x0, sp, #296
        add     x1, sp, #304
        bl      SYM(mako_btx_data_costs)
        ldr     x0, [sp, #296]          /* std */
        ldr     x1, [sp, #304]          /* floor */
        cmp     x1, x0
        b.lo    .Ltbx_fail9
        add     x19, x19, #1
        b       .Ltbx_fuzz

.Ltbx_pass:
        mov     x0, #0
        b       .Ltbx_ret
.Ltbx_fail1:
        mov     x0, #1
        b       .Ltbx_ret
.Ltbx_fail2:
        mov     x0, #2
        b       .Ltbx_ret
.Ltbx_fail3:
        mov     x0, #3
        b       .Ltbx_ret
.Ltbx_fail4:
        mov     x0, #4
        b       .Ltbx_ret
.Ltbx_fail5:
        mov     x0, #5
        b       .Ltbx_ret
.Ltbx_fail6:
        mov     x0, #6
        b       .Ltbx_ret
.Ltbx_fail7:
        mov     x0, #7
        b       .Ltbx_ret
.Ltbx_fail8:
        mov     x0, #8
        b       .Ltbx_ret
.Ltbx_fail9:
        mov     x0, #9
.Ltbx_ret:
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp, #0]
        add     sp, sp, #384
        ret
FN_END mako_test_base_tx_intrinsic_and_nonce
