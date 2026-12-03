/* OP Stack / Base hardfork upgrade activation predicates & 0x7e deposit tx builders
 * (Ecotone, Fjord, Isthmus, Jovian) matching public base/base crates/consensus/upgrades/. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* u64 mako_rollup_is_first_fork_block(const RollupConfig *cfg, u64 fork_id, u64 ts, u64 parent)
 * Returns 1 iff fork_id is active at ts and NOT active at parent_ts; else 0. */
FN_BEGIN mako_rollup_is_first_fork_block
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x3
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Liffb_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_rollup_fork_active)
    eor     x0, x0, #1
.Liffb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rollup_is_first_fork_block

/* u64 mako_upgrade_activation_mask(const RollupConfig *cfg, u64 ts, u64 parent_ts) -> 0..15.
 * Bit 0=Ecotone, 1=Fjord, 2=Isthmus, 3=Jovian activating on this block transition. */
FN_BEGIN mako_upgrade_activation_mask
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_rollup_is_first_fork_block)
    orr     x22, x22, x0
    mov     x0, x19
    mov     x1, #MAKO_FORK_FJORD
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_rollup_is_first_fork_block)
    orr     x22, x22, x0, lsl #1
    mov     x0, x19
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_rollup_is_first_fork_block)
    orr     x22, x22, x0, lsl #2
    mov     x0, x19
    mov     x1, #MAKO_FORK_JOVIAN
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_rollup_is_first_fork_block)
    orr     x0, x22, x0, lsl #3
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_upgrade_activation_mask

/* u64 mako_upgrade_activation_tx_count(u64 mask) -> total upgrade txs (0..22). */
FN_BEGIN mako_upgrade_activation_tx_count
    and     x1, x0, #1
    add     x2, x1, x1, lsl #1
    lsl     x2, x2, #1              /* 6 * bit0 */
    ubfx    x1, x0, #1, #1
    add     x3, x1, x1, lsl #1      /* 3 * bit1 */
    add     x2, x2, x3
    ubfx    x1, x0, #2, #1
    add     x2, x2, x1, lsl #3      /* 8 * bit2 */
    ubfx    x1, x0, #3, #1
    add     x3, x1, x1, lsl #2      /* 5 * bit3 */
    add     x0, x2, x3
    ret
FN_END mako_upgrade_activation_tx_count

/* u64 mako_upgrade_fork_tx_count(u64 upgrade_id) -> 6 | 3 | 8 | 5 | 0. */
FN_BEGIN mako_upgrade_fork_tx_count
    cbz     x0, .Lufc_eco
    cmp     x0, #MAKO_UPGRADE_FJORD
    b.eq    .Lufc_fjo
    cmp     x0, #MAKO_UPGRADE_ISTHMUS
    b.eq    .Lufc_ist
    cmp     x0, #MAKO_UPGRADE_JOVIAN
    b.eq    .Lufc_jov
    mov     x0, #0
    ret
.Lufc_eco:
    mov     x0, #MAKO_UPGRADE_TX_ECOTONE
    ret
.Lufc_fjo:
    mov     x0, #MAKO_UPGRADE_TX_FJORD
    ret
.Lufc_ist:
    mov     x0, #MAKO_UPGRADE_TX_ISTHMUS
    ret
.Lufc_jov:
    mov     x0, #MAKO_UPGRADE_TX_JOVIAN
    ret
FN_END mako_upgrade_fork_tx_count

/* i64 mako_upgrade_fork_tx_base(u64 upgrade_id) -> 0 | 6 | 9 | 17 | MAKO_ERR_INVALID. */
FN_BEGIN mako_upgrade_fork_tx_base
    cbz     x0, .Lufb_eco
    cmp     x0, #MAKO_UPGRADE_FJORD
    b.eq    .Lufb_fjo
    cmp     x0, #MAKO_UPGRADE_ISTHMUS
    b.eq    .Lufb_ist
    cmp     x0, #MAKO_UPGRADE_JOVIAN
    b.eq    .Lufb_jov
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lufb_eco:
    mov     x0, #0
    ret
.Lufb_fjo:
    mov     x0, #6
    ret
.Lufb_ist:
    mov     x0, #9
    ret
.Lufb_jov:
    mov     x0, #17
    ret
FN_END mako_upgrade_fork_tx_base

/* i64 mako_upgrade_source_hash(u8 out32[32], const u8 *intent, u64 intent_len) -> MAKO_OK.
 * Domain-2 UpgradeDepositSource: keccak256(0u8[24] || u64_be(2) || keccak256(intent)). */
FN_BEGIN mako_upgrade_source_hash
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    /* Compute intent_hash directly into [sp, #64..#95]. */
    add     x0, sp, #64
    bl      SYM(mako_keccak256)
    /* Prefix [sp, #32..#63] = 0u8[24] || u64_be(2). */
    stp     xzr, xzr, [sp, #32]
    str     xzr, [sp, #48]
    movz    x0, #0x0200, lsl #48
    str     x0, [sp, #56]
    /* out32 = keccak256(domain_buf, 64). */
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_OK
    ret
FN_END mako_upgrade_source_hash

/* u64 mako_upgrade_calldata_upgrade_to(u8 out36[36], const u8 addr20[20]) -> 36.
 * Builds 0x3659cfe6 || 0u8[12] || addr20[20]. Safe even if out36 and addr20 alias. */
FN_BEGIN mako_upgrade_calldata_upgrade_to
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    movz    w5, #0x5936
    movk    w5, #0xe6cf, lsl #16
    str     w5, [x0, #0]
    str     wzr, [x0, #4]
    str     xzr, [x0, #8]
    stp     x2, x3, [x0, #16]
    str     w4, [x0, #32]
    mov     x0, #MAKO_UPGRADE_CALLDATA_LEN
    ret
FN_END mako_upgrade_calldata_upgrade_to

/* (const u8 *ptr, u64 len) mako_upgrade_bytecode_span(u64 bc_id) -> (x0, x1); (0, 0) if OOB. */
FN_BEGIN mako_upgrade_bytecode_span
    cbz     x0, .Lubs_0
    cmp     x0, #1
    b.eq    .Lubs_1
    cmp     x0, #2
    b.eq    .Lubs_2
    cmp     x0, #3
    b.eq    .Lubs_3
    cmp     x0, #4
    b.eq    .Lubs_4
    cmp     x0, #5
    b.eq    .Lubs_5
    cmp     x0, #6
    b.eq    .Lubs_6
    cmp     x0, #7
    b.eq    .Lubs_7
    cmp     x0, #8
    b.eq    .Lubs_8
    cmp     x0, #9
    b.eq    .Lubs_9
    mov     x0, #0
    mov     x1, #0
    ret
.Lubs_0:
    ADR_PAGE(x0, SYM(mako_upg_bc_ecotone_l1_block))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_ecotone_l1_block))
    mov     x1, #1374
    ret
.Lubs_1:
    ADR_PAGE(x0, SYM(mako_upg_bc_ecotone_gpo))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_ecotone_gpo))
    mov     x1, #4053
    ret
.Lubs_2:
    ADR_PAGE(x0, SYM(mako_upg_bc_ecotone_eip4788))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_ecotone_eip4788))
    mov     x1, #106
    ret
.Lubs_3:
    ADR_PAGE(x0, SYM(mako_upg_bc_fjord_gpo))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_fjord_gpo))
    mov     x1, #6166
    ret
.Lubs_4:
    ADR_PAGE(x0, SYM(mako_upg_bc_isthmus_l1_block))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_isthmus_l1_block))
    mov     x1, #1742
    ret
.Lubs_5:
    ADR_PAGE(x0, SYM(mako_upg_bc_isthmus_gpo))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_isthmus_gpo))
    mov     x1, #7260
    ret
.Lubs_6:
    ADR_PAGE(x0, SYM(mako_upg_bc_isthmus_ofv))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_isthmus_ofv))
    mov     x1, #2198
    ret
.Lubs_7:
    ADR_PAGE(x0, SYM(mako_upg_bc_isthmus_eip2935))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_isthmus_eip2935))
    mov     x1, #92
    ret
.Lubs_8:
    ADR_PAGE(x0, SYM(mako_upg_bc_jovian_l1_block))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_jovian_l1_block))
    mov     x1, #1845
    ret
.Lubs_9:
    ADR_PAGE(x0, SYM(mako_upg_bc_jovian_gpo))
    ADD_PAGEOFF(x0, SYM(mako_upg_bc_jovian_gpo))
    mov     x1, #7880
    ret
FN_END mako_upgrade_bytecode_span

/* (const u8 *ptr, u64 len) mako_upgrade_intent_span_lo(u64 tx_id) for tx_id in 0..10. */
FN_BEGIN mako_upgrade_intent_span_lo
    cbz     x0, .Luil_0
    cmp     x0, #1
    b.eq    .Luil_1
    cmp     x0, #2
    b.eq    .Luil_2
    cmp     x0, #3
    b.eq    .Luil_3
    cmp     x0, #4
    b.eq    .Luil_4
    cmp     x0, #5
    b.eq    .Luil_5
    cmp     x0, #6
    b.eq    .Luil_6
    cmp     x0, #7
    b.eq    .Luil_7
    cmp     x0, #8
    b.eq    .Luil_8
    cmp     x0, #9
    b.eq    .Luil_9
    cmp     x0, #10
    b.eq    .Luil_10
    mov     x0, #0
    mov     x1, #0
    ret
.Luil_0:
    ADR_PAGE(x0, SYM(mako_upg_intent_0))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_0))
    mov     x1, #28
    ret
.Luil_1:
    ADR_PAGE(x0, SYM(mako_upg_intent_1))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_1))
    mov     x1, #36
    ret
.Luil_2:
    ADR_PAGE(x0, SYM(mako_upg_intent_2))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_2))
    mov     x1, #30
    ret
.Luil_3:
    ADR_PAGE(x0, SYM(mako_upg_intent_3))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_3))
    mov     x1, #38
    ret
.Luil_4:
    ADR_PAGE(x0, SYM(mako_upg_intent_4))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_4))
    mov     x1, #37
    ret
.Luil_5:
    ADR_PAGE(x0, SYM(mako_upg_intent_5))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_5))
    mov     x1, #47
    ret
.Luil_6:
    ADR_PAGE(x0, SYM(mako_upg_intent_6))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_6))
    mov     x1, #34
    ret
.Luil_7:
    ADR_PAGE(x0, SYM(mako_upg_intent_7))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_7))
    mov     x1, #36
    ret
.Luil_8:
    ADR_PAGE(x0, SYM(mako_upg_intent_8))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_8))
    mov     x1, #33
    ret
.Luil_9:
    ADR_PAGE(x0, SYM(mako_upg_intent_9))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_9))
    mov     x1, #28
    ret
.Luil_10:
    ADR_PAGE(x0, SYM(mako_upg_intent_10))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_10))
    mov     x1, #36
    ret
FN_END mako_upgrade_intent_span_lo

/* (const u8 *ptr, u64 len) mako_upgrade_intent_span_hi(u64 tx_id) for tx_id in 11..21. */
FN_BEGIN mako_upgrade_intent_span_hi
    cmp     x0, #11
    b.eq    .Luih_11
    cmp     x0, #12
    b.eq    .Luih_12
    cmp     x0, #13
    b.eq    .Luih_13
    cmp     x0, #14
    b.eq    .Luih_14
    cmp     x0, #15
    b.eq    .Luih_15
    cmp     x0, #16
    b.eq    .Luih_16
    cmp     x0, #17
    b.eq    .Luih_17
    cmp     x0, #18
    b.eq    .Luih_18
    cmp     x0, #19
    b.eq    .Luih_19
    cmp     x0, #20
    b.eq    .Luih_20
    cmp     x0, #21
    b.eq    .Luih_21
    mov     x0, #0
    mov     x1, #0
    ret
.Luih_11:
    ADR_PAGE(x0, SYM(mako_upg_intent_11))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_11))
    mov     x1, #38
    ret
.Luih_12:
    ADR_PAGE(x0, SYM(mako_upg_intent_12))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_12))
    mov     x1, #30
    ret
.Luih_13:
    ADR_PAGE(x0, SYM(mako_upg_intent_13))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_13))
    mov     x1, #38
    ret
.Luih_14:
    ADR_PAGE(x0, SYM(mako_upg_intent_14))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_14))
    mov     x1, #40
    ret
.Luih_15:
    ADR_PAGE(x0, SYM(mako_upg_intent_15))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_15))
    mov     x1, #37
    ret
.Luih_16:
    ADR_PAGE(x0, SYM(mako_upg_intent_16))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_16))
    mov     x1, #37
    ret
.Luih_17:
    ADR_PAGE(x0, SYM(mako_upg_intent_17))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_17))
    mov     x1, #27
    ret
.Luih_18:
    ADR_PAGE(x0, SYM(mako_upg_intent_18))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_18))
    mov     x1, #29
    ret
.Luih_19:
    ADR_PAGE(x0, SYM(mako_upg_intent_19))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_19))
    mov     x1, #35
    ret
.Luih_20:
    ADR_PAGE(x0, SYM(mako_upg_intent_20))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_20))
    mov     x1, #37
    ret
.Luih_21:
    ADR_PAGE(x0, SYM(mako_upg_intent_21))
    ADD_PAGEOFF(x0, SYM(mako_upg_intent_21))
    mov     x1, #35
    ret
FN_END mako_upgrade_intent_span_hi

/* (const u8 *ptr, u64 len) mako_upgrade_intent_span(u64 tx_id) -> (x0, x1); (0, 0) if >= 22. */
FN_BEGIN mako_upgrade_intent_span
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x0, #11
    b.hs    .Luis_hi
    bl      SYM(mako_upgrade_intent_span_lo)
    ldp     x29, x30, [sp], #16
    ret
.Luis_hi:
    bl      SYM(mako_upgrade_intent_span_hi)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_upgrade_intent_span

/* i64 mako_upgrade_fill_from(u8 out20[20], u64 from_kind, u64 from_arg) -> MAKO_OK or err. */
FN_BEGIN mako_upgrade_fill_from
    cbz     x1, .Luff_zero
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #MAKO_UPG_FROM_DEPOSITOR
    b.eq    .Luff_dep
    cmp     x1, #MAKO_UPG_FROM_DEPLOYER
    b.eq    .Luff_dpl
    cmp     x1, #MAKO_UPG_FROM_EXTRA
    b.eq    .Luff_ext
    mov     x0, #MAKO_ERR_INVALID
    b       .Luff_ret
.Luff_dep:
    bl      SYM(mako_predeploy_depositor_addr)
    mov     x0, #MAKO_OK
    b       .Luff_ret
.Luff_dpl:
    mov     x1, x2
    bl      SYM(mako_deployer_addr)
    b       .Luff_ret
.Luff_ext:
    mov     x1, x2
    bl      SYM(mako_upgrade_extra_addr)
.Luff_ret:
    ldp     x29, x30, [sp], #16
    ret
.Luff_zero:
    stp     xzr, xzr, [x0, #0]
    str     wzr, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_upgrade_fill_from

/* i64 mako_upgrade_fill_to(u8 out20[20], u64 to_kind, u64 to_arg) -> 0|1 (has_to) or err. */
FN_BEGIN mako_upgrade_fill_to
    cbz     x1, .Luft_create
    cmp     x1, #MAKO_UPG_TO_PREDEPLOY
    b.ne    .Luft_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2
    bl      SYM(mako_predeploy_addr)
    tbnz    x0, #63, .Luft_ret
    mov     x0, #1
.Luft_ret:
    ldp     x29, x30, [sp], #16
    ret
.Luft_create:
    stp     xzr, xzr, [x0, #0]
    str     wzr, [x0, #16]
    mov     x0, #0
    ret
.Luft_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_upgrade_fill_to

/* i64 mako_upgrade_fill_input(UpgradeDepositDesc *desc, u64 in_kind, u64 in_arg) -> MAKO_OK|err. */
FN_BEGIN mako_upgrade_fill_input
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    cbz     x1, .Lufi_bc
    cmp     x1, #MAKO_UPG_IN_UPGRADE_TO
    b.eq    .Lufi_uto
    cmp     x1, #MAKO_UPG_IN_SELECTOR
    b.eq    .Lufi_sel
    mov     x0, #MAKO_ERR_INVALID
    b       .Lufi_ret
.Lufi_bc:
    mov     x0, x20
    bl      SYM(mako_upgrade_bytecode_span)
    cbz     x0, .Lufi_oob
    stp     x0, x1, [x19, #UPG_DESC_INPUT_PTR]
    mov     x0, #MAKO_OK
    b       .Lufi_ret
.Lufi_uto:
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_upgrade_extra_addr)
    tbnz    x0, #63, .Lufi_ret
    add     x0, x19, #UPG_DESC_DATA_INLINE
    add     x1, sp, #32
    bl      SYM(mako_upgrade_calldata_upgrade_to)
    add     x1, x19, #UPG_DESC_DATA_INLINE
    mov     x2, #MAKO_UPGRADE_CALLDATA_LEN
    stp     x1, x2, [x19, #UPG_DESC_INPUT_PTR]
    mov     x0, #MAKO_OK
    b       .Lufi_ret
.Lufi_sel:
    cbz     x20, .Lufi_s0
    cmp     x20, #1
    b.eq    .Lufi_s1
    cmp     x20, #2
    b.eq    .Lufi_s2
    cmp     x20, #3
    b.eq    .Lufi_s3
    b       .Lufi_oob
.Lufi_s0:
    movz    w3, #0xb922             /* setEcotone(): 22 b9 0a b3 */
    movk    w3, #0xb30a, lsl #16
    b       .Lufi_sw
.Lufi_s1:
    movz    w3, #0x988e             /* setFjord():   8e 98 b1 06 */
    movk    w3, #0x06b1, lsl #16
    b       .Lufi_sw
.Lufi_s2:
    movz    w3, #0x1b29             /* setIsthmus(): 29 1b 03 83 */
    movk    w3, #0x8303, lsl #16
    b       .Lufi_sw
.Lufi_s3:
    movz    w3, #0xd7b3             /* setJovian():  b3 d7 20 79 */
    movk    w3, #0x7920, lsl #16
.Lufi_sw:
    str     w3, [x19, #UPG_DESC_DATA_INLINE]
    add     x1, x19, #UPG_DESC_DATA_INLINE
    mov     x2, #4
    stp     x1, x2, [x19, #UPG_DESC_INPUT_PTR]
    mov     x0, #MAKO_OK
    b       .Lufi_ret
.Lufi_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lufi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_upgrade_fill_input

/* i64 mako_upgrade_build_tx_desc(UpgradeDepositDesc *desc, u64 tx_id) -> MAKO_OK or err. */
FN_BEGIN mako_upgrade_build_tx_desc
    cmp     x1, #MAKO_UPGRADE_TX_TOTAL
    b.hs    .Lubd_oob_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    bl      SYM(mako_upgrade_tx_meta)
    mov     x21, x0                 /* gas_limit */
    mov     x22, x1                 /* packed_meta */
    str     x21, [x19, #UPG_DESC_GAS_LIMIT]
    mov     x0, x20
    bl      SYM(mako_upgrade_intent_span)
    mov     x2, x1
    mov     x1, x0
    add     x0, x19, #UPG_DESC_SOURCE_HASH
    bl      SYM(mako_upgrade_source_hash)
    add     x0, x19, #UPG_DESC_FROM
    ubfx    x1, x22, #0, #8
    ubfx    x2, x22, #8, #8
    bl      SYM(mako_upgrade_fill_from)
    tbnz    x0, #63, .Lubd_ret
    add     x0, x19, #UPG_DESC_TO
    ubfx    x1, x22, #16, #8
    ubfx    x2, x22, #24, #8
    bl      SYM(mako_upgrade_fill_to)
    tbnz    x0, #63, .Lubd_ret
    str     w0, [x19, #UPG_DESC_HAS_TO]
    mov     x0, x19
    ubfx    x1, x22, #32, #8
    ubfx    x2, x22, #40, #8
    bl      SYM(mako_upgrade_fill_input)
.Lubd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lubd_oob_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_upgrade_build_tx_desc

/* (i64 total_len, u64 payload_len) mako_upgrade_deposit_lengths(const UpgradeDepositDesc *desc)
 * Computes canonical EIP-2718 0x7e encoded total and RLP payload lengths; err if input too big. */
FN_BEGIN mako_upgrade_deposit_lengths
    ldr     w1, [x0, #UPG_DESC_HAS_TO]
    ldr     x2, [x0, #UPG_DESC_GAS_LIMIT]
    ldp     x3, x4, [x0, #UPG_DESC_INPUT_PTR]
    mov     x5, #MAKO_UPGRADE_MAX_INPUT_LEN
    cmp     x4, x5
    b.hi    .Ludl_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, #58                /* 33 + 21 + 1(create) + 1 + 1 + 1 */
    cbz     w1, .Ludl_gas
    mov     x19, #78                /* 33 + 21 + 21(call)  + 1 + 1 + 1 */
.Ludl_gas:
    mov     x20, x3                 /* input_ptr */
    mov     x21, x4                 /* input_len */
    mov     x0, x2
    bl      SYM(mako_rlp_u64_len)
    add     x19, x19, x0
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_rlp_bytes_len)
    add     x22, x19, x0            /* payload_len */
    mov     x0, x22
    bl      SYM(mako_rlp_header_len)
    add     x0, x0, x22
    add     x0, x0, #1              /* 1 (0x7e) + list_hdr + payload_len */
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ludl_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    mov     x1, #0
    ret
FN_END mako_upgrade_deposit_lengths

/* i64 mako_upgrade_encode_body_tail(Slice *w, const UpgradeDepositDesc *desc)
 * Encodes [to, mint=0, value=0, gas_limit, is_system_tx=0, input]; returns MAKO_OK or err. */
FN_BEGIN mako_upgrade_encode_body_tail
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x1, x20, #UPG_DESC_TO
    ldr     w2, [x20, #UPG_DESC_HAS_TO]
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Lubt_ret
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_rlp_w_u64)             /* mint = 0 */
    cbnz    x0, .Lubt_ret
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_rlp_w_u64)             /* value = 0 */
    cbnz    x0, .Lubt_ret
    mov     x0, x19
    ldr     x1, [x20, #UPG_DESC_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)             /* gas_limit */
    cbnz    x0, .Lubt_ret
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_rlp_w_u64)             /* is_system_tx = false */
    cbnz    x0, .Lubt_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #UPG_DESC_INPUT_PTR]
    bl      SYM(mako_rlp_w_bytes)           /* input */
.Lubt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_upgrade_encode_body_tail

/* i64 mako_upgrade_encode_deposit_tx(u8 *out, u64 cap, const UpgradeDepositDesc *desc)
 * Zero-scratch single-pass EIP-2718 0x7e deposit encoder; returns bytes written or err. */
FN_BEGIN mako_upgrade_encode_deposit_tx
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* desc */
    mov     x0, x2
    bl      SYM(mako_upgrade_deposit_lengths)
    tbnz    x0, #63, .Lued_ret
    cmp     x20, x0
    b.lo    .Lued_oob
    mov     x23, x0                 /* total_len */
    mov     x22, x1                 /* payload_len */
    mov     w3, #MAKO_TX_DEPOSIT
    strb    w3, [x19, #0]
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x22
    bl      SYM(mako_rlp_encode_list_header)
    tbnz    x0, #63, .Lued_ret
    add     x1, x19, #1
    add     x1, x1, x0              /* w.ptr */
    sub     x2, x20, #1
    sub     x2, x2, x0              /* w.rem */
    stp     x1, x2, [sp, #64]       /* Slice w at [sp, #64..#79] */
    add     x0, sp, #64
    add     x1, x21, #UPG_DESC_SOURCE_HASH
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lued_ret
    add     x0, sp, #64
    add     x1, x21, #UPG_DESC_FROM
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lued_ret
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_upgrade_encode_body_tail)
    cbnz    x0, .Lued_ret
    mov     x0, x23
    b       .Lued_ret
.Lued_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lued_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_upgrade_encode_deposit_tx

/* i64 mako_upgrade_build_fork_tx(u8 *out, u64 cap, u64 upgrade_id, u64 local_idx)
 * Builds and EIP-2718 encodes the local_idx-th upgrade tx for upgrade_id (0..3). */
FN_BEGIN mako_upgrade_build_fork_tx
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* upgrade_id */
    mov     x22, x3                 /* local_idx */
    mov     x0, x21
    bl      SYM(mako_upgrade_fork_tx_count)
    cmp     x22, x0
    b.hs    .Lubf_oob
    mov     x0, x21
    bl      SYM(mako_upgrade_fork_tx_base)
    tbnz    x0, #63, .Lubf_ret
    add     x1, x0, x22             /* global tx_id */
    add     x0, sp, #48             /* UpgradeDepositDesc[144] at [sp,#48..#191] */
    bl      SYM(mako_upgrade_build_tx_desc)
    tbnz    x0, #63, .Lubf_ret
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_upgrade_encode_deposit_tx)
    b       .Lubf_ret
.Lubf_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lubf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_upgrade_build_fork_tx
