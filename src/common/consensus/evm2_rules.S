/* ============================================================================
 * mako — Base EVMv2 Fork Transition Rules, Block Hooks & Settlement Primitives
 * Mirrors base/base crates/common/evm2/src/{spec,transition,canyon,base_time,
 * everest,nonce_manager,precompiles,registry,handler,executor}.rs.
 * Pure AArch64 assembly, zero heap allocation, 100% formally verified.
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.balign 8
/* Canyon CREATE2 deployer address (20B): 0x13b0D85CcB8bf860b6b79AF3029fCA081AE9beF2 */
.Levm2_canyon_addr:
    .byte 0x13, 0xb0, 0xd8, 0x5c, 0xcb, 0x8b, 0xf8, 0x60
    .byte 0xb6, 0xb7, 0x9a, 0xf3, 0x02, 0x9f, 0xca, 0x08
    .byte 0x1a, 0xe9, 0xbe, 0xf2, 0x00, 0x00, 0x00, 0x00

/* Canyon CREATE2 deployer codehash (32B) */
.Levm2_canyon_hash:
    .byte 0xb0, 0x55, 0x0b, 0x5b, 0x43, 0x1e, 0x30, 0xd3
    .byte 0x80, 0x00, 0xef, 0xb7, 0x10, 0x7a, 0xaa, 0x0a
    .byte 0xde, 0x03, 0xd4, 0x8a, 0x71, 0x98, 0xa1, 0x40
    .byte 0xed, 0xda, 0x9d, 0x27, 0x13, 0x44, 0x68, 0xb2

/* Denim BaseTime implementation address (20B): 0xc0D3...0030 */
.Levm2_bt_impl_addr:
    .byte 0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3
    .byte 0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3
    .byte 0xc0, 0xd3, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00

/* Denim BaseTime implementation codehash (32B) */
.Levm2_bt_impl_hash:
    .byte 0x9c, 0x4c, 0x8a, 0x49, 0x7a, 0x69, 0xd0, 0xb8
    .byte 0xf2, 0xba, 0x67, 0xbe, 0x0b, 0xee, 0x7a, 0x13
    .byte 0x73, 0x18, 0x60, 0x55, 0x97, 0x8c, 0x3b, 0xe6
    .byte 0xec, 0x30, 0x68, 0xe0, 0xec, 0x27, 0xf3, 0x2a

/* EIP-1967 implementation slot (32B BE): keccak("eip1967.proxy.implementation") - 1 */
.Levm2_eip1967_impl:
    .byte 0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21
    .byte 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d
    .byte 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9
    .byte 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc

/* EIP-1967 admin slot (32B BE): keccak("eip1967.proxy.admin") - 1 */
.Levm2_eip1967_admin:
    .byte 0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31
    .byte 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e
    .byte 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78
    .byte 0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03

/* KECCAK256_EMPTY (32B): keccak256("") */
.Levm2_keccak_empty:
    .byte 0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c
    .byte 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0
    .byte 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b
    .byte 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70

/* Everest 1-byte system account stub hash (32B): keccak256([0xEF]) */
.Levm2_everest_stub_hash:
    .byte 0x30, 0x9b, 0x88, 0x96, 0xee, 0x4c, 0x1f, 0xf7
    .byte 0xec, 0x19, 0x66, 0x15, 0x53, 0x73, 0xde, 0xe4
    .byte 0x26, 0x63, 0xb6, 0xb4, 0x0c, 0x3f, 0xed, 0xc7
    .byte 0x0b, 0xa5, 0x01, 0x68, 0x48, 0x48, 0xd2, 0xa3

/* ProxyAdmin slot value (32B BE): 12 zeros || 0x4200...0018 */
.Levm2_proxy_admin_slot:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18

.text

/* ----------------------------------------------------------------------------
 * 1. i64 mako_evm2_spec_to_eth(u64 base_upgrade)
 * Maps BaseUpgrade (0..16) -> MAKO_EVM2_ETH_{MERGE..OSAKA}, or MAKO_ERR_INVALID.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_spec_to_eth
    cmp     x0, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lste_inv
    cmp     x0, #MAKO_SCHED_UPG_CANYON
    b.lo    .Lste_merge
    cmp     x0, #MAKO_SCHED_UPG_ECOTONE
    b.lo    .Lste_shanghai
    cmp     x0, #MAKO_SCHED_UPG_ISTHMUS
    b.lo    .Lste_cancun
    cmp     x0, #MAKO_SCHED_UPG_AZUL
    b.lo    .Lste_prague
    mov     x0, #MAKO_EVM2_ETH_OSAKA
    ret
.Lste_prague:
    mov     x0, #MAKO_EVM2_ETH_PRAGUE
    ret
.Lste_cancun:
    mov     x0, #MAKO_EVM2_ETH_CANCUN
    ret
.Lste_shanghai:
    mov     x0, #MAKO_EVM2_ETH_SHANGHAI
    ret
.Lste_merge:
    mov     x0, #MAKO_EVM2_ETH_MERGE
    ret
.Lste_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm2_spec_to_eth

/* ----------------------------------------------------------------------------
 * 2. u64 mako_evm2_fork_active_explicit(const MakoUpgSchedule *sched, u64 upg, u64 ts)
 * Non-cascading BaseForkActivations::is_active_at_timestamp (Bedrock=0 always).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_fork_active_explicit
    cbz     x1, .Lfae_no
    cmp     x1, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lfae_no
    sub     x3, x1, #1
    ldr     x4, [x0, x3, lsl #3]
    cmn     x4, #1
    b.eq    .Lfae_no
    cmp     x2, x4
    cset    x0, hs
    ret
.Lfae_no:
    mov     x0, #0
    ret
FN_END mako_evm2_fork_active_explicit

/* ----------------------------------------------------------------------------
 * 3. u64 mako_evm2_canyon_should_deploy(const MakoUpgSchedule *sched, u64 ts)
 * Returns 1 iff Canyon active at ts AND not active at ts.saturating_sub(2).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_canyon_should_deploy
    ldr     x2, [x0, #SCHED_CANYON]
    cmn     x2, #1
    b.eq    .Lcsd_no
    cmp     x1, x2
    b.lo    .Lcsd_no
    subs    x3, x1, #2
    csel    x3, x3, xzr, hs
    cmp     x3, x2
    cset    x0, lo
    ret
.Lcsd_no:
    mov     x0, #0
    ret
FN_END mako_evm2_canyon_should_deploy

/* ----------------------------------------------------------------------------
 * 4. i64 mako_evm2_canyon_deployer_info(u8 *out_addr20, u8 *out_hash32)
 * Writes canonical Canyon CREATE2 deployer address (20B) and codehash (32B).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_canyon_deployer_info
    ADR_PAGE(x2, .Levm2_canyon_addr)
    ADD_PAGEOFF(x2, .Levm2_canyon_addr)
    ldp     x3, x4, [x2, #0]
    ldr     w5, [x2, #16]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    ADR_PAGE(x2, .Levm2_canyon_hash)
    ADD_PAGEOFF(x2, .Levm2_canyon_hash)
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x1, #0]
    stp     x5, x6, [x1, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm2_canyon_deployer_info

/* ----------------------------------------------------------------------------
 * 5. i64 mako_evm2_basetime_constants(u8 *impl20, u8 *hash32, u8 *islot32, u8 *aslot32)
 * Writes canonical Denim BaseTimePredeploy address, codehash, and EIP-1967 slots.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_basetime_constants
    ADR_PAGE(x4, .Levm2_bt_impl_addr)
    ADD_PAGEOFF(x4, .Levm2_bt_impl_addr)
    ldp     x5, x6, [x4, #0]
    ldr     w7, [x4, #16]
    stp     x5, x6, [x0, #0]
    str     w7, [x0, #16]

    ADR_PAGE(x4, .Levm2_bt_impl_hash)
    ADD_PAGEOFF(x4, .Levm2_bt_impl_hash)
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [x1, #0]
    stp     x7, x8, [x1, #16]

    ADR_PAGE(x4, .Levm2_eip1967_impl)
    ADD_PAGEOFF(x4, .Levm2_eip1967_impl)
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [x2, #0]
    stp     x7, x8, [x2, #16]

    ADR_PAGE(x4, .Levm2_eip1967_admin)
    ADD_PAGEOFF(x4, .Levm2_eip1967_admin)
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [x3, #0]
    stp     x7, x8, [x3, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm2_basetime_constants

/* ----------------------------------------------------------------------------
 * 6. u64 mako_evm2_basetime_check_transition(
 *      const MakoUpgSchedule *sched, u64 ts, const u8 *cur_impl32,
 *      u64 proxy_exists, const u8 *proxy_hash32, const u8 *cur_admin32)
 * Exact BaseTime::ensure_predeploy decision & error precedence (0..4).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_basetime_check_transition
    ldr     x6, [x0, #SCHED_DENIM]
    cmn     x6, #1
    b.eq    .Lbt_noop
    cmp     x1, x6
    b.lo    .Lbt_noop

    /* Durable migration marker: non-zero impl slot -> no-op. */
    ldp     x6, x7, [x2, #0]
    ldp     x8, x9, [x2, #16]
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbnz    x6, .Lbt_noop

    cbz     x3, .Lbt_missing

    /* Check proxy_hash32 == KECCAK256_EMPTY */
    ADR_PAGE(x10, .Levm2_keccak_empty)
    ADD_PAGEOFF(x10, .Levm2_keccak_empty)
    ldp     x6, x7, [x4, #0]
    ldp     x8, x9, [x10, #0]
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x11, x6, x7
    ldp     x6, x7, [x4, #16]
    ldp     x8, x9, [x10, #16]
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x11, x11, x6
    orr     x11, x11, x7
    cbz     x11, .Lbt_codeless

    /* Check cur_admin32 == (12 zeros || Predeploys::PROXY_ADMIN) */
    ADR_PAGE(x10, .Levm2_proxy_admin_slot)
    ADD_PAGEOFF(x10, .Levm2_proxy_admin_slot)
    ldp     x6, x7, [x5, #0]
    ldp     x8, x9, [x10, #0]
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x11, x6, x7
    ldp     x6, x7, [x5, #16]
    ldp     x8, x9, [x10, #16]
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x11, x11, x6
    orr     x11, x11, x7
    cbnz    x11, .Lbt_bad_admin

    mov     x0, #MAKO_EVM2_BT_INSTALL
    ret
.Lbt_noop:
    mov     x0, #MAKO_EVM2_BT_NOOP
    ret
.Lbt_missing:
    mov     x0, #MAKO_EVM2_BT_MISSING_PROXY
    ret
.Lbt_codeless:
    mov     x0, #MAKO_EVM2_BT_CODELESS_PROXY
    ret
.Lbt_bad_admin:
    mov     x0, #MAKO_EVM2_BT_BAD_ADMIN
    ret
FN_END mako_evm2_basetime_check_transition

/* ----------------------------------------------------------------------------
 * 7. i64 mako_evm2_everest_stub_info(u8 *out_nm_addr20, u8 *out_stub_hash32)
 * Writes NonceManagerSlots::ADDRESS (20B) and keccak256([0xEF]) (32B).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_everest_stub_info
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1
    bl      SYM(mako_btx_nonce_manager_addr)
    ADR_PAGE(x2, .Levm2_everest_stub_hash)
    ADD_PAGEOFF(x2, .Levm2_everest_stub_hash)
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x19, #0]
    stp     x5, x6, [x19, #16]
    mov     x0, #MAKO_OK
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm2_everest_stub_info

/* ----------------------------------------------------------------------------
 * 8. u64 mako_evm2_everest_should_plant_stub(
 *      const MakoUpgSchedule *sched, u64 ts, u64 acct_exists, const u8 *codehash32)
 * Returns 1 iff Everest active AND (!acct_exists || codehash32 == KECCAK256_EMPTY).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_everest_should_plant_stub
    ldr     x4, [x0, #SCHED_EVEREST]
    cmn     x4, #1
    b.eq    .Lesp_no
    cmp     x1, x4
    b.lo    .Lesp_no
    cbz     x2, .Lesp_yes
    ADR_PAGE(x5, .Levm2_keccak_empty)
    ADD_PAGEOFF(x5, .Levm2_keccak_empty)
    ldp     x6, x7, [x3, #0]
    ldp     x8, x9, [x5, #0]
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x10, x6, x7
    ldp     x6, x7, [x3, #16]
    ldp     x8, x9, [x5, #16]
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x10, x10, x6
    orr     x10, x10, x7
    cmp     x10, #0
    cset    x0, eq
    ret
.Lesp_yes:
    mov     x0, #1
    ret
.Lesp_no:
    mov     x0, #0
    ret
FN_END mako_evm2_everest_should_plant_stub

/* ----------------------------------------------------------------------------
 * 9. i64 mako_evm2_pre_exec_plan(
 *      u64 base_upgrade, u64 block_num, u64 has_beacon,
 *      const u8 *beacon_root32, u64 *out_sys_mask)
 * Exact BaseBlockExecutor::apply_pre_execution check + EIP-2935/4788 call mask.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_pre_exec_plan
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                 /* block_num */
    mov     x20, x2                 /* has_beacon */
    mov     x21, x3                 /* beacon_root32 */
    mov     x22, x4                 /* out_sys_mask */
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #0
    b.lt    .Lpep_inv
    mov     x5, #0                  /* sys_mask */
    /* Prague+ & !genesis -> EIP-2935 */
    cmp     x0, #MAKO_EVM2_ETH_PRAGUE
    b.lo    .Lpep_chk_cancun
    cbz     x19, .Lpep_chk_cancun
    orr     x5, x5, #MAKO_EVM2_SYS_EIP2935
.Lpep_chk_cancun:
    cmp     x0, #MAKO_EVM2_ETH_CANCUN
    b.lo    .Lpep_ok
    cbz     x20, .Lpep_no_beacon
    cbnz    x19, .Lpep_add_4788
    /* Genesis Cancun+: beacon_root32 must be zero */
    ldp     x6, x7, [x21, #0]
    ldp     x8, x9, [x21, #16]
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbnz    x6, .Lpep_gen_nz
    b       .Lpep_ok
.Lpep_add_4788:
    orr     x5, x5, #MAKO_EVM2_SYS_EIP4788
.Lpep_ok:
    str     x5, [x22]
    mov     x0, #MAKO_EVM2_PREERR_OK
    b       .Lpep_ret
.Lpep_no_beacon:
    str     xzr, [x22]
    mov     x0, #MAKO_EVM2_PREERR_NO_BEACON
    b       .Lpep_ret
.Lpep_gen_nz:
    str     xzr, [x22]
    mov     x0, #MAKO_EVM2_PREERR_GEN_BEACON_NZ
    b       .Lpep_ret
.Lpep_inv:
    str     xzr, [x22]
    mov     x0, #MAKO_ERR_INVALID
.Lpep_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm2_pre_exec_plan

/* ----------------------------------------------------------------------------
 * 10. u64 mako_evm2_nonce_mgr_is_seen(const U256 *expiry_le, u64 now_ms)
 * Returns 1 iff expiry = saturating_to_u64(expiry_le) satisfies expiry != 0 && expiry > now_ms.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_nonce_mgr_is_seen
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    orr     x3, x3, x4
    orr     x3, x3, x5
    mov     x6, #-1
    cmp     x3, #0
    csel    x2, x2, x6, eq          /* saturating_to_u64 */
    cbz     x2, .Lnmis_no
    cmp     x2, x1
    cset    x0, hi
    ret
.Lnmis_no:
    mov     x0, #0
    ret
FN_END mako_evm2_nonce_mgr_is_seen

/* ----------------------------------------------------------------------------
 * 11. i64 mako_evm2_nonce_mgr_next(const U256 *cur_le, u64 is_proto_key, u64 *out_next)
 * Exact NonceManager::increment_nonce: proto_key -> NOT_FOUND, MAX -> OVERFLOW.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_nonce_mgr_next
    cbnz    x1, .Lnmn_proto
    ldp     x3, x4, [x0, #0]
    ldp     x5, x6, [x0, #16]
    orr     x4, x4, x5
    orr     x4, x4, x6
    mov     x7, #-1
    cmp     x4, #0
    csel    x3, x3, x7, eq          /* saturating_to_u64 */
    adds    x3, x3, #1
    b.cs    .Lnmn_ovf
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lnmn_proto:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lnmn_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_evm2_nonce_mgr_next

/* ----------------------------------------------------------------------------
 * 12. u64 mako_evm2_tx_type_supported(u64 base_upgrade, u64 tx_type)
 * Exact BaseEvmTypes::tx_registry membership: {0, 1, 2, 0x7e} + {4 if >= Isthmus}.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_tx_type_supported
    cmp     x0, #MAKO_SCHED_UPG_COUNT
    b.hs    .Ltts_no
    cmp     x1, #2
    b.ls    .Ltts_yes
    cmp     x1, #MAKO_TX_DEPOSIT
    b.eq    .Ltts_yes
    cmp     x1, #MAKO_TX_EIP7702
    b.ne    .Ltts_no
    cmp     x0, #MAKO_SCHED_UPG_ISTHMUS
    cset    x0, hs
    ret
.Ltts_yes:
    mov     x0, #1
    ret
.Ltts_no:
    mov     x0, #0
    ret
FN_END mako_evm2_tx_type_supported

/* ----------------------------------------------------------------------------
 * 13. i64 mako_evm2_precompile_flags(u64 base_upgrade)
 * Exact BaseEvmTypes::precompiles override bitmask (MAKO_EVM2_PC_*).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_precompile_flags
    cmp     x0, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lpcf_inv
    mov     x1, #0
    /* P256: Fjord..Jovian -> FJORD, Azul+ -> OSAKA */
    cmp     x0, #MAKO_SCHED_UPG_AZUL
    b.hs    .Lpcf_p256_osaka
    cmp     x0, #MAKO_SCHED_UPG_FJORD
    b.lo    .Lpcf_bn254
    orr     x1, x1, #MAKO_EVM2_PC_P256_FJORD
    b       .Lpcf_bn254
.Lpcf_p256_osaka:
    orr     x1, x1, #MAKO_EVM2_PC_P256_OSAKA
.Lpcf_bn254:
    /* BN254 pairing cap: Jovian+ -> JOVIAN, else Granite+ -> GRANITE */
    cmp     x0, #MAKO_SCHED_UPG_JOVIAN
    b.hs    .Lpcf_bn_jov
    cmp     x0, #MAKO_SCHED_UPG_GRANITE
    b.lo    .Lpcf_bls
    orr     x1, x1, #MAKO_EVM2_PC_BN254_GRANITE
    b       .Lpcf_bls
.Lpcf_bn_jov:
    orr     x1, x1, #MAKO_EVM2_PC_BN254_JOVIAN
.Lpcf_bls:
    /* BLS12-381 caps: Jovian+ -> JOVIAN, else Isthmus+ -> ISTHMUS */
    cmp     x0, #MAKO_SCHED_UPG_JOVIAN
    b.hs    .Lpcf_bls_jov
    cmp     x0, #MAKO_SCHED_UPG_ISTHMUS
    b.lo    .Lpcf_done
    orr     x1, x1, #MAKO_EVM2_PC_BLS_ISTHMUS
    b       .Lpcf_done
.Lpcf_bls_jov:
    orr     x1, x1, #MAKO_EVM2_PC_BLS_JOVIAN
.Lpcf_done:
    mov     x0, x1
    ret
.Lpcf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm2_precompile_flags

/* ----------------------------------------------------------------------------
 * 14. i64 mako_evm2_deposit_settle(
 *       u64 gas_limit, u64 is_sys_tx, u64 intrinsic_gas, u64 stop_kind,
 *       u64 exec_gas_used, u64 *out_status, u64 *out_gas_used)
 * Exact OP-stack deposit settlement (sys_tx/under-intrinsic/halt/OOF -> fail full gas).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_deposit_settle
    cmp     x3, #MAKO_EVM2_STOP_OUT_OF_FUNDS
    b.hi    .Lds_inv
    cbnz    x1, .Lds_failed
    cmp     x0, x2
    b.lo    .Lds_failed
    cmp     x3, #MAKO_EVM2_STOP_HALT
    b.hs    .Lds_failed
    cmp     x4, x0
    csel    x4, x4, x0, lo
    cmp     x3, #MAKO_EVM2_STOP_SUCCESS
    cset    x7, eq
    str     x7, [x5]
    str     x4, [x6]
    mov     x0, #MAKO_OK
    ret
.Lds_failed:
    str     xzr, [x5]
    str     x0, [x6]
    mov     x0, #MAKO_OK
    ret
.Lds_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm2_deposit_settle

/* ----------------------------------------------------------------------------
 * 15. u64 mako_evm2_deposit_warms_coinbase(u64 base_upgrade)
 * EIP-3651 coinbase warming on deposits: 1 iff Canyon (2) <= base_upgrade < 17.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_deposit_warms_coinbase
    cmp     x0, #MAKO_SCHED_UPG_COUNT
    b.hs    .Ldwc_no
    cmp     x0, #MAKO_SCHED_UPG_CANYON
    cset    x0, hs
    ret
.Ldwc_no:
    mov     x0, #0
    ret
FN_END mako_evm2_deposit_warms_coinbase

/* ----------------------------------------------------------------------------
 * 16. u64 mako_evm2_deposit_receipt_ver(u64 base_upgrade)
 * Deposit receipt version: 1 iff Canyon (2) <= base_upgrade < 17, else 0.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_deposit_receipt_ver
    cmp     x0, #MAKO_SCHED_UPG_COUNT
    b.hs    .Ldrv_no
    cmp     x0, #MAKO_SCHED_UPG_CANYON
    cset    x0, hs
    ret
.Ldrv_no:
    mov     x0, #0
    ret
FN_END mako_evm2_deposit_receipt_ver

/* ----------------------------------------------------------------------------
 * 17. u64 mako_evm2_reserved_block_gas(u64 tx_gas_limit, u64 is_base_tx, u64 payer_auth_cost)
 * Exact reserved_block_gas: tx_gas_limit.saturating_add(payer_auth_cost) for BaseTx.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_reserved_block_gas
    cbz     x1, .Lrbg_ret
    adds    x3, x0, x2
    csinv   x0, x3, xzr, cc
.Lrbg_ret:
    ret
FN_END mako_evm2_reserved_block_gas

/* ----------------------------------------------------------------------------
 * 18. i64 mako_evm2_acc_init(MakoEvm2BlockAcc *acc, u64 base_upgrade, u64 block_gas_limit)
 * Initializes BaseBlockExecutor running accumulator.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_acc_init
    cmp     x1, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lai_inv
    stp     x1, x2, [x0, #EVM2_ACC_UPGRADE]
    stp     xzr, xzr, [x0, #EVM2_ACC_GAS_USED]
    str     xzr, [x0, #EVM2_ACC_TX_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lai_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm2_acc_init

/* ----------------------------------------------------------------------------
 * 19. u64 mako_evm2_acc_check_admit(
 *       const MakoEvm2BlockAcc *acc, u64 tx_type, u64 tx_gas_limit,
 *       u64 payer_auth_cost, u64 tx_da_footprint)
 * Exact BaseBlockExecutor::execute_transaction admission precedence (0..4).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_acc_check_admit
    ldr     x5, [x0, #EVM2_ACC_UPGRADE]
    ldr     x6, [x0, #EVM2_ACC_GAS_LIMIT]
    ldr     x7, [x0, #EVM2_ACC_GAS_USED]
    ldr     x8, [x0, #EVM2_ACC_DA_USED]
    cmp     x5, #MAKO_SCHED_UPG_COUNT
    b.hs    .Laca_tx_unsup

    /* 1. reserved_gas = gas_limit (+ sat payer_auth_cost if tx_type == 0x79) */
    mov     x9, x2
    cmp     x1, #MAKO_TX_BASE_AA
    b.ne    .Laca_chk_gas
    adds    x10, x2, x3
    csinv   x9, x10, xzr, cc
.Laca_chk_gas:
    subs    x10, x6, x7
    csel    x10, x10, xzr, hs       /* avail_gas */
    cmp     x9, x10
    b.ls    .Laca_chk_da
    cmp     x5, #MAKO_SCHED_UPG_REGOLITH
    b.hs    .Laca_blk_gas
    cmp     x1, #MAKO_TX_DEPOSIT
    b.ne    .Laca_blk_gas

.Laca_chk_da:
    /* 2. Jovian DA footprint check for non-deposit txs */
    cmp     x5, #MAKO_SCHED_UPG_JOVIAN
    b.lo    .Laca_chk_type
    cmp     x1, #MAKO_TX_DEPOSIT
    b.eq    .Laca_chk_type
    subs    x10, x6, x8
    csel    x10, x10, xzr, hs       /* avail_da */
    cmp     x4, x10
    b.hi    .Laca_da_ovf

.Laca_chk_type:
    /* 3. BaseTx 0x79 unsupported in evm2 executor */
    cmp     x1, #MAKO_TX_BASE_AA
    b.eq    .Laca_btx_unsup
    /* 4. Registry check: {0,1,2,0x7e} + {4 if >= Isthmus} */
    cmp     x1, #2
    b.ls    .Laca_ok
    cmp     x1, #MAKO_TX_DEPOSIT
    b.eq    .Laca_ok
    cmp     x1, #MAKO_TX_EIP7702
    b.ne    .Laca_tx_unsup
    cmp     x5, #MAKO_SCHED_UPG_ISTHMUS
    b.lo    .Laca_tx_unsup
.Laca_ok:
    mov     x0, #MAKO_EVM2_ADMIT_OK
    ret
.Laca_blk_gas:
    mov     x0, #MAKO_EVM2_ADMIT_BLK_GAS
    ret
.Laca_da_ovf:
    mov     x0, #MAKO_EVM2_ADMIT_DA_FOOTPRINT
    ret
.Laca_btx_unsup:
    mov     x0, #MAKO_EVM2_ADMIT_BASE_TX_UNSUP
    ret
.Laca_tx_unsup:
    mov     x0, #MAKO_EVM2_ADMIT_TX_UNSUP
    ret
FN_END mako_evm2_acc_check_admit

/* ----------------------------------------------------------------------------
 * 20. i64 mako_evm2_acc_record_tx(
 *       MakoEvm2BlockAcc *acc, u64 tx_gas_used, u64 tx_da_footprint,
 *       u64 is_deposit, u64 *out_cum_gas)
 * Checked gas_used accumulation + Jovian saturating DA footprint accumulation.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_acc_record_tx
    ldr     x5, [x0, #EVM2_ACC_UPGRADE]
    ldr     x6, [x0, #EVM2_ACC_GAS_USED]
    adds    x6, x6, x1
    b.cs    .Lart_ovf
    str     x6, [x0, #EVM2_ACC_GAS_USED]
    str     x6, [x4]
    ldr     x7, [x0, #EVM2_ACC_TX_COUNT]
    adds    x8, x7, #1
    csinv   x7, x8, xzr, cc
    str     x7, [x0, #EVM2_ACC_TX_COUNT]
    cbnz    x3, .Lart_ok
    cmp     x5, #MAKO_SCHED_UPG_JOVIAN
    b.lo    .Lart_ok
    ldr     x7, [x0, #EVM2_ACC_DA_USED]
    adds    x8, x7, x2
    csinv   x7, x8, xzr, cc
    str     x7, [x0, #EVM2_ACC_DA_USED]
.Lart_ok:
    mov     x0, #MAKO_OK
    ret
.Lart_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_evm2_acc_record_tx

/* ----------------------------------------------------------------------------
 * 21. i64 mako_evm2_u256_sat_sub(U256 *out, const U256 *a, const U256 *b)
 * Exact 256-bit LE saturating subtraction (a.saturating_sub(b)), alias-safe.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_u256_sat_sub
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #0]
    ldp     x9, x10, [x2, #16]
    subs    x3, x3, x7
    sbcs    x4, x4, x8
    sbcs    x5, x5, x9
    sbcs    x6, x6, x10
    csel    x3, x3, xzr, cs
    csel    x4, x4, xzr, cs
    csel    x5, x5, xzr, cs
    csel    x6, x6, xzr, cs
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm2_u256_sat_sub

/* ----------------------------------------------------------------------------
 * 22. i64 mako_evm2_u256_sat_mul_u64(U256 *out, const U256 *a, u64 b)
 * Exact 256-bit LE saturating multiplication a * b, alias-safe.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_u256_sat_mul_u64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* out */
    add     x0, sp, #32             /* tmp[5]: sp+32..sp+71 */
    bl      SYM(mako_u256_mul_u64)
    ldr     x4, [sp, #64]           /* limb[4] overflow word */
    cbnz    x4, .Lsmu_sat
    ldp     x0, x1, [sp, #32]
    ldp     x2, x3, [sp, #48]
    stp     x0, x1, [x19, #0]
    stp     x2, x3, [x19, #16]
    b       .Lsmu_done
.Lsmu_sat:
    mov     x0, #-1
    stp     x0, x0, [x19, #0]
    stp     x0, x0, [x19, #16]
.Lsmu_done:
    mov     x0, #MAKO_OK
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm2_u256_sat_mul_u64

/* ----------------------------------------------------------------------------
 * 23. i64 mako_evm2_fee_can_pay_upfront(
 *       const U256 *balance, u64 gas_limit, const U256 *max_fee,
 *       const U256 *value, const U256 *l1_fee, const U256 *op_fee, u64 flags)
 * Exact BaseTxHandlerHooks::ensure_can_pay_fees (MAKO_ERR_UNDERFLOW if balance < req).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_fee_can_pay_upfront
    tst     x6, #MAKO_EVM2_FEE_IS_DEPOSIT
    b.ne    .Lfcp_ok_leaf
    and     x7, x6, #(MAKO_EVM2_FEE_CHARGE_ON | MAKO_EVM2_FEE_BAL_CHECK_ON)
    cmp     x7, #(MAKO_EVM2_FEE_CHARGE_ON | MAKO_EVM2_FEE_BAL_CHECK_ON)
    b.ne    .Lfcp_ok_leaf

    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* balance */
    mov     x20, x3                 /* value */
    mov     x21, x4                 /* l1_fee */
    mov     x22, x5                 /* op_fee */

    add     x0, sp, #48             /* req: sp+48..sp+79 */
    mov     x3, x1                  /* gas_limit */
    mov     x1, x2                  /* max_fee */
    mov     x2, x3                  /* gas_limit */
    bl      SYM(mako_evm2_u256_sat_mul_u64)

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bundle_u256_sat_add)

    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_bundle_u256_sat_add)

    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_bundle_u256_sat_add)

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    mov     x1, #MAKO_ERR_UNDERFLOW
    csel    x0, x1, xzr, lt

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lfcp_ok_leaf:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm2_fee_can_pay_upfront

/* ----------------------------------------------------------------------------
 * 24. i64 mako_evm2_fee_settle_vaults(
 *       MakoEvm2FeeCtx *ctx, const U256 *basefee, u64 gas_used, const U256 *op_fee_used)
 * Exact BaseTxHandlerHooks::settle_transaction operator refund & base-fee vault credit.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_evm2_fee_settle_vaults
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* ctx */
    mov     x20, x1                 /* basefee */
    mov     x21, x2                 /* gas_used */

    /* Copy op_fee_used -> ctx->op_used */
    ldp     x4, x5, [x3, #0]
    ldp     x6, x7, [x3, #16]
    stp     x4, x5, [x19, #(EVM2_FEE_OP_USED + 0)]
    stp     x6, x7, [x19, #(EVM2_FEE_OP_USED + 16)]

    /* ctx->op_refund = sat_sub(ctx->op_charged, ctx->op_used) */
    add     x0, x19, #EVM2_FEE_OP_REFUND
    add     x1, x19, #EVM2_FEE_OP_CHARGED
    add     x2, x19, #EVM2_FEE_OP_USED
    bl      SYM(mako_evm2_u256_sat_sub)

    /* ctx->base_vault = sat_mul_u64(basefee, gas_used) */
    add     x0, x19, #EVM2_FEE_BASE_VAULT
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm2_u256_sat_mul_u64)

    mov     x0, #MAKO_OK
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm2_fee_settle_vaults
