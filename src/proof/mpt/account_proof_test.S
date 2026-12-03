/* Native AArch64 tests for Ethereum RLP Account & nested Storage-Slot MPT proofs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "mpt_defs.inc"

SECTION_RODATA
/* L2ToL1MessagePasser address 0x4200...0016. */
L_ap_passer_addr:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x16

/* Canonical RLP account: [nonce=7 (0x07), balance=0x100 (0x82,0x01,0x00),
 *   storageRoot (0xa0 || 32B), codeHash (0xa0 || 32B)].
 * Payload = 1 + 3 + 33 + 33 = 70 bytes -> list header 0xf8, 0x46 (2B), total = 72 bytes. */
L_ap_acct_rlp:
    .byte 0xf8, 0x46, 0x07, 0x82, 0x01, 0x00, 0xa0
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
    .byte 0xa0
    .byte 0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0
    .byte 0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70
L_ap_acct_rlp_end:

FN_BEGIN mako_test_mpt_account_and_storage_proof
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..143]  MakoMptAccount (112B)
     * [144..191] MakoWitnessStore (48B)
     * [192..447] entries[4] (256B)
     * [448..703] data_arena (256B)
     * [704..735] state_root (32B)
     * [736..767] addr_hash (32B)
     * [768..831] nibs (64B)
     * [832..959] leaf_rlp (128B)
     * [960..991] out_hash / u256 (32B) */

    /* 1. Direct RLP Account decode vector. */
    ADR_PAGE(x0, L_ap_acct_rlp)
    ADD_PAGEOFF(x0, L_ap_acct_rlp)
    mov     x1, #(L_ap_acct_rlp_end - L_ap_acct_rlp)
    add     x2, sp, #32
    bl      SYM(mako_mpt_decode_account)
    cbnz    x0, .Ltap_fail
    ldr     x0, [sp, #32 + MPT_ACCT_NONCE]
    cmp     x0, #7
    b.ne    .Ltap_fail
    ldr     x0, [sp, #32 + MPT_ACCT_BALANCE]
    cmp     x0, #0x100
    b.ne    .Ltap_fail
    ldr     x0, [sp, #32 + MPT_ACCT_EXISTS]
    cmp     x0, #1
    b.ne    .Ltap_fail

    /* 2. Build single-leaf state MPT for L2ToL1MessagePasser using real mako_trie_encode_leaf! */
    add     x0, sp, #144
    add     x1, sp, #192
    mov     x2, #4
    add     x3, sp, #448
    mov     x4, #256
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #736
    ADR_PAGE(x1, L_ap_passer_addr)
    ADD_PAGEOFF(x1, L_ap_passer_addr)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_keccak256)

    add     x0, sp, #768
    add     x1, sp, #736
    bl      SYM(mako_mpt_unpack_key32)

    add     x0, sp, #832
    mov     x1, #128
    add     x2, sp, #768
    mov     x3, #64
    ADR_PAGE(x4, L_ap_acct_rlp)
    ADD_PAGEOFF(x4, L_ap_acct_rlp)
    mov     x5, #(L_ap_acct_rlp_end - L_ap_acct_rlp)
    bl      SYM(mako_trie_encode_leaf)
    cmp     x0, #0
    b.le    .Ltap_fail
    mov     x2, x0              /* leaf_len */

    /* Insert leaf into WitnessStore under real Keccak-256 key -> state_root! */
    add     x0, sp, #144
    add     x1, sp, #832
    add     x3, sp, #704
    bl      SYM(mako_proof_host_put_keccak)
    cbnz    x0, .Ltap_fail

    /* 3. Verify L2ToL1MessagePasser withdrawals root against state_root! */
    add     x0, sp, #704
    add     x1, sp, #144
    add     x2, sp, #960
    bl      SYM(mako_mpt_verify_l2_withdrawals_root)
    cbnz    x0, .Ltap_fail
    add     x0, sp, #960
    bl      SYM(mako_mpt_is_empty_root)
    cmp     x0, #1
    b.ne    .Ltap_fail

    /* 4. Verify storage exclusion against EMPTY_ROOT_HASH -> returns zero U256! */
    add     x0, sp, #960
    add     x1, sp, #736
    add     x2, sp, #144
    add     x3, sp, #768
    bl      SYM(mako_mpt_verify_storage)
    cbnz    x0, .Ltap_fail
    add     x0, sp, #768
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ltap_fail

    mov     x0, #0
    b       .Ltap_done
.Ltap_fail:
    mov     x0, #1
.Ltap_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_test_mpt_account_and_storage_proof
