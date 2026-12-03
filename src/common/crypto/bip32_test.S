/* Official BIP-32 Test Vector 1 & BIP-39 Ethereum dev mnemonic tests for bip32.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* BIP-32 Test Vector 1 seed: 000102030405060708090a0b0c0d0e0f */
.p2align 3
.Lbip32_v1_seed:
    .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
    .byte 0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f

/* Path: m / 0' / 1 / 2' / 2 / 1000000000 */
.p2align 2
.Lbip32_v1_path:
    .word 0x80000000, 1, 0x80000002, 2, 1000000000

/* Expected m (master) privkey, chaincode, compressed pubkey */
.Lbip32_v1_m_k:
    .byte 0xe8,0xf3,0x2e,0x72,0x3d,0xec,0xf4,0x05,0x1a,0xef,0xac,0x8e,0x2c,0x93,0xc9,0xc5
    .byte 0xb2,0x14,0x31,0x38,0x17,0xcd,0xb0,0x1a,0x14,0x94,0xb9,0x17,0xc8,0x43,0x6b,0x35
.Lbip32_v1_m_c:
    .byte 0x87,0x3d,0xff,0x81,0xc0,0x2f,0x52,0x56,0x23,0xfd,0x1f,0xe5,0x16,0x7e,0xac,0x3a
    .byte 0x55,0xa0,0x49,0xde,0x3d,0x31,0x4b,0xb4,0x2e,0xe2,0x27,0xff,0xed,0x37,0xd5,0x08
.Lbip32_v1_m_pub:
    .byte 0x03
    .byte 0x39,0xa3,0x60,0x13,0x30,0x15,0x97,0xda,0xef,0x41,0xfb,0xe5,0x93,0xa0,0x2c,0xc5
    .byte 0x13,0xd0,0xb5,0x55,0x27,0xec,0x2d,0xf1,0x05,0x0e,0x2e,0x8f,0xf4,0x9c,0x85,0xc2

/* Expected m/0'/1/2'/2/1000000000 privkey, chaincode, compressed pubkey (0x02 prefix!) */
.Lbip32_v1_leaf_k:
    .byte 0x47,0x1b,0x76,0xe3,0x89,0xe5,0x28,0xd6,0xde,0x6d,0x81,0x68,0x57,0xe0,0x12,0xc5
    .byte 0x45,0x50,0x51,0xca,0xd6,0x66,0x08,0x50,0xe5,0x83,0x72,0xa6,0xc3,0xe6,0xe7,0xc8
.Lbip32_v1_leaf_c:
    .byte 0xc7,0x83,0xe6,0x7b,0x92,0x1d,0x2b,0xeb,0x8f,0x6b,0x38,0x9c,0xc6,0x46,0xd7,0x26
    .byte 0x3b,0x41,0x45,0x70,0x1d,0xad,0xd2,0x16,0x15,0x48,0xa8,0xb0,0x78,0xe6,0x5e,0x9e
.Lbip32_v1_leaf_pub:
    .byte 0x02
    .byte 0x2a,0x47,0x14,0x24,0xda,0x5e,0x65,0x74,0x99,0xd1,0xff,0x51,0xcb,0x43,0xc4,0x74
    .byte 0x81,0xa0,0x3b,0x1e,0x77,0xf9,0x51,0xfe,0x64,0xce,0xc9,0xf5,0xa4,0x8f,0x70,0x11

/* Well-known public Ethereum dev mnemonic (59 bytes). */
.Lbip39_dev_mn:
    .ascii "test test test test test test test test test test test junk"

/* Account #0: m/44'/60'/0'/0/0 */
.Leth_acct0_priv:
    .byte 0xac,0x09,0x74,0xbe,0xc3,0x9a,0x17,0xe3,0x6b,0xa4,0xa6,0xb4,0xd2,0x38,0xff,0x94
    .byte 0x4b,0xac,0xb4,0x78,0xcb,0xed,0x5e,0xfc,0xae,0x78,0x4d,0x7b,0xf4,0xf2,0xff,0x80
.Leth_acct0_addr:
    .byte 0xf3,0x9f,0xd6,0xe5,0x1a,0xad,0x88,0xf6,0xf4,0xce
    .byte 0x6a,0xb8,0x82,0x72,0x79,0xcf,0xff,0xb9,0x22,0x66

/* Account #1: m/44'/60'/0'/0/1 */
.Leth_acct1_priv:
    .byte 0x59,0xc6,0x99,0x5e,0x99,0x8f,0x97,0xa5,0xa0,0x04,0x49,0x66,0xf0,0x94,0x53,0x89
    .byte 0xdc,0x9e,0x86,0xda,0xe8,0x8c,0x7a,0x84,0x12,0xf4,0x60,0x3b,0x6b,0x78,0x69,0x0d
.Leth_acct1_addr:
    .byte 0x70,0x99,0x79,0x70,0xc5,0x18,0x12,0xdc,0x3a,0x01
    .byte 0x0c,0x7d,0x01,0xb5,0x0e,0x0d,0x17,0xdc,0x79,0xc8

/* Zero 32-byte invalid private key */
.Lzero_key32:
    .space 32, 0

.text

/* Helper: compare x2 bytes at x0 vs x1 -> x0 = 1 if equal else 0. */
.Lb32_eq:
    mov     x3, #0
.Lb32_eq_loop:
    cmp     x3, x2
    b.hs    .Lb32_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lb32_eq_no
    add     x3, x3, #1
    b       .Lb32_eq_loop
.Lb32_eq_yes:
    mov     x0, #1
    ret
.Lb32_eq_no:
    mov     x0, #0
    ret

/* Test official BIP-32 Test Vector 1 (master + 5-level hardened/normal path + pubkey)
 * and negative error cases. */
FN_BEGIN mako_test_bip32_vectors
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    /* k=#32(32), c=#64(32), pub=#96(48: 33B) */

    /* 1. Master key from seed */
    add     x0, sp, #32
    add     x1, sp, #64
    ADR_PAGE(x2, .Lbip32_v1_seed)
    ADD_PAGEOFF(x2, .Lbip32_v1_seed)
    mov     x3, #16
    bl      SYM(mako_bip32_master_from_seed)
    cbnz    x0, .Lb32_t_fail

    add     x0, sp, #32
    ADR_PAGE(x1, .Lbip32_v1_m_k)
    ADD_PAGEOFF(x1, .Lbip32_v1_m_k)
    mov     x2, #32
    bl      .Lb32_eq
    cbz     x0, .Lb32_t_fail

    add     x0, sp, #64
    ADR_PAGE(x1, .Lbip32_v1_m_c)
    ADD_PAGEOFF(x1, .Lbip32_v1_m_c)
    mov     x2, #32
    bl      .Lb32_eq
    cbz     x0, .Lb32_t_fail

    add     x0, sp, #96
    add     x1, sp, #32
    bl      SYM(mako_bip32_priv_to_pub33)
    cbnz    x0, .Lb32_t_fail
    add     x0, sp, #96
    ADR_PAGE(x1, .Lbip32_v1_m_pub)
    ADD_PAGEOFF(x1, .Lbip32_v1_m_pub)
    mov     x2, #33
    bl      .Lb32_eq
    cbz     x0, .Lb32_t_fail

    /* 2. Full path m/0'/1/2'/2/1000000000 (tests hardened + normal + aliasing + 0x02 pub) */
    add     x0, sp, #32
    add     x1, sp, #64
    ADR_PAGE(x2, .Lbip32_v1_seed)
    ADD_PAGEOFF(x2, .Lbip32_v1_seed)
    mov     x3, #16
    ADR_PAGE(x4, .Lbip32_v1_path)
    ADD_PAGEOFF(x4, .Lbip32_v1_path)
    mov     x5, #5
    bl      SYM(mako_bip32_derive_path)
    cbnz    x0, .Lb32_t_fail

    add     x0, sp, #32
    ADR_PAGE(x1, .Lbip32_v1_leaf_k)
    ADD_PAGEOFF(x1, .Lbip32_v1_leaf_k)
    mov     x2, #32
    bl      .Lb32_eq
    cbz     x0, .Lb32_t_fail

    add     x0, sp, #64
    ADR_PAGE(x1, .Lbip32_v1_leaf_c)
    ADD_PAGEOFF(x1, .Lbip32_v1_leaf_c)
    mov     x2, #32
    bl      .Lb32_eq
    cbz     x0, .Lb32_t_fail

    add     x0, sp, #96
    add     x1, sp, #32
    bl      SYM(mako_bip32_priv_to_pub33)
    cbnz    x0, .Lb32_t_fail
    add     x0, sp, #96
    ADR_PAGE(x1, .Lbip32_v1_leaf_pub)
    ADD_PAGEOFF(x1, .Lbip32_v1_leaf_pub)
    mov     x2, #33
    bl      .Lb32_eq
    cbz     x0, .Lb32_t_fail

    /* 3. Negative checks: seed len < 16, seed len > 64, zero privkey, passphrase > 256 */
    add     x0, sp, #32
    add     x1, sp, #64
    ADR_PAGE(x2, .Lbip32_v1_seed)
    ADD_PAGEOFF(x2, .Lbip32_v1_seed)
    mov     x3, #15
    bl      SYM(mako_bip32_master_from_seed)
    cmn     x0, #15
    b.ne    .Lb32_t_fail

    add     x0, sp, #32
    add     x1, sp, #64
    ADR_PAGE(x2, .Lbip32_v1_seed)
    ADD_PAGEOFF(x2, .Lbip32_v1_seed)
    mov     x3, #65
    bl      SYM(mako_bip32_master_from_seed)
    cmn     x0, #15
    b.ne    .Lb32_t_fail

    add     x0, sp, #96
    ADR_PAGE(x1, .Lzero_key32)
    ADD_PAGEOFF(x1, .Lzero_key32)
    bl      SYM(mako_bip32_priv_to_pub33)
    cmn     x0, #15
    b.ne    .Lb32_t_fail

    add     x0, sp, #32
    ADR_PAGE(x1, .Lbip39_dev_mn)
    ADD_PAGEOFF(x1, .Lbip39_dev_mn)
    mov     x2, #59
    mov     x3, x1
    mov     x4, #257
    bl      SYM(mako_bip39_mnemonic_to_seed)
    cmn     x0, #15
    b.ne    .Lb32_t_fail

    mov     x0, #0
    b       .Lb32_t_ret
.Lb32_t_fail:
    mov     x0, #1
.Lb32_t_ret:
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_bip32_vectors

/* Test BIP-39 + BIP-32 Ethereum dev accounts #0 and #1 (m/44'/60'/0'/0/{0,1}). */
FN_BEGIN mako_test_bip39_eth_accounts
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* priv=#32(32), addr=#64(20) */

    /* Account #0 */
    add     x0, sp, #32
    add     x1, sp, #64
    ADR_PAGE(x2, .Lbip39_dev_mn)
    ADD_PAGEOFF(x2, .Lbip39_dev_mn)
    mov     x3, #59
    mov     x4, x2
    mov     x5, #0
    mov     w6, #0
    bl      SYM(mako_bip39_eth_account)
    cbnz    x0, .Lb39_t_fail

    add     x0, sp, #32
    ADR_PAGE(x1, .Leth_acct0_priv)
    ADD_PAGEOFF(x1, .Leth_acct0_priv)
    mov     x2, #32
    bl      .Lb32_eq
    cbz     x0, .Lb39_t_fail

    add     x0, sp, #64
    ADR_PAGE(x1, .Leth_acct0_addr)
    ADD_PAGEOFF(x1, .Leth_acct0_addr)
    mov     x2, #20
    bl      .Lb32_eq
    cbz     x0, .Lb39_t_fail

    /* Account #1 */
    add     x0, sp, #32
    add     x1, sp, #64
    ADR_PAGE(x2, .Lbip39_dev_mn)
    ADD_PAGEOFF(x2, .Lbip39_dev_mn)
    mov     x3, #59
    mov     x4, x2
    mov     x5, #0
    mov     w6, #1
    bl      SYM(mako_bip39_eth_account)
    cbnz    x0, .Lb39_t_fail

    add     x0, sp, #32
    ADR_PAGE(x1, .Leth_acct1_priv)
    ADD_PAGEOFF(x1, .Leth_acct1_priv)
    mov     x2, #32
    bl      .Lb32_eq
    cbz     x0, .Lb39_t_fail

    add     x0, sp, #64
    ADR_PAGE(x1, .Leth_acct1_addr)
    ADD_PAGEOFF(x1, .Leth_acct1_addr)
    mov     x2, #20
    bl      .Lb32_eq
    cbz     x0, .Lb39_t_fail

    mov     x0, #0
    b       .Lb39_t_ret
.Lb39_t_fail:
    mov     x0, #1
.Lb39_t_ret:
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_bip39_eth_accounts
