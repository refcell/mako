/*
 * End-to-end tests for Base protocol upgrades:
 *   - EIP-7825 Azul per-tx gas cap (2^24, deposits exempt)
 *   - EIP-7823 / EIP-7883 Azul ModExp caps & repricing
 *   - Jovian BN254 Pairing & BLS12-381 caps, Azul P256 repricing
 *   - Canyon Create2Deployer irregular transition + live computeAddress & deploy execution
 *   - Denim BaseTime irregular transition + live Proxy DELEGATECALL execution
 *   - Everest NonceManager 0xEF sentinel stub transition & idempotency
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

SECTION_RODATA

    .balign 8
L_bu_addr_sender:
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0xa1

    .balign 8
L_bu_addr_recv:
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0xa2

    .balign 8
L_bu_addr_depositor:
    .byte   0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad
    .byte   0xde, 0xad, 0xde, 0xad, 0xde, 0xad, 0xde, 0xad
    .byte   0xde, 0xad, 0x00, 0x01

    .balign 8
L_bu_addr_c2:
    .byte   0x13, 0xb0, 0xd8, 0x5c, 0xcb, 0x8b, 0xf8, 0x60
    .byte   0xb6, 0xb7, 0x9a, 0xf3, 0x02, 0x9f, 0xca, 0x08
    .byte   0x1a, 0xe9, 0xbe, 0xf2

    .balign 8
L_bu_c2_codehash:
    .byte   0xb0, 0x55, 0x0b, 0x5b, 0x43, 0x1e, 0x30, 0xd3
    .byte   0x80, 0x00, 0xef, 0xb7, 0x10, 0x7a, 0xaa, 0x0a
    .byte   0xde, 0x03, 0xd4, 0x8a, 0x71, 0x98, 0xa1, 0x40
    .byte   0xed, 0xda, 0x9d, 0x27, 0x13, 0x44, 0x68, 0xb2

    .balign 8
L_bu_addr_bt_proxy:
    .byte   0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x30

    .balign 8
L_bu_addr_bt_impl:
    .byte   0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3
    .byte   0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3, 0xc0, 0xd3
    .byte   0xc0, 0xd3, 0x00, 0x30

    .balign 8
L_bu_bt_codehash:
    .byte   0x9c, 0x4c, 0x8a, 0x49, 0x7a, 0x69, 0xd0, 0xb8
    .byte   0xf2, 0xba, 0x67, 0xbe, 0x0b, 0xee, 0x7a, 0x13
    .byte   0x73, 0x18, 0x60, 0x55, 0x97, 0x8c, 0x3b, 0xe6
    .byte   0xec, 0x30, 0x68, 0xe0, 0xec, 0x27, 0xf3, 0x2a

    .balign 8
L_bu_addr_nonce_mgr:
    .byte   0x81, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0xaa, 0x01

    .balign 8
L_bu_impl_slot:
    .quad   0x20a3ca505d382bbc, 0xca3e2076cc3735a9
    .quad   0x0667c828492db98d, 0x360894a13ba1a321

    .balign 8
L_bu_admin_slot:
    .quad   0xd6a717850b5d6103, 0x243e63b6e8ee1178
    .quad   0x73ae13b9f8a6016e, 0xb53127684a568b31

    .balign 8
L_bu_exp_admin:
    .quad   0x0000000000000018, 0x0000000000000000
    .quad   0x0000000042000000, 0x0000000000000000

    .balign 8
L_bu_exp_impl:
    .quad   0xc0d3c0d3c0d30030, 0xc0d3c0d3c0d3c0d3
    .quad   0x00000000c0d3c0d3, 0x0000000000000000

    .balign 8
L_bu_custom_impl:
    .quad   0x000000000000dead, 0x0, 0x0, 0x0

    /* 22-byte initCode deploying 10-byte runtime: PUSH1 42; PUSH1 0; MSTORE; RETURN(0,32). */
    .balign 8
L_bu_init_code:
    .byte   0x60, 0x0a, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60
    .byte   0x0a, 0x60, 0x00, 0xf3, 0x60, 0x2a, 0x60, 0x00
    .byte   0x52, 0x60, 0x20, 0x60, 0x00, 0xf3

    .balign 8
L_bu_salt:
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe

    /* BaseTime calldata: setTimestampMillisPart(600) = 0x86bdf394 || uint256(0x0258). */
    .balign 8
L_bu_cd_set_600:
    .byte   0x86, 0xbd, 0xf3, 0x94
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x58

    /* BaseTime calldata: setTimestampMillisPart(800) = 0x86bdf394 || uint256(0x0320). */
    .balign 8
L_bu_cd_set_800:
    .byte   0x86, 0xbd, 0xf3, 0x94
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x20

    .balign 8
L_bu_cd_millis_part:
    .byte   0x7b, 0x2f, 0xea, 0x99

    .balign 8
L_bu_cd_timestamp_ms:
    .byte   0x57, 0x45, 0xa6, 0x77

    .balign 8
L_bu_custom_code:
    .byte   0x60, 0x01, 0x00

    .balign 8
L_bu_ef_byte:
    .byte   0xef

    /* Canonical OP-Stack predeploy Proxy runtime bytecode (2059 bytes). */
    .balign 8
L_bu_proxy_code:
    .byte   0x60, 0x80, 0x60, 0x40, 0x52, 0x60, 0x04, 0x36, 0x10, 0x61, 0x00, 0x5e
    .byte   0x57, 0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x80, 0x63, 0x5c, 0x60, 0xda
    .byte   0x1b, 0x11, 0x61, 0x00, 0x43, 0x57, 0x80, 0x63, 0x5c, 0x60, 0xda, 0x1b
    .byte   0x14, 0x61, 0x00, 0xbe, 0x57, 0x80, 0x63, 0x8f, 0x28, 0x39, 0x70, 0x14
    .byte   0x61, 0x00, 0xf8, 0x57, 0x80, 0x63, 0xf8, 0x51, 0xa4, 0x40, 0x14, 0x61
    .byte   0x01, 0x18, 0x57, 0x61, 0x00, 0x6d, 0x56, 0x5b, 0x80, 0x63, 0x36, 0x59
    .byte   0xcf, 0xe6, 0x14, 0x61, 0x00, 0x75, 0x57, 0x80, 0x63, 0x4f, 0x1e, 0xf2
    .byte   0x86, 0x14, 0x61, 0x00, 0x95, 0x57, 0x61, 0x00, 0x6d, 0x56, 0x5b, 0x36
    .byte   0x61, 0x00, 0x6d, 0x57, 0x61, 0x00, 0x6b, 0x61, 0x01, 0x2d, 0x56, 0x5b
    .byte   0x00, 0x5b, 0x61, 0x00, 0x6b, 0x61, 0x01, 0x2d, 0x56, 0x5b, 0x34, 0x80
    .byte   0x15, 0x61, 0x00, 0x81, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x50, 0x61
    .byte   0x00, 0x6b, 0x61, 0x00, 0x90, 0x36, 0x60, 0x04, 0x61, 0x06, 0xdd, 0x56
    .byte   0x5b, 0x61, 0x02, 0x24, 0x56, 0x5b, 0x61, 0x00, 0xa8, 0x61, 0x00, 0xa3
    .byte   0x36, 0x60, 0x04, 0x61, 0x06, 0xf8, 0x56, 0x5b, 0x61, 0x02, 0x96, 0x56
    .byte   0x5b, 0x60, 0x40, 0x51, 0x61, 0x00, 0xb5, 0x91, 0x90, 0x61, 0x07, 0x7b
    .byte   0x56, 0x5b, 0x60, 0x40, 0x51, 0x80, 0x91, 0x03, 0x90, 0xf3, 0x5b, 0x34
    .byte   0x80, 0x15, 0x61, 0x00, 0xca, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x50
    .byte   0x61, 0x00, 0xd3, 0x61, 0x04, 0x19, 0x56, 0x5b, 0x60, 0x40, 0x51, 0x73
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x90, 0x91, 0x16, 0x81
    .byte   0x52, 0x60, 0x20, 0x01, 0x61, 0x00, 0xb5, 0x56, 0x5b, 0x34, 0x80, 0x15
    .byte   0x61, 0x01, 0x04, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x50, 0x61, 0x00
    .byte   0x6b, 0x61, 0x01, 0x13, 0x36, 0x60, 0x04, 0x61, 0x06, 0xdd, 0x56, 0x5b
    .byte   0x61, 0x04, 0xb0, 0x56, 0x5b, 0x34, 0x80, 0x15, 0x61, 0x01, 0x24, 0x57
    .byte   0x60, 0x00, 0x80, 0xfd, 0x5b, 0x50, 0x61, 0x00, 0xd3, 0x61, 0x05, 0x17
    .byte   0x56, 0x5b, 0x60, 0x00, 0x61, 0x01, 0x57, 0x7f, 0x36, 0x08, 0x94, 0xa1
    .byte   0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d
    .byte   0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50
    .byte   0x5d, 0x38, 0x2b, 0xbc, 0x54, 0x90, 0x56, 0x5b, 0x90, 0x50, 0x73, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x81, 0x16, 0x61, 0x02, 0x01
    .byte   0x57, 0x60, 0x40, 0x51, 0x7f, 0x08, 0xc3, 0x79, 0xa0, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x81, 0x52, 0x60, 0x20, 0x60, 0x04, 0x82, 0x01, 0x52, 0x60, 0x25
    .byte   0x60, 0x24, 0x82, 0x01, 0x52, 0x7f, 0x50, 0x72, 0x6f, 0x78, 0x79, 0x3a
    .byte   0x20, 0x69, 0x6d, 0x70, 0x6c, 0x65, 0x6d, 0x65, 0x6e, 0x74, 0x61, 0x74
    .byte   0x69, 0x6f, 0x6e, 0x20, 0x6e, 0x6f, 0x74, 0x20, 0x69, 0x6e, 0x69, 0x74
    .byte   0x69, 0x61, 0x60, 0x44, 0x82, 0x01, 0x52, 0x7f, 0x6c, 0x69, 0x7a, 0x65
    .byte   0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x60, 0x64, 0x82, 0x01, 0x52, 0x60, 0x84, 0x01
    .byte   0x5b, 0x60, 0x40, 0x51, 0x80, 0x91, 0x03, 0x90, 0xfd, 0x5b, 0x36, 0x60
    .byte   0x00, 0x80, 0x37, 0x60, 0x00, 0x80, 0x36, 0x60, 0x00, 0x84, 0x5a, 0xf4
    .byte   0x3d, 0x60, 0x00, 0x80, 0x3e, 0x80, 0x61, 0x02, 0x1e, 0x57, 0x3d, 0x60
    .byte   0x00, 0xfd, 0x5b, 0x50, 0x3d, 0x60, 0x00, 0xf3, 0x5b, 0x7f, 0xb5, 0x31
    .byte   0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6
    .byte   0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7
    .byte   0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03, 0x54, 0x73, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0x16, 0x33, 0x73, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0x16, 0x14, 0x80, 0x61, 0x02, 0x7d, 0x57, 0x50, 0x33
    .byte   0x15, 0x5b, 0x15, 0x61, 0x02, 0x8e, 0x57, 0x61, 0x02, 0x8b, 0x81, 0x61
    .byte   0x05, 0xa3, 0x56, 0x5b, 0x50, 0x56, 0x5b, 0x61, 0x02, 0x8b, 0x61, 0x01
    .byte   0x2d, 0x56, 0x5b, 0x60, 0x60, 0x61, 0x02, 0xc0, 0x7f, 0xb5, 0x31, 0x27
    .byte   0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01
    .byte   0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17
    .byte   0x85, 0x0b, 0x5d, 0x61, 0x03, 0x54, 0x90, 0x56, 0x5b, 0x73, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x33, 0x73, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x14, 0x80, 0x61, 0x02, 0xf7, 0x57
    .byte   0x50, 0x33, 0x15, 0x5b, 0x15, 0x61, 0x04, 0x0a, 0x57, 0x61, 0x03, 0x05
    .byte   0x84, 0x61, 0x05, 0xa3, 0x56, 0x5b, 0x60, 0x00, 0x80, 0x85, 0x73, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x85, 0x85, 0x60, 0x40
    .byte   0x51, 0x61, 0x03, 0x2f, 0x92, 0x91, 0x90, 0x61, 0x07, 0xee, 0x56, 0x5b
    .byte   0x60, 0x00, 0x60, 0x40, 0x51, 0x80, 0x83, 0x03, 0x81, 0x85, 0x5a, 0xf4
    .byte   0x91, 0x50, 0x50, 0x3d, 0x80, 0x60, 0x00, 0x81, 0x14, 0x61, 0x03, 0x6a
    .byte   0x57, 0x60, 0x40, 0x51, 0x91, 0x50, 0x60, 0x1f, 0x19, 0x60, 0x3f, 0x3d
    .byte   0x01, 0x16, 0x82, 0x01, 0x60, 0x40, 0x52, 0x3d, 0x82, 0x52, 0x3d, 0x60
    .byte   0x00, 0x60, 0x20, 0x84, 0x01, 0x3e, 0x61, 0x03, 0x6f, 0x56, 0x5b, 0x60
    .byte   0x60, 0x91, 0x50, 0x5b, 0x50, 0x91, 0x50, 0x91, 0x50, 0x81, 0x61, 0x04
    .byte   0x01, 0x57, 0x60, 0x40, 0x51, 0x7f, 0x08, 0xc3, 0x79, 0xa0, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x81, 0x52, 0x60, 0x20, 0x60, 0x04, 0x82, 0x01, 0x52, 0x60
    .byte   0x39, 0x60, 0x24, 0x82, 0x01, 0x52, 0x7f, 0x50, 0x72, 0x6f, 0x78, 0x79
    .byte   0x3a, 0x20, 0x64, 0x65, 0x6c, 0x65, 0x67, 0x61, 0x74, 0x65, 0x63, 0x61
    .byte   0x6c, 0x6c, 0x20, 0x74, 0x6f, 0x20, 0x6e, 0x65, 0x77, 0x20, 0x69, 0x6d
    .byte   0x70, 0x6c, 0x65, 0x60, 0x44, 0x82, 0x01, 0x52, 0x7f, 0x6d, 0x65, 0x6e
    .byte   0x74, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x72
    .byte   0x61, 0x63, 0x74, 0x20, 0x66, 0x61, 0x69, 0x6c, 0x65, 0x64, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x64, 0x82, 0x01, 0x52, 0x60, 0x84
    .byte   0x01, 0x61, 0x01, 0xf8, 0x56, 0x5b, 0x91, 0x50, 0x61, 0x04, 0x12, 0x90
    .byte   0x50, 0x56, 0x5b, 0x61, 0x04, 0x12, 0x61, 0x01, 0x2d, 0x56, 0x5b, 0x93
    .byte   0x92, 0x50, 0x50, 0x50, 0x56, 0x5b, 0x60, 0x00, 0x61, 0x04, 0x43, 0x7f
    .byte   0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9
    .byte   0xf8, 0xa6, 0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78
    .byte   0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03, 0x54, 0x90, 0x56, 0x5b
    .byte   0x73, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x33, 0x73
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x14, 0x80, 0x61
    .byte   0x04, 0x7a, 0x57, 0x50, 0x33, 0x15, 0x5b, 0x15, 0x61, 0x04, 0xa5, 0x57
    .byte   0x50, 0x7f, 0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67
    .byte   0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37
    .byte   0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc, 0x54, 0x90
    .byte   0x56, 0x5b, 0x61, 0x04, 0xad, 0x61, 0x01, 0x2d, 0x56, 0x5b, 0x90, 0x56
    .byte   0x5b, 0x7f, 0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae
    .byte   0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee
    .byte   0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03, 0x54, 0x73
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x33, 0x73, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x14, 0x80, 0x61, 0x05
    .byte   0x09, 0x57, 0x50, 0x33, 0x15, 0x5b, 0x15, 0x61, 0x02, 0x8e, 0x57, 0x61
    .byte   0x02, 0x8b, 0x81, 0x61, 0x06, 0x0c, 0x56, 0x5b, 0x60, 0x00, 0x61, 0x05
    .byte   0x41, 0x7f, 0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae
    .byte   0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee
    .byte   0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03, 0x54, 0x90
    .byte   0x56, 0x5b, 0x73, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16
    .byte   0x33, 0x73, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x16, 0x14
    .byte   0x80, 0x61, 0x05, 0x78, 0x57, 0x50, 0x33, 0x15, 0x5b, 0x15, 0x61, 0x04
    .byte   0xa5, 0x57, 0x50, 0x7f, 0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31
    .byte   0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6
    .byte   0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03
    .byte   0x54, 0x90, 0x56, 0x5b, 0x7f, 0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3
    .byte   0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20
    .byte   0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b
    .byte   0xbc, 0x81, 0x81, 0x55, 0x60, 0x40, 0x51, 0x73, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0x83, 0x16, 0x90, 0x7f, 0xbc, 0x7c, 0xd7, 0x5a
    .byte   0x20, 0xee, 0x27, 0xfd, 0x9a, 0xde, 0xba, 0xb3, 0x20, 0x41, 0xf7, 0x55
    .byte   0x21, 0x4d, 0xbc, 0x6b, 0xff, 0xa9, 0x0c, 0xc0, 0x22, 0x5b, 0x39, 0xda
    .byte   0x2e, 0x5c, 0x2d, 0x3b, 0x90, 0x60, 0x00, 0x90, 0xa2, 0x50, 0x50, 0x56
    .byte   0x5b, 0x60, 0x00, 0x61, 0x06, 0x36, 0x7f, 0xb5, 0x31, 0x27, 0x68, 0x4a
    .byte   0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e, 0x24
    .byte   0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85, 0x0b
    .byte   0x5d, 0x61, 0x03, 0x54, 0x90, 0x56, 0x5b, 0x7f, 0xb5, 0x31, 0x27, 0x68
    .byte   0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e
    .byte   0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85
    .byte   0x0b, 0x5d, 0x61, 0x03, 0x83, 0x81, 0x55, 0x60, 0x40, 0x80, 0x51, 0x73
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0x85, 0x16, 0x82
    .byte   0x52, 0x86, 0x16, 0x60, 0x20, 0x82, 0x01, 0x52, 0x92, 0x93, 0x50, 0x90
    .byte   0x91, 0x7f, 0x7e, 0x64, 0x4d, 0x79, 0x42, 0x2f, 0x17, 0xc0, 0x1e, 0x48
    .byte   0x94, 0xb5, 0xf4, 0xf5, 0x88, 0xd3, 0x31, 0xeb, 0xfa, 0x28, 0x65, 0x3d
    .byte   0x42, 0xae, 0x83, 0x2d, 0xc5, 0x9e, 0x38, 0xc9, 0x79, 0x8f, 0x91, 0x01
    .byte   0x60, 0x40, 0x51, 0x80, 0x91, 0x03, 0x90, 0xa1, 0x50, 0x50, 0x50, 0x56
    .byte   0x5b, 0x80, 0x35, 0x73, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0x81, 0x16, 0x81, 0x14, 0x61, 0x06, 0xd8, 0x57, 0x60, 0x00, 0x80, 0xfd
    .byte   0x5b, 0x91, 0x90, 0x50, 0x56, 0x5b, 0x60, 0x00, 0x60, 0x20, 0x82, 0x84
    .byte   0x03, 0x12, 0x15, 0x61, 0x06, 0xef, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b
    .byte   0x61, 0x04, 0x12, 0x82, 0x61, 0x06, 0xb4, 0x56, 0x5b, 0x60, 0x00, 0x80
    .byte   0x60, 0x00, 0x60, 0x40, 0x84, 0x86, 0x03, 0x12, 0x15, 0x61, 0x07, 0x0d
    .byte   0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x61, 0x07, 0x16, 0x84, 0x61, 0x06
    .byte   0xb4, 0x56, 0x5b, 0x92, 0x50, 0x60, 0x20, 0x84, 0x01, 0x35, 0x67, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0x82, 0x11, 0x15, 0x61
    .byte   0x07, 0x33, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x81, 0x86, 0x01, 0x91
    .byte   0x50, 0x86, 0x60, 0x1f, 0x83, 0x01, 0x12, 0x61, 0x07, 0x47, 0x57, 0x60
    .byte   0x00, 0x80, 0xfd, 0x5b, 0x81, 0x35, 0x81, 0x81, 0x11, 0x15, 0x61, 0x07
    .byte   0x56, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x87, 0x60, 0x20, 0x82, 0x85
    .byte   0x01, 0x01, 0x11, 0x15, 0x61, 0x07, 0x68, 0x57, 0x60, 0x00, 0x80, 0xfd
    .byte   0x5b, 0x60, 0x20, 0x83, 0x01, 0x94, 0x50, 0x80, 0x93, 0x50, 0x50, 0x50
    .byte   0x50, 0x92, 0x50, 0x92, 0x50, 0x92, 0x56, 0x5b, 0x60, 0x00, 0x60, 0x20
    .byte   0x80, 0x83, 0x52, 0x83, 0x51, 0x80, 0x82, 0x85, 0x01, 0x52, 0x60, 0x00
    .byte   0x5b, 0x81, 0x81, 0x10, 0x15, 0x61, 0x07, 0xa8, 0x57, 0x85, 0x81, 0x01
    .byte   0x83, 0x01, 0x51, 0x85, 0x82, 0x01, 0x60, 0x40, 0x01, 0x52, 0x82, 0x01
    .byte   0x61, 0x07, 0x8c, 0x56, 0x5b, 0x81, 0x81, 0x11, 0x15, 0x61, 0x07, 0xba
    .byte   0x57, 0x60, 0x00, 0x60, 0x40, 0x83, 0x87, 0x01, 0x01, 0x52, 0x5b, 0x50
    .byte   0x60, 0x1f, 0x01, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe0
    .byte   0x16, 0x92, 0x90, 0x92, 0x01, 0x60, 0x40, 0x01, 0x93, 0x92, 0x50, 0x50
    .byte   0x50, 0x56, 0x5b, 0x81, 0x83, 0x82, 0x37, 0x60, 0x00, 0x91, 0x01, 0x90
    .byte   0x81, 0x52, 0x91, 0x90, 0x50, 0x56, 0xfe, 0xa1, 0x64, 0x73, 0x6f, 0x6c
    .byte   0x63, 0x43, 0x00, 0x08, 0x0f, 0x00, 0x0a

.bss
    .balign 16
L_bu_state:     .skip EVM_STATE_SIZE
L_bu_vt:        .skip EVM_HVT_SIZE
L_bu_host:      .skip EVM_HOST_SIZE
L_bu_env:       .skip EVM_ENV_SIZE
L_bu_accts:     .skip (32 * EVM_AE_SIZE)
L_bu_slots:     .skip (64 * EVM_SE_SIZE)
L_bu_trans:     .skip (16 * EVM_TE_SIZE)
L_bu_jrn:       .skip (128 * EVM_JE_SIZE)
L_bu_logs:      .skip (16 * EVM_LE_SIZE)
L_bu_arena:     .skip (2 * EVM_CHILD_ARENA_STRIDE)
L_bu_code:      .skip 4096
L_bu_tx:        .skip EVM_TXR_SIZE
L_bu_out:       .skip EVM_TXO_SIZE
L_bu_breq:      .skip EVM_BREQ_SIZE
L_bu_bres:      .skip EVM_BRES_SIZE
L_bu_ret:       .skip 128
L_bu_cd_buf:    .skip 256
L_bu_modexp_in: .skip 256

.text

/* Helper: reset state/host/env with 30,000,000 block gaslimit, basefee=10, ts=1700000000. */
L_bu_init_all:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x19, L_bu_state)
    ADD_PAGEOFF(x19, L_bu_state)
    mov     x0, x19
    ADR_PAGE(x1, L_bu_accts)
    ADD_PAGEOFF(x1, L_bu_accts)
    mov     x2, #32
    ADR_PAGE(x3, L_bu_slots)
    ADD_PAGEOFF(x3, L_bu_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_bu_trans)
    ADD_PAGEOFF(x5, L_bu_trans)
    mov     x6, #16
    bl      SYM(mako_evm_state_init)
    mov     x0, x19
    ADR_PAGE(x1, L_bu_jrn)
    ADD_PAGEOFF(x1, L_bu_jrn)
    mov     x2, #128
    ADR_PAGE(x3, L_bu_logs)
    ADD_PAGEOFF(x3, L_bu_logs)
    mov     x4, #16
    bl      SYM(mako_evm_state_bind_journal)
    ADR_PAGE(x20, L_bu_env)
    ADD_PAGEOFF(x20, L_bu_env)
    mov     x0, x20
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x4, #0xc380                      // 30,000,000 = 0x01c9c380
    movk    x4, #0x01c9, lsl #16
    str     x4, [x20, #EVM_ENV_GASLIMIT]
    mov     x4, #10
    str     x4, [x20, #EVM_ENV_BASEFEE]
    movz    x4, #0xa600                      // 1,700,000,000 = 0x6553f100 -> 0xf100 + 0x6553<<16
    movz    x4, #0xf100
    movk    x4, #0x6553, lsl #16
    str     x4, [x20, #EVM_ENV_TIMESTAMP]
    mov     x4, #100
    str     x4, [x20, #EVM_ENV_NUMBER]
    movz    x4, #8453
    str     x4, [x20, #EVM_ENV_CHAINID]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_vt)
    ADD_PAGEOFF(x1, L_bu_vt)
    mov     x2, x19
    mov     x3, x20
    ADR_PAGE(x4, L_bu_arena)
    ADD_PAGEOFF(x4, L_bu_arena)
    movz    x5, #0x8400                      // 2 * 49664 = 99328 = 0x18400
    movk    x5, #0x0001, lsl #16
    bl      SYM(mako_evm_host_init)
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_code)
    ADD_PAGEOFF(x1, L_bu_code)
    mov     x2, #4096
    bl      SYM(mako_evm_host_bind_code_arena)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: fund account addr (x0) with 1e18 wei in L_bu_state. */
L_bu_fund_acct:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x1, x0
    ADR_PAGE(x19, L_bu_state)
    ADD_PAGEOFF(x19, L_bu_state)
    mov     x0, x19
    add     x2, sp, #32
    bl      SYM(mako_evm_state_get_acct)
    ldr     x3, [sp, #32]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x3, lsl #7
    movz    x5, #0x0000
    movk    x5, #0x0de0, lsl #48             // 10^18 = 0x0de0b6b3a7640000
    movk    x5, #0xb6b3, lsl #32
    movk    x5, #0xa764, lsl #16
    stp     x5, xzr, [x4, #EVM_AE_BALANCE]
    stp     xzr, xzr, [x4, #(EVM_AE_BALANCE + 16)]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* i64 mako_test_evm_eip7825_and_precompile_parity(void) -> 0 on pass. */
FN_BEGIN mako_test_evm_eip7825_and_precompile_parity
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* --- 1. EIP-7825 direct boundary checks --- */
    movz    x19, #0xc380                     // 30,000,000
    movk    x19, #0x01c9, lsl #16
    movz    x20, #0x0100, lsl #16            // 16,777,216 = 2^24
    /* Jovian non-deposit 20M (<= 30M) -> OK */
    mov     x0, #EVM_SPEC_JOVIAN
    mov     x1, #2
    movz    x2, #0x2d00                      // 20,000,000 = 0x01312d00
    movk    x2, #0x0131, lsl #16
    mov     x3, x19
    bl      SYM(mako_evm_tx_check_gas_limit)
    cbnz    x0, .Ltp_fail
    /* Azul non-deposit == 2^24 -> OK */
    mov     x0, #EVM_SPEC_AZUL
    mov     x1, #2
    mov     x2, x20
    mov     x3, x19
    bl      SYM(mako_evm_tx_check_gas_limit)
    cbnz    x0, .Ltp_fail
    /* Azul non-deposit == 2^24 + 1 -> MAKO_ERR_INVALID */
    mov     x0, #EVM_SPEC_AZUL
    mov     x1, #2
    add     x2, x20, #1
    mov     x3, x19
    bl      SYM(mako_evm_tx_check_gas_limit)
    cmn     x0, #1
    b.ne    .Ltp_fail
    /* Everest non-deposit == 2^24 + 1 -> MAKO_ERR_INVALID */
    mov     x0, #EVM_SPEC_EVEREST
    mov     x1, #2
    add     x2, x20, #1
    mov     x3, x19
    bl      SYM(mako_evm_tx_check_gas_limit)
    cmn     x0, #1
    b.ne    .Ltp_fail
    /* Azul deposit (0x7E) 25M (> 2^24, <= 30M) -> OK (exempt!) */
    mov     x0, #EVM_SPEC_AZUL
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    movz    x2, #0x7840                      // 25,000,000 = 0x017d7840
    movk    x2, #0x017d, lsl #16
    mov     x3, x19
    bl      SYM(mako_evm_tx_check_gas_limit)
    cbnz    x0, .Ltp_fail
    /* Azul deposit 30M + 1 -> MAKO_ERR_INVALID (exceeds block gas limit) */
    mov     x0, #EVM_SPEC_AZUL
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    add     x2, x19, #1
    mov     x3, x19
    bl      SYM(mako_evm_tx_check_gas_limit)
    cmn     x0, #1
    b.ne    .Ltp_fail

    /* --- 2. EIP-7825 end-to-end via mako_evm_exec_tx --- */
    bl      L_bu_init_all
    ADR_PAGE(x0, L_bu_addr_sender)
    ADD_PAGEOFF(x0, L_bu_addr_sender)
    bl      L_bu_fund_acct
    ADR_PAGE(x0, L_bu_tx)
    ADD_PAGEOFF(x0, L_bu_tx)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #EVM_SPEC_AZUL
    str     x5, [x4, #EVM_TXR_SPEC_ID]
    mov     x5, #2
    str     x5, [x4, #EVM_TXR_TX_TYPE]
    add     x5, x20, #1                      // 2^24 + 1
    str     x5, [x4, #EVM_TXR_GAS_LIMIT]
    mov     x5, #20
    str     x5, [x4, #EVM_TXR_MAX_FEE]
    mov     x5, #1
    str     x5, [x4, #EVM_TXR_MAX_PRIO]
    add     x0, x4, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bu_addr_sender)
    ADD_PAGEOFF(x1, L_bu_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    add     x0, x4, #EVM_TXR_TO
    ADR_PAGE(x1, L_bu_addr_recv)
    ADD_PAGEOFF(x1, L_bu_addr_recv)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_tx)
    ADD_PAGEOFF(x1, L_bu_tx)
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cmn     x0, #1                           // MUST reject Azul non-deposit > 2^24!
    b.ne    .Ltp_fail
    /* Same 2^24 + 1 gas_limit as Azul deposit (0x7E) -> succeeds! */
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #EVM_TX_TYPE_DEPOSIT
    str     x5, [x4, #EVM_TXR_TX_TYPE]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltp_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltp_fail
    /* Same 2^24 + 1 gas_limit as Jovian non-deposit (nonce=1) -> succeeds! */
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #EVM_SPEC_JOVIAN
    str     x5, [x4, #EVM_TXR_SPEC_ID]
    mov     x5, #2
    str     x5, [x4, #EVM_TXR_TX_TYPE]
    mov     x5, #1
    str     x5, [x4, #EVM_TXR_NONCE]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltp_fail

    /* --- 3. EIP-7823 / EIP-7883 Azul ModExp parity --- */
    ADR_PAGE(x19, L_bu_modexp_in)
    ADD_PAGEOFF(x19, L_bu_modexp_in)
    mov     x0, x19
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    /* (0, 0, 0): Jovian = 200, Azul = 500 */
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    mov     x3, #96
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    cmp     x5, #200
    b.ne    .Ltp_fail
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, x19
    mov     x3, #96
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    cmp     x5, #500
    b.ne    .Ltp_fail
    /* (64, 64, 64) with exp_head = 1 (byte 96+64+31 = 191 -> 1): Jovian=5461, Azul=65536 */
    mov     w5, #64
    strb    w5, [x19, #31]                   // base_len = 64
    strb    w5, [x19, #63]                   // exp_len = 64
    strb    w5, [x19, #95]                   // mod_len = 64
    mov     w5, #1
    strb    w5, [x19, #191]                  // exp_head = 1
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    mov     x3, #256
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    movz    x6, #5461
    cmp     x5, x6
    b.ne    .Ltp_fail
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, x19
    mov     x3, #256
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    movz    x6, #0x0001, lsl #16             // 65536
    cmp     x5, x6
    b.ne    .Ltp_fail
    /* EIP-7823 cap: base=1024 ok on Azul, base=1025 rejected on Azul & ok on Jovian */
    mov     x0, x19
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     w5, #0x04
    strb    w5, [x19, #30]                   // base_len = 0x0400 = 1024
    mov     w5, #1
    strb    w5, [x19, #63]                   // exp_len = 1
    mov     w5, #0x04
    strb    w5, [x19, #94]                   // mod_len = 1024
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, x19
    mov     x3, #96
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    mov     w5, #1
    strb    w5, [x19, #31]                   // base_len = 0x0401 = 1025
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, x19
    mov     x3, #96
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Ltp_fail
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    mov     x3, #96
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail

    /* --- 4. Jovian BN254 Pairing (0x08) & BLS (0x0C/0x0E/0x0F) & Azul P256 (0x100) --- */
    /* BN254 pairing: 81984 (427*192) ok on Jovian -> 14,563,000; 82176 rejected on Jovian */
    mov     x0, #0x08
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x4040                      // 81984 = 0x14040
    movk    x3, #0x0001, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    movz    x6, #0x36b8                      // 14,563,000 = 0x00de36b8
    movk    x6, #0x00de, lsl #16
    cmp     x5, x6
    b.ne    .Ltp_fail
    mov     x0, #0x08
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x4100                      // 82176 = 0x14100 (81984 + 192)
    movk    x3, #0x0001, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Ltp_fail
    mov     x0, #0x08
    mov     x1, #EVM_SPEC_ISTHMUS
    mov     x2, x19
    movz    x3, #0x4100
    movk    x3, #0x0001, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    /* Granite/Isthmus cap: 112704 (587*192 > 112687) rejected on Isthmus */
    mov     x0, #0x08
    mov     x1, #EVM_SPEC_ISTHMUS
    mov     x2, x19
    movz    x3, #0xb840                      // 112704 = 0x1b840
    movk    x3, #0x0001, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Ltp_fail
    /* BLS G1MSM (0x0C): 288960 ok / 289120 rejected on Jovian, ok on Isthmus */
    mov     x0, #0x0c
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x68c0                      // 288960 = 0x468c0
    movk    x3, #0x0004, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    mov     x0, #0x0c
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x6960                      // 289120 = 0x46960
    movk    x3, #0x0004, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Ltp_fail
    mov     x0, #0x0c
    mov     x1, #EVM_SPEC_ISTHMUS
    mov     x2, x19
    movz    x3, #0x6960
    movk    x3, #0x0004, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    /* BLS G2MSM (0x0E): 278784 ok / 279072 rejected on Jovian */
    mov     x0, #0x0e
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x4100                      // 278784 = 0x44100
    movk    x3, #0x0004, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    mov     x0, #0x0e
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x4220                      // 279072 = 0x44220
    movk    x3, #0x0004, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Ltp_fail
    /* BLS Pairing (0x0F): 156672 ok / 157056 rejected on Jovian */
    mov     x0, #0x0f
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x6400                      // 156672 = 0x26400
    movk    x3, #0x0002, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    mov     x0, #0x0f
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    movz    x3, #0x6580                      // 157056 = 0x26580
    movk    x3, #0x0002, lsl #16
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Ltp_fail
    /* P256VERIFY (0x100): 3450 on Jovian, 6900 on Azul */
    mov     x0, #0x100
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, x19
    mov     x3, #160
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    movz    x6, #3450
    cmp     x5, x6
    b.ne    .Ltp_fail
    mov     x0, #0x100
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, x19
    mov     x3, #160
    add     x4, sp, #32
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Ltp_fail
    ldr     x5, [sp, #32]
    movz    x6, #6900
    cmp     x5, x6
    b.ne    .Ltp_fail

    mov     x0, #0
    b       .Ltp_done
.Ltp_fail:
    mov     x0, #1
.Ltp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_eip7825_and_precompile_parity

/* i64 mako_test_evm_canyon_create2_deployer_e2e(void) -> 0 on pass. */
FN_BEGIN mako_test_evm_canyon_create2_deployer_e2e
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = init_hash[32], [sp,#64..83] = exp_addr[20]. */
    bl      L_bu_init_all
    ADR_PAGE(x0, L_bu_addr_sender)
    ADD_PAGEOFF(x0, L_bu_addr_sender)
    bl      L_bu_fund_acct

    /* 1. Run Canyon activation block -> force-deploys Create2Deployer (1584B). */
    ADR_PAGE(x0, L_bu_breq)
    ADD_PAGEOFF(x0, L_bu_breq)
    mov     x1, #EVM_BREQ_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x4, L_bu_breq)
    ADD_PAGEOFF(x4, L_bu_breq)
    mov     x5, #EVM_SPEC_CANYON
    str     x5, [x4, #EVM_BREQ_SPEC_ID]
    mov     x5, #EVM_UF_CANYON_ACTIVATE
    str     x5, [x4, #EVM_BREQ_UPGRADE_FLAGS]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_bres)
    ADD_PAGEOFF(x2, L_bu_bres)
    bl      SYM(mako_evm_exec_block)
    cbnz    x0, .Ltc2_fail

    /* Verify Create2Deployer exists with len=1584 and canonical codehash. */
    ADR_PAGE(x19, L_bu_state)
    ADD_PAGEOFF(x19, L_bu_state)
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_c2)
    ADD_PAGEOFF(x1, L_bu_addr_c2)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Ltc2_fail
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x20, x4, x0, lsl #7
    ldr     x5, [x20, #EVM_AE_CODE_LEN]
    movz    x6, #EVM_CREATE2_DEPLOYER_LEN
    cmp     x5, x6
    b.ne    .Ltc2_fail
    add     x0, x20, #EVM_AE_CODE_HASH
    ADR_PAGE(x1, L_bu_c2_codehash)
    ADD_PAGEOFF(x1, L_bu_c2_codehash)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltc2_fail

    /* 2. Compute expected CREATE2 address off-chain & compare with computeAddress() tx. */
    add     x0, sp, #32                      // init_hash
    ADR_PAGE(x1, L_bu_init_code)
    ADD_PAGEOFF(x1, L_bu_init_code)
    mov     x2, #22
    bl      SYM(mako_keccak256)
    ADR_PAGE(x0, L_bu_addr_c2)
    ADD_PAGEOFF(x0, L_bu_addr_c2)
    ADR_PAGE(x1, L_bu_salt)
    ADD_PAGEOFF(x1, L_bu_salt)
    add     x2, sp, #32
    add     x3, sp, #64                      // exp_addr
    bl      SYM(mako_evm_create2_addr)

    /* Build computeAddress(bytes32 salt, bytes32 codeHash) calldata (68B). */
    ADR_PAGE(x20, L_bu_cd_buf)
    ADD_PAGEOFF(x20, L_bu_cd_buf)
    mov     w5, #0x48
    strb    w5, [x20, #0]
    mov     w5, #0x12
    strb    w5, [x20, #1]
    mov     w5, #0x86
    strb    w5, [x20, #2]
    mov     w5, #0xe6
    strb    w5, [x20, #3]
    add     x0, x20, #4
    ADR_PAGE(x1, L_bu_salt)
    ADD_PAGEOFF(x1, L_bu_salt)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x20, #36
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    /* Execute tx0: computeAddress(). */
    ADR_PAGE(x0, L_bu_tx)
    ADD_PAGEOFF(x0, L_bu_tx)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #EVM_SPEC_CANYON
    str     x5, [x4, #EVM_TXR_SPEC_ID]
    mov     x5, #2
    str     x5, [x4, #EVM_TXR_TX_TYPE]
    movz    x5, #0x2400                      // 500,000 = 0x7a120
    movz    x5, #0xa120
    movk    x5, #0x0007, lsl #16
    str     x5, [x4, #EVM_TXR_GAS_LIMIT]
    mov     x5, #20
    str     x5, [x4, #EVM_TXR_MAX_FEE]
    mov     x5, #1
    str     x5, [x4, #EVM_TXR_MAX_PRIO]
    str     x20, [x4, #EVM_TXR_DATA_PTR]
    mov     x5, #68
    str     x5, [x4, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x5, L_bu_ret)
    ADD_PAGEOFF(x5, L_bu_ret)
    str     x5, [x4, #EVM_TXR_OUT_PTR]
    mov     x5, #128
    str     x5, [x4, #EVM_TXR_OUT_CAP]
    add     x0, x4, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bu_addr_sender)
    ADD_PAGEOFF(x1, L_bu_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    add     x0, x4, #EVM_TXR_TO
    ADR_PAGE(x1, L_bu_addr_c2)
    ADD_PAGEOFF(x1, L_bu_addr_c2)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_tx)
    ADD_PAGEOFF(x1, L_bu_tx)
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltc2_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltc2_fail
    ldr     x5, [x4, #EVM_TXO_OUT_LEN]
    cmp     x5, #32
    b.ne    .Ltc2_fail
    ADR_PAGE(x0, L_bu_ret)
    ADD_PAGEOFF(x0, L_bu_ret)
    add     x0, x0, #12
    add     x1, sp, #64
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltc2_fail

    /* 3. Execute tx1: Create2Deployer.deploy(0, salt, initCode) (164B). */
    mov     x0, x20
    mov     x1, #164
    bl      SYM(mako_bytes_zero)
    mov     w5, #0x66
    strb    w5, [x20, #0]
    mov     w5, #0xcf
    strb    w5, [x20, #1]
    mov     w5, #0xa0
    strb    w5, [x20, #2]
    mov     w5, #0x57
    strb    w5, [x20, #3]
    add     x0, x20, #36                     // salt at arg1
    ADR_PAGE(x1, L_bu_salt)
    ADD_PAGEOFF(x1, L_bu_salt)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     w5, #0x60                        // offset to dynamic bytes = 96
    strb    w5, [x20, #99]
    mov     w5, #22                          // initCode length = 22
    strb    w5, [x20, #131]
    add     x0, x20, #132
    ADR_PAGE(x1, L_bu_init_code)
    ADD_PAGEOFF(x1, L_bu_init_code)
    mov     x2, #22
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #1
    str     x5, [x4, #EVM_TXR_NONCE]
    mov     x5, #164
    str     x5, [x4, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltc2_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltc2_fail

    /* 4. Call the deployed contract at exp_addr -> returns 42 (0x2a)! */
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #2
    str     x5, [x4, #EVM_TXR_NONCE]
    str     xzr, [x4, #EVM_TXR_DATA_LEN]
    add     x0, x4, #EVM_TXR_TO
    add     x1, sp, #64
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_tx)
    ADD_PAGEOFF(x1, L_bu_tx)
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltc2_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltc2_fail
    ldr     x5, [x4, #EVM_TXO_OUT_LEN]
    cmp     x5, #32
    b.ne    .Ltc2_fail
    ADR_PAGE(x4, L_bu_ret)
    ADD_PAGEOFF(x4, L_bu_ret)
    ldrb    w5, [x4, #31]
    cmp     w5, #0x2a
    b.ne    .Ltc2_fail

    mov     x0, #0
    b       .Ltc2_done
.Ltc2_fail:
    mov     x0, #1
.Ltc2_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_canyon_create2_deployer_e2e

/* i64 mako_test_evm_denim_basetime_and_everest_e2e(void) -> 0 on pass. */
FN_BEGIN mako_test_evm_denim_basetime_and_everest_e2e
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = tmp_u256[32], [sp,#64..95] = tmp_hash[32], [sp,#96..103] = idx. */
    bl      L_bu_init_all
    ADR_PAGE(x19, L_bu_state)
    ADD_PAGEOFF(x19, L_bu_state)

    /* --- 1. Denim BaseTime validation errors --- */
    /* Missing proxy -> MAKO_ERR_NOT_FOUND (-13). */
    mov     x0, x19
    bl      SYM(mako_evm_upgrade_denim_basetime)
    cmn     x0, #13
    b.ne    .Ltde_fail
    /* Existing codeless proxy -> MAKO_ERR_INVALID (-1). */
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_bt_proxy)
    ADD_PAGEOFF(x1, L_bu_addr_bt_proxy)
    add     x2, sp, #96
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Ltde_fail
    ldr     x3, [sp, #96]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x20, x4, x3, lsl #7
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x20, #EVM_AE_FLAGS]
    mov     x0, x19
    bl      SYM(mako_evm_upgrade_denim_basetime)
    cmn     x0, #1
    b.ne    .Ltde_fail
    /* Proxy with canonical Proxy bytecode but missing ADMIN_SLOT -> MAKO_ERR_INVALID. */
    mov     x0, x20
    ADR_PAGE(x1, L_bu_proxy_code)
    ADD_PAGEOFF(x1, L_bu_proxy_code)
    movz    x2, #2059
    bl      SYM(mako_evm_acct_install_code)
    mov     x0, x19
    bl      SYM(mako_evm_upgrade_denim_basetime)
    cmn     x0, #1
    b.ne    .Ltde_fail

    /* --- 2. Valid Denim activation via mako_evm_exec_block --- */
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_bt_proxy)
    ADD_PAGEOFF(x1, L_bu_addr_bt_proxy)
    ADR_PAGE(x2, L_bu_admin_slot)
    ADD_PAGEOFF(x2, L_bu_admin_slot)
    ADR_PAGE(x3, L_bu_exp_admin)
    ADD_PAGEOFF(x3, L_bu_exp_admin)
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ltde_fail
    /* Also verify Everest flag is ignored on EVM_SPEC_DENIM (< EVEREST)! */
    ADR_PAGE(x0, L_bu_breq)
    ADD_PAGEOFF(x0, L_bu_breq)
    mov     x1, #EVM_BREQ_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x4, L_bu_breq)
    ADD_PAGEOFF(x4, L_bu_breq)
    mov     x5, #EVM_SPEC_DENIM
    str     x5, [x4, #EVM_BREQ_SPEC_ID]
    mov     x5, #(EVM_UF_DENIM_BASETIME | EVM_UF_EVEREST_NONCE_MGR)
    str     x5, [x4, #EVM_BREQ_UPGRADE_FLAGS]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_bres)
    ADD_PAGEOFF(x2, L_bu_bres)
    bl      SYM(mako_evm_exec_block)
    cbnz    x0, .Ltde_fail

    /* Check impl account exists, len=878, exact canonical codehash. */
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_bt_impl)
    ADD_PAGEOFF(x1, L_bu_addr_bt_impl)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Ltde_fail
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x20, x4, x0, lsl #7
    ldr     x5, [x20, #EVM_AE_CODE_LEN]
    movz    x6, #EVM_BASETIME_IMPL_LEN
    cmp     x5, x6
    b.ne    .Ltde_fail
    add     x0, x20, #EVM_AE_CODE_HASH
    ADR_PAGE(x1, L_bu_bt_codehash)
    ADD_PAGEOFF(x1, L_bu_bt_codehash)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltde_fail
    /* Check proxy IMPLEMENTATION_SLOT == U256(0xc0D3...0030). */
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_bt_proxy)
    ADD_PAGEOFF(x1, L_bu_addr_bt_proxy)
    ADR_PAGE(x2, L_bu_impl_slot)
    ADD_PAGEOFF(x2, L_bu_impl_slot)
    add     x3, sp, #32
    bl      SYM(mako_evm_state_read_slot_raw)
    add     x0, sp, #32
    ADR_PAGE(x1, L_bu_exp_impl)
    ADD_PAGEOFF(x1, L_bu_exp_impl)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ltde_fail
    /* NonceManager MUST NOT exist yet on Denim. */
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_nonce_mgr)
    ADD_PAGEOFF(x1, L_bu_addr_nonce_mgr)
    bl      SYM(mako_evm_state_find_acct)
    tbz     x0, #63, .Ltde_fail

    /* --- 3. Execute REAL BaseTime through REAL Proxy (DELEGATECALL) --- */
    ADR_PAGE(x0, L_bu_addr_sender)
    ADD_PAGEOFF(x0, L_bu_addr_sender)
    bl      L_bu_fund_acct
    /* Deposit tx from DEPOSITOR_ACCOUNT: setTimestampMillisPart(600). */
    ADR_PAGE(x0, L_bu_tx)
    ADD_PAGEOFF(x0, L_bu_tx)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #EVM_SPEC_DENIM
    str     x5, [x4, #EVM_TXR_SPEC_ID]
    mov     x5, #EVM_TX_TYPE_DEPOSIT
    str     x5, [x4, #EVM_TXR_TX_TYPE]
    movz    x5, #0xa120
    movk    x5, #0x0007, lsl #16             // 500,000 gas
    str     x5, [x4, #EVM_TXR_GAS_LIMIT]
    mov     x5, #1
    ADR_PAGE(x5, L_bu_cd_set_600)
    ADD_PAGEOFF(x5, L_bu_cd_set_600)
    str     x5, [x4, #EVM_TXR_DATA_PTR]
    mov     x5, #36
    str     x5, [x4, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x5, L_bu_ret)
    ADD_PAGEOFF(x5, L_bu_ret)
    str     x5, [x4, #EVM_TXR_OUT_PTR]
    mov     x5, #128
    str     x5, [x4, #EVM_TXR_OUT_CAP]
    add     x0, x4, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bu_addr_depositor)
    ADD_PAGEOFF(x1, L_bu_addr_depositor)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    add     x0, x4, #EVM_TXR_TO
    ADR_PAGE(x1, L_bu_addr_bt_proxy)
    ADD_PAGEOFF(x1, L_bu_addr_bt_proxy)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_tx)
    ADD_PAGEOFF(x1, L_bu_tx)
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltde_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltde_fail
    /* Direct state reader MUST return 600. */
    mov     x0, x19
    bl      SYM(mako_evm_basetime_fetch_millis)
    cmp     x0, #600
    b.ne    .Ltde_fail

    /* Call timestampMillisPart() from regular sender -> returns 600. */
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #2
    str     x5, [x4, #EVM_TXR_TX_TYPE]
    mov     x5, #20
    str     x5, [x4, #EVM_TXR_MAX_FEE]
    mov     x5, #1
    str     x5, [x4, #EVM_TXR_MAX_PRIO]
    str     xzr, [x4, #EVM_TXR_NONCE]
    ADR_PAGE(x5, L_bu_cd_millis_part)
    ADD_PAGEOFF(x5, L_bu_cd_millis_part)
    str     x5, [x4, #EVM_TXR_DATA_PTR]
    mov     x5, #4
    str     x5, [x4, #EVM_TXR_DATA_LEN]
    add     x0, x4, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bu_addr_sender)
    ADD_PAGEOFF(x1, L_bu_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    ADR_PAGE(x1, L_bu_tx)
    ADD_PAGEOFF(x1, L_bu_tx)
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltde_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltde_fail
    ADR_PAGE(x4, L_bu_ret)
    ADD_PAGEOFF(x4, L_bu_ret)
    ldr     x5, [x4, #24]
    rev     x5, x5
    cmp     x5, #600
    b.ne    .Ltde_fail

    /* Call timestampMs() -> returns 1700000000 * 1000 + 600 = 1700000000600! */
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #1
    str     x5, [x4, #EVM_TXR_NONCE]
    ADR_PAGE(x5, L_bu_cd_timestamp_ms)
    ADD_PAGEOFF(x5, L_bu_cd_timestamp_ms)
    str     x5, [x4, #EVM_TXR_DATA_PTR]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltde_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cmp     x5, #1
    b.ne    .Ltde_fail
    ADR_PAGE(x4, L_bu_ret)
    ADD_PAGEOFF(x4, L_bu_ret)
    ldr     x5, [x4, #24]
    rev     x5, x5
    movz    x6, #0x6a58                      // 1700000000600 = 0x0000018bcfe56a58
    movk    x6, #0xcfe5, lsl #16
    movk    x6, #0x018b, lsl #32
    cmp     x5, x6
    b.ne    .Ltde_fail

    /* Unauthorized setTimestampMillisPart(800) from non-depositor -> REVERTS! */
    ADR_PAGE(x4, L_bu_tx)
    ADD_PAGEOFF(x4, L_bu_tx)
    mov     x5, #2
    str     x5, [x4, #EVM_TXR_NONCE]
    ADR_PAGE(x5, L_bu_cd_set_800)
    ADD_PAGEOFF(x5, L_bu_cd_set_800)
    str     x5, [x4, #EVM_TXR_DATA_PTR]
    mov     x5, #36
    str     x5, [x4, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_out)
    ADD_PAGEOFF(x2, L_bu_out)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Ltde_fail
    ADR_PAGE(x4, L_bu_out)
    ADD_PAGEOFF(x4, L_bu_out)
    ldr     x5, [x4, #EVM_TXO_SUCCESS]
    cbnz    x5, .Ltde_fail                   // MUST revert (status == 0)!
    mov     x0, x19
    bl      SYM(mako_evm_basetime_fetch_millis)
    cmp     x0, #600
    b.ne    .Ltde_fail

    /* Denim idempotency: custom impl slot MUST NOT be overwritten. */
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_bt_proxy)
    ADD_PAGEOFF(x1, L_bu_addr_bt_proxy)
    ADR_PAGE(x2, L_bu_impl_slot)
    ADD_PAGEOFF(x2, L_bu_impl_slot)
    ADR_PAGE(x3, L_bu_custom_impl)
    ADD_PAGEOFF(x3, L_bu_custom_impl)
    bl      SYM(mako_evm_sys_set_slot)
    cbnz    x0, .Ltde_fail
    mov     x0, x19
    bl      SYM(mako_evm_upgrade_denim_basetime)
    cbnz    x0, .Ltde_fail
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_bt_proxy)
    ADD_PAGEOFF(x1, L_bu_addr_bt_proxy)
    ADR_PAGE(x2, L_bu_impl_slot)
    ADD_PAGEOFF(x2, L_bu_impl_slot)
    add     x3, sp, #32
    bl      SYM(mako_evm_state_read_slot_raw)
    add     x0, sp, #32
    ADR_PAGE(x1, L_bu_custom_impl)
    ADD_PAGEOFF(x1, L_bu_custom_impl)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ltde_fail

    /* --- 4. Everest NonceManager 0xEF sentinel stub & idempotency --- */
    ADR_PAGE(x4, L_bu_breq)
    ADD_PAGEOFF(x4, L_bu_breq)
    mov     x5, #EVM_SPEC_EVEREST
    str     x5, [x4, #EVM_BREQ_SPEC_ID]
    mov     x5, #EVM_UF_EVEREST_NONCE_MGR
    str     x5, [x4, #EVM_BREQ_UPGRADE_FLAGS]
    ADR_PAGE(x0, L_bu_host)
    ADD_PAGEOFF(x0, L_bu_host)
    mov     x1, x4
    ADR_PAGE(x2, L_bu_bres)
    ADD_PAGEOFF(x2, L_bu_bres)
    bl      SYM(mako_evm_exec_block)
    cbnz    x0, .Ltde_fail
    mov     x0, x19
    ADR_PAGE(x1, L_bu_addr_nonce_mgr)
    ADD_PAGEOFF(x1, L_bu_addr_nonce_mgr)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Ltde_fail
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x20, x4, x0, lsl #7
    ldr     x5, [x20, #EVM_AE_CODE_LEN]
    cmp     x5, #1
    b.ne    .Ltde_fail
    ldr     x5, [x20, #EVM_AE_CODE_PTR]
    ldrb    w6, [x5]
    cmp     w6, #0xef
    b.ne    .Ltde_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_bu_ef_byte)
    ADD_PAGEOFF(x1, L_bu_ef_byte)
    mov     x2, #1
    bl      SYM(mako_keccak256)
    add     x0, x20, #EVM_AE_CODE_HASH
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltde_fail
    /* Everest idempotency: existing 3-byte code MUST NOT be overwritten. */
    mov     x0, x20
    ADR_PAGE(x1, L_bu_custom_code)
    ADD_PAGEOFF(x1, L_bu_custom_code)
    mov     x2, #3
    bl      SYM(mako_evm_acct_install_code)
    mov     x0, x19
    bl      SYM(mako_evm_upgrade_everest_system_accts)
    cbnz    x0, .Ltde_fail
    ldr     x5, [x20, #EVM_AE_CODE_LEN]
    cmp     x5, #3
    b.ne    .Ltde_fail

    mov     x0, #0
    b       .Ltde_done
.Ltde_fail:
    mov     x0, #1
.Ltde_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_denim_basetime_and_everest_e2e
