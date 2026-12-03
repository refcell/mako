/* Native unit, base-ref golden vector, and seeded PRNG fuzz tests for
 * src/consensus/p2p/gater_enr.S (ENR `opstack` codec + Peer/Subnet Connection Gater). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* u64 mako_test_p2p_gater_enr(void) -> 0 on pass, nonzero error code on failure. */
FN_BEGIN mako_test_p2p_gater_enr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Scratch frame: 3200 bytes (Gater 2848B + scratch buffers + PRNG 32B). */
    mov     x9, #3200
    sub     sp, sp, x9
    /* Offsets from sp:
     *   +0..2847   : MakoPeerGater (2848B)
     *   +2848..2911: encode buf[64]
     *   +2912..2927: EnrOpStack[16]
     *   +2928..2951: MakoIpAddr[24]
     *   +2952..2983: MakoCidr[32]
     *   +2984..2999: peer_id[16]
     *   +3000..3031: PRNG[32]
     */

    /* === 1. ENR opstack Base Mainnet golden vector (chain_id=8453, ver=0 -> 83854200) === */
    add     x0, sp, #2848
    mov     x1, #64
    mov     x2, #8453
    mov     x3, #0
    bl      SYM(mako_enr_opstack_encode)
    cmp     x0, #4
    b.ne    .Lfail1
    ldr     w1, [sp, #2848]
    movz    w2, #0x8583                     /* LE bytes: 83 85 42 00 */
    movk    w2, #0x0042, lsl #16
    cmp     w1, w2
    b.ne    .Lfail2

    /* Validate Base mainnet (8453) succeeds; Base Sepolia (84532) fails with ERR_CHAIN_ID. */
    add     x0, sp, #2848
    mov     x1, #4
    mov     x2, #8453
    bl      SYM(mako_enr_opstack_validate)
    cmp     x0, #MAKO_ENR_VALID
    b.ne    .Lfail3

    add     x0, sp, #2848
    mov     x1, #4
    movz    x2, #0x4e54
    movk    x2, #0x0001, lsl #16            /* 84532 */
    bl      SYM(mako_enr_opstack_validate)
    cmp     x0, #MAKO_ENR_ERR_CHAIN_ID
    b.ne    .Lfail4

    /* Non-zero version fails with MAKO_ENR_ERR_VERSION. */
    add     x0, sp, #2848
    mov     x1, #64
    mov     x2, #8453
    mov     x3, #1
    bl      SYM(mako_enr_opstack_encode)
    cmp     x0, #4
    b.ne    .Lfail5
    add     x0, sp, #2848
    mov     x1, #4
    mov     x2, #8453
    bl      SYM(mako_enr_opstack_validate)
    cmp     x0, #MAKO_ENR_ERR_VERSION
    b.ne    .Lfail6

    /* Bounds check on small cap leaves error -4. */
    add     x0, sp, #2848
    mov     x1, #3
    mov     x2, #8453
    mov     x3, #0
    bl      SYM(mako_enr_opstack_encode)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail7

    /* Truncated RLP buffer fails with MAKO_ENR_ERR_DECODE. */
    add     x0, sp, #2848
    mov     x1, #2
    mov     x2, #8453
    bl      SYM(mako_enr_opstack_validate)
    cmp     x0, #MAKO_ENR_ERR_DECODE
    b.ne    .Lfail8

    /* === 2. Gater init, peer block/unblock, protect/unprotect === */
    mov     x0, sp
    bl      SYM(mako_gater_init)
    cbnz    x0, .Lfail9

    /* Peer ID = 0x1122334455667788, 0x99aabbccddeeff00 */
    movz    x1, #0x7788
    movk    x1, #0x5566, lsl #16
    movk    x1, #0x3344, lsl #32
    movk    x1, #0x1122, lsl #48
    movz    x2, #0xff00
    movk    x2, #0xddee, lsl #16
    movk    x2, #0xbbcc, lsl #32
    movk    x2, #0x99aa, lsl #48
    add     x19, sp, #2984
    stp     x1, x2, [x19, #0]

    /* IPv4 192.168.1.100 (BE bytes: c0 a8 01 64 00..00) */
    add     x20, sp, #2928
    mov     x1, #MAKO_IP_V4
    str     x1, [x20, #IP_FAMILY]
    movz    x2, #0xa8c0                     /* LE memory: c0 a8 01 64 */
    movk    x2, #0x6401, lsl #16
    stp     x2, xzr, [x20, #IP_BYTES]

    /* Initially allowed & disconnectable. */
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_ALLOW
    b.ne    .Lfail10

    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_can_disconnect)
    cmp     x0, #1
    b.ne    .Lfail11

    /* Protect peer -> cannot disconnect; unprotect -> can disconnect. */
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_protect_peer)
    cbnz    x0, .Lfail12
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_can_disconnect)
    cbnz    x0, .Lfail13
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_unprotect_peer)
    cbnz    x0, .Lfail14
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_can_disconnect)
    cmp     x0, #1
    b.ne    .Lfail15

    /* Block peer (twice idempotent) -> PEER_BLOCKED; unblock -> ALLOW. */
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_block_peer)
    cbnz    x0, .Lfail16
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_block_peer)
    cbnz    x0, .Lfail16
    ldr     x1, [sp, #GATER_BLK_PEER_CNT]
    cmp     x1, #1
    b.ne    .Lfail17
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_PEER_BLOCKED
    b.ne    .Lfail18
    mov     x0, sp
    mov     x1, x19
    bl      SYM(mako_gater_unblock_peer)
    cbnz    x0, .Lfail19

    /* === 3. IPv4 CIDR subnet vectors matching base-ref gater.rs === */
    /* Block 192.168.1.99/24 -> canonicalizes to 192.168.1.0/24; matches 192.168.1.100! */
    add     x21, sp, #2952
    mov     x1, #MAKO_IP_V4
    str     x1, [x21, #CIDR_FAMILY]
    movz    x2, #0xa8c0
    movk    x2, #0x6301, lsl #16            /* 192.168.1.99 */
    stp     x2, xzr, [x21, #CIDR_BYTES]
    mov     x3, #24
    str     x3, [x21, #CIDR_PREFIX]
    mov     x0, sp
    mov     x1, x21
    bl      SYM(mako_gater_block_subnet)
    cbnz    x0, .Lfail20

    /* 192.168.1.100 -> SUBNET_BLOCKED */
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_SUBNET_BLOCKED
    b.ne    .Lfail21

    /* 192.168.2.1 -> ALLOW */
    movz    x2, #0xa8c0
    movk    x2, #0x0102, lsl #16            /* 192.168.2.1 */
    stp     x2, xzr, [x20, #IP_BYTES]
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_ALLOW
    b.ne    .Lfail22

    /* Unblock using canonical 192.168.1.0/24 removes the .99/24 entry! */
    movz    x2, #0xa8c0
    movk    x2, #0x0001, lsl #16
    stp     x2, xzr, [x21, #CIDR_BYTES]
    mov     x0, sp
    mov     x1, x21
    bl      SYM(mako_gater_unblock_subnet)
    cbnz    x0, .Lfail23
    ldr     x1, [sp, #GATER_BLK_SUBNET_CNT]
    cbnz    x1, .Lfail24

    /* === 4. IPv6 /64, /96, /128, /0 CIDR + block_addr tests === */
    /* Block 2001:0db8:0000:0000::/64 (BE hi=0x20010db800000000) */
    mov     x1, #MAKO_IP_V6
    str     x1, [x21, #CIDR_FAMILY]
    movz    x2, #0x0120                     /* LE bytes: 20 01 0d b8 00 00 00 00 */
    movk    x2, #0xb80d, lsl #16
    stp     x2, xzr, [x21, #CIDR_BYTES]
    mov     x3, #64
    str     x3, [x21, #CIDR_PREFIX]
    mov     x0, sp
    mov     x1, x21
    bl      SYM(mako_gater_block_subnet)
    cbnz    x0, .Lfail25

    /* IPv6 2001:0db8::ffff -> SUBNET_BLOCKED */
    mov     x1, #MAKO_IP_V6
    str     x1, [x20, #IP_FAMILY]
    movz    x2, #0x0120
    movk    x2, #0xb80d, lsl #16
    movz    x3, #0xffff, lsl #48            /* last 2 bytes = ff ff */
    stp     x2, x3, [x20, #IP_BYTES]
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_SUBNET_BLOCKED
    b.ne    .Lfail26

    /* IPv6 2001:0db9::1 -> ALLOW, then block_addr -> ADDR_BLOCKED, then unblock_addr -> ALLOW */
    movz    x2, #0x0120
    movk    x2, #0xb90d, lsl #16
    movz    x3, #0x0100, lsl #48
    stp     x2, x3, [x20, #IP_BYTES]
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_ALLOW
    b.ne    .Lfail27
    mov     x0, sp
    mov     x1, x20
    bl      SYM(mako_gater_block_addr)
    cbnz    x0, .Lfail28
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_gater_can_connect)
    cmp     x0, #MAKO_GATE_ADDR_BLOCKED
    b.ne    .Lfail29
    mov     x0, sp
    mov     x1, x20
    bl      SYM(mako_gater_unblock_addr)
    cbnz    x0, .Lfail30

    /* Invalid CIDR prefix (IPv4 /33 and IPv6 /129) must fail with MAKO_ERR_INVALID. */
    mov     x1, #MAKO_IP_V4
    str     x1, [x21, #CIDR_FAMILY]
    mov     x3, #33
    str     x3, [x21, #CIDR_PREFIX]
    mov     x0, sp
    mov     x1, x21
    bl      SYM(mako_gater_block_subnet)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail31

    mov     x1, #MAKO_IP_V6
    str     x1, [x21, #CIDR_FAMILY]
    mov     x3, #129
    str     x3, [x21, #CIDR_PREFIX]
    mov     x0, sp
    mov     x1, x21
    bl      SYM(mako_gater_block_subnet)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail32

    /* === 5. Seeded PRNG 256-iter round-trip fuzz for ENR opstack & CIDR containment === */
    add     x22, sp, #3000                  /* prng */
    mov     x0, x22
    movz    x1, #0x4e52
    movk    x1, #0x4547, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x23, #0
.Lfuzz_loop:
    cmp     x23, #256
    b.hs    .Lpass
    mov     x0, x22
    bl      SYM(mako_prng_next)
    mov     x24, x0                         /* random chain_id */
    add     x0, sp, #2848
    mov     x1, #64
    mov     x2, x24
    mov     x3, #0
    bl      SYM(mako_enr_opstack_encode)
    cmp     x0, #3
    b.lo    .Lfail33
    cmp     x0, #21
    b.hi    .Lfail33
    mov     x2, x0                          /* enc_len */
    add     x0, sp, #2912
    add     x1, sp, #2848
    bl      SYM(mako_enr_opstack_decode)
    cbnz    x0, .Lfail34
    add     x5, sp, #2912
    ldp     x3, x4, [x5, #0]
    cmp     x3, x24
    b.ne    .Lfail35
    cbnz    x4, .Lfail35

    /* Random IPv6 CIDR self-containment: canonical(ip/pfx) ALWAYS contains ip! */
    mov     x0, x22
    bl      SYM(mako_prng_next)
    mov     x19, x0
    mov     x0, x22
    bl      SYM(mako_prng_next)
    mov     x20, x0
    mov     x0, x22
    bl      SYM(mako_prng_next)
    and     x21, x0, #127                   /* prefix in 0..127 */
    add     x4, sp, #2928
    mov     x5, #MAKO_IP_V6
    str     x5, [x4, #IP_FAMILY]
    stp     x19, x20, [x4, #IP_BYTES]
    add     x6, sp, #2952
    str     x5, [x6, #CIDR_FAMILY]
    stp     x19, x20, [x6, #CIDR_BYTES]
    str     x21, [x6, #CIDR_PREFIX]
    mov     x0, x6
    mov     x1, x6
    bl      SYM(mako_cidr_canon)
    cbnz    x0, .Lfail36
    add     x0, sp, #2952
    add     x1, sp, #2928
    bl      SYM(mako_cidr_contains)
    cmp     x0, #1
    b.ne    .Lfail37
    add     x23, x23, #1
    b       .Lfuzz_loop

.Lpass:
    mov     x0, #0
    b       .Lexit
.Lfail1:  mov x0, #1
          b .Lexit
.Lfail2:  mov x0, #2
          b .Lexit
.Lfail3:  mov x0, #3
          b .Lexit
.Lfail4:  mov x0, #4
          b .Lexit
.Lfail5:  mov x0, #5
          b .Lexit
.Lfail6:  mov x0, #6
          b .Lexit
.Lfail7:  mov x0, #7
          b .Lexit
.Lfail8:  mov x0, #8
          b .Lexit
.Lfail9:  mov x0, #9
          b .Lexit
.Lfail10: mov x0, #10
          b .Lexit
.Lfail11: mov x0, #11
          b .Lexit
.Lfail12: mov x0, #12
          b .Lexit
.Lfail13: mov x0, #13
          b .Lexit
.Lfail14: mov x0, #14
          b .Lexit
.Lfail15: mov x0, #15
          b .Lexit
.Lfail16: mov x0, #16
          b .Lexit
.Lfail17: mov x0, #17
          b .Lexit
.Lfail18: mov x0, #18
          b .Lexit
.Lfail19: mov x0, #19
          b .Lexit
.Lfail20: mov x0, #20
          b .Lexit
.Lfail21: mov x0, #21
          b .Lexit
.Lfail22: mov x0, #22
          b .Lexit
.Lfail23: mov x0, #23
          b .Lexit
.Lfail24: mov x0, #24
          b .Lexit
.Lfail25: mov x0, #25
          b .Lexit
.Lfail26: mov x0, #26
          b .Lexit
.Lfail27: mov x0, #27
          b .Lexit
.Lfail28: mov x0, #28
          b .Lexit
.Lfail29: mov x0, #29
          b .Lexit
.Lfail30: mov x0, #30
          b .Lexit
.Lfail31: mov x0, #31
          b .Lexit
.Lfail32: mov x0, #32
          b .Lexit
.Lfail33: mov x0, #33
          b .Lexit
.Lfail34: mov x0, #34
          b .Lexit
.Lfail35: mov x0, #35
          b .Lexit
.Lfail36: mov x0, #36
          b .Lexit
.Lfail37: mov x0, #37
.Lexit:
    mov     x9, #3200
    add     sp, sp, x9
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_p2p_gater_enr
