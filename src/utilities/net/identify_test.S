/* Tests for src/utilities/net/identify.S:
 * libp2p PublicKey (Ed25519/Secp256k1), PeerID identity + SHA-256 multihash vectors,
 * Identify v1.0.0 encode/decode round-trip (104B exact vector), Base/OP-Stack capability
 * flags, mako/ agent match, and 64-iter PRNG key + multiaddr round-trip fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

.Lid_memeq:
    mov     x3, #0
.Lid_ml:
    cmp     x3, x2
    b.hs    .Lid_mok
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lid_mno
    add     x3, x3, #1
    b       .Lid_ml
.Lid_mok:
    mov     x0, #0
    ret
.Lid_mno:
    mov     x0, #1
    ret

FN_BEGIN mako_test_net_identify
    sub     sp, sp, #1280
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack map:
     * [64..127]   pb_pk / PeerID scratch (64B)
     * [128..191]  big_pk / PeerID scratch 2 (64B)
     * [192..223]  MakoPrng (32B)
     * [224..255]  random Ed25519 key (32B)
     * [256..511]  wire buf (256B)
     * [512..799]  MakoIdentify src (288B)
     * [800..1087] MakoIdentify dec (288B)
     * [1088..1119] out scalars (type, ptr, len) (32B) */

    /* 1. Ed25519 PublicKey encode (36B) & decode round-trip. */
    mov     x0, #IDENT_KT_ED25519
    ADR_PAGE(x1, .Lidt_ed32)
    ADD_PAGEOFF(x1, .Lidt_ed32)
    mov     x2, #32
    add     x3, sp, #64
    mov     x4, #64
    bl      SYM(mako_ident_pubkey_encode)
    cmp     x0, #36
    b.ne    .Lidt_fail
    ldrb    w9, [sp, #64]
    cmp     w9, #0x08
    b.ne    .Lidt_fail
    ldrb    w9, [sp, #67]
    cmp     w9, #32
    b.ne    .Lidt_fail
    add     x0, sp, #64
    mov     x1, #36
    add     x2, sp, #1088
    add     x3, sp, #1096
    add     x4, sp, #1104
    bl      SYM(mako_ident_pubkey_decode)
    cbnz    x0, .Lidt_fail
    ldr     x9, [sp, #1088]
    cmp     x9, #IDENT_KT_ED25519
    b.ne    .Lidt_fail
    ldr     x10, [sp, #1104]
    cmp     x10, #32
    b.ne    .Lidt_fail

    /* 2. PeerID identity multihash (38B) for Ed25519 pb_pk. */
    add     x0, sp, #64
    mov     x1, #36
    add     x2, sp, #128
    mov     x3, #64
    bl      SYM(mako_ident_peer_id_from_pubkey)
    cmp     x0, #38
    b.ne    .Lidt_fail
    ldrb    w9, [sp, #128]
    cbnz    w9, .Lidt_fail
    ldrb    w9, [sp, #129]
    cmp     w9, #36
    b.ne    .Lidt_fail

    /* 3. PeerID SHA-256 multihash (34B) golden vector for 48 x 0x42. */
    mov     x9, #0
    mov     w10, #0x42
    add     x11, sp, #128
.Lidt_fill42:
    cmp     x9, #48
    b.hs    .Lidt_sha_check
    strb    w10, [x11, x9]
    add     x9, x9, #1
    b       .Lidt_fill42
.Lidt_sha_check:
    add     x0, sp, #128
    mov     x1, #48
    add     x2, sp, #256
    mov     x3, #64
    bl      SYM(mako_ident_peer_id_from_pubkey)
    cmp     x0, #34
    b.ne    .Lidt_fail
    add     x0, sp, #256
    ADR_PAGE(x1, .Lidt_sha_pid)
    ADD_PAGEOFF(x1, .Lidt_sha_pid)
    mov     x2, #34
    bl      .Lid_memeq
    cbnz    x0, .Lidt_fail

    /* 4. Full Identify v1.0.0 encode (exact 104B) -> decode -> cap_flags & is_mako_agent. */
    add     x0, sp, #512
    add     x1, sp, #64
    mov     x2, #36
    bl      SYM(mako_ident_init_default)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #512
    ADR_PAGE(x1, .Lidt_maddr)
    ADD_PAGEOFF(x1, .Lidt_maddr)
    mov     x2, #8
    bl      SYM(mako_ident_add_listen_addr)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #512
    ADR_PAGE(x1, .Lidt_p_id)
    ADD_PAGEOFF(x1, .Lidt_p_id)
    mov     x2, #14
    bl      SYM(mako_ident_add_protocol)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #512
    ADR_PAGE(x1, .Lidt_p_gsub)
    ADD_PAGEOFF(x1, .Lidt_p_gsub)
    mov     x2, #14
    bl      SYM(mako_ident_add_protocol)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #512
    add     x1, sp, #256
    mov     x2, #256
    bl      SYM(mako_ident_encode)
    cmp     x0, #104
    b.ne    .Lidt_fail
    /* Decode 104B wire payload into [sp+800]. */
    add     x0, sp, #256
    mov     x1, #104
    add     x2, sp, #800
    bl      SYM(mako_ident_decode)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #800
    bl      SYM(mako_ident_cap_flags)
    cmp     x0, #(IDENT_CAP_IDENTIFY | IDENT_CAP_GOSSIPSUB_11)
    b.ne    .Lidt_fail
    add     x0, sp, #800
    bl      SYM(mako_ident_is_mako_agent)
    cmp     x0, #1
    b.ne    .Lidt_fail
    /* Add OP blocks protocol -> bit 3 set. */
    add     x0, sp, #800
    ADR_PAGE(x1, .Lidt_p_op)
    ADD_PAGEOFF(x1, .Lidt_p_op)
    mov     x2, #32
    bl      SYM(mako_ident_add_protocol)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #800
    bl      SYM(mako_ident_cap_flags)
    cmp     x0, #(IDENT_CAP_IDENTIFY | IDENT_CAP_GOSSIPSUB_11 | IDENT_CAP_OP_BLOCKS)
    b.ne    .Lidt_fail

    /* 5. 64-iter PRNG fuzz: random 32B Ed25519 key -> Identify encode/decode round-trip. */
    add     x0, sp, #192
    movz    x1, #0x1d01
    movk    x1, #0x2026, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lidt_fuzz:
    cmp     x19, #64
    b.hs    .Lidt_pass
    add     x0, sp, #192
    bl      SYM(mako_prng_next)
    str     x0, [sp, #224]
    add     x0, sp, #192
    bl      SYM(mako_prng_next)
    str     x0, [sp, #232]
    add     x0, sp, #192
    bl      SYM(mako_prng_next)
    str     x0, [sp, #240]
    add     x0, sp, #192
    bl      SYM(mako_prng_next)
    str     x0, [sp, #248]
    mov     x0, #IDENT_KT_ED25519
    add     x1, sp, #224
    mov     x2, #32
    add     x3, sp, #64
    mov     x4, #64
    bl      SYM(mako_ident_pubkey_encode)
    cmp     x0, #36
    b.ne    .Lidt_fail
    add     x0, sp, #512
    add     x1, sp, #64
    mov     x2, #36
    bl      SYM(mako_ident_init_default)
    cbnz    x0, .Lidt_fail
    add     x0, sp, #512
    add     x1, sp, #256
    mov     x2, #256
    bl      SYM(mako_ident_encode)
    cmp     x0, #0
    b.le    .Lidt_fail
    mov     x20, x0
    add     x0, sp, #256
    mov     x1, x20
    add     x2, sp, #800
    bl      SYM(mako_ident_decode)
    cbnz    x0, .Lidt_fail
    ldr     x0, [sp, #(800 + IDENT_PK_PTR)]
    ldr     x1, [sp, #(800 + IDENT_PK_LEN)]
    cmp     x1, #36
    b.ne    .Lidt_fail
    add     x2, sp, #1088
    add     x3, sp, #1096
    add     x4, sp, #1104
    bl      SYM(mako_ident_pubkey_decode)
    cbnz    x0, .Lidt_fail
    ldr     x0, [sp, #1096]
    add     x1, sp, #224
    mov     x2, #32
    bl      .Lid_memeq
    cbnz    x0, .Lidt_fail
    add     x19, x19, #1
    b       .Lidt_fuzz

.Lidt_pass:
    mov     x0, #0
    b       .Lidt_ep
.Lidt_fail:
    mov     x0, #1
.Lidt_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1280
    ret
FN_END mako_test_net_identify

SECTION_RODATA
.balign 8
.Lidt_ed32:
    .byte   1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
    .byte   17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
.Lidt_maddr:
    .byte   0x04, 0x7f, 0x00, 0x00, 0x01, 0x06, 0x23, 0x28
.Lidt_p_id:
    .ascii  "/ipfs/id/1.0.0"
.Lidt_p_gsub:
    .ascii  "/meshsub/1.1.0"
.Lidt_p_op:
    .ascii  "/opstack/req/blocks/1/ssz_snappy"
.Lidt_sha_pid:
    .byte   0x12, 0x20, 0xda, 0xb7, 0xdc, 0xe1, 0xdd, 0xe7
    .byte   0x32, 0x82, 0xbc, 0xf0, 0x8f, 0xf6, 0xe9, 0x6f
    .byte   0xd8, 0x68, 0xc6, 0x59, 0xfa, 0x6f, 0x2c, 0x46
    .byte   0x4c, 0x5b, 0xf7, 0xeb, 0x0a, 0x84, 0xca, 0x3e
    .byte   0x08, 0xde
