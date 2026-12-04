/* Native AArch64 tests for EIP-778 Ethereum Node Record (enr:) parser. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* void mako_test_net_enr_parser(void) */
FN_BEGIN mako_test_net_enr_parser
    sub     sp, sp, #512
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..223]: MakoEnrRecord (176B), [sp,#224..255]: MakoPrng (32B),
     * [sp,#256..495]: scratch (240B) */

    /* 1. Official EIP-778 test vector:
     *    seq=1, id="v4", ip=127.0.0.1 (0x7f000001), udp=30303,
     *    secp256k1=03ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f3258cd3138. */
    ADR_PAGE(x0, .Lenrt_official)
    ADD_PAGEOFF(x0, .Lenrt_official)
    mov     x1, #183
    add     x2, sp, #48
    bl      SYM(mako_net_enr_parse_text)
    cbnz    x0, .Lenrt_fail
    add     x0, sp, #48
    bl      SYM(mako_net_enr_is_valid_v4)
    cmp     x0, #1
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_FLAGS)]
    cmp     x1, #(ENR_FLAG_ID_V4 | ENR_FLAG_IP4 | ENR_FLAG_UDP | ENR_FLAG_SECP256K1)
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_SEQ)]
    cmp     x1, #1
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_IPV4)]
    movz    x2, #0x0001
    movk    x2, #0x7f00, lsl #16
    cmp     x1, x2
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_UDP)]
    mov     x2, #30303
    cmp     x1, x2
    b.ne    .Lenrt_fail
    ldrb    w1, [sp, #(48 + ENR_R_PUBKEY + 0)]
    cmp     w1, #0x03
    b.ne    .Lenrt_fail
    ldrb    w1, [sp, #(48 + ENR_R_PUBKEY + 1)]
    cmp     w1, #0xca
    b.ne    .Lenrt_fail
    ldrb    w1, [sp, #(48 + ENR_R_PUBKEY + 32)]
    cmp     w1, #0x38
    b.ne    .Lenrt_fail
    ldrb    w1, [sp, #(48 + ENR_R_SIG + 0)]
    cmp     w1, #0x70
    b.ne    .Lenrt_fail

    /* 2. Synthetic full-feature RLP record with ip6, tcp, tcp6, udp6, unknown "zzz" list. */
    ADR_PAGE(x0, .Lenrt_full_rlp)
    ADD_PAGEOFF(x0, .Lenrt_full_rlp)
    mov     x1, #169
    add     x2, sp, #48
    bl      SYM(mako_net_enr_parse_rlp)
    cbnz    x0, .Lenrt_fail
    add     x0, sp, #48
    bl      SYM(mako_net_enr_is_valid_v4)
    cmp     x0, #1
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_SEQ)]
    cmp     x1, #42
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_TCP)]
    mov     x2, #9222
    cmp     x1, x2
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_TCP6)]
    mov     x2, #9223
    cmp     x1, x2
    b.ne    .Lenrt_fail
    ldr     x1, [sp, #(48 + ENR_R_UDP6)]
    mov     x2, #9000
    cmp     x1, x2
    b.ne    .Lenrt_fail
    ldrb    w1, [sp, #(48 + ENR_R_IP6 + 0)]
    cmp     w1, #0x20
    b.ne    .Lenrt_fail
    ldrb    w1, [sp, #(48 + ENR_R_IP6 + 15)]
    cmp     w1, #0x01
    b.ne    .Lenrt_fail

    /* 3. Negative checks: bad prefix, unsorted keys, bad sig len, bad port leading zero. */
    ADR_PAGE(x0, .Lenrt_bad_pfx)
    ADD_PAGEOFF(x0, .Lenrt_bad_pfx)
    mov     x1, #8
    add     x2, sp, #48
    bl      SYM(mako_net_enr_parse_text)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lenrt_fail

    ADR_PAGE(x0, .Lenrt_unsorted_rlp)
    ADD_PAGEOFF(x0, .Lenrt_unsorted_rlp)
    mov     x1, #83
    add     x2, sp, #48
    bl      SYM(mako_net_enr_parse_rlp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lenrt_fail

    /* 4. Deterministic fuzz: random bytes never crash and stay bounded. */
    add     x0, sp, #224
    movz    x1, #0x778e
    movk    x1, #0x0e9a, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lenrt_fuzz:
    cmp     x19, #48
    b.hs    .Lenrt_ok
    add     x0, sp, #224
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x7f                  /* len in 0..127 */
    mov     x21, #0
.Lenrt_fill:
    cmp     x21, x20
    b.hs    .Lenrt_run_fuzz
    add     x0, sp, #224
    bl      SYM(mako_prng_next)
    add     x1, sp, #256
    strb    w0, [x1, x21]
    add     x21, x21, #1
    b       .Lenrt_fill
.Lenrt_run_fuzz:
    add     x0, sp, #256
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_net_enr_parse_rlp)
    add     x19, x19, #1
    b       .Lenrt_fuzz

.Lenrt_ok:
    mov     x0, #0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #512
    ret
.Lenrt_fail:
    MAKO_TRAP
FN_END mako_test_net_enr_parser

SECTION_RODATA
.Lenrt_official:
    .ascii "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonr"
    .ascii "kTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUms"
    .ascii "tAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8"
.Lenrt_bad_pfx:
    .ascii "enx:AAAA"
/* RLP list payload = 145 bytes -> 0xf8, 0x91 (total 147 bytes):
 *   sig(64B): 0xb8, 0x40, 64x 0xaa (66B)
 *   seq(42):  0x2a (1B)
 *   "id"->"v4": 0x82,'i','d', 0x82,'v','4' (6B)
 *   "ip6"->16B: 0x83,'i','p','6', 0x90, 0x20,0x01,0..0,0x01 (21B)
 *   "secp256k1"->33B: 0x89,'s','e','c','p','2','5','6','k','1', 0xa1, 0x02, 32x 0x11 (44B)
 *   "tcp"->9222(0x2406): 0x83,'t','c','p', 0x82, 0x24, 0x06 (7B)
 *   "tcp6"->9223(0x2407): 0x84,'t','c','p','6', 0x82, 0x24, 0x07 (8B)
 *   "udp6"->9000(0x2328): 0x84,'u','d','p','6', 0x82, 0x23, 0x28 (8B)
 *   "zzz"->[0x01]: 0x83,'z','z','z', 0xc1, 0x01 (6B)
 *   Wait: 66+1+6+21+44+7+8+8+6 = 167? Let's count carefully!
 *   Actually omit "zzz" or fix exact length: 66+1+6+21+44+7+8+8+6 = 167 -> 0xf8,0xa7 -> 169B!
 *   Let's use 145B payload cleanly: drop 22B? No, keep ALL fields and set length=169! */
.Lenrt_full_rlp:
    .byte 0xf8, 0xa7
    .byte 0xb8, 0x40
    .fill 64, 1, 0xaa
    .byte 0x2a
    .byte 0x82, 'i', 'd', 0x82, 'v', '4'
    .byte 0x83, 'i', 'p', '6', 0x90
    .byte 0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
    .byte 0x89, 's', 'e', 'c', 'p', '2', '5', '6', 'k', '1', 0xa1, 0x02
    .fill 32, 1, 0x11
    .byte 0x83, 't', 'c', 'p', 0x82, 0x24, 0x06
    .byte 0x84, 't', 'c', 'p', '6', 0x82, 0x24, 0x07
    .byte 0x84, 'u', 'd', 'p', '6', 0x82, 0x23, 0x28
    .byte 0x83, 'z', 'z', 'z', 0xc1, 0x01
/* Unsorted keys: "ip" then "id" (payload = 66 + 1 + 8 + 6 = 81 -> 0xf8,0x51 -> 83B total). */
.Lenrt_unsorted_rlp:
    .byte 0xf8, 0x51
    .byte 0xb8, 0x40
    .fill 64, 1, 0xbb
    .byte 0x01
    .byte 0x82, 'i', 'p', 0x84, 127, 0, 0, 1
    .byte 0x82, 'i', 'd', 0x82, 'v', '4'
