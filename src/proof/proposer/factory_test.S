/* Unit, ABI vector, and fuzz tests for src/proof/proposer/factory.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

SECTION_RODATA
.p2align 3
L_ft_addr1:
    .byte 0xde,0xad,0xbe,0xef,0x01,0x02,0x03,0x04,0x05,0x06
    .byte 0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0xca,0xfe
L_ft_addr2:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x10,0x20,0x30,0x40,0x50
L_ft_game96:
    /* word0: uint32 gameType = 9 (permissioned/cannon) */
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,9
    /* word1: uint64 timestamp = 0x0000000067501234 */
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 0x00,0x00,0x00,0x00,0x67,0x50,0x12,0x34
    /* word2: address proxy = L_ft_addr1 */
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 0xde,0xad,0xbe,0xef,0x01,0x02,0x03,0x04,0x05,0x06
    .byte 0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0xca,0xfe
L_ft_anchor64:
    .byte 0xaa,0xbb,0xcc,0xdd,0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,0x99,0x00,0xab,0xcd
    .byte 0xef,0x01,0x23,0x45,0x67,0x89,0xab,0xcd, 0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 0x00,0x00,0x00,0x00,0x01,0x31,0x2d,0x00 /* 20_000_000 */
L_ft_revert36:
    .byte 0x01,0x4f,0x6f,0xe5
    .quad 0x1122334455667788, 0x99aabbccddeeff00, 0x1234, 0x5678

.text
.p2align 2

/* i64 mako_test_proposer_factory_contracts(void) -> 0 on pass. */
FN_BEGIN mako_test_proposer_factory_contracts
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..99]=cd(68B), [112..175]=MakoGameAtIndex(64B), [176..239]=MakoAnchorState(64B),
     * [240..335]=scratch96(96B) */

    /* 1. gameAtIndex(0x1234) calldata encoding */
    add     x0, sp, #32
    movz    x1, #0x1234
    bl      SYM(mako_dgf_encode_game_at_index)
    cmp     x0, #36
    b.ne    .Lft_fail
    ldrb    w0, [sp, #32]
    cmp     w0, #0xbb
    b.ne    .Lft_fail
    ldrb    w0, [sp, #35]
    cmp     w0, #0xfc
    b.ne    .Lft_fail
    ldrb    w0, [sp, #66]
    cmp     w0, #0x12
    b.ne    .Lft_fail
    ldrb    w0, [sp, #67]
    cmp     w0, #0x34
    b.ne    .Lft_fail

    /* 2. gameAtIndex(uint256) response decode + dirty-padding rejection */
    ADR_PAGE(x0, L_ft_game96)
    ADD_PAGEOFF(x0, L_ft_game96)
    mov     x1, #96
    add     x2, sp, #112
    bl      SYM(mako_dgf_decode_game_at_index)
    cbnz    x0, .Lft_fail
    ldr     x0, [sp, #112 + DGF_GAME_TYPE]
    cmp     x0, #9
    b.ne    .Lft_fail
    ldr     x0, [sp, #112 + DGF_GAME_TIMESTAMP]
    movz    x1, #0x1234
    movk    x1, #0x6750, lsl #16
    cmp     x0, x1
    b.ne    .Lft_fail
    ldrb    w0, [sp, #112 + DGF_GAME_PROXY]
    cmp     w0, #0xde
    b.ne    .Lft_fail
    ldrb    w0, [sp, #112 + DGF_GAME_PROXY + 19]
    cmp     w0, #0xfe
    b.ne    .Lft_fail

    /* Dirty padding byte in word 0 must fail */
    add     x0, sp, #240
    ADR_PAGE(x1, L_ft_game96)
    ADD_PAGEOFF(x1, L_ft_game96)
    mov     x2, #96
    bl      SYM(mako_bytes_copy)
    mov     w0, #1
    strb    w0, [sp, #240 + 10]
    add     x0, sp, #240
    mov     x1, #96
    add     x2, sp, #112
    bl      SYM(mako_dgf_decode_game_at_index)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lft_fail

    /* 3. GameAlreadyExists(bytes32) selector check */
    ADR_PAGE(x0, L_ft_revert36)
    ADD_PAGEOFF(x0, L_ft_revert36)
    mov     x1, #36
    bl      SYM(mako_dgf_is_already_exists_err)
    cmp     x0, #1
    b.ne    .Lft_fail
    ADR_PAGE(x0, L_ft_revert36)
    ADD_PAGEOFF(x0, L_ft_revert36)
    mov     x1, #35
    bl      SYM(mako_dgf_is_already_exists_err)
    cbnz    x0, .Lft_fail

    /* 4. setAnchorState(address) + getAnchorRoot() decode */
    add     x0, sp, #32
    ADR_PAGE(x1, L_ft_addr1)
    ADD_PAGEOFF(x1, L_ft_addr1)
    bl      SYM(mako_anchor_encode_set_state)
    cmp     x0, #36
    b.ne    .Lft_fail
    ldrb    w0, [sp, #32]
    cmp     w0, #0x17
    b.ne    .Lft_fail
    ldrb    w0, [sp, #48]
    cmp     w0, #0xde
    b.ne    .Lft_fail
    ADR_PAGE(x0, L_ft_anchor64)
    ADD_PAGEOFF(x0, L_ft_anchor64)
    mov     x1, #64
    add     x2, sp, #176
    bl      SYM(mako_anchor_decode_root)
    cbnz    x0, .Lft_fail
    ldr     x0, [sp, #176 + ANCHOR_L2_BLOCK]
    movz    x1, #0x2d00
    movk    x1, #0x0131, lsl #16
    cmp     x0, x1
    b.ne    .Lft_fail

    /* 5. AnchorPreflight decision matrix */
    mov     x0, #(ANCHOR_FLG_RESPECTED | ANCHOR_FLG_FINALIZED | ANCHOR_FLG_DEFENDER_WINS)
    mov     x1, #100
    mov     x2, #200
    bl      SYM(mako_anchor_eval_preflight)
    cmp     x0, #ANCHOR_ACT_ELIGIBLE
    b.ne    .Lft_fail
    mov     x0, #(ANCHOR_FLG_BLACKLISTED | ANCHOR_FLG_RESPECTED | ANCHOR_FLG_FINALIZED)
    mov     x1, #100
    mov     x2, #200
    bl      SYM(mako_anchor_eval_preflight)
    cmp     x0, #ANCHOR_ACT_PERM_INELIGIBLE
    b.ne    .Lft_fail
    mov     x0, #(ANCHOR_FLG_PAUSED | ANCHOR_FLG_RESPECTED | ANCHOR_FLG_FINALIZED)
    mov     x1, #100
    mov     x2, #200
    bl      SYM(mako_anchor_eval_preflight)
    cmp     x0, #ANCHOR_ACT_RETRY_PAUSED
    b.ne    .Lft_fail
    mov     x0, #(ANCHOR_FLG_RESPECTED | ANCHOR_FLG_FINALIZED | ANCHOR_FLG_DEFENDER_WINS)
    mov     x1, #200
    mov     x2, #200
    bl      SYM(mako_anchor_eval_preflight)
    cmp     x0, #ANCHOR_ACT_STALE_OR_UNREADY
    b.ne    .Lft_fail

    /* 6. DelayedWETH withdrawals(owner, guy) encoding + hold-period maturity */
    add     x0, sp, #32
    ADR_PAGE(x1, L_ft_addr1)
    ADD_PAGEOFF(x1, L_ft_addr1)
    ADR_PAGE(x2, L_ft_addr2)
    ADD_PAGEOFF(x2, L_ft_addr2)
    bl      SYM(mako_dweth_encode_withdrawals)
    cmp     x0, #68
    b.ne    .Lft_fail
    ldrb    w0, [sp, #32]
    cmp     w0, #0xcd
    b.ne    .Lft_fail
    ldrb    w0, [sp, #80]
    cmp     w0, #0x11
    b.ne    .Lft_fail
    /* Not mature yet: 1000 + 604800 > 605799 */
    mov     x0, #1000
    mov     x1, #1000
    movz    x2, #0x3a80
    movk    x2, #0x0009, lsl #16        /* 604800s = 7 days */
    add     x3, x1, x2
    sub     x3, x3, #1
    bl      SYM(mako_dweth_can_withdraw)
    cbnz    x0, .Lft_fail
    /* Mature at exact boundary */
    mov     x0, #1000
    mov     x1, #1000
    movz    x2, #0x3a80
    movk    x2, #0x0009, lsl #16
    add     x3, x1, x2
    bl      SYM(mako_dweth_can_withdraw)
    cmp     x0, #1
    b.ne    .Lft_fail
    /* Overflow protection: unlock_ts = -10, delay = 20 -> must reject */
    mov     x0, #1000
    mov     x1, #-10
    mov     x2, #20
    mov     x3, #100
    bl      SYM(mako_dweth_can_withdraw)
    cbnz    x0, .Lft_fail

    mov     x0, #0
    b       .Lft_ret
.Lft_fail:
    mov     x0, #1
.Lft_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_test_proposer_factory_contracts
