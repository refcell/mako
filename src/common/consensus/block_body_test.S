/*
 * src/common/consensus/block_body_test.S — Unit, live hash derivation,
 * envelope sweep, roundtrip, consensus L2 validation & fuzz tests for
 * canonical Block Body RLP codecs and empty-root verifiers.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

        .balign 8
.Lbbt_rlp_empty_str:
        .byte 0x80

        .balign 8
.Lbbt_rlp_empty_list:
        .byte 0xc0

        .balign 8
/* Two canonical RLP tx items: 0x01 (single byte) and 0x82,0x02,0xaa (short str). */
.Lbbt_txs_payload:
        .byte 0x01, 0x82, 0x02, 0xaa

        .balign 8
/* Non-empty ommers payload (1 byte: 0xc0). */
.Lbbt_nonempty_ommer:
        .byte 0xc0

.text

/* --------------------------------------------------------------------------
 * mako_test_block_body_and_empty_roots() -> 0 on pass, nonzero fail code.
 * Frame (448B):
 *   [sp+32..63]    hash_a (32B)
 *   [sp+64..95]    hash_b (32B)
 *   [sp+96..159]   MakoBlockBody in (64B)
 *   [sp+160..223]  MakoBlockBody out (64B)
 *   [sp+224..351]  rlp_buf (128B)
 *   [sp+352..383]  MakoPrng (32B)
 *   [sp+384..447]  fuzz_txs (64B)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_test_block_body_and_empty_roots
        sub     sp, sp, #448
        stp     x29, x30, [sp, #0]
        mov     x29, sp
        stp     x19, x20, [sp, #16]

        /* 1. Live keccak256(0x80) == EMPTY_ROOT_HASH + predicate check. */
        add     x0, sp, #32
        ADR_PAGE(x1, .Lbbt_rlp_empty_str)
        ADD_PAGEOFF(x1, .Lbbt_rlp_empty_str)
        mov     x2, #1
        bl      SYM(mako_keccak256)
        add     x0, sp, #64
        bl      SYM(mako_empty_root_hash)
        add     x0, sp, #32
        add     x1, sp, #64
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cmp     x0, #1
        b.ne    .Ltbb_fail1
        add     x0, sp, #32
        bl      SYM(mako_is_empty_root_hash)
        cmp     x0, #1
        b.ne    .Ltbb_fail1
        add     x0, sp, #32
        bl      SYM(mako_is_empty_ommers_hash)
        cbnz    x0, .Ltbb_fail1

        /* 2. Live keccak256(0xc0) == EMPTY_OMMERS_HASH + predicate check. */
        add     x0, sp, #32
        ADR_PAGE(x1, .Lbbt_rlp_empty_list)
        ADD_PAGEOFF(x1, .Lbbt_rlp_empty_list)
        mov     x2, #1
        bl      SYM(mako_keccak256)
        add     x0, sp, #64
        bl      SYM(mako_empty_ommers_hash)
        add     x0, sp, #32
        add     x1, sp, #64
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cmp     x0, #1
        b.ne    .Ltbb_fail2
        add     x0, sp, #32
        bl      SYM(mako_is_empty_ommers_hash)
        cmp     x0, #1
        b.ne    .Ltbb_fail2

        /* 3. Live sha256("") == EMPTY_REQUESTS_HASH + predicate check. */
        add     x0, sp, #32
        add     x1, sp, #64
        mov     x2, #0
        bl      SYM(mako_sha256)
        add     x0, sp, #64
        bl      SYM(mako_empty_requests_hash)
        add     x0, sp, #32
        add     x1, sp, #64
        mov     x2, #32
        bl      SYM(mako_bytes_eq)
        cmp     x0, #1
        b.ne    .Ltbb_fail3
        add     x0, sp, #32
        bl      SYM(mako_is_empty_requests_hash)
        cmp     x0, #1
        b.ne    .Ltbb_fail3

        /* 4. Exhaustive 0x00..0xff envelope classification sweep (len=2).
         *    Valid: 0xc0..0xff (64 legacy) + {1,2,3,4,0x79,0x7e} (6 typed) = 70. */
        mov     x19, #0
        mov     x20, #0
.Ltbb_env:
        cmp     x19, #256
        b.hs    .Ltbb_env_done
        strb    w19, [sp, #224]
        mov     w1, #0xc0
        strb    w1, [sp, #225]
        add     x0, sp, #224
        mov     x1, #2
        bl      SYM(mako_envelope_classify)
        cmp     x0, #0
        b.lt    .Ltbb_env_next
        add     x20, x20, #1
.Ltbb_env_next:
        add     x19, x19, #1
        b       .Ltbb_env
.Ltbb_env_done:
        cmp     x20, #70
        b.ne    .Ltbb_fail4

        /* Truncated typed envelope (len=1, byte=0x7e) -> MAKO_ERR_INVALID. */
        mov     w1, #MAKO_TX_DEPOSIT
        strb    w1, [sp, #224]
        add     x0, sp, #224
        mov     x1, #1
        bl      SYM(mako_envelope_classify)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbb_fail4

        /* Empty envelope (len=0) -> MAKO_ERR_RLP_SYNTAX. */
        add     x0, sp, #224
        mov     x1, #0
        bl      SYM(mako_envelope_classify)
        cmp     x0, #MAKO_ERR_RLP_SYNTAX
        b.ne    .Ltbb_fail4

        /* 5. Encode/decode roundtrip: pre-Canyon [txs, []] (2 items in txs). */
        add     x19, sp, #96
        ADR_PAGE(x0, .Lbbt_txs_payload)
        ADD_PAGEOFF(x0, .Lbbt_txs_payload)
        mov     x1, #4
        stp     x0, x1, [x19, #BODY_TXS_PTR]
        stp     xzr, xzr, [x19, #BODY_OMMERS_PTR]
        stp     xzr, xzr, [x19, #BODY_WITHDRAWALS_PTR]
        stp     xzr, xzr, [x19, #BODY_FLAGS]

        add     x0, sp, #224
        mov     x1, #128
        mov     x2, x19
        bl      SYM(mako_block_body_encode)
        cmp     x0, #7                  /* c6 (c4 01 82 02 aa) c0 = 7 bytes */
        b.ne    .Ltbb_fail5
        mov     x20, x0

        add     x0, sp, #160
        add     x1, sp, #224
        mov     x2, x20
        bl      SYM(mako_block_body_decode)
        cbnz    x0, .Ltbb_fail5
        ldr     x0, [sp, #(160 + BODY_TX_COUNT)]
        cmp     x0, #2
        b.ne    .Ltbb_fail5
        ldr     x0, [sp, #(160 + BODY_FLAGS)]
        cbnz    x0, .Ltbb_fail5

        /* Pre-Canyon validate passes for is_canyon=0, fails for is_canyon=1. */
        add     x0, sp, #160
        mov     x1, #0
        bl      SYM(mako_block_body_validate_l2)
        cbnz    x0, .Ltbb_fail6
        add     x0, sp, #160
        mov     x1, #1
        bl      SYM(mako_block_body_validate_l2)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbb_fail6

        /* Trailing byte after encoded body -> MAKO_ERR_RLP_CANON. */
        strb    wzr, [sp, #(224 + 7)]
        add     x0, sp, #160
        add     x1, sp, #224
        mov     x2, #8
        bl      SYM(mako_block_body_decode)
        cmp     x0, #MAKO_ERR_RLP_CANON
        b.ne    .Ltbb_fail6

        /* 6. Canyon+ [txs, [], []] roundtrip & validate_l2. */
        mov     x0, #BODY_FLAG_HAS_WITHDRAWALS
        str     x0, [x19, #BODY_FLAGS]
        add     x0, sp, #224
        mov     x1, #128
        mov     x2, x19
        bl      SYM(mako_block_body_encode)
        cmp     x0, #8                  /* c7 (c4 01 82 02 aa) c0 c0 = 8 bytes */
        b.ne    .Ltbb_fail7

        add     x0, sp, #160
        add     x1, sp, #224
        mov     x2, #8
        bl      SYM(mako_block_body_decode)
        cbnz    x0, .Ltbb_fail7
        ldr     x0, [sp, #(160 + BODY_FLAGS)]
        cmp     x0, #BODY_FLAG_HAS_WITHDRAWALS
        b.ne    .Ltbb_fail7
        add     x0, sp, #160
        mov     x1, #1
        bl      SYM(mako_block_body_validate_l2)
        cbnz    x0, .Ltbb_fail7

        /* Non-empty ommers -> validate_l2 rejects! */
        ADR_PAGE(x0, .Lbbt_nonempty_ommer)
        ADD_PAGEOFF(x0, .Lbbt_nonempty_ommer)
        mov     x1, #1
        stp     x0, x1, [x19, #BODY_OMMERS_PTR]
        mov     x0, x19
        mov     x1, #1
        bl      SYM(mako_block_body_validate_l2)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbb_fail7

        /* 7. 64-iter seeded PRNG fuzz: 1..32 single-byte RLP txs (<0x80) roundtrip. */
        add     x0, sp, #352
        movz    x1, #0xb0d1
        bl      SYM(mako_prng_seed)
        mov     x19, #0
.Ltbb_fuzz:
        cmp     x19, #64
        b.hs    .Ltbb_pass
        add     x0, sp, #352
        bl      SYM(mako_prng_next)
        and     x20, x0, #31            /* n_tx in 0..31 */
        mov     x2, #0
.Ltbb_fill:
        cmp     x2, x20
        b.hs    .Ltbb_fill_done
        add     x3, x2, x19
        and     x3, x3, #0x7f           /* canonical single-byte RLP item 0x00..0x7f */
        add     x4, sp, #384
        strb    w3, [x4, x2]
        add     x2, x2, #1
        b       .Ltbb_fill
.Ltbb_fill_done:
        add     x4, sp, #96
        add     x0, sp, #384
        stp     x0, x20, [x4, #BODY_TXS_PTR]
        stp     xzr, xzr, [x4, #BODY_OMMERS_PTR]
        stp     xzr, xzr, [x4, #BODY_WITHDRAWALS_PTR]
        and     x1, x19, #1
        str     x1, [x4, #BODY_FLAGS]
        add     x0, sp, #224
        mov     x1, #128
        mov     x2, x4
        bl      SYM(mako_block_body_encode)
        cmp     x0, #0
        b.lt    .Ltbb_fail8
        mov     x2, x0
        add     x0, sp, #160
        add     x1, sp, #224
        bl      SYM(mako_block_body_decode)
        cbnz    x0, .Ltbb_fail8
        ldr     x0, [sp, #(160 + BODY_TX_COUNT)]
        cmp     x0, x20
        b.ne    .Ltbb_fail8
        ldr     x0, [sp, #(160 + BODY_TXS_LEN)]
        cmp     x0, x20
        b.ne    .Ltbb_fail8
        add     x19, x19, #1
        b       .Ltbb_fuzz

.Ltbb_pass:
        mov     x0, #0
        b       .Ltbb_ret
.Ltbb_fail1:
        mov     x0, #1
        b       .Ltbb_ret
.Ltbb_fail2:
        mov     x0, #2
        b       .Ltbb_ret
.Ltbb_fail3:
        mov     x0, #3
        b       .Ltbb_ret
.Ltbb_fail4:
        mov     x0, #4
        b       .Ltbb_ret
.Ltbb_fail5:
        mov     x0, #5
        b       .Ltbb_ret
.Ltbb_fail6:
        mov     x0, #6
        b       .Ltbb_ret
.Ltbb_fail7:
        mov     x0, #7
        b       .Ltbb_ret
.Ltbb_fail8:
        mov     x0, #8
.Ltbb_ret:
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp, #0]
        add     sp, sp, #448
        ret
FN_END mako_test_block_body_and_empty_roots
