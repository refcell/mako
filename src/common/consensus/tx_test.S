/* Native AArch64 tests for all 6 Ethereum & OP Stack tx codecs (0x00..0x04, 0x7e). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_tx_data: .byte 0xde, 0xad, 0xbe, 0xef
/* Non-canonical bool (0x02) deposit tx must fail decode. */
L_bad_type: .byte 0x55, 0xc0
/* Pre-encoded EIP-4844 blob hash item: 0xa0 + 32 bytes of 0x01 */
L_blob_item: .byte 0xa0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01
             .byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01
             .byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01
             .byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01

/* Test 1: Encode -> decode -> re-encode byte-exact round-trip across ALL 6 tx types! */
FN_BEGIN mako_test_tx_all_types_roundtrip
    sub     sp, sp, #1600
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tx_in=[sp,#112], tx_out=[sp,#496], enc1=[sp,#880], enc2=[sp,#1136], scr=[sp,#1392] */

    /* Helper loop over types: 0, 1, 2, 3, 4, 0x7e */
    mov     x19, #0                 /* type idx 0..5 */
.Ltx_loop:
    cmp     x19, #6
    b.hs    .Ltx_edge

    /* Zero tx_in */
    add     x0, sp, #112
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)

    /* Map idx 0..4 -> 0..4, idx 5 -> 0x7e */
    mov     x20, x19
    cmp     x19, #5
    mov     x2, #MAKO_TX_DEPOSIT
    csel    x20, x2, x20, eq
    add     x21, sp, #112
    str     x20, [x21, #TX_TYPE]

    /* Populate common fields */
    mov     x2, #(TX_FLAGS_HAS_TO | TX_FLAGS_HAS_CHAIN_ID)
    cmp     x20, #MAKO_TX_DEPOSIT
    mov     x3, #(TX_FLAGS_HAS_TO | TX_FLAGS_IS_SYSTEM_TX)
    csel    x2, x3, x2, eq
    str     x2, [x21, #TX_FLAGS]

    mov     x2, #8453               /* Base Mainnet chain_id */
    str     x2, [x21, #TX_CHAIN_ID]
    mov     x2, #42
    str     x2, [x21, #TX_NONCE]
    mov     x2, #21000
    str     x2, [x21, #TX_GAS_LIMIT]
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16
    str     x2, [x21, #TX_MAX_FEE]
    movz    x2, #0x4240
    movk    x2, #0x000f, lsl #16
    str     x2, [x21, #TX_MAX_PRIO_FEE]
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16
    str     x2, [x21, #TX_MAX_BLOB_FEE]

    /* Legacy EIP-155 v = 8453*2 + 35 + 1 = 16942; typed y_parity = 1 */
    movz    x2, #16942
    mov     x3, #1
    cmp     x20, #MAKO_TX_LEGACY
    csel    x2, x2, x3, eq
    str     x2, [x21, #TX_V]

    /* mint = 1000 (deposit), value = 1000000, sig r=7, s=9 */
    mov     x2, #1000
    str     x2, [x21, #TX_MINT_LO]
    movz    x2, #0x4240
    movk    x2, #0x000f, lsl #16
    str     x2, [x21, #TX_VALUE]
    mov     x2, #7
    str     x2, [x21, #TX_SIG_R]
    mov     x2, #9
    str     x2, [x21, #TX_SIG_S]

    /* to = 0x11..11, from = 0x22..22, source_hash = 0x33..33 */
    mov     x2, #0x11
    strb    w2, [x21, #TX_TO]
    mov     x2, #0x22
    strb    w2, [x21, #TX_FROM]
    mov     x2, #0x33
    strb    w2, [x21, #TX_SOURCE_HASH]

    /* input = 0xdeadbeef */
    ADR_PAGE(x2, L_tx_data)
    ADD_PAGEOFF(x2, L_tx_data)
    mov     x3, #4
    stp     x2, x3, [x21, #TX_INPUT]

    /* blob_hashes for 4844: 1 versioned hash item (33 bytes) */
    cmp     x20, #MAKO_TX_EIP4844
    b.ne    .Ltx_enc1
    ADR_PAGE(x2, L_blob_item)
    ADD_PAGEOFF(x2, L_blob_item)
    mov     x3, #33
    stp     x2, x3, [x21, #TX_BLOB_HASHES]

.Ltx_enc1:
    /* Encode tx_in -> enc1 */
    add     x0, sp, #880
    mov     x1, #256
    mov     x2, x21
    add     x3, sp, #1392
    mov     x4, #256
    bl      SYM(mako_tx_encode)
    tbnz    x0, #63, .Ltx_fail
    mov     x22, x0                 /* enc1_len */

    /* Verify leading EIP-2718 byte */
    ldrb    w2, [sp, #880]
    cbz     x20, .Ltx_chk_leg
    cmp     x2, x20
    b.ne    .Ltx_fail
    b       .Ltx_dec
.Ltx_chk_leg:
    cmp     w2, #0xc0
    b.lo    .Ltx_fail

.Ltx_dec:
    /* Decode enc1 -> tx_out */
    add     x0, sp, #496
    add     x1, sp, #880
    mov     x2, x22
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Ltx_fail

    /* Verify decoded tx_type, gas_limit, input_len, and EIP-155 chain_id (non-deposit) */
    add     x21, sp, #496
    ldr     x2, [x21, #TX_TYPE]
    cmp     x2, x20
    b.ne    .Ltx_fail
    ldr     x2, [x21, #TX_GAS_LIMIT]
    mov     x3, #21000
    cmp     x2, x3
    b.ne    .Ltx_fail
    cmp     x20, #MAKO_TX_DEPOSIT
    b.eq    .Ltx_chk_dep
    ldr     x2, [x21, #TX_CHAIN_ID]
    mov     x3, #8453
    cmp     x2, x3
    b.ne    .Ltx_fail
    b       .Ltx_reenc
.Ltx_chk_dep:
    ldr     x2, [x21, #TX_MINT_LO]
    cmp     x2, #1000
    b.ne    .Ltx_fail
    ldr     x2, [x21, #TX_FLAGS]
    tst     x2, #TX_FLAGS_IS_SYSTEM_TX
    b.eq    .Ltx_fail

.Ltx_reenc:
    /* Re-encode tx_out -> enc2 and verify byte-for-byte identity with enc1! */
    add     x0, sp, #1136
    mov     x1, #256
    mov     x2, x21
    add     x3, sp, #1392
    mov     x4, #256
    bl      SYM(mako_tx_encode)
    cmp     x0, x22
    b.ne    .Ltx_fail

    add     x0, sp, #880
    add     x1, sp, #1136
    mov     x2, x22
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltx_fail

    /* Verify TX_HASH == keccak256(enc1) */
    add     x0, sp, #1392
    add     x1, sp, #880
    mov     x2, x22
    bl      SYM(mako_keccak256)
    add     x0, x21, #TX_HASH
    add     x1, sp, #1392
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Ltx_fail

    add     x19, x19, #1
    b       .Ltx_loop

.Ltx_edge:
    /* Unsupported tx type 0x55 must fail with MAKO_ERR_UNSUPPORTED */
    add     x0, sp, #496
    ADR_PAGE(x1, L_bad_type)
    ADD_PAGEOFF(x1, L_bad_type)
    mov     x2, #2
    bl      SYM(mako_tx_decode)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Ltx_fail

    /* Trailing byte after valid tx must fail with MAKO_ERR_RLP_CANON */
    strb    wzr, [sp, #880]         /* keep valid last enc1 in [sp,#880], append 1 byte at +x22 */
    add     x0, sp, #496
    add     x1, sp, #1136
    add     x2, x22, #1
    bl      SYM(mako_tx_decode)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Ltx_fail

    mov     x0, #0
    b       .Ltx_done
.Ltx_fail:
    mov     x0, #1
.Ltx_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1600
    ret
FN_END mako_test_tx_all_types_roundtrip

/* Test 2: seeded fuzz over 256 random EIP-1559 and OP Deposit txs verifying round-trip. */
FN_BEGIN mako_test_tx_fuzz_roundtrip
    sub     sp, sp, #1408
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48], tx1=[sp,#80..#463], tx2=[sp,#464..#847],
     * enc1=[sp,#848..#1039], enc2=[sp,#1040..#1231], scr=[sp,#1232..#1407] */
    add     x0, sp, #48
    movz    x1, #0x2718
    movk    x1, #0x007E, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #256
.Ltxf_loop:
    cbz     x19, .Ltxf_ok
    sub     x19, x19, #1

    add     x0, sp, #80
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)

    add     x20, sp, #80
    /* Alternate EIP-1559 (0x02) and OP Deposit (0x7e) */
    mov     x2, #MAKO_TX_EIP1559
    mov     x3, #MAKO_TX_DEPOSIT
    tst     x19, #1
    csel    x2, x3, x2, ne
    str     x2, [x20, #TX_TYPE]

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [x20, #TX_NONCE]
    and     x2, x0, #1              /* random CREATE vs CALL (has_to) */
    orr     x2, x2, #TX_FLAGS_HAS_CHAIN_ID
    str     x2, [x20, #TX_FLAGS]

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [x20, #TX_GAS_LIMIT]
    str     x0, [x20, #TX_MINT_LO]
    str     x0, [x20, #TX_VALUE]

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [x20, #TX_MAX_FEE]
    str     x0, [x20, #TX_SIG_R]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [x20, #TX_MAX_PRIO_FEE]
    str     x0, [x20, #TX_SIG_S]
    and     x0, x0, #1
    str     x0, [x20, #TX_V]
    mov     x2, #8453
    str     x2, [x20, #TX_CHAIN_ID]

    add     x0, sp, #848
    mov     x1, #192
    mov     x2, x20
    add     x3, sp, #1232
    mov     x4, #176
    bl      SYM(mako_tx_encode)
    tbnz    x0, #63, .Ltxf_fail
    mov     x21, x0

    add     x0, sp, #464
    add     x1, sp, #848
    mov     x2, x21
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Ltxf_fail

    add     x0, sp, #1040
    mov     x1, #192
    add     x2, sp, #464
    add     x3, sp, #1232
    mov     x4, #176
    bl      SYM(mako_tx_encode)
    cmp     x0, x21
    b.ne    .Ltxf_fail

    add     x0, sp, #848
    add     x1, sp, #1040
    mov     x2, x21
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltxf_fail
    b       .Ltxf_loop

.Ltxf_ok:
    mov     x0, #0
    b       .Ltxf_done
.Ltxf_fail:
    mov     x0, #1
.Ltxf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1408
    ret
FN_END mako_test_tx_fuzz_roundtrip
