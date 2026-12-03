/* Native AArch64 tests for EIP-2930 AccessList, EIP-4844 BlobVersionedHashes,
 * and EIP-7702 AuthorizationTuple strict RLP codecs and intrinsic gas counters. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

    .text

/* Helper: zero [x0, x0 + x1). */
.Lzero_al_buf:
    cbz     x1, 2f
1:
    strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    1b
2:
    ret

/* ============================================================================
 * Test: EIP-2930 AccessList, EIP-4844 BlobVersionedHashes, EIP-7702 AuthTuple
 * ============================================================================ */
FN_BEGIN mako_test_access_blob_auth_codecs
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    sub     sp, sp, #640                /* [0..255]=buf, [256..399]=auth1, [400..543]=auth2,
                                         * [544..559]=Slice, [560..607]=entry, [608..639]=counts */

    /* ---- 1. EIP-2930 AccessList: empty payload -> 0 addrs, 0 keys, 0 gas ---- */
    mov     x0, sp
    mov     x1, #0
    add     x2, sp, #608
    add     x3, sp, #616
    bl      SYM(mako_access_list_validate_and_gas)
    cbnz    x0, .Lfail_al
    ldr     x1, [sp, #608]
    cbnz    x1, .Lfail_al
    ldr     x1, [sp, #616]
    cbnz    x1, .Lfail_al

    /* ---- 2. EIP-2930 AccessList: 2 entries (1st has 2 keys, 2nd has 0 keys) ---- */
    /* Build 2 entries manually into sp[0..255]:
     * Entry 1: rlp([addr1(20B), [key1(32B), key2(32B)]])
     *   keys_list = f8 42 (66B = 33 + 33): a0 <32B key1> a0 <32B key2> -> 68B
     *   entry1_pay = 94 <20B addr1> (21B) + 68B = 89B -> f8 59 ... (91B total)
     * Entry 2: rlp([addr2(20B), []])
     *   keys_list = c0 (1B)
     *   entry2_pay = 94 <20B addr2> (21B) + c0 (1B) = 22B -> d6 ... (23B total)
     * Total access_list payload = 91 + 23 = 114B.
     * Expected gas = 2 * 2400 + 2 * 1900 = 4800 + 3800 = 8600. */
    mov     x0, sp
    mov     x1, #128
    bl      .Lzero_al_buf

    /* Entry 1 header: f8 59 */
    mov     w0, #0xf8
    strb    w0, [sp, #0]
    mov     w0, #89
    strb    w0, [sp, #1]
    /* addr1: 94 + 20 bytes (byte 0 = 0xaa) */
    mov     w0, #0x94
    strb    w0, [sp, #2]
    mov     w0, #0xaa
    strb    w0, [sp, #3]
    /* keys_list header at offset 23: f8 42 (66 bytes) */
    mov     w0, #0xf8
    strb    w0, [sp, #23]
    mov     w0, #66
    strb    w0, [sp, #24]
    /* key1 at offset 25: a0 + 32B */
    mov     w0, #0xa0
    strb    w0, [sp, #25]
    mov     w0, #0x11
    strb    w0, [sp, #26]
    /* key2 at offset 58: a0 + 32B */
    mov     w0, #0xa0
    strb    w0, [sp, #58]
    mov     w0, #0x22
    strb    w0, [sp, #59]

    /* Entry 2 at offset 91: d6 (0xc0 + 22) */
    mov     w0, #0xd6
    strb    w0, [sp, #91]
    mov     w0, #0x94
    strb    w0, [sp, #92]
    mov     w0, #0xbb
    strb    w0, [sp, #93]
    mov     w0, #0xc0
    strb    w0, [sp, #113]

    mov     x0, sp
    mov     x1, #114
    add     x2, sp, #608
    add     x3, sp, #616
    bl      SYM(mako_access_list_validate_and_gas)
    mov     x1, #8600
    cmp     x0, x1
    b.ne    .Lfail_al
    ldr     x1, [sp, #608]
    cmp     x1, #2
    b.ne    .Lfail_al
    ldr     x1, [sp, #616]
    cmp     x1, #2
    b.ne    .Lfail_al

    /* Corrupt key1 length tag (0x9f = 31 bytes) -> must fail! */
    mov     w0, #0x9f
    strb    w0, [sp, #25]
    mov     x0, sp
    mov     x1, #114
    add     x2, sp, #608
    add     x3, sp, #616
    bl      SYM(mako_access_list_validate_and_gas)
    cmp     x0, #0
    b.ge    .Lfail_al

    /* ---- 3. EIP-4844 BlobVersionedHashes: 2 valid KZG 0x01 hashes ---- */
    mov     x0, sp
    mov     x1, #66
    bl      .Lzero_al_buf
    mov     w0, #0xa0
    strb    w0, [sp, #0]
    mov     w0, #0x01
    strb    w0, [sp, #1]                /* hash0[0] = 0x01 */
    mov     w0, #0xa0
    strb    w0, [sp, #33]
    mov     w0, #0x01
    strb    w0, [sp, #34]               /* hash1[0] = 0x01 */

    mov     x0, sp
    mov     x1, #66
    add     x2, sp, #608
    bl      SYM(mako_blob_hashes_validate)
    cbnz    x0, .Lfail_al
    ldr     x0, [sp, #608]
    cmp     x0, #2
    b.ne    .Lfail_al
    bl      SYM(mako_blob_gas_from_count)
    movz    x1, #0x0000
    movk    x1, #0x0004, lsl #16        /* 2 * 131072 = 262144 = 0x40000 */
    cmp     x0, x1
    b.ne    .Lfail_al

    /* Wrong version byte (0x02) -> MUST return MAKO_ERR_INVALID. */
    mov     w0, #0x02
    strb    w0, [sp, #34]
    mov     x0, sp
    mov     x1, #66
    add     x2, sp, #608
    bl      SYM(mako_blob_hashes_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_al

    /* ---- 4. EIP-7702 AuthorizationTuple encode -> decode round-trip & gas ---- */
    add     x0, sp, #256
    mov     x1, #AUTH_SIZE
    bl      .Lzero_al_buf
    /* chain_id = 8453 (Base Mainnet) */
    mov     x0, #8453
    str     x0, [sp, #256 + AUTH_CHAIN_ID + U256_W0]
    /* addr[0]=0xde, addr[19]=0xad */
    mov     w0, #0xde
    strb    w0, [sp, #256 + AUTH_ADDR + 0]
    mov     w0, #0xad
    strb    w0, [sp, #256 + AUTH_ADDR + 19]
    /* nonce = 7, y_parity = 1, r = 0x1234, s = 0x5678 */
    mov     x0, #7
    str     x0, [sp, #256 + AUTH_NONCE]
    mov     x0, #1
    str     x0, [sp, #256 + AUTH_Y_PARITY]
    mov     x0, #0x1234
    str     x0, [sp, #256 + AUTH_SIG_R + U256_W0]
    mov     x0, #0x5678
    str     x0, [sp, #256 + AUTH_SIG_S + U256_W0]

    mov     x0, sp
    mov     x1, #256
    add     x2, sp, #256
    bl      SYM(mako_auth_tuple_encode)
    cmp     x0, #0
    b.le    .Lfail_al
    mov     x19, x0                     /* encoded_len */

    /* Decode back into auth2 at sp+400 via Slice at sp+544. */
    mov     x0, sp
    str     x0, [sp, #544]
    str     x19, [sp, #552]
    add     x0, sp, #400
    add     x1, sp, #544
    bl      SYM(mako_auth_tuple_decode)
    cbnz    x0, .Lfail_al
    ldr     x0, [sp, #552]
    cbnz    x0, .Lfail_al               /* exact consumption */

    /* Verify decoded fields match auth1. */
    ldr     x0, [sp, #400 + AUTH_CHAIN_ID + U256_W0]
    mov     x1, #8453
    cmp     x0, x1
    b.ne    .Lfail_al
    ldrb    w0, [sp, #400 + AUTH_ADDR + 0]
    cmp     w0, #0xde
    b.ne    .Lfail_al
    ldrb    w0, [sp, #400 + AUTH_ADDR + 19]
    cmp     w0, #0xad
    b.ne    .Lfail_al
    ldr     x0, [sp, #400 + AUTH_NONCE]
    cmp     x0, #7
    b.ne    .Lfail_al
    ldr     x0, [sp, #400 + AUTH_Y_PARITY]
    cmp     x0, #1
    b.ne    .Lfail_al
    ldr     x0, [sp, #400 + AUTH_SIG_R + U256_W0]
    mov     x1, #0x1234
    cmp     x0, x1
    b.ne    .Lfail_al
    ldr     x0, [sp, #400 + AUTH_SIG_S + U256_W0]
    mov     x1, #0x5678
    cmp     x0, x1
    b.ne    .Lfail_al

    /* Validate auth_list containing 1 tuple -> count=1, gas=25000. */
    mov     x0, sp
    mov     x1, x19
    add     x2, sp, #608
    bl      SYM(mako_auth_list_validate_and_gas)
    mov     x1, #25000
    cmp     x0, x1
    b.ne    .Lfail_al
    ldr     x0, [sp, #608]
    cmp     x0, #1
    b.ne    .Lfail_al

    /* Reject y_parity = 2 on encode! */
    mov     x0, #2
    str     x0, [sp, #256 + AUTH_Y_PARITY]
    mov     x0, sp
    mov     x1, #256
    add     x2, sp, #256
    bl      SYM(mako_auth_tuple_encode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_al

    mov     x0, #0
    add     sp, sp, #640
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

.Lfail_al:
    mov     x0, #1
    add     sp, sp, #640
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_access_blob_auth_codecs
