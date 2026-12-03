/* Native AArch64 tests for Ethereum & OP Stack Block Header and Holocene/Jovian ExtraData. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* base/base holocene.rs & jovian.rs reference vectors:
 * Holocene(denom=80, elast=60) = [0, 0, 0, 0, 80, 0, 0, 0, 60]
 * Jovian(denom=8, elast=8, min_bf=257) = [1, 0,0,0,8, 0,0,0,8, 0,0,0,0,0,0,1,1] */
L_exp_holo: .byte 0, 0, 0, 0, 80, 0, 0, 0, 60
L_exp_jovi: .byte 1, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 1, 1

/* Test 1: Holocene & Jovian EIP-1559 ExtraData reference vectors + Block Header round-trip. */
FN_BEGIN mako_test_header_roundtrip_and_extra
    sub     sp, sp, #3072
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* h1[720]=[sp,#32], h2[720]=[sp,#752], enc1[768]=[sp,#1472], scr[768]=[sp,#2240],
     * extra[32]=[sp,#3008], out_d/e/m=[sp,#3040..#3063] */

    /* 1. Holocene extraData encode -> compare exact bytes -> decode */
    add     x0, sp, #3008
    mov     x1, #80
    mov     x2, #60
    bl      SYM(mako_header_encode_holocene_extra)
    cmp     x0, #9
    b.ne    .Lht_fail
    add     x0, sp, #3008
    ADR_PAGE(x1, L_exp_holo)
    ADD_PAGEOFF(x1, L_exp_holo)
    mov     x2, #9
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lht_fail

    add     x0, sp, #3040
    add     x1, sp, #3044
    add     x2, sp, #3008
    mov     x3, #9
    bl      SYM(mako_header_decode_holocene_extra)
    cbnz    x0, .Lht_fail
    ldr     w2, [sp, #3040]
    cmp     w2, #80
    b.ne    .Lht_fail
    ldr     w2, [sp, #3044]
    cmp     w2, #60
    b.ne    .Lht_fail

    /* 2. Jovian extraData encode -> compare exact bytes -> decode */
    add     x0, sp, #3008
    mov     x1, #8
    mov     x2, #8
    mov     x3, #257
    bl      SYM(mako_header_encode_jovian_extra)
    cmp     x0, #17
    b.ne    .Lht_fail
    add     x0, sp, #3008
    ADR_PAGE(x1, L_exp_jovi)
    ADD_PAGEOFF(x1, L_exp_jovi)
    mov     x2, #17
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lht_fail

    add     x0, sp, #3040
    add     x1, sp, #3044
    add     x2, sp, #3048
    add     x3, sp, #3008
    mov     x4, #17
    bl      SYM(mako_header_decode_jovian_extra)
    cbnz    x0, .Lht_fail
    ldr     w2, [sp, #3040]
    cmp     w2, #8
    b.ne    .Lht_fail
    ldr     x2, [sp, #3048]
    cmp     x2, #257
    b.ne    .Lht_fail

    /* Holocene decoder must reject Jovian 17-byte extraData */
    add     x0, sp, #3040
    add     x1, sp, #3044
    add     x2, sp, #3008
    mov     x3, #17
    bl      SYM(mako_header_decode_holocene_extra)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lht_fail

    /* 3. Full 21-field Jovian/Isthmus/Prague Block Header encode -> decode -> hash check */
    add     x0, sp, #32
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)

    add     x19, sp, #32
    mov     x2, #0x3f               /* all 6 optional fields present */
    str     x2, [x19, #HDR_FLAGS]
    mov     x2, #12345
    str     x2, [x19, #HDR_NUMBER]
    movz    x2, #0x9380
    movk    x2, #0x01c9, lsl #16    /* 30,000,000 gas limit */
    str     x2, [x19, #HDR_GAS_LIMIT]
    mov     x2, #21000
    str     x2, [x19, #HDR_GAS_USED]
    movz    x2, #0x5000
    movk    x2, #0x6700, lsl #16
    str     x2, [x19, #HDR_TIMESTAMP]
    mov     x2, #1000
    str     x2, [x19, #HDR_BASE_FEE]
    mov     x2, #512
    str     x2, [x19, #HDR_BLOB_GAS_USED]
    mov     x2, #0
    str     x2, [x19, #HDR_EXCESS_BLOB_GAS]
    mov     w2, #0x11
    strb    w2, [x19, #HDR_PARENT_HASH]
    mov     w2, #0x22
    strb    w2, [x19, #HDR_BENEFICIARY]
    mov     w2, #0x33
    strb    w2, [x19, #HDR_STATE_ROOT]
    mov     w2, #0x44
    strb    w2, [x19, #HDR_WITHDRAWALS_ROOT]
    mov     w2, #0x55
    strb    w2, [x19, #HDR_BEACON_ROOT]
    mov     w2, #0x66
    strb    w2, [x19, #HDR_REQUESTS_HASH]
    add     x2, sp, #3008           /* Jovian 17B extraData */
    mov     x3, #17
    stp     x2, x3, [x19, #HDR_EXTRA_DATA]

    add     x0, sp, #1472
    mov     x1, #768
    mov     x2, x19
    add     x3, sp, #2240
    mov     x4, #768
    bl      SYM(mako_header_encode)
    tbnz    x0, #63, .Lht_fail
    mov     x20, x0                 /* enc_len */

    /* Decode into h2 [sp,#752] */
    add     x0, sp, #752
    add     x1, sp, #1472
    mov     x2, x20
    bl      SYM(mako_header_decode)
    cbnz    x0, .Lht_fail

    /* Verify decoded fields and HDR_FLAGS == 0x3f and HDR_HASH == keccak256(enc1) */
    add     x19, sp, #752
    ldr     x2, [x19, #HDR_FLAGS]
    cmp     x2, #0x3f
    b.ne    .Lht_fail
    ldr     x2, [x19, #HDR_NUMBER]
    mov     x3, #12345
    cmp     x2, x3
    b.ne    .Lht_fail
    ldr     x2, [x19, #HDR_BLOB_GAS_USED]
    cmp     x2, #512
    b.ne    .Lht_fail
    ldrb    w2, [x19, #HDR_REQUESTS_HASH]
    cmp     w2, #0x66
    b.ne    .Lht_fail

    add     x0, sp, #2240
    add     x1, sp, #1472
    mov     x2, x20
    bl      SYM(mako_keccak256)
    add     x0, x19, #HDR_HASH
    add     x1, sp, #2240
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lht_fail

    /* Re-encode h2 into [sp,#2240] (using [sp,#32] as scratch) and check byte equality! */
    add     x0, sp, #2240
    mov     x1, #768
    mov     x2, x19
    add     x3, sp, #32
    mov     x4, #720
    bl      SYM(mako_header_encode)
    cmp     x0, x20
    b.ne    .Lht_fail
    add     x0, sp, #1472
    add     x1, sp, #2240
    mov     x2, x20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lht_fail

    mov     x0, #0
    b       .Lht_done
.Lht_fail:
    mov     x0, #1
.Lht_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #3072
    ret
FN_END mako_test_header_roundtrip_and_extra
