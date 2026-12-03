/* Native AArch64 unit + official EIP-55 vectors + seeded fuzz for B256/Address/Bytes. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* Official EIP-55 test vectors (https://eips.ethereum.org/EIPS/eip-55). */
L_eip55_v1: .ascii "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
L_eip55_v2: .ascii "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"
L_eip55_v3: .ascii "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"
L_eip55_v4: .ascii "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"
L_eip55_bad: .ascii "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"

/* Test 1: Official EIP-55 checksum encode & verify across all 4 EIP-55 reference addresses. */
FN_BEGIN mako_test_addr_eip55_vectors
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* raw[20]=[sp,#16], out[42]=[sp,#48] */

    /* Vector 1 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_eip55_v1)
    ADD_PAGEOFF(x1, L_eip55_v1)
    mov     x2, #42
    bl      SYM(mako_addr_from_hex)
    cbnz    x0, .Le55_fail

    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_addr_to_eip55)
    cmp     x0, #42
    b.ne    .Le55_fail

    add     x0, sp, #48
    ADR_PAGE(x1, L_eip55_v1)
    ADD_PAGEOFF(x1, L_eip55_v1)
    mov     x2, #42
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Le55_fail

    /* verify_eip55 accepts all 4 official vectors */
    ADR_PAGE(x0, L_eip55_v1)
    ADD_PAGEOFF(x0, L_eip55_v1)
    bl      SYM(mako_addr_verify_eip55)
    cmp     x0, #1
    b.ne    .Le55_fail

    ADR_PAGE(x0, L_eip55_v2)
    ADD_PAGEOFF(x0, L_eip55_v2)
    bl      SYM(mako_addr_verify_eip55)
    cmp     x0, #1
    b.ne    .Le55_fail

    ADR_PAGE(x0, L_eip55_v3)
    ADD_PAGEOFF(x0, L_eip55_v3)
    bl      SYM(mako_addr_verify_eip55)
    cmp     x0, #1
    b.ne    .Le55_fail

    ADR_PAGE(x0, L_eip55_v4)
    ADD_PAGEOFF(x0, L_eip55_v4)
    bl      SYM(mako_addr_verify_eip55)
    cmp     x0, #1
    b.ne    .Le55_fail

    /* verify_eip55 rejects all-lowercase version of v1 */
    ADR_PAGE(x0, L_eip55_bad)
    ADD_PAGEOFF(x0, L_eip55_bad)
    bl      SYM(mako_addr_verify_eip55)
    cbnz    x0, .Le55_fail

    /* addr_to_b256 -> addr_from_b256 round-trip & 12-byte zero prefix */
    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_addr_to_b256)
    add     x0, sp, #48
    mov     x1, #12
    bl      SYM(mako_bytes_is_zero)
    cmp     x0, #1
    b.ne    .Le55_fail

    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_addr_from_b256)
    add     x0, sp, #80
    add     x1, sp, #16
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Le55_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Le55_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_addr_eip55_vectors

/* Test 2: seeded fuzz over 512 random B256/Address/Bytes values for hex round-trip, cmp, EIP-55. */
FN_BEGIN mako_test_bytes_fuzz
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], a=[sp,#64], b=[sp,#96], hex66=[sp,#128..#195], dec=[sp,#208..#239],
     * eip55=[sp,#240..#281] */
    add     x0, sp, #32
    movz    x1, #0xE155
    movk    x1, #0xB256, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #512
.Lbyf_loop:
    cbz     x19, .Lbyf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #8
.Lbyf_fill:
    stp     x9, xzr, [sp, #304]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #304]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lbyf_fill

    /* B256 hex encode -> decode round-trip */
    add     x0, sp, #128
    add     x1, sp, #64
    bl      SYM(mako_b256_to_hex)
    cmp     x0, #66
    b.ne    .Lbyf_fail

    add     x0, sp, #208
    add     x1, sp, #128
    mov     x2, #66
    bl      SYM(mako_b256_from_hex)
    cbnz    x0, .Lbyf_fail

    add     x0, sp, #208
    add     x1, sp, #64
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lbyf_fail

    /* B256 cmp agrees with bytes_cmp(32) and is antisymmetric */
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_b256_cmp)
    mov     x20, x0
    add     x0, sp, #64
    mov     x1, #32
    add     x2, sp, #96
    mov     x3, #32
    bl      SYM(mako_bytes_cmp)
    cmp     x0, x20
    b.ne    .Lbyf_fail
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_b256_cmp)
    adds    x0, x0, x20
    b.ne    .Lbyf_fail

    /* Address cmp agrees with bytes_cmp(20) */
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_addr_cmp)
    mov     x20, x0
    add     x0, sp, #64
    mov     x1, #20
    add     x2, sp, #96
    mov     x3, #20
    bl      SYM(mako_bytes_cmp)
    cmp     x0, x20
    b.ne    .Lbyf_fail

    /* Address EIP-55 encode -> verify == 1 -> decode round-trip */
    add     x0, sp, #240
    add     x1, sp, #64
    bl      SYM(mako_addr_to_eip55)
    cmp     x0, #42
    b.ne    .Lbyf_fail

    add     x0, sp, #240
    bl      SYM(mako_addr_verify_eip55)
    cmp     x0, #1
    b.ne    .Lbyf_fail

    add     x0, sp, #208
    add     x1, sp, #240
    mov     x2, #42
    bl      SYM(mako_addr_from_hex)
    cbnz    x0, .Lbyf_fail

    add     x0, sp, #208
    add     x1, sp, #64
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lbyf_fail

    /* bytes_copy + bytes_zero check */
    add     x0, sp, #208
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #208
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbyf_fail

    add     x0, sp, #208
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #208
    bl      SYM(mako_b256_is_zero)
    cmp     x0, #1
    b.ne    .Lbyf_fail

    b       .Lbyf_loop

.Lbyf_ok:
    mov     x0, #0
    b       .Lbyf_done
.Lbyf_fail:
    mov     x0, #1
.Lbyf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_bytes_fuzz
