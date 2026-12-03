/* Native AArch64 tests for exact OP Stack Fjord FastLZ estimator and L1/operator fees. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_facade:     .byte 0xFA, 0xCA, 0xDE
L_fa00:       .byte 0xFA, 0x00, 0xCA, 0x00, 0xDE
L_dep_tx:     .byte 0x7E, 0xC0
/* Official base/base flz.rs sample_contract_call vector (expected flz_compress_len == 202). */
L_flz_sample:
    .byte 0x02,0xf9,0x01,0x55,0x0a,0x75,0x83,0x02,0xdf,0x14,0x83,0xbe,0x21,0xb8,0x83,0x04
    .byte 0x74,0x3f,0x94,0xf8,0x0e,0x51,0xaf,0xb6,0x13,0xd7,0x64,0xfa,0x61,0x75,0x1a,0xff
    .byte 0xd3,0x31,0x3c,0x19,0x0a,0x86,0xbb,0x87,0x01,0x51,0xbd,0x62,0xfd,0x12,0xad,0xb8
    .byte 0xe4,0x1e,0xf2,0x4f,0x3f,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x6e,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0xaf,0x88,0xd0,0x65,0xe7,0x7c,0x8c,0xc2,0x23,0x93,0x27,0xc5,0xed,0xb3,0xa4
    .byte 0x32,0x26,0x8e,0x58,0x31,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x03,0xc1,0xe5,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0xa0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x14,0x8c,0x89,0xed,0x21,0x9d,0x02,0xf1,0xa5,0xbe,0x01,0x2c
    .byte 0x68,0x9b,0x4f,0x5b,0x73,0x18,0x27,0xbe,0xbe,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0xc0,0x01,0xa0,0x33,0xfd,0x89,0xcb,0x37,0xc3,0x1b,0x2c
    .byte 0xba,0x46,0xb6,0x46,0x6e,0x04,0x0c,0x61,0xfc,0x9b,0x2a,0x36,0x75,0xa7,0xf5,0xf4
    .byte 0x93,0xeb,0xd5,0xad,0x77,0xc4,0x97,0xf8,0xa0,0x7c,0xdf,0x65,0x68,0x0e,0x23,0x83
    .byte 0x92,0x69,0x30,0x19,0xb4,0x09,0x2f,0x61,0x02,0x22,0xe7,0x1b,0x7c,0xec,0x06,0x44
    .byte 0x9c,0xb9,0x22,0xb9,0x3b,0x6a,0x12,0x74,0x4e
L_flz_sample_end:

/* Test 1: Exact base/base flz.rs & l1-fees params.rs reference test vectors. */
FN_BEGIN mako_test_flz_and_l1_fee_vectors
    /* Allocate 32768B htab + 1280B scratch/bufs = 34048B (multiple of 16) */
    movz    x9, #34048
    sub     sp, sp, x9
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* params[80]=[sp,#32], buf[1024]=[sp,#128], htab[32768]=[sp,#1152] */
    add     x19, sp, #1152          /* htab */

    /* 1. flz_compress_len(&[]) == 0 */
    add     x0, sp, #128
    mov     x1, #0
    mov     x2, x19
    bl      SYM(mako_flz_compress_len)
    cbnz    x0, .Lflzt_fail

    /* 2. flz_compress_len(0xFACADE) == 4 */
    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    mov     x2, x19
    bl      SYM(mako_flz_compress_len)
    cmp     x0, #4
    b.ne    .Lflzt_fail

    /* 3. flz_compress_len(&[0; 1000]) == 21 */
    add     x0, sp, #128
    mov     x1, #1000
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #128
    mov     x1, #1000
    mov     x2, x19
    bl      SYM(mako_flz_compress_len)
    cmp     x0, #21
    b.ne    .Lflzt_fail

    /* 4. flz_compress_len(&[42; 1000]) == 21 */
    add     x0, sp, #128
    mov     x1, #0
    mov     w2, #42
.Lflzt_fill42:
    strb    w2, [x0, x1]
    add     x1, x1, #1
    cmp     x1, #1000
    b.lo    .Lflzt_fill42
    add     x0, sp, #128
    mov     x1, #1000
    mov     x2, x19
    bl      SYM(mako_flz_compress_len)
    cmp     x0, #21
    b.ne    .Lflzt_fail

    /* 5. Official sample_contract_call vector -> MUST EQUAL 202! */
    ADR_PAGE(x0, L_flz_sample)
    ADD_PAGEOFF(x0, L_flz_sample)
    mov     x1, #(L_flz_sample_end - L_flz_sample)
    mov     x2, x19
    bl      SYM(mako_flz_compress_len)
    cmp     x0, #202
    b.ne    .Lflzt_fail

    /* 6. Strict monotonicity on non-repeating 0..255 bytes (flz.rs test) */
    add     x0, sp, #128
    mov     x1, #0
.Lflzt_seq:
    strb    w1, [x0, x1]
    add     x1, x1, #1
    cmp     x1, #64
    b.lo    .Lflzt_seq
    mov     x20, #0                 /* prev len */
    mov     x9, #1
.Lflzt_mono:
    cmp     x9, #65
    b.hs    .Lflzt_fees
    str     x9, [sp, #112]
    add     x0, sp, #128
    mov     x1, x9
    mov     x2, x19
    bl      SYM(mako_flz_compress_len)
    ldr     x9, [sp, #112]
    cmp     x0, x20
    b.ls    .Lflzt_fail
    mov     x20, x0
    add     x9, x9, #1
    b       .Lflzt_mono

.Lflzt_fees:
    /* 7. data_gas(0xFACADE): Bedrock=1136, Regolith=48, Fjord=1600; FA00CA00DE Bedrock=1144 */
    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    mov     x2, #MAKO_UPG_BEDROCK
    mov     x3, x19
    bl      SYM(mako_l1_fee_data_gas)
    cmp     x0, #1136
    b.ne    .Lflzt_fail

    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    mov     x2, #MAKO_UPG_REGOLITH
    mov     x3, x19
    bl      SYM(mako_l1_fee_data_gas)
    cmp     x0, #48
    b.ne    .Lflzt_fail

    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    mov     x2, #MAKO_UPG_FJORD
    mov     x3, x19
    bl      SYM(mako_l1_fee_data_gas)
    cmp     x0, #1600
    b.ne    .Lflzt_fail

    ADR_PAGE(x0, L_fa00)
    ADD_PAGEOFF(x0, L_fa00)
    mov     x1, #5
    mov     x2, #MAKO_UPG_BEDROCK
    mov     x3, x19
    bl      SYM(mako_l1_fee_data_gas)
    cmp     x0, #1144
    b.ne    .Lflzt_fail

    /* 8. Full L1 fee: Bedrock, Ecotone, Fjord, Deposit exemption, Isthmus/Jovian operator fee */
    add     x0, sp, #32
    mov     x1, #L1FEE_SIZE
    bl      SYM(mako_bytes_zero)
    add     x20, sp, #32
    movz    x2, #0x4240
    movk    x2, #0x000f, lsl #16    /* 1_000_000 */
    str     x2, [x20, #L1FEE_L1_BASE_FEE]
    str     x2, [x20, #L1FEE_OVERHEAD]
    str     x2, [x20, #L1FEE_BASE_SCALAR]
    mov     x2, #500
    str     x2, [x20, #L1FEE_OP_SCALAR]
    mov     x2, #100
    str     x2, [x20, #L1FEE_OP_CONSTANT]

    /* Deposit tx (0x7e) is ALWAYS exempt (fee == 0) */
    ADR_PAGE(x0, L_dep_tx)
    ADD_PAGEOFF(x0, L_dep_tx)
    mov     x1, #2
    mov     x2, x20
    mov     x3, #MAKO_UPG_FJORD
    mov     x4, x19
    bl      SYM(mako_l1_fee_calculate)
    cbnz    x0, .Lflzt_fail

    /* Bedrock: (1136 + 1_000_000) * 1_000_000 * 1_000_000 / 1_000_000 == 1_001_136_000_000 */
    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    mov     x2, x20
    mov     x3, #MAKO_UPG_BEDROCK
    mov     x4, x19
    bl      SYM(mako_l1_fee_calculate)
    movz    x2, #0x0c00
    movk    x2, #0x185b, lsl #16
    movk    x2, #0x00e9, lsl #32    /* 1_001_136_000_000 = 0xe9185b0c00 */
    cmp     x0, x2
    b.ne    .Lflzt_fail

    /* Fjord with sample_contract_call (flz=202): est_size = 202*836500 - 42585600 = 126387400
     * scaled = 1_000_000 * 16 * 1_000_000 = 16e12 -> fee = 126387400 * 16 = 2_022_198_400 */
    ADR_PAGE(x0, L_flz_sample)
    ADD_PAGEOFF(x0, L_flz_sample)
    mov     x1, #(L_flz_sample_end - L_flz_sample)
    mov     x2, x20
    mov     x3, #MAKO_UPG_FJORD
    mov     x4, x19
    bl      SYM(mako_l1_fee_calculate)
    movz    x2, #0x4c80
    movk    x2, #0x7888, lsl #16    /* 2_022_198_400 = 0x78884c80 */
    cmp     x0, x2
    b.ne    .Lflzt_fail

    /* Operator fee: Isthmus(gas=2_000_000, scalar=500, const=100) = 1000 + 100 = 1100 */
    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    movz    x2, #0x8480
    movk    x2, #0x001e, lsl #16    /* 2_000_000 */
    mov     x3, x20
    mov     x4, #MAKO_UPG_ISTHMUS
    bl      SYM(mako_l1_fee_operator)
    cmp     x0, #1100
    b.ne    .Lflzt_fail

    /* Operator fee: Jovian(gas=2_000, scalar=500, const=100) = 2000*500*100 + 100 = 100_000_100 */
    ADR_PAGE(x0, L_facade)
    ADD_PAGEOFF(x0, L_facade)
    mov     x1, #3
    mov     x2, #2000
    mov     x3, x20
    mov     x4, #MAKO_UPG_JOVIAN
    bl      SYM(mako_l1_fee_operator)
    movz    x2, #0xe164
    movk    x2, #0x05f5, lsl #16    /* 100_000_100 = 0x05f5e164 */
    cmp     x0, x2
    b.ne    .Lflzt_fail

    mov     x0, #0
    b       .Lflzt_done
.Lflzt_fail:
    mov     x0, #1
.Lflzt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    movz    x9, #34048
    add     sp, sp, x9
    ret
FN_END mako_test_flz_and_l1_fee_vectors
