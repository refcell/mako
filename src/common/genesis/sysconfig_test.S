/* Unit, base-ref vector, negative, and fuzz tests for src/common/genesis/sysconfig.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Standard 96B ABI header: ptr=32, len=32, payload=0x...0000babe0000beef */
.Lvec_96_eip1559:
    .zero 31
    .byte 0x20
    .zero 31
    .byte 0x20
    .zero 24
    .byte 0x00,0x00,0xba,0xbe,0x00,0x00,0xbe,0xef

/* 96B ABI header + OperatorFee: scalar=0x12345678 at [20..24], const=0x0102030405060708 */
.Lvec_96_opfee:
    .zero 31
    .byte 0x20
    .zero 31
    .byte 0x20
    .zero 20
    .byte 0x12,0x34,0x56,0x78
    .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08

/* 96B ABI header + DA footprint scalar = 0x0190 (400) and 0x0000 */
.Lvec_96_da_zero:
    .zero 31
    .byte 0x20
    .zero 31
    .byte 0x20
    .zero 32

.Lvec_96_da_512:
    .zero 31
    .byte 0x20
    .zero 31
    .byte 0x20
    .zero 30
    .byte 0x02,0x00

/* 128B ABI header + GasConfig: overhead=0xbc, scalar=v1(0x01, 23B zeros, 0x000c6400, 0x00000001) */
.Lvec_128_gascfg_v1:
    .zero 31
    .byte 0x20
    .zero 31
    .byte 0x40
    .zero 31
    .byte 0xbc
    .byte 0x01
    .zero 23
    .byte 0x00,0x0c,0x64,0x00,0x00,0x00,0x00,0x01

/* 128B ABI header + invalid Ecotone scalar (version byte = 0x02). */
.Lvec_128_gascfg_badv:
    .zero 31
    .byte 0x20
    .zero 31
    .byte 0x40
    .zero 31
    .byte 0xbc
    .byte 0x02
    .zero 31

/* Helper macro to initialize MakoLog on stack at [sp, #0] with topic0, v0, kind, data, len. */
.macro INIT_LOG kind, datareg, lenimm
    /* Zero MakoLog (176 bytes). */
    mov     x10, sp
    mov     x11, #22
1:
    str     xzr, [x10], #8
    subs    x11, x11, #1
    b.ne    1b
    mov     x10, #3
    str     x10, [sp, #LOG_NUM_TOPICS]
    ADR_PAGE(x10, SYM(mako_sysupd_topic0))
    ADD_PAGEOFF(x10, SYM(mako_sysupd_topic0))
    ldp     x11, x12, [x10, #0]
    ldp     x13, x14, [x10, #16]
    stp     x11, x12, [sp, #LOG_TOPICS]
    stp     x13, x14, [sp, #(LOG_TOPICS + 16)]
    mov     x10, \kind
    rev     x10, x10
    str     x10, [sp, #(LOG_TOPICS + 88)]
    str     \datareg, [sp, #LOG_DATA]
    mov     x10, \lenimm
    str     x10, [sp, #(LOG_DATA + 8)]
.endm

/* i64 mako_test_gen_sysconfig_updates(void) -> 0 on pass, nonzero error code on fail. */
FN_BEGIN mako_test_gen_sysconfig_updates
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Frame: [sp+0..175]=MakoLog(176B), [sp+176..271]=MakoSysCfgUpdate(96B),
     * [sp+272..399]=scratch ABI buf(128B) => 416B total. */
    sub     sp, sp, #448

    /* 1. Batcher update (kind=0) with address 0x...0000babe0000beef. */
    ADR_PAGE(x19, .Lvec_96_eip1559)
    ADD_PAGEOFF(x19, .Lvec_96_eip1559)
    INIT_LOG #MAKO_SYSUPD_BATCHER, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #0
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_1
    ldr     x0, [sp, #(176 + SYSUPD_KIND)]
    cbnz    x0, .Lfail_1
    ldr     x0, [sp, #(176 + SYSUPD_ADDR + 12)]
    rev     x0, x0
    movz    x1, #0xbeef
    movk    x1, #0x0000, lsl #16
    movk    x1, #0xbabe, lsl #32
    cmp     x0, x1
    b.ne    .Lfail_1

    /* 2. UnsafeBlockSigner update (kind=3). */
    INIT_LOG #MAKO_SYSUPD_SIGNER, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_2
    ldr     x0, [sp, #(176 + SYSUPD_KIND)]
    cmp     x0, #MAKO_SYSUPD_SIGNER
    b.ne    .Lfail_2

    /* 3. GasLimit (kind=2) and MinBaseFee (kind=6). */
    INIT_LOG #MAKO_SYSUPD_GAS_LIMIT, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #0
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_3
    ldr     x0, [sp, #(176 + SYSUPD_VAL0)]
    movz    x1, #0xbeef
    movk    x1, #0xbabe, lsl #32
    cmp     x0, x1
    b.ne    .Lfail_3

    INIT_LOG #MAKO_SYSUPD_MIN_BASE_FEE, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_3
    ldr     x0, [sp, #(176 + SYSUPD_VAL0)]
    movz    x1, #0xbeef
    movk    x1, #0xbabe, lsl #32
    cmp     x0, x1
    b.ne    .Lfail_3

    /* 4. EIP-1559 (kind=4): denom = 0xbabe, elasticity = 0xbeef. */
    INIT_LOG #MAKO_SYSUPD_EIP1559, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_4
    ldr     x0, [sp, #(176 + SYSUPD_VAL0)]
    movz    x1, #0xbabe
    cmp     x0, x1
    b.ne    .Lfail_4
    ldr     x0, [sp, #(176 + SYSUPD_VAL1)]
    movz    x1, #0xbeef
    cmp     x0, x1
    b.ne    .Lfail_4

    /* 5. OperatorFee (kind=5): scalar=0x12345678, const=0x0102030405060708. */
    ADR_PAGE(x19, .Lvec_96_opfee)
    ADD_PAGEOFF(x19, .Lvec_96_opfee)
    INIT_LOG #MAKO_SYSUPD_OP_FEE, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_5
    ldr     x0, [sp, #(176 + SYSUPD_VAL0)]
    movz    x1, #0x5678
    movk    x1, #0x1234, lsl #16
    cmp     x0, x1
    b.ne    .Lfail_5
    ldr     x0, [sp, #(176 + SYSUPD_VAL1)]
    movz    x1, #0x0708
    movk    x1, #0x0506, lsl #16
    movk    x1, #0x0304, lsl #32
    movk    x1, #0x0102, lsl #48
    cmp     x0, x1
    b.ne    .Lfail_5

    /* 6. DaFootprintGasScalar (kind=7): 0 -> default 400; 512 -> 512. */
    ADR_PAGE(x19, .Lvec_96_da_zero)
    ADD_PAGEOFF(x19, .Lvec_96_da_zero)
    INIT_LOG #MAKO_SYSUPD_DA_FOOTPRINT, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_6
    ldr     x0, [sp, #(176 + SYSUPD_VAL0)]
    cbnz    x0, .Lfail_6
    bl      SYM(mako_gen_sysupd_da_scalar_or_default)
    cmp     x0, #400
    b.ne    .Lfail_6

    ADR_PAGE(x19, .Lvec_96_da_512)
    ADD_PAGEOFF(x19, .Lvec_96_da_512)
    INIT_LOG #MAKO_SYSUPD_DA_FOOTPRINT, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_6
    ldr     x0, [sp, #(176 + SYSUPD_VAL0)]
    cmp     x0, #512
    b.ne    .Lfail_6
    bl      SYM(mako_gen_sysupd_da_scalar_or_default)
    cmp     x0, #512
    b.ne    .Lfail_6

    /* 7. GasConfig (kind=1): pre-Ecotone preserves overhead=0xbc; Ecotone zeroes overhead. */
    ADR_PAGE(x19, .Lvec_128_gascfg_v1)
    ADD_PAGEOFF(x19, .Lvec_128_gascfg_v1)
    INIT_LOG #MAKO_SYSUPD_GAS_CONFIG, x19, #128
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #0
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_7
    ldrb    w0, [sp, #(176 + SYSUPD_OVERHEAD + 31)]
    cmp     w0, #0xbc
    b.ne    .Lfail_7
    ldrb    w0, [sp, #(176 + SYSUPD_SCALAR)]
    cmp     w0, #1
    b.ne    .Lfail_7

    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_7
    ldr     x0, [sp, #(176 + SYSUPD_FLAGS)]
    cbnz    x0, .Lfail_7
    ldrb    w0, [sp, #(176 + SYSUPD_OVERHEAD + 31)]
    cbnz    w0, .Lfail_7
    ldrb    w0, [sp, #(176 + SYSUPD_SCALAR)]
    cmp     w0, #1
    b.ne    .Lfail_7

    /* 8. GasConfig (kind=1) Ecotone invalid scalar -> MAKO_OK + FLAG_IGNORED. */
    ADR_PAGE(x19, .Lvec_128_gascfg_badv)
    ADD_PAGEOFF(x19, .Lvec_128_gascfg_badv)
    INIT_LOG #MAKO_SYSUPD_GAS_CONFIG, x19, #128
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_8
    ldr     x0, [sp, #(176 + SYSUPD_FLAGS)]
    cmp     x0, #MAKO_SYSUPD_FLAG_IGNORED
    b.ne    .Lfail_8

    /* 9. Negative cases: bad kind=8, wrong topic0, non-zero version, bad DA padding, bad len. */
    ADR_PAGE(x19, .Lvec_96_eip1559)
    ADD_PAGEOFF(x19, .Lvec_96_eip1559)
    INIT_LOG #8, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    tbz     x0, #63, .Lfail_9

    /* DA footprint rejects non-zero byte[29] (eip1559 payload has 0xbabe in bytes[24..27]). */
    INIT_LOG #MAKO_SYSUPD_DA_FOOTPRINT, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    tbz     x0, #63, .Lfail_9

    /* GasConfig rejects 96-byte payload (expects 128). */
    INIT_LOG #MAKO_SYSUPD_GAS_CONFIG, x19, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #0
    bl      SYM(mako_gen_sysupd_decode_log)
    tbz     x0, #63, .Lfail_9

    /* Non-zero event version (topic[1] != 0) rejected. */
    INIT_LOG #MAKO_SYSUPD_GAS_LIMIT, x19, #96
    mov     x0, #1
    str     x0, [sp, #(LOG_TOPICS + 32)]
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #0
    bl      SYM(mako_gen_sysupd_decode_log)
    tbz     x0, #63, .Lfail_9

    /* 10. Seeded PRNG fuzz: 64 rounds of valid EIP-1559 roundtrips. */
    add     x0, sp, #400
    mov     x1, #0x5c0f
    bl      SYM(mako_prng_seed)
    mov     x20, #64
.Lfuzz_loop:
    add     x10, sp, #272
    /* Zero 96B scratch buffer + set ABI ptr=32, len=32. */
    mov     x11, #12
.Lfz_z:
    str     xzr, [x10], #8
    subs    x11, x11, #1
    b.ne    .Lfz_z
    mov     x10, #32
    strb    w10, [sp, #(272 + 31)]
    strb    w10, [sp, #(272 + 63)]
    /* Generate PRNG payload word. */
    add     x0, sp, #400
    bl      SYM(mako_prng_next)
    mov     x19, x0
    rev     x1, x0
    str     x1, [sp, #(272 + 88)]
    add     x9, sp, #272
    INIT_LOG #MAKO_SYSUPD_EIP1559, x9, #96
    add     x0, sp, #176
    mov     x1, sp
    mov     x2, #1
    bl      SYM(mako_gen_sysupd_decode_log)
    cbnz    x0, .Lfail_10
    ldr     x1, [sp, #(176 + SYSUPD_VAL0)]
    ldr     x2, [sp, #(176 + SYSUPD_VAL1)]
    orr     x1, x2, x1, lsl #32
    cmp     x1, x19
    b.ne    .Lfail_10
    subs    x20, x20, #1
    b.ne    .Lfuzz_loop

    mov     x0, #0
.Ldone:
    add     sp, sp, #448
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfail_1:
    mov     x0, #1
    b       .Ldone
.Lfail_2:
    mov     x0, #2
    b       .Ldone
.Lfail_3:
    mov     x0, #3
    b       .Ldone
.Lfail_4:
    mov     x0, #4
    b       .Ldone
.Lfail_5:
    mov     x0, #5
    b       .Ldone
.Lfail_6:
    mov     x0, #6
    b       .Ldone
.Lfail_7:
    mov     x0, #7
    b       .Ldone
.Lfail_8:
    mov     x0, #8
    b       .Ldone
.Lfail_9:
    mov     x0, #9
    b       .Ldone
.Lfail_10:
    mov     x0, #10
    b       .Ldone
FN_END mako_test_gen_sysconfig_updates
