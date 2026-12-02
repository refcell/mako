/* Native AArch64 unit, spec-vector, and seeded fuzz tests for JUMPDEST analysis. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Vector 1: PUSH0 (0x5F), JUMPDEST (0x5B), PUSH1 (0x60), 0x5B, JUMPDEST (0x5B),
 * PUSH2 (0x61), 0x5B, 0x5B, JUMPDEST (0x5B), PUSH1 (0x60) [truncated].
 * Valid JUMPDEST PCs: 1, 4, 8. */
L_jd_vec1:
    .byte 0x5F, 0x5B, 0x60, 0x5B, 0x5B, 0x61, 0x5B, 0x5B, 0x5B, 0x60

/* Vector 2: PUSH32 (0x7F) + 32 bytes of 0x5B + real JUMPDEST (0x5B) at pc=33. */
L_jd_vec2:
    .byte 0x7F
    .fill 32, 1, 0x5B
    .byte 0x5B

/* Vector 3: Truncated PUSH32 near end: PUSH32 + 5 bytes of 0x5B (no valid jumpdest). */
L_jd_vec3:
    .byte 0x7F, 0x5B, 0x5B, 0x5B, 0x5B, 0x5B

SECTION_BSS
.p2align 4
L_jd_code_buf:
    .space 256
.p2align 4
L_jd_bmp_buf:
    .space 64

/* Test 1: PUSH0/PUSH1/PUSH2/PUSH32 skips, truncated PUSH, dirty bitmap, bounds checks. */
FN_BEGIN mako_test_evm_jumpdest_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_jd_bmp_buf)
    ADD_PAGEOFF(x19, L_jd_bmp_buf)

    /* Empty code succeeds with 0-byte bitmap. */
    ADR_PAGE(x0, L_jd_vec1)
    ADD_PAGEOFF(x0, L_jd_vec1)
    mov     x1, #0
    mov     x2, x19
    mov     x3, #0
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Ljdv_fail

    /* Too-small bitmap cap (1 byte for 10-byte code, needs 2) -> MAKO_ERR_BOUNDS. */
    ADR_PAGE(x0, L_jd_vec1)
    ADD_PAGEOFF(x0, L_jd_vec1)
    mov     x1, #10
    mov     x2, x19
    mov     x3, #1
    bl      SYM(mako_evm_analyze_jumpdests)
    mov     x4, #MAKO_ERR_BOUNDS
    cmp     x0, x4
    b.ne    .Ljdv_fail

    /* Dirty bitmap with 0xFF before analyzing vec1 (10 bytes). */
    mov     w4, #0xFF
    strb    w4, [x19, #0]
    strb    w4, [x19, #1]

    ADR_PAGE(x0, L_jd_vec1)
    ADD_PAGEOFF(x0, L_jd_vec1)
    mov     x1, #10
    mov     x2, x19
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Ljdv_fail

    /* Expected valid mask for vec1: bits 1, 4, 8 -> byte0 = 0x12, byte1 = 0x01. */
    ldrb    w4, [x19, #0]
    cmp     w4, #0x12
    b.ne    .Ljdv_fail
    ldrb    w4, [x19, #1]
    cmp     w4, #0x01
    b.ne    .Ljdv_fail

    /* Query helper checks: pc=1 -> 1, pc=3 -> 0, pc=8 -> 1, pc=10 (OOB) -> 0. */
    mov     x0, x19
    mov     x1, #10
    mov     x2, #1
    bl      SYM(mako_evm_is_valid_jumpdest)
    cmp     x0, #1
    b.ne    .Ljdv_fail

    mov     x0, x19
    mov     x1, #10
    mov     x2, #3
    bl      SYM(mako_evm_is_valid_jumpdest)
    cbnz    x0, .Ljdv_fail

    mov     x0, x19
    mov     x1, #10
    mov     x2, #8
    bl      SYM(mako_evm_is_valid_jumpdest)
    cmp     x0, #1
    b.ne    .Ljdv_fail

    mov     x0, x19
    mov     x1, #10
    mov     x2, #10
    bl      SYM(mako_evm_is_valid_jumpdest)
    cbnz    x0, .Ljdv_fail

    /* Vector 2: PUSH32 + 32x 0x5B + real JUMPDEST at pc=33 (total 34 bytes). */
    ADR_PAGE(x0, L_jd_vec2)
    ADD_PAGEOFF(x0, L_jd_vec2)
    mov     x1, #34
    mov     x2, x19
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Ljdv_fail

    mov     x20, #0
.Ljdv_chk2:
    mov     x0, x19
    mov     x1, #34
    mov     x2, x20
    bl      SYM(mako_evm_is_valid_jumpdest)
    cmp     x20, #33
    cset    x4, eq
    cmp     x0, x4
    b.ne    .Ljdv_fail
    add     x20, x20, #1
    cmp     x20, #34
    b.lo    .Ljdv_chk2

    /* Vector 3: Truncated PUSH32 (6 bytes) -> zero valid jumpdests. */
    ADR_PAGE(x0, L_jd_vec3)
    ADD_PAGEOFF(x0, L_jd_vec3)
    mov     x1, #6
    mov     x2, x19
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Ljdv_fail
    ldrb    w4, [x19, #0]
    cbnz    w4, .Ljdv_fail

    mov     x0, #0
    b       .Ljdv_done
.Ljdv_fail:
    mov     x0, #1
.Ljdv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_jumpdest_vectors

/* Test 2: seeded fuzz over 256 random bytecodes verifying every set bit == 0x5B
 * and exact parity with an independent byte-by-byte skip counter. */
FN_BEGIN mako_test_evm_jumpdest_fuzz
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    ADR_PAGE(x19, L_jd_code_buf)
    ADD_PAGEOFF(x19, L_jd_code_buf)
    ADR_PAGE(x20, L_jd_bmp_buf)
    ADD_PAGEOFF(x20, L_jd_bmp_buf)

    /* PRNG state at [sp, #64..95] */
    add     x0, sp, #64
    movz    x1, #0x5B60
    bl      SYM(mako_prng_seed)

    mov     x21, #256
.Ljdf_iter:
    cbz     x21, .Ljdf_ok
    sub     x21, x21, #1

    /* Pick random code_len in 1..256. */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x22, x0, #0xFF
    add     x22, x22, #1

    /* Fill code_buf with biased mix of 0x5B, 0x5F..0x7F, and random opcodes. */
    mov     x23, #0
.Ljdf_fill:
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x2, x0, #3
    cmp     x2, #0
    b.eq    .Ljdf_mk5b
    cmp     x2, #1
    b.eq    .Ljdf_mkpush
    lsr     x3, x0, #8
    and     x3, x3, #0xFF
    b       .Ljdf_put
.Ljdf_mk5b:
    mov     x3, #0x5B
    b       .Ljdf_put
.Ljdf_mkpush:
    lsr     x3, x0, #8
    and     x3, x3, #0x1F
    add     x3, x3, #0x60
.Ljdf_put:
    strb    w3, [x19, x23]
    add     x23, x23, #1
    cmp     x23, x22
    b.lo    .Ljdf_fill

    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Ljdf_fail

    /* Independent oracle using remaining-immediate-bytes countdown (x24). */
    mov     x23, #0
    mov     x24, #0
.Ljdf_chk:
    ldrb    w5, [x19, x23]
    cbnz    x24, .Ljdf_in_imm
    cmp     w5, #0x5B
    cset    x6, eq                           // expected validity
    cmp     w5, #0x60
    b.lo    .Ljdf_cmp_bit
    cmp     w5, #0x7F
    b.hi    .Ljdf_cmp_bit
    sub     x24, x5, #0x5F                   // next (op - 0x5F) bytes are immediate data
    b       .Ljdf_cmp_bit
.Ljdf_in_imm:
    sub     x24, x24, #1
    mov     x6, #0
.Ljdf_cmp_bit:
    stp     x6, xzr, [sp, #96]
    mov     x0, x20
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_evm_is_valid_jumpdest)
    ldp     x6, xzr, [sp, #96]
    cmp     x0, x6
    b.ne    .Ljdf_fail
    add     x23, x23, #1
    cmp     x23, x22
    b.lo    .Ljdf_chk

    b       .Ljdf_iter
.Ljdf_ok:
    mov     x0, #0
    b       .Ljdf_done
.Ljdf_fail:
    mov     x0, #1
.Ljdf_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_jumpdest_fuzz
