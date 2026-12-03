/* Native AArch64 unit, Ethereum Yellow Paper vector, and seeded fuzz tests for math256. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* Test 1: CLZ (EIP-7939), BYTE, SIGNEXTEND, NEG, and EXP spec vectors. */
FN_BEGIN mako_test_evm_math256_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* a=[sp,#16], b=[sp,#48], out=[sp,#80], tmp=[sp,#112] */

    /* CLZ(0) == 256 */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #16
    bl      SYM(mako_evm_u256_clz)
    cmp     x0, #256
    b.ne    .Lm2v_fail

    /* CLZ(1) == 255 */
    mov     x2, #1
    str     x2, [sp, #16]
    add     x0, sp, #16
    bl      SYM(mako_evm_u256_clz)
    cmp     x0, #255
    b.ne    .Lm2v_fail

    /* CLZ(1 << 255) == 0 */
    stp     xzr, xzr, [sp, #16]
    mov     x2, #1
    lsl     x2, x2, #63
    stp     xzr, x2, [sp, #32]
    add     x0, sp, #16
    bl      SYM(mako_evm_u256_clz)
    cbnz    x0, .Lm2v_fail

    /* BYTE(0, 1 << 255) == 0x80; BYTE(31, 1 << 255) == 0; BYTE(32, ...) == 0 */
    add     x0, sp, #16
    mov     x1, #0
    bl      SYM(mako_evm_u256_byte)
    cmp     x0, #0x80
    b.ne    .Lm2v_fail
    add     x0, sp, #16
    mov     x1, #31
    bl      SYM(mako_evm_u256_byte)
    cbnz    x0, .Lm2v_fail
    add     x0, sp, #16
    mov     x1, #32
    bl      SYM(mako_evm_u256_byte)
    cbnz    x0, .Lm2v_fail

    /* SIGNEXTEND(0, 0xFF) == MAX_U256 (-1); SIGNEXTEND(0, 0x7F) == 0x7F. */
    mov     x2, #0xFF
    stp     x2, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #80
    add     x1, sp, #16
    mov     x2, #0
    bl      SYM(mako_evm_u256_signextend)
    ldr     x2, [sp, #80]
    cmn     x2, #1
    b.ne    .Lm2v_fail
    ldr     x2, [sp, #104]
    cmn     x2, #1
    b.ne    .Lm2v_fail

    mov     x2, #0x7F
    str     x2, [sp, #16]
    add     x0, sp, #80
    add     x1, sp, #16
    mov     x2, #0
    bl      SYM(mako_evm_u256_signextend)
    ldr     x2, [sp, #80]
    cmp     x2, #0x7F
    b.ne    .Lm2v_fail
    ldr     x2, [sp, #104]
    cbnz    x2, .Lm2v_fail

    /* EXP(0, 0) == 1 (Yellow Paper). */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_evm_u256_exp)
    ldr     x2, [sp, #80]
    cmp     x2, #1
    b.ne    .Lm2v_fail
    ldr     x2, [sp, #88]
    cbnz    x2, .Lm2v_fail

    /* EXP(2, 255) == 1 << 255; EXP(2, 256) == 0 (mod 2^256). */
    mov     x2, #2
    str     x2, [sp, #16]
    mov     x2, #255
    str     x2, [sp, #48]
    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_evm_u256_exp)
    ldr     x2, [sp, #104]
    mov     x3, #1
    lsl     x3, x3, #63
    cmp     x2, x3
    b.ne    .Lm2v_fail

    mov     x2, #256
    str     x2, [sp, #48]
    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_evm_u256_exp)
    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lm2v_fail

    /* EXP(3, 13) == 1594323 == 0x1853D3. */
    mov     x2, #3
    str     x2, [sp, #16]
    mov     x2, #13
    str     x2, [sp, #48]
    add     x0, sp, #80
    add     x1, sp, #16
    add     x2, sp, #48
    bl      SYM(mako_evm_u256_exp)
    ldr     x2, [sp, #80]
    movz    x3, #0x53D3
    movk    x3, #0x0018, lsl #16
    cmp     x2, x3
    b.ne    .Lm2v_fail

    mov     x0, #0
    b       .Lm2v_done
.Lm2v_fail:
    mov     x0, #1
.Lm2v_done:
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_evm_math256_vectors

/* Test 2: SDIV/SMOD edge cases (MIN_INT256 / -1, div-by-0, signs) & ADDMOD/MULMOD overflow. */
FN_BEGIN mako_test_evm_div_mod_vectors
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    /* a=[sp,#16], b=[sp,#48], m=[sp,#80], q=[sp,#112], r=[sp,#144] */

    /* MIN_INT256 / -1 == MIN_INT256, MIN_INT256 % -1 == 0. */
    stp     xzr, xzr, [sp, #16]
    mov     x2, #1
    lsl     x2, x2, #63
    stp     xzr, x2, [sp, #32]
    mov     x3, #-1
    stp     x3, x3, [sp, #48]
    stp     x3, x3, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_evm_u256_sdivmod)
    add     x0, sp, #112
    add     x1, sp, #16
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ldmv_fail
    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ldmv_fail

    /* SDIV(-7, 3) == -2, SMOD(-7, 3) == -1. */
    mov     x2, #-7
    mov     x3, #-1
    stp     x2, x3, [sp, #16]
    stp     x3, x3, [sp, #32]
    mov     x2, #3
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_evm_u256_sdivmod)
    ldr     x2, [sp, #112]
    cmn     x2, #2
    b.ne    .Ldmv_fail
    ldr     x2, [sp, #136]
    cmn     x2, #1
    b.ne    .Ldmv_fail
    ldr     x2, [sp, #144]
    cmn     x2, #1
    b.ne    .Ldmv_fail

    /* DIV by 0 -> q == 0, r == 0. */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_evm_u256_divmod)
    add     x0, sp, #112
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ldmv_fail
    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Ldmv_fail

    /* ADDMOD(MAX_U256, MAX_U256, 10) == (2^257 - 2) % 10 == (2 - 2) % 10?
     * Check: 2^256 mod 10 = 6 (since 2^4 = 16 = 6 mod 10, 256 % 4 == 0).
     * So MAX_U256 = 2^256 - 1 == 5 mod 10; (5 + 5) mod 10 == 0!
     * And ADDMOD(MAX_U256, MAX_U256, 7): 2^256 = (2^3)^85 * 2 == 2 mod 7,
     * so MAX_U256 == 1 mod 7 -> (1 + 1) mod 7 == 2! */
    mov     x3, #-1
    stp     x3, x3, [sp, #16]
    stp     x3, x3, [sp, #32]
    stp     x3, x3, [sp, #48]
    stp     x3, x3, [sp, #64]
    mov     x2, #7
    stp     x2, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_u256_addmod)
    ldr     x2, [sp, #112]
    cmp     x2, #2
    b.ne    .Ldmv_fail
    ldr     x2, [sp, #120]
    cbnz    x2, .Ldmv_fail

    /* MULMOD(MAX_U256, MAX_U256, 10): 5 * 5 = 25 == 5 mod 10! */
    mov     x2, #10
    str     x2, [sp, #80]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_u256_mulmod)
    ldr     x2, [sp, #112]
    cmp     x2, #5
    b.ne    .Ldmv_fail

    /* MULMOD(MAX_U256, MAX_U256, MAX_U256 - 1): (-1 mod m) -> 1 * 1 == 1! */
    mov     x3, #-1
    mov     x4, #-2
    stp     x4, x3, [sp, #80]
    stp     x3, x3, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_u256_mulmod)
    ldr     x2, [sp, #112]
    cmp     x2, #1
    b.ne    .Ldmv_fail
    ldr     x2, [sp, #120]
    cbnz    x2, .Ldmv_fail

    mov     x0, #0
    b       .Ldmv_done
.Ldmv_fail:
    mov     x0, #1
.Ldmv_done:
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_test_evm_div_mod_vectors

/* Test 3: seeded fuzz of Euclidean identity q * b + r == a and r < b over 128 U256 pairs. */
FN_BEGIN mako_test_evm_divmod_fuzz
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], a=[sp,#64], b=[sp,#96], q=[sp,#128], r=[sp,#160],
     * prod=[sp,#192], recon=[sp,#224] */

    add     x0, sp, #32
    movz    x1, #0xD1F0
    bl      SYM(mako_prng_seed)

    mov     x19, #128
.Ldmf_loop:
    cbz     x19, .Ldmf_ok
    sub     x19, x19, #1

    /* Generate random 256-bit a and nonzero 128-bit or 256-bit b. */
    add     x20, sp, #64
    mov     x9, #8
.Ldmf_gen:
    stp     x9, xzr, [sp, #256]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #256]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Ldmf_gen

    /* Half the time clear upper limbs of b so quotients are large! */
    tbz     x19, #0, .Ldmf_full_b
    stp     xzr, xzr, [sp, #112]
.Ldmf_full_b:
    ldr     x2, [sp, #96]
    orr     x2, x2, #1                       // ensure b != 0
    str     x2, [sp, #96]

    add     x0, sp, #128
    add     x1, sp, #160
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_evm_u256_divmod)

    /* Verify r < b (mako_u256_cmp(r, b) == -1). */
    add     x0, sp, #160
    add     x1, sp, #96
    bl      SYM(mako_u256_cmp)
    cmn     x0, #1
    b.ne    .Ldmf_fail

    /* Verify q * b + r == a (with zero carry). */
    add     x0, sp, #192
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_u256_mul)
    add     x0, sp, #224
    add     x1, sp, #192
    add     x2, sp, #160
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ldmf_fail
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Ldmf_fail

    b       .Ldmf_loop
.Ldmf_ok:
    mov     x0, #0
    b       .Ldmf_done
.Ldmf_fail:
    mov     x0, #1
.Ldmf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_evm_divmod_fuzz
