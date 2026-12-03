/* ARMv8.2 SHA-512 hardware-accelerated compression (SHA512H/SHA512H2/SHA512SU0/SHA512SU1).
 * 0-byte stack frame, zero callee-saved spills (uses only caller-saved v0..v7, v16..v29). */
#include "mako/abi.inc"

.arch_extension sha3
.text

/* Two FIPS 180-4 SHA-512 rounds using ARMv8.2 SHA512H / SHA512H2.
 * Input state:  (a,b)=s0, (c,d)=s1, (e,f)=s2, (g,h)=s3 (each 2 x u64: lo=even, hi=odd).
 * Output state: (a'',b'')=s1, (c'',d'')=s0, (e'',f'')=s3, (g'',h'')=s2 (involution).
 * Clobbers v25..v27; preserves w0, k0. */
.macro SHA512_HW_2R s0, s1, s2, s3, s1q, w0, k0
    add     v25.2d, \w0\().2d, \k0\().2d
    ext     v25.16b, v25.16b, v25.16b, #8
    add     v25.2d, \s3\().2d, v25.2d
    ext     v26.16b, \s1\().16b, \s2\().16b, #8
    ext     v27.16b, \s2\().16b, \s3\().16b, #8
    sha512h q25, q27, v26.2d
    add     \s3\().2d, \s1\().2d, v25.2d
    sha512h2 q25, \s1q, \s0\().2d
    mov     \s1\().16b, v25.16b
.endm

/* Two SHA-512 rounds + 2-word message schedule advance w0 <- W[t..t+1]. */
.macro SHA512_HW_2R_SCHED s0, s1, s2, s3, s1q, w0, w1, w4, w5, w7, k0
    SHA512_HW_2R \s0, \s1, \s2, \s3, \s1q, \w0, \k0
    sha512su0 \w0\().2d, \w1\().2d
    ext     v25.16b, \w4\().16b, \w5\().16b, #8
    sha512su1 \w0\().2d, \w7\().2d, v25.2d
.endm

/* void mako_sha512_rounds2_hw(u64 state[8], const u64 k2[2], const u64 w2[2]).
 * Executes 2 FIPS 180-4 SHA-512 rounds in-place using ARMv8.2 SHA512H/SHA512H2. */
FN_BEGIN mako_sha512_rounds2_hw
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldr     q17, [x1]
    ldr     q16, [x2]
    SHA512_HW_2R v0, v1, v2, v3, q1, v16, v17
    stp     q1, q0, [x0, #0]
    stp     q3, q2, [x0, #32]
    ret
FN_END mako_sha512_rounds2_hw

/* void mako_sha512_sched2_hw(u64 w0[2], const u64 w1[2], const u64 w4[2],
 *                            const u64 w5[2], const u64 w7[2]).
 * Advances w0 = (W[t-16], W[t-15]) to (W[t], W[t+1]) using SHA512SU0/SHA512SU1. */
FN_BEGIN mako_sha512_sched2_hw
    ldr     q0, [x0]
    ldr     q1, [x1]
    ldr     q2, [x2]
    ldr     q3, [x3]
    ldr     q4, [x4]
    sha512su0 v0.2d, v1.2d
    ext     v5.16b, v2.16b, v3.16b, #8
    sha512su1 v0.2d, v4.2d, v5.2d
    str     q0, [x0]
    ret
FN_END mako_sha512_sched2_hw

/* void mako_sha512_compress_hw(u64 state[8], const u8 block[128]).
 * Full 80-round register-resident ARMv8.2 SHA-512 compression (0-byte stack frame). */
FN_BEGIN mako_sha512_compress_hw
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    mov     v4.16b, v0.16b
    mov     v5.16b, v1.16b
    mov     v6.16b, v2.16b
    mov     v7.16b, v3.16b

    ldp     q16, q17, [x1, #0]
    ldp     q18, q19, [x1, #32]
    ldp     q20, q21, [x1, #64]
    ldp     q22, q23, [x1, #96]
    rev64   v16.16b, v16.16b
    rev64   v17.16b, v17.16b
    rev64   v18.16b, v18.16b
    rev64   v19.16b, v19.16b
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    rev64   v22.16b, v22.16b
    rev64   v23.16b, v23.16b

    ADR_PAGE(x2, SYM(mako_sha512_k))
    ADD_PAGEOFF(x2, SYM(mako_sha512_k))
    mov     x3, #4

.Lsha512_hw_loop:
    ldp     q24, q28, [x2], #32
    SHA512_HW_2R_SCHED v0, v1, v2, v3, q1, v16, v17, v20, v21, v23, v24
    SHA512_HW_2R_SCHED v1, v0, v3, v2, q0, v17, v18, v21, v22, v16, v28
    ldp     q24, q28, [x2], #32
    SHA512_HW_2R_SCHED v0, v1, v2, v3, q1, v18, v19, v22, v23, v17, v24
    SHA512_HW_2R_SCHED v1, v0, v3, v2, q0, v19, v20, v23, v16, v18, v28
    ldp     q24, q28, [x2], #32
    SHA512_HW_2R_SCHED v0, v1, v2, v3, q1, v20, v21, v16, v17, v19, v24
    SHA512_HW_2R_SCHED v1, v0, v3, v2, q0, v21, v22, v17, v18, v20, v28
    ldp     q24, q28, [x2], #32
    SHA512_HW_2R_SCHED v0, v1, v2, v3, q1, v22, v23, v18, v19, v21, v24
    SHA512_HW_2R_SCHED v1, v0, v3, v2, q0, v23, v16, v19, v20, v22, v28
    subs    x3, x3, #1
    b.ne    .Lsha512_hw_loop

    ldp     q24, q28, [x2, #0]
    SHA512_HW_2R v0, v1, v2, v3, q1, v16, v24
    SHA512_HW_2R v1, v0, v3, v2, q0, v17, v28
    ldp     q24, q28, [x2, #32]
    SHA512_HW_2R v0, v1, v2, v3, q1, v18, v24
    SHA512_HW_2R v1, v0, v3, v2, q0, v19, v28
    ldp     q24, q28, [x2, #64]
    SHA512_HW_2R v0, v1, v2, v3, q1, v20, v24
    SHA512_HW_2R v1, v0, v3, v2, q0, v21, v28
    ldp     q24, q28, [x2, #96]
    SHA512_HW_2R v0, v1, v2, v3, q1, v22, v24
    SHA512_HW_2R v1, v0, v3, v2, q0, v23, v28

    add     v0.2d, v0.2d, v4.2d
    add     v1.2d, v1.2d, v5.2d
    add     v2.2d, v2.2d, v6.2d
    add     v3.2d, v3.2d, v7.2d
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    ret
FN_END mako_sha512_compress_hw
