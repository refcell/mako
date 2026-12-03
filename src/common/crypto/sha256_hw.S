/* Pure AArch64 ARMv8 Crypto (SHA256H/SHA256H2/SHA256SU0/SHA256SU1) SHA-256.
 *
 * Register ABI (AAPCS64):
 *   void mako_sha256_rounds4_hw(u32 state[8], const u32 k[4], const u32 w[4])
 *   void mako_sha256_sched4_hw(u32 w0[4], const u32 w1[4], const u32 w2[4], const u32 w3[4])
 *   void mako_sha256_compress_hw(u32 state[8], const u8 block[64])
 *
 * Uses only caller-saved SIMD registers v0..v7 and v16..v21 (zero-byte stack
 * frame, zero callee-saved spills, zero state memory traffic inside 64 rounds).
 */
#include "mako/abi.inc"

.arch_extension sha2

/* 4 SHA-256 rounds using q0=(A..D), q1=(E..H), w=W[4i..4i+3], rk=K[4i..4i+3]. */
.macro SHA256_HW_4R w, rk
    add     v20.4s, \w\().4s, \rk\().4s
    mov     v21.16b, v0.16b
    sha256h q0, q1, v20.4s
    sha256h2 q1, v21, v20.4s
.endm

/* 4 SHA-256 rounds + advance circular schedule window w0 = W[t..t+3]. */
.macro SHA256_HW_4R_SCHED w0, w1, w2, w3, rk
    SHA256_HW_4R \w0, \rk
    sha256su0 \w0\().4s, \w1\().4s
    sha256su1 \w0\().4s, \w2\().4s, \w3\().4s
.endm

.text

/* void mako_sha256_rounds4_hw(u32 state[8], const u32 k[4], const u32 w[4]).
 * 4 hardware SHA-256 rounds; formally proved bit-exact vs FIPS 180-4. */
FN_BEGIN mako_sha256_rounds4_hw
    ldp     q0, q1, [x0]
    ldr     q2, [x1]
    ldr     q3, [x2]
    SHA256_HW_4R v3, v2
    stp     q0, q1, [x0]
    ret
FN_END mako_sha256_rounds4_hw

/* void mako_sha256_sched4_hw(u32 w0[4], const u32 w1[4], const u32 w2[4], const u32 w3[4]).
 * 4-word hardware SHA-256 message schedule update; proved bit-exact vs FIPS 180-4. */
FN_BEGIN mako_sha256_sched4_hw
    ldr     q0, [x0]
    ldr     q1, [x1]
    ldr     q2, [x2]
    ldr     q3, [x3]
    sha256su0 v0.4s, v1.4s
    sha256su1 v0.4s, v2.4s, v3.4s
    str     q0, [x0]
    ret
FN_END mako_sha256_sched4_hw

/* void mako_sha256_compress_hw(u32 state[8], const u8 block[64]).
 * Full 64-round in-register ARMv8 SHA-256 block compression (0-byte stack frame). */
FN_BEGIN mako_sha256_compress_hw
    ldp     q0, q1, [x0]
    mov     v6.16b, v0.16b
    mov     v7.16b, v1.16b

    ldp     q2, q3, [x1, #0]
    ldp     q4, q5, [x1, #32]
    rev32   v2.16b, v2.16b
    rev32   v3.16b, v3.16b
    rev32   v4.16b, v4.16b
    rev32   v5.16b, v5.16b

    ADR_PAGE(x2, SYM(mako_sha256_k))
    ADD_PAGEOFF(x2, SYM(mako_sha256_k))
    mov     x3, #3

.Lsha256_hw_loop:
    ldp     q16, q17, [x2], #32
    ldp     q18, q19, [x2], #32
    SHA256_HW_4R_SCHED v2, v3, v4, v5, v16
    SHA256_HW_4R_SCHED v3, v4, v5, v2, v17
    SHA256_HW_4R_SCHED v4, v5, v2, v3, v18
    SHA256_HW_4R_SCHED v5, v2, v3, v4, v19
    subs    x3, x3, #1
    b.ne    .Lsha256_hw_loop

    ldp     q16, q17, [x2, #0]
    ldp     q18, q19, [x2, #32]
    SHA256_HW_4R v2, v16
    SHA256_HW_4R v3, v17
    SHA256_HW_4R v4, v18
    SHA256_HW_4R v5, v19

    add     v0.4s, v0.4s, v6.4s
    add     v1.4s, v1.4s, v7.4s
    stp     q0, q1, [x0]
    ret
FN_END mako_sha256_compress_hw
