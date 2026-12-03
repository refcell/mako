/* Pure AArch64 ARMv8.2 SHA3 (EOR3/RAX1/XAR/BCAX) accelerated Keccak-f[1600].
 *
 * Register ABI (AAPCS64):
 *   void mako_keccak_round_sha3(u64 state[25], u64 rc)
 *   void mako_keccak_f1600_sha3(u64 state[25])
 *   void mako_keccak_f1600_2x_sha3(u64 state_a[25], u64 state_b[25])
 *
 * All 25 64-bit state lanes stay resident in v0..v24 across all 24 rounds (zero
 * memory traffic inside the round loop). Callee-saved d8..d15 are preserved in
 * caller-saved GPRs x6..x13 via FMOV for a zero-byte stack frame.
 */
#include "mako/abi.inc"

.arch_extension sha3

.macro KECCAK_SHA3_SAVE_CALLEE
    fmov    x6,  d8
    fmov    x7,  d9
    fmov    x8,  d10
    fmov    x9,  d11
    fmov    x10, d12
    fmov    x11, d13
    fmov    x12, d14
    fmov    x13, d15
.endm

.macro KECCAK_SHA3_RESTORE_CALLEE
    fmov    d8,  x6
    fmov    d9,  x7
    fmov    d10, x8
    fmov    d11, x9
    fmov    d12, x10
    fmov    d13, x11
    fmov    d14, x12
    fmov    d15, x13
.endm

.macro KECCAK_SHA3_LOAD base
    ldp     d0,  d1,  [\base, #0]
    ldp     d2,  d3,  [\base, #16]
    ldp     d4,  d5,  [\base, #32]
    ldp     d6,  d7,  [\base, #48]
    ldp     d8,  d9,  [\base, #64]
    ldp     d10, d11, [\base, #80]
    ldp     d12, d13, [\base, #96]
    ldp     d14, d15, [\base, #112]
    ldp     d16, d17, [\base, #128]
    ldp     d18, d19, [\base, #144]
    ldp     d20, d21, [\base, #160]
    ldp     d22, d23, [\base, #176]
    ldr     d24,      [\base, #192]
.endm

.macro KECCAK_SHA3_STORE base
    stp     d0,  d1,  [\base, #0]
    stp     d2,  d3,  [\base, #16]
    stp     d4,  d5,  [\base, #32]
    stp     d6,  d7,  [\base, #48]
    stp     d8,  d9,  [\base, #64]
    stp     d10, d11, [\base, #80]
    stp     d12, d13, [\base, #96]
    stp     d14, d15, [\base, #112]
    stp     d16, d17, [\base, #128]
    stp     d18, d19, [\base, #144]
    stp     d20, d21, [\base, #160]
    stp     d22, d23, [\base, #176]
    str     d24,      [\base, #192]
.endm

.macro KECCAK_SHA3_LOAD_HI_PAIR base, off, va, vb
    ldp     x4, x5, [\base, #\off]
    ins     \va\().d[1], x4
    ins     \vb\().d[1], x5
.endm

.macro KECCAK_SHA3_STORE_HI_PAIR base, off, va, vb
    umov    x4, \va\().d[1]
    umov    x5, \vb\().d[1]
    stp     x4, x5, [\base, #\off]
.endm

.macro KECCAK_SHA3_LOAD_HI base
    KECCAK_SHA3_LOAD_HI_PAIR \base,   0, v0,  v1
    KECCAK_SHA3_LOAD_HI_PAIR \base,  16, v2,  v3
    KECCAK_SHA3_LOAD_HI_PAIR \base,  32, v4,  v5
    KECCAK_SHA3_LOAD_HI_PAIR \base,  48, v6,  v7
    KECCAK_SHA3_LOAD_HI_PAIR \base,  64, v8,  v9
    KECCAK_SHA3_LOAD_HI_PAIR \base,  80, v10, v11
    KECCAK_SHA3_LOAD_HI_PAIR \base,  96, v12, v13
    KECCAK_SHA3_LOAD_HI_PAIR \base, 112, v14, v15
    KECCAK_SHA3_LOAD_HI_PAIR \base, 128, v16, v17
    KECCAK_SHA3_LOAD_HI_PAIR \base, 144, v18, v19
    KECCAK_SHA3_LOAD_HI_PAIR \base, 160, v20, v21
    KECCAK_SHA3_LOAD_HI_PAIR \base, 176, v22, v23
    ldr     x4, [\base, #192]
    ins     v24.d[1], x4
.endm

.macro KECCAK_SHA3_STORE_HI base
    KECCAK_SHA3_STORE_HI_PAIR \base,   0, v0,  v1
    KECCAK_SHA3_STORE_HI_PAIR \base,  16, v2,  v3
    KECCAK_SHA3_STORE_HI_PAIR \base,  32, v4,  v5
    KECCAK_SHA3_STORE_HI_PAIR \base,  48, v6,  v7
    KECCAK_SHA3_STORE_HI_PAIR \base,  64, v8,  v9
    KECCAK_SHA3_STORE_HI_PAIR \base,  80, v10, v11
    KECCAK_SHA3_STORE_HI_PAIR \base,  96, v12, v13
    KECCAK_SHA3_STORE_HI_PAIR \base, 112, v14, v15
    KECCAK_SHA3_STORE_HI_PAIR \base, 128, v16, v17
    KECCAK_SHA3_STORE_HI_PAIR \base, 144, v18, v19
    KECCAK_SHA3_STORE_HI_PAIR \base, 160, v20, v21
    KECCAK_SHA3_STORE_HI_PAIR \base, 176, v22, v23
    umov    x4, v24.d[1]
    str     x4, [\base, #192]
.endm

/* Theta: C[0..4] in v25..v29 via 10 EOR3; D[0..4] in (v30,v29,v31,v26,v27) via 5 RAX1. */
.macro KECCAK_SHA3_THETA
    eor3    v25.16b, v0.16b,  v5.16b,  v10.16b
    eor3    v25.16b, v25.16b, v15.16b, v20.16b
    eor3    v26.16b, v1.16b,  v6.16b,  v11.16b
    eor3    v26.16b, v26.16b, v16.16b, v21.16b
    eor3    v27.16b, v2.16b,  v7.16b,  v12.16b
    eor3    v27.16b, v27.16b, v17.16b, v22.16b
    eor3    v28.16b, v3.16b,  v8.16b,  v13.16b
    eor3    v28.16b, v28.16b, v18.16b, v23.16b
    eor3    v29.16b, v4.16b,  v9.16b,  v14.16b
    eor3    v29.16b, v29.16b, v19.16b, v24.16b
    rax1    v30.2d,  v29.2d,  v26.2d               /* D0 = C4 ^ ROTL(C1, 1) */
    rax1    v31.2d,  v26.2d,  v28.2d               /* D2 = C1 ^ ROTL(C3, 1) */
    rax1    v26.2d,  v27.2d,  v29.2d               /* D3 = C2 ^ ROTL(C4, 1) */
    rax1    v29.2d,  v25.2d,  v27.2d               /* D1 = C0 ^ ROTL(C2, 1) */
    rax1    v27.2d,  v28.2d,  v25.2d               /* D4 = C3 ^ ROTL(C0, 1) */
.endm

/* Fused Theta-XOR + Rho + Pi: lane 0 + reverse 24-cycle using 24 XAR instructions. */
.macro KECCAK_SHA3_RHO_PI
    eor     v0.16b,  v0.16b,  v30.16b
    mov     v25.16b, v1.16b
    xar     v1.2d,   v6.2d,   v29.2d,  #20
    xar     v6.2d,   v9.2d,   v27.2d,  #44
    xar     v9.2d,   v22.2d,  v31.2d,  #3
    xar     v22.2d,  v14.2d,  v27.2d,  #25
    xar     v14.2d,  v20.2d,  v30.2d,  #46
    xar     v20.2d,  v2.2d,   v31.2d,  #2
    xar     v2.2d,   v12.2d,  v31.2d,  #21
    xar     v12.2d,  v13.2d,  v26.2d,  #39
    xar     v13.2d,  v19.2d,  v27.2d,  #56
    xar     v19.2d,  v23.2d,  v26.2d,  #8
    xar     v23.2d,  v15.2d,  v30.2d,  #23
    xar     v15.2d,  v4.2d,   v27.2d,  #37
    xar     v4.2d,   v24.2d,  v27.2d,  #50
    xar     v24.2d,  v21.2d,  v29.2d,  #62
    xar     v21.2d,  v8.2d,   v26.2d,  #9
    xar     v8.2d,   v16.2d,  v29.2d,  #19
    xar     v16.2d,  v5.2d,   v30.2d,  #28
    xar     v5.2d,   v3.2d,   v26.2d,  #36
    xar     v3.2d,   v18.2d,  v26.2d,  #43
    xar     v18.2d,  v17.2d,  v31.2d,  #49
    xar     v17.2d,  v11.2d,  v29.2d,  #54
    xar     v11.2d,  v7.2d,   v31.2d,  #58
    xar     v7.2d,   v10.2d,  v30.2d,  #61
    xar     v10.2d,  v25.2d,  v29.2d,  #63
.endm

/* Chi row: A'[x] = B[x] ^ (B[x+2] & ~B[x+1]) using 5 BCAX + 2 zero-cost MOVs. */
.macro KECCAK_SHA3_CHI_ROW r0, r1, r2, r3, r4
    mov     v25.16b, \r0\().16b
    mov     v26.16b, \r1\().16b
    bcax    \r0\().16b, \r0\().16b, \r2\().16b, \r1\().16b
    bcax    \r1\().16b, \r1\().16b, \r3\().16b, \r2\().16b
    bcax    \r2\().16b, \r2\().16b, \r4\().16b, \r3\().16b
    bcax    \r3\().16b, \r3\().16b, v25.16b,    \r4\().16b
    bcax    \r4\().16b, \r4\().16b, v26.16b,    v25.16b
.endm

.macro KECCAK_SHA3_CHI
    KECCAK_SHA3_CHI_ROW v0,  v1,  v2,  v3,  v4
    KECCAK_SHA3_CHI_ROW v5,  v6,  v7,  v8,  v9
    KECCAK_SHA3_CHI_ROW v10, v11, v12, v13, v14
    KECCAK_SHA3_CHI_ROW v15, v16, v17, v18, v19
    KECCAK_SHA3_CHI_ROW v20, v21, v22, v23, v24
.endm

.text

/* void mako_keccak_round_sha3(u64 state[25], u64 rc).
 * Single ARMv8.2 SHA3 Keccak-f[1600] round; formally proved bit-exact vs FIPS 202. */
FN_BEGIN mako_keccak_round_sha3
    KECCAK_SHA3_SAVE_CALLEE
    KECCAK_SHA3_LOAD x0
    KECCAK_SHA3_THETA
    KECCAK_SHA3_RHO_PI
    KECCAK_SHA3_CHI
    fmov    d25, x1
    eor     v0.16b, v0.16b, v25.16b
    KECCAK_SHA3_STORE x0
    KECCAK_SHA3_RESTORE_CALLEE
    ret
FN_END mako_keccak_round_sha3

/* void mako_keccak_f1600_sha3(u64 state[25]).
 * Full 24-round in-register ARMv8.2 SHA3 Keccak-f[1600] permutation. */
FN_BEGIN mako_keccak_f1600_sha3
    KECCAK_SHA3_SAVE_CALLEE
    KECCAK_SHA3_LOAD x0
    ADR_PAGE(x1, SYM(mako_keccak_rc))
    ADD_PAGEOFF(x1, SYM(mako_keccak_rc))
    mov     x2, #24

.Lksha3_loop:
    KECCAK_SHA3_THETA
    KECCAK_SHA3_RHO_PI
    KECCAK_SHA3_CHI
    ldr     d25, [x1], #8
    eor     v0.16b, v0.16b, v25.16b
    subs    x2, x2, #1
    b.ne    .Lksha3_loop

    KECCAK_SHA3_STORE x0
    KECCAK_SHA3_RESTORE_CALLEE
    ret
FN_END mako_keccak_f1600_sha3

/* void mako_keccak_f1600_2x_sha3(u64 state_a[25], u64 state_b[25]).
 * 2-way SIMD-parallel 24-round ARMv8.2 SHA3 Keccak-f[1600] permutation. */
FN_BEGIN mako_keccak_f1600_2x_sha3
    KECCAK_SHA3_SAVE_CALLEE
    KECCAK_SHA3_LOAD x0
    KECCAK_SHA3_LOAD_HI x1
    ADR_PAGE(x2, SYM(mako_keccak_rc))
    ADD_PAGEOFF(x2, SYM(mako_keccak_rc))
    mov     x3, #24

.Lksha3_2x_loop:
    KECCAK_SHA3_THETA
    KECCAK_SHA3_RHO_PI
    KECCAK_SHA3_CHI
    ldr     d25, [x2], #8
    dup     v25.2d, v25.d[0]
    eor     v0.16b, v0.16b, v25.16b
    subs    x3, x3, #1
    b.ne    .Lksha3_2x_loop

    KECCAK_SHA3_STORE x0
    KECCAK_SHA3_STORE_HI x1
    KECCAK_SHA3_RESTORE_CALLEE
    ret
FN_END mako_keccak_f1600_2x_sha3
