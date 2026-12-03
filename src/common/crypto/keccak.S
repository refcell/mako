/* Pure AArch64 Keccak-f[1600] permutation, Keccak-256 (Ethereum), and SHA3-256 (FIPS 202).
 *
 * Register ABI (AAPCS64):
 *   void mako_keccak_theta(u64 state[25])
 *   void mako_keccak_rho_pi(u64 state[25])
 *   void mako_keccak_chi_iota(u64 state[25], u64 rc)
 *   void mako_keccak_round(u64 state[25], u64 rc)
 *   void mako_keccak_4rounds(u64 state[25], const u64 rc[4])
 *   void mako_keccak_f1600(u64 state[25])
 *   void mako_keccak_xor_block(u64 state[25], const u8 block[136])
 *   void mako_keccak_xor_bytes(u8 *dst, const u8 *src, u64 len)
 *   void mako_keccak_init(Keccak256Ctx *ctx)
 *   void mako_keccak_update(Keccak256Ctx *ctx, const u8 *data, u64 len)
 *   void mako_keccak_pad(u64 state[25], u64 pos, u64 domain)
 *   void mako_keccak_final_domain(Keccak256Ctx *ctx, u8 out[32], u64 domain)
 *   void mako_keccak_final(Keccak256Ctx *ctx, u8 out[32])
 *   void mako_keccak256(u8 out[32], const u8 *data, u64 len)
 *   void mako_sha3_256(u8 out[32], const u8 *data, u64 len)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_keccak_rc)
SYM(mako_keccak_rc):
    .quad 0x0000000000000001, 0x0000000000008082
    .quad 0x800000000000808a, 0x8000000080008000
    .quad 0x000000000000808b, 0x0000000080000001
    .quad 0x8000000080008081, 0x8000000000008009
    .quad 0x000000000000008a, 0x0000000000000088
    .quad 0x0000000080008009, 0x000000008000000a
    .quad 0x000000008000808b, 0x800000000000008b
    .quad 0x8000000000008089, 0x8000000000008003
    .quad 0x8000000000008002, 0x8000000000000080
    .quad 0x000000000000800a, 0x800000008000000a
    .quad 0x8000000080008081, 0x8000000000008080
    .quad 0x0000000080000001, 0x8000000080008008

/* void mako_keccak_theta(u64 state[25]).
 * Column parities C[0..4], rotated parity D[0..4], XOR into all 25 lanes in-place. */
FN_BEGIN mako_keccak_theta
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ldr     x5, [x0, #32]
    add     x15, x0, #40
    mov     x14, #4
.Lkeccak_theta_c:
    ldp     x6, x7, [x15, #0]
    ldp     x8, x9, [x15, #16]
    ldr     x10, [x15, #32]
    eor     x1, x1, x6
    eor     x2, x2, x7
    eor     x3, x3, x8
    eor     x4, x4, x9
    eor     x5, x5, x10
    add     x15, x15, #40
    subs    x14, x14, #1
    b.ne    .Lkeccak_theta_c

    eor     x6, x5, x2, ror #63
    eor     x7, x1, x3, ror #63
    eor     x8, x2, x4, ror #63
    eor     x9, x3, x5, ror #63
    eor     x10, x4, x1, ror #63

    mov     x15, x0
    mov     x14, #5
.Lkeccak_theta_d:
    ldp     x1, x2, [x15, #0]
    ldp     x3, x4, [x15, #16]
    ldr     x5, [x15, #32]
    eor     x1, x1, x6
    eor     x2, x2, x7
    eor     x3, x3, x8
    eor     x4, x4, x9
    eor     x5, x5, x10
    stp     x1, x2, [x15, #0]
    stp     x3, x4, [x15, #16]
    str     x5, [x15, #32]
    add     x15, x15, #40
    subs    x14, x14, #1
    b.ne    .Lkeccak_theta_d
    ret
FN_END mako_keccak_theta

/* void mako_keccak_rho_pi(u64 state[25]).
 * Unrolled 24-cycle in-place rho rotation + pi permutation; lane 0 is fixed. */
FN_BEGIN mako_keccak_rho_pi
    ldr     x1, [x0, #8]
    ldr     x2, [x0, #80]
    ror     x1, x1, #63
    str     x1, [x0, #80]
    ldr     x1, [x0, #56]
    ror     x2, x2, #61
    str     x2, [x0, #56]
    ldr     x2, [x0, #88]
    ror     x1, x1, #58
    str     x1, [x0, #88]
    ldr     x1, [x0, #136]
    ror     x2, x2, #54
    str     x2, [x0, #136]
    ldr     x2, [x0, #144]
    ror     x1, x1, #49
    str     x1, [x0, #144]
    ldr     x1, [x0, #24]
    ror     x2, x2, #43
    str     x2, [x0, #24]
    ldr     x2, [x0, #40]
    ror     x1, x1, #36
    str     x1, [x0, #40]
    ldr     x1, [x0, #128]
    ror     x2, x2, #28
    str     x2, [x0, #128]
    ldr     x2, [x0, #64]
    ror     x1, x1, #19
    str     x1, [x0, #64]
    ldr     x1, [x0, #168]
    ror     x2, x2, #9
    str     x2, [x0, #168]
    ldr     x2, [x0, #192]
    ror     x1, x1, #62
    str     x1, [x0, #192]
    ldr     x1, [x0, #32]
    ror     x2, x2, #50
    str     x2, [x0, #32]
    ldr     x2, [x0, #120]
    ror     x1, x1, #37
    str     x1, [x0, #120]
    ldr     x1, [x0, #184]
    ror     x2, x2, #23
    str     x2, [x0, #184]
    ldr     x2, [x0, #152]
    ror     x1, x1, #8
    str     x1, [x0, #152]
    ldr     x1, [x0, #104]
    ror     x2, x2, #56
    str     x2, [x0, #104]
    ldr     x2, [x0, #96]
    ror     x1, x1, #39
    str     x1, [x0, #96]
    ldr     x1, [x0, #16]
    ror     x2, x2, #21
    str     x2, [x0, #16]
    ldr     x2, [x0, #160]
    ror     x1, x1, #2
    str     x1, [x0, #160]
    ldr     x1, [x0, #112]
    ror     x2, x2, #46
    str     x2, [x0, #112]
    ldr     x2, [x0, #176]
    ror     x1, x1, #25
    str     x1, [x0, #176]
    ldr     x1, [x0, #72]
    ror     x2, x2, #3
    str     x2, [x0, #72]
    ldr     x2, [x0, #48]
    ror     x1, x1, #44
    str     x1, [x0, #48]
    ror     x2, x2, #20
    str     x2, [x0, #8]
    ret
FN_END mako_keccak_rho_pi

/* void mako_keccak_chi_iota(u64 state[25], u64 rc).
 * Non-linear chi step across all 5 rows followed by iota XOR on lane 0. */
FN_BEGIN mako_keccak_chi_iota
    mov     x15, x0
    mov     x14, #5
.Lkeccak_chi_row:
    ldp     x2, x3, [x15, #0]
    ldp     x4, x5, [x15, #16]
    ldr     x6, [x15, #32]
    bic     x7, x4, x3
    eor     x7, x2, x7
    bic     x8, x5, x4
    eor     x8, x3, x8
    bic     x9, x6, x5
    eor     x9, x4, x9
    bic     x10, x2, x6
    eor     x10, x5, x10
    bic     x11, x3, x2
    eor     x11, x6, x11
    stp     x7, x8, [x15, #0]
    stp     x9, x10, [x15, #16]
    str     x11, [x15, #32]
    add     x15, x15, #40
    subs    x14, x14, #1
    b.ne    .Lkeccak_chi_row

    ldr     x2, [x0]
    eor     x2, x2, x1
    str     x2, [x0]
    ret
FN_END mako_keccak_chi_iota

/* void mako_keccak_round(u64 state[25], u64 rc). */
FN_BEGIN mako_keccak_round
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_keccak_theta)
    mov     x0, x19
    bl      SYM(mako_keccak_rho_pi)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_keccak_chi_iota)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_keccak_round

/* void mako_keccak_4rounds(u64 state[25], const u64 rc[4]). */
FN_BEGIN mako_keccak_4rounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    ldp     x20, x21, [x1, #0]
    ldp     x22, x23, [x1, #16]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_keccak_round)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_keccak_round)
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_keccak_round)
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_keccak_round)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_keccak_4rounds

/* void mako_keccak_f1600_scalar(u64 state[25]). Scalar 6 x 4 = 24 Keccak-f[1600] rounds. */
FN_BEGIN mako_keccak_f1600_scalar
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    ADR_PAGE(x20, SYM(mako_keccak_rc))
    ADD_PAGEOFF(x20, SYM(mako_keccak_rc))
    mov     x21, #6
.Lkeccak_f1600_grp:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_keccak_4rounds)
    add     x20, x20, #32
    subs    x21, x21, #1
    b.ne    .Lkeccak_f1600_grp
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_keccak_f1600_scalar

/* void mako_keccak_f1600(u64 state[25]). Dispatches to ARMv8.2 SHA3 when available. */
FN_BEGIN mako_keccak_f1600
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
#if defined(__APPLE__) || defined(__ARM_FEATURE_SHA3)
    bl      SYM(mako_keccak_f1600_sha3)
#else
    bl      SYM(mako_keccak_f1600_scalar)
#endif
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_keccak_f1600

/* void mako_keccak_xor_block(u64 state[25], const u8 block[136]).
 * Unrolled 17-lane XOR; all reads from block finish before any store to state. */
FN_BEGIN mako_keccak_xor_block
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    ldp     x10, x11, [x1, #64]
    ldp     x12, x13, [x1, #80]
    ldp     x14, x15, [x1, #96]
    ldp     x16, x17, [x0, #0]
    eor     x2, x2, x16
    eor     x3, x3, x17
    ldp     x16, x17, [x0, #16]
    eor     x4, x4, x16
    eor     x5, x5, x17
    ldp     x16, x17, [x0, #32]
    eor     x6, x6, x16
    eor     x7, x7, x17
    ldp     x16, x17, [x0, #48]
    eor     x8, x8, x16
    eor     x9, x9, x17
    ldp     x16, x17, [x0, #64]
    eor     x10, x10, x16
    eor     x11, x11, x17
    ldp     x16, x17, [x0, #80]
    eor     x12, x12, x16
    eor     x13, x13, x17
    ldp     x16, x17, [x0, #96]
    eor     x14, x14, x16
    eor     x15, x15, x17
    ldp     x16, x17, [x1, #112]
    ldr     x1, [x1, #128]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    stp     x10, x11, [x0, #64]
    stp     x12, x13, [x0, #80]
    stp     x14, x15, [x0, #96]
    ldp     x2, x3, [x0, #112]
    ldr     x4, [x0, #128]
    eor     x16, x16, x2
    eor     x17, x17, x3
    eor     x1, x1, x4
    stp     x16, x17, [x0, #112]
    str     x1, [x0, #128]
    ret
FN_END mako_keccak_xor_block

/* void mako_keccak_xor_bytes(u8 *dst, const u8 *src, u64 len).
 * XORs len bytes from src into dst in-place (8-byte word loop + 1-byte tail). */
FN_BEGIN mako_keccak_xor_bytes
    mov     x3, #0
.Lkeccak_xb_words:
    sub     x4, x2, x3
    cmp     x4, #8
    b.lo    .Lkeccak_xb_tail
    ldr     x4, [x0, x3]
    ldr     x5, [x1, x3]
    eor     x4, x4, x5
    str     x4, [x0, x3]
    add     x3, x3, #8
    b       .Lkeccak_xb_words
.Lkeccak_xb_tail:
    cmp     x3, x2
    b.hs    .Lkeccak_xb_done
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    eor     w4, w4, w5
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lkeccak_xb_tail
.Lkeccak_xb_done:
    ret
FN_END mako_keccak_xor_bytes

/* void mako_keccak_init(Keccak256Ctx *ctx). Zeroes 208-byte sponge context. */
FN_BEGIN mako_keccak_init
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    stp     xzr, xzr, [x0, #160]
    stp     xzr, xzr, [x0, #176]
    stp     xzr, xzr, [x0, #192]
    ret
FN_END mako_keccak_init

/* void mako_keccak_update(Keccak256Ctx *ctx, const u8 *data, u64 len). */
FN_BEGIN mako_keccak_update
    cbz     x2, .Lkeccak_upd_empty
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x22, [x19, #KECCAK_POS_OFF]

    cbz     x22, .Lkeccak_upd_blocks
    mov     x3, #KECCAK_RATE
    sub     x3, x3, x22
    cmp     x21, x3
    csel    x23, x21, x3, lo
    add     x0, x19, x22
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_keccak_xor_bytes)
    add     x20, x20, x23
    sub     x21, x21, x23
    add     x22, x22, x23
    cmp     x22, #KECCAK_RATE
    b.lo    .Lkeccak_upd_done
    mov     x0, x19
    bl      SYM(mako_keccak_f1600)
    mov     x22, #0

.Lkeccak_upd_blocks:
    cmp     x21, #KECCAK_RATE
    b.lo    .Lkeccak_upd_tail
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_keccak_xor_block)
    mov     x0, x19
    bl      SYM(mako_keccak_f1600)
    add     x20, x20, #KECCAK_RATE
    sub     x21, x21, #KECCAK_RATE
    b       .Lkeccak_upd_blocks

.Lkeccak_upd_tail:
    cbz     x21, .Lkeccak_upd_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_xor_bytes)
    mov     x22, x21

.Lkeccak_upd_done:
    mov     x0, x19
    mov     x1, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x0, #KECCAK_POS_OFF]
.Lkeccak_upd_empty:
    ret
FN_END mako_keccak_update

/* void mako_keccak_pad(u64 state[25], u64 pos, u64 domain).
 * Applies pad10*1 for pos < 136 (handles pos == 135 collision via two XORs). */
FN_BEGIN mako_keccak_pad
    ldrb    w3, [x0, x1]
    eor     w3, w3, w2
    strb    w3, [x0, x1]
    ldrb    w3, [x0, #(KECCAK_RATE - 1)]
    eor     w3, w3, #0x80
    strb    w3, [x0, #(KECCAK_RATE - 1)]
    ret
FN_END mako_keccak_pad

/* void mako_keccak_final_domain(Keccak256Ctx *ctx, u8 out[32], u64 domain). */
FN_BEGIN mako_keccak_final_domain
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x19, #KECCAK_POS_OFF]
    bl      SYM(mako_keccak_pad)

    mov     x0, x19
    bl      SYM(mako_keccak_f1600)

    ldp     x3, x4, [x19, #0]
    ldp     x5, x6, [x19, #16]
    stp     x3, x4, [x20, #0]
    stp     x5, x6, [x20, #16]
    str     xzr, [x19, #KECCAK_POS_OFF]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_keccak_final_domain

/* void mako_keccak_final(Keccak256Ctx *ctx, u8 out[32]). Ethereum Keccak-256 (0x01). */
FN_BEGIN mako_keccak_final
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, #0x01
    bl      SYM(mako_keccak_final_domain)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_keccak_final

/* void mako_keccak256(u8 out[32], const u8 *data, u64 len). */
FN_BEGIN mako_keccak256
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    bl      SYM(mako_keccak_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_keccak_final)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_keccak256

/* void mako_sha3_256(u8 out[32], const u8 *data, u64 len). NIST FIPS 202 SHA3-256. */
FN_BEGIN mako_sha3_256
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    bl      SYM(mako_keccak_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, #0x06
    bl      SYM(mako_keccak_final_domain)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_sha3_256
