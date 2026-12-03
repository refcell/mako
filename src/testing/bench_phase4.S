/* Phase 4 verified AArch64 microbenchmarks:
 * KZG 0x0a, ModExp RSA-2048, BLAKE2f, ChaCha20-Poly1305, blob vhash, challenge DST. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_bp4_bls:   .ascii "bls12_381_pairing"
L_bp4_kzg:   .ascii "kzg_point_eval_0a"
L_bp4_mexp:  .ascii "modexp_rsa2048"
L_bp4_b2f:   .ascii "blake2f_12rounds"
L_bp4_cc20:  .ascii "chacha20_poly256B"
L_bp4_blob:  .ascii "blob_vhash_sha256"
L_bp4_chal:  .ascii "dst_challenge_16e"

/* Official Ethereum mainnet EIP-4844 KZG point evaluation (0x0a) valid 192B proof. */
.p2align 3
L_bp4_kzg_vec:
    .byte 0x01,0xe7,0x98,0x15,0x47,0x08,0xfe,0x77,0x89,0x42,0x96,0x34,0x05,0x3c,0xbf,0x9f
    .byte 0x99,0xb6,0x19,0xf9,0xf0,0x84,0x04,0x89,0x27,0x33,0x3f,0xce,0x63,0x7f,0x54,0x9b
    .byte 0x73,0xed,0xa7,0x53,0x29,0x9d,0x7d,0x48,0x33,0x39,0xd8,0x08,0x09,0xa1,0xd8,0x05
    .byte 0x53,0xbd,0xa4,0x02,0xff,0xfe,0x5b,0xfe,0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00
    .byte 0x15,0x22,0xa4,0xa7,0xf3,0x4e,0x1e,0xa3,0x50,0xae,0x07,0xc2,0x9c,0x96,0xc7,0xe7
    .byte 0x96,0x55,0xaa,0x92,0x61,0x22,0xe9,0x5f,0xe6,0x9f,0xcb,0xd9,0x32,0xca,0x49,0xe9
    .byte 0x8f,0x59,0xa8,0xd2,0xa1,0xa6,0x25,0xa1,0x7f,0x3f,0xea,0x0f,0xe5,0xeb,0x8c,0x89
    .byte 0x6d,0xb3,0x76,0x4f,0x31,0x85,0x48,0x1b,0xc2,0x2f,0x91,0xb4,0xaa,0xff,0xcc,0xa2
    .byte 0x5f,0x26,0x93,0x68,0x57,0xbc,0x3a,0x7c,0x25,0x39,0xea,0x8e,0xc3,0xa9,0x52,0xb7
    .byte 0xa6,0x2a,0xd7,0x1d,0x14,0xc5,0x71,0x93,0x85,0xc0,0x68,0x6f,0x18,0x71,0x43,0x04
    .byte 0x75,0xbf,0x3a,0x00,0xf0,0xaa,0x3f,0x7b,0x8d,0xd9,0x9a,0x9a,0xbc,0x21,0x60,0x74
    .byte 0x4f,0xaf,0x00,0x70,0x72,0x5e,0x00,0xb6,0x0a,0xd9,0xa0,0x26,0xa1,0x5b,0x1a,0x8c

.text
.p2align 2

/* u64 mako_bench_kzg_eval(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_kzg_eval
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95] = out[64] */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb4_kz_loop:
    cbz     x20, .Lb4_kz_done
    sub     x20, x20, #1
    add     x0, sp, #32
    ADR_PAGE(x1, L_bp4_kzg_vec)
    ADD_PAGEOFF(x1, L_bp4_kzg_vec)
    mov     x2, #192
    bl      SYM(mako_kzg_point_eval_precompile)
    b       .Lb4_kz_loop
.Lb4_kz_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bench_kzg_eval

/* u64 mako_bench_modexp_rsa2048(u64 iters) -> elapsed_ns.
 * Builds B=256B, E=4B (e=65537), M=256B odd 2048-bit modulus (612B input) on stack. */
FN_BEGIN mako_bench_modexp_rsa2048
    sub     sp, sp, #1712
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..39]=out_len, [48..687]=in(640B), [688..1711]=out(1024B) */
    mov     x20, x0
    add     x0, sp, #48
    mov     x1, #612
    bl      SYM(mako_bytes_zero)
    add     x2, sp, #48
    mov     w3, #1
    strb    w3, [x2, #30]           /* Bsize = 256 (0x0100) */
    mov     w4, #4
    strb    w4, [x2, #63]           /* Esize = 4 */
    strb    w3, [x2, #94]           /* Msize = 256 (0x0100) */
    mov     w5, #0x5a
    strb    w5, [x2, #96]           /* base MSB = 0x5a */
    strb    w5, [x2, #351]          /* base LSB = 0x5a */
    strb    w3, [x2, #353]          /* exp = 0x00010001 (65537) */
    strb    w3, [x2, #355]
    mov     w6, #0x81
    strb    w6, [x2, #356]          /* mod MSB = 0x81 (2048-bit) */
    strb    w3, [x2, #611]          /* mod LSB = 0x01 (odd) */
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb4_me_loop:
    cbz     x20, .Lb4_me_done
    sub     x20, x20, #1
    add     x0, sp, #688
    add     x1, sp, #32
    add     x2, sp, #48
    mov     x3, #612
    bl      SYM(mako_modexp_precompile)
    b       .Lb4_me_loop
.Lb4_me_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1712
    ret
FN_END mako_bench_modexp_rsa2048

/* u64 mako_bench_blake2f_12r(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_blake2f_12r
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]=out(64B), [96..308]=in(213B) */
    mov     x20, x0
    add     x0, sp, #96
    mov     x1, #213
    bl      SYM(mako_bytes_zero)
    mov     w2, #12
    strb    w2, [sp, #99]           /* rounds = 12 (BE u32) */
    mov     w3, #1
    strb    w3, [sp, #308]          /* final = 1 */
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb4_b2_loop:
    cbz     x20, .Lb4_b2_done
    sub     x20, x20, #1
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    b       .Lb4_b2_loop
.Lb4_b2_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #320
    ret
FN_END mako_bench_blake2f_12r

/* u64 mako_bench_chacha20_poly1305(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_chacha20_poly1305
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..47]=tag(16B), [48..79]=key(32B), [80..95]=nonce(12B), [96..127]=aad(32B),
     * [128..383]=pt(256B), [384..639]=ct(256B) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #352
    bl      SYM(mako_bytes_zero)
    mov     w2, #0x42
    strb    w2, [sp, #48]
    strb    w2, [sp, #80]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb4_cc_loop:
    cbz     x20, .Lb4_cc_done
    sub     x20, x20, #1
    add     x0, sp, #384
    add     x1, sp, #32
    add     x2, sp, #48
    add     x3, sp, #80
    add     x4, sp, #96
    mov     x5, #32
    add     x6, sp, #128
    mov     x7, #256
    bl      SYM(mako_chacha20_poly1305_seal)
    b       .Lb4_cc_loop
.Lb4_cc_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bench_chacha20_poly1305

/* u64 mako_bench_blob_vhash(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_blob_vhash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63] = out_vhash[32] */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb4_bv_loop:
    cbz     x20, .Lb4_bv_done
    sub     x20, x20, #1
    add     x0, sp, #32
    ADR_PAGE(x1, L_bp4_kzg_vec)
    ADD_PAGEOFF(x1, L_bp4_kzg_vec)
    add     x1, x1, #96             /* 48B mainnet KZG commitment */
    bl      SYM(mako_blob_versioned_hash)
    b       .Lb4_bv_loop
.Lb4_bv_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bench_blob_vhash

/* u64 mako_bench_challenge_dst(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_challenge_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..39] = out_xor */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_challenge_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_challenge_dst

/* void mako_bench_run_phase4(void). Reports all 7 Phase 4 verified benchmarks. */
FN_BEGIN mako_bench_run_phase4
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #4
    bl      SYM(mako_bench_bls_pairing)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_bls)
    ADD_PAGEOFF(x0, L_bp4_bls)
    mov     x1, #17
    mov     x2, #4
    bl      SYM(mako_bench_report)
    mov     x0, #4
    bl      SYM(mako_bench_kzg_eval)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_kzg)
    ADD_PAGEOFF(x0, L_bp4_kzg)
    mov     x1, #17
    mov     x2, #4
    bl      SYM(mako_bench_report)
    mov     x0, #256
    bl      SYM(mako_bench_modexp_rsa2048)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_mexp)
    ADD_PAGEOFF(x0, L_bp4_mexp)
    mov     x1, #14
    mov     x2, #256
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_blake2f_12r)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_b2f)
    ADD_PAGEOFF(x0, L_bp4_b2f)
    mov     x1, #16
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_chacha20_poly1305)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_cc20)
    ADD_PAGEOFF(x0, L_bp4_cc20)
    mov     x1, #17
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_blob_vhash)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_blob)
    ADD_PAGEOFF(x0, L_bp4_blob)
    mov     x1, #17
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_challenge_dst)
    mov     x3, x0
    ADR_PAGE(x0, L_bp4_chal)
    ADD_PAGEOFF(x0, L_bp4_chal)
    mov     x1, #17
    mov     x2, #16
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase4
