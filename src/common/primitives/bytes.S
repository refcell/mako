/* B256, Address, EIP-55 checksum, and Bytes slice primitives in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* u64 mako_b256_eq(const u8 a[32], const u8 b[32]) -> 1 if equal, else 0 (constant-time). */
FN_BEGIN mako_b256_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_b256_eq

/* u64 mako_b256_is_zero(const u8 a[32]) -> 1 if zero, else 0 (constant-time). */
FN_BEGIN mako_b256_is_zero
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_b256_is_zero

/* i64 mako_b256_cmp(const u8 a[32], const u8 b[32]) -> -1, 0, 1 (lexicographic BE order). */
FN_BEGIN mako_b256_cmp
    ldr     x2, [x0, #0]
    ldr     x3, [x1, #0]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Lb256_cmp_diff
    ldr     x2, [x0, #8]
    ldr     x3, [x1, #8]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Lb256_cmp_diff
    ldr     x2, [x0, #16]
    ldr     x3, [x1, #16]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Lb256_cmp_diff
    ldr     x2, [x0, #24]
    ldr     x3, [x1, #24]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Lb256_cmp_diff
    mov     x0, #0
    ret
.Lb256_cmp_diff:
    mov     x0, #1
    mov     x4, #-1
    csel    x0, x0, x4, hi
    ret
FN_END mako_b256_cmp

/* u64 mako_b256_to_hex(u8 dst[66], const u8 src[32]) -> 66 ("0x" + 64 lowercase hex). */
FN_BEGIN mako_b256_to_hex
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    movz    w2, #0x7830             /* "0x" in LE */
    strh    w2, [x0, #0]
    add     x0, x0, #2
    mov     x2, #32
    bl      SYM(mako_hex_encode)
    mov     x0, #66
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_b256_to_hex

/* i64 mako_b256_from_hex(u8 dst[32], const u8 *src, u64 len) -> 0 or MAKO_ERR_INVALID.
 * Accepts 64 hex chars or 66 chars with "0x"/"0X" prefix. */
FN_BEGIN mako_b256_from_hex
    cmp     x2, #66
    b.ne    .Lb256_fh_nopfx
    ldrb    w3, [x1, #0]
    cmp     w3, #48                 /* '0' */
    b.ne    .Lb256_fh_err
    ldrb    w3, [x1, #1]
    orr     w3, w3, #0x20
    cmp     w3, #120                /* 'x' */
    b.ne    .Lb256_fh_err
    add     x1, x1, #2
    mov     x2, #64
    b       .Lb256_fh_dec
.Lb256_fh_nopfx:
    cmp     x2, #64
    b.ne    .Lb256_fh_err
.Lb256_fh_dec:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_hex_decode)
    ldp     x29, x30, [sp], #16
    cmp     x0, #32
    b.ne    .Lb256_fh_err
    mov     x0, #MAKO_OK
    ret
.Lb256_fh_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b256_from_hex

/* u64 mako_addr_eq(const u8 a[20], const u8 b[20]) -> 1 if equal, else 0 (constant-time). */
FN_BEGIN mako_addr_eq
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    ldp     x5, x6, [x1, #0]
    ldr     w7, [x1, #16]
    eor     x2, x2, x5
    eor     x3, x3, x6
    eor     x4, x4, x7
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_addr_eq

/* u64 mako_addr_is_zero(const u8 a[20]) -> 1 if zero, else 0 (constant-time). */
FN_BEGIN mako_addr_is_zero
    ldp     x1, x2, [x0, #0]
    ldr     w3, [x0, #16]
    orr     x1, x1, x2
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_addr_is_zero

/* i64 mako_addr_cmp(const u8 a[20], const u8 b[20]) -> -1, 0, 1 (lexicographic BE order). */
FN_BEGIN mako_addr_cmp
    ldr     x2, [x0, #0]
    ldr     x3, [x1, #0]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Laddr_cmp_diff
    ldr     x2, [x0, #8]
    ldr     x3, [x1, #8]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Laddr_cmp_diff
    ldr     w2, [x0, #16]
    ldr     w3, [x1, #16]
    rev     x2, x2
    rev     x3, x3
    cmp     x2, x3
    b.ne    .Laddr_cmp_diff
    mov     x0, #0
    ret
.Laddr_cmp_diff:
    mov     x0, #1
    mov     x4, #-1
    csel    x0, x0, x4, hi
    ret
FN_END mako_addr_cmp

/* void mako_addr_from_b256(u8 dst[20], const u8 src[32]). Copies low 20 bytes src[12..31]. */
FN_BEGIN mako_addr_from_b256
    ldur    x2, [x1, #12]
    ldur    x3, [x1, #20]
    ldur    w4, [x1, #28]
    stp     x2, x3, [x0, #0]
    str     w4, [x0, #16]
    ret
FN_END mako_addr_from_b256

/* void mako_addr_to_b256(u8 dst[32], const u8 src[20]). Zero-pads 12 leading bytes + addr. */
FN_BEGIN mako_addr_to_b256
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    str     xzr, [x0, #0]
    str     wzr, [x0, #8]
    stur    x2, [x0, #12]
    stur    x3, [x0, #20]
    stur    w4, [x0, #28]
    ret
FN_END mako_addr_to_b256

/* i64 mako_addr_from_hex(u8 dst[20], const u8 *src, u64 len) -> 0 or MAKO_ERR_INVALID.
 * Accepts 40 hex chars or 42 chars with "0x"/"0X" prefix. */
FN_BEGIN mako_addr_from_hex
    cmp     x2, #42
    b.ne    .Laddr_fh_nopfx
    ldrb    w3, [x1, #0]
    cmp     w3, #48                 /* '0' */
    b.ne    .Laddr_fh_err
    ldrb    w3, [x1, #1]
    orr     w3, w3, #0x20
    cmp     w3, #120                /* 'x' */
    b.ne    .Laddr_fh_err
    add     x1, x1, #2
    mov     x2, #40
    b       .Laddr_fh_dec
.Laddr_fh_nopfx:
    cmp     x2, #40
    b.ne    .Laddr_fh_err
.Laddr_fh_dec:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_hex_decode)
    ldp     x29, x30, [sp], #16
    cmp     x0, #20
    b.ne    .Laddr_fh_err
    mov     x0, #MAKO_OK
    ret
.Laddr_fh_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_addr_from_hex

/* u64 mako_addr_to_eip55(u8 dst[42], const u8 addr[20]) -> 42.
 * Writes "0x" + 40 EIP-55 Keccak-256 mixed-case checksummed hex chars. Alias-safe. */
FN_BEGIN mako_addr_to_eip55
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* dst */
    /* addr_cp=[sp,#32..#51], hex=[sp,#56..#95], hash=[sp,#96..#127] */
    stp     x2, x3, [sp, #32]
    str     w4, [sp, #48]

    add     x0, sp, #56
    add     x1, sp, #32
    mov     x2, #20
    bl      SYM(mako_hex_encode)

    add     x0, sp, #96
    add     x1, sp, #56
    mov     x2, #40
    bl      SYM(mako_keccak256)

    add     x3, sp, #56
    add     x4, sp, #96
    mov     x5, #0
.Leip55_loop:
    ldrb    w6, [x3, x5]
    lsr     x7, x5, #1
    ldrb    w8, [x4, x7]
    and     x9, x5, #1
    eor     x9, x9, #1
    lsl     x9, x9, #2
    lsr     w8, w8, w9
    and     w8, w8, #8
    cmp     w6, #97
    csel    w8, w8, wzr, hs
    lsl     w8, w8, #2
    eor     w6, w6, w8
    strb    w6, [x3, x5]
    add     x5, x5, #1
    cmp     x5, #40
    b.lo    .Leip55_loop

    ldp     x4, x5, [sp, #56]
    ldp     x6, x7, [sp, #72]
    ldr     x8, [sp, #88]
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    movz    w9, #0x7830             /* "0x" */
    strh    w9, [x12, #0]
    stur    x4, [x12, #2]
    stur    x5, [x12, #10]
    stur    x6, [x12, #18]
    stur    x7, [x12, #26]
    stur    x8, [x12, #34]
    mov     x0, #42
    ret
FN_END mako_addr_to_eip55

/* u64 mako_addr_verify_eip55(const u8 src[42]) -> 1 if valid EIP-55 checksum else 0. */
FN_BEGIN mako_addr_verify_eip55
    ldrb    w2, [x0, #0]
    ldrb    w3, [x0, #1]
    cmp     w2, #48                 /* '0' */
    b.ne    .Lveip55_no
    cmp     w3, #120                /* 'x' (strict lowercase per EIP-55) */
    b.ne    .Lveip55_no
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* raw=[sp,#32..#51], exp=[sp,#52..#93] */
    add     x0, sp, #32
    mov     x1, x19
    mov     x2, #42
    bl      SYM(mako_addr_from_hex)
    cbnz    x0, .Lveip55_fail

    add     x0, sp, #52
    add     x1, sp, #32
    bl      SYM(mako_addr_to_eip55)

    mov     x0, x19
    add     x1, sp, #52
    mov     x2, #42
    bl      SYM(mako_bytes_eq)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lveip55_fail:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
.Lveip55_no:
    mov     x0, #0
    ret
FN_END mako_addr_verify_eip55

/* u64 mako_bytes_eq(const u8 *a, const u8 *b, u64 len) -> 1 if equal else 0 (const-time). */
FN_BEGIN mako_bytes_eq
    mov     x3, #0                  /* i */
    mov     x4, #0                  /* diff acc */
.Lbeq_loop:
    cmp     x3, x2
    b.hs    .Lbeq_done
    ldrb    w5, [x0, x3]
    ldrb    w6, [x1, x3]
    eor     w5, w5, w6
    orr     x4, x4, x5
    add     x3, x3, #1
    b       .Lbeq_loop
.Lbeq_done:
    cmp     x4, #0
    cset    x0, eq
    ret
FN_END mako_bytes_eq

/* u64 mako_bytes_is_zero(const u8 *a, u64 len) -> 1 if all bytes 0 else 0 (const-time). */
FN_BEGIN mako_bytes_is_zero
    mov     x2, #0                  /* i */
    mov     x3, #0                  /* acc */
.Lbz_loop:
    cmp     x2, x1
    b.hs    .Lbz_done
    ldrb    w4, [x0, x2]
    orr     x3, x3, x4
    add     x2, x2, #1
    b       .Lbz_loop
.Lbz_done:
    cmp     x3, #0
    cset    x0, eq
    ret
FN_END mako_bytes_is_zero

/* i64 mako_bytes_cmp(const u8 *a, u64 a_len, const u8 *b, u64 b_len) -> -1, 0, 1. */
FN_BEGIN mako_bytes_cmp
    cmp     x1, x3
    csel    x4, x1, x3, lo          /* min_len */
    mov     x5, #0                  /* i */
.Lbcmp_loop:
    cmp     x5, x4
    b.hs    .Lbcmp_len
    ldrb    w6, [x0, x5]
    ldrb    w7, [x2, x5]
    cmp     w6, w7
    b.ne    .Lbcmp_diff
    add     x5, x5, #1
    b       .Lbcmp_loop
.Lbcmp_len:
    cmp     x1, x3
    b.ne    .Lbcmp_diff
    mov     x0, #0
    ret
.Lbcmp_diff:
    mov     x0, #1
    mov     x8, #-1
    csel    x0, x0, x8, hi
    ret
FN_END mako_bytes_cmp

/* void mako_bytes_copy(u8 *dst, const u8 *src, u64 len). Disjoint byte copy. */
FN_BEGIN mako_bytes_copy
    mov     x3, #0
.Lbcp_loop:
    cmp     x3, x2
    b.hs    .Lbcp_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lbcp_loop
.Lbcp_done:
    ret
FN_END mako_bytes_copy

/* void mako_bytes_zero(u8 *dst, u64 len). Zeroes len bytes at dst. */
FN_BEGIN mako_bytes_zero
    mov     x2, #0
.Lbzero_loop:
    cmp     x2, x1
    b.hs    .Lbzero_done
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    b       .Lbzero_loop
.Lbzero_done:
    ret
FN_END mako_bytes_zero
