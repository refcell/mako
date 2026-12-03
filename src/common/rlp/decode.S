/* Canonical zero-copy Ethereum RLP decoder in pure AArch64 assembly.
 * Strictly rejects all non-canonical encodings with MAKO_ERR_RLP_CANON (-6)
 * and truncated/malformed inputs with MAKO_ERR_RLP_SYNTAX (-5). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* u64 mako_rlp_read_be_u64(const u8 *src, u64 nbytes) -> big-endian u64.
 * Precond: 1 <= nbytes <= 8. */
FN_BEGIN mako_rlp_read_be_u64
    cbz     x1, .Lrbe_trap
    cmp     x1, #8
    b.hi    .Lrbe_trap
    mov     x2, #0
    mov     x3, #0
.Lrbe_loop:
    ldrb    w4, [x0, x3]
    lsl     x2, x2, #8
    orr     x2, x2, x4
    add     x3, x3, #1
    cmp     x3, x1
    b.lo    .Lrbe_loop
    mov     x0, x2
    ret
.Lrbe_trap:
    MAKO_TRAP
FN_END mako_rlp_read_be_u64

/* i64 mako_rlp_decode_long_header(RlpHeader *out, const u8 *src, u64 len,
 *                                 u64 is_list, u64 ll) -> MAKO_OK or err.
 * Precond: 1 <= ll <= 8, is_list in {0, 1}. Enforces no leading zero & pay_len >= 56. */
FN_BEGIN mako_rlp_decode_long_header
    add     x6, x4, #1              /* hdr_len = 1 + ll in 2..9 */
    cmp     x2, x6
    b.lo    .Ldlh_syntax
    ldrb    w7, [x1, #1]
    cbz     w7, .Ldlh_canon
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    mov     x22, x3                 /* is_list */
    mov     x23, x6                 /* hdr_len */
    add     x0, x1, #1
    mov     x1, x4                  /* ll */
    bl      SYM(mako_rlp_read_be_u64)
    mov     x8, x0                  /* pay_len */
    cmp     x8, #56
    b.lo    .Ldlh_canon_pop
    sub     x9, x21, x23
    cmp     x9, x8
    b.lo    .Ldlh_syntax_pop
    add     x10, x20, x23
    mov     x11, x19
    mov     x12, x22
    mov     x13, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x12, x13, [x11, #RLP_HDR_IS_LIST]
    stp     x8, x10, [x11, #RLP_HDR_PAY_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldlh_canon_pop:
    mov     x0, #MAKO_ERR_RLP_CANON
    b       .Ldlh_pop_ret
.Ldlh_syntax_pop:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldlh_pop_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldlh_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Ldlh_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
FN_END mako_rlp_decode_long_header

/* i64 mako_rlp_decode_header(RlpHeader *out, const u8 *src, u64 len) -> 0 or err.
 * Enforces all Yellow Paper Appendix B canonicality & overflow-safe bounds rules. */
FN_BEGIN mako_rlp_decode_header
    cbz     x2, .Ldh_syntax
    ldrb    w3, [x1, #0]
    cmp     w3, #0x80
    b.lo    .Ldh_single
    cmp     w3, #0xb8
    b.lo    .Ldh_short_str
    cmp     w3, #0xc0
    b.lo    .Ldh_long_str
    cmp     w3, #0xf8
    b.lo    .Ldh_short_list

    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     x4, x3, #0xf7
    mov     x3, #1
    bl      SYM(mako_rlp_decode_long_header)
    ldp     x29, x30, [sp], #16
    ret

.Ldh_long_str:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     x4, x3, #0xb7
    mov     x3, #0
    bl      SYM(mako_rlp_decode_long_header)
    ldp     x29, x30, [sp], #16
    ret

.Ldh_single:
    mov     x4, #1
    stp     xzr, xzr, [x0, #RLP_HDR_IS_LIST]
    stp     x4, x1, [x0, #RLP_HDR_PAY_LEN]
    mov     x0, #MAKO_OK
    ret

.Ldh_short_str:
    sub     x5, x3, #0x80           /* pay_len in 0..55 */
    add     x6, x5, #1              /* total = 1 + pay_len */
    cmp     x2, x6
    b.lo    .Ldh_syntax
    cmp     x5, #1
    b.ne    .Ldh_short_str_ok
    ldrb    w7, [x1, #1]
    cmp     w7, #0x80
    b.lo    .Ldh_canon              /* single byte < 0x80 must not use 0x81 prefix */
.Ldh_short_str_ok:
    mov     x6, #1
    add     x10, x1, #1
    stp     xzr, x6, [x0, #RLP_HDR_IS_LIST]
    stp     x5, x10, [x0, #RLP_HDR_PAY_LEN]
    mov     x0, #MAKO_OK
    ret

.Ldh_short_list:
    sub     x5, x3, #0xc0           /* pay_len in 0..55 */
    add     x6, x5, #1
    cmp     x2, x6
    b.lo    .Ldh_syntax
    mov     x4, #1
    mov     x6, #1
    add     x10, x1, #1
    stp     x4, x6, [x0, #RLP_HDR_IS_LIST]
    stp     x5, x10, [x0, #RLP_HDR_PAY_LEN]
    mov     x0, #MAKO_OK
    ret

.Ldh_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Ldh_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
FN_END mako_rlp_decode_header

/* i64 mako_rlp_expect_empty(const Slice *cur) -> MAKO_OK if len==0 else MAKO_ERR_RLP_CANON. */
FN_BEGIN mako_rlp_expect_empty
    ldr     x1, [x0, #SLICE_LEN]
    mov     x2, #MAKO_ERR_RLP_CANON
    cmp     x1, #0
    csel    x0, xzr, x2, eq
    ret
FN_END mako_rlp_expect_empty

/* i64 mako_rlp_decode_bytes(Slice *out_slice, Slice *cur) -> MAKO_OK or err.
 * Zero-copy string decoder; advances cur only on success. */
FN_BEGIN mako_rlp_decode_bytes
    ldp     x4, x5, [x1, #SLICE_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out_slice */
    mov     x20, x1                 /* cur */
    mov     x21, x4                 /* cur.ptr */
    mov     x22, x5                 /* cur.len */
    /* hdr[32] at [sp,#48..#79] */

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Ldb_err

    ldp     x3, x4, [sp, #48]       /* is_list, hdr_len */
    ldp     x5, x6, [sp, #64]       /* pay_len, pay_ptr */
    cbnz    x3, .Ldb_syntax

    add     x7, x4, x5              /* total = hdr_len + pay_len */
    add     x8, x21, x7             /* new_ptr */
    sub     x9, x22, x7             /* new_len */
    mov     x10, x19
    mov     x11, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x6, x5, [x10, #SLICE_PTR]
    stp     x8, x9, [x11, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Ldb_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldb_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_decode_bytes

/* i64 mako_rlp_decode_list(Slice *out_list, Slice *cur) -> MAKO_OK or err.
 * Zero-copy list cursor decoder; advances cur past entire list only on success. */
FN_BEGIN mako_rlp_decode_list
    ldp     x4, x5, [x1, #SLICE_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x22, x5

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Ldl_err

    ldp     x3, x4, [sp, #48]       /* is_list, hdr_len */
    ldp     x5, x6, [sp, #64]       /* pay_len, pay_ptr */
    cbz     x3, .Ldl_syntax

    add     x7, x4, x5
    add     x8, x21, x7
    sub     x9, x22, x7
    mov     x10, x19
    mov     x11, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x6, x5, [x10, #SLICE_PTR]
    stp     x8, x9, [x11, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Ldl_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldl_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_decode_list

/* i64 mako_rlp_decode_u64(u64 *out_val, Slice *cur) -> MAKO_OK or err.
 * Rejects lists, >8 bytes (OVERFLOW), and leading zeros incl. 0x00 (RLP_CANON). */
FN_BEGIN mako_rlp_decode_u64
    ldp     x4, x5, [x1, #SLICE_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out_val */
    mov     x20, x1                 /* cur */
    mov     x21, x4                 /* cur.ptr */
    mov     x22, x5                 /* cur.len */
    /* hdr[32] at [sp,#48..#79] */

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Ldu64_err

    ldp     x3, x4, [sp, #48]       /* is_list, hdr_len */
    ldp     x5, x6, [sp, #64]       /* pay_len, pay_ptr */
    cbnz    x3, .Ldu64_syntax
    cmp     x5, #8
    b.hi    .Ldu64_ovf
    cbz     x5, .Ldu64_zero

    ldrb    w7, [x6, #0]
    cbz     w7, .Ldu64_canon        /* leading zero (incl. 0x00 for integer 0) */

    add     x8, x4, x5              /* total = hdr_len + pay_len */
    add     x21, x21, x8
    sub     x22, x22, x8

    mov     x0, x6
    mov     x1, x5
    bl      SYM(mako_rlp_read_be_u64)
    mov     x8, x0
    b       .Ldu64_ok

.Ldu64_zero:
    add     x21, x21, x4            /* hdr_len == 1 for 0x80 */
    sub     x22, x22, x4
    mov     x8, #0

.Ldu64_ok:
    mov     x9, x19
    mov     x10, x20
    mov     x11, x21
    mov     x12, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x9, #0]
    stp     x11, x12, [x10, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Ldu64_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    b       .Ldu64_err
.Ldu64_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Ldu64_err
.Ldu64_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
.Ldu64_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_decode_u64

/* i64 mako_rlp_decode_u256(U256 *out_val, Slice *cur) -> MAKO_OK or err.
 * Rejects lists, >32 bytes (OVERFLOW), and leading zeros incl. 0x00 (RLP_CANON). */
FN_BEGIN mako_rlp_decode_u256
    ldp     x4, x5, [x1, #SLICE_PTR]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out_val */
    mov     x20, x1                 /* cur */
    mov     x21, x4
    mov     x22, x5
    /* hdr[32] at [sp,#48..#79], be[32] at [sp,#80..#111] */

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Ldu256_err

    ldp     x3, x4, [sp, #48]       /* is_list, hdr_len */
    ldp     x5, x6, [sp, #64]       /* pay_len, pay_ptr */
    cbnz    x3, .Ldu256_syntax
    cmp     x5, #32
    b.hi    .Ldu256_ovf
    cbz     x5, .Ldu256_zero

    ldrb    w7, [x6, #0]
    cbz     w7, .Ldu256_canon

    add     x8, x4, x5
    add     x21, x21, x8
    sub     x22, x22, x8

    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x9, #32
    sub     x9, x9, x5
    add     x0, sp, #80
    add     x0, x0, x9
    mov     x1, x6
    mov     x2, x5
    bl      SYM(mako_bytes_copy)

    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_u256_from_be)
    mov     x10, x20
    mov     x11, x21
    mov     x12, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x11, x12, [x10, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret

.Ldu256_zero:
    add     x11, x21, x4
    sub     x12, x22, x4
    mov     x9, x19
    mov     x10, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     xzr, xzr, [x9, #U256_W0]
    stp     xzr, xzr, [x9, #U256_W2]
    stp     x11, x12, [x10, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Ldu256_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    b       .Ldu256_err
.Ldu256_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Ldu256_err
.Ldu256_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
.Ldu256_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_rlp_decode_u256

/* i64 mako_rlp_decode_addr(u8 out_addr[20], Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_rlp_decode_addr
    ldp     x4, x5, [x1, #SLICE_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x22, x5

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Lda_err

    ldp     x3, x4, [sp, #48]
    ldp     x5, x6, [sp, #64]
    cbnz    x3, .Lda_syntax
    cmp     x5, #ADDR_SIZE
    b.ne    .Lda_syntax

    ldp     x7, x8, [x6, #0]
    ldr     w9, [x6, #16]
    add     x10, x4, x5
    add     x11, x21, x10
    sub     x12, x22, x10
    mov     x13, x19
    mov     x14, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x7, x8, [x13, #0]
    str     w9, [x13, #16]
    stp     x11, x12, [x14, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lda_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lda_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_decode_addr

/* i64 mako_rlp_decode_b256(u8 out_hash[32], Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_rlp_decode_b256
    ldp     x4, x5, [x1, #SLICE_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x22, x5

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Ldb256_err

    ldp     x3, x4, [sp, #48]
    ldp     x5, x6, [sp, #64]
    cbnz    x3, .Ldb256_syntax
    cmp     x5, #B256_SIZE
    b.ne    .Ldb256_syntax

    ldp     x7, x8, [x6, #0]
    ldp     x9, x10, [x6, #16]
    add     x11, x4, x5
    add     x12, x21, x11
    sub     x13, x22, x11
    mov     x14, x19
    mov     x15, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x7, x8, [x14, #0]
    stp     x9, x10, [x14, #16]
    stp     x12, x13, [x15, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Ldb256_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldb256_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlp_decode_b256
