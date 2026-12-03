/* Zero-alloc bounded RFC 8259 JSON writer in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "json_defs.inc"

/* void mako_json_w_init(MakoJsonWriter *w, u8 *buf, u64 cap). */
FN_BEGIN mako_json_w_init
    stp     x1, x2, [x0, #JSON_W_BUF]
    str     xzr, [x0, #JSON_W_LEN]
    ret
FN_END mako_json_w_init

/* i64 mako_json_w_byte(MakoJsonWriter *w, u8 ch) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_json_w_byte
    ldp     x2, x3, [x0, #JSON_W_BUF]   /* x2 = buf, x3 = cap */
    ldr     x4, [x0, #JSON_W_LEN]       /* x4 = len */
    cmp     x4, x3
    b.hs    .Ljw_b_bnd
    add     x5, x4, #1
    str     x5, [x0, #JSON_W_LEN]
    strb    w1, [x2, x4]
    mov     x0, #MAKO_OK
    ret
.Ljw_b_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_json_w_byte

/* i64 mako_json_w_raw(MakoJsonWriter *w, const u8 *src, u64 n) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_json_w_raw
    ldp     x3, x4, [x0, #JSON_W_BUF]   /* x3 = buf, x4 = cap */
    ldr     x5, [x0, #JSON_W_LEN]       /* x5 = len */
    sub     x6, x4, x5                  /* avail = cap - len */
    cmp     x2, x6
    b.hi    .Ljw_r_bnd
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x6, x5, x2
    str     x6, [x0, #JSON_W_LEN]
    add     x0, x3, x5                  /* dst = buf + old_len */
    bl      SYM(mako_http_copy_bytes)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Ljw_r_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_json_w_raw

/* i64 mako_json_w_str(MakoJsonWriter *w, const u8 *src, u64 n)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID (control char < 0x20 other than \n\r\t).
 * Writes quoted JSON string escaping '"', '\\', '\n', '\r', '\t'. */
FN_BEGIN mako_json_w_str
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* n */
    mov     x1, #34                     /* '"' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Ljw_s_ret
    mov     x22, #0                     /* i = 0 */
.Ljw_s_loop:
    cmp     x22, x21
    b.hs    .Ljw_s_close
    ldrb    w3, [x20, x22]
    cmp     w3, #34                     /* '"' -> \" */
    b.eq    .Ljw_s_esc_self
    cmp     w3, #92                     /* '\\' -> \\ */
    b.eq    .Ljw_s_esc_self
    cmp     w3, #10                     /* '\n' -> \n */
    b.ne    .Ljw_s_tcr
    mov     w3, #110                    /* 'n' */
    b       .Ljw_s_esc_self
.Ljw_s_tcr:
    cmp     w3, #13                     /* '\r' -> \r */
    b.ne    .Ljw_s_ttab
    mov     w3, #114                    /* 'r' */
    b       .Ljw_s_esc_self
.Ljw_s_ttab:
    cmp     w3, #9                      /* '\t' -> \t */
    b.ne    .Ljw_s_plain
    mov     w3, #116                    /* 't' */
.Ljw_s_esc_self:
    stp     x3, xzr, [sp, #-16]!
    mov     x0, x19
    mov     x1, #92                     /* '\\' */
    bl      SYM(mako_json_w_byte)
    ldp     x3, xzr, [sp], #16
    cbnz    x0, .Ljw_s_ret
    mov     x0, x19
    mov     x1, x3
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Ljw_s_ret
    add     x22, x22, #1
    b       .Ljw_s_loop
.Ljw_s_plain:
    cmp     w3, #32                     /* reject other control chars < 0x20 */
    b.lo    .Ljw_s_inv
    mov     x0, x19
    mov     x1, x3
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Ljw_s_ret
    add     x22, x22, #1
    b       .Ljw_s_loop
.Ljw_s_close:
    mov     x0, x19
    mov     x1, #34                     /* closing '"' */
    bl      SYM(mako_json_w_byte)
    b       .Ljw_s_ret
.Ljw_s_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljw_s_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_json_w_str

/* i64 mako_json_w_u64(MakoJsonWriter *w, u64 val) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_json_w_u64
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* dec_buf=[sp,#32..55] */
    mov     x19, x0                     /* w */
    mov     x0, x1                      /* val */
    add     x1, sp, #32
    bl      SYM(mako_u64_to_dec)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_json_w_u64

/* i64 mako_json_w_hex_u64(MakoJsonWriter *w, u64 val) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Writes canonical Ethereum QUANTITY quoted string: "\"0x0\"" or "\"0x<minimal hex>\"". */
FN_BEGIN mako_json_w_hex_u64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* hex16=[sp,#32..47], out=[sp,#48..69] (max 20 bytes: "0x" + 16 + 2 quotes) */
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* val */
    mov     w2, #34                     /* '"' */
    strb    w2, [sp, #48]
    mov     w2, #48                     /* '0' */
    strb    w2, [sp, #49]
    mov     w2, #120                    /* 'x' */
    strb    w2, [sp, #50]
    cbnz    x20, .Ljw_hq_nz
    mov     w2, #48                     /* '0' */
    strb    w2, [sp, #51]
    mov     w2, #34                     /* '"' */
    strb    w2, [sp, #52]
    mov     x2, #5
    b       .Ljw_hq_emit
.Ljw_hq_nz:
    mov     x0, x20
    add     x1, sp, #32
    bl      SYM(mako_hex_encode_u64)
    /* Find first non-'0' nibble via CLZ: leading zero hex digits = clz(val) >> 2. */
    clz     x3, x20
    lsr     x3, x3, #2                  /* skip in [0..15] */
    mov     x4, #16
    sub     x4, x4, x3                  /* digits in [1..16] */
    mov     x5, #0
.Ljw_hq_cp:
    cmp     x5, x4
    b.hs    .Ljw_hq_fin
    add     x6, x3, x5
    add     x7, sp, #32
    ldrb    w8, [x7, x6]
    add     x7, sp, #51
    strb    w8, [x7, x5]
    add     x5, x5, #1
    b       .Ljw_hq_cp
.Ljw_hq_fin:
    mov     w2, #34
    add     x7, sp, #51
    strb    w2, [x7, x4]
    add     x2, x4, #4                  /* '"' + "0x" + digits + '"' */
.Ljw_hq_emit:
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_json_w_hex_u64
