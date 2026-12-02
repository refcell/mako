/* OP Stack Preimage Oracle & Hint wire framing and streaming protocol over IoVtable.
 * Hint wire format:     [u32_be len][hint bytes] -> host responds [u8 ack].
 * Preimage wire format: [32-byte key] -> host responds [u64_be len][preimage bytes]. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "preimage_defs.inc"

/* i64 mako_preimage_io_write_all(const IoVtable *vt, const u8 *buf, u64 len) -> 0 / ERR_IO. */
FN_BEGIN mako_preimage_io_write_all
    cbz     x2, .Lpio_wa_zero
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
.Lpio_wa_loop:
    ldr     x0, [x19, #IO_VT_CTX]
    mov     x1, x20
    mov     x2, x21
    ldr     x22, [x19, #IO_VT_WRITE]
    blr     x22
    cmp     x0, #0
    b.le    .Lpio_wa_err
    cmp     x0, x21
    b.hi    .Lpio_wa_err
    add     x20, x20, x0
    sub     x21, x21, x0
    cbnz    x21, .Lpio_wa_loop
    mov     x0, #MAKO_OK
    b       .Lpio_wa_ret
.Lpio_wa_err:
    mov     x0, #MAKO_ERR_IO
.Lpio_wa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpio_wa_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_preimage_io_write_all

/* i64 mako_preimage_io_read_exact(const IoVtable *vt, u8 *buf, u64 len) -> 0 / ERR_IO. */
FN_BEGIN mako_preimage_io_read_exact
    cbz     x2, .Lpio_re_zero
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
.Lpio_re_loop:
    ldr     x0, [x19, #IO_VT_CTX]
    mov     x1, x20
    mov     x2, x21
    ldr     x22, [x19, #IO_VT_READ]
    blr     x22
    cmp     x0, #0
    b.le    .Lpio_re_err
    cmp     x0, x21
    b.hi    .Lpio_re_err
    add     x20, x20, x0
    sub     x21, x21, x0
    cbnz    x21, .Lpio_re_loop
    mov     x0, #MAKO_OK
    b       .Lpio_re_ret
.Lpio_re_err:
    mov     x0, #MAKO_ERR_IO
.Lpio_re_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpio_re_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_preimage_io_read_exact

/* i64 mako_preimage_hint_frame_encode(u8 *dst, u64 cap, const u8 *hint, u64 len) -> n / ERR. */
FN_BEGIN mako_preimage_hint_frame_encode
    lsr     x4, x3, #32
    cbnz    x4, .Lhf_enc_bounds
    add     x4, x3, #4
    cmp     x4, x1
    b.hi    .Lhf_enc_bounds
    rev     x5, x3
    lsr     x5, x5, #32
    str     w5, [x0]
    add     x0, x0, #4
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    b       SYM(mako_preimage_copy_ret)
.Lhf_enc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_preimage_hint_frame_encode

/* i64 mako_preimage_hint_frame_decode(const u8 *frame, u64 len, u64 *out_len) -> 0 / ERR. */
FN_BEGIN mako_preimage_hint_frame_decode
    cmp     x1, #4
    b.lo    .Lhf_dec_bounds
    ldr     w3, [x0]
    rev     x3, x3
    lsr     x3, x3, #32
    add     x4, x3, #4
    cmp     x4, x1
    b.hi    .Lhf_dec_bounds
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lhf_dec_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_preimage_hint_frame_decode

/* i64 mako_preimage_resp_frame_encode(u8 *dst, u64 cap, const u8 *val, u64 len) -> n / ERR. */
FN_BEGIN mako_preimage_resp_frame_encode
    cmp     x1, #8
    b.lo    .Lrf_enc_bounds
    sub     x4, x1, #8
    cmp     x3, x4
    b.hi    .Lrf_enc_bounds
    add     x4, x3, #8
    tbnz    x4, #63, .Lrf_enc_bounds
    rev     x5, x3
    str     x5, [x0]
    add     x0, x0, #8
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    b       SYM(mako_preimage_copy_ret)
.Lrf_enc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_preimage_resp_frame_encode

/* i64 mako_preimage_resp_frame_decode(const u8 *frame, u64 len, u64 *out_len) -> 0 / ERR. */
FN_BEGIN mako_preimage_resp_frame_decode
    cmp     x1, #8
    b.lo    .Lrf_dec_bounds
    ldr     x3, [x0]
    rev     x3, x3
    sub     x4, x1, #8
    cmp     x3, x4
    b.hi    .Lrf_dec_bounds
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrf_dec_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_preimage_resp_frame_decode

/* i64 mako_preimage_hint_write(const IoVtable *vt, const u8 *hint, u64 len) -> 0 / ERR. */
FN_BEGIN mako_preimage_hint_write
    lsr     x3, x2, #32
    cbnz    x3, .Lhw_bounds
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    rev     x3, x2
    lsr     x3, x3, #32
    str     w3, [sp, #40]
    add     x1, sp, #40
    mov     x2, #4
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lhw_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lhw_ret
    mov     x0, x19
    add     x1, sp, #44
    mov     x2, #1
    bl      SYM(mako_preimage_io_read_exact)
.Lhw_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lhw_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_preimage_hint_write

/* i64 mako_preimage_hint_read(const IoVtable *vt, u8 *buf, u64 cap, u64 *out_len) -> 0 / ERR. */
FN_BEGIN mako_preimage_hint_read
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x1, sp, #56
    mov     x2, #4
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lhr_ret
    ldr     w23, [sp, #56]
    rev     x23, x23
    lsr     x23, x23, #32
    cmp     x23, x21
    b.hi    .Lhr_bounds
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lhr_ret
    str     x23, [x22]
    mov     x0, #MAKO_OK
    b       .Lhr_ret
.Lhr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lhr_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_preimage_hint_read

/* i64 mako_preimage_hint_ack(const IoVtable *vt) -> 0 / ERR_IO. */
FN_BEGIN mako_preimage_hint_ack
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    strb    wzr, [sp, #16]
    add     x1, sp, #16
    mov     x2, #1
    bl      SYM(mako_preimage_io_write_all)
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_preimage_hint_ack

/* i64 mako_preimage_oracle_get(vt, key[32], buf, cap, *out_len) -> 0 / ERR. */
FN_BEGIN mako_preimage_oracle_get
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x20
    bl      SYM(mako_preimage_key_type)
    cmp     x0, #0
    b.lt    .Log_invalid
    mov     x0, x19
    mov     x1, x20
    mov     x2, #PREIMAGE_KEY_SIZE
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Log_ret
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #8
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Log_ret
    ldr     x24, [sp, #64]
    rev     x24, x24
    cmp     x24, x22
    b.hi    .Log_bounds
    mov     x0, x19
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Log_ret
    str     x24, [x23]
    mov     x0, #MAKO_OK
    b       .Log_ret
.Log_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Log_ret
.Log_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Log_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_preimage_oracle_get

/* i64 mako_preimage_oracle_get_exact(vt, key[32], buf, exact_len) -> 0 / ERR. */
FN_BEGIN mako_preimage_oracle_get_exact
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    bl      SYM(mako_preimage_key_type)
    cmp     x0, #0
    b.lt    .Loge_invalid
    mov     x0, x19
    mov     x1, x20
    mov     x2, #PREIMAGE_KEY_SIZE
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Loge_ret
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #8
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Loge_ret
    ldr     x0, [sp, #48]
    rev     x0, x0
    cmp     x0, x22
    b.ne    .Loge_bounds
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_preimage_io_read_exact)
    b       .Loge_ret
.Loge_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Loge_ret
.Loge_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Loge_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_preimage_oracle_get_exact

/* i64 mako_preimage_oracle_read_req(const IoVtable *vt, u8 out_key[32]) -> 0 / ERR. */
FN_BEGIN mako_preimage_oracle_read_req
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1
    mov     x2, #PREIMAGE_KEY_SIZE
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lorr_ret
    mov     x0, x19
    bl      SYM(mako_preimage_key_type)
    cmp     x0, #0
    mov     x1, #MAKO_OK
    mov     x2, #MAKO_ERR_INVALID
    csel    x0, x1, x2, ge
.Lorr_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_preimage_oracle_read_req

/* i64 mako_preimage_oracle_write_resp(const IoVtable *vt, const u8 *val, u64 len) -> 0 / ERR. */
FN_BEGIN mako_preimage_oracle_write_resp
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    rev     x3, x2
    str     x3, [sp, #40]
    add     x1, sp, #40
    mov     x2, #8
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lorw_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_preimage_io_write_all)
.Lorw_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_preimage_oracle_write_resp
