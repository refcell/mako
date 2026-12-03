/* Zero-alloc structured key=value (logfmt) logger over IoVtable in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli_defs.inc"

SECTION_RODATA
L_log_ts:    .ascii "ts="
L_log_lvl:   .ascii " level="
L_log_msg:   .ascii " msg="
L_log_0x:    .ascii "=0x"
L_lvl_err:   .ascii "ERROR"
L_lvl_warn:  .ascii "WARN"
L_lvl_info:  .ascii "INFO"
L_lvl_dbg:   .ascii "DEBUG"
L_lvl_trc:   .ascii "TRACE"

/* u64 mako_log_level_str(u64 level, const u8 **ptr_out) -> len in {4, 5}. */
FN_BEGIN mako_log_level_str
    cmp     x0, #LOG_LEVEL_ERROR
    b.ne    .Llls_w
    ADR_PAGE(x2, L_lvl_err)
    ADD_PAGEOFF(x2, L_lvl_err)
    mov     x0, #5
    b       .Llls_ret
.Llls_w:
    cmp     x0, #LOG_LEVEL_WARN
    b.ne    .Llls_d
    ADR_PAGE(x2, L_lvl_warn)
    ADD_PAGEOFF(x2, L_lvl_warn)
    mov     x0, #4
    b       .Llls_ret
.Llls_d:
    cmp     x0, #LOG_LEVEL_DEBUG
    b.ne    .Llls_t
    ADR_PAGE(x2, L_lvl_dbg)
    ADD_PAGEOFF(x2, L_lvl_dbg)
    mov     x0, #5
    b       .Llls_ret
.Llls_t:
    cmp     x0, #LOG_LEVEL_TRACE
    b.ne    .Llls_i
    ADR_PAGE(x2, L_lvl_trc)
    ADD_PAGEOFF(x2, L_lvl_trc)
    mov     x0, #5
    b       .Llls_ret
.Llls_i:
    ADR_PAGE(x2, L_lvl_info)
    ADD_PAGEOFF(x2, L_lvl_info)
    mov     x0, #4
.Llls_ret:
    str     x2, [x1]
    ret
FN_END mako_log_level_str

/* i64 mako_log_begin(MakoJsonWriter *w, u64 ts_ns, u64 level, const u8 *msg, u64 msg_len)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID.
 * Writes "ts=<ts_ns> level=<LVL> msg=\"<escaped>\"". */
FN_BEGIN mako_log_begin
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* lvl_ptr=[sp,#64] */
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* ts_ns */
    mov     x21, x2                     /* level */
    mov     x22, x3                     /* msg */
    mov     x23, x4                     /* msg_len */
    ADR_PAGE(x1, L_log_ts)
    ADD_PAGEOFF(x1, L_log_ts)
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llb_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Llb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_log_lvl)
    ADD_PAGEOFF(x1, L_log_lvl)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llb_ret
    mov     x0, x21
    add     x1, sp, #64
    bl      SYM(mako_log_level_str)
    mov     x2, x0
    mov     x0, x19
    ldr     x1, [sp, #64]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_log_msg)
    ADD_PAGEOFF(x1, L_log_msg)
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llb_ret
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_str)
.Llb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_log_begin

/* i64 mako_log_kv_u64(MakoJsonWriter *w, const u8 *key, u64 klen, u64 val)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Appends " <key>=<val>". */
FN_BEGIN mako_log_kv_u64
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x1, #32                     /* ' ' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Llku_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llku_ret
    mov     x0, x19
    mov     x1, #61                     /* '=' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Llku_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
.Llku_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_log_kv_u64

/* i64 mako_log_kv_str(MakoJsonWriter *w, const u8 *key, u64 klen, const u8 *val, u64 vlen)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID. Appends " <key>=\"<val>\"". */
FN_BEGIN mako_log_kv_str
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #32
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Llks_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llks_ret
    mov     x0, x19
    mov     x1, #61
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Llks_ret
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_str)
.Llks_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_log_kv_str

/* i64 mako_log_kv_hex64(MakoJsonWriter *w, const u8 *key, u64 klen, u64 val)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Appends " <key>=0x<16 hex digits>". */
FN_BEGIN mako_log_kv_hex64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* hex16=[sp,#48..63] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x1, #32
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Llkh_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llkh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_log_0x)
    ADD_PAGEOFF(x1, L_log_0x)
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Llkh_ret
    mov     x0, x22
    add     x1, sp, #48
    bl      SYM(mako_hex_encode_u64)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
.Llkh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_log_kv_hex64

/* i64 mako_log_flush(MakoJsonWriter *w, const IoVtable *vt)
 *   -> bytes written (>= 0), MAKO_ERR_BOUNDS, or MAKO_ERR_IO.
 * Appends '\n', emits buffer through IoVtable write(), and resets w->len to 0. */
FN_BEGIN mako_log_flush
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* vt */
    mov     x1, #10                     /* '\n' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Llf_ret
    mov     x0, x20                     /* vt */
    ldr     x1, [x19, #JSON_W_BUF]
    ldr     x2, [x19, #JSON_W_LEN]
    bl      SYM(mako_io_write)
    str     xzr, [x19, #JSON_W_LEN]
    cmp     x0, #0
    b.ge    .Llf_ret
    mov     x0, #MAKO_ERR_IO
.Llf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_log_flush
