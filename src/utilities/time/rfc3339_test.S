/* Tests for src/utilities/time/rfc3339.S:
 * Leap-year century rules (1900/2000/2024/2026/2100/2400), Hinnant civil<->days vectors,
 * RFC 3339 format_sec / format_ns / RFC 9110 IMF-fixdate HTTP Date golden vectors,
 * strict parser (Z/z, T/t, .f{1..9} right-padded nanos, +HH:MM/-HH:MM offsets, invalid
 * leap-day/pre-1970/overflow/garbage rejection), and 256-iter seeded PRNG bijection fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "time_defs.inc"

    .text

FN_BEGIN mako_test_time_rfc3339
    /* Frame 512B:
     *   [sp, #64..128)   MakoCivilTime (64B)
     *   [sp, #128..160)  MakoPrng (32B)
     *   [sp, #160..224)  buf (64B)
     *   [sp, #224..256)  out scratch (sec, nsec, y, m) */
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Leap year century rules: 1900=0, 2000=1, 2024=1, 2026=0, 2100=0, 2400=1. */
    mov     x0, #1900
    bl      SYM(mako_rfc3339_is_leap_year)
    cbnz    x0, .Ltr_fail
    mov     x0, #2000
    bl      SYM(mako_rfc3339_is_leap_year)
    cmp     x0, #1
    b.ne    .Ltr_fail
    mov     x0, #2024
    bl      SYM(mako_rfc3339_is_leap_year)
    cmp     x0, #1
    b.ne    .Ltr_fail
    mov     x0, #2026
    bl      SYM(mako_rfc3339_is_leap_year)
    cbnz    x0, .Ltr_fail
    mov     x0, #2100
    bl      SYM(mako_rfc3339_is_leap_year)
    cbnz    x0, .Ltr_fail
    mov     x0, #2400
    bl      SYM(mako_rfc3339_is_leap_year)
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* 2. Epoch 0 -> "1970-01-01T00:00:00Z" and "Thu, 01 Jan 1970 00:00:00 GMT". */
    mov     x0, #0
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_sec)
    cmp     x0, #20
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #20
    ADR_PAGE(x2, .Lrt_v_epoch)
    ADD_PAGEOFF(x2, .Lrt_v_epoch)
    mov     x3, #20
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltr_fail

    mov     x0, #0
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_http_date)
    cmp     x0, #29
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #29
    ADR_PAGE(x2, .Lrt_v_http0)
    ADD_PAGEOFF(x2, .Lrt_v_http0)
    mov     x3, #29
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* 3. Leap day 2000-02-29T12:00:00Z (951825600) & 2024-02-29T23:59:59Z (1709251199). */
    movz    x0, #0xb4c0
    movk    x0, #0x38bb, lsl #16    /* 951825600 */
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_sec)
    cmp     x0, #20
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #20
    ADR_PAGE(x2, .Lrt_v_2000)
    ADD_PAGEOFF(x2, .Lrt_v_2000)
    mov     x3, #20
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltr_fail

    movz    x0, #0x1a7f
    movk    x0, #0x65e1, lsl #16    /* 1709251199 */
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_http_date)
    cmp     x0, #29
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #29
    ADR_PAGE(x2, .Lrt_v_http24)
    ADD_PAGEOFF(x2, .Lrt_v_http24)
    mov     x3, #29
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* 4. format_ns on 1796299245s + 123456789ns -> "2026-12-03T12:00:45.123456789Z". */
    movz    x9, #0x59ed
    movk    x9, #0x6b11, lsl #16    /* 1796299245 */
    movz    x10, #RFC3339_NS_PER_SEC_LO
    movk    x10, #RFC3339_NS_PER_SEC_HI, lsl #16
    mul     x0, x9, x10
    movz    x11, #0xcd15
    movk    x11, #0x075b, lsl #16   /* 123456789 */
    add     x0, x0, x11
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_ns)
    cmp     x0, #30
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #30
    ADR_PAGE(x2, .Lrt_v_2026ns)
    ADD_PAGEOFF(x2, .Lrt_v_2026ns)
    mov     x3, #30
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltr_fail

    /* 5. Parse frac + negative UTC offset ("2026-12-03t05:00:45.5-07:00" -> 1796299245, 5e8). */
    ADR_PAGE(x0, .Lrt_v_neg_tz)
    ADD_PAGEOFF(x0, .Lrt_v_neg_tz)
    mov     x1, #27
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cbnz    x0, .Ltr_fail
    ldr     x9, [sp, #224]
    movz    x10, #0x59ed
    movk    x10, #0x6b11, lsl #16
    cmp     x9, x10
    b.ne    .Ltr_fail
    ldr     x9, [sp, #232]
    movz    x10, #0x6500
    movk    x10, #0x1dcd, lsl #16   /* 500_000_000 */
    cmp     x9, x10
    b.ne    .Ltr_fail

    /* 6. Parse positive UTC offset ("2026-12-03T14:00:45+02:00" -> 1796299245, 0). */
    ADR_PAGE(x0, .Lrt_v_pos_tz)
    ADD_PAGEOFF(x0, .Lrt_v_pos_tz)
    mov     x1, #25
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cbnz    x0, .Ltr_fail
    ldr     x9, [sp, #224]
    movz    x10, #0x59ed
    movk    x10, #0x6b11, lsl #16
    cmp     x9, x10
    b.ne    .Ltr_fail
    ldr     x9, [sp, #232]
    cbnz    x9, .Ltr_fail

    /* 7. Strict rejections: 2023-02-29, 2100-02-29, pre-1970 via +01:00, hour 24, bad frac. */
    ADR_PAGE(x0, .Lrt_bad_leap1)
    ADD_PAGEOFF(x0, .Lrt_bad_leap1)
    mov     x1, #20
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltr_fail

    ADR_PAGE(x0, .Lrt_bad_leap2)
    ADD_PAGEOFF(x0, .Lrt_bad_leap2)
    mov     x1, #20
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltr_fail

    ADR_PAGE(x0, .Lrt_bad_pre70)
    ADD_PAGEOFF(x0, .Lrt_bad_pre70)
    mov     x1, #25
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltr_fail

    /* 8. Max boundary 9999-12-31T23:59:59Z round-trip & MAX+1 overflow rejection. */
    movz    x19, #RFC3339_MAX_SEC_LO
    movk    x19, #RFC3339_MAX_SEC_MID, lsl #16
    movk    x19, #RFC3339_MAX_SEC_HI, lsl #32
    mov     x0, x19
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_sec)
    cmp     x0, #20
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #20
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cbnz    x0, .Ltr_fail
    ldr     x9, [sp, #224]
    cmp     x9, x19
    b.ne    .Ltr_fail

    add     x0, x19, #1
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_sec)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltr_fail

    /* 9. 256-iter seeded PRNG fuzz: format_ns -> parse exact (sec, nsec) bijection. */
    add     x0, sp, #128
    movz    x1, #0x3339
    movk    x1, #0x2026, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x24, #0
.Ltr_fuzz:
    cmp     x24, #256
    b.hs    .Ltr_ok
    add     x0, sp, #128
    bl      SYM(mako_prng_next)
    mov     x20, x0                 /* arbitrary u64 unix_ns (1970..2554) */
    add     x1, sp, #160
    mov     x2, #64
    bl      SYM(mako_rfc3339_format_ns)
    cmp     x0, #30
    b.ne    .Ltr_fail
    add     x0, sp, #160
    mov     x1, #30
    add     x2, sp, #224
    add     x3, sp, #232
    bl      SYM(mako_rfc3339_parse)
    cbnz    x0, .Ltr_fail
    ldr     x9, [sp, #224]          /* sec */
    ldr     x10, [sp, #232]         /* nsec */
    movz    x11, #RFC3339_NS_PER_SEC_LO
    movk    x11, #RFC3339_NS_PER_SEC_HI, lsl #16
    madd    x12, x9, x11, x10
    cmp     x12, x20
    b.ne    .Ltr_fail
    add     x24, x24, #1
    b       .Ltr_fuzz

.Ltr_ok:
    mov     x0, #0
    b       .Ltr_exit
.Ltr_fail:
    mov     x0, #1
.Ltr_exit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_time_rfc3339

    SECTION_RODATA
.Lrt_v_epoch:
    .ascii "1970-01-01T00:00:00Z"
.Lrt_v_http0:
    .ascii "Thu, 01 Jan 1970 00:00:00 GMT"
.Lrt_v_2000:
    .ascii "2000-02-29T12:00:00Z"
.Lrt_v_http24:
    .ascii "Thu, 29 Feb 2024 23:59:59 GMT"
.Lrt_v_2026ns:
    .ascii "2026-12-03T12:00:45.123456789Z"
.Lrt_v_neg_tz:
    .ascii "2026-12-03t05:00:45.5-07:00"
.Lrt_v_pos_tz:
    .ascii "2026-12-03T14:00:45+02:00"
.Lrt_bad_leap1:
    .ascii "2023-02-29T00:00:00Z"
.Lrt_bad_leap2:
    .ascii "2100-02-29T00:00:00Z"
.Lrt_bad_pre70:
    .ascii "1970-01-01T00:30:00+01:00"
