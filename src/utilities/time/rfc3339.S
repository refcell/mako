/* Zero-libc UTC civil-calendar & RFC 3339 / RFC 9110 IMF-fixdate timestamp codec:
 * Howard Hinnant proleptic Gregorian civil<->days conversion (1970..9999, leap-year safe),
 * YYYY-MM-DDTHH:MM:SS[.nnnnnnnnn]Z and IMF-fixdate formatters, and strict RFC 3339 parser
 * with fractional nanoseconds and ±HH:MM UTC offset support. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "time_defs.inc"

    .text

/* 1. u64 mako_rfc3339_divmod(u64 x, u64 d, u64 *rem_out) -> quot (d != 0). Pure leaf. */
FN_BEGIN mako_rfc3339_divmod
    udiv    x3, x0, x1
    msub    x4, x3, x1, x0
    str     x4, [x2]
    mov     x0, x3
    ret
FN_END mako_rfc3339_divmod

/* 2. u64 mako_rfc3339_is_leap_year(u64 year) -> 0 | 1.
 * Gregorian rule: (y % 4 == 0) && ((y % 100 != 0) || ((y / 100) % 4 == 0)). */
FN_BEGIN mako_rfc3339_is_leap_year
    tst     x0, #3
    b.ne    .Lrly_no_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    mov     x1, #100
    add     x2, sp, #16
    bl      SYM(mako_rfc3339_divmod)
    ldr     x9, [sp, #16]           /* rem100 */
    cbnz    x9, .Lrly_yes
    tst     x0, #3                  /* (year / 100) % 4 == 0 */
    cset    x0, eq
    ldp     x29, x30, [sp], #32
    ret
.Lrly_yes:
    mov     x0, #1
    ldp     x29, x30, [sp], #32
    ret
.Lrly_no_leaf:
    mov     x0, #0
    ret
FN_END mako_rfc3339_is_leap_year

/* 3. u64 mako_rfc3339_days_in_month(u64 year, u64 month) -> 28..31, or 0 if invalid month. */
FN_BEGIN mako_rfc3339_days_in_month
    cbz     x1, .Lrdim_zero
    cmp     x1, #12
    b.hi    .Lrdim_zero
    cmp     x1, #2
    b.eq    .Lrdim_feb
    ADR_PAGE(x9, .Lrfc_mdays)
    ADD_PAGEOFF(x9, .Lrfc_mdays)
    sub     x10, x1, #1
    ldrb    w0, [x9, x10]
    ret
.Lrdim_feb:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_rfc3339_is_leap_year)
    add     x0, x0, #28
    ldp     x29, x30, [sp], #16
    ret
.Lrdim_zero:
    mov     x0, #0
    ret
FN_END mako_rfc3339_days_in_month

/* 4. void mako_rfc3339_doe_to_ydoy(u64 doe, u64 *yoe_out, u64 *doy_out).
 * Hinnant era day-of-era [0..146096] -> year-of-era [0..399] & day-of-year [0..365]. */
FN_BEGIN mako_rfc3339_doe_to_ydoy
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* doe */
    mov     x20, x1                 /* yoe_out */
    mov     x21, x2                 /* doy_out */

    mov     x1, #1460
    add     x2, sp, #64
    bl      SYM(mako_rfc3339_divmod)
    sub     x22, x19, x0            /* doe - doe/1460 */

    mov     x0, x19
    movz    x1, #36524
    add     x2, sp, #64
    bl      SYM(mako_rfc3339_divmod)
    add     x22, x22, x0            /* + doe/36524 */

    movz    x9, #0x3ab0
    movk    x9, #0x0002, lsl #16    /* 146096 */
    cmp     x19, x9
    cset    x10, eq
    sub     x0, x22, x10
    mov     x1, #365
    add     x2, sp, #64
    bl      SYM(mako_rfc3339_divmod)
    mov     x23, x0                 /* yoe in [0..399] */

    mov     x1, #100
    add     x2, sp, #64
    bl      SYM(mako_rfc3339_divmod)
    mov     x9, #365
    mul     x10, x23, x9
    add     x10, x10, x23, lsr #2
    sub     x10, x10, x0
    sub     x11, x19, x10           /* doy in [0..365] */

    mov     x12, x23
    mov     x13, x20
    mov     x14, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x12, [x13]
    str     x11, [x14]
    ret
FN_END mako_rfc3339_doe_to_ydoy

/* 5. void mako_rfc3339_doy_to_md(u64 doy, u64 *m_out, u64 *d_out).
 * Hinnant March-based day-of-year [0..365] -> civil month [1..12] & day [1..31]. */
FN_BEGIN mako_rfc3339_doy_to_md
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* doy */
    mov     x20, x1                 /* m_out */
    mov     x21, x2                 /* d_out */

    add     x0, x19, x19, lsl #2    /* 5 * doy */
    add     x0, x0, #2
    mov     x1, #153
    add     x2, sp, #48
    bl      SYM(mako_rfc3339_divmod)
    mov     x22, x0                 /* mp in [0..11] */

    mov     x9, #153
    mul     x0, x22, x9
    add     x0, x0, #2
    mov     x1, #5
    add     x2, sp, #48
    bl      SYM(mako_rfc3339_divmod)
    sub     x10, x19, x0
    add     x10, x10, #1            /* d in [1..31] */

    add     x11, x22, #3
    sub     x12, x22, #9
    cmp     x22, #10
    csel    x11, x11, x12, lo       /* m in [1..12] */

    mov     x13, x20
    mov     x14, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x11, [x13]
    str     x10, [x14]
    ret
FN_END mako_rfc3339_doy_to_md

/* 6. i64 mako_rfc3339_civil_from_days(u64 days, u64 *y_out, u64 *m_out, u64 *d_out)
 * -> MAKO_OK | MAKO_ERR_OVERFLOW. Converts days since 1970-01-01 (<= 2932896) to (Y, M, D). */
FN_BEGIN mako_rfc3339_civil_from_days
    movz    x9, #0xc0a0
    movk    x9, #0x002c, lsl #16    /* RFC3339_MAX_DAYS = 2932896 */
    cmp     x0, x9
    b.hi    .Lrcfd_ovf

    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                 /* y_out */
    mov     x20, x2                 /* m_out */
    mov     x21, x3                 /* d_out */

    movz    x9, #0xfa6c
    movk    x9, #0x000a, lsl #16    /* 719468 */
    add     x0, x0, x9
    movz    x1, #0x3ab1
    movk    x1, #0x0002, lsl #16    /* 146097 */
    add     x2, sp, #48             /* doe */
    bl      SYM(mako_rfc3339_divmod)
    mov     x22, x0                 /* era */

    ldr     x0, [sp, #48]           /* doe */
    add     x1, sp, #56             /* yoe */
    add     x2, sp, #64             /* doy */
    bl      SYM(mako_rfc3339_doe_to_ydoy)

    ldr     x0, [sp, #64]           /* doy */
    add     x1, sp, #48             /* m */
    add     x2, sp, #64             /* d */
    bl      SYM(mako_rfc3339_doy_to_md)

    ldr     x9, [sp, #56]           /* yoe */
    mov     x10, #400
    madd    x9, x22, x10, x9        /* y = era * 400 + yoe */
    ldr     x11, [sp, #48]          /* m */
    ldr     x12, [sp, #64]          /* d */
    cmp     x11, #2
    cinc    x9, x9, ls              /* if m <= 2: y += 1 */

    mov     x13, x19
    mov     x14, x20
    mov     x15, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x9, [x13]
    str     x11, [x14]
    str     x12, [x15]
    mov     x0, #MAKO_OK
    ret
.Lrcfd_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_rfc3339_civil_from_days

/* 7. i64 mako_rfc3339_days_from_civil(u64 year, u64 month, u64 day)
 * -> days since 1970-01-01 (<= 2932896) | MAKO_ERR_INVALID. */
FN_BEGIN mako_rfc3339_days_from_civil
    cmp     x0, #RFC3339_MIN_YEAR
    b.lo    .Lrdfc_inv_leaf
    movz    x9, #RFC3339_MAX_YEAR
    cmp     x0, x9
    b.hi    .Lrdfc_inv_leaf
    cbz     x1, .Lrdfc_inv_leaf
    cmp     x1, #12
    b.hi    .Lrdfc_inv_leaf
    cbz     x2, .Lrdfc_inv_leaf

    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* year */
    mov     x20, x1                 /* month */
    mov     x21, x2                 /* day */

    bl      SYM(mako_rfc3339_days_in_month)
    cmp     x21, x0
    b.hi    .Lrdfc_inv

    cmp     x20, #2
    cset    x9, ls
    sub     x0, x19, x9             /* y = year - (month <= 2) */
    mov     x1, #400
    add     x2, sp, #64             /* yoe */
    bl      SYM(mako_rfc3339_divmod)
    mov     x22, x0                 /* era */

    sub     x9, x20, #3
    add     x10, x20, #9
    cmp     x20, #2
    csel    x9, x9, x10, hi         /* mp in [0..11] */
    mov     x10, #153
    mul     x0, x9, x10
    add     x0, x0, #2
    mov     x1, #5
    add     x2, sp, #72
    bl      SYM(mako_rfc3339_divmod)
    add     x23, x0, x21
    sub     x23, x23, #1            /* doy */

    ldr     x24, [sp, #64]          /* yoe */
    mov     x0, x24
    mov     x1, #100
    add     x2, sp, #72
    bl      SYM(mako_rfc3339_divmod)
    mov     x9, #365
    mul     x10, x24, x9
    add     x10, x10, x24, lsr #2
    sub     x10, x10, x0
    add     x10, x10, x23           /* doe */

    movz    x11, #0x3ab1
    movk    x11, #0x0002, lsl #16   /* 146097 */
    madd    x0, x22, x11, x10
    movz    x12, #0xfa6c
    movk    x12, #0x000a, lsl #16   /* 719468 */
    sub     x0, x0, x12
    b       .Lrdfc_ret
.Lrdfc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrdfc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lrdfc_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_days_from_civil

/* 8. i64 mako_rfc3339_from_unix_sec(u64 unix_sec, u64 nsec, MakoCivilTime *out)
 * -> MAKO_OK | ERR_OVERFLOW | ERR_INVALID. */
FN_BEGIN mako_rfc3339_from_unix_sec
    movz    x9, #RFC3339_MAX_SEC_LO
    movk    x9, #RFC3339_MAX_SEC_MID, lsl #16
    movk    x9, #RFC3339_MAX_SEC_HI, lsl #32
    cmp     x0, x9
    b.hi    .Lrfus_ovf
    movz    x9, #RFC3339_NS_PER_SEC_LO
    movk    x9, #RFC3339_NS_PER_SEC_HI, lsl #16
    cmp     x1, x9
    b.hs    .Lrfus_inv

    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                 /* nsec */
    mov     x20, x2                 /* out */

    movz    x1, #RFC3339_SEC_PER_DAY_L
    movk    x1, #RFC3339_SEC_PER_DAY_H, lsl #16
    add     x2, sp, #64             /* sod */
    bl      SYM(mako_rfc3339_divmod)
    mov     x21, x0                 /* days */

    add     x1, sp, #72             /* y */
    add     x2, sp, #80             /* m */
    add     x3, sp, #88             /* d */
    bl      SYM(mako_rfc3339_civil_from_days)
    tbnz    x0, #63, .Lrfus_ret

    ldr     x0, [sp, #64]           /* sod */
    mov     x1, #3600
    add     x2, sp, #64             /* rem_h */
    bl      SYM(mako_rfc3339_divmod)
    mov     x22, x0                 /* hour */

    ldr     x0, [sp, #64]           /* rem_h */
    mov     x1, #60
    add     x2, sp, #64             /* sec */
    bl      SYM(mako_rfc3339_divmod)
    mov     x23, x0                 /* min */

    add     x0, x21, #4             /* 1970-01-01 = Thu (4) */
    mov     x1, #7
    add     x2, sp, #96             /* wday */
    bl      SYM(mako_rfc3339_divmod)

    ldr     x9, [sp, #72]           /* y */
    ldr     x10, [sp, #80]          /* m */
    ldr     x11, [sp, #88]          /* d */
    ldr     x12, [sp, #64]          /* sec */
    ldr     x13, [sp, #96]          /* wday */
    mov     x14, x22                /* hour */
    mov     x15, x23                /* min */
    mov     x16, x19                /* nsec */
    mov     x17, x20                /* out */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x9, [x17, #CIV_YEAR]
    str     x10, [x17, #CIV_MONTH]
    str     x11, [x17, #CIV_DAY]
    str     x14, [x17, #CIV_HOUR]
    str     x15, [x17, #CIV_MIN]
    str     x12, [x17, #CIV_SEC]
    str     x16, [x17, #CIV_NSEC]
    str     x13, [x17, #CIV_WDAY]
    mov     x0, #MAKO_OK
    ret
.Lrfus_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lrfus_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lrfus_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_from_unix_sec

/* 9. i64 mako_rfc3339_from_unix_ns(u64 unix_ns, MakoCivilTime *out) -> MAKO_OK. */
FN_BEGIN mako_rfc3339_from_unix_ns
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                 /* out */
    movz    x1, #RFC3339_NS_PER_SEC_LO
    movk    x1, #RFC3339_NS_PER_SEC_HI, lsl #16
    add     x2, sp, #32             /* nsec */
    bl      SYM(mako_rfc3339_divmod)
    ldr     x1, [sp, #32]
    mov     x2, x19
    bl      SYM(mako_rfc3339_from_unix_sec)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rfc3339_from_unix_ns

/* 10. i64 mako_rfc3339_to_unix_sec(const MakoCivilTime *ct, u64 *sec_out)
 * -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_rfc3339_to_unix_sec
    ldr     x9, [x0, #CIV_YEAR]
    ldr     x10, [x0, #CIV_MONTH]
    ldr     x11, [x0, #CIV_DAY]
    ldr     x12, [x0, #CIV_HOUR]
    ldr     x13, [x0, #CIV_MIN]
    ldr     x14, [x0, #CIV_SEC]
    ldr     x15, [x0, #CIV_NSEC]
    cmp     x12, #24
    b.hs    .Lrtus_inv_leaf
    cmp     x13, #60
    b.hs    .Lrtus_inv_leaf
    cmp     x14, #60
    b.hs    .Lrtus_inv_leaf
    movz    x16, #RFC3339_NS_PER_SEC_LO
    movk    x16, #RFC3339_NS_PER_SEC_HI, lsl #16
    cmp     x15, x16
    b.hs    .Lrtus_inv_leaf

    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                 /* sec_out */
    mov     x16, #3600
    mul     x20, x12, x16
    mov     x16, #60
    madd    x20, x13, x16, x20
    add     x20, x20, x14           /* sod in [0..86399] */

    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    bl      SYM(mako_rfc3339_days_from_civil)
    tbnz    x0, #63, .Lrtus_ret

    movz    x9, #RFC3339_SEC_PER_DAY_L
    movk    x9, #RFC3339_SEC_PER_DAY_H, lsl #16
    madd    x10, x0, x9, x20        /* unix_sec */
    mov     x11, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x10, [x11]
    mov     x0, #MAKO_OK
    ret
.Lrtus_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lrtus_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_to_unix_sec

/* 11. void mako_rfc3339_write_digits(u8 *dst, u64 val, u64 width).
 * Writes zero-padded width (1..9) ASCII decimal digits right-to-left. */
FN_BEGIN mako_rfc3339_write_digits
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* val */
    mov     x21, x2                 /* rem = width */
.Lrwd_loop:
    cbz     x21, .Lrwd_done
    sub     x21, x21, #1
    mov     x0, x20
    mov     x1, #10
    add     x2, sp, #48
    bl      SYM(mako_rfc3339_divmod)
    mov     x20, x0
    ldr     x9, [sp, #48]
    add     w9, w9, #'0'
    strb    w9, [x19, x21]
    b       .Lrwd_loop
.Lrwd_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rfc3339_write_digits

/* 12. void mako_rfc3339_format_core(const MakoCivilTime *ct, u8 *dst).
 * Writes exact 19 bytes "YYYY-MM-DDTHH:MM:SS" into dst[0..19). */
FN_BEGIN mako_rfc3339_format_core
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* ct */
    mov     x20, x1                 /* dst */

    mov     x0, x20
    ldr     x1, [x19, #CIV_YEAR]
    mov     x2, #4
    bl      SYM(mako_rfc3339_write_digits)
    mov     w9, #'-'
    strb    w9, [x20, #4]

    add     x0, x20, #5
    ldr     x1, [x19, #CIV_MONTH]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w9, #'-'
    strb    w9, [x20, #7]

    add     x0, x20, #8
    ldr     x1, [x19, #CIV_DAY]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w9, #'T'
    strb    w9, [x20, #10]

    add     x0, x20, #11
    ldr     x1, [x19, #CIV_HOUR]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w9, #':'
    strb    w9, [x20, #13]

    add     x0, x20, #14
    ldr     x1, [x19, #CIV_MIN]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w9, #':'
    strb    w9, [x20, #16]

    add     x0, x20, #17
    ldr     x1, [x19, #CIV_SEC]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rfc3339_format_core

/* 13. i64 mako_rfc3339_format_sec(u64 unix_sec, u8 *dst, u64 cap)
 * -> 20 | ERR_BOUNDS | ERR_OVERFLOW. Writes "YYYY-MM-DDTHH:MM:SSZ". */
FN_BEGIN mako_rfc3339_format_sec
    cmp     x2, #RFC3339_SEC_LEN
    b.lo    .Lrfs_bnds
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                 /* dst */

    mov     x1, #0
    add     x2, sp, #32             /* MakoCivilTime */
    bl      SYM(mako_rfc3339_from_unix_sec)
    tbnz    x0, #63, .Lrfs_ret

    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_rfc3339_format_core)
    mov     w9, #'Z'
    strb    w9, [x19, #19]
    mov     x0, #RFC3339_SEC_LEN
.Lrfs_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lrfs_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rfc3339_format_sec

/* 14. i64 mako_rfc3339_format_ns(u64 unix_ns, u8 *dst, u64 cap) -> 30 | ERR_BOUNDS.
 * Writes "YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ". */
FN_BEGIN mako_rfc3339_format_ns
    cmp     x2, #RFC3339_NS_LEN
    b.lo    .Lrfn_bnds
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                 /* dst */

    add     x1, sp, #32             /* MakoCivilTime */
    bl      SYM(mako_rfc3339_from_unix_ns)
    tbnz    x0, #63, .Lrfn_ret

    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_rfc3339_format_core)
    mov     w9, #'.'
    strb    w9, [x19, #19]
    add     x0, x19, #20
    ldr     x1, [sp, #32 + CIV_NSEC]
    mov     x2, #9
    bl      SYM(mako_rfc3339_write_digits)
    mov     w9, #'Z'
    strb    w9, [x19, #29]
    mov     x0, #RFC3339_NS_LEN
.Lrfn_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lrfn_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rfc3339_format_ns

/* 15. i64 mako_rfc3339_format_http_date(u64 unix_sec, u8 *dst, u64 cap)
 * -> 29 | ERR_BOUNDS | ERR_OVERFLOW. RFC 9110 IMF-fixdate ("Thu, 01 Jan 1970 00:00:00 GMT"). */
FN_BEGIN mako_rfc3339_format_http_date
    cmp     x2, #RFC3339_HTTP_LEN
    b.lo    .Lrfh_bnds
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                 /* dst */

    mov     x1, #0
    add     x2, sp, #32
    bl      SYM(mako_rfc3339_from_unix_sec)
    tbnz    x0, #63, .Lrfh_ret

    /* Weekday 3B + ", " */
    ldr     x9, [sp, #32 + CIV_WDAY]
    add     x10, x9, x9, lsl #1     /* wday * 3 */
    ADR_PAGE(x11, .Lrfc_wdays)
    ADD_PAGEOFF(x11, .Lrfc_wdays)
    add     x11, x11, x10
    ldrb    w12, [x11, #0]
    strb    w12, [x19, #0]
    ldrb    w12, [x11, #1]
    strb    w12, [x19, #1]
    ldrb    w12, [x11, #2]
    strb    w12, [x19, #2]
    mov     w12, #','
    strb    w12, [x19, #3]
    mov     w12, #' '
    strb    w12, [x19, #4]

    /* Day (2d) + ' ' + Month (3B) + ' ' */
    add     x0, x19, #5
    ldr     x1, [sp, #32 + CIV_DAY]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w12, #' '
    strb    w12, [x19, #7]

    ldr     x9, [sp, #32 + CIV_MONTH]
    sub     x9, x9, #1
    add     x10, x9, x9, lsl #1
    ADR_PAGE(x11, .Lrfc_months)
    ADD_PAGEOFF(x11, .Lrfc_months)
    add     x11, x11, x10
    ldrb    w12, [x11, #0]
    strb    w12, [x19, #8]
    ldrb    w12, [x11, #1]
    strb    w12, [x19, #9]
    ldrb    w12, [x11, #2]
    strb    w12, [x19, #10]
    mov     w12, #' '
    strb    w12, [x19, #11]

    /* Year (4d) + ' ' + HH:MM:SS + " GMT" */
    add     x0, x19, #12
    ldr     x1, [sp, #32 + CIV_YEAR]
    mov     x2, #4
    bl      SYM(mako_rfc3339_write_digits)
    mov     w12, #' '
    strb    w12, [x19, #16]
    add     x0, x19, #17
    ldr     x1, [sp, #32 + CIV_HOUR]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w12, #':'
    strb    w12, [x19, #19]
    add     x0, x19, #20
    ldr     x1, [sp, #32 + CIV_MIN]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w12, #':'
    strb    w12, [x19, #22]
    add     x0, x19, #23
    ldr     x1, [sp, #32 + CIV_SEC]
    mov     x2, #2
    bl      SYM(mako_rfc3339_write_digits)
    mov     w12, #' '
    strb    w12, [x19, #25]
    mov     w12, #'G'
    strb    w12, [x19, #26]
    mov     w12, #'M'
    strb    w12, [x19, #27]
    mov     w12, #'T'
    strb    w12, [x19, #28]
    mov     x0, #RFC3339_HTTP_LEN
.Lrfh_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lrfh_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rfc3339_format_http_date

/* 16. i64 mako_rfc3339_parse_digits(const u8 *src, u64 len, u64 *val_out)
 * -> MAKO_OK | ERR_INVALID. Parses exact len (1..9) ASCII decimal digits. Pure leaf. */
FN_BEGIN mako_rfc3339_parse_digits
    cbz     x1, .Lrpd_inv
    cmp     x1, #9
    b.hi    .Lrpd_inv
    mov     x3, #0                  /* acc */
    mov     x4, #0                  /* i */
.Lrpd_loop:
    cmp     x4, x1
    b.hs    .Lrpd_ok
    ldrb    w5, [x0, x4]
    sub     w5, w5, #'0'
    cmp     w5, #9
    b.hi    .Lrpd_inv
    add     x6, x3, x3, lsl #2      /* acc * 5 */
    add     x3, x5, x6, lsl #1      /* acc * 10 + digit */
    add     x4, x4, #1
    b       .Lrpd_loop
.Lrpd_ok:
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrpd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_parse_digits

/* 17. i64 mako_rfc3339_parse_frac_ns(const u8 *src, u64 len, u64 *nsec_out)
 * -> MAKO_OK | ERR_INVALID. Parses 1..9 fractional digits scaled to nanoseconds. Pure leaf. */
FN_BEGIN mako_rfc3339_parse_frac_ns
    cbz     x1, .Lrpf_inv
    cmp     x1, #9
    b.hi    .Lrpf_inv
    mov     x3, #0                  /* acc */
    mov     x4, #0                  /* i */
.Lrpf_dig:
    cmp     x4, x1
    b.hs    .Lrpf_pad
    ldrb    w5, [x0, x4]
    sub     w5, w5, #'0'
    cmp     w5, #9
    b.hi    .Lrpf_inv
    add     x6, x3, x3, lsl #2
    add     x3, x5, x6, lsl #1
    add     x4, x4, #1
    b       .Lrpf_dig
.Lrpf_pad:
    cmp     x4, #9
    b.hs    .Lrpf_ok
    add     x6, x3, x3, lsl #2
    lsl     x3, x6, #1              /* acc *= 10 */
    add     x4, x4, #1
    b       .Lrpf_pad
.Lrpf_ok:
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrpf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_parse_frac_ns

/* 18. i64 mako_rfc3339_parse_tz(const u8 *src, u64 rem, i64 *off_sec_out)
 * -> MAKO_OK | ERR_INVALID. Accepts 'Z'/'z' (1B) or ('+'|'-')HH:MM (6B). */
FN_BEGIN mako_rfc3339_parse_tz
    cmp     x1, #1
    b.eq    .Lrpt_z
    cmp     x1, #6
    b.ne    .Lrpt_inv_leaf
    ldrb    w9, [x0, #0]
    cmp     w9, #'+'
    b.eq    .Lrpt_off
    cmp     w9, #'-'
    b.ne    .Lrpt_inv_leaf
.Lrpt_off:
    ldrb    w10, [x0, #3]
    cmp     w10, #':'
    b.ne    .Lrpt_inv_leaf

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* src */
    mov     x20, x2                 /* off_sec_out */
    mov     x21, x9                 /* '+' | '-' */

    add     x0, x19, #1
    mov     x1, #2
    add     x2, sp, #48             /* hh */
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrpt_ret
    add     x0, x19, #4
    mov     x1, #2
    add     x2, sp, #56             /* mm */
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrpt_ret

    ldr     x9, [sp, #48]
    ldr     x10, [sp, #56]
    cmp     x9, #24
    b.hs    .Lrpt_inv
    cmp     x10, #60
    b.hs    .Lrpt_inv
    mov     x11, #3600
    mul     x12, x9, x11
    mov     x11, #60
    madd    x12, x10, x11, x12      /* mag <= 86340 */
    neg     x13, x12
    cmp     x21, #'-'
    csel    x12, x13, x12, eq
    mov     x14, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x12, [x14]
    mov     x0, #MAKO_OK
    ret
.Lrpt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrpt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrpt_z:
    ldrb    w9, [x0, #0]
    orr     w9, w9, #0x20
    cmp     w9, #'z'
    b.ne    .Lrpt_inv_leaf
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrpt_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_parse_tz

/* 19. i64 mako_rfc3339_parse_hms(const u8 *src, MakoCivilTime *ct)
 * -> MAKO_OK | ERR_INVALID. Parses 19B "YYYY-MM-DD[Tt]HH:MM:SS" into ct. */
FN_BEGIN mako_rfc3339_parse_hms
    ldrb    w9, [x0, #4]
    cmp     w9, #'-'
    b.ne    .Lrph_inv_leaf
    ldrb    w9, [x0, #7]
    cmp     w9, #'-'
    b.ne    .Lrph_inv_leaf
    ldrb    w9, [x0, #10]
    orr     w9, w9, #0x20
    cmp     w9, #'t'
    b.ne    .Lrph_inv_leaf
    ldrb    w9, [x0, #13]
    cmp     w9, #':'
    b.ne    .Lrph_inv_leaf
    ldrb    w9, [x0, #16]
    cmp     w9, #':'
    b.ne    .Lrph_inv_leaf

    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* src */
    mov     x20, x1                 /* ct */

    mov     x1, #4
    add     x2, x20, #CIV_YEAR
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrph_ret
    add     x0, x19, #5
    mov     x1, #2
    add     x2, x20, #CIV_MONTH
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrph_ret
    add     x0, x19, #8
    mov     x1, #2
    add     x2, x20, #CIV_DAY
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrph_ret
    add     x0, x19, #11
    mov     x1, #2
    add     x2, x20, #CIV_HOUR
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrph_ret
    add     x0, x19, #14
    mov     x1, #2
    add     x2, x20, #CIV_MIN
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrph_ret
    add     x0, x19, #17
    mov     x1, #2
    add     x2, x20, #CIV_SEC
    bl      SYM(mako_rfc3339_parse_digits)
    tbnz    x0, #63, .Lrph_ret
    str     xzr, [x20, #CIV_NSEC]
    str     xzr, [x20, #CIV_WDAY]
    mov     x0, #MAKO_OK
.Lrph_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lrph_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_parse_hms

/* 20. i64 mako_rfc3339_parse(const u8 *src, u64 len, u64 *sec_out, u64 *nsec_out)
 * -> MAKO_OK | ERR_INVALID. Strict RFC 3339 timestamp parser with optional .f{1..9} & TZ. */
FN_BEGIN mako_rfc3339_parse
    cmp     x1, #RFC3339_SEC_LEN
    b.lo    .Lrp_inv_leaf
    cmp     x1, #RFC3339_MAX_PARSE_LEN
    b.hi    .Lrp_inv_leaf

    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* src */
    mov     x20, x1                 /* len */
    mov     x21, x2                 /* sec_out */
    mov     x22, x3                 /* nsec_out */

    add     x1, sp, #64             /* MakoCivilTime [64..128) */
    bl      SYM(mako_rfc3339_parse_hms)
    tbnz    x0, #63, .Lrp_ret

    mov     x23, #19                /* pos */
    mov     x24, #0                 /* nsec */
    ldrb    w9, [x19, x23]
    cmp     w9, #'.'
    b.ne    .Lrp_tz
    add     x23, x23, #1            /* frac start = 20 */
    mov     x9, x23
.Lrp_fscan:
    cmp     x9, x20
    b.hs    .Lrp_inv
    ldrb    w10, [x19, x9]
    sub     w10, w10, #'0'
    cmp     w10, #9
    b.hi    .Lrp_fdone
    add     x9, x9, #1
    b       .Lrp_fscan
.Lrp_fdone:
    add     x0, x19, x23
    sub     x1, x9, x23
    mov     x23, x9
    add     x2, sp, #128            /* nsec tmp */
    bl      SYM(mako_rfc3339_parse_frac_ns)
    tbnz    x0, #63, .Lrp_ret
    ldr     x24, [sp, #128]
    str     x24, [sp, #64 + CIV_NSEC]

.Lrp_tz:
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #128            /* signed tz_off_sec */
    bl      SYM(mako_rfc3339_parse_tz)
    tbnz    x0, #63, .Lrp_ret

    add     x0, sp, #64
    add     x1, sp, #136            /* local_sec */
    bl      SYM(mako_rfc3339_to_unix_sec)
    tbnz    x0, #63, .Lrp_ret

    ldr     x9, [sp, #136]          /* local_sec <= MAX_SEC */
    ldr     x10, [sp, #128]         /* signed off_sec in [-86340, 86340] */
    tbnz    x10, #63, .Lrp_neg_tz
    cmp     x9, x10
    b.lo    .Lrp_inv
    sub     x9, x9, x10
    b       .Lrp_ok
.Lrp_neg_tz:
    neg     x10, x10                /* abs_off */
    movz    x11, #RFC3339_MAX_SEC_LO
    movk    x11, #RFC3339_MAX_SEC_MID, lsl #16
    movk    x11, #RFC3339_MAX_SEC_HI, lsl #32
    sub     x11, x11, x10
    cmp     x9, x11
    b.hi    .Lrp_inv
    add     x9, x9, x10

.Lrp_ok:
    mov     x10, x24
    mov     x11, x21
    mov     x12, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    str     x9, [x11]
    str     x10, [x12]
    mov     x0, #MAKO_OK
    ret
.Lrp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lrp_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rfc3339_parse

    SECTION_RODATA
.Lrfc_mdays:
    .byte 31,28,31,30,31,30,31,31,30,31,30,31
.Lrfc_wdays:
    .ascii "SunMonTueWedThuFriSat"
.Lrfc_months:
    .ascii "JanFebMarAprMayJunJulAugSepOctNovDec"
