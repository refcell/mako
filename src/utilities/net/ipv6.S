/* Zero-alloc RFC 4291/5952 IPv6 parser, canonical formatter, and /0..128 CIDR matcher. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* 1. i64 mako_ipv6_parse_hextet(const u8 *src, u64 off, u64 len, u64 *val_out, u64 *next_off)
 *      -> MAKO_OK (1..4 hex digits, val <= 0xFFFF, off < next_off <= len) or MAKO_ERR_INVALID.
 * Pure leaf. */
FN_BEGIN mako_ipv6_parse_hextet
    cmp     x1, x2
    b.hs    .Lv6_ph_inv
    mov     x5, x1                      /* i = off */
    mov     x6, #0                      /* acc = 0 */
    mov     x7, #0                      /* digits = 0 */
.Lv6_ph_loop:
    cmp     x5, x2
    b.hs    .Lv6_ph_done
    ldrb    w8, [x0, x5]
    sub     w9, w8, #'0'
    cmp     w9, #10
    b.lo    .Lv6_ph_dig
    orr     w10, w8, #0x20              /* fold ASCII uppercase to lowercase */
    sub     w9, w10, #'a'
    cmp     w9, #6
    b.hs    .Lv6_ph_done
    add     w9, w9, #10
.Lv6_ph_dig:
    cmp     x7, #4
    b.hs    .Lv6_ph_inv                 /* >4 hex digits in one hextet */
    lsl     x6, x6, #4
    orr     x6, x6, x9
    add     x7, x7, #1
    add     x5, x5, #1
    b       .Lv6_ph_loop
.Lv6_ph_done:
    cbz     x7, .Lv6_ph_inv
    str     x6, [x3]
    str     x5, [x4]
    mov     x0, #MAKO_OK
    ret
.Lv6_ph_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipv6_parse_hextet

/* 2. void mako_ipv6_store_hextets(const u16 *h, u8 *dst16) — pack 8 u16 -> 16 BE bytes. Leaf. */
FN_BEGIN mako_ipv6_store_hextets
    mov     x2, #0
.Lv6_sh_loop:
    cmp     x2, #8
    b.hs    .Lv6_sh_done
    ldrh    w3, [x0, x2, lsl #1]
    lsr     w4, w3, #8
    lsl     x5, x2, #1
    strb    w4, [x1, x5]
    add     x5, x5, #1
    strb    w3, [x1, x5]
    add     x2, x2, #1
    b       .Lv6_sh_loop
.Lv6_sh_done:
    ret
FN_END mako_ipv6_store_hextets

/* 3. void mako_ipv6_load_hextets(const u8 *src16, u16 *h) — unpack 16 BE bytes -> 8 u16. Leaf. */
FN_BEGIN mako_ipv6_load_hextets
    mov     x2, #0
.Lv6_lh_loop:
    cmp     x2, #8
    b.hs    .Lv6_lh_done
    lsl     x3, x2, #1
    ldrb    w4, [x0, x3]
    add     x3, x3, #1
    ldrb    w5, [x0, x3]
    lsl     w4, w4, #8
    orr     w4, w4, w5
    strh    w4, [x1, x2, lsl #1]
    add     x2, x2, #1
    b       .Lv6_lh_loop
.Lv6_lh_done:
    ret
FN_END mako_ipv6_load_hextets

/* 4a. i64 mako_ipv6_check_lead(const u8 *src, u64 len, u64 *pos_out, u64 *zpos_out)
 *      -> 1 (exact "::"), 0 (continue parsing at *pos_out), or MAKO_ERR_INVALID. Leaf. */
FN_BEGIN mako_ipv6_check_lead
    cbz     x1, .Lv6_cl_inv
    cmp     x1, #IPV6_MAX_STR
    b.hi    .Lv6_cl_inv
    ldrb    w4, [x0, #0]
    cmp     w4, #':'
    b.ne    .Lv6_cl_norm
    cmp     x1, #2
    b.lo    .Lv6_cl_inv                 /* lone ":" */
    ldrb    w5, [x0, #1]
    cmp     w5, #':'
    b.ne    .Lv6_cl_inv                 /* leading single ":" */
    mov     x6, #2
    str     x6, [x2]
    str     xzr, [x3]                   /* zpos = 0 */
    cmp     x1, #2
    b.eq    .Lv6_cl_allz                /* exact "::" */
    ldrb    w5, [x0, #2]
    cmp     w5, #':'
    b.eq    .Lv6_cl_inv                 /* ":::" invalid */
    mov     x0, #0
    ret
.Lv6_cl_allz:
    mov     x0, #1
    ret
.Lv6_cl_norm:
    str     xzr, [x2]                   /* pos = 0 */
    mov     x6, #8
    str     x6, [x3]                    /* zpos = 8 (none yet) */
    mov     x0, #0
    ret
.Lv6_cl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipv6_check_lead

/* 4b. i64 mako_ipv6_parse_sep(const u8 *src, u64 pos, u64 len, u64 cnt, u64 *pos_io, u64 *z_io)
 *      -> 1 (done at end or trailing "::"), 0 (more hextets follow), or MAKO_ERR_INVALID. Leaf. */
FN_BEGIN mako_ipv6_parse_sep
    cmp     x1, x2
    b.eq    .Lv6_ps_done
    b.hi    .Lv6_ps_inv
    ldrb    w6, [x0, x1]
    cmp     w6, #':'
    b.ne    .Lv6_ps_inv
    add     x1, x1, #1
    cmp     x1, x2
    b.hs    .Lv6_ps_inv                 /* trailing single ":" */
    ldrb    w6, [x0, x1]
    cmp     w6, #':'
    b.ne    .Lv6_ps_more
    /* Encountered "::" */
    ldr     x7, [x5]
    cmp     x7, #8
    b.ne    .Lv6_ps_inv                 /* duplicate "::" */
    str     x3, [x5]                    /* zpos = count */
    add     x1, x1, #1
    str     x1, [x4]
    cmp     x1, x2
    b.eq    .Lv6_ps_done                /* trailing "::" e.g. "fe80::" */
    ldrb    w6, [x0, x1]
    cmp     w6, #':'
    b.eq    .Lv6_ps_inv                 /* ":::" */
    mov     x0, #0
    ret
.Lv6_ps_more:
    str     x1, [x4]
    mov     x0, #0
    ret
.Lv6_ps_done:
    str     x1, [x4]
    mov     x0, #1
    ret
.Lv6_ps_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipv6_parse_sep

/* 4c. i64 mako_ipv6_expand(const u16 *raw, u64 count, u64 zpos, u16 *out8)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Expands compressed hextets into 8-hextet array. Leaf. */
FN_BEGIN mako_ipv6_expand
    cmp     x1, #8
    b.hi    .Lv6_ex_inv
    cmp     x2, #8
    b.eq    .Lv6_ex_no_z
    b.hi    .Lv6_ex_inv
    cmp     x2, x1
    b.hi    .Lv6_ex_inv
    cmp     x1, #8
    b.hs    .Lv6_ex_inv                 /* "::" must replace >= 1 zero group */
    /* Fill out8[0..7]: [0..zpos)=raw[0..zpos), [zpos..zpos+zeros)=0, rest=raw[zpos..count) */
    mov     x4, #8
    sub     x4, x4, x1                  /* zeros = 8 - count (>= 1) */
    add     x5, x2, x4                  /* right_start = zpos + zeros */
    mov     x6, #0                      /* i = 0..7 */
.Lv6_ex_loop:
    cmp     x6, #8
    b.hs    .Lv6_ex_ok
    cmp     x6, x2
    b.lo    .Lv6_ex_left
    cmp     x6, x5
    b.lo    .Lv6_ex_zero
    sub     x7, x6, x4                  /* src_idx = i - zeros */
    ldrh    w8, [x0, x7, lsl #1]
    strh    w8, [x3, x6, lsl #1]
    b       .Lv6_ex_nxt
.Lv6_ex_left:
    ldrh    w8, [x0, x6, lsl #1]
    strh    w8, [x3, x6, lsl #1]
    b       .Lv6_ex_nxt
.Lv6_ex_zero:
    strh    wzr, [x3, x6, lsl #1]
.Lv6_ex_nxt:
    add     x6, x6, #1
    b       .Lv6_ex_loop
.Lv6_ex_no_z:
    cmp     x1, #8
    b.ne    .Lv6_ex_inv
    mov     x6, #0
.Lv6_ex_cp:
    cmp     x6, #8
    b.hs    .Lv6_ex_ok
    ldrh    w8, [x0, x6, lsl #1]
    strh    w8, [x3, x6, lsl #1]
    add     x6, x6, #1
    b       .Lv6_ex_cp
.Lv6_ex_ok:
    mov     x0, #MAKO_OK
    ret
.Lv6_ex_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ipv6_expand

/* 5. i64 mako_ipv6_parse(const u8 *src, u64 len, u8 *dst16) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_ipv6_parse
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..63]=raw[8] u16, [sp+64..79]=out8[8] u16, [sp+80]=pos, [sp+88]=zpos, [sp+96]=val */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* dst16 */
    mov     x22, #0                     /* count = 0 */
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_ipv6_check_lead)
    cmp     x0, #0
    b.lt    .Lv6_pa_inv
    cbnz    x0, .Lv6_pa_exp             /* exact "::" -> count=0, zpos=0 */
.Lv6_pa_loop:
    cmp     x22, #8
    b.hs    .Lv6_pa_inv                 /* >8 hextets */
    mov     x0, x19
    ldr     x1, [sp, #80]               /* pos */
    mov     x2, x20                     /* len */
    add     x3, sp, #96                 /* &val */
    add     x4, sp, #80                 /* &pos */
    bl      SYM(mako_ipv6_parse_hextet)
    cbnz    x0, .Lv6_pa_inv
    ldr     x8, [sp, #96]
    add     x9, sp, #48
    strh    w8, [x9, x22, lsl #1]
    add     x22, x22, #1
    mov     x0, x19
    ldr     x1, [sp, #80]
    mov     x2, x20
    mov     x3, x22
    add     x4, sp, #80
    add     x5, sp, #88
    bl      SYM(mako_ipv6_parse_sep)
    cmp     x0, #0
    b.lt    .Lv6_pa_inv
    cbz     x0, .Lv6_pa_loop
.Lv6_pa_exp:
    add     x0, sp, #48                 /* raw */
    mov     x1, x22                     /* count */
    ldr     x2, [sp, #88]               /* zpos */
    add     x3, sp, #64                 /* out8 */
    bl      SYM(mako_ipv6_expand)
    cbnz    x0, .Lv6_pa_inv
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_ipv6_store_hextets)
    mov     x0, #MAKO_OK
    b       .Lv6_pa_ret
.Lv6_pa_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lv6_pa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_ipv6_parse

/* 6. void mako_ipv6_find_zero_run(const u16 *h, u64 *best_start, u64 *best_len)
 * RFC 5952 §4.2.2-4.2.3: longest run of >= 2 zero hextets (leftmost wins ties). Pure leaf. */
FN_BEGIN mako_ipv6_find_zero_run
    mov     x3, #8                      /* best_start = 8 (none) */
    mov     x4, #0                      /* best_len = 0 */
    mov     x5, #0                      /* cur_start = 0 */
    mov     x6, #0                      /* cur_len = 0 */
    mov     x7, #0                      /* i = 0..7 */
.Lv6_zr_loop:
    cmp     x7, #8
    b.hs    .Lv6_zr_done
    ldrh    w8, [x0, x7, lsl #1]
    cbnz    w8, .Lv6_zr_nz
    cbnz    x6, .Lv6_zr_inc
    mov     x5, x7
.Lv6_zr_inc:
    add     x6, x6, #1
    cmp     x6, #2
    b.lo    .Lv6_zr_nxt
    cmp     x6, x4
    b.ls    .Lv6_zr_nxt                 /* strict '>' keeps leftmost on tie */
    mov     x4, x6
    mov     x3, x5
    b       .Lv6_zr_nxt
.Lv6_zr_nz:
    mov     x6, #0
.Lv6_zr_nxt:
    add     x7, x7, #1
    b       .Lv6_zr_loop
.Lv6_zr_done:
    str     x3, [x1]
    str     x4, [x2]
    ret
FN_END mako_ipv6_find_zero_run

/* 7a. u64 mako_ipv6_fmt_hextets(const u16 *h, u64 zstart, u64 zlen, u8 *dst40) -> len (<= 39).
 * Formats 8 hextets in canonical RFC 5952 lowercase hex with "::" compression. Pure leaf. */
FN_BEGIN mako_ipv6_fmt_hextets
    mov     x4, #0                      /* out_len = 0 */
    mov     x5, #0                      /* i = 0..7 */
.Lv6_fh_loop:
    cmp     x5, #8
    b.hs    .Lv6_fh_done
    /* Check if i == zstart (and zlen >= 2) */
    cmp     x2, #2
    b.lo    .Lv6_fh_grp
    cmp     x5, x1
    b.ne    .Lv6_fh_grp
    mov     w6, #':'
    strb    w6, [x3, x4]
    add     x4, x4, #1
    strb    w6, [x3, x4]
    add     x4, x4, #1
    add     x5, x5, x2
    b       .Lv6_fh_loop
.Lv6_fh_grp:
    /* Write ':' separator if i > 0 and not immediately after "::" */
    cbz     x5, .Lv6_fh_val
    cmp     x2, #2
    b.lo    .Lv6_fh_sep
    add     x6, x1, x2
    cmp     x5, x6
    b.eq    .Lv6_fh_val
.Lv6_fh_sep:
    mov     w6, #':'
    strb    w6, [x3, x4]
    add     x4, x4, #1
.Lv6_fh_val:
    ldrh    w7, [x0, x5, lsl #1]
    /* Emit minimal lowercase hex digits (1..4) without leading zeros */
    mov     x8, #0                      /* started = 0 */
    mov     x9, #12                     /* shift = 12, 8, 4, 0 */
.Lv6_fh_nib:
    lsr     w10, w7, w9
    and     w10, w10, #0xF
    cbnz    w10, .Lv6_fh_emit
    cbnz    x8, .Lv6_fh_emit
    cbnz    x9, .Lv6_fh_nskip           /* always emit final shift==0 nibble */
.Lv6_fh_emit:
    mov     x8, #1
    cmp     w10, #10
    add     w11, w10, #'0'
    add     w12, w10, #('a' - 10)
    csel    w11, w11, w12, lo
    strb    w11, [x3, x4]
    add     x4, x4, #1
.Lv6_fh_nskip:
    cbz     x9, .Lv6_fh_gdone
    sub     x9, x9, #4
    b       .Lv6_fh_nib
.Lv6_fh_gdone:
    add     x5, x5, #1
    b       .Lv6_fh_loop
.Lv6_fh_done:
    mov     x0, x4
    ret
FN_END mako_ipv6_fmt_hextets

/* 7b. i64 mako_ipv6_format(const u8 *src16, u8 *dst, u64 cap) -> written_len or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ipv6_format
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..47]=h[8] u16, [sp+48]=zstart, [sp+56]=zlen, [sp+64..103]=tmp[40] */
    mov     x19, x1                     /* dst */
    mov     x20, x2                     /* cap */
    add     x1, sp, #32
    bl      SYM(mako_ipv6_load_hextets)
    add     x0, sp, #32
    add     x1, sp, #48
    add     x2, sp, #56
    bl      SYM(mako_ipv6_find_zero_run)
    add     x0, sp, #32
    ldr     x1, [sp, #48]
    ldr     x2, [sp, #56]
    add     x3, sp, #64
    bl      SYM(mako_ipv6_fmt_hextets)  /* x0 = len <= 39 */
    cmp     x0, x20
    b.hi    .Lv6_fm_bds
    mov     x20, x0                     /* save written_len */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x20
    b       .Lv6_fm_ret
.Lv6_fm_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lv6_fm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_ipv6_format

/* 8. u64 mako_ipv6_cidr_match(const u8 *addr16, const MakoIpv6Cidr *cidr) -> 1 | 0.
 * Constant-time exact /0..128 IPv6 prefix match. Pure leaf. */
FN_BEGIN mako_ipv6_cidr_match
    ldr     x2, [x1, #IPV6_CIDR_PREFIX]
    cmp     x2, #128
    b.hi    .Lv6_cm_no
    cbz     x2, .Lv6_cm_yes             /* /0 matches every IPv6 address */
    ldr     x3, [x0, #0]
    ldr     x4, [x1, #0]
    rev     x3, x3                      /* addr_hi BE64 */
    rev     x4, x4                      /* net_hi  BE64 */
    eor     x5, x3, x4                  /* diff_hi */
    cmp     x2, #64
    b.hi    .Lv6_cm_lo
    /* 1 <= prefix <= 64: top `prefix` bits of diff_hi must be 0 */
    mov     x6, #64
    sub     x6, x6, x2                  /* shift = 64 - prefix in [0, 63] */
    lsr     x5, x5, x6
    cmp     x5, #0
    cset    x0, eq
    ret
.Lv6_cm_lo:
    /* 65 <= prefix <= 128: diff_hi == 0 AND top (prefix - 64) bits of diff_lo == 0 */
    cbnz    x5, .Lv6_cm_no
    ldr     x3, [x0, #8]
    ldr     x4, [x1, #8]
    rev     x3, x3                      /* addr_lo BE64 */
    rev     x4, x4                      /* net_lo  BE64 */
    eor     x5, x3, x4                  /* diff_lo */
    mov     x6, #128
    sub     x6, x6, x2                  /* shift = 128 - prefix in [0, 63] */
    lsr     x5, x5, x6
    cmp     x5, #0
    cset    x0, eq
    ret
.Lv6_cm_yes:
    mov     x0, #1
    ret
.Lv6_cm_no:
    mov     x0, #0
    ret
FN_END mako_ipv6_cidr_match

/* 9. u64 mako_ipv6_is_v4_mapped(const u8 *addr16, u64 *ipv4_out) -> 1 | 0.
 * RFC 4291 §2.5.5.2: checks ::ffff:0:0/96 and extracts host-order 32-bit IPv4. Pure leaf. */
FN_BEGIN mako_ipv6_is_v4_mapped
    ldr     x2, [x0, #0]
    cbnz    x2, .Lv6_v4_no
    ldrh    w3, [x0, #8]
    cbnz    w3, .Lv6_v4_no
    ldrh    w4, [x0, #10]
    movz    w5, #0xFFFF
    cmp     w4, w5
    b.ne    .Lv6_v4_no
    ldr     w6, [x0, #12]
    rev     w6, w6
    str     x6, [x1]
    mov     x0, #1
    ret
.Lv6_v4_no:
    mov     x0, #0
    ret
FN_END mako_ipv6_is_v4_mapped
