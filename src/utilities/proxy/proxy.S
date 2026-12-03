/* Trusted-proxy IPv4/CIDR matcher & right-to-left X-Forwarded-For resolver in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proxy_defs.inc"

.text

/* 1. i64 mako_proxy_parse_octet(const u8 *src, u64 pos, u64 len, u64 *next_pos_out)
 *      -> octet value in [0..255] or MAKO_ERR_INVALID.
 * Rejects empty, >3 digits, >255, and leading zeros ("00", "01"). Pure leaf function. */
FN_BEGIN mako_proxy_parse_octet
    cmp     x1, x2
    b.hs    .Lppo_inv
    ldrb    w8, [x0, x1]
    sub     w9, w8, #'0'
    cmp     w9, #10
    b.hs    .Lppo_inv
    add     x1, x1, #1
    cbnz    w9, .Lppo_more              /* '0' must not be followed by another digit */
    cmp     x1, x2
    b.hs    .Lppo_done
    ldrb    w10, [x0, x1]
    sub     w10, w10, #'0'
    cmp     w10, #10
    b.lo    .Lppo_inv
    b       .Lppo_done
.Lppo_more:
    /* Up to 2 more digits (max 3 total). Unrolled for O(1) exact Z3 proof. */
    cmp     x1, x2
    b.hs    .Lppo_done
    ldrb    w10, [x0, x1]
    sub     w10, w10, #'0'
    cmp     w10, #10
    b.hs    .Lppo_done
    mov     x11, #10
    mul     x9, x9, x11
    add     x9, x9, x10
    add     x1, x1, #1
    cmp     x1, x2
    b.hs    .Lppo_done
    ldrb    w10, [x0, x1]
    sub     w10, w10, #'0'
    cmp     w10, #10
    b.hs    .Lppo_done
    mul     x9, x9, x11
    add     x9, x9, x10
    add     x1, x1, #1
    cmp     x9, #255
    b.hi    .Lppo_inv
.Lppo_done:
    str     x1, [x3]
    mov     x0, x9
    ret
.Lppo_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proxy_parse_octet

/* 2. u64 mako_proxy_check_byte(const u8 *src, u64 pos, u64 len, u64 ch)
 *      -> 1 if pos < len && src[pos] == ch, else 0. Pure leaf helper. */
FN_BEGIN mako_proxy_check_byte
    cmp     x1, x2
    b.hs    .Lpcb_no
    ldrb    w8, [x0, x1]
    and     x3, x3, #0xff
    cmp     x8, x3
    cset    x0, eq
    ret
.Lpcb_no:
    mov     x0, #0
    ret
FN_END mako_proxy_check_byte

/* 3. i64 mako_proxy_parse_ipv4(const u8 *src, u64 len, u64 *ip_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID.
 * Parses canonical dotted-quad IPv4 into host-order u32 zero-extended in *ip_out. */
FN_BEGIN mako_proxy_parse_ipv4
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = pos cursor */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* ip_out */
    mov     x22, #0                     /* acc */
    mov     x23, #0                     /* pos */
    /* Octet 0 */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_proxy_parse_octet)
    cmp     x0, #0
    b.lt    .Lpi4_inv
    lsl     x22, x0, #24
    ldr     x23, [sp, #64]
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    mov     x3, #'.'
    bl      SYM(mako_proxy_check_byte)
    cbz     x0, .Lpi4_inv
    add     x23, x23, #1
    /* Octet 1 */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_proxy_parse_octet)
    cmp     x0, #0
    b.lt    .Lpi4_inv
    orr     x22, x22, x0, lsl #16
    ldr     x23, [sp, #64]
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    mov     x3, #'.'
    bl      SYM(mako_proxy_check_byte)
    cbz     x0, .Lpi4_inv
    add     x23, x23, #1
    /* Octet 2 */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_proxy_parse_octet)
    cmp     x0, #0
    b.lt    .Lpi4_inv
    orr     x22, x22, x0, lsl #8
    ldr     x23, [sp, #64]
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    mov     x3, #'.'
    bl      SYM(mako_proxy_check_byte)
    cbz     x0, .Lpi4_inv
    add     x23, x23, #1
    /* Octet 3 */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_proxy_parse_octet)
    cmp     x0, #0
    b.lt    .Lpi4_inv
    orr     x22, x22, x0
    ldr     x23, [sp, #64]
    cmp     x23, x20                    /* must consume entire slice */
    b.ne    .Lpi4_inv
    mov     x1, x22
    mov     x2, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpi4_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proxy_parse_ipv4

/* 4. i64 mako_proxy_find_slash(const u8 *src, u64 len) -> index of first '/' or MAKO_ERR_NOT_FOUND.
 * Pure leaf function. */
FN_BEGIN mako_proxy_find_slash
    mov     x2, #0
.Lpfs_loop:
    cmp     x2, x1
    b.hs    .Lpfs_nf
    ldrb    w8, [x0, x2]
    cmp     w8, #'/'
    b.eq    .Lpfs_hit
    add     x2, x2, #1
    b       .Lpfs_loop
.Lpfs_hit:
    mov     x0, x2
    ret
.Lpfs_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_proxy_find_slash

/* 5. i64 mako_proxy_parse_cidr(const u8 *src, u64 len, MakoIpv4Cidr *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID.
 * Parses "a.b.c.d/p" with p in [0..32]; stores canonical masked (net, mask). */
FN_BEGIN mako_proxy_parse_cidr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = ip_u64, [sp+56] = next_pos */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    bl      SYM(mako_proxy_find_slash)
    cmp     x0, #0
    b.lt    .Lpc_inv
    mov     x22, x0                     /* slash_idx */
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #48
    bl      SYM(mako_proxy_parse_ipv4)
    cbnz    x0, .Lpc_inv
    mov     x0, x19
    add     x1, x22, #1                 /* prefix starts right after '/' */
    mov     x2, x20
    add     x3, sp, #56
    bl      SYM(mako_proxy_parse_octet)
    cmp     x0, #0
    b.lt    .Lpc_inv
    cmp     x0, #32
    b.hi    .Lpc_inv
    ldr     x8, [sp, #56]
    cmp     x8, x20                     /* must consume entire string */
    b.ne    .Lpc_inv
    /* mask = (prefix == 0) ? 0 : ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) */
    cbz     x0, .Lpc_zero
    mov     x9, #32
    sub     x9, x9, x0                  /* shift in [0..31] */
    movz    x10, #0xffff
    movk    x10, #0xffff, lsl #16
    lsl     x10, x10, x9
    and     x10, x10, #0xffffffff
    b       .Lpc_store
.Lpc_zero:
    mov     x10, #0
.Lpc_store:
    ldr     x11, [sp, #48]
    and     x11, x11, x10               /* canonical network = ip & mask */
    mov     x1, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x11, [x1, #PROXY_CIDR_NET]
    str     x10, [x1, #PROXY_CIDR_MASK]
    mov     x0, #MAKO_OK
    ret
.Lpc_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proxy_parse_cidr

/* 6. void mako_proxy_init(MakoTrustedProxy *cfg) — zero CIDR count. */
FN_BEGIN mako_proxy_init
    str     xzr, [x0, #PROXY_COUNT]
    ret
FN_END mako_proxy_init

/* 7. i64 mako_proxy_add_cidr(MakoTrustedProxy *cfg, u64 net, u64 mask)
 *      -> MAKO_OK or MAKO_ERR_FULL. Appends canonicalized IPv4 CIDR. */
FN_BEGIN mako_proxy_add_cidr
    ldr     x8, [x0, #PROXY_COUNT]
    cmp     x8, #PROXY_MAX_CIDRS
    b.hs    .Lpac_full
    and     x2, x2, #0xffffffff
    and     x1, x1, x2
    lsl     x9, x8, #4                  /* i * 16 */
    add     x9, x9, #PROXY_CIDRS
    add     x10, x0, x9
    str     x1, [x10, #PROXY_CIDR_NET]
    str     x2, [x10, #PROXY_CIDR_MASK]
    add     x8, x8, #1
    str     x8, [x0, #PROXY_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lpac_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_proxy_add_cidr

/* 8. u64 mako_proxy_is_trusted(const MakoTrustedProxy *cfg, u64 ip)
 *      -> 1 if ip belongs to any configured CIDR, else 0. Pure leaf function. */
FN_BEGIN mako_proxy_is_trusted
    and     x1, x1, #0xffffffff
    ldr     x8, [x0, #PROXY_COUNT]
    cmp     x8, #PROXY_MAX_CIDRS
    mov     x9, #PROXY_MAX_CIDRS
    csel    x8, x9, x8, hi              /* cap count to PROXY_MAX_CIDRS */
    mov     x9, #0                      /* i = 0 */
.Lpit_loop:
    cmp     x9, x8
    b.hs    .Lpit_no
    lsl     x10, x9, #4
    add     x10, x10, #PROXY_CIDRS
    add     x11, x0, x10
    ldr     x12, [x11, #PROXY_CIDR_NET]
    ldr     x13, [x11, #PROXY_CIDR_MASK]
    and     x14, x1, x13
    and     x12, x12, x13
    cmp     x14, x12
    b.eq    .Lpit_yes
    add     x9, x9, #1
    b       .Lpit_loop
.Lpit_yes:
    mov     x0, #1
    ret
.Lpit_no:
    mov     x0, #0
    ret
FN_END mako_proxy_is_trusted

/* 9. u64 mako_proxy_prev_seg(const u8 *buf, u64 end, u64 *seg_start_out, u64 *seg_end_out)
 *      -> next_end (< end, strictly decreasing!) for right-to-left comma splitting.
 * Finds the rightmost comma-delimited entry ending at `end` (requires end > 0), trims
 * ASCII spaces/tabs from both sides, writes trimmed [seg_start, seg_end], and returns
 * the new cursor `next_end` (comma index if comma found, else 0). Pure leaf function. */
FN_BEGIN mako_proxy_prev_seg
    mov     x4, x1                      /* scan = end */
.Lpps_comma:
    cbz     x4, .Lpps_got_start
    sub     x5, x4, #1
    ldrb    w8, [x0, x5]
    cmp     w8, #','
    b.eq    .Lpps_hit_comma
    mov     x4, x5
    b       .Lpps_comma
.Lpps_hit_comma:
    mov     x6, x5                      /* next_end = comma_pos < end */
    b       .Lpps_trim_l
.Lpps_got_start:
    mov     x6, #0                      /* next_end = 0 < end */
.Lpps_trim_l:
    /* Trim leading spaces/tabs in [x4, x1) */
    cmp     x4, x1
    b.hs    .Lpps_done
    ldrb    w8, [x0, x4]
    cmp     w8, #' '
    b.eq    .Lpps_tl_inc
    cmp     w8, #'\t'
    b.ne    .Lpps_trim_r
.Lpps_tl_inc:
    add     x4, x4, #1
    b       .Lpps_trim_l
.Lpps_trim_r:
    /* Trim trailing spaces/tabs in [x4, x1) */
    cmp     x1, x4
    b.ls    .Lpps_done
    sub     x5, x1, #1
    ldrb    w8, [x0, x5]
    cmp     w8, #' '
    b.eq    .Lpps_tr_dec
    cmp     w8, #'\t'
    b.ne    .Lpps_done
.Lpps_tr_dec:
    mov     x1, x5
    b       .Lpps_trim_r
.Lpps_done:
    str     x4, [x2]
    str     x1, [x3]
    mov     x0, x6
    ret
FN_END mako_proxy_prev_seg

/* 10. i64 mako_proxy_forwarded_ip(const MakoTrustedProxy *cfg, const u8 *xff, u64 xff_len,
 *                                 u64 *ip_out)
 *       -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_INVALID.
 * Right-to-left scan skipping trusted proxies; returns first untrusted IP, or outermost
 * trusted IP if all hops are trusted (exact base/base trusted-proxy semantics). */
FN_BEGIN mako_proxy_forwarded_ip
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=seg_start, [sp+72]=seg_end, [sp+80]=parsed_ip */
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* xff */
    mov     x21, x2                     /* end cursor */
    mov     x22, x3                     /* ip_out */
    mov     x23, #0                     /* has_outermost_trusted */
    mov     x24, #0                     /* outermost_trusted_ip */
.Lpfi_loop:
    cbz     x21, .Lpfi_end
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_proxy_prev_seg)
    mov     x21, x0                     /* strictly < old x21 */
    ldr     x8, [sp, #64]               /* seg_start */
    ldr     x9, [sp, #72]               /* seg_end */
    cmp     x8, x9
    b.hs    .Lpfi_loop                  /* skip empty entry */
    add     x0, x20, x8
    sub     x1, x9, x8
    add     x2, sp, #80
    bl      SYM(mako_proxy_parse_ipv4)
    cbnz    x0, .Lpfi_inv
    mov     x0, x19
    ldr     x1, [sp, #80]
    bl      SYM(mako_proxy_is_trusted)
    cbz     x0, .Lpfi_untrusted
    mov     x23, #1
    ldr     x24, [sp, #80]
    b       .Lpfi_loop
.Lpfi_untrusted:
    ldr     x1, [sp, #80]
    mov     x2, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpfi_end:
    cbz     x23, .Lpfi_nf
    mov     x1, x24
    mov     x2, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpfi_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lpfi_ret
.Lpfi_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpfi_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_proxy_forwarded_ip

/* 11. i64 mako_proxy_try_client_ip(const MakoTrustedProxy *cfg, u64 peer_ip,
 *                                  const u8 *xff, u64 xff_len, u64 *ip_out)
 *       -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_INVALID.
 * Mirrors TrustedProxyConfig::try_client_ip. */
FN_BEGIN mako_proxy_try_client_ip
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp+56] = cand_ip */
    mov     x19, x0                     /* cfg */
    and     x20, x1, #0xffffffff        /* peer_ip */
    mov     x21, x2                     /* xff */
    mov     x22, x3                     /* xff_len */
    mov     x23, x4                     /* ip_out */
    mov     x1, x20
    bl      SYM(mako_proxy_is_trusted)
    cbz     x0, .Lptc_peer              /* untrusted peer: ignore forwarding header */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #56
    bl      SYM(mako_proxy_forwarded_ip)
    cbnz    x0, .Lptc_ret
    mov     x0, x19
    ldr     x1, [sp, #56]
    bl      SYM(mako_proxy_is_trusted)
    cbnz    x0, .Lptc_peer              /* all forwarded hops trusted -> direct peer */
    ldr     x1, [sp, #56]
    b       .Lptc_ok
.Lptc_peer:
    mov     x1, x20
.Lptc_ok:
    mov     x2, x23
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lptc_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proxy_try_client_ip

/* 12. u64 mako_proxy_client_ip(const MakoTrustedProxy *cfg, u64 peer_ip,
 *                              const u8 *xff, u64 xff_len) -> resolved IPv4.
 * Lenient mirror of TrustedProxyConfig::client_ip: falls back to peer_ip on error. */
FN_BEGIN mako_proxy_client_ip
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp+32] = out_ip */
    and     x19, x1, #0xffffffff
    mov     x1, x19
    add     x4, sp, #32
    bl      SYM(mako_proxy_try_client_ip)
    cbnz    x0, .Lpcl_fb
    ldr     x0, [sp, #32]
    b       .Lpcl_ret
.Lpcl_fb:
    mov     x0, x19
.Lpcl_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_proxy_client_ip
