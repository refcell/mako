/* Zero-alloc RFC 1035 DNS wire query encoder & A-record (IPv4) response parser in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* 1. u64 mako_dns_is_label_char(u64 ch) -> 1 iff [A-Za-z0-9_-]. Pure leaf. */
FN_BEGIN mako_dns_is_label_char
    sub     x1, x0, #'A'
    cmp     x1, #26
    b.lo    .Ldn_lc_yes
    sub     x1, x0, #'a'
    cmp     x1, #26
    b.lo    .Ldn_lc_yes
    sub     x1, x0, #'0'
    cmp     x1, #10
    b.lo    .Ldn_lc_yes
    cmp     x0, #'-'
    b.eq    .Ldn_lc_yes
    cmp     x0, #'_'
    b.eq    .Ldn_lc_yes
    mov     x0, #0
    ret
.Ldn_lc_yes:
    mov     x0, #1
    ret
FN_END mako_dns_is_label_char

/* 2. i64 mako_dns_encode_name(const u8 *host, u64 hlen, u8 *dst, u64 cap)
 *      -> wire length (<= hlen + 2) or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS.
 * Encodes ASCII hostname ("mainnet.base.org") into RFC 1035 length-prefixed labels + 0x00.
 * Pure leaf. */
FN_BEGIN mako_dns_encode_name
    cbz     x1, .Ldn_en_inv
    cmp     x1, #DNS_MAX_NAME_LEN
    b.hi    .Ldn_en_inv
    /* Strip single optional trailing '.' */
    sub     x4, x1, #1
    ldrb    w5, [x0, x4]
    cmp     w5, #'.'
    csel    x1, x4, x1, eq
    cbz     x1, .Ldn_en_inv
    add     x4, x1, #2                  /* exact wire len = hlen + 2 */
    cmp     x4, x3
    b.hi    .Ldn_en_bds
    mov     x5, #0                      /* src index */
    mov     x6, #0                      /* dst len-byte pos for current label */
    mov     x7, #1                      /* dst write pos */
    mov     x8, #0                      /* current label length */
.Ldn_en_loop:
    cmp     x5, x1
    b.hs    .Ldn_en_fin
    ldrb    w9, [x0, x5]
    cmp     w9, #'.'
    b.eq    .Ldn_en_dot
    cmp     x8, #DNS_MAX_LABEL
    b.hs    .Ldn_en_inv
    /* Inline RFC 1035/1123 label char check [A-Za-z0-9_-] */
    sub     w10, w9, #'A'
    cmp     w10, #26
    b.lo    .Ldn_en_okc
    sub     w10, w9, #'a'
    cmp     w10, #26
    b.lo    .Ldn_en_okc
    sub     w10, w9, #'0'
    cmp     w10, #10
    b.lo    .Ldn_en_okc
    cmp     w9, #'-'
    b.eq    .Ldn_en_okc
    cmp     w9, #'_'
    b.ne    .Ldn_en_inv
.Ldn_en_okc:
    strb    w9, [x2, x7]
    add     x7, x7, #1
    add     x8, x8, #1
    add     x5, x5, #1
    b       .Ldn_en_loop
.Ldn_en_dot:
    cbz     x8, .Ldn_en_inv             /* empty label (leading '.' or '..') */
    strb    w8, [x2, x6]                /* patch label length */
    mov     x6, x7                      /* next label length slot */
    add     x7, x7, #1
    mov     x8, #0
    add     x5, x5, #1
    b       .Ldn_en_loop
.Ldn_en_fin:
    cbz     x8, .Ldn_en_inv             /* trailing empty label */
    strb    w8, [x2, x6]                /* patch final label length */
    strb    wzr, [x2, x7]               /* root zero label */
    add     x0, x7, #1
    ret
.Ldn_en_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ldn_en_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_dns_encode_name

/* 3. i64 mako_dns_build_query(u8 *dst, u64 cap, u64 tx_id, const u8 *host, u64 hlen, u64 qtype)
 *      -> total wire query bytes (16 + name_len) or err. */
FN_BEGIN mako_dns_build_query
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* cap */
    mov     x21, x2                     /* tx_id */
    mov     x22, x5                     /* qtype */
    cbz     x22, .Ldn_bq_inv
    movz    x8, #65535
    cmp     x22, x8
    b.hi    .Ldn_bq_inv
    cmp     x20, #18                    /* 12 hdr + min 2 name + 4 qtail */
    b.lo    .Ldn_bq_bds
    /* Encode QNAME at dst + 12 with cap - 16 */
    mov     x0, x3                      /* host */
    mov     x1, x4                      /* hlen */
    add     x2, x19, #DNS_HDR_SIZE
    sub     x3, x20, #16
    bl      SYM(mako_dns_encode_name)
    cmp     x0, #0
    b.lt    .Ldn_bq_ret
    /* Write 12B big-endian header & 4B QTYPE/QCLASS AFTER epilogue ldp restores */
    mov     x1, x19                     /* dst */
    mov     x2, x21                     /* tx_id */
    mov     x3, x22                     /* qtype */
    add     x4, x0, #DNS_HDR_SIZE       /* qtail_off */
    add     x0, x4, #4                  /* total_len */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    /* Header bytes 0..11 */
    lsr     x8, x2, #8
    strb    w8, [x1, #0]
    strb    w2, [x1, #1]                /* ID */
    mov     w8, #1
    strb    w8, [x1, #2]                /* FLAGS hi = 0x01 (RD=1) */
    strb    wzr, [x1, #3]               /* FLAGS lo = 0x00 */
    strb    wzr, [x1, #4]
    strb    w8, [x1, #5]                /* QDCOUNT = 1 */
    strb    wzr, [x1, #6]
    strb    wzr, [x1, #7]               /* ANCOUNT = 0 */
    strb    wzr, [x1, #8]
    strb    wzr, [x1, #9]               /* NSCOUNT = 0 */
    strb    wzr, [x1, #10]
    strb    wzr, [x1, #11]              /* ARCOUNT = 0 */
    /* Question tail: QTYPE (BE16), QCLASS = 1 (BE16) */
    add     x5, x1, x4
    lsr     x8, x3, #8
    strb    w8, [x5, #0]
    strb    w3, [x5, #1]
    strb    wzr, [x5, #2]
    mov     w8, #DNS_CLASS_IN
    strb    w8, [x5, #3]
    ret
.Ldn_bq_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Ldn_bq_ret
.Ldn_bq_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldn_bq_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_dns_build_query

/* 4. i64 mako_dns_skip_name(const u8 *pkt, u64 plen, u64 off)
 *      -> wire offset immediately past name (strictly > off, <= plen) or MAKO_ERR_INVALID.
 * Guards against compression-pointer loops via strict prior-offset check & jump cap. Leaf. */
FN_BEGIN mako_dns_skip_name
    cmp     x1, #DNS_MAX_PKT
    b.hi    .Ldn_sn_inv
    cmp     x2, x1
    b.hs    .Ldn_sn_inv
    mov     x3, x2                      /* cur */
    mov     x4, #0                      /* jumped = 0 */
    mov     x5, #0                      /* wire_end (set on first pointer) */
    mov     x6, #0                      /* steps <= plen */
    mov     x7, #0                      /* jumps <= DNS_MAX_JUMPS */
.Ldn_sn_loop:
    cmp     x3, x1
    b.hs    .Ldn_sn_inv
    cmp     x6, x1
    b.hs    .Ldn_sn_inv                 /* total steps exceeded packet length -> cycle */
    add     x6, x6, #1
    ldrb    w8, [x0, x3]
    cbz     w8, .Ldn_sn_end             /* root label 0x00 */
    and     w9, w8, #0xC0
    cmp     w9, #0xC0
    b.eq    .Ldn_sn_ptr
    cbnz    w9, .Ldn_sn_inv             /* reserved label type 0x40 / 0x80 */
    /* Normal label: len in 1..63 */
    add     x9, x3, #1
    add     x9, x9, x8
    cmp     x9, x1
    b.hi    .Ldn_sn_inv                 /* label exceeds packet */
    mov     x3, x9
    b       .Ldn_sn_loop
.Ldn_sn_ptr:
    add     x9, x3, #2
    cmp     x9, x1
    b.hi    .Ldn_sn_inv                 /* truncated 2-byte pointer */
    cmp     x7, #DNS_MAX_JUMPS
    b.hs    .Ldn_sn_inv                 /* too many compression jumps */
    add     x7, x7, #1
    cbnz    x4, .Ldn_sn_ptr_go
    mov     x5, x9                      /* first pointer fixes wire_end = cur + 2 */
    mov     x4, #1
.Ldn_sn_ptr_go:
    and     w10, w8, #0x3F
    add     x12, x3, #1
    ldrb    w11, [x0, x12]
    lsl     x10, x10, #8
    orr     x10, x10, x11               /* pointer target offset */
    cmp     x10, x3
    b.hs    .Ldn_sn_inv                 /* RFC 1035 §4.1.4: must point strictly backward */
    mov     x3, x10
    b       .Ldn_sn_loop
.Ldn_sn_end:
    add     x8, x3, #1
    cmp     x4, #0
    csel    x0, x5, x8, ne              /* if jumped, wire_end; else cur + 1 */
    ret
.Ldn_sn_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_dns_skip_name

/* 5a. i64 mako_dns_read_rr_fields(const u8 *pkt, u64 plen, u64 ro,
 *                                 u64 *next_off, u64 *ipv4_out, u64 *ttl_out)
 *      -> 1 (A record), 0 (other RR), or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_dns_read_rr_fields
    cmp     x1, #DNS_MAX_PKT
    b.hi    .Ldn_rf_inv
    cmp     x2, x1
    b.hi    .Ldn_rf_inv
    add     x8, x2, #10                 /* rdata_off = ro + 10 */
    cmp     x8, x1
    b.hi    .Ldn_rf_inv
    add     x9, x0, x2                  /* &pkt[ro] */
    ldrb    w10, [x9, #0]
    ldrb    w11, [x9, #1]
    lsl     w10, w10, #8
    orr     w10, w10, w11               /* type */
    ldrb    w11, [x9, #2]
    ldrb    w12, [x9, #3]
    lsl     w11, w11, #8
    orr     w11, w11, w12               /* class */
    ldrb    w12, [x9, #8]
    ldrb    w13, [x9, #9]
    lsl     w12, w12, #8
    orr     w12, w12, w13               /* rdlength */
    add     x14, x8, x12                /* next_rr = ro + 10 + rdlen */
    cmp     x14, x1
    b.hi    .Ldn_rf_inv
    cmp     w10, #DNS_TYPE_A
    b.ne    .Ldn_rf_skip
    cmp     w11, #DNS_CLASS_IN
    b.ne    .Ldn_rf_skip
    cmp     w12, #4
    b.ne    .Ldn_rf_skip
    ldr     w10, [x9, #4]
    rev     w10, w10                    /* ttl */
    ldrb    w11, [x9, #10]
    ldrb    w12, [x9, #11]
    ldrb    w13, [x9, #12]
    ldrb    w15, [x9, #13]
    lsl     w11, w11, #24
    orr     w11, w11, w12, lsl #16
    orr     w11, w11, w13, lsl #8
    orr     w11, w11, w15               /* ipv4 packed */
    str     x14, [x3]
    str     x11, [x4]
    str     x10, [x5]
    mov     x0, #1
    ret
.Ldn_rf_skip:
    str     x14, [x3]
    mov     x0, #0
    ret
.Ldn_rf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_dns_read_rr_fields

/* 5b. i64 mako_dns_parse_rr_step(const u8 *pkt, u64 plen, u64 off,
 *                                u64 *next_off, u64 *ipv4_out, u64 *ttl_out)
 *      -> 1 (IPv4 A record parsed), 0 (other RR skipped), or MAKO_ERR_INVALID. */
FN_BEGIN mako_dns_parse_rr_step
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* pkt */
    mov     x20, x1                     /* plen */
    mov     x21, x3                     /* next_off */
    mov     x22, x4                     /* ipv4_out */
    mov     x23, x5                     /* ttl_out */
    cmp     x20, #DNS_MAX_PKT
    b.hi    .Ldn_rr_inv
    bl      SYM(mako_dns_skip_name)
    cmp     x0, #0
    b.lt    .Ldn_rr_inv
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_dns_read_rr_fields)
    b       .Ldn_rr_ret
.Ldn_rr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldn_rr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_dns_parse_rr_step

/* 6. i64 mako_dns_parse_hdr(const u8 *pkt, u64 plen, u64 expected_id,
 *                           u64 *ancount_out, u64 *q_end_out, u64 *rcode_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_dns_parse_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* pkt */
    mov     x20, x1                     /* plen */
    mov     x21, x3                     /* ancount_out */
    mov     x22, x4                     /* q_end_out */
    mov     x23, x5                     /* rcode_out */
    cmp     x20, #DNS_HDR_SIZE
    b.lo    .Ldn_ph_inv
    cmp     x20, #DNS_MAX_PKT
    b.hi    .Ldn_ph_inv
    /* Check ID == expected_id */
    ldrb    w8, [x19, #0]
    ldrb    w9, [x19, #1]
    lsl     w8, w8, #8
    orr     w8, w8, w9
    and     x10, x2, #0xFFFF
    cmp     x8, x10
    b.ne    .Ldn_ph_inv
    /* Check FLAGS: QR==1 (bit 7 of byte 2), TC==0 (bit 1 of byte 2) */
    ldrb    w8, [x19, #2]
    tbz     w8, #7, .Ldn_ph_inv         /* not a response */
    tbnz    w8, #1, .Ldn_ph_inv         /* truncated UDP packet */
    ldrb    w9, [x19, #3]
    and     x24, x9, #0x0F              /* rcode = low 4 bits */
    /* Check QDCOUNT == 1 */
    ldrb    w8, [x19, #4]
    ldrb    w9, [x19, #5]
    lsl     w8, w8, #8
    orr     w8, w8, w9
    cmp     w8, #1
    b.ne    .Ldn_ph_inv
    /* Skip QNAME at offset 12, then 4B QTYPE/QCLASS */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #DNS_HDR_SIZE
    bl      SYM(mako_dns_skip_name)
    cmp     x0, #0
    b.lt    .Ldn_ph_inv
    add     x8, x0, #4                  /* q_end */
    cmp     x8, x20
    b.hi    .Ldn_ph_inv
    ldrb    w9, [x19, #6]
    ldrb    w10, [x19, #7]
    lsl     w9, w9, #8
    orr     w9, w9, w10                 /* ancount */
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x1]
    str     x8, [x2]
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Ldn_ph_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_dns_parse_hdr

/* 7. i64 mako_dns_parse_response(const u8 *pkt, u64 plen, u64 expected_id, MakoDnsResp *out)
 *      -> MAKO_OK (A record), MAKO_ERR_NOT_FOUND (NXDOMAIN/no A), or MAKO_ERR_INVALID. */
FN_BEGIN mako_dns_parse_response
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=ancount, [sp+72]=off/next, [sp+80]=rcode, [sp+88]=ipv4, [sp+96]=ttl */
    mov     x19, x0                     /* pkt */
    mov     x20, x1                     /* plen */
    and     x21, x2, #0xFFFF            /* id */
    mov     x22, x3                     /* out */
    add     x3, sp, #64
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_dns_parse_hdr)
    cbnz    x0, .Ldn_pr_inv
    ldr     x8, [sp, #80]               /* rcode */
    cbnz    x8, .Ldn_pr_nf
    ldr     x23, [sp, #64]              /* ancount */
    cmp     x23, #DNS_MAX_ANSWERS
    mov     x9, #DNS_MAX_ANSWERS
    csel    x23, x9, x23, hi            /* cap scans at DNS_MAX_ANSWERS */
    mov     x24, #0                     /* idx */
.Ldn_pr_loop:
    cmp     x24, x23
    b.hs    .Ldn_pr_nf0
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [sp, #72]               /* off */
    add     x3, sp, #72                 /* &next_off */
    add     x4, sp, #88                 /* &ipv4 */
    add     x5, sp, #96                 /* &ttl */
    bl      SYM(mako_dns_parse_rr_step)
    cmp     x0, #0
    b.lt    .Ldn_pr_inv
    cbnz    x0, .Ldn_pr_found
    add     x24, x24, #1
    b       .Ldn_pr_loop
.Ldn_pr_found:
    mov     x1, x22
    mov     x2, x21                     /* id */
    ldr     x3, [sp, #88]               /* ipv4 */
    ldr     x4, [sp, #96]               /* ttl */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x2, xzr, [x1, #DNS_RESP_ID]
    stp     x3, x4, [x1, #DNS_RESP_IPV4]
    mov     x0, #MAKO_OK
    ret
.Ldn_pr_nf0:
    mov     x8, #0
.Ldn_pr_nf:
    mov     x1, x22
    mov     x2, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x2, x8, [x1, #DNS_RESP_ID]
    stp     xzr, xzr, [x1, #DNS_RESP_IPV4]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Ldn_pr_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_dns_parse_response
