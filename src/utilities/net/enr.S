/* EIP-778 Ethereum Node Record (enr:) zero-alloc Base64URL + RLP parser in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* u64 mako_net_enr_has_prefix(const u8 *s, u64 len) -> 1 iff len >= 4 && s[0..4) == "enr:". */
FN_BEGIN mako_net_enr_has_prefix
    cmp     x1, #4
    b.lo    .Lenrp_no
    ldrb    w2, [x0, #0]
    cmp     w2, #'e'
    b.ne    .Lenrp_no
    ldrb    w2, [x0, #1]
    cmp     w2, #'n'
    b.ne    .Lenrp_no
    ldrb    w2, [x0, #2]
    cmp     w2, #'r'
    b.ne    .Lenrp_no
    ldrb    w2, [x0, #3]
    cmp     w2, #':'
    b.ne    .Lenrp_no
    mov     x0, #1
    ret
.Lenrp_no:
    mov     x0, #0
    ret
FN_END mako_net_enr_has_prefix

/* u64 mako_net_enr_cmp_key(const u8 *a, u64 alen, const u8 *b, u64 blen)
 *   -> 1 iff a < b strictly in byte-wise lexicographical order (EIP-778 key sorting), else 0. */
FN_BEGIN mako_net_enr_cmp_key
    cmp     x1, x3
    csel    x4, x1, x3, lo                  /* n = min(alen, blen) */
    mov     x5, #0
.Lenrck_loop:
    cmp     x5, x4
    b.hs    .Lenrck_len
    ldrb    w6, [x0, x5]
    ldrb    w7, [x2, x5]
    cmp     w6, w7
    b.lo    .Lenrck_lt
    b.hi    .Lenrck_ge
    add     x5, x5, #1
    b       .Lenrck_loop
.Lenrck_len:
    cmp     x1, x3
    cset    x0, lo
    ret
.Lenrck_lt:
    mov     x0, #1
    ret
.Lenrck_ge:
    mov     x0, #0
    ret
FN_END mako_net_enr_cmp_key

/* u64 mako_net_enr_classify_key(const u8 *k, u64 klen) -> ENR_KEY_* (0..8). */
FN_BEGIN mako_net_enr_classify_key
    cmp     x1, #2
    b.eq    .Lenrk_2
    cmp     x1, #3
    b.eq    .Lenrk_3
    cmp     x1, #4
    b.eq    .Lenrk_4
    cmp     x1, #9
    b.eq    .Lenrk_9
.Lenrk_other:
    mov     x0, #ENR_KEY_OTHER
    ret
.Lenrk_2:
    ldrb    w2, [x0, #0]
    cmp     w2, #'i'
    b.ne    .Lenrk_other
    ldrb    w3, [x0, #1]
    cmp     w3, #'d'
    b.eq    .Lenrk_id
    cmp     w3, #'p'
    b.ne    .Lenrk_other
    mov     x0, #ENR_KEY_IP
    ret
.Lenrk_id:
    mov     x0, #ENR_KEY_ID
    ret
.Lenrk_3:
    ldrb    w2, [x0, #0]
    ldrb    w3, [x0, #1]
    ldrb    w4, [x0, #2]
    cmp     w2, #'i'
    b.ne    .Lenrk_3t
    cmp     w3, #'p'
    b.ne    .Lenrk_other
    cmp     w4, #'6'
    b.ne    .Lenrk_other
    mov     x0, #ENR_KEY_IP6
    ret
.Lenrk_3t:
    cmp     w2, #'t'
    b.ne    .Lenrk_3u
    cmp     w3, #'c'
    b.ne    .Lenrk_other
    cmp     w4, #'p'
    b.ne    .Lenrk_other
    mov     x0, #ENR_KEY_TCP
    ret
.Lenrk_3u:
    cmp     w2, #'u'
    b.ne    .Lenrk_other
    cmp     w3, #'d'
    b.ne    .Lenrk_other
    cmp     w4, #'p'
    b.ne    .Lenrk_other
    mov     x0, #ENR_KEY_UDP
    ret
.Lenrk_4:
    ldr     w2, [x0, #0]
    movz    w3, #0x6374                     /* "tcp6" little-endian */
    movk    w3, #0x3670, lsl #16
    cmp     w2, w3
    b.eq    .Lenrk_tcp6
    movz    w3, #0x6475                     /* "udp6" little-endian */
    movk    w3, #0x3670, lsl #16
    cmp     w2, w3
    b.ne    .Lenrk_other
    mov     x0, #ENR_KEY_UDP6
    ret
.Lenrk_tcp6:
    mov     x0, #ENR_KEY_TCP6
    ret
.Lenrk_9:
    ldr     x2, [x0, #0]
    movz    x3, #0x6573                     /* "secp256k" little-endian */
    movk    x3, #0x7063, lsl #16
    movk    x3, #0x3532, lsl #32
    movk    x3, #0x6b36, lsl #48
    cmp     x2, x3
    b.ne    .Lenrk_other
    ldrb    w4, [x0, #8]
    cmp     w4, #'1'
    b.ne    .Lenrk_other
    mov     x0, #ENR_KEY_SECP256K1
    ret
FN_END mako_net_enr_classify_key

/* i64 mako_net_enr_decode_port(const u8 *v, u64 vlen, u64 *port_out) -> MAKO_OK or -1.
 * Canonical big-endian uint16 (0 bytes -> 0; 1..2 bytes with non-zero first byte). */
FN_BEGIN mako_net_enr_decode_port
    cbz     x1, .Lenrport_zero
    cmp     x1, #2
    b.hi    .Lenrport_inv
    ldrb    w3, [x0, #0]
    cbz     w3, .Lenrport_inv
    cmp     x1, #1
    b.eq    .Lenrport_one
    ldrb    w4, [x0, #1]
    orr     x3, x4, x3, lsl #8
.Lenrport_one:
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lenrport_zero:
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
.Lenrport_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_net_enr_decode_port

/* i64 mako_net_enr_decode_ipv4(const u8 *v, u64 vlen, u64 *ip4_out) -> MAKO_OK or -1. */
FN_BEGIN mako_net_enr_decode_ipv4
    cmp     x1, #4
    b.ne    .Lenrip4_inv
    ldrb    w3, [x0, #0]
    ldrb    w4, [x0, #1]
    ldrb    w5, [x0, #2]
    ldrb    w6, [x0, #3]
    lsl     x3, x3, #24
    orr     x3, x3, x4, lsl #16
    orr     x3, x3, x5, lsl #8
    orr     x3, x3, x6
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lenrip4_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_net_enr_decode_ipv4

/* u64 mako_net_enr_check_v4_id(const u8 *v, u64 vlen) -> 1 iff v == "v4". */
FN_BEGIN mako_net_enr_check_v4_id
    cmp     x1, #2
    b.ne    .Lenrv4_no
    ldrb    w2, [x0, #0]
    cmp     w2, #'v'
    b.ne    .Lenrv4_no
    ldrb    w2, [x0, #1]
    cmp     w2, #'4'
    b.ne    .Lenrv4_no
    mov     x0, #1
    ret
.Lenrv4_no:
    mov     x0, #0
    ret
FN_END mako_net_enr_check_v4_id

/* u64 mako_net_enr_check_secp256k1(const u8 *v, u64 vlen)
 *   -> 1 iff vlen == 33 && (v[0] == 0x02 || v[0] == 0x03). */
FN_BEGIN mako_net_enr_check_secp256k1
    cmp     x1, #ENR_PUBKEY_LEN
    b.ne    .Lenrpk_no
    ldrb    w2, [x0, #0]
    cmp     w2, #0x02
    b.eq    .Lenrpk_yes
    cmp     w2, #0x03
    b.ne    .Lenrpk_no
.Lenrpk_yes:
    mov     x0, #1
    ret
.Lenrpk_no:
    mov     x0, #0
    ret
FN_END mako_net_enr_check_secp256k1

/* void mako_net_enr_zero(MakoEnrRecord *rec) — zero 176-byte record. */
FN_BEGIN mako_net_enr_zero
    mov     x1, #0
.Lenrz_loop:
    cmp     x1, #ENR_R_SIZE
    b.hs    .Lenrz_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Lenrz_loop
.Lenrz_done:
    ret
FN_END mako_net_enr_zero

/* void mako_net_enr_copy(u8 *dst, const u8 *src, u64 len) — bounded byte copy. */
FN_BEGIN mako_net_enr_copy
    mov     x3, #0
.Lenrcp_loop:
    cmp     x3, x2
    b.hs    .Lenrcp_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lenrcp_loop
.Lenrcp_done:
    ret
FN_END mako_net_enr_copy

/* i64 mako_net_enr_apply_port(MakoEnrRecord *rec, u64 kind, const u8 *v, u64 vlen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Handles ENR_KEY_{TCP,UDP,TCP6,UDP6}. */
FN_BEGIN mako_net_enr_apply_port
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* rec */
    mov     x20, x1                         /* kind */
    mov     x0, x2
    mov     x1, x3
    add     x2, sp, #32
    bl      SYM(mako_net_enr_decode_port)
    cbnz    x0, .Lenrap_ret
    ldr     x3, [sp, #32]
    ldr     x4, [x19, #ENR_R_FLAGS]
    cmp     x20, #ENR_KEY_TCP
    b.ne    .Lenrap_udp
    str     x3, [x19, #ENR_R_TCP]
    orr     x4, x4, #ENR_FLAG_TCP
    b       .Lenrap_done
.Lenrap_udp:
    cmp     x20, #ENR_KEY_UDP
    b.ne    .Lenrap_tcp6
    str     x3, [x19, #ENR_R_UDP]
    orr     x4, x4, #ENR_FLAG_UDP
    b       .Lenrap_done
.Lenrap_tcp6:
    cmp     x20, #ENR_KEY_TCP6
    b.ne    .Lenrap_udp6
    str     x3, [x19, #ENR_R_TCP6]
    orr     x4, x4, #ENR_FLAG_TCP6
    b       .Lenrap_done
.Lenrap_udp6:
    str     x3, [x19, #ENR_R_UDP6]
    orr     x4, x4, #ENR_FLAG_UDP6
.Lenrap_done:
    str     x4, [x19, #ENR_R_FLAGS]
    mov     x0, #MAKO_OK
.Lenrap_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_net_enr_apply_port

/* i64 mako_net_enr_apply_kv(MakoEnrRecord *rec, u64 kind, const u8 *v, u64 vlen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Applies one decoded known EIP-778 key-value pair. */
FN_BEGIN mako_net_enr_apply_kv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48]: u64 tmp_val */
    mov     x19, x0                         /* rec */
    mov     x20, x1                         /* kind */
    mov     x21, x2                         /* v */
    mov     x22, x3                         /* vlen */
    cmp     x20, #ENR_KEY_ID
    b.eq    .Lenrak_id
    cmp     x20, #ENR_KEY_IP
    b.eq    .Lenrak_ip
    cmp     x20, #ENR_KEY_IP6
    b.eq    .Lenrak_ip6
    cmp     x20, #ENR_KEY_SECP256K1
    b.eq    .Lenrak_pk
    cmp     x20, #ENR_KEY_TCP
    b.lo    .Lenrak_ok
    cmp     x20, #ENR_KEY_UDP6
    b.hi    .Lenrak_ok
    bl      SYM(mako_net_enr_apply_port)
    b       .Lenrak_ret
.Lenrak_setflg:
    str     x4, [x19, #ENR_R_FLAGS]
    b       .Lenrak_ok
.Lenrak_id:
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_net_enr_check_v4_id)
    cbz     x0, .Lenrak_ok                  /* non-v4 scheme allowed, leaves ID_V4 unset */
    ldr     x4, [x19, #ENR_R_FLAGS]
    orr     x4, x4, #ENR_FLAG_ID_V4
    b       .Lenrak_setflg
.Lenrak_ip:
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #48
    bl      SYM(mako_net_enr_decode_ipv4)
    cbnz    x0, .Lenrak_ret
    ldr     x3, [sp, #48]
    str     x3, [x19, #ENR_R_IPV4]
    ldr     x4, [x19, #ENR_R_FLAGS]
    orr     x4, x4, #ENR_FLAG_IP4
    b       .Lenrak_setflg
.Lenrak_ip6:
    cmp     x22, #IPV6_ADDR_SIZE
    b.ne    .Lenrak_inv
    add     x0, x19, #ENR_R_IP6
    mov     x1, x21
    mov     x2, #IPV6_ADDR_SIZE
    bl      SYM(mako_net_enr_copy)
    ldr     x4, [x19, #ENR_R_FLAGS]
    orr     x4, x4, #ENR_FLAG_IP6
    b       .Lenrak_setflg
.Lenrak_pk:
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_net_enr_check_secp256k1)
    cbz     x0, .Lenrak_inv
    add     x0, x19, #ENR_R_PUBKEY
    mov     x1, x21
    mov     x2, #ENR_PUBKEY_LEN
    bl      SYM(mako_net_enr_copy)
    ldr     x4, [x19, #ENR_R_FLAGS]
    orr     x4, x4, #ENR_FLAG_SECP256K1
    b       .Lenrak_setflg
.Lenrak_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lenrak_ret
.Lenrak_ok:
    mov     x0, #MAKO_OK
.Lenrak_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_net_enr_apply_kv

/* i64 mako_net_enr_skip_item(Slice *cur) -> MAKO_OK or RLP error.
 * Advances cur past one canonical RLP item (byte string or list) for unknown ENR keys. */
FN_BEGIN mako_net_enr_skip_item
    ldp     x4, x5, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* RlpHeader hdr[32] at [sp, #48..79] */
    mov     x19, x0                         /* cur */
    mov     x20, x4                         /* ptr */
    mov     x21, x5                         /* len */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_rlp_decode_header)
    cbnz    x0, .Lenrsk_ret
    ldr     x3, [sp, #(48 + RLP_HDR_HDR_LEN)]
    ldr     x4, [sp, #(48 + RLP_HDR_PAY_LEN)]
    add     x5, x3, x4
    add     x6, x20, x5
    sub     x7, x21, x5
    mov     x8, x19
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x6, x7, [x8, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lenrsk_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_net_enr_skip_item

/* i64 mako_net_enr_step_pair(Slice *cur, MakoEnrRecord *rec, Slice *prev_key)
 *   -> MAKO_OK or <0. Decodes one (key, val) pair, checks EIP-778 strict key order. */
FN_BEGIN mako_net_enr_step_pair
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Slice key[16] at [sp, #64], Slice val[16] at [sp, #80] */
    mov     x19, x0                         /* cur */
    mov     x20, x1                         /* rec */
    mov     x21, x2                         /* prev_key */
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lenrsp_ret
    ldp     x22, x23, [sp, #64]             /* k_ptr, k_len */
    ldp     x0, x1, [x21, #SLICE_PTR]       /* prev_ptr, prev_len */
    cbz     x0, .Lenrsp_order_ok
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_net_enr_cmp_key)
    cbz     x0, .Lenrsp_inv
.Lenrsp_order_ok:
    stp     x22, x23, [x21, #SLICE_PTR]
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_net_enr_classify_key)
    mov     x24, x0                         /* kind */
    cbnz    x24, .Lenrsp_known
    mov     x0, x19
    bl      SYM(mako_net_enr_skip_item)
    b       .Lenrsp_ret
.Lenrsp_known:
    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lenrsp_ret
    mov     x0, x20
    mov     x1, x24
    ldp     x2, x3, [sp, #80]
    bl      SYM(mako_net_enr_apply_kv)
    b       .Lenrsp_ret
.Lenrsp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lenrsp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_net_enr_step_pair

/* i64 mako_net_enr_parse_kvs(Slice *list_cur, MakoEnrRecord *rec) -> MAKO_OK or <0. */
FN_BEGIN mako_net_enr_parse_kvs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* Slice prev_key[16] at [sp, #48] */
    mov     x19, x0                         /* list_cur */
    mov     x20, x1                         /* rec */
    stp     xzr, xzr, [sp, #48]
    mov     x21, #0                         /* pair count */
.Lenrkv_loop:
    ldr     x2, [x19, #SLICE_LEN]
    cbz     x2, .Lenrkv_ok
    cmp     x21, #ENR_MAX_PAIRS
    b.hs    .Lenrkv_inv
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_net_enr_step_pair)
    cbnz    x0, .Lenrkv_ret
    add     x21, x21, #1
    b       .Lenrkv_loop
.Lenrkv_ok:
    mov     x0, #MAKO_OK
    b       .Lenrkv_ret
.Lenrkv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lenrkv_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_net_enr_parse_kvs

/* i64 mako_net_enr_parse_rlp(const u8 *rlp, u64 rlp_len, MakoEnrRecord *out) -> MAKO_OK or <0.
 * Parses canonical EIP-778 RLP record <= 300 bytes: [sig(64B), seq(u64), sorted k/v pairs]. */
FN_BEGIN mako_net_enr_parse_rlp
    cbz     x1, .Lenrpr_inv_leaf
    cmp     x1, #ENR_MAX_RLP_LEN
    b.hi    .Lenrpr_inv_leaf
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* outer_cur[16]@[sp,#48], list_cur[16]@[sp,#64], sig[16]@[sp,#80], seq[8]@[sp,#96] */
    mov     x19, x2                         /* out */
    stp     x0, x1, [sp, #48]
    mov     x0, x19
    bl      SYM(mako_net_enr_zero)
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lenrpr_ret
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lenrpr_ret
    add     x0, sp, #80
    add     x1, sp, #64
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lenrpr_ret
    ldp     x20, x21, [sp, #80]             /* sig.ptr, sig.len */
    cmp     x21, #ENR_SIG_LEN
    b.ne    .Lenrpr_inv
    add     x0, x19, #ENR_R_SIG
    mov     x1, x20
    mov     x2, #ENR_SIG_LEN
    bl      SYM(mako_net_enr_copy)
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lenrpr_ret
    ldr     x3, [sp, #96]
    str     x3, [x19, #ENR_R_SEQ]
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_net_enr_parse_kvs)
    b       .Lenrpr_ret
.Lenrpr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lenrpr_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lenrpr_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_net_enr_parse_rlp

/* i64 mako_net_enr_parse_text(const u8 *text, u64 text_len, MakoEnrRecord *out)
 *   -> MAKO_OK or <0. Parses "enr:<base64url>" EIP-778 text record. */
FN_BEGIN mako_net_enr_parse_text
    cmp     x1, #ENR_MAX_TEXT_LEN
    b.hi    .Lenrpt_inv_leaf
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* decoded RLP buffer[304] at [sp, #48..351] */
    mov     x19, x0                         /* text */
    mov     x20, x1                         /* text_len */
    mov     x21, x2                         /* out */
    bl      SYM(mako_net_enr_has_prefix)
    cbz     x0, .Lenrpt_inv
    add     x0, sp, #48
    mov     x1, #304
    add     x2, x19, #4
    sub     x3, x20, #4
    bl      SYM(mako_b64url_decode)
    tbnz    x0, #63, .Lenrpt_ret
    mov     x1, x0
    add     x0, sp, #48
    mov     x2, x21
    bl      SYM(mako_net_enr_parse_rlp)
    b       .Lenrpt_ret
.Lenrpt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lenrpt_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
.Lenrpt_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_net_enr_parse_text

/* u64 mako_net_enr_is_valid_v4(const MakoEnrRecord *rec)
 *   -> 1 iff record carries both "id"="v4" and valid 33B "secp256k1" compressed pubkey. */
FN_BEGIN mako_net_enr_is_valid_v4
    ldr     x1, [x0, #ENR_R_FLAGS]
    mov     x2, #(ENR_FLAG_ID_V4 | ENR_FLAG_SECP256K1)
    and     x1, x1, x2
    cmp     x1, x2
    cset    x0, eq
    ret
FN_END mako_net_enr_is_valid_v4
