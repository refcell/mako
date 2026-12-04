/* libp2p GossipSub v1.1 protobuf RPC codec, OP Stack / Base L2 topic & message-ID helpers,
 * and bounded seen-message deduplication cache. Pure AArch64, zero-alloc. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* 1. i64 mako_gsub_uvarint_encode(u64 val, u8 *dst, u64 cap)
 *    -> encoded byte length in [1..10], or MAKO_ERR_BOUNDS. Pure leaf. */
FN_BEGIN mako_gsub_uvarint_encode
    mov     x3, #0                      /* pos = 0 */
.Lgsuve_loop:
    cmp     x3, x2
    b.hs    .Lgsuve_oob
    and     x4, x0, #0x7f
    lsr     x0, x0, #7
    cbz     x0, .Lgsuve_last
    orr     w4, w4, #0x80
    strb    w4, [x1, x3]
    add     x3, x3, #1
    b       .Lgsuve_loop
.Lgsuve_last:
    strb    w4, [x1, x3]
    add     x0, x3, #1
    ret
.Lgsuve_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_gsub_uvarint_encode

/* 2. i64 mako_gsub_pb_write_bytes_field(u64 field_num, const u8 *src, u64 slen,
 *                                       u8 *dst, u64 cap)
 *    -> total bytes written, or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_gsub_pb_write_bytes_field
    cbz     x0, .Lgswbf_inv
    movz    x5, #0x0000
    movk    x5, #0x0010, lsl #16        /* 1048576 = GSUB_MAX_DATA */
    cmp     x2, x5
    b.hi    .Lgswbf_inv
    lsr     x6, x0, #29
    cbnz    x6, .Lgswbf_inv             /* field_num > 2^29 - 1 */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                     /* src */
    mov     x20, x2                     /* slen */
    mov     x21, x3                     /* dst */
    mov     x22, x4                     /* cap */
    /* tag = (field_num << 3) | PB_WT_BYTES */
    lsl     x0, x0, #3
    orr     x0, x0, #PB_WT_BYTES
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgswbf_err
    mov     x23, x0                     /* pos = tag_len */
    mov     x0, x20                     /* slen */
    add     x1, x21, x23
    sub     x2, x22, x23
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgswbf_err
    add     x23, x23, x0                /* pos += len_len */
    sub     x6, x22, x23
    cmp     x20, x6
    b.hi    .Lgswbf_oob
    cbz     x20, .Lgswbf_done
    add     x0, x21, x23
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bufio_copy)
.Lgswbf_done:
    add     x0, x23, x20
    b       .Lgswbf_ep
.Lgswbf_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lgswbf_ep
.Lgswbf_err:
    /* preserve error code in x0 */
.Lgswbf_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgswbf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_pb_write_bytes_field

/* 3. i64 mako_gsub_pb_read_field(const u8 *src, u64 len, u64 pos, MakoPbField *out)
 *    -> next_pos in (pos..len], or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_gsub_pb_read_field
    cmp     x2, x1
    b.hs    .Lgsrf_oob
    movz    x5, #0x0000
    movk    x5, #0x0010, lsl #16        /* 1048576 = GSUB_MAX_RPC_LEN */
    cmp     x1, x5
    b.hi    .Lgsrf_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* pos */
    mov     x22, x3                     /* out */
    /* Decode tag uvarint at src + pos. */
    add     x0, x19, x21
    sub     x1, x20, x21
    add     x2, sp, #64                 /* tag_val */
    add     x3, sp, #72                 /* tag_used */
    bl      SYM(mako_framed_uvarint_peek)
    cbnz    x0, .Lgsrf_inv_ep
    ldr     x9, [sp, #64]               /* tag */
    ldr     x10, [sp, #72]              /* used */
    add     x21, x21, x10               /* pos += used */
    lsr     x23, x9, #3                 /* field_num */
    and     x24, x9, #7                 /* wire_type */
    cbz     x23, .Lgsrf_inv_ep
    mov     x7, #0                      /* default blen = 0 */
    sub     x11, x20, x21               /* rem */
    cmp     x24, #PB_WT_VARINT
    b.eq    .Lgsrf_uv
    cmp     x24, #PB_WT_BYTES
    b.eq    .Lgsrf_uv
    cmp     x24, #PB_WT_FIXED64
    b.eq    .Lgsrf_f64
    cmp     x24, #PB_WT_FIXED32
    b.ne    .Lgsrf_inv_ep
    cmp     x11, #4
    b.lo    .Lgsrf_inv_ep
    ldr     w6, [x19, x21]
    add     x21, x21, #4
    b       .Lgsrf_ok
.Lgsrf_f64:
    cmp     x11, #8
    b.lo    .Lgsrf_inv_ep
    ldr     x6, [x19, x21]
    add     x21, x21, #8
    b       .Lgsrf_ok
.Lgsrf_uv:
    add     x0, x19, x21
    mov     x1, x11
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_framed_uvarint_peek)
    cbnz    x0, .Lgsrf_inv_ep
    ldr     x6, [sp, #64]               /* scalar val or blen */
    ldr     x10, [sp, #72]
    add     x21, x21, x10
    cbz     x24, .Lgsrf_ok              /* PB_WT_VARINT == 0 */
    sub     x11, x20, x21
    cmp     x6, x11
    b.hi    .Lgsrf_inv_ep
    mov     x7, x6                      /* blen */
    add     x6, x19, x21                /* slice ptr */
    add     x21, x21, x7
.Lgsrf_ok:
    mov     x0, x21                     /* return next_pos */
    mov     x4, x22                     /* out */
    mov     x5, x23                     /* field_num */
    mov     x8, x24                     /* wire_type */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x5, x8, [x4, #PBF_FIELD_NUM]
    stp     x6, x7, [x4, #PBF_VAL_OR_PTR]
    ret
.Lgsrf_inv_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
.Lgsrf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lgsrf_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_gsub_pb_read_field

/* 4. i64 mako_gsub_encode_subopt(u64 subscribe, const u8 *topic, u64 tlen, u8 *dst, u64 cap)
 *    -> total bytes written (RPC field 1 wrapping SubOpts), or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_gsub_encode_subopt
    cbz     x2, .Lgseso_inv
    cmp     x2, #GSUB_MAX_TOPIC
    b.hi    .Lgseso_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x0, #0
    cset    x19, ne                     /* bool 0 or 1 */
    mov     x20, x1                     /* topic */
    mov     x21, x2                     /* tlen */
    mov     x22, x3                     /* dst */
    mov     x23, x4                     /* cap */
    /* Compute inner length = 2 (0x08 sub) + 1 (0x12) + uvarint_len(tlen) + tlen. */
    mov     x0, x21
    bl      SYM(mako_framed_uvarint_len)
    add     x24, x0, x21
    add     x24, x24, #3                /* inner_len */
    /* Outer tag 0x0a + uvarint(inner_len) + inner_len. */
    mov     x0, x24
    bl      SYM(mako_framed_uvarint_len)
    add     x9, x0, x24
    add     x9, x9, #1
    cmp     x9, x23
    b.hi    .Lgseso_oob
    mov     w10, #0x0a                  /* RPC field 1 (bytes) */
    strb    w10, [x22]
    mov     x0, x24
    add     x1, x22, #1
    sub     x2, x23, #1
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgseso_oob
    add     x24, x0, #1                 /* pos after outer hdr */
    add     x10, x22, x24
    mov     w11, #0x08                  /* SubOpts field 1 (varint) */
    strb    w11, [x10]
    strb    w19, [x10, #1]
    add     x24, x24, #2
    mov     x0, #2                      /* SubOpts field 2 (topicid) */
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, x24
    sub     x4, x23, x24
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgseso_oob
    add     x0, x24, x0
    b       .Lgseso_ep
.Lgseso_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgseso_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgseso_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_encode_subopt

/* 5. i64 mako_gsub_decode_subopt(const u8 *buf, u64 len, MakoGsubSubOpt *out)
 *    -> MAKO_OK or MAKO_ERR_INVALID. Requires non-empty topicid <= GSUB_MAX_TOPIC. */
FN_BEGIN mako_gsub_decode_subopt
    cbz     x1, .Lgsdso_inv
    movz    x4, #0x0000
    movk    x4, #0x0010, lsl #16        /* 1048576 = GSUB_MAX_RPC_LEN */
    cmp     x1, x4
    b.hi    .Lgsdso_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    mov     x22, #0                     /* pos */
    mov     x23, #0                     /* subscribe */
    mov     x24, #0                     /* topic_ptr */
    mov     x25, #0                     /* topic_len */
.Lgsdso_loop:
    cmp     x22, x20
    b.hs    .Lgsdso_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    add     x3, sp, #80                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lgsdso_fail
    mov     x22, x0
    ldp     x9, x10, [sp, #(80 + PBF_FIELD_NUM)]
    ldp     x11, x12, [sp, #(80 + PBF_VAL_OR_PTR)]
    cmp     x9, #1
    b.eq    .Lgsdso_f1
    cmp     x9, #2
    b.ne    .Lgsdso_loop
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lgsdso_fail
    cmp     x12, #GSUB_MAX_TOPIC
    b.hi    .Lgsdso_fail
    mov     x24, x11
    mov     x25, x12
    b       .Lgsdso_loop
.Lgsdso_f1:
    cmp     x10, #PB_WT_VARINT
    b.ne    .Lgsdso_fail
    cmp     x11, #1
    b.hi    .Lgsdso_fail
    mov     x23, x11
    b       .Lgsdso_loop
.Lgsdso_done:
    cbz     x25, .Lgsdso_fail
    mov     x4, x21
    mov     x5, x23
    mov     x6, x24
    mov     x7, x25
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x5, x6, [x4, #GSUB_SO_SUBSCRIBE]
    str     x7, [x4, #GSUB_SO_TOPIC_LEN]
    mov     x0, #MAKO_OK
    ret
.Lgsdso_fail:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
.Lgsdso_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_decode_subopt

/* 6. i64 mako_gsub_msg_body_len(const MakoGsubMsg *msg)
 *    -> exact protobuf byte length of inner Message, or MAKO_ERR_INVALID. */
FN_BEGIN mako_gsub_msg_body_len
    /* Hoist lengths before prologue stp. */
    ldr     x9, [x0, #GSUB_M_FROM_LEN]
    ldr     x10, [x0, #GSUB_M_DATA_LEN]
    ldr     x11, [x0, #GSUB_M_SEQNO_LEN]
    ldr     x12, [x0, #GSUB_M_TOPIC_LEN]
    cbz     x12, .Lgsmbl_inv
    cmp     x12, #GSUB_MAX_TOPIC
    b.hi    .Lgsmbl_inv
    cmp     x9, #GSUB_MAX_TOPIC
    b.hi    .Lgsmbl_inv
    cmp     x11, #GSUB_MAX_MSG_ID
    b.hi    .Lgsmbl_inv
    movz    x5, #0x0000
    movk    x5, #0x0010, lsl #16        /* 1048576 = GSUB_MAX_DATA */
    cmp     x10, x5
    b.hi    .Lgsmbl_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                     /* from_len */
    mov     x20, x10                    /* data_len */
    mov     x21, x11                    /* seqno_len */
    mov     x22, x12                    /* topic_len */
    mov     x23, #0                     /* total */
    cbz     x19, .Lgsmbl_data
    mov     x0, x19
    bl      SYM(mako_framed_uvarint_len)
    add     x23, x23, #1
    add     x23, x23, x0
    add     x23, x23, x19
.Lgsmbl_data:
    mov     x0, x20
    bl      SYM(mako_framed_uvarint_len)
    add     x23, x23, #1
    add     x23, x23, x0
    add     x23, x23, x20
    cbz     x21, .Lgsmbl_topic
    mov     x0, x21
    bl      SYM(mako_framed_uvarint_len)
    add     x23, x23, #1
    add     x23, x23, x0
    add     x23, x23, x21
.Lgsmbl_topic:
    mov     x0, x22
    bl      SYM(mako_framed_uvarint_len)
    add     x23, x23, #1
    add     x23, x23, x0
    add     x0, x23, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgsmbl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_msg_body_len

/* 7. i64 mako_gsub_encode_msg_body(const MakoGsubMsg *msg, u8 *dst, u64 cap)
 *    -> bytes written for inner Message protobuf, or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_gsub_encode_msg_body
    ldr     x9, [x0, #GSUB_M_TOPIC_LEN]
    cbz     x9, .Lgsemb_inv
    cmp     x9, #GSUB_MAX_TOPIC
    b.hi    .Lgsemb_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* msg */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, #0                     /* pos */
    /* Optional field 1: from */
    ldp     x1, x2, [x19, #GSUB_M_FROM_PTR]
    cbz     x2, .Lgsemb_f2
    mov     x0, #1
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgsemb_ep
    add     x22, x22, x0
.Lgsemb_f2:
    /* Field 2: data (always written) */
    mov     x0, #2
    ldp     x1, x2, [x19, #GSUB_M_DATA_PTR]
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgsemb_ep
    add     x22, x22, x0
    /* Optional field 3: seqno */
    ldp     x1, x2, [x19, #GSUB_M_SEQNO_PTR]
    cbz     x2, .Lgsemb_f4
    mov     x0, #3
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgsemb_ep
    add     x22, x22, x0
.Lgsemb_f4:
    /* Required field 4: topic */
    mov     x0, #4
    ldp     x1, x2, [x19, #GSUB_M_TOPIC_PTR]
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgsemb_ep
    add     x0, x22, x0
.Lgsemb_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgsemb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_encode_msg_body

/* 8. i64 mako_gsub_encode_publish(const MakoGsubMsg *msg, u8 *dst, u64 cap)
 *    -> total bytes written (RPC field 2 wrapping Message), or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_gsub_encode_publish
    cbz     x2, .Lgsep_oob
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* msg */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    bl      SYM(mako_gsub_msg_body_len)
    cmp     x0, #0
    b.lt    .Lgsep_ep
    mov     x22, x0                     /* blen */
    mov     w9, #0x12                   /* RPC field 2 (bytes) */
    strb    w9, [x20]
    mov     x0, x22
    add     x1, x20, #1
    sub     x2, x21, #1
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgsep_ep
    add     x23, x0, #1                 /* hdr_len = 1 + varint_len */
    sub     x10, x21, x23
    cmp     x22, x10
    b.hi    .Lgsep_oob_ep
    mov     x0, x19
    add     x1, x20, x23
    mov     x2, x22
    bl      SYM(mako_gsub_encode_msg_body)
    cmp     x0, #0
    b.lt    .Lgsep_ep
    add     x0, x23, x0
    b       .Lgsep_ep
.Lgsep_oob_ep:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgsep_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgsep_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_gsub_encode_publish

/* 9. i64 mako_gsub_decode_msg(const u8 *buf, u64 len, MakoGsubMsg *out)
 *    -> MAKO_OK or MAKO_ERR_INVALID. Populates slices into buf; requires non-empty topic. */
FN_BEGIN mako_gsub_decode_msg
    cbz     x1, .Lgsdm_inv
    movz    x4, #0x0000
    movk    x4, #0x0010, lsl #16        /* 1048576 = GSUB_MAX_RPC_LEN */
    cmp     x1, x4
    b.hi    .Lgsdm_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    /* Zero 80-byte MakoGsubMsg output. */
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    stp     xzr, xzr, [x21, #32]
    stp     xzr, xzr, [x21, #48]
    stp     xzr, xzr, [x21, #64]
    mov     x22, #0                     /* pos */
    mov     x23, #0                     /* topic_len */
.Lgsdm_loop:
    cmp     x22, x20
    b.hs    .Lgsdm_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    add     x3, sp, #64                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lgsdm_fail
    mov     x22, x0
    ldp     x9, x10, [sp, #(64 + PBF_FIELD_NUM)]
    ldp     x11, x12, [sp, #(64 + PBF_VAL_OR_PTR)]
    cmp     x9, #1
    b.lo    .Lgsdm_loop
    cmp     x9, #5
    b.hi    .Lgsdm_loop                 /* skip field 6+ (key / unknown) */
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lgsdm_fail
    /* Store (ptr, len) at out + (field_num - 1) * 16. */
    sub     x13, x9, #1
    lsl     x13, x13, #4
    add     x14, x21, x13
    stp     x11, x12, [x14]
    cmp     x9, #4
    b.ne    .Lgsdm_loop
    cmp     x12, #GSUB_MAX_TOPIC
    b.hi    .Lgsdm_fail
    mov     x23, x12
    b       .Lgsdm_loop
.Lgsdm_done:
    cbz     x23, .Lgsdm_fail
    mov     x0, #MAKO_OK
    b       .Lgsdm_ep
.Lgsdm_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lgsdm_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lgsdm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_decode_msg

/* 10. i64 mako_gsub_encode_graft(const u8 *topic, u64 tlen, u8 *dst, u64 cap)
 *     -> total bytes written (RPC.control.graft(topic)), or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_gsub_encode_graft
    cbz     x1, .Lgseg_inv
    cmp     x1, #GSUB_MAX_TOPIC
    b.hi    .Lgseg_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* topic */
    mov     x20, x1                     /* tlen */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* cap */
    /* graft_len = 1 (0x0a) + uvarint_len(tlen) + tlen. */
    mov     x0, x20
    bl      SYM(mako_framed_uvarint_len)
    add     x23, x0, x20
    add     x23, x23, #1                /* graft_len */
    /* ctrl_len = 1 (0x1a) + uvarint_len(graft_len) + graft_len. */
    mov     x0, x23
    bl      SYM(mako_framed_uvarint_len)
    add     x24, x0, x23
    add     x24, x24, #1                /* ctrl_len */
    /* Check total fit: 1 (0x1a) + uvarint_len(ctrl_len) + ctrl_len <= cap. */
    mov     x0, x24
    bl      SYM(mako_framed_uvarint_len)
    add     x9, x0, x24
    add     x9, x9, #1
    cmp     x9, x22
    b.hi    .Lgseg_oob
    /* Write RPC field 3 (0x1a) + uvarint(ctrl_len). */
    mov     w10, #0x1a
    strb    w10, [x21]
    mov     x0, x24
    add     x1, x21, #1
    sub     x2, x22, #1
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgseg_oob
    add     x24, x0, #1                 /* pos */
    /* Write ControlMessage field 3 (0x1a) + uvarint(graft_len). */
    mov     w10, #0x1a
    strb    w10, [x21, x24]
    add     x24, x24, #1
    mov     x0, x23
    add     x1, x21, x24
    sub     x2, x22, x24
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgseg_oob
    add     x24, x24, x0
    /* Write ControlGraft field 1 (topicID). */
    mov     x0, #1
    mov     x1, x19
    mov     x2, x20
    add     x3, x21, x24
    sub     x4, x22, x24
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgseg_oob
    add     x0, x24, x0
    b       .Lgseg_ep
.Lgseg_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgseg_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgseg_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_encode_graft

/* 11. i64 mako_gsub_encode_prune_body(const u8 *topic, u64 tlen, u64 backoff, u8 *dst, u64 cap)
 *     -> bytes written for inner ControlPrune (field 1 topicID + optional field 3 backoff). */
FN_BEGIN mako_gsub_encode_prune_body
    cbz     x1, .Lgsepb_inv
    cmp     x1, #GSUB_MAX_TOPIC
    b.hi    .Lgsepb_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2                     /* backoff */
    mov     x20, x3                     /* dst */
    mov     x21, x4                     /* cap */
    mov     x2, x1                      /* tlen */
    mov     x1, x0                      /* topic */
    mov     x0, #1                      /* field 1: topicID */
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lgsepb_ep
    mov     x22, x0                     /* pos */
    cbz     x19, .Lgsepb_done
    sub     x9, x21, x22
    cmp     x9, #2
    b.lo    .Lgsepb_oob
    mov     w10, #0x18                  /* ControlPrune field 3 (varint): backoff */
    strb    w10, [x20, x22]
    add     x22, x22, #1
    mov     x0, x19
    add     x1, x20, x22
    sub     x2, x21, x22
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgsepb_ep
    add     x22, x22, x0
.Lgsepb_done:
    mov     x0, x22
    b       .Lgsepb_ep
.Lgsepb_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgsepb_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgsepb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_encode_prune_body

/* 12. i64 mako_gsub_encode_prune(const u8 *topic, u64 tlen, u64 backoff, u8 *dst, u64 cap)
 *     -> total bytes written (RPC.control.prune(topic, backoff)), or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_gsub_encode_prune
    cbz     x1, .Lgsep2_inv
    cmp     x1, #GSUB_MAX_TOPIC
    b.hi    .Lgsep2_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* topic */
    mov     x20, x1                     /* tlen */
    mov     x21, x2                     /* backoff */
    mov     x22, x3                     /* dst */
    mov     x23, x4                     /* cap */
    /* prune_len = 1 + uvarint_len(tlen) + tlen + (backoff ? 1 + uvarint_len(backoff) : 0). */
    mov     x0, x20
    bl      SYM(mako_framed_uvarint_len)
    add     x24, x0, x20
    add     x24, x24, #1
    cbz     x21, .Lgsep2_ctrl
    mov     x0, x21
    bl      SYM(mako_framed_uvarint_len)
    add     x24, x24, x0
    add     x24, x24, #1                /* prune_len */
.Lgsep2_ctrl:
    mov     x0, x24
    bl      SYM(mako_framed_uvarint_len)
    add     x25, x0, x24
    add     x25, x25, #1                /* ctrl_len */
    mov     x0, x25
    bl      SYM(mako_framed_uvarint_len)
    add     x9, x0, x25
    add     x9, x9, #1
    cmp     x9, x23
    b.hi    .Lgsep2_oob
    mov     w10, #0x1a                  /* RPC field 3: control */
    strb    w10, [x22]
    mov     x0, x25
    add     x1, x22, #1
    sub     x2, x23, #1
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgsep2_oob
    add     x26, x0, #1                 /* pos */
    mov     w10, #0x22                  /* ControlMessage field 4: prune */
    strb    w10, [x22, x26]
    add     x26, x26, #1
    mov     x0, x24
    add     x1, x22, x26
    sub     x2, x23, x26
    bl      SYM(mako_gsub_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lgsep2_oob
    add     x26, x26, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, x26
    sub     x4, x23, x26
    bl      SYM(mako_gsub_encode_prune_body)
    cmp     x0, #0
    b.lt    .Lgsep2_oob
    add     x0, x26, x0
    b       .Lgsep2_ep
.Lgsep2_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgsep2_ep:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lgsep2_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_encode_prune

/* 13. i64 mako_gsub_decode_ctrl_inner(u64 kind, const u8 *buf, u64 len, MakoGsubCtrl *out)
 *     -> MAKO_OK | MAKO_ERR_INVALID. Decodes one IHAVE/IWANT/GRAFT/PRUNE submessage. */
FN_BEGIN mako_gsub_decode_ctrl_inner
    cmp     x0, #GSUB_CTRL_IHAVE
    b.lo    .Lgsdci_inv
    cmp     x0, #GSUB_CTRL_PRUNE
    b.hi    .Lgsdci_inv
    movz    x4, #0x0000
    movk    x4, #0x0010, lsl #16
    cmp     x2, x4
    b.hi    .Lgsdci_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* kind */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* out */
    stp     x19, xzr, [x22, #0]
    stp     xzr, xzr, [x22, #16]
    stp     xzr, xzr, [x22, #32]
    mov     x23, #0                     /* pos */
    mov     x24, #0                     /* backoff or msgid_count */
.Lgsdci_loop:
    cmp     x23, x21
    b.hs    .Lgsdci_ok
    mov     x0, x20
    mov     x1, x21
    mov     x2, x23
    add     x3, sp, #80                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lgsdci_fail
    mov     x23, x0
    ldp     x9, x10, [sp, #(80 + PBF_FIELD_NUM)]
    ldp     x11, x12, [sp, #(80 + PBF_VAL_OR_PTR)]
    cmp     x19, #GSUB_CTRL_IWANT
    b.eq    .Lgsdci_iwant
    cmp     x9, #1
    b.eq    .Lgsdci_topic
    cmp     x19, #GSUB_CTRL_IHAVE
    b.eq    .Lgsdci_ihave_f
    cmp     x19, #GSUB_CTRL_PRUNE
    b.ne    .Lgsdci_loop
    cmp     x9, #3
    b.ne    .Lgsdci_loop
    cmp     x10, #PB_WT_VARINT
    b.ne    .Lgsdci_fail
    mov     x24, x11                    /* backoff */
    b       .Lgsdci_loop
.Lgsdci_topic:
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lgsdci_fail
    cmp     x12, #GSUB_MAX_TOPIC
    b.hi    .Lgsdci_fail
    stp     x11, x12, [x22, #GSUB_C_TOPIC_PTR]
    b       .Lgsdci_loop
.Lgsdci_ihave_f:
    cmp     x9, #2
    b.ne    .Lgsdci_loop
    b       .Lgsdci_msgid
.Lgsdci_iwant:
    cmp     x9, #1
    b.ne    .Lgsdci_loop
.Lgsdci_msgid:
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lgsdci_fail
    cbnz    x24, .Lgsdci_mid_cnt
    stp     x11, x12, [x22, #GSUB_C_MSGID_PTR]
.Lgsdci_mid_cnt:
    add     x24, x24, #1
    b       .Lgsdci_loop
.Lgsdci_ok:
    str     x24, [x22, #GSUB_C_BACKOFF]
    mov     x0, #MAKO_OK
    b       .Lgsdci_ep
.Lgsdci_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lgsdci_ep:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lgsdci_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_decode_ctrl_inner

/* 14. i64 mako_gsub_decode_control(const u8 *buf, u64 len, MakoGsubCtrl *out)
 *     -> MAKO_OK or MAKO_ERR_INVALID. Decodes first recognized ControlMessage entry. */
FN_BEGIN mako_gsub_decode_control
    cbz     x1, .Lgsdc_inv
    movz    x4, #0x0000
    movk    x4, #0x0010, lsl #16
    cmp     x1, x4
    b.hi    .Lgsdc_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    mov     x22, #0                     /* pos */
.Lgsdc_loop:
    cmp     x22, x20
    b.hs    .Lgsdc_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    add     x3, sp, #48                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lgsdc_fail
    mov     x22, x0
    ldp     x9, x10, [sp, #(48 + PBF_FIELD_NUM)]
    ldp     x11, x12, [sp, #(48 + PBF_VAL_OR_PTR)]
    cmp     x9, #GSUB_CTRL_IHAVE
    b.lo    .Lgsdc_loop
    cmp     x9, #GSUB_CTRL_PRUNE
    b.hi    .Lgsdc_loop
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lgsdc_fail
    mov     x0, x9
    mov     x1, x11
    mov     x2, x12
    mov     x3, x21
    bl      SYM(mako_gsub_decode_ctrl_inner)
    b       .Lgsdc_ep
.Lgsdc_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lgsdc_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lgsdc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_decode_control

/* 15. i64 mako_gsub_decode_rpc_step(const u8 *buf, u64 len, u64 pos, MakoGsubRpcItem *out)
 *     -> next_pos in (pos..len], or MAKO_ERR_BOUNDS / MAKO_ERR_INVALID. */
FN_BEGIN mako_gsub_decode_rpc_step
    cmp     x2, x1
    b.hs    .Lgsdrs_oob
    movz    x4, #0x0000
    movk    x4, #0x0010, lsl #16
    cmp     x1, x4
    b.hi    .Lgsdrs_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3                     /* out */
    add     x3, sp, #32                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lgsdrs_ep
    ldp     x9, x10, [sp, #(32 + PBF_FIELD_NUM)]
    ldp     x11, x12, [sp, #(32 + PBF_VAL_OR_PTR)]
    cmp     x9, #1
    b.lo    .Lgsdrs_unk
    cmp     x9, #3
    b.hi    .Lgsdrs_unk
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lgsdrs_inv_ep
    mov     x4, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x9, x11, [x4, #GSUB_RI_KIND]
    str     x12, [x4, #GSUB_RI_LEN]
    ret
.Lgsdrs_unk:
    mov     x4, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     xzr, xzr, [x4, #GSUB_RI_KIND]
    str     xzr, [x4, #GSUB_RI_LEN]
    ret
.Lgsdrs_inv_ep:
    mov     x0, #MAKO_ERR_INVALID
.Lgsdrs_ep:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgsdrs_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lgsdrs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_decode_rpc_step

/* 16. i64 mako_gsub_op_topic(u64 chain_id, u64 version, u8 *dst, u64 cap)
 *     -> written len in [20..39] for "/optimism/<chain_id>/<version>/blocks", or ERR. */
FN_BEGIN mako_gsub_op_topic
    cmp     x1, #GSUB_OP_MAX_VER
    b.hi    .Lgsot_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                     /* version in 0..3 */
    mov     x20, x2                     /* dst */
    mov     x21, x3                     /* cap */
    /* Format chain_id decimal into stack scratch [sp+48..sp+79]. */
    add     x1, sp, #48
    bl      SYM(mako_u64_to_dec)
    mov     x22, x0                     /* dlen in [1..20] */
    add     x9, x22, #19                /* total = 10 + dlen + 2 + 7 */
    cmp     x9, x21
    b.hi    .Lgsot_oob
    /* Copy "/optimism/" (10 bytes). */
    mov     x0, x20
    ADR_PAGE(x1, .Lgs_op_pfx)
    ADD_PAGEOFF(x1, .Lgs_op_pfx)
    mov     x2, #10
    bl      SYM(mako_bufio_copy)
    /* Copy decimal chain_id (dlen bytes). */
    add     x0, x20, #10
    add     x1, sp, #48
    mov     x2, x22
    bl      SYM(mako_bufio_copy)
    /* Write '/' + ('0' + version). */
    add     x10, x22, #10
    mov     w11, #'/'
    strb    w11, [x20, x10]
    add     x10, x10, #1
    add     w12, w19, #'0'
    strb    w12, [x20, x10]
    add     x10, x10, #1
    /* Copy "/blocks" (7 bytes). */
    add     x0, x20, x10
    ADR_PAGE(x1, .Lgs_op_sfx)
    ADD_PAGEOFF(x1, .Lgs_op_sfx)
    mov     x2, #7
    bl      SYM(mako_bufio_copy)
    add     x0, x22, #19
    b       .Lgsot_ep
.Lgsot_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgsot_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lgsot_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_op_topic

/* 17. i64 mako_gsub_op_msg_id(u64 valid_snappy, const u8 *topic, u64 tlen,
 *                             const u8 *data, u64 dlen, u8 out_id[20])
 *     -> MAKO_OK | MAKO_ERR_INVALID. SHA256(domain_le32 || tlen_le64 || topic || data)[0..20]. */
FN_BEGIN mako_gsub_op_msg_id
    cbz     x2, .Lgsid_inv
    cmp     x2, #GSUB_MAX_TOPIC
    b.hi    .Lgsid_inv
    movz    x6, #0x0000
    movk    x6, #0x0010, lsl #16
    cmp     x4, x6
    b.hi    .Lgsid_inv
    sub     sp, sp, #224
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x0, #0
    cset    w9, ne                      /* domain_le32 = 0 or 1 */
    mov     x19, x1                     /* topic */
    mov     x20, x2                     /* tlen */
    mov     x21, x3                     /* data */
    mov     x22, x4                     /* dlen */
    mov     x23, x5                     /* out_id */
    /* Stack layout: [64..75] 12B hdr (domain_le32 || tlen_le64),
     * [80..191] Sha256Ctx (112B), [192..223] digest (32B). */
    str     w9, [sp, #64]
    str     x20, [sp, #68]
    add     x0, sp, #80
    bl      SYM(mako_sha256_init)
    add     x0, sp, #80
    add     x1, sp, #64
    mov     x2, #12
    bl      SYM(mako_sha256_update)
    add     x0, sp, #80
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_sha256_update)
    add     x0, sp, #80
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_update)
    add     x0, sp, #80
    add     x1, sp, #192
    bl      SYM(mako_sha256_final)
    /* Copy first 20 bytes after restoring callee-saved regs. */
    ldp     x6, x7, [sp, #192]
    ldr     w8, [sp, #208]
    mov     x5, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #224
    stp     x6, x7, [x5, #0]
    str     w8, [x5, #16]
    mov     x0, #MAKO_OK
    ret
.Lgsid_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gsub_op_msg_id

/* 18. void mako_gsub_seen_init(MakoGsubSeen *cache). Clears header & 64 slots. Pure leaf. */
FN_BEGIN mako_gsub_seen_init
    stp     xzr, xzr, [x0, #GSUB_SC_HEAD]
    add     x1, x0, #GSUB_SC_ENTRIES
    mov     x2, #0
.Lgssi_loop:
    cmp     x2, #GSUB_SEEN_CAP
    b.hs    .Lgssi_done
    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    add     x1, x1, #GSUB_SE_SIZE
    add     x2, x2, #1
    b       .Lgssi_loop
.Lgssi_done:
    ret
FN_END mako_gsub_seen_init

/* 19. u64 mako_gsub_seen_has(const MakoGsubSeen *cache, const u8 id[20], u64 now_ns)
 *     -> 1 if non-expired matching entry exists, else 0. */
FN_BEGIN mako_gsub_seen_has
    ldr     x9, [x0, #GSUB_SC_COUNT]
    cbz     x9, .Lgssh_no
    cmp     x9, #GSUB_SEEN_CAP
    b.hi    .Lgssh_no
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    add     x19, x0, #GSUB_SC_ENTRIES   /* entry ptr */
    mov     x20, x1                     /* id[20] */
    mov     x21, x2                     /* now_ns */
    mov     x22, x9                     /* count <= 64 */
    mov     x23, #0                     /* idx */
.Lgssh_loop:
    cmp     x23, x22
    b.hs    .Lgssh_miss
    ldr     x10, [x19, #GSUB_SE_EXPIRY]
    cmp     x10, x21
    b.ls    .Lgssh_next                 /* expired: expiry <= now_ns */
    mov     x0, x19
    mov     x1, #GSUB_OP_MSG_ID_LEN
    mov     x2, x20
    mov     x3, #GSUB_OP_MSG_ID_LEN
    bl      SYM(mako_msel_bytes_eq)
    cbnz    x0, .Lgssh_hit
.Lgssh_next:
    add     x19, x19, #GSUB_SE_SIZE
    add     x23, x23, #1
    b       .Lgssh_loop
.Lgssh_hit:
    mov     x0, #1
    b       .Lgssh_ep
.Lgssh_miss:
    mov     x0, #0
.Lgssh_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgssh_no:
    mov     x0, #0
    ret
FN_END mako_gsub_seen_has

/* 20. u64 mako_gsub_seen_insert(MakoGsubSeen *cache, const u8 id[20], u64 now_ns, u64 ttl_ns)
 *     -> 0 if already active (duplicate), 1 if inserted (or refreshed after expiry). */
FN_BEGIN mako_gsub_seen_insert
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* cache */
    mov     x20, x1                     /* id[20] */
    mov     x21, x2                     /* now_ns */
    mov     x22, x3                     /* ttl_ns */
    bl      SYM(mako_gsub_seen_has)
    cbnz    x0, .Lgssin_dup
    /* Saturating expiry = sat_add(now_ns, ttl_ns). */
    adds    x23, x21, x22
    csinv   x23, x23, xzr, cc
    ldr     x9, [x19, #GSUB_SC_HEAD]
    and     x9, x9, #(GSUB_SEEN_CAP - 1)
    lsl     x10, x9, #5                 /* head * 32 */
    add     x24, x19, #GSUB_SC_ENTRIES
    add     x24, x24, x10               /* slot ptr */
    /* Copy 20B message ID into slot. */
    mov     x0, x24
    mov     x1, x20
    mov     x2, #GSUB_OP_MSG_ID_LEN
    bl      SYM(mako_bufio_copy)
    /* Store expiry and advance circular head + saturated count. */
    str     xzr, [x24, #20]
    str     x23, [x24, #GSUB_SE_EXPIRY]
    ldr     x9, [x19, #GSUB_SC_HEAD]
    add     x9, x9, #1
    and     x9, x9, #(GSUB_SEEN_CAP - 1)
    ldr     x10, [x19, #GSUB_SC_COUNT]
    cmp     x10, #GSUB_SEEN_CAP
    b.hs    .Lgssin_keep_cnt
    add     x10, x10, #1
    b       .Lgssin_save
.Lgssin_keep_cnt:
    mov     x10, #GSUB_SEEN_CAP
.Lgssin_save:
    stp     x9, x10, [x19, #GSUB_SC_HEAD]
    mov     x0, #1
    b       .Lgssin_ep
.Lgssin_dup:
    mov     x0, #0
.Lgssin_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_gsub_seen_insert

SECTION_RODATA
.balign 8
.Lgs_op_pfx:
    .ascii  "/optimism/"
.Lgs_op_sfx:
    .ascii  "/blocks"
