/* libp2p multistream-select v1.0.0 (/multistream/1.0.0) protocol negotiator:
 * uvarint + '\n' message codec, initiator/responder state machines, 'na' fallback & allowlist. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

SECTION_RODATA
.Lmsel_hdr_str:
    .ascii  "/multistream/1.0.0"

.text

/* 1. u64 mako_msel_bytes_eq(const u8 *a, u64 alen, const u8 *b, u64 blen) -> 0 | 1. Leaf. */
FN_BEGIN mako_msel_bytes_eq
    cmp     x1, x3
    b.ne    .Lmbe_no
    mov     x4, #0
.Lmbe_loop:
    cmp     x4, x1
    b.hs    .Lmbe_yes
    ldrb    w5, [x0, x4]
    ldrb    w6, [x2, x4]
    cmp     w5, w6
    b.ne    .Lmbe_no
    add     x4, x4, #1
    b       .Lmbe_loop
.Lmbe_yes:
    mov     x0, #1
    ret
.Lmbe_no:
    mov     x0, #0
    ret
FN_END mako_msel_bytes_eq

/* 2. u64 mako_msel_valid_payload(const u8 *buf, u64 len) -> 0 | 1.
 * Rejects empty, > MSEL_MAX_MSG (1024), or any byte outside printable ASCII 0x21..0x7E. Leaf. */
FN_BEGIN mako_msel_valid_payload
    cbz     x1, .Lmvp_no
    cmp     x1, #MSEL_MAX_MSG
    b.hi    .Lmvp_no
    mov     x2, #0
.Lmvp_loop:
    cmp     x2, x1
    b.hs    .Lmvp_yes
    ldrb    w3, [x0, x2]
    sub     w4, w3, #0x21
    cmp     w4, #(0x7e - 0x21)
    b.hi    .Lmvp_no
    add     x2, x2, #1
    b       .Lmvp_loop
.Lmvp_yes:
    mov     x0, #1
    ret
.Lmvp_no:
    mov     x0, #0
    ret
FN_END mako_msel_valid_payload

/* 3. i64 mako_msel_encode_msg(const u8 *payload, u64 len, u8 *dst, u64 cap)
 *   -> total bytes written | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_msel_encode_msg
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* payload */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* cap */
    bl      SYM(mako_msel_valid_payload)
    cbz     x0, .Lmem_inv
    add     x0, x20, #1                 /* frame_len = len + 1 */
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ma_uvarint_encode)
    tbnz    x0, #63, .Lmem_done
    mov     x23, x0                     /* vlen in [1..10] */
    add     x9, x23, x20
    add     x9, x9, #1                  /* total = vlen + len + 1 */
    cmp     x9, x22
    b.hi    .Lmem_bnd
    add     x0, x21, x23                /* dst + vlen */
    mov     x1, x19                     /* payload */
    mov     x2, x20                     /* len */
    bl      SYM(mako_bufio_copy)
    add     x9, x23, x20
    mov     w10, #0x0a                  /* '\n' */
    strb    w10, [x21, x9]
    add     x0, x9, #1
    b       .Lmem_done
.Lmem_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lmem_done
.Lmem_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmem_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_msel_encode_msg

/* 4. i64 mako_msel_decode_msg(const u8 *src, u64 len, const u8 **payload_out,
 *                             u64 *payload_len_out, u64 *consumed_out)
 *   -> MAKO_OK | ERR_UNDERFLOW | ERR_INVALID | ERR_OVERFLOW. */
FN_BEGIN mako_msel_decode_msg
    cbz     x1, .Lmdm_und_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* payload_out */
    mov     x22, x3                     /* payload_len_out */
    mov     x23, x4                     /* consumed_out */
    add     x2, sp, #64                 /* &frame_len */
    add     x3, sp, #72                 /* &used */
    bl      SYM(mako_ma_uvarint_decode)
    cbnz    x0, .Lmdm_err
    ldp     x9, x10, [sp, #64]          /* x9=frame_len, x10=used */
    cmp     x9, #2
    b.lo    .Lmdm_inv
    cmp     x9, #(MSEL_MAX_MSG + 1)
    b.hi    .Lmdm_ovf
    add     x11, x10, x9                /* total = used + frame_len */
    cmp     x11, x20
    b.hi    .Lmdm_und
    sub     x12, x11, #1
    ldrb    w13, [x19, x12]
    cmp     w13, #0x0a                  /* trailing '\n' required */
    b.ne    .Lmdm_inv
    add     x24, x19, x10               /* payload_ptr */
    sub     x1, x9, #1                  /* payload_len */
    str     x1, [sp, #64]
    str     x11, [sp, #72]
    mov     x0, x24
    bl      SYM(mako_msel_valid_payload)
    cbz     x0, .Lmdm_inv
    ldp     x9, x10, [sp, #64]          /* x9=payload_len, x10=total */
    mov     x11, x24
    mov     x12, x21
    mov     x13, x22
    mov     x14, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x11, [x12]
    str     x9, [x13]
    str     x10, [x14]
    mov     x0, #MAKO_OK
    ret
.Lmdm_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lmdm_err
.Lmdm_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lmdm_err
.Lmdm_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lmdm_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lmdm_und_fast:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_msel_decode_msg

/* 5. i64 mako_msel_init(MakoMselState *st, u64 role, u64 num_protos)
 *   -> MAKO_OK | MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_msel_init
    cmp     x1, #MSEL_ROLE_RESPONDER
    b.hi    .Lmi_inv
    cbz     x2, .Lmi_inv
    cmp     x2, #MSEL_MAX_PROTOS
    b.hi    .Lmi_inv
    stp     x1, xzr, [x0, #MSEL_ROLE]   /* role, stage=WAIT_HDR(0) */
    mov     x3, #-1
    stp     xzr, x3, [x0, #MSEL_PROPOSED] /* proposed=0, selected=UINT64_MAX */
    stp     xzr, x2, [x0, #MSEL_STEPS]  /* steps=0, num_protos */
    stp     xzr, xzr, [x0, #MSEL_HDR_SENT]
    mov     x0, #MAKO_OK
    ret
.Lmi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_msel_init

/* 6. u64 mako_msel_is_header(const u8 *buf, u64 len) -> 0 | 1. */
FN_BEGIN mako_msel_is_header
    cmp     x1, #MSEL_HDR_STR_LEN
    b.ne    .Lmih_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, .Lmsel_hdr_str)
    ADD_PAGEOFF(x2, .Lmsel_hdr_str)
    mov     x3, #MSEL_HDR_STR_LEN
    bl      SYM(mako_msel_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lmih_no:
    mov     x0, #0
    ret
FN_END mako_msel_is_header

/* 7. u64 mako_msel_is_na(const u8 *buf, u64 len) -> 0 | 1. Pure leaf. */
FN_BEGIN mako_msel_is_na
    cmp     x1, #2
    b.ne    .Lmin_no
    ldrb    w2, [x0, #0]
    cmp     w2, #'n'
    b.ne    .Lmin_no
    ldrb    w3, [x0, #1]
    cmp     w3, #'a'
    b.ne    .Lmin_no
    mov     x0, #1
    ret
.Lmin_no:
    mov     x0, #0
    ret
FN_END mako_msel_is_na

/* 8. i64 mako_msel_encode_header(u8 *dst, u64 cap) -> 20 | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_msel_encode_header
    cmp     x1, #MSEL_HDR_WIRE_LEN
    b.lo    .Lmeh_bnd
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x0
    mov     x3, x1
    ADR_PAGE(x0, .Lmsel_hdr_str)
    ADD_PAGEOFF(x0, .Lmsel_hdr_str)
    mov     x1, #MSEL_HDR_STR_LEN
    bl      SYM(mako_msel_encode_msg)
    ldp     x29, x30, [sp], #16
    ret
.Lmeh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_msel_encode_header

/* 9. i64 mako_msel_encode_na(u8 *dst, u64 cap) -> 4 | MAKO_ERR_BOUNDS. Pure leaf. */
FN_BEGIN mako_msel_encode_na
    cmp     x1, #MSEL_NA_WIRE_LEN
    b.lo    .Lmen_bnd
    mov     w2, #3
    strb    w2, [x0, #0]
    mov     w2, #'n'
    strb    w2, [x0, #1]
    mov     w2, #'a'
    strb    w2, [x0, #2]
    mov     w2, #0x0a
    strb    w2, [x0, #3]
    mov     x0, #MSEL_NA_WIRE_LEN
    ret
.Lmen_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_msel_encode_na

/* 10. i64 mako_msel_find_proto(const MakoMselEntry *protos, u64 num_protos,
 *                              const u8 *name, u64 name_len) -> idx 0..15 | ERR_NOT_FOUND. */
FN_BEGIN mako_msel_find_proto
    cmp     x1, #MSEL_MAX_PROTOS
    b.hi    .Lmfp_nf_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* protos */
    mov     x20, x1                     /* num_protos */
    mov     x21, x2                     /* name */
    mov     x22, x3                     /* name_len */
    mov     x23, #0                     /* idx */
.Lmfp_loop:
    cmp     x23, x20
    b.hs    .Lmfp_nf
    lsl     x9, x23, #4                 /* idx * 16 */
    add     x9, x19, x9
    ldp     x0, x1, [x9, #MSEL_ENT_PTR]
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_msel_bytes_eq)
    cbnz    x0, .Lmfp_hit
    add     x23, x23, #1
    b       .Lmfp_loop
.Lmfp_hit:
    mov     x0, x23
    b       .Lmfp_done
.Lmfp_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lmfp_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lmfp_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_msel_find_proto

/* 11. i64 mako_msel_initiator_start(MakoMselState *st, const MakoMselEntry *protos,
 *                                   u8 *out, u64 cap) -> written | ERR_*.
 * Optimistically pipelines "/multistream/1.0.0" + protos[0] into out[0..cap). */
FN_BEGIN mako_msel_initiator_start
    ldp     x9, x10, [x0, #MSEL_ROLE]   /* x9=role, x10=stage */
    cbnz    x9, .Lmis_inv
    cbnz    x10, .Lmis_inv
    ldr     x11, [x0, #MSEL_HDR_SENT]
    cbnz    x11, .Lmis_inv
    ldr     x12, [x0, #MSEL_NUM_PROTOS]
    cbz     x12, .Lmis_inv
    cmp     x12, #MSEL_MAX_PROTOS
    b.hi    .Lmis_inv
    ldp     x13, x14, [x1, #MSEL_ENT_PTR] /* protos[0] */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* st */
    mov     x20, x2                     /* out */
    mov     x21, x3                     /* cap */
    mov     x22, x13                    /* p0.ptr */
    mov     x23, x14                    /* p0.len */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_msel_encode_header)
    tbnz    x0, #63, .Lmis_done
    mov     x24, x0                     /* hlen */
    cmp     x24, x21
    b.hi    .Lmis_bnd
    mov     x0, x22
    mov     x1, x23
    add     x2, x20, x24
    sub     x3, x21, x24
    bl      SYM(mako_msel_encode_msg)
    tbnz    x0, #63, .Lmis_done
    mov     x9, #1
    str     x9, [x19, #MSEL_HDR_SENT]
    add     x0, x24, x0
    b       .Lmis_done
.Lmis_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmis_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lmis_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_msel_initiator_start

/* 12. i64 mako_msel_step_initiator(MakoMselState *st, const MakoMselEntry *protos,
 *                                  const u8 *msg, u64 msg_len, u8 *reply_out, u64 cap)
 *   -> reply_bytes (0 if done/wait) | ERR_*. */
FN_BEGIN mako_msel_step_initiator
    ldp     x9, x10, [x0, #MSEL_ROLE]   /* x9=role, x10=stage */
    cbnz    x9, .Lmsi_inv
    cmp     x10, #MSEL_ST_NEGOTIATE
    b.hi    .Lmsi_inv
    ldp     x11, x12, [x0, #MSEL_STEPS] /* x11=steps, x12=num_protos */
    cmp     x11, #MSEL_MAX_STEPS
    b.hs    .Lmsi_ovf
    cbz     x12, .Lmsi_inv
    cmp     x12, #MSEL_MAX_PROTOS
    b.hi    .Lmsi_inv
    ldr     x13, [x0, #MSEL_PROPOSED]
    cmp     x13, x12
    b.hs    .Lmsi_inv
    add     x11, x11, #1
    str     x11, [x0, #MSEL_STEPS]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* protos */
    mov     x21, x2                     /* msg */
    mov     x22, x3                     /* msg_len */
    mov     x23, x4                     /* reply_out */
    mov     x24, x5                     /* cap */
    mov     x25, x13                    /* proposed */
    mov     x26, x12                    /* num_protos */
    cbnz    x10, .Lmsi_neg
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_msel_is_header)
    cbz     x0, .Lmsi_fail_inv
    mov     x9, #MSEL_ST_NEGOTIATE
    str     x9, [x19, #MSEL_STAGE]
    mov     x0, #0
    b       .Lmsi_done
.Lmsi_neg:
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_msel_is_na)
    cbnz    x0, .Lmsi_na
    lsl     x9, x25, #4
    add     x9, x20, x9
    ldp     x2, x3, [x9, #MSEL_ENT_PTR]
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_msel_bytes_eq)
    cbz     x0, .Lmsi_fail_inv
    mov     x9, #MSEL_ST_SELECTED
    str     x9, [x19, #MSEL_STAGE]
    str     x25, [x19, #MSEL_SELECTED]
    mov     x0, #0
    b       .Lmsi_done
.Lmsi_na:
    add     x25, x25, #1
    str     x25, [x19, #MSEL_PROPOSED]
    cmp     x25, x26
    b.hs    .Lmsi_unsup
    lsl     x9, x25, #4
    add     x9, x20, x9
    ldp     x0, x1, [x9, #MSEL_ENT_PTR]
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_msel_encode_msg)
    b       .Lmsi_done
.Lmsi_unsup:
    mov     x9, #MSEL_ST_FAILED
    str     x9, [x19, #MSEL_STAGE]
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lmsi_done
.Lmsi_fail_inv:
    mov     x9, #MSEL_ST_FAILED
    str     x9, [x19, #MSEL_STAGE]
    mov     x0, #MAKO_ERR_INVALID
.Lmsi_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lmsi_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lmsi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_msel_step_initiator

/* 13. i64 mako_msel_step_responder(MakoMselState *st, const MakoMselEntry *protos,
 *                                  const u8 *msg, u64 msg_len, u8 *reply_out, u64 cap)
 *   -> reply_bytes (> 0) | ERR_*. */
FN_BEGIN mako_msel_step_responder
    ldp     x9, x10, [x0, #MSEL_ROLE]   /* x9=role, x10=stage */
    cmp     x9, #MSEL_ROLE_RESPONDER
    b.ne    .Lmsr_inv
    cmp     x10, #MSEL_ST_NEGOTIATE
    b.hi    .Lmsr_inv
    ldp     x11, x12, [x0, #MSEL_STEPS] /* x11=steps, x12=num_protos */
    cmp     x11, #MSEL_MAX_STEPS
    b.hs    .Lmsr_ovf
    cbz     x12, .Lmsr_inv
    cmp     x12, #MSEL_MAX_PROTOS
    b.hi    .Lmsr_inv
    add     x11, x11, #1
    str     x11, [x0, #MSEL_STEPS]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* protos */
    mov     x21, x2                     /* msg */
    mov     x22, x3                     /* msg_len */
    mov     x23, x4                     /* reply_out */
    mov     x24, x5                     /* cap */
    mov     x25, x12                    /* num_protos */
    cbnz    x10, .Lmsr_neg
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_msel_is_header)
    cbz     x0, .Lmsr_fail_inv
    mov     x9, #MSEL_ST_NEGOTIATE
    str     x9, [x19, #MSEL_STAGE]
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_msel_encode_header)
    b       .Lmsr_done
.Lmsr_neg:
    mov     x0, x20
    mov     x1, x25
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_msel_find_proto)
    tbnz    x0, #63, .Lmsr_na
    mov     x9, #MSEL_ST_SELECTED
    str     x9, [x19, #MSEL_STAGE]
    str     x0, [x19, #MSEL_SELECTED]
    lsl     x10, x0, #4
    add     x10, x20, x10
    ldp     x0, x1, [x10, #MSEL_ENT_PTR]
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_msel_encode_msg)
    b       .Lmsr_done
.Lmsr_na:
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_msel_encode_na)
    b       .Lmsr_done
.Lmsr_fail_inv:
    mov     x9, #MSEL_ST_FAILED
    str     x9, [x19, #MSEL_STAGE]
    mov     x0, #MAKO_ERR_INVALID
.Lmsr_done:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lmsr_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lmsr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_msel_step_responder
