/* libp2p Identify v1.0.0 (/ipfs/id/1.0.0) protobuf codec, PeerID multihash derivation,
 * and Base / OP Stack peer capability matcher. Pure AArch64, zero-alloc. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* 1. void mako_ident_zero(MakoIdentify *id). Zeroes 288-byte struct via 18 x 16B loop. Leaf. */
FN_BEGIN mako_ident_zero
    mov     x1, #0
.Lidzr_loop:
    cmp     x1, #(IDENT_SIZE / 16)
    b.hs    .Lidzr_done
    add     x2, x0, x1, lsl #4
    stp     xzr, xzr, [x2]
    add     x1, x1, #1
    b       .Lidzr_loop
.Lidzr_done:
    ret
FN_END mako_ident_zero

/* 2. i64 mako_ident_pubkey_encode(u64 key_type, const u8 *key, u64 klen, u8 *dst, u64 cap)
 *    -> written len (36 for Ed25519, 37 for Secp256k1), or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_ident_pubkey_encode
    cmp     x0, #IDENT_KT_ED25519
    b.eq    .Lidpke_ed
    cmp     x0, #IDENT_KT_SECP256K1
    b.ne    .Lidpke_inv
    cmp     x2, #IDENT_SECP256K1_KEY_LEN
    b.ne    .Lidpke_inv
    b       .Lidpke_fit
.Lidpke_ed:
    cmp     x2, #IDENT_ED25519_KEY_LEN
    b.ne    .Lidpke_inv
.Lidpke_fit:
    add     x5, x2, #4                  /* 0x08 <kt> 0x12 <klen> <key> */
    cmp     x5, x4
    b.hi    .Lidpke_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2                     /* klen (32 or 33) */
    mov     x20, x3                     /* dst */
    mov     w6, #0x08                   /* field 1 varint: Type */
    strb    w6, [x20, #0]
    strb    w0, [x20, #1]
    mov     w6, #0x12                   /* field 2 bytes: Data */
    strb    w6, [x20, #2]
    strb    w19, [x20, #3]
    add     x0, x20, #4
    /* x1 = key, x2 = klen already in place */
    bl      SYM(mako_bufio_copy)
    add     x0, x19, #4
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lidpke_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lidpke_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ident_pubkey_encode

/* 3. i64 mako_ident_pubkey_decode(const u8 *buf, u64 len, u64 *type_out,
 *                                 const u8 **key_out, u64 *klen_out)
 *    -> MAKO_OK or MAKO_ERR_INVALID. Accepts Ed25519 (32B) or Secp256k1 (33B). */
FN_BEGIN mako_ident_pubkey_decode
    cbz     x1, .Lidpkd_inv
    cmp     x1, #IDENT_MAX_PK_LEN
    b.hi    .Lidpkd_inv
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* type_out */
    mov     x22, x3                     /* key_out */
    mov     x23, x4                     /* klen_out */
    mov     x24, #0                     /* pos */
    mov     x25, #0                     /* key_type */
    mov     x26, #0                     /* key_ptr */
    mov     x27, #0                     /* klen */
.Lidpkd_loop:
    cmp     x24, x20
    b.hs    .Lidpkd_check
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    add     x3, sp, #96                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lidpkd_fail
    mov     x24, x0
    ldp     x9, x10, [sp, #(96 + PBF_FIELD_NUM)]
    ldp     x11, x12, [sp, #(96 + PBF_VAL_OR_PTR)]
    cmp     x9, #1
    b.eq    .Lidpkd_f1
    cmp     x9, #2
    b.ne    .Lidpkd_loop
    cmp     x10, #PB_WT_BYTES
    b.ne    .Lidpkd_fail
    mov     x26, x11
    mov     x27, x12
    b       .Lidpkd_loop
.Lidpkd_f1:
    cmp     x10, #PB_WT_VARINT
    b.ne    .Lidpkd_fail
    mov     x25, x11
    b       .Lidpkd_loop
.Lidpkd_check:
    cmp     x25, #IDENT_KT_ED25519
    b.eq    .Lidpkd_ed
    cmp     x25, #IDENT_KT_SECP256K1
    b.ne    .Lidpkd_fail
    cmp     x27, #IDENT_SECP256K1_KEY_LEN
    b.ne    .Lidpkd_fail
    b       .Lidpkd_ok
.Lidpkd_ed:
    cmp     x27, #IDENT_ED25519_KEY_LEN
    b.ne    .Lidpkd_fail
.Lidpkd_ok:
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x25
    mov     x6, x26
    mov     x7, x27
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    str     x5, [x2]
    str     x6, [x3]
    str     x7, [x4]
    mov     x0, #MAKO_OK
    ret
.Lidpkd_fail:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
.Lidpkd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ident_pubkey_decode

/* 4. i64 mako_ident_peer_id_from_pubkey(const u8 *pb_pk, u64 pk_len, u8 *dst, u64 cap)
 *    -> PeerID multihash length (2 + pk_len if <=42, else 34), or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_ident_peer_id_from_pubkey
    cbz     x1, .Lidpid_inv
    cmp     x1, #IDENT_MAX_PK_LEN
    b.hi    .Lidpid_inv
    cmp     x1, #IDENT_PEER_ID_INLINE
    b.hi    .Lidpid_sha
    add     x4, x1, #2
    cmp     x4, x3
    b.hi    .Lidpid_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                     /* pk_len */
    mov     x20, x2                     /* dst */
    strb    wzr, [x20, #0]              /* identity multihash code 0x00 */
    strb    w19, [x20, #1]              /* length <= 42 */
    mov     x2, x19
    mov     x1, x0
    add     x0, x20, #2
    bl      SYM(mako_bufio_copy)
    add     x0, x19, #2
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lidpid_sha:
    cmp     x3, #34
    b.lo    .Lidpid_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* dst */
    mov     w5, #0x12                   /* sha2-256 multihash code */
    mov     w6, #0x20                   /* 32-byte digest length */
    strb    w5, [x19, #0]
    strb    w6, [x19, #1]
    mov     x2, x1                      /* pk_len */
    mov     x1, x0                      /* pb_pk */
    add     x0, x19, #2                 /* dst + 2 */
    bl      SYM(mako_sha256)
    mov     x0, #34
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lidpid_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lidpid_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ident_peer_id_from_pubkey

/* 5. i64 mako_ident_init_default(MakoIdentify *id, const u8 *pb_pk, u64 pk_len)
 *    -> MAKO_OK or MAKO_ERR_INVALID. Sets protocolVersion="ipfs/0.1.0", agent="mako/0.1.0". */
FN_BEGIN mako_ident_init_default
    cmp     x2, #IDENT_MAX_PK_LEN
    b.hi    .Lidid_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* id */
    mov     x20, x1                     /* pb_pk */
    mov     x21, x2                     /* pk_len */
    bl      SYM(mako_ident_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x1, x2, [x0, #IDENT_PK_PTR]
    ADR_PAGE(x3, .Lid_pver_str)
    ADD_PAGEOFF(x3, .Lid_pver_str)
    mov     x4, #10                     /* len("ipfs/0.1.0") */
    stp     x3, x4, [x0, #IDENT_PVER_PTR]
    ADR_PAGE(x5, .Lid_aver_str)
    ADD_PAGEOFF(x5, .Lid_aver_str)
    mov     x6, #10                     /* len("mako/0.1.0") */
    stp     x5, x6, [x0, #IDENT_AVER_PTR]
    mov     x0, #MAKO_OK
    ret
.Lidid_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ident_init_default

/* 6. i64 mako_ident_add_listen_addr(MakoIdentify *id, const u8 *maddr, u64 mlen)
 *    -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Pure leaf. */
FN_BEGIN mako_ident_add_listen_addr
    cbz     x2, .Lidala_inv
    cmp     x2, #IDENT_MAX_STR_LEN
    b.hi    .Lidala_inv
    ldr     x3, [x0, #IDENT_NUM_ADDRS]
    cmp     x3, #IDENT_MAX_ADDRS
    b.hs    .Lidala_full
    add     x4, x0, #IDENT_ADDRS_OFF
    add     x4, x4, x3, lsl #4
    stp     x1, x2, [x4]
    add     x3, x3, #1
    str     x3, [x0, #IDENT_NUM_ADDRS]
    mov     x0, #MAKO_OK
    ret
.Lidala_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lidala_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_ident_add_listen_addr

/* 7. i64 mako_ident_add_protocol(MakoIdentify *id, const u8 *proto, u64 plen)
 *    -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Pure leaf. */
FN_BEGIN mako_ident_add_protocol
    cbz     x2, .Lidap_inv
    cmp     x2, #IDENT_MAX_STR_LEN
    b.hi    .Lidap_inv
    ldr     x3, [x0, #IDENT_NUM_PROTOS]
    cmp     x3, #IDENT_MAX_PROTOS
    b.hs    .Lidap_full
    add     x4, x0, #IDENT_PROTOS_OFF
    add     x4, x4, x3, lsl #4
    stp     x1, x2, [x4]
    add     x3, x3, #1
    str     x3, [x0, #IDENT_NUM_PROTOS]
    mov     x0, #MAKO_OK
    ret
.Lidap_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lidap_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_ident_add_protocol

/* 8. i64 mako_ident_encode_hdr(const MakoIdentify *id, u8 *dst, u64 cap)
 *    -> bytes written for fields 1 (pk), 4 (obs), 5 (pver), 6 (aver), or ERR. */
FN_BEGIN mako_ident_encode_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* id */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, #0                     /* pos */
    /* Field 1: publicKey */
    ldp     x1, x2, [x19, #IDENT_PK_PTR]
    cbz     x2, .Lideh_f4
    mov     x0, #1
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lideh_ep
    add     x22, x22, x0
.Lideh_f4:
    /* Field 4: observedAddr */
    ldp     x1, x2, [x19, #IDENT_OBS_PTR]
    cbz     x2, .Lideh_f5
    mov     x0, #4
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lideh_ep
    add     x22, x22, x0
.Lideh_f5:
    /* Field 5: protocolVersion */
    ldp     x1, x2, [x19, #IDENT_PVER_PTR]
    cbz     x2, .Lideh_f6
    mov     x0, #5
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lideh_ep
    add     x22, x22, x0
.Lideh_f6:
    /* Field 6: agentVersion */
    ldp     x1, x2, [x19, #IDENT_AVER_PTR]
    cbz     x2, .Lideh_done
    mov     x0, #6
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lideh_ep
    add     x22, x22, x0
.Lideh_done:
    mov     x0, x22
.Lideh_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ident_encode_hdr

/* 9. i64 mako_ident_encode_lists(const MakoIdentify *id, u8 *dst, u64 cap)
 *    -> bytes written for repeated field 2 (listenAddrs) & field 3 (protocols), or ERR. */
FN_BEGIN mako_ident_encode_lists
    ldr     x9, [x0, #IDENT_NUM_ADDRS]
    ldr     x10, [x0, #IDENT_NUM_PROTOS]
    cmp     x9, #IDENT_MAX_ADDRS
    b.hi    .Lidel_inv
    cmp     x10, #IDENT_MAX_PROTOS
    b.hi    .Lidel_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* id */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, #0                     /* pos */
    mov     x23, x9                     /* num_addrs */
    mov     x24, x10                    /* num_protos */
    mov     x25, #0                     /* idx */
.Lidel_addrs:
    cmp     x25, x23
    b.hs    .Lidel_protos_init
    add     x11, x19, #IDENT_ADDRS_OFF
    add     x11, x11, x25, lsl #4
    ldp     x1, x2, [x11]
    mov     x0, #2                      /* field 2: listenAddrs */
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lidel_ep
    add     x22, x22, x0
    add     x25, x25, #1
    b       .Lidel_addrs
.Lidel_protos_init:
    mov     x25, #0
.Lidel_protos:
    cmp     x25, x24
    b.hs    .Lidel_ok
    add     x11, x19, #IDENT_PROTOS_OFF
    add     x11, x11, x25, lsl #4
    ldp     x1, x2, [x11]
    mov     x0, #3                      /* field 3: protocols */
    add     x3, x20, x22
    sub     x4, x21, x22
    bl      SYM(mako_gsub_pb_write_bytes_field)
    cmp     x0, #0
    b.lt    .Lidel_ep
    add     x22, x22, x0
    add     x25, x25, #1
    b       .Lidel_protos
.Lidel_ok:
    mov     x0, x22
.Lidel_ep:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lidel_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ident_encode_lists

/* 10. i64 mako_ident_encode(const MakoIdentify *id, u8 *dst, u64 cap)
 *     -> total bytes written for Identify protobuf message, or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_ident_encode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* id */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    bl      SYM(mako_ident_encode_hdr)
    cmp     x0, #0
    b.lt    .Lide_ep
    mov     x22, x0                     /* pos */
    mov     x0, x19
    add     x1, x20, x22
    sub     x2, x21, x22
    bl      SYM(mako_ident_encode_lists)
    cmp     x0, #0
    b.lt    .Lide_ep
    add     x0, x22, x0
.Lide_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ident_encode

/* 11. i64 mako_ident_apply_field(MakoIdentify *out, u64 fnum, u64 wt, const u8 *ptr, u64 flen)
 *     -> MAKO_OK or MAKO_ERR_INVALID. Dispatches one Identify protobuf field. Pure leaf. */
FN_BEGIN mako_ident_apply_field
    cmp     x1, #1
    b.eq    .Lidaf_pk
    cmp     x1, #2
    b.eq    .Lidaf_addr
    cmp     x1, #3
    b.eq    .Lidaf_proto
    cmp     x1, #4
    b.eq    .Lidaf_obs
    cmp     x1, #5
    b.eq    .Lidaf_pver
    cmp     x1, #6
    b.eq    .Lidaf_aver
    cmp     x1, #8
    b.eq    .Lidaf_spr
    mov     x0, #MAKO_OK                /* ignore unknown field numbers */
    ret
.Lidaf_pk:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    cmp     x4, #IDENT_MAX_PK_LEN
    b.hi    .Lidaf_inv
    stp     x3, x4, [x0, #IDENT_PK_PTR]
    mov     x0, #MAKO_OK
    ret
.Lidaf_addr:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    cmp     x4, #IDENT_MAX_STR_LEN
    b.hi    .Lidaf_inv
    ldr     x5, [x0, #IDENT_NUM_ADDRS]
    cmp     x5, #IDENT_MAX_ADDRS
    b.hs    .Lidaf_ok                   /* ignore overflow beyond 4 listenAddrs */
    add     x6, x0, #IDENT_ADDRS_OFF
    add     x6, x6, x5, lsl #4
    stp     x3, x4, [x6]
    add     x5, x5, #1
    str     x5, [x0, #IDENT_NUM_ADDRS]
    mov     x0, #MAKO_OK
    ret
.Lidaf_proto:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    cmp     x4, #IDENT_MAX_STR_LEN
    b.hi    .Lidaf_inv
    ldr     x5, [x0, #IDENT_NUM_PROTOS]
    cmp     x5, #IDENT_MAX_PROTOS
    b.hs    .Lidaf_ok                   /* ignore overflow beyond 8 protocols */
    add     x6, x0, #IDENT_PROTOS_OFF
    add     x6, x6, x5, lsl #4
    stp     x3, x4, [x6]
    add     x5, x5, #1
    str     x5, [x0, #IDENT_NUM_PROTOS]
    mov     x0, #MAKO_OK
    ret
.Lidaf_obs:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    cmp     x4, #IDENT_MAX_STR_LEN
    b.hi    .Lidaf_inv
    stp     x3, x4, [x0, #IDENT_OBS_PTR]
    mov     x0, #MAKO_OK
    ret
.Lidaf_pver:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    cmp     x4, #IDENT_MAX_STR_LEN
    b.hi    .Lidaf_inv
    stp     x3, x4, [x0, #IDENT_PVER_PTR]
    mov     x0, #MAKO_OK
    ret
.Lidaf_aver:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    cmp     x4, #IDENT_MAX_STR_LEN
    b.hi    .Lidaf_inv
    stp     x3, x4, [x0, #IDENT_AVER_PTR]
    mov     x0, #MAKO_OK
    ret
.Lidaf_spr:
    cmp     x2, #PB_WT_BYTES
    b.ne    .Lidaf_inv
    stp     x3, x4, [x0, #IDENT_SPR_PTR]
.Lidaf_ok:
    mov     x0, #MAKO_OK
    ret
.Lidaf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ident_apply_field

/* 12. i64 mako_ident_decode(const u8 *buf, u64 len, MakoIdentify *out)
 *     -> MAKO_OK or MAKO_ERR_INVALID. Parses full Identify protobuf into out. */
FN_BEGIN mako_ident_decode
    cmp     x1, #IDENT_MAX_MSG_LEN
    b.hi    .Lidd_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    mov     x0, x21
    bl      SYM(mako_ident_zero)
    mov     x22, #0                     /* pos */
.Lidd_loop:
    cmp     x22, x20
    b.hs    .Lidd_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    add     x3, sp, #48                 /* local MakoPbField (32B) */
    bl      SYM(mako_gsub_pb_read_field)
    cmp     x0, #0
    b.lt    .Lidd_fail
    mov     x22, x0
    mov     x0, x21
    ldp     x1, x2, [sp, #(48 + PBF_FIELD_NUM)]
    ldp     x3, x4, [sp, #(48 + PBF_VAL_OR_PTR)]
    bl      SYM(mako_ident_apply_field)
    cbnz    x0, .Lidd_fail
    b       .Lidd_loop
.Lidd_ok:
    mov     x0, #MAKO_OK
    b       .Lidd_ep
.Lidd_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lidd_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lidd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ident_decode

/* 13. u64 mako_ident_has_protocol(const MakoIdentify *id, const u8 *proto, u64 plen)
 *     -> 1 if id.protocols[] contains exact proto, else 0. */
FN_BEGIN mako_ident_has_protocol
    ldr     x9, [x0, #IDENT_NUM_PROTOS]
    cbz     x9, .Lidhp_no
    cmp     x9, #IDENT_MAX_PROTOS
    b.hi    .Lidhp_no
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* id */
    mov     x20, x1                     /* proto */
    mov     x21, x2                     /* plen */
    mov     x22, x9                     /* count <= 8 */
    mov     x23, #0                     /* idx */
.Lidhp_loop:
    cmp     x23, x22
    b.hs    .Lidhp_miss
    add     x10, x19, #IDENT_PROTOS_OFF
    add     x10, x10, x23, lsl #4
    ldp     x0, x1, [x10]
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_msel_bytes_eq)
    cbnz    x0, .Lidhp_hit
    add     x23, x23, #1
    b       .Lidhp_loop
.Lidhp_hit:
    mov     x0, #1
    b       .Lidhp_ep
.Lidhp_miss:
    mov     x0, #0
.Lidhp_ep:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lidhp_no:
    mov     x0, #0
    ret
FN_END mako_ident_has_protocol

/* 14. u64 mako_ident_cap_flags(const MakoIdentify *id)
 *     -> bitmask in [0..15] of IDENT_CAP_{IDENTIFY,GOSSIPSUB_11,PING,OP_BLOCKS}. */
FN_BEGIN mako_ident_cap_flags
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* id */
    mov     x20, #0                     /* flags */
    /* IDENT_CAP_IDENTIFY: "/ipfs/id/1.0.0" (14B) */
    ADR_PAGE(x1, .Lid_proto_id)
    ADD_PAGEOFF(x1, .Lid_proto_id)
    mov     x2, #14
    bl      SYM(mako_ident_has_protocol)
    cbz     x0, .Lidcf_g
    orr     x20, x20, #IDENT_CAP_IDENTIFY
.Lidcf_g:
    /* IDENT_CAP_GOSSIPSUB_11: "/meshsub/1.1.0" (14B) */
    mov     x0, x19
    ADR_PAGE(x1, .Lid_proto_gsub)
    ADD_PAGEOFF(x1, .Lid_proto_gsub)
    mov     x2, #14
    bl      SYM(mako_ident_has_protocol)
    cbz     x0, .Lidcf_p
    orr     x20, x20, #IDENT_CAP_GOSSIPSUB_11
.Lidcf_p:
    /* IDENT_CAP_PING: "/ipfs/ping/1.0.0" (16B) */
    mov     x0, x19
    ADR_PAGE(x1, .Lid_proto_ping)
    ADD_PAGEOFF(x1, .Lid_proto_ping)
    mov     x2, #16
    bl      SYM(mako_ident_has_protocol)
    cbz     x0, .Lidcf_op
    orr     x20, x20, #IDENT_CAP_PING
.Lidcf_op:
    /* IDENT_CAP_OP_BLOCKS: "/opstack/req/blocks/1/ssz_snappy" (32B) */
    mov     x0, x19
    ADR_PAGE(x1, .Lid_proto_opblk)
    ADD_PAGEOFF(x1, .Lid_proto_opblk)
    mov     x2, #32
    bl      SYM(mako_ident_has_protocol)
    cbz     x0, .Lidcf_done
    orr     x20, x20, #IDENT_CAP_OP_BLOCKS
.Lidcf_done:
    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ident_cap_flags

/* 15. u64 mako_ident_is_mako_agent(const MakoIdentify *id)
 *     -> 1 iff id.agentVersion starts with "mako/" (5 bytes), else 0. */
FN_BEGIN mako_ident_is_mako_agent
    ldp     x1, x2, [x0, #IDENT_AVER_PTR]
    cmp     x2, #5
    b.lo    .Lidma_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x1
    mov     x1, #5
    ADR_PAGE(x2, .Lid_mako_pfx)
    ADD_PAGEOFF(x2, .Lid_mako_pfx)
    mov     x3, #5
    bl      SYM(mako_msel_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lidma_no:
    mov     x0, #0
    ret
FN_END mako_ident_is_mako_agent

SECTION_RODATA
.balign 8
.Lid_pver_str:
    .ascii  "ipfs/0.1.0"
.Lid_aver_str:
    .ascii  "mako/0.1.0"
.Lid_mako_pfx:
    .ascii  "mako/"
.Lid_proto_id:
    .ascii  "/ipfs/id/1.0.0"
.Lid_proto_gsub:
    .ascii  "/meshsub/1.1.0"
.Lid_proto_ping:
    .ascii  "/ipfs/ping/1.0.0"
.Lid_proto_opblk:
    .ascii  "/opstack/req/blocks/1/ssz_snappy"
