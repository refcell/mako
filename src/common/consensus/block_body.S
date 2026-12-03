/*
 * src/common/consensus/block_body.S — Canonical Ethereum / OP Stack / Base
 * Block Body RLP codec ([transactions, ommers, withdrawals?]), empty-root /
 * empty-ommers / empty-requests hash constants & predicates, and EIP-2718 +
 * Base/OP Stack transaction envelope classifier.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

        .balign 8
/* EMPTY_ROOT_HASH = keccak256(0x80) */
.globl SYM(mako_const_empty_root_hash)
SYM(mako_const_empty_root_hash):
        .byte 0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6
        .byte 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e
        .byte 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0
        .byte 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21

        .balign 8
/* EMPTY_OMMERS_HASH = keccak256(0xc0) */
.globl SYM(mako_const_empty_ommers_hash)
SYM(mako_const_empty_ommers_hash):
        .byte 0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a
        .byte 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a
        .byte 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13
        .byte 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47

        .balign 8
/* EMPTY_REQUESTS_HASH = sha256("") (EIP-7685 / Isthmus+) */
.globl SYM(mako_const_empty_requests_hash)
SYM(mako_const_empty_requests_hash):
        .byte 0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14
        .byte 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24
        .byte 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c
        .byte 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55

.text

/* --------------------------------------------------------------------------
 * mako_empty_root_hash(u8 *out32) -> void
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_empty_root_hash
        ADR_PAGE(x1, SYM(mako_const_empty_root_hash))
        ADD_PAGEOFF(x1, SYM(mako_const_empty_root_hash))
        ldp     x2, x3, [x1, #0]
        ldp     x4, x5, [x1, #16]
        stp     x2, x3, [x0, #0]
        stp     x4, x5, [x0, #16]
        ret
FN_END mako_empty_root_hash

/* --------------------------------------------------------------------------
 * mako_empty_ommers_hash(u8 *out32) -> void
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_empty_ommers_hash
        ADR_PAGE(x1, SYM(mako_const_empty_ommers_hash))
        ADD_PAGEOFF(x1, SYM(mako_const_empty_ommers_hash))
        ldp     x2, x3, [x1, #0]
        ldp     x4, x5, [x1, #16]
        stp     x2, x3, [x0, #0]
        stp     x4, x5, [x0, #16]
        ret
FN_END mako_empty_ommers_hash

/* --------------------------------------------------------------------------
 * mako_empty_requests_hash(u8 *out32) -> void
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_empty_requests_hash
        ADR_PAGE(x1, SYM(mako_const_empty_requests_hash))
        ADD_PAGEOFF(x1, SYM(mako_const_empty_requests_hash))
        ldp     x2, x3, [x1, #0]
        ldp     x4, x5, [x1, #16]
        stp     x2, x3, [x0, #0]
        stp     x4, x5, [x0, #16]
        ret
FN_END mako_empty_requests_hash

/* --------------------------------------------------------------------------
 * mako_is_empty_root_hash(const u8 *h32) -> u64 (branchless constant-time)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_is_empty_root_hash
        ADR_PAGE(x1, SYM(mako_const_empty_root_hash))
        ADD_PAGEOFF(x1, SYM(mako_const_empty_root_hash))
        ldp     x2, x3, [x0, #0]
        ldp     x4, x5, [x1, #0]
        eor     x2, x2, x4
        eor     x3, x3, x5
        orr     x2, x2, x3
        ldp     x4, x5, [x0, #16]
        ldp     x6, x7, [x1, #16]
        eor     x4, x4, x6
        eor     x5, x5, x7
        orr     x2, x2, x4
        orr     x2, x2, x5
        cmp     x2, #0
        cset    x0, eq
        ret
FN_END mako_is_empty_root_hash

/* --------------------------------------------------------------------------
 * mako_is_empty_ommers_hash(const u8 *h32) -> u64 (branchless constant-time)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_is_empty_ommers_hash
        ADR_PAGE(x1, SYM(mako_const_empty_ommers_hash))
        ADD_PAGEOFF(x1, SYM(mako_const_empty_ommers_hash))
        ldp     x2, x3, [x0, #0]
        ldp     x4, x5, [x1, #0]
        eor     x2, x2, x4
        eor     x3, x3, x5
        orr     x2, x2, x3
        ldp     x4, x5, [x0, #16]
        ldp     x6, x7, [x1, #16]
        eor     x4, x4, x6
        eor     x5, x5, x7
        orr     x2, x2, x4
        orr     x2, x2, x5
        cmp     x2, #0
        cset    x0, eq
        ret
FN_END mako_is_empty_ommers_hash

/* --------------------------------------------------------------------------
 * mako_is_empty_requests_hash(const u8 *h32) -> u64 (branchless constant-time)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_is_empty_requests_hash
        ADR_PAGE(x1, SYM(mako_const_empty_requests_hash))
        ADD_PAGEOFF(x1, SYM(mako_const_empty_requests_hash))
        ldp     x2, x3, [x0, #0]
        ldp     x4, x5, [x1, #0]
        eor     x2, x2, x4
        eor     x3, x3, x5
        orr     x2, x2, x3
        ldp     x4, x5, [x0, #16]
        ldp     x6, x7, [x1, #16]
        eor     x4, x4, x6
        eor     x5, x5, x7
        orr     x2, x2, x4
        orr     x2, x2, x5
        cmp     x2, #0
        cset    x0, eq
        ret
FN_END mako_is_empty_requests_hash

/* --------------------------------------------------------------------------
 * mako_envelope_classify(const u8 *buf, u64 len) -> i64
 * EIP-2718 + Base/OP Stack transaction envelope classifier:
 *   len == 0                             -> MAKO_ERR_RLP_SYNTAX
 *   buf[0] >= 0xc0                       -> MAKO_TX_LEGACY (0x00)
 *   len >= 2 && buf[0] in {1,2,3,4,0x79,0x7e} -> buf[0]
 *   else                                 -> MAKO_ERR_INVALID
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_envelope_classify
        cbz     x1, .Lenv_syn
        ldrb    w2, [x0]
        cmp     w2, #0xc0
        b.hs    .Lenv_legacy
        cmp     x1, #2
        b.lo    .Lenv_bad
        cmp     w2, #MAKO_TX_EIP2930
        b.eq    .Lenv_ok
        cmp     w2, #MAKO_TX_EIP1559
        b.eq    .Lenv_ok
        cmp     w2, #MAKO_TX_EIP4844
        b.eq    .Lenv_ok
        cmp     w2, #MAKO_TX_EIP7702
        b.eq    .Lenv_ok
        cmp     w2, #MAKO_TX_BASE_AA
        b.eq    .Lenv_ok
        cmp     w2, #MAKO_TX_DEPOSIT
        b.eq    .Lenv_ok
.Lenv_bad:
        mov     x0, #MAKO_ERR_INVALID
        ret
.Lenv_syn:
        mov     x0, #MAKO_ERR_RLP_SYNTAX
        ret
.Lenv_legacy:
        mov     x0, #MAKO_TX_LEGACY
        ret
.Lenv_ok:
        mov     x0, x2
        ret
FN_END mako_envelope_classify

/* --------------------------------------------------------------------------
 * mako_block_body_validate_l2(const MakoBlockBody *body, u64 is_canyon) -> i64
 * Enforces OP Stack / Base L2 block body invariants:
 *   - ommers_len == 0 always (PoS / L2 has no uncles)
 *   - is_canyon == 0 => !HAS_WITHDRAWALS
 *   - is_canyon != 0 => HAS_WITHDRAWALS && withdrawals_len == 0
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_block_body_validate_l2
        ldr     x2, [x0, #BODY_OMMERS_LEN]
        cbnz    x2, .Lbbv_bad
        ldr     x3, [x0, #BODY_FLAGS]
        and     x3, x3, #BODY_FLAG_HAS_WITHDRAWALS
        cbz     x1, .Lbbv_pre
        cbz     x3, .Lbbv_bad
        ldr     x4, [x0, #BODY_WITHDRAWALS_LEN]
        cbnz    x4, .Lbbv_bad
        mov     x0, #MAKO_OK
        ret
.Lbbv_pre:
        cbnz    x3, .Lbbv_bad
        mov     x0, #MAKO_OK
        ret
.Lbbv_bad:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_block_body_validate_l2

/* --------------------------------------------------------------------------
 * mako_rlp_w_list_payload(MakoSlice *w, const u8 *pay, u64 pay_len) -> i64
 * Writes canonical RLP list header for pay_len followed by pay[0..pay_len)
 * into Slice writer cursor w={ptr, rem}, advancing ptr and decrementing rem.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_rlp_w_list_payload
        stp     x29, x30, [sp, #-48]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        mov     x19, x0                 /* w */
        mov     x20, x1                 /* pay */
        mov     x21, x2                 /* pay_len */
        ldp     x0, x1, [x19, #0]       /* ptr, rem */
        mov     x2, x21
        bl      SYM(mako_rlp_encode_list_header)
        cmp     x0, #0
        b.lt    .Lwlp_ret
        mov     x22, x0                 /* hdr_len */
        ldp     x3, x4, [x19, #0]
        add     x3, x3, x22             /* ptr + hdr_len */
        sub     x4, x4, x22             /* rem - hdr_len */
        cmp     x4, x21
        b.lo    .Lwlp_oob
        sub     x4, x4, x21
        add     x5, x3, x21
        stp     x5, x4, [x19, #0]
        mov     x0, x3
        mov     x1, x20
        mov     x2, x21
        bl      SYM(mako_bytes_copy)
        mov     x0, #MAKO_OK
        b       .Lwlp_ret
.Lwlp_oob:
        mov     x0, #MAKO_ERR_BOUNDS
.Lwlp_ret:
        ldp     x21, x22, [sp, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #48
        ret
FN_END mako_rlp_w_list_payload

/* --------------------------------------------------------------------------
 * mako_block_body_decode(MakoBlockBody *out, const u8 *buf, u64 len) -> i64
 * Strictly decodes canonical RLP block body [txs, ommers] or
 * [txs, ommers, withdrawals], counts & validates canonical framing of every
 * transaction item, and rejects trailing bytes with MAKO_ERR_RLP_CANON.
 * Frame (112B):
 *   [sp+0..15]=fp/lr, [sp+16..31]=x19,x20,
 *   [sp+32..47]=outer_cur, [sp+48..63]=body_cur,
 *   [sp+64..79]=txs_sl, [sp+80..95]=ommers_sl, [sp+96..111]=wd_sl.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_block_body_decode
        stp     x29, x30, [sp, #-112]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        mov     x19, x0                 /* out */
        stp     x1, x2, [sp, #32]       /* outer_cur = {buf, len} */

        add     x0, sp, #48             /* body_cur */
        add     x1, sp, #32             /* outer_cur */
        bl      SYM(mako_rlp_decode_list)
        cbnz    x0, .Lbbd_ret
        ldr     x1, [sp, #40]           /* outer_cur.len */
        cbnz    x1, .Lbbd_canon

        add     x0, sp, #64             /* txs_sl */
        add     x1, sp, #48             /* body_cur */
        bl      SYM(mako_rlp_decode_list)
        cbnz    x0, .Lbbd_ret

        ldp     x0, x1, [sp, #64]
        add     x2, x19, #BODY_TX_COUNT
        bl      SYM(mako_rlp_item_count)
        cbnz    x0, .Lbbd_ret

        add     x0, sp, #80             /* ommers_sl */
        add     x1, sp, #48             /* body_cur */
        bl      SYM(mako_rlp_decode_list)
        cbnz    x0, .Lbbd_ret

        ldr     x1, [sp, #56]           /* body_cur.len */
        cbz     x1, .Lbbd_no_wd

        add     x0, sp, #96             /* wd_sl */
        add     x1, sp, #48             /* body_cur */
        bl      SYM(mako_rlp_decode_list)
        cbnz    x0, .Lbbd_ret
        ldr     x1, [sp, #56]           /* body_cur.len must be 0 */
        cbnz    x1, .Lbbd_canon

        ldp     x2, x3, [sp, #96]
        mov     x20, #BODY_FLAG_HAS_WITHDRAWALS
        b       .Lbbd_store
.Lbbd_no_wd:
        mov     x2, #0
        mov     x3, #0
        mov     x20, #0
.Lbbd_store:
        ldp     x4, x5, [sp, #64]
        ldp     x6, x7, [sp, #80]
        stp     x4, x5, [x19, #BODY_TXS_PTR]
        stp     x6, x7, [x19, #BODY_OMMERS_PTR]
        stp     x2, x3, [x19, #BODY_WITHDRAWALS_PTR]
        str     x20, [x19, #BODY_FLAGS]
        mov     x0, #MAKO_OK
        b       .Lbbd_ret
.Lbbd_canon:
        mov     x0, #MAKO_ERR_RLP_CANON
.Lbbd_ret:
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #112
        ret
FN_END mako_block_body_decode

/* --------------------------------------------------------------------------
 * mako_block_body_encode(u8 *out, u64 cap, const MakoBlockBody *body) -> i64
 * Encodes canonical RLP block body [txs, ommers] or [txs, ommers, withdrawals].
 * Returns total encoded bytes (>= 0) or negative MAKO_ERR_BOUNDS / OVERFLOW.
 * Frame (64B): [sp+0..15]=fp/lr, [sp+16..47]=x19..x22, [sp+48..63]=writer Slice.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_block_body_encode
        stp     x29, x30, [sp, #-64]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        mov     x19, x2                 /* body */
        mov     x20, x1                 /* orig cap */
        stp     x0, x1, [sp, #48]       /* w = {out, cap} */

        /* Compute payload_len = (hdr(txs)+txs) + (hdr(om)+om) [+ (hdr(wd)+wd)]. */
        ldr     x21, [x19, #BODY_TXS_LEN]
        mov     x0, x21
        bl      SYM(mako_rlp_header_len)
        adds    x21, x21, x0
        b.cs    .Lbbe_ovf

        ldr     x22, [x19, #BODY_OMMERS_LEN]
        mov     x0, x22
        bl      SYM(mako_rlp_header_len)
        adds    x22, x22, x0
        b.cs    .Lbbe_ovf
        adds    x21, x21, x22
        b.cs    .Lbbe_ovf

        ldr     x0, [x19, #BODY_FLAGS]
        tst     x0, #BODY_FLAG_HAS_WITHDRAWALS
        b.eq    .Lbbe_hdr
        ldr     x22, [x19, #BODY_WITHDRAWALS_LEN]
        mov     x0, x22
        bl      SYM(mako_rlp_header_len)
        adds    x22, x22, x0
        b.cs    .Lbbe_ovf
        adds    x21, x21, x22
        b.cs    .Lbbe_ovf

.Lbbe_hdr:
        ldp     x0, x1, [sp, #48]
        mov     x2, x21
        bl      SYM(mako_rlp_encode_list_header)
        cmp     x0, #0
        b.lt    .Lbbe_ret
        ldp     x3, x4, [sp, #48]
        add     x3, x3, x0
        sub     x4, x4, x0
        stp     x3, x4, [sp, #48]

        add     x0, sp, #48
        ldp     x1, x2, [x19, #BODY_TXS_PTR]
        bl      SYM(mako_rlp_w_list_payload)
        cbnz    x0, .Lbbe_ret

        add     x0, sp, #48
        ldp     x1, x2, [x19, #BODY_OMMERS_PTR]
        bl      SYM(mako_rlp_w_list_payload)
        cbnz    x0, .Lbbe_ret

        ldr     x0, [x19, #BODY_FLAGS]
        tst     x0, #BODY_FLAG_HAS_WITHDRAWALS
        b.eq    .Lbbe_ok
        add     x0, sp, #48
        ldp     x1, x2, [x19, #BODY_WITHDRAWALS_PTR]
        bl      SYM(mako_rlp_w_list_payload)
        cbnz    x0, .Lbbe_ret

.Lbbe_ok:
        ldr     x1, [sp, #56]           /* remaining cap */
        sub     x0, x20, x1             /* total bytes written */
        b       .Lbbe_ret
.Lbbe_ovf:
        mov     x0, #MAKO_ERR_OVERFLOW
.Lbbe_ret:
        ldp     x21, x22, [sp, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #64
        ret
FN_END mako_block_body_encode
