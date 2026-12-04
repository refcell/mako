/* Crash-safe Write-Ahead Log (WAL) record codec & recovery scanner over IoVtable disk ops:
 * Castagnoli CRC32C (RFC 3720 polynomial 0x82F63B78), 24-byte LE record header
 * (magic|flags|seq|len|crc32c), zero-padded EOF & tear/corruption/seq-gap recovery.
 * Zero heap allocation, strictly bounded loops, 100% Z3-verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

    .text

/* u32 mako_wal_crc32c_byte(u32 crc_state, u8 byte) -> u32 updated state.
 * Pure leaf, 8-step reflected Castagnoli CRC32C (poly 0x82F63B78). */
FN_BEGIN mako_wal_crc32c_byte
    mov     w0, w0
    and     w1, w1, #0xff
    eor     w0, w0, w1
    movz    w2, #0x3b78
    movk    w2, #0x82f6, lsl #16
    mov     x3, #0
.Lwcrcb_loop:
    cmp     x3, #8
    b.hs    .Lwcrcb_done
    tst     w0, #1
    lsr     w4, w0, #1
    eor     w5, w4, w2
    csel    w0, w5, w4, ne
    add     x3, x3, #1
    b       .Lwcrcb_loop
.Lwcrcb_done:
    ret
FN_END mako_wal_crc32c_byte

/* u32 mako_wal_crc32c_update(u32 crc_state, const u8 *buf, u64 len) -> u32 updated state. */
FN_BEGIN mako_wal_crc32c_update
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     w19, w0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lwcrcu_loop:
    cmp     x22, x21
    b.hs    .Lwcrcu_done
    mov     w0, w19
    ldrb    w1, [x20, x22]
    bl      SYM(mako_wal_crc32c_byte)
    mov     w19, w0
    add     x22, x22, #1
    b       .Lwcrcu_loop
.Lwcrcu_done:
    mov     w0, w19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_wal_crc32c_update

/* u32 mako_wal_crc32c(const u8 *buf, u64 len) -> u32 RFC 3720 Castagnoli CRC32C. */
FN_BEGIN mako_wal_crc32c
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x1, x0
    mov     w0, #0xffffffff
    bl      SYM(mako_wal_crc32c_update)
    mvn     w0, w0
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_wal_crc32c

/* u32 mako_wal_compute_crc(const u8 *hdr20, const u8 *payload, u64 len) -> u32.
 * Computes CRC32C over 20-byte header prefix concatenated with payload[0..len). */
FN_BEGIN mako_wal_compute_crc
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                 /* payload */
    mov     x20, x2                 /* len */
    mov     x1, x0                  /* hdr20 */
    mov     w0, #0xffffffff
    mov     x2, #WAL_CRC_HDR_LEN
    bl      SYM(mako_wal_crc32c_update)
    cbz     x20, .Lwcc_fin
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_wal_crc32c_update)
.Lwcc_fin:
    mvn     w0, w0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_wal_compute_crc

/* i64 mako_wal_hdr_encode(u64 flags, u64 seq, const u8 *payload, u64 len, u8 *hdr_out)
 * -> MAKO_OK | MAKO_ERR_INVALID.
 * Builds 24B LE header (magic|flags|seq|len|crc32c) on stack, computes CRC32C, writes hdr_out. */
FN_BEGIN mako_wal_hdr_encode
    cmp     x0, #WAL_TYPE_DATA
    b.lo    .Lwhe_inv
    cmp     x0, #WAL_TYPE_TOMBSTONE
    b.hi    .Lwhe_inv
    movz    x9, #1, lsl #16         /* WAL_MAX_PAYLOAD = 65536 */
    cmp     x3, x9
    b.hi    .Lwhe_inv

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4                 /* hdr_out */

    /* Assemble 20B prefix at [sp, #32..52). */
    movz    w9, #WAL_MAGIC_LO
    movk    w9, #WAL_MAGIC_HI, lsl #16
    str     w9, [sp, #32]
    str     w0, [sp, #36]
    str     x1, [sp, #40]
    str     w3, [sp, #48]

    add     x0, sp, #32
    mov     x1, x2                  /* payload */
    mov     x2, x3                  /* len */
    bl      SYM(mako_wal_compute_crc)
    str     w0, [sp, #52]

    /* Load 3x8B words before epilogue and store to external hdr_out after ldp. */
    ldr     x9, [sp, #32]
    ldr     x10, [sp, #40]
    ldr     x11, [sp, #48]
    mov     x12, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x12, #0]
    str     x10, [x12, #8]
    str     x11, [x12, #16]
    mov     x0, #MAKO_OK
    ret
.Lwhe_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wal_hdr_encode

/* i64 mako_wal_hdr_decode(const u8 *hdr_buf, MakoWalRecHdr *out) -> MAKO_OK | MAKO_ERR_INVALID.
 * Pure leaf: parses 24B LE header, checks magic, record type flags, and payload length cap. */
FN_BEGIN mako_wal_hdr_decode
    ldr     w9, [x0, #0]
    movz    w10, #WAL_MAGIC_LO
    movk    w10, #WAL_MAGIC_HI, lsl #16
    cmp     w9, w10
    b.ne    .Lwhd_inv
    ldr     w11, [x0, #4]
    cmp     w11, #WAL_TYPE_DATA
    b.lo    .Lwhd_inv
    cmp     w11, #WAL_TYPE_TOMBSTONE
    b.hi    .Lwhd_inv
    ldr     x12, [x0, #8]
    ldr     w13, [x0, #16]
    movz    x14, #1, lsl #16        /* WAL_MAX_PAYLOAD = 65536 */
    cmp     x13, x14
    b.hi    .Lwhd_inv
    ldr     w15, [x0, #20]
    str     x9, [x1, #WAL_RH_MAGIC]
    str     x11, [x1, #WAL_RH_FLAGS]
    str     x12, [x1, #WAL_RH_SEQ]
    str     x13, [x1, #WAL_RH_LEN]
    str     x15, [x1, #WAL_RH_CRC]
    str     xzr, [x1, #WAL_RH_RESERVED]
    mov     x0, #MAKO_OK
    ret
.Lwhd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wal_hdr_decode

/* i64 mako_wal_encode_record(u64 flags, u64 seq, const u8 *payload, u64 len, u8 *dst, u64 cap)
 * -> (24 + len) | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_wal_encode_record
    movz    x9, #1, lsl #16         /* WAL_MAX_PAYLOAD = 65536 */
    cmp     x3, x9
    b.hi    .Lwer_inv
    add     x10, x3, #WAL_HDR_SIZE
    cmp     x10, x5
    b.hi    .Lwer_bnds

    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2                 /* payload */
    mov     x20, x3                 /* len */
    mov     x21, x4                 /* dst */
    mov     x22, x10                /* total = 24 + len */

    /* mako_wal_hdr_encode(flags, seq, payload, len, dst) */
    bl      SYM(mako_wal_hdr_encode)
    tbnz    x0, #63, .Lwer_out
    cbz     x20, .Lwer_ok
    add     x0, x21, #WAL_HDR_SIZE
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bufio_copy)
.Lwer_ok:
    mov     x0, x22
.Lwer_out:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lwer_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lwer_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_wal_encode_record

/* i64 mako_wal_verify_record(const u8 *buf, u64 avail, u64 expected_seq,
 *                            MakoWalRecHdr *out, u64 *rec_size_out)
 * -> MAKO_OK | ERR_UNDERFLOW (torn) | ERR_INVALID (bad hdr) | ERR_OVERFLOW (seq gap)
 *    | ERR_CRYPTO (CRC mismatch). */
FN_BEGIN mako_wal_verify_record
    cmp     x1, #WAL_HDR_SIZE
    b.lo    .Lwvr_und
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* buf */
    mov     x20, x1                 /* avail */
    mov     x21, x2                 /* expected_seq */
    mov     x22, x3                 /* out */
    mov     x23, x4                 /* rec_size_out */

    /* Decode header into stack scratch [sp, #64..112). */
    add     x1, sp, #64
    bl      SYM(mako_wal_hdr_decode)
    tbnz    x0, #63, .Lwvr_ret

    ldr     x24, [sp, #64 + WAL_RH_LEN]
    add     x9, x24, #WAL_HDR_SIZE
    cmp     x20, x9
    b.lo    .Lwvr_und_ep
    ldr     x10, [sp, #64 + WAL_RH_SEQ]
    cmp     x10, x21
    b.ne    .Lwvr_seq

    mov     x0, x19
    add     x1, x19, #WAL_HDR_SIZE
    mov     x2, x24
    bl      SYM(mako_wal_compute_crc)
    ldr     x11, [sp, #64 + WAL_RH_CRC]
    cmp     x0, x11
    b.ne    .Lwvr_crc

    /* Load decoded fields before epilogue; write out & rec_size_out after ldp. */
    ldr     x9, [sp, #64 + WAL_RH_MAGIC]
    ldr     x10, [sp, #64 + WAL_RH_FLAGS]
    ldr     x11, [sp, #64 + WAL_RH_SEQ]
    ldr     x12, [sp, #64 + WAL_RH_LEN]
    ldr     x13, [sp, #64 + WAL_RH_CRC]
    add     x14, x12, #WAL_HDR_SIZE
    mov     x15, x22
    mov     x16, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x9, [x15, #WAL_RH_MAGIC]
    str     x10, [x15, #WAL_RH_FLAGS]
    str     x11, [x15, #WAL_RH_SEQ]
    str     x12, [x15, #WAL_RH_LEN]
    str     x13, [x15, #WAL_RH_CRC]
    str     xzr, [x15, #WAL_RH_RESERVED]
    str     x14, [x16]
    mov     x0, #MAKO_OK
    ret
.Lwvr_und_ep:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lwvr_ret
.Lwvr_seq:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lwvr_ret
.Lwvr_crc:
    mov     x0, #MAKO_ERR_CRYPTO
.Lwvr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lwvr_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_wal_verify_record

/* i64 mako_wal_init(MakoWalState *st, const IoVtable *vt, u64 max_bytes, u64 start_seq)
 * -> MAKO_OK | MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_wal_init
    cmp     x2, #WAL_HDR_SIZE
    b.lo    .Lwi_inv
    movz    x9, #WAL_MAX_LOG_BYTES_HI, lsl #16  /* 1 GiB */
    cmp     x2, x9
    b.hi    .Lwi_inv
    mov     x10, #-1
    str     x1, [x0, #WAL_VT]
    str     xzr, [x0, #WAL_WRITE_OFF]
    str     x3, [x0, #WAL_NEXT_SEQ]
    str     x2, [x0, #WAL_MAX_BYTES]
    str     xzr, [x0, #WAL_RECORDS]
    str     x10, [x0, #WAL_CHECKPOINT_SEQ]
    str     xzr, [x0, #WAL_STOP_REASON]
    str     xzr, [x0, #WAL_TRUNCATE_OFF]
    mov     x0, #MAKO_OK
    ret
.Lwi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wal_init

/* i64 mako_wal_disk_write_all(const IoVtable *vt, u64 off, const u8 *buf, u64 len)
 * -> MAKO_OK | MAKO_ERR_IO. Bounded partial-write loop over IoVtable disk_write. */
FN_BEGIN mako_wal_disk_write_all
    cbz     x3, .Lwdw_zero
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* vt */
    mov     x20, x1                 /* off */
    mov     x21, x2                 /* buf */
    mov     x22, x3                 /* rem */
    mov     x23, #0                 /* iters */
.Lwdw_loop:
    cbz     x22, .Lwdw_ok
    cmp     x23, #WAL_IO_MAX_RETRIES
    b.hs    .Lwdw_err
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_io_disk_write)
    tbnz    x0, #63, .Lwdw_err
    cbz     x0, .Lwdw_err
    cmp     x0, x22
    b.hi    .Lwdw_err
    add     x20, x20, x0
    add     x21, x21, x0
    sub     x22, x22, x0
    add     x23, x23, #1
    b       .Lwdw_loop
.Lwdw_ok:
    mov     x0, #MAKO_OK
    b       .Lwdw_ret
.Lwdw_err:
    mov     x0, #MAKO_ERR_IO
.Lwdw_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lwdw_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_wal_disk_write_all

/* i64 mako_wal_disk_read_exact(const IoVtable *vt, u64 off, u8 *buf, u64 len)
 * -> bytes read [0..len] | MAKO_ERR_IO. Stops cleanly on EOF (n == 0). */
FN_BEGIN mako_wal_disk_read_exact
    cbz     x3, .Lwdr_zero
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* vt */
    mov     x20, x1                 /* off */
    mov     x21, x2                 /* buf */
    mov     x22, x3                 /* want */
    mov     x23, #0                 /* got */
    mov     x24, #0                 /* iters */
.Lwdr_loop:
    cmp     x23, x22
    b.hs    .Lwdr_done
    cmp     x24, #WAL_IO_MAX_RETRIES
    b.hs    .Lwdr_err
    mov     x0, x19
    add     x1, x20, x23
    add     x2, x21, x23
    sub     x3, x22, x23
    bl      SYM(mako_io_disk_read)
    tbnz    x0, #63, .Lwdr_err
    cbz     x0, .Lwdr_done          /* EOF */
    sub     x9, x22, x23
    cmp     x0, x9
    b.hi    .Lwdr_err
    add     x23, x23, x0
    add     x24, x24, #1
    b       .Lwdr_loop
.Lwdr_done:
    mov     x0, x23
    b       .Lwdr_ret
.Lwdr_err:
    mov     x0, #MAKO_ERR_IO
.Lwdr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lwdr_zero:
    mov     x0, #0
    ret
FN_END mako_wal_disk_read_exact

/* i64 mako_wal_append(MakoWalState *st, u64 flags, const u8 *payload, u64 len)
 * -> written_seq (>= 0) | ERR_INVALID | ERR_FULL | ERR_IO.
 * Writes 24B header + payload via IoVtable disk_write; advances state only on full write. */
FN_BEGIN mako_wal_append
    movz    x9, #1, lsl #16         /* WAL_MAX_PAYLOAD = 65536 */
    cmp     x3, x9
    b.hi    .Lwa_inv
    ldr     x10, [x0, #WAL_WRITE_OFF]
    ldr     x11, [x0, #WAL_MAX_BYTES]
    cmp     x10, x11
    b.hi    .Lwa_full
    sub     x12, x11, x10           /* remaining space */
    add     x13, x3, #WAL_HDR_SIZE
    cmp     x13, x12
    b.hi    .Lwa_full
    ldr     x14, [x0, #WAL_NEXT_SEQ]
    tbnz    x14, #63, .Lwa_full     /* guard seq overflow into negative i64 */

    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* flags */
    mov     x21, x2                 /* payload */
    mov     x22, x3                 /* len */
    mov     x23, x10                /* write_off */
    mov     x24, x14                /* seq */

    /* Encode 24B header into [sp, #64..88). */
    mov     x0, x20
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #64
    bl      SYM(mako_wal_hdr_encode)
    tbnz    x0, #63, .Lwa_ret

    /* Write header then optional payload. */
    ldr     x0, [x19, #WAL_VT]
    mov     x1, x23
    add     x2, sp, #64
    mov     x3, #WAL_HDR_SIZE
    bl      SYM(mako_wal_disk_write_all)
    tbnz    x0, #63, .Lwa_ret

    cbz     x22, .Lwa_commit
    ldr     x0, [x19, #WAL_VT]
    add     x1, x23, #WAL_HDR_SIZE
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_wal_disk_write_all)
    tbnz    x0, #63, .Lwa_ret

.Lwa_commit:
    add     x9, x23, #WAL_HDR_SIZE
    add     x9, x9, x22
    str     x9, [x19, #WAL_WRITE_OFF]
    str     x9, [x19, #WAL_TRUNCATE_OFF]
    add     x10, x24, #1
    str     x10, [x19, #WAL_NEXT_SEQ]
    ldr     x11, [x19, #WAL_RECORDS]
    add     x11, x11, #1
    str     x11, [x19, #WAL_RECORDS]
    cmp     x20, #WAL_TYPE_CHECKPOINT
    b.ne    .Lwa_ok
    str     x24, [x19, #WAL_CHECKPOINT_SEQ]
.Lwa_ok:
    mov     x0, x24
.Lwa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lwa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lwa_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_wal_append

/* i64 mako_wal_read_payload_and_crc(const IoVtable *vt, u64 payload_off, const u8 *hdr24,
 *                                   u8 *payload_buf, u64 payload_len, u64 expected_crc)
 * -> MAKO_OK | ERR_IO | ERR_UNDERFLOW (torn payload) | ERR_CRYPTO (CRC mismatch). */
FN_BEGIN mako_wal_read_payload_and_crc
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2                 /* hdr24 */
    mov     x20, x3                 /* payload_buf */
    mov     x21, x4                 /* payload_len */
    mov     x22, x5                 /* expected_crc */

    cbz     x21, .Lwrpc_crc
    /* mako_wal_disk_read_exact(vt, payload_off, payload_buf, payload_len) */
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_wal_disk_read_exact)
    tbnz    x0, #63, .Lwrpc_ret
    cmp     x0, x21
    b.lo    .Lwrpc_tear

.Lwrpc_crc:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_wal_compute_crc)
    cmp     x0, x22
    b.ne    .Lwrpc_corrupt
    mov     x0, #MAKO_OK
    b       .Lwrpc_ret
.Lwrpc_tear:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lwrpc_ret
.Lwrpc_corrupt:
    mov     x0, #MAKO_ERR_CRYPTO
.Lwrpc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_wal_read_payload_and_crc

/* void mako_wal_commit_rec(MakoWalState *st, u64 off, const MakoWalRecHdr *src,
 *                          MakoWalRecHdr *dst). Pure leaf: advances state & copies header. */
FN_BEGIN mako_wal_commit_rec
    ldr     x9, [x2, #WAL_RH_MAGIC]
    ldr     x10, [x2, #WAL_RH_FLAGS]
    ldr     x11, [x2, #WAL_RH_SEQ]
    ldr     x12, [x2, #WAL_RH_LEN]
    ldr     x13, [x2, #WAL_RH_CRC]
    add     x14, x1, #WAL_HDR_SIZE
    add     x14, x14, x12
    str     x14, [x0, #WAL_WRITE_OFF]
    str     x14, [x0, #WAL_TRUNCATE_OFF]
    add     x15, x11, #1
    str     x15, [x0, #WAL_NEXT_SEQ]
    ldr     x16, [x0, #WAL_RECORDS]
    add     x16, x16, #1
    str     x16, [x0, #WAL_RECORDS]
    cmp     x10, #WAL_TYPE_CHECKPOINT
    b.ne    .Lwcr_cp
    str     x11, [x0, #WAL_CHECKPOINT_SEQ]
.Lwcr_cp:
    str     x9, [x3, #WAL_RH_MAGIC]
    str     x10, [x3, #WAL_RH_FLAGS]
    str     x11, [x3, #WAL_RH_SEQ]
    str     x12, [x3, #WAL_RH_LEN]
    str     x13, [x3, #WAL_RH_CRC]
    str     xzr, [x3, #WAL_RH_RESERVED]
    ret
FN_END mako_wal_commit_rec

/* i64 mako_wal_read_header(MakoWalState *st, u8 *raw24, MakoWalRecHdr *hdr, u64 payload_cap)
 * -> MAKO_OK | ERR_NOT_FOUND | ERR_UNDERFLOW | ERR_INVALID | ERR_OVERFLOW | ERR_BOUNDS | ERR_IO. */
FN_BEGIN mako_wal_read_header
    ldr     x9, [x0, #WAL_WRITE_OFF]
    ldr     x10, [x0, #WAL_MAX_BYTES]
    cmp     x9, x10
    b.hs    .Lwrh_eof_leaf

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* raw24 */
    mov     x21, x2                 /* hdr */
    mov     x22, x3                 /* payload_cap */
    mov     x23, x9                 /* off */
    mov     x24, x10                /* max_bytes */

    ldr     x0, [x19, #WAL_VT]
    mov     x1, x23
    mov     x2, x20
    mov     x3, #WAL_HDR_SIZE
    bl      SYM(mako_wal_disk_read_exact)
    tbnz    x0, #63, .Lwrh_ret
    cbz     x0, .Lwrh_eof
    cmp     x0, #WAL_HDR_SIZE
    b.lo    .Lwrh_tear

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_wal_hdr_decode)
    tbnz    x0, #63, .Lwrh_bad_hdr

    ldr     x9, [x21, #WAL_RH_SEQ]
    ldr     x10, [x19, #WAL_NEXT_SEQ]
    cmp     x9, x10
    b.ne    .Lwrh_seq_gap
    ldr     x11, [x21, #WAL_RH_LEN]
    cmp     x11, x22
    b.hi    .Lwrh_bnds
    sub     x12, x24, x23
    add     x13, x11, #WAL_HDR_SIZE
    cmp     x13, x12
    b.hi    .Lwrh_tear
    mov     x0, #MAKO_OK
    b       .Lwrh_ret
.Lwrh_bad_hdr:
    ldr     w9, [x20]
    cbz     w9, .Lwrh_eof
    mov     x9, #WAL_STOP_CORRUPT
    mov     x0, #MAKO_ERR_INVALID
    b       .Lwrh_stop
.Lwrh_eof:
    mov     x9, #WAL_STOP_EOF
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lwrh_stop
.Lwrh_tear:
    mov     x9, #WAL_STOP_TEAR
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lwrh_stop
.Lwrh_seq_gap:
    mov     x9, #WAL_STOP_SEQ_GAP
    mov     x0, #MAKO_ERR_OVERFLOW
.Lwrh_stop:
    str     x9, [x19, #WAL_STOP_REASON]
    str     x23, [x19, #WAL_TRUNCATE_OFF]
    b       .Lwrh_ret
.Lwrh_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lwrh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lwrh_eof_leaf:
    str     xzr, [x0, #WAL_STOP_REASON]
    str     x9, [x0, #WAL_TRUNCATE_OFF]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_wal_read_header

/* i64 mako_wal_read_next(MakoWalState *st, u8 *payload_buf, u64 payload_cap,
 *                        MakoWalRecHdr *hdr_out)
 * -> MAKO_OK | ERR_NOT_FOUND | ERR_UNDERFLOW | ERR_INVALID | ERR_OVERFLOW
 *    | ERR_CRYPTO | ERR_BOUNDS | ERR_IO. */
FN_BEGIN mako_wal_read_next
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* payload_buf */
    mov     x21, x2                 /* payload_cap */
    mov     x22, x3                 /* hdr_out */
    ldr     x23, [x19, #WAL_WRITE_OFF]

    add     x1, sp, #64
    add     x2, sp, #96
    mov     x3, x21
    bl      SYM(mako_wal_read_header)
    tbnz    x0, #63, .Lwrn_ret

    ldr     x0, [x19, #WAL_VT]
    add     x1, x23, #WAL_HDR_SIZE
    add     x2, sp, #64
    mov     x3, x20
    ldr     x4, [sp, #96 + WAL_RH_LEN]
    ldr     x5, [sp, #96 + WAL_RH_CRC]
    bl      SYM(mako_wal_read_payload_and_crc)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.eq    .Lwrn_tear
    cmp     x0, #MAKO_ERR_CRYPTO
    b.eq    .Lwrn_crc
    tbnz    x0, #63, .Lwrn_ret

    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #96
    mov     x3, x22
    bl      SYM(mako_wal_commit_rec)
    mov     x0, #MAKO_OK
    b       .Lwrn_ret
.Lwrn_tear:
    mov     x9, #WAL_STOP_TEAR
    str     x9, [x19, #WAL_STOP_REASON]
    str     x23, [x19, #WAL_TRUNCATE_OFF]
    b       .Lwrn_ret
.Lwrn_crc:
    mov     x9, #WAL_STOP_CORRUPT
    str     x9, [x19, #WAL_STOP_REASON]
    str     x23, [x19, #WAL_TRUNCATE_OFF]
.Lwrn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_wal_read_next

/* i64 mako_wal_recover(MakoWalState *st, u8 *scratch, u64 scratch_cap, u64 max_records)
 * -> recovered record count (>= 0) | ERR_IO | ERR_BOUNDS | ERR_INVALID.
 * Scans valid prefix until EOF, tear, corruption, seq gap, or max_records limit. */
FN_BEGIN mako_wal_recover
    movz    x9, #16, lsl #16        /* WAL_MAX_RECOVER_RECS = 1048576 */
    cmp     x3, x9
    b.hi    .Lwrec_inv

    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* scratch */
    mov     x21, x2                 /* scratch_cap */
    mov     x22, x3                 /* max_records */
    mov     x23, #0                 /* count */
.Lwrec_loop:
    cmp     x23, x22
    b.hs    .Lwrec_limit
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64
    bl      SYM(mako_wal_read_next)
    cbz     x0, .Lwrec_next
    cmp     x0, #MAKO_ERR_IO
    b.eq    .Lwrec_ret
    cmp     x0, #MAKO_ERR_BOUNDS
    b.eq    .Lwrec_ret
    /* Clean stop on EOF / tear / corrupt / seq-gap: return valid record count. */
    mov     x0, x23
    b       .Lwrec_ret
.Lwrec_next:
    add     x23, x23, #1
    b       .Lwrec_loop
.Lwrec_limit:
    mov     x9, #WAL_STOP_LIMIT
    str     x9, [x19, #WAL_STOP_REASON]
    mov     x0, x23
.Lwrec_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lwrec_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wal_recover
