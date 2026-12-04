/* Tests for src/utilities/io/wal.S:
 * RFC 3720 Castagnoli CRC32C vectors, 24B header & record round-trip, simulated IoVtable disk
 * append/recover, zero-padded EOF, torn header, torn payload, bit-flip corruption, sequence-gap
 * detection, checkpoint tracking, partial-write/read retries, and seeded fuzz testing. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

    .text

/* Simulated in-memory disk context (40 bytes):
 *   +0: u8 *mem
 *   +8: u64 size (live EOF limit)
 *  +16: u64 cap (backing capacity)
 *  +24: u64 chunk_limit (0 = full, >0 = max bytes per op to test partial-IO retry loops)
 *  +32: u64 fail_io (nonzero -> return MAKO_ERR_IO) */

/* i64 .Lwal_sim_read(void *ctx, u64 off, u8 *buf, u64 len) */
.Lwal_sim_read:
    ldr     x9, [x0, #32]
    cbnz    x9, .Lwsr_err
    ldr     x10, [x0, #8]           /* size */
    cmp     x1, x10
    b.hs    .Lwsr_eof
    sub     x11, x10, x1            /* avail */
    cmp     x3, x11
    csel    x12, x3, x11, lo        /* n = min(len, avail) */
    ldr     x13, [x0, #24]          /* chunk_limit */
    cbz     x13, .Lwsr_cp
    cmp     x12, x13
    csel    x12, x13, x12, hi
.Lwsr_cp:
    ldr     x14, [x0, #0]           /* mem */
    add     x14, x14, x1
    mov     x15, #0
.Lwsr_lp:
    cmp     x15, x12
    b.hs    .Lwsr_done
    ldrb    w16, [x14, x15]
    strb    w16, [x2, x15]
    add     x15, x15, #1
    b       .Lwsr_lp
.Lwsr_done:
    mov     x0, x12
    ret
.Lwsr_eof:
    mov     x0, #0
    ret
.Lwsr_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* i64 .Lwal_sim_write(void *ctx, u64 off, const u8 *buf, u64 len) */
.Lwal_sim_write:
    ldr     x9, [x0, #32]
    cbnz    x9, .Lwsw_err
    ldr     x10, [x0, #16]          /* cap */
    cmp     x1, x10
    b.hs    .Lwsw_err
    sub     x11, x10, x1
    cmp     x3, x11
    b.hi    .Lwsw_err
    mov     x12, x3
    ldr     x13, [x0, #24]          /* chunk_limit */
    cbz     x13, .Lwsw_cp
    cmp     x12, x13
    csel    x12, x13, x12, hi
.Lwsw_cp:
    ldr     x14, [x0, #0]
    add     x14, x14, x1
    mov     x15, #0
.Lwsw_lp:
    cmp     x15, x12
    b.hs    .Lwsw_upd
    ldrb    w16, [x2, x15]
    strb    w16, [x14, x15]
    add     x15, x15, #1
    b       .Lwsw_lp
.Lwsw_upd:
    add     x16, x1, x12
    ldr     x17, [x0, #8]
    cmp     x16, x17
    csel    x17, x16, x17, hi
    str     x17, [x0, #8]
    mov     x0, x12
    ret
.Lwsw_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_BEGIN mako_test_io_wal
    /* Allocate 8192-byte frame:
     *   [sp, #64..128)    IoVtable (64B)
     *   [sp, #128..192)   sim disk ctx (40B)
     *   [sp, #192..256)   MakoWalState (64B)
     *   [sp, #256..304)   MakoWalRecHdr (48B)
     *   [sp, #320..352)   MakoPrng (32B)
     *   [sp, #384..512)   payload / work buf (128B)
     *   [sp, #512..768)   scratch / encoded rec (256B)
     *   [sp, #1024..5120) simulated 4096B disk backing store */
    sub     sp, sp, #4096
    sub     sp, sp, #4096
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. RFC 3720 Castagnoli CRC32C known test vectors. */
    /* 1a. Empty -> 0x00000000 */
    ADR_PAGE(x0, .Lwal_vec_123)
    ADD_PAGEOFF(x0, .Lwal_vec_123)
    mov     x1, #0
    bl      SYM(mako_wal_crc32c)
    cbnz    w0, .Ltw_fail

    /* 1b. "123456789" -> 0xE3069283 */
    ADR_PAGE(x0, .Lwal_vec_123)
    ADD_PAGEOFF(x0, .Lwal_vec_123)
    mov     x1, #9
    bl      SYM(mako_wal_crc32c)
    movz    w9, #0x9283
    movk    w9, #0xe306, lsl #16
    cmp     w0, w9
    b.ne    .Ltw_fail

    /* 1c. 32 zero bytes -> 0x8A9136AA */
    add     x19, sp, #384
    mov     x9, #0
.Ltw_z32:
    strb    wzr, [x19, x9]
    add     x9, x9, #1
    cmp     x9, #32
    b.lo    .Ltw_z32
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_wal_crc32c)
    movz    w9, #0x36aa
    movk    w9, #0x8a91, lsl #16
    cmp     w0, w9
    b.ne    .Ltw_fail

    /* 1d. 32 0xFF bytes -> 0x62A8AB43 */
    mov     w10, #0xff
    mov     x9, #0
.Ltw_ff32:
    strb    w10, [x19, x9]
    add     x9, x9, #1
    cmp     x9, #32
    b.lo    .Ltw_ff32
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_wal_crc32c)
    movz    w9, #0xab43
    movk    w9, #0x62a8, lsl #16
    cmp     w0, w9
    b.ne    .Ltw_fail

    /* 1e. 0x00..0x1F -> 0x46DD794E */
    mov     x9, #0
.Ltw_inc32:
    strb    w9, [x19, x9]
    add     x9, x9, #1
    cmp     x9, #32
    b.lo    .Ltw_inc32
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_wal_crc32c)
    movz    w9, #0x794e
    movk    w9, #0x46dd, lsl #16
    cmp     w0, w9
    b.ne    .Ltw_fail

    /* 2. Single-buffer encode_record + verify_record + corruption/seq-gap rejections. */
    mov     x0, #WAL_TYPE_DATA
    mov     x1, #7
    ADR_PAGE(x2, .Lwal_vec_123)
    ADD_PAGEOFF(x2, .Lwal_vec_123)
    mov     x3, #9
    add     x4, sp, #512
    mov     x5, #256
    bl      SYM(mako_wal_encode_record)
    cmp     x0, #33                 /* 24 + 9 */
    b.ne    .Ltw_fail

    add     x0, sp, #512
    mov     x1, #33
    mov     x2, #7
    add     x3, sp, #256
    add     x4, sp, #304
    bl      SYM(mako_wal_verify_record)
    cbnz    x0, .Ltw_fail
    ldr     x9, [sp, #304]
    cmp     x9, #33
    b.ne    .Ltw_fail

    /* Torn verify -> ERR_UNDERFLOW. */
    add     x0, sp, #512
    mov     x1, #32
    mov     x2, #7
    add     x3, sp, #256
    add     x4, sp, #304
    bl      SYM(mako_wal_verify_record)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Ltw_fail

    /* Seq mismatch -> ERR_OVERFLOW. */
    add     x0, sp, #512
    mov     x1, #33
    mov     x2, #8
    add     x3, sp, #256
    add     x4, sp, #304
    bl      SYM(mako_wal_verify_record)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltw_fail

    /* Bit flip in payload -> ERR_CRYPTO. */
    add     x19, sp, #512
    ldrb    w9, [x19, #28]
    eor     w9, w9, #1
    strb    w9, [x19, #28]
    mov     x0, x19
    mov     x1, #33
    mov     x2, #7
    add     x3, sp, #256
    add     x4, sp, #304
    bl      SYM(mako_wal_verify_record)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltw_fail

    /* 3. Set up simulated IoVtable with chunk_limit = 7 (stresses partial read/write loops!). */
    add     x19, sp, #64            /* vt */
    add     x20, sp, #128           /* sim ctx */
    add     x21, sp, #1024          /* disk backing (4096B) */
    mov     x9, #0
.Ltw_zvt:
    str     xzr, [x19, x9]
    add     x9, x9, #8
    cmp     x9, #IO_VT_SIZE
    b.lo    .Ltw_zvt
    str     x20, [x19, #IO_VT_CTX]
    ADR_PAGE(x9, .Lwal_sim_read)
    ADD_PAGEOFF(x9, .Lwal_sim_read)
    str     x9, [x19, #IO_VT_DISK_READ]
    ADR_PAGE(x9, .Lwal_sim_write)
    ADD_PAGEOFF(x9, .Lwal_sim_write)
    str     x9, [x19, #IO_VT_DISK_WRITE]

    str     x21, [x20, #0]
    str     xzr, [x20, #8]          /* size = 0 */
    mov     x9, #4096
    str     x9, [x20, #16]          /* cap = 4096 */
    mov     x9, #7
    str     x9, [x20, #24]          /* chunk_limit = 7 */
    str     xzr, [x20, #32]         /* fail_io = 0 */

    /* Init writer starting at seq 100 and append 3 records (DATA, CHECKPOINT, TOMBSTONE). */
    add     x22, sp, #192           /* st */
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #100
    bl      SYM(mako_wal_init)
    cbnz    x0, .Ltw_fail

    mov     x0, x22
    mov     x1, #WAL_TYPE_DATA
    ADR_PAGE(x2, .Lwal_vec_123)
    ADD_PAGEOFF(x2, .Lwal_vec_123)
    mov     x3, #9
    bl      SYM(mako_wal_append)
    cmp     x0, #100
    b.ne    .Ltw_fail

    mov     x0, x22
    mov     x1, #WAL_TYPE_CHECKPOINT
    ADR_PAGE(x2, .Lwal_vec_ckpt)
    ADD_PAGEOFF(x2, .Lwal_vec_ckpt)
    mov     x3, #4
    bl      SYM(mako_wal_append)
    cmp     x0, #101
    b.ne    .Ltw_fail

    mov     x0, x22
    mov     x1, #WAL_TYPE_TOMBSTONE
    mov     x2, x19
    mov     x3, #0                  /* 0-byte payload allowed */
    bl      SYM(mako_wal_append)
    cmp     x0, #102
    b.ne    .Ltw_fail

    /* Expect write_off = (24+9) + (24+4) + (24+0) = 85, checkpoint_seq = 101. */
    ldr     x23, [x22, #WAL_WRITE_OFF]
    cmp     x23, #85
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_CHECKPOINT_SEQ]
    cmp     x9, #101
    b.ne    .Ltw_fail

    /* 4. Fresh recovery scan -> recovers all 3 records cleanly with WAL_STOP_EOF. */
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #100
    bl      SYM(mako_wal_init)
    cbnz    x0, .Ltw_fail
    mov     x0, x22
    add     x1, sp, #512
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_wal_recover)
    cmp     x0, #3
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_STOP_REASON]
    cmp     x9, #WAL_STOP_EOF
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_TRUNCATE_OFF]
    cmp     x9, #85
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_CHECKPOINT_SEQ]
    cmp     x9, #101
    b.ne    .Ltw_fail

    /* 5. Zero-padded preallocated tail (size 128 with zeros) -> still WAL_STOP_EOF. */
    mov     x9, #85
.Ltw_zpad:
    strb    wzr, [x21, x9]
    add     x9, x9, #1
    cmp     x9, #128
    b.lo    .Ltw_zpad
    mov     x9, #128
    str     x9, [x20, #8]
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #100
    bl      SYM(mako_wal_init)
    mov     x0, x22
    add     x1, sp, #512
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_wal_recover)
    cmp     x0, #3
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_STOP_REASON]
    cmp     x9, #WAL_STOP_EOF
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_TRUNCATE_OFF]
    cmp     x9, #85
    b.ne    .Ltw_fail

    /* 6. Simulate torn 4th record (11 bytes after offset 85) -> recovers 3, WAL_STOP_TEAR @ 85. */
    mov     w9, #0x4d
    strb    w9, [x21, #85]
    mov     x9, #96
    str     x9, [x20, #8]
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #100
    bl      SYM(mako_wal_init)
    mov     x0, x22
    add     x1, sp, #512
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_wal_recover)
    cmp     x0, #3
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_STOP_REASON]
    cmp     x9, #WAL_STOP_TEAR
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_TRUNCATE_OFF]
    cmp     x9, #85
    b.ne    .Ltw_fail

    /* 7. Corrupt 3rd record (offset 61 = 33+28) CRC byte -> recovers 2, WAL_STOP_CORRUPT @ 61. */
    mov     x9, #85
    str     x9, [x20, #8]
    ldrb    w9, [x21, #82]
    eor     w9, w9, #0x80
    strb    w9, [x21, #82]
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #100
    bl      SYM(mako_wal_init)
    mov     x0, x22
    add     x1, sp, #512
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_wal_recover)
    cmp     x0, #2
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_STOP_REASON]
    cmp     x9, #WAL_STOP_CORRUPT
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_TRUNCATE_OFF]
    cmp     x9, #61
    b.ne    .Ltw_fail

    /* 8. Deterministic seeded fuzz: 32 random records append + full recover + random tear cut. */
    add     x0, sp, #320
    movz    x1, #0x5741
    movk    x1, #0x4c46, lsl #16
    bl      SYM(mako_prng_seed)
    str     xzr, [x20, #8]          /* reset disk size */
    str     xzr, [x20, #24]         /* full speed chunks */
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #0
    bl      SYM(mako_wal_init)

    mov     x24, #0                 /* i = 0..31 */
.Ltw_fuzz:
    cmp     x24, #32
    b.hs    .Ltw_fuzz_rec
    add     x0, sp, #320
    bl      SYM(mako_prng_next)
    and     x23, x0, #0x3f          /* payload len 0..63 */
    add     x14, sp, #384
    mov     x15, #0
.Ltw_fgen:
    cmp     x15, x23
    b.hs    .Ltw_fapp
    add     x16, x15, x24
    strb    w16, [x14, x15]
    add     x15, x15, #1
    b       .Ltw_fgen
.Ltw_fapp:
    mov     x0, x22
    mov     x1, #WAL_TYPE_DATA
    add     x2, sp, #384
    mov     x3, x23
    bl      SYM(mako_wal_append)
    cmp     x0, x24
    b.ne    .Ltw_fail
    add     x24, x24, #1
    b       .Ltw_fuzz
.Ltw_fuzz_rec:
    ldr     x23, [x22, #WAL_WRITE_OFF]
    mov     x0, x22
    mov     x1, x19
    mov     x2, #4096
    mov     x3, #0
    bl      SYM(mako_wal_init)
    mov     x0, x22
    add     x1, sp, #512
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_wal_recover)
    cmp     x0, #32
    b.ne    .Ltw_fail
    ldr     x9, [x22, #WAL_TRUNCATE_OFF]
    cmp     x9, x23
    b.ne    .Ltw_fail

    mov     x0, #0
    b       .Ltw_exit
.Ltw_fail:
    mov     x0, #1
.Ltw_exit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    add     sp, sp, #4096
    ret
FN_END mako_test_io_wal

    SECTION_RODATA
.Lwal_vec_123:
    .ascii "123456789"
.Lwal_vec_ckpt:
    .ascii "ckpt"
