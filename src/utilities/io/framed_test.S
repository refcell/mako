/* Unit, edge-case, DoS-guard, and PRNG streaming round-trip tests for io/framed.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

/* Mock streaming pipe state (48B): buf_ptr(0), cap(8), rpos(16), wpos(24), max_chunk(32). */
#define FPIPE_BUF   0
#define FPIPE_CAP   8
#define FPIPE_RPOS  16
#define FPIPE_WPOS  24
#define FPIPE_STEP  32
#define FPIPE_SIZE  48

.text

/* Mock IoVtable read: reads at most min(len, avail, max_chunk) bytes to stress partial I/O. */
L_fpipe_read:
    ldp     x3, x4, [x0, #FPIPE_RPOS]   /* rpos, wpos */
    cmp     x4, x3
    b.ls    .Lfp_r_zero
    sub     x5, x4, x3                  /* avail */
    cmp     x2, x5
    csel    x6, x2, x5, lo
    ldr     x7, [x0, #FPIPE_STEP]
    cmp     x6, x7
    csel    x6, x6, x7, lo              /* take = min(len, avail, step) */
    ldr     x8, [x0, #FPIPE_BUF]
    mov     x9, #0
.Lfp_r_cp:
    cmp     x9, x6
    b.hs    .Lfp_r_done
    add     x10, x3, x9
    ldrb    w11, [x8, x10]
    strb    w11, [x1, x9]
    add     x9, x9, #1
    b       .Lfp_r_cp
.Lfp_r_done:
    add     x3, x3, x6
    str     x3, [x0, #FPIPE_RPOS]
    mov     x0, x6
    ret
.Lfp_r_zero:
    mov     x0, #0
    ret

/* Mock IoVtable write: writes at most min(len, space, max_chunk) bytes. */
L_fpipe_write:
    ldr     x3, [x0, #FPIPE_CAP]
    ldr     x4, [x0, #FPIPE_WPOS]
    cmp     x4, x3
    b.hs    .Lfp_w_err
    sub     x5, x3, x4                  /* space */
    cmp     x2, x5
    csel    x6, x2, x5, lo
    ldr     x7, [x0, #FPIPE_STEP]
    cmp     x6, x7
    csel    x6, x6, x7, lo
    ldr     x8, [x0, #FPIPE_BUF]
    mov     x9, #0
.Lfp_w_cp:
    cmp     x9, x6
    b.hs    .Lfp_w_done
    ldrb    w11, [x1, x9]
    add     x10, x4, x9
    strb    w11, [x8, x10]
    add     x9, x9, #1
    b       .Lfp_w_cp
.Lfp_w_done:
    add     x4, x4, x6
    str     x4, [x0, #FPIPE_WPOS]
    mov     x0, x6
    ret
.Lfp_w_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_BEGIN mako_test_io_framed_stream
    sub     sp, sp, #4096
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Stack layout:
     *   [sp+64..127]    = IoVtable (64B)
     *   [sp+128..175]   = pipe state (48B)
     *   [sp+176..199]   = cfg_u32 (24B)
     *   [sp+200..223]   = cfg_uv (24B)
     *   [sp+224..271]   = MakoBufReader (48B)
     *   [sp+272..311]   = MakoBufWriter (40B)
     *   [sp+320..351]   = MakoPrng (32B)
     *   [sp+352..383]   = scratch u64 outs
     *   [sp+384..511]   = rbuf (128B)
     *   [sp+512..639]   = wbuf (128B)
     *   [sp+640..1151]  = payload_tx (512B)
     *   [sp+1152..1663] = payload_rx (512B)
     *   [sp+1664..2175] = wire_mem (512B)
     *   [sp+2176..3967] = pipe_backing (1792B) */

    /* Init configs: u32be (max=256) and uvarint (max=256). */
    add     x0, sp, #176
    mov     x1, #FRAMED_MODE_U32BE
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_framed_cfg_init)
    cbnz    x0, .Lft_fail

    add     x0, sp, #200
    mov     x1, #FRAMED_MODE_UVARINT
    mov     x2, #256
    mov     x3, #64
    bl      SYM(mako_framed_cfg_init)
    cbnz    x0, .Lft_fail

    /* 1. In-memory u32-BE & uvarint encode/decode + DoS/truncation guards. */
    add     x0, sp, #176
    ADR_PAGE(x1, L_ft_msg)
    ADD_PAGEOFF(x1, L_ft_msg)
    mov     x2, #(L_ft_msg_end - L_ft_msg)
    add     x3, sp, #1664
    mov     x4, #512
    add     x5, sp, #352
    bl      SYM(mako_framed_encode_mem)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #352]
    cmp     x8, #(4 + L_ft_msg_end - L_ft_msg)
    b.ne    .Lft_fail

    /* Truncated slice returns MAKO_ERR_NOT_FOUND. */
    add     x0, sp, #176
    add     x1, sp, #1664
    sub     x2, x8, #1
    add     x3, sp, #360
    add     x4, sp, #368
    bl      SYM(mako_framed_decode_mem)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lft_fail

    /* Full slice decodes exact hdr_len=4, plen=msg_len. */
    add     x0, sp, #176
    add     x1, sp, #1664
    ldr     x2, [sp, #352]
    add     x3, sp, #360
    add     x4, sp, #368
    bl      SYM(mako_framed_decode_mem)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #360]
    cmp     x8, #4
    b.ne    .Lft_fail
    ldr     x9, [sp, #368]
    cmp     x9, #(L_ft_msg_end - L_ft_msg)
    b.ne    .Lft_fail

    /* DoS oversized frame rejected by decode_mem (0x00010000 = 65536 > max_frame=256). */
    mov     w8, #0x00010000
    rev     w8, w8
    str     w8, [sp, #1664]
    add     x0, sp, #176
    add     x1, sp, #1664
    mov     x2, #4
    add     x3, sp, #360
    add     x4, sp, #368
    bl      SYM(mako_framed_decode_mem)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lft_fail

    /* Non-canonical uvarint [0x80, 0x00] rejected by uvarint_peek. */
    mov     w8, #0x80
    strb    w8, [sp, #1664]
    strb    wzr, [sp, #1665]
    add     x0, sp, #1664
    mov     x1, #2
    add     x2, sp, #360
    add     x3, sp, #368
    bl      SYM(mako_framed_uvarint_peek)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lft_fail

    /* 2. Init mock pipe + IoVtable with 7-byte short-I/O step to stress framing retries. */
    add     x19, sp, #64                /* vt */
    add     x20, sp, #128               /* pipe */
    add     x8, sp, #2176               /* pipe_backing */
    mov     x9, #1792
    stp     x8, x9, [x20, #FPIPE_BUF]
    stp     xzr, xzr, [x20, #FPIPE_RPOS]
    mov     x8, #7                      /* force fragmented 7B short reads/writes! */
    str     x8, [x20, #FPIPE_STEP]

    str     x20, [x19, #IO_VT_CTX]
    ADR_PAGE(x8, L_fpipe_read)
    ADD_PAGEOFF(x8, L_fpipe_read)
    str     x8, [x19, #IO_VT_READ]
    ADR_PAGE(x8, L_fpipe_write)
    ADD_PAGEOFF(x8, L_fpipe_write)
    str     x8, [x19, #IO_VT_WRITE]

    add     x0, sp, #224                /* reader */
    mov     x1, x19
    add     x2, sp, #384                /* rbuf */
    mov     x3, #128
    bl      SYM(mako_bufr_init)
    cbnz    x0, .Lft_fail

    add     x0, sp, #272                /* writer */
    mov     x1, x19
    add     x2, sp, #512                /* wbuf */
    mov     x3, #128
    bl      SYM(mako_bufw_init)
    cbnz    x0, .Lft_fail

    /* 3. Seeded PRNG 64-iter streaming round-trip fuzz (alternating u32be & uvarint, incl 0B). */
    add     x21, sp, #320               /* prng */
    mov     x0, x21
    movz    x1, #0xf4a3
    bl      SYM(mako_prng_seed)

    mov     x22, #0                     /* iter */
.Lft_fuzz:
    cmp     x22, #64
    b.hs    .Lft_eof_chk
    /* Reset pipe cursors + reader/writer state each iter. */
    stp     xzr, xzr, [x20, #FPIPE_RPOS]
    stp     xzr, xzr, [sp, #224 + BUFR_POS]
    str     xzr, [sp, #224 + BUFR_EOF]
    str     xzr, [sp, #272 + BUFW_LEN]

    mov     x0, x21
    bl      SYM(mako_prng_next)
    and     x23, x0, #0xff              /* plen in [0..255] */
    /* Fill payload_tx[0..plen). */
    mov     x8, #0
.Lft_fill:
    cmp     x8, x23
    b.hs    .Lft_send
    add     x9, x8, x22
    mov     x11, #0x5a
    eor     x9, x9, x11
    add     x10, sp, #640
    strb    w9, [x10, x8]
    add     x8, x8, #1
    b       .Lft_fill
.Lft_send:
    /* Pick cfg_u32 (even) or cfg_uv (odd). */
    add     x24, sp, #176
    add     x8, sp, #200
    tst     x22, #1
    csel    x24, x8, x24, ne

    mov     x0, x24
    add     x1, sp, #272
    add     x2, sp, #640
    mov     x3, x23
    bl      SYM(mako_framed_write_and_flush)
    cbnz    x0, .Lft_fail

    /* Read back frame over fragmented 7B stream. */
    mov     x0, x24
    add     x1, sp, #224
    add     x2, sp, #1152
    mov     x3, #512
    add     x4, sp, #352
    bl      SYM(mako_framed_read_frame)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #352]
    cmp     x8, x23
    b.ne    .Lft_fail

    /* Byte-exact payload equality. */
    add     x0, sp, #640
    mov     x1, x23
    add     x2, sp, #1152
    mov     x3, x23
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Lft_fail

    /* Next read on drained pipe MUST return clean EOF (MAKO_ERR_NOT_FOUND). */
    mov     x0, x24
    add     x1, sp, #224
    add     x2, sp, #1152
    mov     x3, #512
    add     x4, sp, #352
    bl      SYM(mako_framed_read_frame)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lft_fail

    add     x22, x22, #1
    b       .Lft_fuzz

.Lft_eof_chk:
    /* 4. Skip-bytes drain check: write 150B uvarint frame, read hdr, skip exact 150B, then EOF. */
    stp     xzr, xzr, [x20, #FPIPE_RPOS]
    stp     xzr, xzr, [sp, #224 + BUFR_POS]
    str     xzr, [sp, #224 + BUFR_EOF]
    str     xzr, [sp, #272 + BUFW_LEN]

    add     x0, sp, #200
    add     x1, sp, #272
    add     x2, sp, #640
    mov     x3, #150
    bl      SYM(mako_framed_write_and_flush)
    cbnz    x0, .Lft_fail

    add     x0, sp, #200
    add     x1, sp, #224
    add     x2, sp, #352
    bl      SYM(mako_framed_read_hdr)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #352]
    cmp     x8, #150
    b.ne    .Lft_fail

    add     x0, sp, #224
    mov     x1, #150
    mov     x2, #64
    bl      SYM(mako_framed_skip_bytes)
    cbnz    x0, .Lft_fail

    add     x0, sp, #200
    add     x1, sp, #224
    add     x2, sp, #352
    bl      SYM(mako_framed_read_hdr)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lft_fail

    mov     x0, #0
    b       .Lft_ret
.Lft_fail:
    mov     x0, #1
.Lft_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #4096
    ret
FN_END mako_test_io_framed_stream

SECTION_RODATA
L_ft_msg:     .ascii "mako-p2p-framed-payload"
L_ft_msg_end:
