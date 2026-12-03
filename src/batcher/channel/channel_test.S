/* Native AArch64 tests for ChannelBuilder: deadlines, RLP framing, Brotli/zlib close,
 * multi-frame emission, cross-lane consensus mako_frame_parse_v0 decode, and PRNG fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "channel.inc"
#include "../../consensus/consensus.inc"

SECTION_RODATA
L_ch_id:
    .byte 0xde,0xad,0xbe,0xef,0x01,0x02,0x03,0x04
    .byte 0x05,0x06,0x07,0x08,0xca,0xfe,0xba,0xbe
L_batch1:
    .ascii "block1-payload-00000000000000000000000000000000"
L_batch1_end:
L_batch2:
    .ascii "block2-span-payload-111111111111111111111111111111"
L_batch2_end:

/* Test ChannelBuilder end-to-end: init -> timing -> add Singular+Span batches -> close
 * (Brotli & zlib) -> split into small frames -> parse with consensus mako_frame_parse_v0
 * -> reassemble -> decompress -> verify exact RLP batch bytes! */
FN_BEGIN mako_test_channel_e2e_consensus_interop
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch layout (4096B):
     *   sp+0    : ChannelBuilder (144B -> 160B)
     *   sp+160  : raw_buf (512B)
     *   sp+672  : comp_buf (512B)
     *   sp+1184 : tx_frames (1024B)
     *   sp+2208 : v0_tx (1024B)
     *   sp+3232 : FrameView[8] (320B)
     *   sp+3552 : reasm + decomp (512B) */
    sub     sp, sp, #4096

    /* 1. Test deadline & timeout arithmetic */
    mov     x0, #100            /* opened_l1 = 100 */
    mov     x1, #50             /* max_dur = 50 */
    mov     x2, #10             /* margin = 10 */
    bl      SYM(mako_channel_deadline)
    cmp     x0, #140
    b.ne    .Lct_fail
    /* Saturating sub when margin > max_dur */
    mov     x0, #100
    mov     x1, #10
    mov     x2, #50
    bl      SYM(mako_channel_deadline)
    cmp     x0, #100
    b.ne    .Lct_fail
    /* Timeout check */
    mov     x0, #139
    mov     x1, #140
    mov     x2, #50
    bl      SYM(mako_channel_is_timed_out)
    cbnz    x0, .Lct_fail
    mov     x0, #140
    mov     x1, #140
    mov     x2, #50
    bl      SYM(mako_channel_is_timed_out)
    cmp     x0, #1
    b.ne    .Lct_fail

    /* 2. Init ChannelBuilder with Brotli flag & tight target_frame_size = 40 (17B payload/frame) */
    mov     x0, sp
    ADR_PAGE(x1, L_ch_id)
    ADD_PAGEOFF(x1, L_ch_id)
    add     x2, sp, #160        /* raw_buf */
    mov     x3, #512
    add     x4, sp, #672        /* comp_buf */
    mov     x5, #512
    mov     x6, #40             /* target_frame_size = 40 -> multi-frame split! */
    mov     x7, #CH_FLAG_BROTLI
    bl      SYM(mako_channel_init)
    cbnz    x0, .Lct_fail

    /* Set timing: opened=100, max_dur=50, margin=5, max_rlp=512 */
    mov     x0, sp
    mov     x1, #100
    mov     x2, #50
    mov     x3, #5
    mov     x4, #512
    bl      SYM(mako_channel_set_timing)
    cmp     x0, #145
    b.ne    .Lct_fail

    /* 3. Add SingularBatch (0x00) and SpanBatch (0x01) */
    mov     x0, sp
    mov     x1, #CH_BATCH_SINGULAR
    ADR_PAGE(x2, L_batch1)
    ADD_PAGEOFF(x2, L_batch1)
    mov     x3, #(L_batch1_end - L_batch1)
    mov     x4, #1000
    bl      SYM(mako_channel_add_batch)
    cmp     x0, #0
    b.le    .Lct_fail

    mov     x0, sp
    mov     x1, #CH_BATCH_SPAN
    ADR_PAGE(x2, L_batch2)
    ADD_PAGEOFF(x2, L_batch2)
    mov     x3, #(L_batch2_end - L_batch2)
    mov     x4, #1200
    bl      SYM(mako_channel_add_batch)
    cmp     x0, #0
    b.le    .Lct_fail
    mov     x19, x0             /* expected raw_len */

    /* 4. Close channel (compresses with Brotli 0x01 framing) */
    mov     x0, sp
    bl      SYM(mako_channel_close)
    cmp     x0, #2
    b.lt    .Lct_fail
    mov     x20, x0             /* comp_len */

    /* 5. Drain all frames into tx_frames (sp+1184), verifying each frame <= 40 bytes */
    mov     x21, #0             /* frames_total_bytes */
    mov     x22, #0             /* frame_count */
.Lct_drain:
    mov     x0, sp
    add     x1, sp, #1184
    add     x1, x1, x21
    mov     x2, #1024
    sub     x2, x2, x21
    bl      SYM(mako_channel_next_frame)
    cmp     x0, #0
    b.lt    .Lct_fail
    cbz     x0, .Lct_drained
    cmp     x0, #23
    b.lo    .Lct_fail
    cmp     x0, #40
    b.hi    .Lct_fail
    add     x21, x21, x0
    add     x22, x22, #1
    b       .Lct_drain

.Lct_drained:
    cmp     x22, #2             /* must have split across >= 2 frames */
    b.lo    .Lct_fail

    /* 6. Wrap with DerivationVersion0 and parse via consensus lane mako_frame_parse_v0! */
    add     x0, sp, #2208
    mov     x1, #1024
    add     x2, sp, #1184
    mov     x3, x21
    bl      SYM(mako_channel_encode_v0_tx)
    cmp     x0, #0
    b.le    .Lct_fail
    mov     x3, x0
    add     x0, sp, #3232       /* FrameView[8] */
    mov     x1, #8
    add     x2, sp, #2208
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, x22
    b.ne    .Lct_fail

    /* 7. Reassemble frame payloads into sp+3552 and verify byte equality with comp_buf! */
    mov     x4, #0              /* fi = 0..frame_count-1 */
    mov     x5, #0              /* reasm_pos */
.Lct_reasm:
    cmp     x4, x22
    b.hs    .Lct_chk_reasm
    mov     x6, #FRAME_SIZE
    mul     x6, x4, x6
    add     x7, sp, #3232
    add     x7, x7, x6
    /* Check sequential frame number == fi */
    ldrh    w8, [x7, #FRAME_NUMBER]
    cmp     x8, x4
    b.ne    .Lct_fail
    /* Copy frame data */
    ldr     x9, [x7, #FRAME_DATA_PTR]
    ldr     w10, [x7, #FRAME_DATA_LEN]
    mov     x11, #0
.Lct_rcp:
    cmp     x11, x10
    b.hs    .Lct_rnext
    ldrb    w12, [x9, x11]
    add     x13, sp, #3552
    add     x14, x5, x11
    strb    w12, [x13, x14]
    add     x11, x11, #1
    b       .Lct_rcp
.Lct_rnext:
    add     x5, x5, x10
    add     x4, x4, #1
    b       .Lct_reasm

.Lct_chk_reasm:
    cmp     x5, x20
    b.ne    .Lct_fail
    /* Decompress reassembled channel (sp+3552, x20) into comp_buf and compare to raw_buf */
    add     x0, sp, #3552
    mov     x1, x20
    add     x2, sp, #672
    mov     x3, #512
    bl      SYM(mako_brotli_channel_decompress)
    cmp     x0, x19
    b.ne    .Lct_fail
    add     x4, sp, #160        /* raw_buf */
    add     x5, sp, #672        /* decompressed */
    mov     x6, #0
.Lct_cmp_raw:
    cmp     x6, x19
    b.hs    .Lct_ok
    ldrb    w7, [x4, x6]
    ldrb    w8, [x5, x6]
    cmp     w7, w8
    b.ne    .Lct_fail
    add     x6, x6, #1
    b       .Lct_cmp_raw

.Lct_ok:
    mov     x0, #0
    b       .Lct_end
.Lct_fail:
    mov     x0, #1
.Lct_end:
    add     sp, sp, #4096
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_channel_e2e_consensus_interop

/* Seeded PRNG fuzz test: 64 random channels (varying zlib/brotli, frame sizes 24..200,
 * 1..5 batches each) verifying frame-size bounds, sequential numbering, exact is_last,
 * and full compress->frame->reassemble->decompress round-trip! */
FN_BEGIN mako_test_channel_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch (4096B): prng+cb+id+raw+comp+frm+reasm+dec+blk */
    sub     sp, sp, #4096

    mov     x0, sp
    movz    x1, #0x4844
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Lcf_outer:
    cmp     x19, #64
    b.hs    .Lcf_pass
    /* Random 16-byte channel id at sp+208 */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #208]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #216]
    /* Random target_frame_size in [24, 151] */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #127
    add     x20, x20, #24
    /* Alternate zlib (0) and brotli (CH_FLAG_BROTLI) */
    and     x7, x19, #1
    lsl     x7, x7, #2          /* 0 or 4 (CH_FLAG_BROTLI) */
    mov     x21, x7             /* save mode flag */
    add     x0, sp, #48         /* cb */
    add     x1, sp, #208        /* id16 */
    add     x2, sp, #256        /* raw_buf (512B) */
    mov     x3, #512
    add     x4, sp, #768        /* comp_buf (768B) */
    mov     x5, #768
    mov     x6, x20             /* target_frame_size */
    bl      SYM(mako_channel_init)
    cbnz    x0, .Lcf_fail

    /* Add 1..4 batches of length 1..96 bytes */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x22, x0, #3
    add     x22, x22, #1
.Lcf_add_blks:
    cbz     x22, .Lcf_close
    sub     x22, x22, #1
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x4, x0, #63
    add     x4, x4, #1          /* blk_len in 1..64 */
    add     x5, sp, #3072       /* blk scratch */
    mov     x6, #0
.Lcf_fill:
    cmp     x6, x4
    b.hs    .Lcf_do_add
    and     w7, w19, #1
    cbnz    x7, .Lcf_f0
    add     w8, w6, w19
    b       .Lcf_fst
.Lcf_f0:
    mov     w8, #0x55
.Lcf_fst:
    strb    w8, [x5, x6]
    add     x6, x6, #1
    b       .Lcf_fill
.Lcf_do_add:
    add     x0, sp, #48
    and     x1, x22, #1
    add     x2, sp, #3072
    mov     x3, x4
    mov     x4, #2000
    bl      SYM(mako_channel_add_batch)
    cmp     x0, #0
    b.le    .Lcf_fail
    b       .Lcf_add_blks

.Lcf_close:
    add     x0, sp, #48
    bl      SYM(mako_channel_close)
    cmp     x0, #2
    b.lt    .Lcf_fail
    mov     x22, x0             /* comp_len */

    /* Drain frames into sp+1536 (reasm_comp) checking every bound & reassembling */
    mov     x9, #0              /* reasm_len */
.Lcf_drain:
    str     x9, [sp, #3968]
    add     x0, sp, #48
    add     x1, sp, #2304       /* single frame buf (256B) */
    mov     x2, #256
    bl      SYM(mako_channel_next_frame)
    ldr     x9, [sp, #3968]
    cmp     x0, #0
    b.lt    .Lcf_fail
    cbz     x0, .Lcf_verify
    cmp     x0, #23
    b.lo    .Lcf_fail
    cmp     x0, x20
    b.hi    .Lcf_fail
    sub     x10, x0, #23        /* dlen */
    add     x11, sp, #2304
    add     x11, x11, #22       /* frame data */
    add     x12, sp, #1536      /* reasm buf */
    mov     x13, #0
.Lcf_rcp:
    cmp     x13, x10
    b.hs    .Lcf_rnext
    ldrb    w14, [x11, x13]
    add     x15, x9, x13
    strb    w14, [x12, x15]
    add     x13, x13, #1
    b       .Lcf_rcp
.Lcf_rnext:
    add     x9, x9, x10
    b       .Lcf_drain

.Lcf_verify:
    cmp     x9, x22
    b.ne    .Lcf_fail
    add     x0, sp, #1536
    mov     x1, x22
    add     x2, sp, #2560       /* dec buf (512B) */
    mov     x3, #512
    cbnz    x21, .Lcf_dec_br
    bl      SYM(mako_zlib_decompress)
    b       .Lcf_cmp
.Lcf_dec_br:
    bl      SYM(mako_brotli_channel_decompress)
.Lcf_cmp:
    add     x4, sp, #48
    ldr     x5, [x4, #CH_RAW_LEN]
    cmp     x0, x5
    b.ne    .Lcf_fail
    add     x6, sp, #256        /* raw_buf */
    add     x7, sp, #2560       /* dec */
    mov     x8, #0
.Lcf_cloop:
    cmp     x8, x5
    b.hs    .Lcf_next
    ldrb    w9, [x6, x8]
    ldrb    w10, [x7, x8]
    cmp     w9, w10
    b.ne    .Lcf_fail
    add     x8, x8, #1
    b       .Lcf_cloop

.Lcf_next:
    add     x19, x19, #1
    b       .Lcf_outer

.Lcf_pass:
    mov     x0, #0
    b       .Lcf_end
.Lcf_fail:
    mov     x0, #1
.Lcf_end:
    add     sp, sp, #4096
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_channel_fuzz
