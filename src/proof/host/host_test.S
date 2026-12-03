/* Native AArch64 tests for OP Stack Preimage Host Server (hint routing + preimage serving). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "../client/client_defs.inc"
#include "host_defs.inc"

/* Simple dual-buffer pipe for host tests (48 bytes):
 *  [0] tx_buf, [8] tx_len, [16] tx_cap, [24] rx_buf, [32] rx_pos, [40] rx_len */
#define HPIPE_TX_BUF 0
#define HPIPE_TX_LEN 8
#define HPIPE_TX_CAP 16
#define HPIPE_RX_BUF 24
#define HPIPE_RX_POS 32
#define HPIPE_RX_LEN 40

FN_LOCAL L_hpipe_write
    ldr     x3, [x0, #HPIPE_TX_LEN]
    ldr     x4, [x0, #HPIPE_TX_CAP]
    sub     x5, x4, x3
    cbz     x5, .Lhpw_err
    cmp     x2, x5
    csel    x2, x2, x5, lo
    ldr     x4, [x0, #HPIPE_TX_BUF]
    add     x4, x4, x3
    mov     x6, #0
.Lhpw_cp:
    cmp     x6, x2
    b.hs    .Lhpw_done
    ldrb    w7, [x1, x6]
    strb    w7, [x4, x6]
    add     x6, x6, #1
    b       .Lhpw_cp
.Lhpw_done:
    add     x3, x3, x2
    str     x3, [x0, #HPIPE_TX_LEN]
    mov     x0, x2
    ret
.Lhpw_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_LOCAL L_hpipe_read
    ldr     x3, [x0, #HPIPE_RX_POS]
    ldr     x4, [x0, #HPIPE_RX_LEN]
    sub     x5, x4, x3
    cbz     x5, .Lhpr_eof
    cmp     x2, x5
    csel    x2, x2, x5, lo
    ldr     x4, [x0, #HPIPE_RX_BUF]
    add     x4, x4, x3
    mov     x6, #0
.Lhpr_cp:
    cmp     x6, x2
    b.hs    .Lhpr_done
    ldrb    w7, [x4, x6]
    strb    w7, [x1, x6]
    add     x6, x6, #1
    b       .Lhpr_cp
.Lhpr_done:
    add     x3, x3, x2
    str     x3, [x0, #HPIPE_RX_POS]
    mov     x0, x2
    ret
.Lhpr_eof:
    mov     x0, #0
    ret

/* Test hint router callback: inserts data as a Keccak256 preimage into store and bumps *ctx. */
FN_LOCAL L_test_route_cb
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0             /* u64 *routed_count */
    /* x3=data, x4=data_len, x5=store */
    mov     x0, x5
    mov     x1, x3
    mov     x2, x4
    add     x3, sp, #32         /* out_hash[32] */
    bl      SYM(mako_proof_host_put_keccak)
    cbnz    x0, .Ltrc_ret
    ldr     x1, [x19]
    add     x1, x1, #1
    str     x1, [x19]
    mov     x0, #MAKO_OK
.Ltrc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

SECTION_RODATA
L_hint_good: .ascii "l2-block-header 0xdeadbeef"
L_hint_good_end:
L_hint_bad:  .ascii "bad hint extra"
L_hint_bad_end:

FN_BEGIN mako_test_proof_host_server
    sub     sp, sp, #1536
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* Stack layout:
     *  [32..79]    MakoHostServer (48B)
     *  [80..127]   MakoWitnessStore (48B)
     *  [128..639]  entries[8] (512B)
     *  [640..1023] data_arena (384B)
     *  [1024..1087] IoVtable (64B)
     *  [1088..1135] HPipe (48B)
     *  [1136..1199] wire_rx (64B)
     *  [1200..1263] wire_tx (64B)
     *  [1264..1327] scratch (64B)
     *  [1328..1359] hash_out (32B)
     *  [1360..1391] pkey (32B)
     *  [1392..1399] routed_cnt
     *  [1400..1527] boot (128B) */

    /* Init store + host server. */
    add     x0, sp, #80
    add     x1, sp, #128
    mov     x2, #8
    add     x3, sp, #640
    mov     x4, #384
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #1088
    str     x0, [sp, #1024 + IO_VT_CTX]
    adr     x0, L_hpipe_write
    str     x0, [sp, #1024 + IO_VT_WRITE]
    adr     x0, L_hpipe_read
    str     x0, [sp, #1024 + IO_VT_READ]
    str     xzr, [sp, #1392]

    add     x0, sp, #32
    add     x1, sp, #1024
    add     x2, sp, #1024
    add     x3, sp, #80
    adr     x4, L_test_route_cb
    add     x5, sp, #1392
    bl      SYM(mako_proof_host_init)

    /* 1. Hint splitter accepts "<tag> <data>" and rejects multi-space hints. */
    ADR_PAGE(x0, L_hint_good)
    ADD_PAGEOFF(x0, L_hint_good)
    mov     x1, #(L_hint_good_end - L_hint_good)
    add     x2, sp, #1264
    add     x3, sp, #1272
    add     x4, sp, #1280
    bl      SYM(mako_proof_host_split_hint)
    cbnz    x0, .Lths_fail
    ldr     x0, [sp, #1264]
    cmp     x0, #15             /* "l2-block-header" */
    b.ne    .Lths_fail
    ldr     x0, [sp, #1280]
    cmp     x0, #10             /* "0xdeadbeef" */
    b.ne    .Lths_fail

    ADR_PAGE(x0, L_hint_bad)
    ADD_PAGEOFF(x0, L_hint_bad)
    mov     x1, #(L_hint_bad_end - L_hint_bad)
    add     x2, sp, #1264
    add     x3, sp, #1272
    add     x4, sp, #1280
    bl      SYM(mako_proof_host_split_hint)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lths_fail

    /* 2. Host serve_hint: frame good hint into wire_rx, route -> puts keccak preimage + acks. */
    add     x0, sp, #1136
    mov     x1, #64
    ADR_PAGE(x2, L_hint_good)
    ADD_PAGEOFF(x2, L_hint_good)
    mov     x3, #(L_hint_good_end - L_hint_good)
    bl      SYM(mako_preimage_hint_frame_encode)
    cmp     x0, #30
    b.ne    .Lths_fail

    add     x1, sp, #1088
    add     x2, sp, #1136
    str     x2, [x1, #HPIPE_RX_BUF]
    str     xzr, [x1, #HPIPE_RX_POS]
    str     x0, [x1, #HPIPE_RX_LEN]
    add     x2, sp, #1200
    str     x2, [x1, #HPIPE_TX_BUF]
    str     xzr, [x1, #HPIPE_TX_LEN]
    mov     x2, #64
    str     x2, [x1, #HPIPE_TX_CAP]

    add     x0, sp, #32
    add     x1, sp, #1264
    mov     x2, #64
    bl      SYM(mako_proof_host_serve_hint)
    cbnz    x0, .Lths_fail
    ldr     x0, [sp, #1392]
    cmp     x0, #1
    b.ne    .Lths_fail
    /* Verify 1-byte ack was written to wire_tx! */
    ldr     x0, [sp, #1088 + HPIPE_TX_LEN]
    cmp     x0, #1
    b.ne    .Lths_fail

    /* 3. Host serve_preimage: seed sha256 preimage, send 32B key req, read framed resp! */
    add     x0, sp, #80
    ADR_PAGE(x1, L_hint_good)
    ADD_PAGEOFF(x1, L_hint_good)
    mov     x2, #15
    add     x3, sp, #1328
    bl      SYM(mako_proof_host_put_sha256)
    cbnz    x0, .Lths_fail
    add     x0, sp, #1360
    add     x1, sp, #1328
    mov     x2, #PREIMAGE_KEY_SHA256
    bl      SYM(mako_preimage_key_encode)

    add     x1, sp, #1088
    add     x2, sp, #1360
    str     x2, [x1, #HPIPE_RX_BUF]
    str     xzr, [x1, #HPIPE_RX_POS]
    mov     x2, #32
    str     x2, [x1, #HPIPE_RX_LEN]
    add     x2, sp, #1200
    str     x2, [x1, #HPIPE_TX_BUF]
    str     xzr, [x1, #HPIPE_TX_LEN]
    mov     x2, #64
    str     x2, [x1, #HPIPE_TX_CAP]

    add     x0, sp, #32
    bl      SYM(mako_proof_host_serve_preimage)
    cbnz    x0, .Lths_fail
    /* Check served_count == 1 and response frame length == 8 + 15 = 23. */
    ldr     x0, [sp, #32 + HSRV_SERVED_CNT]
    cmp     x0, #1
    b.ne    .Lths_fail
    ldr     x0, [sp, #1088 + HPIPE_TX_LEN]
    cmp     x0, #23
    b.ne    .Lths_fail

    /* 4. Seed BootInfo into store (5 local entries -> total entries == 7 <= 8). */
    mov     x0, #999
    str     x0, [sp, #1400 + BOOT_CLAIMED_BLOCK]
    movz    x0, #BASE_MAINNET_CHAIN_ID
    str     x0, [sp, #1400 + BOOT_CHAIN_ID]
    add     x0, sp, #80
    add     x1, sp, #1400
    bl      SYM(mako_proof_host_seed_boot)
    cbnz    x0, .Lths_fail

    mov     x0, #0
    b       .Lths_done
.Lths_fail:
    mov     x0, #1
.Lths_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1536
    ret
FN_END mako_test_proof_host_server
