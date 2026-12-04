/* Tests for src/utilities/net/mselect.S:
 * uvarint + '\n' framing codec & security rejections (control/embedded LF/truncated),
 * full initiator <-> responder multistream-select v1.0.0 handshake with pipelining,
 * 'na' fallback to 2nd supported protocol (/yamux/1.0.0), unsupported-protocol exhaustion,
 * and 64-iter PRNG codec fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

SECTION_RODATA
.Ltm_p_bad:
    .ascii  "/legacy/0.1.0"
#define TM_P_BAD_LEN    13
.Ltm_p_noise:
    .ascii  "/noise"
#define TM_P_NOISE_LEN  6
.Ltm_p_yamux:
    .ascii  "/yamux/1.0.0"
#define TM_P_YAMUX_LEN  12
.Ltm_p_gossip:
    .ascii  "/meshsub/1.1.0"
#define TM_P_GOSSIP_LEN 14
.Ltm_ctl_bad:
    .ascii  "/bad\nproto"
#define TM_CTL_BAD_LEN  10

.text

/* Stack layout for mako_test_net_mselect:
 *   [sp+0..79]:     saved regs
 *   [sp+80..143]:   initiator MakoMselState (64B)
 *   [sp+144..207]:  responder MakoMselState (64B)
 *   [sp+208..255]:  init_protos[3] (48B)
 *   [sp+256..287]:  resp_protos[2] (32B)
 *   [sp+288..543]:  wire_a (256B)
 *   [sp+544..799]:  wire_b (256B)
 *   [sp+800..807]:  payload_ptr (8B)
 *   [sp+808..815]:  payload_len (8B)
 *   [sp+816..823]:  consumed (8B)
 *   [sp+824..855]:  MakoPrng (32B)
 *   [sp+856..919]:  fuzz_src (64B)
 *   Total = 928 bytes (16B aligned). */
#define TMS_INI    80
#define TMS_RSP    144
#define TMS_IPROT  208
#define TMS_RPROT  256
#define TMS_WA     288
#define TMS_WB     544
#define TMS_PPTR   800
#define TMS_PLEN   808
#define TMS_CONS   816
#define TMS_PRNG   824
#define TMS_FSRC   856
#define TMS_FRAME  928

FN_BEGIN mako_test_net_mselect
    sub     sp, sp, #TMS_FRAME
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    add     x19, sp, #TMS_INI
    add     x20, sp, #TMS_RSP
    add     x21, sp, #TMS_IPROT
    add     x22, sp, #TMS_RPROT
    add     x23, sp, #TMS_WA
    add     x24, sp, #TMS_WB

    /* 1. Codec rejections: embedded newline & truncated input. */
    ADR_PAGE(x0, .Ltm_ctl_bad)
    ADD_PAGEOFF(x0, .Ltm_ctl_bad)
    mov     x1, #TM_CTL_BAD_LEN
    mov     x2, x23
    mov     x3, #256
    bl      SYM(mako_msel_encode_msg)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltms_fail

    /* Encode /multistream/1.0.0 -> 20B; decoding only 10B yields MAKO_ERR_UNDERFLOW! */
    mov     x0, x23
    mov     x1, #256
    bl      SYM(mako_msel_encode_header)
    cmp     x0, #MSEL_HDR_WIRE_LEN
    b.ne    .Ltms_fail
    mov     x0, x23
    mov     x1, #10
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Ltms_fail

    /* 2. Build protocol tables:
     *   initiator offers: [0]=/legacy/0.1.0, [1]=/yamux/1.0.0, [2]=/meshsub/1.1.0
     *   responder accepts: [0]=/noise, [1]=/yamux/1.0.0
     *   Expected result: 'na' for /legacy/0.1.0, then BOTH select /yamux/1.0.0 (idx=1)! */
    ADR_PAGE(x9, .Ltm_p_bad)
    ADD_PAGEOFF(x9, .Ltm_p_bad)
    mov     x10, #TM_P_BAD_LEN
    stp     x9, x10, [x21, #0]
    ADR_PAGE(x9, .Ltm_p_yamux)
    ADD_PAGEOFF(x9, .Ltm_p_yamux)
    mov     x10, #TM_P_YAMUX_LEN
    stp     x9, x10, [x21, #16]
    ADR_PAGE(x9, .Ltm_p_gossip)
    ADD_PAGEOFF(x9, .Ltm_p_gossip)
    mov     x10, #TM_P_GOSSIP_LEN
    stp     x9, x10, [x21, #32]

    ADR_PAGE(x9, .Ltm_p_noise)
    ADD_PAGEOFF(x9, .Ltm_p_noise)
    mov     x10, #TM_P_NOISE_LEN
    stp     x9, x10, [x22, #0]
    ADR_PAGE(x9, .Ltm_p_yamux)
    ADD_PAGEOFF(x9, .Ltm_p_yamux)
    mov     x10, #TM_P_YAMUX_LEN
    stp     x9, x10, [x22, #16]

    mov     x0, x19
    mov     x1, #MSEL_ROLE_INITIATOR
    mov     x2, #3
    bl      SYM(mako_msel_init)
    cbnz    x0, .Ltms_fail

    mov     x0, x20
    mov     x1, #MSEL_ROLE_RESPONDER
    mov     x2, #2
    bl      SYM(mako_msel_init)
    cbnz    x0, .Ltms_fail

    /* Flight 1: initiator pipelines "/multistream/1.0.0" + "/legacy/0.1.0" into wire_a. */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x23
    mov     x3, #256
    bl      SYM(mako_msel_initiator_start)
    cmp     x0, #35                        /* 20 + (1 + 13 + 1) = 35 */
    b.ne    .Ltms_fail
    mov     x25, x0

    /* Responder reads msg 1 (/multistream/1.0.0) from wire_a -> replies header into wire_b. */
    mov     x0, x23
    mov     x1, x25
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    ldr     x26, [sp, #TMS_CONS]           /* offset after msg 1 (20) */
    mov     x0, x20
    mov     x1, x22
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x24
    mov     x5, #256
    bl      SYM(mako_msel_step_responder)
    cmp     x0, #MSEL_HDR_WIRE_LEN
    b.ne    .Ltms_fail

    /* Initiator processes responder's header echo -> transitions to NEGOTIATE! */
    mov     x0, x24
    mov     x1, #MSEL_HDR_WIRE_LEN
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    mov     x0, x19
    mov     x1, x21
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x24
    mov     x5, #256
    bl      SYM(mako_msel_step_initiator)
    cbnz    x0, .Ltms_fail

    /* Responder reads msg 2 (/legacy/0.1.0) -> replies "na" (4B)! */
    add     x0, x23, x26
    sub     x1, x25, x26
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    mov     x0, x20
    mov     x1, x22
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x24
    mov     x5, #256
    bl      SYM(mako_msel_step_responder)
    cmp     x0, #MSEL_NA_WIRE_LEN
    b.ne    .Ltms_fail

    /* Initiator receives "na" -> automatically proposes protos[1] (/yamux/1.0.0) into wire_a! */
    mov     x0, x24
    mov     x1, #MSEL_NA_WIRE_LEN
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    mov     x0, x19
    mov     x1, x21
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x23
    mov     x5, #256
    bl      SYM(mako_msel_step_initiator)
    cmp     x0, #14                        /* 1 + 12 + 1 */
    b.ne    .Ltms_fail

    /* Responder matches /yamux/1.0.0 -> SELECTED(1) & echoes /yamux/1.0.0 into wire_b! */
    mov     x0, x23
    mov     x1, #14
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    mov     x0, x20
    mov     x1, x22
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x24
    mov     x5, #256
    bl      SYM(mako_msel_step_responder)
    cmp     x0, #14
    b.ne    .Ltms_fail
    ldr     x9, [x20, #MSEL_STAGE]
    cmp     x9, #MSEL_ST_SELECTED
    b.ne    .Ltms_fail
    ldr     x9, [x20, #MSEL_SELECTED]
    cmp     x9, #1
    b.ne    .Ltms_fail

    /* Initiator matches echo -> SELECTED(1)! */
    mov     x0, x24
    mov     x1, #14
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    mov     x0, x19
    mov     x1, x21
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x23
    mov     x5, #256
    bl      SYM(mako_msel_step_initiator)
    cbnz    x0, .Ltms_fail
    ldr     x9, [x19, #MSEL_STAGE]
    cmp     x9, #MSEL_ST_SELECTED
    b.ne    .Ltms_fail
    ldr     x9, [x19, #MSEL_SELECTED]
    cmp     x9, #1
    b.ne    .Ltms_fail

    /* 3. Exhaustion test: initiator with only 1 proto receives "na" -> MAKO_ERR_UNSUPPORTED. */
    mov     x0, x19
    mov     x1, #MSEL_ROLE_INITIATOR
    mov     x2, #1
    bl      SYM(mako_msel_init)
    cbnz    x0, .Ltms_fail
    mov     x9, #MSEL_ST_NEGOTIATE
    str     x9, [x19, #MSEL_STAGE]
    mov     x0, x24
    mov     x1, #256
    bl      SYM(mako_msel_encode_na)
    mov     x0, x24
    mov     x1, #4
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    mov     x0, x19
    mov     x1, x21
    ldr     x2, [sp, #TMS_PPTR]
    ldr     x3, [sp, #TMS_PLEN]
    mov     x4, x23
    mov     x5, #256
    bl      SYM(mako_msel_step_initiator)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Ltms_fail

    /* 4. 64-iter PRNG message encode/decode round-trip fuzz. */
    add     x0, sp, #TMS_PRNG
    movz    x1, #0x9182
    movk    x1, #0x3456, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x25, #0
.Ltms_fuzz:
    cmp     x25, #64
    b.hs    .Ltms_ok
    add     x0, sp, #TMS_PRNG
    bl      SYM(mako_prng_next)
    and     x26, x0, #0x3f
    add     x26, x26, #1                   /* len in 1..64 */
    add     x9, sp, #TMS_FSRC
    mov     x10, #0
.Ltms_fill:
    cmp     x10, x26
    b.hs    .Ltms_fenc
    add     x11, x10, x25
    and     x11, x11, #0x3f
    add     x11, x11, #0x30                /* printable ASCII '0'..'o' */
    strb    w11, [x9, x10]
    add     x10, x10, #1
    b       .Ltms_fill
.Ltms_fenc:
    add     x0, sp, #TMS_FSRC
    mov     x1, x26
    mov     x2, x23
    mov     x3, #256
    bl      SYM(mako_msel_encode_msg)
    tbnz    x0, #63, .Ltms_fail
    mov     x1, x0
    mov     x0, x23
    add     x2, sp, #TMS_PPTR
    add     x3, sp, #TMS_PLEN
    add     x4, sp, #TMS_CONS
    bl      SYM(mako_msel_decode_msg)
    cbnz    x0, .Ltms_fail
    ldr     x0, [sp, #TMS_PPTR]
    ldr     x1, [sp, #TMS_PLEN]
    add     x2, sp, #TMS_FSRC
    mov     x3, x26
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltms_fail
    add     x25, x25, #1
    b       .Ltms_fuzz

.Ltms_ok:
    mov     x0, #0
    b       .Ltms_exit
.Ltms_fail:
    mov     x0, #1
.Ltms_exit:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #TMS_FRAME
    ret
FN_END mako_test_net_mselect
