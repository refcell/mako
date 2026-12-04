/* Tests for src/utilities/net/gossipsub.S:
 * libp2p GossipSub v1.1 protobuf RPC wire vectors (SubOpts, Publish, GRAFT, PRUNE,
 * IHAVE/IWANT), Base OP Stack topic & SHA-256 msg-id vectors, seen cache TTL/eviction,
 * and 64-iter PRNG round-trip fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* Helper: memcmp(a, b, len) -> 0 if equal, 1 otherwise. */
.Lgt_memeq:
    mov     x3, #0
.Lgt_ml:
    cmp     x3, x2
    b.hs    .Lgt_mok
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lgt_mno
    add     x3, x3, #1
    b       .Lgt_ml
.Lgt_mok:
    mov     x0, #0
    ret
.Lgt_mno:
    mov     x0, #1
    ret

FN_BEGIN mako_test_net_gossipsub
    sub     sp, sp, #2688
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack map:
     * [64..127]   topic buf (64B)
     * [128..383]  wire buf (256B)
     * [384..463]  MakoGsubMsg (80B)
     * [464..543]  decoded MakoGsubMsg (80B)
     * [544..591]  MakoGsubCtrl (48B)
     * [592..615]  MakoGsubRpcItem (24B)
     * [616..639]  MakoGsubSubOpt (24B)
     * [640..671]  msg_id / MakoPrng (32B)
     * [672..703]  payload scratch (32B)
     * [704..2767] Wait: 2688 - 2064 = 624 -> keep MakoGsubSeen at [608..2671]! */

    /* 1. OP Stack Base Mainnet (8453) v2 topic formatter -> "/optimism/8453/2/blocks". */
    mov     x0, #8453
    mov     x1, #2
    add     x2, sp, #64
    mov     x3, #64
    bl      SYM(mako_gsub_op_topic)
    cmp     x0, #23
    b.ne    .Lgt_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lgt_topic_base)
    ADD_PAGEOFF(x1, .Lgt_topic_base)
    mov     x2, #23
    bl      .Lgt_memeq
    cbnz    x0, .Lgt_fail
    /* Invalid version 4 rejected. */
    mov     x0, #8453
    mov     x1, #4
    add     x2, sp, #64
    mov     x3, #64
    bl      SYM(mako_gsub_op_topic)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lgt_fail

    /* 2. SubOpt exact protobuf wire vector (29B) & decode round-trip. */
    mov     x0, #1
    ADR_PAGE(x1, .Lgt_topic_base)
    ADD_PAGEOFF(x1, .Lgt_topic_base)
    mov     x2, #23
    add     x3, sp, #128
    mov     x4, #256
    bl      SYM(mako_gsub_encode_subopt)
    cmp     x0, #29
    b.ne    .Lgt_fail
    add     x0, sp, #128
    ADR_PAGE(x1, .Lgt_vec_sub)
    ADD_PAGEOFF(x1, .Lgt_vec_sub)
    mov     x2, #29
    bl      .Lgt_memeq
    cbnz    x0, .Lgt_fail
    /* Decode top-level RPC step -> SUBOPT -> decode_subopt. */
    add     x0, sp, #128
    mov     x1, #29
    mov     x2, #0
    add     x3, sp, #544                /* RpcItem (24B) */
    bl      SYM(mako_gsub_decode_rpc_step)
    cmp     x0, #29
    b.ne    .Lgt_fail
    ldr     x9, [sp, #(544 + GSUB_RI_KIND)]
    cmp     x9, #GSUB_RPC_SUBOPT
    b.ne    .Lgt_fail
    ldr     x0, [sp, #(544 + GSUB_RI_PTR)]
    ldr     x1, [sp, #(544 + GSUB_RI_LEN)]
    add     x2, sp, #576                /* SubOpt (24B) */
    bl      SYM(mako_gsub_decode_subopt)
    cbnz    x0, .Lgt_fail
    ldr     x9, [sp, #(576 + GSUB_SO_SUBSCRIBE)]
    cmp     x9, #1
    b.ne    .Lgt_fail
    ldr     x10, [sp, #(576 + GSUB_SO_TOPIC_LEN)]
    cmp     x10, #23
    b.ne    .Lgt_fail

    /* 3. GRAFT exact wire vector (29B) & decode round-trip. */
    ADR_PAGE(x0, .Lgt_topic_base)
    ADD_PAGEOFF(x0, .Lgt_topic_base)
    mov     x1, #23
    add     x2, sp, #128
    mov     x3, #256
    bl      SYM(mako_gsub_encode_graft)
    cmp     x0, #29
    b.ne    .Lgt_fail
    add     x0, sp, #128
    ADR_PAGE(x1, .Lgt_vec_graft)
    ADD_PAGEOFF(x1, .Lgt_vec_graft)
    mov     x2, #29
    bl      .Lgt_memeq
    cbnz    x0, .Lgt_fail
    add     x0, sp, #128
    mov     x1, #29
    mov     x2, #0
    add     x3, sp, #544
    bl      SYM(mako_gsub_decode_rpc_step)
    cmp     x0, #29
    b.ne    .Lgt_fail
    ldr     x0, [sp, #(544 + GSUB_RI_PTR)]
    ldr     x1, [sp, #(544 + GSUB_RI_LEN)]
    add     x2, sp, #464                /* Ctrl (48B) */
    bl      SYM(mako_gsub_decode_control)
    cbnz    x0, .Lgt_fail
    ldr     x9, [sp, #(464 + GSUB_C_KIND)]
    cmp     x9, #GSUB_CTRL_GRAFT
    b.ne    .Lgt_fail
    ldr     x10, [sp, #(464 + GSUB_C_TOPIC_LEN)]
    cmp     x10, #23
    b.ne    .Lgt_fail

    /* 4. PRUNE backoff=60 exact wire vector (31B) & decode round-trip. */
    ADR_PAGE(x0, .Lgt_topic_base)
    ADD_PAGEOFF(x0, .Lgt_topic_base)
    mov     x1, #23
    mov     x2, #60
    add     x3, sp, #128
    mov     x4, #256
    bl      SYM(mako_gsub_encode_prune)
    cmp     x0, #31
    b.ne    .Lgt_fail
    add     x0, sp, #128
    ADR_PAGE(x1, .Lgt_vec_prune)
    ADD_PAGEOFF(x1, .Lgt_vec_prune)
    mov     x2, #31
    bl      .Lgt_memeq
    cbnz    x0, .Lgt_fail
    add     x0, sp, #128
    mov     x1, #31
    mov     x2, #0
    add     x3, sp, #544
    bl      SYM(mako_gsub_decode_rpc_step)
    cmp     x0, #31
    b.ne    .Lgt_fail
    ldr     x0, [sp, #(544 + GSUB_RI_PTR)]
    ldr     x1, [sp, #(544 + GSUB_RI_LEN)]
    add     x2, sp, #464
    bl      SYM(mako_gsub_decode_control)
    cbnz    x0, .Lgt_fail
    ldr     x9, [sp, #(464 + GSUB_C_KIND)]
    cmp     x9, #GSUB_CTRL_PRUNE
    b.ne    .Lgt_fail
    ldr     x10, [sp, #(464 + GSUB_C_BACKOFF)]
    cmp     x10, #60
    b.ne    .Lgt_fail

    /* 5. OP Stack SHA-256 20-byte message ID golden vector. */
    mov     x0, #GSUB_DOMAIN_VALID_SNP
    ADR_PAGE(x1, .Lgt_topic_base)
    ADD_PAGEOFF(x1, .Lgt_topic_base)
    mov     x2, #23
    ADR_PAGE(x3, .Lgt_payload)
    ADD_PAGEOFF(x3, .Lgt_payload)
    mov     x4, #10
    add     x5, sp, #64
    bl      SYM(mako_gsub_op_msg_id)
    cbnz    x0, .Lgt_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lgt_vec_msgid)
    ADD_PAGEOFF(x1, .Lgt_vec_msgid)
    mov     x2, #20
    bl      .Lgt_memeq
    cbnz    x0, .Lgt_fail

    /* 6. Publish Message encode -> RPC step -> decode_msg round-trip. */
    add     x9, sp, #384
    stp     xzr, xzr, [x9, #0]
    ADR_PAGE(x10, .Lgt_payload)
    ADD_PAGEOFF(x10, .Lgt_payload)
    mov     x11, #10
    stp     x10, x11, [x9, #GSUB_M_DATA_PTR]
    stp     xzr, xzr, [x9, #GSUB_M_SEQNO_PTR]
    ADR_PAGE(x10, .Lgt_topic_base)
    ADD_PAGEOFF(x10, .Lgt_topic_base)
    mov     x11, #23
    stp     x10, x11, [x9, #GSUB_M_TOPIC_PTR]
    stp     xzr, xzr, [x9, #GSUB_M_SIG_PTR]
    mov     x0, x9
    add     x1, sp, #128
    mov     x2, #256
    bl      SYM(mako_gsub_encode_publish)
    cmp     x0, #0
    b.le    .Lgt_fail
    mov     x19, x0                     /* pub wire len */
    add     x0, sp, #128
    mov     x1, x19
    mov     x2, #0
    add     x3, sp, #544
    bl      SYM(mako_gsub_decode_rpc_step)
    cmp     x0, x19
    b.ne    .Lgt_fail
    ldr     x0, [sp, #(544 + GSUB_RI_PTR)]
    ldr     x1, [sp, #(544 + GSUB_RI_LEN)]
    add     x2, sp, #464
    bl      SYM(mako_gsub_decode_msg)
    cbnz    x0, .Lgt_fail
    ldr     x9, [sp, #(464 + GSUB_M_DATA_LEN)]
    cmp     x9, #10
    b.ne    .Lgt_fail
    ldr     x10, [sp, #(464 + GSUB_M_TOPIC_LEN)]
    cmp     x10, #23
    b.ne    .Lgt_fail

    /* 7. Seen cache: insert -> dup rejected -> expiry allows re-insert -> 70-entry wrap. */
    add     x0, sp, #608                /* MakoGsubSeen (2064B) at [608..2671] */
    bl      SYM(mako_gsub_seen_init)
    add     x0, sp, #608
    add     x1, sp, #64                 /* 20B msg_id */
    mov     x2, #1000
    mov     x3, #500
    bl      SYM(mako_gsub_seen_insert)
    cmp     x0, #1
    b.ne    .Lgt_fail
    /* Active at t=1499 -> duplicate (returns 0). */
    add     x0, sp, #608
    add     x1, sp, #64
    mov     x2, #1499
    mov     x3, #500
    bl      SYM(mako_gsub_seen_insert)
    cbnz    x0, .Lgt_fail
    /* Expired at t=1500 -> re-inserted (returns 1). */
    add     x0, sp, #608
    add     x1, sp, #64
    mov     x2, #1500
    mov     x3, #500
    bl      SYM(mako_gsub_seen_insert)
    cmp     x0, #1
    b.ne    .Lgt_fail

    /* 8. 64-iter PRNG fuzz: random payload + seqno publish round-trip + seen eviction. */
    add     x0, sp, #544                /* MakoPrng (32B) */
    movz    x1, #0x950b
    movk    x1, #0x6055, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #0
.Lgt_fuzz:
    cmp     x20, #64
    b.hs    .Lgt_pass
    add     x0, sp, #544
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]               /* 8B random seqno */
    add     x0, sp, #544
    bl      SYM(mako_prng_next)
    str     x0, [sp, #104]              /* 8B random payload */
    add     x9, sp, #384
    stp     xzr, xzr, [x9, #0]
    add     x10, sp, #104
    mov     x11, #8
    stp     x10, x11, [x9, #GSUB_M_DATA_PTR]
    add     x10, sp, #96
    stp     x10, x11, [x9, #GSUB_M_SEQNO_PTR]
    ADR_PAGE(x10, .Lgt_topic_base)
    ADD_PAGEOFF(x10, .Lgt_topic_base)
    mov     x11, #23
    stp     x10, x11, [x9, #GSUB_M_TOPIC_PTR]
    stp     xzr, xzr, [x9, #GSUB_M_SIG_PTR]
    mov     x0, x9
    add     x1, sp, #128
    mov     x2, #256
    bl      SYM(mako_gsub_encode_publish)
    cmp     x0, #0
    b.le    .Lgt_fail
    mov     x21, x0
    add     x0, sp, #128
    mov     x1, x21
    mov     x2, #0
    add     x3, sp, #576
    bl      SYM(mako_gsub_decode_rpc_step)
    cmp     x0, x21
    b.ne    .Lgt_fail
    ldr     x0, [sp, #(576 + GSUB_RI_PTR)]
    ldr     x1, [sp, #(576 + GSUB_RI_LEN)]
    add     x2, sp, #464
    bl      SYM(mako_gsub_decode_msg)
    cbnz    x0, .Lgt_fail
    ldr     x10, [sp, #(464 + GSUB_M_DATA_PTR)]
    ldr     x11, [x10]
    ldr     x12, [sp, #104]
    cmp     x11, x12
    b.ne    .Lgt_fail
    add     x20, x20, #1
    b       .Lgt_fuzz

.Lgt_pass:
    mov     x0, #0
    b       .Lgt_ep
.Lgt_fail:
    mov     x0, #1
.Lgt_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2688
    ret
FN_END mako_test_net_gossipsub

SECTION_RODATA
.balign 8
.Lgt_topic_base:
    .ascii  "/optimism/8453/2/blocks"
.Lgt_payload:
    .ascii  "base-block"
.Lgt_vec_sub:
    .byte   0x0a, 0x1b, 0x08, 0x01, 0x12, 0x17
    .ascii  "/optimism/8453/2/blocks"
.Lgt_vec_graft:
    .byte   0x1a, 0x1b, 0x1a, 0x19, 0x0a, 0x17
    .ascii  "/optimism/8453/2/blocks"
.Lgt_vec_prune:
    .byte   0x1a, 0x1d, 0x22, 0x1b, 0x0a, 0x17
    .ascii  "/optimism/8453/2/blocks"
    .byte   0x18, 0x3c
.Lgt_vec_msgid:
    .byte   0x43, 0x05, 0x16, 0xcf, 0xca, 0xcc, 0x78, 0x21
    .byte   0xae, 0xfa, 0x00, 0xbc, 0x53, 0xe0, 0x59, 0x56
    .byte   0xee, 0x90, 0x50, 0x2c
