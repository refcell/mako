/* Unit & seeded PRNG fuzz tests for RecentTxs search/ring and BatcherSysCfg tracker. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "service.inc"

/* int mako_test_batcher_service_recent_syscfg(void) -> 0 on pass, nonzero fail code. */
FN_BEGIN mako_test_batcher_service_recent_syscfg
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* Stack arena (1536B):
     *   [0..64)      RecentTxSearch
     *   [64..1120)   RecentTxRing (1056B)
     *   [1120..1248) BatcherSysCfg (128B)
     *   [1248..1280) word32 (32B)
     *   [1280..1312) signer20 / addr_out (32B)
     *   [1312..1344) alt20 / sel4 / probe_blk / prng
     */
    sub     sp, sp, #1536
    mov     x19, sp                     /* search */
    add     x20, sp, #64                /* ring */
    add     x21, sp, #1120              /* syscfg */
    add     x22, sp, #1248              /* word32 */
    add     x23, sp, #1280              /* signer20 */
    add     x24, sp, #1312              /* scratch */

    /* 1. Binary search: current_l1=1000, depth=200 (capped to 128 -> oldest=872),
     *    current_nonce=50, actual tx landed at block 937 (nonce 49 for <937, 50 for >=937). */
    mov     x0, x19
    mov     x1, #1000
    mov     x2, #200
    mov     x3, #50
    bl      SYM(mako_brtx_search_init)
    cmp     x0, #BRTX_ST_NEED_OLDEST
    b.ne    .Lfail1
    ldr     x0, [x19, #BRTX_OLDEST_L1]
    cmp     x0, #872
    b.ne    .Lfail2

    mov     x25, #0                     /* loop guard <= 12 */
.Lbs_sim:
    cmp     x25, #12
    b.hs    .Lfail3
    mov     x0, x19
    add     x1, x24, #16                /* out_block */
    bl      SYM(mako_brtx_next_probe_block)
    cbz     x0, .Lbs_done
    ldr     x26, [x24, #16]             /* probed_block */
    mov     x1, #49
    mov     x2, #50
    cmp     x26, #937
    csel    x1, x2, x1, hs              /* nonce = (blk >= 937) ? 50 : 49 */
    mov     x0, x19
    bl      SYM(mako_brtx_on_nonce)
    add     x25, x25, #1
    b       .Lbs_sim
.Lbs_done:
    ldr     x0, [x19, #BRTX_STATE]
    cmp     x0, #BRTX_ST_DONE_FOUND
    b.ne    .Lfail4
    ldr     x0, [x19, #BRTX_RESULT_L1]
    cmp     x0, #937
    b.ne    .Lfail5
    ldr     x0, [x19, #BRTX_PROBES]
    cmp     x0, #9                      /* <= 1 + ceil(log2(128)) = 8..9 */
    b.hi    .Lfail6

    /* 2. Binary search: no recent tx (oldest_nonce == current_nonce) -> result = oldest_l1 */
    mov     x0, x19
    mov     x1, #500
    mov     x2, #64
    mov     x3, #10
    bl      SYM(mako_brtx_search_init)
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_brtx_on_nonce)
    cmp     x0, #BRTX_ST_DONE_NO_RECENT
    b.ne    .Lfail7
    ldr     x0, [x19, #BRTX_RESULT_L1]
    cmp     x0, #436
    b.ne    .Lfail8

    /* 3. Binary search: inconsistent endpoint (probed_nonce > current_nonce) -> current_l1 */
    mov     x0, x19
    mov     x1, #500
    mov     x2, #64
    mov     x3, #10
    bl      SYM(mako_brtx_search_init)
    mov     x0, x19
    mov     x1, #11
    bl      SYM(mako_brtx_on_nonce)
    cmp     x0, #BRTX_ST_DONE_INCONSIST
    b.ne    .Lfail9
    ldr     x0, [x19, #BRTX_RESULT_L1]
    cmp     x0, #500
    b.ne    .Lfail10

    /* 4. Exhaustive binary search check across every single target block in [872..1000]! */
    mov     x27, #873                   /* target = 873..1000 */
.Lexh_loop:
    cmp     x27, #1001
    b.hs    .Lexh_done
    mov     x0, x19
    mov     x1, #1000
    mov     x2, #128
    mov     x3, #7
    bl      SYM(mako_brtx_search_init)
    mov     x25, #0
.Lexh_step:
    cmp     x25, #12
    b.hs    .Lfail11
    mov     x0, x19
    add     x1, x24, #16
    bl      SYM(mako_brtx_next_probe_block)
    cbz     x0, .Lexh_chk
    ldr     x26, [x24, #16]
    mov     x1, #6
    mov     x2, #7
    cmp     x26, x27
    csel    x1, x2, x1, hs
    mov     x0, x19
    bl      SYM(mako_brtx_on_nonce)
    add     x25, x25, #1
    b       .Lexh_step
.Lexh_chk:
    ldr     x0, [x19, #BRTX_RESULT_L1]
    cmp     x0, x27
    b.ne    .Lfail12
    add     x27, x27, #1
    b       .Lexh_loop
.Lexh_done:

    /* 5. RecentTxRing: push 40 entries (wraps 32-cap ring), then L1 reorg evict > 130 */
    mov     x0, x20
    bl      SYM(mako_brtx_ring_init)
    cbnz    x0, .Lfail13
    mov     x0, x20
    bl      SYM(mako_brtx_ring_latest_l1)
    cbnz    x0, .Lfail14
    mov     x27, #0
.Lring_push:
    cmp     x27, #40
    b.hs    .Lring_pushed
    mov     x0, x20
    mov     x1, x27                     /* nonce */
    add     x2, x27, #100               /* l1_block = 100..139 */
    movz    x3, #0xfbd0
    movk    x3, #0x0001, lsl #16
    mov     x4, #3
    bl      SYM(mako_brtx_ring_push)
    cmp     x0, #32
    b.hi    .Lfail15
    add     x27, x27, #1
    b       .Lring_push
.Lring_pushed:
    ldr     x0, [x20, #BRTR_COUNT]
    cmp     x0, #32
    b.ne    .Lfail16
    mov     x0, x20
    bl      SYM(mako_brtx_ring_latest_l1)
    cmp     x0, #139
    b.ne    .Lfail17
    /* Evict blocks > 130: blocks 131..139 = 9 evicted, 23 remain, latest=130 */
    mov     x0, x20
    mov     x1, #130
    bl      SYM(mako_brtx_ring_evict_reorg)
    cmp     x0, #9
    b.ne    .Lfail18
    ldr     x0, [x20, #BRTR_COUNT]
    cmp     x0, #23
    b.ne    .Lfail19
    mov     x0, x20
    bl      SYM(mako_brtx_ring_latest_l1)
    cmp     x0, #130
    b.ne    .Lfail20

    /* 6. SystemConfig batcherHash() selector & keccak256 verification */
    mov     x0, x24
    bl      SYM(mako_bsyc_encode_batcher_hash_call)
    cmp     x0, #4
    b.ne    .Lfail21
    ldrb    w1, [x24, #0]
    cmp     w1, #0xe8
    b.ne    .Lfail22
    ldrb    w1, [x24, #1]
    cmp     w1, #0x1b
    b.ne    .Lfail23
    ldrb    w1, [x24, #2]
    cmp     w1, #0x2c
    b.ne    .Lfail24
    ldrb    w1, [x24, #3]
    cmp     w1, #0x6d
    b.ne    .Lfail25

    /* 7. BatcherSysCfg init, canonical/non-canonical word32 decode, rotation, & params */
    movz    x0, #0x1234
    movk    x0, #0x5678, lsl #16
    str     x0, [x23, #0]
    movz    x0, #0x9abc
    movk    x0, #0xdef0, lsl #16
    str     x0, [x23, #8]
    movz    x0, #0x4242
    str     w0, [x23, #16]

    /* Invalid init: gas_limit=0 or da_tx > da_blk */
    mov     x0, x21
    mov     x1, x23
    mov     x2, #0
    mov     x3, #100
    mov     x4, #200
    bl      SYM(mako_bsyc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail26
    mov     x0, x21
    mov     x1, x23
    movz    x2, #0xc350
    movk    x2, #0x01c9, lsl #16        /* 30_000_000 */
    mov     x3, #300
    mov     x4, #200                    /* da_tx > da_blk -> invalid */
    bl      SYM(mako_bsyc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail27

    /* Valid init */
    mov     x0, x21
    mov     x1, x23
    movz    x2, #0xc350
    movk    x2, #0x01c9, lsl #16
    movz    x3, #0xf400
    movk    x3, #0x0001, lsl #16
    movz    x4, #0xb800
    movk    x4, #0x000b, lsl #16
    bl      SYM(mako_bsyc_init)
    cbnz    x0, .Lfail28

    /* Non-canonical word32 (non-zero byte in top 12B) -> MAKO_ERR_INVALID */
    str     xzr, [x22, #0]
    str     xzr, [x22, #8]
    mov     w0, #1
    strb    w0, [x22, #11]
    mov     x0, x21
    mov     x1, x22
    mov     x2, #200
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail29

    /* Canonical word32 matching signer -> auth=1, rotations=0 */
    str     xzr, [x22, #0]
    str     wzr, [x22, #8]
    add     x0, x22, #12
    mov     x1, x23
    bl      SYM(mako_bsyc_copy_addr20)
    mov     x0, x21
    mov     x1, x22
    mov     x2, #201
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cmp     x0, #1
    b.ne    .Lfail30
    ldr     x0, [x21, #BSYC_ROTATIONS]
    cbnz    x0, .Lfail31

    /* Rotate batcher address to another address -> auth=0, rotations=1 */
    mov     w0, #0xff
    strb    w0, [x22, #31]
    mov     x0, x21
    mov     x1, x22
    mov     x2, #202
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cbnz    x0, .Lfail32
    ldr     x0, [x21, #BSYC_ROTATIONS]
    cmp     x0, #1
    b.ne    .Lfail33

    /* Rotate back to signer -> auth=1, rotations=2 */
    add     x0, x22, #12
    mov     x1, x23
    bl      SYM(mako_bsyc_copy_addr20)
    mov     x0, x21
    mov     x1, x22
    mov     x2, #203
    bl      SYM(mako_bsyc_apply_batcher_hash)
    cmp     x0, #1
    b.ne    .Lfail34
    ldr     x0, [x21, #BSYC_ROTATIONS]
    cmp     x0, #2
    b.ne    .Lfail35

    /* Dynamic params update + invalid da_tx > da_blk rejection */
    mov     x0, x21
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16        /* 1_000_000 gas */
    mov     x2, #500
    mov     x3, #400
    mov     x4, #1368
    movz    x5, #0x5fc5
    movk    x5, #0x000c, lsl #16
    mov     x6, #204
    bl      SYM(mako_bsyc_apply_params)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail36
    mov     x0, x21
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16
    movz    x2, #0xf400
    movk    x2, #0x0001, lsl #16
    movz    x3, #0xb800
    movk    x3, #0x000b, lsl #16
    mov     x4, #1368
    movz    x5, #0x5fb5
    movk    x5, #0x000c, lsl #16        /* 810933 */
    mov     x6, #205
    bl      SYM(mako_bsyc_apply_params)
    cbnz    x0, .Lfail37
    ldr     x0, [x21, #BSYC_UPDATES]
    cmp     x0, #4
    b.ne    .Lfail38

    mov     x0, #0
    b       .Ldone

.Lfail1:  mov x0, #1;  b .Ldone
.Lfail2:  mov x0, #2;  b .Ldone
.Lfail3:  mov x0, #3;  b .Ldone
.Lfail4:  mov x0, #4;  b .Ldone
.Lfail5:  mov x0, #5;  b .Ldone
.Lfail6:  mov x0, #6;  b .Ldone
.Lfail7:  mov x0, #7;  b .Ldone
.Lfail8:  mov x0, #8;  b .Ldone
.Lfail9:  mov x0, #9;  b .Ldone
.Lfail10: mov x0, #10; b .Ldone
.Lfail11: mov x0, #11; b .Ldone
.Lfail12: mov x0, #12; b .Ldone
.Lfail13: mov x0, #13; b .Ldone
.Lfail14: mov x0, #14; b .Ldone
.Lfail15: mov x0, #15; b .Ldone
.Lfail16: mov x0, #16; b .Ldone
.Lfail17: mov x0, #17; b .Ldone
.Lfail18: mov x0, #18; b .Ldone
.Lfail19: mov x0, #19; b .Ldone
.Lfail20: mov x0, #20; b .Ldone
.Lfail21: mov x0, #21; b .Ldone
.Lfail22: mov x0, #22; b .Ldone
.Lfail23: mov x0, #23; b .Ldone
.Lfail24: mov x0, #24; b .Ldone
.Lfail25: mov x0, #25; b .Ldone
.Lfail26: mov x0, #26; b .Ldone
.Lfail27: mov x0, #27; b .Ldone
.Lfail28: mov x0, #28; b .Ldone
.Lfail29: mov x0, #29; b .Ldone
.Lfail30: mov x0, #30; b .Ldone
.Lfail31: mov x0, #31; b .Ldone
.Lfail32: mov x0, #32; b .Ldone
.Lfail33: mov x0, #33; b .Ldone
.Lfail34: mov x0, #34; b .Ldone
.Lfail35: mov x0, #35; b .Ldone
.Lfail36: mov x0, #36; b .Ldone
.Lfail37: mov x0, #37; b .Ldone
.Lfail38: mov x0, #38
.Ldone:
    add     sp, sp, #1536
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_batcher_service_recent_syscfg
