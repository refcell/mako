/* Unit, wire-protocol, precompile-acceleration, and fuzz tests for src/proof/host/service.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "../client/client_defs.inc"
#include "host_defs.inc"

.section __DATA,__data
.p2align 3
/* In-memory byte pipe: [0]=buf, [8]=len, [16]=rd_pos, [24]=cap */
.Lpipe_h2g:
    .quad 0, 0, 0, 0
.Lpipe_g2h:
    .quad 0, 0, 0, 0
.Lpipe_o_req:
    .quad 0, 0, 0, 0
.Lpipe_o_resp:
    .quad 0, 0, 0, 0

.Lvt_hint_host:
    .quad .Lpipe_h2g
    .quad 0
    .quad .Lpipe_write
    .quad .Lpipe_read_g2h
    .quad 0, 0, 0, 0
.Lvt_hint_guest:
    .quad .Lpipe_g2h
    .quad 0
    .quad .Lpipe_write
    .quad .Lpipe_read_h2g
    .quad 0, 0, 0, 0

.Lvt_oracle_host:
    .quad .Lpipe_o_resp
    .quad 0
    .quad .Lpipe_write
    .quad .Lpipe_read_oreq
    .quad 0, 0, 0, 0
.Lvt_oracle_guest:
    .quad .Lpipe_o_req
    .quad 0
    .quad .Lpipe_write
    .quad .Lpipe_read_oresp
    .quad 0, 0, 0, 0

.Lcb_calls:
    .quad 0
.Lcb_last_type:
    .quad 0
.Lcb_last_len:
    .quad 0

SECTION_BSS
.p2align 4
.Lbuf_h2g:      .space 512
.Lbuf_g2h:      .space 512
.Lbuf_oreq:     .space 512
.Lbuf_oresp:    .space 512
.Lloc_store:    .space WSTORE_SIZE
.Lloc_ent:      .space (WENT_SIZE * 8)
.Lloc_arena:    .space 512
.Lrem_store:    .space WSTORE_SIZE
.Lrem_ent:      .space (WENT_SIZE * 16)
.Lrem_arena:    .space 2048
.Lsplit_kv:     .space SKV_SIZE
.Lsvc:          .space HSVC_SIZE
.Lhint_scr:     .space 512
.Lraw_scr:      .space 512
.Lval_out:      .space 512

SECTION_RODATA
.p2align 3
.Ltag_1:  .ascii "l1-block-header"
.Ltag_2:  .ascii "l1-transactions"
.Ltag_3:  .ascii "l1-receipts"
.Ltag_4:  .ascii "l1-blob"
.Ltag_5:  .ascii "l1-precompile"
.Ltag_6:  .ascii "l2-block-header"
.Ltag_7:  .ascii "l2-transactions"
.Ltag_8:  .ascii "l2-code"
.Ltag_9:  .ascii "starting-l2-output"
.Ltag_10: .ascii "l2-state-node"
.Ltag_11: .ascii "l2-account-proof"
.Ltag_12: .ascii "l2-account-storage-proof"
.Ltag_13: .ascii "l2-payload-witness"
.Ltag_bad: .ascii "l3-unknown-hint"

.Lhex_ok:     .ascii "0xdeadBEEF0123"
.Lhex_odd:    .ascii "abc"
.Lhex_bad:    .ascii "12zz"

/* l1-block-header <32 zero bytes in hex> (15 + 1 + 64 = 80 bytes) */
.Lhint_l1hdr:
    .ascii "l1-block-header "
    .ascii "00112233445566778899aabbccddeeff"
    .ascii "00112233445566778899aabbccddeeff"

/* l2-payload-witness <32 bytes in hex> (18 + 1 + 64 = 83 bytes) */
.Lhint_pw:
    .ascii "l2-payload-witness "
    .ascii "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    .ascii "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

/* l1-precompile with addr=0x01 (ecrecover, 20B) + gas=0x0000000000010000 (8B)
 * + 4 bytes of zeros -> 32B raw payload (64 hex chars), total 13+1+64 = 78B.
 * ecrecover on all-zero returns empty output with status=1 (OK). */
.Lhint_pc:
    .ascii "l1-precompile "
    .ascii "0000000000000000000000000000000000000001"
    .ascii "0000000000010000"
    .ascii "00000000"

.Llocal_val:
    .quad 0x1122334455667788, 0x99aabbccddeeff00, 0x0102030405060708, 0x090a0b0c0d0e0f10
.Lrem_val:
    .ascii "header-preimage-bytes"

.text
.p2align 2

/* Pipe I/O callbacks for IoVtable tests. */
.Lpipe_write:
    /* (pipe, buf, len) -> written */
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #8]
    ldr     x5, [x0, #24]
    add     x6, x4, x2
    cmp     x6, x5
    b.hi    .Lpw_err
    mov     x7, #0
.Lpw_lp:
    cmp     x7, x2
    b.hs    .Lpw_dn
    ldrb    w8, [x1, x7]
    add     x9, x4, x7
    strb    w8, [x3, x9]
    add     x7, x7, #1
    b       .Lpw_lp
.Lpw_dn:
    str     x6, [x0, #8]
    mov     x0, x2
    ret
.Lpw_err:
    mov     x0, #MAKO_ERR_BOUNDS
    ret

.Lpipe_read_pipe:
    /* (pipe, buf, len) -> read */
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #8]
    ldr     x5, [x0, #16]
    sub     x6, x4, x5
    cmp     x2, x6
    csel    x2, x2, x6, ls
    mov     x7, #0
.Lpr_lp:
    cmp     x7, x2
    b.hs    .Lpr_dn
    add     x8, x5, x7
    ldrb    w9, [x3, x8]
    strb    w9, [x1, x7]
    add     x7, x7, #1
    b       .Lpr_lp
.Lpr_dn:
    add     x5, x5, x2
    str     x5, [x0, #16]
    mov     x0, x2
    ret

.Lpipe_read_g2h:
    ADR_PAGE(x0, .Lpipe_g2h)
    ADD_PAGEOFF(x0, .Lpipe_g2h)
    b       .Lpipe_read_pipe
.Lpipe_read_h2g:
    ADR_PAGE(x0, .Lpipe_h2g)
    ADD_PAGEOFF(x0, .Lpipe_h2g)
    b       .Lpipe_read_pipe
.Lpipe_read_oreq:
    ADR_PAGE(x0, .Lpipe_o_req)
    ADD_PAGEOFF(x0, .Lpipe_o_req)
    b       .Lpipe_read_pipe
.Lpipe_read_oresp:
    ADR_PAGE(x0, .Lpipe_o_resp)
    ADD_PAGEOFF(x0, .Lpipe_o_resp)
    b       .Lpipe_read_pipe

/* Online provider callback: records (hint_type, raw_len) and seeds remote store. */
.Ltest_provider_cb:
    /* (ctx, hint_type, raw, raw_len, split_kv) -> i64 */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                         /* raw (32B hash for l1-block-header) */
    mov     x20, x4                         /* split_kv */
    ADR_PAGE(x5, .Lcb_calls)
    ADD_PAGEOFF(x5, .Lcb_calls)
    ldr     x6, [x5]
    add     x6, x6, #1
    str     x6, [x5]
    ADR_PAGE(x5, .Lcb_last_type)
    ADD_PAGEOFF(x5, .Lcb_last_type)
    str     x1, [x5]
    ADR_PAGE(x5, .Lcb_last_len)
    ADD_PAGEOFF(x5, .Lcb_last_len)
    str     x3, [x5]
    /* Store a keyed preimage in split_kv for HINT_L1_BLOCK_HEADER (1). */
    cmp     x1, #HINT_L1_BLOCK_HEADER
    b.ne    .Ltpcb_ok
    add     x0, sp, #32
    mov     x1, x19
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x20
    add     x1, sp, #32
    ADR_PAGE(x2, .Lrem_val)
    ADD_PAGEOFF(x2, .Lrem_val)
    mov     x3, #21
    bl      SYM(mako_kv_split_set)
    b       .Ltpcb_ret
.Ltpcb_ok:
    mov     x0, #MAKO_OK
.Ltpcb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper macro-free pipe init: x0=pipe, x1=buf, x2=cap. */
.Linit_pipe:
    str     x1, [x0, #0]
    str     xzr, [x0, #8]
    str     xzr, [x0, #16]
    str     x2, [x0, #24]
    ret

FN_BEGIN mako_test_proof_host_service
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1. Verify all 13 canonical OP Stack HintType strings + bad tag. */
    ADR_PAGE(x0, .Ltag_1)
    ADD_PAGEOFF(x0, .Ltag_1)
    mov     x1, #15
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L1_BLOCK_HEADER
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_2)
    ADD_PAGEOFF(x0, .Ltag_2)
    mov     x1, #15
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L1_TRANSACTIONS
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_3)
    ADD_PAGEOFF(x0, .Ltag_3)
    mov     x1, #11
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L1_RECEIPTS
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_4)
    ADD_PAGEOFF(x0, .Ltag_4)
    mov     x1, #7
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L1_BLOB
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_5)
    ADD_PAGEOFF(x0, .Ltag_5)
    mov     x1, #13
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L1_PRECOMPILE
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_6)
    ADD_PAGEOFF(x0, .Ltag_6)
    mov     x1, #15
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_BLOCK_HEADER
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_7)
    ADD_PAGEOFF(x0, .Ltag_7)
    mov     x1, #15
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_TRANSACTIONS
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_8)
    ADD_PAGEOFF(x0, .Ltag_8)
    mov     x1, #7
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_CODE
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_9)
    ADD_PAGEOFF(x0, .Ltag_9)
    mov     x1, #18
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_STARTING_L2_OUTPUT
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_10)
    ADD_PAGEOFF(x0, .Ltag_10)
    mov     x1, #13
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_STATE_NODE
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_11)
    ADD_PAGEOFF(x0, .Ltag_11)
    mov     x1, #16
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_ACCOUNT_PROOF
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_12)
    ADD_PAGEOFF(x0, .Ltag_12)
    mov     x1, #24
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_STORAGE_PROOF
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_13)
    ADD_PAGEOFF(x0, .Ltag_13)
    mov     x1, #18
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_PAYLOAD_WITNESS
    b.ne    .Lfail

    ADR_PAGE(x0, .Ltag_bad)
    ADD_PAGEOFF(x0, .Ltag_bad)
    mov     x1, #15
    bl      SYM(mako_hsvc_parse_hint_type)
    cbnz    x0, .Lfail

    /* 2. Payload length validation across all categories. */
    mov     x0, #HINT_L1_BLOCK_HEADER
    mov     x1, #32
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lfail
    mov     x0, #HINT_L1_BLOCK_HEADER
    mov     x1, #31
    bl      SYM(mako_hsvc_validate_hint_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     x0, #HINT_L1_BLOB
    mov     x1, #40
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lfail
    mov     x0, #HINT_L1_BLOB
    mov     x1, #48
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lfail
    mov     x0, #HINT_L1_BLOB
    mov     x1, #88
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lfail
    mov     x0, #HINT_L1_BLOB
    mov     x1, #44
    bl      SYM(mako_hsvc_validate_hint_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     x0, #HINT_L2_ACCOUNT_PROOF
    mov     x1, #28
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lfail
    mov     x0, #HINT_L2_STORAGE_PROOF
    mov     x1, #60
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lfail
    mov     x0, #0
    mov     x1, #32
    bl      SYM(mako_hsvc_validate_hint_payload)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Lfail

    /* 3. Hex payload decoder (0x prefix, mixed case, odd, bad char). */
    ADR_PAGE(x0, .Lhex_ok)
    ADD_PAGEOFF(x0, .Lhex_ok)
    mov     x1, #14
    ADR_PAGE(x2, .Lraw_scr)
    ADD_PAGEOFF(x2, .Lraw_scr)
    mov     x3, #64
    add     x4, sp, #48
    bl      SYM(mako_hsvc_decode_hex_payload)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #48]
    cmp     x0, #6
    b.ne    .Lfail
    ADR_PAGE(x1, .Lraw_scr)
    ADD_PAGEOFF(x1, .Lraw_scr)
    ldrb    w2, [x1, #0]
    cmp     w2, #0xde
    b.ne    .Lfail
    ldrb    w2, [x1, #2]
    cmp     w2, #0xbe
    b.ne    .Lfail
    ldrb    w2, [x1, #5]
    cmp     w2, #0x23
    b.ne    .Lfail

    ADR_PAGE(x0, .Lhex_odd)
    ADD_PAGEOFF(x0, .Lhex_odd)
    mov     x1, #3
    ADR_PAGE(x2, .Lraw_scr)
    ADD_PAGEOFF(x2, .Lraw_scr)
    mov     x3, #64
    add     x4, sp, #48
    bl      SYM(mako_hsvc_decode_hex_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    ADR_PAGE(x0, .Lhex_bad)
    ADD_PAGEOFF(x0, .Lhex_bad)
    mov     x1, #4
    ADR_PAGE(x2, .Lraw_scr)
    ADD_PAGEOFF(x2, .Lraw_scr)
    mov     x3, #64
    add     x4, sp, #48
    bl      SYM(mako_hsvc_decode_hex_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 4. Init stores, pipes, SplitKV, and HostService. */
    ADR_PAGE(x0, .Lloc_store)
    ADD_PAGEOFF(x0, .Lloc_store)
    ADR_PAGE(x1, .Lloc_ent)
    ADD_PAGEOFF(x1, .Lloc_ent)
    mov     x2, #8
    ADR_PAGE(x3, .Lloc_arena)
    ADD_PAGEOFF(x3, .Lloc_arena)
    mov     x4, #512
    bl      SYM(mako_mpt_store_init)

    ADR_PAGE(x0, .Lrem_store)
    ADD_PAGEOFF(x0, .Lrem_store)
    ADR_PAGE(x1, .Lrem_ent)
    ADD_PAGEOFF(x1, .Lrem_ent)
    mov     x2, #16
    ADR_PAGE(x3, .Lrem_arena)
    ADD_PAGEOFF(x3, .Lrem_arena)
    mov     x4, #2048
    bl      SYM(mako_mpt_store_init)

    ADR_PAGE(x0, .Lsplit_kv)
    ADD_PAGEOFF(x0, .Lsplit_kv)
    ADR_PAGE(x1, .Lloc_store)
    ADD_PAGEOFF(x1, .Lloc_store)
    ADR_PAGE(x2, .Lrem_store)
    ADD_PAGEOFF(x2, .Lrem_store)
    bl      SYM(mako_kv_split_init)

    /* Seed a Local(1) L1_HEAD entry in local_store. */
    ADR_PAGE(x0, .Lloc_store)
    ADD_PAGEOFF(x0, .Lloc_store)
    mov     x1, #LOCAL_IDENT_L1_HEAD
    ADR_PAGE(x2, .Llocal_val)
    ADD_PAGEOFF(x2, .Llocal_val)
    bl      SYM(mako_proof_host_put_local_b256)
    cbnz    x0, .Lfail

    /* Init pipes. */
    ADR_PAGE(x0, .Lpipe_h2g)
    ADD_PAGEOFF(x0, .Lpipe_h2g)
    ADR_PAGE(x1, .Lbuf_h2g)
    ADD_PAGEOFF(x1, .Lbuf_h2g)
    mov     x2, #512
    bl      .Linit_pipe
    ADR_PAGE(x0, .Lpipe_g2h)
    ADD_PAGEOFF(x0, .Lpipe_g2h)
    ADR_PAGE(x1, .Lbuf_g2h)
    ADD_PAGEOFF(x1, .Lbuf_g2h)
    mov     x2, #512
    bl      .Linit_pipe
    ADR_PAGE(x0, .Lpipe_o_req)
    ADD_PAGEOFF(x0, .Lpipe_o_req)
    ADR_PAGE(x1, .Lbuf_oreq)
    ADD_PAGEOFF(x1, .Lbuf_oreq)
    mov     x2, #512
    bl      .Linit_pipe
    ADR_PAGE(x0, .Lpipe_o_resp)
    ADD_PAGEOFF(x0, .Lpipe_o_resp)
    ADR_PAGE(x1, .Lbuf_oresp)
    ADD_PAGEOFF(x1, .Lbuf_oresp)
    mov     x2, #512
    bl      .Linit_pipe

    /* Reject unsupported chain ID (1 = Ethereum mainnet). */
    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ADR_PAGE(x1, .Lsplit_kv)
    ADD_PAGEOFF(x1, .Lsplit_kv)
    ADR_PAGE(x2, .Lvt_oracle_host)
    ADD_PAGEOFF(x2, .Lvt_oracle_host)
    ADR_PAGE(x3, .Lvt_hint_host)
    ADD_PAGEOFF(x3, .Lvt_hint_host)
    mov     x4, #0
    mov     x5, #0
    mov     x6, #1
    mov     x7, #0
    bl      SYM(mako_hsvc_init)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Lfail

    /* Reject online flag with null provider callback. */
    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ADR_PAGE(x1, .Lsplit_kv)
    ADD_PAGEOFF(x1, .Lsplit_kv)
    ADR_PAGE(x2, .Lvt_oracle_host)
    ADD_PAGEOFF(x2, .Lvt_oracle_host)
    ADR_PAGE(x3, .Lvt_hint_host)
    ADD_PAGEOFF(x3, .Lvt_hint_host)
    mov     x4, #0
    mov     x5, #0
    mov     x6, #BASE_MAINNET_CHAIN_ID
    mov     x7, #HSVC_FLG_ONLINE
    bl      SYM(mako_hsvc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* Init valid online + precompile-accel service on Base Mainnet (8453). */
    ADR_PAGE(x0, .Lcb_calls)
    ADD_PAGEOFF(x0, .Lcb_calls)
    str     xzr, [x0]
    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ADR_PAGE(x1, .Lsplit_kv)
    ADD_PAGEOFF(x1, .Lsplit_kv)
    ADR_PAGE(x2, .Lvt_oracle_host)
    ADD_PAGEOFF(x2, .Lvt_oracle_host)
    ADR_PAGE(x3, .Lvt_hint_host)
    ADD_PAGEOFF(x3, .Lvt_hint_host)
    ADR_PAGE(x4, .Ltest_provider_cb)
    ADD_PAGEOFF(x4, .Ltest_provider_cb)
    mov     x5, #0
    mov     x6, #BASE_MAINNET_CHAIN_ID
    mov     x7, #(HSVC_FLG_ONLINE | HSVC_FLG_PRECOMPILE_ACCEL)
    bl      SYM(mako_hsvc_init)
    cbnz    x0, .Lfail

    /* 5. Disabled L2PayloadWitness hint is silently skipped (cb NOT called). */
    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ADR_PAGE(x1, .Lhint_pw)
    ADD_PAGEOFF(x1, .Lhint_pw)
    mov     x2, #83
    ADR_PAGE(x3, .Lraw_scr)
    ADD_PAGEOFF(x3, .Lraw_scr)
    mov     x4, #512
    bl      SYM(mako_hsvc_dispatch_hint)
    cbnz    x0, .Lfail
    ADR_PAGE(x0, .Lcb_calls)
    ADD_PAGEOFF(x0, .Lcb_calls)
    ldr     x1, [x0]
    cbnz    x1, .Lfail

    /* 6. Guest sends l1-block-header hint over IoVtable; host serves & acks. */
    ADR_PAGE(x0, .Lval_out)
    ADD_PAGEOFF(x0, .Lval_out)
    mov     x1, #512
    ADR_PAGE(x2, .Lhint_l1hdr)
    ADD_PAGEOFF(x2, .Lhint_l1hdr)
    mov     x3, #80
    bl      SYM(mako_preimage_hint_frame_encode)
    cmp     x0, #84
    b.ne    .Lfail
    ADR_PAGE(x0, .Lvt_hint_guest)
    ADD_PAGEOFF(x0, .Lvt_hint_guest)
    ADR_PAGE(x1, .Lval_out)
    ADD_PAGEOFF(x1, .Lval_out)
    mov     x2, #84
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ADR_PAGE(x1, .Lhint_scr)
    ADD_PAGEOFF(x1, .Lhint_scr)
    mov     x2, #512
    ADR_PAGE(x3, .Lraw_scr)
    ADD_PAGEOFF(x3, .Lraw_scr)
    mov     x4, #512
    bl      SYM(mako_hsvc_serve_hint)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lvt_hint_guest)
    ADD_PAGEOFF(x0, .Lvt_hint_guest)
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lfail

    /* Verify provider_cb was invoked once with HINT_L1_BLOCK_HEADER, len=32. */
    ADR_PAGE(x0, .Lcb_calls)
    ADD_PAGEOFF(x0, .Lcb_calls)
    ldr     x1, [x0]
    cmp     x1, #1
    b.ne    .Lfail
    ADR_PAGE(x0, .Lcb_last_type)
    ADD_PAGEOFF(x0, .Lcb_last_type)
    ldr     x1, [x0]
    cmp     x1, #HINT_L1_BLOCK_HEADER
    b.ne    .Lfail

    /* 7. L1Precompile hint handled locally via mako_host_precompile_handle_hint. */
    ADR_PAGE(x0, .Lval_out)
    ADD_PAGEOFF(x0, .Lval_out)
    mov     x1, #512
    ADR_PAGE(x2, .Lhint_pc)
    ADD_PAGEOFF(x2, .Lhint_pc)
    mov     x3, #78
    bl      SYM(mako_preimage_hint_frame_encode)
    cmp     x0, #82
    b.ne    .Lfail
    ADR_PAGE(x0, .Lvt_hint_guest)
    ADD_PAGEOFF(x0, .Lvt_hint_guest)
    ADR_PAGE(x1, .Lval_out)
    ADD_PAGEOFF(x1, .Lval_out)
    mov     x2, #82
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ADR_PAGE(x1, .Lhint_scr)
    ADD_PAGEOFF(x1, .Lhint_scr)
    mov     x2, #512
    ADR_PAGE(x3, .Lraw_scr)
    ADD_PAGEOFF(x3, .Lraw_scr)
    mov     x4, #512
    bl      SYM(mako_hsvc_serve_hint)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lvt_hint_guest)
    ADD_PAGEOFF(x0, .Lvt_hint_guest)
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lfail

    /* Confirm hints_ok == 2 and cb_calls still == 1 (precompile bypassed RPC). */
    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ldr     x1, [x0, #HSVC_HINTS_OK]
    cmp     x1, #2
    b.ne    .Lfail
    ADR_PAGE(x0, .Lcb_calls)
    ADD_PAGEOFF(x0, .Lcb_calls)
    ldr     x1, [x0]
    cmp     x1, #1
    b.ne    .Lfail

    /* 8. Serve Local(1) L1_HEAD preimage from SplitKV over oracle_vt. */
    add     x0, sp, #64
    mov     x1, #LOCAL_IDENT_L1_HEAD
    bl      SYM(mako_preimage_key_local)

    ADR_PAGE(x0, .Lvt_oracle_guest)
    ADD_PAGEOFF(x0, .Lvt_oracle_guest)
    add     x1, sp, #64
    mov     x2, #PREIMAGE_KEY_SIZE
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    bl      SYM(mako_hsvc_serve_preimage)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lvt_oracle_guest)
    ADD_PAGEOFF(x0, .Lvt_oracle_guest)
    add     x1, sp, #48
    mov     x2, #8
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #48]
    rev     x0, x0
    cmp     x0, #32
    b.ne    .Lfail
    ADR_PAGE(x0, .Lvt_oracle_guest)
    ADD_PAGEOFF(x0, .Lvt_oracle_guest)
    ADR_PAGE(x1, .Lval_out)
    ADD_PAGEOFF(x1, .Lval_out)
    mov     x2, #32
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lfail
    ADR_PAGE(x1, .Lval_out)
    ADD_PAGEOFF(x1, .Lval_out)
    ldr     x2, [x1, #0]
    ADR_PAGE(x3, .Llocal_val)
    ADD_PAGEOFF(x3, .Llocal_val)
    ldr     x4, [x3, #0]
    cmp     x2, x4
    b.ne    .Lfail

    /* 9. Serve Remote(Keccak256) preimage seeded by provider_cb over oracle_vt. */
    ADR_PAGE(x0, .Lhint_l1hdr)
    ADD_PAGEOFF(x0, .Lhint_l1hdr)
    add     x0, x0, #16
    mov     x1, #64
    ADR_PAGE(x2, .Lraw_scr)
    ADD_PAGEOFF(x2, .Lraw_scr)
    mov     x3, #64
    add     x4, sp, #48
    bl      SYM(mako_hsvc_decode_hex_payload)
    cbnz    x0, .Lfail

    add     x0, sp, #64
    ADR_PAGE(x1, .Lraw_scr)
    ADD_PAGEOFF(x1, .Lraw_scr)
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)

    ADR_PAGE(x0, .Lvt_oracle_guest)
    ADD_PAGEOFF(x0, .Lvt_oracle_guest)
    add     x1, sp, #64
    mov     x2, #PREIMAGE_KEY_SIZE
    bl      SYM(mako_preimage_io_write_all)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    bl      SYM(mako_hsvc_serve_preimage)
    cbnz    x0, .Lfail

    ADR_PAGE(x0, .Lvt_oracle_guest)
    ADD_PAGEOFF(x0, .Lvt_oracle_guest)
    add     x1, sp, #48
    mov     x2, #8
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #48]
    rev     x0, x0
    cmp     x0, #21
    b.ne    .Lfail
    ADR_PAGE(x0, .Lvt_oracle_guest)
    ADD_PAGEOFF(x0, .Lvt_oracle_guest)
    ADR_PAGE(x1, .Lval_out)
    ADD_PAGEOFF(x1, .Lval_out)
    mov     x2, #21
    bl      SYM(mako_preimage_io_read_exact)
    cbnz    x0, .Lfail
    ADR_PAGE(x0, .Lsvc)
    ADD_PAGEOFF(x0, .Lsvc)
    ldr     x1, [x0, #HSVC_PREIMAGES_OK]
    cmp     x1, #2
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_proof_host_service
