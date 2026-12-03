/* Unit, EIP-7702 / EIP-8430 BaseTx (0x79) spec vectors, and fuzz tests for base_tx_sig.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Ltarget_addr:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x10,0x20,0x30,0x40,0x50
.Lrlp_sample:
    .byte 0x82,0x21,0x05,0x80       /* chain_id=8453, sender=empty */
/* Expected preimage for domain=0 (0x7900), fields_len=4: 0x79 0x00 0xc4 0x82 0x21 0x05 0x80 */
.Lpreimage_sender:
    .byte 0x79,0x00,0xc4,0x82,0x21,0x05,0x80
.Lpreimage_payer:
    .byte 0x79,0x01,0xc4,0x82,0x21,0x05,0x80
.Lpreimage_replay:
    .byte 0x79,0x02,0xc4,0x82,0x21,0x05,0x80

.text

FN_BEGIN mako_test_base_tx_sig_and_delegation
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]=buf32(32B), [sp,#64..#95]=out_addr(32B), [sp,#96..#159]=MakoBaseTxWindow(64B),
     * [sp,#160..#255]=auth_buf(96B), [sp,#256..#287]=hash_a(32B), [sp,#288..#319]=hash_b(32B) */

    /* 1. EIP-7702 delegation indicator round-trip & strict rejection. */
    add     x0, sp, #32
    ADR_PAGE(x1, .Ltarget_addr)
    ADD_PAGEOFF(x1, .Ltarget_addr)
    bl      SYM(mako_deleg_encode)
    ldrb    w0, [sp, #32]
    cmp     w0, #0xef
    b.ne    .Lfail
    ldrb    w0, [sp, #33]
    cmp     w0, #0x01
    b.ne    .Lfail
    ldrb    w0, [sp, #34]
    cbnz    w0, .Lfail

    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #23
    bl      SYM(mako_deleg_decode)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    ADR_PAGE(x1, .Ltarget_addr)
    ADD_PAGEOFF(x1, .Ltarget_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Wrong length & corrupted prefix must fail. */
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #22
    bl      SYM(mako_deleg_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     w0, #0x02
    strb    w0, [sp, #33]
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #23
    bl      SYM(mako_deleg_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 2. EIP-8430 timestamp normalization vectors (base-ref constants.rs). */
    mov     x0, #0
    bl      SYM(mako_btx_normalize_ts_ms)
    cbnz    x0, .Lfail

    movz    x0, #0xf100
    movk    x0, #0x6553, lsl #16    /* 1_700_000_000 (seconds) */
    bl      SYM(mako_btx_normalize_ts_ms)
    movz    x1, #0x6800
    movk    x1, #0xcfe5, lsl #16
    movk    x1, #0x018b, lsl #32    /* 1_700_000_000_000 (ms) */
    cmp     x0, x1
    b.ne    .Lfail

    /* Threshold 10^11 stays unchanged; 10^11 - 1 scales by 1000. */
    movz    x19, #0xe800
    movk    x19, #0x4876, lsl #16
    movk    x19, #0x0017, lsl #32
    mov     x0, x19
    bl      SYM(mako_btx_normalize_ts_ms)
    cmp     x0, x19
    b.ne    .Lfail
    sub     x0, x19, #1
    bl      SYM(mako_btx_normalize_ts_ms)
    sub     x1, x19, #1
    mov     x2, #1000
    mul     x1, x1, x2
    cmp     x0, x1
    b.ne    .Lfail

    /* 3. validate_timestamp + is_expired_at (nonce-bearing vs nonce-free). */
    /* Nonce-bearing: nonce_key=0, va=1000s (1_000_000ms), vb=2000s (2_000_000ms). */
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    str     xzr, [sp, #128]         /* nonce_seq = 0 */
    mov     x0, #1000
    str     x0, [sp, #136]          /* valid_after = 1000s */
    mov     x0, #2000
    str     x0, [sp, #144]          /* valid_before = 2000s */
    str     xzr, [sp, #152]

    /* now = 999_999 ms -> NOT_YET_VALID (2) */
    add     x0, sp, #96
    movz    x1, #0x423f
    movk    x1, #0x000f, lsl #16    /* 999_999 */
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_NOT_YET_VALID
    b.ne    .Lfail

    /* now = 2_000_000 ms (exact valid_before): inclusive OK (0) & not expired! */
    add     x0, sp, #96
    movz    x1, #0x8480
    movk    x1, #0x001e, lsl #16    /* 2_000_000 */
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_OK
    b.ne    .Lfail
    add     x0, sp, #96
    movz    x1, #0x8480
    movk    x1, #0x001e, lsl #16
    bl      SYM(mako_btx_is_expired_at)
    cbnz    x0, .Lfail

    /* now = 2_000_001 ms -> EXPIRED (5) */
    add     x0, sp, #96
    movz    x1, #0x8481
    movk    x1, #0x001e, lsl #16
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_EXPIRED
    b.ne    .Lfail

    /* Nonce-free (U256::MAX): vb is EXCLUSIVE and must be <= now + 20_000 ms. */
    mov     x0, #-1
    stp     x0, x0, [sp, #96]
    stp     x0, x0, [sp, #112]
    /* At exact vb = 2_000_000 ms -> NONCE_FREE_EXPIRED (3)! */
    add     x0, sp, #96
    movz    x1, #0x8480
    movk    x1, #0x001e, lsl #16
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_NONCE_FREE_EXPIRED
    b.ne    .Lfail
    /* At now = 1_980_000 ms (vb - now == 20_000) -> OK (0)! */
    add     x0, sp, #96
    movz    x1, #0x3660
    movk    x1, #0x001e, lsl #16    /* 1_980_000 */
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_OK
    b.ne    .Lfail
    /* At now = 1_979_999 ms (vb - now == 20_001) -> NONCE_FREE_TOO_FAR (4)! */
    add     x0, sp, #96
    movz    x1, #0x365f
    movk    x1, #0x001e, lsl #16    /* 1_979_999 */
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_NONCE_FREE_TOO_FAR
    b.ne    .Lfail
    /* Nonce-free with nonce_seq=1 -> NONCE_FREE_MALFORMED (1)! */
    mov     x0, #1
    str     x0, [sp, #128]
    add     x0, sp, #96
    movz    x1, #0x3660
    movk    x1, #0x001e, lsl #16
    bl      SYM(mako_btx_validate_timestamp)
    cmp     x0, #MAKO_BTX_TS_NONCE_FREE_MALFORMED
    b.ne    .Lfail

    /* 4. Named K1 auth & validate_auth + validate_static. */
    stp     xzr, xzr, [sp, #160]
    movz    w0, #0x0100, lsl #16    /* address(1)[16..19] */
    str     w0, [sp, #176]
    add     x0, sp, #160
    mov     x1, #85
    bl      SYM(mako_btx_is_named_k1)
    cmp     x0, #1
    b.ne    .Lfail

    /* Named sender + named payer -> OK. */
    mov     x0, #1
    add     x1, sp, #160
    mov     x2, #85
    mov     x3, #MAKO_BTX_PAYER_NAMED
    add     x4, sp, #160
    mov     x5, #85
    bl      SYM(mako_btx_validate_auth)
    cbnz    x0, .Lfail

    /* EOA sender (65B) + self-pay (0B) -> OK. */
    mov     x0, #0
    add     x1, sp, #160
    mov     x2, #65
    mov     x3, #MAKO_BTX_PAYER_NONE
    add     x4, sp, #160
    mov     x5, #0
    bl      SYM(mako_btx_validate_auth)
    cbnz    x0, .Lfail

    /* Static admission: valid passes, call_phases=1025 fails. */
    mov     x0, #8453
    mov     x1, #8453
    mov     x2, #100
    mov     x3, #50
    mov     x4, #21000
    mov     x5, #1024
    mov     x6, #1
    bl      SYM(mako_btx_validate_static)
    cbnz    x0, .Lfail
    mov     x0, #8453
    mov     x1, #8453
    mov     x2, #100
    mov     x3, #50
    mov     x4, #21000
    mov     x5, #1025
    mov     x6, #1
    bl      SYM(mako_btx_validate_static)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 5. AccountChange::Delegation canonical RLP roundtrip & reserved type rejection. */
    add     x0, sp, #32
    mov     x1, #32
    ADR_PAGE(x2, .Ltarget_addr)
    ADD_PAGEOFF(x2, .Ltarget_addr)
    bl      SYM(mako_btx_acct_change_encode)
    cmp     x0, #23
    b.ne    .Lfail
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #23
    bl      SYM(mako_btx_acct_change_decode)
    cmp     x0, #23
    b.ne    .Lfail
    add     x0, sp, #64
    ADR_PAGE(x1, .Ltarget_addr)
    ADD_PAGEOFF(x1, .Ltarget_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail
    /* Reserved type byte 0x02 -> MAKO_ERR_INVALID. */
    mov     w0, #0x02
    strb    w0, [sp, #33]
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #23
    bl      SYM(mako_btx_acct_change_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 6. Streaming domain hashes (0x7900, 0x7901, 0x7902) match direct keccak256! */
    add     x0, sp, #256
    mov     x1, #MAKO_BTX_DOMAIN_SENDER
    ADR_PAGE(x2, .Lrlp_sample)
    ADD_PAGEOFF(x2, .Lrlp_sample)
    mov     x3, #4
    bl      SYM(mako_btx_domain_hash)
    cbnz    x0, .Lfail
    add     x0, sp, #288
    ADR_PAGE(x1, .Lpreimage_sender)
    ADD_PAGEOFF(x1, .Lpreimage_sender)
    mov     x2, #7
    bl      SYM(mako_keccak256)
    add     x0, sp, #256
    add     x1, sp, #288
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    add     x0, sp, #256
    mov     x1, #MAKO_BTX_DOMAIN_PAYER
    ADR_PAGE(x2, .Lrlp_sample)
    ADD_PAGEOFF(x2, .Lrlp_sample)
    mov     x3, #4
    bl      SYM(mako_btx_domain_hash)
    cbnz    x0, .Lfail
    add     x0, sp, #288
    ADR_PAGE(x1, .Lpreimage_payer)
    ADD_PAGEOFF(x1, .Lpreimage_payer)
    mov     x2, #7
    bl      SYM(mako_keccak256)
    add     x0, sp, #256
    add     x1, sp, #288
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    add     x0, sp, #256
    mov     x1, #MAKO_BTX_DOMAIN_REPLAY_ID
    ADR_PAGE(x2, .Lrlp_sample)
    ADD_PAGEOFF(x2, .Lrlp_sample)
    mov     x3, #4
    bl      SYM(mako_btx_domain_hash)
    cbnz    x0, .Lfail
    add     x0, sp, #288
    ADR_PAGE(x1, .Lpreimage_replay)
    ADD_PAGEOFF(x1, .Lpreimage_replay)
    mov     x2, #7
    bl      SYM(mako_keccak256)
    add     x0, sp, #256
    add     x1, sp, #288
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Unknown domain=3 rejected with MAKO_ERR_INVALID. */
    add     x0, sp, #256
    mov     x1, #3
    ADR_PAGE(x2, .Lrlp_sample)
    ADD_PAGEOFF(x2, .Lrlp_sample)
    mov     x3, #4
    bl      SYM(mako_btx_domain_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_base_tx_sig_and_delegation
