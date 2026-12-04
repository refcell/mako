/* Tests for src/proof/client/executor_trie.S (Holocene/Jovian extra_data golden vectors
 * from base/base, TrieDB storage-root overlay, L2ToL1MessagePasser output root, block
 * progression guards, and header commitment verification). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "client_defs.inc"

SECTION_RODATA
.p2align 3
L_et_holo_ok:   .byte 0x00, 0xbe, 0xef, 0xba, 0xbe, 0x0b, 0xad, 0xc0, 0xde
L_et_holo_ver:  .byte 0x01, 0xbe, 0xef, 0xba, 0xbe, 0x0b, 0xad, 0xc0, 0xde
L_et_holo_zero: .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0xad, 0xc0, 0xde
L_et_jov_ok:
    .byte 0x01, 0xbe, 0xef, 0xba, 0xbe, 0x0b, 0xad, 0xc0, 0xde
    .byte 0x00, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef
L_et_p_zero:    .byte 0, 0, 0, 0, 0, 0, 0, 0
L_et_p_cust:    .byte 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x60
L_et_exp_def:   .byte 0x00, 0x00, 0x00, 0x00, 0xfa, 0x00, 0x00, 0x00, 0x40
L_et_exp_cust:  .byte 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x60
L_et_addr_a:    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0,0,0,0,0,0,0,0,0,1
L_et_addr_b:    .byte 0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x16

.text
.p2align 2

FN_BEGIN mako_test_proof_executor_trie
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..39]=denom, [40..47]=elast, [48..55]=min_bf, [64..95]=enc_buf(32B),
     * [96..223]=db(128B), [224..479]=sroots[4](256B), [480..511]=sroot(32B),
     * [512..543]=bhash(32B), [544..575]=wroot(32B), [576..607]=out1(32B),
     * [608..639]=out2(32B), [640..735]=hdr_rlp(96B) */

    /* 1. Holocene decode golden vector: 00BEEFBABE0BADC0DE. */
    ADR_PAGE(x0, L_et_holo_ok)
    ADD_PAGEOFF(x0, L_et_holo_ok)
    mov     x1, #9
    add     x2, sp, #32
    add     x3, sp, #40
    bl      SYM(mako_exec_decode_holocene_extra)
    cbnz    x0, .Ltet_fail
    ldr     x1, [sp, #32]
    movz    x2, #0xbabe
    movk    x2, #0xbeef, lsl #16
    cmp     x1, x2
    b.ne    .Ltet_fail
    ldr     x1, [sp, #40]
    movz    x2, #0xc0de
    movk    x2, #0x0bad, lsl #16
    cmp     x1, x2
    b.ne    .Ltet_fail

    /* 2. Holocene invalid version, zero denominator, short length rejected. */
    ADR_PAGE(x0, L_et_holo_ver)
    ADD_PAGEOFF(x0, L_et_holo_ver)
    mov     x1, #9
    add     x2, sp, #32
    add     x3, sp, #40
    bl      SYM(mako_exec_decode_holocene_extra)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltet_fail

    ADR_PAGE(x0, L_et_holo_zero)
    ADD_PAGEOFF(x0, L_et_holo_zero)
    mov     x1, #9
    add     x2, sp, #32
    add     x3, sp, #40
    bl      SYM(mako_exec_decode_holocene_extra)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltet_fail

    ADR_PAGE(x0, L_et_holo_ok)
    ADD_PAGEOFF(x0, L_et_holo_ok)
    mov     x1, #1
    add     x2, sp, #32
    add     x3, sp, #40
    bl      SYM(mako_exec_decode_holocene_extra)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltet_fail

    /* 3. Jovian decode golden vector: 01BEEFBABE0BADC0DE00000000DEADBEEF. */
    ADR_PAGE(x0, L_et_jov_ok)
    ADD_PAGEOFF(x0, L_et_jov_ok)
    mov     x1, #17
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_exec_decode_jovian_extra)
    cbnz    x0, .Ltet_fail
    ldr     x1, [sp, #48]
    movz    x2, #0xbeef
    movk    x2, #0xdead, lsl #16
    cmp     x1, x2
    b.ne    .Ltet_fail

    /* 4. Holocene encode default (denom=250, elast=64) & custom (0x40, 0x60). */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_p_zero)
    ADD_PAGEOFF(x1, L_et_p_zero)
    mov     x2, #250
    mov     x3, #64
    bl      SYM(mako_exec_encode_holocene_extra)
    cbnz    x0, .Ltet_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_exp_def)
    ADD_PAGEOFF(x1, L_et_exp_def)
    mov     x2, #9
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltet_fail

    add     x0, sp, #64
    ADR_PAGE(x1, L_et_p_cust)
    ADD_PAGEOFF(x1, L_et_p_cust)
    mov     x2, #250
    mov     x3, #64
    bl      SYM(mako_exec_encode_holocene_extra)
    cbnz    x0, .Ltet_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_exp_cust)
    ADD_PAGEOFF(x1, L_et_exp_cust)
    mov     x2, #9
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltet_fail

    /* 5. Jovian encode -> decode roundtrip. */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_p_cust)
    ADD_PAGEOFF(x1, L_et_p_cust)
    mov     x2, #250
    mov     x3, #64
    movz    x4, #0x1234
    movk    x4, #0x5678, lsl #16
    bl      SYM(mako_exec_encode_jovian_extra)
    cbnz    x0, .Ltet_fail
    add     x0, sp, #64
    mov     x1, #17
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_exec_decode_jovian_extra)
    cbnz    x0, .Ltet_fail
    ldr     x1, [sp, #32]
    cmp     x1, #0x40
    b.ne    .Ltet_fail
    ldr     x1, [sp, #40]
    cmp     x1, #0x60
    b.ne    .Ltet_fail
    ldr     x1, [sp, #48]
    movz    x2, #0x1234
    movk    x2, #0x5678, lsl #16
    cmp     x1, x2
    b.ne    .Ltet_fail

    /* 6. TrieDB init, storage-root cache upsert/hit/miss, and OutputV0 computation. */
    mov     x1, #0x11
    stp     x1, x1, [sp, #480]
    stp     x1, x1, [sp, #496]
    add     x2, sp, #512
    mov     x1, #0x22
    stp     x1, x1, [x2, #0]
    stp     x1, x1, [x2, #16]
    mov     x1, #0x33
    stp     x1, x1, [x2, #32]
    stp     x1, x1, [x2, #48]

    add     x0, sp, #96
    add     x1, sp, #480
    add     x2, sp, #512
    mov     x3, #100
    mov     x4, #1000
    mov     x5, #0
    add     x6, sp, #224
    mov     x7, #4
    bl      SYM(mako_triedb_init)
    cbnz    x0, .Ltet_fail

    /* Cache addr_a and L2ToL1MessagePasser (addr_b). */
    add     x0, sp, #96
    ADR_PAGE(x1, L_et_addr_a)
    ADD_PAGEOFF(x1, L_et_addr_a)
    add     x2, sp, #480
    bl      SYM(mako_triedb_cache_sroot)
    cbnz    x0, .Ltet_fail

    add     x0, sp, #96
    ADR_PAGE(x1, L_et_addr_b)
    ADD_PAGEOFF(x1, L_et_addr_b)
    add     x2, sp, #544
    bl      SYM(mako_triedb_cache_sroot)
    cbnz    x0, .Ltet_fail

    /* compute_output_root matches direct mako_proof_output_root_v0. */
    add     x0, sp, #96
    add     x1, sp, #576
    bl      SYM(mako_triedb_compute_output_root)
    cbnz    x0, .Ltet_fail
    add     x0, sp, #608
    add     x1, sp, #480
    add     x2, sp, #544
    add     x3, sp, #512
    bl      SYM(mako_proof_output_root_v0)
    add     x0, sp, #576
    add     x1, sp, #608
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltet_fail

    /* 7. advance_block rejects skipped block num or regressed ts, accepts +1. */
    add     x0, sp, #96
    add     x1, sp, #480
    add     x2, sp, #512
    mov     x3, #102                    /* skip 101 -> invalid */
    mov     x4, #1002
    add     x5, sp, #544
    bl      SYM(mako_triedb_advance_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltet_fail

    add     x0, sp, #96
    add     x1, sp, #480
    add     x2, sp, #512
    mov     x3, #101
    mov     x4, #999                    /* ts regression -> invalid */
    add     x5, sp, #544
    bl      SYM(mako_triedb_advance_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltet_fail

    add     x0, sp, #96
    add     x1, sp, #512
    add     x2, sp, #480
    mov     x3, #101
    mov     x4, #1002
    add     x5, sp, #544
    bl      SYM(mako_triedb_advance_block)
    cbnz    x0, .Ltet_fail
    ldr     x1, [sp, #96 + TDB_SROOTS_LEN]
    cmp     x1, #1                      /* old addr_a cleared; only msg passer cached */
    b.ne    .Ltet_fail

    /* 8. verify_header_commitment accepts real keccak256 match and rejects 1-bit flip. */
    add     x0, sp, #640
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     w1, #0xf8
    strb    w1, [sp, #640]
    add     x0, sp, #576
    add     x1, sp, #640
    mov     x2, #96
    bl      SYM(mako_keccak256)
    add     x0, sp, #640
    mov     x1, #96
    add     x2, sp, #576
    bl      SYM(mako_triedb_verify_header_commitment)
    cbnz    x0, .Ltet_fail
    ldrb    w1, [sp, #576]
    eor     w1, w1, #1
    strb    w1, [sp, #576]
    add     x0, sp, #640
    mov     x1, #96
    add     x2, sp, #576
    bl      SYM(mako_triedb_verify_header_commitment)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltet_fail

    mov     x0, #0
    b       .Ltet_ret
.Ltet_fail:
    mov     x0, #1
.Ltet_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_test_proof_executor_trie
