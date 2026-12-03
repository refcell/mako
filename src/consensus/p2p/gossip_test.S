/* Native AArch64 unit + fuzz tests for P2P envelope signing, Snappy framing, and peer scoring. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
/* Hand-crafted Snappy raw frame with literal + Copy-1 back-reference:
 * Uncompressed = "abcabcabc" (9 bytes):
 *   varint(9)=0x09 | lit(3)="abc": 0x08,'a','b','c' | copy1(len=6,off=3): 0x09, 0x03 */
L_snappy_lz_vec:
    .byte 0x09, 0x08, 'a', 'b', 'c', 0x09, 0x03
L_snappy_lz_exp:
    .ascii "abcabcabc"

/* Zip-bomb Snappy preamble declaring 16 MiB (0x01000000 > 10 MiB): [0x80,0x80,0x80,0x08]. */
L_snappy_bomb:
    .byte 0x80, 0x80, 0x80, 0x08

SECTION_BSS
.p2align 4
L_pt_state:
    .space PT_SIZE
L_snap_in:
    .space 256
L_snap_wire:
    .space 320
L_snap_out:
    .space 256

/* Test 1: P2P signing hash, secp256k1 canonical/low-S sig check, block time window & Snappy LZ. */
FN_BEGIN mako_test_consensus_p2p_gossip
    sub     sp, sp, #256
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* sig=[sp,#32](65B -> 80B), hash1=[sp,#112](32B), hash2=[sp,#144](32B),
     * env=[sp,#176](24B), dlen=[sp,#200](8B), peer_id=[sp,#208](16B) */

    /* 1. P2P signing hash determinism + chain_id domain separation (Base Mainnet 8453 vs 84532). */
    add     x0, sp, #112
    movz    x1, #8453
    ADR_PAGE(x2, L_snappy_lz_exp)
    ADD_PAGEOFF(x2, L_snappy_lz_exp)
    mov     x3, #9
    bl      SYM(mako_p2p_payload_signing_hash)
    cbnz    x0, .Lp2pt_fail

    add     x0, sp, #144
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16        /* 84532 = 0x14a34 */
    ADR_PAGE(x2, L_snappy_lz_exp)
    ADD_PAGEOFF(x2, L_snappy_lz_exp)
    mov     x3, #9
    bl      SYM(mako_p2p_payload_signing_hash)
    cbnz    x0, .Lp2pt_fail
    /* Digests for different chain IDs must differ! */
    add     x0, sp, #112
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Lp2pt_fail

    /* 2. secp256k1 canonical + low-S signature check: r=1, s=1, v=0 passes; high-S fails! */
    mov     x0, #0
.Lp2pt_zsig:
    cmp     x0, #72
    b.hs    .Lp2pt_sig
    add     x1, sp, #32
    str     xzr, [x1, x0]
    add     x0, x0, #8
    b       .Lp2pt_zsig
.Lp2pt_sig:
    mov     w0, #1
    strb    w0, [sp, #(32 + 31)]        /* r = 1 */
    strb    w0, [sp, #(32 + 63)]        /* s = 1 (low-S) */
    strb    wzr, [sp, #(32 + 64)]       /* v = 0 */
    add     x0, sp, #32
    bl      SYM(mako_p2p_check_sig_canon)
    cbnz    x0, .Lp2pt_fail

    /* High-S (s = 0x8000...0001 > n/2) MUST be rejected with MAKO_ERR_CRYPTO (-15)! */
    mov     w0, #0x80
    strb    w0, [sp, #(32 + 32)]
    add     x0, sp, #32
    bl      SYM(mako_p2p_check_sig_canon)
    cmn     x0, #15
    b.ne    .Lp2pt_fail
    strb    wzr, [sp, #(32 + 32)]

    /* 3. Block time window: now=1000 accepts 940..1005, rejects 939 and 1006! */
    mov     x0, #940
    mov     x1, #1000
    bl      SYM(mako_p2p_check_block_time)
    cbnz    x0, .Lp2pt_fail
    mov     x0, #1005
    mov     x1, #1000
    bl      SYM(mako_p2p_check_block_time)
    cbnz    x0, .Lp2pt_fail
    mov     x0, #939
    mov     x1, #1000
    bl      SYM(mako_p2p_check_block_time)
    cmn     x0, #1
    b.ne    .Lp2pt_fail
    mov     x0, #1006
    mov     x1, #1000
    bl      SYM(mako_p2p_check_block_time)
    cmn     x0, #1
    b.ne    .Lp2pt_fail

    /* 4. Snappy zip-bomb guard (>10 MiB rejected) + LZ77 Copy-1 decompression ("abcabcabc"). */
    ADR_PAGE(x0, L_snappy_bomb)
    ADD_PAGEOFF(x0, L_snappy_bomb)
    mov     x1, #4
    add     x2, sp, #200
    bl      SYM(mako_snappy_declared_len)
    cmn     x0, #4
    b.ne    .Lp2pt_fail

    ADR_PAGE(x0, L_snap_out)
    ADD_PAGEOFF(x0, L_snap_out)
    mov     x1, #256
    ADR_PAGE(x2, L_snappy_lz_vec)
    ADD_PAGEOFF(x2, L_snappy_lz_vec)
    mov     x3, #7
    bl      SYM(mako_snappy_decode_raw)
    cmp     x0, #9
    b.ne    .Lp2pt_fail
    ADR_PAGE(x1, L_snap_out)
    ADD_PAGEOFF(x1, L_snap_out)
    ADR_PAGE(x2, L_snappy_lz_exp)
    ADD_PAGEOFF(x2, L_snappy_lz_exp)
    ldr     x3, [x1, #0]
    ldr     x4, [x2, #0]
    cmp     x3, x4
    b.ne    .Lp2pt_fail
    ldrb    w3, [x1, #8]
    ldrb    w4, [x2, #8]
    cmp     w3, w4
    b.ne    .Lp2pt_fail

    /* 5. PeerTable upsert, scoring, graylist threshold (-40000), and score clamping. */
    ADR_PAGE(x19, L_pt_state)
    ADD_PAGEOFF(x19, L_pt_state)
    mov     x0, x19
    bl      SYM(mako_peer_table_init)
    mov     x0, #0x42
    stp     x0, xzr, [sp, #208]
    mov     x0, x19
    add     x1, sp, #208
    bl      SYM(mako_peer_table_upsert)
    cbnz    x0, .Lp2pt_fail             /* slot 0 */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_peer_is_allowed)
    cmp     x0, #1
    b.ne    .Lp2pt_fail

    /* Penalize by -50_000 -> graylisted! */
    mov     x0, x19
    mov     x1, #0
    movz    x2, #50000
    neg     x2, x2
    bl      SYM(mako_peer_apply_score)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_peer_is_allowed)
    cbnz    x0, .Lp2pt_fail
    ldr     x0, [x19, #PT_GRAYLISTED]
    cmp     x0, #1
    b.ne    .Lp2pt_fail

    /* Boost by +100_000 -> clamped to +34_000, un-graylisted! */
    mov     x0, x19
    mov     x1, #0
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16
    bl      SYM(mako_peer_apply_score)
    movz    x1, #34000
    cmp     x0, x1
    b.ne    .Lp2pt_fail
    ldr     x0, [x19, #PT_GRAYLISTED]
    cbnz    x0, .Lp2pt_fail

    mov     x0, #0
    b       .Lp2pt_done
.Lp2pt_fail:
    mov     x0, #1
.Lp2pt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #256
    ret
FN_END mako_test_consensus_p2p_gossip

/* Test 2: Seeded fuzz of Snappy literal encode -> raw decode over 256 random payloads. */
FN_BEGIN mako_test_consensus_snappy_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48](32B) */
    add     x0, sp, #48
    movz    x1, #0x534e
    movk    x1, #0x4150, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #256
.Lsf_loop:
    cbz     x19, .Lsf_ok
    sub     x19, x19, #1
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #255               /* len in 0..255 (crosses 60B chunk boundaries!) */
    ADR_PAGE(x21, L_snap_in)
    ADD_PAGEOFF(x21, L_snap_in)
    mov     x22, #0
.Lsf_fill:
    cmp     x22, x20
    b.hs    .Lsf_enc
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    strb    w0, [x21, x22]
    add     x22, x22, #1
    b       .Lsf_fill
.Lsf_enc:
    ADR_PAGE(x0, L_snap_wire)
    ADD_PAGEOFF(x0, L_snap_wire)
    mov     x1, #320
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_snappy_encode_literal)
    tbnz    x0, #63, .Lsf_fail
    mov     x3, x0
    ADR_PAGE(x0, L_snap_out)
    ADD_PAGEOFF(x0, L_snap_out)
    mov     x1, #256
    ADR_PAGE(x2, L_snap_wire)
    ADD_PAGEOFF(x2, L_snap_wire)
    bl      SYM(mako_snappy_decode_raw)
    cmp     x0, x20
    b.ne    .Lsf_fail
    ADR_PAGE(x1, L_snap_out)
    ADD_PAGEOFF(x1, L_snap_out)
    mov     x22, #0
.Lsf_cmp:
    cmp     x22, x20
    b.hs    .Lsf_loop
    ldrb    w0, [x21, x22]
    ldrb    w2, [x1, x22]
    cmp     w0, w2
    b.ne    .Lsf_fail
    add     x22, x22, #1
    b       .Lsf_cmp
.Lsf_ok:
    mov     x0, #0
    b       .Lsf_done
.Lsf_fail:
    mov     x0, #1
.Lsf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_consensus_snappy_fuzz
