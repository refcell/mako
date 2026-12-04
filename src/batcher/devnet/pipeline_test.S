/* End-to-end pure-AArch64 devnet pipeline test: 200ms slot clock -> Keccak-256 ->
 * Batcher Brotli+Frame+EIP-4844 Blob -> BLS12-381 FE < r -> Consensus Verifier decode ->
 * identical safe L2 block hash & state root verification! */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../consensus/consensus.inc"
#include "../../execution/trie/trie.inc"

SECTION_RODATA
L_dn_chan_id:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x09,0x01
    .byte 0xde,0xad,0xbe,0xef,0x00,0x00,0x00,0x01
L_dn_batch:
    .ascii "mako-l2-block-901:deposit+tx:00000000000000000000000000000000"
L_dn_batch_end:

SECTION_BSS
.p2align 4
L_dn_blob:    .space 131072
L_dn_scratch: .space 393216
L_dn_out:     .space 2048
L_dn_skew:    .space 1024
L_dn_trie_b:  .space TRIE_BLD_SIZE
L_dn_l1info:  .space L1INFO_SIZE
L_dn_deptx:   .space 512

FN_BEGIN mako_test_devnet_e2e_blob_derivation
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slots:
     *   sp+48..79   : seq_root (32B)
     *   sp+80..111  : ver_root (32B)
     *   sp+112..143 : seq_hash (32B)
     *   sp+144..175 : ver_hash (32B) */

    /* 1. Verify native 200ms slot clock (slot 5 at +1000ms) */
    mov     x0, #0
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16        /* 1_000_000_000 ns = 1000 ms */
    add     x2, sp, #48
    bl      SYM(mako_slot_index)
    cbnz    x0, .Ldnt_fail
    ldr     x0, [sp, #48]
    cmp     x0, #5
    b.ne    .Ldnt_fail

    /* 2. Sequencer computes state root & block hash via mako_keccak256 */
    add     x0, sp, #48                 /* seq_root */
    ADR_PAGE(x1, L_dn_batch)
    ADD_PAGEOFF(x1, L_dn_batch)
    mov     x2, #(L_dn_batch_end - L_dn_batch)
    bl      SYM(mako_keccak256)
    add     x0, sp, #112                /* seq_hash = keccak256(seq_root) */
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_keccak256)

    /* 3. Batcher packs into 131,072B EIP-4844 blob (Brotli 0x01 + OP Stack frame + v0) */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    ADR_PAGE(x1, L_dn_batch)
    ADD_PAGEOFF(x1, L_dn_batch)
    mov     x2, #(L_dn_batch_end - L_dn_batch)
    ADR_PAGE(x3, L_dn_blob)
    ADD_PAGEOFF(x3, L_dn_blob)
    ADR_PAGE(x4, L_dn_scratch)
    ADD_PAGEOFF(x4, L_dn_scratch)
    movz    x5, #0x0004, lsl #16        /* 262144 */
    bl      SYM(mako_devnet_pack_blob_batch)
    movz    x6, #0x0002, lsl #16        /* 131072 */
    cmp     x0, x6
    b.ne    .Ldnt_fail

    /* 4. L1 validates ALL 4096 field elements < BLS12-381 scalar modulus r */
    ADR_PAGE(x19, L_dn_blob)
    ADD_PAGEOFF(x19, L_dn_blob)
    mov     x20, #0
.Ldnt_fe:
    cmp     x20, #4096
    b.hs    .Ldnt_ver
    add     x0, x19, x20, lsl #5
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cmp     x0, #1
    b.ne    .Ldnt_fail
    add     x20, x20, #1
    b       .Ldnt_fe

    /* 5. Verifier derives ONLY from L1 blob using consensus mako_blob_decode + frame_parse_v0 */
.Ldnt_ver:
    mov     x0, x19
    ADR_PAGE(x1, L_dn_out)
    ADD_PAGEOFF(x1, L_dn_out)
    mov     x2, #1024
    ADR_PAGE(x3, L_dn_scratch)
    ADD_PAGEOFF(x3, L_dn_scratch)
    movz    x4, #0x0002, lsl #16        /* 131072 */
    bl      SYM(mako_devnet_unpack_blob_batch)
    cmp     x0, #(L_dn_batch_end - L_dn_batch)
    b.ne    .Ldnt_fail

    /* 6. Verifier recomputes state root & block hash and checks bit-for-bit equality! */
    add     x0, sp, #80                 /* ver_root */
    ADR_PAGE(x1, L_dn_out)
    ADD_PAGEOFF(x1, L_dn_out)
    mov     x2, #(L_dn_batch_end - L_dn_batch)
    bl      SYM(mako_keccak256)
    add     x0, sp, #144                /* ver_hash */
    add     x1, sp, #80
    mov     x2, #32
    bl      SYM(mako_keccak256)

    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_devnet_verify_roots)
    cmp     x0, #1
    b.ne    .Ldnt_fail

    /* Negative check: flipping 1 bit in ver_root must return 0 */
    ldrb    w4, [sp, #80]
    eor     w4, w4, #1
    strb    w4, [sp, #80]
    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_devnet_verify_roots)
    cbnz    x0, .Ldnt_fail

    mov     x0, #0
    b       .Ldnt_end
.Ldnt_fail:
    mov     x0, #1
.Ldnt_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_test_devnet_e2e_blob_derivation

/* Test real Ethereum MPT state root (mako_trie_root_sorted) + Jovian 0x7e L1BlockInfo
 * deposit tx (mako_l1info_build_deposit_tx) packed & derived across EIP-4844 blob! */
FN_BEGIN mako_test_devnet_mpt_and_l1info
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     *   sp+48..79   : key0 (32B, 0x01...)
     *   sp+80..111  : key1 (32B, 0x02...)
     *   sp+112..175 : MakoTrieEntry[2] (64B)
     *   sp+176..207 : root_seq (32B)
     *   sp+208..223 : (unused; root_ver in L_dn_out+512) */

    /* 1. Build real OP Stack Jovian 0x7e L1BlockInfo system deposit tx */
    ADR_PAGE(x19, L_dn_l1info)
    ADD_PAGEOFF(x19, L_dn_l1info)
    mov     x0, x19
    mov     x1, #L1INFO_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     x0, #42
    str     x0, [x19, #L1INFO_NUMBER]
    mov     x0, #1700
    str     x0, [x19, #L1INFO_TIME]
    mov     x0, #1000
    str     x0, [x19, #L1INFO_BASE_FEE]
    mov     w0, #MAKO_L1INFO_JOVIAN
    strb    w0, [x19, #L1INFO_VARIANT]
    ADR_PAGE(x0, L_dn_deptx)
    ADD_PAGEOFF(x0, L_dn_deptx)
    mov     x1, #512
    mov     x2, x19
    mov     x3, #1                      /* is_regolith = 1 */
    bl      SYM(mako_l1info_build_deposit_tx)
    cmp     x0, #200
    b.lt    .Ldml_fail
    mov     x20, x0                     /* deptx_len */
    ADR_PAGE(x21, L_dn_deptx)
    ADD_PAGEOFF(x21, L_dn_deptx)
    ldrb    w1, [x21, #0]
    cmp     w1, #MAKO_DEPOSIT_TX_TYPE   /* 0x7e */
    b.ne    .Ldml_fail

    /* 2. Compute real Ethereum MPT state root over 2 sorted 32-byte keys */
    add     x0, sp, #48
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    mov     w0, #0x01
    strb    w0, [sp, #48]               /* key0 = 0x0100..00 */
    mov     w0, #0x02
    strb    w0, [sp, #80]               /* key1 = 0x0200..00 (> key0) */
    add     x4, sp, #112                /* entries[0] */
    add     x0, sp, #48
    str     x0, [x4, #TRIE_ENT_KEY_PTR]
    mov     x0, #32
    str     x0, [x4, #TRIE_ENT_KEY_LEN]
    str     x21, [x4, #TRIE_ENT_VAL_PTR]
    str     x20, [x4, #TRIE_ENT_VAL_LEN]
    add     x4, sp, #144                /* entries[1] */
    add     x0, sp, #80
    str     x0, [x4, #TRIE_ENT_KEY_PTR]
    mov     x0, #32
    str     x0, [x4, #TRIE_ENT_KEY_LEN]
    ADR_PAGE(x0, L_dn_batch)
    ADD_PAGEOFF(x0, L_dn_batch)
    str     x0, [x4, #TRIE_ENT_VAL_PTR]
    mov     x0, #(L_dn_batch_end - L_dn_batch)
    str     x0, [x4, #TRIE_ENT_VAL_LEN]

    add     x0, sp, #176                /* root_seq */
    add     x1, sp, #112
    mov     x2, #2
    ADR_PAGE(x3, L_dn_trie_b)
    ADD_PAGEOFF(x3, L_dn_trie_b)
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Ldml_fail

    /* 3. Pack the 0x7e deposit tx into an EIP-4844 blob and derive via consensus! */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    mov     x1, x21
    mov     x2, x20
    ADR_PAGE(x3, L_dn_blob)
    ADD_PAGEOFF(x3, L_dn_blob)
    ADR_PAGE(x4, L_dn_scratch)
    ADD_PAGEOFF(x4, L_dn_scratch)
    movz    x5, #0x0004, lsl #16
    bl      SYM(mako_devnet_pack_blob_batch)
    movz    x6, #0x0002, lsl #16
    cmp     x0, x6
    b.ne    .Ldml_fail

    ADR_PAGE(x0, L_dn_blob)
    ADD_PAGEOFF(x0, L_dn_blob)
    ADR_PAGE(x1, L_dn_out)
    ADD_PAGEOFF(x1, L_dn_out)
    mov     x2, #512
    ADR_PAGE(x3, L_dn_scratch)
    ADD_PAGEOFF(x3, L_dn_scratch)
    movz    x4, #0x0002, lsl #16
    bl      SYM(mako_devnet_unpack_blob_batch)
    cmp     x0, x20
    b.ne    .Ldml_fail

    /* 4. Recompute MPT state root using verifier-derived 0x7e deposit tx & verify equal! */
    add     x4, sp, #112
    ADR_PAGE(x0, L_dn_out)
    ADD_PAGEOFF(x0, L_dn_out)
    str     x0, [x4, #TRIE_ENT_VAL_PTR]
    ADR_PAGE(x22, L_dn_out)
    ADD_PAGEOFF(x22, L_dn_out)
    add     x22, x22, #512              /* root_ver */
    mov     x0, x22
    add     x1, sp, #112
    mov     x2, #2
    ADR_PAGE(x3, L_dn_trie_b)
    ADD_PAGEOFF(x3, L_dn_trie_b)
    bl      SYM(mako_trie_root_sorted)
    cbnz    x0, .Ldml_fail

    add     x0, sp, #176
    mov     x1, x22
    add     x2, sp, #176
    mov     x3, x22
    bl      SYM(mako_devnet_verify_roots)
    cmp     x0, #1
    b.ne    .Ldml_fail

    mov     x0, #0
    b       .Ldml_end
.Ldml_fail:
    mov     x0, #1
.Ldml_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_devnet_mpt_and_l1info

/* Test RFC 7932 Brotli Huffman + RFC 1951 Dynamic Huffman (BTYPE=2) EIP-4844 blob packing
 * and unified auto-unpacking (including BLS12-381 FE < r & scap bounds checks). */
FN_BEGIN mako_test_devnet_huff_and_dyn_blobs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* 1. Build 1024B skewed 4-symbol payload in L_dn_skew */
    ADR_PAGE(x19, L_dn_skew)
    ADD_PAGEOFF(x19, L_dn_skew)
    mov     x0, #0
.Ldhb_gen:
    cmp     x0, #1024
    b.hs    .Ldhb_gen_done
    mov     x1, #37
    mul     x1, x0, x1
    add     x1, x1, x0, lsr #3
    and     x1, x1, #3
    add     x1, x1, #0x41
    strb    w1, [x19, x0]
    add     x0, x0, #1
    b       .Ldhb_gen
.Ldhb_gen_done:
    ADR_PAGE(x20, L_dn_blob)
    ADD_PAGEOFF(x20, L_dn_blob)
    ADR_PAGE(x21, L_dn_scratch)
    ADD_PAGEOFF(x21, L_dn_scratch)
    ADR_PAGE(x22, L_dn_out)
    ADD_PAGEOFF(x22, L_dn_out)
    /* 2. Reject undersized scratch for both new pack functions */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    mov     x1, x19
    mov     x2, #1024
    mov     x3, x20
    mov     x4, x21
    movz    x5, #0x0004, lsl #16        /* 262144 < 327680 */
    bl      SYM(mako_devnet_pack_brotli_huff_blob)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Ldhb_fail
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    mov     x1, x19
    mov     x2, #1024
    mov     x3, x20
    mov     x4, x21
    movz    x5, #0x0005, lsl #16        /* 327680 < 393216 */
    bl      SYM(mako_devnet_pack_zlib_dyn_blob)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Ldhb_fail
    /* 3. Pack Brotli Huffman blob -> verify FEs < r -> auto-unpack (scap=147456) -> eq */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    mov     x1, x19
    mov     x2, #1024
    mov     x3, x20
    mov     x4, x21
    movz    x5, #0x0005, lsl #16        /* 327680 */
    bl      SYM(mako_devnet_pack_brotli_huff_blob)
    movz    x6, #0x0002, lsl #16
    cmp     x0, x6
    b.ne    .Ldhb_fail
    mov     x0, x20
    mov     x1, x22
    mov     x2, #2048
    mov     x3, x21
    movz    x4, #0x4000
    movk    x4, #0x0002, lsl #16        /* 147456 */
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, #1024
    b.ne    .Ldhb_fail
    mov     x0, #0
.Ldhb_cmp1:
    cmp     x0, #1024
    b.hs    .Ldhb_zdyn
    ldrb    w1, [x19, x0]
    ldrb    w2, [x22, x0]
    cmp     w1, w2
    b.ne    .Ldhb_fail
    add     x0, x0, #1
    b       .Ldhb_cmp1
.Ldhb_zdyn:
    /* 4. Pack Dynamic Huffman zlib blob -> auto-unpack (scap=147456) -> eq */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    mov     x1, x19
    mov     x2, #1024
    mov     x3, x20
    mov     x4, x21
    movz    x5, #0x0006, lsl #16        /* 393216 */
    bl      SYM(mako_devnet_pack_zlib_dyn_blob)
    movz    x6, #0x0002, lsl #16
    cmp     x0, x6
    b.ne    .Ldhb_fail
    mov     x0, x20
    mov     x1, x22
    mov     x2, #2048
    mov     x3, x21
    movz    x4, #0x4000
    movk    x4, #0x0002, lsl #16        /* 147456 */
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, #1024
    b.ne    .Ldhb_fail
    mov     x0, #0
.Ldhb_cmp2:
    cmp     x0, #1024
    b.hs    .Ldhb_static
    ldrb    w1, [x19, x0]
    ldrb    w2, [x22, x0]
    cmp     w1, w2
    b.ne    .Ldhb_fail
    add     x0, x0, #1
    b       .Ldhb_cmp2
.Ldhb_static:
    /* 5. Verify upgraded auto-unpack (scap=147456) also decodes static Brotli blob */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    mov     x1, x19
    mov     x2, #1024
    mov     x3, x20
    mov     x4, x21
    movz    x5, #0x0004, lsl #16        /* 262144 */
    bl      SYM(mako_devnet_pack_blob_batch)
    movz    x6, #0x0002, lsl #16
    cmp     x0, x6
    b.ne    .Ldhb_fail
    mov     x0, x20
    mov     x1, x22
    mov     x2, #2048
    mov     x3, x21
    movz    x4, #0x4000
    movk    x4, #0x0002, lsl #16        /* 147456 */
    bl      SYM(mako_devnet_unpack_channel_auto)
    cmp     x0, #1024
    b.ne    .Ldhb_fail
    mov     x0, #0
.Ldhb_cmp3:
    cmp     x0, #1024
    b.hs    .Ldhb_ok
    ldrb    w1, [x19, x0]
    ldrb    w2, [x22, x0]
    cmp     w1, w2
    b.ne    .Ldhb_fail
    add     x0, x0, #1
    b       .Ldhb_cmp3
.Ldhb_ok:
    mov     x0, #0
    b       .Ldhb_end
.Ldhb_fail:
    mov     x0, #1
.Ldhb_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_devnet_huff_and_dyn_blobs
