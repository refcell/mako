/* Native AArch64 tests for snapshot-manifest parser, formatter & chunk metadata. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "snapshot_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
.p2align 3
L_st_url:
    .ascii "https://snaps.example"
L_st_file:
    .ascii "state.tar.zst"
L_st_chunk_exp:
    .ascii "{\"blocks_per_file\":500000,\"total_blocks\":1200000,"
    .ascii "\"num_chunks\":3,\"total_bytes\":900}"

.text

FN_BEGIN mako_test_snapshot_manifest_vectors
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..95]   = MakoSnapHeader hdr_in (64B)
     * [sp+96..159]  = MakoSnapHeader hdr_out (64B)
     * [sp+160..231] = MakoSnapSingle state (72B)
     * [sp+232..263] = MakoSnapChunkSpec chk (32B)
     * [sp+264..287] = MakoJsonWriter (24B)
     * [sp+288..319] = scratch pairs / sizes (32B)
     * [sp+320..479] = json buffer (160B) */

    /* 1. Overflow-safe div_ceil & chunk_range */
    mov     x0, #0
    mov     x1, #500
    bl      SYM(mako_snap_div_ceil)
    cbnz    x0, .Lst_fail
    mov     x0, #1001
    mov     x1, #500
    bl      SYM(mako_snap_div_ceil)
    cmp     x0, #3
    b.ne    .Lst_fail
    mov     x0, #10
    mov     x1, #0
    bl      SYM(mako_snap_div_ceil)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail
    /* chunk_range(500, 1200, idx=2) -> [1000, 1200) */
    mov     x0, #500
    mov     x1, #1200
    mov     x2, #2
    add     x3, sp, #288
    bl      SYM(mako_snap_chunk_range)
    cbnz    x0, .Lst_fail
    ldp     x8, x9, [sp, #288]
    cmp     x8, #1000
    b.ne    .Lst_fail
    cmp     x9, #1200
    b.ne    .Lst_fail
    /* idx=3 -> MAKO_ERR_BOUNDS */
    mov     x0, #500
    mov     x1, #1200
    mov     x2, #3
    add     x3, sp, #288
    bl      SYM(mako_snap_chunk_range)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lst_fail

    /* 2. Checked sum_sizes: [100, 200, 600] -> 900; overflow -> MAKO_ERR_OVERFLOW */
    mov     x8, #100
    mov     x9, #200
    mov     x10, #600
    stp     x8, x9, [sp, #288]
    str     x10, [sp, #304]
    add     x0, sp, #288
    mov     x1, #3
    add     x2, sp, #312
    bl      SYM(mako_snap_sum_sizes)
    cbnz    x0, .Lst_fail
    ldr     x8, [sp, #312]
    cmp     x8, #900
    b.ne    .Lst_fail
    mov     x8, #-1
    mov     x9, #1
    stp     x8, x9, [sp, #288]
    add     x0, sp, #288
    mov     x1, #2
    add     x2, sp, #312
    bl      SYM(mako_snap_sum_sizes)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lst_fail

    /* 3. Format full SnapshotManifest JSON & round-trip parse header fields */
    mov     x8, #1234
    str     x8, [sp, #(32 + SNAP_HDR_BLOCK)]
    movz    x8, #8453
    str     x8, [sp, #(32 + SNAP_HDR_CHAIN_ID)]
    mov     x8, #SNAP_STORAGE_V2
    str     x8, [sp, #(32 + SNAP_HDR_STORAGE_VER)]
    movz    x8, #0x4240
    movk    x8, #0x6553, lsl #16
    str     x8, [sp, #(32 + SNAP_HDR_TIMESTAMP)]
    ADR_PAGE(x8, L_st_url)
    ADD_PAGEOFF(x8, L_st_url)
    str     x8, [sp, #(32 + SNAP_HDR_BASE_URL_PTR)]
    mov     x8, #21
    str     x8, [sp, #(32 + SNAP_HDR_BASE_URL_LEN)]
    stp     xzr, xzr, [sp, #(32 + SNAP_HDR_VER_PTR)]

    ADR_PAGE(x8, L_st_file)
    ADD_PAGEOFF(x8, L_st_file)
    str     x8, [sp, #(160 + SNAP_SNG_FILE_PTR)]
    mov     x8, #13
    str     x8, [sp, #(160 + SNAP_SNG_FILE_LEN)]
    mov     x8, #4096
    str     x8, [sp, #(160 + SNAP_SNG_SIZE)]
    str     xzr, [sp, #(160 + SNAP_SNG_DECOMP_SIZE)]
    str     xzr, [sp, #(160 + SNAP_SNG_HAS_HASH)]

    add     x0, sp, #32
    add     x1, sp, #160
    add     x2, sp, #320
    mov     x3, #256
    bl      SYM(mako_snap_format_manifest_json)
    cmp     x0, #0
    b.le    .Lst_fail
    mov     x19, x0                     /* json_len */

    /* Parse emitted JSON back via mako_snap_hdr_parse_json and verify exact round-trip */
    add     x0, sp, #320
    mov     x1, x19
    add     x2, sp, #96
    bl      SYM(mako_snap_hdr_parse_json)
    cbnz    x0, .Lst_fail
    ldr     x8, [sp, #(96 + SNAP_HDR_BLOCK)]
    cmp     x8, #1234
    b.ne    .Lst_fail
    ldr     x8, [sp, #(96 + SNAP_HDR_CHAIN_ID)]
    movz    x9, #8453
    cmp     x8, x9
    b.ne    .Lst_fail
    ldr     x8, [sp, #(96 + SNAP_HDR_STORAGE_VER)]
    cmp     x8, #SNAP_STORAGE_V2
    b.ne    .Lst_fail

    /* 4. Format ChunkedArchive JSON & verify exact wire bytes */
    movz    x8, #0xA120
    movk    x8, #0x0007, lsl #16        /* 500000 */
    str     x8, [sp, #(232 + SNAP_CHK_BLOCKS_PER)]
    movz    x8, #0x4F80
    movk    x8, #0x0012, lsl #16        /* 1200000 */
    str     x8, [sp, #(232 + SNAP_CHK_TOTAL_BLOCKS)]
    mov     x8, #900
    str     x8, [sp, #(232 + SNAP_CHK_COMP_BYTES)]
    str     xzr, [sp, #(232 + SNAP_CHK_DECOMP_BYTES)]

    add     x0, sp, #264
    add     x1, sp, #320
    mov     x2, #160
    bl      SYM(mako_json_w_init)
    add     x0, sp, #264
    add     x1, sp, #232
    bl      SYM(mako_snap_write_chunked_json)
    cbnz    x0, .Lst_fail
    ldr     x8, [sp, #(264 + JSON_W_LEN)]
    cmp     x8, #82
    b.ne    .Lst_fail
    ADR_PAGE(x19, L_st_chunk_exp)
    ADD_PAGEOFF(x19, L_st_chunk_exp)
    mov     x8, #0
.Lst_cmp:
    cmp     x8, #82
    b.hs    .Lst_ver_file
    add     x10, sp, #320
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lst_fail
    add     x8, x8, #1
    b       .Lst_cmp

.Lst_ver_file:
    /* 5. verify_file matches identical 32B digest & rejects mismatch */
    mov     x8, #0x55
    stp     x8, xzr, [sp, #288]
    stp     xzr, x8, [sp, #304]
    mov     x0, #4096
    mov     x1, #4096
    add     x2, sp, #288
    add     x3, sp, #288
    bl      SYM(mako_snap_verify_file)
    cbnz    x0, .Lst_fail
    mov     x0, #4095
    mov     x1, #4096
    add     x2, sp, #288
    add     x3, sp, #288
    bl      SYM(mako_snap_verify_file)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail

    mov     x0, #0
    b       .Lst_ret
.Lst_fail:
    mov     x0, #1
.Lst_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_test_snapshot_manifest_vectors
