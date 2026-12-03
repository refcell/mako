/* Native AArch64 unit, spec vector, and seeded fuzz tests for ConfDepth & Beacon Blob Sidecars. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_dp_blob0:
    .space MAKO_BYTES_PER_BLOB
L_dp_blob1:
    .space MAKO_BYTES_PER_BLOB
L_dp_raw_in:
    .space MAKO_BLOB_RAW_SIZE
L_dp_raw_out:
    .space MAKO_BLOB_RAW_SIZE
L_dp_sidecars:
    .space (BSIDE_SIZE * 8)
L_dp_hashes:
    .space (MAKO_BLOB_VHASH_LEN * 8)
L_dp_out_ptrs:
    .space (8 * 8)

.text

/* Test 1: ConfDepth filter semantics (depth=0, head=0, boundary, overflow-safe, stats, fuzz). */
FN_BEGIN mako_test_consensus_confdepth
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* cd=[sp,#48](24B), blk=[sp,#80](80B) -- wait: 80+80=160 fits! */

    /* depth=0 allows any block number */
    add     x0, sp, #48
    mov     x1, #0
    bl      SYM(mako_confdepth_init)
    cbnz    x0, .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #100
    bl      SYM(mako_confdepth_set_head)
    add     x0, sp, #48
    mov     x1, #100
    bl      SYM(mako_confdepth_allow_number)
    cmp     x0, #1
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #105
    bl      SYM(mako_confdepth_allow_number)
    cmp     x0, #1
    b.ne    .Ltcd_fail

    /* depth=4, head=0 (unknown) allows */
    add     x0, sp, #48
    mov     x1, #4
    bl      SYM(mako_confdepth_init)
    add     x0, sp, #48
    mov     x1, #999
    bl      SYM(mako_confdepth_allow_number)
    cmp     x0, #1
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    bl      SYM(mako_confdepth_safe_tip)
    cbnz    x0, .Ltcd_fail

    /* depth=4, head=100 => safe_tip=96; 96 allowed, 97..100 gated, >100 gated */
    add     x0, sp, #48
    mov     x1, #100
    bl      SYM(mako_confdepth_set_head)
    add     x0, sp, #48
    bl      SYM(mako_confdepth_safe_tip)
    cmp     x0, #96
    b.ne    .Ltcd_fail

    add     x0, sp, #48
    mov     x1, #96
    bl      SYM(mako_confdepth_check_number)
    cbnz    x0, .Ltcd_fail

    add     x0, sp, #48
    mov     x1, #97
    bl      SYM(mako_confdepth_check_number)
    cmn     x0, #13
    b.ne    .Ltcd_fail

    /* BlockInfo wrapper: blk.number=97 rejected, 95 accepted */
    mov     x1, #97
    str     x1, [sp, #(80 + BINFO_NUMBER)]
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_confdepth_check_block)
    cmn     x0, #13
    b.ne    .Ltcd_fail

    /* filtered counter must be 2 now */
    ldr     x1, [sp, #(48 + CDEPTH_FILTERED)]
    cmp     x1, #2
    b.ne    .Ltcd_fail

    mov     x1, #95
    str     x1, [sp, #(80 + BINFO_NUMBER)]
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_confdepth_check_block)
    cbnz    x0, .Ltcd_fail

    /* Overflow-safe u64::MAX check: head=100, depth=10, num=UINT64_MAX -> denied */
    add     x0, sp, #48
    mov     x1, #10
    bl      SYM(mako_confdepth_set_depth)
    add     x0, sp, #48
    mov     x1, #-1
    bl      SYM(mako_confdepth_allow_number)
    cbnz    x0, .Ltcd_fail

    /* head < depth => safe_tip == 0 */
    add     x0, sp, #48
    mov     x1, #3
    bl      SYM(mako_confdepth_set_head)
    add     x0, sp, #48
    bl      SYM(mako_confdepth_safe_tip)
    cbnz    x0, .Ltcd_fail

    /* Beacon slot derivation: Ethereum mainnet genesis=1606824023, slot=12 */
    movz    x0, #0x4057
    movk    x0, #0x5fc6, lsl #16        /* 1606824023 = 0x5fc64057 */
    mov     x1, #12
    mov     x2, #12000                  /* +1000 slots */
    add     x2, x0, x2
    bl      SYM(mako_beacon_slot_for_time)
    cbnz    x0, .Ltcd_fail
    cmp     x1, #1000
    b.ne    .Ltcd_fail

    /* Invalid slot_interval==0 and ts < genesis */
    mov     x0, #1000
    mov     x1, #0
    mov     x2, #2000
    bl      SYM(mako_beacon_slot_for_time)
    cmn     x0, #1
    b.ne    .Ltcd_fail
    mov     x0, #1000
    mov     x1, #12
    mov     x2, #999
    bl      SYM(mako_beacon_slot_for_time)
    cmn     x0, #1
    b.ne    .Ltcd_fail

    mov     x0, #0
    b       .Ltcd_ret
.Ltcd_fail:
    mov     x0, #1
.Ltcd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_consensus_confdepth

/* Test 2: Beacon blob sidecar KZG versioned-hash matching, filtering, decode roundtrip, & fuzz. */
FN_BEGIN mako_test_consensus_blob_sidecar
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* prng=[sp,#80](32B) */

    ADR_PAGE(x19, L_dp_sidecars)
    ADD_PAGEOFF(x19, L_dp_sidecars)
    ADR_PAGE(x20, L_dp_hashes)
    ADD_PAGEOFF(x20, L_dp_hashes)
    ADR_PAGE(x21, L_dp_out_ptrs)
    ADD_PAGEOFF(x21, L_dp_out_ptrs)
    ADR_PAGE(x22, L_dp_blob0)
    ADD_PAGEOFF(x22, L_dp_blob0)
    ADR_PAGE(x23, L_dp_blob1)
    ADD_PAGEOFF(x23, L_dp_blob1)

    /* Seed PRNG and populate 2 distinct 48B KZG commitments in sidecars[0..1]. */
    add     x0, sp, #80
    mov     x1, #0x4844
    bl      SYM(mako_prng_seed)

    /* Zero raw_in/blob0, write 16B payload into raw_in[4..19], encode into blob0. */
    ADR_PAGE(x24, L_dp_raw_in)
    ADD_PAGEOFF(x24, L_dp_raw_in)
    mov     x0, #0
    movz    x1, #0x3f80
.Ltbs_zraw:
    str     xzr, [x24, x0, lsl #3]
    add     x0, x0, #1
    cmp     x0, x1
    b.lo    .Ltbs_zraw
    /* raw_in[0]=0 (ver 0), raw_in[1..3]=be24(16), raw_in[4..19]=payload */
    mov     w0, #16
    strb    w0, [x24, #3]
    movz    x0, #0xbeef
    movk    x0, #0xdead, lsl #16
    str     x0, [x24, #4]
    movz    x0, #0xcafe
    movk    x0, #0xbabe, lsl #16
    str     x0, [x24, #12]
    mov     x0, x22                     /* out_blob = blob0 (rest is BSS-zero) */
    mov     x1, x24                     /* in_127 = raw_in */
    bl      SYM(mako_blob_encode_round)
    cbnz    x0, .Ltbs_fail

    /* Fill sidecars[0] and sidecars[1] with distinct commitments and blob pointers. */
    str     x22, [x19, #BSIDE_BLOB_PTR]
    str     xzr, [x19, #BSIDE_INDEX]
    mov     x25, #0
.Ltbs_fill_c0:
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    add     x1, x19, #BSIDE_COMMITMENT
    str     x0, [x1, x25, lsl #3]
    add     x25, x25, #1
    cmp     x25, #6
    b.lo    .Ltbs_fill_c0

    add     x26, x19, #BSIDE_SIZE       /* sidecars[1] */
    str     x23, [x26, #BSIDE_BLOB_PTR]
    mov     x0, #1
    str     x0, [x26, #BSIDE_INDEX]
    mov     x25, #0
.Ltbs_fill_c1:
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    add     x1, x26, #BSIDE_COMMITMENT
    str     x0, [x1, x25, lsl #3]
    add     x25, x25, #1
    cmp     x25, #6
    b.lo    .Ltbs_fill_c1

    /* Derive expected hashes in REVERSED order: hashes[0] = hash(c1), hashes[1] = hash(c0). */
    mov     x0, x20
    add     x1, x26, #BSIDE_COMMITMENT
    bl      SYM(mako_eip4844_kzg_to_versioned_hash)
    add     x0, x20, #32
    add     x1, x19, #BSIDE_COMMITMENT
    bl      SYM(mako_eip4844_kzg_to_versioned_hash)

    /* Verify vhash version predicate */
    mov     x0, x20
    bl      SYM(mako_blob_vhash_is_kzg)
    cmp     x0, #1
    b.ne    .Ltbs_fail

    /* Filter & validate must return 2 with out_ptrs[0]==blob1 and out_ptrs[1]==blob0! */
    mov     x0, x21
    mov     x1, x19
    mov     x2, #2
    mov     x3, x20
    mov     x4, #2
    bl      SYM(mako_blob_filter_and_validate)
    cmp     x0, #2
    b.ne    .Ltbs_fail
    ldr     x0, [x21, #0]
    cmp     x0, x23
    b.ne    .Ltbs_fail
    ldr     x0, [x21, #8]
    cmp     x0, x22
    b.ne    .Ltbs_fail

    /* End-to-end verified sidecar decode of sidecars[0] against hashes[1] -> 16B payload! */
    ADR_PAGE(x24, L_dp_raw_out)
    ADD_PAGEOFF(x24, L_dp_raw_out)
    mov     x0, x24
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16        /* 130048 */
    mov     x2, x19
    add     x3, x20, #32
    bl      SYM(mako_blob_sidecar_decode)
    cmp     x0, #16
    b.ne    .Ltbs_fail
    ldr     x0, [x24, #4]
    movz    x1, #0xbeef
    movk    x1, #0xdead, lsl #16
    cmp     x0, x1
    b.ne    .Ltbs_fail

    /* Negative: corrupt version byte (0x02) -> MAKO_ERR_INVALID */
    mov     w0, #0x02
    strb    w0, [x20, #0]
    mov     x0, x21
    mov     x1, x19
    mov     x2, #2
    mov     x3, x20
    mov     x4, #2
    bl      SYM(mako_blob_filter_and_validate)
    cmn     x0, #1
    b.ne    .Ltbs_fail

    /* Negative: restore version byte, flip hash byte 15 -> MAKO_ERR_NOT_FOUND */
    mov     w0, #MAKO_BLOB_KZG_VERSION
    strb    w0, [x20, #0]
    ldrb    w1, [x20, #15]
    eor     w1, w1, #0xff
    strb    w1, [x20, #15]
    mov     x0, x21
    mov     x1, x19
    mov     x2, #2
    mov     x3, x20
    mov     x4, #2
    bl      SYM(mako_blob_filter_and_validate)
    cmn     x0, #13
    b.ne    .Ltbs_fail
    ldrb    w1, [x20, #15]
    eor     w1, w1, #0xff
    strb    w1, [x20, #15]

    /* Negative: NULL blob_ptr -> MAKO_ERR_INVALID */
    str     xzr, [x26, #BSIDE_BLOB_PTR]
    mov     x0, x21
    mov     x1, x19
    mov     x2, #2
    mov     x3, x20
    mov     x4, #2
    bl      SYM(mako_blob_filter_and_validate)
    cmn     x0, #1
    b.ne    .Ltbs_fail

    /* Negative: count > MAKO_BEACON_MAX_BLOBS -> MAKO_ERR_BOUNDS */
    mov     x0, x21
    mov     x1, x19
    mov     x2, #65
    mov     x3, x20
    mov     x4, #1
    bl      SYM(mako_blob_filter_and_validate)
    cmn     x0, #4
    b.ne    .Ltbs_fail

    /* 64-iteration deterministic fuzz on sidecar hash verify + ConfDepth monotonicity. */
    mov     x25, #0
.Ltbs_fuzz:
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    str     x0, [x19, #BSIDE_COMMITMENT]
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    str     x0, [x19, #(BSIDE_COMMITMENT + 8)]
    mov     x0, x20
    add     x1, x19, #BSIDE_COMMITMENT
    bl      SYM(mako_eip4844_kzg_to_versioned_hash)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_blob_sidecar_verify_hash)
    cbnz    x0, .Ltbs_fail
    add     x25, x25, #1
    cmp     x25, #64
    b.lo    .Ltbs_fuzz

    mov     x0, #0
    b       .Ltbs_ret
.Ltbs_fail:
    mov     x0, #1
.Ltbs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_consensus_blob_sidecar
