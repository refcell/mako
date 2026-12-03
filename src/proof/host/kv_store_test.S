/* Tests for SplitKeyValueStore & Keccak-256 checksummed binary KV journal. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

SECTION_RODATA
.p2align 3
L_kv_val1: .ascii "hello-mako-preimage"
L_kv_val2: .ascii "boot-local-info-01"

.text
.p2align 2

FN_BEGIN mako_test_proof_host_kv_store
    sub     sp, sp, #2048
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* Stack layout:
     * [16..63]     local_store (48B)
     * [64..111]    remote_store (48B)
     * [112..159]   replay_store (48B)
     * [160..175]   split_kv (16B)
     * [192..447]   local_entries (4*64=256B)
     * [448..703]   remote_entries (4*64=256B)
     * [704..959]   replay_entries (4*64=256B)
     * [960..1087]  local_data (128B)
     * [1088..1215] remote_data (128B)
     * [1216..1343] replay_data (128B)
     * [1344..1855] journal_buf (512B)
     * [1856..1887] key_local (32B)
     * [1888..1919] key_kec (32B)
     * [1920..1951] key_empty (32B)
     * [1952..1959] out_ptr
     * [1960..1967] out_len
     * [1968..1975] j_len
     * [1976..1983] r_cnt */

    /* 1. Initialize local, remote, replay stores & SplitKeyValueStore. */
    add     x0, sp, #16
    add     x1, sp, #192
    mov     x2, #4
    add     x3, sp, #960
    mov     x4, #128
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #64
    add     x1, sp, #448
    mov     x2, #4
    add     x3, sp, #1088
    mov     x4, #128
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #112
    add     x1, sp, #704
    mov     x2, #4
    add     x3, sp, #1216
    mov     x4, #128
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #160
    add     x1, sp, #16
    add     x2, sp, #64
    bl      SYM(mako_kv_split_init)

    /* Prepare keys: Local(1), Keccak256(2), Precompile(6) with 0-byte value. */
    add     x0, sp, #1856
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     w2, #PREIMAGE_KEY_LOCAL
    strb    w2, [sp, #1856]
    mov     w2, #0x42
    strb    w2, [sp, #1887]
    mov     w2, #PREIMAGE_KEY_KECCAK256
    strb    w2, [sp, #1888]
    mov     w2, #0x77
    strb    w2, [sp, #1919]
    mov     w2, #PREIMAGE_KEY_PRECOMPILE
    strb    w2, [sp, #1920]
    mov     w2, #0x99
    strb    w2, [sp, #1951]

    /* Seed local_store directly with Local key; write Keccak & empty Precompile via split_set. */
    add     x0, sp, #16
    add     x1, sp, #1856
    ADR_PAGE(x2, L_kv_val2)
    ADD_PAGEOFF(x2, L_kv_val2)
    mov     x3, #18
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lkvt_fail

    add     x0, sp, #160
    add     x1, sp, #1888
    ADR_PAGE(x2, L_kv_val1)
    ADD_PAGEOFF(x2, L_kv_val1)
    mov     x3, #19
    bl      SYM(mako_kv_split_set)
    cbnz    x0, .Lkvt_fail

    add     x0, sp, #160
    add     x1, sp, #1920
    ADR_PAGE(x2, L_kv_val1)
    ADD_PAGEOFF(x2, L_kv_val1)
    mov     x3, #0                  /* 0-byte value edge case */
    bl      SYM(mako_kv_split_set)
    cbnz    x0, .Lkvt_fail

    /* 2. Split GET routes Local(1) -> local_store (len=18) and Keccak(2) -> remote_store (19). */
    add     x0, sp, #160
    add     x1, sp, #1856
    add     x2, sp, #1952
    add     x3, sp, #1960
    bl      SYM(mako_kv_split_get)
    cbnz    x0, .Lkvt_fail
    ldr     x2, [sp, #1960]
    cmp     x2, #18
    b.ne    .Lkvt_fail

    add     x0, sp, #160
    add     x1, sp, #1888
    add     x2, sp, #1952
    add     x3, sp, #1960
    bl      SYM(mako_kv_split_get)
    cbnz    x0, .Lkvt_fail
    ldr     x2, [sp, #1960]
    cmp     x2, #19
    b.ne    .Lkvt_fail

    /* 3. Serialize remote_store (2 entries: 19B + 0B) -> journal_buf (56+19 + 56+0 = 131B). */
    add     x0, sp, #64
    add     x1, sp, #1344
    mov     x2, #512
    add     x3, sp, #1968
    bl      SYM(mako_kv_journal_serialize)
    cbnz    x0, .Lkvt_fail
    ldr     x2, [sp, #1968]
    cmp     x2, #131
    b.ne    .Lkvt_fail

    /* 4. Replay journal into clean replay_store -> count == 2 and both keys match. */
    add     x0, sp, #112
    add     x1, sp, #1344
    ldr     x2, [sp, #1968]
    add     x3, sp, #1976
    bl      SYM(mako_kv_journal_replay)
    cbnz    x0, .Lkvt_fail
    ldr     x2, [sp, #1976]
    cmp     x2, #2
    b.ne    .Lkvt_fail
    add     x0, sp, #112
    add     x1, sp, #1888
    add     x2, sp, #1952
    add     x3, sp, #1960
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lkvt_fail
    ldr     x2, [sp, #1960]
    cmp     x2, #19
    b.ne    .Lkvt_fail
    ldr     x3, [sp, #1952]
    ldrb    w4, [x3, #0]
    cmp     w4, #'h'
    b.ne    .Lkvt_fail

    /* 5. Flip 1 bit in journal payload -> replay fails closed with MAKO_ERR_CRYPTO! */
    ldrb    w2, [sp, #1344 + 60]
    eor     w2, w2, #1
    strb    w2, [sp, #1344 + 60]
    add     x0, sp, #112
    add     x1, sp, #1344
    ldr     x2, [sp, #1968]
    add     x3, sp, #1976
    bl      SYM(mako_kv_journal_replay)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lkvt_fail

    /* 6. Truncated journal fails closed with MAKO_ERR_BOUNDS! */
    add     x0, sp, #112
    add     x1, sp, #1344
    mov     x2, #40
    add     x3, sp, #1976
    bl      SYM(mako_kv_journal_replay)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lkvt_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2048
    ret
.Lkvt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2048
    ret
FN_END mako_test_proof_host_kv_store
