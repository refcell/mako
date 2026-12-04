/* Unit + idempotency + pagination + revocation purge tests for prover_service.S */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "host_defs.inc"

    SECTION_RODATA
.Lps_ns1:
    .ascii  "base-mainnet"
.Lps_ns2:
    .ascii  "base-sepolia"

.text

FN_BEGIN mako_test_proof_host_prover_service
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Reserve 1280B: 4*128B table (512B) + 128B get_out (512..640) + scratch (640..1280) */
    sub     sp, sp, #1280

    /* 1. Deterministic session ID derivation + domain separation */
    add     x19, sp, #640           /* sid1 (32B) */
    add     x20, sp, #672           /* sid2 (32B) */
    add     x21, sp, #704           /* root (32B) */
    mov     x0, x21
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w0, #0xaa
    strb    w0, [x21]

    mov     x0, x19
    ADR_PAGE(x1, .Lps_ns1)
    ADD_PAGEOFF(x1, .Lps_ns1)
    mov     x2, #12
    mov     x3, #1
    mov     x4, x21
    bl      SYM(mako_psrv_derive_session_id)
    cbnz    x0, .Lps_fail

    mov     x0, x20
    ADR_PAGE(x1, .Lps_ns1)
    ADD_PAGEOFF(x1, .Lps_ns1)
    mov     x2, #12
    mov     x3, #1
    mov     x4, x21
    bl      SYM(mako_psrv_derive_session_id)
    cbnz    x0, .Lps_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lps_fail

    mov     x0, x20
    ADR_PAGE(x1, .Lps_ns2)
    ADD_PAGEOFF(x1, .Lps_ns2)
    mov     x2, #12
    mov     x3, #1
    mov     x4, x21
    bl      SYM(mako_psrv_derive_session_id)
    cbnz    x0, .Lps_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lps_fail

    /* 2. Pagination normalization & bounds */
    mov     x0, #0
    mov     x1, #10
    add     x2, sp, #736
    add     x3, sp, #744
    bl      SYM(mako_psrv_parse_page)
    cbnz    x0, .Lps_fail
    ldr     x0, [sp, #736]
    cmp     x0, #PSRV_DEFAULT_LIMIT
    b.ne    .Lps_fail
    mov     x0, #1001
    mov     x1, #0
    add     x2, sp, #736
    add     x3, sp, #744
    bl      SYM(mako_psrv_parse_page)
    cmn     x0, #1
    b.ne    .Lps_fail

    /* 3. ProveBlockRange: Create -> Replay -> Collision -> Get -> Requeue -> Exhaust */
    add     x22, sp, #0             /* table (4 * 128B) */
    mov     x0, x22
    mov     x1, #512
    bl      SYM(mako_bytes_zero)

    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    mov     x3, #100
    mov     x4, #10
    mov     x5, #0
    mov     x6, #1
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_CREATED
    b.ne    .Lps_fail

    /* get_proof copies 128B record */
    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    add     x3, sp, #512
    bl      SYM(mako_psrv_get_proof)
    cbnz    x0, .Lps_fail
    ldr     x0, [sp, #512 + PSES_START_BLK]
    cmp     x0, #100
    b.ne    .Lps_fail

    /* Replay & Collision */
    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    mov     x3, #100
    mov     x4, #10
    mov     x5, #0
    mov     x6, #1
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_REPLAYED
    b.ne    .Lps_fail

    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    mov     x3, #100
    mov     x4, #20
    mov     x5, #0
    mov     x6, #1
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_ID_COLLISION
    b.ne    .Lps_fail

    /* Failed -> retry_failed=0 disallowed, =1 requeued, next fail -> exhausted */
    mov     x0, #PSRV_ST_FAILED
    str     x0, [x22, #PSES_STATUS]
    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    mov     x3, #100
    mov     x4, #10
    mov     x5, #0
    mov     x6, #1
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_RETRY_DISALLOWED
    b.ne    .Lps_fail

    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    mov     x3, #100
    mov     x4, #10
    mov     x5, #0
    mov     x6, #1
    mov     x7, #1
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_REQUEUED
    b.ne    .Lps_fail

    mov     x0, #PSRV_ST_FAILED
    str     x0, [x22, #PSES_STATUS]
    mov     x0, x22
    mov     x1, #4
    mov     x2, x19
    mov     x3, #100
    mov     x4, #10
    mov     x5, #0
    mov     x6, #1
    mov     x7, #1
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_RETRY_EXHAUSTED
    b.ne    .Lps_fail

    /* 4. Second session + paginated list_proofs (filter & offset/limit) */
    mov     x0, x22
    mov     x1, #4
    mov     x2, x20
    mov     x3, #200
    mov     x4, #5
    mov     x5, #1
    mov     x6, #2
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_CREATED
    b.ne    .Lps_fail

    /* All sessions (mask=0), limit=1, offset=1 -> total=2, count=1, idx[0]=1 */
    mov     x0, x22
    mov     x1, #4
    mov     x2, #0
    mov     x3, #1
    mov     x4, #1
    add     x5, sp, #768            /* out_indices */
    add     x6, sp, #832            /* out_count */
    add     x7, sp, #840            /* out_total */
    bl      SYM(mako_psrv_list_proofs)
    cbnz    x0, .Lps_fail
    ldr     x0, [sp, #832]
    cmp     x0, #1
    b.ne    .Lps_fail
    ldr     x0, [sp, #840]
    cmp     x0, #2
    b.ne    .Lps_fail
    ldr     x0, [sp, #768]
    cmp     x0, #1
    b.ne    .Lps_fail

    /* Filter only FAILED (1 << 4 = 16) -> total=1, count=1, idx[0]=0 */
    mov     x0, x22
    mov     x1, #4
    mov     x2, #16
    mov     x3, #0                  /* default 50 */
    mov     x4, #0
    add     x5, sp, #768
    add     x6, sp, #832
    add     x7, sp, #840
    bl      SYM(mako_psrv_list_proofs)
    cbnz    x0, .Lps_fail
    ldr     x0, [sp, #832]
    cmp     x0, #1
    b.ne    .Lps_fail
    ldr     x0, [sp, #768]
    cbnz    x0, .Lps_fail

    /* 5. Cancel & delete sid2; delete_by_tee_signer purges sid1 */
    mov     x0, x22
    mov     x1, #4
    mov     x2, x20
    bl      SYM(mako_psrv_cancel)
    cbnz    x0, .Lps_fail
    mov     x0, x22
    mov     x1, #4
    mov     x2, x20
    bl      SYM(mako_psrv_delete)
    cbnz    x0, .Lps_fail

    add     x21, sp, #864           /* signer20 */
    mov     x0, x21
    mov     x1, #24
    bl      SYM(mako_bytes_zero)
    mov     x0, x22
    mov     x1, #4
    mov     x2, x21
    add     x3, sp, #896
    bl      SYM(mako_psrv_delete_by_tee_signer)
    cmn     x0, #1
    b.ne    .Lps_fail

    mov     w0, #0x42
    strb    w0, [x21, #0]
    strb    w0, [x22, #PSES_TEE_SIGNER]
    mov     x0, #PSRV_ST_SUCCEEDED
    str     x0, [x22, #PSES_STATUS]
    mov     x0, x22
    mov     x1, #4
    mov     x2, x21
    add     x3, sp, #896
    bl      SYM(mako_psrv_delete_by_tee_signer)
    cbnz    x0, .Lps_fail
    ldr     x0, [sp, #896]
    cmp     x0, #1
    b.ne    .Lps_fail
    ldr     x0, [x22, #PSES_STATUS]
    cbnz    x0, .Lps_fail

    mov     x0, #0
    b       .Lps_done
.Lps_fail:
    mov     x0, #1
.Lps_done:
    add     sp, sp, #1280
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_proof_host_prover_service
