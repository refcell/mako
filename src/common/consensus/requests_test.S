/* Unit, EIP-7685/6110/7002/7251 vector, and streaming equivalence tests for requests.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Sample requests: type 0x00 || {0xaa, 0xbb}, type 0x01 || {0x11}, type 0x02 || {0x22, 0x33}. */
.Lreq0:
    .byte 0x00, 0xaa, 0xbb
.Lreq1:
    .byte 0x01, 0x11
.Lreq2:
    .byte 0x02, 0x22, 0x33
.Lreq_empty:
    .byte 0x00

/* Expected EIP-7002 predeploy address: 0x00000961Ef480Eb55e80D19ad83579A64c007002 */
.Lexp_7002:
    .byte 0x00,0x00,0x09,0x61,0xef,0x48,0x0e,0xb5,0x5e,0x80
    .byte 0xd1,0x9a,0xd8,0x35,0x79,0xa6,0x4c,0x00,0x70,0x02

.text

FN_BEGIN mako_test_eip7685_requests
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout:
     * [sp,#32..#63]   = out_a[32]
     * [sp,#64..#95]   = out_b[32]
     * [sp,#96..#191]  = concat_h[96] (3 x 32B inner hashes)
     * [sp,#192..#239] = Slice reqs[3] (48B)
     * [sp,#240..#351] = Sha256Ctx (112B)
     * [sp,#352..#383] = addr[20] */

    /* 1. Empty requests list -> EMPTY_REQUESTS_HASH (sha256("")). */
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #0
    bl      SYM(mako_requests_hash)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    bl      SYM(mako_is_empty_requests_hash)
    cmp     x0, #1
    b.ne    .Lfail

    /* 2. EIP-6110/7002/7251 item sizes, caps, and payload alignment checks. */
    mov     x0, #MAKO_REQ_TYPE_DEPOSIT
    bl      SYM(mako_req_item_size)
    cmp     x0, #192
    b.ne    .Lfail
    mov     x0, #MAKO_REQ_TYPE_WITHDRAWAL
    bl      SYM(mako_req_item_size)
    cmp     x0, #76
    b.ne    .Lfail
    mov     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    bl      SYM(mako_req_item_size)
    cmp     x0, #116
    b.ne    .Lfail
    mov     x0, #3
    bl      SYM(mako_req_item_size)
    cbnz    x0, .Lfail

    /* 2 consolidations (232B) OK; 3 consolidations (348B) -> BOUNDS; 117B -> INVALID. */
    mov     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    mov     x1, #232
    bl      SYM(mako_req_validate_payload)
    cbnz    x0, .Lfail
    mov     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    mov     x1, #348
    bl      SYM(mako_req_validate_payload)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail
    mov     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    mov     x1, #117
    bl      SYM(mako_req_validate_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 3. Prague system contract addresses (EIP-7002 + invalid kind=3). */
    add     x0, sp, #352
    mov     x1, #MAKO_REQ_SYSADDR_WITHDRAWAL
    bl      SYM(mako_req_system_addr)
    cbnz    x0, .Lfail
    add     x0, sp, #352
    ADR_PAGE(x1, .Lexp_7002)
    ADD_PAGEOFF(x1, .Lexp_7002)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail
    add     x0, sp, #352
    mov     x1, #3
    bl      SYM(mako_req_system_addr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 4. Multi-request EIP-7685 hash: oneshot vs streaming push_typed vs manual double-sha256. */
    ADR_PAGE(x0, .Lreq0)
    ADD_PAGEOFF(x0, .Lreq0)
    mov     x1, #3
    stp     x0, x1, [sp, #192]
    ADR_PAGE(x0, .Lreq1)
    ADD_PAGEOFF(x0, .Lreq1)
    mov     x1, #2
    stp     x0, x1, [sp, #208]
    ADR_PAGE(x0, .Lreq2)
    ADD_PAGEOFF(x0, .Lreq2)
    mov     x1, #3
    stp     x0, x1, [sp, #224]

    /* Oneshot mako_requests_hash -> out_a. */
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #3
    bl      SYM(mako_requests_hash)
    cbnz    x0, .Lfail

    /* Streaming push_typed (plus skipped empty request) -> out_b. */
    add     x0, sp, #240
    bl      SYM(mako_req_hasher_init)
    add     x0, sp, #240
    mov     x1, #0
    ADR_PAGE(x2, .Lreq0)
    ADD_PAGEOFF(x2, .Lreq0)
    add     x2, x2, #1              /* data after type byte */
    mov     x3, #2
    bl      SYM(mako_req_hasher_push_typed)
    /* Empty typed request must be ignored! */
    add     x0, sp, #240
    mov     x1, #9
    add     x2, sp, #32
    mov     x3, #0
    bl      SYM(mako_req_hasher_push_typed)
    add     x0, sp, #240
    mov     x1, #1
    ADR_PAGE(x2, .Lreq1)
    ADD_PAGEOFF(x2, .Lreq1)
    add     x2, x2, #1
    mov     x3, #1
    bl      SYM(mako_req_hasher_push_typed)
    add     x0, sp, #240
    mov     x1, #2
    ADR_PAGE(x2, .Lreq2)
    ADD_PAGEOFF(x2, .Lreq2)
    add     x2, x2, #1
    mov     x3, #2
    bl      SYM(mako_req_hasher_push_typed)
    add     x0, sp, #240
    add     x1, sp, #64
    bl      SYM(mako_req_hasher_final)

    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Manual sha256(sha256(req0) || sha256(req1) || sha256(req2)) -> out_b. */
    add     x0, sp, #96
    ADR_PAGE(x1, .Lreq0)
    ADD_PAGEOFF(x1, .Lreq0)
    mov     x2, #3
    bl      SYM(mako_sha256)
    add     x0, sp, #128
    ADR_PAGE(x1, .Lreq1)
    ADD_PAGEOFF(x1, .Lreq1)
    mov     x2, #2
    bl      SYM(mako_sha256)
    add     x0, sp, #160
    ADR_PAGE(x1, .Lreq2)
    ADD_PAGEOFF(x1, .Lreq2)
    mov     x2, #3
    bl      SYM(mako_sha256)
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #96
    bl      SYM(mako_sha256)
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 5. Reject out-of-order [req1, req0], duplicate [req0, req0], and type-only [req_empty]. */
    ADR_PAGE(x0, .Lreq1)
    ADD_PAGEOFF(x0, .Lreq1)
    mov     x1, #2
    stp     x0, x1, [sp, #192]
    ADR_PAGE(x0, .Lreq0)
    ADD_PAGEOFF(x0, .Lreq0)
    mov     x1, #3
    stp     x0, x1, [sp, #208]
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #2
    bl      SYM(mako_requests_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    ADR_PAGE(x0, .Lreq0)
    ADD_PAGEOFF(x0, .Lreq0)
    mov     x1, #3
    stp     x0, x1, [sp, #192]
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #2
    bl      SYM(mako_requests_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    ADR_PAGE(x0, .Lreq_empty)
    ADD_PAGEOFF(x0, .Lreq_empty)
    mov     x1, #1
    stp     x0, x1, [sp, #192]
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #1
    bl      SYM(mako_requests_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_eip7685_requests
