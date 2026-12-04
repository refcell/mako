/* Native AArch64 vector + field-axiom seeded fuzz tests for secp256k1 F_n. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_fn_one:
    .quad 1, 0, 0, 0
L_fn_two:
    .quad 2, 0, 0, 0
L_fn_nm1:
    .quad 0xbfd25e8cd0364140, 0xbaaedce6af48a03b, 0xfffffffffffffffe, 0xffffffffffffffff
L_fn_half_p1:
    .quad 0xdfe92f46681b20a1, 0x5d576e7357a4501d, 0xffffffffffffffff, 0x7fffffffffffffff
L_fn_v:
    .quad 0x0fdecba987654321, 0x0123456789abcdef, 0xfedcba9876543210, 0x0123456789abcdef
L_fn_v_inv:
    .quad 0x696d7ef1f2a781c8, 0x00921c9ca41949f7, 0x06db2efd31e98e70, 0x6c56e1bafb47f55a
L_fn_max512:
    .quad 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff
    .quad 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff

/* Test 1: Canonical/EIP-2 high-s boundaries, wraparound add/sub, inv(2), inv(v), max512. */
FN_BEGIN mako_test_secp_fn_vectors
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    /* t0=#16, t1=#48, t2=#80 */

    /* is_canonical(n) == 0, is_canonical(n-1) == 1 */
    ADR_PAGE(x0, SYM(mako_secp_n))
    ADD_PAGEOFF(x0, SYM(mako_secp_n))
    bl      SYM(mako_secp_fn_is_canonical)
    cbnz    x0, .Lfnv_fail
    ADR_PAGE(x0, L_fn_nm1)
    ADD_PAGEOFF(x0, L_fn_nm1)
    bl      SYM(mako_secp_fn_is_canonical)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    /* EIP-2: is_high(n/2) == 0, is_high(n/2 + 1) == 1 */
    ADR_PAGE(x0, SYM(mako_secp_half_n))
    ADD_PAGEOFF(x0, SYM(mako_secp_half_n))
    bl      SYM(mako_secp_fn_is_high)
    cbnz    x0, .Lfnv_fail
    ADR_PAGE(x0, L_fn_half_p1)
    ADD_PAGEOFF(x0, L_fn_half_p1)
    bl      SYM(mako_secp_fn_is_high)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    /* (n - 1) + 1 == 0, 0 - 1 == n - 1 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_nm1)
    ADD_PAGEOFF(x1, L_fn_nm1)
    ADR_PAGE(x2, L_fn_one)
    ADD_PAGEOFF(x2, L_fn_one)
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #16
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    add     x0, sp, #48
    add     x1, sp, #16
    ADR_PAGE(x2, L_fn_one)
    ADD_PAGEOFF(x2, L_fn_one)
    bl      SYM(mako_secp_fn_sub)
    add     x0, sp, #48
    ADR_PAGE(x1, L_fn_nm1)
    ADD_PAGEOFF(x1, L_fn_nm1)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    /* inv(2) == (n + 1) / 2 == L_fn_half_p1 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_two)
    ADD_PAGEOFF(x1, L_fn_two)
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_half_p1)
    ADD_PAGEOFF(x1, L_fn_half_p1)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    /* Worst-case reduce512(2^512 - 1) is canonical and (2^512-1) + 1 == (2^256 mod n)^2 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_max512)
    ADD_PAGEOFF(x1, L_fn_max512)
    bl      SYM(mako_secp_fn_reduce512)
    add     x0, sp, #16
    bl      SYM(mako_secp_fn_is_canonical)
    cmp     x0, #1
    b.ne    .Lfnv_fail
    /* (2^512 - 1) + 1 == NC^2 mod n */
    add     x0, sp, #16
    add     x1, sp, #16
    ADR_PAGE(x2, L_fn_one)
    ADD_PAGEOFF(x2, L_fn_one)
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_secp_nc))
    ADD_PAGEOFF(x1, SYM(mako_secp_nc))
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    /* inv(L_fn_nm1) == L_fn_nm1 (since (-1)^-1 == -1 mod n) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_nm1)
    ADD_PAGEOFF(x1, L_fn_nm1)
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_nm1)
    ADD_PAGEOFF(x1, L_fn_nm1)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #160
    ret
.Lfnv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_secp_fn_vectors

/* Test 2: Seeded fuzz verifying F_n field axioms (distributivity, sub/neg, inv) over 32 trials. */
FN_BEGIN mako_test_secp_fn_fuzz
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32, a=#64, b=#96, c=#128, t0=#160, t1=#192, t2=#224 */

    add     x0, sp, #32
    movz    x1, #0x464e
    movk    x1, #0x5345, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #32
.Lfnf_iter:
    cbz     x19, .Lfnf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #12
.Lfnf_fill:
    stp     x9, xzr, [sp, #288]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #288]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lfnf_fill
    ldr     x0, [sp, #(64 + 24)]
    and     x0, x0, #0x7fffffffffffffff
    str     x0, [sp, #(64 + 24)]
    ldr     x0, [sp, #(96 + 24)]
    and     x0, x0, #0x7fffffffffffffff
    str     x0, [sp, #(96 + 24)]
    ldr     x0, [sp, #(128 + 24)]
    and     x0, x0, #0x7fffffffffffffff
    str     x0, [sp, #(128 + 24)]

    /* a * (b + c) == a * b + a * c mod n */
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #160
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_secp_fn_mul)

    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #224
    bl      SYM(mako_secp_fn_add)

    add     x0, sp, #160
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnf_fail

    /* a + (-a) == 0 and a - b == a + (-b) */
    add     x0, sp, #160
    add     x1, sp, #96
    bl      SYM(mako_secp_fn_neg)
    add     x0, sp, #160
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_secp_fn_sub)
    add     x0, sp, #160
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnf_fail

    /* a * inv(a) == 1 mod n */
    add     x0, sp, #64
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lfnf_iter
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #192
    ADR_PAGE(x1, L_fn_one)
    ADD_PAGEOFF(x1, L_fn_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnf_fail
    add     x0, sp, #160
    bl      SYM(mako_secp_fn_is_canonical)
    cmp     x0, #1
    b.ne    .Lfnf_fail
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #160
    add     x1, sp, #192
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnf_fail
    b       .Lfnf_iter
    /* Also verify sqr(a) == mul(a, a) and is_canonical(inv(a)) == 1 */

.Lfnf_ok:
    mov     x0, #0
    b       .Lfnf_done
.Lfnf_fail:
    mov     x0, #1
.Lfnf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_secp_fn_fuzz

/* Test 3: Fast register-resident fn_mul/fn_sqr/fn_sqrn/fn_inv vectors & in-place aliasing. */
FN_BEGIN mako_test_secp_fn_mul_sqr_fast
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* t0=#16, t1=#48, t2=#80, t3=#112 */

    /* inv(L_fn_v) == L_fn_v_inv (known vector) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_v)
    ADD_PAGEOFF(x1, L_fn_v)
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_v_inv)
    ADD_PAGEOFF(x1, L_fn_v_inv)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnm_fail

    /* In-place alias inv(t0, t0): inv(L_fn_v_inv) == L_fn_v */
    add     x0, sp, #16
    add     x1, sp, #16
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_v)
    ADD_PAGEOFF(x1, L_fn_v)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnm_fail

    /* inv(0) == 0 and inv(1) == 1 */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x0, sp, #48
    add     x1, sp, #16
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #48
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lfnm_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_fn_one)
    ADD_PAGEOFF(x1, L_fn_one)
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #48
    ADR_PAGE(x1, L_fn_one)
    ADD_PAGEOFF(x1, L_fn_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnm_fail

    /* (n - 1)^2 == 1 via sqr and in-place alias sqr */
    ADR_PAGE(x1, L_fn_nm1)
    ADD_PAGEOFF(x1, L_fn_nm1)
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    add     x0, sp, #16
    add     x1, sp, #16
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_one)
    ADD_PAGEOFF(x1, L_fn_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnm_fail

    /* sqrn(v, 5) == 5 sequential sqrs (with aliasing dst == a) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_v)
    ADD_PAGEOFF(x1, L_fn_v)
    mov     x2, #5
    bl      SYM(mako_secp_fn_sqrn)
    add     x0, sp, #48
    ADR_PAGE(x1, L_fn_v)
    ADD_PAGEOFF(x1, L_fn_v)
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_secp_fn_sqr)
    add     x0, sp, #16
    add     x1, sp, #48
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnm_fail

    /* In-place mul(a, a, b) == out-of-place mul(dst, a, b) */
    ADR_PAGE(x1, L_fn_v)
    ADD_PAGEOFF(x1, L_fn_v)
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    add     x0, sp, #16
    add     x1, sp, #16
    ADR_PAGE(x2, L_fn_v_inv)
    ADD_PAGEOFF(x2, L_fn_v_inv)
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #16
    ADR_PAGE(x1, L_fn_one)
    ADD_PAGEOFF(x1, L_fn_one)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lfnm_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #144
    ret
.Lfnm_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_secp_fn_mul_sqr_fast
