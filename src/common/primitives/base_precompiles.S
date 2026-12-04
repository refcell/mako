/* Base native precompile primitives (AArch64).
 * Matches base/base crates/common/{precompile-abi,precompile-storage,precompiles}:
 *   - System precompile addresses & ActivationFeature keccak256 IDs
 *   - B-20 token variant classification & deterministic address derivation
 *   - B-20 pausable feature bitmasks, version allowlists & built-in policy scopes
 *   - PolicyRegistry PackedPolicy U256 word & V3 policy ID encoding/classification
 *   - Granite/Isthmus/Jovian BN254/BLS12-381 input limits, code-presence & ERC-8056 checks. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* 5 x 32-byte padded canonical Base system precompile addresses (20B + 12B zero pad). */
.p2align 3
.globl SYM(mako_bprec_addr_tbl)
SYM(mako_bprec_addr_tbl):
    /* 0: ActivationRegistry 0x8453000000000000000000000000000000000001 */
    .byte 0x84,0x53,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01
    .zero 12
    /* 1: PolicyRegistry     0x8453000000000000000000000000000000000002 */
    .byte 0x84,0x53,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x02
    .zero 12
    /* 2: B20Factory         0xB20F000000000000000000000000000000000000 */
    .byte 0xb2,0x0f,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x00
    .zero 12
    /* 3: NonceManager       0x813000000000000000000000000000000000aa01 */
    .byte 0x81,0x30,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa,0x01
    .zero 12
    /* 4: TxContext          0x813000000000000000000000000000000000aa02 */
    .byte 0x81,0x30,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa,0x02
    .zero 12

/* 3 x 32-byte ActivationFeature keccak256 IDs. */
.p2align 3
.globl SYM(mako_bprec_act_tbl)
SYM(mako_bprec_act_tbl):
    /* 0: PolicyRegistry = keccak256("base.policy_registry") */
    .byte 0xb5,0x82,0xeb,0xae,0x03,0xf1,0x6f,0xee,0x49,0xa6,0x76,0x3f,0x78,0xdf,0x48,0x2f
    .byte 0xb1,0x1a,0xe7,0x3f,0x10,0x3e,0xd0,0xd3,0x30,0xbb,0xe5,0x56,0xaa,0x90,0xa4,0x3f
    /* 1: B20Stablecoin  = keccak256("base.b20_stablecoin") */
    .byte 0xec,0xfa,0x0d,0xef,0x2c,0x10,0x02,0x0c,0xaa,0xf6,0x5e,0x61,0x55,0xaa,0x69,0xc8
    .byte 0x4b,0x24,0x89,0x2a,0xae,0xf7,0x6e,0xea,0xc5,0x2e,0x0e,0x2b,0x3a,0x0b,0x86,0x01
    /* 2: B20Asset       = keccak256("base.b20_asset") */
    .byte 0xcd,0xcc,0x77,0x2f,0xe4,0xcb,0xdb,0x10,0x29,0xf8,0x22,0x86,0x11,0x76,0xd0,0x9e
    .byte 0x64,0x6d,0xb9,0x67,0x23,0xd4,0xc1,0xe8,0x2d,0xdf,0xde,0xb8,0x16,0x3e,0xf5,0x4c

/* 6 x 32-byte built-in B20PolicyType scope IDs. */
.p2align 3
.globl SYM(mako_bprec_scope_tbl)
SYM(mako_bprec_scope_tbl):
    /* 0: TRANSFER_SENDER_POLICY */
    .byte 0xb8,0x17,0x36,0xc8,0x75,0xab,0x81,0x9d,0xd9,0x7f,0x59,0xf2,0xa6,0x54,0x2c,0xfb
    .byte 0x73,0x1a,0xd5,0x2b,0x4a,0xe1,0x5a,0x6f,0x24,0xdf,0x2f,0xb0,0x2b,0x03,0x27,0xf5
    /* 1: TRANSFER_RECEIVER_POLICY */
    .byte 0x8a,0x4b,0x3f,0xa2,0xd8,0xb9,0x21,0x85,0x2b,0xc0,0x08,0x9c,0x6e,0xf0,0x95,0x8a
    .byte 0xa6,0x96,0x18,0x97,0xbe,0x36,0xfd,0x73,0x13,0x30,0xfe,0x2c,0xd2,0x3f,0x83,0x63
    /* 2: TRANSFER_EXECUTOR_POLICY */
    .byte 0x10,0xbe,0x51,0x73,0xaf,0xf2,0xa4,0x4e,0x74,0x8b,0xd9,0xac,0xd8,0xb1,0x9f,0xe3
    .byte 0x46,0x89,0x58,0x13,0x98,0xa9,0xdb,0x7b,0xa2,0xfb,0x67,0x1e,0x78,0x6f,0xf7,0xd8
    /* 3: MINT_RECEIVER_POLICY */
    .byte 0xa0,0xd5,0xae,0x03,0x7e,0x66,0xa0,0x91,0x19,0xac,0xf0,0x80,0xa1,0xd8,0x07,0xab
    .byte 0xb9,0xb6,0xd0,0x3b,0x6b,0x91,0x30,0xeb,0x19,0xf7,0xc1,0xe6,0xbd,0xb8,0xff,0xc8
    /* 4: SEIZE_EXEMPT_POLICY */
    .byte 0xed,0xb5,0xda,0x34,0x8c,0xfb,0x67,0xaf,0x08,0x74,0x6d,0x3a,0xfd,0x1b,0xe8,0x10
    .byte 0x34,0xb5,0x0d,0x5c,0x85,0x76,0xf3,0x1a,0xff,0x68,0x8f,0x39,0xdf,0xd5,0x40,0xed
    /* 5: SEIZE_RECEIVER_POLICY */
    .byte 0xbf,0x15,0xb1,0x9c,0xaf,0x5c,0x77,0x42,0x2c,0x03,0x8b,0xc2,0x5f,0x26,0xb8,0xb8
    .byte 0x15,0xc3,0xa1,0x4f,0x6d,0x04,0xc6,0x61,0x60,0x76,0xb8,0x1b,0xcf,0xe0,0x7b,0x3d

/* KECCAK256_EMPTY = keccak256("") */
.p2align 3
.globl SYM(mako_bprec_empty_code_hash)
SYM(mako_bprec_empty_code_hash):
    .byte 0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0
    .byte 0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70

/* FACTORY_MARKER_CODE_HASH = keccak256(0xef) */
.p2align 3
.globl SYM(mako_bprec_factory_marker_hash)
SYM(mako_bprec_factory_marker_hash):
    .byte 0x30,0x9b,0x88,0x96,0xee,0x4c,0x1f,0xf7,0xec,0x19,0x66,0x15,0x53,0x73,0xde,0xe4
    .byte 0x26,0x63,0xb6,0xb4,0x0c,0x3f,0xed,0xc7,0x0b,0xa5,0x01,0x68,0x48,0x48,0xd2,0xa3

.text

/* 1. i64 mako_bprec_address(u8 out20[20], u64 kind) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bprec_address
    cmp     x1, #MAKO_BPREC_ADDR_COUNT
    b.hs    .Lbp_addr_inv
    ADR_PAGE(x2, SYM(mako_bprec_addr_tbl))
    ADD_PAGEOFF(x2, SYM(mako_bprec_addr_tbl))
    add     x2, x2, x1, lsl #5
    ldr     x3, [x2, #0]
    ldr     x4, [x2, #8]
    ldr     w5, [x2, #16]
    str     x3, [x0, #0]
    str     x4, [x0, #8]
    str     w5, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lbp_addr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bprec_address

/* 2. i64 mako_bprec_activation_feature_id(u8 out32[32], u64 feat) -> MAKO_OK or ERR_INVALID. */
FN_BEGIN mako_bprec_activation_feature_id
    cmp     x1, #MAKO_BPREC_ACT_COUNT
    b.hs    .Lbp_act_inv
    ADR_PAGE(x2, SYM(mako_bprec_act_tbl))
    ADD_PAGEOFF(x2, SYM(mako_bprec_act_tbl))
    add     x2, x2, x1, lsl #5
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lbp_act_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bprec_activation_feature_id

/* 3. u64 mako_bprec_b20_has_prefix(const u8 addr[20]) -> 1 iff addr[0]==0xb2 && addr[1..10]==0. */
FN_BEGIN mako_bprec_b20_has_prefix
    ldrb    w1, [x0, #0]
    ldur    x2, [x0, #1]
    ldrb    w3, [x0, #9]
    sub     x1, x1, #MAKO_B20_PREFIX_BYTE
    orr     x1, x1, x2
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_bprec_b20_has_prefix

/* 4. i64 mako_bprec_b20_variant_from_addr(const u8 addr[20]) -> 0 Asset, 1 Stable, or -1. */
FN_BEGIN mako_bprec_b20_variant_from_addr
    ldrb    w1, [x0, #0]
    ldur    x2, [x0, #1]
    ldrb    w3, [x0, #9]
    sub     x1, x1, #MAKO_B20_PREFIX_BYTE
    orr     x1, x1, x2
    orr     x1, x1, x3
    cbnz    x1, .Lbp_vfa_inv
    ldrb    w4, [x0, #10]
    cmp     x4, #MAKO_B20_VARIANT_STABLECOIN
    b.hi    .Lbp_vfa_inv
    mov     x0, x4
    ret
.Lbp_vfa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bprec_b20_variant_from_addr

/* 5. i64 mako_bprec_b20_variant_feature(u64 variant) -> ActivationFeature ordinal or -1. */
FN_BEGIN mako_bprec_b20_variant_feature
    cmp     x0, #MAKO_B20_VARIANT_ASSET
    b.eq    .Lbp_vf_asset
    cmp     x0, #MAKO_B20_VARIANT_STABLECOIN
    b.eq    .Lbp_vf_stable
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lbp_vf_asset:
    mov     x0, #MAKO_BPREC_ACT_B20_ASSET
    ret
.Lbp_vf_stable:
    mov     x0, #MAKO_BPREC_ACT_B20_STABLECOIN
    ret
FN_END mako_bprec_b20_variant_feature

/* 6. i64 mako_bprec_b20_addr_from_hash(u8 out20[20], u64 disc, const u8 hash32[32])
 * Builds [0xb2, 0*9, disc, hash32[0..9]]; rejects disc > 0xff with MAKO_ERR_INVALID. */
FN_BEGIN mako_bprec_b20_addr_from_hash
    cmp     x1, #0xff
    b.hi    .Lbp_afh_inv
    ldr     x3, [x2, #0]
    ldrb    w4, [x2, #8]
    mov     w5, #MAKO_B20_PREFIX_BYTE
    strb    w5, [x0, #0]
    stur    xzr, [x0, #1]
    strb    wzr, [x0, #9]
    strb    w1, [x0, #10]
    stur    x3, [x0, #11]
    strb    w4, [x0, #19]
    mov     x0, #MAKO_OK
    ret
.Lbp_afh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bprec_b20_addr_from_hash

/* 7. i64 mako_bprec_b20_compute_addr(u8 out20[20], const u8 creator[20], u64 disc,
 *                                    const u8 salt[32])
 * Computes [0xb2, 0*9, disc, keccak256(abi.encode(creator, salt))[0..9]]. */
FN_BEGIN mako_bprec_b20_compute_addr
    cmp     x2, #0xff
    b.hi    .Lbp_ca_inv
    ldr     x4, [x1, #0]
    ldr     x5, [x1, #8]
    ldr     w6, [x1, #16]
    ldp     x7, x8, [x3, #0]
    ldp     x9, x10, [x3, #16]
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    str     xzr, [sp, #32]
    str     wzr, [sp, #40]
    stur    x4, [sp, #44]
    stur    x5, [sp, #52]
    str     w6, [sp, #60]
    stp     x7, x8, [sp, #64]
    stp     x9, x10, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldr     x3, [sp, #96]
    ldrb    w4, [sp, #104]
    mov     x0, x19
    mov     x1, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    mov     w5, #MAKO_B20_PREFIX_BYTE
    strb    w5, [x0, #0]
    stur    xzr, [x0, #1]
    strb    wzr, [x0, #9]
    strb    w1, [x0, #10]
    stur    x3, [x0, #11]
    strb    w4, [x0, #19]
    mov     x0, #MAKO_OK
    ret
.Lbp_ca_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bprec_b20_compute_addr

/* 8. u64 mako_bprec_pausable_mask(u64 feature) -> (feature < 64) ? (1 << feature) : 0. */
FN_BEGIN mako_bprec_pausable_mask
    cmp     x0, #64
    b.hs    .Lbp_pm_zero
    mov     x1, #1
    lsl     x0, x1, x0
    ret
.Lbp_pm_zero:
    mov     x0, #0
    ret
FN_END mako_bprec_pausable_mask

/* 9. u64 mako_bprec_pausable_allowed(u64 feature, u64 version)
 * V1 allows TRANSFER..BURN (0..2); V2/V3 allow TRANSFER..SEIZE (0..3). */
FN_BEGIN mako_bprec_pausable_allowed
    cmp     x1, #1
    b.eq    .Lbp_pa_v1
    cmp     x1, #2
    b.eq    .Lbp_pa_v23
    cmp     x1, #3
    b.eq    .Lbp_pa_v23
    mov     x0, #0
    ret
.Lbp_pa_v1:
    cmp     x0, #MAKO_B20_PAUSE_BURN
    cset    x0, ls
    ret
.Lbp_pa_v23:
    cmp     x0, #MAKO_B20_PAUSE_SEIZE
    cset    x0, ls
    ret
FN_END mako_bprec_pausable_allowed

/* 10. i64 mako_bprec_policy_scope_id(u8 out32[32], u64 scope) -> MAKO_OK or ERR_INVALID. */
FN_BEGIN mako_bprec_policy_scope_id
    cmp     x1, #MAKO_B20_POLICY_SCOPE_COUNT
    b.hs    .Lbp_psi_inv
    ADR_PAGE(x2, SYM(mako_bprec_scope_tbl))
    ADD_PAGEOFF(x2, SYM(mako_bprec_scope_tbl))
    add     x2, x2, x1, lsl #5
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lbp_psi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bprec_policy_scope_id

/* 11. i64 mako_bprec_policy_scope_from_id(const u8 id32[32]) -> scope 0..5 or -1. */
FN_BEGIN mako_bprec_policy_scope_from_id
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ADR_PAGE(x5, SYM(mako_bprec_scope_tbl))
    ADD_PAGEOFF(x5, SYM(mako_bprec_scope_tbl))
    ldp     x6, x7, [x5, #0]
    ldp     x8, x9, [x5, #16]
    eor     x6, x6, x1
    eor     x7, x7, x2
    eor     x8, x8, x3
    eor     x9, x9, x4
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lbp_psf_0
    ldp     x6, x7, [x5, #32]
    ldp     x8, x9, [x5, #48]
    eor     x6, x6, x1
    eor     x7, x7, x2
    eor     x8, x8, x3
    eor     x9, x9, x4
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lbp_psf_1
    ldp     x6, x7, [x5, #64]
    ldp     x8, x9, [x5, #80]
    eor     x6, x6, x1
    eor     x7, x7, x2
    eor     x8, x8, x3
    eor     x9, x9, x4
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lbp_psf_2
    ldp     x6, x7, [x5, #96]
    ldp     x8, x9, [x5, #112]
    eor     x6, x6, x1
    eor     x7, x7, x2
    eor     x8, x8, x3
    eor     x9, x9, x4
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lbp_psf_3
    ldp     x6, x7, [x5, #128]
    ldp     x8, x9, [x5, #144]
    eor     x6, x6, x1
    eor     x7, x7, x2
    eor     x8, x8, x3
    eor     x9, x9, x4
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lbp_psf_4
    ldp     x6, x7, [x5, #160]
    ldp     x8, x9, [x5, #176]
    eor     x6, x6, x1
    eor     x7, x7, x2
    eor     x8, x8, x3
    eor     x9, x9, x4
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lbp_psf_5
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lbp_psf_0:
    mov     x0, #0
    ret
.Lbp_psf_1:
    mov     x0, #1
    ret
.Lbp_psf_2:
    mov     x0, #2
    ret
.Lbp_psf_3:
    mov     x0, #3
    ret
.Lbp_psf_4:
    mov     x0, #4
    ret
.Lbp_psf_5:
    mov     x0, #5
    ret
FN_END mako_bprec_policy_scope_from_id

/* 12. void mako_bprec_packed_policy_encode(U256 *out_u256, const u8 admin[20])
 * Packs [255]=1 (exists) | [254:160]=0 | [159:0]=admin (big-endian in U256). */
FN_BEGIN mako_bprec_packed_policy_encode
    ldr     w2, [x1, #0]
    ldur    x3, [x1, #4]
    ldur    x4, [x1, #12]
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x3, x3
    rev     x4, x4
    movz    x5, #0x8000, lsl #48
    stp     x4, x3, [x0, #U256_W0]
    stp     x2, x5, [x0, #U256_W2]
    ret
FN_END mako_bprec_packed_policy_encode

/* 13. u64 mako_bprec_packed_policy_decode(u8 out_admin[20], const U256 *word_u256)
 * Extracts low-160-bit admin into out_admin and returns 1 iff bit 255 (exists) is set. */
FN_BEGIN mako_bprec_packed_policy_decode
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    lsr     x4, x4, #32
    str     w4, [x0, #0]
    stur    x3, [x0, #4]
    stur    x2, [x0, #12]
    lsr     x0, x5, #63
    ret
FN_END mako_bprec_packed_policy_decode

/* 14. i64 mako_bprec_policy_id_make(u64 *out_id, u64 policy_type, u64 counter)
 * Encodes (policy_type << 56) | counter; rejects type > 3 or counter >= 2^56. */
FN_BEGIN mako_bprec_policy_id_make
    cmp     x1, #MAKO_POL_TYPE_INTERSECT
    b.hi    .Lbp_pid_inv
    lsr     x3, x2, #56
    cbnz    x3, .Lbp_pid_ovf
    orr     x4, x2, x1, lsl #56
    str     x4, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lbp_pid_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lbp_pid_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_bprec_policy_id_make

/* 15. u64 mako_bprec_policy_id_info(u64 policy_id)
 * Branchless PolicyRegistryV3 classifier:
 *   bits[6:0] = base_type ((policy_id & ~(1<<63)) >> 56)
 *   bit 8     = is_inverted (policy_id >> 63)
 *   bit 9     = is_well_formed (base_type <= 3)
 *   bit 10    = is_composite (base_type == 2 || base_type == 3)
 *   bit 11    = is_builtin (base == 0 || base == ((1<<56)|1))
 *   bit 12    = is_valid_child (well_formed && !is_composite && !is_builtin). */
FN_BEGIN mako_bprec_policy_id_info
    lsr     x1, x0, #63
    movz    x8, #0x8000, lsl #48
    bic     x2, x0, x8
    lsr     x3, x2, #56
    cmp     x3, #MAKO_POL_TYPE_INTERSECT
    cset    x4, ls
    cmp     x3, #MAKO_POL_TYPE_UNION
    cset    x5, eq
    cmp     x3, #MAKO_POL_TYPE_INTERSECT
    cset    x6, eq
    orr     x5, x5, x6
    movz    x7, #0x0100, lsl #48
    orr     x7, x7, #1
    cmp     x2, #0
    cset    x6, eq
    cmp     x2, x7
    cset    x9, eq
    orr     x6, x6, x9
    orr     x9, x5, x6
    eor     x9, x9, #1
    and     x9, x9, x4
    orr     x0, x3, x1, lsl #8
    orr     x0, x0, x4, lsl #9
    orr     x0, x0, x5, lsl #10
    orr     x0, x0, x6, lsl #11
    orr     x0, x0, x9, lsl #12
    ret
FN_END mako_bprec_policy_id_info

/* 16. u64 mako_bprec_input_max_size(u64 kind, u64 base_upgrade)
 * Fork-enforced BN254/BLS12-381 precompile input size cap (0 if uncapped/unknown). */
FN_BEGIN mako_bprec_input_max_size
    cmp     x0, #MAKO_BPREC_CAP_BN254_PAIR
    b.eq    .Lbp_cap_bn254
    cmp     x0, #MAKO_BPREC_CAP_BLS_G1_MSM
    b.eq    .Lbp_cap_g1
    cmp     x0, #MAKO_BPREC_CAP_BLS_G2_MSM
    b.eq    .Lbp_cap_g2
    cmp     x0, #MAKO_BPREC_CAP_BLS_PAIRING
    b.eq    .Lbp_cap_pair
    mov     x0, #0
    ret
.Lbp_cap_bn254:
    cmp     x1, #MAKO_UPG_JOVIAN
    b.hs    .Lbp_bn254_j
    cmp     x1, #MAKO_UPG_GRANITE
    b.lo    .Lbp_cap_zero
    movz    x0, #0xb82f
    movk    x0, #0x1, lsl #16       /* 112687 */
    ret
.Lbp_bn254_j:
    movz    x0, #0x4040
    movk    x0, #0x1, lsl #16       /* 81984 */
    ret
.Lbp_cap_g1:
    cmp     x1, #MAKO_UPG_JOVIAN
    b.hs    .Lbp_g1_j
    cmp     x1, #MAKO_UPG_ISTHMUS
    b.lo    .Lbp_cap_zero
    movz    x0, #0xd6e0
    movk    x0, #0x7, lsl #16       /* 513760 */
    ret
.Lbp_g1_j:
    movz    x0, #0x68c0
    movk    x0, #0x4, lsl #16       /* 288960 */
    ret
.Lbp_cap_g2:
    cmp     x1, #MAKO_UPG_JOVIAN
    b.hs    .Lbp_g2_j
    cmp     x1, #MAKO_UPG_ISTHMUS
    b.lo    .Lbp_cap_zero
    movz    x0, #0x7400
    movk    x0, #0x7, lsl #16       /* 488448 */
    ret
.Lbp_g2_j:
    movz    x0, #0x4100
    movk    x0, #0x4, lsl #16       /* 278784 */
    ret
.Lbp_cap_pair:
    cmp     x1, #MAKO_UPG_JOVIAN
    b.hs    .Lbp_pair_j
    cmp     x1, #MAKO_UPG_ISTHMUS
    b.lo    .Lbp_cap_zero
    movz    x0, #0x9600
    movk    x0, #0x3, lsl #16       /* 235008 */
    ret
.Lbp_pair_j:
    movz    x0, #0x6400
    movk    x0, #0x2, lsl #16       /* 156672 */
    ret
.Lbp_cap_zero:
    mov     x0, #0
    ret
FN_END mako_bprec_input_max_size

/* 17. i64 mako_bprec_validate_code_presence(const u8 expected_hash[32], u64 code_len)
 * Checks (expected_hash == 0^32 || expected_hash == KECCAK256_EMPTY) == (code_len == 0). */
FN_BEGIN mako_bprec_validate_code_presence
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    orr     x6, x2, x3
    orr     x7, x4, x5
    orr     x6, x6, x7
    cmp     x6, #0
    cset    x6, eq                  /* is_zero */
    ADR_PAGE(x8, SYM(mako_bprec_empty_code_hash))
    ADD_PAGEOFF(x8, SYM(mako_bprec_empty_code_hash))
    ldp     x9, x10, [x8, #0]
    ldp     x11, x12, [x8, #16]
    eor     x9, x9, x2
    eor     x10, x10, x3
    eor     x11, x11, x4
    eor     x12, x12, x5
    orr     x9, x9, x10
    orr     x11, x11, x12
    orr     x9, x9, x11
    cmp     x9, #0
    cset    x7, eq                  /* is_keccak_empty */
    orr     x6, x6, x7              /* expected_empty */
    cmp     x1, #0
    cset    x8, eq                  /* code_empty */
    cmp     x6, x8
    mov     x9, #MAKO_ERR_INVALID
    csel    x0, xzr, x9, eq
    ret
FN_END mako_bprec_validate_code_presence

/* 18. u64 mako_bprec_is_factory_marker_hash(const u8 code_hash[32])
 * Returns 1 iff code_hash == keccak256(0xef), else 0. */
FN_BEGIN mako_bprec_is_factory_marker_hash
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ADR_PAGE(x5, SYM(mako_bprec_factory_marker_hash))
    ADD_PAGEOFF(x5, SYM(mako_bprec_factory_marker_hash))
    ldp     x6, x7, [x5, #0]
    ldp     x8, x9, [x5, #16]
    eor     x1, x1, x6
    eor     x2, x2, x7
    eor     x3, x3, x8
    eor     x4, x4, x9
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_bprec_is_factory_marker_hash

/* 19. u64 mako_bprec_storage_features(u64 base_upgrade)
 * Matches UpgradeGatedStorageFeatures::from_upgrade: Cobalt (1) for >= Cobalt, else 0. */
FN_BEGIN mako_bprec_storage_features
    cmp     x0, #MAKO_UPG_COBALT
    cset    x0, hs
    ret
FN_END mako_bprec_storage_features

/* 20. u64 mako_bprec_asset_supports_interface(u64 iface_id, u64 version)
 * For version >= 2, returns 1 iff iface_id is ERC-165 or one of the 4 ERC-8056 IDs. */
FN_BEGIN mako_bprec_asset_supports_interface
    cmp     x1, #2
    b.lo    .Lbp_asi_no
    movz    x2, #0xc9a7
    movk    x2, #0x01ff, lsl #16    /* ERC165_INTERFACE_ID = 0x01ffc9a7 */
    cmp     x0, x2
    b.eq    .Lbp_asi_yes
    movz    x2, #0xf13d
    movk    x2, #0xa60b, lsl #16    /* IScaledUIAmount = 0xa60bf13d */
    cmp     x0, x2
    b.eq    .Lbp_asi_yes
    movz    x2, #0x7648
    movk    x2, #0x4bd2, lsl #16    /* IScaledUIAmountNewUIMultiplier = 0x4bd27648 */
    cmp     x0, x2
    b.eq    .Lbp_asi_yes
    movz    x2, #0xfd71
    movk    x2, #0xd890, lsl #16    /* IScaledUIAmountBalances = 0xd890fd71 */
    cmp     x0, x2
    b.eq    .Lbp_asi_yes
    movz    x2, #0x4fc3
    movk    x2, #0x5785, lsl #16    /* IScaledUIAmountConversion = 0x57854fc3 */
    cmp     x0, x2
    b.eq    .Lbp_asi_yes
.Lbp_asi_no:
    mov     x0, #0
    ret
.Lbp_asi_yes:
    mov     x0, #1
    ret
FN_END mako_bprec_asset_supports_interface
