/* EVM precompile classifier, exact Cancun/Prague/Base gas schedules (0x01..0x11, 0x100),
 * native verified SHA256/RIPEMD160/IDENTITY/MODEXP256/BLAKE2F execution, and dispatcher. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
.p2align 1
/* Official EIP-2537 BLS12-381 G1 MSM discount table (128 u16 entries). */
L_bls_g1_disc:
    .hword 1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677
    .hword  673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627
    .hword  625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598
    .hword  596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576
    .hword  575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559
    .hword  558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544
    .hword  543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531
    .hword  530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519

.p2align 1
/* Official EIP-2537 BLS12-381 G2 MSM discount table (128 u16 entries). */
L_bls_g2_disc:
    .hword 1000,1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717
    .hword  711, 704, 699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646
    .hword  643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607
    .hword  606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582
    .hword  580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562
    .hword  561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548, 547
    .hword  546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535
    .hword  534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524

/* u64 mako_evm_precompile_id(const u8 addr[20], u64 spec_id) -> precompile id or 0. */
FN_BEGIN mako_evm_precompile_id
    ldp     x2, x3, [x0, #0]
    ldrh    w4, [x0, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lpcid_none

    ldrb    w2, [x0, #18]
    ldrb    w3, [x0, #19]
    orr     x2, x3, x2, lsl #8

    cbz     x2, .Lpcid_none
    cmp     x2, #0x09
    b.ls    .Lpcid_ok
    cmp     x2, #0x0A
    b.eq    .Lpcid_kzg
    cmp     x2, #0x11
    b.ls    .Lpcid_bls
    cmp     x2, #0x100
    b.eq    .Lpcid_p256
    b       .Lpcid_none

.Lpcid_kzg:
    cmp     x1, #EVM_SPEC_ECOTONE
    b.hs    .Lpcid_ok
    b       .Lpcid_none
.Lpcid_bls:
    cmp     x1, #EVM_SPEC_ISTHMUS
    b.hs    .Lpcid_ok
    b       .Lpcid_none
.Lpcid_p256:
    cmp     x1, #EVM_SPEC_FJORD
    b.hs    .Lpcid_ok
.Lpcid_none:
    mov     x0, #0
    ret
.Lpcid_ok:
    mov     x0, x2
    ret
FN_END mako_evm_precompile_id

/* i64 mako_evm_precompile_word_gas(u64 in_len, u64 base, u64 per_word, u64 *gas_out).
 * Computes base + per_word * ceil(in_len / 32), overflow-checked (per_word <= 256). */
FN_BEGIN mako_evm_precompile_word_gas
    lsr     x4, x0, #52                      // in_len >= 2^52 (4 PiB) -> OOG
    cbnz    x4, .Lwg_oog
    add     x4, x0, #31
    lsr     x4, x4, #5
    mul     x4, x4, x2
    adds    x4, x4, x1
    b.cs    .Lwg_oog
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lwg_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_precompile_word_gas

/* i64 mako_evm_precompile_bn_pair_gas(u64 spec_id, u64 in_len, u64 *gas_out).
 * EIP-1108 BN254 pairing gas + Base Granite (112687) & Jovian (81984) input caps. */
FN_BEGIN mako_evm_precompile_bn_pair_gas
    cmp     x0, #EVM_SPEC_GRANITE
    b.lo    .Lbnp_div
    movz    x4, #0xB82F
    movk    x4, #0x0001, lsl #16             // Granite 112687
    movz    x5, #0x4040
    movk    x5, #0x0001, lsl #16             // Jovian 81984
    cmp     x0, #EVM_SPEC_JOVIAN
    csel    x4, x5, x4, hs
    cmp     x1, x4
    b.hi    .Lbnp_err
.Lbnp_div:
    lsr     x4, x1, #46                      // > 64 TiB -> OOG before 34000*k can overflow
    cbnz    x4, .Lbnp_oog
    mov     x4, #192
    udiv    x5, x1, x4
    msub    x6, x5, x4, x1
    cbnz    x6, .Lbnp_err
    movz    x4, #34000
    mul     x5, x5, x4
    movz    x6, #45000
    add     x5, x5, x6
    str     x5, [x2]
    mov     x0, #MAKO_OK
    ret
.Lbnp_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
.Lbnp_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_precompile_bn_pair_gas

/* i64 mako_evm_precompile_bls_msm_gas(u64 is_g2, u64 spec_id, u64 in_len, u64 *gas_out).
 * Unified EIP-2537 G1MSM (0x0C) & G2MSM (0x0E) gas with Isthmus/Jovian input limits. */
FN_BEGIN mako_evm_precompile_bls_msm_gas
    cbz     x2, .Lbm_err
    cbnz    x0, .Lbm_g2_cfg
    movz    x4, #0xD6E0
    movk    x4, #0x0007, lsl #16             // Isthmus G1 513760
    movz    x5, #0x68C0
    movk    x5, #0x0004, lsl #16             // Jovian G1 288960
    mov     x6, #160                         // pair_len
    ADR_PAGE(x8, L_bls_g1_disc)
    ADD_PAGEOFF(x8, L_bls_g1_disc)
    b       .Lbm_run
.Lbm_g2_cfg:
    movz    x4, #0x7400
    movk    x4, #0x0007, lsl #16             // Isthmus G2 488448
    movz    x5, #0x4100
    movk    x5, #0x0004, lsl #16             // Jovian G2 278784
    mov     x6, #288                         // pair_len
    ADR_PAGE(x8, L_bls_g2_disc)
    ADD_PAGEOFF(x8, L_bls_g2_disc)
.Lbm_run:
    cmp     x1, #EVM_SPEC_JOVIAN
    csel    x4, x5, x4, hs
    cmp     x2, x4
    b.hi    .Lbm_err
    udiv    x7, x2, x6
    msub    x9, x7, x6, x2
    cbnz    x9, .Lbm_err
    mov     x9, #128
    cmp     x7, x9
    csel    x9, x9, x7, hi
    sub     x9, x9, #1
    ldrh    w10, [x8, x9, lsl #1]            // discount
    mul     x4, x7, x10                      // k * discount
    cbnz    x0, .Lbm_g2_mul
    mov     x5, #12                          // (12000 * k * d) / 1000
    mul     x4, x4, x5
    b       .Lbm_ok
.Lbm_g2_mul:
    mov     x5, #45                          // (22500 * k * d) / 1000 == (45 * k * d) / 2
    mul     x4, x4, x5
    lsr     x4, x4, #1
.Lbm_ok:
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lbm_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_precompile_bls_msm_gas

/* i64 mako_evm_precompile_bls_gas(u64 id, u64 spec_id, u64 in_len, u64 *gas_out).
 * Exact EIP-2537 gas formulas + Base Isthmus / Jovian limits (0x0B..0x11). */
FN_BEGIN mako_evm_precompile_bls_gas
    cmp     x0, #0x0B
    b.eq    .Lbls_g1add
    cmp     x0, #0x0C
    b.eq    .Lbls_g1msm
    cmp     x0, #0x0D
    b.eq    .Lbls_g2add
    cmp     x0, #0x0E
    b.eq    .Lbls_g2msm
    cmp     x0, #0x0F
    b.eq    .Lbls_pair
    cmp     x0, #0x10
    b.eq    .Lbls_map1
    cmp     x0, #0x11
    b.eq    .Lbls_map2
    b       .Lbls_err

.Lbls_g1add:
    cmp     x2, #256
    b.ne    .Lbls_err
    mov     x4, #375
    b       .Lbls_ok
.Lbls_g2add:
    cmp     x2, #512
    b.ne    .Lbls_err
    mov     x4, #600
    b       .Lbls_ok
.Lbls_map1:
    cmp     x2, #64
    b.ne    .Lbls_err
    mov     x4, #5500
    b       .Lbls_ok
.Lbls_map2:
    cmp     x2, #128
    b.ne    .Lbls_err
    mov     x4, #23800
    b       .Lbls_ok
.Lbls_g1msm:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #0
    bl      SYM(mako_evm_precompile_bls_msm_gas)
    ldp     x29, x30, [sp], #16
    ret
.Lbls_g2msm:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #1
    bl      SYM(mako_evm_precompile_bls_msm_gas)
    ldp     x29, x30, [sp], #16
    ret
.Lbls_pair:
    cbz     x2, .Lbls_err
    movz    x5, #0x9600
    movk    x5, #0x0003, lsl #16             // Isthmus max 235008
    movz    x6, #0x6400
    movk    x6, #0x0002, lsl #16             // Jovian max 156672
    cmp     x1, #EVM_SPEC_JOVIAN
    csel    x5, x6, x5, hs
    cmp     x2, x5
    b.hi    .Lbls_err
    mov     x5, #384
    udiv    x6, x2, x5
    msub    x7, x6, x5, x2
    cbnz    x7, .Lbls_err
    movz    x8, #32600
    movz    x9, #37700
    madd    x4, x6, x8, x9
.Lbls_ok:
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lbls_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_precompile_bls_gas

/* i64 mako_evm_modexp_read_u64(const u8 *in, u64 in_len, u64 off, u64 *val_out). */
FN_BEGIN mako_evm_modexp_read_u64
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x3
    mov     x3, x2
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #32
    mov     x4, #32
    bl      SYM(mako_evm_copy_padded)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_u256_from_be)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Lmru_ovf
    mov     x1, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lmru_ovf:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_evm_modexp_read_u64

/* u64 mako_evm_modexp_iter_count(u64 spec_id, const u8 *in, u64 in_len, u64 blen, u64 elen). */
FN_BEGIN mako_evm_modexp_iter_count
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x4
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    cbz     x20, .Lmic_one
    mov     x5, #32
    cmp     x20, x5
    csel    x5, x5, x20, hi
    mov     x6, #32
    sub     x6, x6, x5
    add     x0, sp, #32
    add     x0, x0, x6
    adds    x3, x3, #96
    csel    x3, x2, x3, cs
    mov     x4, x5
    bl      SYM(mako_evm_copy_padded)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #64
    bl      SYM(mako_evm_u256_clz)
    mov     x2, #256
    sub     x2, x2, x0
    subs    x2, x2, #1
    csel    x2, xzr, x2, lo
    cmp     x20, #32
    b.ls    .Lmic_clamp
    sub     x3, x20, #32
    lsr     x6, x3, #58
    cbnz    x6, .Lmic_sat
    mov     x4, #8
    mov     x5, #16
    cmp     x19, #EVM_SPEC_AZUL
    csel    x4, x5, x4, hs
    mul     x3, x3, x4
    add     x2, x2, x3
.Lmic_clamp:
    mov     x3, #1
    cmp     x2, #0
    csel    x0, x3, x2, eq
    b       .Lmic_done
.Lmic_sat:
    mvn     x0, xzr
    b       .Lmic_done
.Lmic_one:
    mov     x0, #1
.Lmic_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_modexp_iter_count

/* i64 mako_evm_modexp_calc_gas(u64 spec_id, u64 max_len, u64 iter_cnt, u64 *gas_out).
 * Computes EIP-2565 (pre-Azul) or EIP-7883 (Azul+) ModExp gas, overflow-safe. */
FN_BEGIN mako_evm_modexp_calc_gas
    lsr     x5, x1, #20                      // max_len >= 1 MiB -> gas > 2^33 -> OOG
    cbnz    x5, .Lmcg_oog
    add     x4, x1, #7
    lsr     x4, x4, #3                       // words <= 2^17 -> words^2 <= 2^34
    mul     x4, x4, x4
    cmp     x0, #EVM_SPEC_AZUL
    b.lo    .Lmcg_pre_azul
    lsr     x5, x2, #27                      // Azul: iter_cnt >= 2^27 -> OOG (max<=16127)
    cbnz    x5, .Lmcg_oog
    lsl     x4, x4, #1                       // 2 * words^2 <= 2^35; * iter_cnt < 2^62
    mov     x5, #16
    cmp     x1, #32
    csel    x4, x5, x4, ls
    mul     x4, x4, x2
    mov     x5, #500
    cmp     x4, x5
    csel    x4, x5, x4, lo
    b       .Lmcg_ok
.Lmcg_pre_azul:
    lsr     x5, x1, #15                      // mlen < 32768 -> w2 <= 2^24
    cbnz    x5, .Lmcg_pre_wide
    lsr     x5, x2, #39                      // w2 <= 2^24, iter < 2^39 -> w2*iter < 2^63
    cbnz    x5, .Lmcg_oog
    b       .Lmcg_pre_mul
.Lmcg_pre_wide:
    lsr     x5, x2, #29                      // w2 <= 2^34, iter < 2^29 -> w2*iter < 2^63
    cbnz    x5, .Lmcg_oog
.Lmcg_pre_mul:
    mul     x4, x4, x2
    mov     x5, #3
    udiv    x4, x4, x5
    mov     x5, #200
    cmp     x4, x5
    csel    x4, x5, x4, lo
.Lmcg_ok:
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lmcg_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_modexp_calc_gas

/* i64 mako_evm_modexp_check_lens(u64 spec_id, u64 b_len, u64 e_len, u64 m_len).
 * Enforces EIP-7823 (Azul+: <= 1024) or pre-Azul < 2^31 length caps. */
FN_BEGIN mako_evm_modexp_check_lens
    cmp     x0, #EVM_SPEC_AZUL
    b.lo    .Lmcl_pre
    cmp     x1, #1024
    b.hi    .Lmcl_inv
    cmp     x2, #1024
    b.hi    .Lmcl_inv
    cmp     x3, #1024
    b.hi    .Lmcl_inv
    mov     x0, #MAKO_OK
    ret
.Lmcl_pre:
    orr     x4, x1, x2
    orr     x4, x4, x3
    lsr     x4, x4, #31
    cbnz    x4, .Lmcl_oog
    mov     x0, #MAKO_OK
    ret
.Lmcl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmcl_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_modexp_check_lens

/* i64 mako_evm_precompile_modexp_gas(u64 spec_id, const u8 *in, u64 in_len, u64 *gas_out). */
FN_BEGIN mako_evm_precompile_modexp_gas
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, #0
    add     x3, sp, #64
    bl      SYM(mako_evm_modexp_read_u64)
    cbnz    x0, .Lmg_oog
    mov     x0, x20
    mov     x1, x21
    mov     x2, #64
    add     x3, sp, #80
    bl      SYM(mako_evm_modexp_read_u64)
    cbnz    x0, .Lmg_oog
    ldr     x23, [sp, #64]
    ldr     x5, [sp, #80]
    cmp     x19, #EVM_SPEC_AZUL
    b.hs    .Lmg_read_exp
    orr     x6, x23, x5
    cbz     x6, .Lmg_zero                    // EIP-2565: base==0 && mod==0 -> 200 gas
.Lmg_read_exp:
    mov     x0, x20
    mov     x1, x21
    mov     x2, #32
    add     x3, sp, #72
    bl      SYM(mako_evm_modexp_read_u64)
    cbnz    x0, .Lmg_oog
    ldr     x24, [sp, #72]
    ldr     x5, [sp, #80]
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, x5
    bl      SYM(mako_evm_modexp_check_lens)
    cbnz    x0, .Lmg_epilog
    ldr     x5, [sp, #80]
.Lmg_calc:
    orr     x6, x23, x5
    cbnz    x6, .Lmg_nonzero
.Lmg_zero:
    mov     x7, #200
    mov     x8, #500
    cmp     x19, #EVM_SPEC_AZUL
    csel    x4, x8, x7, hs
    mov     x1, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x4, [x1]
    mov     x0, #MAKO_OK
    ret
.Lmg_nonzero:
    cmp     x23, x5
    csel    x6, x23, x5, hi
    str     x6, [sp, #88]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_evm_modexp_iter_count)
    mov     x2, x0
    mov     x0, x19
    ldr     x1, [sp, #88]
    mov     x3, x22
    bl      SYM(mako_evm_modexp_calc_gas)
    b       .Lmg_epilog
.Lmg_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lmg_epilog:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_precompile_modexp_gas

/* u64 mako_evm_precompile_fixed_gas(u64 id, u64 spec_id) -> fixed gas or 0 if dynamic. */
FN_BEGIN mako_evm_precompile_fixed_gas
    cmp     x0, #0x01
    b.eq    .Lfg_ecrec
    cmp     x0, #0x06
    b.eq    .Lfg_bnadd
    cmp     x0, #0x07
    b.eq    .Lfg_bnmul
    cmp     x0, #0x0A
    b.eq    .Lfg_kzg
    cmp     x0, #0x100
    b.eq    .Lfg_p256
    mov     x0, #0
    ret
.Lfg_ecrec:
    mov     x0, #3000
    ret
.Lfg_bnadd:
    mov     x0, #150
    ret
.Lfg_bnmul:
    mov     x0, #6000
    ret
.Lfg_kzg:
    movz    x0, #50000
    ret
.Lfg_p256:
    mov     x2, #3450
    mov     x3, #6900
    cmp     x1, #EVM_SPEC_AZUL
    csel    x0, x3, x2, hs
    ret
FN_END mako_evm_precompile_fixed_gas

/* i64 mako_evm_precompile_gas(u64 id, u64 spec_id, const u8 *in, u64 in_len, u64 *gas_out). */
FN_BEGIN mako_evm_precompile_gas
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_evm_precompile_fixed_gas)
    cbnz    x0, .Lpg_store_fixed
    cmp     x19, #0x02
    b.eq    .Lpg_sha256
    cmp     x19, #0x03
    b.eq    .Lpg_ripemd
    cmp     x19, #0x04
    b.eq    .Lpg_id
    cmp     x19, #0x05
    b.eq    .Lpg_modexp
    cmp     x19, #0x08
    b.eq    .Lpg_bn_pair
    cmp     x19, #0x09
    b.eq    .Lpg_blake2f
    sub     x5, x19, #0x0B
    cmp     x5, #7
    b.lo    .Lpg_bls
.Lpg_err:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lpg_ret
.Lpg_sha256:
    mov     x1, #60
    mov     x2, #12
    b       .Lpg_word_call
.Lpg_ripemd:
    mov     x1, #600
    mov     x2, #120
    b       .Lpg_word_call
.Lpg_id:
    mov     x1, #15
    mov     x2, #3
.Lpg_word_call:
    mov     x0, x22
    mov     x3, x23
    bl      SYM(mako_evm_precompile_word_gas)
    b       .Lpg_ret
.Lpg_modexp:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_evm_precompile_modexp_gas)
    b       .Lpg_ret
.Lpg_bn_pair:
    mov     x0, x20
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_evm_precompile_bn_pair_gas)
    b       .Lpg_ret
.Lpg_blake2f:
    cmp     x22, #213
    b.ne    .Lpg_err
    ldrb    w6, [x21, #212]
    cmp     w6, #1
    b.hi    .Lpg_err
    ldr     w0, [x21, #0]
    rev     w0, w0
    b       .Lpg_store_fixed
.Lpg_bls:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_evm_precompile_bls_gas)
.Lpg_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lpg_store_fixed:
    mov     x1, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x0, [x1]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_precompile_gas

/* void mako_evm_u256_powmod(U256 *dst, const U256 *base, const U256 *exp, const U256 *mod).
 * Computes base^exp mod mod (returns 0 if mod == 0 or mod == 1; 0^0 mod m == 1 % m). */
FN_BEGIN mako_evm_u256_powmod
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // dst
    mov     x20, x1                          // base
    mov     x21, x2                          // exp
    mov     x22, x3                          // mod
    /* res=[sp,#64..95], cur=[sp,#96..127], one=[sp,#128..159] */

    mov     x0, x22
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpm_zero

    mov     x4, #1
    stp     x4, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #64
    add     x1, sp, #128
    add     x2, sp, #128
    mov     x3, x22
    bl      SYM(mako_evm_u256_mulmod)        // res = 1 % mod

    add     x0, sp, #96
    mov     x1, x20
    add     x2, sp, #128
    mov     x3, x22
    bl      SYM(mako_evm_u256_mulmod)        // cur = base % mod

    mov     x0, x21
    bl      SYM(mako_evm_u256_clz)
    mov     x4, #256
    sub     x23, x4, x0                      // nbits in [0, 256]
    mov     x24, #0
.Lpm_loop:
    cmp     x24, x23
    b.hs    .Lpm_copy_out
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_evm_u256_get_bit)
    cbz     x0, .Lpm_sq
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    mov     x3, x22
    bl      SYM(mako_evm_u256_mulmod)
    ldp     x4, x5, [sp, #128]
    ldp     x6, x7, [sp, #144]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
.Lpm_sq:
    add     x0, sp, #128
    add     x1, sp, #96
    add     x2, sp, #96
    mov     x3, x22
    bl      SYM(mako_evm_u256_mulmod)
    ldp     x4, x5, [sp, #128]
    ldp     x6, x7, [sp, #144]
    stp     x4, x5, [sp, #96]
    stp     x6, x7, [sp, #112]
    add     x24, x24, #1
    b       .Lpm_loop

.Lpm_copy_out:
    ldp     x4, x5, [sp, #64]
    ldp     x6, x7, [sp, #80]
    mov     x0, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    stp     x4, x5, [x0, #0]
    stp     x6, x7, [x0, #16]
    ret

.Lpm_zero:
    mov     x0, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret
FN_END mako_evm_u256_powmod

/* i64 mako_evm_precompile_ecrecover(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native EVM precompile 0x01: pads input to 128B, calls mako_secp_ecrecover_precompile. */
FN_BEGIN mako_evm_precompile_ecrecover
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // req
    mov     x20, x1                          // out_len_out
    /* in128=[sp,#32..159] */
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, #32
    b.lo    .Lpec_bounds
    add     x0, sp, #32
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    mov     x3, #0
    mov     x4, #128
    bl      SYM(mako_evm_copy_padded)
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    add     x1, sp, #32
    bl      SYM(mako_secp_ecrecover_precompile)
    mov     x2, #32
    cmp     x0, #0
    csel    x1, x2, xzr, ne                  // recovered ? 32 : 0
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpec_bounds:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_evm_precompile_ecrecover

/* i64 mako_evm_precompile_bn254_g1(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native EIP-196 precompiles 0x06 (ECADD) and 0x07 (ECMUL). */
FN_BEGIN mako_evm_precompile_bn254_g1
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // req
    mov     x20, x1                          // out_len_out
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, #64
    b.lo    .Lpbn_bounds
    ldr     x3, [x19, #EVM_PC_ID]
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    cmp     x3, #0x06
    b.ne    .Lpbn_mul
    bl      SYM(mako_bn254_ecadd_precompile)
    b       .Lpbn_chk
.Lpbn_mul:
    bl      SYM(mako_bn254_ecmul_precompile)
.Lpbn_chk:
    cbnz    x0, .Lpbn_done
    mov     x1, #64
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpbn_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpbn_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_precompile_bn254_g1

/* i64 mako_evm_precompile_pair_bls(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native EIP-197 0x08 (BN254 pairing) and EIP-2537 0x0b/0x0c (BLS12-381 G1ADD/G1MSM). */
FN_BEGIN mako_evm_precompile_pair_bls
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // req
    mov     x20, x1                          // out_len_out
    ldr     x3, [x19, #EVM_PC_ID]
    mov     x21, #128                        // default out_len for BLS G1 (0x0b/0x0c)
    mov     x4, #32
    cmp     x3, #0x08
    csel    x21, x4, x21, eq                 // 32B for BN254 pairing (0x08)
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, x21
    b.lo    .Lppb_bounds
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    cmp     x3, #0x08
    b.eq    .Lppb_pair
    cmp     x3, #0x0b
    b.eq    .Lppb_g1add
    bl      SYM(mako_bls_g1msm_precompile)
    b       .Lppb_chk
.Lppb_pair:
    bl      SYM(mako_bn254_ecpairing_precompile)
    b       .Lppb_chk
.Lppb_g1add:
    bl      SYM(mako_bls_g1add_precompile)
.Lppb_chk:
    cbnz    x0, .Lppb_done
    mov     x1, x21
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lppb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lppb_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_precompile_pair_bls

/* i64 mako_evm_precompile_kzg_g2(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native EIP-4844 0x0a (KZG) and EIP-2537 0x0d..0x0f (BLS12-381 G2ADD/G2MSM/PAIRING). */
FN_BEGIN mako_evm_precompile_kzg_g2
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // req
    mov     x20, x1                          // out_len_out
    ldr     x3, [x19, #EVM_PC_ID]
    mov     x21, #256                        // default out_len for BLS G2 (0x0d/0x0e)
    mov     x4, #64
    cmp     x3, #0x0a
    csel    x21, x4, x21, eq                 // 64B for EIP-4844 KZG (0x0a)
    mov     x4, #32
    cmp     x3, #0x0f
    csel    x21, x4, x21, eq                 // 32B for BLS pairing (0x0f)
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, x21
    b.lo    .Lpkg_bounds
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    cmp     x3, #0x0a
    b.eq    .Lpkg_kzg
    cmp     x3, #0x0d
    b.eq    .Lpkg_g2add
    cmp     x3, #0x0e
    b.eq    .Lpkg_g2msm
    bl      SYM(mako_bls_pairing_precompile)
    b       .Lpkg_chk
.Lpkg_kzg:
    bl      SYM(mako_kzg_point_eval_precompile)
    b       .Lpkg_chk
.Lpkg_g2add:
    bl      SYM(mako_bls_g2add_precompile)
    b       .Lpkg_chk
.Lpkg_g2msm:
    bl      SYM(mako_bls_g2msm_precompile)
.Lpkg_chk:
    cbnz    x0, .Lpkg_done
    mov     x1, x21
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpkg_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpkg_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_precompile_kzg_g2

/* i64 mako_evm_precompile_bls_map(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native EIP-2537 0x10 (MAP_FP_TO_G1, 128B out) and 0x11 (MAP_FP2_TO_G2, 256B out). */
FN_BEGIN mako_evm_precompile_bls_map
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // req
    mov     x20, x1                          // out_len_out
    ldr     x3, [x19, #EVM_PC_ID]
    mov     x21, #128                        // 128B for MAP_FP_TO_G1 (0x10)
    mov     x4, #256                         // 256B for MAP_FP2_TO_G2 (0x11)
    cmp     x3, #0x11
    csel    x21, x4, x21, eq
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, x21
    b.lo    .Lpbm_bounds
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    cmp     x3, #0x11
    b.eq    .Lpbm_g2
    bl      SYM(mako_bls_map_fp_to_g1_precompile)
    b       .Lpbm_chk
.Lpbm_g2:
    bl      SYM(mako_bls_map_fp2_to_g2_precompile)
.Lpbm_chk:
    cbnz    x0, .Lpbm_done
    mov     x1, x21
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpbm_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpbm_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_precompile_bls_map

/* i64 mako_evm_precompile_p256(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native RIP-7212 / EIP-7951 P256VERIFY (0x100): returns 32B (0..01) or 0B. */
FN_BEGIN mako_evm_precompile_p256
    ldr     x2, [x0, #EVM_PC_OUT_CAP]
    cmp     x2, #32
    b.lo    .Lpp_bounds
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x2, [x0, #EVM_PC_IN_PTR]
    ldr     x3, [x0, #EVM_PC_IN_LEN]
    ldr     x0, [x0, #EVM_PC_OUT_PTR]
    bl      SYM(mako_p256_verify_precompile)
    ldp     x29, x30, [sp], #16
    ret
.Lpp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_evm_precompile_p256

/* void mako_evm_modexp_load_u256(U256 *dst, const u8 *in, u64 in_len, u64 off, u64 n).
 * Reads n <= 32 BE bytes from in[off..] (right-zero-padded past in_len) into LE U256. */
FN_BEGIN mako_evm_modexp_load_u256
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                          // dst
    /* be=[sp,#32..63] */
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    cbz     x4, .Lmlu_conv
    mov     x5, #32
    sub     x5, x5, x4                       // right-align inside 32B BE buf
    add     x0, sp, #32
    add     x0, x0, x5
    bl      SYM(mako_evm_copy_padded)
.Lmlu_conv:
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_u256_from_be)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_modexp_load_u256

/* i64 mako_evm_modexp_read_lens(const u8 *in, u64 in_len, u64 lens_out[3]) -> OK/OVF. */
FN_BEGIN mako_evm_modexp_read_lens
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x2, #0
    mov     x3, x21
    bl      SYM(mako_evm_modexp_read_u64)
    cbnz    x0, .Lmrl_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    add     x3, x21, #8
    bl      SYM(mako_evm_modexp_read_u64)
    cbnz    x0, .Lmrl_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, #64
    add     x3, x21, #16
    bl      SYM(mako_evm_modexp_read_u64)
.Lmrl_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_modexp_read_lens

/* i64 mako_evm_precompile_modexp256(const EvmPrecompileReq *req, u64 *out_len_out).
 * Native EVM precompile 0x05 for base/exp/mod <= 32 bytes; returns UNSUPPORTED if >32B. */
FN_BEGIN mako_evm_precompile_modexp256
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // req
    mov     x20, x1                          // out_len_out
    /* lens=[sp,#64..87], base=[sp,#96], exp=[sp,#128], mod=[sp,#160], res=[sp,#192], be=[sp,#96] */
    ldr     x0, [x19, #EVM_PC_IN_PTR]
    ldr     x1, [x19, #EVM_PC_IN_LEN]
    add     x2, sp, #64
    bl      SYM(mako_evm_modexp_read_lens)
    cbnz    x0, .Lpm2_unsup
    ldp     x21, x22, [sp, #64]              // blen, elen
    ldr     x23, [sp, #80]                   // mlen
    cbz     x23, .Lpm2_empty
    cmp     x21, #32
    b.hi    .Lpm2_unsup
    cmp     x22, #32
    b.hi    .Lpm2_unsup
    cmp     x23, #32
    b.hi    .Lpm2_unsup
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, x23
    b.lo    .Lpm2_bounds
    add     x0, sp, #96
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    mov     x3, #96
    mov     x4, x21
    bl      SYM(mako_evm_modexp_load_u256)
    add     x0, sp, #128
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    add     x3, x21, #96
    mov     x4, x22
    bl      SYM(mako_evm_modexp_load_u256)
    add     x0, sp, #160
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    add     x3, x21, x22
    add     x3, x3, #96
    mov     x4, x23
    bl      SYM(mako_evm_modexp_load_u256)
    add     x0, sp, #192
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #160
    bl      SYM(mako_evm_u256_powmod)
    add     x0, sp, #96
    add     x1, sp, #192
    bl      SYM(mako_u256_to_be)
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    mov     x4, #32
    sub     x4, x4, x23
    add     x1, sp, #96
    add     x1, x1, x4
    mov     x2, x23
    bl      SYM(mako_bytes_copy)
    b       .Lpm2_ok
.Lpm2_empty:
    mov     x23, #0
.Lpm2_ok:
    mov     x1, x23
    mov     x2, x20
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpm2_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lpm2_done
.Lpm2_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lpm2_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_evm_precompile_modexp256

/* i64 mako_evm_precompile_modexp_full(const EvmPrecompileReq *req, u64 *out_len_out).
 * Uses fast 256-bit path for <=32B operands and full mako_modexp_precompile for >32B. */
FN_BEGIN mako_evm_precompile_modexp_full
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_evm_precompile_modexp256)
    cmn     x0, #16
    b.ne    .Lpmf_done
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, #1024
    b.lo    .Lpmf_bounds
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    mov     x1, x20
    ldr     x2, [x19, #EVM_PC_IN_PTR]
    ldr     x3, [x19, #EVM_PC_IN_LEN]
    bl      SYM(mako_modexp_precompile)
    b       .Lpmf_done
.Lpmf_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpmf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_precompile_modexp_full

/* i64 mako_evm_precompile_basic(const EvmPrecompileReq *req, u64 *out_len_out).
 * Executes native SHA256 (0x02), RIPEMD160 (0x03), IDENTITY (0x04), and BLAKE2F (0x09). */
FN_BEGIN mako_evm_precompile_basic
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x19, #EVM_PC_ID]
    cmp     x21, #0x04
    b.eq    .Lpb_id
    cmp     x21, #0x09
    b.eq    .Lpb_b2f
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, #32
    b.lo    .Lpb_bounds
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    cmp     x21, #0x02
    b.ne    .Lpb_rmd
    bl      SYM(mako_sha256)
    mov     x21, #32
    b       .Lpb_ok
.Lpb_rmd:
    bl      SYM(mako_ripemd160_precompile)
    mov     x21, #32
    b       .Lpb_ok
.Lpb_id:
    ldr     x21, [x19, #EVM_PC_IN_LEN]
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, x21
    b.lo    .Lpb_bounds
    cbz     x21, .Lpb_ok
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    mov     x2, x21
    bl      SYM(mako_bytes_copy)
    b       .Lpb_ok
.Lpb_b2f:
    ldr     x2, [x19, #EVM_PC_OUT_CAP]
    cmp     x2, #64
    b.lo    .Lpb_bounds
    ldr     x0, [x19, #EVM_PC_OUT_PTR]
    ldr     x1, [x19, #EVM_PC_IN_PTR]
    ldr     x2, [x19, #EVM_PC_IN_LEN]
    bl      SYM(mako_blake2f_precompile)
    cbnz    x0, .Lpb_done
    mov     x21, #64
.Lpb_ok:
    mov     x1, x21
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpb_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_precompile_basic

/* i64 mako_evm_precompile_exec_native(const EvmPrecompileReq *req, u64 *out_len_out).
 * Dispatches all 18 native verified precompiles: 0x01..0x11 and 0x100 (P256VERIFY). */
FN_BEGIN mako_evm_precompile_exec_native
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    ldr     x2, [x0, #EVM_PC_ID]
    cmp     x2, #0x01
    b.eq    .Lpn_ecrec
    cmp     x2, #0x02
    b.eq    .Lpn_basic
    cmp     x2, #0x03
    b.eq    .Lpn_basic
    cmp     x2, #0x04
    b.eq    .Lpn_basic
    cmp     x2, #0x05
    b.eq    .Lpn_modexp
    cmp     x2, #0x06
    b.eq    .Lpn_bn254
    cmp     x2, #0x07
    b.eq    .Lpn_bn254
    cmp     x2, #0x08
    b.eq    .Lpn_pbls
    cmp     x2, #0x09
    b.eq    .Lpn_basic
    cmp     x2, #0x0a
    b.eq    .Lpn_kg2
    cmp     x2, #0x0b
    b.eq    .Lpn_pbls
    cmp     x2, #0x0c
    b.eq    .Lpn_pbls
    cmp     x2, #0x0d
    b.eq    .Lpn_kg2
    cmp     x2, #0x0e
    b.eq    .Lpn_kg2
    cmp     x2, #0x0f
    b.eq    .Lpn_kg2
    cmp     x2, #0x10
    b.eq    .Lpn_bmap
    cmp     x2, #0x11
    b.eq    .Lpn_bmap
    cmp     x2, #0x100
    b.eq    .Lpn_p256
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lpn_done
.Lpn_ecrec:
    bl      SYM(mako_evm_precompile_ecrecover)
    b       .Lpn_done
.Lpn_basic:
    bl      SYM(mako_evm_precompile_basic)
    b       .Lpn_done
.Lpn_modexp:
    bl      SYM(mako_evm_precompile_modexp_full)
    b       .Lpn_done
.Lpn_bn254:
    bl      SYM(mako_evm_precompile_bn254_g1)
    b       .Lpn_done
.Lpn_pbls:
    bl      SYM(mako_evm_precompile_pair_bls)
    b       .Lpn_done
.Lpn_kg2:
    bl      SYM(mako_evm_precompile_kzg_g2)
    b       .Lpn_done
.Lpn_bmap:
    bl      SYM(mako_evm_precompile_bls_map)
    b       .Lpn_done
.Lpn_p256:
    bl      SYM(mako_evm_precompile_p256)
.Lpn_done:
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_precompile_exec_native

/* i64 mako_evm_precompile_exec(const EvmPrecompileReq *req, EvmPrecompileRes *res). */
FN_BEGIN mako_evm_precompile_exec
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x0, [x19, #EVM_PC_ID]
    ldr     x1, [x19, #EVM_PC_SPEC_ID]
    ldr     x2, [x19, #EVM_PC_IN_PTR]
    ldr     x3, [x19, #EVM_PC_IN_LEN]
    add     x4, sp, #48
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpe_done
    ldr     x21, [sp, #48]
    ldr     x2, [x19, #EVM_PC_GAS_LIMIT]
    cmp     x21, x2
    b.hi    .Lpe_oog
    mov     x0, x19
    add     x1, sp, #56
    bl      SYM(mako_evm_precompile_exec_native)
    cmn     x0, #16                          // MAKO_ERR_UNSUPPORTED?
    b.eq    .Lpe_ext
    cbnz    x0, .Lpe_done
    ldr     x2, [sp, #56]
    mov     x1, x21
    mov     x3, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x1, x2, [x3, #EVM_PCR_GAS_USED]
    mov     x0, #MAKO_OK
    ret
.Lpe_ext:
    ldr     x10, [x19, #EVM_PC_EXT_FN]
    cbz     x10, .Lpe_unsup
    mov     x0, x19
    mov     x1, x20
    blr     x10
    cbnz    x0, .Lpe_done
    mov     x2, x21
    mov     x3, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x3, #EVM_PCR_GAS_USED]
    mov     x0, #MAKO_OK
    ret
.Lpe_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    b       .Lpe_done
.Lpe_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lpe_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_precompile_exec
