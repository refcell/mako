/* Base Hardfork Upgrade Schedule, Cascading Activation Semantics, Contract Fork Name
 * Resolver, Runtime Override Watermark & SystemConfig UpdateDataValidator (pure AArch64).
 *
 * Matches public base/base:
 *   - crates/common/genesis/src/chain/upgrade.rs
 *   - crates/common/genesis/src/rollup.rs
 *   - crates/common/genesis/src/updates/validator.rs
 *
 * All 20 functions are formally verified under proofs/specs/common/schedule_spec.py. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3

/* 11 short (<=8B) contract fork aliases: regolith..isthmus (zero-padded LE u64). */
.Lsched_short_a_w:
    .quad 0x6874696c6f676572            /* 0: regolith (8, upg=1) */
    .quad 0x696168676e616873            /* 1: shanghai (8, upg=2) */
    .quad 0x00006e6f796e6163            /* 2: canyon   (6, upg=2) */
    .quad 0x00000061746c6564            /* 3: delta    (5, upg=3) */
    .quad 0x00006e75636e6163            /* 4: cancun   (6, upg=4) */
    .quad 0x00656e6f746f6365            /* 5: ecotone  (7, upg=4) */
    .quad 0x00000064726f6a66            /* 6: fjord    (5, upg=5) */
    .quad 0x006574696e617267            /* 7: granite  (7, upg=6) */
    .quad 0x656e65636f6c6f68            /* 8: holocene (8, upg=7) */
    .quad 0x0000657567617270            /* 9: prague   (6, upg=9) */
    .quad 0x0073756d68747369            /* 10: isthmus (7, upg=9) */

/* 11 short (<=8B) contract fork aliases: jovian..everest. */
.Lsched_short_b_w:
    .quad 0x00006e6169766f6a            /* 0: jovian   (6, upg=10) */
    .quad 0x000000616b61736f            /* 1: osaka    (5, upg=11) */
    .quad 0x000000006c757a61            /* 2: azul     (4, upg=11) */
    .quad 0x6c757a6165736162            /* 3: baseazul (8, upg=11) */
    .quad 0x0000000000003176            /* 4: v1       (2, upg=11) */
    .quad 0x0000006c79726562            /* 5: beryl    (5, upg=12) */
    .quad 0x0000000000003276            /* 6: v2       (2, upg=12) */
    .quad 0x0000746c61626f63            /* 7: cobalt   (6, upg=13) */
    .quad 0x0000000000003376            /* 8: v3       (2, upg=13) */
    .quad 0x0000006d696e6564            /* 9: denim    (5, upg=14) */
    .quad 0x0074736572657665            /* 10: everest (7, upg=15) */

/* 5 long (9..18B) contract fork aliases: (w0, w1, w2). */
.Lsched_long_w:
    .quad 0x6c62617274636570, 0x756465686373626f, 0x000000000000656c /* pectrablobschedule */
    .quad 0x7972656265736162, 0x000000000000006c, 0x0000000000000000 /* baseberyl */
    .quad 0x61626f6365736162, 0x000000000000746c, 0x0000000000000000 /* basecobalt */
    .quad 0x696e656465736162, 0x000000000000006d, 0x0000000000000000 /* basedenim */
    .quad 0x7265766565736162, 0x0000000000747365, 0x0000000000000000 /* baseeverest */

/* UpgradeConfig::BASE_MAINNET (chain 8453): 16 x u64 (Regolith..Zenith). */
.Lsched_mainnet_tbl:
    .quad 1686789347                    /* regolith */
    .quad 1704992401                    /* canyon */
    .quad 1708560000                    /* delta */
    .quad 1710374401                    /* ecotone */
    .quad 1720627201                    /* fjord */
    .quad 1726070401                    /* granite */
    .quad 1736445601                    /* holocene */
    .quad 0xffffffffffffffff            /* pectra_blob_schedule: None */
    .quad 1746806401                    /* isthmus */
    .quad 1764691201                    /* jovian */
    .quad 1779991200                    /* azul */
    .quad 1782410400                    /* beryl */
    .quad 1790791200                    /* cobalt */
    .quad 1793901600                    /* denim */
    .quad 0xffffffffffffffff            /* everest: None */
    .quad 0xffffffffffffffff            /* zenith: None */

/* UpgradeConfig::BASE_SEPOLIA (chain 84532): 16 x u64 (Regolith..Zenith). */
.Lsched_sepolia_tbl:
    .quad 1695768288                    /* regolith */
    .quad 1699981200                    /* canyon */
    .quad 1703203200                    /* delta */
    .quad 1708534800                    /* ecotone */
    .quad 1716998400                    /* fjord */
    .quad 1723478400                    /* granite */
    .quad 1732633200                    /* holocene */
    .quad 1742486400                    /* pectra_blob_schedule */
    .quad 1744905600                    /* isthmus */
    .quad 1763568001                    /* jovian */
    .quad 1776708000                    /* azul */
    .quad 1781805600                    /* beryl */
    .quad 1790186400                    /* cobalt */
    .quad 1792605600                    /* denim */
    .quad 0xffffffffffffffff            /* everest: None */
    .quad 0xffffffffffffffff            /* zenith: None */

.text

/* 1. u64 mako_sched_is_execution(u64 upg)
 * Exact BaseUpgrade::is_execution: 14 variants (excludes Delta=3, PectraBlob=8, Zenith=16). */
FN_BEGIN mako_sched_is_execution
    cmp     x0, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lsched_iex_no
    movz    x1, #0xfef7
    lsr     x1, x1, x0
    and     x0, x1, #1
    ret
.Lsched_iex_no:
    mov     x0, #0
    ret
FN_END mako_sched_is_execution

/* 2. u64 mako_sched_is_contract_backed(u64 upg)
 * Exact BaseUpgrade::is_contract_backed: 15 variants Regolith(1)..Everest(15). */
FN_BEGIN mako_sched_is_contract_backed
    sub     x1, x0, #1
    cmp     x1, #15
    cset    x0, lo
    ret
FN_END mako_sched_is_contract_backed

/* 3. i64 mako_sched_exec_idx(u64 upg)
 * Exact BaseUpgrade::execution_idx: 0..13 for EXECUTION_VARIANTS, else MAKO_ERR_INVALID. */
FN_BEGIN mako_sched_exec_idx
    cmp     x0, #MAKO_SCHED_UPG_DELTA
    b.lo    .Lsched_ei_ret
    b.eq    .Lsched_ei_inv
    cmp     x0, #MAKO_SCHED_UPG_PECTRA_BLOB
    b.lo    .Lsched_ei_m1
    b.eq    .Lsched_ei_inv
    cmp     x0, #MAKO_SCHED_UPG_ZENITH
    b.hs    .Lsched_ei_inv
    sub     x0, x0, #2
    ret
.Lsched_ei_m1:
    sub     x0, x0, #1
.Lsched_ei_ret:
    ret
.Lsched_ei_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sched_exec_idx

/* 4. i64 mako_sched_contract_idx(u64 upg)
 * Exact index in CONTRACT_VARIANTS (0..14 for Regolith..Everest), else MAKO_ERR_INVALID. */
FN_BEGIN mako_sched_contract_idx
    sub     x1, x0, #1
    cmp     x1, #15
    b.hs    .Lsched_ci_inv
    mov     x0, x1
    ret
.Lsched_ci_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sched_contract_idx

/* 5. i64 mako_sched_execution_hardfork(u64 upg)
 * Exact BaseUpgrade::execution_hardfork: Canyon->Shanghai, Ecotone->Cancun,
 * Isthmus->Prague, Azul->Osaka, else MAKO_ERR_INVALID. */
FN_BEGIN mako_sched_execution_hardfork
    cmp     x0, #MAKO_SCHED_UPG_CANYON
    b.eq    .Lsched_eh_sh
    cmp     x0, #MAKO_SCHED_UPG_ECOTONE
    b.eq    .Lsched_eh_ca
    cmp     x0, #MAKO_SCHED_UPG_ISTHMUS
    b.eq    .Lsched_eh_pr
    cmp     x0, #MAKO_SCHED_UPG_AZUL
    b.eq    .Lsched_eh_os
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsched_eh_sh:
    mov     x0, #MAKO_ETH_FORK_SHANGHAI
    ret
.Lsched_eh_ca:
    mov     x0, #MAKO_ETH_FORK_CANCUN
    ret
.Lsched_eh_pr:
    mov     x0, #MAKO_ETH_FORK_PRAGUE
    ret
.Lsched_eh_os:
    mov     x0, #MAKO_ETH_FORK_OSAKA
    ret
FN_END mako_sched_execution_hardfork

/* 6. i64 mako_sched_from_eth_hardfork(u64 eth_fork)
 * Exact BaseUpgrade::from_ethereum_hardfork inverse of execution_hardfork. */
FN_BEGIN mako_sched_from_eth_hardfork
    cmp     x0, #MAKO_ETH_FORK_SHANGHAI
    b.eq    .Lsched_fe_ca
    cmp     x0, #MAKO_ETH_FORK_CANCUN
    b.eq    .Lsched_fe_ec
    cmp     x0, #MAKO_ETH_FORK_PRAGUE
    b.eq    .Lsched_fe_is
    cmp     x0, #MAKO_ETH_FORK_OSAKA
    b.eq    .Lsched_fe_az
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsched_fe_ca:
    mov     x0, #MAKO_SCHED_UPG_CANYON
    ret
.Lsched_fe_ec:
    mov     x0, #MAKO_SCHED_UPG_ECOTONE
    ret
.Lsched_fe_is:
    mov     x0, #MAKO_SCHED_UPG_ISTHMUS
    ret
.Lsched_fe_az:
    mov     x0, #MAKO_SCHED_UPG_AZUL
    ret
FN_END mako_sched_from_eth_hardfork

/* 7. i64 mako_sched_normalize_id(u8 *dst, u64 dst_cap, const u8 *src, u64 src_len)
 * Exact BaseUpgrade::normalized_hardfork_id: strips ASCII whitespace (0x09,0x0a,0x0c,0x0d,0x20),
 * '_' (0x5f), '-' (0x2d), lowercases 'A'..'Z'. Rejects src_len > 128 or dst overflow. */
FN_BEGIN mako_sched_normalize_id
    cmp     x3, #128
    b.hi    .Lsched_nid_bnds
    mov     x4, #0                      /* i = 0 */
    mov     x5, #0                      /* out_len = 0 */
.Lsched_nid_loop:
    cmp     x4, x3
    b.hs    .Lsched_nid_done
    ldrb    w6, [x2, x4]
    add     x4, x4, #1
    cmp     w6, #0x20                   /* ' ' */
    b.eq    .Lsched_nid_loop
    cmp     w6, #0x09                   /* '\t' */
    b.eq    .Lsched_nid_loop
    cmp     w6, #0x0a                   /* '\n' */
    b.eq    .Lsched_nid_loop
    cmp     w6, #0x0c                   /* '\f' */
    b.eq    .Lsched_nid_loop
    cmp     w6, #0x0d                   /* '\r' */
    b.eq    .Lsched_nid_loop
    cmp     w6, #0x5f                   /* '_' */
    b.eq    .Lsched_nid_loop
    cmp     w6, #0x2d                   /* '-' */
    b.eq    .Lsched_nid_loop
    /* Lowercase 'A'..'Z' (0x41..0x5a). */
    sub     w7, w6, #0x41
    cmp     w7, #26
    b.hs    .Lsched_nid_emit
    orr     w6, w6, #0x20
.Lsched_nid_emit:
    cmp     x5, x1
    b.hs    .Lsched_nid_bnds
    strb    w6, [x0, x5]
    add     x5, x5, #1
    b       .Lsched_nid_loop
.Lsched_nid_done:
    mov     x0, x5
    ret
.Lsched_nid_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sched_normalize_id

/* 8. i64 mako_sched_match_short_a(u64 w0, u64 norm_len)
 * Matches normalized short aliases (<=8B) for Regolith..Isthmus (11 aliases). */
FN_BEGIN mako_sched_match_short_a
    ADR_PAGE(x2, .Lsched_short_a_w)
    ADD_PAGEOFF(x2, .Lsched_short_a_w)
    ldr     x3, [x2, #0]
    cmp     x0, x3
    ccmp    x1, #8, #0, eq
    b.eq    .Lsa_reg
    ldr     x3, [x2, #8]
    cmp     x0, x3
    ccmp    x1, #8, #0, eq
    b.eq    .Lsa_can
    ldr     x3, [x2, #16]
    cmp     x0, x3
    ccmp    x1, #6, #0, eq
    b.eq    .Lsa_can
    ldr     x3, [x2, #24]
    cmp     x0, x3
    ccmp    x1, #5, #0, eq
    b.eq    .Lsa_del
    ldr     x3, [x2, #32]
    cmp     x0, x3
    ccmp    x1, #6, #0, eq
    b.eq    .Lsa_eco
    ldr     x3, [x2, #40]
    cmp     x0, x3
    ccmp    x1, #7, #0, eq
    b.eq    .Lsa_eco
    ldr     x3, [x2, #48]
    cmp     x0, x3
    ccmp    x1, #5, #0, eq
    b.eq    .Lsa_fjo
    ldr     x3, [x2, #56]
    cmp     x0, x3
    ccmp    x1, #7, #0, eq
    b.eq    .Lsa_gra
    ldr     x3, [x2, #64]
    cmp     x0, x3
    ccmp    x1, #8, #0, eq
    b.eq    .Lsa_hol
    ldr     x3, [x2, #72]
    cmp     x0, x3
    ccmp    x1, #6, #0, eq
    b.eq    .Lsa_ist
    ldr     x3, [x2, #80]
    cmp     x0, x3
    ccmp    x1, #7, #0, eq
    b.eq    .Lsa_ist
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsa_reg:
    mov     x0, #MAKO_SCHED_UPG_REGOLITH
    ret
.Lsa_can:
    mov     x0, #MAKO_SCHED_UPG_CANYON
    ret
.Lsa_del:
    mov     x0, #MAKO_SCHED_UPG_DELTA
    ret
.Lsa_eco:
    mov     x0, #MAKO_SCHED_UPG_ECOTONE
    ret
.Lsa_fjo:
    mov     x0, #MAKO_SCHED_UPG_FJORD
    ret
.Lsa_gra:
    mov     x0, #MAKO_SCHED_UPG_GRANITE
    ret
.Lsa_hol:
    mov     x0, #MAKO_SCHED_UPG_HOLOCENE
    ret
.Lsa_ist:
    mov     x0, #MAKO_SCHED_UPG_ISTHMUS
    ret
FN_END mako_sched_match_short_a

/* 9. i64 mako_sched_match_short_b(u64 w0, u64 norm_len)
 * Matches normalized short aliases (<=8B) for Jovian..Everest (11 aliases). */
FN_BEGIN mako_sched_match_short_b
    ADR_PAGE(x2, .Lsched_short_b_w)
    ADD_PAGEOFF(x2, .Lsched_short_b_w)
    ldr     x3, [x2, #0]
    cmp     x0, x3
    ccmp    x1, #6, #0, eq
    b.eq    .Lsb_jov
    ldr     x3, [x2, #8]
    cmp     x0, x3
    ccmp    x1, #5, #0, eq
    b.eq    .Lsb_azu
    ldr     x3, [x2, #16]
    cmp     x0, x3
    ccmp    x1, #4, #0, eq
    b.eq    .Lsb_azu
    ldr     x3, [x2, #24]
    cmp     x0, x3
    ccmp    x1, #8, #0, eq
    b.eq    .Lsb_azu
    ldr     x3, [x2, #32]
    cmp     x0, x3
    ccmp    x1, #2, #0, eq
    b.eq    .Lsb_azu
    ldr     x3, [x2, #40]
    cmp     x0, x3
    ccmp    x1, #5, #0, eq
    b.eq    .Lsb_ber
    ldr     x3, [x2, #48]
    cmp     x0, x3
    ccmp    x1, #2, #0, eq
    b.eq    .Lsb_ber
    ldr     x3, [x2, #56]
    cmp     x0, x3
    ccmp    x1, #6, #0, eq
    b.eq    .Lsb_cob
    ldr     x3, [x2, #64]
    cmp     x0, x3
    ccmp    x1, #2, #0, eq
    b.eq    .Lsb_cob
    ldr     x3, [x2, #72]
    cmp     x0, x3
    ccmp    x1, #5, #0, eq
    b.eq    .Lsb_den
    ldr     x3, [x2, #80]
    cmp     x0, x3
    ccmp    x1, #7, #0, eq
    b.eq    .Lsb_eve
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsb_jov:
    mov     x0, #MAKO_SCHED_UPG_JOVIAN
    ret
.Lsb_azu:
    mov     x0, #MAKO_SCHED_UPG_AZUL
    ret
.Lsb_ber:
    mov     x0, #MAKO_SCHED_UPG_BERYL
    ret
.Lsb_cob:
    mov     x0, #MAKO_SCHED_UPG_COBALT
    ret
.Lsb_den:
    mov     x0, #MAKO_SCHED_UPG_DENIM
    ret
.Lsb_eve:
    mov     x0, #MAKO_SCHED_UPG_EVEREST
    ret
FN_END mako_sched_match_short_b

/* 10. i64 mako_sched_match_long(u64 w0, u64 w1, u64 w2, u64 norm_len)
 * Matches the 5 normalized long aliases (9..18B): pectrablobschedule,
 * base{beryl,cobalt,denim,everest}. */
FN_BEGIN mako_sched_match_long
    ADR_PAGE(x4, .Lsched_long_w)
    ADD_PAGEOFF(x4, .Lsched_long_w)
    /* 0: pectrablobschedule (18, upg=8) */
    ldp     x5, x6, [x4, #0]
    ldr     x7, [x4, #16]
    cmp     x3, #18
    ccmp    x0, x5, #0, eq
    ccmp    x1, x6, #0, eq
    ccmp    x2, x7, #0, eq
    b.eq    .Lsl_pec
    /* 1: baseberyl (9, upg=12) */
    ldp     x5, x6, [x4, #24]
    cmp     x3, #9
    ccmp    x0, x5, #0, eq
    ccmp    x1, x6, #0, eq
    ccmp    x2, #0, #0, eq
    b.eq    .Lsl_ber
    /* 2: basecobalt (10, upg=13) */
    ldp     x5, x6, [x4, #48]
    cmp     x3, #10
    ccmp    x0, x5, #0, eq
    ccmp    x1, x6, #0, eq
    ccmp    x2, #0, #0, eq
    b.eq    .Lsl_cob
    /* 3: basedenim (9, upg=14) */
    ldp     x5, x6, [x4, #72]
    cmp     x3, #9
    ccmp    x0, x5, #0, eq
    ccmp    x1, x6, #0, eq
    ccmp    x2, #0, #0, eq
    b.eq    .Lsl_den
    /* 4: baseeverest (11, upg=15) */
    ldp     x5, x6, [x4, #96]
    cmp     x3, #11
    ccmp    x0, x5, #0, eq
    ccmp    x1, x6, #0, eq
    ccmp    x2, #0, #0, eq
    b.eq    .Lsl_eve
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsl_pec:
    mov     x0, #MAKO_SCHED_UPG_PECTRA_BLOB
    ret
.Lsl_ber:
    mov     x0, #MAKO_SCHED_UPG_BERYL
    ret
.Lsl_cob:
    mov     x0, #MAKO_SCHED_UPG_COBALT
    ret
.Lsl_den:
    mov     x0, #MAKO_SCHED_UPG_DENIM
    ret
.Lsl_eve:
    mov     x0, #MAKO_SCHED_UPG_EVEREST
    ret
FN_END mako_sched_match_long

/* 11. i64 mako_sched_from_contract_name(const u8 *name, u64 name_len)
 * Exact BaseUpgrade::from_contract_fork_name: normalizes into zero-padded 24B buffer,
 * resolves all 27 contract aliases, rejects Bedrock, Zenith & unknown/overlong names. */
FN_BEGIN mako_sched_from_contract_name
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Zero-initialize [sp+32..56] (24 bytes). */
    stp     xzr, xzr, [sp, #32]
    str     xzr, [sp, #48]
    mov     x2, x0                      /* src */
    mov     x3, x1                      /* src_len */
    add     x0, sp, #32                 /* dst */
    mov     x1, #24                     /* dst_cap */
    bl      SYM(mako_sched_normalize_id)
    cmp     x0, #0
    b.le    .Lsched_fcn_inv
    mov     x19, x0                     /* norm_len in [1, 24] */
    ldp     x20, x1, [sp, #32]          /* w0, w1 */
    ldr     x2, [sp, #48]               /* w2 */
    cmp     x19, #8
    b.hi    .Lsched_fcn_long
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_sched_match_short_a)
    cmp     x0, #0
    b.ge    .Lsched_fcn_done
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_sched_match_short_b)
    b       .Lsched_fcn_done
.Lsched_fcn_long:
    mov     x0, x20
    mov     x3, x19
    bl      SYM(mako_sched_match_long)
    b       .Lsched_fcn_done
.Lsched_fcn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsched_fcn_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sched_from_contract_name

/* 12. i64 mako_sched_init_chain(MakoUpgSchedule *out, u64 chain_id)
 * Initializes exact UpgradeConfig::BASE_MAINNET (8453) or BASE_SEPOLIA (84532). */
FN_BEGIN mako_sched_init_chain
    movz    x2, #8453
    cmp     x1, x2
    b.eq    .Lsched_ic_main
    movz    x2, #0x4a34
    movk    x2, #0x0001, lsl #16        /* 84532 */
    cmp     x1, x2
    b.eq    .Lsched_ic_sep
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsched_ic_main:
    ADR_PAGE(x1, .Lsched_mainnet_tbl)
    ADD_PAGEOFF(x1, .Lsched_mainnet_tbl)
    b       .Lsched_ic_copy
.Lsched_ic_sep:
    ADR_PAGE(x1, .Lsched_sepolia_tbl)
    ADD_PAGEOFF(x1, .Lsched_sepolia_tbl)
.Lsched_ic_copy:
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ldp     x2, x3, [x1, #32]
    ldp     x4, x5, [x1, #48]
    stp     x2, x3, [x0, #32]
    stp     x4, x5, [x0, #48]
    ldp     x2, x3, [x1, #64]
    ldp     x4, x5, [x1, #80]
    stp     x2, x3, [x0, #64]
    stp     x4, x5, [x0, #80]
    ldp     x2, x3, [x1, #96]
    ldp     x4, x5, [x1, #112]
    stp     x2, x3, [x0, #96]
    stp     x4, x5, [x0, #112]
    mov     x0, #MAKO_OK
    ret
FN_END mako_sched_init_chain

/* 13. u64 mako_sched_get_ts(const MakoUpgSchedule *sched, u64 upg)
 * Returns configured activation timestamp or UINT64_MAX (None) for Bedrock / unscheduled / OOB. */
FN_BEGIN mako_sched_get_ts
    sub     x2, x1, #1
    cmp     x2, #16
    b.hs    .Lsched_gt_none
    ldr     x0, [x0, x2, lsl #3]
    ret
.Lsched_gt_none:
    movn    x0, #0                      /* UINT64_MAX */
    ret
FN_END mako_sched_get_ts

/* 14. u64 mako_sched_apply_override(MakoUpgSchedule *sched, u64 upg, u64 ts)
 * Exact UpgradeActivationSink::apply_activation: applies override for contract-backed
 * upgrades (Regolith..Everest, returning 1), ignores Bedrock & Zenith (returning 0). */
FN_BEGIN mako_sched_apply_override
    sub     x3, x1, #1
    cmp     x3, #15
    b.hs    .Lsched_ao_ign
    str     x2, [x0, x3, lsl #3]
    mov     x0, #1
    ret
.Lsched_ao_ign:
    mov     x0, #0
    ret
FN_END mako_sched_apply_override

/* 15. u64 mako_sched_replace_watermark(u64 *last_l1_block, u64 *has_watermark, u64 new_l1_block)
 * Exact RuntimeUpgradeRegistry::replace_overrides L1 block monotonicity guard.
 * Rejects stale schedules (has_watermark != 0 && new < last) leaving state untouched. */
FN_BEGIN mako_sched_replace_watermark
    ldr     x3, [x1, #0]
    cbz     x3, .Lsched_rw_ok
    ldr     x4, [x0, #0]
    cmp     x2, x4
    b.lo    .Lsched_rw_stale
.Lsched_rw_ok:
    str     x2, [x0, #0]
    mov     x5, #1
    str     x5, [x1, #0]
    mov     x0, #1
    ret
.Lsched_rw_stale:
    mov     x0, #0
    ret
FN_END mako_sched_replace_watermark

/* 16. u64 mako_sched_is_active_cascading(const MakoUpgSchedule *sched, u64 upg, u64 ts)
 * Exact RollupConfig historical cascading semantics:
 *   - Bedrock(0): always active (1)
 *   - Regolith(1)->Canyon(2)->Delta(3)->Ecotone(4)->Fjord(5)->Granite(6)->Holocene(7)
 *     ->Isthmus(9)->Jovian(10) cascade (skipping PectraBlob=8)
 *   - PectraBlob(8) and Base upgrades Azul(11)..Zenith(16): non-cascading. */
FN_BEGIN mako_sched_is_active_cascading
    cbz     x1, .Lsched_ac_yes
    cmp     x1, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lsched_ac_no
    cmp     x1, #MAKO_SCHED_UPG_PECTRA_BLOB
    b.eq    .Lsched_ac_single
    cmp     x1, #MAKO_SCHED_UPG_AZUL
    b.hs    .Lsched_ac_single
    /* Cascading range: 1..7, 9, 10. */
    cmp     x1, #MAKO_SCHED_UPG_REGOLITH
    b.eq    .Lsched_ac_1
    cmp     x1, #MAKO_SCHED_UPG_CANYON
    b.eq    .Lsched_ac_2
    cmp     x1, #MAKO_SCHED_UPG_DELTA
    b.eq    .Lsched_ac_3
    cmp     x1, #MAKO_SCHED_UPG_ECOTONE
    b.eq    .Lsched_ac_4
    cmp     x1, #MAKO_SCHED_UPG_FJORD
    b.eq    .Lsched_ac_5
    cmp     x1, #MAKO_SCHED_UPG_GRANITE
    b.eq    .Lsched_ac_6
    cmp     x1, #MAKO_SCHED_UPG_HOLOCENE
    b.eq    .Lsched_ac_7
    cmp     x1, #MAKO_SCHED_UPG_ISTHMUS
    b.eq    .Lsched_ac_9
    b       .Lsched_ac_10
.Lsched_ac_1:
    ldr     x3, [x0, #SCHED_REGOLITH]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_2:
    ldr     x3, [x0, #SCHED_CANYON]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_3:
    ldr     x3, [x0, #SCHED_DELTA]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_4:
    ldr     x3, [x0, #SCHED_ECOTONE]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_5:
    ldr     x3, [x0, #SCHED_FJORD]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_6:
    ldr     x3, [x0, #SCHED_GRANITE]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_7:
    ldr     x3, [x0, #SCHED_HOLOCENE]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_9:
    ldr     x3, [x0, #SCHED_ISTHMUS]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_10:
    ldr     x3, [x0, #SCHED_JOVIAN]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
.Lsched_ac_no:
    mov     x0, #0
    ret
.Lsched_ac_single:
    sub     x4, x1, #1
    ldr     x3, [x0, x4, lsl #3]
    adds    xzr, x3, #1
    ccmp    x2, x3, #0, ne
    b.hs    .Lsched_ac_yes
    mov     x0, #0
    ret
.Lsched_ac_yes:
    mov     x0, #1
    ret
FN_END mako_sched_is_active_cascading

/* 17. u64 mako_sched_is_first_block_cascading(const MakoUpgSchedule *sched, u64 upg,
 *                                             u64 ts, u64 parent_ts)
 * Returns 1 iff active_cascading(ts) && !active_cascading(parent_ts). */
FN_BEGIN mako_sched_is_first_block_cascading
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x3                     /* parent_ts */
    bl      SYM(mako_sched_is_active_cascading)
    cbz     x0, .Lsched_fb_no
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sched_is_active_cascading)
    eor     x0, x0, #1                  /* !active(parent_ts) */
    b       .Lsched_fb_done
.Lsched_fb_no:
    mov     x0, #0
.Lsched_fb_done:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sched_is_first_block_cascading

/* 18. i64 mako_sched_eth_fork_activation(u64 *out_kind, u64 *out_val,
 *                                        const MakoUpgSchedule *sched, u64 eth_fork)
 * Exact RollupConfig::ethereum_fork_activation:
 *   PRE_SHANGHAI(6)->Block(0); SHANGHAI(0)->first Some in [Canyon,Ecotone..Jovian];
 *   CANCUN(1)->[Ecotone..Jovian]; PRAGUE(2)->[Isthmus,Jovian]; OSAKA(3)->Azul; else Never. */
FN_BEGIN mako_sched_eth_fork_activation
    cmp     x3, #MAKO_ETH_FORK_PRE_SHANGHAI
    b.eq    .Lsched_ef_blk0
    cmp     x3, #MAKO_ETH_FORK_SHANGHAI
    b.eq    .Lsched_ef_sh
    cmp     x3, #MAKO_ETH_FORK_CANCUN
    b.eq    .Lsched_ef_ca
    cmp     x3, #MAKO_ETH_FORK_PRAGUE
    b.eq    .Lsched_ef_pr
    cmp     x3, #MAKO_ETH_FORK_OSAKA
    b.eq    .Lsched_ef_os
    b       .Lsched_ef_never
.Lsched_ef_sh:
    ldr     x4, [x2, #SCHED_CANYON]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
.Lsched_ef_ca:
    ldr     x4, [x2, #SCHED_ECOTONE]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
    ldr     x4, [x2, #SCHED_FJORD]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
    ldr     x4, [x2, #SCHED_GRANITE]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
    ldr     x4, [x2, #SCHED_HOLOCENE]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
.Lsched_ef_pr:
    ldr     x4, [x2, #SCHED_ISTHMUS]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
    ldr     x4, [x2, #SCHED_JOVIAN]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
    b       .Lsched_ef_never
.Lsched_ef_os:
    ldr     x4, [x2, #SCHED_AZUL]
    adds    xzr, x4, #1
    b.ne    .Lsched_ef_ts
.Lsched_ef_never:
    mov     x5, #MAKO_FORK_COND_NEVER
    str     x5, [x0, #0]
    str     xzr, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lsched_ef_blk0:
    mov     x5, #MAKO_FORK_COND_BLOCK
    str     x5, [x0, #0]
    str     xzr, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lsched_ef_ts:
    mov     x5, #MAKO_FORK_COND_TIMESTAMP
    str     x5, [x0, #0]
    str     x4, [x1, #0]
    mov     x0, #MAKO_OK
    ret
FN_END mako_sched_eth_fork_activation

/* 19. u64 mako_sched_active_exec_upgrade(const MakoUpgSchedule *sched, u64 ts)
 * Exact BaseUpgrade::from_chain_and_timestamp reverse scan over EXECUTION_VARIANTS:
 *   Everest(15)..Isthmus(9), Holocene(7)..Ecotone(4), Canyon(2), Regolith(1), Bedrock(0). */
FN_BEGIN mako_sched_active_exec_upgrade
    mov     x3, x0
    mov     x0, #MAKO_SCHED_UPG_EVEREST
    ldr     x2, [x3, #SCHED_EVEREST]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_DENIM
    ldr     x2, [x3, #SCHED_DENIM]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_COBALT
    ldr     x2, [x3, #SCHED_COBALT]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_BERYL
    ldr     x2, [x3, #SCHED_BERYL]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_AZUL
    ldr     x2, [x3, #SCHED_AZUL]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_JOVIAN
    ldr     x2, [x3, #SCHED_JOVIAN]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_ISTHMUS
    ldr     x2, [x3, #SCHED_ISTHMUS]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_HOLOCENE
    ldr     x2, [x3, #SCHED_HOLOCENE]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_GRANITE
    ldr     x2, [x3, #SCHED_GRANITE]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_FJORD
    ldr     x2, [x3, #SCHED_FJORD]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_ECOTONE
    ldr     x2, [x3, #SCHED_ECOTONE]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_CANYON
    ldr     x2, [x3, #SCHED_CANYON]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_REGOLITH
    ldr     x2, [x3, #SCHED_REGOLITH]
    adds    xzr, x2, #1
    ccmp    x1, x2, #0, ne
    b.hs    .Lsched_ae_ret
    mov     x0, #MAKO_SCHED_UPG_BEDROCK
.Lsched_ae_ret:
    ret
FN_END mako_sched_active_exec_upgrade

/* 20. i64 mako_sched_validate_update_data(const u8 *data, u64 len)
 * Exact UpdateDataValidator::validate (genesis/src/updates/validator.rs):
 *   1) len != 96 -> MAKO_UPDVAL_BAD_LEN (1)
 *   2) data[0..24] != 0 -> MAKO_UPDVAL_PTR_DECODE (2)
 *   3) be64(data[24..32]) != 32 -> MAKO_UPDVAL_BAD_PTR (3)
 *   4) data[32..56] != 0 -> MAKO_UPDVAL_LEN_DECODE (4)
 *   5) be64(data[56..64]) != 32 -> MAKO_UPDVAL_BAD_DATA_LEN (5)
 *   else -> MAKO_UPDVAL_OK (0). */
FN_BEGIN mako_sched_validate_update_data
    cmp     x1, #96
    b.ne    .Lsched_vud_len
    ldp     x2, x3, [x0, #0]
    ldr     x4, [x0, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lsched_vud_pdec
    ldr     x5, [x0, #24]
    rev     x5, x5
    cmp     x5, #32
    b.ne    .Lsched_vud_ptr
    ldp     x2, x3, [x0, #32]
    ldr     x4, [x0, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lsched_vud_ldec
    ldr     x5, [x0, #56]
    rev     x5, x5
    cmp     x5, #32
    b.ne    .Lsched_vud_dlen
    mov     x0, #MAKO_UPDVAL_OK
    ret
.Lsched_vud_len:
    mov     x0, #MAKO_UPDVAL_BAD_LEN
    ret
.Lsched_vud_pdec:
    mov     x0, #MAKO_UPDVAL_PTR_DECODE
    ret
.Lsched_vud_ptr:
    mov     x0, #MAKO_UPDVAL_BAD_PTR
    ret
.Lsched_vud_ldec:
    mov     x0, #MAKO_UPDVAL_LEN_DECODE
    ret
.Lsched_vud_dlen:
    mov     x0, #MAKO_UPDVAL_BAD_DATA_LEN
    ret
FN_END mako_sched_validate_update_data
