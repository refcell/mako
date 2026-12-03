/* OP Stack ENR `opstack` (chain_id/version) uvarint/RLP codec and bounded IPv4/IPv6
 * Peer & Subnet Connection Gater (block/unblock/protect) in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* i64 mako_enr_opstack_encode(u8 *dst, u64 cap, u64 chain_id, u64 version) -> len or -4.
 * Encodes canonical RLP byte string of (uvarint(chain_id) || uvarint(version)).
 * Since 2 <= raw_len <= 20 <= 55, RLP prefix is always 0x80 + raw_len; dst untouched on err. */
FN_BEGIN mako_enr_opstack_encode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* tmp[32] at [sp, #64..95]: tmp[0]=rlp_hdr, tmp[1..20]=uvarints */
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* cap */
    mov     x21, x3                         /* version */
    add     x0, sp, #65
    mov     x1, #10
    bl      SYM(mako_uvarint_encode)
    tbnz    x0, #63, .Leoe_ret
    mov     x22, x0                         /* n1 in 1..10 */
    add     x0, sp, #65
    add     x0, x0, x22
    mov     x1, #10
    mov     x2, x21
    bl      SYM(mako_uvarint_encode)
    tbnz    x0, #63, .Leoe_ret
    add     x23, x22, x0                    /* raw_len in 2..20 */
    add     x4, x23, #1                     /* total = raw_len + 1 in 3..21 */
    cmp     x20, x4
    b.lo    .Leoe_bounds
    add     x5, x23, #0x80
    strb    w5, [sp, #64]
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x4
    mov     x23, x4                         /* save total */
    bl      SYM(mako_batcher_memcpy)
    mov     x0, x23
    b       .Leoe_ret
.Leoe_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Leoe_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_enr_opstack_encode

/* i64 mako_enr_opstack_decode(EnrOpStack *out, const u8 *src, u64 len) -> MAKO_OK or <0.
 * Decodes exact canonical RLP byte string containing uvarint(chain_id) || uvarint(version). */
FN_BEGIN mako_enr_opstack_decode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* cur[16]=[sp,#48], pay[16]=[sp,#64], cid=[sp,#80], ver=[sp,#88] */
    mov     x19, x0                         /* out */
    stp     x1, x2, [sp, #48]
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Leod_ret
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Leod_ret
    ldp     x20, x21, [sp, #64]             /* pay_ptr, pay_len */
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Leod_ret
    add     x1, x20, x0
    sub     x2, x21, x0
    add     x0, sp, #88
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Leod_ret
    ldp     x3, x4, [sp, #80]               /* cid, ver */
    mov     x5, x19
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x3, x4, [x5, #ENROP_CHAIN_ID]
    mov     x0, #MAKO_OK
    ret
.Leod_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_enr_opstack_decode

/* u64 mako_enr_opstack_validate(const u8 *src, u64 len, u64 expected_chain_id) -> MAKO_ENR_*. */
FN_BEGIN mako_enr_opstack_validate
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* EnrOpStack tmp[16] at [sp, #32..47] */
    mov     x19, x2                         /* expected_chain_id */
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #32
    bl      SYM(mako_enr_opstack_decode)
    cbnz    x0, .Leov_dec
    ldp     x3, x4, [sp, #32]               /* cid, ver */
    cbnz    x4, .Leov_ver
    cmp     x3, x19
    b.ne    .Leov_cid
    mov     x0, #MAKO_ENR_VALID
    b       .Leov_ret
.Leov_dec:
    mov     x0, #MAKO_ENR_ERR_DECODE
    b       .Leov_ret
.Leov_ver:
    mov     x0, #MAKO_ENR_ERR_VERSION
    b       .Leov_ret
.Leov_cid:
    mov     x0, #MAKO_ENR_ERR_CHAIN_ID
.Leov_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_enr_opstack_validate

/* (x0=mask_hi, x1=mask_lo) mako_cidr_mask(u64 prefix).
 * Pure-register 128-bit BE prefix mask for prefix in 0..128 (clamps >128 to all-ones). */
FN_BEGIN mako_cidr_mask
    cbz     x0, .Lcm_zero
    cmp     x0, #128
    b.hs    .Lcm_all
    mov     x2, #-1
    cmp     x0, #64
    b.hi    .Lcm_hi64
    mov     x3, #64
    sub     x3, x3, x0
    lsl     x0, x2, x3
    mov     x1, #0
    ret
.Lcm_hi64:
    mov     x3, #128
    sub     x3, x3, x0
    mov     x0, x2
    lsl     x1, x2, x3
    ret
.Lcm_zero:
    mov     x0, #0
    mov     x1, #0
    ret
.Lcm_all:
    mov     x0, #-1
    mov     x1, #-1
    ret
FN_END mako_cidr_mask

/* u64 mako_cidr_valid(u64 family, u64 prefix) -> 1 iff valid IPv4/IPv6 CIDR, else 0. */
FN_BEGIN mako_cidr_valid
    cmp     x0, #MAKO_IP_V4
    b.eq    .Lcv_v4
    cmp     x0, #MAKO_IP_V6
    b.ne    .Lcv_no
    cmp     x1, #128
    cset    x0, ls
    ret
.Lcv_v4:
    cmp     x1, #32
    cset    x0, ls
    ret
.Lcv_no:
    mov     x0, #0
    ret
FN_END mako_cidr_valid

/* (x0=valid, x1=fam, x2=hi_be, x3=lo_be) mako_ip_load_norm(const MakoIpAddr *ip).
 * Validates family in {4,6} and loads canonical big-endian 128-bit IP (IPv4 zeroes low 96b). */
FN_BEGIN mako_ip_load_norm
    ldr     x1, [x0, #IP_FAMILY]
    ldp     x2, x3, [x0, #IP_BYTES]
    rev     x2, x2
    rev     x3, x3
    cmp     x1, #MAKO_IP_V4
    b.eq    .Liln_v4
    cmp     x1, #MAKO_IP_V6
    b.eq    .Liln_v6
    mov     x0, #0
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    ret
.Liln_v4:
    lsr     x2, x2, #32
    lsl     x2, x2, #32
    mov     x3, #0
    mov     x0, #1
    ret
.Liln_v6:
    mov     x0, #1
    ret
FN_END mako_ip_load_norm

/* u64 mako_cidr_contains(const MakoCidr *net, const MakoIpAddr *ip) -> 1 if ip in net else 0.
 * Zero-spill leaf supporting IPv4 (/0../32) and IPv6 (/0../128). */
FN_BEGIN mako_cidr_contains
    ldr     x2, [x0, #CIDR_FAMILY]
    ldr     x3, [x1, #IP_FAMILY]
    cmp     x2, x3
    b.ne    .Lcc_no
    ldr     x4, [x0, #CIDR_PREFIX]
    cmp     x2, #MAKO_IP_V4
    b.eq    .Lcc_v4
    cmp     x2, #MAKO_IP_V6
    b.ne    .Lcc_no
    cmp     x4, #128
    b.hi    .Lcc_no
    b       .Lcc_mask
.Lcc_v4:
    cmp     x4, #32
    b.hi    .Lcc_no
.Lcc_mask:
    cbz     x4, .Lcc_yes
    mov     x7, #-1
    cmp     x4, #64
    b.hi    .Lcc_hi64
    mov     x8, #64
    sub     x8, x8, x4
    lsl     x5, x7, x8
    mov     x6, #0
    b       .Lcc_cmp
.Lcc_hi64:
    mov     x5, x7
    mov     x8, #128
    sub     x8, x8, x4
    lsl     x6, x7, x8
.Lcc_cmp:
    ldp     x9, x10, [x0, #CIDR_BYTES]
    ldp     x11, x12, [x1, #IP_BYTES]
    rev     x9, x9
    rev     x10, x10
    rev     x11, x11
    rev     x12, x12
    eor     x9, x9, x11
    eor     x10, x10, x12
    and     x9, x9, x5
    and     x10, x10, x6
    orr     x9, x9, x10
    cmp     x9, #0
    cset    x0, eq
    ret
.Lcc_yes:
    mov     x0, #1
    ret
.Lcc_no:
    mov     x0, #0
    ret
FN_END mako_cidr_contains

/* i64 mako_cidr_canon(MakoCidr *dst, const MakoCidr *src) -> MAKO_OK or MAKO_ERR_INVALID.
 * Validates CIDR and writes canonical network address (host bits masked to 0). */
FN_BEGIN mako_cidr_canon
    ldr     x2, [x1, #CIDR_FAMILY]
    ldr     x3, [x1, #CIDR_PREFIX]
    ldp     x4, x5, [x1, #CIDR_BYTES]
    rev     x4, x4
    rev     x5, x5
    cmp     x2, #MAKO_IP_V4
    b.eq    .Lcn_v4
    cmp     x2, #MAKO_IP_V6
    b.ne    .Lcn_inv
    cmp     x3, #128
    b.hi    .Lcn_inv
    b       .Lcn_mask
.Lcn_v4:
    cmp     x3, #32
    b.hi    .Lcn_inv
.Lcn_mask:
    cbz     x3, .Lcn_zero
    mov     x6, #-1
    cmp     x3, #64
    b.hi    .Lcn_hi64
    mov     x7, #64
    sub     x7, x7, x3
    lsl     x8, x6, x7
    mov     x9, #0
    b       .Lcn_store
.Lcn_hi64:
    mov     x8, x6
    mov     x7, #128
    sub     x7, x7, x3
    lsl     x9, x6, x7
    b       .Lcn_store
.Lcn_zero:
    mov     x8, #0
    mov     x9, #0
.Lcn_store:
    and     x4, x4, x8
    and     x5, x5, x9
    rev     x4, x4
    rev     x5, x5
    str     x2, [x0, #CIDR_FAMILY]
    stp     x4, x5, [x0, #CIDR_BYTES]
    str     x3, [x0, #CIDR_PREFIX]
    mov     x0, #MAKO_OK
    ret
.Lcn_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cidr_canon

/* u64 mako_gater_init(MakoPeerGater *g) -> 0. Clears all 4 bounded set counters. */
FN_BEGIN mako_gater_init
    stp     xzr, xzr, [x0, #GATER_BLK_PEER_CNT]
    stp     xzr, xzr, [x0, #GATER_BLK_ADDR_CNT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_gater_init

/* i64 mako_gater_peer_find(const u8 *arr, u64 cnt, const u8 peer[16]) -> idx or -1. */
FN_BEGIN mako_gater_peer_find
    cmp     x1, #MAKO_GATER_CAP
    b.hi    .Lgpf_none
    ldp     x3, x4, [x2, #0]
    mov     x5, #0
.Lgpf_loop:
    cmp     x5, x1
    b.hs    .Lgpf_none
    add     x6, x0, x5, lsl #4
    ldp     x7, x8, [x6, #0]
    eor     x7, x7, x3
    eor     x8, x8, x4
    orr     x7, x7, x8
    cbz     x7, .Lgpf_hit
    add     x5, x5, #1
    b       .Lgpf_loop
.Lgpf_hit:
    mov     x0, x5
    ret
.Lgpf_none:
    mov     x0, #-1
    ret
FN_END mako_gater_peer_find

/* i64 mako_gater_peer_add(u8 *arr, u64 *cnt_ptr, const u8 peer[16]) -> MAKO_OK or -14. */
FN_BEGIN mako_gater_peer_add
    ldr     x3, [x1, #0]
    cmp     x3, #MAKO_GATER_CAP
    b.hi    .Lgpa_full_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* arr */
    mov     x20, x1                         /* cnt_ptr */
    mov     x21, x2                         /* peer */
    mov     x22, x3                         /* cnt */
    mov     x1, x3
    bl      SYM(mako_gater_peer_find)
    tbz     x0, #63, .Lgpa_ok
    cmp     x22, #MAKO_GATER_CAP
    b.hs    .Lgpa_full
    ldp     x4, x5, [x21, #0]
    add     x6, x19, x22, lsl #4
    add     x7, x22, #1
    mov     x8, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x4, x5, [x6, #0]
    str     x7, [x8, #0]
    mov     x0, #MAKO_OK
    ret
.Lgpa_ok:
    mov     x0, #MAKO_OK
    b       .Lgpa_ret
.Lgpa_full:
    mov     x0, #MAKO_ERR_FULL
.Lgpa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lgpa_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_gater_peer_add

/* i64 mako_gater_peer_del(u8 *arr, u64 *cnt_ptr, const u8 peer[16]) -> MAKO_OK or -1. */
FN_BEGIN mako_gater_peer_del
    ldr     x3, [x1, #0]
    cbz     x3, .Lgpd_ok_fast
    cmp     x3, #MAKO_GATER_CAP
    b.hi    .Lgpd_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* arr */
    mov     x20, x1                         /* cnt_ptr */
    mov     x21, x3                         /* cnt */
    mov     x1, x3
    bl      SYM(mako_gater_peer_find)
    tbnz    x0, #63, .Lgpd_done
    sub     x4, x21, #1                     /* last = cnt - 1 */
    add     x5, x19, x4, lsl #4
    add     x6, x19, x0, lsl #4
    ldp     x7, x8, [x5, #0]
    mov     x9, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x7, x8, [x6, #0]
    str     x4, [x9, #0]
    mov     x0, #MAKO_OK
    ret
.Lgpd_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lgpd_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lgpd_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gater_peer_del

/* i64 mako_gater_block_peer(MakoPeerGater *g, const u8 peer[16]) -> MAKO_OK or -14. */
FN_BEGIN mako_gater_block_peer
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    add     x1, x0, #GATER_BLK_PEER_CNT
    add     x0, x0, #GATER_BLK_PEERS
    bl      SYM(mako_gater_peer_add)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_block_peer

/* i64 mako_gater_unblock_peer(MakoPeerGater *g, const u8 peer[16]) -> MAKO_OK or -1. */
FN_BEGIN mako_gater_unblock_peer
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    add     x1, x0, #GATER_BLK_PEER_CNT
    add     x0, x0, #GATER_BLK_PEERS
    bl      SYM(mako_gater_peer_del)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_unblock_peer

/* u64 mako_gater_is_peer_blocked(const MakoPeerGater *g, const u8 peer[16]) -> 0|1. */
FN_BEGIN mako_gater_is_peer_blocked
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    ldr     x1, [x0, #GATER_BLK_PEER_CNT]
    add     x0, x0, #GATER_BLK_PEERS
    bl      SYM(mako_gater_peer_find)
    cmp     x0, #0
    cset    x0, ge
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_is_peer_blocked

/* i64 mako_gater_protect_peer(MakoPeerGater *g, const u8 peer[16]) -> MAKO_OK or -14. */
FN_BEGIN mako_gater_protect_peer
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    add     x1, x0, #GATER_PROT_PEER_CNT
    add     x0, x0, #GATER_PROT_PEERS
    bl      SYM(mako_gater_peer_add)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_protect_peer

/* i64 mako_gater_unprotect_peer(MakoPeerGater *g, const u8 peer[16]) -> MAKO_OK or -1. */
FN_BEGIN mako_gater_unprotect_peer
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    add     x1, x0, #GATER_PROT_PEER_CNT
    add     x0, x0, #GATER_PROT_PEERS
    bl      SYM(mako_gater_peer_del)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_unprotect_peer

/* u64 mako_gater_is_peer_protected(const MakoPeerGater *g, const u8 peer[16]) -> 0|1. */
FN_BEGIN mako_gater_is_peer_protected
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    ldr     x1, [x0, #GATER_PROT_PEER_CNT]
    add     x0, x0, #GATER_PROT_PEERS
    bl      SYM(mako_gater_peer_find)
    cmp     x0, #0
    cset    x0, ge
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_is_peer_protected

/* i64 mako_gater_addr_find(const MakoPeerGater *g, const MakoIpAddr *ip) -> idx or -1.
 * Normalizes query IP (IPv4 masks trailing 12 bytes to 0) before scanning blocked_addrs. */
FN_BEGIN mako_gater_addr_find
    ldr     x2, [x0, #GATER_BLK_ADDR_CNT]
    cmp     x2, #MAKO_GATER_CAP
    b.hi    .Lgaf_none
    ldr     x3, [x1, #IP_FAMILY]
    ldp     x4, x5, [x1, #IP_BYTES]
    rev     x4, x4
    rev     x5, x5
    cmp     x3, #MAKO_IP_V4
    b.eq    .Lgaf_v4
    cmp     x3, #MAKO_IP_V6
    b.ne    .Lgaf_none
    b       .Lgaf_scan
.Lgaf_v4:
    lsr     x4, x4, #32
    lsl     x4, x4, #32
    mov     x5, #0
.Lgaf_scan:
    rev     x4, x4
    rev     x5, x5
    add     x6, x0, #GATER_BLK_ADDRS
    mov     x7, #IP_SIZE
    mov     x8, #0
.Lgaf_loop:
    cmp     x8, x2
    b.hs    .Lgaf_none
    mul     x9, x8, x7
    add     x9, x6, x9
    ldr     x10, [x9, #IP_FAMILY]
    ldp     x11, x12, [x9, #IP_BYTES]
    eor     x10, x10, x3
    eor     x11, x11, x4
    eor     x12, x12, x5
    orr     x10, x10, x11
    orr     x10, x10, x12
    cbz     x10, .Lgaf_hit
    add     x8, x8, #1
    b       .Lgaf_loop
.Lgaf_hit:
    mov     x0, x8
    ret
.Lgaf_none:
    mov     x0, #-1
    ret
FN_END mako_gater_addr_find

/* i64 mako_gater_block_addr(MakoPeerGater *g, const MakoIpAddr *ip) -> MAKO_OK, -1, or -14. */
FN_BEGIN mako_gater_block_addr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* g */
    mov     x20, x1                         /* ip */
    mov     x0, x20
    bl      SYM(mako_ip_load_norm)
    cbz     x0, .Lgba_inv
    mov     x21, x1                         /* fam */
    rev     x22, x2                         /* raw_hi_norm */
    rev     x23, x3                         /* raw_lo_norm */
    ldr     x4, [x19, #GATER_BLK_ADDR_CNT]
    cmp     x4, #MAKO_GATER_CAP
    b.hi    .Lgba_full
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_gater_addr_find)
    tbz     x0, #63, .Lgba_ok
    ldr     x4, [x19, #GATER_BLK_ADDR_CNT]
    cmp     x4, #MAKO_GATER_CAP
    b.hs    .Lgba_full
    mov     x5, #IP_SIZE
    mul     x6, x4, x5
    add     x6, x19, x6
    add     x6, x6, #GATER_BLK_ADDRS
    add     x7, x4, #1
    mov     x8, x19
    mov     x9, x21
    mov     x10, x22
    mov     x11, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x6, #IP_FAMILY]
    stp     x10, x11, [x6, #IP_BYTES]
    str     x7, [x8, #GATER_BLK_ADDR_CNT]
    mov     x0, #MAKO_OK
    ret
.Lgba_ok:
    mov     x0, #MAKO_OK
    b       .Lgba_ret
.Lgba_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lgba_ret
.Lgba_full:
    mov     x0, #MAKO_ERR_FULL
.Lgba_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_gater_block_addr

/* i64 mako_gater_unblock_addr(MakoPeerGater *g, const MakoIpAddr *ip) -> MAKO_OK or -1. */
FN_BEGIN mako_gater_unblock_addr
    ldr     x2, [x0, #GATER_BLK_ADDR_CNT]
    cbz     x2, .Lgua_ok_fast
    cmp     x2, #MAKO_GATER_CAP
    b.hi    .Lgua_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* g */
    mov     x20, x2                         /* cnt */
    bl      SYM(mako_gater_addr_find)
    tbnz    x0, #63, .Lgua_done
    sub     x3, x20, #1                     /* last = cnt - 1 */
    mov     x4, #IP_SIZE
    mul     x5, x3, x4
    mul     x6, x0, x4
    add     x7, x19, #GATER_BLK_ADDRS
    add     x5, x7, x5                      /* last_ptr */
    add     x6, x7, x6                      /* dst_ptr */
    ldr     x8, [x5, #IP_FAMILY]
    ldp     x9, x10, [x5, #IP_BYTES]
    mov     x11, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x8, [x6, #IP_FAMILY]
    stp     x9, x10, [x6, #IP_BYTES]
    str     x3, [x11, #GATER_BLK_ADDR_CNT]
    mov     x0, #MAKO_OK
    ret
.Lgua_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
.Lgua_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lgua_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gater_unblock_addr

/* i64 mako_gater_subnet_find_canon(const MakoPeerGater *g, const MakoCidr *canon) -> idx/-1. */
FN_BEGIN mako_gater_subnet_find_canon
    ldr     x2, [x0, #GATER_BLK_SUBNET_CNT]
    cmp     x2, #MAKO_GATER_CAP
    b.hi    .Lgsf_none
    ldp     x3, x4, [x1, #0]                /* fam, raw_hi */
    ldp     x5, x6, [x1, #16]               /* raw_lo, prefix */
    add     x7, x0, #GATER_BLK_SUBNETS
    mov     x8, #0
.Lgsf_loop:
    cmp     x8, x2
    b.hs    .Lgsf_none
    add     x9, x7, x8, lsl #5
    ldp     x10, x11, [x9, #0]
    ldp     x12, x13, [x9, #16]
    eor     x10, x10, x3
    eor     x11, x11, x4
    eor     x12, x12, x5
    eor     x13, x13, x6
    orr     x10, x10, x11
    orr     x12, x12, x13
    orr     x10, x10, x12
    cbz     x10, .Lgsf_hit
    add     x8, x8, #1
    b       .Lgsf_loop
.Lgsf_hit:
    mov     x0, x8
    ret
.Lgsf_none:
    mov     x0, #-1
    ret
FN_END mako_gater_subnet_find_canon

/* i64 mako_gater_block_subnet(MakoPeerGater *g, const MakoCidr *net) -> MAKO_OK, -1, or -14. */
FN_BEGIN mako_gater_block_subnet
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* canon MakoCidr[32] at [sp, #32..63] */
    mov     x19, x0                         /* g */
    add     x0, sp, #32
    bl      SYM(mako_cidr_canon)
    cbnz    x0, .Lgbs_ret
    ldr     x2, [x19, #GATER_BLK_SUBNET_CNT]
    cmp     x2, #MAKO_GATER_CAP
    b.hi    .Lgbs_full
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_gater_subnet_find_canon)
    tbz     x0, #63, .Lgbs_ok
    ldr     x2, [x19, #GATER_BLK_SUBNET_CNT]
    cmp     x2, #MAKO_GATER_CAP
    b.hs    .Lgbs_full
    ldp     x3, x4, [sp, #32]
    ldp     x5, x6, [sp, #48]
    add     x7, x19, #GATER_BLK_SUBNETS
    add     x7, x7, x2, lsl #5
    add     x8, x2, #1
    mov     x9, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x3, x4, [x7, #0]
    stp     x5, x6, [x7, #16]
    str     x8, [x9, #GATER_BLK_SUBNET_CNT]
    mov     x0, #MAKO_OK
    ret
.Lgbs_ok:
    mov     x0, #MAKO_OK
    b       .Lgbs_ret
.Lgbs_full:
    mov     x0, #MAKO_ERR_FULL
.Lgbs_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_gater_block_subnet

/* i64 mako_gater_unblock_subnet(MakoPeerGater *g, const MakoCidr *net) -> MAKO_OK or -1. */
FN_BEGIN mako_gater_unblock_subnet
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* canon MakoCidr[32] at [sp, #32..63] */
    mov     x19, x0                         /* g */
    ldr     x20, [x19, #GATER_BLK_SUBNET_CNT]
    cmp     x20, #MAKO_GATER_CAP
    b.hi    .Lgus_inv
    add     x0, sp, #32
    bl      SYM(mako_cidr_canon)
    cbnz    x0, .Lgus_ret
    cbz     x20, .Lgus_ok
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_gater_subnet_find_canon)
    tbnz    x0, #63, .Lgus_ok
    sub     x2, x20, #1                     /* last = cnt - 1 */
    add     x3, x19, #GATER_BLK_SUBNETS
    add     x4, x3, x2, lsl #5              /* last_ptr */
    add     x5, x3, x0, lsl #5              /* dst_ptr */
    ldp     x6, x7, [x4, #0]
    ldp     x8, x9, [x4, #16]
    mov     x10, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x6, x7, [x5, #0]
    stp     x8, x9, [x5, #16]
    str     x2, [x10, #GATER_BLK_SUBNET_CNT]
    mov     x0, #MAKO_OK
    ret
.Lgus_ok:
    mov     x0, #MAKO_OK
    b       .Lgus_ret
.Lgus_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lgus_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_gater_unblock_subnet

/* u64 mako_gater_is_ip_in_subnets(const MakoPeerGater *g, const MakoIpAddr *ip) -> 0|1. */
FN_BEGIN mako_gater_is_ip_in_subnets
    ldr     x2, [x0, #GATER_BLK_SUBNET_CNT]
    cmp     x2, #MAKO_GATER_CAP
    b.hi    .Lgis_no_fast
    cbz     x2, .Lgis_no_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #GATER_BLK_SUBNETS
    mov     x20, x1                         /* ip */
    mov     x21, x2                         /* cnt */
    mov     x22, #0                         /* i */
.Lgis_loop:
    cmp     x22, x21
    b.hs    .Lgis_no
    add     x0, x19, x22, lsl #5
    mov     x1, x20
    bl      SYM(mako_cidr_contains)
    cbnz    x0, .Lgis_yes
    add     x22, x22, #1
    b       .Lgis_loop
.Lgis_yes:
    mov     x0, #1
    b       .Lgis_ret
.Lgis_no:
    mov     x0, #0
.Lgis_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lgis_no_fast:
    mov     x0, #0
    ret
FN_END mako_gater_is_ip_in_subnets

/* u64 mako_gater_can_connect(const MakoPeerGater *g, const u8 peer[16],
 *                            const MakoIpAddr *ip) -> MAKO_GATE_*.
 * Exact check order matching base-ref gater.rs: peer -> valid ip -> addr -> subnet -> allow. */
FN_BEGIN mako_gater_can_connect
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* g */
    mov     x20, x1                         /* peer */
    mov     x21, x2                         /* ip */
    bl      SYM(mako_gater_is_peer_blocked)
    cbnz    x0, .Lgcc_peer
    mov     x0, x21
    bl      SYM(mako_ip_load_norm)
    cbz     x0, .Lgcc_badip
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_gater_addr_find)
    tbz     x0, #63, .Lgcc_addr
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_gater_is_ip_in_subnets)
    cbnz    x0, .Lgcc_sub
    mov     x0, #MAKO_GATE_ALLOW
    b       .Lgcc_ret
.Lgcc_peer:
    mov     x0, #MAKO_GATE_PEER_BLOCKED
    b       .Lgcc_ret
.Lgcc_badip:
    mov     x0, #MAKO_GATE_BAD_IP
    b       .Lgcc_ret
.Lgcc_addr:
    mov     x0, #MAKO_GATE_ADDR_BLOCKED
    b       .Lgcc_ret
.Lgcc_sub:
    mov     x0, #MAKO_GATE_SUBNET_BLOCKED
.Lgcc_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_gater_can_connect

/* u64 mako_gater_can_disconnect(const MakoPeerGater *g, const u8 peer[16]) -> 0|1.
 * Protected peers cannot be disconnected (returns 1 iff !is_peer_protected). */
FN_BEGIN mako_gater_can_disconnect
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_gater_is_peer_protected)
    eor     x0, x0, #1
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gater_can_disconnect
