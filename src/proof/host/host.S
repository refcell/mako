/* OP Stack Preimage Host Server (offline WitnessStore + live RPC hint router over IoVtable). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "../client/client_defs.inc"
#include "host_defs.inc"

/* void mako_proof_host_init(srv, oracle_vt, hint_vt, store, route_cb, route_ctx). */
FN_BEGIN mako_proof_host_init
    stp     x1, x2, [x0, #HSRV_ORACLE_VT]
    stp     x3, x4, [x0, #HSRV_STORE]
    stp     x5, xzr, [x0, #HSRV_ROUTE_CTX]
    ret
FN_END mako_proof_host_init

/* i64 mako_proof_host_put_keccak(store, val, val_len, out_hash[32]) -> 0 / ERR. */
FN_BEGIN mako_proof_host_put_keccak
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = pkey[32] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x22
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    add     x0, sp, #48
    mov     x1, x22
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_mpt_store_put)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_host_put_keccak

/* i64 mako_proof_host_put_sha256(store, val, val_len, out_hash[32]) -> 0 / ERR. */
FN_BEGIN mako_proof_host_put_sha256
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = pkey[32] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x22
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256)
    add     x0, sp, #48
    mov     x1, x22
    mov     x2, #PREIMAGE_KEY_SHA256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_mpt_store_put)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_host_put_sha256

/* i64 mako_proof_host_put_local_b256(store, local_ident, val[32]) -> 0 / ERR. */
FN_BEGIN mako_proof_host_put_local_b256
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = pkey[32] */
    mov     x19, x0
    mov     x20, x2
    add     x0, sp, #32
    bl      SYM(mako_preimage_key_local)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    mov     x3, #32
    bl      SYM(mako_mpt_store_put)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_proof_host_put_local_b256

/* i64 mako_proof_host_put_local_u64(store, local_ident, val) -> 0 / ERR. */
FN_BEGIN mako_proof_host_put_local_u64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = pkey[32], [sp,#64..71] = be64(val) */
    mov     x19, x0
    rev     x20, x2
    str     x20, [sp, #64]
    add     x0, sp, #32
    bl      SYM(mako_preimage_key_local)
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #64
    mov     x3, #8
    bl      SYM(mako_mpt_store_put)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_host_put_local_u64

/* i64 mako_proof_host_seed_boot(MakoWitnessStore *store, const MakoBootInfo *boot) -> 0 / ERR. */
FN_BEGIN mako_proof_host_seed_boot
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #LOCAL_IDENT_L1_HEAD
    add     x2, x20, #BOOT_L1_HEAD
    bl      SYM(mako_proof_host_put_local_b256)
    cbnz    x0, .Lhsb_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_OUTPUT_ROOT
    add     x2, x20, #BOOT_AGREED_OUT_ROOT
    bl      SYM(mako_proof_host_put_local_b256)
    cbnz    x0, .Lhsb_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_CLAIM
    add     x2, x20, #BOOT_CLAIMED_OUT_ROOT
    bl      SYM(mako_proof_host_put_local_b256)
    cbnz    x0, .Lhsb_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_CLAIM_BLOCK
    ldr     x2, [x20, #BOOT_CLAIMED_BLOCK]
    bl      SYM(mako_proof_host_put_local_u64)
    cbnz    x0, .Lhsb_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_CHAIN_ID
    ldr     x2, [x20, #BOOT_CHAIN_ID]
    bl      SYM(mako_proof_host_put_local_u64)
.Lhsb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_proof_host_seed_boot

/* i64 mako_proof_host_split_hint(hint, len, *out_tag_len, *out_data_off, *out_data_len).
 * Splits OP Stack "<hint_type> <hint_data>" requiring exactly one ASCII space separator. */
FN_BEGIN mako_proof_host_split_hint
    mov     x5, #0              /* i = 0 */
    mov     x6, #0              /* space_cnt = 0 */
    mov     x7, #0              /* first_space = 0 */
.Lhsh_loop:
    cmp     x5, x1
    b.hs    .Lhsh_done
    ldrb    w8, [x0, x5]
    cmp     w8, #0x20
    b.ne    .Lhsh_next
    cbnz    x6, .Lhsh_bad       /* more than one space -> invalid */
    mov     x7, x5
    mov     x6, #1
.Lhsh_next:
    add     x5, x5, #1
    b       .Lhsh_loop
.Lhsh_done:
    cbz     x6, .Lhsh_bad       /* no space */
    cbz     x7, .Lhsh_bad       /* empty tag */
    add     x8, x7, #1          /* data_off */
    cmp     x8, x1
    b.hs    .Lhsh_bad           /* empty data */
    sub     x9, x1, x8          /* data_len */
    str     x7, [x2]
    str     x8, [x3]
    str     x9, [x4]
    mov     x0, #MAKO_OK
    ret
.Lhsh_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proof_host_split_hint

/* i64 mako_proof_host_serve_preimage(MakoHostServer *srv) -> 0 / ERR. */
FN_BEGIN mako_proof_host_serve_preimage
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp,#32..63]=key[32], [sp,#64]=val_ptr, [sp,#72]=val_len */
    mov     x19, x0
    ldr     x0, [x19, #HSRV_ORACLE_VT]
    add     x1, sp, #32
    bl      SYM(mako_preimage_oracle_read_req)
    cbnz    x0, .Lhsp_ret
    ldr     x0, [x19, #HSRV_STORE]
    add     x1, sp, #32
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lhsp_ret
    ldr     x0, [x19, #HSRV_ORACLE_VT]
    ldp     x1, x2, [sp, #64]
    bl      SYM(mako_preimage_oracle_write_resp)
    cbnz    x0, .Lhsp_ret
    ldr     x1, [x19, #HSRV_SERVED_CNT]
    add     x1, x1, #1
    str     x1, [x19, #HSRV_SERVED_CNT]
    mov     x0, #MAKO_OK
.Lhsp_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_host_serve_preimage

/* i64 mako_proof_host_serve_hint(MakoHostServer *srv, u8 *scratch, u64 cap) -> 0 / ERR.
 * Always writes 1-byte ack after reading a hint so the client never deadlocks. */
FN_BEGIN mako_proof_host_serve_hint
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=hlen, [sp,#56]=tag_len, [sp,#64]=data_off, [sp,#72]=data_len */
    mov     x19, x0
    mov     x20, x1
    ldr     x0, [x19, #HSRV_HINT_VT]
    add     x3, sp, #48
    bl      SYM(mako_preimage_hint_read)
    cbnz    x0, .Lhshs_ret
    mov     x0, x20
    ldr     x1, [sp, #48]
    add     x2, sp, #56
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_proof_host_split_hint)
    mov     x21, x0
    cbnz    x21, .Lhshs_ack
    ldr     x22, [x19, #HSRV_ROUTE_CB]
    cbz     x22, .Lhshs_ack
    ldr     x0, [x19, #HSRV_ROUTE_CTX]
    mov     x1, x20
    ldr     x2, [sp, #56]
    ldr     x3, [sp, #64]
    add     x3, x20, x3
    ldr     x4, [sp, #72]
    ldr     x5, [x19, #HSRV_STORE]
    blr     x22
    mov     x21, x0
.Lhshs_ack:
    ldr     x0, [x19, #HSRV_HINT_VT]
    bl      SYM(mako_preimage_hint_ack)
    cbnz    x21, .Lhshs_prop
    b       .Lhshs_ret
.Lhshs_prop:
    mov     x0, x21
.Lhshs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_proof_host_serve_hint
