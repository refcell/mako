"""Formal Z3 specifications for AWS Nitro Enclave protocol & host enclave pool."""

import z3
from aarch64_sem import (
    MemRegion,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)


def _bswap64(v):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_BOUNDS = bv64(-4)
MAKO_ERR_NOT_FOUND = bv64(-13)
MAKO_ERR_FULL = bv64(-14)
MAKO_ERR_CRYPTO = bv64(-15)

NITRO_MAX_WRITE_CHUNK = 28672
NITRO_MAX_USER_DATA = 512
NITRO_MAX_NONCE = 512
NITRO_MAX_FRAME_PAYLOAD = 1048576
NITRO_MAX_ENCLAVES = 16

NITRO_REQ_SIGNER_ATTEST = 2
NITRO_RESP_FAILURE = 4

NENC_SIZE = 128
NENC_ENCLAVE_ID = 24
NENC_IMAGE_HASH = 32
NENC_IS_VALID = 64
NENC_IN_FLIGHT = 72
NENC_CONSEC_FAIL = 80
NENC_COOLDOWN_UNTIL = 88
NENC_RPC_ERR = 96
NENC_TOTAL_PROVED = 104
NENC_LAST_LEASE_L2 = 112

NPOOL_SIZE = 64
NPOOL_ENCLAVES = 0
NPOOL_COUNT = 8
NPOOL_HEALTH_LATCHED = 16
NPOOL_HAS_PENDING = 24
NPOOL_PENDING_HASH = 32

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4020_0000)
_C_BASE = bv64(0x4040_0000)
_D_BASE = bv64(0x4060_0000)
_E_BASE = bv64(0x4080_0000)


def _in_buf(base, cap, addr, n):
    end = addr + n
    return z3.And(
        z3.UGE(addr, base),
        z3.UGE(end, addr),
        z3.ULE(end, base + cap),
    )


def _pool_frame_inv(entry, st, frame_sz, save_regs):
    conds = [
        st.sp == entry.sp - bv64(frame_sz),
        load_le(st.mem, st.sp, 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
    ]
    for off, reg in save_regs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == entry.regs[reg])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_nitro_vsock_next_chunk
# ---------------------------------------------------------------------------
def _post_vsock_next_chunk(entry, st):
    rem = entry.regs[0]
    cap = bv64(NITRO_MAX_WRITE_CHUNK)
    exp = z3.If(z3.ULT(rem, cap), rem, cap)
    return z3.And(
        st.regs[0] == exp,
        z3.ULE(st.regs[0], cap),
        z3.ULE(st.regs[0], rem),
    )


register_spec(ProofSpec(
    name="mako_nitro_vsock_next_chunk",
    postcond=_post_vsock_next_chunk,
))


# ---------------------------------------------------------------------------
# 2. mako_nitro_req_validate
# ---------------------------------------------------------------------------
def _post_req_validate(entry, st):
    kind, ud, nc = entry.regs[0], entry.regs[1], entry.regs[2]
    is_att = kind == bv64(NITRO_REQ_SIGNER_ATTEST)
    bad_att = z3.And(
        is_att,
        z3.Or(z3.UGT(ud, bv64(NITRO_MAX_USER_DATA)), z3.UGT(nc, bv64(NITRO_MAX_NONCE))),
    )
    exp = z3.If(
        z3.UGT(kind, bv64(NITRO_REQ_SIGNER_ATTEST)),
        MAKO_ERR_INVALID,
        z3.If(bad_att, MAKO_ERR_BOUNDS, MAKO_OK),
    )
    return st.regs[0] == exp


register_spec(ProofSpec(
    name="mako_nitro_req_validate",
    postcond=_post_req_validate,
))


# ---------------------------------------------------------------------------
# 3. mako_nitro_frame_encode_req
# ---------------------------------------------------------------------------
def _setup_frame_encode_req(st):
    st.regs[0] = _A_BASE
    st.regs[3] = _B_BASE
    cap = st.regs[1]
    plen = st.regs[4]
    st.path_conds.append(z3.ULE(cap, bv64(NITRO_MAX_FRAME_PAYLOAD + 64)))
    st.regions.append(MemRegion("out", _A_BASE, cap, True))
    st.regions.append(MemRegion("payload", _B_BASE, plen, False))


def _call_frame_encode_req(st, target, obligations):
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        cap = st.regions[0].length
        plen = st.regions[1].length
        obligations.append((
            "bytes_copy_dst",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_A_BASE, cap, dst, n)),
        ))
        obligations.append((
            "bytes_copy_src",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_B_BASE, plen, src, n)),
        ))
        clobber_caller_saved(st, "ncpy")
        return True
    return False


def _post_frame_encode_req(entry, st):
    cap, kind, plen = entry.regs[1], entry.regs[2], entry.regs[4]
    ok = z3.And(
        z3.ULE(kind, bv64(NITRO_REQ_SIGNER_ATTEST)),
        z3.ULE(plen, bv64(NITRO_MAX_FRAME_PAYLOAD)),
        z3.UGE(cap, plen + bv64(12)),
    )
    return z3.And(
        z3.Implies(z3.UGT(kind, bv64(NITRO_REQ_SIGNER_ATTEST)),
                   st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.And(z3.ULE(kind, bv64(NITRO_REQ_SIGNER_ATTEST)), z3.Not(ok)),
                   st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(ok, z3.And(
            st.regs[0] == plen + bv64(12),
            load_le(st.mem, _A_BASE, 8) == _bswap64(plen + bv64(4)),
            load_le(st.mem, _A_BASE + bv64(8), 4) == z3.Extract(31, 0, kind),
        )),
    )


register_spec(ProofSpec(
    name="mako_nitro_frame_encode_req",
    setup=_setup_frame_encode_req,
    call_handler=_call_frame_encode_req,
    postcond=_post_frame_encode_req,
))


# ---------------------------------------------------------------------------
# 4. mako_nitro_frame_decode_resp
# ---------------------------------------------------------------------------
def _setup_frame_decode_resp(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regs[4] = _D_BASE
    blen = st.regs[1]
    st.path_conds.append(z3.ULE(blen, bv64(NITRO_MAX_FRAME_PAYLOAD + 64)))
    st.regions.append(MemRegion("buf", _A_BASE, blen, False))
    st.regions.append(MemRegion("out_kind", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_off", _C_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_len", _D_BASE, bv64(8), True))


def _post_frame_decode_resp(entry, st):
    blen = entry.regs[1]
    flen = _bswap64(load_le(entry.mem, _A_BASE, 8))
    kind32 = load_le(entry.mem, _A_BASE + bv64(8), 4)
    kind64 = z3.ZeroExt(32, kind32)
    ok = z3.And(
        z3.UGE(blen, bv64(12)),
        z3.UGE(flen, bv64(4)),
        z3.ULE(flen, blen - bv64(8)),
        z3.ULE(kind32, z3.BitVecVal(NITRO_RESP_FAILURE, 32)),
    )
    return z3.And(
        z3.Implies(ok, z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, _B_BASE, 8) == kind64,
            load_le(st.mem, _C_BASE, 8) == bv64(12),
            load_le(st.mem, _D_BASE, 8) == flen - bv64(4),
        )),
        z3.Implies(z3.Not(ok), z3.Or(
            st.regs[0] == MAKO_ERR_BOUNDS,
            st.regs[0] == MAKO_ERR_INVALID,
        )),
    )


register_spec(ProofSpec(
    name="mako_nitro_frame_decode_resp",
    setup=_setup_frame_decode_resp,
    postcond=_post_frame_decode_resp,
))


# ---------------------------------------------------------------------------
# 5. mako_nitro_attest_encode_req
# ---------------------------------------------------------------------------
def _setup_attest_encode_req(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[4] = _C_BASE
    cap = st.regs[1]
    ud = st.regs[3]
    nc = st.regs[5]
    st.path_conds.append(z3.ULE(cap, bv64(2048)))
    st.regions.append(MemRegion("out", _A_BASE, cap, True))
    st.regions.append(MemRegion("ud", _B_BASE, ud, False))
    st.regions.append(MemRegion("nc", _C_BASE, nc, False))


def _call_attest_encode_req(st, target, obligations):
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        cap = st.regions[0].length
        ud = st.regions[1].length
        nc = st.regions[2].length
        obligations.append((
            "attest_copy_dst",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_A_BASE, cap, dst, n)),
        ))
        obligations.append((
            "attest_copy_src",
            z3.Implies(z3.And(*st.path_conds), z3.Or(
                _in_buf(_B_BASE, ud, src, n),
                _in_buf(_C_BASE, nc, src, n),
            )),
        ))
        clobber_caller_saved(st, "acpy")
        return True
    return False


def _post_attest_encode_req(entry, st):
    cap, ud, nc = entry.regs[1], entry.regs[3], entry.regs[5]
    ok = z3.And(
        z3.ULE(ud, bv64(NITRO_MAX_USER_DATA)),
        z3.ULE(nc, bv64(NITRO_MAX_NONCE)),
        z3.UGE(cap, ud + nc + bv64(20)),
    )
    return z3.And(
        z3.Implies(z3.Not(ok), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(ok, z3.And(
            st.regs[0] == ud + nc + bv64(20),
            load_le(st.mem, _A_BASE, 8) == _bswap64(ud + nc + bv64(12)),
            load_le(st.mem, _A_BASE + bv64(8), 4) == z3.BitVecVal(NITRO_REQ_SIGNER_ATTEST, 32),
            load_le(st.mem, _A_BASE + bv64(12), 4) == z3.Extract(31, 0, ud),
            load_le(st.mem, _A_BASE + bv64(16) + ud, 4) == z3.Extract(31, 0, nc),
        )),
    )


register_spec(ProofSpec(
    name="mako_nitro_attest_encode_req",
    setup=_setup_attest_encode_req,
    call_handler=_call_attest_encode_req,
    postcond=_post_attest_encode_req,
))


# ---------------------------------------------------------------------------
# 6. mako_nitro_pool_init
# ---------------------------------------------------------------------------
def _setup_pool_init(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("pool", _A_BASE, bv64(NPOOL_SIZE), True))


def _post_pool_init(entry, st):
    cnt = entry.regs[2]
    ok = z3.And(cnt != bv64(0), z3.ULE(cnt, bv64(NITRO_MAX_ENCLAVES)))
    return z3.And(
        z3.Implies(cnt == bv64(0), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.UGT(cnt, bv64(NITRO_MAX_ENCLAVES)), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(ok, z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, _A_BASE + bv64(NPOOL_ENCLAVES), 8) == _B_BASE,
            load_le(st.mem, _A_BASE + bv64(NPOOL_COUNT), 8) == cnt,
            load_le(st.mem, _A_BASE + bv64(NPOOL_HEALTH_LATCHED), 8) == bv64(0),
            load_le(st.mem, _A_BASE + bv64(NPOOL_HAS_PENDING), 8) == bv64(0),
        )),
    )


register_spec(ProofSpec(
    name="mako_nitro_pool_init",
    setup=_setup_pool_init,
    postcond=_post_pool_init,
))


# ---------------------------------------------------------------------------
# 7. mako_nitro_pool_set_pending_hash
# ---------------------------------------------------------------------------
def _setup_set_pending_hash(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("pool", _A_BASE, bv64(NPOOL_SIZE), True))
    st.regions.append(MemRegion("hash", _B_BASE, bv64(32), False))


def _call_set_pending_hash(st, target, obligations):
    if target == "mako_bytes_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, "pending_is_zero")
        is_z = z3.And(*[
            load_le(st.mem, _B_BASE + bv64(i * 8), 8) == bv64(0)
            for i in range(4)
        ])
        clobber_caller_saved(st, "zchk")
        st.regs[0] = z3.If(is_z, bv64(1), bv64(0))
        return True
    return False


def _post_set_pending_hash(entry, st):
    is_z = z3.And(*[
        load_le(entry.mem, _B_BASE + bv64(i * 8), 8) == bv64(0)
        for i in range(4)
    ])
    return z3.And(
        z3.Implies(is_z, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.Not(is_z), z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, _A_BASE + bv64(NPOOL_HAS_PENDING), 8) == bv64(1),
            load_le(st.mem, _A_BASE + bv64(NPOOL_PENDING_HASH), 8)
            == load_le(entry.mem, _B_BASE, 8),
        )),
    )


register_spec(ProofSpec(
    name="mako_nitro_pool_set_pending_hash",
    setup=_setup_set_pending_hash,
    call_handler=_call_set_pending_hash,
    postcond=_post_set_pending_hash,
))


# ---------------------------------------------------------------------------
# 8. mako_nitro_pool_validate_checker
# ---------------------------------------------------------------------------
def _setup_validate_checker(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _C_BASE
    st.regs[3] = _D_BASE
    st.mem = store_le(st.mem, _A_BASE + bv64(NPOOL_ENCLAVES), _B_BASE, 8)
    st.regions.append(MemRegion("pool", _A_BASE, bv64(NPOOL_SIZE), False))
    st.regions.append(MemRegion("encl", _B_BASE, bv64(NITRO_MAX_ENCLAVES * NENC_SIZE), False))
    st.regions.append(MemRegion("ids", _C_BASE, bv64(NITRO_MAX_ENCLAVES * 8), False))
    st.regions.append(MemRegion("out_idx", _D_BASE, bv64(8), True))


def _inv_validate_checker(entry, st):
    cnt = load_le(entry.mem, _A_BASE + bv64(NPOOL_COUNT), 8)
    return z3.And(
        st.regs[0] == _A_BASE,
        st.regs[1] == _C_BASE,
        st.regs[3] == _D_BASE,
        st.regs[4] == cnt,
        st.regs[5] == _B_BASE,
        cnt != bv64(0),
        entry.regs[2] == cnt,
        z3.ULE(cnt, bv64(NITRO_MAX_ENCLAVES)),
        z3.ULE(st.regs[6], cnt),
    )


def _var_validate_checker(entry, st):
    return st.regs[4] - st.regs[6]


def _post_validate_checker(entry, st):
    cnt = load_le(entry.mem, _A_BASE + bv64(NPOOL_COUNT), 8)
    ccnt = entry.regs[2]
    bad_cnt = z3.Or(cnt == bv64(0), z3.UGT(cnt, bv64(NITRO_MAX_ENCLAVES)), ccnt != cnt)
    out_i = load_le(st.mem, _D_BASE, 8)
    return z3.And(
        z3.Implies(bad_cnt, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(st.regs[0] == MAKO_OK, out_i == bv64(-1)),
        z3.Implies(st.regs[0] == MAKO_ERR_CRYPTO, z3.And(
            z3.ULT(out_i, cnt),
            load_le(entry.mem, _B_BASE + (out_i << 7) + bv64(NENC_ENCLAVE_ID), 8)
            != load_le(entry.mem, _C_BASE + (out_i << 3), 8),
        )),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_CRYPTO,
            st.regs[0] == MAKO_ERR_INVALID,
        ),
    )


register_spec(ProofSpec(
    name="mako_nitro_pool_validate_checker",
    setup=_setup_validate_checker,
    loops=[LoopInvariant(
        label=".Lnpv_loop",
        invariant=_inv_validate_checker,
        variant=_var_validate_checker,
        havoc_regs=[6, 7, 8, 9],
    )],
    postcond=_post_validate_checker,
))


# ---------------------------------------------------------------------------
# 9. mako_nitro_pool_check_health
# ---------------------------------------------------------------------------
def _setup_check_health(st):
    st.regs[0] = _A_BASE
    st.mem = store_le(st.mem, _A_BASE + bv64(NPOOL_ENCLAVES), _B_BASE, 8)
    st.regions.append(MemRegion("pool", _A_BASE, bv64(NPOOL_SIZE), True))
    st.regions.append(MemRegion("encl", _B_BASE, bv64(NITRO_MAX_ENCLAVES * NENC_SIZE), False))


def _call_check_health(st, target, obligations):
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "health_img_eq_a")
        check_mem_access(st, st.regs[1], 32, False, obligations, "health_img_eq_b")
        clobber_caller_saved(st, "heq")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return True
    return False


def _inv_check_health(entry, st):
    cnt = load_le(entry.mem, _A_BASE + bv64(NPOOL_COUNT), 8)
    return z3.And(
        *_pool_frame_inv(entry, st, 64, [
            (16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24),
        ]),
        st.regs[19] == _A_BASE,
        st.regs[20] == cnt,
        st.regs[21] == _B_BASE,
        cnt != bv64(0),
        load_le(entry.mem, _A_BASE + bv64(NPOOL_HEALTH_LATCHED), 8) == bv64(0),
        z3.ULE(cnt, bv64(NITRO_MAX_ENCLAVES)),
        z3.ULE(st.regs[23], cnt),
    )


def _var_check_health(entry, st):
    return st.regs[20] - st.regs[23]


def _post_check_health(entry, st):
    was_latched = load_le(entry.mem, _A_BASE + bv64(NPOOL_HEALTH_LATCHED), 8)
    now_latched = load_le(st.mem, _A_BASE + bv64(NPOOL_HEALTH_LATCHED), 8)
    return z3.And(
        z3.Implies(was_latched != bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(st.regs[0] == bv64(1), now_latched != bv64(0)),
        z3.Or(
            st.regs[0] == bv64(1),
            st.regs[0] == bv64(0),
            st.regs[0] == MAKO_ERR_INVALID,
        ),
    )


register_spec(ProofSpec(
    name="mako_nitro_pool_check_health",
    setup=_setup_check_health,
    call_handler=_call_check_health,
    loops=[LoopInvariant(
        label=".Lnph_loop",
        invariant=_inv_check_health,
        variant=_var_check_health,
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 23, 24],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=_post_check_health,
))


# ---------------------------------------------------------------------------
# 10. mako_nitro_pool_acquire
# ---------------------------------------------------------------------------
def _setup_pool_acquire(st):
    st.regs[0] = _A_BASE
    st.regs[3] = _C_BASE
    st.mem = store_le(st.mem, _A_BASE + bv64(NPOOL_ENCLAVES), _B_BASE, 8)
    st.regions.append(MemRegion("pool", _A_BASE, bv64(NPOOL_SIZE), False))
    st.regions.append(MemRegion("encl", _B_BASE, bv64(NITRO_MAX_ENCLAVES * NENC_SIZE), True))
    st.regions.append(MemRegion("out_idx", _C_BASE, bv64(8), True))


def _inv_pool_acquire(entry, st):
    cnt = load_le(entry.mem, _A_BASE + bv64(NPOOL_COUNT), 8)
    return z3.And(
        st.regs[0] == _A_BASE,
        st.regs[1] == entry.regs[1],
        st.regs[2] == entry.regs[2],
        st.regs[3] == _C_BASE,
        st.regs[4] == cnt,
        st.regs[5] == _B_BASE,
        cnt != bv64(0),
        z3.ULE(cnt, bv64(NITRO_MAX_ENCLAVES)),
        z3.ULE(st.regs[6], cnt),
        z3.Or(st.regs[7] == bv64(0), st.regs[7] == bv64(1)),
    )


def _var_pool_acquire(entry, st):
    return st.regs[4] - st.regs[6]


def _post_pool_acquire(entry, st):
    cnt = load_le(entry.mem, _A_BASE + bv64(NPOOL_COUNT), 8)
    l2_blk = entry.regs[1]
    now_ts = entry.regs[2]
    idx = load_le(st.mem, _C_BASE, 8)
    slot = _B_BASE + (idx << 7)
    return z3.And(
        z3.Implies(st.regs[0] == MAKO_OK, z3.And(
            z3.ULT(idx, cnt),
            load_le(entry.mem, slot + bv64(NENC_IS_VALID), 8) != bv64(0),
            load_le(entry.mem, slot + bv64(NENC_IN_FLIGHT), 8) == bv64(0),
            z3.UGE(now_ts, load_le(entry.mem, slot + bv64(NENC_COOLDOWN_UNTIL), 8)),
            load_le(st.mem, slot + bv64(NENC_IN_FLIGHT), 8) == bv64(1),
            load_le(st.mem, slot + bv64(NENC_LAST_LEASE_L2), 8) == l2_blk,
        )),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_FULL,
            st.regs[0] == MAKO_ERR_NOT_FOUND,
            st.regs[0] == MAKO_ERR_INVALID,
        ),
    )


register_spec(ProofSpec(
    name="mako_nitro_pool_acquire",
    setup=_setup_pool_acquire,
    loops=[LoopInvariant(
        label=".Lnpa_loop",
        invariant=_inv_pool_acquire,
        variant=_var_pool_acquire,
        havoc_regs=[6, 7, 8, 9, 10, 11, 12],
    )],
    postcond=_post_pool_acquire,
))


# ---------------------------------------------------------------------------
# 11. mako_nitro_pool_release
# ---------------------------------------------------------------------------
def _setup_pool_release(st):
    st.regs[0] = _A_BASE
    st.mem = store_le(st.mem, _A_BASE + bv64(NPOOL_ENCLAVES), _B_BASE, 8)
    st.regions.append(MemRegion("pool", _A_BASE, bv64(NPOOL_SIZE), False))
    st.regions.append(MemRegion("encl", _B_BASE, bv64(NITRO_MAX_ENCLAVES * NENC_SIZE), True))


def _post_pool_release(entry, st):
    cnt = load_le(entry.mem, _A_BASE + bv64(NPOOL_COUNT), 8)
    idx, succ = entry.regs[1], entry.regs[2]
    now_ts, max_fail, cool_s = entry.regs[3], entry.regs[4], entry.regs[5]
    slot = _B_BASE + (idx << 7)
    old_flight = load_le(entry.mem, slot + bv64(NENC_IN_FLIGHT), 8)
    old_fail = load_le(entry.mem, slot + bv64(NENC_CONSEC_FAIL), 8)
    old_proved = load_le(entry.mem, slot + bv64(NENC_TOTAL_PROVED), 8)
    bad_cnt = z3.Or(cnt == bv64(0), z3.UGT(cnt, bv64(NITRO_MAX_ENCLAVES)))
    sat_cool = z3.If(z3.ULT(now_ts + cool_s, now_ts), bv64(-1), now_ts + cool_s)
    new_fail = old_fail + bv64(1)
    trip = z3.And(max_fail != bv64(0), z3.UGE(new_fail, max_fail))
    ok = z3.And(z3.Not(bad_cnt), z3.ULT(idx, cnt), old_flight != bv64(0))
    return z3.And(
        z3.Implies(bad_cnt, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.And(z3.Not(bad_cnt), z3.UGE(idx, cnt)), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(z3.And(z3.Not(bad_cnt), z3.ULT(idx, cnt), old_flight == bv64(0)),
                   st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(ok, z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, slot + bv64(NENC_IN_FLIGHT), 8) == bv64(0),
            z3.Implies(succ != bv64(0), z3.And(
                load_le(st.mem, slot + bv64(NENC_CONSEC_FAIL), 8) == bv64(0),
                load_le(st.mem, slot + bv64(NENC_COOLDOWN_UNTIL), 8) == bv64(0),
                load_le(st.mem, slot + bv64(NENC_TOTAL_PROVED), 8) == old_proved + bv64(1),
            )),
            z3.Implies(succ == bv64(0), z3.And(
                load_le(st.mem, slot + bv64(NENC_CONSEC_FAIL), 8) == new_fail,
                z3.Implies(trip, load_le(st.mem, slot + bv64(NENC_COOLDOWN_UNTIL), 8) == sat_cool),
            )),
        )),
    )


register_spec(ProofSpec(
    name="mako_nitro_pool_release",
    setup=_setup_pool_release,
    postcond=_post_pool_release,
))


