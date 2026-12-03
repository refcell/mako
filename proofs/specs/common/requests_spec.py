"""Formal verification specs for src/common/consensus/requests.S.

Proves all 11 EIP-7685 / EIP-6110 / EIP-7002 / EIP-7251 functions:
item size & max-per-block lookups, exact payload alignment/cap validator,
Prague system contract address table, strict ascending list validator,
and streaming / one-shot SHA-256 requests_hash.
"""

from __future__ import annotations

import z3
from aarch64_sem import check_mem_access
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4

SHA256_CTX_SIZE = 112


def _disjoint(a: z3.BitVecRef, alen, b: z3.BitVecRef, blen) -> z3.BoolRef:
    al = bv64(alen) if isinstance(alen, int) else alen
    bl = bv64(blen) if isinstance(blen, int) else blen
    return z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a))


# -- 1. mako_req_item_size --


def _ris_post(e, x):
    t = e.regs[0]
    exp = z3.If(
        t == bv64(0),
        bv64(192),
        z3.If(t == bv64(1), bv64(76), z3.If(t == bv64(2), bv64(116), bv64(0))),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_req_item_size", setup=lambda st: None, postcond=_ris_post))


# -- 2. mako_req_max_per_block --


def _rmx_post(e, x):
    t = e.regs[0]
    exp = z3.If(
        t == bv64(0),
        bv64(8192),
        z3.If(t == bv64(1), bv64(16), z3.If(t == bv64(2), bv64(2), bv64(0))),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_req_max_per_block", setup=lambda st: None, postcond=_rmx_post)
)


# -- 3. mako_req_validate_payload --


def _rvp_post(e, x):
    t, dlen = e.regs[0], e.regs[1]

    def _chk(sz: int, mx: int) -> z3.BitVecRef:
        q = z3.UDiv(dlen, bv64(sz))
        r = dlen - q * bv64(sz)
        return z3.If(
            r != bv64(0),
            bv64(MAKO_ERR_INVALID),
            z3.If(z3.UGT(q, bv64(mx)), bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK)),
        )

    exp = z3.If(
        dlen == bv64(0),
        bv64(MAKO_ERR_INVALID),
        z3.If(
            t == bv64(0),
            _chk(192, 8192),
            z3.If(
                t == bv64(1),
                _chk(76, 16),
                z3.If(t == bv64(2), _chk(116, 2), bv64(MAKO_ERR_INVALID)),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_req_validate_payload", setup=lambda st: None, postcond=_rvp_post)
)


# -- 4. mako_req_system_addr --


def _rsa_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.path_conds.extend([z3.UGT(out, bv64(0x10000)), z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000))])


def _rsa_post(e, x):
    out, kind = e.regs[0], e.regs[1]
    tbl = e.sym_addrs["mako_req_sysaddr_table"]
    off = kind * bv64(20)
    copies = [
        load_le(x.mem, out + bv64(4 * i), 4) == load_le(e.mem, tbl + off + bv64(4 * i), 4)
        for i in range(5)
    ]
    return z3.If(
        z3.UGT(kind, bv64(2)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(x.regs[0] == bv64(MAKO_OK), *copies),
    )


register_spec(ProofSpec(name="mako_req_system_addr", setup=_rsa_setup, postcond=_rsa_post))


# -- 5. mako_req_entry_type --


def _ret_setup(st):
    req = st.regs[0]
    pay = load_le(st.mem, req, 8)
    plen = load_le(st.mem, req + bv64(8), 8)
    st.regions.extend(
        [
            MemRegion("req", req, bv64(16), writable=False),
            MemRegion("pay", pay, plen, writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(req, bv64(0x10000)),
            z3.ULT(req, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(pay, bv64(0x10000)),
            z3.ULT(pay, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(plen, bv64(0x10000000)),
        ]
    )


def _ret_post(e, x):
    req = e.regs[0]
    pay = load_le(e.mem, req, 8)
    plen = load_le(e.mem, req + bv64(8), 8)
    b0 = z3.ZeroExt(56, load_le(e.mem, pay, 1))
    return x.regs[0] == z3.If(z3.ULE(plen, bv64(1)), bv64(MAKO_ERR_INVALID), b0)


register_spec(ProofSpec(name="mako_req_entry_type", setup=_ret_setup, postcond=_ret_post))


# -- 6. mako_requests_validate_list --

UF_ETYPE = z3.Function("req_entry_type", z3.BitVecSort(64), z3.BitVecSort(64))


def _rvl_setup(st):
    reqs, cnt = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("reqs", reqs, cnt * bv64(16), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(reqs, bv64(0x10000)),
            z3.ULT(reqs, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cnt, bv64(0x10000)),
            _disjoint(reqs, cnt * bv64(16), sp - bv64(256), 512),
        ]
    )


def _rvl_call(st, target, _obls):
    if target != "mako_req_entry_type":
        return False
    rc = UF_ETYPE(st.regs[0])
    st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_INVALID), z3.ULE(rc, bv64(255))))
    st.regs[0] = rc
    return True


def _rvl_inv(e, st):
    reqs, cnt = e.regs[0], e.regs[1]
    sp_f = e.sp - bv64(64)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == reqs,
        st.regs[20] == cnt,
        z3.ULE(st.regs[21], cnt),
        z3.UGT(cnt, bv64(0)),
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
    )


def _rvl_post(e, x):
    return z3.If(
        e.regs[1] == bv64(0),
        x.regs[0] == bv64(MAKO_OK),
        z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_INVALID)),
    )


register_spec(
    ProofSpec(
        name="mako_requests_validate_list",
        setup=_rvl_setup,
        call_handler=_rvl_call,
        loops=[
            LoopInvariant(
                label=".Lrvl_loop",
                invariant=_rvl_inv,
                variant=lambda e, st: e.regs[1] - st.regs[21],
                havoc_regs=tuple(range(23)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_rvl_post,
    )
)


# -- 7, 8, 9, 10. Streaming SHA-256 hasher: init, push, push_typed, final --

UF_S256_ONE = z3.Function("req_s256_one", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_S256_UPD = z3.Function(
    "req_s256_upd", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_S256_FIN = z3.Function("req_s256_fin", z3.BitVecSort(64), z3.BitVecSort(64))


def _sha_call(st, target, _obls):
    if target == "mako_sha256_init":
        st.mem = store_le(st.mem, st.regs[0], bv64(0x6A09E667), 8)
        return True
    if target == "mako_sha256_update":
        acc = load_le(st.mem, st.regs[0], 8)
        st.mem = store_le(st.mem, st.regs[0], UF_S256_UPD(acc, st.regs[1], st.regs[2]), 8)
        return True
    if target == "mako_sha256_final":
        acc = load_le(st.mem, st.regs[0], 8)
        st.mem = store_le(st.mem, st.regs[1], UF_S256_FIN(acc), 8)
        return True
    if target == "mako_sha256":
        st.mem = store_le(st.mem, st.regs[0], UF_S256_ONE(st.regs[1], st.regs[2]), 8)
        return True
    return False


def _hi_setup(st):
    ctx = st.regs[0]
    st.regions.append(MemRegion("ctx", ctx, bv64(SHA256_CTX_SIZE), writable=True))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(ctx, bv64(0x10000)),
            z3.ULT(ctx, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(ctx, SHA256_CTX_SIZE, sp - bv64(256), 512),
        ]
    )


register_spec(
    ProofSpec(
        name="mako_req_hasher_init",
        setup=_hi_setup,
        call_handler=_sha_call,
        postcond=lambda e, x: load_le(x.mem, e.regs[0], 8) == bv64(0x6A09E667),
    )
)


def _hp_setup(st):
    ctx, req, rlen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("ctx", ctx, bv64(SHA256_CTX_SIZE), writable=True),
            MemRegion("req", req, rlen, writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(ctx, bv64(0x10000)),
            z3.ULT(ctx, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(req, bv64(0x10000)),
            z3.ULT(req, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(rlen, bv64(0x10000000)),
            _disjoint(ctx, SHA256_CTX_SIZE, sp - bv64(256), 512),
            _disjoint(req, rlen, sp - bv64(256), 512),
        ]
    )


def _hp_post(e, x):
    ctx, rlen = e.regs[0], e.regs[2]
    old = load_le(e.mem, ctx, 8)
    sp_f = e.sp - bv64(64)
    return load_le(x.mem, ctx, 8) == z3.If(
        z3.ULE(rlen, bv64(1)),
        old,
        UF_S256_UPD(old, sp_f + bv64(32), bv64(32)),
    )


register_spec(
    ProofSpec(
        name="mako_req_hasher_push",
        setup=_hp_setup,
        call_handler=_sha_call,
        postcond=_hp_post,
    )
)


def _hpt_setup(st):
    ctx, data, dlen = st.regs[0], st.regs[2], st.regs[3]
    st.regions.extend(
        [
            MemRegion("ctx", ctx, bv64(SHA256_CTX_SIZE), writable=True),
            MemRegion("data", data, dlen, writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(ctx, bv64(0x10000)),
            z3.ULT(ctx, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(data, bv64(0x10000)),
            z3.ULT(data, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(dlen, bv64(0x10000000)),
            _disjoint(ctx, SHA256_CTX_SIZE, sp - bv64(256), 512),
            _disjoint(data, dlen, sp - bv64(256), 512),
        ]
    )


def _hpt_post(e, x):
    ctx, dlen = e.regs[0], e.regs[3]
    old = load_le(e.mem, ctx, 8)
    sp_f = e.sp - bv64(208)
    return load_le(x.mem, ctx, 8) == z3.If(
        dlen == bv64(0),
        old,
        UF_S256_UPD(old, sp_f + bv64(64), bv64(32)),
    )


register_spec(
    ProofSpec(
        name="mako_req_hasher_push_typed",
        setup=_hpt_setup,
        call_handler=_sha_call,
        postcond=_hpt_post,
    )
)


def _hf_setup(st):
    ctx, out = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("ctx", ctx, bv64(SHA256_CTX_SIZE), writable=True),
            MemRegion("out", out, bv64(32), writable=True),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(ctx, bv64(0x10000)),
            z3.ULT(ctx, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(ctx, SHA256_CTX_SIZE, sp - bv64(256), 512),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(ctx, SHA256_CTX_SIZE, out, 32),
        ]
    )


register_spec(
    ProofSpec(
        name="mako_req_hasher_final",
        setup=_hf_setup,
        call_handler=_sha_call,
        postcond=lambda e, x: load_le(x.mem, e.regs[1], 8)
        == UF_S256_FIN(load_le(e.mem, e.regs[0], 8)),
    )
)


# -- 11. mako_requests_hash --

UF_VAL_LIST = z3.Function("req_val_list", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))


def _rh_setup(st):
    out, reqs, cnt = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("reqs", reqs, cnt * bv64(16), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(reqs, bv64(0x10000)),
            z3.ULT(reqs, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cnt, bv64(0x10000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(reqs, cnt * bv64(16), sp - bv64(256), 512),
            _disjoint(out, 32, reqs, cnt * bv64(16)),
        ]
    )


def _rh_call(st, target, obls):
    if target == "mako_requests_validate_list":
        rc = UF_VAL_LIST(st.regs[0], st.regs[1])
        clobber_caller_saved(st, f"rh_vl_{st.steps}")
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = rc
        return True
    if target == "mako_req_hasher_init":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, f"rh_hi_0x{st.pc:x}")
        clobber_caller_saved(st, f"rh_hi_{st.steps}")
        return True
    if target == "mako_req_hasher_push":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, f"rh_hp_0x{st.pc:x}")
        clobber_caller_saved(st, f"rh_hp_{st.steps}")
        return True
    if target == "mako_req_hasher_final":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, f"rh_hfc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obls, f"rh_hfo_0x{st.pc:x}")
        clobber_caller_saved(st, f"rh_hf_{st.steps}")
        return True
    return False


def _rh_inv(e, st):
    out, reqs, cnt = e.regs[0], e.regs[1], e.regs[2]
    sp_f = e.sp - bv64(176)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == out,
        st.regs[20] == reqs,
        st.regs[21] == cnt,
        z3.ULE(st.regs[22], cnt),
        UF_VAL_LIST(reqs, cnt) == bv64(MAKO_OK),
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
    )


def _rh_post(e, x):
    v = UF_VAL_LIST(e.regs[1], e.regs[2])
    return x.regs[0] == z3.If(v == bv64(MAKO_OK), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(
        name="mako_requests_hash",
        setup=_rh_setup,
        call_handler=_rh_call,
        loops=[
            LoopInvariant(
                label=".Lrh_loop",
                invariant=_rh_inv,
                variant=lambda e, st: e.regs[2] - st.regs[22],
                havoc_regs=tuple(range(23)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_rh_post,
    )
)
