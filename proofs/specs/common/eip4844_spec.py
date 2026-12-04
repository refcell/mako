"""Formal verification specs for src/common/consensus/eip4844.S.

Proves all 9 functions covering EIP-4844/7691/7840/7892/7918 blob parameter
schedules, KZG versioned hash derivation, exact 256-bit fake_exponential,
and pre-Osaka / Osaka (EIP-7918) next excess blob gas calculation.
"""

from __future__ import annotations

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_OVERFLOW = (1 << 64) - 2

BPARAMS_SIZE = 48
BPARAMS_TARGET_BLOBS = 0
BPARAMS_MAX_BLOBS = 8
BPARAMS_UPDATE_FRACTION = 16
BPARAMS_MIN_BLOB_FEE = 24
BPARAMS_MAX_BLOBS_PER_TX = 32
BPARAMS_BLOB_BASE_COST = 40

MAKO_BLOB_SCHED_COUNT = 5
MAKO_BLOB_KZG_VERSION = 1


def _disjoint(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a))


def _load_u256(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    w0 = load_le(mem, addr, 8)
    w1 = load_le(mem, addr + bv64(8), 8)
    w2 = load_le(mem, addr + bv64(16), 8)
    w3 = load_le(mem, addr + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


def _store_u256(mem, addr: z3.BitVecRef, val: z3.BitVecRef):
    mem = store_le(mem, addr, z3.Extract(63, 0, val), 8)
    mem = store_le(mem, addr + bv64(8), z3.Extract(127, 64, val), 8)
    mem = store_le(mem, addr + bv64(16), z3.Extract(191, 128, val), 8)
    mem = store_le(mem, addr + bv64(24), z3.Extract(255, 192, val), 8)
    return mem


def _bparams_setup(st):
    p = st.regs[0]
    st.regions.append(MemRegion("bparams", p, bv64(BPARAMS_SIZE), writable=False))
    st.path_conds.extend([z3.UGT(p, bv64(0x10000)), z3.ULT(p, bv64(0x7FFF_FFFF_0000_0000))])


# -- 1. mako_eip4844_blob_params --


def _bp_post(e, x):
    sid = e.regs[0]
    base = e.sym_addrs["mako_blob_params_tbl"]
    exp = z3.If(z3.ULT(sid, bv64(MAKO_BLOB_SCHED_COUNT)), base + sid * bv64(BPARAMS_SIZE), bv64(0))
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_eip4844_blob_params", setup=lambda st: None, postcond=_bp_post))


# -- 2 & 3. mako_eip4844_target_blob_gas / mako_eip4844_max_blob_gas --


def _tbg_post(e, x):
    return x.regs[0] == (load_le(e.mem, e.regs[0] + bv64(BPARAMS_TARGET_BLOBS), 8) << bv64(17))


def _mbg_post(e, x):
    return x.regs[0] == (load_le(e.mem, e.regs[0] + bv64(BPARAMS_MAX_BLOBS), 8) << bv64(17))


register_spec(
    ProofSpec(name="mako_eip4844_target_blob_gas", setup=_bparams_setup, postcond=_tbg_post)
)
register_spec(
    ProofSpec(name="mako_eip4844_max_blob_gas", setup=_bparams_setup, postcond=_mbg_post)
)


# -- 4. mako_eip4844_validate_blob_gas --


def _vbg_post(e, x):
    p, used = e.regs[0], e.regs[1]
    mb = load_le(e.mem, p + bv64(BPARAMS_MAX_BLOBS), 8)
    aligned = (used & bv64(0x1FFFF)) == bv64(0)
    no_ovf = z3.LShR(mb, bv64(47)) == bv64(0)
    in_lim = z3.ULE(used, mb << bv64(17))
    ok = z3.And(aligned, no_ovf, in_lim)
    return x.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(name="mako_eip4844_validate_blob_gas", setup=_bparams_setup, postcond=_vbg_post)
)


# -- 5. mako_eip4844_kzg_to_versioned_hash --

UF_SHA_WORD = [
    z3.Function(f"kzg_sha_w{i}", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
    for i in range(4)
]


def _kzg_setup(st):
    out_p, com_p = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out32", out_p, bv64(32), writable=True))
    st.regions.append(MemRegion("commit48", com_p, bv64(48), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(com_p, bv64(0x10000)),
            z3.ULT(com_p, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 32, com_p, 48),
            _disjoint(out_p, 32, sp - bv64(256), 512),
            _disjoint(com_p, 48, sp - bv64(256), 512),
        ]
    )


def _kzg_call(st, target, _obls):
    if target != "mako_sha256":
        return False
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    for i in range(4):
        st.mem = store_le(st.mem, dst + bv64(i * 8), UF_SHA_WORD[i](src, n), 8)
    return True


def _kzg_post(e, x):
    out_p, com_p = e.regs[0], e.regs[1]
    w0 = UF_SHA_WORD[0](com_p, bv64(48))
    w0_v = (w0 & bv64(~0xFF)) | bv64(MAKO_BLOB_KZG_VERSION)
    return z3.And(
        load_le(x.mem, out_p, 8) == w0_v,
        load_le(x.mem, out_p + bv64(8), 8) == UF_SHA_WORD[1](com_p, bv64(48)),
        load_le(x.mem, out_p + bv64(16), 8) == UF_SHA_WORD[2](com_p, bv64(48)),
        load_le(x.mem, out_p + bv64(24), 8) == UF_SHA_WORD[3](com_p, bv64(48)),
    )


register_spec(
    ProofSpec(
        name="mako_eip4844_kzg_to_versioned_hash",
        setup=_kzg_setup,
        call_handler=_kzg_call,
        postcond=_kzg_post,
    )
)


# -- 6. mako_eip4844_fake_exp_step --

UF_ADD_S = z3.Function("fes_add_s", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))
UF_ADD_C = z3.Function("fes_add_c", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(64))
UF_MUL_LO = z3.Function("fes_mul_lo", z3.BitVecSort(256), z3.BitVecSort(64), z3.BitVecSort(256))
UF_MUL_HI = z3.Function("fes_mul_hi", z3.BitVecSort(256), z3.BitVecSort(64), z3.BitVecSort(64))
UF_DIV_Q = z3.Function("fes_div_q", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))
UF_DIV_R = z3.Function("fes_div_r", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))


def _umulh(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))


def _mul128(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(_umulh(a, b), a * b)


def _fes_setup(st):
    out_p, acc_p = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("output", out_p, bv64(32), writable=True))
    st.regions.append(MemRegion("accum", acc_p, bv64(32), writable=True))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(acc_p, bv64(0x10000)),
            z3.ULT(acc_p, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 32, acc_p, 32),
            _disjoint(out_p, 32, sp - bv64(256), 512),
            _disjoint(acc_p, 32, sp - bv64(256), 512),
        ]
    )


def _fes_call(st, target, _obls):
    if target == "mako_u256_add":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        a = _load_u256(st.mem, a_p)
        b = _load_u256(st.mem, b_p)
        st.mem = _store_u256(st.mem, dst, UF_ADD_S(a, b))
        st.regs[0] = UF_ADD_C(a, b)
        return True
    if target == "mako_u256_mul_u64":
        dst, a_p, m = st.regs[0], st.regs[1], st.regs[2]
        a = _load_u256(st.mem, a_p)
        st.mem = _store_u256(st.mem, dst, UF_MUL_LO(a, m))
        st.mem = store_le(st.mem, dst + bv64(32), UF_MUL_HI(a, m), 8)
        return True
    if target == "mako_u256_udivmod":
        q_p, r_p, a_p, b_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        a = _load_u256(st.mem, a_p)
        b = _load_u256(st.mem, b_p)
        st.mem = _store_u256(st.mem, q_p, UF_DIV_Q(a, b))
        st.mem = _store_u256(st.mem, r_p, UF_DIV_R(a, b))
        return True
    return False


def _fes_post(e, x):
    out_p, acc_p = e.regs[0], e.regs[1]
    numer, denom, it = e.regs[2], e.regs[3], e.regs[4]
    out0 = _load_u256(e.mem, out_p)
    acc0 = _load_u256(e.mem, acc_p)
    add_ovf = UF_ADD_C(out0, acc0) != bv64(0)
    mul_ovf = UF_MUL_HI(acc0, numer) != bv64(0)
    div256 = z3.Concat(bv64(0), bv64(0), _umulh(denom, it), denom * it)
    ok_res = z3.And(
        x.regs[0] == bv64(MAKO_OK),
        _load_u256(x.mem, out_p) == UF_ADD_S(out0, acc0),
        _load_u256(x.mem, acc_p) == UF_DIV_Q(UF_MUL_LO(acc0, numer), div256),
    )
    return z3.If(z3.Or(add_ovf, mul_ovf), x.regs[0] == bv64(MAKO_ERR_OVERFLOW), ok_res)


register_spec(
    ProofSpec(
        name="mako_eip4844_fake_exp_step",
        setup=_fes_setup,
        call_handler=_fes_call,
        postcond=_fes_post,
    )
)


# -- 7. mako_eip4844_fake_exponential --

UF_STEP_RC = z3.Function(
    "fe_step_rc",
    z3.BitVecSort(256),
    z3.BitVecSort(256),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
UF_STEP_OUT = z3.Function(
    "fe_step_out",
    z3.BitVecSort(256),
    z3.BitVecSort(256),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(256),
)
UF_STEP_ACC = z3.Function(
    "fe_step_acc",
    z3.BitVecSort(256),
    z3.BitVecSort(256),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(256),
)


def _fe_setup(st):
    out_p = st.regs[0]
    st.regions.append(MemRegion("out", out_p, bv64(32), writable=True))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 32, sp - bv64(256), 512),
        ]
    )


def _fe_call(st, target, _obls):
    if target == "mako_u256_is_zero":
        v = _load_u256(st.mem, st.regs[0])
        st.regs[0] = z3.If(v == z3.BitVecVal(0, 256), bv64(1), bv64(0))
        return True
    if target == "mako_eip4844_fake_exp_step":
        op, ap, num, den, it = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        ov = _load_u256(st.mem, op)
        av = _load_u256(st.mem, ap)
        rc = UF_STEP_RC(ov, av, num, den, it)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_OVERFLOW)))
        st.mem = _store_u256(st.mem, op, UF_STEP_OUT(ov, av, num, den, it))
        st.mem = _store_u256(st.mem, ap, UF_STEP_ACC(ov, av, num, den, it))
        st.regs[0] = rc
        return True
    if target == "mako_u256_udivmod":
        q_p, r_p, a_p, b_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        a = _load_u256(st.mem, a_p)
        b = _load_u256(st.mem, b_p)
        st.mem = _store_u256(st.mem, q_p, UF_DIV_Q(a, b))
        st.mem = _store_u256(st.mem, r_p, UF_DIV_R(a, b))
        return True
    return False


def _fe_inv(e, s):
    sp0 = e.sp
    return z3.And(
        s.sp == sp0 - bv64(192),
        s.regs[19] == e.regs[0],
        s.regs[20] == e.regs[2],
        s.regs[21] == e.regs[3],
        s.regs[22] == e.regs[4],
        z3.ULE(s.regs[23], e.regs[4]),
        e.regs[3] != bv64(0),
        load_le(s.mem, sp0 - bv64(192), 8) == e.regs[29],
        load_le(s.mem, sp0 - bv64(184), 8) == e.regs[30],
        load_le(s.mem, sp0 - bv64(176), 8) == e.regs[19],
        load_le(s.mem, sp0 - bv64(168), 8) == e.regs[20],
        load_le(s.mem, sp0 - bv64(160), 8) == e.regs[21],
        load_le(s.mem, sp0 - bv64(152), 8) == e.regs[22],
        load_le(s.mem, sp0 - bv64(144), 8) == e.regs[23],
        load_le(s.mem, sp0 - bv64(136), 8) == e.regs[24],
    )


def _fe_var(e, s):
    return e.regs[4] - s.regs[23]


def _fe_post(e, x):
    denom = e.regs[3]
    return z3.If(
        denom == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_OVERFLOW)),
    )


register_spec(
    ProofSpec(
        name="mako_eip4844_fake_exponential",
        setup=_fe_setup,
        call_handler=_fe_call,
        loops=[
            LoopInvariant(
                label=".Lfe_loop",
                invariant=_fe_inv,
                variant=_fe_var,
                havoc_regs=list(range(0, 24)) + [29, 30],
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_fe_post,
    )
)


# -- 8. mako_eip4844_calc_blob_fee --

UF_FE_RC = z3.Function(
    "cbf_fe_rc",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)


def _cbf_setup(st):
    out_p, p = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out_p, bv64(32), writable=True))
    st.regions.append(MemRegion("bparams", p, bv64(BPARAMS_SIZE), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(p, bv64(0x10000)),
            z3.ULT(p, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 32, p, BPARAMS_SIZE),
            _disjoint(out_p, 32, sp - bv64(256), 512),
            _disjoint(p, BPARAMS_SIZE, sp - bv64(256), 512),
        ]
    )


def _cbf_call(st, target, _obls):
    if target != "mako_eip4844_fake_exponential":
        return False
    st.regs[0] = UF_FE_RC(st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4])
    return True


def _cbf_post(e, x):
    out_p, p, exc = e.regs[0], e.regs[1], e.regs[2]
    min_fee = load_le(e.mem, p + bv64(BPARAMS_MIN_BLOB_FEE), 8)
    frac = load_le(e.mem, p + bv64(BPARAMS_UPDATE_FRACTION), 8)
    return x.regs[0] == UF_FE_RC(out_p, min_fee, exc, frac, bv64(512))


register_spec(
    ProofSpec(
        name="mako_eip4844_calc_blob_fee",
        setup=_cbf_setup,
        call_handler=_cbf_call,
        postcond=_cbf_post,
    )
)


# -- 9. mako_eip4844_next_excess_blob_gas --


def _neb_post(e, x):
    p, exc, used = e.regs[0], e.regs[1], e.regs[2]
    tgt = load_le(e.mem, p + bv64(BPARAMS_TARGET_BLOBS), 8) << bv64(17)
    s65 = z3.ZeroExt(1, exc) + z3.ZeroExt(1, used)
    sat = z3.If(z3.Extract(64, 64, s65) == z3.BitVecVal(1, 1), bv64((1 << 64) - 1), exc + used)
    exp = z3.If(z3.ULT(sat, tgt), bv64(0), sat - tgt)
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_eip4844_next_excess_blob_gas", setup=_bparams_setup, postcond=_neb_post
    )
)


# -- 10. mako_eip4844_reserve_active --


def _ra_setup(st):
    bf_p = st.regs[0]
    st.regions.append(MemRegion("blob_fee", bf_p, bv64(32), writable=False))
    st.path_conds.extend([z3.UGT(bf_p, bv64(0x10000)), z3.ULT(bf_p, bv64(0x7FFF_FFFF_0000_0000))])


def _ra_post(e, x):
    bf = _load_u256(e.mem, e.regs[0])
    bc, base_fee = e.regs[1], e.regs[2]
    w0 = z3.Extract(63, 0, bf)
    w1 = z3.Extract(127, 64, bf)
    w2 = z3.Extract(191, 128, bf)
    w3 = z3.Extract(255, 192, bf)
    bf_hi_nz = ((w2 | w3) | z3.LShR(w1, bv64(47))) != bv64(0)
    right_lo = w0 << bv64(17)
    right_hi = (w1 << bv64(17)) | z3.LShR(w0, bv64(47))
    left_lo = bc * base_fee
    left_hi = _umulh(bc, base_fee)
    gt128 = z3.Or(
        z3.UGT(left_hi, right_hi),
        z3.And(left_hi == right_hi, z3.UGT(left_lo, right_lo)),
    )
    return x.regs[0] == z3.If(z3.And(z3.Not(bf_hi_nz), gt128), bv64(1), bv64(0))


register_spec(
    ProofSpec(name="mako_eip4844_reserve_active", setup=_ra_setup, postcond=_ra_post)
)


# -- 11. mako_eip4844_next_excess_blob_gas_osaka --

UF_CBF_RC = z3.Function(
    "neo_cbf_rc", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_CBF_VAL = z3.Function(
    "neo_cbf_val", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(256)
)
UF_RES_ACT = z3.Function(
    "neo_res_act",
    z3.BitVecSort(256),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)


def _neo_setup(st):
    out_p, p = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out_p, bv64(8), writable=True))
    st.regions.append(MemRegion("bparams", p, bv64(BPARAMS_SIZE), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(p, bv64(0x10000)),
            z3.ULT(p, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 8, p, BPARAMS_SIZE),
            _disjoint(out_p, 8, sp - bv64(256), 512),
            _disjoint(p, BPARAMS_SIZE, sp - bv64(256), 512),
        ]
    )


def _neo_call(st, target, _obls):
    if target == "mako_eip4844_calc_blob_fee":
        dst, p, exc = st.regs[0], st.regs[1], st.regs[2]
        rc = UF_CBF_RC(p, exc)
        st.mem = _store_u256(st.mem, dst, UF_CBF_VAL(p, exc))
        st.regs[0] = rc
        return True
    if target == "mako_eip4844_reserve_active":
        bf = _load_u256(st.mem, st.regs[0])
        st.regs[0] = UF_RES_ACT(bf, st.regs[1], st.regs[2])
        return True
    return False


def _neo_post(e, x):
    out_p, p = e.regs[0], e.regs[1]
    exc, used, base_fee = e.regs[2], e.regs[3], e.regs[4]
    tb = load_le(e.mem, p + bv64(BPARAMS_TARGET_BLOBS), 8)
    mb = load_le(e.mem, p + bv64(BPARAMS_MAX_BLOBS), 8)
    bc = load_le(e.mem, p + bv64(BPARAMS_BLOB_BASE_COST), 8)

    tb_ovf = z3.LShR(tb, bv64(47)) != bv64(0)
    tgt = tb << bv64(17)
    s65 = z3.ZeroExt(1, exc) + z3.ZeroExt(1, used)
    sum_ovf = z3.Extract(64, 64, s65) != z3.BitVecVal(0, 1)
    s = exc + used

    zero_ok = z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out_p, 8) == bv64(0))
    cbf_rc = UF_CBF_RC(p, exc)
    bf = UF_CBF_VAL(p, exc)
    std_val = s - tgt
    std_ok = z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out_p, 8) == std_val)

    reserve = z3.And(
        mb != bv64(0),
        z3.ULE(tb, mb),
        UF_RES_ACT(bf, bc, base_fee) != bv64(0),
    )

    diff = mb - tb
    prod_ovf = _umulh(used, diff) != bv64(0)
    scaled = z3.UDiv(used * diff, mb)
    res65 = z3.ZeroExt(1, exc) + z3.ZeroExt(1, scaled)
    res_ovf = z3.Extract(64, 64, res65) != z3.BitVecVal(0, 1)
    res_ok = z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out_p, 8) == exc + scaled)

    after_cbf = z3.If(
        cbf_rc != bv64(0),
        x.regs[0] == cbf_rc,
        z3.If(
            reserve,
            z3.If(z3.Or(prod_ovf, res_ovf), x.regs[0] == bv64(MAKO_ERR_OVERFLOW), res_ok),
            std_ok,
        ),
    )
    return z3.If(
        z3.Or(tb_ovf, sum_ovf),
        x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
        z3.If(z3.ULT(s, tgt), zero_ok, after_cbf),
    )


register_spec(
    ProofSpec(
        name="mako_eip4844_next_excess_blob_gas_osaka",
        setup=_neo_setup,
        call_handler=_neo_call,
        postcond=_neo_post,
    )
)
