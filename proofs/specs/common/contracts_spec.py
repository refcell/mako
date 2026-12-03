"""Formal verification specs for src/common/chains/contracts.S.

Proves all 10 functions covering Base Mainnet/Sepolia/Devnet L1/L2 contract address
books, dynamic RollupConfig consensus limits, and the 61-entry BaseFeature matrix.
"""

from __future__ import annotations

import z3
from spec_api import (
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1

MAKO_UPG_FJORD = 5
MAKO_UPG_GRANITE = 6
MAKO_UPG_BERYL = 11
MAKO_UPG_COBALT = 12
MAKO_UPG_DENIM = 13
MAKO_UPG_COUNT = 14

CSPEC_SIZE = 256
CSPEC_MAX_SEQ_DRIFT = 40
CSPEC_CHAN_TIMEOUT = 48

CBOOK_SIZE = 128
CBOOK_FLAGS = 0
CBOOK_BATCH_INBOX = 8

MAKO_ADDR_BERYL_ADMIN = 5
MAKO_ADDR_KIND_COUNT = 6

MAKO_ROLLUP_DRIFT_FJORD = 1800
MAKO_ROLLUP_DRIFT_DENIM = 21600
MAKO_ROLLUP_TIMEOUT_GRANITE = 50
MAKO_ROLLUP_MAX_RLP_BEDROCK = 10_000_000
MAKO_ROLLUP_MAX_RLP_FJORD = 100_000_000
MAKO_ROLLUP_BANK_BEDROCK = 100_000_000
MAKO_ROLLUP_BANK_FJORD = 1_000_000_000

MAKO_FEAT_COUNT = 61

FEATURE_UPGRADE_TBL = (
    [0] * 1
    + [1] * 3
    + [2] * 6
    + [3] * 1
    + [4] * 8
    + [5] * 7
    + [6] * 3
    + [7] * 4
    + [8] * 10
    + [9] * 7
    + [10] * 3
    + [11] * 2
    + [12] * 2
    + [13] * 4
)
assert len(FEATURE_UPGRADE_TBL) == MAKO_FEAT_COUNT


def _disjoint(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a))


# -- 1. mako_contracts_by_chain_id --


def _cb_setup(st):
    return None


def _cb_post(e, x):
    cid = e.regs[0]
    m_addr = e.sym_addrs["mako_contracts_mainnet"]
    s_addr = e.sym_addrs["mako_contracts_sepolia"]
    d_addr = e.sym_addrs["mako_contracts_devnet"]
    is_dev = z3.Or(cid == bv64(901), cid == bv64(84538453))
    exp = z3.If(
        cid == bv64(8453),
        m_addr,
        z3.If(cid == bv64(84532), s_addr, z3.If(is_dev, d_addr, bv64(0))),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_contracts_by_chain_id", setup=_cb_setup, postcond=_cb_post))


# -- 2. mako_contracts_get_addr --

UF_CB_KNOWN = z3.Function("cga_cb_known", z3.BitVecSort(64), z3.BoolSort())
CBOOK_PTR = z3.BitVec("cga_cbook_ptr", 64)


def _cga_setup(st):
    out_p = st.regs[2]
    st.regions.append(MemRegion("out20", out_p, bv64(20), writable=True))
    st.regions.append(MemRegion("cbook", CBOOK_PTR, bv64(CBOOK_SIZE), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(CBOOK_PTR, bv64(0x10000)),
            z3.ULT(CBOOK_PTR, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 20, CBOOK_PTR, CBOOK_SIZE),
            _disjoint(out_p, 20, sp - bv64(256), 512),
            _disjoint(CBOOK_PTR, CBOOK_SIZE, sp - bv64(256), 512),
        ]
    )


def _cga_call(st, target, _obls):
    if target != "mako_contracts_by_chain_id":
        return False
    cid = st.regs[0]
    known = UF_CB_KNOWN(cid)
    st.regs[0] = z3.If(known, CBOOK_PTR, bv64(0))
    return True


def _cga_post(e, x):
    cid = e.regs[0]
    kind = e.regs[1]
    out_p = e.regs[2]
    cbook_p = CBOOK_PTR
    known = UF_CB_KNOWN(cid)
    flags = load_le(e.mem, cbook_p + bv64(CBOOK_FLAGS), 8)
    bit_set = (z3.LShR(flags, kind) & bv64(1)) != bv64(0)
    ok = z3.And(z3.ULT(kind, bv64(MAKO_ADDR_KIND_COUNT)), known, bit_set)
    src_off = bv64(CBOOK_BATCH_INBOX) + kind * bv64(20)
    src = cbook_p + src_off
    copied = z3.And(
        load_le(x.mem, out_p, 8) == load_le(e.mem, src, 8),
        load_le(x.mem, out_p + bv64(8), 8) == load_le(e.mem, src + bv64(8), 8),
        load_le(x.mem, out_p + bv64(16), 4) == load_le(e.mem, src + bv64(16), 4),
    )
    return z3.If(
        ok, z3.And(x.regs[0] == bv64(MAKO_OK), copied), x.regs[0] == bv64(MAKO_ERR_INVALID)
    )


register_spec(
    ProofSpec(
        name="mako_contracts_get_addr",
        setup=_cga_setup,
        call_handler=_cga_call,
        postcond=_cga_post,
    )
)


# -- 3. mako_contracts_beryl_admin_for_upgrade --

UF_CGA_RC = z3.Function(
    "cba_cga_rc", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _cba_setup(st):
    return None


def _cba_call(st, target, _obls):
    if target != "mako_contracts_get_addr":
        return False
    st.regs[0] = UF_CGA_RC(st.regs[0], st.regs[1], st.regs[2])
    return True


def _cba_post(e, x):
    cid, upg, out_p = e.regs[0], e.regs[1], e.regs[2]
    is_bc = z3.Or(upg == bv64(MAKO_UPG_BERYL), upg == bv64(MAKO_UPG_COBALT))
    exp = z3.If(is_bc, UF_CGA_RC(cid, bv64(MAKO_ADDR_BERYL_ADMIN), out_p), bv64(MAKO_ERR_INVALID))
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_contracts_beryl_admin_for_upgrade",
        setup=_cba_setup,
        call_handler=_cba_call,
        postcond=_cba_post,
    )
)


# -- 4-7. Rollup consensus limits --


def _spec_setup(st):
    sp_p = st.regs[0]
    st.regions.append(MemRegion("spec", sp_p, bv64(CSPEC_SIZE), writable=False))
    st.path_conds.extend(
        [z3.UGT(sp_p, bv64(0x10000)), z3.ULT(sp_p, bv64(0x7FFF_FFFF_0000_0000))]
    )


def _rmsd_post(e, x):
    spec, upg = e.regs[0], e.regs[1]
    base_drift = load_le(e.mem, spec + bv64(CSPEC_MAX_SEQ_DRIFT), 8)
    exp = z3.If(
        z3.UGE(upg, bv64(MAKO_UPG_DENIM)),
        bv64(MAKO_ROLLUP_DRIFT_DENIM),
        z3.If(z3.UGE(upg, bv64(MAKO_UPG_FJORD)), bv64(MAKO_ROLLUP_DRIFT_FJORD), base_drift),
    )
    return x.regs[0] == exp


def _rct_post(e, x):
    spec, upg = e.regs[0], e.regs[1]
    base_to = load_le(e.mem, spec + bv64(CSPEC_CHAN_TIMEOUT), 8)
    exp = z3.If(z3.UGE(upg, bv64(MAKO_UPG_GRANITE)), bv64(MAKO_ROLLUP_TIMEOUT_GRANITE), base_to)
    return x.regs[0] == exp


def _rmr_post(e, x):
    upg = e.regs[0]
    exp = z3.If(
        z3.UGE(upg, bv64(MAKO_UPG_FJORD)),
        bv64(MAKO_ROLLUP_MAX_RLP_FJORD),
        bv64(MAKO_ROLLUP_MAX_RLP_BEDROCK),
    )
    return x.regs[0] == exp


def _rmb_post(e, x):
    upg = e.regs[0]
    exp = z3.If(
        z3.UGE(upg, bv64(MAKO_UPG_FJORD)),
        bv64(MAKO_ROLLUP_BANK_FJORD),
        bv64(MAKO_ROLLUP_BANK_BEDROCK),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_chain_max_sequencer_drift", setup=_spec_setup, postcond=_rmsd_post)
)
register_spec(ProofSpec(name="mako_chain_channel_timeout", setup=_spec_setup, postcond=_rct_post))
register_spec(ProofSpec(name="mako_chain_max_rlp_bytes", setup=lambda st: None, postcond=_rmr_post))
register_spec(
    ProofSpec(name="mako_chain_max_channel_bank", setup=lambda st: None, postcond=_rmb_post)
)


# -- 8. mako_feature_activation_upgrade --


def _fau_post(e, x):
    fid = e.regs[0]
    exp = bv64(MAKO_ERR_INVALID)
    for i in range(MAKO_FEAT_COUNT - 1, -1, -1):
        exp = z3.If(fid == bv64(i), bv64(FEATURE_UPGRADE_TBL[i]), exp)
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_feature_activation_upgrade", setup=lambda st: None, postcond=_fau_post)
)


# -- 9. mako_feature_is_enabled_at_upgrade --

UF_FAU_RC = z3.Function("fau_rc", z3.BitVecSort(64), z3.BitVecSort(64))


def _fie_call(st, target, _obls):
    if target != "mako_feature_activation_upgrade":
        return False
    st.regs[0] = UF_FAU_RC(st.regs[0])
    return True


def _fie_post(e, x):
    act_upg, fid = e.regs[0], e.regs[1]
    req = UF_FAU_RC(fid)
    ok = z3.And(z3.ULT(act_upg, bv64(MAKO_UPG_COUNT)), req >= bv64(0), z3.ULE(req, act_upg))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_feature_is_enabled_at_upgrade",
        setup=lambda st: None,
        call_handler=_fie_call,
        postcond=_fie_post,
    )
)


# -- 10. mako_feature_is_active_at_time --

UF_CUA_RC = z3.Function(
    "fia_cua_rc", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _fia_call(st, target, _obls):
    if target == "mako_feature_activation_upgrade":
        st.regs[0] = UF_FAU_RC(st.regs[0])
        return True
    if target == "mako_chain_is_upgrade_active":
        st.regs[0] = UF_CUA_RC(st.regs[0], st.regs[1], st.regs[2])
        return True
    return False


def _fia_post(e, x):
    spec, fid, ts = e.regs[0], e.regs[1], e.regs[2]
    req = UF_FAU_RC(fid)
    return x.regs[0] == z3.If(req < bv64(0), bv64(0), UF_CUA_RC(spec, req, ts))


register_spec(
    ProofSpec(
        name="mako_feature_is_active_at_time",
        setup=lambda st: None,
        call_handler=_fia_call,
        postcond=_fia_post,
    )
)
