"""Formal verification specs for src/common/chains/ethereum.S.

Proves all 9 functions for Ethereum L1 chain configurations (Mainnet, Sepolia,
Holesky, Hoodi, Devnet), fork activation timestamps, deposit contract lookup,
active EIP-4844/7691/7892 blob schedule resolution, and fork-aware excess blob
gas dispatch.
"""

from __future__ import annotations

import z3
from spec_api import (
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1

ETHL1_SIZE = 96
ETHL1_FORK_TIMES = 16
ETHL1_FLAGS = 64
ETHL1_DEPOSIT = 72
FLAG_DEPOSIT = 4

SCHED_CANCUN = 0
SCHED_PRAGUE = 1
SCHED_OSAKA = 2
SCHED_BPO1 = 3
SCHED_BPO2 = 4


def _disjoint(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a))


# -- 1. mako_eth_l1_by_id --


def _by_id_post(e, x):
    cid = e.regs[0]
    base = e.sym_addrs["mako_eth_l1_table"]
    exp = z3.If(
        cid == bv64(1),
        base,
        z3.If(
            cid == bv64(11155111),
            base + bv64(96),
            z3.If(
                cid == bv64(17000),
                base + bv64(192),
                z3.If(
                    cid == bv64(560048),
                    base + bv64(288),
                    z3.If(cid == bv64(1337), base + bv64(384), bv64(0)),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_eth_l1_by_id", setup=lambda st: None, postcond=_by_id_post))


# -- 2. mako_eth_l1_is_known --

UF_BY_ID = z3.Function("eth_l1_by_id", z3.BitVecSort(64), z3.BitVecSort(64))


def _known_call(st, target, _obls):
    if target != "mako_eth_l1_by_id":
        return False
    st.regs[0] = UF_BY_ID(st.regs[0])
    return True


def _known_post(e, x):
    return x.regs[0] == z3.If(UF_BY_ID(e.regs[0]) != bv64(0), bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_eth_l1_is_known",
        setup=lambda st: None,
        call_handler=_known_call,
        postcond=_known_post,
    )
)


# -- 3. mako_eth_l1_fork_time --


def _ft_setup(st):
    cfg, out_p = st.regs[0], st.regs[2]
    st.regions.append(MemRegion("cfg", cfg, bv64(ETHL1_SIZE), writable=False))
    st.regions.append(MemRegion("out_ts", out_p, bv64(8), writable=True))
    st.path_conds.extend(
        [
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _ft_post(e, x):
    cfg, fid, out_p = e.regs[0], e.regs[1], e.regs[2]
    val = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES) + fid * bv64(8), 8)
    ok = z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out_p, 8) == val)
    return z3.If(z3.ULT(fid, bv64(6)), ok, x.regs[0] == bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(name="mako_eth_l1_fork_time", setup=_ft_setup, postcond=_ft_post))


# -- 4. mako_eth_l1_is_fork_active --


def _cfg_setup(st):
    cfg = st.regs[0]
    st.regions.append(MemRegion("cfg", cfg, bv64(ETHL1_SIZE), writable=False))
    st.path_conds.extend([z3.UGT(cfg, bv64(0x10000)), z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000))])


def _ifa_post(e, x):
    cfg, fid, ts = e.regs[0], e.regs[1], e.regs[2]
    val = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES) + fid * bv64(8), 8)
    ok = z3.And(z3.ULT(fid, bv64(6)), z3.UGE(ts, val))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_eth_l1_is_fork_active", setup=_cfg_setup, postcond=_ifa_post))


# -- 5. mako_eth_l1_active_blob_sched --


def _abs_post(e, x):
    cfg, ts = e.regs[0], e.regs[1]
    t_can = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES + 8), 8)
    t_prg = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES + 16), 8)
    t_osa = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES + 24), 8)
    t_b1 = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES + 32), 8)
    t_b2 = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES + 40), 8)
    exp = z3.If(
        z3.UGE(ts, t_b2),
        bv64(SCHED_BPO2),
        z3.If(
            z3.UGE(ts, t_b1),
            bv64(SCHED_BPO1),
            z3.If(
                z3.UGE(ts, t_osa),
                bv64(SCHED_OSAKA),
                z3.If(
                    z3.UGE(ts, t_prg),
                    bv64(SCHED_PRAGUE),
                    z3.If(z3.UGE(ts, t_can), bv64(SCHED_CANCUN), bv64(MAKO_ERR_INVALID)),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_eth_l1_active_blob_sched", setup=_cfg_setup, postcond=_abs_post)
)


# -- 6. mako_eth_l1_blob_params_at --

UF_SCHED = z3.Function("eth_l1_sched", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_BPARAMS = z3.Function("eth_l1_bparams", z3.BitVecSort(64), z3.BitVecSort(64))


def _bpa_call(st, target, _obls):
    if target == "mako_eth_l1_by_id":
        st.regs[0] = UF_BY_ID(st.regs[0])
        return True
    if target == "mako_eth_l1_active_blob_sched":
        st.regs[0] = UF_SCHED(st.regs[0], st.regs[1])
        return True
    if target == "mako_eip4844_blob_params":
        st.regs[0] = UF_BPARAMS(st.regs[0])
        return True
    return False


def _bpa_post(e, x):
    cid, ts = e.regs[0], e.regs[1]
    cfg = UF_BY_ID(cid)
    sc = UF_SCHED(cfg, ts)
    exp = z3.If(
        cfg == bv64(0),
        bv64(0),
        z3.If(sc < bv64(0), bv64(0), UF_BPARAMS(sc)),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_eth_l1_blob_params_at",
        setup=lambda st: None,
        call_handler=_bpa_call,
        postcond=_bpa_post,
    )
)


# -- 7. mako_eth_l1_deposit_contract --


def _dc_setup(st):
    out_p, cfg = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out20", out_p, bv64(20), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(ETHL1_SIZE), writable=False))
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _dc_post(e, x):
    out_p, cfg = e.regs[0], e.regs[1]
    has_dep = (load_le(e.mem, cfg + bv64(ETHL1_FLAGS), 8) & bv64(FLAG_DEPOSIT)) != bv64(0)
    ok = z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, out_p, 8) == load_le(e.mem, cfg + bv64(ETHL1_DEPOSIT), 8),
        load_le(x.mem, out_p + bv64(8), 8) == load_le(e.mem, cfg + bv64(ETHL1_DEPOSIT + 8), 8),
        load_le(x.mem, out_p + bv64(16), 4) == load_le(e.mem, cfg + bv64(ETHL1_DEPOSIT + 16), 4),
    )
    return z3.If(has_dep, ok, x.regs[0] == bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(name="mako_eth_l1_deposit_contract", setup=_dc_setup, postcond=_dc_post))


# -- 8. mako_eth_l1_is_osaka_active --


def _ioa_post(e, x):
    cfg, ts = e.regs[0], e.regs[1]
    t_osa = load_le(e.mem, cfg + bv64(ETHL1_FORK_TIMES + 24), 8)
    return x.regs[0] == z3.If(z3.UGE(ts, t_osa), bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_eth_l1_is_osaka_active", setup=_cfg_setup, postcond=_ioa_post))


# -- 9. mako_eth_l1_next_blob_excess --

UF_NEXT_PRE = z3.Function(
    "eth_l1_next_pre",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
UF_NEXT_OSA_RC = z3.Function(
    "eth_l1_next_osa_rc",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
UF_NEXT_OSA_VAL = z3.Function(
    "eth_l1_next_osa_val",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)


def _nbe_setup(st):
    out_p, cfg = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out_ex", out_p, bv64(8), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(ETHL1_SIZE), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out_p, 8, sp - bv64(256), 512),
        ]
    )


def _nbe_call(st, target, _obls):
    if target == "mako_eth_l1_active_blob_sched":
        st.regs[0] = UF_SCHED(st.regs[0], st.regs[1])
        return True
    if target == "mako_eip4844_blob_params":
        st.regs[0] = UF_BPARAMS(st.regs[0])
        return True
    if target == "mako_eip4844_next_excess_blob_gas":
        st.regs[0] = UF_NEXT_PRE(st.regs[0], st.regs[1], st.regs[2])
        return True
    if target == "mako_eip4844_next_excess_blob_gas_osaka":
        out_p, p, ex, used, bf = (st.regs[i] for i in range(5))
        rc = UF_NEXT_OSA_RC(p, ex, used, bf)
        st.mem = store_le(st.mem, out_p, UF_NEXT_OSA_VAL(p, ex, used, bf), 8)
        st.regs[0] = rc
        return True
    return False


def _nbe_post(e, x):
    out_p, cfg, ts, ex, used, bf = (e.regs[i] for i in range(6))
    sc = UF_SCHED(cfg, ts)
    p = UF_BPARAMS(sc)
    pre_ok = z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, out_p, 8) == UF_NEXT_PRE(p, ex, used),
    )
    osa_ok = z3.And(
        x.regs[0] == UF_NEXT_OSA_RC(p, ex, used, bf),
        load_le(x.mem, out_p, 8) == UF_NEXT_OSA_VAL(p, ex, used, bf),
    )
    return z3.If(
        z3.Or(sc < bv64(0), p == bv64(0)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(z3.UGE(sc, bv64(SCHED_OSAKA)), osa_ok, pre_ok),
    )


register_spec(
    ProofSpec(
        name="mako_eth_l1_next_blob_excess",
        setup=_nbe_setup,
        call_handler=_nbe_call,
        postcond=_nbe_post,
    )
)
