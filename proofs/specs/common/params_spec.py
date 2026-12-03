"""100% formal verification specs for src/common/genesis/params.S.

Covers all 10 Genesis FeeConfig & SystemConfig state-transition functions:
  1. mako_fee_cfg_base_default
  2. mako_fee_cfg_denom_at
  3. mako_gen_syscfg_init_chain
  4. mako_gen_syscfg_min_base_fee
  5. mako_gen_syscfg_da_footprint
  6. mako_gen_syscfg_unpack_ecotone_scalars
  7. mako_gen_syscfg_eip1559_b64
  8. mako_gen_syscfg_encode_holocene_extra
  9. mako_gen_syscfg_apply_update
 10. mako_gen_syscfg_process_log
"""

import z3

from aarch64_sem import check_mem_access
from spec_api import (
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

FEECFG_SIZE = 24
FEECFG_ELASTICITY = 0
FEECFG_DENOM = 8
FEECFG_DENOM_CANYON = 16

GEN_SIZE = 128
GEN_GAS_LIMIT = 80
GEN_OVERHEAD = 88
GEN_SCALAR = 96
GEN_BATCHER_ADDR = 104

GSYSCFG_OVERHEAD = 0
GSYSCFG_SCALAR = 32
GSYSCFG_BATCHER_ADDR = 64
GSYSCFG_FLAGS = 84
GSYSCFG_GAS_LIMIT = 88
GSYSCFG_EIP1559_DENOM = 96
GSYSCFG_EIP1559_ELASTIC = 100
GSYSCFG_OP_FEE_SCALAR = 104
GSYSCFG_DA_FOOTPRINT = 108
GSYSCFG_OP_FEE_CONST = 112
GSYSCFG_MIN_BASE_FEE = 120
GSYSCFG_SIZE = 160

HAS_EIP1559 = 1
HAS_OP_FEE = 2
HAS_MIN_BASE_FEE = 4
HAS_DA_FOOTPRINT = 8

SYSUPD_SIZE = 96
SYSUPD_KIND = 0
SYSUPD_FLAGS = 8
SYSUPD_VAL0 = 16
SYSUPD_VAL1 = 24
SYSUPD_ADDR = 32
SYSUPD_OVERHEAD = 32
SYSUPD_SCALAR = 64

KIND_BATCHER = 0
KIND_GAS_CONFIG = 1
KIND_GAS_LIMIT = 2
KIND_SIGNER = 3
KIND_EIP1559 = 4
KIND_OP_FEE = 5
KIND_MIN_BASE_FEE = 6
KIND_DA_FOOTPRINT = 7
FLAG_IGNORED = 1
DA_DEFAULT = 400

LOG_SIZE = 176
LOG_ADDR = 0
CHAIN_SIZE = 256
FEAT_DYN_BASE_FEE = 29


def _disjoint(a, asz, b, bsz):
    asz_bv = bv64(asz) if isinstance(asz, int) else asz
    bsz_bv = bv64(bsz) if isinstance(bsz, int) else bsz
    return z3.Or(z3.ULE(a + asz_bv, b), z3.ULE(b + bsz_bv, a))


def _bswap64(v):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _bswap32_64(w32):
    b = z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, w32) for i in range(4)])
    return z3.ZeroExt(32, b)


# -- 1. mako_fee_cfg_base_default --


def _fcd_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(FEECFG_SIZE), writable=True))
    st.path_conds.extend([z3.UGT(out, bv64(0x10000)), z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000))])


def _fcd_post(e, x):
    out = e.regs[0]
    return z3.And(
        load_le(x.mem, out + bv64(FEECFG_ELASTICITY), 8) == bv64(6),
        load_le(x.mem, out + bv64(FEECFG_DENOM), 8) == bv64(50),
        load_le(x.mem, out + bv64(FEECFG_DENOM_CANYON), 8) == bv64(250),
    )


register_spec(ProofSpec(name="mako_fee_cfg_base_default", setup=_fcd_setup, postcond=_fcd_post))


# -- 2. mako_fee_cfg_denom_at --


def _fcda_setup(st):
    cfg = st.regs[0]
    st.regions.append(MemRegion("cfg", cfg, bv64(FEECFG_SIZE), writable=False))
    st.path_conds.extend([z3.UGT(cfg, bv64(0x10000)), z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000))])


def _fcda_post(e, x):
    cfg = e.regs[0]
    d0 = load_le(e.mem, cfg + bv64(FEECFG_DENOM), 8)
    d1 = load_le(e.mem, cfg + bv64(FEECFG_DENOM_CANYON), 8)
    return x.regs[0] == z3.If(e.regs[1] != bv64(0), d1, d0)


register_spec(ProofSpec(name="mako_fee_cfg_denom_at", setup=_fcda_setup, postcond=_fcda_post))


# -- 3. mako_gen_syscfg_init_chain --

GEN_PTR_CONST = bv64(0x5000_0000)


def _ic_setup(st):
    out = st.regs[0]
    sp = st.sp
    st.regions.extend(
        [
            MemRegion("out", out, bv64(GSYSCFG_SIZE), writable=True),
            MemRegion("gen", GEN_PTR_CONST, bv64(GEN_SIZE), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, GSYSCFG_SIZE, sp - bv64(256), 512),
            _disjoint(out, GSYSCFG_SIZE, GEN_PTR_CONST, GEN_SIZE),
            _disjoint(GEN_PTR_CONST, GEN_SIZE, sp - bv64(256), 512),
        ]
    )


def _is_known_chain(cid):
    return z3.Or(cid == bv64(8453), cid == bv64(84532), cid == bv64(901), cid == bv64(84538453))


def _ic_call(st, target, _obls):
    if target == "mako_genesis_by_chain_id":
        cid = st.regs[0]
        clobber_caller_saved(st, f"ic_gb_{st.steps}")
        st.regs[0] = z3.If(_is_known_chain(cid), GEN_PTR_CONST, bv64(0))
        return True
    return False


def _ic_post(e, x):
    out, cid = e.regs[0], e.regs[1]
    known = _is_known_chain(cid)
    ov = load_le(e.mem, GEN_PTR_CONST + bv64(GEN_OVERHEAD), 8)
    sc = load_le(e.mem, GEN_PTR_CONST + bv64(GEN_SCALAR), 8)
    gl = load_le(e.mem, GEN_PTR_CONST + bv64(GEN_GAS_LIMIT), 8)
    b0 = load_le(e.mem, GEN_PTR_CONST + bv64(GEN_BATCHER_ADDR), 8)
    return z3.If(
        known,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out + bv64(GSYSCFG_OVERHEAD + 24), 8) == _bswap64(ov),
            load_le(x.mem, out + bv64(GSYSCFG_SCALAR + 24), 8) == _bswap64(sc),
            load_le(x.mem, out + bv64(GSYSCFG_GAS_LIMIT), 8) == gl,
            load_le(x.mem, out + bv64(GSYSCFG_BATCHER_ADDR), 8) == b0,
            load_le(x.mem, out + bv64(GSYSCFG_FLAGS), 4) == z3.BitVecVal(0, 32),
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(
        name="mako_gen_syscfg_init_chain",
        setup=_ic_setup,
        call_handler=_ic_call,
        postcond=_ic_post,
    )
)


# -- 4. mako_gen_syscfg_min_base_fee --


def _cfg_ro_setup(st):
    cfg = st.regs[0]
    st.regions.append(MemRegion("cfg", cfg, bv64(GSYSCFG_SIZE), writable=False))
    st.path_conds.extend([z3.UGT(cfg, bv64(0x10000)), z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000))])


def _mbf_post(e, x):
    cfg = e.regs[0]
    fl = load_le(e.mem, cfg + bv64(GSYSCFG_FLAGS), 4)
    val = load_le(e.mem, cfg + bv64(GSYSCFG_MIN_BASE_FEE), 8)
    return x.regs[0] == z3.If((fl & z3.BitVecVal(HAS_MIN_BASE_FEE, 32)) != 0, val, bv64(0))


register_spec(
    ProofSpec(name="mako_gen_syscfg_min_base_fee", setup=_cfg_ro_setup, postcond=_mbf_post)
)


# -- 5. mako_gen_syscfg_da_footprint --


def _daf_post(e, x):
    cfg = e.regs[0]
    fl = load_le(e.mem, cfg + bv64(GSYSCFG_FLAGS), 4)
    raw = z3.ZeroExt(48, load_le(e.mem, cfg + bv64(GSYSCFG_DA_FOOTPRINT), 2))
    eff = z3.If((fl & z3.BitVecVal(HAS_DA_FOOTPRINT, 32)) != 0, raw, bv64(0))
    return x.regs[0] == z3.If(eff == bv64(0), bv64(DA_DEFAULT), eff)


register_spec(
    ProofSpec(name="mako_gen_syscfg_da_footprint", setup=_cfg_ro_setup, postcond=_daf_post)
)


# -- 6. mako_gen_syscfg_unpack_ecotone_scalars --


def _ues_setup(st):
    cfg, ob, obl = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("cfg", cfg, bv64(GSYSCFG_SIZE), writable=False),
            MemRegion("out_base", ob, bv64(8), writable=True),
            MemRegion("out_blob", obl, bv64(8), writable=True),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(ob, bv64(0x10000)),
            z3.ULT(ob, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(obl, bv64(0x10000)),
            z3.ULT(obl, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(ob, 8, cfg, GSYSCFG_SIZE),
            _disjoint(obl, 8, cfg, GSYSCFG_SIZE),
            _disjoint(ob, 8, obl, 8),
        ]
    )


def _ues_post(e, x):
    cfg, ob, obl = e.regs[0], e.regs[1], e.regs[2]
    ver = load_le(e.mem, cfg + bv64(GSYSCFG_SCALAR), 1)
    base_v = _bswap32_64(load_le(e.mem, cfg + bv64(GSYSCFG_SCALAR + 28), 4))
    blob_v = _bswap32_64(load_le(e.mem, cfg + bv64(GSYSCFG_SCALAR + 24), 4))
    exp_base = z3.If(z3.Or(ver == z3.BitVecVal(0, 8), ver == z3.BitVecVal(1, 8)), base_v, bv64(0))
    exp_blob = z3.If(ver == z3.BitVecVal(1, 8), blob_v, bv64(0))
    return z3.And(
        load_le(x.mem, ob, 8) == exp_base,
        load_le(x.mem, obl, 8) == exp_blob,
    )


register_spec(
    ProofSpec(
        name="mako_gen_syscfg_unpack_ecotone_scalars",
        setup=_ues_setup,
        postcond=_ues_post,
    )
)


# -- 7. mako_gen_syscfg_eip1559_b64 --

UF_FEAT_ACT = z3.Function(
    "gen_feat_active", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _e1559_setup(st):
    cfg, spec, out8 = st.regs[0], st.regs[1], st.regs[4]
    sp = st.sp
    st.regions.extend(
        [
            MemRegion("cfg", cfg, bv64(GSYSCFG_SIZE), writable=False),
            MemRegion("spec", spec, bv64(CHAIN_SIZE), writable=False),
            MemRegion("out8", out8, bv64(8), writable=True),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(spec, bv64(0x10000)),
            z3.ULT(spec, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(out8, bv64(0x10000)),
            z3.ULT(out8, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(cfg, GSYSCFG_SIZE, sp - bv64(256), 512),
            _disjoint(out8, 8, sp - bv64(256), 512),
            _disjoint(out8, 8, cfg, GSYSCFG_SIZE),
        ]
    )


def _e1559_call(st, target, _obls):
    if target == "mako_feature_is_active_at_time":
        r = UF_FEAT_ACT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, f"e1559_f_{st.steps}")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    return False


def _e1559_post(e, x):
    cfg, spec, pts, nts, out8 = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    act_next = UF_FEAT_ACT(spec, bv64(FEAT_DYN_BASE_FEE), nts)
    act_par = UF_FEAT_ACT(spec, bv64(FEAT_DYN_BASE_FEE), pts)
    fl = load_le(e.mem, cfg + bv64(GSYSCFG_FLAGS), 4)
    has_f = (fl & z3.BitVecVal(HAS_EIP1559, 32)) != 0
    den_be = z3.Extract(31, 0, _bswap32_64(load_le(e.mem, cfg + bv64(GSYSCFG_EIP1559_DENOM), 4)))
    ela_be = z3.Extract(31, 0, _bswap32_64(load_le(e.mem, cfg + bv64(GSYSCFG_EIP1559_ELASTIC), 4)))
    exp_w0 = z3.If(z3.And(act_par != bv64(0), has_f), den_be, z3.BitVecVal(0, 32))
    exp_w1 = z3.If(z3.And(act_par != bv64(0), has_f), ela_be, z3.BitVecVal(0, 32))
    return z3.If(
        act_next == bv64(0),
        x.regs[0] == bv64(0),
        z3.And(
            x.regs[0] == bv64(1),
            load_le(x.mem, out8, 4) == exp_w0,
            load_le(x.mem, out8 + bv64(4), 4) == exp_w1,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_gen_syscfg_eip1559_b64",
        setup=_e1559_setup,
        call_handler=_e1559_call,
        postcond=_e1559_post,
    )
)


# -- 8. mako_gen_syscfg_encode_holocene_extra --

UF_B64 = z3.Function(
    "gen_b64_has",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)


def _ehe_setup(st):
    cfg, spec, out9, olen = st.regs[0], st.regs[1], st.regs[4], st.regs[5]
    sp = st.sp
    st.regions.extend(
        [
            MemRegion("cfg", cfg, bv64(GSYSCFG_SIZE), writable=False),
            MemRegion("spec", spec, bv64(CHAIN_SIZE), writable=False),
            MemRegion("out9", out9, bv64(9), writable=True),
            MemRegion("olen", olen, bv64(8), writable=True),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(out9, bv64(0x10000)),
            z3.ULT(out9, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(olen, bv64(0x10000)),
            z3.ULT(olen, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out9, 9, sp - bv64(256), 512),
            _disjoint(olen, 8, sp - bv64(256), 512),
            _disjoint(out9, 9, olen, 8),
        ]
    )


def _ehe_call(st, target, obls):
    if target == "mako_gen_syscfg_eip1559_b64":
        check_mem_access(st, st.regs[4], 8, True, obls, f"ehe_o_0x{st.pc:x}")
        r = UF_B64(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, f"ehe_b_{st.steps}")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    return False


def _ehe_post(e, x):
    has = UF_B64(e.regs[0], e.regs[1], e.regs[2], e.regs[3])
    out9, olen = e.regs[4], e.regs[5]
    return z3.If(
        has == bv64(0),
        load_le(x.mem, olen, 8) == bv64(0),
        z3.And(
            load_le(x.mem, olen, 8) == bv64(9),
            load_le(x.mem, out9, 1) == z3.BitVecVal(0, 8),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_gen_syscfg_encode_holocene_extra",
        setup=_ehe_setup,
        call_handler=_ehe_call,
        postcond=_ehe_post,
    )
)


# -- 9. mako_gen_syscfg_apply_update --


def _au_setup(st):
    cfg, upd = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("cfg", cfg, bv64(GSYSCFG_SIZE), writable=True),
            MemRegion("upd", upd, bv64(SYSUPD_SIZE), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(upd, bv64(0x10000)),
            z3.ULT(upd, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(cfg, GSYSCFG_SIZE, upd, SYSUPD_SIZE),
        ]
    )


def _au_post(e, x):
    cfg, upd = e.regs[0], e.regs[1]
    kind = load_le(e.mem, upd + bv64(SYSUPD_KIND), 8)
    uflags = load_le(e.mem, upd + bv64(SYSUPD_FLAGS), 8)
    v0 = load_le(e.mem, upd + bv64(SYSUPD_VAL0), 8)
    v1 = load_le(e.mem, upd + bv64(SYSUPD_VAL1), 8)
    old_fl = load_le(e.mem, cfg + bv64(GSYSCFG_FLAGS), 4)
    new_fl = load_le(x.mem, cfg + bv64(GSYSCFG_FLAGS), 4)
    da_v = z3.If(v0 == bv64(0), bv64(DA_DEFAULT), v0)

    return z3.And(
        x.regs[0] == z3.If(z3.ULE(kind, bv64(7)), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            kind == bv64(KIND_BATCHER),
            load_le(x.mem, cfg + bv64(GSYSCFG_BATCHER_ADDR), 8)
            == load_le(e.mem, upd + bv64(SYSUPD_ADDR), 8),
        ),
        z3.Implies(
            z3.And(kind == bv64(KIND_GAS_CONFIG), (uflags & bv64(FLAG_IGNORED)) == bv64(0)),
            z3.And(
                load_le(x.mem, cfg + bv64(GSYSCFG_OVERHEAD), 8)
                == load_le(e.mem, upd + bv64(SYSUPD_OVERHEAD), 8),
                load_le(x.mem, cfg + bv64(GSYSCFG_SCALAR), 8)
                == load_le(e.mem, upd + bv64(SYSUPD_SCALAR), 8),
            ),
        ),
        z3.Implies(
            z3.And(kind == bv64(KIND_GAS_CONFIG), (uflags & bv64(FLAG_IGNORED)) != bv64(0)),
            load_le(x.mem, cfg + bv64(GSYSCFG_SCALAR), 8)
            == load_le(e.mem, cfg + bv64(GSYSCFG_SCALAR), 8),
        ),
        z3.Implies(
            kind == bv64(KIND_GAS_LIMIT),
            load_le(x.mem, cfg + bv64(GSYSCFG_GAS_LIMIT), 8) == v0,
        ),
        z3.Implies(
            kind == bv64(KIND_EIP1559),
            z3.And(
                load_le(x.mem, cfg + bv64(GSYSCFG_EIP1559_DENOM), 4) == z3.Extract(31, 0, v0),
                load_le(x.mem, cfg + bv64(GSYSCFG_EIP1559_ELASTIC), 4) == z3.Extract(31, 0, v1),
                new_fl == (old_fl | z3.BitVecVal(HAS_EIP1559, 32)),
            ),
        ),
        z3.Implies(
            kind == bv64(KIND_OP_FEE),
            z3.And(
                load_le(x.mem, cfg + bv64(GSYSCFG_OP_FEE_SCALAR), 4) == z3.Extract(31, 0, v0),
                load_le(x.mem, cfg + bv64(GSYSCFG_OP_FEE_CONST), 8) == v1,
                new_fl == (old_fl | z3.BitVecVal(HAS_OP_FEE, 32)),
            ),
        ),
        z3.Implies(
            kind == bv64(KIND_MIN_BASE_FEE),
            z3.And(
                load_le(x.mem, cfg + bv64(GSYSCFG_MIN_BASE_FEE), 8) == v0,
                new_fl == (old_fl | z3.BitVecVal(HAS_MIN_BASE_FEE, 32)),
            ),
        ),
        z3.Implies(
            kind == bv64(KIND_DA_FOOTPRINT),
            z3.And(
                load_le(x.mem, cfg + bv64(GSYSCFG_DA_FOOTPRINT), 2) == z3.Extract(15, 0, da_v),
                new_fl == (old_fl | z3.BitVecVal(HAS_DA_FOOTPRINT, 32)),
            ),
        ),
    )


register_spec(ProofSpec(name="mako_gen_syscfg_apply_update", setup=_au_setup, postcond=_au_post))


# -- 10. mako_gen_syscfg_process_log --

UF_ADDR_EQ = z3.Function("gen_pl_aeq", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_DEC_RC = z3.Function("gen_pl_dec_rc", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_DEC_KIND = z3.Function("gen_pl_dec_k", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))


def _pl_setup(st):
    cfg, log, saddr = st.regs[0], st.regs[1], st.regs[2]
    sp = st.sp
    st.regions.extend(
        [
            MemRegion("cfg", cfg, bv64(GSYSCFG_SIZE), writable=True),
            MemRegion("log", log, bv64(LOG_SIZE), writable=False),
            MemRegion("saddr", saddr, bv64(20), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(cfg, bv64(0x10000)),
            z3.ULT(cfg, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(log, bv64(0x10000)),
            z3.ULT(log, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(saddr, bv64(0x10000)),
            z3.ULT(saddr, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(cfg, GSYSCFG_SIZE, sp - bv64(256), 512),
            _disjoint(log, LOG_SIZE, sp - bv64(256), 512),
            _disjoint(saddr, 20, sp - bv64(256), 512),
        ]
    )


def _pl_call(st, target, obls):
    if target == "mako_addr_eq":
        check_mem_access(st, st.regs[0], 20, False, obls, f"pl_a0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obls, f"pl_a1_0x{st.pc:x}")
        r = UF_ADDR_EQ(st.regs[0], st.regs[1])
        clobber_caller_saved(st, f"pl_aeq_{st.steps}")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_gen_sysupd_decode_log":
        upd, log, eco = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, upd, SYSUPD_SIZE, True, obls, f"pl_du_0x{st.pc:x}")
        check_mem_access(st, log, LOG_SIZE, False, obls, f"pl_dl_0x{st.pc:x}")
        rc = UF_DEC_RC(log, eco)
        k = UF_DEC_KIND(log, eco)
        clobber_caller_saved(st, f"pl_dec_{st.steps}")
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.path_conds.append(z3.ULE(k, bv64(7)))
        st.mem = store_le(st.mem, upd + bv64(SYSUPD_KIND), k, 8)
        st.regs[0] = rc
        return True
    if target == "mako_gen_syscfg_apply_update":
        check_mem_access(st, st.regs[0], GSYSCFG_SIZE, True, obls, f"pl_ac_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], SYSUPD_SIZE, False, obls, f"pl_au_0x{st.pc:x}")
        k = load_le(st.mem, st.regs[1] + bv64(SYSUPD_KIND), 8)
        clobber_caller_saved(st, f"pl_app_{st.steps}")
        st.regs[0] = z3.If(z3.ULE(k, bv64(7)), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


def _pl_post(e, x):
    log, saddr, eco = e.regs[1], e.regs[2], e.regs[3]
    aeq = UF_ADDR_EQ(log + bv64(LOG_ADDR), saddr)
    drc = UF_DEC_RC(log, eco)
    dk = UF_DEC_KIND(log, eco)
    ok = z3.And(aeq == bv64(1), drc == bv64(MAKO_OK))
    return x.regs[0] == z3.If(ok, dk, bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(
        name="mako_gen_syscfg_process_log",
        setup=_pl_setup,
        call_handler=_pl_call,
        postcond=_pl_post,
    )
)
