"""100% formal machine-code proofs for src/consensus/engine/driver.S (head-monotonicity)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_ENG_SIZE = 576
_FCU_SIZE = 96

_FORK_ACT = z3.Function("eng_fork_active", BV64, BV64, BV64, z3.BoolSort())


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _head_monotonic(mem, eng: z3.BitVecRef) -> z3.BoolRef:
    """Core OP Stack safety invariant: finalized <= safe <= local_safe <= unsafe."""
    n_uns = load_le(mem, eng + bv64(0 + 64), 8)
    n_lsf = load_le(mem, eng + bv64(128 + 64), 8)
    n_saf = load_le(mem, eng + bv64(256 + 64), 8)
    n_fin = load_le(mem, eng + bv64(384 + 64), 8)
    return z3.And(z3.ULE(n_fin, n_saf), z3.ULE(n_saf, n_lsf), z3.ULE(n_lsf, n_uns))


def _setup_copy128(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(_L2BINFO_SIZE), writable=True),
        MemRegion("src", st.regs[1], bv64(_L2BINFO_SIZE), writable=False),
    ])


def _post_copy128(e: SymState, r: SymState) -> z3.BoolRef:
    d, s = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, d) == load_u256_le(e.mem, s),
        load_u256_le(r.mem, d + bv64(32)) == load_u256_le(e.mem, s + bv64(32)),
        load_u256_le(r.mem, d + bv64(64)) == load_u256_le(e.mem, s + bv64(64)),
        load_u256_le(r.mem, d + bv64(96)) == load_u256_le(e.mem, s + bv64(96)),
    )


def _eng_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_l2binfo_from_genesis":
        dst, cfg = st.regs[0], st.regs[1]
        check_mem_access(st, dst, _L2BINFO_SIZE, True, obligations, f"l2g_d_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"l2g_c_0x{st.pc:x}")
        gnum = load_le(st.mem, cfg + bv64(72), 8)
        st.mem = store_le(st.mem, dst + bv64(64), gnum, 8)
        clobber_caller_saved(st, f"l2g_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l2binfo_copy128":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, _L2BINFO_SIZE, True, obligations, f"c128_d_0x{st.pc:x}")
        check_mem_access(st, src, _L2BINFO_SIZE, False, obligations, f"c128_s_0x{st.pc:x}")
        num = load_le(st.mem, src + bv64(64), 8)
        st.mem = store_le(st.mem, dst + bv64(64), num, 8)
        clobber_caller_saved(st, f"c128_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_binfo_is_parent_of":
        p, c = st.regs[0], st.regs[1]
        check_mem_access(st, p, 80, False, obligations, f"bip_p_0x{st.pc:x}")
        check_mem_access(st, c, 80, False, obligations, f"bip_c_0x{st.pc:x}")
        p_num = load_le(st.mem, p + bv64(64), 8)
        c_num = load_le(st.mem, c + bv64(64), 8)
        tag = f"bip_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.And(
            z3.Or(res == bv64(0), res == bv64(1)),
            z3.Implies(
                res == bv64(1),
                z3.And(p_num != bv64(-1), c_num == p_num + bv64(1)),
            ),
        ))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rollup_fork_active":
        cfg, fid, ts = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"rfa_0x{st.pc:x}")
        clobber_caller_saved(st, f"rfa_{st.steps}")
        st.regs[0] = z3.If(_FORK_ACT(cfg, fid, ts), bv64(1), bv64(0))
        return
    if target in ("mako_engine_promote_unsafe", "mako_engine_promote_safe"):
        eng, blk = st.regs[0], st.regs[1]
        check_mem_access(st, eng, _ENG_SIZE, True, obligations, f"ep_e_0x{st.pc:x}")
        check_mem_access(st, blk, _L2BINFO_SIZE, False, obligations, f"ep_b_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append(
            (f"ep_inv_pre_0x{st.pc:x}", z3.Implies(pcond, _head_monotonic(st.mem, eng)))
        )
        tag = f"ep_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_eng_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("eng", st.regs[0], bv64(_ENG_SIZE), writable=True),
        MemRegion("cfg", st.regs[1], bv64(_RCFG_SIZE), writable=False),
    ])


def _post_eng_init(e: SymState, r: SymState) -> z3.BoolRef:
    eng = e.regs[0]
    gnum = load_le(e.mem, e.regs[1] + bv64(72), 8)
    return z3.And(
        r.regs[0] == bv64(0),
        _head_monotonic(r.mem, eng),
        load_le(r.mem, eng + bv64(64), 8) == gnum,
        load_le(r.mem, eng + bv64(384 + 64), 8) == gnum,
        load_le(r.mem, eng + bv64(520), 8) == bv64(0),
    )


def _setup_fcu(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_FCU_SIZE), writable=True),
        MemRegion("eng", st.regs[1], bv64(_ENG_SIZE), writable=False),
    ])


def _post_fcu(e: SymState, r: SymState) -> z3.BoolRef:
    out, eng = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, out + bv64(0)) == load_u256_le(e.mem, eng + bv64(0)),
        load_u256_le(r.mem, out + bv64(32)) == load_u256_le(e.mem, eng + bv64(256)),
        load_u256_le(r.mem, out + bv64(64)) == load_u256_le(e.mem, eng + bv64(384)),
    )


def _setup_eng_blk(st: SymState) -> None:
    st.regions.extend([
        MemRegion("eng", st.regs[0], bv64(_ENG_SIZE), writable=True),
        MemRegion("blk", st.regs[1], bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        _disjoint_dyn(st.regs[0], bv64(_ENG_SIZE), st.regs[1], bv64(_L2BINFO_SIZE))
    )


def _pre_eng_blk(st: SymState) -> z3.BoolRef:
    return _head_monotonic(st.mem, st.regs[0])


def _post_promote_unsafe(e: SymState, r: SymState) -> z3.BoolRef:
    eng = e.regs[0]
    old_u = load_le(e.mem, eng + bv64(64), 8)
    new_u = load_le(r.mem, eng + bv64(64), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
        _head_monotonic(r.mem, eng),
        z3.UGE(new_u, old_u),
    )


def _post_promote_safe(e: SymState, r: SymState) -> z3.BoolRef:
    eng = e.regs[0]
    old_s = load_le(e.mem, eng + bv64(256 + 64), 8)
    new_s = load_le(r.mem, eng + bv64(256 + 64), 8)
    old_f = load_le(e.mem, eng + bv64(384 + 64), 8)
    new_f = load_le(r.mem, eng + bv64(384 + 64), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
        _head_monotonic(r.mem, eng),
        z3.UGE(new_s, old_s),
        new_f == old_f,
    )


def _post_promote_fin(e: SymState, r: SymState) -> z3.BoolRef:
    eng = e.regs[0]
    old_f = load_le(e.mem, eng + bv64(384 + 64), 8)
    new_f = load_le(r.mem, eng + bv64(384 + 64), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
        _head_monotonic(r.mem, eng),
        z3.UGE(new_f, old_f),
    )


def _setup_reorg(st: SymState) -> None:
    st.regions.extend([
        MemRegion("eng", st.regs[0], bv64(_ENG_SIZE), writable=True),
        MemRegion("safe_a", st.regs[1], bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("fin_a", st.regs[2], bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        _disjoint_dyn(st.regs[0], bv64(_ENG_SIZE), st.regs[1], bv64(_L2BINFO_SIZE))
    )
    st.path_conds.append(
        _disjoint_dyn(st.regs[0], bv64(_ENG_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
    )


def _pre_reorg(st: SymState) -> z3.BoolRef:
    return _head_monotonic(st.mem, st.regs[0])


def _post_reorg(e: SymState, r: SymState) -> z3.BoolRef:
    eng = e.regs[0]
    old_f = load_le(e.mem, eng + bv64(384 + 64), 8)
    new_f = load_le(r.mem, eng + bv64(384 + 64), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
        _head_monotonic(r.mem, eng),
        z3.UGE(new_f, old_f),
        z3.Implies(r.regs[0] == bv64(0), load_le(r.mem, eng + bv64(520), 8) == bv64(0)),
    )


def _setup_finish(st: SymState) -> None:
    st.regions.extend([
        MemRegion("eng", st.regs[0], bv64(_ENG_SIZE), writable=True),
        MemRegion("blk", st.regs[2], bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        _disjoint_dyn(st.regs[0], bv64(_ENG_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
    )


def _pre_finish(st: SymState) -> z3.BoolRef:
    return _head_monotonic(st.mem, st.regs[0])


register_spec(ProofSpec(
    name="mako_l2binfo_copy128",
    setup=_setup_copy128,
    postcond=_post_copy128,
))
register_spec(ProofSpec(
    name="mako_engine_init",
    setup=_setup_eng_init,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_ENG_SIZE), st.regs[1], bv64(_RCFG_SIZE)),
    call_handler=_eng_call_handler,
    postcond=_post_eng_init,
))
register_spec(ProofSpec(
    name="mako_engine_fcu_state",
    setup=_setup_fcu,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_FCU_SIZE), st.regs[1], bv64(_ENG_SIZE)),
    postcond=_post_fcu,
))
register_spec(ProofSpec(
    name="mako_engine_fcu_version",
    setup=lambda st: st.regions.append(
        MemRegion("cfg", st.regs[0], bv64(_RCFG_SIZE), writable=False)
    ),
    call_handler=_eng_call_handler,
    postcond=lambda e, r: (
        r.regs[0] == z3.If(_FORK_ACT(e.regs[0], bv64(4), e.regs[1]), bv64(3), bv64(2))
    ),
))
register_spec(ProofSpec(
    name="mako_engine_new_payload_version",
    setup=lambda st: st.regions.append(
        MemRegion("cfg", st.regs[0], bv64(_RCFG_SIZE), writable=False)
    ),
    call_handler=_eng_call_handler,
    postcond=lambda e, r: r.regs[0] == z3.If(
        _FORK_ACT(e.regs[0], bv64(8), e.regs[1]),
        bv64(4),
        z3.If(_FORK_ACT(e.regs[0], bv64(4), e.regs[1]), bv64(3), bv64(2)),
    ),
))
register_spec(ProofSpec(
    name="mako_engine_promote_unsafe",
    setup=_setup_eng_blk,
    precond=_pre_eng_blk,
    call_handler=_eng_call_handler,
    postcond=_post_promote_unsafe,
))
register_spec(ProofSpec(
    name="mako_engine_promote_safe",
    setup=_setup_eng_blk,
    precond=_pre_eng_blk,
    call_handler=_eng_call_handler,
    postcond=_post_promote_safe,
))
register_spec(ProofSpec(
    name="mako_engine_promote_finalized",
    setup=_setup_eng_blk,
    precond=_pre_eng_blk,
    call_handler=_eng_call_handler,
    postcond=_post_promote_fin,
))
register_spec(ProofSpec(
    name="mako_engine_reorg_reset",
    setup=_setup_reorg,
    precond=_pre_reorg,
    call_handler=_eng_call_handler,
    postcond=_post_reorg,
))
register_spec(ProofSpec(
    name="mako_engine_begin_build",
    setup=lambda st: st.regions.append(
        MemRegion("eng", st.regs[0], bv64(_ENG_SIZE), writable=True)
    ),
    precond=lambda st: _head_monotonic(st.mem, st.regs[0]),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-13)),
        _head_monotonic(r.mem, e.regs[0]),
    ),
))
register_spec(ProofSpec(
    name="mako_engine_finish_payload",
    setup=_setup_finish,
    precond=_pre_finish,
    call_handler=_eng_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-13)),
        _head_monotonic(r.mem, e.regs[0]),
    ),
))
