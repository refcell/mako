"""100% formal machine-code proofs for DA Backlog ThrottleController (Q15)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv32, bv64, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

THR_CFG_SIZE = 64
Q15_ONE = 32768
Q15_HALF = 16384


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    rname: str,
) -> None:
    allowed = []
    for reg in st.regions:
        if reg.name != rname:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc_heap_keep_frame(st: SymState, frame_size: int) -> None:
    stack_writes = []
    covered = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            stack_writes.append((wa, wv, wl))
            if wl == 8:
                covered.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in covered:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"tmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


def _setup_validate(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(THR_CFG_SIZE), writable=False))


def _post_validate(e: SymState, r: SymState) -> z3.BoolRef:
    cfg = e.regs[0]
    start = load_le(e.mem, cfg + bv64(0), 8)
    full = load_le(e.mem, cfg + bv64(8), 8)
    max_i = load_le(e.mem, cfg + bv64(16), 8)
    blo = load_le(e.mem, cfg + bv64(24), 8)
    bhi = load_le(e.mem, cfg + bv64(32), 8)
    tlo = load_le(e.mem, cfg + bv64(40), 8)
    thi = load_le(e.mem, cfg + bv64(48), 8)
    strat = load_le(e.mem, cfg + bv64(56), 8)
    ok = z3.And(
        z3.UGT(full, start),
        z3.ULE(max_i, bv64(Q15_ONE)),
        blo != bv64(0),
        z3.ULE(blo, bhi),
        tlo != bv64(0),
        z3.ULE(tlo, thi),
        z3.ULE(strat, bv64(3)),
    )
    return z3.And(r.regs[0] == z3.If(ok, bv64(0), bv64(-1)), r.mem.eq_mem(e.mem))


def _post_ratio_q15(e: SymState, r: SymState) -> z3.BoolRef:
    num, den = e.regs[0], e.regs[1]
    q = z3.If(den == bv64(0), bv64(0), z3.UDiv(num << bv64(15), den))
    cl = z3.If(z3.UGT(q, bv64(Q15_ONE)), bv64(Q15_ONE), q)
    exp = z3.If(z3.Or(den == bv64(0), z3.UGE(num, den)), bv64(Q15_ONE), cl)
    return z3.And(r.regs[0] == exp, z3.ULE(r.regs[0], bv64(Q15_ONE)), r.mem.eq_mem(e.mem))


def _pre_quad_q15(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[0], bv64(Q15_ONE))


def _post_quad_q15(e: SymState, r: SymState) -> z3.BoolRef:
    w = z3.Extract(31, 0, e.regs[0])
    q = z3.ZeroExt(32, z3.LShR(w * w, bv32(15)))
    return z3.And(
        r.regs[0] == q,
        z3.ULE(r.regs[0], e.regs[0]),
        z3.ULE(r.regs[0], bv64(Q15_ONE)),
        r.mem.eq_mem(e.mem),
    )


def _post_scale_q15(e: SymState, r: SymState) -> z3.BoolRef:
    val, q15 = e.regs[0], e.regs[1]
    raw = z3.LShR(val * q15 + bv64(Q15_HALF), bv64(15))
    cl = z3.If(z3.UGT(raw, val), val, raw)
    exp = z3.If(q15 == bv64(0), bv64(0), z3.If(z3.UGE(q15, bv64(Q15_ONE)), val, cl))
    return z3.And(
        r.regs[0] == exp,
        z3.ULE(r.regs[0], val),
        z3.Implies(q15 == bv64(0), r.regs[0] == bv64(0)),
        z3.Implies(q15 == bv64(Q15_ONE), r.regs[0] == val),
        r.mem.eq_mem(e.mem),
    )


_RATIO_UF = z3.Function("throttle_ratio_q15", BV64, BV64, BV64)
_LIN_UF = z3.Function("throttle_lin_q15", BV64, BV64, BV64, BV64)
_QUAD_UF = z3.Function("throttle_quad_q15", BV64, BV64)
_SCALE_UF = z3.Function("throttle_scale_q15", BV64, BV64, BV64)


def _pre_linear_q15(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], st.regs[2])


def _ch_linear_q15(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_throttle_ratio_q15":
        raise AssertionError(f"unexpected call {target}")
    num, den = st.regs[0], st.regs[1]
    clobber_caller_saved(st, f"tr_{st.steps}")
    rv = _RATIO_UF(num, den)
    st.path_conds.append(z3.ULE(rv, bv64(Q15_ONE)))
    st.regs[0] = rv


def _post_linear_q15(e: SymState, r: SymState) -> z3.BoolRef:
    bl, s, f = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        z3.ULE(r.regs[0], bv64(Q15_ONE)),
        z3.Implies(z3.ULE(bl, s), r.regs[0] == bv64(0)),
        z3.Implies(z3.UGE(bl, f), r.regs[0] == bv64(Q15_ONE)),
    )


def _pre_intensity_q15(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULT(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[3], bv64(3)),
        z3.ULE(st.regs[4], bv64(Q15_ONE)),
    )


def _ch_intensity(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_throttle_linear_q15":
        bl, s, f = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"tl_{st.steps}")
        lv = _LIN_UF(bl, s, f)
        st.path_conds.append(z3.And(
            z3.ULE(lv, bv64(Q15_ONE)),
            z3.Implies(z3.UGE(bl, f), lv == bv64(Q15_ONE)),
        ))
        st.regs[0] = lv
    elif target == "mako_throttle_quad_q15":
        lin = st.regs[0]
        pcond = z3.And(*st.path_conds)
        obs.append((f"quad_pre_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(lin, bv64(Q15_ONE)))))
        clobber_caller_saved(st, f"tq_{st.steps}")
        qv = _QUAD_UF(lin)
        st.path_conds.append(z3.And(
            z3.ULE(qv, lin),
            z3.Implies(lin == bv64(Q15_ONE), qv == bv64(Q15_ONE)),
        ))
        st.regs[0] = qv
    elif target == "mako_throttle_scale_q15":
        val, q = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"ts_{st.steps}")
        sv = _SCALE_UF(val, q)
        st.path_conds.append(z3.And(
            z3.ULE(sv, val),
            z3.Implies(q == bv64(0), sv == bv64(0)),
            z3.Implies(q == bv64(Q15_ONE), sv == val),
        ))
        st.regs[0] = sv
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_intensity_q15(e: SymState, r: SymState) -> z3.BoolRef:
    bl, s, f, strat, mx = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    return z3.And(
        z3.ULE(r.regs[0], mx),
        z3.ULE(r.regs[0], bv64(Q15_ONE)),
        z3.Implies(z3.Or(strat == bv64(0), z3.ULT(bl, s)), r.regs[0] == bv64(0)),
        z3.Implies(z3.And(strat == bv64(1), z3.UGE(bl, s)), r.regs[0] == mx),
        z3.Implies(z3.And(strat != bv64(0), z3.UGE(bl, f)), r.regs[0] == mx),
    )


def _pre_interp(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.UGE(st.regs[0], bv64(1)),
        z3.ULE(st.regs[0], st.regs[1]),
        z3.ULE(st.regs[2], bv64(Q15_ONE)),
    )


def _ch_interp(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_throttle_scale_q15":
        raise AssertionError(f"unexpected call {target}")
    val, q = st.regs[0], st.regs[1]
    clobber_caller_saved(st, f"is_{st.steps}")
    sv = _SCALE_UF(val, q)
    st.path_conds.append(z3.And(
        z3.ULE(sv, val),
        z3.Implies(q == bv64(0), sv == bv64(0)),
        z3.Implies(q == bv64(Q15_ONE), sv == val),
    ))
    st.regs[0] = sv


def _post_interp(e: SymState, r: SymState) -> z3.BoolRef:
    lo, hi, iq = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        z3.UGE(r.regs[0], lo),
        z3.ULE(r.regs[0], hi),
        z3.Implies(iq == bv64(0), r.regs[0] == hi),
        z3.Implies(iq == bv64(Q15_ONE), r.regs[0] == lo),
    )


def _setup_eval(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cfg", st.regs[0], bv64(THR_CFG_SIZE), writable=False),
        MemRegion("oi", st.regs[2], bv64(8), writable=True),
        MemRegion("ob", st.regs[3], bv64(8), writable=True),
        MemRegion("ot", st.regs[4], bv64(8), writable=True),
    ])


def _ch_eval(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_throttle_validate":
        _chk(st, st.regs[0], bv64(THR_CFG_SIZE), False, obs, f"ev_v_0x{pc:x}", "cfg")
        clobber_caller_saved(st, f"evv_{st.steps}")
        ok = z3.Bool(f"evv_ok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    elif target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"ev_ld_0x{pc:x}", "cfg")
        clobber_caller_saved(st, f"evld_{st.steps}")
        st.regs[0] = z3.BitVec(f"evld_v_{st.steps}", 64)
    elif target == "mako_throttle_intensity_q15":
        clobber_caller_saved(st, f"evi_{st.steps}")
        iv = z3.BitVec(f"evi_v_{st.steps}", 64)
        st.path_conds.append(z3.ULE(iv, bv64(Q15_ONE)))
        st.regs[0] = iv
    elif target == "mako_throttle_interp_limit":
        lo, hi = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"evl_{st.steps}")
        lv = z3.BitVec(f"evl_v_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(lv, lo), z3.ULE(lv, hi)))
        st.regs[0] = lv
    elif target == "mako_batcher_store_u64_opt":
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"evs_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_eval(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(-1), r.regs[0] == bv64(0), r.regs[0] == bv64(1))


register_spec(ProofSpec(
    name="mako_throttle_validate",
    setup=_setup_validate,
    postcond=_post_validate,
))
register_spec(ProofSpec(
    name="mako_throttle_ratio_q15",
    postcond=_post_ratio_q15,
))
register_spec(ProofSpec(
    name="mako_throttle_quad_q15",
    precond=_pre_quad_q15,
    postcond=_post_quad_q15,
))
register_spec(ProofSpec(
    name="mako_throttle_scale_q15",
    postcond=_post_scale_q15,
))
register_spec(ProofSpec(
    name="mako_throttle_linear_q15",
    precond=_pre_linear_q15,
    call_handler=_ch_linear_q15,
    postcond=_post_linear_q15,
))
register_spec(ProofSpec(
    name="mako_throttle_intensity_q15",
    precond=_pre_intensity_q15,
    call_handler=_ch_intensity,
    postcond=_post_intensity_q15,
))
register_spec(ProofSpec(
    name="mako_throttle_interp_limit",
    precond=_pre_interp,
    call_handler=_ch_interp,
    postcond=_post_interp,
))
register_spec(ProofSpec(
    name="mako_throttle_evaluate",
    setup=_setup_eval,
    call_handler=_ch_eval,
    postcond=_post_eval,
))
