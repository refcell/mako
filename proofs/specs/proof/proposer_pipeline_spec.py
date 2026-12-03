"""100% formal machine-code proofs for src/proof/proposer/pipeline.S (7 functions)."""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)

CFG_BASE = bv64(0x1000_0000)
OUT1_BASE = bv64(0x2000_0000)
OUT2_BASE = bv64(0x3000_0000)
ARR_BASE = bv64(0x4000_0000)
CACHE_BASE = bv64(0x5000_0000)
ADDR_BASE = bv64(0x6000_0000)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _setup_resolve(st: SymState) -> None:
    st.regs[0] = CFG_BASE
    st.regs[2] = OUT1_BASE
    st.regs[3] = OUT2_BASE
    st.regions.append(MemRegion("cfg", CFG_BASE, bv64(64), False))
    st.regions.append(MemRegion("out_b", OUT1_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_i", OUT2_BASE, bv64(8), True))


def _post_resolve(e: SymState, st: SymState) -> z3.BoolRef:
    denim = load_le(e.mem, CFG_BASE + bv64(0), 8)
    sb = load_le(e.mem, CFG_BASE + bv64(8), 8)
    si = load_le(e.mem, CFG_BASE + bv64(16), 8)
    fb = load_le(e.mem, CFG_BASE + bv64(24), 8)
    fi = load_le(e.mem, CFG_BASE + bv64(32), 8)
    fast = z3.UGE(e.regs[1], denim)
    b_iv = z3.If(fast, fb, sb)
    i_iv = z3.If(fast, fi, si)
    bad = z3.Or(b_iv == bv64(0), i_iv == bv64(0))
    return z3.If(
        bad,
        st.regs[0] == ERR_INVALID,
        z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, OUT1_BASE, 8) == b_iv,
            load_le(st.mem, OUT2_BASE, 8) == i_iv,
        ),
    )


register_spec(ProofSpec(
    name="mako_prop_resolve_intervals",
    setup=_setup_resolve,
    postcond=_post_resolve,
))


def _setup_next_target(st: SymState) -> None:
    st.regs[0] = CFG_BASE
    st.regs[3] = OUT1_BASE
    st.regions.append(MemRegion("cfg", CFG_BASE, bv64(64), False))
    st.regions.append(MemRegion("target", OUT1_BASE, bv64(32), True))


def _post_next_target(e: SymState, st: SymState) -> z3.BoolRef:
    denim = load_le(e.mem, CFG_BASE + bv64(0), 8)
    sb = load_le(e.mem, CFG_BASE + bv64(8), 8)
    si = load_le(e.mem, CFG_BASE + bv64(16), 8)
    fb = load_le(e.mem, CFG_BASE + bv64(24), 8)
    fi = load_le(e.mem, CFG_BASE + bv64(32), 8)
    fast = z3.UGE(e.regs[1], denim)
    b_iv = z3.If(fast, fb, sb)
    i_iv = z3.If(fast, fi, si)
    bad = z3.Or(b_iv == bv64(0), i_iv == bv64(0))
    nxt = e.regs[1] + b_iv
    ovf = z3.ULT(nxt, e.regs[1])
    past = z3.UGT(nxt, e.regs[2])
    return z3.If(
        bad,
        st.regs[0] == ERR_INVALID,
        z3.If(
            z3.Or(ovf, past),
            st.regs[0] == bv64(0),
            z3.And(
                st.regs[0] == bv64(1),
                load_le(st.mem, OUT1_BASE + bv64(0), 8) == e.regs[1],
                load_le(st.mem, OUT1_BASE + bv64(8), 8) == nxt,
                load_le(st.mem, OUT1_BASE + bv64(16), 8) == b_iv,
                load_le(st.mem, OUT1_BASE + bv64(24), 8) == i_iv,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_prop_next_target",
    setup=_setup_next_target,
    postcond=_post_next_target,
))


def _setup_plan_queue(st: SymState) -> None:
    st.regs[0] = CFG_BASE
    st.regs[3] = ARR_BASE
    st.regions.append(MemRegion("cfg", CFG_BASE, bv64(64), False))
    st.regions.append(MemRegion("out_arr", ARR_BASE, bv64(16 * 32), True))


def _pq_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_prop_next_target":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"pq_cfg_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"pq_tgt_0x{st.pc:x}")
        out_p = st.regs[3]
        st.mem = st.mem.store(out_p + bv64(8), z3.BitVec(f"pq_nxt_{st.steps}", 64), 8)
        clobber_caller_saved(st, f"pq_{st.steps}")
        rc = z3.BitVec(f"pq_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == ERR_INVALID, rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target: {target}")


def _pq_inv(e: SymState, st: SymState) -> z3.BoolRef:
    max_p = load_le(e.mem, CFG_BASE + bv64(48), 8)
    cap = z3.If(z3.ULE(e.regs[4], max_p), e.regs[4], max_p)
    cap = z3.If(z3.ULE(cap, bv64(16)), cap, bv64(16))
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == CFG_BASE,
        st.regs[21] == e.regs[2],
        st.regs[22] == ARR_BASE,
        st.regs[23] == cap,
        z3.UGE(st.regs[23], bv64(1)),
        z3.ULE(st.regs[23], bv64(16)),
        z3.ULE(st.regs[24], st.regs[23]),
    )


def _post_plan_queue(e: SymState, st: SymState) -> z3.BoolRef:
    max_p = load_le(e.mem, CFG_BASE + bv64(48), 8)
    cap = z3.If(z3.ULE(e.regs[4], max_p), e.regs[4], max_p)
    cap = z3.If(z3.ULE(cap, bv64(16)), cap, bv64(16))
    return z3.Or(st.regs[0] == ERR_INVALID, z3.ULE(st.regs[0], cap))


register_spec(ProofSpec(
    name="mako_prop_plan_queue",
    setup=_setup_plan_queue,
    call_handler=_pq_call,
    loops=(
        LoopInvariant(
            label=".Lpq_loop",
            invariant=_pq_inv,
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 20, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_plan_queue,
))


def _setup_rec_decide(st: SymState) -> None:
    st.regs[0] = CACHE_BASE
    st.regions.append(MemRegion("cache", CACHE_BASE, bv64(64), False))


def _post_rec_decide(e: SymState, st: SymState) -> z3.BoolRef:
    valid = load_le(e.mem, CACHE_BASE + bv64(0), 8)
    c_cnt = load_le(e.mem, CACHE_BASE + bv64(8), 8)
    tip = load_le(e.mem, CACHE_BASE + bv64(16), 8)
    anchor, cnt, has_nxt = e.regs[1], e.regs[2], e.regs[3]
    reset = z3.Or(valid == bv64(0), z3.UGT(anchor, tip), z3.ULT(cnt, c_cnt))
    use_cached = z3.And(cnt == c_cnt, has_nxt == bv64(0))
    return st.regs[0] == z3.If(reset, bv64(2), z3.If(use_cached, bv64(0), bv64(1)))


register_spec(ProofSpec(
    name="mako_prop_recovery_decide",
    setup=_setup_rec_decide,
    postcond=_post_rec_decide,
))


def _setup_rec_update(st: SymState) -> None:
    st.regs[0] = CACHE_BASE
    st.regs[4] = ADDR_BASE
    st.regions.append(MemRegion("cache", CACHE_BASE, bv64(64), True))
    st.regions.append(MemRegion("addr", ADDR_BASE, bv64(20), False))


def _post_rec_update(e: SymState, st: SymState) -> z3.BoolRef:
    cnt, tip, anchor = e.regs[1], e.regs[2], e.regs[3]
    return z3.If(
        z3.ULT(tip, anchor),
        st.regs[0] == ERR_INVALID,
        z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, CACHE_BASE + bv64(0), 8) == bv64(1),
            load_le(st.mem, CACHE_BASE + bv64(8), 8) == cnt,
            load_le(st.mem, CACHE_BASE + bv64(16), 8) == tip,
            load_le(st.mem, CACHE_BASE + bv64(24), 8) == anchor,
            load_le(st.mem, CACHE_BASE + bv64(32), 8) == load_le(e.mem, ADDR_BASE, 8),
            load_le(st.mem, CACHE_BASE + bv64(40), 8) == load_le(e.mem, ADDR_BASE + bv64(8), 8),
            load_le(st.mem, CACHE_BASE + bv64(48), 4) == load_le(e.mem, ADDR_BASE + bv64(16), 4),
        ),
    )


register_spec(ProofSpec(
    name="mako_prop_recovery_update",
    setup=_setup_rec_update,
    postcond=_post_rec_update,
))


def _setup_subm_rev(st: SymState) -> None:
    st.regs[0] = ADDR_BASE
    st.regions.append(MemRegion("data", ADDR_BASE, bv64(64), False))


def _post_subm_rev(e: SymState, st: SymState) -> z3.BoolRef:
    sel = z3.Concat(
        load_le(e.mem, ADDR_BASE + bv64(0), 1),
        load_le(e.mem, ADDR_BASE + bv64(1), 1),
        load_le(e.mem, ADDR_BASE + bv64(2), 1),
        load_le(e.mem, ADDR_BASE + bv64(3), 1),
    )
    table = [
        (0x014F6FE5, 1),
        (0x7141297A, 2),
        (0x0F0B8F81, 3),
        (0x346119F7, 4),
        (0xBF18AF43, 5),
        (0x09BDE339, 6),
    ]
    res = bv64(0)
    for code, cls in reversed(table):
        res = z3.If(sel == z3.BitVecVal(code, 32), bv64(cls), res)
    return st.regs[0] == z3.If(z3.ULT(e.regs[1], bv64(4)), bv64(0), res)


register_spec(ProofSpec(
    name="mako_subm_classify_revert",
    setup=_setup_subm_rev,
    postcond=_post_subm_rev,
))


def _post_subm_act(e: SymState, st: SymState) -> z3.BoolRef:
    c = e.regs[0]
    exp = z3.If(
        c == bv64(0),
        bv64(0),
        z3.If(
            z3.ULE(c, bv64(2)),
            bv64(1),
            z3.If(c == bv64(3), bv64(2), z3.If(c == bv64(4), bv64(3), bv64(4))),
        ),
    )
    return st.regs[0] == exp


register_spec(ProofSpec(
    name="mako_subm_revert_action",
    postcond=_post_subm_act,
))
