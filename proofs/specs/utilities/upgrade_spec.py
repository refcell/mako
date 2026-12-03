"""100% formal machine-code proofs for src/utilities/upgrade/upgrade.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_BOUNDS = (1 << 64) - 4
_NEG_ONE = (1 << 64) - 1
_SIG_SIZE = 48
_CFG_SIZE = 48
_RDY_SIZE = 32
_MAX_SIGS = 1 << 20
_MAX_CAP = 1 << 40


def _ver_cmp_spec(a_mem, a_ptr, b_mem, b_ptr) -> z3.BitVecRef:
    a_vt = z3.LShR(load_le(a_mem, a_ptr + bv64(24), 8), bv64(56))
    b_vt = z3.LShR(load_le(b_mem, b_ptr + bv64(24), 8), bv64(56))
    a_mm = load_le(a_mem, a_ptr + bv64(8), 8)
    b_mm = load_le(b_mem, b_ptr + bv64(8), 8)
    a_pp = load_le(a_mem, a_ptr + bv64(0), 8)
    b_pp = load_le(b_mem, b_ptr + bv64(0), 8)
    a_pat, b_pat = z3.LShR(a_pp, bv64(32)), z3.LShR(b_pp, bv64(32))
    a_pre_raw, b_pre_raw = a_pp & bv64(0xFFFFFFFF), b_pp & bv64(0xFFFFFFFF)
    a_pre = z3.If(a_pre_raw == bv64(0), bv64((1 << 64) - 1), a_pre_raw)
    b_pre = z3.If(b_pre_raw == bv64(0), bv64((1 << 64) - 1), b_pre_raw)
    pre_c = z3.If(z3.ULT(a_pre, b_pre), bv64(_NEG_ONE),
                  z3.If(z3.UGT(a_pre, b_pre), bv64(1), bv64(0)))
    pat_c = z3.If(z3.ULT(a_pat, b_pat), bv64(_NEG_ONE),
                  z3.If(z3.UGT(a_pat, b_pat), bv64(1), pre_c))
    mm_c = z3.If(z3.ULT(a_mm, b_mm), bv64(_NEG_ONE),
                 z3.If(z3.UGT(a_mm, b_mm), bv64(1), pat_c))
    return z3.If(z3.ULT(a_vt, b_vt), bv64(_NEG_ONE),
                 z3.If(z3.UGT(a_vt, b_vt), bv64(1), mm_c))


def _upg_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_upg_ver_cmp":
        clobber_caller_saved(st, f"uvc_{st.steps}")
        rc = z3.BitVec(f"uvc_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_NEG_ONE), rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_upg_sched_reason":
        clobber_caller_saved(st, f"usr_{st.steps}")
        rc = z3.BitVec(f"usr_rc_{st.steps}", 64)
        st.path_conds.append(z3.ULE(rc, bv64(4)))
        st.regs[0] = rc
        return
    if target in (
        "mako_upg_supports_ver",
        "mako_upg_signal_is_malformed",
        "mako_upg_signal_would_halt",
        "mako_upg_sig_is_scheduled",
    ):
        clobber_caller_saved(st, f"ub_{st.steps}")
        rc = z3.BitVec(f"ub_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_upg_ver_format":
        cap = st.regs[2]
        clobber_caller_saved(st, f"uvf_{st.steps}")
        rc = z3.BitVec(f"uvf_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rc, cap), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"jwi_{st.steps}")
        st.mem = store_le(st.mem, w + bv64(0), buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        return
    if target in (
        "mako_json_w_byte", "mako_json_w_raw",
        "mako_json_w_u64", "mako_upg_write_bool", "mako_upg_write_rdy_head",
    ):
        w = st.regs[0]
        cap = load_le(st.mem, w + bv64(8), 8)
        old_len = load_le(st.mem, w + bv64(16), 8)
        clobber_caller_saved(st, f"jw_{st.steps}")
        rc = z3.BitVec(f"jw_rc_{st.steps}", 64)
        new_len = z3.BitVec(f"jw_len_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.UGE(new_len, old_len), z3.ULE(new_len, cap)),
            z3.And(rc == bv64(_ERR_BOUNDS), new_len == old_len),
        ))
        st.mem = store_le(st.mem, w + bv64(16), new_len, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in upgrade_spec: {target}")


# --- 1. mako_upg_ver_pack ---

def _setup_vpack(st: SymState) -> None:
    st.regions.append(MemRegion("out4", st.regs[0], bv64(32), writable=True))


def _post_vpack(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[0]
    maj = e.regs[1] & bv64(0xFFFFFFFF)
    mnr = e.regs[2] & bv64(0xFFFFFFFF)
    pat = e.regs[3] & bv64(0xFFFFFFFF)
    pre = e.regs[4] & bv64(0xFFFFFFFF)
    return z3.And(
        load_le(r.mem, out + bv64(0), 8) == ((pat << bv64(32)) | pre),
        load_le(r.mem, out + bv64(8), 8) == ((maj << bv64(32)) | mnr),
        load_le(r.mem, out + bv64(16), 8) == bv64(0),
        load_le(r.mem, out + bv64(24), 8) == bv64(0),
    )


register_spec(ProofSpec(name="mako_upg_ver_pack", setup=_setup_vpack, postcond=_post_vpack))


# --- 2. mako_upg_ver_cmp ---

def _setup_vcmp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a4", st.regs[0], bv64(32), writable=False),
        MemRegion("b4", st.regs[1], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_upg_ver_cmp",
    setup=_setup_vcmp,
    postcond=lambda e, r: z3.And(
        r.regs[0] == _ver_cmp_spec(e.mem, e.regs[0], e.mem, e.regs[1]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_upg_supports_ver ---

def _setup_supp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cfg", st.regs[0], bv64(_CFG_SIZE), writable=False),
        MemRegion("req", st.regs[1], bv64(32), writable=False),
    ])


def _post_supp(e: SymState, r: SymState) -> z3.BoolRef:
    req_vt = z3.LShR(load_le(e.mem, e.regs[1] + bv64(24), 8), bv64(56))
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(req_vt != bv64(0), r.regs[0] == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_upg_supports_ver",
    setup=_setup_supp,
    call_handler=_upg_call_handler,
    postcond=_post_supp,
))


# --- 4. mako_upg_signal_is_malformed ---

def _setup_sig_ro(st: SymState) -> None:
    st.regions.append(MemRegion("sig", st.regs[0], bv64(_SIG_SIZE), writable=False))


def _post_malformed(e: SymState, r: SymState) -> z3.BoolRef:
    s = e.regs[0]
    ts = load_le(e.mem, s + bv64(8), 8)
    v0 = load_le(e.mem, s + bv64(16), 8)
    v1 = load_le(e.mem, s + bv64(24), 8)
    v2 = load_le(e.mem, s + bv64(32), 8)
    v3 = load_le(e.mem, s + bv64(40), 8)
    malf = z3.And(ts != bv64(0), (v0 | v1 | v2 | v3) == bv64(0))
    return z3.And(r.regs[0] == z3.If(malf, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_upg_signal_is_malformed",
    setup=_setup_sig_ro,
    postcond=_post_malformed,
))


# --- 5. mako_upg_signal_would_halt ---

def _setup_wh(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cfg", st.regs[0], bv64(_CFG_SIZE), writable=False),
        MemRegion("sig", st.regs[1], bv64(_SIG_SIZE), writable=False),
    ])


def _post_wh(e: SymState, r: SymState) -> z3.BoolRef:
    mode = load_le(e.mem, e.regs[0] + bv64(32), 8)
    act = load_le(e.mem, e.regs[1] + bv64(8), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(z3.Or(mode != bv64(2), act == bv64(0)), r.regs[0] == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_upg_signal_would_halt",
    setup=_setup_wh,
    call_handler=_upg_call_handler,
    postcond=_post_wh,
))


# --- 6. mako_upg_sig_is_scheduled ---

register_spec(ProofSpec(
    name="mako_upg_sig_is_scheduled",
    setup=_setup_sig_ro,
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(load_le(e.mem, e.regs[0] + bv64(8), 8) != bv64(0), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 7. mako_upg_eval_readiness ---

def _setup_eval(st: SymState) -> None:
    cfg, sigs, cnt, tgt, out = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
    st.path_conds.append(z3.ULE(cnt, bv64(_MAX_SIGS)))
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(_CFG_SIZE), writable=False),
        MemRegion("sigs", sigs, cnt * bv64(_SIG_SIZE), writable=False),
        MemRegion("out", out, bv64(_RDY_SIZE), writable=True),
    ])
    tgt_sz = z3.If(tgt == bv64(0), bv64(0), bv64(32))
    st.regions.append(MemRegion("tgt", tgt, tgt_sz, writable=False))


def _inv_eval(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(96)
    return z3.And(
        st.sp == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp_f + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp_f + bv64(72), 8) == e.regs[26],
        load_le(st.mem, sp_f + bv64(80), 8) == e.regs[27],
        load_le(st.mem, sp_f + bv64(88), 8) == e.regs[28],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
        z3.ULE(st.regs[25], e.regs[2]),
        z3.ULE(st.regs[26], st.regs[25]),
        z3.ULE(st.regs[27], bv64(7)),
    )


def _post_eval(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[5]
    ready = load_le(r.mem, out + bv64(0), 8)
    halt = load_le(r.mem, out + bv64(8), 8)
    supp = load_le(r.mem, out + bv64(16), 8)
    reason = load_le(r.mem, out + bv64(24), 8)
    return z3.And(
        z3.Or(ready == bv64(0), ready == bv64(1)),
        z3.Or(halt == bv64(0), halt == bv64(1)),
        z3.ULE(supp, e.regs[2]),
        z3.ULE(reason, bv64(4)),
        z3.Implies(ready == bv64(1), reason == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_upg_eval_readiness",
    setup=_setup_eval,
    call_handler=_upg_call_handler,
    loops=(
        LoopInvariant(
            label=".Luer_loop",
            invariant=_inv_eval,
            variant=lambda e, st: st.regs[21] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        19, 20, 21, 22, 23, 24, 25, 26, 27, 28),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_eval,
))


# --- 8. mako_upg_ver_format ---

def _setup_vfmt(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_CAP)))
    st.regions.extend([
        MemRegion("ver4", st.regs[0], bv64(32), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_upg_ver_format",
    setup=_setup_vfmt,
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[2]), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# --- 9. mako_upg_write_bool ---

def _setup_wbool(st: SymState) -> None:
    w = st.regs[0]
    st.regions.append(MemRegion("writer", w, bv64(24), writable=True))
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_CAP)), z3.ULE(ln, cap)])


register_spec(ProofSpec(
    name="mako_upg_write_bool",
    setup=_setup_wbool,
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# --- 10. mako_upg_format_readiness_json ---

def _setup_rjson(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[4], bv64(_MAX_CAP)))
    st.regions.extend([
        MemRegion("cfg", st.regs[0], bv64(_CFG_SIZE), writable=False),
        MemRegion("rdy", st.regs[1], bv64(_RDY_SIZE), writable=False),
        MemRegion("dst", st.regs[3], st.regs[4], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_upg_format_readiness_json",
    setup=_setup_rjson,
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[4]), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# --- 7b. mako_upg_sched_reason ---

def _post_sched_reason(e: SymState, r: SymState) -> z3.BoolRef:
    mode, cnt, flags = e.regs[0], e.regs[1], e.regs[2]
    exp = z3.If(
        mode != bv64(2), bv64(2),
        z3.If(
            cnt == bv64(0), bv64(3),
            z3.If(
                (flags & bv64(1)) != bv64(0), bv64(4),
                z3.If((flags & bv64(2)) != bv64(0), bv64(1), bv64(0)),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_upg_sched_reason", postcond=_post_sched_reason))


# --- 10a. mako_upg_write_rdy_head ---

def _setup_wrh(st: SymState) -> None:
    w = st.regs[0]
    st.regions.extend([
        MemRegion("writer", w, bv64(24), writable=True),
        MemRegion("cfg", st.regs[1], bv64(_CFG_SIZE), writable=False),
        MemRegion("rdy", st.regs[2], bv64(_RDY_SIZE), writable=False),
    ])
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_CAP)), z3.ULE(ln, cap)])


register_spec(ProofSpec(
    name="mako_upg_write_rdy_head",
    setup=_setup_wrh,
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(
                load_le(r.mem, e.regs[0] + bv64(16), 8),
                load_le(e.mem, e.regs[0] + bv64(8), 8),
            ),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))
