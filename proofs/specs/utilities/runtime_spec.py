"""100% formal machine-code proofs for src/utilities/runtime/runtime.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_FULL = (1 << 64) - 14
_CT_SIZE = 80
_CT_MAX = 64
_CLK_SIZE = 32
_DL_SIZE = 16
_IV_SIZE = 24


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    ext = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    return z3.If(z3.Extract(64, 64, ext) == z3.BitVecVal(1, 1), bv64((1 << 64) - 1), a + b)


def _rt_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_io_clock_ns":
        clobber_caller_saved(st, f"ioc_{st.steps}")
        st.regs[0] = z3.BitVec(f"ioc_ns_{st.steps}", 64)
        return
    if target == "mako_rt_ns_to_ms":
        ns_arg = st.regs[0]
        clobber_caller_saved(st, f"ntm_{st.steps}")
        res = z3.BitVec(f"ntm_ms_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, ns_arg))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target in runtime_spec: {target}")


# --- 1. mako_rt_cancel_init ---

def _setup_ct_rw(st: SymState) -> None:
    st.regions.append(MemRegion("ct", st.regs[0], bv64(_CT_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_rt_cancel_init",
    setup=_setup_ct_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(1),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(16), 1) == z3.BitVecVal(0xFF, 8),
    ),
))


# --- 2. mako_rt_cancel_child ---

def _post_cancel_child(e: SymState, r: SymState) -> z3.BoolRef:
    t, parent = e.regs[0], e.regs[1]
    cnt = load_le(e.mem, t + bv64(0), 8)
    full = z3.UGE(cnt, bv64(_CT_MAX))
    inv = z3.And(z3.Not(full), z3.UGE(parent, cnt))
    return z3.If(
        full,
        r.regs[0] == bv64(_ERR_FULL),
        z3.If(
            inv,
            r.regs[0] == bv64(_ERR_INVALID),
            z3.And(
                r.regs[0] == cnt,
                load_le(r.mem, t + bv64(0), 8) == cnt + bv64(1),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_rt_cancel_child",
    setup=_setup_ct_rw,
    postcond=_post_cancel_child,
))


# --- 3. mako_rt_cancel_signal ---

def _inv_cancel_sig(e: SymState, st: SymState) -> z3.BoolRef:
    cnt_raw = load_le(e.mem, e.regs[0] + bv64(0), 8)
    cnt = z3.If(z3.UGT(cnt_raw, bv64(_CT_MAX)), bv64(_CT_MAX), cnt_raw)
    return z3.And(
        st.sp == e.stack_top,
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[8] == cnt,
        st.regs[13] == e.regs[0] + bv64(16),
        z3.ULT(st.regs[1], st.regs[8]),
        z3.ULE(st.regs[12], st.regs[8]),
        st.regs[11] == (bv64(1) << e.regs[1]),
        (st.regs[9] & st.regs[11]) == st.regs[11],
    )


def _post_cancel_sig(e: SymState, r: SymState) -> z3.BoolRef:
    t, nid = e.regs[0], e.regs[1]
    cnt_raw = load_le(e.mem, t + bv64(0), 8)
    cnt = z3.If(z3.UGT(cnt_raw, bv64(_CT_MAX)), bv64(_CT_MAX), cnt_raw)
    mask_after = load_le(r.mem, t + bv64(8), 8)
    bit = bv64(1) << nid
    return z3.If(
        z3.UGE(nid, cnt),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.And(
            r.regs[0] == bv64(0),
            (mask_after & bit) == bit,
        ),
    )


register_spec(ProofSpec(
    name="mako_rt_cancel_signal",
    setup=_setup_ct_rw,
    loops=(
        LoopInvariant(
            label=".Lrcs_loop",
            invariant=_inv_cancel_sig,
            variant=lambda e, st: st.regs[8] - st.regs[12],
            havoc_regs=(9, 12, 14, 15),
        ),
    ),
    postcond=_post_cancel_sig,
))


# --- 4. mako_rt_is_cancelled ---

def _setup_ct_ro(st: SymState) -> None:
    st.regions.append(MemRegion("ct", st.regs[0], bv64(_CT_SIZE), writable=False))


def _post_is_cancelled(e: SymState, r: SymState) -> z3.BoolRef:
    t, nid = e.regs[0], e.regs[1]
    cnt_raw = load_le(e.mem, t + bv64(0), 8)
    cnt = z3.If(z3.UGT(cnt_raw, bv64(_CT_MAX)), bv64(_CT_MAX), cnt_raw)
    mask = load_le(e.mem, t + bv64(8), 8)
    exp = z3.If(z3.UGE(nid, cnt), bv64(0), z3.LShR(mask, nid) & bv64(1))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_rt_is_cancelled",
    setup=_setup_ct_ro,
    postcond=_post_is_cancelled,
))


# --- 5. mako_rt_clock_init ---

def _setup_clk_rw(st: SymState) -> None:
    st.regions.append(MemRegion("clk", st.regs[0], bv64(_CLK_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_rt_clock_init",
    setup=_setup_clk_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[3],
    ),
))


# --- 6. mako_rt_clock_advance ---

def _post_clk_adv(e: SymState, r: SymState) -> z3.BoolRef:
    v0 = load_le(e.mem, e.regs[0] + bv64(16), 8)
    exp = _sat_add64(v0, e.regs[1])
    return z3.And(r.regs[0] == exp, load_le(r.mem, e.regs[0] + bv64(16), 8) == exp)


register_spec(ProofSpec(name="mako_rt_clock_advance", setup=_setup_clk_rw, postcond=_post_clk_adv))


# --- 7. mako_rt_clock_now_ns ---

def _setup_clk_ro(st: SymState) -> None:
    st.regions.append(MemRegion("clk", st.regs[0], bv64(_CLK_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_rt_clock_now_ns",
    setup=_setup_clk_ro,
    call_handler=_rt_call_handler,
    postcond=lambda e, r: z3.Implies(
        load_le(e.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        r.regs[0] == load_le(e.mem, e.regs[0] + bv64(16), 8),
    ),
))


# --- 8. mako_rt_clock_elapsed_ns ---

def _post_clk_elapsed(e: SymState, r: SymState) -> z3.BoolRef:
    orig = load_le(e.mem, e.regs[0] + bv64(8), 8)
    now = e.regs[1]
    exp = z3.If(z3.UGE(now, orig), now - orig, bv64(0))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_rt_clock_elapsed_ns",
    setup=_setup_clk_ro,
    postcond=_post_clk_elapsed,
))


# --- 9a. mako_rt_ns_to_ms ---

register_spec(ProofSpec(
    name="mako_rt_ns_to_ms",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(1_000_000)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 9b. mako_rt_clock_unix_ms ---

def _post_clk_unix_ms(e: SymState, r: SymState) -> z3.BoolRef:
    off = load_le(e.mem, e.regs[0] + bv64(24), 8)
    return z3.ULE(r.regs[0], _sat_add64(off, e.regs[1]))


register_spec(ProofSpec(
    name="mako_rt_clock_unix_ms",
    setup=_setup_clk_ro,
    call_handler=_rt_call_handler,
    postcond=_post_clk_unix_ms,
))


# --- 10. mako_rt_deadline_arm ---

def _setup_dl_rw(st: SymState) -> None:
    st.regions.append(MemRegion("dl", st.regs[0], bv64(_DL_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_rt_deadline_arm",
    setup=_setup_dl_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == _sat_add64(e.regs[1], e.regs[2]),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(1),
    ),
))


# --- 11. mako_rt_deadline_remaining_ns ---

def _setup_dl_ro(st: SymState) -> None:
    st.regions.append(MemRegion("dl", st.regs[0], bv64(_DL_SIZE), writable=False))


def _post_dl_rem(e: SymState, r: SymState) -> z3.BoolRef:
    exp_t = load_le(e.mem, e.regs[0] + bv64(0), 8)
    armed = load_le(e.mem, e.regs[0] + bv64(8), 8)
    now = e.regs[1]
    rem = z3.If(z3.And(armed != bv64(0), z3.UGT(exp_t, now)), exp_t - now, bv64(0))
    return z3.And(r.regs[0] == rem, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_rt_deadline_remaining_ns",
    setup=_setup_dl_ro,
    postcond=_post_dl_rem,
))


# --- 12. mako_rt_interval_init ---

def _setup_iv_rw(st: SymState) -> None:
    st.regions.append(MemRegion("iv", st.regs[0], bv64(_IV_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_rt_interval_init",
    setup=_setup_iv_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == z3.If(e.regs[1] == bv64(0), bv64(1), e.regs[1]),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
    ),
))


# --- 13. mako_rt_interval_poll ---

def _post_iv_poll(e: SymState, r: SymState) -> z3.BoolRef:
    iv, now = e.regs[0], e.regs[1]
    period = load_le(e.mem, iv + bv64(0), 8)
    nxt = load_le(e.mem, iv + bv64(8), 8)
    ticks = load_le(e.mem, iv + bv64(16), 8)
    fires = z3.Or(ticks == bv64(0), z3.UGE(now, nxt))
    return z3.If(
        fires,
        z3.And(
            r.regs[0] == bv64(1),
            load_le(r.mem, iv + bv64(8), 8) == _sat_add64(now, period),
            load_le(r.mem, iv + bv64(16), 8) == _sat_add64(ticks, bv64(1)),
        ),
        z3.And(
            r.regs[0] == bv64(0),
            r.mem.eq_mem(e.mem),
        ),
    )


register_spec(ProofSpec(name="mako_rt_interval_poll", setup=_setup_iv_rw, postcond=_post_iv_poll))
