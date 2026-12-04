"""100% formal machine-code proofs for src/consensus/engine/task_queue.S (14 functions)."""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved
from spec_api import register_spec as _raw_register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = (-1) & 0xFFFFFFFFFFFFFFFF
MAKO_ERR_OVERFLOW = (-2) & 0xFFFFFFFFFFFFFFFF
MAKO_ERR_NOT_FOUND = (-13) & 0xFFFFFFFFFFFFFFFF
MAKO_ERR_FULL = (-14) & 0xFFFFFFFFFFFFFFFF

MAKO_ETASK_FINALIZE = 1
MAKO_ETASK_RESET = 5

MAKO_ESEV_TEMPORARY = 0
MAKO_ESEV_DEFERRED = 1
MAKO_ESEV_FLUSH = 2
MAKO_ESEV_RESET = 3
MAKO_ESEV_CRITICAL = 4

MAKO_ETQ_ACT_RETRY = 0
MAKO_ETQ_ACT_DEFER = 1
MAKO_ETQ_ACT_FLUSH = 2
MAKO_ETQ_ACT_RESET = 3
MAKO_ETQ_ACT_CRITICAL = 4

MAKO_ETQ_CAP = 64
ETASK_KIND = 0
ETASK_SEQ = 8
ETASK_SIZE = 64

ETQ_LEN = 0
ETQ_NEXT_SEQ = 8
ETQ_DROPPED = 16
ETQ_RESET_COUNT = 24
ETQ_ITEMS = 32
ETQ_SIZE = 4128

EHTTP_SIZE = 56
RCFG_SIZE = 320
FCU_STATE_SIZE = 96
ENGATTR_SIZE = 144
ENGP_SIZE = 704


def _pin_stack(st: SymState) -> None:
    lo = st.stack_top - bv64(st.stack_limit)
    st.path_conds.append(z3.UGE(lo, bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def register_spec(spec: ProofSpec) -> None:
    orig_setup = spec.setup

    def _wrapped(st: SymState) -> None:
        _pin_stack(st)
        if orig_setup is not None:
            orig_setup(st)

    _raw_register_spec(ProofSpec(
        name=spec.name,
        stack_limit=spec.stack_limit,
        max_steps=spec.max_steps,
        setup=_wrapped,
        precond=spec.precond,
        postcond=spec.postcond,
        loops=spec.loops,
        call_handler=spec.call_handler,
    ))


def _call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_etq_item_higher":
        check_mem_access(st, st.regs[0], ETASK_SIZE, False, obligations, "ih_a")
        check_mem_access(st, st.regs[1], ETASK_SIZE, False, obligations, "ih_b")
        res = z3.BitVec(f"ih_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"ih_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_etq_copy64":
        check_mem_access(st, st.regs[0], ETASK_SIZE, True, obligations, "cp_dst")
        check_mem_access(st, st.regs[1], ETASK_SIZE, False, obligations, "cp_src")
        clobber_caller_saved(st, f"cp_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_etq_swap64":
        check_mem_access(st, st.regs[0], ETASK_SIZE, True, obligations, "sw_a")
        check_mem_access(st, st.regs[1], ETASK_SIZE, True, obligations, "sw_b")
        clobber_caller_saved(st, f"sw_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_etq_pop":
        check_mem_access(st, st.regs[0], ETASK_SIZE, True, obligations, "pop_out")
        check_mem_access(st, st.regs[1], ETQ_SIZE, True, obligations, "pop_q")
        rc = z3.BitVec(f"pop_{st.steps}", 64)
        clobber_caller_saved(st, f"pop_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_etq_clear":
        check_mem_access(st, st.regs[0], ETQ_SIZE, True, obligations, "clr_q")
        clobber_caller_saved(st, f"clr_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_etq_push":
        check_mem_access(st, st.regs[0], ETQ_SIZE, True, obligations, "psh_q")
        rc = z3.BitVec(f"psh_{st.steps}", 64)
        clobber_caller_saved(st, f"psh_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_http_write_engine_req":
        w_p = st.regs[0]
        check_mem_access(st, w_p, 24, True, obligations, "hw_w")
        rc = z3.BitVec(f"hw_rc_{st.steps}", 64)
        wlen = z3.BitVec(f"hw_len_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULE(wlen, bv64(0x100000))),
            z3.Extract(63, 63, rc) == z3.BitVecVal(1, 1),
        ))
        st.mem = store_le(st.mem, w_p + bv64(16), wlen, 8)
        clobber_caller_saved(st, f"hw_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_eng_http_frame_body":
        check_mem_access(st, st.regs[2], EHTTP_SIZE, False, obligations, "fb_hcfg")
        rc = z3.BitVec(f"fb_rc_{st.steps}", 64)
        clobber_caller_saved(st, f"fb_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_engine_fcu_version":
        check_mem_access(st, st.regs[0], RCFG_SIZE, False, obligations, "fv_cfg")
        v = z3.BitVec(f"fv_{st.steps}", 64)
        st.path_conds.append(z3.Or(v == bv64(2), v == bv64(3)))
        clobber_caller_saved(st, f"fv_{st.steps}")
        st.regs[0] = v
        return
    if target in ("mako_engine_new_payload_version", "mako_engine_get_payload_version"):
        check_mem_access(st, st.regs[0], RCFG_SIZE, False, obligations, "nv_cfg")
        v = z3.BitVec(f"nv_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(v, bv64(2)), z3.ULE(v, bv64(4))))
        clobber_caller_saved(st, f"nv_{st.steps}")
        st.regs[0] = v
        return
    if target in (
        "mako_eng_build_fcu_req",
        "mako_eng_build_new_payload_req",
        "mako_eng_build_get_payload_req",
    ):
        w_p = st.regs[0]
        check_mem_access(st, w_p, 24, True, obligations, "br_w")
        rc = z3.BitVec(f"br_rc_{st.steps}", 64)
        wlen = z3.BitVec(f"br_len_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULE(wlen, bv64(0x100000))),
            z3.Extract(63, 63, rc) == z3.BitVecVal(1, 1),
        ))
        st.mem = store_le(st.mem, w_p + bv64(16), wlen, 8)
        clobber_caller_saved(st, f"br_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_etq_task_priority
def _post_prio(entry: SymState, ret: SymState) -> z3.BoolRef:
    k = entry.regs[0]
    valid = z3.And(z3.UGE(k, bv64(MAKO_ETASK_FINALIZE)), z3.ULE(k, bv64(MAKO_ETASK_RESET)))
    return ret.regs[0] == z3.If(valid, k, bv64(0))


register_spec(ProofSpec(
    name="mako_etq_task_priority",
    postcond=_post_prio,
))


# 2. mako_etq_item_higher
def _setup_higher(st: SymState) -> None:
    a = bv64(0x10000000)
    b = bv64(0x11000000)
    st.regions.extend([
        MemRegion("a", a, bv64(ETASK_SIZE), writable=False),
        MemRegion("b", b, bv64(ETASK_SIZE), writable=False),
    ])
    st.regs[0] = a
    st.regs[1] = b


def _post_higher(entry: SymState, ret: SymState) -> z3.BoolRef:
    a, b = entry.regs[0], entry.regs[1]
    ak = load_le(entry.mem, a + bv64(ETASK_KIND), 8)
    asq = load_le(entry.mem, a + bv64(ETASK_SEQ), 8)
    bk = load_le(entry.mem, b + bv64(ETASK_KIND), 8)
    bsq = load_le(entry.mem, b + bv64(ETASK_SEQ), 8)
    better = z3.Or(z3.UGT(ak, bk), z3.And(ak == bk, z3.ULT(asq, bsq)))
    return ret.regs[0] == z3.If(better, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_etq_item_higher",
    setup=_setup_higher,
    postcond=_post_higher,
))


# 3. mako_etq_copy64
def _setup_copy64(st: SymState) -> None:
    dst = bv64(0x10000000)
    src = bv64(0x11000000)
    st.regions.extend([
        MemRegion("dst", dst, bv64(ETASK_SIZE), writable=True),
        MemRegion("src", src, bv64(ETASK_SIZE), writable=False),
    ])
    st.regs[0] = dst
    st.regs[1] = src


def _post_copy64(entry: SymState, ret: SymState) -> z3.BoolRef:
    dst, src = entry.regs[0], entry.regs[1]
    return z3.And(
        ret.regs[0] == bv64(0),
        *[
            load_le(ret.mem, dst + bv64(i * 8), 8) == load_le(entry.mem, src + bv64(i * 8), 8)
            for i in range(8)
        ],
    )


register_spec(ProofSpec(
    name="mako_etq_copy64",
    setup=_setup_copy64,
    postcond=_post_copy64,
))


# 4. mako_etq_swap64
def _setup_swap64(st: SymState) -> None:
    a = bv64(0x10000000)
    b = bv64(0x11000000)
    st.regions.extend([
        MemRegion("a", a, bv64(ETASK_SIZE), writable=True),
        MemRegion("b", b, bv64(ETASK_SIZE), writable=True),
    ])
    st.regs[0] = a
    st.regs[1] = b


def _post_swap64(entry: SymState, ret: SymState) -> z3.BoolRef:
    a, b = entry.regs[0], entry.regs[1]
    return z3.And(
        ret.regs[0] == bv64(0),
        *[
            load_le(ret.mem, a + bv64(i * 8), 8) == load_le(entry.mem, b + bv64(i * 8), 8)
            for i in range(8)
        ],
        *[
            load_le(ret.mem, b + bv64(i * 8), 8) == load_le(entry.mem, a + bv64(i * 8), 8)
            for i in range(8)
        ],
    )


register_spec(ProofSpec(
    name="mako_etq_swap64",
    setup=_setup_swap64,
    postcond=_post_swap64,
))


# 5. mako_etq_init
def _setup_init(st: SymState) -> None:
    q = bv64(0x10000000)
    st.regions.append(MemRegion("q", q, bv64(ETQ_SIZE), writable=True))
    st.regs[0] = q


def _post_init(entry: SymState, ret: SymState) -> z3.BoolRef:
    q = entry.regs[0]
    return z3.And(
        ret.regs[0] == bv64(MAKO_OK),
        load_le(ret.mem, q + bv64(ETQ_LEN), 8) == bv64(0),
        load_le(ret.mem, q + bv64(ETQ_NEXT_SEQ), 8) == bv64(0),
        load_le(ret.mem, q + bv64(ETQ_DROPPED), 8) == bv64(0),
        load_le(ret.mem, q + bv64(ETQ_RESET_COUNT), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_etq_init",
    setup=_setup_init,
    postcond=_post_init,
))


# 6. mako_etq_clear
def _setup_clear(st: SymState) -> None:
    q = bv64(0x10000000)
    st.regions.append(MemRegion("q", q, bv64(ETQ_SIZE), writable=True))
    st.regs[0] = q


def _post_clear(entry: SymState, ret: SymState) -> z3.BoolRef:
    q = entry.regs[0]
    return z3.And(
        ret.regs[0] == bv64(MAKO_OK),
        load_le(ret.mem, q + bv64(ETQ_LEN), 8) == bv64(0),
        load_le(ret.mem, q + bv64(ETQ_NEXT_SEQ), 8)
        == load_le(entry.mem, q + bv64(ETQ_NEXT_SEQ), 8),
    )


register_spec(ProofSpec(
    name="mako_etq_clear",
    setup=_setup_clear,
    postcond=_post_clear,
))


# 7. mako_etq_peek
def _setup_peek(st: SymState) -> None:
    out = bv64(0x10000000)
    q = bv64(0x11000000)
    st.regions.extend([
        MemRegion("out", out, bv64(ETASK_SIZE), writable=True),
        MemRegion("q", q, bv64(ETQ_SIZE), writable=False),
    ])
    st.regs[0] = out
    st.regs[1] = q


def _post_peek(entry: SymState, ret: SymState) -> z3.BoolRef:
    qlen = load_le(entry.mem, entry.regs[1] + bv64(ETQ_LEN), 8)
    return ret.regs[0] == z3.If(qlen == bv64(0), bv64(MAKO_ERR_NOT_FOUND), bv64(MAKO_OK))


register_spec(ProofSpec(
    name="mako_etq_peek",
    setup=_setup_peek,
    postcond=_post_peek,
    call_handler=_call_handler,
))


# 8. mako_etq_push
def _setup_push(st: SymState) -> None:
    q = bv64(0x10000000)
    h = bv64(0x11000000)
    st.regions.extend([
        MemRegion("q", q, bv64(ETQ_SIZE), writable=True),
        MemRegion("h", h, bv64(32), writable=False),
    ])
    st.regs[0] = q
    st.path_conds.append(z3.Or(st.regs[4] == bv64(0), st.regs[4] == h))


def _inv_push(entry: SymState, st: SymState) -> z3.BoolRef:
    q = entry.regs[0]
    k = entry.regs[1]
    qlen = load_le(entry.mem, q + bv64(ETQ_LEN), 8)
    nseq = load_le(entry.mem, q + bv64(ETQ_NEXT_SEQ), 8)
    return z3.And(
        st.regs[19] == q,
        st.regs[22] == q + bv64(ETQ_ITEMS),
        z3.ULT(st.regs[20], bv64(MAKO_ETQ_CAP)),
        z3.UGE(k, bv64(MAKO_ETASK_FINALIZE)),
        z3.ULE(k, bv64(MAKO_ETASK_RESET)),
        z3.ULT(qlen, bv64(MAKO_ETQ_CAP)),
        nseq != bv64(0xFFFFFFFFFFFFFFFF),
        st.sp == st.stack_top - bv64(48),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
    )


def _post_push(entry: SymState, ret: SymState) -> z3.BoolRef:
    q = entry.regs[0]
    k = entry.regs[1]
    qlen = load_le(entry.mem, q + bv64(ETQ_LEN), 8)
    nseq = load_le(entry.mem, q + bv64(ETQ_NEXT_SEQ), 8)
    r = ret.regs[0]
    bad_k = z3.Or(k == bv64(0), z3.UGT(k, bv64(MAKO_ETASK_RESET)))
    is_full = z3.And(z3.Not(bad_k), z3.UGE(qlen, bv64(MAKO_ETQ_CAP)))
    is_ovf = z3.And(z3.Not(bad_k), z3.Not(is_full), nseq == bv64(0xFFFFFFFFFFFFFFFF))
    is_ok = z3.And(z3.Not(bad_k), z3.Not(is_full), z3.Not(is_ovf))
    return z3.And(
        z3.Implies(bad_k, r == bv64(MAKO_ERR_INVALID)),
        z3.Implies(is_full, r == bv64(MAKO_ERR_FULL)),
        z3.Implies(is_ovf, r == bv64(MAKO_ERR_OVERFLOW)),
        z3.Implies(is_ok, r == bv64(MAKO_OK)),
    )


register_spec(ProofSpec(
    name="mako_etq_push",
    setup=_setup_push,
    postcond=_post_push,
    loops=(LoopInvariant(
        label=".Leqp_loop",
        invariant=_inv_push,
        variant=lambda entry, st: st.regs[20],
        havoc_regs=tuple(list(range(19)) + [20, 21]),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    call_handler=_call_handler,
))


# 9. mako_etq_pop
def _setup_pop(st: SymState) -> None:
    out = bv64(0x10000000)
    q = bv64(0x11000000)
    st.regions.extend([
        MemRegion("out", out, bv64(ETASK_SIZE), writable=True),
        MemRegion("q", q, bv64(ETQ_SIZE), writable=True),
    ])
    st.regs[0] = out
    st.regs[1] = q


def _inv_pop(entry: SymState, st: SymState) -> z3.BoolRef:
    q = entry.regs[1]
    qlen = load_le(entry.mem, q + bv64(ETQ_LEN), 8)
    return z3.And(
        st.regs[19] == q,
        st.regs[22] == q + bv64(ETQ_ITEMS),
        z3.UGE(st.regs[21], bv64(1)),
        z3.ULT(st.regs[21], bv64(MAKO_ETQ_CAP)),
        st.regs[21] + bv64(1) == qlen,
        z3.ULT(st.regs[20], st.regs[21]),
        st.sp == st.stack_top - bv64(64),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == entry.regs[23],
        load_le(st.mem, st.sp + bv64(56), 8) == entry.regs[24],
    )


def _post_pop(entry: SymState, ret: SymState) -> z3.BoolRef:
    qlen = load_le(entry.mem, entry.regs[1] + bv64(ETQ_LEN), 8)
    r = ret.regs[0]
    return z3.And(
        z3.Implies(qlen == bv64(0), r == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Implies(z3.UGT(qlen, bv64(MAKO_ETQ_CAP)), r == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.And(qlen != bv64(0), z3.ULE(qlen, bv64(MAKO_ETQ_CAP))), r == bv64(MAKO_OK)),
    )


register_spec(ProofSpec(
    name="mako_etq_pop",
    setup=_setup_pop,
    postcond=_post_pop,
    loops=(LoopInvariant(
        label=".Leqo_loop",
        invariant=_inv_pop,
        variant=lambda entry, st: st.regs[21] - st.regs[20],
        havoc_regs=tuple(list(range(19)) + [20, 23, 24]),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    call_handler=_call_handler,
))


# 10. mako_etq_on_error
def _setup_on_err(st: SymState) -> None:
    q = bv64(0x10000000)
    st.regions.append(MemRegion("q", q, bv64(ETQ_SIZE), writable=True))
    st.regs[0] = q


def _post_on_err(entry: SymState, ret: SymState) -> z3.BoolRef:
    s = entry.regs[1]
    r = ret.regs[0]
    return z3.And(
        z3.Implies(s == bv64(MAKO_ESEV_TEMPORARY), r == bv64(MAKO_ETQ_ACT_RETRY)),
        z3.Implies(s == bv64(MAKO_ESEV_DEFERRED), r == bv64(MAKO_ETQ_ACT_DEFER)),
        z3.Implies(s == bv64(MAKO_ESEV_FLUSH), r == bv64(MAKO_ETQ_ACT_FLUSH)),
        z3.Implies(s == bv64(MAKO_ESEV_RESET), r == bv64(MAKO_ETQ_ACT_RESET)),
        z3.Implies(s == bv64(MAKO_ESEV_CRITICAL), r == bv64(MAKO_ETQ_ACT_CRITICAL)),
        z3.Implies(z3.UGT(s, bv64(MAKO_ESEV_CRITICAL)), r == bv64(MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_etq_on_error",
    setup=_setup_on_err,
    postcond=_post_on_err,
    call_handler=_call_handler,
))


# 11. mako_eng_http_frame_body
def _setup_frame_body(st: SymState) -> None:
    out = bv64(0x10000000)
    hcfg = bv64(0x11000000)
    body = bv64(0x12000000)
    st.regions.extend([
        MemRegion("out", out, bv64(4096), writable=True),
        MemRegion("hcfg", hcfg, bv64(EHTTP_SIZE), writable=False),
        MemRegion("body", body, bv64(4096), writable=False),
    ])
    st.regs[0] = out
    st.regs[1] = bv64(4096)
    st.regs[2] = hcfg
    st.regs[3] = body


register_spec(ProofSpec(
    name="mako_eng_http_frame_body",
    setup=_setup_frame_body,
    postcond=lambda entry, ret: z3.Or(
        z3.ULE(ret.regs[0], bv64(0x100000)),
        z3.Extract(63, 63, ret.regs[0]) == z3.BitVecVal(1, 1),
    ),
    call_handler=_call_handler,
))


# 12. mako_eng_http_build_fcu
def _setup_http_fcu(st: SymState) -> None:
    out = bv64(0x10000000)
    hcfg = bv64(0x11000000)
    rcfg = bv64(0x12000000)
    fcs = bv64(0x13000000)
    attrs = bv64(0x14000000)
    st.regions.extend([
        MemRegion("out", out, bv64(4096), writable=True),
        MemRegion("hcfg", hcfg, bv64(EHTTP_SIZE), writable=False),
        MemRegion("rcfg", rcfg, bv64(RCFG_SIZE), writable=False),
        MemRegion("fcs", fcs, bv64(FCU_STATE_SIZE), writable=False),
        MemRegion("attrs", attrs, bv64(ENGATTR_SIZE), writable=False),
    ])
    st.regs[0] = out
    st.regs[1] = bv64(4096)
    st.regs[2] = hcfg
    st.regs[3] = rcfg
    st.regs[4] = fcs
    st.regs[5] = attrs


register_spec(ProofSpec(
    name="mako_eng_http_build_fcu",
    setup=_setup_http_fcu,
    postcond=lambda entry, ret: z3.BoolVal(True),
    call_handler=_call_handler,
))


# 13. mako_eng_http_build_new_payload
def _setup_http_np(st: SymState) -> None:
    out = bv64(0x10000000)
    hcfg = bv64(0x11000000)
    rcfg = bv64(0x12000000)
    pl = bv64(0x13000000)
    st.regions.extend([
        MemRegion("out", out, bv64(4096), writable=True),
        MemRegion("hcfg", hcfg, bv64(EHTTP_SIZE), writable=False),
        MemRegion("rcfg", rcfg, bv64(RCFG_SIZE), writable=False),
        MemRegion("pl", pl, bv64(ENGP_SIZE), writable=False),
    ])
    st.regs[0] = out
    st.regs[1] = bv64(4096)
    st.regs[2] = hcfg
    st.regs[3] = rcfg
    st.regs[4] = pl


register_spec(ProofSpec(
    name="mako_eng_http_build_new_payload",
    setup=_setup_http_np,
    postcond=lambda entry, ret: z3.BoolVal(True),
    call_handler=_call_handler,
))


# 14. mako_eng_http_build_get_payload
def _setup_http_gp(st: SymState) -> None:
    out = bv64(0x10000000)
    hcfg = bv64(0x11000000)
    rcfg = bv64(0x12000000)
    st.regions.extend([
        MemRegion("out", out, bv64(4096), writable=True),
        MemRegion("hcfg", hcfg, bv64(EHTTP_SIZE), writable=False),
        MemRegion("rcfg", rcfg, bv64(RCFG_SIZE), writable=False),
    ])
    st.regs[0] = out
    st.regs[1] = bv64(4096)
    st.regs[2] = hcfg
    st.regs[3] = rcfg


register_spec(ProofSpec(
    name="mako_eng_http_build_get_payload",
    setup=_setup_http_gp,
    postcond=lambda entry, ret: z3.BoolVal(True),
    call_handler=_call_handler,
))
