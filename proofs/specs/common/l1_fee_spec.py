"""100% formal machine-code proofs for src/common/consensus/l1_fee.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_HTAB_BYTES = 32768
_L1FEE_SIZE = 80


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    base_s = z3.simplify(base)
    len_s = z3.simplify(length)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [z3.And(
        z3.UGE(base_s, stack_lo),
        z3.ULE(len_s, bv64(st.stack_limit)),
        z3.ULE(z3.simplify(base_s - stack_lo), z3.simplify(bv64(st.stack_limit) - len_s)),
    )]
    for rg in st.regions:
        if (not need_w) or rg.writable:
            opts.append(z3.And(
                z3.UGE(base_s, rg.base),
                z3.ULE(len_s, rg.length),
                z3.ULE(z3.simplify(base_s - rg.base), z3.simplify(rg.length - len_s)),
            ))
    return z3.Or(*opts)


def _saved_frame(e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]):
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


# --- Leaf FastLZ arithmetic primitives ---

def _post_flz_literals(e: SymState, r: SymState) -> z3.BoolRef:
    n, sz = e.regs[0], e.regs[1]
    q = z3.LShR(n, bv64(5))
    rem = n & bv64(31)
    exp = sz + q * bv64(33) + z3.If(rem == bv64(0), bv64(0), rem + bv64(1))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_flz_literals",
    postcond=_post_flz_literals,
))


def _post_flz_match(e: SymState, r: SymState) -> z3.BoolRef:
    l1 = e.regs[0] - bv64(1)
    sz = e.regs[1]
    q = z3.UDiv(l1, bv64(262))
    rem = l1 - q * bv64(262)
    exp = sz + q * bv64(3) + z3.If(z3.UGE(rem, bv64(6)), bv64(3), bv64(2))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_flz_match",
    precond=lambda st: z3.UGE(st.regs[0], bv64(1)),
    postcond=_post_flz_match,
))


def _post_flz_hash(e: SymState, r: SymState) -> z3.BoolRef:
    h = z3.LShR(e.regs[0] * bv64(2654435769), bv64(19)) & bv64(0x1fff)
    return z3.And(r.regs[0] == h, z3.ULT(r.regs[0], bv64(8192)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_flz_hash",
    postcond=_post_flz_hash,
))


register_spec(ProofSpec(
    name="mako_flz_htab_swap",
    setup=lambda st: st.regions.append(
        MemRegion("htab", st.regs[0], bv64(_HTAB_BYTES), writable=True)
    ),
    precond=lambda st: z3.ULT(st.regs[1], bv64(8192)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.ZeroExt(32, load_le(e.mem, e.regs[0] + (e.regs[1] << bv64(2)), 4)),
        load_le(r.mem, e.regs[0] + (e.regs[1] << bv64(2)), 4) == z3.Extract(31, 0, e.regs[2]),
    ),
))


def _setup_flz_u24(st: SymState) -> None:
    st.regions.append(MemRegion("input", st.regs[0], st.regs[1] + bv64(3), writable=False))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0xFFFFFFFF)))


def _post_flz_u24(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0] + e.regs[1]
    b0 = z3.ZeroExt(56, load_le(e.mem, base + bv64(0), 1))
    b1 = z3.ZeroExt(56, load_le(e.mem, base + bv64(1), 1))
    b2 = z3.ZeroExt(56, load_le(e.mem, base + bv64(2), 1))
    return z3.And(r.regs[0] == (b0 | (b1 << bv64(8)) | (b2 << bv64(16))), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_flz_u24",
    setup=_setup_flz_u24,
    postcond=_post_flz_u24,
))


# --- mako_flz_cmp ---

def _setup_flz_cmp(st: SymState) -> None:
    # input[0..end), with p < q < end <= 2^32
    st.regions.append(MemRegion("input", st.regs[0], st.regs[3], writable=False))
    st.path_conds.append(z3.ULT(st.regs[1], st.regs[2]))
    st.path_conds.append(z3.ULT(st.regs[2], st.regs[3]))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(0xFFFFFFFF)))


def _flz_cmp_inv(e: SymState, st: SymState) -> z3.BoolRef:
    max_len = e.regs[3] - e.regs[2]
    l_v, r_v = st.regs[4], st.regs[3]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.Or(r_v == max_len, r_v == bv64(0)),
        z3.ULE(l_v, max_len),
        z3.Implies(r_v == bv64(0), z3.UGE(l_v, bv64(1))),
        st.mem.eq_mem(e.mem),
    )


def _flz_cmp_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return z3.If(z3.ULT(st.regs[4], st.regs[3]), st.regs[3] - st.regs[4], bv64(0))


register_spec(ProofSpec(
    name="mako_flz_cmp",
    setup=_setup_flz_cmp,
    loops=(
        LoopInvariant(
            label=".Lflz_cmp_loop",
            invariant=_flz_cmp_inv,
            variant=_flz_cmp_var,
            havoc_regs=(3, 4, 5, 6, 7, 8),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], bv64(1)),
        z3.ULE(r.regs[0], e.regs[3] - e.regs[2]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- Shared compositional call handler for FastLZ & L1 fee functions ---

def _l1_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target == "mako_bytes_zero":
        obligations.append((
            f"bz_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[1], True)),
        ))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_flz_u24":
        inp, idx = st.regs[0], st.regs[1]
        obligations.append((
            f"u24_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, inp + idx, bv64(3), False)),
        ))
        res = z3.BitVec(f"u24_{st.steps}", 64)
        st.path_conds.append(z3.ULT(res, bv64(1 << 24)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_flz_hash":
        res = z3.BitVec(f"fh_{st.steps}", 64)
        st.path_conds.append(z3.ULT(res, bv64(8192)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_flz_htab_swap":
        htab, h = st.regs[0], st.regs[1]
        check_mem_access(st, htab, _HTAB_BYTES, True, obligations, f"hs_ht_{st.pc:x}")
        obligations.append((f"hs_h_{st.pc:x}", z3.Implies(pcond, z3.ULT(h, bv64(8192)))))
        res = z3.BitVec(f"hs_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, bv64(0xFFFFFFFF)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_flz_literals":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"flit_{st.steps}", 64)
        return
    if target == "mako_flz_match":
        obligations.append((f"fm_ge1_{st.pc:x}", z3.Implies(pcond, z3.UGE(st.regs[0], bv64(1)))))
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"fmat_{st.steps}", 64)
        return
    if target == "mako_flz_cmp":
        inp, p, q, end = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"fcmp_pre_{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULT(p, q),
                z3.ULT(q, end),
                _reg_covers(st, inp, end, False),
            )),
        ))
        res = z3.BitVec(f"fcmp_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, end - q)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_flz_find_match":
        inp, htab, idx, lim, out_r = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        check_mem_access(st, htab, _HTAB_BYTES, True, obligations, f"ffm_ht_{st.pc:x}")
        check_mem_access(st, out_r, 8, True, obligations, f"ffm_or_{st.pc:x}")
        obligations.append((
            f"ffm_pre_{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULT(idx, lim),
                _reg_covers(st, inp, lim + bv64(13), False),
            )),
        ))
        m_idx = z3.BitVec(f"ffm_m_{st.steps}", 64)
        r_val = z3.BitVec(f"ffm_r_{st.steps}", 64)
        st.path_conds.append(z3.UGE(m_idx, idx))
        st.path_conds.append(z3.ULE(m_idx, lim))
        st.path_conds.append(z3.Implies(z3.ULT(m_idx, lim), z3.ULT(r_val, m_idx)))
        st.mem = store_le(st.mem, out_r, r_val, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = m_idx
        return
    if target == "mako_flz_compress_len":
        inp, slen, htab = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"flz_in_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, inp, slen, False)),
        ))
        check_mem_access(st, htab, _HTAB_BYTES, True, obligations, f"flz_ht_{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"flz_{st.steps}", 64)
        return
    if target in ("mako_l1fee_is_exempt", "mako_l1fee_calldata_gas"):
        obligations.append((
            f"l1in_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[1], False)),
        ))
        res = z3.BitVec(f"l1r_{st.steps}", 64)
        if target == "mako_l1fee_is_exempt":
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in (
        "mako_l1fee_fjord_est_size",
        "mako_l1fee_ecotone_scaled",
        "mako_l1fee_scale_div_u64",
        "mako_l1fee_calc_ecotone",
        "mako_l1fee_calc_fjord",
        "mako_operator_fee_calc",
        "mako_u64_mul128",
    ):
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"fee0_{st.steps}", 64)
        st.regs[1] = z3.BitVec(f"fee1_{st.steps}", 64)
        return
    if target == "mako_l1_fee_bedrock":
        obligations.append((
            f"l1b_tx_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[1], False)),
        ))
        check_mem_access(st, st.regs[2], _L1FEE_SIZE, False, obligations, f"l1b_p_{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"l1b_{st.steps}", 64)
        return
    raise AssertionError(f"unexpected call target {target}")


# --- mako_flz_find_match ---

def _setup_flz_fm(st: SymState) -> None:
    inp, htab, idx, lim, out_r = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    st.regions.extend([
        MemRegion("input", inp, lim + bv64(13), writable=False),
        MemRegion("htab", htab, bv64(_HTAB_BYTES), writable=True),
        MemRegion("out_r", out_r, bv64(8), writable=True),
    ])
    st.path_conds.append(z3.ULE(lim, bv64(0xFFFFFFF0)))
    st.path_conds.append(z3.ULT(idx, lim))
    st.path_conds.append(_disjoint(htab, bv64(_HTAB_BYTES), out_r, bv64(8)))
    st.path_conds.append(_disjoint(htab, bv64(_HTAB_BYTES), inp, lim + bv64(13)))
    st.path_conds.append(_disjoint(out_r, bv64(8), inp, lim + bv64(13)))


def _flz_fm_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.UGE(st.regs[21], e.regs[2]),
        z3.ULE(st.regs[21], e.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_flz_find_match",
    setup=_setup_flz_fm,
    call_handler=_l1_call_handler,
    loops=(
        LoopInvariant(
            label=".Lflz_fm_loop",
            invariant=_flz_fm_inv,
            variant=lambda e, st: e.regs[3] - st.regs[21],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], e.regs[2]),
        z3.ULE(r.regs[0], e.regs[3]),
    ),
))


# --- mako_flz_compress_len ---

def _setup_flz_comp(st: SymState) -> None:
    inp, slen, htab = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("input", inp, slen, writable=False),
        MemRegion("htab", htab, bv64(_HTAB_BYTES), writable=True),
    ])
    st.path_conds.append(z3.ULE(slen, bv64(0xFFFFFFF0)))
    st.path_conds.append(_disjoint(inp, slen, htab, bv64(_HTAB_BYTES)))


def _flz_main_inv(e: SymState, st: SymState) -> z3.BoolRef:
    lim = e.regs[1] - bv64(13)
    return z3.And(
        _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[23] == lim,
        z3.UGE(e.regs[1], bv64(13)),
        z3.ULE(st.regs[22], e.regs[1]),
        z3.ULE(st.regs[24], e.regs[1]),
    )


def _flz_main_var(e: SymState, st: SymState) -> z3.BitVecRef:
    lim = e.regs[1] - bv64(13)
    return z3.If(z3.ULT(st.regs[22], lim), lim - st.regs[22], bv64(0))


register_spec(ProofSpec(
    name="mako_flz_compress_len",
    setup=_setup_flz_comp,
    call_handler=_l1_call_handler,
    loops=(
        LoopInvariant(
            label=".Lflz_main_loop",
            invariant=_flz_main_inv,
            variant=_flz_main_var,
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- L1 data fee & operator fee calculators ---

def _setup_data_gas(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tx", st.regs[0], st.regs[1], writable=False),
        MemRegion("htab", st.regs[3], bv64(_HTAB_BYTES), writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0xFFFFFFF0)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[3], bv64(_HTAB_BYTES)))


register_spec(ProofSpec(
    name="mako_l1_fee_data_gas",
    setup=_setup_data_gas,
    call_handler=_l1_call_handler,
))


def _setup_bedrock(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tx", st.regs[0], st.regs[1], writable=False),
        MemRegion("p", st.regs[2], bv64(_L1FEE_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_l1_fee_bedrock",
    setup=_setup_bedrock,
    call_handler=_l1_call_handler,
))


def _setup_calc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tx", st.regs[0], st.regs[1], writable=False),
        MemRegion("p", st.regs[2], bv64(_L1FEE_SIZE), writable=False),
        MemRegion("htab", st.regs[4], bv64(_HTAB_BYTES), writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0xFFFFFFF0)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[4], bv64(_HTAB_BYTES)))
    st.path_conds.append(_disjoint(st.regs[2], bv64(_L1FEE_SIZE), st.regs[4], bv64(_HTAB_BYTES)))


register_spec(ProofSpec(
    name="mako_l1_fee_calculate",
    setup=_setup_calc,
    call_handler=_l1_call_handler,
))


def _setup_op(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tx", st.regs[0], st.regs[1], writable=False),
        MemRegion("p", st.regs[3], bv64(_L1FEE_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_l1_fee_operator",
    setup=_setup_op,
    call_handler=_l1_call_handler,
))
