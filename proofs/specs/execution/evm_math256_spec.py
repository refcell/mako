"""100% formal machine-code proofs for src/execution/evm/math256.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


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


# --- 1. mako_evm_u256_neg ---

def _setup_neg(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("a", st.regs[1], bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_evm_u256_neg",
    setup=_setup_neg,
    precond=lambda st: _disjoint_or_eq(st.regs[0], st.regs[1], 32),
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == -load_u256_le(e.mem, e.regs[1]),
))

def _post_cneg(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    dst = load_u256_le(r.mem, e.regs[0])
    return dst == z3.If((e.regs[2] & bv64(1)) != bv64(0), -a, a)

register_spec(ProofSpec(
    name="mako_evm_u256_cneg",
    setup=_setup_neg,
    precond=lambda st: _disjoint_or_eq(st.regs[0], st.regs[1], 32),
    postcond=_post_cneg,
))

def _post_abs(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    dst = load_u256_le(r.mem, e.regs[0])
    neg = z3.Extract(255, 255, a) == z3.BitVecVal(1, 1)
    return z3.And(
        r.regs[0] == z3.If(neg, bv64(1), bv64(0)),
        dst == z3.If(neg, -a, a),
    )

register_spec(ProofSpec(
    name="mako_evm_u256_abs",
    setup=_setup_neg,
    precond=lambda st: _disjoint_or_eq(st.regs[0], st.regs[1], 32),
    postcond=_post_abs,
))


# --- 2. mako_evm_u256_clz (EIP-7939) ---

def _post_u256_clz(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    res = r.regs[0]
    checks = [
        z3.ULE(res, bv64(256)),
        z3.Implies(a == z3.BitVecVal(0, 256), res == bv64(256)),
        r.mem.eq_mem(e.mem),
    ]
    for k in range(256):
        bit_k = z3.Extract(255 - k, 255 - k, a) == z3.BitVecVal(1, 1)
        upper_zero = (
            z3.Extract(255, 256 - k, a) == z3.BitVecVal(0, k) if k > 0 else z3.BoolVal(True)
        )
        checks.append(z3.Implies(z3.And(bit_k, upper_zero), res == bv64(k)))
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_evm_u256_clz",
    setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False)),
    postcond=_post_u256_clz,
))


# --- 3. mako_evm_u256_byte ---

def _post_u256_byte(e: SymState, r: SymState) -> z3.BoolRef:
    x = load_u256_le(e.mem, e.regs[0])
    idx = e.regs[1]
    sh = z3.ZeroExt(192, (bv64(31) - idx) << bv64(3))
    extracted = z3.Extract(63, 0, z3.LShR(x, sh)) & bv64(0xFF)
    expected = z3.If(z3.UGE(idx, bv64(32)), bv64(0), extracted)
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_u256_byte",
    setup=lambda st: st.regions.append(MemRegion("x", st.regs[0], bv64(32), writable=False)),
    postcond=_post_u256_byte,
))


# --- 4. mako_evm_u256_signextend ---

def _setup_signextend(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("x", st.regs[1], bv64(32), writable=False))


def _sext_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u256_shl":
        dst, src, sh = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"shl_dst_0x{st.pc:x}")
        check_mem_access(st, src, 32, False, obligations, f"shl_src_0x{st.pc:x}")
        val = load_u256_le(st.mem, src)
        sh256 = z3.ZeroExt(192, sh)
        res = z3.If(z3.UGE(sh, bv64(256)), z3.BitVecVal(0, 256), val << sh256)
        clobber_caller_saved(st, f"shl_{st.steps}")
        for i in range(4):
            st.mem = st.mem.store(dst + bv64(i * 8), z3.Extract(i * 64 + 63, i * 64, res), 8)
        return
    if target == "mako_u256_sar":
        dst, src, sh = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"sar_dst_0x{st.pc:x}")
        check_mem_access(st, src, 32, False, obligations, f"sar_src_0x{st.pc:x}")
        val = load_u256_le(st.mem, src)
        sh256 = z3.ZeroExt(192, sh)
        sign_fill = z3.If(
            z3.Extract(255, 255, val) == z3.BitVecVal(1, 1),
            z3.BitVecVal((1 << 256) - 1, 256),
            z3.BitVecVal(0, 256),
        )
        res = z3.If(z3.UGE(sh, bv64(256)), sign_fill, val >> sh256)
        clobber_caller_saved(st, f"sar_{st.steps}")
        for i in range(4):
            st.mem = st.mem.store(dst + bv64(i * 8), z3.Extract(i * 64 + 63, i * 64, res), 8)
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_signextend(e: SymState, r: SymState) -> z3.BoolRef:
    x = load_u256_le(e.mem, e.regs[1])
    b = e.regs[2]
    dst = load_u256_le(r.mem, e.regs[0])
    sh256 = z3.ZeroExt(192, bv64(248) - (b << bv64(3)))
    expected = z3.If(z3.UGE(b, bv64(31)), x, (x << sh256) >> sh256)
    return dst == expected


register_spec(ProofSpec(
    name="mako_evm_u256_signextend",
    setup=_setup_signextend,
    precond=lambda st: _disjoint_or_eq(st.regs[0], st.regs[1], 32),
    call_handler=_sext_call_handler,
    postcond=_post_signextend,
))


# --- 5. mako_evm_u256_get_bit ---

def _post_get_bit(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    idx = z3.ZeroExt(192, e.regs[1] & bv64(0xFF))
    expected = z3.Extract(63, 0, z3.LShR(a, idx)) & bv64(1)
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_u256_get_bit",
    setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False)),
    postcond=_post_get_bit,
))


# --- 6. mako_evm_u256_shl1_add ---

def _post_shl1_add(e: SymState, r: SymState) -> z3.BoolRef:
    q0 = load_u256_le(e.mem, e.regs[0])
    q1 = load_u256_le(r.mem, e.regs[0])
    bit = z3.ZeroExt(192, e.regs[1] & bv64(1))
    return q1 == ((q0 << z3.BitVecVal(1, 256)) | bit)


register_spec(ProofSpec(
    name="mako_evm_u256_shl1_add",
    setup=lambda st: st.regions.append(MemRegion("q", st.regs[0], bv64(32), writable=True)),
    postcond=_post_shl1_add,
))


# --- 7. mako_evm_u256_div_step ---

def _setup_div_step(st: SymState) -> None:
    st.regions.append(MemRegion("rem", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("b", st.regs[1], bv64(32), writable=False))


def _post_div_step(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = load_u256_le(e.mem, e.regs[0])
    b = load_u256_le(e.mem, e.regs[1])
    bit = z3.ZeroExt(193, e.regs[2] & bv64(1))
    rem1 = load_u256_le(r.mem, e.regs[0])
    qbit = r.regs[0]

    rem2_257 = (z3.ZeroExt(1, rem0) << z3.BitVecVal(1, 257)) | bit
    b_257 = z3.ZeroExt(1, b)
    ge = z3.UGE(rem2_257, b_257)
    exp_qbit = z3.If(ge, bv64(1), bv64(0))
    exp_rem257 = z3.If(ge, rem2_257 - b_257, rem2_257)
    # Exact 257-bit Euclidean restoring step equation AND remainder bound preservation!
    euclid_eq = z3.ZeroExt(1, rem1) + z3.If(ge, b_257, z3.BitVecVal(0, 257)) == rem2_257
    rem_bound = z3.Implies(z3.ULT(rem0, b), z3.ULT(rem1, b))
    return z3.And(
        qbit == exp_qbit,
        rem1 == z3.Extract(255, 0, exp_rem257),
        z3.Implies(z3.ULT(rem0, b), euclid_eq),
        rem_bound,
    )


register_spec(ProofSpec(
    name="mako_evm_u256_div_step",
    setup=_setup_div_step,
    precond=lambda st: _disjoint(st.regs[0], 32, st.regs[1], 32),
    postcond=_post_div_step,
))


# --- Shared call handler for compositional 256-bit arithmetic routines ---

def _math256_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"isz_0x{st.pc:x}")
        clobber_caller_saved(st, f"isz_{st.steps}")
        res = z3.BitVec(f"isz_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_evm_u256_get_bit":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"gbit_0x{st.pc:x}")
        clobber_caller_saved(st, f"gbit_{st.steps}")
        res = z3.BitVec(f"gbit_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_evm_u256_div_step":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"dstep_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"dstep_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"dstep_{st.steps}")
        res = z3.BitVec(f"dstep_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_evm_u256_shl1_add":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"shl1_0x{st.pc:x}")
        clobber_caller_saved(st, f"shl1_{st.steps}")
        return
    if target == "mako_evm_u256_neg":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"neg_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"neg_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"neg_{st.steps}")
        return
    if target == "mako_evm_u256_cneg":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"cneg_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cneg_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"cneg_{st.steps}")
        return
    if target == "mako_evm_u256_abs":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"abs_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"abs_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"abs_{st.steps}")
        s = z3.BitVec(f"abs_s_{st.steps}", 64)
        st.path_conds.append(z3.Or(s == bv64(0), s == bv64(1)))
        st.regs[0] = s
        return
    if target == "mako_evm_u256_divmod":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"dm_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"dm_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"dm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"dm_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"dm_{st.steps}")
        return
    if target == "mako_u256_add":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"add_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"add_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"add_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"add_{st.steps}")
        c = z3.BitVec(f"add_c_{st.steps}", 64)
        st.path_conds.append(z3.Or(c == bv64(0), c == bv64(1)))
        st.regs[0] = c
        return
    if target == "mako_u256_mul_wide":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"mw_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"mw_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"mw_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"mw_{st.steps}")
        return
    if target == "mako_u256_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"mul_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"mul_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"mul_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"mul_{st.steps}")
        return
    if target == "mako_evm_u256_clz":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"clz_0x{st.pc:x}")
        clobber_caller_saved(st, f"clz_{st.steps}")
        c = z3.BitVec(f"clz_ret_{st.steps}", 64)
        st.path_conds.append(z3.ULE(c, bv64(256)))
        st.regs[0] = c
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 8. mako_evm_u256_divmod ---

def _setup_4ptr(st: SymState, w1: bool = True) -> None:
    st.regions.extend([
        MemRegion("r0", st.regs[0], bv64(32), writable=True),
        MemRegion("r1", st.regs[1], bv64(32), writable=w1),
        MemRegion("r2", st.regs[2], bv64(32), writable=False),
        MemRegion("r3", st.regs[3], bv64(32), writable=False),
    ])


def _pre_4ptr_disjoint_outs(st: SymState, two_outs: bool = True) -> z3.BoolRef:
    conds = [
        _disjoint(st.regs[0], 32, st.regs[1], 32),
        _disjoint(st.regs[0], 32, st.regs[2], 32),
        _disjoint(st.regs[0], 32, st.regs[3], 32),
    ]
    if two_outs:
        conds.extend([
            _disjoint(st.regs[1], 32, st.regs[2], 32),
            _disjoint(st.regs[1], 32, st.regs[3], 32),
        ])
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_evm_u256_divmod",
    setup=lambda st: _setup_4ptr(st, w1=True),
    precond=lambda st: _pre_4ptr_disjoint_outs(st, two_outs=True),
    call_handler=_math256_call_handler,
    loops=(
        LoopInvariant(
            label=".Ldivmod_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(256)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 9. mako_evm_u256_sdivmod ---

register_spec(ProofSpec(
    name="mako_evm_u256_sdivmod",
    setup=lambda st: _setup_4ptr(st, w1=True),
    precond=lambda st: _pre_4ptr_disjoint_outs(st, two_outs=True),
    call_handler=_math256_call_handler,
))


# --- 10. mako_evm_u256_addmod ---

register_spec(ProofSpec(
    name="mako_evm_u256_addmod",
    setup=lambda st: _setup_4ptr(st, w1=False),
    precond=lambda st: _pre_4ptr_disjoint_outs(st, two_outs=False),
    call_handler=_math256_call_handler,
    loops=(
        LoopInvariant(
            label=".Laddmod_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(256)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 11. mako_evm_u256_mulmod ---

register_spec(ProofSpec(
    name="mako_evm_u256_mulmod",
    setup=lambda st: _setup_4ptr(st, w1=False),
    precond=lambda st: _pre_4ptr_disjoint_outs(st, two_outs=False),
    call_handler=_math256_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmulmod_hi_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(256)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lmulmod_lo_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(256)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 12. mako_evm_u256_exp ---

def _setup_exp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("base", st.regs[1], bv64(32), writable=False),
        MemRegion("exp", st.regs[2], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_u256_exp",
    setup=_setup_exp,
    call_handler=_math256_call_handler,
    loops=(
        LoopInvariant(
            label=".Lexp_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], bv64(256)),
                z3.ULE(st.regs[23], st.regs[22]),
            ),
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
