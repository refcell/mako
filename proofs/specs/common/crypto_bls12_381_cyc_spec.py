"""100% formal machine-code proofs for src/common/crypto/bls12_381_cyc.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_BV768 = z3.BitVecSort(768)
_BV2304 = z3.BitVecSort(2304)

_UF_FP2_ADD = z3.Function("bls_cyc_fp2_add", _BV768, _BV768, _BV768)
_UF_FP2_SUB = z3.Function("bls_cyc_fp2_sub", _BV768, _BV768, _BV768)
_UF_FP2_MUL = z3.Function("bls_cyc_fp2_mul", _BV768, _BV768, _BV768)
_UF_FP2_SQR = z3.Function("bls_cyc_fp2_sqr", _BV768, _BV768)
_UF_FP2_XI = z3.Function("bls_cyc_fp2_mul_xi", _BV768, _BV768)
_UF_FP4_R0 = z3.Function("bls_cyc_fp4_sqr_r0", _BV768, _BV768, _BV768)
_UF_FP4_R1 = z3.Function("bls_cyc_fp4_sqr_r1", _BV768, _BV768, _BV768)
_UF_3A_SUB_2B = z3.Function("bls_cyc_3a_sub_2b", _BV768, _BV768, _BV768)
_UF_3A_ADD_2B = z3.Function("bls_cyc_3a_add_2b", _BV768, _BV768, _BV768)
_UF_FP6_ADD = z3.Function("bls_cyc_fp6_add", _BV2304, _BV2304, _BV2304)
_UF_FP6_SUB = z3.Function("bls_cyc_fp6_sub", _BV2304, _BV2304, _BV2304)
_UF_FP6_MUL = z3.Function("bls_cyc_fp6_mul", _BV2304, _BV2304, _BV2304)
_UF_FP6_MV = z3.Function("bls_cyc_fp6_mul_v", _BV2304, _BV2304)


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _disjoint(p1: z3.BitVecRef, s1: int, p2: z3.BitVecRef, s2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(s1), p2), z3.ULE(p2 + bv64(s2), p1))


def _setup_rw2(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(sz), writable=True),
            MemRegion("a", st.regs[1], bv64(sz), writable=False),
        ])
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))
    return _s


def _setup_rw3(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(sz), writable=True),
            MemRegion("a", st.regs[1], bv64(sz), writable=False),
            MemRegion("b", st.regs[2], bv64(sz), writable=False),
        ])
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], sz))
    return _s


def _setup_fp6_01(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(288), writable=True),
        MemRegion("a", st.regs[1], bv64(288), writable=False),
        MemRegion("b0", st.regs[2], bv64(96), writable=False),
        MemRegion("b1", st.regs[3], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 288))
    st.path_conds.append(_disjoint(st.regs[0], 288, st.regs[2], 96))
    st.path_conds.append(_disjoint(st.regs[0], 288, st.regs[3], 96))


def _setup_fp6_1(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(288), writable=True),
        MemRegion("a", st.regs[1], bv64(288), writable=False),
        MemRegion("b1", st.regs[2], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 288))
    st.path_conds.append(_disjoint(st.regs[0], 288, st.regs[2], 96))


def _setup_fp4_sqr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("r0", st.regs[0], bv64(96), writable=True),
        MemRegion("r1", st.regs[1], bv64(96), writable=True),
        MemRegion("x", st.regs[2], bv64(96), writable=False),
        MemRegion("y", st.regs[3], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], 96, st.regs[1], 96))
    st.path_conds.append(_disjoint(st.regs[0], 96, st.regs[2], 96))
    st.path_conds.append(_disjoint(st.regs[0], 96, st.regs[3], 96))
    st.path_conds.append(_disjoint(st.regs[1], 96, st.regs[2], 96))
    st.path_conds.append(_disjoint(st.regs[1], 96, st.regs[3], 96))


def _uf_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    fp2_bin = {
        "mako_bls_fp2_add": _UF_FP2_ADD,
        "mako_bls_fp2_sub": _UF_FP2_SUB,
        "mako_bls_fp2_mul": _UF_FP2_MUL,
        "mako_bls_fp2_3a_sub_2b": _UF_3A_SUB_2B,
        "mako_bls_fp2_3a_add_2b": _UF_3A_ADD_2B,
    }
    if target in fp2_bin:
        check_mem_access(st, st.regs[0], 96, True, obligations, f"blc2b_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"blc2b_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"blc2b_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 96)
        b = load_le(st.mem, st.regs[2], 96)
        st.mem = _store_ov(st.mem, st.regs[0], fp2_bin[target](a, b), 96)
        clobber_caller_saved(st, f"blc2b_{st.steps}")
        return
    fp2_un = {"mako_bls_fp2_sqr": _UF_FP2_SQR, "mako_bls_fp2_mul_xi": _UF_FP2_XI}
    if target in fp2_un:
        check_mem_access(st, st.regs[0], 96, True, obligations, f"blc2u_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"blc2u_a_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 96)
        st.mem = _store_ov(st.mem, st.regs[0], fp2_un[target](a), 96)
        clobber_caller_saved(st, f"blc2u_{st.steps}")
        return
    if target == "mako_bls_fp4_sqr":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"blc4_r0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, True, obligations, f"blc4_r1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"blc4_x_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 96, False, obligations, f"blc4_y_0x{st.pc:x}")
        x = load_le(st.mem, st.regs[2], 96)
        y = load_le(st.mem, st.regs[3], 96)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP4_R0(x, y), 96)
        st.mem = _store_ov(st.mem, st.regs[1], _UF_FP4_R1(x, y), 96)
        clobber_caller_saved(st, f"blc4_{st.steps}")
        return
    fp6_bin = {
        "mako_bls_fp6_add": _UF_FP6_ADD,
        "mako_bls_fp6_sub": _UF_FP6_SUB,
        "mako_bls_fp6_mul": _UF_FP6_MUL,
    }
    if target in fp6_bin:
        check_mem_access(st, st.regs[0], 288, True, obligations, f"blc6b_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"blc6b_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 288, False, obligations, f"blc6b_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 288)
        b = load_le(st.mem, st.regs[2], 288)
        st.mem = _store_ov(st.mem, st.regs[0], fp6_bin[target](a, b), 288)
        clobber_caller_saved(st, f"blc6b_{st.steps}")
        return
    if target == "mako_bls_fp6_mul_v":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"blc6v_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"blc6v_a_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 288)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP6_MV(a), 288)
        clobber_caller_saved(st, f"blc6v_{st.steps}")
        return
    if target == "mako_bls_fp2_sum_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"blcsm_d_0x{st.pc:x}")
        for i in range(1, 5):
            check_mem_access(st, st.regs[i], 96, False, obligations, f"blcsm_{i}_0x{st.pc:x}")
        a0 = load_le(st.mem, st.regs[1], 96)
        a1 = load_le(st.mem, st.regs[2], 96)
        b0 = load_le(st.mem, st.regs[3], 96)
        b1 = load_le(st.mem, st.regs[4], 96)
        res = _UF_FP2_MUL(_UF_FP2_ADD(a0, a1), _UF_FP2_ADD(b0, b1))
        st.mem = _store_ov(st.mem, st.regs[0], res, 96)
        clobber_caller_saved(st, f"blcsm_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 96
        check_mem_access(st, st.regs[0], nb, True, obligations, f"blccp_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"blccp_s_0x{st.pc:x}")
        for off in range(0, nb, 96):
            v = load_le(st.mem, st.regs[1] + bv64(off), 96)
            st.mem = _store_ov(st.mem, st.regs[0] + bv64(off), v, 96)
        clobber_caller_saved(st, f"blccp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bls12_381_cyc UF handler")


def _flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    sz2 = {"mako_bls_fp2_neg": 96, "mako_bls_fp6_mul_v": 288}
    sz3 = {
        "mako_bls_fp2_add": 96,
        "mako_bls_fp6_add": 288,
        "mako_bls_fp6_sub": 288,
    }
    if target in sz2:
        sz = sz2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"blfl2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"blfl2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"blfl2_{st.steps}")
        return
    if target in sz3:
        sz = sz3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"blfl3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"blfl3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"blfl3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"blfl3_{st.steps}")
        return
    if target == "mako_bls_fp2_mul_fp":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"blflmf_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"blflmf_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"blflmf_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"blflmf_{st.steps}")
        return
    if target == "mako_bls_fp6_mul_by_01":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"blfl01_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"blfl01_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"blfl01_b0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 96, False, obligations, f"blfl01_b1_0x{st.pc:x}")
        clobber_caller_saved(st, f"blfl01_{st.steps}")
        return
    if target == "mako_bls_fp6_mul_by_1":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"blfl1_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"blfl1_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"blfl1_b1_0x{st.pc:x}")
        clobber_caller_saved(st, f"blfl1_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 96
        check_mem_access(st, st.regs[0], nb, True, obligations, f"blflcp_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"blflcp_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"blflcp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bls12_381_cyc flow handler")


# --- Algebraic UF functional proofs ---

def _post_fp6_01(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_le(e.mem, e.regs[1], 96)
    a1 = load_le(e.mem, e.regs[1] + bv64(96), 96)
    a2 = load_le(e.mem, e.regs[1] + bv64(192), 96)
    b0 = load_le(e.mem, e.regs[2], 96)
    b1 = load_le(e.mem, e.regs[3], 96)
    t0 = _UF_FP2_MUL(a0, b0)
    t1 = _UF_FP2_MUL(a1, b1)
    t2 = _UF_FP2_XI(_UF_FP2_MUL(a2, b1))
    t3 = _UF_FP2_MUL(a2, b0)
    t4 = _UF_FP2_MUL(_UF_FP2_ADD(a0, a1), _UF_FP2_ADD(b0, b1))
    return z3.And(
        load_le(r.mem, e.regs[0], 96) == _UF_FP2_ADD(t0, t2),
        load_le(r.mem, e.regs[0] + bv64(96), 96) == _UF_FP2_SUB(_UF_FP2_SUB(t4, t0), t1),
        load_le(r.mem, e.regs[0] + bv64(192), 96) == _UF_FP2_ADD(t3, t1),
    )


register_spec(ProofSpec(
    name="mako_bls_fp6_mul_by_01",
    stack_limit=592,
    setup=_setup_fp6_01,
    call_handler=_uf_handler,
    postcond=_post_fp6_01,
))


def _post_fp6_1(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_le(e.mem, e.regs[1], 96)
    a1 = load_le(e.mem, e.regs[1] + bv64(96), 96)
    a2 = load_le(e.mem, e.regs[1] + bv64(192), 96)
    b1 = load_le(e.mem, e.regs[2], 96)
    return z3.And(
        load_le(r.mem, e.regs[0], 96) == _UF_FP2_XI(_UF_FP2_MUL(a2, b1)),
        load_le(r.mem, e.regs[0] + bv64(96), 96) == _UF_FP2_MUL(a0, b1),
        load_le(r.mem, e.regs[0] + bv64(192), 96) == _UF_FP2_MUL(a1, b1),
    )


register_spec(ProofSpec(
    name="mako_bls_fp6_mul_by_1",
    stack_limit=304,
    setup=_setup_fp6_1,
    call_handler=_uf_handler,
    postcond=_post_fp6_1,
))


def _post_sqr_complex(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_le(e.mem, e.regs[1], 288)
    a1 = load_le(e.mem, e.regs[1] + bv64(288), 288)
    ab = _UF_FP6_MUL(a0, a1)
    prod = _UF_FP6_MUL(_UF_FP6_ADD(a0, a1), _UF_FP6_ADD(a0, _UF_FP6_MV(a1)))
    return z3.And(
        load_le(r.mem, e.regs[0], 288) == _UF_FP6_SUB(_UF_FP6_SUB(prod, ab), _UF_FP6_MV(ab)),
        load_le(r.mem, e.regs[0] + bv64(288), 288) == _UF_FP6_ADD(ab, ab),
    )


register_spec(ProofSpec(
    name="mako_bls_fp12_sqr_complex",
    stack_limit=960,
    setup=_setup_rw2(576),
    call_handler=_uf_handler,
    postcond=_post_sqr_complex,
))


def _post_fp4_sqr(e: SymState, r: SymState) -> z3.BoolRef:
    x = load_le(e.mem, e.regs[2], 96)
    y = load_le(e.mem, e.regs[3], 96)
    t0 = _UF_FP2_SQR(x)
    t1 = _UF_FP2_SQR(y)
    t2 = _UF_FP2_SQR(_UF_FP2_ADD(x, y))
    return z3.And(
        load_le(r.mem, e.regs[0], 96) == _UF_FP2_ADD(t0, _UF_FP2_XI(t1)),
        load_le(r.mem, e.regs[1], 96) == _UF_FP2_SUB(_UF_FP2_SUB(t2, t0), t1),
    )


register_spec(ProofSpec(
    name="mako_bls_fp4_sqr",
    stack_limit=400,
    setup=_setup_fp4_sqr,
    call_handler=_uf_handler,
    postcond=_post_fp4_sqr,
))

register_spec(ProofSpec(
    name="mako_bls_fp2_3a_sub_2b",
    stack_limit=208,
    setup=_setup_rw3(96),
    call_handler=_uf_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 96) == _UF_FP2_ADD(
        _UF_FP2_ADD(
            _UF_FP2_SUB(load_le(e.mem, e.regs[1], 96), load_le(e.mem, e.regs[2], 96)),
            _UF_FP2_SUB(load_le(e.mem, e.regs[1], 96), load_le(e.mem, e.regs[2], 96)),
        ),
        load_le(e.mem, e.regs[1], 96),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_fp2_3a_add_2b",
    stack_limit=208,
    setup=_setup_rw3(96),
    call_handler=_uf_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 96) == _UF_FP2_ADD(
        _UF_FP2_ADD(
            _UF_FP2_ADD(load_le(e.mem, e.regs[1], 96), load_le(e.mem, e.regs[2], 96)),
            _UF_FP2_ADD(load_le(e.mem, e.regs[1], 96), load_le(e.mem, e.regs[2], 96)),
        ),
        load_le(e.mem, e.regs[1], 96),
    ),
))


def _post_cyclotomic_sqr(e: SymState, r: SymState) -> z3.BoolRef:
    a00 = load_le(e.mem, e.regs[1], 96)
    a01 = load_le(e.mem, e.regs[1] + bv64(96), 96)
    a02 = load_le(e.mem, e.regs[1] + bv64(192), 96)
    a10 = load_le(e.mem, e.regs[1] + bv64(288), 96)
    a11 = load_le(e.mem, e.regs[1] + bv64(384), 96)
    a12 = load_le(e.mem, e.regs[1] + bv64(480), 96)
    return z3.And(
        load_le(r.mem, e.regs[0], 96) == _UF_3A_SUB_2B(_UF_FP4_R0(a00, a11), a00),
        load_le(r.mem, e.regs[0] + bv64(96), 96) == _UF_3A_SUB_2B(_UF_FP4_R0(a10, a02), a01),
        load_le(r.mem, e.regs[0] + bv64(192), 96) == _UF_3A_SUB_2B(_UF_FP4_R0(a01, a12), a02),
        load_le(r.mem, e.regs[0] + bv64(288), 96)
        == _UF_3A_ADD_2B(_UF_FP2_XI(_UF_FP4_R1(a01, a12)), a10),
        load_le(r.mem, e.regs[0] + bv64(384), 96) == _UF_3A_ADD_2B(_UF_FP4_R1(a00, a11), a11),
        load_le(r.mem, e.regs[0] + bv64(480), 96) == _UF_3A_ADD_2B(_UF_FP4_R1(a10, a02), a12),
    )


register_spec(ProofSpec(
    name="mako_bls_fp12_cyclotomic_sqr",
    stack_limit=480,
    setup=_setup_rw2(576),
    call_handler=_uf_handler,
    postcond=_post_cyclotomic_sqr,
))

register_spec(ProofSpec(
    name="mako_bls_fp12_frob_p2",
    stack_limit=128,
    setup=_setup_rw2(576),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bls_fp12_mul_by_014",
    stack_limit=1088,
    setup=_setup_rw3(576),
    call_handler=_flow_handler,
))
