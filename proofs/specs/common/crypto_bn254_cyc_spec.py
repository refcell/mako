"""100% formal machine-code proofs for src/common/crypto/bn254_cyc.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BV256 = z3.BitVecSort(256)
_BV512 = z3.BitVecSort(512)
_BV1536 = z3.BitVecSort(1536)

_UF_FP_MUL = z3.Function("bn_cyc_fp_mul", _BV256, _BV256, _BV256)
_UF_FP2_ADD = z3.Function("bn_cyc_fp2_add", _BV512, _BV512, _BV512)
_UF_FP2_SUB = z3.Function("bn_cyc_fp2_sub", _BV512, _BV512, _BV512)
_UF_FP2_MUL = z3.Function("bn_cyc_fp2_mul", _BV512, _BV512, _BV512)
_UF_FP2_SQR = z3.Function("bn_cyc_fp2_sqr", _BV512, _BV512)
_UF_FP2_XI = z3.Function("bn_cyc_fp2_mul_xi", _BV512, _BV512)
_UF_FP4_R0 = z3.Function("bn_cyc_fp4_sqr_r0", _BV512, _BV512, _BV512)
_UF_FP4_R1 = z3.Function("bn_cyc_fp4_sqr_r1", _BV512, _BV512, _BV512)
_UF_3A_SUB_2B = z3.Function("bn_cyc_3a_sub_2b", _BV512, _BV512, _BV512)
_UF_3A_ADD_2B = z3.Function("bn_cyc_3a_add_2b", _BV512, _BV512, _BV512)
_UF_FP6_ADD = z3.Function("bn_cyc_fp6_add", _BV1536, _BV1536, _BV1536)
_UF_FP6_SUB = z3.Function("bn_cyc_fp6_sub", _BV1536, _BV1536, _BV1536)
_UF_FP6_MUL = z3.Function("bn_cyc_fp6_mul", _BV1536, _BV1536, _BV1536)
_UF_FP6_MV = z3.Function("bn_cyc_fp6_mul_v", _BV1536, _BV1536)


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


def _setup_fp2_mul_fp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("a", st.regs[1], bv64(64), writable=False),
        MemRegion("s", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 64))
    st.path_conds.append(_disjoint(st.regs[0], 64, st.regs[2], 32))


def _setup_sum_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("a0", st.regs[1], bv64(64), writable=False),
        MemRegion("a1", st.regs[2], bv64(64), writable=False),
        MemRegion("b0", st.regs[3], bv64(64), writable=False),
        MemRegion("b1", st.regs[4], bv64(64), writable=False),
    ])


def _setup_fp4_sqr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("r0", st.regs[0], bv64(64), writable=True),
        MemRegion("r1", st.regs[1], bv64(64), writable=True),
        MemRegion("x", st.regs[2], bv64(64), writable=False),
        MemRegion("y", st.regs[3], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], 64, st.regs[1], 64))
    st.path_conds.append(_disjoint(st.regs[0], 64, st.regs[2], 64))
    st.path_conds.append(_disjoint(st.regs[0], 64, st.regs[3], 64))
    st.path_conds.append(_disjoint(st.regs[1], 64, st.regs[2], 64))
    st.path_conds.append(_disjoint(st.regs[1], 64, st.regs[3], 64))


def _setup_fp6_01(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("a", st.regs[1], bv64(192), writable=False),
        MemRegion("b0", st.regs[2], bv64(64), writable=False),
        MemRegion("b1", st.regs[3], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 192))
    st.path_conds.append(_disjoint(st.regs[0], 192, st.regs[2], 64))
    st.path_conds.append(_disjoint(st.regs[0], 192, st.regs[3], 64))


def _uf_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bn254_fp_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bcfm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bcfm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bcfm_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 32)
        b = load_le(st.mem, st.regs[2], 32)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP_MUL(a, b), 32)
        clobber_caller_saved(st, f"bcfm_{st.steps}")
        return
    fp2_bin = {
        "mako_bn254_fp2_add": _UF_FP2_ADD,
        "mako_bn254_fp2_sub": _UF_FP2_SUB,
        "mako_bn254_fp2_mul": _UF_FP2_MUL,
        "mako_bn254_fp2_3a_sub_2b": _UF_3A_SUB_2B,
        "mako_bn254_fp2_3a_add_2b": _UF_3A_ADD_2B,
    }
    if target in fp2_bin:
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bcf2b_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"bcf2b_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"bcf2b_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 64)
        b = load_le(st.mem, st.regs[2], 64)
        st.mem = _store_ov(st.mem, st.regs[0], fp2_bin[target](a, b), 64)
        clobber_caller_saved(st, f"bcf2b_{st.steps}")
        return
    fp2_un = {"mako_bn254_fp2_sqr": _UF_FP2_SQR, "mako_bn254_fp2_mul_xi": _UF_FP2_XI}
    if target in fp2_un:
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bcf2u_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"bcf2u_a_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 64)
        st.mem = _store_ov(st.mem, st.regs[0], fp2_un[target](a), 64)
        clobber_caller_saved(st, f"bcf2u_{st.steps}")
        return
    if target == "mako_bn254_fp4_sqr":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bcf4_r0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"bcf4_r1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"bcf4_x_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"bcf4_y_0x{st.pc:x}")
        x = load_le(st.mem, st.regs[2], 64)
        y = load_le(st.mem, st.regs[3], 64)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP4_R0(x, y), 64)
        st.mem = _store_ov(st.mem, st.regs[1], _UF_FP4_R1(x, y), 64)
        clobber_caller_saved(st, f"bcf4_{st.steps}")
        return
    fp6_bin = {
        "mako_bn254_fp6_add": _UF_FP6_ADD,
        "mako_bn254_fp6_sub": _UF_FP6_SUB,
        "mako_bn254_fp6_mul_karatsuba": _UF_FP6_MUL,
    }
    if target in fp6_bin:
        check_mem_access(st, st.regs[0], 192, True, obligations, f"bcf6b_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"bcf6b_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 192, False, obligations, f"bcf6b_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 192)
        b = load_le(st.mem, st.regs[2], 192)
        st.mem = _store_ov(st.mem, st.regs[0], fp6_bin[target](a, b), 192)
        clobber_caller_saved(st, f"bcf6b_{st.steps}")
        return
    if target == "mako_bn254_fp6_mul_v":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"bcf6v_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"bcf6v_a_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 192)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP6_MV(a), 192)
        clobber_caller_saved(st, f"bcf6v_{st.steps}")
        return
    if target == "mako_bn254_fp2_sum_mul":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bcsm_d_0x{st.pc:x}")
        for i in range(1, 5):
            check_mem_access(st, st.regs[i], 64, False, obligations, f"bcsm_{i}_0x{st.pc:x}")
        a0 = load_le(st.mem, st.regs[1], 64)
        a1 = load_le(st.mem, st.regs[2], 64)
        b0 = load_le(st.mem, st.regs[3], 64)
        b1 = load_le(st.mem, st.regs[4], 64)
        res = _UF_FP2_MUL(_UF_FP2_ADD(a0, a1), _UF_FP2_ADD(b0, b1))
        st.mem = _store_ov(st.mem, st.regs[0], res, 64)
        clobber_caller_saved(st, f"bcsm_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254_cyc UF handler")


def _flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    sz2 = {
        "mako_bn254_fp2_neg": 64,
        "mako_bn254_fp2_conj": 64,
        "mako_bn254_fp6_mul_v": 192,
        "mako_bn254_fp12_conj": 384,
        "mako_bn254_fp12_cyclotomic_sqr": 384,
    }
    sz3 = {
        "mako_bn254_fp_add": 32,
        "mako_bn254_fp2_mul": 64,
        "mako_bn254_fp6_add": 192,
        "mako_bn254_fp6_sub": 192,
        "mako_bn254_fp12_mul": 384,
    }
    if target in sz2:
        sz = sz2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bfl2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bfl2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"bfl2_{st.steps}")
        return
    if target in sz3:
        sz = sz3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bfl3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bfl3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"bfl3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bfl3_{st.steps}")
        return
    if target == "mako_bn254_fp2_mul_fp":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bflmf_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"bflmf_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bflmf_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bflmf_{st.steps}")
        return
    if target == "mako_bn254_fp6_mul_by_01":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"bfl01_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"bfl01_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"bfl01_b0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"bfl01_b1_0x{st.pc:x}")
        clobber_caller_saved(st, f"bfl01_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 64
        check_mem_access(st, st.regs[0], nb, True, obligations, f"bflcp_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"bflcp_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bflcp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254_cyc flow handler")


# --- Algebraic UF functional proofs ---

register_spec(ProofSpec(
    name="mako_bn254_fp2_mul_fp",
    setup=_setup_fp2_mul_fp,
    call_handler=_uf_handler,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0], 32)
        == _UF_FP_MUL(load_le(e.mem, e.regs[1], 32), load_le(e.mem, e.regs[2], 32)),
        load_le(r.mem, e.regs[0] + bv64(32), 32)
        == _UF_FP_MUL(load_le(e.mem, e.regs[1] + bv64(32), 32), load_le(e.mem, e.regs[2], 32)),
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp2_sum_mul",
    stack_limit=256,
    setup=_setup_sum_mul,
    call_handler=_uf_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 64) == _UF_FP2_MUL(
        _UF_FP2_ADD(load_le(e.mem, e.regs[1], 64), load_le(e.mem, e.regs[2], 64)),
        _UF_FP2_ADD(load_le(e.mem, e.regs[3], 64), load_le(e.mem, e.regs[4], 64)),
    ),
))


def _post_fp6_karatsuba(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_le(e.mem, e.regs[1], 64)
    a1 = load_le(e.mem, e.regs[1] + bv64(64), 64)
    a2 = load_le(e.mem, e.regs[1] + bv64(128), 64)
    b0 = load_le(e.mem, e.regs[2], 64)
    b1 = load_le(e.mem, e.regs[2] + bv64(64), 64)
    b2 = load_le(e.mem, e.regs[2] + bv64(128), 64)
    t0 = _UF_FP2_MUL(a0, b0)
    t1 = _UF_FP2_MUL(a1, b1)
    t2 = _UF_FP2_MUL(a2, b2)
    s12 = _UF_FP2_SUB(_UF_FP2_SUB(_UF_FP2_MUL(_UF_FP2_ADD(a1, a2), _UF_FP2_ADD(b1, b2)), t1), t2)
    s01 = _UF_FP2_SUB(_UF_FP2_SUB(_UF_FP2_MUL(_UF_FP2_ADD(a0, a1), _UF_FP2_ADD(b0, b1)), t0), t1)
    s02 = _UF_FP2_SUB(_UF_FP2_SUB(_UF_FP2_MUL(_UF_FP2_ADD(a0, a2), _UF_FP2_ADD(b0, b2)), t0), t2)
    return z3.And(
        load_le(r.mem, e.regs[0], 64) == _UF_FP2_ADD(t0, _UF_FP2_XI(s12)),
        load_le(r.mem, e.regs[0] + bv64(64), 64) == _UF_FP2_ADD(s01, _UF_FP2_XI(t2)),
        load_le(r.mem, e.regs[0] + bv64(128), 64) == _UF_FP2_ADD(s02, t1),
    )


register_spec(ProofSpec(
    name="mako_bn254_fp6_mul_karatsuba",
    stack_limit=448,
    setup=_setup_rw3(192),
    call_handler=_uf_handler,
    postcond=_post_fp6_karatsuba,
))


def _post_fp6_01(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_le(e.mem, e.regs[1], 64)
    a1 = load_le(e.mem, e.regs[1] + bv64(64), 64)
    a2 = load_le(e.mem, e.regs[1] + bv64(128), 64)
    b0 = load_le(e.mem, e.regs[2], 64)
    b1 = load_le(e.mem, e.regs[3], 64)
    t0 = _UF_FP2_MUL(a0, b0)
    t1 = _UF_FP2_MUL(a1, b1)
    t2 = _UF_FP2_XI(_UF_FP2_MUL(a2, b1))
    t3 = _UF_FP2_MUL(a2, b0)
    t4 = _UF_FP2_MUL(_UF_FP2_ADD(a0, a1), _UF_FP2_ADD(b0, b1))
    return z3.And(
        load_le(r.mem, e.regs[0], 64) == _UF_FP2_ADD(t0, t2),
        load_le(r.mem, e.regs[0] + bv64(64), 64) == _UF_FP2_SUB(_UF_FP2_SUB(t4, t0), t1),
        load_le(r.mem, e.regs[0] + bv64(128), 64) == _UF_FP2_ADD(t3, t1),
    )


register_spec(ProofSpec(
    name="mako_bn254_fp6_mul_by_01",
    stack_limit=448,
    setup=_setup_fp6_01,
    call_handler=_uf_handler,
    postcond=_post_fp6_01,
))


def _post_sqr_complex(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_le(e.mem, e.regs[1], 192)
    a1 = load_le(e.mem, e.regs[1] + bv64(192), 192)
    ab = _UF_FP6_MUL(a0, a1)
    prod = _UF_FP6_MUL(_UF_FP6_ADD(a0, a1), _UF_FP6_ADD(a0, _UF_FP6_MV(a1)))
    return z3.And(
        load_le(r.mem, e.regs[0], 192) == _UF_FP6_SUB(_UF_FP6_SUB(prod, ab), _UF_FP6_MV(ab)),
        load_le(r.mem, e.regs[0] + bv64(192), 192) == _UF_FP6_ADD(ab, ab),
    )


register_spec(ProofSpec(
    name="mako_bn254_fp12_sqr_complex",
    stack_limit=672,
    setup=_setup_rw2(384),
    call_handler=_uf_handler,
    postcond=_post_sqr_complex,
))


def _post_fp4_sqr(e: SymState, r: SymState) -> z3.BoolRef:
    x = load_le(e.mem, e.regs[2], 64)
    y = load_le(e.mem, e.regs[3], 64)
    t0 = _UF_FP2_SQR(x)
    t1 = _UF_FP2_SQR(y)
    t2 = _UF_FP2_SQR(_UF_FP2_ADD(x, y))
    return z3.And(
        load_le(r.mem, e.regs[0], 64) == _UF_FP2_ADD(t0, _UF_FP2_XI(t1)),
        load_le(r.mem, e.regs[1], 64) == _UF_FP2_SUB(_UF_FP2_SUB(t2, t0), t1),
    )


register_spec(ProofSpec(
    name="mako_bn254_fp4_sqr",
    stack_limit=304,
    setup=_setup_fp4_sqr,
    call_handler=_uf_handler,
    postcond=_post_fp4_sqr,
))

register_spec(ProofSpec(
    name="mako_bn254_fp2_3a_sub_2b",
    stack_limit=176,
    setup=_setup_rw3(64),
    call_handler=_uf_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 64) == _UF_FP2_ADD(
        _UF_FP2_ADD(
            _UF_FP2_SUB(load_le(e.mem, e.regs[1], 64), load_le(e.mem, e.regs[2], 64)),
            _UF_FP2_SUB(load_le(e.mem, e.regs[1], 64), load_le(e.mem, e.regs[2], 64)),
        ),
        load_le(e.mem, e.regs[1], 64),
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp2_3a_add_2b",
    stack_limit=176,
    setup=_setup_rw3(64),
    call_handler=_uf_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 64) == _UF_FP2_ADD(
        _UF_FP2_ADD(
            _UF_FP2_ADD(load_le(e.mem, e.regs[1], 64), load_le(e.mem, e.regs[2], 64)),
            _UF_FP2_ADD(load_le(e.mem, e.regs[1], 64), load_le(e.mem, e.regs[2], 64)),
        ),
        load_le(e.mem, e.regs[1], 64),
    ),
))


def _post_cyclotomic_sqr(e: SymState, r: SymState) -> z3.BoolRef:
    a00 = load_le(e.mem, e.regs[1], 64)
    a01 = load_le(e.mem, e.regs[1] + bv64(64), 64)
    a02 = load_le(e.mem, e.regs[1] + bv64(128), 64)
    a10 = load_le(e.mem, e.regs[1] + bv64(192), 64)
    a11 = load_le(e.mem, e.regs[1] + bv64(256), 64)
    a12 = load_le(e.mem, e.regs[1] + bv64(320), 64)
    return z3.And(
        load_le(r.mem, e.regs[0], 64) == _UF_3A_SUB_2B(_UF_FP4_R0(a00, a11), a00),
        load_le(r.mem, e.regs[0] + bv64(64), 64) == _UF_3A_SUB_2B(_UF_FP4_R0(a10, a02), a01),
        load_le(r.mem, e.regs[0] + bv64(128), 64) == _UF_3A_SUB_2B(_UF_FP4_R0(a01, a12), a02),
        load_le(r.mem, e.regs[0] + bv64(192), 64)
        == _UF_3A_ADD_2B(_UF_FP2_XI(_UF_FP4_R1(a01, a12)), a10),
        load_le(r.mem, e.regs[0] + bv64(256), 64) == _UF_3A_ADD_2B(_UF_FP4_R1(a00, a11), a11),
        load_le(r.mem, e.regs[0] + bv64(320), 64) == _UF_3A_ADD_2B(_UF_FP4_R1(a10, a02), a12),
    )


register_spec(ProofSpec(
    name="mako_bn254_fp12_cyclotomic_sqr",
    stack_limit=352,
    setup=_setup_rw2(384),
    call_handler=_uf_handler,
    postcond=_post_cyclotomic_sqr,
))


# --- NAF cyclotomic pow_u, direct Frobenius p^2 / p^3, and sparse 034 mul ---

def _pow_u_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(1216)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[22], bv64(62)),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
    )


register_spec(ProofSpec(
    name="mako_bn254_fp12_pow_u_cyc",
    stack_limit=1280,
    setup=_setup_rw2(384),
    call_handler=_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lbn_puc_loop",
            invariant=_pow_u_inv,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 9, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp12_frob_p2",
    stack_limit=128,
    setup=_setup_rw2(384),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_fp12_frob_p3",
    stack_limit=128,
    setup=_setup_rw2(384),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_fp12_mul_by_034",
    stack_limit=768,
    setup=_setup_rw3(384),
    call_handler=_flow_handler,
))
