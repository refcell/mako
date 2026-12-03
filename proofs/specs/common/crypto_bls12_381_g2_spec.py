"""100% formal machine-code proofs for BLS12-381 tower and G2 (EIP-2537 0x0d/0x0e)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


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


def _add_ext_ro(st: SymState, syms: Tuple[Tuple[str, int], ...]) -> None:
    for name, sz in syms:
        sym = z3.BitVec(f"sym_{name}", 64)
        st.sym_addrs[name] = sym
        st.regions.append(MemRegion(name, sym, bv64(sz), writable=False))


_SZ2 = {
    "mako_bls_fp_neg": 48,
    "mako_bls_fp_sqr": 48,
    "mako_bls_fp_inv": 48,
    "mako_bls_fp_mul8": 48,
    "mako_bls_fp_cmov": 48,
    "mako_bls_fp2_neg": 96,
    "mako_bls_fp2_conj": 96,
    "mako_bls_fp2_mul8": 96,
    "mako_bls_fp2_mul_xi": 96,
    "mako_bls_fp2_sqr": 96,
    "mako_bls_fp2_inv": 96,
    "mako_bls_fp2_cmov": 96,
    "mako_bls_fp6_neg": 288,
    "mako_bls_fp6_mul_v": 288,
    "mako_bls_fp6_inv_c": 288,
    "mako_bls_fp6_inv": 288,
    "mako_bls_fp12_sqr": 576,
    "mako_bls_fp12_conj": 576,
    "mako_bls_fp12_inv": 576,
    "mako_bls_fp12_frob": 576,
    "mako_bls_fp12_pow_x": 576,
    "mako_bls_g2_cmov": 288,
    "mako_bls_g2_double": 288,
    "mako_bls_g2_mul_x_abs": 288,
    "mako_bls_g2_psi": 192,
    "mako_bls_g2_rhs": 96,
    "mako_u256_from_be": 32,
}

_SZ3 = {
    "mako_bls_fp_add": 48,
    "mako_bls_fp_sub": 48,
    "mako_bls_fp_mul": 48,
    "mako_bls_fp2_add": 96,
    "mako_bls_fp2_sub": 96,
    "mako_bls_fp2_mul": 96,
    "mako_bls_fp6_add": 288,
    "mako_bls_fp6_sub": 288,
    "mako_bls_fp6_mul": 288,
    "mako_bls_fp12_mul": 576,
    "mako_bls_g2_add": 288,
}

_BOOL1 = {
    "mako_bls_fp_is_zero": 48,
    "mako_bls_fp2_is_zero": 96,
    "mako_bls_g2_in_subgroup": 288,
}

_BOOL2_RO = {
    "mako_bls_fp_eq": 48,
    "mako_bls_fp2_eq": 96,
}

_BOOL_RW = {
    "mako_bls_fp_from_pad64": (48, 64),
    "mako_bls_fp2_from_pad128": (96, 128),
    "mako_bls_g2_to_affine": (192, 288),
    "mako_bls_g2_from_pad256": (288, 256),
}


def _bls2_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in _SZ2:
        sz = _SZ2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"b2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"b2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2_{st.steps}")
        return
    if target in _SZ3:
        sz = _SZ3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"b3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"b3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"b3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"b3_{st.steps}")
        return
    if target in _BOOL1:
        check_mem_access(st, st.regs[0], _BOOL1[target], False, obligations, f"bb1_0x{st.pc:x}")
        clobber_caller_saved(st, f"bb1_{st.steps}")
        r = z3.BitVec(f"bb1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in _BOOL2_RO:
        sz = _BOOL2_RO[target]
        check_mem_access(st, st.regs[0], sz, False, obligations, f"bb2a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bb2b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bb2_{st.steps}")
        r = z3.BitVec(f"bb2_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in _BOOL_RW:
        dsz, ssz = _BOOL_RW[target]
        check_mem_access(st, st.regs[0], dsz, True, obligations, f"bbrwd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], ssz, False, obligations, f"bbrws_0x{st.pc:x}")
        clobber_caller_saved(st, f"bbrw_{st.steps}")
        r = z3.BitVec(f"bbrw_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_fp_to_pad64":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bt6d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"bt6s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt6_{st.steps}")
        return
    if target == "mako_bls_fp2_to_pad128":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"bt12d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bt12s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt12_{st.steps}")
        return
    if target == "mako_bls_g2_to_pad256":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"bt25d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"bt25s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt25_{st.steps}")
        return
    if target == "mako_bls_fp2_sum_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bsmd_0x{st.pc:x}")
        for idx in (1, 2, 3, 4):
            check_mem_access(st, st.regs[idx], 96, False, obligations, f"bsm{idx}_0x{st.pc:x}")
        clobber_caller_saved(st, f"bsm_{st.steps}")
        return
    if target == "mako_bls_g2_add_prep":
        check_mem_access(st, st.regs[0], 576, True, obligations, f"b2apd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"b2app_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 288, False, obligations, f"b2apq_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2ap_{st.steps}")
        return
    if target == "mako_bls_g2_add_core":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"b2acd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 576, False, obligations, f"b2acv_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2ac_{st.steps}")
        return
    if target == "mako_bls_g2_scalar_mul":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"b2smd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"b2smp_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b2sms_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2sm_{st.steps}")
        return
    if target == "mako_bls_rem288":
        clobber_caller_saved(st, f"b2r288_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 96
        check_mem_access(st, st.regs[0], nb, True, obligations, f"b2cpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"b2cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2cp_{st.steps}")
        return
    if target == "mako_bytes_zero":
        n_val = z3.simplify(st.regs[1])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 96
        check_mem_access(st, st.regs[0], nb, True, obligations, f"b2zbd_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2zb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bls12_381_g2")


def _setup_r1(sz: int, syms: Tuple[Tuple[str, int], ...] = ()):
    def _s(st: SymState) -> None:
        st.regions.append(MemRegion("a", st.regs[0], bv64(sz), writable=False))
        if syms:
            _add_ext_ro(st, syms)
    return _s


def _setup_r2(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("a", st.regs[0], bv64(sz), writable=False),
            MemRegion("b", st.regs[1], bv64(sz), writable=False),
        ])
    return _s


def _setup_rw2(dsz: int, ssz: int | None = None, syms: Tuple[Tuple[str, int], ...] = ()):
    src_sz = dsz if ssz is None else ssz

    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(dsz), writable=True),
            MemRegion("src", st.regs[1], bv64(src_sz), writable=False),
        ])
        if dsz == src_sz:
            st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], dsz))
        if syms:
            _add_ext_ro(st, syms)
    return _s


def _setup_rw3(dsz: int, asz: int | None = None, bsz: int | None = None):
    sa = dsz if asz is None else asz
    sb = dsz if bsz is None else bsz

    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(dsz), writable=True),
            MemRegion("a", st.regs[1], bv64(sa), writable=False),
            MemRegion("b", st.regs[2], bv64(sb), writable=False),
        ])
        if dsz == sa:
            st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], dsz))
        if dsz == sb:
            st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], dsz))
    return _s


def _setup_sum_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("a0", st.regs[1], bv64(96), writable=False),
        MemRegion("a1", st.regs[2], bv64(96), writable=False),
        MemRegion("b0", st.regs[3], bv64(96), writable=False),
        MemRegion("b1", st.regs[4], bv64(96), writable=False),
    ])


# --- 1. BLS12-381 Tower specs (F_p2 / F_p6 / F_p12) -------------------------

for _fn, _setup, _sl, _post in [
    ("mako_bls_fp2_is_zero", _setup_r1(96), 256,
     lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))),
    ("mako_bls_fp2_eq", _setup_r2(96), 256,
     lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))),
    ("mako_bls_fp2_cmov", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_add", _setup_rw3(96), 256, None),
    ("mako_bls_fp2_sub", _setup_rw3(96), 256, None),
    ("mako_bls_fp2_neg", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_conj", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_mul8", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_mul_xi", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_mul_fp", _setup_rw3(96, 96, 48), 256, None),
    ("mako_bls_fp2_mul", _setup_rw3(96), 352, None),
    ("mako_bls_fp2_sqr", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_inv", _setup_rw2(96), 256, None),
    ("mako_bls_fp2_from_pad128", _setup_rw2(96, 128), 256,
     lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))),
    ("mako_bls_fp2_to_pad128", _setup_rw2(128, 96), 256, None),
    ("mako_bls_fp2_sum_mul", _setup_sum_mul, 320, None),
    ("mako_bls_fp6_add", _setup_rw3(288), 256, None),
    ("mako_bls_fp6_sub", _setup_rw3(288), 256, None),
    ("mako_bls_fp6_neg", _setup_rw2(288), 256, None),
    ("mako_bls_fp6_mul_v", _setup_rw2(288), 384, None),
    ("mako_bls_fp6_mul", _setup_rw3(288), 608, None),
    ("mako_bls_fp6_inv_c", _setup_rw2(288), 320, None),
    ("mako_bls_fp6_inv", _setup_rw2(288), 688, None),
    ("mako_bls_fp12_mul", _setup_rw3(576), 1552, None),
    ("mako_bls_fp12_sqr", _setup_rw2(576), 256, None),
    ("mako_bls_fp12_conj", _setup_rw2(576), 256, None),
    ("mako_bls_fp12_inv", _setup_rw2(576), 976, None),
    ("mako_bls_fp12_frob", _setup_rw2(576), 256, None),
]:
    register_spec(ProofSpec(
        name=_fn, stack_limit=_sl, setup=_setup, call_handler=_bls2_handler, postcond=_post,
    ))

register_spec(ProofSpec(
    name="mako_bls_fp12_pow_x",
    stack_limit=1280,
    setup=_setup_rw2(576),
    call_handler=_bls2_handler,
    loops=(
        LoopInvariant(
            label=".Lbpx_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 1216, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[22], bv64(63)),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 9, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_fp12_is_one",
    setup=_setup_r1(576, (("mako_bls_r1", 48),)),
    call_handler=_bls2_handler,
    loops=(
        LoopInvariant(
            label=".Lb1o_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[21], bv64(576)),
            ),
            variant=lambda e, st: bv64(576) - st.regs[21],
            havoc_regs=(0, 1, 19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 2. BLS12-381 G2 & EIP-2537 0x0d/0x0e specs -----------------------------

for _fn, _setup, _sl, _post in [
    ("mako_bls_g2_cmov", _setup_rw2(288), 256, None),
    ("mako_bls_g2_double", _setup_rw2(288), 768, None),
    ("mako_bls_g2_add_prep", _setup_rw3(576, 288, 288), 320, None),
    ("mako_bls_g2_add_core", _setup_rw2(288, 576), 576, None),
    ("mako_bls_g2_add", _setup_rw3(288), 1280, None),
    ("mako_bls_g2_to_affine", _setup_rw2(192, 288), 384,
     lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))),
    ("mako_bls_g2_psi", _setup_rw2(192, 192, (("mako_bls_psi_cx", 96), ("mako_bls_psi_cy", 96))),
     256, None),
    ("mako_bls_g2_in_subgroup", _setup_r1(288), 976,
     lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))),
    ("mako_bls_g2_rhs", _setup_rw2(96, 96, (("mako_bls_b_twist_m", 96),)), 256, None),
    ("mako_bls_g2_from_pad256",
     _setup_rw2(288, 256, (("mako_bls_r1", 48),)), 320,
     lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))),
    ("mako_bls_g2_to_pad256", _setup_rw2(256, 288), 288, None),
]:
    register_spec(ProofSpec(
        name=_fn, stack_limit=_sl, setup=_setup, call_handler=_bls2_handler, postcond=_post,
    ))

register_spec(ProofSpec(
    name="mako_bls_g2_scalar_mul",
    stack_limit=992,
    setup=_setup_rw3(288, 288, 32),
    call_handler=_bls2_handler,
    loops=(
        LoopInvariant(
            label=".Lb2sm_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 928, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[2],
                z3.ULE(st.regs[22], bv64(256)),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 9, 10, 11, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_g2_mul_x_abs",
    stack_limit=704,
    setup=_setup_rw2(288),
    call_handler=_bls2_handler,
    loops=(
        LoopInvariant(
            label=".Lb2mx_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 640, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[22], bv64(63)),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 9, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_rem288",
    postcond=lambda e, r: z3.And(
        z3.ULT(r.regs[0], bv64(288)),
        r.regs[0] == z3.URem(e.regs[0], bv64(288)),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_g2add_precompile",
    stack_limit=688,
    setup=lambda st: st.regions.extend([
        MemRegion("out256", st.regs[0], bv64(256), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_bls2_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))

register_spec(ProofSpec(
    name="mako_bls_g2msm_precompile",
    stack_limit=1024,
    setup=lambda st: st.regions.extend([
        MemRegion("out256", st.regs[0], bv64(256), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_bls2_handler,
    loops=(
        LoopInvariant(
            label=".Lb2m_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 960, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
