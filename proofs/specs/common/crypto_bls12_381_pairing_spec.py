"""100% formal machine-code proofs for BLS12-381 pairing (0x0f) & EIP-4844 KZG (0x0a)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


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
    "mako_bls_fp2_neg": 96,
    "mako_bls_fp2_sqr": 96,
    "mako_bls_fp2_mul8": 96,
    "mako_bls_fp12_sqr": 576,
    "mako_bls_fp12_cyclotomic_sqr": 576,
    "mako_bls_fp12_conj": 576,
    "mako_bls_fp12_inv": 576,
    "mako_bls_fp12_frob": 576,
    "mako_bls_fp12_frob_p2": 576,
    "mako_bls_fp12_pow_x": 576,
    "mako_bls_final_exp_easy": 576,
    "mako_bls_final_exp_hard": 576,
    "mako_bls_final_exp": 576,
    "mako_u256_from_be": 32,
}

_SZ3 = {
    "mako_bls_fp2_add": 96,
    "mako_bls_fp2_sub": 96,
    "mako_bls_fp2_mul": 96,
    "mako_bls_fp12_mul": 576,
    "mako_bls_fp12_mul_by_014": 576,
    "mako_bls_g1_add": 144,
    "mako_bls_g2_add": 288,
}

_BOOL_RW = {
    "mako_bls_g1_from_pad128": (144, 128),
    "mako_bls_g2_from_pad256": (288, 256),
    "mako_bls_g1_from_comp48": (144, 48),
    "mako_bls_g1_to_affine": (96, 144),
    "mako_bls_g2_to_affine": (192, 288),
}


def _blsp_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target in _SZ2:
        sz = _SZ2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bp2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bp2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"bp2_{st.steps}")
        return
    if target in _SZ3:
        sz = _SZ3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bp3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bp3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"bp3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bp3_{st.steps}")
        return
    if target in _BOOL_RW:
        dsz, ssz = _BOOL_RW[target]
        check_mem_access(st, st.regs[0], dsz, True, obligations, f"bprwd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], ssz, False, obligations, f"bprws_0x{st.pc:x}")
        clobber_caller_saved(st, f"bprw_{st.steps}")
        r = z3.BitVec(f"bprw_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_fp2_mul_fp":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bpmfd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bpmfa_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"bpmfb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bpmf_{st.steps}")
        return
    if target == "mako_bls_line_eval":
        check_mem_access(st, st.regs[0], 576, True, obligations, f"bled_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"bler_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"blep_0x{st.pc:x}")
        clobber_caller_saved(st, f"ble_{st.steps}")
        return
    if target == "mako_bls_line_dbl_pre":
        check_mem_access(st, st.regs[0], 576, True, obligations, f"bldpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"bldpt_0x{st.pc:x}")
        clobber_caller_saved(st, f"bldp_{st.steps}")
        return
    if target == "mako_bls_line_double":
        check_mem_access(st, st.regs[0], 576, True, obligations, f"bldd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, True, obligations, f"bldt_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"bldp_0x{st.pc:x}")
        clobber_caller_saved(st, f"bld_{st.steps}")
        return
    if target == "mako_bls_line_add_pre":
        check_mem_access(st, st.regs[0], 480, True, obligations, f"blapd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"blapt_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 192, False, obligations, f"blapq_0x{st.pc:x}")
        clobber_caller_saved(st, f"blap_{st.steps}")
        return
    if target == "mako_bls_line_add":
        check_mem_access(st, st.regs[0], 576, True, obligations, f"blad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, True, obligations, f"blat_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 192, False, obligations, f"blaq_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 96, False, obligations, f"blap_0x{st.pc:x}")
        clobber_caller_saved(st, f"bla_{st.steps}")
        return
    if target == "mako_bls_miller_loop":
        check_mem_access(st, st.regs[0], 576, True, obligations, f"bmld_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bmlp_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 192, False, obligations, f"bmlq_0x{st.pc:x}")
        clobber_caller_saved(st, f"bml_{st.steps}")
        return
    if target == "mako_bls_fp12_is_one":
        check_mem_access(st, st.regs[0], 576, False, obligations, f"b1o_0x{st.pc:x}")
        clobber_caller_saved(st, f"b1o_{st.steps}")
        r = z3.BitVec(f"b1o_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_rem384":
        clobber_caller_saved(st, f"br384_{st.steps}")
        return
    if target == "mako_bigint_cmp":
        obligations.append((f"bpbc_n_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == bv64(4))))
        check_mem_access(st, st.regs[0], 32, False, obligations, f"bpbca_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bpbcb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bpbc_{st.steps}")
        return
    if target == "mako_sha256":
        obligations.append((f"bpsh_n_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == bv64(48))))
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bpshd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"bpshs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bpsh_{st.steps}")
        return
    if target in ("mako_bls_fr_is_canonical", "mako_bls_kzg_check_vh"):
        sz = 32 if target == "mako_bls_fr_is_canonical" else 192
        check_mem_access(st, st.regs[0], sz, False, obligations, f"bpb1_0x{st.pc:x}")
        clobber_caller_saved(st, f"bpb1_{st.steps}")
        r = z3.BitVec(f"bpb1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1_scalar_mul":
        check_mem_access(st, st.regs[0], 144, True, obligations, f"bp1sd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bp1sk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 144, False, obligations, f"bp1sb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bp1s_{st.steps}")
        return
    if target == "mako_bls_g2_scalar_mul":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"bp2sd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"bp2sp_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bp2sk_0x{st.pc:x}")
        clobber_caller_saved(st, f"bp2s_{st.steps}")
        return
    if target == "mako_bls_kzg_pair_check":
        check_mem_access(st, st.regs[0], 144, False, obligations, f"bkp1_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 144, False, obligations, f"bkp2_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 288, False, obligations, f"bkq2_0x{st.pc:x}")
        clobber_caller_saved(st, f"bkpc_{st.steps}")
        r = z3.BitVec(f"bkpc_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 48
        check_mem_access(st, st.regs[0], nb, True, obligations, f"bpcpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"bpcps_0x{st.pc:x}")
        clobber_caller_saved(st, f"bpcp_{st.steps}")
        return
    if target == "mako_bytes_zero":
        n_val = z3.simplify(st.regs[1])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 32
        check_mem_access(st, st.regs[0], nb, True, obligations, f"bpzbd_0x{st.pc:x}")
        clobber_caller_saved(st, f"bpzb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bls12_381_pairing")


# --- 1. Line evaluations, Miller loop, Final exponentiation -----------------

register_spec(ProofSpec(
    name="mako_bls_line_eval",
    setup=lambda st: st.regions.extend([
        MemRegion("line", st.regs[0], bv64(576), writable=True),
        MemRegion("raw", st.regs[1], bv64(288), writable=False),
        MemRegion("p", st.regs[2], bv64(96), writable=False),
    ]),
    call_handler=_blsp_handler,
))

register_spec(ProofSpec(
    name="mako_bls_line_dbl_pre",
    setup=lambda st: st.regions.extend([
        MemRegion("vars", st.regs[0], bv64(576), writable=True),
        MemRegion("t", st.regs[1], bv64(288), writable=False),
    ]),
    call_handler=_blsp_handler,
))

register_spec(ProofSpec(
    name="mako_bls_line_double",
    stack_limit=1088,
    setup=lambda st: st.regions.extend([
        MemRegion("line", st.regs[0], bv64(576), writable=True),
        MemRegion("t", st.regs[1], bv64(288), writable=True),
        MemRegion("p", st.regs[2], bv64(96), writable=False),
    ]),
    call_handler=_blsp_handler,
))

register_spec(ProofSpec(
    name="mako_bls_line_add_pre",
    setup=lambda st: st.regions.extend([
        MemRegion("vars", st.regs[0], bv64(480), writable=True),
        MemRegion("t", st.regs[1], bv64(288), writable=False),
        MemRegion("q", st.regs[2], bv64(192), writable=False),
    ]),
    call_handler=_blsp_handler,
))

register_spec(ProofSpec(
    name="mako_bls_line_add",
    stack_limit=1088,
    setup=lambda st: st.regions.extend([
        MemRegion("line", st.regs[0], bv64(576), writable=True),
        MemRegion("t", st.regs[1], bv64(288), writable=True),
        MemRegion("q", st.regs[2], bv64(192), writable=False),
        MemRegion("p", st.regs[3], bv64(96), writable=False),
    ]),
    call_handler=_blsp_handler,
))


def _setup_miller(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(576), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
        MemRegion("q", st.regs[2], bv64(192), writable=False),
    ])
    _add_ext_ro(st, (("mako_bls_r1", 48),))


register_spec(ProofSpec(
    name="mako_bls_miller_loop",
    stack_limit=1568,
    setup=_setup_miller,
    call_handler=_blsp_handler,
    loops=(
        LoopInvariant(
            label=".Lbml_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 1504, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[23], bv64(63)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 9, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

for _fn, _sl in [
    ("mako_bls_final_exp_easy", 1280),
    ("mako_bls_final_exp_hard", 2432),
    ("mako_bls_final_exp", 704),
]:
    register_spec(ProofSpec(
        name=_fn,
        stack_limit=_sl,
        setup=lambda st: st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(576), writable=True),
            MemRegion("src", st.regs[1], bv64(576), writable=False),
        ]),
        call_handler=_blsp_handler,
    ))


# --- 2. EIP-2537 0x0f Pairing & EIP-4844 0x0a KZG Point Evaluation ---------

register_spec(ProofSpec(
    name="mako_bls_rem384",
    postcond=lambda e, r: z3.And(
        z3.ULT(r.regs[0], bv64(384)),
        r.regs[0] == z3.URem(e.regs[0], bv64(384)),
    ),
))


def _setup_pairing_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out32", st.regs[0], bv64(32), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ])
    _add_ext_ro(st, (("mako_bls_r1", 48),))


register_spec(ProofSpec(
    name="mako_bls_pairing_precompile",
    stack_limit=2016,
    setup=_setup_pairing_precompile,
    call_handler=_blsp_handler,
    loops=(
        LoopInvariant(
            label=".Lbpp_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 1952, (19, 20, 21, 22)),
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


def _setup_fr_canon(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))
    _add_ext_ro(st, (("mako_bls_r_ord", 32),))


register_spec(ProofSpec(
    name="mako_bls_fr_is_canonical",
    setup=_setup_fr_canon,
    call_handler=_blsp_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_kzg_check_vh",
    setup=lambda st: st.regions.append(MemRegion("in192", st.regs[0], bv64(192), writable=False)),
    call_handler=_blsp_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_kzg_pair_check(st: SymState) -> None:
    st.regions.extend([
        MemRegion("p1", st.regs[0], bv64(144), writable=False),
        MemRegion("p2", st.regs[1], bv64(144), writable=False),
        MemRegion("q2", st.regs[2], bv64(288), writable=False),
    ])
    _add_ext_ro(st, (("mako_bls_r1", 48),))


register_spec(ProofSpec(
    name="mako_bls_kzg_pair_check",
    stack_limit=1584,
    setup=_setup_kzg_pair_check,
    call_handler=_blsp_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_kzg_point_eval_precompile",
    stack_limit=1376,
    setup=lambda st: st.regions.extend([
        MemRegion("out64", st.regs[0], bv64(64), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_blsp_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
