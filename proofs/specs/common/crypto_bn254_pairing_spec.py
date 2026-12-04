"""100% formal machine-code proofs for src/common/crypto/bn254_pairing.S (G2 + EIP-197 0x08)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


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


def _pair_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    sz2 = {
        "mako_bn254_fp_neg": 32, "mako_bn254_fp_to_mont": 32, "mako_u256_from_be": 32,
        "mako_bn254_fp2_neg": 64, "mako_bn254_fp2_conj": 64,
        "mako_bn254_fp2_sqr": 64, "mako_bn254_fp2_inv": 64,
        "mako_bn254_g2_frob_p": 128,
        "mako_bn254_fp12_sqr": 384, "mako_bn254_fp12_cyclotomic_sqr": 384,
        "mako_bn254_fp12_conj": 384, "mako_bn254_fp12_inv": 384,
        "mako_bn254_fp12_frob_p": 384, "mako_bn254_fp12_frob_p2": 384,
        "mako_bn254_fp12_frob_p3": 384,
        "mako_bn254_fp12_pow_u": 384, "mako_bn254_fp12_pow_u_cyc": 384,
        "mako_bn254_final_exp_easy": 384, "mako_bn254_final_exp_hard": 384,
        "mako_bn254_final_exp": 384,
    }
    sz3 = {
        "mako_bn254_fp_mul": 32,
        "mako_bn254_fp2_add": 64, "mako_bn254_fp2_sub": 64, "mako_bn254_fp2_mul": 64,
        "mako_bn254_fp12_mul": 384, "mako_bn254_fp12_mul_by_034": 384,
    }
    if target in sz2:
        sz = sz2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"pr2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"pr2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"pr2_{st.steps}")
        return
    if target in sz3:
        sz = sz3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"pr3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"pr3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"pr3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"pr3_{st.steps}")
        return
    if target in ("mako_u256_is_zero", "mako_bn254_fp_is_canonical"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"prp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"prp1_{st.steps}")
        r = z3.BitVec(f"prp1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_fp2_is_zero":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"prf2z_0x{st.pc:x}")
        clobber_caller_saved(st, f"prf2z_{st.steps}")
        r = z3.BitVec(f"prf2z_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_fp2_eq":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"prf2ea_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"prf2eb_0x{st.pc:x}")
        clobber_caller_saved(st, f"prf2e_{st.steps}")
        r = z3.BitVec(f"prf2e_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_fp12_is_one":
        check_mem_access(st, st.regs[0], 384, False, obligations, f"prf12o_0x{st.pc:x}")
        clobber_caller_saved(st, f"prf12o_{st.steps}")
        r = z3.BitVec(f"prf12o_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_g2_slope_dbl":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"prsd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"prst_0x{st.pc:x}")
        clobber_caller_saved(st, f"prsd_{st.steps}")
        return
    if target == "mako_bn254_g2_slope_add":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"prsa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"prsat_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"prsaq_0x{st.pc:x}")
        clobber_caller_saved(st, f"prsa_{st.steps}")
        return
    if target == "mako_bn254_g2_step_with_slope":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"prsw_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"prsw_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"prsw_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"prsw_{st.steps}")
        return
    if target == "mako_bn254_g2_line_eval":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"prle_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"prle_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"prle_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"prle_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"prle_{st.steps}")
        return
    if target == "mako_bn254_g2_line_step":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"prls_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, True, obligations, f"prls_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"prls_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"prls_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"prls_{st.steps}")
        return
    if target == "mako_bn254_g2_add_aff":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"prga_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"prga_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 128, False, obligations, f"prga_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"prga_{st.steps}")
        r = z3.BitVec(f"prga_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in ("mako_bn254_g2_in_subgroup", "mako_bn254_g2_in_subgroup_fast"):
        check_mem_access(st, st.regs[0], 128, False, obligations, f"prsg_0x{st.pc:x}")
        clobber_caller_saved(st, f"prsg_{st.steps}")
        r = z3.BitVec(f"prsg_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_g1_from_be":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"prg1d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"prg1s_0x{st.pc:x}")
        clobber_caller_saved(st, f"prg1_{st.steps}")
        r = z3.BitVec(f"prg1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_g2_from_be":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"prg2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"prg2i_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"prg2s_0x{st.pc:x}")
        clobber_caller_saved(st, f"prg2_{st.steps}")
        r = z3.BitVec(f"prg2_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in ("mako_bn254_miller_loop", "mako_bn254_miller_loop_proj"):
        check_mem_access(st, st.regs[0], 384, True, obligations, f"prml_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"prml_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"prml_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"prml_{st.steps}")
        return
    if target == "mako_bn254_fe_hard_powers":
        check_mem_access(st, st.regs[0], 1536, True, obligations, f"prhp_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, False, obligations, f"prhp_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"prhp_{st.steps}")
        return
    if target == "mako_bn254_rem192":
        clobber_caller_saved(st, f"prr192_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        obligations.append((f"przb_n_0x{st.pc:x}", z3.Implies(pcond, st.regs[1] == bv64(384))))
        check_mem_access(st, st.regs[0], 384, True, obligations, f"przb_0x{st.pc:x}")
        clobber_caller_saved(st, f"przb_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 32
        check_mem_access(st, st.regs[0], nb, True, obligations, f"prcpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"prcps_0x{st.pc:x}")
        clobber_caller_saved(st, f"prcp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254_pairing")


def _setup_rw2(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(sz), writable=True),
            MemRegion("src", st.regs[1], bv64(sz), writable=False),
        ])
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))
    return _s


def _setup_g2_frob(st: SymState) -> None:
    _setup_rw2(128)(st)
    for nm in ("mako_bn254_frob_g12", "mako_bn254_frob_g13"):
        sym = z3.BitVec(f"sym_{nm}", 64)
        st.sym_addrs[nm] = sym
        st.regions.append(MemRegion(nm, sym, bv64(64), writable=False))


register_spec(ProofSpec(
    name="mako_bn254_g2_frob_p",
    setup=_setup_g2_frob,
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_slope_dbl",
    setup=lambda st: st.regions.extend([
        MemRegion("lam", st.regs[0], bv64(64), writable=True),
        MemRegion("T", st.regs[1], bv64(128), writable=False),
    ]),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_slope_add",
    setup=lambda st: st.regions.extend([
        MemRegion("lam", st.regs[0], bv64(64), writable=True),
        MemRegion("T", st.regs[1], bv64(128), writable=False),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
    ]),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_step_with_slope",
    setup=lambda st: st.regions.extend([
        MemRegion("T", st.regs[0], bv64(128), writable=True),
        MemRegion("Q", st.regs[1], bv64(128), writable=False),
        MemRegion("lam", st.regs[2], bv64(64), writable=False),
    ]),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_line_eval",
    setup=lambda st: st.regions.extend([
        MemRegion("line", st.regs[0], bv64(384), writable=True),
        MemRegion("T", st.regs[1], bv64(128), writable=False),
        MemRegion("lam", st.regs[2], bv64(64), writable=False),
        MemRegion("Pm", st.regs[3], bv64(64), writable=False),
    ]),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_line_step",
    stack_limit=576,
    setup=lambda st: st.regions.extend([
        MemRegion("T", st.regs[0], bv64(128), writable=True),
        MemRegion("f", st.regs[1], bv64(384), writable=True),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
        MemRegion("Pm", st.regs[3], bv64(64), writable=False),
    ]),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_add_aff",
    stack_limit=320,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(128), writable=True),
        MemRegion("p", st.regs[1], bv64(128), writable=False),
        MemRegion("q", st.regs[3], bv64(128), writable=False),
    ]),
    call_handler=_pair_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bn254_g2_in_subgroup_aff",
    setup=lambda st: st.regions.append(MemRegion("Q", st.regs[0], bv64(128), writable=False)),
    call_handler=_pair_handler,
    loops=(
        LoopInvariant(
            label=".Lg2sg_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 192, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.sym_addrs["mako_bn254_r"],
                z3.ULE(st.regs[21], bv64(254)),
                z3.ULE(st.regs[22], bv64(1)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bn254_g2_in_subgroup",
    setup=lambda st: st.regions.append(MemRegion("Q", st.regs[0], bv64(128), writable=False)),
    call_handler=_pair_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_g2_from_be(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(128), writable=True),
        MemRegion("is_inf", st.regs[1], bv64(8), writable=True),
        MemRegion("in128", st.regs[2], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[1], bv64(8)))


register_spec(ProofSpec(
    name="mako_bn254_g2_from_be",
    stack_limit=384,
    setup=_setup_g2_from_be,
    call_handler=_pair_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

def _setup_miller(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(384), writable=True),
        MemRegion("Pm", st.regs[1], bv64(64), writable=False),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
    ])
    r1 = z3.BitVec("sym_mako_bn254_r1", 64)
    st.sym_addrs["mako_bn254_r1"] = r1
    st.regions.append(MemRegion("bn254_r1", r1, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_bn254_miller_loop_aff",
    stack_limit=512,
    setup=_setup_miller,
    call_handler=_pair_handler,
    loops=(
        LoopInvariant(
            label=".Lml_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 448, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[23], bv64(64)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_miller_loop",
    setup=_setup_miller,
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_final_exp_easy",
    stack_limit=864,
    setup=_setup_rw2(384),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_fe_hard_powers",
    stack_limit=2400,
    setup=lambda st: st.regions.extend([
        MemRegion("out4", st.regs[0], bv64(1536), writable=True),
        MemRegion("m", st.regs[1], bv64(384), writable=False),
    ]),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_final_exp_hard",
    stack_limit=1632,
    setup=_setup_rw2(384),
    call_handler=_pair_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_final_exp",
    setup=_setup_rw2(384),
    call_handler=_pair_handler,
))


def _setup_ecpairing(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out32", st.regs[0], bv64(32), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ])
    r1 = z3.BitVec("sym_mako_bn254_r1", 64)
    st.sym_addrs["mako_bn254_r1"] = r1
    st.regions.append(MemRegion("bn254_r1", r1, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_bn254_rem192",
    postcond=lambda e, r: z3.And(
        z3.ULT(r.regs[0], bv64(192)),
        r.regs[0] == z3.URem(e.regs[0], bv64(192)),
    ),
))


def _ecp_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 1088, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_bn254_ecpairing_precompile",
    stack_limit=1152,
    setup=_setup_ecpairing,
    call_handler=_pair_handler,
    loops=(
        LoopInvariant(
            label=".Lecp_loop",
            invariant=_ecp_inv,
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
