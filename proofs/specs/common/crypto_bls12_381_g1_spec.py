"""100% formal machine-code proofs for src/common/crypto/bls12_381_{fp,g1}.S (EIP-2537)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BLS_N0INV = 0x89F3FFFCFFFCFFFD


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


def _add_ext_ro(st: SymState, syms: Tuple[Tuple[str, int], ...]) -> None:
    for name, sz in syms:
        sym = z3.BitVec(f"sym_{name}", 64)
        st.sym_addrs[name] = sym
        st.regions.append(MemRegion(name, sym, bv64(sz), writable=False))


def _bls_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    sz2 = {
        "mako_u256_from_be": 32,
        "mako_bls_fp_neg": 48, "mako_bls_fp_sqr": 48, "mako_bls_fp_to_mont": 48,
        "mako_bls_fp_from_mont": 48, "mako_bls_fp_mul8": 48, "mako_bls_fp_inv": 48,
        "mako_bls_g1_rhs": 48,
        "mako_bls_fp_cmov": 48,
        "mako_bls_g1_cmov": 144, "mako_bls_g1_double": 144,
    }
    sz3 = {
        "mako_bls_fp_add": 48, "mako_bls_fp_sub": 48, "mako_bls_fp_mul": 48,
        "mako_bls_g1_add": 144,
    }
    if target in sz2:
        sz = sz2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bl2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bl2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"bl2_{st.steps}")
        return
    if target in sz3:
        sz = sz3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bl3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bl3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"bl3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bl3_{st.steps}")
        return
    if target == "mako_mont6_mul":
        obligations.append((
            f"blmm_0x{st.pc:x}",
            z3.Implies(pcond, st.regs[4] == bv64(BLS_N0INV)),
        ))
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blmmd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blmma_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"blmmb_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 48, False, obligations, f"blmmm_0x{st.pc:x}")
        clobber_caller_saved(st, f"blmm_{st.steps}")
        return
    if target == "mako_mont6_sqr":
        obligations.append((
            f"blms_0x{st.pc:x}",
            z3.Implies(pcond, st.regs[3] == bv64(BLS_N0INV)),
        ))
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blmsd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blmsa_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"blmsm_0x{st.pc:x}")
        clobber_caller_saved(st, f"blms_{st.steps}")
        return
    if target == "mako_bigint_sub":
        obligations.append((f"blbs_n_0x{st.pc:x}", z3.Implies(pcond, st.regs[3] == bv64(6))))
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blbsd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blbsa_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"blbsb_0x{st.pc:x}")
        clobber_caller_saved(st, f"blbs_{st.steps}")
        r = z3.BitVec(f"blbs_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bigint_cmp":
        obligations.append((f"blbc_n_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == bv64(6))))
        check_mem_access(st, st.regs[0], 48, False, obligations, f"blbca_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blbcb_0x{st.pc:x}")
        clobber_caller_saved(st, f"blbc_{st.steps}")
        return
    if target == "mako_bigint_from_be":
        obligations.append((
            f"blfb_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[1] == bv64(6), st.regs[3] == bv64(48))),
        ))
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blfbd_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"blfbs_0x{st.pc:x}")
        clobber_caller_saved(st, f"blfb_{st.steps}")
        return
    if target == "mako_bigint_to_be":
        obligations.append((
            f"bltb_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[1] == bv64(48), st.regs[3] == bv64(6))),
        ))
        check_mem_access(st, st.regs[0], 48, True, obligations, f"bltbd_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"bltbs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bltb_{st.steps}")
        return
    if target == "mako_bls_fp_pow_bits":
        obligations.append((
            f"blpw_n_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[3], bv64(384))),
        ))
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blpwd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blpwa_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"blpwe_0x{st.pc:x}")
        clobber_caller_saved(st, f"blpw_{st.steps}")
        return
    if target in ("mako_bls_fp_is_zero", "mako_bls_fp_is_canonical"):
        check_mem_access(st, st.regs[0], 48, False, obligations, f"blp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"blp1_{st.steps}")
        r = z3.BitVec(f"blp1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_fp_eq":
        check_mem_access(st, st.regs[0], 48, False, obligations, f"bleqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"bleqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bleq_{st.steps}")
        r = z3.BitVec(f"bleq_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_fp_sqrt":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blsqd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blsqa_0x{st.pc:x}")
        clobber_caller_saved(st, f"blsq_{st.steps}")
        r = z3.BitVec(f"blsq_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_fp_from_pad64":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"blp6d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"blp6s_0x{st.pc:x}")
        clobber_caller_saved(st, f"blp6_{st.steps}")
        r = z3.BitVec(f"blp6_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_fp_to_pad64":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"blt6d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"blt6s_0x{st.pc:x}")
        clobber_caller_saved(st, f"blt6_{st.steps}")
        return
    if target == "mako_bls_g1_add_prep":
        check_mem_access(st, st.regs[0], 288, True, obligations, f"blapd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 144, False, obligations, f"blapp_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 144, False, obligations, f"blapq_0x{st.pc:x}")
        clobber_caller_saved(st, f"blap_{st.steps}")
        return
    if target == "mako_bls_g1_add_core":
        check_mem_access(st, st.regs[0], 144, True, obligations, f"blacd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 288, False, obligations, f"blacv_0x{st.pc:x}")
        clobber_caller_saved(st, f"blac_{st.steps}")
        return
    if target == "mako_bls_g1_to_affine":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"blafd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 144, False, obligations, f"blafp_0x{st.pc:x}")
        clobber_caller_saved(st, f"blaf_{st.steps}")
        r = z3.BitVec(f"blaf_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1_scalar_mul":
        check_mem_access(st, st.regs[0], 144, True, obligations, f"blsmd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"blsmk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 144, False, obligations, f"blsmb_0x{st.pc:x}")
        clobber_caller_saved(st, f"blsm_{st.steps}")
        return
    if target == "mako_bls_g1_in_subgroup":
        check_mem_access(st, st.regs[0], 144, False, obligations, f"blsg_0x{st.pc:x}")
        clobber_caller_saved(st, f"blsg_{st.steps}")
        r = z3.BitVec(f"blsg_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1_in_subgroup_fast":
        check_mem_access(st, st.regs[0], 144, False, obligations, f"blsgf_0x{st.pc:x}")
        clobber_caller_saved(st, f"blsgf_{st.steps}")
        r = z3.BitVec(f"blsgf_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1msm_pippenger":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"blmpp_0x{st.pc:x}")
        clobber_caller_saved(st, f"blmpp_{st.steps}")
        r = z3.BitVec(f"blmpp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(-15)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1_from_pad128":
        check_mem_access(st, st.regs[0], 144, True, obligations, f"blf1d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"blf1s_0x{st.pc:x}")
        clobber_caller_saved(st, f"blf1_{st.steps}")
        r = z3.BitVec(f"blf1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1_to_pad128":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"blt1d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 144, False, obligations, f"blt1s_0x{st.pc:x}")
        clobber_caller_saved(st, f"blt1_{st.steps}")
        return
    if target == "mako_bls_rem160":
        clobber_caller_saved(st, f"blr160_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 48
        check_mem_access(st, st.regs[0], nb, True, obligations, f"blcpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"blcps_0x{st.pc:x}")
        clobber_caller_saved(st, f"blcp_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        obligations.append((f"blzbn_0x{st.pc:x}", z3.Implies(pcond, st.regs[1] == bv64(128))))
        check_mem_access(st, st.regs[0], 128, True, obligations, f"blzb_0x{st.pc:x}")
        clobber_caller_saved(st, f"blzb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bls12_381")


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


# --- 1. BLS12-381 F_p specs -------------------------------------------------

register_spec(ProofSpec(
    name="mako_bls_fp_is_zero",
    setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(48), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(load_le(e.mem, e.regs[0], 48) == z3.BitVecVal(0, 384), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_fp_eq",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], bv64(48), writable=False),
        MemRegion("b", st.regs[1], bv64(48), writable=False),
    ]),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            load_le(e.mem, e.regs[0], 48) == load_le(e.mem, e.regs[1], 48), bv64(1), bv64(0)
        ),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_fp_is_canonical",
    setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(48), writable=False)),
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_fp_cmov",
    setup=_setup_rw2(48),
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 48) == z3.If(
        e.regs[2] != bv64(0), load_le(e.mem, e.regs[1], 48), load_le(e.mem, e.regs[0], 48)
    ),
))

register_spec(ProofSpec(name="mako_bls_fp_add", setup=_setup_rw3(48)))
register_spec(ProofSpec(name="mako_bls_fp_sub", setup=_setup_rw3(48)))
register_spec(ProofSpec(name="mako_bls_fp_neg", setup=_setup_rw2(48)))
register_spec(ProofSpec(name="mako_bls_fp_mul", setup=_setup_rw3(48), call_handler=_bls_handler))

for _fn in ("mako_bls_fp_sqr", "mako_bls_fp_to_mont", "mako_bls_fp_from_mont",
            "mako_bls_fp_mul8", "mako_bls_fp_inv"):
    register_spec(ProofSpec(name=_fn, setup=_setup_rw2(48), call_handler=_bls_handler))


def _setup_pow_bits(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(48), writable=True),
        MemRegion("a", st.regs[1], bv64(48), writable=False),
        MemRegion("exp", st.regs[2], bv64(48), writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[3], bv64(384)))


register_spec(ProofSpec(
    name="mako_bls_fp_pow_bits",
    setup=_setup_pow_bits,
    call_handler=_bls_handler,
    loops=(
        LoopInvariant(
            label=".Lbls_pow_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 192, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[2],
                z3.ULE(st.regs[21], e.regs[3]),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_fp_sqrt",
    setup=_setup_rw2(48),
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_fp_from_pad64",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(48), writable=True),
        MemRegion("in64", st.regs[1], bv64(64), writable=False),
    ]),
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_fp_to_pad64",
    setup=lambda st: st.regions.extend([
        MemRegion("out64", st.regs[0], bv64(64), writable=True),
        MemRegion("src", st.regs[1], bv64(48), writable=False),
    ]),
    call_handler=_bls_handler,
))


# --- 2. BLS12-381 G1 & EIP-2537 0x0b/0x0c specs -----------------------------

register_spec(ProofSpec(name="mako_bls_g1_cmov", setup=_setup_rw2(144), call_handler=_bls_handler))
register_spec(ProofSpec(
    name="mako_bls_g1_double", stack_limit=480, setup=_setup_rw2(144), call_handler=_bls_handler
))
register_spec(ProofSpec(
    name="mako_bls_g1_add_prep",
    setup=lambda st: st.regions.extend([
        MemRegion("vars", st.regs[0], bv64(288), writable=True),
        MemRegion("p", st.regs[1], bv64(144), writable=False),
        MemRegion("q", st.regs[2], bv64(144), writable=False),
    ]),
    call_handler=_bls_handler,
))
register_spec(ProofSpec(
    name="mako_bls_g1_add_core",
    stack_limit=320,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(144), writable=True),
        MemRegion("vars", st.regs[1], bv64(288), writable=False),
    ]),
    call_handler=_bls_handler,
))
register_spec(ProofSpec(
    name="mako_bls_g1_add", stack_limit=704, setup=_setup_rw3(144), call_handler=_bls_handler
))
register_spec(ProofSpec(
    name="mako_bls_g1_to_affine",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("p", st.regs[1], bv64(144), writable=False),
    ]),
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_g1_scalar_mul",
    stack_limit=432,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(144), writable=True),
        MemRegion("k", st.regs[1], bv64(32), writable=False),
        MemRegion("base", st.regs[2], bv64(144), writable=False),
    ]),
    call_handler=_bls_handler,
    loops=(
        LoopInvariant(
            label=".Lb1sm_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 368, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[2],
                z3.ULE(st.regs[21], bv64(256)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_in_sub(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0], bv64(144), writable=False))


register_spec(ProofSpec(
    name="mako_bls_g1_in_subgroup",
    setup=_setup_in_sub,
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


register_spec(ProofSpec(
    name="mako_bls_g1_rhs",
    setup=_setup_rw2(48),
    call_handler=_bls_handler,
))



def _setup_from_pad128(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(144), writable=True),
        MemRegion("in128", st.regs[1], bv64(128), writable=False),
    ])
    _add_ext_ro(st, (("mako_bls_r1", 48),))


register_spec(ProofSpec(
    name="mako_bls_g1_from_pad128",
    setup=_setup_from_pad128,
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_g1_to_pad128",
    setup=lambda st: st.regions.extend([
        MemRegion("out128", st.regs[0], bv64(128), writable=True),
        MemRegion("p", st.regs[1], bv64(144), writable=False),
    ]),
    call_handler=_bls_handler,
))


def _setup_from_comp48(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(144), writable=True),
        MemRegion("in48", st.regs[1], bv64(48), writable=False),
    ])
    _add_ext_ro(st, (("mako_bls_r1", 48),))


register_spec(ProofSpec(
    name="mako_bls_g1_from_comp48",
    stack_limit=352,
    setup=_setup_from_comp48,
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_g1add_precompile",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("out128", st.regs[0], bv64(128), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))

register_spec(ProofSpec(
    name="mako_bls_rem160",
    postcond=lambda e, r: z3.And(
        z3.ULT(r.regs[0], bv64(160)),
        r.regs[0] == z3.URem(e.regs[0], bv64(160)),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_g1msm_precompile",
    setup=lambda st: st.regions.extend([
        MemRegion("out128", st.regs[0], bv64(128), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_bls_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
