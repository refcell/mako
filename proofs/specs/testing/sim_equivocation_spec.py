"""100% formal machine-code proofs for src/testing/sim/equivocation_dst.S (7 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_OVERFLOW = bv64(-2)
ERR_FULL = bv64(-14)
ERR_CRYPTO = bv64(-15)

A_BASE = bv64(0x1000_0000)
B_BASE = bv64(0x2000_0000)
C_BASE = bv64(0x3000_0000)
D_BASE = bv64(0x4000_0000)
E_BASE = bv64(0x5000_0000)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    conds = [
        st.sp == e.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, st.sp + bv64(16 + 8 * i), 8) == e.regs[r])
    return z3.And(*conds)


def _eq32(mem, p1: z3.BitVecRef, p2: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        *[load_le(mem, p1 + bv64(i * 8), 8) == load_le(mem, p2 + bv64(i * 8), 8) for i in range(4)]
    )


def _eq_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        n = int(z3.simplify(st.regs[1]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"eq_bz_0x{st.pc:x}")
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"eq_ps_0x{st.pc:x}")
        clobber_caller_saved(st, f"ps_{st.steps}")
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"eq_pn_0x{st.pc:x}")
        clobber_caller_saved(st, f"pn_{st.steps}")
        return
    if target == "mako_sim_eq_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"eq_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"in_{st.steps}")
        return
    if target == "mako_fdg_bond_init":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"eq_bi0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, True, obligations, f"eq_bi1_0x{st.pc:x}")
        clobber_caller_saved(st, f"bi_{st.steps}")
        return
    if target == "mako_fdg_bond_deposit":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"eq_bd_0x{st.pc:x}")
        clobber_caller_saved(st, f"bd_{st.steps}")
        st.path_conds.append(z3.Or(
            z3.ULT(st.regs[0], bv64(8)),
            st.regs[0] == ERR_INVALID, st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
        ))
        return
    if target == "mako_fdg_bond_slash":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"eq_bs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bs_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID))
        return
    if target == "mako_fdg_bond_settle":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"eq_bt0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"eq_bt2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"eq_bt3_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt_{st.steps}")
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID, st.regs[0] == ERR_OVERFLOW,
        ))
        return
    if target == "mako_fdg_bond_audit":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"eq_ba_0x{st.pc:x}")
        clobber_caller_saved(st, f"ba_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID))
        return
    if target == "mako_tee_verify_dual_proof":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"eq_dp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"eq_dp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"dp_{st.steps}")
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == bv64(1), st.regs[0] == bv64(2),
            st.regs[0] == bv64(3), st.regs[0] == ERR_INVALID, st.regs[0] == ERR_CRYPTO,
        ))
        return
    if target == "mako_sim_eq_detect_conflict":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"eq_dc0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"eq_dc1_0x{st.pc:x}")
        clobber_caller_saved(st, f"dc_{st.steps}")
        st.path_conds.append(z3.ULE(st.regs[0], bv64(2)))
        return
    if target == "mako_sim_eq_build_round":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"eq_br0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 512, True, obligations, f"eq_br2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 256, True, obligations, f"eq_br3_0x{st.pc:x}")
        clobber_caller_saved(st, f"br_{st.steps}")
        return
    if target == "mako_sim_eq_fill_prop":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"eq_fp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"eq_fp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"fp_{st.steps}")
        return
    if target == "mako_sim_eq_adjudicate_one":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"eq_ao0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"eq_ao1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"eq_ao2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"eq_ao3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 40, True, obligations, f"eq_ao4_0x{st.pc:x}")
        clobber_caller_saved(st, f"ao_{st.steps}")
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
            st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
        ))
        return
    if target == "mako_sim_eq_adjudicate_round":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"eq_ar0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 512, False, obligations, f"eq_ar1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 256, False, obligations, f"eq_ar2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 40, True, obligations, f"eq_ar4_0x{st.pc:x}")
        clobber_caller_saved(st, f"ar_{st.steps}")
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
            st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
        ))
        return
    if target == "mako_sim_eq_run_seed":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"eq_rs_0x{st.pc:x}")
        clobber_caller_saved(st, f"rs_{st.steps}")
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
            st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
        ))
        return
    raise AssertionError(f"unexpected target {target}")


# 1. mako_sim_eq_init
def _setup_init(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regions.append(MemRegion("st", A_BASE, bv64(64), writable=True))


def _post_init(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, A_BASE, 8) == e.regs[1],
        *[load_le(st.mem, A_BASE + bv64(off), 8) == bv64(0) for off in range(8, 64, 8)],
    )


register_spec(ProofSpec(
    name="mako_sim_eq_init",
    setup=_setup_init,
    postcond=_post_init,
))


# 2. mako_sim_eq_detect_conflict
def _setup_conf(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("prop_a", A_BASE, bv64(64), writable=False))
    st.regions.append(MemRegion("prop_b", B_BASE, bv64(64), writable=False))


def _post_conf(e: SymState, st: SymState) -> z3.BoolRef:
    same_blk = load_le(e.mem, A_BASE + bv64(32), 8) == load_le(e.mem, B_BASE + bv64(32), 8)
    same_root = _eq32(e.mem, A_BASE, B_BASE)
    same_prop = load_le(e.mem, A_BASE + bv64(40), 8) == load_le(e.mem, B_BASE + bv64(40), 8)
    expected = z3.If(
        z3.Or(z3.Not(same_blk), same_root),
        bv64(0),
        z3.If(same_prop, bv64(1), bv64(2)),
    )
    return st.regs[0] == expected


register_spec(ProofSpec(
    name="mako_sim_eq_detect_conflict",
    setup=_setup_conf,
    postcond=_post_conf,
))


# 3a. mako_sim_eq_fill_prop
def _setup_fill(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("prop", A_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("zk_root", B_BASE, bv64(32), writable=True))


def _post_fill(e: SymState, st: SymState) -> z3.BoolRef:
    tv = load_le(st.mem, A_BASE + bv64(48), 8)
    zv = load_le(st.mem, A_BASE + bv64(56), 8)
    return z3.And(z3.ULE(tv, bv64(1)), z3.ULE(zv, bv64(1)))


register_spec(ProofSpec(
    name="mako_sim_eq_fill_prop",
    setup=_setup_fill,
    postcond=_post_fill,
))


# 3b. mako_sim_eq_build_round
def _setup_build(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[2] = B_BASE
    st.regs[3] = C_BASE
    st.regions.append(MemRegion("prng", A_BASE, bv64(32), writable=True))
    st.regions.append(MemRegion("props", B_BASE, bv64(512), writable=True))
    st.regions.append(MemRegion("zk_roots", C_BASE, bv64(256), writable=True))


def _inv_build(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == A_BASE,
        st.regs[21] == B_BASE,
        st.regs[22] == C_BASE,
        st.regs[23] == e.regs[4],
        z3.ULE(e.regs[4], bv64(8)),
        z3.ULE(st.regs[24], e.regs[4]),
    )


register_spec(ProofSpec(
    name="mako_sim_eq_build_round",
    setup=_setup_build,
    call_handler=_eq_call,
    loops=(LoopInvariant(
        label=".Lseb_loop",
        invariant=_inv_build,
        variant=lambda e, st: st.regs[23] - st.regs[24],
        havoc_regs=(0, 1, 2, 3, 4, 24),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# 4. mako_sim_eq_adjudicate_one
def _setup_adj_one(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[2] = C_BASE
    st.regs[3] = D_BASE
    st.regs[4] = E_BASE
    st.regions.append(MemRegion("st", A_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("anchor", B_BASE, bv64(64), writable=False))
    st.regions.append(MemRegion("prop", C_BASE, bv64(64), writable=False))
    st.regions.append(MemRegion("zk_root", D_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("ledger", E_BASE, bv64(48), writable=True))


def _post_adj_one(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, A_BASE + bv64(48), 8) == load_le(e.mem, A_BASE + bv64(48), 8),
        z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
            st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
        ),
    )


register_spec(ProofSpec(
    name="mako_sim_eq_adjudicate_one",
    setup=_setup_adj_one,
    postcond=_post_adj_one,
    call_handler=_eq_call,
))


# 5. mako_sim_eq_adjudicate_round
def _setup_adj_rnd(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[2] = C_BASE
    st.regs[4] = D_BASE
    st.regions.append(MemRegion("st", A_BASE, bv64(64), writable=True))
    st.regions.append(MemRegion("props", B_BASE, bv64(512), writable=False))
    st.regions.append(MemRegion("zk_roots", C_BASE, bv64(256), writable=False))
    st.regions.append(MemRegion("ledger", D_BASE, bv64(48), writable=True))


def _inv_adj_rnd(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == A_BASE,
        st.regs[20] == B_BASE,
        st.regs[21] == C_BASE,
        st.regs[22] == e.regs[3],
        st.regs[23] == D_BASE,
        z3.ULE(e.regs[3], bv64(8)),
        z3.ULE(st.regs[24], e.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_sim_eq_adjudicate_round",
    setup=_setup_adj_rnd,
    call_handler=_eq_call,
    loops=(LoopInvariant(
        label=".Lser_loop",
        invariant=_inv_adj_rnd,
        variant=lambda e, st: st.regs[22] - st.regs[24],
        havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
        st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
    ),
))


# 6. mako_sim_eq_run_seed
def _setup_run_seed(st: SymState) -> None:
    st.regs[2] = A_BASE
    st.regions.append(MemRegion("out_dig", A_BASE, bv64(8), writable=True))


def _inv_run_seed(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 1280, (19, 20, 21, 22)),
        st.regs[19] == e.regs[1],
        st.regs[20] == A_BASE,
        z3.UGT(e.regs[1], bv64(0)),
        z3.ULE(e.regs[1], bv64(32)),
        z3.ULE(st.regs[21], e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_sim_eq_run_seed",
    stack_limit=1408,
    setup=_setup_run_seed,
    call_handler=_eq_call,
    loops=(LoopInvariant(
        label=".Lseq_loop",
        invariant=_inv_run_seed,
        variant=lambda e, st: st.regs[19] - st.regs[21],
        havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
        st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
    ),
))


# 7. mako_sim_equivocation_swarm
def _setup_swarm(st: SymState) -> None:
    st.regs[2] = A_BASE
    st.regions.append(MemRegion("out_xor", A_BASE, bv64(8), writable=True))


def _inv_swarm(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22)),
        st.regs[21] == A_BASE,
        z3.ULE(st.regs[20], bv64(1024)),
    )


register_spec(ProofSpec(
    name="mako_sim_equivocation_swarm",
    setup=_setup_swarm,
    call_handler=_eq_call,
    loops=(LoopInvariant(
        label=".Lses_loop",
        invariant=_inv_swarm,
        variant=lambda e, st: st.regs[20],
        havoc_regs=(0, 1, 2, 8, 19, 20, 21, 22, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID,
        st.regs[0] == ERR_OVERFLOW, st.regs[0] == ERR_FULL,
    ),
))
