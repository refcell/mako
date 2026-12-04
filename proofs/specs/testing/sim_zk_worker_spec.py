"""100% formal machine-code proofs for src/testing/sim/zk_worker_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_CRYPTO = bv64((1 << 64) - 15)


def _zkd_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_zk_job_claim", "mako_zk_job_heartbeat", "mako_zk_job_complete",
                  "mako_zk_job_init"):
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_j_0x{st.pc:x}")
        clobber_caller_saved(st, f"zj_{st.steps}")
        return
    if target == "mako_zk_encode_plonk_seal":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"z_p0_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 8, True, obligations, f"z_p7_0x{st.pc:x}")
        clobber_caller_saved(st, f"zp_{st.steps}")
        return
    if target == "mako_zk_tx_submit_step":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"z_ts_0x{st.pc:x}")
        clobber_caller_saved(st, f"zt_{st.steps}")
        return
    if target == "mako_fdg_bond_init":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"z_bi0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"z_bi1_0x{st.pc:x}")
        clobber_caller_saved(st, f"zbi_{st.steps}")
        return
    if target in ("mako_fdg_bond_deposit", "mako_fdg_bond_audit"):
        check_mem_access(st, st.regs[0], 40, True, obligations, f"z_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"zb_{st.steps}")
        return
    if target == "mako_fdg_bond_settle":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"z_bs0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"z_bs2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"z_bs3_0x{st.pc:x}")
        clobber_caller_saved(st, f"zbs_{st.steps}")
        return
    if target in ("mako_prng_seed", "mako_prng_next"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"z_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"zr_{st.steps}")
        return
    if target in ("mako_sim_zk_init", "mako_sim_zk_mix", "mako_sim_zk_settle_bond"):
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"zs_{st.steps}")
        return
    if target == "mako_sim_zk_fill_journal":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"z_f0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"z_f1_0x{st.pc:x}")
        clobber_caller_saved(st, f"zf_{st.steps}")
        return
    if target == "mako_sim_zk_exec_worker_pool":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_e0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"z_e1_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"z_e4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, False, obligations, f"z_e5_0x{st.pc:x}")
        clobber_caller_saved(st, f"ze_{st.steps}")
        return
    if target == "mako_sim_zk_fault_lease":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_fl0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"z_fl1_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"z_fl4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"z_fl5_0x{st.pc:x}")
        clobber_caller_saved(st, f"zfl_{st.steps}")
        return
    if target == "mako_sim_zk_hb_reclaim":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_hr0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"z_hr1_0x{st.pc:x}")
        clobber_caller_saved(st, f"zhr_{st.steps}")
        return
    if target == "mako_sim_zk_submit_l1":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_l0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"z_l1_0x{st.pc:x}")
        clobber_caller_saved(st, f"zl_{st.steps}")
        return
    if target == "mako_sim_zk_step_job":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"z_sj0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"z_sj1_0x{st.pc:x}")
        clobber_caller_saved(st, f"zsj_{st.steps}")
        return
    if target == "mako_sim_zkworker_run":
        check_mem_access(st, st.regs[2], 128, True, obligations, f"z_wr_0x{st.pc:x}")
        clobber_caller_saved(st, f"zwr_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _setup_st_only(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), True))


def _setup_fill_jrn(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("good", _A_BASE, bv64(32), True))
    st.regions.append(MemRegion("bad", _B_BASE, bv64(32), True))


def _setup_exec_pool(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[4] = _C_BASE
    st.regs[5] = _D_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("job", _B_BASE, bv64(128), True))
    st.regions.append(MemRegion("good", _C_BASE, bv64(32), False))
    st.regions.append(MemRegion("bad", _D_BASE, bv64(32), False))


def _setup_fault_lease(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[4] = _C_BASE
    st.regs[5] = _D_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("job", _B_BASE, bv64(128), True))
    st.regions.append(MemRegion("owid", _C_BASE, bv64(8), True))
    st.regions.append(MemRegion("olid", _D_BASE, bv64(8), True))


def _setup_submit_l1_128(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("job", _B_BASE, bv64(128), True))


def _setup_submit_l1(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("sub", _B_BASE, bv64(64), True))


def _setup_step_job(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("rng", _B_BASE, bv64(32), True))


def _setup_run(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regions.append(MemRegion("out_st", _A_BASE, bv64(128), True))


def _setup_swarm(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regions.append(MemRegion("out_dig", _A_BASE, bv64(8), True))


register_spec(ProofSpec(
    name="mako_sim_zk_init",
    setup=_setup_st_only,
    postcond=lambda e, st: z3.And(
        load_le(st.mem, _A_BASE + bv64(0), 8) == e.regs[1],
        load_le(st.mem, _A_BASE + bv64(8), 8) == bv64(0),
        load_le(st.mem, _A_BASE + bv64(72), 8) == bv64(0),
    ),
))
register_spec(ProofSpec(
    name="mako_sim_zk_mix",
    setup=_setup_st_only,
))
register_spec(ProofSpec(
    name="mako_sim_zk_fill_journal",
    setup=_setup_fill_jrn,
    postcond=lambda e, st: (
        load_le(st.mem, _A_BASE, 8) != load_le(st.mem, _B_BASE, 8)
    ),
))
register_spec(ProofSpec(
    name="mako_sim_zk_exec_worker_pool",
    setup=_setup_exec_pool,
    call_handler=_zkd_call,
))
register_spec(ProofSpec(
    name="mako_sim_zk_fault_lease",
    setup=_setup_fault_lease,
    call_handler=_zkd_call,
))
register_spec(ProofSpec(
    name="mako_sim_zk_hb_reclaim",
    setup=_setup_submit_l1_128,
    call_handler=_zkd_call,
))
register_spec(ProofSpec(
    name="mako_sim_zk_submit_l1",
    setup=_setup_submit_l1,
    call_handler=_zkd_call,
))
register_spec(ProofSpec(
    name="mako_sim_zk_settle_bond",
    setup=_setup_st_only,
    call_handler=_zkd_call,
))
register_spec(ProofSpec(
    name="mako_sim_zk_step_job",
    setup=_setup_step_job,
    call_handler=_zkd_call,
    stack_limit=512,
))
register_spec(ProofSpec(
    name="mako_sim_zkworker_run",
    setup=_setup_run,
    call_handler=_zkd_call,
    loops=(
        LoopInvariant(
            label=".Lzwr_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(96),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == _A_BASE,
                z3.UGE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[20], bv64(64)),
                z3.ULE(st.regs[22], st.regs[20]),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
            ),
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=tuple(range(19)) + (22, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, st: z3.Implies(
        st.regs[0] == _MAKO_OK,
        load_le(st.mem, _A_BASE + bv64(72), 8) == bv64(0),
    ),
))
register_spec(ProofSpec(
    name="mako_sim_zkworker_swarm",
    setup=_setup_swarm,
    call_handler=_zkd_call,
    loops=(
        LoopInvariant(
            label=".Lzws_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(192),
                st.regs[21] == _A_BASE,
                z3.ULE(st.regs[20], bv64(1024)),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=tuple(range(19)) + (19, 20, 22, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))
