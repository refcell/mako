"""100% formal machine-code proofs for src/testing/bench_phase5.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)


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


def _bp5_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target == "mako_bytes_zero":
        n = int(z3.simplify(st.regs[1]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"b5_mz_0x{st.pc:x}")
        clobber_caller_saved(st, f"mz_{st.steps}")
        return
    if target == "mako_tee_pcr0_image_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b5_tpo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"b5_tpi_0x{st.pc:x}")
        clobber_caller_saved(st, f"tp_{st.steps}")
        return
    if target == "mako_kv_record_encode":
        check_mem_access(st, st.regs[0], 224, True, obligations, f"b5_ke0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b5_ke2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 128, False, obligations, f"b5_ke3_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"b5_ke5_0x{st.pc:x}")
        clobber_caller_saved(st, f"ke_{st.steps}")
        return
    if target == "mako_kv_record_decode":
        check_mem_access(st, st.regs[0], 184, False, obligations, f"b5_kd0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"b5_kd2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"b5_kd3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"b5_kd4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"b5_kd5_0x{st.pc:x}")
        clobber_caller_saved(st, f"kd_{st.steps}")
        return
    if target == "mako_bench_init_l1_chain":
        check_mem_access(st, st.regs[0], 1024, True, obligations, f"b5_ic0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"b5_ic1_0x{st.pc:x}")
        clobber_caller_saved(st, f"ic_{st.steps}")
        return
    if target == "mako_l1_walk_back_to_number":
        check_mem_access(st, st.regs[0], 1024, False, obligations, f"b5_lw0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b5_lw2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"b5_lw4_0x{st.pc:x}")
        clobber_caller_saved(st, f"lw_{st.steps}")
        return
    if target == "mako_schedule_normalize_and_pin":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b5_sc0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, True, obligations, f"b5_sc1_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_{st.steps}")
        return
    if target in ("mako_db_init", "mako_db_snapshot", "mako_db_commit"):
        check_mem_access(st, st.regs[0], 160, True, obligations, f"b5_db0_0x{st.pc:x}")
        clobber_caller_saved(st, f"db_{st.steps}")
        return
    if target == "mako_db_bind_tables":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"b5_bt0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, True, obligations, f"b5_bt1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 512, True, obligations, f"b5_bt3_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 128, True, obligations, f"b5_bt5_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt_{st.steps}")
        return
    if target == "mako_db_bind_code_journal":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"b5_bc0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"b5_bc1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"b5_bc3_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 512, True, obligations, f"b5_bc5_0x{st.pc:x}")
        clobber_caller_saved(st, f"bc_{st.steps}")
        return
    if target == "mako_db_sys_apply_eip4788":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"b5_47a0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b5_47a2_0x{st.pc:x}")
        clobber_caller_saved(st, f"47a_{st.steps}")
        return
    if target == "mako_db_sys_get_eip4788_root":
        check_mem_access(st, st.regs[0], 160, False, obligations, f"b5_47g0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"b5_47g2_0x{st.pc:x}")
        clobber_caller_saved(st, f"47g_{st.steps}")
        return
    if target == "mako_evm_eip7702_encode":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"b5_77e0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 23, True, obligations, f"b5_77e1_0x{st.pc:x}")
        clobber_caller_saved(st, f"77e_{st.steps}")
        return
    if target == "mako_evm_eip7702_parse":
        check_mem_access(st, st.regs[0], 23, False, obligations, f"b5_77p0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, True, obligations, f"b5_77p2_0x{st.pc:x}")
        clobber_caller_saved(st, f"77p_{st.steps}")
        return
    if target in ("mako_sim_equivocation_swarm", "mako_sim_e2e_swarm"):
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b5_ds2_0x{st.pc:x}")
        clobber_caller_saved(st, f"ds_{st.steps}")
        return
    if target.startswith("mako_bench_"):
        clobber_caller_saved(st, f"rep_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _reg_bp5_loop(name: str, label: str, frame: int, stack_lim: int = 256) -> None:
    register_spec(ProofSpec(
        name=name,
        stack_limit=stack_lim,
        call_handler=_bp5_call,
        loops=(
            LoopInvariant(
                label=label,
                invariant=lambda e, st, fr=frame: z3.And(
                    _saved_frame(e, st, fr, (19, 20)),
                    z3.ULE(st.regs[20], e.regs[0]),
                ),
                variant=lambda e, st: st.regs[20],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 20, 29),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    ))


def _setup_init_chain(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("chain", _A_BASE, bv64(1024), True))
    st.regions.append(MemRegion("head_hash", _B_BASE, bv64(32), True))


register_spec(ProofSpec(
    name="mako_bench_init_l1_chain",
    setup=_setup_init_chain,
    loops=(
        LoopInvariant(
            label=".Lb5_ic_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[1] == _B_BASE,
                z3.ULE(st.regs[2], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[2],
            havoc_regs=(2, 3, 4, 5, 6, 7),
            havoc_mem=True,
        ),
    ),
))

_reg_bp5_loop("mako_bench_tee_pcr0", ".Lb5_tp_loop", 112)
_reg_bp5_loop("mako_bench_kv_journal", ".Lb5_kv_loop", 480, stack_lim=512)
_reg_bp5_loop("mako_bench_l1_head_walk", ".Lb5_lw_loop", 1120, stack_lim=1280)
_reg_bp5_loop("mako_bench_schedule_id", ".Lb5_sc_loop", 176)
_reg_bp5_loop("mako_bench_eip4788", ".Lb5_47_loop", 1760, stack_lim=2048)
_reg_bp5_loop("mako_bench_eip7702", ".Lb5_77_loop", 128)

register_spec(ProofSpec(name="mako_bench_equivocation_dst", call_handler=_bp5_call))
register_spec(ProofSpec(name="mako_bench_l2_e2e_dst", call_handler=_bp5_call))
register_spec(ProofSpec(name="mako_bench_run_phase5", call_handler=_bp5_call))
