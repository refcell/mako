"""100% formal machine-code proofs for src/testing/bench_phase3.S & bench_phase3_sys.S."""

from typing import List, Tuple
import z3

from aarch64_sem import SymState, bv64, check_mem_access, load_le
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


def _bp3_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target == "mako_bytes_zero":
        n = int(z3.simplify(st.regs[1]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"b3_mz_0x{st.pc:x}")
        clobber_caller_saved(st, f"mz_{st.steps}")
        return
    if target == "mako_bytes_copy":
        n = int(z3.simplify(st.regs[2]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"b3_mc_0x{st.pc:x}")
        clobber_caller_saved(st, f"mc_{st.steps}")
        return
    if target == "mako_bn254_ecpairing_precompile":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b3_bno_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, False, obligations, f"b3_bni_0x{st.pc:x}")
        clobber_caller_saved(st, f"bn_{st.steps}")
        return
    if target == "mako_bls_g1add_precompile":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"b3_bgo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, False, obligations, f"b3_bgi_0x{st.pc:x}")
        clobber_caller_saved(st, f"bg_{st.steps}")
        return
    if target == "mako_p256_verify_precompile":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b3_po_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"b3_pl_0x{st.pc:x}")
        clobber_caller_saved(st, f"p2_{st.steps}")
        return
    if target == "mako_flz_compress_len":
        clobber_caller_saved(st, f"fl_{st.steps}")
        return
    if target == "mako_deflate_fixed_encode_fast":
        check_mem_access(st, st.regs[2], 512, True, obligations, f"b3_df_0x{st.pc:x}")
        clobber_caller_saved(st, f"df_{st.steps}")
        return
    if target == "mako_eip2935_ring_slot":
        clobber_caller_saved(st, f"e2_{st.steps}")
        return
    if target in ("mako_sim_reorg_swarm", "mako_sim_partition_swarm"):
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b3_sw_0x{st.pc:x}")
        clobber_caller_saved(st, f"sw_{st.steps}")
        return
    if target.startswith("mako_bench_"):
        clobber_caller_saved(st, f"rep_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _reg_bp3_loop(name: str, label: str, frame: int, stack_lim: int = 256) -> None:
    register_spec(ProofSpec(
        name=name,
        stack_limit=stack_lim,
        call_handler=_bp3_call,
        loops=(
            LoopInvariant(
                label=label,
                invariant=lambda e, st, fr=frame: z3.And(
                    _saved_frame(e, st, fr, (19, 20)),
                    z3.ULE(st.regs[20], e.regs[0]),
                ),
                variant=lambda e, st: st.regs[20],
                havoc_regs=(0, 1, 2, 3, 4, 20, 29),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    ))


_reg_bp3_loop("mako_bench_bn254_pairing", ".Lb3_bn_loop", 448, stack_lim=512)
_reg_bp3_loop("mako_bench_bls_g1_add", ".Lb3_bg_loop", 416, stack_lim=512)
_reg_bp3_loop("mako_bench_p256_verify", ".Lb3_p2_loop", 80)
_reg_bp3_loop("mako_bench_flz_compress", ".Lb3_fl_loop", 32)
_reg_bp3_loop("mako_bench_deflate_ht", ".Lb3_df_loop", 544, stack_lim=640)
_reg_bp3_loop("mako_bench_eip2935_slot", ".Lb3_e2_loop", 32)

register_spec(ProofSpec(name="mako_bench_reorg_dst", call_handler=_bp3_call))
register_spec(ProofSpec(name="mako_bench_partition_dst", call_handler=_bp3_call))
register_spec(ProofSpec(name="mako_bench_run_phase3", call_handler=_bp3_call))
