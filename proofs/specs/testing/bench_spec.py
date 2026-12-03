"""100% formal machine-code proofs for src/testing/bench.S."""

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


def _bench_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_write":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"bn_wr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == bv64(1), z3.ULE(st.regs[2], bv64(4096)))),
        ))
        clobber_caller_saved(st, f"wr_{st.steps}")
        return
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target in ("mako_sim_write_u64_dec", "mako_bench_report"):
        clobber_caller_saved(st, f"rep_{st.steps}")
        return
    if target in ("mako_u256_add", "mako_u256_mul", "mako_secp_fp_mul"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bn_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bn_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bn_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"op3_{st.steps}")
        return
    if target == "mako_u256_udivmod":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bn_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"bn_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bn_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"bn_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"udiv_{st.steps}")
        return
    if target in ("mako_keccak256", "mako_sha256"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bn_ho_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"bn_hi_0x{st.pc:x}")
        clobber_caller_saved(st, f"hsh_{st.steps}")
        return
    if target == "mako_secp_fp_inv":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bn_io_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bn_ii_0x{st.pc:x}")
        clobber_caller_saved(st, f"inv_{st.steps}")
        return
    if target == "mako_rlp_decode_header":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bn_rh_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"bn_rb_0x{st.pc:x}")
        clobber_caller_saved(st, f"rlp_{st.steps}")
        return
    if target == "mako_mpt_hp_decode":
        check_mem_access(st, st.regs[0], 33, False, obligations, f"bn_mh_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, True, obligations, f"bn_mn_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"bn_ml_0x{st.pc:x}")
        clobber_caller_saved(st, f"mpt_{st.steps}")
        return
    if target == "mako_evm_frame_init":
        check_mem_access(st, st.regs[0], 304, True, obligations, f"bn_ef_0x{st.pc:x}")
        clobber_caller_saved(st, f"efi_{st.steps}")
        return
    if target in ("mako_evm_stack_push", "mako_evm_stack_pop"):
        check_mem_access(st, st.regs[0], 304, True, obligations, f"bn_es_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"bn_ev_0x{st.pc:x}")
        clobber_caller_saved(st, f"evs_{st.steps}")
        return
    if target == "mako_sim_run_seed":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"bn_sd_0x{st.pc:x}")
        clobber_caller_saved(st, f"dst_{st.steps}")
        return
    if target.startswith("mako_bench_"):
        clobber_caller_saved(st, f"sub_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_bench_report",
    setup=lambda st: st.regions.append(MemRegion("name", st.regs[0], st.regs[1], writable=False)),
    precond=lambda st: z3.ULE(st.regs[1], bv64(256)),
    call_handler=_bench_call,
))


def _reg_loop_bench(name: str, label: str, frame: int, stack_lim: int = 256) -> None:
    register_spec(ProofSpec(
        name=name,
        stack_limit=stack_lim,
        call_handler=_bench_call,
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


_reg_loop_bench("mako_bench_u256_add", ".Lbua_loop", 144)
_reg_loop_bench("mako_bench_u256_mul", ".Lbum_loop", 144)
_reg_loop_bench("mako_bench_u256_udivmod", ".Lbud_loop", 176)
_reg_loop_bench("mako_bench_keccak128", ".Lbk2_loop", 192)
_reg_loop_bench("mako_bench_sha256_128", ".Lbs2_loop", 192)
_reg_loop_bench("mako_bench_secp_fp_mul", ".Lbfm_loop", 144)
_reg_loop_bench("mako_bench_secp_fp_inv", ".Lbfi_loop", 112)
_reg_loop_bench("mako_bench_rlp_hdr", ".Lbrh_loop", 144)
_reg_loop_bench("mako_bench_mpt_hp", ".Lbmh_loop", 160)
_reg_loop_bench("mako_bench_evm_stack", ".Lbes_loop", 576, stack_lim=640)

register_spec(ProofSpec(
    name="mako_bench_dst_blocks",
    call_handler=_bench_call,
))

register_spec(ProofSpec(
    name="mako_bench_run_all",
    call_handler=_bench_call,
))

register_spec(ProofSpec(
    name="mako_bench_run_core",
    call_handler=_bench_call,
))

register_spec(ProofSpec(
    name="mako_bench_run_stack",
    call_handler=_bench_call,
))
