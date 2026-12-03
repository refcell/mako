"""100% formal machine-code proofs for src/testing/bench_full.S."""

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


def _bf_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target == "mako_secp_ecdsa_sign":
        check_mem_access(st, st.regs[0], 65, True, obligations, f"bf_es_0x{st.pc:x}")
        clobber_caller_saved(st, f"es_{st.steps}")
        return
    if target == "mako_secp_ecrecover_precompile":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bf_eo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"bf_ei_0x{st.pc:x}")
        clobber_caller_saved(st, f"er_{st.steps}")
        return
    if target == "mako_http_parse_request":
        check_mem_access(st, st.regs[2], 80, True, obligations, f"bf_ht_0x{st.pc:x}")
        clobber_caller_saved(st, f"ht_{st.steps}")
        return
    if target == "mako_json_obj_get":
        check_mem_access(st, st.regs[5], 8, True, obligations, f"bf_jo_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"bf_jl_0x{st.pc:x}")
        clobber_caller_saved(st, f"js_{st.steps}")
        return
    if target in ("mako_zlib_compress", "mako_zlib_decompress"):
        check_mem_access(st, st.regs[2], 128, True, obligations, f"bf_zl_0x{st.pc:x}")
        clobber_caller_saved(st, f"zl_{st.steps}")
        return
    if target == "mako_sim_zero_u64s":
        clobber_caller_saved(st, f"zr_{st.steps}")
        return
    if target == "mako_tx_encode":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"bf_te_0x{st.pc:x}")
        clobber_caller_saved(st, f"te_{st.steps}")
        return
    if target == "mako_tx_decode":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"bf_td_0x{st.pc:x}")
        clobber_caller_saved(st, f"td_{st.steps}")
        return
    if target == "mako_sim_dispute_round":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"bf_dr_0x{st.pc:x}")
        clobber_caller_saved(st, f"dr_{st.steps}")
        return
    if target.startswith("mako_bench_"):
        clobber_caller_saved(st, f"rep_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _reg_bf_loop(
    name: str,
    label: str,
    frame: int,
    saved: Tuple[int, ...] = (19, 20),
    stack_lim: int = 448,
) -> None:
    register_spec(ProofSpec(
        name=name,
        stack_limit=stack_lim,
        call_handler=_bf_call,
        loops=(
            LoopInvariant(
                label=label,
                invariant=lambda e, st, fr=frame, sv=saved: z3.And(
                    _saved_frame(e, st, fr, sv),
                    z3.ULE(st.regs[20], e.regs[0]),
                ),
                variant=lambda e, st: st.regs[20],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 20, 29),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    ))


_reg_bf_loop("mako_bench_ecrecover", ".Lbec_loop", 368)
_reg_bf_loop("mako_bench_http_parse", ".Lbht_loop", 112)
_reg_bf_loop("mako_bench_json_get", ".Lbjs_loop", 48)
_reg_bf_loop("mako_bench_zlib_dec", ".Lbzl_loop", 320, saved=(19, 20, 21))
_reg_bf_loop("mako_bench_tx_decode", ".Lbtx_loop", 1152, saved=(19, 20, 21), stack_lim=1216)
_reg_bf_loop("mako_bench_dispute_round", ".Lbdr_loop", 48)

register_spec(ProofSpec(
    name="mako_bench_run_full",
    call_handler=_bf_call,
))
