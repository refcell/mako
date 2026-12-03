"""100% formal machine-code proofs for src/testing/bench_phase4_bls.S & bench_phase4.S."""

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


def _bp4_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target == "mako_bytes_zero":
        n = int(z3.simplify(st.regs[1]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"b4_mz_0x{st.pc:x}")
        clobber_caller_saved(st, f"mz_{st.steps}")
        return
    if target == "mako_bls_pairing_precompile":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b4_bpo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, False, obligations, f"b4_bpi_0x{st.pc:x}")
        clobber_caller_saved(st, f"bp_{st.steps}")
        return
    if target == "mako_kzg_point_eval_precompile":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b4_kzo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"b4_kzi_0x{st.pc:x}")
        clobber_caller_saved(st, f"kz_{st.steps}")
        return
    if target == "mako_modexp_precompile":
        check_mem_access(st, st.regs[0], 1024, True, obligations, f"b4_meo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"b4_mel_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 612, False, obligations, f"b4_mei_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_{st.steps}")
        return
    if target == "mako_blake2f_precompile":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b4_b2o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 213, False, obligations, f"b4_b2i_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2_{st.steps}")
        return
    if target == "mako_chacha20_poly1305_seal":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"b4_cco_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"b4_cct_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b4_cck_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 12, False, obligations, f"b4_ccn_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"b4_cca_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 256, False, obligations, f"b4_ccp_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_{st.steps}")
        return
    if target == "mako_blob_versioned_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b4_bvo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"b4_bvi_0x{st.pc:x}")
        clobber_caller_saved(st, f"bv_{st.steps}")
        return
    if target == "mako_sim_challenge_swarm":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b4_ch_0x{st.pc:x}")
        clobber_caller_saved(st, f"ch_{st.steps}")
        return
    if target.startswith("mako_bench_"):
        clobber_caller_saved(st, f"rep_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _reg_bp4_loop(name: str, label: str, frame: int, stack_lim: int = 256) -> None:
    register_spec(ProofSpec(
        name=name,
        stack_limit=stack_lim,
        call_handler=_bp4_call,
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


_reg_bp4_loop("mako_bench_bls_pairing", ".Lb4_bp_loop", 64)
_reg_bp4_loop("mako_bench_kzg_eval", ".Lb4_kz_loop", 96)
_reg_bp4_loop("mako_bench_modexp_rsa2048", ".Lb4_me_loop", 1712, stack_lim=2048)
_reg_bp4_loop("mako_bench_blake2f_12r", ".Lb4_b2_loop", 320, stack_lim=512)
_reg_bp4_loop("mako_bench_chacha20_poly1305", ".Lb4_cc_loop", 640, stack_lim=768)
_reg_bp4_loop("mako_bench_blob_vhash", ".Lb4_bv_loop", 64)

register_spec(ProofSpec(name="mako_bench_challenge_dst", call_handler=_bp4_call))
register_spec(ProofSpec(name="mako_bench_run_phase4", call_handler=_bp4_call))
