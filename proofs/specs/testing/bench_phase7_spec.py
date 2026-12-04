"""100% formal machine-code proofs for src/testing/bench_phase7.S (14 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...],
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


def _bp7_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_zero":
        n = int(z3.simplify(st.regs[1]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"b7_mz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_dgf_encode_extra_data":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"b7_de0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 20, False, obligations, f"b7_de3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 64, False, obligations, f"b7_de4_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"b7_de6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_dgf_encode_create_calldata":
        check_mem_access(st, st.regs[0], 416, True, obligations, f"b7_dc0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"b7_dc3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 116, False, obligations, f"b7_dc4_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 32, False, obligations, f"b7_dc6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_l2p_format_hint_hash":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"b7_lh0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"b7_lh3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_cadp_session_id":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b7_cs0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"b7_cs2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_cadp_plan_bond_batch":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"b7_cb0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"b7_cb2_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 256, True, obligations, f"b7_cb6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_nitro_frame_encode_req":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"b7_ne0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"b7_ne3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_nitro_frame_decode_resp":
        check_mem_access(st, st.regs[0], 76, False, obligations, f"b7_nd0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b7_nd2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"b7_nd3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"b7_nd4_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_nitro_pool_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b7_ni0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, True, obligations, f"b7_ni1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_nitro_pool_acquire":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b7_na0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"b7_na3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_nitro_pool_release":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b7_nr0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_zkagg_vkey_to_b256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b7_zv0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"b7_zv1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_zkagg_verify_continuity":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"b7_zc0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_zkagg_commit_digest":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b7_zm0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 352, True, obligations, f"b7_zm1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 256, False, obligations, f"b7_zm3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_pcc_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b7_ph0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, False, obligations, f"b7_ph1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_adm_parse_method":
        check_mem_access(st, st.regs[0], 21, False, obligations, f"b7_ap0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_adm_dispatch":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b7_ad0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"b7_ad3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_adm_encode_rpc_response":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"b7_ae0_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"b7_ae5_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_sim_pipeline_swarm", "mako_sim_agg_swarm"):
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b7_ds2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target.startswith("mako_bench_"):
        clobber_caller_saved(st, tag)
        return
    raise AssertionError(f"unexpected target {target}")


def _reg_loop_bench(name: str, label: str, frame: int, stack_lim: int = 256) -> None:
    register_spec(ProofSpec(
        name=name,
        stack_limit=stack_lim,
        call_handler=_bp7_call,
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


_reg_loop_bench("mako_bench_dgf_create_cd", ".Lb7_dgf_loop", 768, 896)
_reg_loop_bench("mako_bench_l2p_hint_hash", ".Lb7_l2p_loop", 192, 256)
_reg_loop_bench("mako_bench_cadp_sess_id", ".Lb7_sid_loop", 112, 192)
_reg_loop_bench("mako_bench_cadp_bond_plan", ".Lb7_bnd_loop", 864, 960)
_reg_loop_bench("mako_bench_nitro_vsock_rw", ".Lb7_vs_loop", 256, 320)
_reg_loop_bench("mako_bench_nitro_pool_sched", ".Lb7_np_loop", 384, 448)
_reg_loop_bench("mako_bench_zkagg_vkey_cont", ".Lb7_zkc_loop", 608, 704)
_reg_loop_bench("mako_bench_zkagg_commit", ".Lb7_zkm_loop", 768, 896)
_reg_loop_bench("mako_bench_pcc_rollup_hash", ".Lb7_pcc_loop", 320, 384)
_reg_loop_bench("mako_bench_adm_rpc_disp", ".Lb7_adm_loop", 256, 320)

register_spec(ProofSpec(name="mako_bench_dst_pipeline", call_handler=_bp7_call))
register_spec(ProofSpec(name="mako_bench_dst_agg", call_handler=_bp7_call))
register_spec(ProofSpec(name="mako_bench_run_phase7a", call_handler=_bp7_call))
register_spec(ProofSpec(name="mako_bench_run_phase7", call_handler=_bp7_call))
