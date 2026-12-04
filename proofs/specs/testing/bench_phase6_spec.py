"""100% formal machine-code proofs for src/testing/bench_phase6.S (13 functions)."""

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


def _bp6_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_zero":
        n = int(z3.simplify(st.regs[1]).as_long())
        check_mem_access(st, st.regs[0], n, True, obligations, f"b6_mz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_mpt_rlp_index_encode":
        check_mem_access(st, st.regs[1], 9, True, obligations, f"b6_lw0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_mpt_list_reorder_zero":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"b6_lw1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_hsvc_parse_hint_type":
        check_mem_access(st, st.regs[0], 16, False, obligations, f"b6_hs_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_cdrv_attempt_init", "mako_cdrv_attempt_need"):
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b6_cd_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_exec_encode_holocene_extra":
        check_mem_access(st, st.regs[0], 9, True, obligations, f"b6_he0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, False, obligations, f"b6_he1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_exec_decode_holocene_extra":
        check_mem_access(st, st.regs[0], 9, False, obligations, f"b6_hd0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b6_hd2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"b6_hd3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_zk_encode_plonk_seal":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"b6_zk0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"b6_zk3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 64, False, obligations, f"b6_zk4_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 8, True, obligations, f"b6_zk7_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_wrpc_req_exec_witness":
        check_mem_access(st, st.regs[2], 160, True, obligations, f"b6_wr2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"b6_wr4_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_cose_parse_sign1":
        check_mem_access(st, st.regs[0], 115, False, obligations, f"b6_cs0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, True, obligations, f"b6_cs2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_reg_crl_host_allowed":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"b6_ch_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_psrv_derive_session_id":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b6_ps0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 4, False, obligations, f"b6_ps1_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"b6_ps4_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_rcache_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b6_ri0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 512, True, obligations, f"b6_ri1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_reg_fill_blk":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"b6_rf_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_rcache_check_reorg_and_put":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b6_rp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"b6_rp1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b6_rp2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_rcache_get":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b6_rg0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"b6_rg2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_sim_zkworker_swarm", "mako_sim_registrar_swarm"):
        check_mem_access(st, st.regs[2], 8, True, obligations, f"b6_ds2_0x{st.pc:x}")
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
        call_handler=_bp6_call,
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


_reg_loop_bench("mako_bench_list_walker", ".Lb6_lw_loop", 192, 256)
_reg_loop_bench("mako_bench_hsvc_hints", ".Lb6_hs_loop", 48, 128)
_reg_loop_bench("mako_bench_cdrv_attempt", ".Lb6_cd_loop", 112, 192)
_reg_loop_bench("mako_bench_triedb_holocene", ".Lb6_th_loop", 96, 192)
_reg_loop_bench("mako_bench_zk_plonk_seal", ".Lb6_zk_loop", 272, 384)
_reg_loop_bench("mako_bench_wrpc_req", ".Lb6_wr_loop", 224, 320)
_reg_loop_bench("mako_bench_tee_cose", ".Lb6_cs_loop", 240, 320)
_reg_loop_bench("mako_bench_psrv_sid", ".Lb6_ps_loop", 112, 192)
_reg_loop_bench("mako_bench_rcache_lru", ".Lb6_rc_loop", 864, 960)

register_spec(ProofSpec(name="mako_bench_dst_zkworker", call_handler=_bp6_call))
register_spec(ProofSpec(name="mako_bench_dst_registrar", call_handler=_bp6_call))
register_spec(ProofSpec(name="mako_bench_run_phase6a", call_handler=_bp6_call))
register_spec(ProofSpec(name="mako_bench_run_phase6", call_handler=_bp6_call))
