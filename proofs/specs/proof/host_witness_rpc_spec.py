"""100% formal machine-code proofs for src/proof/host/witness_rpc.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)
_E_BASE = bv64(0x4004_0000)
_F_BASE = bv64(0x4005_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_BOUNDS = bv64((1 << 64) - 4)
_ERR_NOT_FOUND = bv64((1 << 64) - 13)
_ERR_FULL = bv64((1 << 64) - 14)


def _post_classify(e: SymState, st: SymState) -> z3.BoolRef:
    retry = z3.Or(e.regs[0] == bv64(1), e.regs[0] == bv64(2), e.regs[0] == bv64(3))
    return st.regs[0] == z3.If(retry, bv64(1), bv64(0))


def _setup_trunc(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[4] = _C_BASE
    st.regions.append(MemRegion("src", _A_BASE, bv64(1024), False))
    st.regions.append(MemRegion("dst", _B_BASE, bv64(1024), True))
    st.regions.append(MemRegion("olen", _C_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1024)))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(1024)))


def _post_trunc(e: SymState, st: SymState) -> z3.BoolRef:
    need = z3.If(z3.UGT(e.regs[1], bv64(500)), bv64(515), e.regs[1])
    fits = z3.ULE(need, e.regs[3])
    return z3.If(
        fits,
        z3.And(st.regs[0] == _MAKO_OK, load_le(st.mem, _C_BASE, 8) == need),
        st.regs[0] == _ERR_BOUNDS,
    )


def _wrpc_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_w_init":
        check_mem_access(st, st.regs[0], 24, True, obligations, f"w_wi_0x{st.pc:x}")
        clobber_caller_saved(st, f"wi_{st.steps}")
        return
    if target in ("mako_proof_rpc_w_hdr", "mako_json_w_hex_u64", "mako_json_w_u64",
                  "mako_json_w_byte", "mako_json_w_raw", "mako_proof_rpc_w_hex_bytes"):
        check_mem_access(st, st.regs[0], 24, True, obligations, f"w_jw_0x{st.pc:x}")
        clobber_caller_saved(st, f"jw_{st.steps}")
        return
    if target == "mako_proof_rpc_decode_quoted_hex":
        check_mem_access(st, st.regs[4], 8, True, obligations, f"w_dq_0x{st.pc:x}")
        clobber_caller_saved(st, f"dq_{st.steps}")
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"w_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"k_{st.steps}")
        return
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"w_sp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"w_sp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"sp_{st.steps}")
        return
    if target == "mako_json_arr_init":
        check_mem_access(st, st.regs[3], 8, True, obligations, f"w_ai_0x{st.pc:x}")
        clobber_caller_saved(st, f"ai_{st.steps}")
        return
    if target == "mako_json_arr_next":
        off_p = st.regs[3]
        len_p = st.regs[4]
        check_mem_access(st, st.regs[2], 8, True, obligations, f"w_an2_0x{st.pc:x}")
        check_mem_access(st, off_p, 8, True, obligations, f"w_an3_0x{st.pc:x}")
        check_mem_access(st, len_p, 8, True, obligations, f"w_an4_0x{st.pc:x}")
        clobber_caller_saved(st, f"an_{st.steps}")
        st.mem = store_le(st.mem, off_p, z3.BitVec(f"eo_{st.steps}", 64), 8)
        st.mem = store_le(st.mem, len_p, z3.BitVec(f"el_{st.steps}", 64), 8)
        return
    if target == "mako_wrpc_ingest_hex_item":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"w_ih_0x{st.pc:x}")
        clobber_caller_saved(st, f"ih_{st.steps}")
        return
    if target == "mako_json_obj_get":
        check_mem_access(st, st.regs[5], 8, True, obligations, f"w_og5_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"w_og6_0x{st.pc:x}")
        clobber_caller_saved(st, f"og_{st.steps}")
        return
    if target in ("mako_wrpc_ingest_witness_array", "mako_wrpc_ingest_opt_field"):
        check_mem_access(st, st.regs[0], 48, True, obligations, f"w_io0_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 8, True, obligations, f"w_io7_0x{st.pc:x}")
        clobber_caller_saved(st, f"io_{st.steps}")
        return
    if target == "mako_dec_to_u64":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"w_du_0x{st.pc:x}")
        clobber_caller_saved(st, f"du_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _setup_req_simple(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regs[4] = _B_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(512), True))
    st.regions.append(MemRegion("olen", _B_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(512)))


def _setup_req_submit(st: SymState) -> None:
    st.regs[4] = _A_BASE
    st.regs[5] = _B_BASE
    st.regs[7] = _C_BASE
    st.regions.append(MemRegion("l1h", _A_BASE, bv64(32), False))
    st.regions.append(MemRegion("out", _B_BASE, bv64(512), True))
    st.regions.append(MemRegion("olen", _C_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[6], bv64(512)))


def _post_req_submit(e: SymState, st: SymState) -> z3.BoolRef:
    bad = z3.Or(e.regs[2] == bv64(0), z3.UGT(e.regs[3], bv64(1)))
    return z3.Implies(bad, st.regs[0] == _ERR_INVALID)


def _post_req_status(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Implies(e.regs[1] == bv64(0), st.regs[0] == _ERR_INVALID)


def _setup_ingest_item(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[3] = _C_BASE
    st.regions.append(MemRegion("store", _A_BASE, bv64(48), True))
    st.regions.append(MemRegion("elem", _B_BASE, bv64(256), False))
    st.regions.append(MemRegion("scratch", _C_BASE, bv64(256), True))


def _setup_ingest_arr(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[5] = _C_BASE
    st.regs[7] = _D_BASE
    st.regions.append(MemRegion("store", _A_BASE, bv64(48), True))
    st.regions.append(MemRegion("json", _B_BASE, bv64(4096), False))
    st.regions.append(MemRegion("scratch", _C_BASE, bv64(1024), True))
    st.regions.append(MemRegion("ocnt", _D_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))


def _setup_ingest_opt(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[3] = _C_BASE
    st.regs[5] = _D_BASE
    st.regs[7] = _E_BASE
    st.regions.append(MemRegion("store", _A_BASE, bv64(48), True))
    st.regions.append(MemRegion("obj", _B_BASE, bv64(4096), False))
    st.regions.append(MemRegion("key", _C_BASE, bv64(32), False))
    st.regions.append(MemRegion("scratch", _D_BASE, bv64(1024), True))
    st.regions.append(MemRegion("oadd", _E_BASE, bv64(8), True))


def _setup_ingest_ew(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[3] = _C_BASE
    st.regs[5] = _D_BASE
    st.regions.append(MemRegion("store", _A_BASE, bv64(48), True))
    st.regions.append(MemRegion("json", _B_BASE, bv64(4096), False))
    st.regions.append(MemRegion("scratch", _C_BASE, bv64(1024), True))
    st.regions.append(MemRegion("otot", _D_BASE, bv64(8), True))


def _setup_parse_status(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regions.append(MemRegion("json", _A_BASE, bv64(1024), False))
    st.regions.append(MemRegion("ost", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("oatt", _C_BASE, bv64(8), True))


def _post_parse_status(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Implies(
        st.regs[0] == _MAKO_OK,
        z3.ULE(load_le(st.mem, _B_BASE, 8), bv64(4)),
    )


register_spec(ProofSpec(
    name="mako_wrpc_classify_err",
    postcond=_post_classify,
))
register_spec(ProofSpec(
    name="mako_wrpc_truncate_err",
    setup=_setup_trunc,
    loops=(
        LoopInvariant(
            label=".Lwte_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[2] == _B_BASE,
                st.regs[4] == _C_BASE,
                z3.ULE(st.regs[6], bv64(500)),
                z3.ULE(st.regs[9], st.regs[6]),
                z3.If(
                    z3.UGT(e.regs[1], bv64(500)),
                    z3.And(
                        st.regs[6] == bv64(500),
                        st.regs[7] == bv64(1),
                        st.regs[8] == bv64(515),
                        z3.ULE(bv64(515), e.regs[3]),
                    ),
                    z3.And(
                        st.regs[6] == e.regs[1],
                        st.regs[7] == bv64(0),
                        st.regs[8] == e.regs[1],
                        z3.ULE(e.regs[1], e.regs[3]),
                    ),
                ),
            ),
            variant=lambda e, st: st.regs[6] - st.regs[9],
            havoc_regs=(9, 10),
            havoc_mem=True,
        ),
    ),
    postcond=_post_trunc,
))
register_spec(ProofSpec(
    name="mako_wrpc_req_exec_witness",
    setup=_setup_req_simple,
    call_handler=_wrpc_call,
))
register_spec(ProofSpec(
    name="mako_wrpc_req_submit_job",
    setup=_setup_req_submit,
    call_handler=_wrpc_call,
    postcond=_post_req_submit,
))
register_spec(ProofSpec(
    name="mako_wrpc_req_job_status",
    setup=_setup_req_simple,
    call_handler=_wrpc_call,
    postcond=_post_req_status,
))
register_spec(ProofSpec(
    name="mako_wrpc_ingest_hex_item",
    setup=_setup_ingest_item,
    call_handler=_wrpc_call,
))
register_spec(ProofSpec(
    name="mako_wrpc_ingest_witness_array",
    setup=_setup_ingest_arr,
    call_handler=_wrpc_call,
    loops=(
        LoopInvariant(
            label=".Liwa_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(128),
                st.regs[19] == _A_BASE,
                st.regs[20] == _B_BASE,
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[4],
                st.regs[23] == _C_BASE,
                st.regs[24] == e.regs[6],
                st.regs[25] == _D_BASE,
                z3.UGE(st.regs[22], bv64(1)),
                z3.ULE(st.regs[22], bv64(256)),
                z3.ULE(st.regs[26], st.regs[22]),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                load_le(st.mem, st.sp + bv64(80), 8) == e.regs[27],
            ),
            variant=lambda e, st: st.regs[22] - st.regs[26],
            havoc_regs=tuple(range(19)) + (26, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, st: z3.Implies(
        st.regs[0] == _MAKO_OK,
        z3.ULE(load_le(st.mem, _D_BASE, 8), e.regs[4]),
    ),
))
register_spec(ProofSpec(
    name="mako_wrpc_ingest_opt_field",
    setup=_setup_ingest_opt,
    call_handler=_wrpc_call,
))
register_spec(ProofSpec(
    name="mako_wrpc_ingest_exec_witness",
    setup=_setup_ingest_ew,
    call_handler=_wrpc_call,
))
register_spec(ProofSpec(
    name="mako_wrpc_parse_job_status",
    setup=_setup_parse_status,
    call_handler=_wrpc_call,
    postcond=_post_parse_status,
))
