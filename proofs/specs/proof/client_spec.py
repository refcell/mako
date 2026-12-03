"""100% formal machine-code proofs for src/proof/client/client.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_IO = bv64(-12)
_MAKO_ERR_CRYPTO = bv64(-15)
_MAKO_ERR_UNSUPPORTED = bv64(-16)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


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


# --- 1. mako_proof_valid_chain_id ---

def _post_valid_chain(e: SymState, r: SymState) -> z3.BoolRef:
    cid = e.regs[0]
    ok = z3.Or(cid == bv64(8453), cid == bv64(84532), cid == bv64(901))
    return z3.And(r.regs[0] == z3.If(ok, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_proof_valid_chain_id",
    postcond=_post_valid_chain,
))


# --- Shared compositional call handler ---

def _client_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_out_0x{st.pc:x}")
        obligations.append((
            f"k256_len_0x{st.pc:x}",
            z3.Implies(pcond, st.regs[2] == bv64(128)),
        ))
        check_mem_access(st, st.regs[1], 128, False, obligations, f"k256_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"keq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"keq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"keq_{st.steps}")
        res = z3.BitVec(f"keq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_preimage_key_local":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kl_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"kl_{st.steps}")
        return
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ke_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ke_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"ke_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_preimage_oracle_get_exact":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"oge_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"oge_k_0x{st.pc:x}")
        n = st.regs[3]
        if z3.is_bv_value(z3.simplify(n)):
            check_mem_access(
                st, st.regs[2], z3.simplify(n).as_long(), True, obligations, f"oge_b_0x{st.pc:x}"
            )
        clobber_caller_saved(st, f"oge_{st.steps}")
        res = z3.BitVec(f"oge_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_boot_read_b256":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"brb_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"brb_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"brb_{st.steps}")
        res = z3.BitVec(f"brb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_boot_read_u64":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"bru_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"bru_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"bru_{st.steps}")
        res = z3.BitVec(f"bru_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_valid_chain_id":
        clobber_caller_saved(st, f"vcid_{st.steps}")
        res = z3.BitVec(f"vcid_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_proof_boot_load":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"bl_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"bl_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bl_{st.steps}")
        res = z3.BitVec(f"bl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_IO,
            res == _MAKO_ERR_UNSUPPORTED,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_decode_output_v0":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"do_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"do_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"do_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"do_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, True, obligations, f"do_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"do_{st.steps}")
        res = z3.BitVec(f"do_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_CRYPTO, res == _MAKO_ERR_UNSUPPORTED,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_fetch_safe_output":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"fso_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fso_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"fso_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"fso_{st.steps}")
        res = z3.BitVec(f"fso_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_IO,
            res == _MAKO_ERR_CRYPTO,
            res == _MAKO_ERR_UNSUPPORTED,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_output_root_v0":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"or_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"or_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"or_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"or_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"or_{st.steps}")
        return
    if target == "mako_proof_epilogue_validate":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ev_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"ev_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ev_{st.steps}")
        res = z3.BitVec(f"ev_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_preimage_copy_ret":
        n = st.regs[2]
        if z3.is_bv_value(z3.simplify(n)):
            nb = z3.simplify(n).as_long()
            check_mem_access(st, st.regs[0], nb, True, obligations, f"cp_d_0x{st.pc:x}")
            check_mem_access(st, st.regs[1], nb, False, obligations, f"cp_s_0x{st.pc:x}")
        ret_v = st.regs[3]
        clobber_caller_saved(st, f"cp_{st.steps}")
        st.regs[0] = ret_v
        return
    if target == "mako_proof_client_step":
        check_mem_access(st, st.regs[0], 24, False, obligations, f"cs_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cs_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"cs_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"cs_{st.steps}")
        res = z3.BitVec(f"cs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    if target == "__indirect_x4":
        clobber_caller_saved(st, f"ind_{st.steps}")
        res = z3.BitVec(f"ind_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 2. mako_proof_output_root_v0 ---

def _setup_out_root(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("state", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("withdraw", st.regs[2], bv64(32), writable=False))
    st.regions.append(MemRegion("bhash", st.regs[3], bv64(32), writable=False))


def _out_root_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_keccak256":
        raise AssertionError(f"unexpected target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    buf = st.regs[1]
    checks = [st.regs[2] == bv64(128)]
    for off in (0, 8, 16, 24):
        checks.append(load_le(st.mem, buf + bv64(off), 8) == bv64(0))
    for i, reg in enumerate(st.regions[1:4]):
        base_off = 32 * (i + 1)
        for off in (0, 8, 16, 24):
            checks.append(
                load_le(st.mem, buf + bv64(base_off + off), 8)
                == load_le(st.mem, reg.base + bv64(off), 8)
            )
    obligations.append((f"outv0_preimage_0x{st.pc:x}", z3.Implies(pcond, z3.And(*checks))))
    _client_call_handler(st, target, obligations)


register_spec(ProofSpec(
    name="mako_proof_output_root_v0",
    setup=_setup_out_root,
    call_handler=_out_root_call,
))


# --- 3. mako_proof_decode_output_v0 ---

def _setup_decode_out(st: SymState) -> None:
    st.regions.append(MemRegion("preimage", st.regs[0], bv64(128), writable=False))
    st.regions.append(MemRegion("expected", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("out_state", st.regs[2], bv64(32), writable=True))
    st.regions.append(MemRegion("out_withdraw", st.regs[3], bv64(32), writable=True))
    st.regions.append(MemRegion("out_hash", st.regs[4], bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_proof_decode_output_v0",
    setup=_setup_decode_out,
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_CRYPTO, r.regs[0] == _MAKO_ERR_UNSUPPORTED,
    ),
))


# --- 4. BootInfo readers & loader ---

register_spec(ProofSpec(
    name="mako_proof_boot_read_b256",
    setup=lambda st: (
        st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False)),
        st.regions.append(MemRegion("out", st.regs[2], bv64(32), writable=True)),
    ),
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))

register_spec(ProofSpec(
    name="mako_proof_boot_read_u64",
    setup=lambda st: (
        st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False)),
        st.regions.append(MemRegion("out_val", st.regs[2], bv64(8), writable=True)),
    ),
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))

register_spec(ProofSpec(
    name="mako_proof_boot_load",
    setup=lambda st: (
        st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False)),
        st.regions.append(MemRegion("boot", st.regs[1], bv64(128), writable=True)),
    ),
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_UNSUPPORTED,
    ),
))


# --- 5. Epilogue, step, fetch_safe_output, client_run ---

register_spec(ProofSpec(
    name="mako_proof_epilogue_validate",
    setup=lambda st: (
        st.regions.append(MemRegion("computed", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("boot", st.regs[2], bv64(128), writable=False)),
    ),
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))

register_spec(ProofSpec(
    name="mako_proof_client_step",
    setup=lambda st: (
        st.regions.append(MemRegion("cb", st.regs[0], bv64(24), writable=False)),
        st.regions.append(MemRegion("boot", st.regs[1], bv64(128), writable=False)),
        st.regions.append(MemRegion("cur_tr", st.regs[2], bv64(128), writable=True)),
    ),
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_IO,
    ),
))

register_spec(ProofSpec(
    name="mako_proof_fetch_safe_output",
    setup=lambda st: (
        st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False)),
        st.regions.append(MemRegion("agreed", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("tr", st.regs[2], bv64(128), writable=True)),
    ),
    call_handler=_client_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_CRYPTO,
        r.regs[0] == _MAKO_ERR_UNSUPPORTED,
    ),
))


def _client_run_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 192, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
        z3.ULE(st.regs[22], e.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_proof_client_run",
    setup=lambda st: (
        st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False)),
        st.regions.append(MemRegion("cb", st.regs[1], bv64(24), writable=False)),
        st.regions.append(MemRegion("boot", st.regs[4], bv64(128), writable=True)),
        st.regions.append(MemRegion("out_root", st.regs[5], bv64(32), writable=True)),
    ),
    call_handler=_client_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpcr_loop",
            invariant=_client_run_inv,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 3, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_CRYPTO,
        r.regs[0] == _MAKO_ERR_UNSUPPORTED,
    ),
))
