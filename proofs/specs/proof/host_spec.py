"""100% formal machine-code proofs for src/proof/host/host.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_IO = bv64(-12)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_FULL = bv64(-14)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


# --- 1. mako_proof_host_init ---

register_spec(ProofSpec(
    name="mako_proof_host_init",
    setup=lambda st: st.regions.append(MemRegion("srv", st.regs[0], bv64(48), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[4],
        load_le(r.mem, e.regs[0] + bv64(32), 8) == e.regs[5],
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
    ),
))


# --- Shared host call handler ---

def _host_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_keccak256", "mako_sha256"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"h_hash_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"hh_{st.steps}")
        return
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"h_ke_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"h_ke_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"hke_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_preimage_key_local":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"h_kl_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"hkl_{st.steps}")
        return
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"h_sp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"h_sp_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"hsp_{st.steps}")
        res = z3.BitVec(f"hsp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"h_sg_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"h_sg_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"h_sg_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"hsg_{st.steps}")
        res = z3.BitVec(f"hsg_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_NOT_FOUND))
        st.regs[0] = res
        return
    if target in ("mako_proof_host_put_local_b256", "mako_proof_host_put_local_u64"):
        check_mem_access(st, st.regs[0], 48, True, obligations, f"h_pl_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"hpl_{st.steps}")
        res = z3.BitVec(f"hpl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_oracle_read_req":
        check_mem_access(st, st.regs[1], 32, True, obligations, f"h_rr_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"hrr_{st.steps}")
        res = z3.BitVec(f"hrr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_oracle_write_resp":
        clobber_caller_saved(st, f"hwr_{st.steps}")
        res = z3.BitVec(f"hwr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    if target == "mako_preimage_hint_read":
        check_mem_access(st, st.regs[3], 8, True, obligations, f"h_hr_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"hhr_{st.steps}")
        res = z3.BitVec(f"hhr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_host_split_hint":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"h_sh_tl_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"h_sh_do_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"h_sh_dl_0x{st.pc:x}")
        clobber_caller_saved(st, f"hsh_{st.steps}")
        res = z3.BitVec(f"hsh_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_preimage_hint_ack":
        clobber_caller_saved(st, f"ha_{st.steps}")
        res = z3.BitVec(f"ha_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    if target == "__indirect_x22":
        clobber_caller_saved(st, f"hcb_{st.steps}")
        res = z3.BitVec(f"hcb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


# --- 2. Putters & Boot Seeder ---

def _setup_put_hash(st: SymState) -> None:
    st.regions.append(MemRegion("store", st.regs[0], bv64(48), writable=True))
    st.regions.append(MemRegion("val", st.regs[1], st.regs[2], writable=False))
    st.regions.append(MemRegion("out_hash", st.regs[3], bv64(32), writable=True))


for _fn in ("mako_proof_host_put_keccak", "mako_proof_host_put_sha256"):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_put_hash,
        call_handler=_host_call,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
        ),
    ))

register_spec(ProofSpec(
    name="mako_proof_host_put_local_b256",
    setup=lambda st: (
        st.regions.append(MemRegion("store", st.regs[0], bv64(48), writable=True)),
        st.regions.append(MemRegion("val", st.regs[2], bv64(32), writable=False)),
    ),
    call_handler=_host_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))

register_spec(ProofSpec(
    name="mako_proof_host_put_local_u64",
    setup=lambda st: st.regions.append(MemRegion("store", st.regs[0], bv64(48), writable=True)),
    call_handler=_host_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))

register_spec(ProofSpec(
    name="mako_proof_host_seed_boot",
    setup=lambda st: (
        st.regions.append(MemRegion("store", st.regs[0], bv64(48), writable=True)),
        st.regions.append(MemRegion("boot", st.regs[1], bv64(128), writable=False)),
    ),
    call_handler=_host_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 3. mako_proof_host_split_hint ---

def _setup_split_hint(st: SymState) -> None:
    st.regions.append(MemRegion("hint", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out_tl", st.regs[2], bv64(8), writable=True))
    st.regions.append(MemRegion("out_do", st.regs[3], bv64(8), writable=True))
    st.regions.append(MemRegion("out_dl", st.regs[4], bv64(8), writable=True))


def _split_hint_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        z3.ULE(st.regs[5], e.regs[1]),
        z3.Or(st.regs[6] == bv64(0), st.regs[6] == bv64(1)),
        z3.Implies(st.regs[6] == bv64(1), z3.ULT(st.regs[7], st.regs[5])),
        st.mem.eq_mem(e.mem),
    )


def _split_hint_post(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[1]
    tl = load_le(r.mem, e.regs[2], 8)
    do = load_le(r.mem, e.regs[3], 8)
    dl = load_le(r.mem, e.regs[4], 8)
    return z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
        z3.Implies(
            r.regs[0] == _MAKO_OK,
            z3.And(
                z3.UGT(tl, bv64(0)),
                do == tl + bv64(1),
                z3.UGT(dl, bv64(0)),
                do + dl == n,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_proof_host_split_hint",
    setup=_setup_split_hint,
    precond=lambda st: z3.And(
        _disjoint(st.regs[2], bv64(8), st.regs[3], bv64(8)),
        _disjoint(st.regs[2], bv64(8), st.regs[4], bv64(8)),
        _disjoint(st.regs[3], bv64(8), st.regs[4], bv64(8)),
    ),
    loops=(
        LoopInvariant(
            label=".Lhsh_loop",
            invariant=_split_hint_inv,
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(5, 6, 7, 8),
        ),
    ),
    postcond=_split_hint_post,
))


# --- 4. Server loop handlers ---

register_spec(ProofSpec(
    name="mako_proof_host_serve_preimage",
    setup=lambda st: st.regions.append(MemRegion("srv", st.regs[0], bv64(48), writable=True)),
    call_handler=_host_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))

register_spec(ProofSpec(
    name="mako_proof_host_serve_hint",
    setup=lambda st: (
        st.regions.append(MemRegion("srv", st.regs[0], bv64(48), writable=False)),
        st.regions.append(MemRegion("scratch", st.regs[1], st.regs[2], writable=True)),
    ),
    call_handler=_host_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_FULL,
    ),
))
