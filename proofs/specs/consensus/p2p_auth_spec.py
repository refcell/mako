"""100% formal machine-code proofs for src/consensus/p2p/auth.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_SEEN_CAP = 64
_SEEN_E_SIZE = 40
_SEEN_SIZE = 2576


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _auth_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_p2p_payload_signing_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"psh_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"psh_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_secp_ecdsa_sign":
        check_mem_access(st, st.regs[0], 65, True, obligations, f"sig_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sig_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sig_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"sig_k_0x{st.pc:x}")
        tag = f"sig_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_secp_ecrecover_raw":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"ecr_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ecr_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ecr_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"ecr_s_0x{st.pc:x}")
        tag = f"ecr_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_p2p_seen_scan":
        check_mem_access(st, st.regs[0], _SEEN_SIZE, False, obligations, f"pss_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pss_h_0x{st.pc:x}")
        tag = f"pss_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(_SEEN_CAP)), res == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _pss_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sc = e.regs[0]
    cnt = load_le(e.mem, sc + bv64(0), 8)
    return z3.And(
        st.regs[0] == sc,
        st.regs[1] == e.regs[1],
        st.regs[3] == cnt,
        st.regs[8] == sc + bv64(16),
        st.regs[9] == bv64(_SEEN_E_SIZE),
        z3.ULE(cnt, bv64(_SEEN_CAP)),
        z3.ULE(st.regs[10], cnt),
        z3.ULE(st.regs[11], st.regs[10]),
        st.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_p2p_sign_envelope",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("sig", st.regs[0], bv64(65), writable=True),
            MemRegion("pl", st.regs[2], st.regs[3], writable=False),
            MemRegion("priv", st.regs[4], bv64(32), writable=False),
            MemRegion("k", st.regs[5], bv64(32), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(65), st.regs[2], st.regs[3])),
    ),
    call_handler=_auth_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
register_spec(ProofSpec(
    name="mako_p2p_verify_envelope",
    setup=lambda st: st.regions.extend([
        MemRegion("sig", st.regs[0], bv64(65), writable=False),
        MemRegion("pl", st.regs[2], st.regs[3], writable=False),
        MemRegion("exp", st.regs[4], bv64(20), writable=False),
    ]),
    call_handler=_auth_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
register_spec(ProofSpec(
    name="mako_p2p_seen_init",
    setup=lambda st: st.regions.append(
        MemRegion("sc", st.regs[0], bv64(_SEEN_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
    ),
))
register_spec(ProofSpec(
    name="mako_p2p_seen_scan",
    setup=lambda st: st.regions.extend([
        MemRegion("sc", st.regs[0], bv64(_SEEN_SIZE), writable=False),
        MemRegion("h", st.regs[2], bv64(32), writable=False),
    ]),
    loops=(
        LoopInvariant(
            label=".Lpss_loop",
            invariant=_pss_inv,
            variant=lambda e, st: st.regs[3] - st.regs[10],
            havoc_regs=(10, 11, 12, 13, 14, 15, 16),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(z3.ULE(r.regs[0], bv64(_SEEN_CAP)), r.regs[0] == bv64(-1)),
        r.mem.eq_mem(e.mem),
    ),
))
register_spec(ProofSpec(
    name="mako_p2p_seen_check_and_insert",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("sc", st.regs[0], bv64(_SEEN_SIZE), writable=True),
            MemRegion("h", st.regs[2], bv64(32), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEEN_SIZE), st.regs[2], bv64(32))),
    ),
    precond=lambda st: z3.ULE(load_le(st.mem, st.regs[0] + bv64(0), 8), bv64(_SEEN_CAP)),
    call_handler=_auth_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-14)),
        z3.ULE(load_le(r.mem, e.regs[0] + bv64(0), 8), bv64(_SEEN_CAP)),
    ),
))
