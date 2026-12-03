"""100% formal machine-code proofs for src/proof/client/l1_head_deriver.S (7 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_BOUNDS = bv64(-4)
ERR_NOT_FOUND = bv64(-13)
ERR_CRYPTO = bv64(-15)
ERR_UNSUP = bv64(-16)

A_BASE = bv64(0x1000_0000)
B_BASE = bv64(0x2000_0000)
C_BASE = bv64(0x3000_0000)
D_BASE = bv64(0x4000_0000)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    conds = [
        st.sp == e.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, st.sp + bv64(16 + 8 * i), 8) == e.regs[r])
    return z3.And(*conds)


def _eq32(mem, p1: z3.BitVecRef, p2: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        *[load_le(mem, p1 + bv64(i * 8), 8) == load_le(mem, p2 + bv64(i * 8), 8) for i in range(4)]
    )


def _l1_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_l1_verify_chain_link":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"l1_cl0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"l1_cl1_0x{st.pc:x}")
        clobber_caller_saved(st, f"cl_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_CRYPTO))
        return
    if target == "mako_blob_verify_versioned_hash":
        check_mem_access(st, st.regs[0], 48, False, obligations, f"l1_bv0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l1_bv1_0x{st.pc:x}")
        clobber_caller_saved(st, f"bv_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID))
        return
    if target == "mako_proof_valid_chain_id":
        clobber_caller_saved(st, f"cid_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return
    if target == "mako_l1_check_prologue_claim":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"l1_pc0_0x{st.pc:x}")
        clobber_caller_saved(st, f"pc_{st.steps}")
        st.path_conds.append(
            z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1), st.regs[0] == ERR_CRYPTO)
        )
        return
    raise AssertionError(f"unexpected target {target}")


# 1. mako_l1_origin_sync_start
def _post_sync_start(e: SymState, st: SymState) -> z3.BoolRef:
    safe, timeout, gen = e.regs[0], e.regs[1], e.regs[2]
    sat = z3.If(z3.UGE(safe, timeout), safe - timeout, bv64(0))
    return st.regs[0] == z3.If(z3.ULT(sat, gen), gen, sat)


register_spec(ProofSpec(
    name="mako_l1_origin_sync_start",
    setup=lambda st: None,
    postcond=_post_sync_start,
))


# 2. mako_l1_beacon_slot
def _setup_slot(st: SymState) -> None:
    st.regs[3] = A_BASE
    st.regions.append(MemRegion("out_slot", A_BASE, bv64(8), writable=True))


def _post_slot(e: SymState, st: SymState) -> z3.BoolRef:
    ts, gen, stime = e.regs[0], e.regs[1], e.regs[2]
    ok = z3.And(stime != bv64(0), z3.UGE(ts, gen))
    return z3.If(
        ok,
        z3.And(st.regs[0] == bv64(0), load_le(st.mem, A_BASE, 8) == z3.UDiv(ts - gen, stime)),
        st.regs[0] == ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_l1_beacon_slot",
    setup=_setup_slot,
    postcond=_post_slot,
))


# 3. mako_l1_check_prologue_claim
def _setup_prol(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regions.append(MemRegion("boot", A_BASE, bv64(128), writable=False))


def _post_prol(e: SymState, st: SymState) -> z3.BoolRef:
    claimed = load_le(e.mem, A_BASE + bv64(96), 8)
    safe = e.regs[1]
    eq_roots = _eq32(e.mem, A_BASE + bv64(32), A_BASE + bv64(64))
    return st.regs[0] == z3.If(
        z3.UGT(claimed, safe),
        bv64(0),
        z3.If(z3.And(claimed == safe, eq_roots), bv64(1), ERR_CRYPTO),
    )


register_spec(ProofSpec(
    name="mako_l1_check_prologue_claim",
    setup=_setup_prol,
    postcond=_post_prol,
))


# 4. mako_l1_verify_chain_link
def _setup_link(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("child", A_BASE, bv64(128), writable=False))
    st.regions.append(MemRegion("parent", B_BASE, bv64(128), writable=False))


def _post_link(e: SymState, st: SymState) -> z3.BoolRef:
    c_num = load_le(e.mem, A_BASE + bv64(64), 8)
    c_ts = load_le(e.mem, A_BASE + bv64(72), 8)
    c_bc = load_le(e.mem, A_BASE + bv64(80), 8)
    c_mb = load_le(e.mem, A_BASE + bv64(88), 8)
    p_num = load_le(e.mem, B_BASE + bv64(64), 8)
    p_ts = load_le(e.mem, B_BASE + bv64(72), 8)
    ok = z3.And(
        p_num != bv64(0xFFFF_FFFF_FFFF_FFFF),
        c_num == p_num + bv64(1),
        z3.UGT(c_ts, p_ts),
        z3.ULE(c_bc, c_mb),
        _eq32(e.mem, A_BASE + bv64(32), B_BASE),
    )
    return st.regs[0] == z3.If(ok, bv64(0), ERR_CRYPTO)


register_spec(ProofSpec(
    name="mako_l1_verify_chain_link",
    setup=_setup_link,
    postcond=_post_link,
))


# 5. mako_l1_walk_back_to_number
def _setup_walk(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[2] = B_BASE
    st.regs[4] = C_BASE
    st.regions.append(MemRegion("chain", A_BASE, bv64(64 * 128), writable=False))
    st.regions.append(MemRegion("head_hash", B_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("out_idx", C_BASE, bv64(8), writable=True))


def _inv_walk(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == A_BASE,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[3],
        st.regs[22] == C_BASE,
        z3.UGT(e.regs[1], bv64(0)),
        z3.ULE(e.regs[1], bv64(64)),
        z3.ULT(st.regs[23], e.regs[1]),
    )


def _post_walk(e: SymState, st: SymState) -> z3.BoolRef:
    clen = e.regs[1]
    return z3.If(
        z3.Or(clen == bv64(0), z3.UGT(clen, bv64(64))),
        st.regs[0] == ERR_INVALID,
        z3.Implies(
            st.regs[0] == bv64(0),
            z3.ULT(load_le(st.mem, C_BASE, 8), clen),
        ),
    )


register_spec(ProofSpec(
    name="mako_l1_walk_back_to_number",
    setup=_setup_walk,
    postcond=_post_walk,
    call_handler=_l1_call,
    loops=(LoopInvariant(
        label=".Lwb_loop",
        invariant=_inv_walk,
        variant=lambda e, st: st.regs[20] - st.regs[23],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 21, 22, 23, 24, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# 6. mako_l1_validate_blob_sidecar_origin
def _setup_bso(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[2] = C_BASE
    st.regions.append(MemRegion("l1_ref", A_BASE, bv64(128), writable=False))
    st.regions.append(MemRegion("comm", B_BASE, bv64(48), writable=False))
    st.regions.append(MemRegion("vhash", C_BASE, bv64(32), writable=False))


def _post_bso(e: SymState, st: SymState) -> z3.BoolRef:
    bc = load_le(e.mem, A_BASE + bv64(80), 8)
    mb = load_le(e.mem, A_BASE + bv64(88), 8)
    idx = e.regs[3]
    in_rng = z3.And(z3.ULE(bc, mb), z3.ULT(idx, bc))
    return z3.If(
        in_rng,
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_INVALID),
        st.regs[0] == ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_l1_validate_blob_sidecar_origin",
    setup=_setup_bso,
    postcond=_post_bso,
    call_handler=_l1_call,
))


# 7. mako_l1_validate_boot_consistency
def _setup_vbc(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("boot", A_BASE, bv64(128), writable=False))
    st.regions.append(MemRegion("l1_ref", B_BASE, bv64(128), writable=False))


def _post_vbc(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == bv64(1),
        st.regs[0] == ERR_UNSUP,
        st.regs[0] == ERR_BOUNDS,
        st.regs[0] == ERR_CRYPTO,
    )


register_spec(ProofSpec(
    name="mako_l1_validate_boot_consistency",
    setup=_setup_vbc,
    postcond=_post_vbc,
    call_handler=_l1_call,
))
