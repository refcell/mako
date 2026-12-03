"""100% formal machine-code proofs for src/proof/proposer/proposer.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_NOT_FOUND = bv64(-13)


# --- 1. mako_proposer_next_target ---

def _post_next_target(e: SymState, r: SymState) -> z3.BoolRef:
    cur, iv, fin, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    sum65 = z3.ZeroExt(1, cur) + z3.ZeroExt(1, iv)
    ovf = z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1)
    tgt = cur + iv
    return z3.If(
        iv == bv64(0),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
        z3.If(
            ovf,
            z3.And(r.regs[0] == _MAKO_ERR_OVERFLOW, r.mem.eq_mem(e.mem)),
            z3.If(
                z3.UGT(tgt, fin),
                z3.And(r.regs[0] == _MAKO_ERR_NOT_FOUND, r.mem.eq_mem(e.mem)),
                z3.And(
                    r.regs[0] == _MAKO_OK,
                    load_le(r.mem, out_p, 8) == tgt,
                    z3.UGT(tgt, cur),
                    z3.ULE(tgt, fin),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_proposer_next_target",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[3], bv64(8), writable=True)),
    postcond=_post_next_target,
))


# --- 2. mako_proposer_checkpoint_count ---

def _post_ckpt_count(e: SymState, r: SymState) -> z3.BoolRef:
    start, end, iv, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    span = end - start
    q = z3.UDiv(span, iv)
    rem = span - q * iv
    valid = z3.And(iv != bv64(0), z3.ULT(start, end), rem == bv64(0))
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == _MAKO_OK,
            load_le(r.mem, out_p, 8) == q,
            z3.UGT(q, bv64(0)),
            start + q * iv == end,
        ),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_proposer_checkpoint_count",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[3], bv64(8), writable=True)),
    postcond=_post_ckpt_count,
))


# --- 3. mako_proposer_build_proposal ---

def _build_prop_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_proof_output_root_v0":
        raise AssertionError(f"unexpected target {target}")
    check_mem_access(st, st.regs[0], 32, True, obligations, f"bp_or_o_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 32, False, obligations, f"bp_or_s_0x{st.pc:x}")
    check_mem_access(st, st.regs[2], 32, False, obligations, f"bp_or_w_0x{st.pc:x}")
    check_mem_access(st, st.regs[3], 32, False, obligations, f"bp_or_h_0x{st.pc:x}")
    clobber_caller_saved(st, f"bpor_{st.steps}")


register_spec(ProofSpec(
    name="mako_proposer_build_proposal",
    setup=lambda st: (
        st.regions.append(MemRegion("state", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("withdraw", st.regs[2], bv64(32), writable=False)),
        st.regions.append(MemRegion("bhash", st.regs[3], bv64(32), writable=False)),
        st.regions.append(MemRegion("out", st.regs[5], bv64(64), writable=True)),
    ),
    call_handler=_build_prop_call,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[5] + bv64(32), 8) == e.regs[0],
        load_le(r.mem, e.regs[5] + bv64(40), 8) == e.regs[4],
        load_le(r.mem, e.regs[5] + bv64(48), 8) == bv64(0),
    ),
))


# --- 4. mako_proposer_validate_intermediates ---

def _setup_val_interm(st: SymState) -> None:
    n_bytes = st.regs[2] << bv64(5)
    st.regions.append(MemRegion("claimed", st.regs[0], n_bytes, writable=False))
    st.regions.append(MemRegion("expected", st.regs[1], n_bytes, writable=False))
    st.regions.append(MemRegion("out_bad", st.regs[3], bv64(8), writable=True))


def _val_interm_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.ULE(st.regs[4], e.regs[2]),
        st.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_proposer_validate_intermediates",
    setup=_setup_val_interm,
    precond=lambda st: z3.ULE(st.regs[2], bv64(1 << 20)),
    loops=(
        LoopInvariant(
            label=".Lpvi_loop",
            invariant=_val_interm_inv,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == _MAKO_OK, r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, z3.ULT(load_le(r.mem, e.regs[3], 8), e.regs[2])),
    ),
))
