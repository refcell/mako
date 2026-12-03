"""100% formal machine-code proofs for src/proof/client/eip2935.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_RLP_SYNTAX = bv64(-5)
_MAKO_ERR_RLP_CANON = bv64(-6)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_CRYPTO = bv64(-15)
_WIN = bv64(8191)


# --- 1. mako_eip2935_ring_slot (proves exact modular formula & slot < 8191 for all u64) ---

def _post_ring_slot(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, tgt = e.regs[0], e.regs[1]
    diff = z3.If(z3.UGE(hdr, tgt), hdr - tgt, bv64(0))
    rem_tgt = tgt - z3.UDiv(tgt, _WIN) * _WIN
    rem_hdr = hdr - z3.UDiv(hdr, _WIN) * _WIN
    exp = z3.If(z3.ULE(diff, _WIN), rem_tgt, rem_hdr)
    return z3.And(
        r.regs[0] == exp,
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_eip2935_ring_slot",
    postcond=_post_ring_slot,
))


# --- 2. mako_eip2935_lookup ---

def _e29_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_eip2935_ring_slot":
        clobber_caller_saved(st, f"rs_{st.steps}")
        res = z3.BitVec(f"rs_r_{st.steps}", 64)
        st.path_conds.append(z3.ULT(res, _WIN))
        st.regs[0] = res
        return
    if target == "mako_mpt_verify_account":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"e29_va_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 112, True, obligations, f"e29_va_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"va_{st.steps}")
        res = z3.BitVec(f"va_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_OVERFLOW,
            res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_RLP_CANON,
            res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_verify_storage":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"e29_vs_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"e29_vs_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"e29_vs_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"vs_{st.steps}")
        res = z3.BitVec(f"vs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_OVERFLOW,
            res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_RLP_CANON,
            res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    if target == "mako_u256_to_be":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"e29_be_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"e29_be_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"be_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_eip2935_lookup",
    setup=lambda st: (
        st.regions.append(MemRegion("root", st.regs[0], bv64(32), writable=False)),
        st.regions.append(MemRegion("store", st.regs[3], bv64(48), writable=False)),
        st.regions.append(MemRegion("out", st.regs[4], bv64(32), writable=True)),
    ),
    call_handler=_e29_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_RLP_CANON,
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))
