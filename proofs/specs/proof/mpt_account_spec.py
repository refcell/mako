"""100% formal machine-code proofs for src/proof/mpt/account_proof.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_RLP_SYNTAX = bv64(-5)
_MAKO_ERR_RLP_CANON = bv64(-6)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_CRYPTO = bv64(-15)


def _acct_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_rlp_decode_list", "mako_rlp_decode_u64", "mako_rlp_decode_u256",
                  "mako_rlp_decode_b256", "mako_rlp_expect_empty"):
        clobber_caller_saved(st, f"rlp_{st.steps}")
        res = z3.BitVec(f"rlp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_OVERFLOW,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_RLP_CANON,
        ))
        st.regs[0] = res
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ap_k_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_mpt_verify_proof":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ap_vp_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ap_vp_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"ap_vp_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"ap_vp_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"vp_{st.steps}")
        res = z3.BitVec(f"vp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_NOT_FOUND,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_CRYPTO,
            res == _MAKO_ERR_BOUNDS,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_decode_account":
        check_mem_access(st, st.regs[2], 112, True, obligations, f"ap_da_0x{st.pc:x}")
        clobber_caller_saved(st, f"da_{st.steps}")
        res = z3.BitVec(f"da_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_OVERFLOW,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_RLP_CANON,
        ))
        st.regs[0] = res
        return
    if target == "mako_trie_empty_root":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ap_er_0x{st.pc:x}")
        clobber_caller_saved(st, f"er_{st.steps}")
        return
    if target == "mako_mpt_verify_account":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ap_va_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 112, True, obligations, f"ap_va_o_0x{st.pc:x}")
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
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_mpt_decode_account",
    setup=lambda st: (
        st.regions.append(MemRegion("rlp", st.regs[0], st.regs[1], writable=False)),
        st.regions.append(MemRegion("out", st.regs[2], bv64(112), writable=True)),
    ),
    call_handler=_acct_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_RLP_CANON,
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_verify_account",
    setup=lambda st: (
        st.regions.append(MemRegion("root", st.regs[0], bv64(32), writable=False)),
        st.regions.append(MemRegion("addr", st.regs[1], bv64(20), writable=False)),
        st.regions.append(MemRegion("store", st.regs[2], bv64(48), writable=False)),
        st.regions.append(MemRegion("out", st.regs[3], bv64(112), writable=True)),
    ),
    call_handler=_acct_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_RLP_CANON,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_verify_storage",
    setup=lambda st: (
        st.regions.append(MemRegion("sroot", st.regs[0], bv64(32), writable=False)),
        st.regions.append(MemRegion("slot", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("store", st.regs[2], bv64(48), writable=False)),
        st.regions.append(MemRegion("out", st.regs[3], bv64(32), writable=True)),
    ),
    call_handler=_acct_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_RLP_CANON,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_verify_l2_withdrawals_root",
    setup=lambda st: (
        st.regions.append(MemRegion("root", st.regs[0], bv64(32), writable=False)),
        st.regions.append(MemRegion("store", st.regs[1], bv64(48), writable=False)),
        st.regions.append(MemRegion("out", st.regs[2], bv64(32), writable=True)),
    ),
    call_handler=_acct_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_RLP_CANON,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))
