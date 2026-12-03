"""100% formal machine-code proofs for src/common/consensus/tx.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_RLP_SYNTAX = bv64(-5)
_ERR_RLP_CANON = bv64(-6)
_ERR_UNSUPPORTED = bv64(-16)
_TX_SIZE = 384


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [z3.And(
        z3.UGE(base, stack_lo),
        z3.ULE(length, bv64(st.stack_limit)),
        z3.ULE(base - stack_lo, bv64(st.stack_limit) - length),
    )]
    for rg in st.regions:
        if (not need_w) or rg.writable:
            opts.append(z3.And(
                z3.UGE(base, rg.base),
                z3.ULE(length, rg.length),
                z3.ULE(base - rg.base, rg.length - length),
            ))
    return z3.Or(*opts)


def _is_tx_err(v: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        v == _OK,
        v == _ERR_INVALID,
        v == _ERR_OVERFLOW,
        v == _ERR_RLP_SYNTAX,
        v == _ERR_RLP_CANON,
        v == _ERR_UNSUPPORTED,
    )


# --- mako_tx_detect_type ---

def _post_detect_type(e: SymState, r: SymState) -> z3.BoolRef:
    src, slen = e.regs[0], e.regs[1]
    b0 = load_le(e.mem, src, 1)
    b0_64 = z3.ZeroExt(56, b0)
    is_typed = z3.Or(
        b0 == z3.BitVecVal(1, 8),
        b0 == z3.BitVecVal(2, 8),
        b0 == z3.BitVecVal(3, 8),
        b0 == z3.BitVecVal(4, 8),
        b0 == z3.BitVecVal(0x7e, 8),
    )
    exp = z3.If(
        slen == bv64(0),
        _ERR_RLP_SYNTAX,
        z3.If(
            z3.UGE(b0, z3.BitVecVal(0xc0, 8)),
            bv64(0),
            z3.If(is_typed, b0_64, _ERR_UNSUPPORTED),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_tx_detect_type",
    setup=lambda st: st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False)),
    postcond=_post_detect_type,
))


# --- Shared compositional call handler for tx decoder functions ---

def _tx_dec_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target == "mako_bytes_zero":
        dst, n = st.regs[0], st.regs[1]
        obligations.append((f"bz_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, dst, n, True))))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((f"bc_d_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, dst, n, True))))
        obligations.append((f"bc_s_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, src, n, False))))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_keccak256":
        out_p, data_p, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_p, 32, True, obligations, f"kec_o_{st.pc:x}")
        obligations.append((
            f"kec_d_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, data_p, n, False)),
        ))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_tx_detect_type":
        src_p, slen = st.regs[0], st.regs[1]
        obligations.append((
            f"dt_s_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, src_p, slen, False)),
        ))
        res = z3.BitVec(f"dt_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0),
            res == bv64(1),
            res == bv64(2),
            res == bv64(3),
            res == bv64(4),
            res == bv64(0x7e),
            res == _ERR_RLP_SYNTAX,
            res == _ERR_UNSUPPORTED,
        ))
        st.path_conds.append(z3.Implies(res == bv64(0), z3.UGE(slen, bv64(1))))
        st.path_conds.append(z3.Implies(
            z3.Or(
                res == bv64(1), res == bv64(2), res == bv64(3), res == bv64(4), res == bv64(0x7e)
            ),
            z3.UGE(slen, bv64(1)),
        ))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rlp_expect_empty":
        check_mem_access(st, st.regs[0], 16, False, obligations, f"ee_{st.pc:x}")
        res = z3.BitVec(f"ee_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_RLP_CANON))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_u64", "mako_tx_decode_bool"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"du64_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"du64_c_{st.pc:x}")
        res = z3.BitVec(f"du64_st_{st.steps}", 64)
        val = z3.BitVec(f"du64_v_{st.steps}", 64)
        st.path_conds.append(_is_tx_err(res))
        if target == "mako_tx_decode_bool":
            st.path_conds.append(z3.Implies(res == _OK, z3.ULE(val, bv64(1))))
        st.mem = store_le(st.mem, out_p, val, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_u256", "mako_rlp_decode_b256"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 32, True, obligations, f"d32_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"d32_c_{st.pc:x}")
        res = z3.BitVec(f"d32_st_{st.steps}", 64)
        st.path_conds.append(_is_tx_err(res))
        st.mem = store_le(st.mem, out_p, z3.BitVec(f"d32_v_{st.steps}", 256), 32)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rlp_decode_addr":
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 20, True, obligations, f"da_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"da_c_{st.pc:x}")
        res = z3.BitVec(f"da_st_{st.steps}", 64)
        st.path_conds.append(_is_tx_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_bytes", "mako_rlp_decode_list"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 16, True, obligations, f"dsl_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"dsl_c_{st.pc:x}")
        res = z3.BitVec(f"dsl_st_{st.steps}", 64)
        st.path_conds.append(_is_tx_err(res))
        if "sl_ptr" in st.sym_addrs:
            sl_p, sl_l = st.sym_addrs["sl_ptr"], st.sym_addrs["sl_len"]
            st.mem = store_le(st.mem, out_p, z3.Concat(sl_l, sl_p), 16)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_tx_decode_opt_addr":
        addr_p, has_p, cur_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, addr_p, 20, True, obligations, f"doa_a_{st.pc:x}")
        check_mem_access(st, has_p, 8, True, obligations, f"doa_h_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"doa_c_{st.pc:x}")
        res = z3.BitVec(f"doa_st_{st.steps}", 64)
        has_v = z3.BitVec(f"doa_has_{st.steps}", 64)
        st.path_conds.append(_is_tx_err(res))
        st.path_conds.append(z3.Or(has_v == bv64(0), has_v == bv64(1)))
        st.mem = store_le(st.mem, has_p, has_v, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in (
        "mako_tx_decode_sig",
        "mako_tx_decode_1559_prefix",
        "mako_tx_decode_legacy",
        "mako_tx_decode_eip2930",
        "mako_tx_decode_eip1559",
        "mako_tx_decode_eip4844",
        "mako_tx_decode_eip7702",
        "mako_tx_decode_deposit",
    ):
        tx_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, tx_p, _TX_SIZE, True, obligations, f"txs_t_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"txs_c_{st.pc:x}")
        res = z3.BitVec(f"txs_st_{st.steps}", 64)
        st.path_conds.append(_is_tx_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- mako_tx_decode_bool ---

def _setup_bool(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(8), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_tx_decode_bool",
    setup=_setup_bool,
    precond=lambda st: _disjoint(st.regs[0], bv64(8), st.regs[1], bv64(16)),
    call_handler=_tx_dec_call_handler,
    postcond=lambda e, r: z3.And(
        _is_tx_err(r.regs[0]),
        z3.Implies(r.regs[0] == _OK, z3.ULE(load_le(r.mem, e.regs[0], 8), bv64(1))),
    ),
))


# --- mako_tx_decode_opt_addr ---

def _setup_opt_addr(st: SymState) -> None:
    sl_p = z3.BitVec("sl_ptr", 64)
    sl_l = z3.BitVec("sl_len", 64)
    st.sym_addrs["sl_ptr"] = sl_p
    st.sym_addrs["sl_len"] = sl_l
    st.regions.extend([
        MemRegion("addr", st.regs[0], bv64(20), writable=True),
        MemRegion("has", st.regs[1], bv64(8), writable=True),
        MemRegion("cur", st.regs[2], bv64(16), writable=True),
        MemRegion("sl_buf", sl_p, sl_l, writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[1], bv64(8)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[2], bv64(16)))
    st.path_conds.append(_disjoint(st.regs[1], bv64(8), st.regs[2], bv64(16)))


register_spec(ProofSpec(
    name="mako_tx_decode_opt_addr",
    setup=_setup_opt_addr,
    call_handler=_tx_dec_call_handler,
    postcond=lambda e, r: _is_tx_err(r.regs[0]),
))


# --- Tx field decoders & top-level mako_tx_decode ---

def _setup_tx_cur(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tx", st.regs[0], bv64(_TX_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_TX_SIZE), st.regs[1], bv64(16)))


for _fn in (
    "mako_tx_decode_sig",
    "mako_tx_decode_1559_prefix",
    "mako_tx_decode_legacy",
    "mako_tx_decode_eip2930",
    "mako_tx_decode_eip1559",
    "mako_tx_decode_eip4844",
    "mako_tx_decode_eip7702",
    "mako_tx_decode_deposit",
):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_tx_cur,
        call_handler=_tx_dec_call_handler,
        postcond=lambda e, r: _is_tx_err(r.regs[0]),
    ))


def _setup_tx_decode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tx", st.regs[0], bv64(_TX_SIZE), writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_TX_SIZE), st.regs[1], st.regs[2]))


register_spec(ProofSpec(
    name="mako_tx_decode",
    setup=_setup_tx_decode,
    call_handler=_tx_dec_call_handler,
    postcond=lambda e, r: _is_tx_err(r.regs[0]),
))
