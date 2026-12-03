"""100% formal machine-code proofs for src/common/consensus/receipt.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_BOUNDS = bv64(-4)
_ERR_RLP_SYNTAX = bv64(-5)
_ERR_RLP_CANON = bv64(-6)
_ERR_UNSUPPORTED = bv64(-16)

_WD_SIZE = 48
_LOG_SIZE = 176
_RCPT_SIZE = 320


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    base_s = z3.simplify(base)
    len_s = z3.simplify(length)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [z3.And(
        z3.UGE(base_s, stack_lo),
        z3.ULE(len_s, bv64(st.stack_limit)),
        z3.ULE(z3.simplify(base_s - stack_lo), z3.simplify(bv64(st.stack_limit) - len_s)),
    )]
    for rg in st.regions:
        if (not need_w) or rg.writable:
            opts.append(z3.And(
                z3.UGE(base_s, rg.base),
                z3.ULE(len_s, rg.length),
                z3.ULE(z3.simplify(base_s - rg.base), z3.simplify(rg.length - len_s)),
            ))
    return z3.Or(*opts)


def _saved_frame(e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]):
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


def _is_rcpt_err(v: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        v == _OK,
        v == _ERR_INVALID,
        v == _ERR_OVERFLOW,
        v == _ERR_BOUNDS,
        v == _ERR_RLP_SYNTAX,
        v == _ERR_RLP_CANON,
        v == _ERR_UNSUPPORTED,
    )


def _rcpt_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target == "mako_bytes_zero":
        obligations.append((
            f"bz_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[1], True)),
        ))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_copy":
        obligations.append((
            f"bc_d_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[2], True)),
        ))
        obligations.append((
            f"bc_s_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)),
        ))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_tx_detect_type":
        obligations.append((
            f"dt_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[1], False)),
        ))
        res = z3.BitVec(f"dt_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(1), res == bv64(2),
            res == bv64(3), res == bv64(4), res == bv64(0x7e),
            res == _ERR_RLP_SYNTAX, res == _ERR_UNSUPPORTED,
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
    if target in (
        "mako_rlp_w_u64",
        "mako_rlp_w_addr",
        "mako_rlp_w_b256",
        "mako_rlp_w_bytes",
        "mako_rlp_w_list",
    ):
        w_p = st.regs[0]
        check_mem_access(st, w_p, 16, True, obligations, f"rw_c_{st.pc:x}")
        if target == "mako_rlp_w_addr":
            check_mem_access(st, st.regs[1], 20, False, obligations, f"rw_a_{st.pc:x}")
        elif target == "mako_rlp_w_b256":
            check_mem_access(st, st.regs[1], 32, False, obligations, f"rw_b_{st.pc:x}")
        res = z3.BitVec(f"rw_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rlp_encode_list":
        dst, cap = st.regs[0], st.regs[1]
        obligations.append((f"el_d_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, dst, cap, True))))
        res = z3.BitVec(f"el_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.Extract(63, 63, res) == z3.BitVecVal(0, 1), z3.ULE(res, cap)),
            res == _ERR_BOUNDS,
        ))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_u64", "mako_tx_decode_bool"):
        check_mem_access(st, st.regs[0], 8, True, obligations, f"du6_o_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"du6_c_{st.pc:x}")
        res = z3.BitVec(f"du6_{st.steps}", 64)
        st.path_conds.append(_is_rcpt_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rlp_decode_addr":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"da_o_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"da_c_{st.pc:x}")
        res = z3.BitVec(f"da_{st.steps}", 64)
        st.path_conds.append(_is_rcpt_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rlp_decode_b256":
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 32, True, obligations, f"db_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"db_c_{st.pc:x}")
        res = z3.BitVec(f"db_{st.steps}", 64)
        st.path_conds.append(_is_rcpt_err(res))
        st.mem = store_le(st.mem, cur_p + bv64(8), z3.BitVec(f"db_rem_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_bytes", "mako_rlp_decode_list"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 16, True, obligations, f"dsl_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"dsl_c_{st.pc:x}")
        res = z3.BitVec(f"dsl_{st.steps}", 64)
        st.path_conds.append(_is_rcpt_err(res))
        if "sl_ptr" in st.sym_addrs:
            st.mem = store_le(
                st.mem, out_p, z3.Concat(st.sym_addrs["sl_len"], st.sym_addrs["sl_ptr"]), 16
            )
        else:
            st.mem = store_le(st.mem, out_p + bv64(8), z3.BitVec(f"dsl_len_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_receipt_encode_fields":
        w_p, rcpt_p = st.regs[0], st.regs[1]
        check_mem_access(st, w_p, 16, True, obligations, f"ref_w_{st.pc:x}")
        check_mem_access(st, rcpt_p, _RCPT_SIZE, False, obligations, f"ref_r_{st.pc:x}")
        res = z3.BitVec(f"ref_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        if "scr_cap" in st.sym_addrs:
            rem_after = z3.BitVec(f"ref_rem_{st.steps}", 64)
            st.path_conds.append(z3.ULE(rem_after, st.sym_addrs["scr_cap"]))
            st.mem = store_le(st.mem, w_p + bv64(8), rem_after, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_receipt_decode_fields":
        check_mem_access(st, st.regs[0], _RCPT_SIZE, True, obligations, f"rdf_r_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"rdf_c_{st.pc:x}")
        res = z3.BitVec(f"rdf_{st.steps}", 64)
        st.path_conds.append(_is_rcpt_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- Withdrawal ---

def _setup_wd_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(16), writable=True),
        MemRegion("wd", st.regs[1], bv64(_WD_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_WD_SIZE)))


register_spec(ProofSpec(
    name="mako_withdrawal_encode",
    setup=_setup_wd_enc,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
))


def _setup_wd_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("wd", st.regs[0], bv64(_WD_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_WD_SIZE), st.regs[1], bv64(16)))


register_spec(ProofSpec(
    name="mako_withdrawal_decode",
    setup=_setup_wd_dec,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: _is_rcpt_err(r.regs[0]),
))


# --- Log ---

def _setup_log_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(16), writable=True),
        MemRegion("log", st.regs[1], bv64(_LOG_SIZE), writable=False),
        MemRegion("scratch", st.regs[2], st.regs[3], writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_LOG_SIZE)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[2], st.regs[3]))
    st.path_conds.append(_disjoint(st.regs[1], bv64(_LOG_SIZE), st.regs[2], st.regs[3]))


register_spec(ProofSpec(
    name="mako_log_encode",
    setup=_setup_log_enc,
    call_handler=_rcpt_call_handler,
    loops=(
        LoopInvariant(
            label=".Lloge_tloop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 240, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(4)),
                z3.ULE(st.regs[24], st.regs[23]),
            ),
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: _is_rcpt_err(r.regs[0]),
))


def _setup_log_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("log", st.regs[0], bv64(_LOG_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_LOG_SIZE), st.regs[1], bv64(16)))


register_spec(ProofSpec(
    name="mako_log_decode",
    max_steps=512,
    setup=_setup_log_dec,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: _is_rcpt_err(r.regs[0]),
))


# --- Receipt ---

def _setup_rcpt_enc_fields(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(16), writable=True),
        MemRegion("rcpt", st.regs[1], bv64(_RCPT_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_RCPT_SIZE)))


register_spec(ProofSpec(
    name="mako_receipt_encode_fields",
    setup=_setup_rcpt_enc_fields,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
))


def _setup_rcpt_enc(st: SymState) -> None:
    st.sym_addrs["scr_cap"] = st.regs[4]
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("rcpt", st.regs[2], bv64(_RCPT_SIZE), writable=False),
        MemRegion("scratch", st.regs[3], st.regs[4], writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(_RCPT_SIZE)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[3], st.regs[4]))
    st.path_conds.append(_disjoint(st.regs[2], bv64(_RCPT_SIZE), st.regs[3], st.regs[4]))


register_spec(ProofSpec(
    name="mako_receipt_encode",
    setup=_setup_rcpt_enc,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.Extract(63, 63, r.regs[0]) == z3.BitVecVal(0, 1), z3.ULE(r.regs[0], e.regs[1])),
        r.regs[0] == _ERR_BOUNDS,
    ),
))


def _setup_rcpt_dec_fields(st: SymState) -> None:
    sl_p = z3.BitVec("sl_ptr", 64)
    sl_l = z3.BitVec("sl_len", 64)
    st.sym_addrs["sl_ptr"] = sl_p
    st.sym_addrs["sl_len"] = sl_l
    st.regions.extend([
        MemRegion("rcpt", st.regs[0], bv64(_RCPT_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
        MemRegion("sl_buf", sl_p, sl_l, writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_RCPT_SIZE), st.regs[1], bv64(16)))


register_spec(ProofSpec(
    name="mako_receipt_decode_fields",
    setup=_setup_rcpt_dec_fields,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: _is_rcpt_err(r.regs[0]),
))


def _setup_rcpt_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("rcpt", st.regs[0], bv64(_RCPT_SIZE), writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_RCPT_SIZE), st.regs[1], st.regs[2]))


register_spec(ProofSpec(
    name="mako_receipt_decode",
    setup=_setup_rcpt_dec,
    call_handler=_rcpt_call_handler,
    postcond=lambda e, r: _is_rcpt_err(r.regs[0]),
))
