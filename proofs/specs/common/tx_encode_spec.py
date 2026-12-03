"""100% formal machine-code proofs for src/common/consensus/tx_encode.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_BOUNDS = bv64(-4)
_ERR_UNSUPPORTED = bv64(-16)
_TX_SIZE = 384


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


def _tx_enc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target in (
        "mako_rlp_encode_u64",
        "mako_rlp_encode_u256",
        "mako_rlp_encode_addr",
        "mako_rlp_encode_b256",
        "mako_rlp_encode_bytes",
        "mako_rlp_encode_list",
    ):
        dst, cap = st.regs[0], st.regs[1]
        if "w_ptr" in st.sym_addrs:
            w_p, w_r = st.sym_addrs["w_ptr"], st.sym_addrs["w_rem"]
            obligations.append((
                f"re_w_{st.pc:x}",
                z3.Implies(pcond, z3.And(dst == w_p, cap == w_r)),
            ))
            cap_bound = w_r
        else:
            obligations.append((
                f"re_d_{st.pc:x}",
                z3.Implies(pcond, _reg_covers(st, dst, cap, True)),
            ))
            cap_bound = cap
        if target == "mako_rlp_encode_u256":
            check_mem_access(st, st.regs[2], 32, False, obligations, f"re_u2_{st.pc:x}")
        elif target == "mako_rlp_encode_addr":
            check_mem_access(st, st.regs[2], 20, False, obligations, f"re_a_{st.pc:x}")
        elif target == "mako_rlp_encode_b256":
            check_mem_access(st, st.regs[2], 32, False, obligations, f"re_b_{st.pc:x}")
        res = z3.BitVec(f"re_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(
                z3.Extract(63, 63, res) == z3.BitVecVal(0, 1),
                z3.ULE(res, cap_bound),
            ),
            res == _ERR_BOUNDS,
        ))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target in (
        "mako_rlp_w_u64",
        "mako_rlp_w_u256",
        "mako_rlp_w_addr",
        "mako_rlp_w_opt_addr",
        "mako_rlp_w_b256",
        "mako_rlp_w_bytes",
        "mako_rlp_w_list",
    ):
        w_cur = st.regs[0]
        check_mem_access(st, w_cur, 16, True, obligations, f"rw_c_{st.pc:x}")
        if target == "mako_rlp_w_u256":
            check_mem_access(st, st.regs[1], 32, False, obligations, f"rw_u2_{st.pc:x}")
        elif target in ("mako_rlp_w_addr", "mako_rlp_w_opt_addr"):
            check_mem_access(st, st.regs[1], 20, False, obligations, f"rw_a_{st.pc:x}")
        elif target == "mako_rlp_w_b256":
            check_mem_access(st, st.regs[1], 32, False, obligations, f"rw_b_{st.pc:x}")
        res = z3.BitVec(f"rw_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target in (
        "mako_tx_encode_sig",
        "mako_tx_encode_1559_prefix",
        "mako_tx_encode_legacy_fields",
        "mako_tx_encode_eip2930_fields",
        "mako_tx_encode_eip1559_fields",
        "mako_tx_encode_eip4844_fields",
        "mako_tx_encode_eip7702_fields",
        "mako_tx_encode_deposit_fields",
        "mako_tx_encode_fields_dispatch",
    ):
        w_cur, tx_p = st.regs[0], st.regs[1]
        check_mem_access(st, w_cur, 16, True, obligations, f"ef_w_{st.pc:x}")
        check_mem_access(st, tx_p, _TX_SIZE, False, obligations, f"ef_t_{st.pc:x}")
        res = z3.BitVec(f"ef_{st.steps}", 64)
        if target == "mako_tx_encode_fields_dispatch":
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS, res == _ERR_UNSUPPORTED))
        else:
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        if "scr_cap" in st.sym_addrs:
            rem_after = z3.BitVec(f"ef_rem_{st.steps}", 64)
            st.path_conds.append(z3.ULE(rem_after, st.sym_addrs["scr_cap"]))
            st.mem = store_le(st.mem, w_cur + bv64(8), rem_after, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    raise AssertionError(f"unexpected call target {target}")


# --- Slice writer cursor helpers ---

def _setup_writer(extra_reg: int, extra_size: int):
    def _setup(st: SymState) -> None:
        w_ptr = z3.BitVec("w_ptr", 64)
        w_rem = z3.BitVec("w_rem", 64)
        st.sym_addrs["w_ptr"] = w_ptr
        st.sym_addrs["w_rem"] = w_rem
        st.regions.extend([
            MemRegion("w", st.regs[0], bv64(16), writable=True),
            MemRegion("buf", w_ptr, w_rem, writable=True),
        ])
        st.path_conds.append(z3.ULE(w_rem, bv64(0x7FFFFFFFFFFFFFFF)))
        st.path_conds.append(_disjoint(st.regs[0], bv64(16), w_ptr, w_rem))
        if extra_size > 0:
            sz = bv64(extra_size)
            st.regions.append(MemRegion("src", st.regs[extra_reg], sz, writable=False))
            st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[extra_reg], sz))
            st.path_conds.append(_disjoint(w_ptr, w_rem, st.regs[extra_reg], sz))
        elif extra_size == -1:
            sz = st.regs[extra_reg + 1]
            st.regions.append(MemRegion("src", st.regs[extra_reg], sz, writable=False))
            st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[extra_reg], sz))
            st.path_conds.append(_disjoint(w_ptr, w_rem, st.regs[extra_reg], sz))
    return _setup


def _pre_writer(st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, st.regs[0] + bv64(0), 8) == st.sym_addrs["w_ptr"],
        load_le(st.mem, st.regs[0] + bv64(8), 8) == st.sym_addrs["w_rem"],
    )


def _post_writer(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS)


register_spec(ProofSpec(
    name="mako_rlp_w_u64",
    setup=_setup_writer(0, 0),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))

register_spec(ProofSpec(
    name="mako_rlp_w_u256",
    setup=_setup_writer(1, 32),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))

register_spec(ProofSpec(
    name="mako_rlp_w_addr",
    setup=_setup_writer(1, 20),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))

register_spec(ProofSpec(
    name="mako_rlp_w_opt_addr",
    setup=_setup_writer(1, 20),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))

register_spec(ProofSpec(
    name="mako_rlp_w_b256",
    setup=_setup_writer(1, 32),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))

register_spec(ProofSpec(
    name="mako_rlp_w_bytes",
    setup=_setup_writer(1, -1),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))

register_spec(ProofSpec(
    name="mako_rlp_w_list",
    setup=_setup_writer(1, -1),
    precond=_pre_writer,
    call_handler=_tx_enc_call_handler,
    postcond=_post_writer,
))


# --- Per-type field encoders ---

def _setup_tx_enc_fields(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(16), writable=True),
        MemRegion("tx", st.regs[1], bv64(_TX_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_TX_SIZE)))


for _fn in (
    "mako_tx_encode_sig",
    "mako_tx_encode_1559_prefix",
    "mako_tx_encode_legacy_fields",
    "mako_tx_encode_eip2930_fields",
    "mako_tx_encode_eip1559_fields",
    "mako_tx_encode_eip4844_fields",
    "mako_tx_encode_eip7702_fields",
    "mako_tx_encode_deposit_fields",
):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_tx_enc_fields,
        call_handler=_tx_enc_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    ))


register_spec(ProofSpec(
    name="mako_tx_encode_fields_dispatch",
    setup=_setup_tx_enc_fields,
    call_handler=_tx_enc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS, r.regs[0] == _ERR_UNSUPPORTED
    ),
))


# --- Top-level mako_tx_encode ---

def _setup_tx_encode(st: SymState) -> None:
    st.sym_addrs["scr_cap"] = st.regs[4]
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("tx", st.regs[2], bv64(_TX_SIZE), writable=False),
        MemRegion("scratch", st.regs[3], st.regs[4], writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(_TX_SIZE)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[3], st.regs[4]))
    st.path_conds.append(_disjoint(st.regs[2], bv64(_TX_SIZE), st.regs[3], st.regs[4]))


def _post_tx_encode(e: SymState, r: SymState) -> z3.BoolRef:
    v, cap = r.regs[0], e.regs[1]
    return z3.Or(
        z3.And(z3.Extract(63, 63, v) == z3.BitVecVal(0, 1), z3.ULE(v, cap)),
        v == _ERR_BOUNDS,
        v == _ERR_UNSUPPORTED,
    )


register_spec(ProofSpec(
    name="mako_tx_encode",
    setup=_setup_tx_encode,
    call_handler=_tx_enc_call_handler,
    postcond=_post_tx_encode,
))
