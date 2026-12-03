"""100% formal machine-code proofs for src/common/consensus/signing.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, store_le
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


def _signing_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kec_o_{st.pc:x}")
        obligations.append((
            f"kec_d_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)),
        ))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_source_hash_domain":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"shd_o_{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"shd_i_{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in (
        "mako_rlp_w_u64",
        "mako_rlp_w_u256",
        "mako_rlp_w_addr",
        "mako_rlp_w_opt_addr",
        "mako_rlp_w_bytes",
        "mako_rlp_w_list",
    ):
        w_p = st.regs[0]
        check_mem_access(st, w_p, 16, True, obligations, f"rw_c_{st.pc:x}")
        if target == "mako_rlp_w_u256":
            check_mem_access(st, st.regs[1], 32, False, obligations, f"rw_u2_{st.pc:x}")
        elif target in ("mako_rlp_w_addr", "mako_rlp_w_opt_addr"):
            check_mem_access(st, st.regs[1], 20, False, obligations, f"rw_a_{st.pc:x}")
        res = z3.BitVec(f"rw_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        if "fcap" in st.sym_addrs:
            rem_a = z3.BitVec(f"rw_rem_{st.steps}", 64)
            st.path_conds.append(z3.ULE(rem_a, st.sym_addrs["fcap"]))
            st.mem = store_le(st.mem, w_p + bv64(8), rem_a, 8)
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
    if target in (
        "mako_tx_signing_legacy_fields",
        "mako_tx_signing_eip2930_fields",
        "mako_tx_encode_1559_prefix",
        "mako_tx_signing_dispatch",
    ):
        w_p, tx_p = st.regs[0], st.regs[1]
        check_mem_access(st, w_p, 16, True, obligations, f"sd_w_{st.pc:x}")
        check_mem_access(st, tx_p, _TX_SIZE, False, obligations, f"sd_t_{st.pc:x}")
        res = z3.BitVec(f"sd_{st.steps}", 64)
        if target == "mako_tx_signing_dispatch":
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS, res == _ERR_UNSUPPORTED))
        else:
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        if "fcap" in st.sym_addrs:
            rem_a = z3.BitVec(f"sd_rem_{st.steps}", 64)
            st.path_conds.append(z3.ULE(rem_a, st.sym_addrs["fcap"]))
            st.mem = store_le(st.mem, w_p + bv64(8), rem_a, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- Deposit source_hash functions ---

register_spec(ProofSpec(
    name="mako_source_hash_domain",
    setup=lambda st: st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("id_hash", st.regs[2], bv64(32), writable=False),
    ]),
    call_handler=_signing_call_handler,
))

for _fn in ("mako_source_hash_user", "mako_source_hash_l1_info"):
    register_spec(ProofSpec(
        name=_fn,
        setup=lambda st: st.regions.extend([
            MemRegion("out", st.regs[0], bv64(32), writable=True),
            MemRegion("l1_hash", st.regs[1], bv64(32), writable=False),
        ]),
        call_handler=_signing_call_handler,
    ))

register_spec(ProofSpec(
    name="mako_source_hash_upgrade",
    setup=lambda st: st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("intent", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_signing_call_handler,
))

register_spec(ProofSpec(
    name="mako_source_hash_base_time",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True)),
    call_handler=_signing_call_handler,
))


# --- Transaction & Authorization signing hashes ---

def _setup_sig_fields(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(16), writable=True),
        MemRegion("tx", st.regs[1], bv64(_TX_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_TX_SIZE)))


for _fn in ("mako_tx_signing_legacy_fields", "mako_tx_signing_eip2930_fields"):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_sig_fields,
        call_handler=_signing_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    ))

register_spec(ProofSpec(
    name="mako_tx_signing_dispatch",
    setup=_setup_sig_fields,
    call_handler=_signing_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS, r.regs[0] == _ERR_UNSUPPORTED
    ),
))


def _setup_tx_signing_hash(st: SymState) -> None:
    st.sym_addrs["fcap"] = st.regs[3]
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("tx", st.regs[1], bv64(_TX_SIZE), writable=False),
        MemRegion("fbuf", st.regs[2], st.regs[3], writable=True),
        MemRegion("rbuf", st.regs[4], st.regs[5], writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[3], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(z3.ULE(st.regs[5], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(_TX_SIZE)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[2], st.regs[3]))
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[4], st.regs[5]))
    st.path_conds.append(_disjoint(st.regs[1], bv64(_TX_SIZE), st.regs[2], st.regs[3]))
    st.path_conds.append(_disjoint(st.regs[1], bv64(_TX_SIZE), st.regs[4], st.regs[5]))
    st.path_conds.append(_disjoint(st.regs[2], st.regs[3], st.regs[4], st.regs[5]))


register_spec(ProofSpec(
    name="mako_tx_signing_hash",
    setup=_setup_tx_signing_hash,
    call_handler=_signing_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS, r.regs[0] == _ERR_UNSUPPORTED
    ),
))


def _setup_auth_hash(st: SymState) -> None:
    st.sym_addrs["fcap"] = bv64(80)
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("cid", st.regs[1], bv64(32), writable=False),
        MemRegion("addr", st.regs[2], bv64(20), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_auth_signing_hash",
    setup=_setup_auth_hash,
    call_handler=_signing_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
))
