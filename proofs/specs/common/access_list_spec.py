"""100% formal machine-code proofs for src/common/consensus/access_list.S."""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_MAX_BUF = 1 << 40
_AL_ENTRY_SIZE = 48
_AL_ENTRY_NUM_KEYS = 40
_AUTH_SIZE = 144
_AUTH_Y_PARITY = 64
_ERR_INVALID = bv64(-1)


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


_DEC_OUT_SIZES = {
    "mako_rlp_decode_list": 16,
    "mako_rlp_decode_u256": 32,
    "mako_rlp_decode_addr": 20,
    "mako_rlp_decode_u64": 8,
    "mako_rlp_decode_b256": 32,
    "mako_auth_tuple_decode": _AUTH_SIZE,
}


def _access_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target in _DEC_OUT_SIZES:
        out_p, cur_p = st.regs[0], st.regs[1]
        out_sz = _DEC_OUT_SIZES[target]
        check_mem_access(st, out_p, out_sz, True, obligations, f"{tag}_out_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"{tag}_cur_{st.pc:x}")
        old_ptr = load_le(st.mem, cur_p, 8)
        old_len = load_le(st.mem, cur_p + bv64(8), 8)
        ret = z3.BitVec(f"{tag}_ret", 64)
        new_ptr = z3.BitVec(f"{tag}_nptr", 64)
        new_len = z3.BitVec(f"{tag}_nlen", 64)
        ok = ret == _OK
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.UGE(old_len, bv64(1)),
            z3.ULT(new_len, old_len),
            new_ptr == old_ptr + (old_len - new_len),
        )))
        st.path_conds.append(z3.Implies(z3.Not(ok), ret < bv64(0)))
        st.mem = store_le(st.mem, cur_p, new_ptr, 8)
        st.mem = store_le(st.mem, cur_p + bv64(8), new_len, 8)
        if target == "mako_rlp_decode_u64":
            st.mem = store_le(st.mem, out_p, z3.BitVec(f"{tag}_u64", 64), 8)
        elif target == "mako_rlp_decode_list":
            st.mem = store_le(st.mem, out_p, z3.BitVec(f"{tag}_lp", 64), 8)
            st.mem = store_le(st.mem, out_p + bv64(8), z3.BitVec(f"{tag}_ll", 64), 8)
        elif target == "mako_rlp_decode_b256":
            st.mem = store_le(st.mem, out_p, z3.BitVec(f"{tag}_b0", 8), 1)
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return

    if target == "mako_access_list_next":
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, _AL_ENTRY_SIZE, True, obligations, f"aln_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"aln_c_{st.pc:x}")
        old_len = load_le(st.mem, cur_p + bv64(8), 8)
        ret = z3.BitVec(f"{tag}_ret", 64)
        new_ptr = z3.BitVec(f"{tag}_nptr", 64)
        new_len = z3.BitVec(f"{tag}_nlen", 64)
        nkeys = z3.BitVec(f"{tag}_nk", 64)
        ok = ret == _OK
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.UGE(old_len, bv64(1)),
            z3.ULT(new_len, old_len),
            z3.ULE(nkeys, old_len - new_len),
        )))
        st.path_conds.append(z3.Implies(z3.Not(ok), ret < bv64(0)))
        st.mem = store_le(st.mem, cur_p, new_ptr, 8)
        st.mem = store_le(st.mem, cur_p + bv64(8), new_len, 8)
        st.mem = store_le(st.mem, out_p + bv64(_AL_ENTRY_NUM_KEYS), nkeys, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return

    if target == "mako_rlp_expect_empty":
        check_mem_access(st, st.regs[0], 16, False, obligations, f"ee_c_{st.pc:x}")
        rem = load_le(st.mem, st.regs[0] + bv64(8), 8)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.If(rem == bv64(0), ret == _OK, ret < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return

    if target == "mako_access_list_keys_count":
        plen, out_k = st.regs[1], st.regs[2]
        check_mem_access(st, out_k, 8, True, obligations, f"alk_o_{st.pc:x}")
        ret = z3.BitVec(f"{tag}_ret", 64)
        cnt = z3.BitVec(f"{tag}_cnt", 64)
        st.path_conds.append(z3.Implies(ret == _OK, z3.ULE(cnt, plen)))
        st.path_conds.append(z3.Implies(ret != _OK, ret < bv64(0)))
        st.mem = store_le(st.mem, out_k, cnt, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return

    if target in ("mako_rlp_w_u64", "mako_rlp_w_u256", "mako_rlp_w_addr"):
        wr = st.regs[0]
        check_mem_access(st, wr, 16, True, obligations, f"{tag}_wr_{st.pc:x}")
        if target == "mako_rlp_w_u256":
            check_mem_access(st, st.regs[1], 32, False, obligations, f"{tag}_a_{st.pc:x}")
        elif target == "mako_rlp_w_addr":
            check_mem_access(st, st.regs[1], 20, False, obligations, f"{tag}_a_{st.pc:x}")
        old_rem = load_le(st.mem, wr + bv64(8), 8)
        ret = z3.BitVec(f"{tag}_ret", 64)
        new_ptr = z3.BitVec(f"{tag}_ptr", 64)
        new_rem = z3.BitVec(f"{tag}_rem", 64)
        st.path_conds.append(z3.Implies(ret == _OK, z3.ULE(new_rem, old_rem)))
        st.path_conds.append(z3.Implies(ret != _OK, ret < bv64(0)))
        st.mem = store_le(st.mem, wr, new_ptr, 8)
        st.mem = store_le(st.mem, wr + bv64(8), new_rem, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return

    if target == "mako_rlp_encode_list":
        out_p, cap, pay, plen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"el_out_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, out_p, cap, True)),
        ))
        obligations.append((
            f"el_pay_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, pay, plen, False)),
        ))
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(
            ret < bv64(0),
            z3.And(ret > bv64(0), z3.ULE(ret, cap)),
        ))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return

    raise AssertionError(f"unexpected call target in access_list.S: {target}")


# ----------------------------------------------------------------------------
# 1. mako_access_list_keys_count
# ----------------------------------------------------------------------------
def _alk_setup(st: SymState) -> None:
    st.regions.append(MemRegion("out_keys", st.regs[2], bv64(8), writable=True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF)))


def _alk_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(96)
    rem = load_le(st.mem, sp_f + bv64(56), 8)
    return z3.And(
        _saved_frame(e, st, 96, (19, 20, 21, 22)),
        st.regs[19] == e.regs[2],
        z3.ULE(rem, e.regs[1]),
        z3.ULE(st.regs[20], e.regs[1] - rem),
    )


register_spec(ProofSpec(
    name="mako_access_list_keys_count",
    setup=_alk_setup,
    call_handler=_access_call_handler,
    loops=(LoopInvariant(
        label=".Lalk_loop",
        invariant=_alk_inv,
        variant=lambda e, st: load_le(st.mem, e.stack_top - bv64(96) + bv64(56), 8),
        havoc_regs=(0, 1, 19, 20, 21, 22, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _OK, r.regs[0] < bv64(0)),
        z3.Implies(r.regs[0] == _OK, z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1])),
    ),
))


# ----------------------------------------------------------------------------
# 2. mako_access_list_next
# ----------------------------------------------------------------------------
def _aln_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_AL_ENTRY_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_AL_ENTRY_SIZE), st.regs[1], bv64(16)))


register_spec(ProofSpec(
    name="mako_access_list_next",
    setup=_aln_setup,
    call_handler=_access_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] < bv64(0)),
))


# ----------------------------------------------------------------------------
# 3. mako_access_list_validate_and_gas
# ----------------------------------------------------------------------------
def _alv_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_addrs", st.regs[2], bv64(8), writable=True),
        MemRegion("out_keys", st.regs[3], bv64(8), writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF)))
    st.path_conds.append(_disjoint(st.regs[2], bv64(8), st.regs[3], bv64(8)))


def _alv_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(128)
    rem = load_le(st.mem, sp_f + bv64(72), 8)
    done = e.regs[1] - rem
    return z3.And(
        _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[2],
        st.regs[20] == e.regs[3],
        z3.ULE(rem, e.regs[1]),
        z3.ULE(st.regs[21], done),
        z3.ULE(st.regs[22], done),
    )


def _alv_post(e: SymState, r: SymState) -> z3.BoolRef:
    addrs = load_le(r.mem, e.regs[2], 8)
    keys = load_le(r.mem, e.regs[3], 8)
    expected = addrs * bv64(2400) + keys * bv64(1900)
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(z3.ULE(addrs, e.regs[1]), z3.ULE(keys, e.regs[1]), r.regs[0] == expected),
    )


register_spec(ProofSpec(
    name="mako_access_list_validate_and_gas",
    setup=_alv_setup,
    call_handler=_access_call_handler,
    loops=(LoopInvariant(
        label=".Lalv_loop",
        invariant=_alv_inv,
        variant=lambda e, st: load_le(st.mem, e.stack_top - bv64(128) + bv64(72), 8),
        havoc_regs=(0, 1, 19, 20, 21, 22, 23, 24, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=_alv_post,
))


# ----------------------------------------------------------------------------
# 4. mako_blob_hashes_validate
# ----------------------------------------------------------------------------
def _bhv_setup(st: SymState) -> None:
    st.regions.append(MemRegion("out_count", st.regs[2], bv64(8), writable=True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF)))


def _bhv_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(96)
    rem = load_le(st.mem, sp_f + bv64(56), 8)
    return z3.And(
        _saved_frame(e, st, 96, (19, 20, 21, 22)),
        st.regs[19] == e.regs[2],
        z3.ULE(rem, e.regs[1]),
        z3.ULE(st.regs[20], e.regs[1] - rem),
    )


register_spec(ProofSpec(
    name="mako_blob_hashes_validate",
    setup=_bhv_setup,
    call_handler=_access_call_handler,
    loops=(LoopInvariant(
        label=".Lbhv_loop",
        invariant=_bhv_inv,
        variant=lambda e, st: load_le(st.mem, e.stack_top - bv64(96) + bv64(56), 8),
        havoc_regs=(0, 1, 19, 20, 21, 22, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _OK, r.regs[0] < bv64(0)),
        z3.Implies(r.regs[0] == _OK, z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1])),
    ),
))


# ----------------------------------------------------------------------------
# 5. mako_blob_gas_from_count
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_blob_gas_from_count",
    postcond=lambda e, r: z3.And(r.regs[0] == (e.regs[0] << bv64(17)), r.mem.eq_mem(e.mem)),
))


# ----------------------------------------------------------------------------
# 6. mako_auth_tuple_decode
# ----------------------------------------------------------------------------
def _atd_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_AUTH_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(16), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_AUTH_SIZE), st.regs[1], bv64(16)))


register_spec(ProofSpec(
    name="mako_auth_tuple_decode",
    setup=_atd_setup,
    call_handler=_access_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _OK, r.regs[0] < bv64(0)),
        z3.Implies(r.regs[0] == _OK,
                   z3.ULE(load_le(r.mem, e.regs[0] + bv64(_AUTH_Y_PARITY), 8), bv64(1))),
    ),
))


# ----------------------------------------------------------------------------
# 7. mako_auth_tuple_encode
# ----------------------------------------------------------------------------
def _ate_setup(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[1], writable=True),
        MemRegion("auth", st.regs[2], bv64(_AUTH_SIZE), writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(_AUTH_SIZE)))


register_spec(ProofSpec(
    name="mako_auth_tuple_encode",
    setup=_ate_setup,
    call_handler=_access_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Implies(z3.UGT(load_le(e.mem, e.regs[2] + bv64(_AUTH_Y_PARITY), 8), bv64(1)),
                   r.regs[0] == _ERR_INVALID),
        z3.Or(r.regs[0] < bv64(0),
              z3.And(r.regs[0] > bv64(0), z3.ULE(r.regs[0], e.regs[1]))),
    ),
))


# ----------------------------------------------------------------------------
# 8. mako_auth_list_validate_and_gas
# ----------------------------------------------------------------------------
def _al7_setup(st: SymState) -> None:
    st.regions.append(MemRegion("out_count", st.regs[2], bv64(8), writable=True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF)))


def _al7_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(224)
    rem = load_le(st.mem, sp_f + bv64(56), 8)
    return z3.And(
        _saved_frame(e, st, 224, (19, 20, 21, 22)),
        st.regs[19] == e.regs[2],
        z3.ULE(rem, e.regs[1]),
        z3.ULE(st.regs[20], e.regs[1] - rem),
    )


def _al7_post(e: SymState, r: SymState) -> z3.BoolRef:
    cnt = load_le(r.mem, e.regs[2], 8)
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(z3.ULE(cnt, e.regs[1]), r.regs[0] == cnt * bv64(25000)),
    )


register_spec(ProofSpec(
    name="mako_auth_list_validate_and_gas",
    setup=_al7_setup,
    call_handler=_access_call_handler,
    loops=(LoopInvariant(
        label=".Lal7_loop",
        invariant=_al7_inv,
        variant=lambda e, st: load_le(st.mem, e.stack_top - bv64(224) + bv64(56), 8),
        havoc_regs=(0, 1, 19, 20, 21, 22, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=_al7_post,
))
