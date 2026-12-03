"""100% formal machine-code proofs for src/proof/mpt/witness.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_RLP_SYNTAX = bv64(-5)
_MAKO_ERR_RLP_CANON = bv64(-6)
_MAKO_ERR_IO = bv64(-12)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_FULL = bv64(-14)
_MAKO_ERR_CRYPTO = bv64(-15)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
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


# --- 1. mako_mpt_store_init ---

def _setup_store_init(st: SymState) -> None:
    st.regions.append(MemRegion("store", st.regs[0], bv64(48), writable=True))


def _post_store_init(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    return z3.And(
        load_le(r.mem, p + bv64(0), 8) == e.regs[1],
        load_le(r.mem, p + bv64(8), 8) == e.regs[2],
        load_le(r.mem, p + bv64(16), 8) == bv64(0),
        load_le(r.mem, p + bv64(24), 8) == e.regs[3],
        load_le(r.mem, p + bv64(32), 8) == e.regs[4],
        load_le(r.mem, p + bv64(40), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_mpt_store_init",
    setup=_setup_store_init,
    postcond=_post_store_init,
))


# --- 2. mako_mpt_store_put ---

def _setup_store_put(st: SymState) -> None:
    st_p = st.regs[0]
    entries_p = z3.BitVec("st_entries", 64)
    ecap = z3.BitVec("st_ecap", 64)
    elen = z3.BitVec("st_elen", 64)
    data_p = z3.BitVec("st_data", 64)
    dcap = z3.BitVec("st_dcap", 64)
    dlen = z3.BitVec("st_dlen", 64)
    st.sym_addrs.update({
        "entries_p": entries_p, "ecap": ecap, "elen": elen,
        "data_p": data_p, "dcap": dcap, "dlen": dlen,
    })
    st.regions.append(MemRegion("store", st_p, bv64(48), writable=True))
    st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("entries", entries_p, ecap << bv64(6), writable=True))


def _pre_store_put(st: SymState) -> z3.BoolRef:
    st_p = st.regs[0]
    entries_p = st.sym_addrs["entries_p"]
    ecap = st.sym_addrs["ecap"]
    elen = st.sym_addrs["elen"]
    data_p = st.sym_addrs["data_p"]
    dcap = st.sym_addrs["dcap"]
    dlen = st.sym_addrs["dlen"]
    return z3.And(
        load_le(st.mem, st_p + bv64(0), 8) == entries_p,
        load_le(st.mem, st_p + bv64(8), 8) == ecap,
        load_le(st.mem, st_p + bv64(16), 8) == elen,
        load_le(st.mem, st_p + bv64(24), 8) == data_p,
        load_le(st.mem, st_p + bv64(32), 8) == dcap,
        load_le(st.mem, st_p + bv64(40), 8) == dlen,
        z3.ULE(ecap, bv64(1 << 20)),
        z3.ULE(elen, ecap),
        z3.ULE(dlen, dcap),
        z3.ULE(data_p, data_p + dcap),
    )


def _store_put_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_preimage_copy_ret":
        raise AssertionError(f"unexpected target {target}")
    dst_p, n, ret_v = st.regs[0], st.regs[2], st.regs[3]
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dp, dcap = st.sym_addrs["data_p"], st.sym_addrs["dcap"]
    obligations.append((
        f"sp_cp_dst_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.Or(
                n == bv64(0),
                z3.And(z3.UGE(dst_p, dp), z3.ULE(n, dcap), z3.ULE(dst_p - dp, dcap - n)),
            ),
        ),
    ))
    clobber_caller_saved(st, f"cp_{st.steps}")
    st.regs[0] = ret_v


register_spec(ProofSpec(
    name="mako_mpt_store_put",
    setup=_setup_store_put,
    precond=_pre_store_put,
    call_handler=_store_put_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 3. mako_mpt_store_get ---

def _setup_store_get(st: SymState) -> None:
    st_p = st.regs[0]
    entries_p = z3.BitVec("sg_entries", 64)
    elen = z3.BitVec("sg_elen", 64)
    data_p = z3.BitVec("sg_data", 64)
    st.sym_addrs.update({"entries_p": entries_p, "elen": elen, "data_p": data_p})
    st.path_conds.extend([
        load_le(st.mem.base, st_p + bv64(0), 8) == entries_p,
        load_le(st.mem.base, st_p + bv64(16), 8) == elen,
        load_le(st.mem.base, st_p + bv64(24), 8) == data_p,
    ])
    st.regions.append(MemRegion("store", st_p, bv64(48), writable=False))
    st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("out_ptr", st.regs[2], bv64(8), writable=True))
    st.regions.append(MemRegion("out_len", st.regs[3], bv64(8), writable=True))
    st.regions.append(MemRegion("entries", entries_p, elen << bv64(6), writable=False))


def _store_get_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_preimage_key_eq":
        raise AssertionError(f"unexpected target {target}")
    check_mem_access(st, st.regs[0], 32, False, obligations, f"sg_a_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 32, False, obligations, f"sg_b_0x{st.pc:x}")
    clobber_caller_saved(st, f"eq_{st.steps}")
    res = z3.BitVec(f"eq_ret_{st.steps}", 64)
    st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
    st.regs[0] = res


def _store_get_inv(e: SymState, st: SymState) -> z3.BoolRef:
    entries_p = e.sym_addrs["entries_p"]
    elen = e.sym_addrs["elen"]
    data_p = e.sym_addrs["data_p"]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[5] == elen,
        st.regs[6] == data_p,
        z3.ULE(st.regs[11], elen),
        st.regs[4] == entries_p + (st.regs[11] << bv64(6)),
        st.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_mpt_store_get",
    setup=_setup_store_get,
    precond=lambda st: z3.ULE(st.sym_addrs["elen"], bv64(1 << 20)),
    loops=(
        LoopInvariant(
            label=".Lmsg_loop",
            invariant=_store_get_inv,
            variant=lambda e, st: e.sym_addrs["elen"] - st.regs[11],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14),
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_NOT_FOUND),
))


# --- 4. mako_mpt_fetch_keccak & mako_mpt_fetch_code ---

def _setup_fetch(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("hash32", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("buf", st.regs[2], st.regs[3], writable=True))
    st.regions.append(MemRegion("out_len", st.regs[4], bv64(8), writable=True))


def _fetch_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fk_enc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fk_enc_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"enc_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_preimage_oracle_get":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"fk_og_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fk_og_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"fk_og_ol_0x{st.pc:x}")
        out_l = z3.BitVec(f"og_len_{st.steps}", 64)
        cap = st.regs[3]
        st.mem = st.mem.store(st.regs[4], out_l, 8)
        clobber_caller_saved(st, f"og_{st.steps}")
        res = z3.BitVec(f"og_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.path_conds.append(z3.Implies(res == _MAKO_OK, z3.ULE(out_l, cap)))
        st.regs[0] = res
        return
    if target == "__indirect_x24":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fk_hf_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"hf_{st.steps}")
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"fk_eq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fk_eq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        res = z3.BitVec(f"eq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_mpt_is_keccak_empty":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"fc_ke_0x{st.pc:x}")
        clobber_caller_saved(st, f"ke_{st.steps}")
        res = z3.BitVec(f"ke_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_mpt_fetch_keccak":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"fc_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fc_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"fc_ol_0x{st.pc:x}")
        clobber_caller_saved(st, f"fk_{st.steps}")
        res = z3.BitVec(f"fk_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_IO,
            res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_mpt_fetch_keccak",
    setup=_setup_fetch,
    call_handler=_fetch_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_fetch_code",
    setup=_setup_fetch,
    call_handler=_fetch_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 5. mako_mpt_child_ref ---

def _setup_child_ref(st: SymState) -> None:
    st.regions.append(MemRegion("item", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out_hash", st.regs[2], bv64(32), writable=True))


def _post_child_ref(e: SymState, r: SymState) -> z3.BoolRef:
    item, n, out_h = e.regs[0], e.regs[1], e.regs[2]
    b0 = load_le(e.mem, item, 1)
    is_empty = z3.And(n == bv64(1), b0 == z3.BitVecVal(0x80, 8))
    is_hash = z3.And(n == bv64(33), b0 == z3.BitVecVal(0xA0, 8))
    is_inl = z3.And(
        n != bv64(0), n != bv64(1), z3.ULT(n, bv64(32)), z3.UGE(b0, z3.BitVecVal(0xC0, 8))
    )
    hash_eq = z3.And(
        *[
            load_le(r.mem, out_h + bv64(i), 1) == load_le(e.mem, item + bv64(1 + i), 1)
            for i in range(32)
        ]
    )
    return z3.If(
        is_empty,
        r.regs[0] == bv64(0),
        z3.If(
            is_hash,
            z3.And(r.regs[0] == bv64(1), hash_eq),
            z3.If(is_inl, r.regs[0] == bv64(2), r.regs[0] == _MAKO_ERR_RLP_SYNTAX),
        ),
    )


register_spec(ProofSpec(
    name="mako_mpt_child_ref",
    setup=_setup_child_ref,
    precond=lambda st: _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(32)),
    postcond=_post_child_ref,
))


# --- 6. mako_mpt_decode_kv_node & mako_mpt_decode_node ---

def _node_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mpt_rlp_item":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"dn_il_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"dn_hd_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"dn_py_0x{st.pc:x}")
        flen = st.regs[1]
        is_l = z3.BitVec(f"ri_l_{st.steps}", 64)
        hdr = z3.BitVec(f"ri_h_{st.steps}", 64)
        pay = z3.BitVec(f"ri_p_{st.steps}", 64)
        st.mem = (
            st.mem.store(st.regs[2], is_l, 8)
            .store(st.regs[3], hdr, 8)
            .store(st.regs[4], pay, 8)
        )
        clobber_caller_saved(st, f"ri_{st.steps}")
        res = z3.BitVec(f"ri_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_RLP_CANON,
            res == _MAKO_ERR_BOUNDS,
        ))
        st.path_conds.append(z3.Implies(
            res == _MAKO_OK,
            z3.And(
                z3.Or(is_l == bv64(0), is_l == bv64(1)),
                z3.ULE(hdr, bv64(9)),
                z3.ULE(hdr, flen),
                z3.ULE(pay, flen - hdr),
                z3.UGT(hdr + pay, bv64(0)),
            ),
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_hp_decode":
        check_mem_access(st, st.regs[2], 64, True, obligations, f"dkv_nibs_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"dkv_lf_0x{st.pc:x}")
        is_leaf = z3.BitVec(f"hp_lf_{st.steps}", 64)
        st.mem = st.mem.store(st.regs[4], is_leaf, 8)
        clobber_caller_saved(st, f"hp_{st.steps}")
        res = z3.BitVec(f"hp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(is_leaf == bv64(0), is_leaf == bv64(1)))
        st.path_conds.append(z3.Or(
            z3.ULE(res, bv64(64)),
            res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_RLP_CANON,
            res == _MAKO_ERR_BOUNDS,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_decode_kv_node":
        check_mem_access(st, st.regs[0], 368, True, obligations, f"dn_kv_0x{st.pc:x}")
        clobber_caller_saved(st, f"dkv_{st.steps}")
        res = z3.BitVec(f"dkv_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_RLP_SYNTAX))
        st.regs[0] = res
        return
    if target == "mako_mpt_decode_item_at":
        check_mem_access(st, st.regs[2], 16, True, obligations, f"dn_ia_0x{st.pc:x}")
        rem = st.regs[1]
        clobber_caller_saved(st, f"dia_{st.steps}")
        res = z3.BitVec(f"dia_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGT(res, bv64(0)), z3.ULE(res, rem)),
            res == _MAKO_ERR_RLP_SYNTAX,
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_mpt_decode_kv_node",
    setup=lambda st: st.regions.append(MemRegion("node", st.regs[0], bv64(368), writable=True)),
    call_handler=_node_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_RLP_SYNTAX),
))

register_spec(ProofSpec(
    name="mako_mpt_decode_item_at",
    setup=lambda st: (
        st.regions.append(MemRegion("cur", st.regs[0], st.regs[1], writable=False)),
        st.regions.append(MemRegion("slot", st.regs[2], bv64(16), writable=True)),
    ),
    call_handler=_node_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGT(r.regs[0], bv64(0)), z3.ULE(r.regs[0], e.regs[1])),
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
    ),
))


def _setup_decode_node(st: SymState) -> None:
    st.regions.append(MemRegion("rlp", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(368), writable=True))


def _decode_node_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[24], bv64(17)),
        z3.ULE(st.regs[23], e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_mpt_decode_node",
    setup=_setup_decode_node,
    precond=lambda st: _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(368)),
    call_handler=_node_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmdn_loop",
            invariant=_decode_node_inv,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_RLP_SYNTAX),
))


# --- 7. mako_mpt_step_node ---

def _setup_step_node(st: SymState) -> None:
    st.regions.append(MemRegion("node", st.regs[0], bv64(368), writable=False))
    st.regions.append(MemRegion("path", st.regs[1], bv64(64), writable=False))
    st.regions.append(MemRegion("ws", st.regs[2], bv64(80), writable=True))


def _step_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mpt_nibble_match":
        n = st.regs[2]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"sn_nm_len_0x{st.pc:x}",
            z3.Implies(pcond, z3.ULE(n, bv64(64))),
        ))
        clobber_caller_saved(st, f"nm_{st.steps}")
        res = z3.BitVec(f"nm_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, n))
        st.regs[0] = res
        return
    if target == "mako_mpt_child_ref":
        check_mem_access(st, st.regs[2], 32, True, obligations, f"sn_cr_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"cr_{st.steps}")
        res = z3.BitVec(f"cr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(1), res == bv64(2), res == _MAKO_ERR_RLP_SYNTAX,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_step_child":
        check_mem_access(st, st.regs[2], 80, True, obligations, f"sn_sc_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_{st.steps}")
        res = z3.BitVec(f"sc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(1), res == bv64(2), res == _MAKO_ERR_NOT_FOUND, res == _MAKO_ERR_RLP_SYNTAX,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_step_leaf":
        check_mem_access(st, st.regs[0], 368, False, obligations, f"sn_sl_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"sn_sl_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 80, True, obligations, f"sn_sl_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"sl_{st.steps}")
        res = z3.BitVec(f"sl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_NOT_FOUND))
        st.regs[0] = res
        return
    if target == "mako_mpt_step_ext":
        check_mem_access(st, st.regs[0], 368, False, obligations, f"sn_se_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"sn_se_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 80, True, obligations, f"sn_se_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"se_{st.steps}")
        res = z3.BitVec(f"se_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(1), res == bv64(2), res == _MAKO_ERR_NOT_FOUND, res == _MAKO_ERR_RLP_SYNTAX,
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_mpt_step_node",
    setup=_setup_step_node,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(368), st.regs[2], bv64(80)),
        _disjoint(st.regs[1], bv64(64), st.regs[2], bv64(80)),
    ),
    call_handler=_step_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_step_leaf",
    setup=_setup_step_node,
    call_handler=_step_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_NOT_FOUND),
))

register_spec(ProofSpec(
    name="mako_mpt_step_ext",
    setup=_setup_step_node,
    call_handler=_step_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_step_child",
    setup=lambda st: st.regions.append(MemRegion("ws", st.regs[2], bv64(80), writable=True)),
    call_handler=_step_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
    ),
))


# --- 8. mako_mpt_verify_iter & mako_mpt_verify_proof ---

def _setup_verify_iter(st: SymState) -> None:
    st.regions.append(MemRegion("ws", st.regs[0], bv64(80), writable=True))
    st.regions.append(MemRegion("path", st.regs[1], bv64(64), writable=False))
    st.regions.append(MemRegion("store", st.regs[2], bv64(48), writable=False))
    st.regions.append(MemRegion("node", st.regs[4], bv64(368), writable=True))


def _setup_verify_proof(st: SymState) -> None:
    st.regions.append(MemRegion("root", st.regs[0], bv64(32), writable=False))
    st.regions.append(MemRegion("key_hash", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("store", st.regs[2], bv64(48), writable=False))
    st.regions.append(MemRegion("out_ptr", st.regs[4], bv64(8), writable=True))
    st.regions.append(MemRegion("out_len", st.regs[5], bv64(8), writable=True))


def _verify_proof_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mpt_unpack_key32":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"vp_uk_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"vp_uk_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"uk_{st.steps}")
        return
    if target == "mako_mpt_is_empty_root":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"vp_er_0x{st.pc:x}")
        clobber_caller_saved(st, f"er_{st.steps}")
        res = z3.BitVec(f"er_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"vp_ke_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"vp_ke_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"ke_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[0], 48, False, obligations, f"vp_sg_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"vp_sg_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"vp_sg_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"vp_sg_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"sg_{st.steps}")
        res = z3.BitVec(f"sg_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_NOT_FOUND))
        st.regs[0] = res
        return
    if target == "__indirect_x22":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"vp_hf_0x{st.pc:x}")
        clobber_caller_saved(st, f"hf_{st.steps}")
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"vp_eq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"vp_eq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        res = z3.BitVec(f"eq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_mpt_decode_node":
        check_mem_access(st, st.regs[2], 368, True, obligations, f"vp_dn_0x{st.pc:x}")
        clobber_caller_saved(st, f"dn_{st.steps}")
        res = z3.BitVec(f"dn_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_RLP_SYNTAX))
        st.regs[0] = res
        return
    if target == "mako_mpt_step_node":
        check_mem_access(st, st.regs[0], 368, False, obligations, f"vp_sn_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"vp_sn_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 80, True, obligations, f"vp_sn_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"sn_{st.steps}")
        res = z3.BitVec(f"sn_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == bv64(1),
            res == bv64(2),
            res == _MAKO_ERR_NOT_FOUND,
            res == _MAKO_ERR_RLP_SYNTAX,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_verify_iter":
        check_mem_access(st, st.regs[0], 80, True, obligations, f"vp_vi_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"vp_vi_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"vp_vi_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 368, True, obligations, f"vp_vi_n_0x{st.pc:x}")
        clobber_caller_saved(st, f"vi_{st.steps}")
        res = z3.BitVec(f"vi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == bv64(1),
            res == bv64(2),
            res == _MAKO_ERR_NOT_FOUND,
            res == _MAKO_ERR_RLP_SYNTAX,
            res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_mpt_verify_iter",
    setup=_setup_verify_iter,
    call_handler=_verify_proof_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


def _verify_proof_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 576, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[2],
        st.regs[20] == e.regs[3],
        st.regs[21] == e.regs[4],
        st.regs[22] == e.regs[5],
        z3.ULE(st.regs[23], bv64(128)),
    )


register_spec(ProofSpec(
    name="mako_mpt_verify_proof",
    stack_limit=640,
    setup=_setup_verify_proof,
    call_handler=_verify_proof_call,
    loops=(
        LoopInvariant(
            label=".Lmvp_loop",
            invariant=_verify_proof_inv,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
        r.regs[0] == _MAKO_ERR_CRYPTO,
        r.regs[0] == _MAKO_ERR_BOUNDS,
    ),
))
