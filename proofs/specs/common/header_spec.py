"""100% formal machine-code proofs for src/common/consensus/header.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_BOUNDS = bv64(-4)
_ERR_RLP_SYNTAX = bv64(-5)
_ERR_RLP_CANON = bv64(-6)
_HDR_SIZE = 720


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


def _is_hdr_err(v: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        v == _OK,
        v == _ERR_INVALID,
        v == _ERR_OVERFLOW,
        v == _ERR_BOUNDS,
        v == _ERR_RLP_SYNTAX,
        v == _ERR_RLP_CANON,
    )


def _hdr_call_handler(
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
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kec_o_{st.pc:x}")
        obligations.append((
            f"kec_d_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)),
        ))
        clobber_caller_saved(st, tag)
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
        "mako_rlp_w_u256",
        "mako_rlp_w_addr",
        "mako_rlp_w_b256",
        "mako_rlp_w_bytes",
    ):
        check_mem_access(st, st.regs[0], 16, True, obligations, f"rw_c_{st.pc:x}")
        if target in ("mako_rlp_w_u256", "mako_rlp_w_b256"):
            check_mem_access(st, st.regs[1], 32, False, obligations, f"rw_32_{st.pc:x}")
        elif target == "mako_rlp_w_addr":
            check_mem_access(st, st.regs[1], 20, False, obligations, f"rw_a_{st.pc:x}")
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
    if target in (
        "mako_header_encode_core",
        "mako_header_encode_meta",
        "mako_header_encode_opt",
    ):
        w_p, hdr_p = st.regs[0], st.regs[1]
        check_mem_access(st, w_p, 16, True, obligations, f"he_w_{st.pc:x}")
        check_mem_access(st, hdr_p, _HDR_SIZE, False, obligations, f"he_h_{st.pc:x}")
        res = z3.BitVec(f"he_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        if target == "mako_header_encode_opt" and "scr_cap" in st.sym_addrs:
            rem_after = z3.BitVec(f"he_rem_{st.steps}", 64)
            st.path_conds.append(z3.ULE(rem_after, st.sym_addrs["scr_cap"]))
            st.mem = store_le(st.mem, w_p + bv64(8), rem_after, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_u64",):
        check_mem_access(st, st.regs[0], 8, True, obligations, f"du6_o_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"du6_c_{st.pc:x}")
        res = z3.BitVec(f"du6_{st.steps}", 64)
        st.path_conds.append(_is_hdr_err(res))
        st.mem = store_le(st.mem, st.regs[1] + bv64(8), z3.BitVec(f"du6_l_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_u256", "mako_rlp_decode_b256"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"d32_o_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"d32_c_{st.pc:x}")
        res = z3.BitVec(f"d32_{st.steps}", 64)
        st.path_conds.append(_is_hdr_err(res))
        st.mem = store_le(st.mem, st.regs[1] + bv64(8), z3.BitVec(f"d32_l_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rlp_decode_addr":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"da_o_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"da_c_{st.pc:x}")
        res = z3.BitVec(f"da_{st.steps}", 64)
        st.path_conds.append(_is_hdr_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_rlp_decode_bytes", "mako_rlp_decode_list"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 16, True, obligations, f"dsl_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"dsl_c_{st.pc:x}")
        res = z3.BitVec(f"dsl_{st.steps}", 64)
        st.path_conds.append(_is_hdr_err(res))
        if "sl_ptr" in st.sym_addrs:
            st.mem = store_le(
                st.mem, out_p, z3.Concat(st.sym_addrs["sl_len"], st.sym_addrs["sl_ptr"]), 16
            )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in (
        "mako_header_decode_core",
        "mako_header_decode_meta",
        "mako_header_decode_opt",
    ):
        check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"hd_h_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"hd_c_{st.pc:x}")
        res = z3.BitVec(f"hd_{st.steps}", 64)
        st.path_conds.append(_is_hdr_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- Header encoders ---

def _setup_hdr_enc_sub(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(16), writable=True),
        MemRegion("hdr", st.regs[1], bv64(_HDR_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_HDR_SIZE)))


for _fn in ("mako_header_encode_core", "mako_header_encode_meta", "mako_header_encode_opt"):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_hdr_enc_sub,
        call_handler=_hdr_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    ))


def _setup_hdr_enc(st: SymState) -> None:
    st.sym_addrs["scr_cap"] = st.regs[4]
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("hdr", st.regs[2], bv64(_HDR_SIZE), writable=False),
        MemRegion("scratch", st.regs[3], st.regs[4], writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(0x7FFFFFFFFFFFFFFF)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(_HDR_SIZE)))
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[3], st.regs[4]))
    st.path_conds.append(_disjoint(st.regs[2], bv64(_HDR_SIZE), st.regs[3], st.regs[4]))


register_spec(ProofSpec(
    name="mako_header_encode",
    setup=_setup_hdr_enc,
    call_handler=_hdr_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.Extract(63, 63, r.regs[0]) == z3.BitVecVal(0, 1), z3.ULE(r.regs[0], e.regs[1])),
        r.regs[0] == _ERR_BOUNDS,
    ),
))


# --- Header decoders ---

def _setup_hdr_dec_sub(with_sl: bool):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("hdr", st.regs[0], bv64(_HDR_SIZE), writable=True),
            MemRegion("cur", st.regs[1], bv64(16), writable=True),
        ])
        st.path_conds.append(_disjoint(st.regs[0], bv64(_HDR_SIZE), st.regs[1], bv64(16)))
        if with_sl:
            sl_p = z3.BitVec("sl_ptr", 64)
            sl_l = z3.BitVec("sl_len", 64)
            st.sym_addrs["sl_ptr"] = sl_p
            st.sym_addrs["sl_len"] = sl_l
            st.regions.append(MemRegion("sl_buf", sl_p, sl_l, writable=False))
    return _setup


register_spec(ProofSpec(
    name="mako_header_decode_core",
    setup=_setup_hdr_dec_sub(True),
    call_handler=_hdr_call_handler,
    postcond=lambda e, r: _is_hdr_err(r.regs[0]),
))

register_spec(ProofSpec(
    name="mako_header_decode_meta",
    setup=_setup_hdr_dec_sub(True),
    call_handler=_hdr_call_handler,
    postcond=lambda e, r: _is_hdr_err(r.regs[0]),
))

register_spec(ProofSpec(
    name="mako_header_decode_opt",
    setup=_setup_hdr_dec_sub(False),
    call_handler=_hdr_call_handler,
    postcond=lambda e, r: _is_hdr_err(r.regs[0]),
))


def _setup_hdr_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("hdr", st.regs[0], bv64(_HDR_SIZE), writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(_HDR_SIZE), st.regs[1], st.regs[2]))


register_spec(ProofSpec(
    name="mako_header_decode",
    setup=_setup_hdr_dec,
    call_handler=_hdr_call_handler,
    postcond=lambda e, r: _is_hdr_err(r.regs[0]),
))


# --- Holocene & Jovian EIP-1559 ExtraData exact byte-level proofs ---

def _be32_bytes(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, base + bv64(i), 1) for i in range(4)])


def _be64_bytes(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, base + bv64(i), 1) for i in range(8)])


register_spec(ProofSpec(
    name="mako_header_encode_holocene_extra",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(9), writable=True)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(9),
        load_le(r.mem, e.regs[0], 1) == z3.BitVecVal(0, 8),
        _be32_bytes(r.mem, e.regs[0] + bv64(1)) == z3.Extract(31, 0, e.regs[1]),
        _be32_bytes(r.mem, e.regs[0] + bv64(5)) == z3.Extract(31, 0, e.regs[2]),
    ),
))


def _setup_dec_holo(st: SymState) -> None:
    st.regions.extend([
        MemRegion("denom", st.regs[0], bv64(4), writable=True),
        MemRegion("elast", st.regs[1], bv64(4), writable=True),
        MemRegion("src", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(4), st.regs[1], bv64(4)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(4), st.regs[2], st.regs[3]))
    st.path_conds.append(_disjoint(st.regs[1], bv64(4), st.regs[2], st.regs[3]))


def _post_dec_holo(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.And(e.regs[3] == bv64(9), load_le(e.mem, e.regs[2], 1) == z3.BitVecVal(0, 8))
    return z3.If(
        ok,
        z3.And(
            r.regs[0] == _OK,
            load_le(r.mem, e.regs[0], 4) == _be32_bytes(e.mem, e.regs[2] + bv64(1)),
            load_le(r.mem, e.regs[1], 4) == _be32_bytes(e.mem, e.regs[2] + bv64(5)),
        ),
        z3.And(r.regs[0] == _ERR_INVALID, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_header_decode_holocene_extra",
    setup=_setup_dec_holo,
    postcond=_post_dec_holo,
))

register_spec(ProofSpec(
    name="mako_header_encode_jovian_extra",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(17), writable=True)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(17),
        load_le(r.mem, e.regs[0], 1) == z3.BitVecVal(1, 8),
        _be32_bytes(r.mem, e.regs[0] + bv64(1)) == z3.Extract(31, 0, e.regs[1]),
        _be32_bytes(r.mem, e.regs[0] + bv64(5)) == z3.Extract(31, 0, e.regs[2]),
        _be64_bytes(r.mem, e.regs[0] + bv64(9)) == e.regs[3],
    ),
))


def _setup_dec_jovi(st: SymState) -> None:
    st.regions.extend([
        MemRegion("denom", st.regs[0], bv64(4), writable=True),
        MemRegion("elast", st.regs[1], bv64(4), writable=True),
        MemRegion("min_bf", st.regs[2], bv64(8), writable=True),
        MemRegion("src", st.regs[3], st.regs[4], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(4), st.regs[1], bv64(4)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(4), st.regs[2], bv64(8)))
    st.path_conds.append(_disjoint(st.regs[1], bv64(4), st.regs[2], bv64(8)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(4), st.regs[3], st.regs[4]))
    st.path_conds.append(_disjoint(st.regs[1], bv64(4), st.regs[3], st.regs[4]))
    st.path_conds.append(_disjoint(st.regs[2], bv64(8), st.regs[3], st.regs[4]))


def _post_dec_jovi(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.And(e.regs[4] == bv64(17), load_le(e.mem, e.regs[3], 1) == z3.BitVecVal(1, 8))
    return z3.If(
        ok,
        z3.And(
            r.regs[0] == _OK,
            load_le(r.mem, e.regs[0], 4) == _be32_bytes(e.mem, e.regs[3] + bv64(1)),
            load_le(r.mem, e.regs[1], 4) == _be32_bytes(e.mem, e.regs[3] + bv64(5)),
            load_le(r.mem, e.regs[2], 8) == _be64_bytes(e.mem, e.regs[3] + bv64(9)),
        ),
        z3.And(r.regs[0] == _ERR_INVALID, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_header_decode_jovian_extra",
    setup=_setup_dec_jovi,
    postcond=_post_dec_jovi,
))
