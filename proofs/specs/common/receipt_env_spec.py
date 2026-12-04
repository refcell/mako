"""100% formal machine-code proofs for src/common/consensus/receipt_env.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_UNDERFLOW = bv64(-3)
_ERR_BOUNDS = bv64(-4)
_ERR_RLP_SYNTAX = bv64(-5)
_ERR_RLP_CANON = bv64(-6)
_ERR_UNSUPPORTED = bv64(-16)
_U64_MAX = bv64((1 << 64) - 1)

_TX_LEGACY = bv64(0x00)
_TX_EIP2930 = bv64(0x01)
_TX_EIP1559 = bv64(0x02)
_TX_EIP7702 = bv64(0x04)
_TX_BASE_AA = bv64(0x79)
_TX_DEPOSIT = bv64(0x7E)

_UPG_REGOLITH = bv64(1)
_UPG_CANYON = bv64(2)
_UPG_ECOTONE = bv64(4)
_UPG_FJORD = bv64(5)
_UPG_ISTHMUS = bv64(9)
_UPG_JOVIAN = bv64(10)
_UPG_COUNT = bv64(17)

_FLAG_STATUS = 1
_FLAG_DEP_NONCE = 2
_FLAG_DEP_VER = 4
_FLAG_HAS_BLOOM = 8

_META_L1_GAS_PRICE = 1
_META_L1_GAS_USED = 2
_META_L1_FEE = 4
_META_L1_FEE_SCALAR = 8
_META_ECOTONE_FEES = 16
_META_OPERATOR_FEE = 32
_META_DA_FOOTPRINT = 64
_META_DEP_NONCE = 128
_META_DEP_VER = 256
_META_BASE_TX_FIELDS = 512
_META_TO_IS_NULL = 1024

_RENV_SIZE = 336
_BLOOM_SIZE = 256
_RMIN_SIZE = 96
_RMETA_SIZE = 80
_MAX_BUF = 1 << 48


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    base_s = z3.simplify(base)
    len_s = z3.simplify(length)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [
        z3.And(
            z3.UGE(base_s, stack_lo),
            z3.ULE(len_s, bv64(st.stack_limit)),
            z3.ULE(z3.simplify(base_s - stack_lo), z3.simplify(bv64(st.stack_limit) - len_s)),
        )
    ]
    for rg in st.regions:
        if (not need_w) or rg.writable:
            opts.append(
                z3.And(
                    z3.UGE(base_s, rg.base),
                    z3.ULE(len_s, rg.length),
                    z3.ULE(z3.simplify(base_s - rg.base), z3.simplify(rg.length - len_s)),
                )
            )
    return z3.Or(*opts)


def _is_valid_tx_type(ty: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        ty == _TX_LEGACY,
        ty == _TX_EIP2930,
        ty == _TX_EIP1559,
        ty == _TX_EIP7702,
        ty == _TX_BASE_AA,
        ty == _TX_DEPOSIT,
    )


def _has_type_byte(ty: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        ty == _TX_EIP2930,
        ty == _TX_EIP1559,
        ty == _TX_EIP7702,
        ty == _TX_BASE_AA,
        ty == _TX_DEPOSIT,
    )


def _is_renv_err(v: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        v == _OK,
        v == _ERR_INVALID,
        v == _ERR_OVERFLOW,
        v == _ERR_UNDERFLOW,
        v == _ERR_BOUNDS,
        v == _ERR_RLP_SYNTAX,
        v == _ERR_RLP_CANON,
        v == _ERR_UNSUPPORTED,
    )


def _udiv64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(b == bv64(0), bv64(0), z3.UDiv(a, b))


def _sat_mul64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    hi = z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))
    lo = a * b
    return z3.If(hi == bv64(0), lo, _U64_MAX)


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), _U64_MAX, s)


def _spec_validate(
    tx_type: z3.BitVecRef,
    flags: z3.BitVecRef,
    status: z3.BitVecRef,
    phases: z3.BitVecRef,
) -> z3.BoolRef:
    dep_bits = flags & bv64(_FLAG_DEP_NONCE | _FLAG_DEP_VER)
    dep_ok = z3.And(
        phases == bv64(0),
        z3.Implies((flags & bv64(_FLAG_DEP_VER)) != bv64(0), (flags & bv64(_FLAG_DEP_NONCE)) != 0),
    )
    base_ok = dep_bits == bv64(0)
    std_ok = z3.And(phases == bv64(0), dep_bits == bv64(0))
    return z3.And(
        z3.ULE(status, bv64(1)),
        _is_valid_tx_type(tx_type),
        z3.If(
            tx_type == _TX_DEPOSIT,
            dep_ok,
            z3.If(tx_type == _TX_BASE_AA, base_ok, std_ok),
        ),
    )


def _spec_fee_mask(
    tx_type: z3.BitVecRef,
    upg_id: z3.BitVecRef,
    op_scalar: z3.BitVecRef,
    op_const: z3.BitVecRef,
) -> z3.BitVecRef:
    nondep_base = bv64(_META_L1_GAS_PRICE | _META_L1_GAS_USED | _META_L1_FEE)
    ecotone_bit = z3.If(
        z3.ULT(upg_id, _UPG_ECOTONE),
        bv64(_META_L1_FEE_SCALAR),
        bv64(_META_ECOTONE_FEES),
    )
    op_bit = z3.If(
        z3.And(z3.UGE(upg_id, _UPG_ISTHMUS), (op_scalar | op_const) != bv64(0)),
        bv64(_META_OPERATOR_FEE),
        bv64(0),
    )
    da_bit = z3.If(z3.UGE(upg_id, _UPG_JOVIAN), bv64(_META_DA_FOOTPRINT), bv64(0))
    btx_bits = z3.If(
        tx_type == _TX_BASE_AA,
        bv64(_META_BASE_TX_FIELDS | _META_TO_IS_NULL),
        bv64(0),
    )
    nondep_mask = nondep_base | ecotone_bit | op_bit | da_bit | btx_bits

    dep_nonce = z3.If(z3.UGE(upg_id, _UPG_REGOLITH), bv64(_META_DEP_NONCE), bv64(0))
    dep_ver = z3.If(z3.UGE(upg_id, _UPG_CANYON), bv64(_META_DEP_VER), bv64(0))
    dep_mask = dep_nonce | dep_ver

    valid = z3.And(z3.ULT(upg_id, _UPG_COUNT), _is_valid_tx_type(tx_type))
    return z3.If(valid, z3.If(tx_type == _TX_DEPOSIT, dep_mask, nondep_mask), bv64(0))


def _spec_eff_gas_price(
    tx_type: z3.BitVecRef,
    max_fee: z3.BitVecRef,
    max_prio: z3.BitVecRef,
    base_fee: z3.BitVecRef,
) -> Tuple[z3.BoolRef, z3.BitVecRef]:
    is_dep = tx_type == _TX_DEPOSIT
    is_leg = z3.Or(tx_type == _TX_LEGACY, tx_type == _TX_EIP2930)
    is_dyn = z3.Or(tx_type == _TX_EIP1559, tx_type == _TX_EIP7702, tx_type == _TX_BASE_AA)
    diff = max_fee - base_fee
    tip = z3.If(z3.ULT(max_prio, diff), max_prio, diff)
    ok = z3.Or(is_dep, is_leg, z3.And(is_dyn, z3.UGE(max_fee, base_fee)))
    price = z3.If(is_dep, bv64(0), z3.If(is_leg, max_fee, base_fee + tip))
    return ok, price


def _renv_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"

    if target == "mako_renv_tx_type_valid":
        ty = st.regs[0]
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(_is_valid_tx_type(ty), bv64(1), bv64(0))
        return

    if target == "mako_renv_has_type_byte":
        ty = st.regs[0]
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(_has_type_byte(ty), bv64(1), bv64(0))
        return

    if target == "mako_renv_validate":
        r_p = st.regs[0]
        check_mem_access(st, r_p, _RENV_SIZE, False, obligations, f"rv_{st.pc:x}")
        tx_t = load_le(st.mem, r_p + bv64(0), 8)
        flgs = load_le(st.mem, r_p + bv64(8), 8)
        stat = load_le(st.mem, r_p + bv64(16), 8)
        phs = load_le(st.mem, r_p + bv64(48), 8)
        ok = _spec_validate(tx_t, flgs, stat, phs)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, _OK, _ERR_INVALID)
        return

    if target == "mako_bytes_copy":
        obligations.append(
            (f"bc_d_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, st.regs[0], st.regs[2], True)))
        )
        obligations.append(
            (f"bc_s_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)))
        )
        clobber_caller_saved(st, tag)
        return

    if target == "mako_rlp_header_len":
        res = z3.BitVec(f"hl_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(9))))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_rlp_encode_header":
        dst, cap = st.regs[0], st.regs[1]
        obligations.append((f"eh_d_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, dst, cap, True))))
        res = z3.BitVec(f"eh_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(9)), z3.ULE(res, cap)),
                res == _ERR_BOUNDS,
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_rlp_encode_list":
        dst, cap = st.regs[0], st.regs[1]
        obligations.append((f"el_d_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, dst, cap, True))))
        res = z3.BitVec(f"el_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.Extract(63, 63, res) == z3.BitVecVal(0, 1), z3.ULE(res, cap)),
                res == _ERR_BOUNDS,
            )
        )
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

    if target in ("mako_rlp_w_u64", "mako_rlp_w_bytes", "mako_rlp_w_list"):
        check_mem_access(st, st.regs[0], 16, True, obligations, f"rw_{st.pc:x}")
        if target == "mako_rlp_w_bytes":
            obligations.append(
                (
                    f"rwb_{st.pc:x}",
                    z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)),
                )
            )
        res = z3.BitVec(f"rw_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target in ("mako_rlp_decode_u64", "mako_tx_decode_bool"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"du6_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"du6_c_{st.pc:x}")
        res = z3.BitVec(f"du6_{st.steps}", 64)
        st.path_conds.append(_is_renv_err(res))
        val = z3.BitVec(f"du6_v_{st.steps}", 64)
        if target == "mako_tx_decode_bool":
            st.path_conds.append(z3.ULE(val, bv64(1)))
        st.mem = store_le(st.mem, out_p, val, 8)
        st.mem = store_le(st.mem, cur_p + bv64(8), z3.BitVec(f"du6_rem_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target in ("mako_rlp_decode_bytes", "mako_rlp_decode_list"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 16, True, obligations, f"dsl_o_{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"dsl_c_{st.pc:x}")
        res = z3.BitVec(f"dsl_{st.steps}", 64)
        st.path_conds.append(_is_renv_err(res))
        if "sl_ptr" in st.sym_addrs:
            st.mem = store_le(st.mem, out_p, st.sym_addrs["sl_ptr"], 8)
            st.mem = store_le(st.mem, out_p + bv64(8), st.sym_addrs["sl_len"], 8)
        else:
            st.mem = store_le(st.mem, out_p + bv64(8), z3.BitVec(f"dsl_len_{st.steps}", 64), 8)
        st.mem = store_le(st.mem, cur_p + bv64(8), z3.BitVec(f"dsl_rem_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target in ("mako_renv_encode_fields_with_bloom", "mako_renv_encode_fields_no_bloom"):
        w_p, r_p = st.regs[0], st.regs[1]
        check_mem_access(st, w_p, 16, True, obligations, f"ref_w_{st.pc:x}")
        check_mem_access(st, r_p, _RENV_SIZE, False, obligations, f"ref_r_{st.pc:x}")
        res = z3.BitVec(f"ref_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
        if "scr_cap" in st.sym_addrs:
            rem_after = z3.BitVec(f"ref_rem_{st.steps}", 64)
            st.path_conds.append(z3.ULE(rem_after, st.sym_addrs["scr_cap"]))
            st.mem = store_le(st.mem, w_p + bv64(8), rem_after, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_renv_decode_fields_with_bloom":
        check_mem_access(st, st.regs[0], _RENV_SIZE, True, obligations, f"rdfb_r_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"rdfb_c_{st.pc:x}")
        res = z3.BitVec(f"rdfb_{st.steps}", 64)
        st.path_conds.append(_is_renv_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_renv_decode_fields_no_bloom":
        check_mem_access(st, st.regs[0], _RENV_SIZE, True, obligations, f"rdfnb_r_{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"rdfnb_c_{st.pc:x}")
        res = z3.BitVec(f"rdfnb_{st.steps}", 64)
        st.path_conds.append(_is_renv_err(res))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_renv_rpc_fee_mask":
        res = _spec_fee_mask(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_renv_tx_gas_used":
        out_p, cum_g, prev_g = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"rgu_{st.pc:x}")
        ok = z3.UGE(cum_g, prev_g)
        old_v = load_le(st.mem, out_p, 8)
        st.mem = store_le(st.mem, out_p, z3.If(ok, cum_g - prev_g, old_v), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, _OK, _ERR_UNDERFLOW)
        return

    if target == "mako_renv_effective_gas_price":
        out_p = st.regs[0]
        check_mem_access(st, out_p, 8, True, obligations, f"regp_{st.pc:x}")
        ok, price = _spec_eff_gas_price(st.regs[1], st.regs[2], st.regs[3], st.regs[4])
        old_v = load_le(st.mem, out_p, 8)
        st.mem = store_le(st.mem, out_p, z3.If(ok, price, old_v), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, _OK, _ERR_INVALID)
        return

    if target == "mako_renv_l1_data_gas_fjord":
        res = z3.BitVec(f"flz_gas_{st.steps}", 64)
        st.sym_addrs["flz_gas"] = res
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_renv_operator_fee":
        res = z3.BitVec(f"op_fee_{st.steps}", 64)
        st.sym_addrs["op_fee"] = res
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    if target == "mako_renv_jovian_da_footprint":
        res = z3.BitVec(f"da_fp_{st.steps}", 64)
        st.sym_addrs["da_fp"] = res
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return

    raise AssertionError(f"unexpected call target {target}")


# --- 1. mako_renv_tx_type_valid ---

register_spec(
    ProofSpec(
        name="mako_renv_tx_type_valid",
        postcond=lambda e, r: r.regs[0] == z3.If(_is_valid_tx_type(e.regs[0]), bv64(1), bv64(0)),
    )
)

# --- 2. mako_renv_has_type_byte ---

register_spec(
    ProofSpec(
        name="mako_renv_has_type_byte",
        postcond=lambda e, r: r.regs[0] == z3.If(_has_type_byte(e.regs[0]), bv64(1), bv64(0)),
    )
)


# --- 3. mako_renv_validate ---


def _setup_validate(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_RENV_SIZE), writable=False))


def _post_validate(e: SymState, r: SymState) -> z3.BoolRef:
    tx_t = load_le(e.mem, e.regs[0] + bv64(0), 8)
    flgs = load_le(e.mem, e.regs[0] + bv64(8), 8)
    stat = load_le(e.mem, e.regs[0] + bv64(16), 8)
    phs = load_le(e.mem, e.regs[0] + bv64(48), 8)
    return r.regs[0] == z3.If(_spec_validate(tx_t, flgs, stat, phs), _OK, _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_renv_validate",
        setup=_setup_validate,
        postcond=_post_validate,
    )
)


# --- 4. mako_renv_encode_fields_with_bloom ---


def _setup_enc_fields(st: SymState) -> None:
    st.regions.extend(
        [
            MemRegion("w", st.regs[0], bv64(16), writable=True),
            MemRegion("r", st.regs[1], bv64(_RENV_SIZE), writable=False),
        ]
    )
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_RENV_SIZE)))


register_spec(
    ProofSpec(
        name="mako_renv_encode_fields_with_bloom",
        setup=_setup_enc_fields,
        call_handler=_renv_call_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _OK, r.regs[0] == _ERR_INVALID, r.regs[0] == _ERR_BOUNDS
        ),
    )
)


# --- 5. mako_renv_decode_fields_with_bloom ---


def _setup_dec_fields_wb(st: SymState) -> None:
    sl_ptr = z3.BitVec("bloom_sl_ptr", 64)
    sl_len = z3.BitVec("bloom_sl_len", 64)
    st.sym_addrs["sl_ptr"] = sl_ptr
    st.sym_addrs["sl_len"] = sl_len
    st.regions.extend(
        [
            MemRegion("r", st.regs[0], bv64(_RENV_SIZE), writable=True),
            MemRegion("cur", st.regs[1], bv64(16), writable=True),
            MemRegion("sl_buf", sl_ptr, sl_len, writable=False),
        ]
    )
    st.path_conds.extend(
        [
            _disjoint(st.regs[0], bv64(_RENV_SIZE), st.regs[1], bv64(16)),
            _disjoint(st.regs[0], bv64(_RENV_SIZE), sl_ptr, sl_len),
            z3.ULE(sl_len, bv64(_MAX_BUF)),
        ]
    )


def _post_dec_fields_wb(e: SymState, r: SymState) -> z3.BoolRef:
    ty = e.regs[2]
    invalid_ty = z3.Implies(z3.Not(_is_valid_tx_type(ty)), r.regs[0] == _ERR_INVALID)
    ok_ty = z3.Implies(r.regs[0] == _OK, load_le(r.mem, e.regs[0], 8) == ty)
    return z3.And(_is_renv_err(r.regs[0]), invalid_ty, ok_ty)


register_spec(
    ProofSpec(
        name="mako_renv_decode_fields_with_bloom",
        setup=_setup_dec_fields_wb,
        call_handler=_renv_call_handler,
        postcond=_post_dec_fields_wb,
    )
)


# --- 6. mako_renv_encode_2718 ---


def _setup_enc_outer(st: SymState) -> None:
    dst, cap, r_p, scr, scr_cap = (
        st.regs[0],
        st.regs[1],
        st.regs[2],
        st.regs[3],
        st.regs[4],
    )
    st.sym_addrs["scr_cap"] = scr_cap
    st.regions.extend(
        [
            MemRegion("dst", dst, cap, writable=True),
            MemRegion("r", r_p, bv64(_RENV_SIZE), writable=False),
            MemRegion("scr", scr, scr_cap, writable=True),
        ]
    )
    st.path_conds.extend(
        [
            z3.ULE(cap, bv64(_MAX_BUF)),
            z3.ULE(scr_cap, bv64(_MAX_BUF)),
            _disjoint(dst, cap, r_p, bv64(_RENV_SIZE)),
            _disjoint(dst, cap, scr, scr_cap),
            _disjoint(r_p, bv64(_RENV_SIZE), scr, scr_cap),
        ]
    )


def _post_enc_bounded(e: SymState, r: SymState) -> z3.BoolRef:
    cap = e.regs[1]
    res = r.regs[0]
    ok_len = z3.And(z3.Extract(63, 63, res) == z3.BitVecVal(0, 1), z3.ULE(res, cap))
    return z3.Or(ok_len, res == _ERR_INVALID, res == _ERR_BOUNDS, res == _ERR_OVERFLOW)


register_spec(
    ProofSpec(
        name="mako_renv_encode_2718",
        setup=_setup_enc_outer,
        call_handler=_renv_call_handler,
        postcond=_post_enc_bounded,
    )
)


# --- 7. mako_renv_decode_2718 ---


def _setup_dec_2718(st: SymState) -> None:
    r_p, src, slen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("r", r_p, bv64(_RENV_SIZE), writable=True),
            MemRegion("src", src, slen, writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.ULE(slen, bv64(_MAX_BUF)),
            _disjoint(r_p, bv64(_RENV_SIZE), src, slen),
        ]
    )


def _post_dec_2718(e: SymState, r: SymState) -> z3.BoolRef:
    src, slen = e.regs[1], e.regs[2]
    b0 = z3.ZeroExt(56, load_le(e.mem, src, 1))
    empty_err = z3.Implies(slen == bv64(0), r.regs[0] == _ERR_RLP_SYNTAX)
    bad_ty = z3.Implies(
        z3.And(slen != bv64(0), z3.ULT(b0, bv64(0xC0)), z3.Not(_has_type_byte(b0))),
        r.regs[0] == _ERR_INVALID,
    )
    return z3.And(_is_renv_err(r.regs[0]), empty_err, bad_ty)


register_spec(
    ProofSpec(
        name="mako_renv_decode_2718",
        setup=_setup_dec_2718,
        call_handler=_renv_call_handler,
        postcond=_post_dec_2718,
    )
)


# --- 8. mako_renv_encode_network ---

register_spec(
    ProofSpec(
        name="mako_renv_encode_network",
        setup=_setup_enc_outer,
        call_handler=_renv_call_handler,
        postcond=_post_enc_bounded,
    )
)


# --- 9. mako_renv_decode_network ---


def _setup_dec_network(st: SymState) -> None:
    r_p, src, slen = st.regs[0], st.regs[1], st.regs[2]
    sl_ptr = z3.BitVec("net_sl_ptr", 64)
    sl_len = z3.BitVec("net_sl_len", 64)
    st.sym_addrs["sl_ptr"] = sl_ptr
    st.sym_addrs["sl_len"] = sl_len
    st.regions.extend(
        [
            MemRegion("r", r_p, bv64(_RENV_SIZE), writable=True),
            MemRegion("src", src, slen, writable=False),
            MemRegion("sl_buf", sl_ptr, sl_len, writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.ULE(slen, bv64(_MAX_BUF)),
            z3.ULE(sl_len, bv64(_MAX_BUF)),
            _disjoint(r_p, bv64(_RENV_SIZE), src, slen),
            _disjoint(r_p, bv64(_RENV_SIZE), sl_ptr, sl_len),
        ]
    )


def _post_dec_network(e: SymState, r: SymState) -> z3.BoolRef:
    empty_err = z3.Implies(e.regs[2] == bv64(0), r.regs[0] == _ERR_RLP_SYNTAX)
    return z3.And(_is_renv_err(r.regs[0]), empty_err)


register_spec(
    ProofSpec(
        name="mako_renv_decode_network",
        setup=_setup_dec_network,
        call_handler=_renv_call_handler,
        postcond=_post_dec_network,
    )
)


# --- 10. mako_renv_encode_fields_no_bloom ---

register_spec(
    ProofSpec(
        name="mako_renv_encode_fields_no_bloom",
        setup=_setup_enc_fields,
        call_handler=_renv_call_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _OK, r.regs[0] == _ERR_INVALID, r.regs[0] == _ERR_BOUNDS
        ),
    )
)


# --- 11. mako_renv_encode_no_bloom ---

register_spec(
    ProofSpec(
        name="mako_renv_encode_no_bloom",
        setup=_setup_enc_outer,
        call_handler=_renv_call_handler,
        postcond=_post_enc_bounded,
    )
)


# --- 12. mako_renv_decode_fields_no_bloom ---


def _setup_dec_fields_nb(st: SymState) -> None:
    st.regions.extend(
        [
            MemRegion("r", st.regs[0], bv64(_RENV_SIZE), writable=True),
            MemRegion("cur", st.regs[1], bv64(16), writable=True),
        ]
    )
    st.path_conds.append(_disjoint(st.regs[0], bv64(_RENV_SIZE), st.regs[1], bv64(16)))


def _post_dec_fields_nb(e: SymState, r: SymState) -> z3.BoolRef:
    no_bloom = z3.Implies(
        r.regs[0] == _OK,
        (load_le(r.mem, e.regs[0] + bv64(8), 8) & bv64(_FLAG_HAS_BLOOM)) == bv64(0),
    )
    return z3.And(_is_renv_err(r.regs[0]), no_bloom)


register_spec(
    ProofSpec(
        name="mako_renv_decode_fields_no_bloom",
        setup=_setup_dec_fields_nb,
        call_handler=_renv_call_handler,
        postcond=_post_dec_fields_nb,
    )
)


# --- 13. mako_renv_decode_no_bloom ---

register_spec(
    ProofSpec(
        name="mako_renv_decode_no_bloom",
        setup=_setup_dec_2718,
        call_handler=_renv_call_handler,
        postcond=lambda e, r: _is_renv_err(r.regs[0]),
    )
)


# --- 14. mako_renv_tx_gas_used ---


def _setup_u64_out(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[0], bv64(8), writable=True))


def _post_tx_gas_used(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.UGE(e.regs[1], e.regs[2])
    return z3.And(
        r.regs[0] == z3.If(ok, _OK, _ERR_UNDERFLOW),
        z3.Implies(ok, load_le(r.mem, e.regs[0], 8) == e.regs[1] - e.regs[2]),
    )


register_spec(
    ProofSpec(
        name="mako_renv_tx_gas_used",
        setup=_setup_u64_out,
        postcond=_post_tx_gas_used,
    )
)


# --- 15. mako_renv_effective_gas_price ---


def _post_eff_gas_price(e: SymState, r: SymState) -> z3.BoolRef:
    ok, price = _spec_eff_gas_price(e.regs[1], e.regs[2], e.regs[3], e.regs[4])
    return z3.And(
        r.regs[0] == z3.If(ok, _OK, _ERR_INVALID),
        z3.Implies(ok, load_le(r.mem, e.regs[0], 8) == price),
    )


register_spec(
    ProofSpec(
        name="mako_renv_effective_gas_price",
        setup=_setup_u64_out,
        postcond=_post_eff_gas_price,
    )
)


# --- 16. mako_renv_rpc_fee_mask ---

register_spec(
    ProofSpec(
        name="mako_renv_rpc_fee_mask",
        postcond=lambda e, r: r.regs[0]
        == _spec_fee_mask(e.regs[0], e.regs[1], e.regs[2], e.regs[3]),
    )
)


# --- 17. mako_renv_jovian_da_footprint ---


def _post_jovian_da(e: SymState, r: SymState) -> z3.BoolRef:
    q = _udiv64(e.regs[0], bv64(1_000_000))
    return r.regs[0] == _sat_mul64(q, e.regs[1])


register_spec(
    ProofSpec(
        name="mako_renv_jovian_da_footprint",
        postcond=_post_jovian_da,
    )
)


# --- 18. mako_renv_l1_data_gas_fjord ---


def _post_l1_data_gas_fjord(e: SymState, r: SymState) -> z3.BoolRef:
    d = bv64(1_000_000)
    q = _udiv64(e.regs[0], d)
    rem = e.regs[0] - q * d
    rem_gas = _udiv64(rem << bv64(4), d)
    return r.regs[0] == rem_gas + (q << bv64(4))


register_spec(
    ProofSpec(
        name="mako_renv_l1_data_gas_fjord",
        postcond=_post_l1_data_gas_fjord,
    )
)


# --- 19. mako_renv_operator_fee ---


def _post_operator_fee(e: SymState, r: SymState) -> z3.BoolRef:
    gas, upg, op_s, op_c = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    p1 = _sat_mul64(gas, op_s)
    isthmus_base = _udiv64(p1, bv64(1_000_000))
    jovian_base = _sat_mul64(p1, bv64(100))
    base = z3.If(z3.UGE(upg, _UPG_JOVIAN), jovian_base, isthmus_base)
    exp = z3.If(z3.ULT(upg, _UPG_ISTHMUS), bv64(0), _sat_add64(base, op_c))
    return r.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_renv_operator_fee",
        postcond=_post_operator_fee,
    )
)


# --- 20. mako_renv_compute_rpc_meta ---


def _setup_compute_rpc_meta(st: SymState) -> None:
    st.regions.extend(
        [
            MemRegion("out", st.regs[0], bv64(_RMETA_SIZE), writable=True),
            MemRegion("in", st.regs[1], bv64(_RMIN_SIZE), writable=False),
        ]
    )
    st.path_conds.append(_disjoint(st.regs[0], bv64(_RMETA_SIZE), st.regs[1], bv64(_RMIN_SIZE)))


def _post_compute_rpc_meta(e: SymState, r: SymState) -> z3.BoolRef:
    out_p, in_p = e.regs[0], e.regs[1]
    tx_t = load_le(e.mem, in_p + bv64(0), 8)
    upg = load_le(e.mem, in_p + bv64(8), 8)
    cum_g = load_le(e.mem, in_p + bv64(16), 8)
    prev_g = load_le(e.mem, in_p + bv64(24), 8)
    max_f = load_le(e.mem, in_p + bv64(32), 8)
    max_p = load_le(e.mem, in_p + bv64(40), 8)
    base_f = load_le(e.mem, in_p + bv64(48), 8)
    op_s = load_le(e.mem, in_p + bv64(64), 8)
    op_c = load_le(e.mem, in_p + bv64(72), 8)
    dep_n = load_le(e.mem, in_p + bv64(88), 8)

    valid_hdr = z3.And(_is_valid_tx_type(tx_t), z3.ULT(upg, _UPG_COUNT))
    gas_ok = z3.UGE(cum_g, prev_g)
    price_ok, eff_price = _spec_eff_gas_price(tx_t, max_f, max_p, base_f)
    exp_ret = z3.If(
        z3.Not(valid_hdr),
        _ERR_INVALID,
        z3.If(z3.Not(gas_ok), _ERR_UNDERFLOW, z3.If(z3.Not(price_ok), _ERR_INVALID, _OK)),
    )

    exp_mask = _spec_fee_mask(tx_t, upg, op_s, op_c)
    has_op = (exp_mask & bv64(_META_OPERATOR_FEE)) != bv64(0)
    has_da = (exp_mask & bv64(_META_DA_FOOTPRINT)) != bv64(0)
    has_dn = (exp_mask & bv64(_META_DEP_NONCE)) != bv64(0)
    has_dv = (exp_mask & bv64(_META_DEP_VER)) != bv64(0)

    ok_checks = [
        load_le(r.mem, out_p + bv64(0), 8) == exp_mask,
        load_le(r.mem, out_p + bv64(8), 8) == cum_g - prev_g,
        load_le(r.mem, out_p + bv64(16), 8) == eff_price,
        z3.Implies(
            z3.Or(tx_t == _TX_DEPOSIT, z3.ULT(upg, _UPG_FJORD)),
            load_le(r.mem, out_p + bv64(24), 8) == bv64(0),
        ),
        z3.Implies(z3.Not(has_op), load_le(r.mem, out_p + bv64(32), 8) == bv64(0)),
        z3.Implies(z3.Not(has_da), load_le(r.mem, out_p + bv64(40), 8) == bv64(0)),
        load_le(r.mem, out_p + bv64(48), 8) == z3.If(has_dn, dep_n, bv64(0)),
        load_le(r.mem, out_p + bv64(56), 8) == z3.If(has_dv, bv64(1), bv64(0)),
        load_le(r.mem, out_p + bv64(64), 8) == z3.If(has_op, op_s, bv64(0)),
        load_le(r.mem, out_p + bv64(72), 8) == z3.If(has_op, op_c, bv64(0)),
    ]
    return z3.And(r.regs[0] == exp_ret, z3.Implies(r.regs[0] == _OK, z3.And(*ok_checks)))


register_spec(
    ProofSpec(
        name="mako_renv_compute_rpc_meta",
        setup=_setup_compute_rpc_meta,
        call_handler=_renv_call_handler,
        postcond=_post_compute_rpc_meta,
    )
)
