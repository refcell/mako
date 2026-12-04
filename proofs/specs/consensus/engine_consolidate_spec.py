"""100% formal machine-code proofs for src/consensus/engine/consolidate.S (7 functions)."""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved
from spec_api import register_spec as _raw_register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = (-1) & 0xFFFFFFFFFFFFFFFF
MAKO_ERR_BOUNDS = (-4) & 0xFFFFFFFFFFFFFFFF

MAKO_ATTR_MATCH_OK = 0
MAKO_ATTR_MISMATCH_PARENT_HASH = 1
MAKO_ATTR_MISMATCH_TIMESTAMP = 2
MAKO_ATTR_MISMATCH_PREV_RANDAO = 3
MAKO_ATTR_MISMATCH_TX_LEN = 4
MAKO_ATTR_MISMATCH_TX_CONTENT = 5
MAKO_ATTR_MISMATCH_GAS_LIMIT = 6
MAKO_ATTR_MISMATCH_WITHDRAWALS_BEDROCK = 7
MAKO_ATTR_MISMATCH_WITHDRAWALS_CANYON = 8
MAKO_ATTR_MISMATCH_WITHDRAWALS_EMPTY_HASH = 9
MAKO_ATTR_MISMATCH_WITHDRAWALS_ISTHMUS = 10
MAKO_ATTR_MISMATCH_BEACON_ROOT = 11
MAKO_ATTR_MISMATCH_FEE_RECIPIENT = 12
MAKO_ATTR_MISMATCH_MISSING_ATTR_EIP1559 = 13
MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO = 14
MAKO_ATTR_MISMATCH_MISSING_BLK_EIP1559 = 15
MAKO_ATTR_MISMATCH_EXTRA_DATA_VER = 16
MAKO_ATTR_MISMATCH_EIP1559_PARAMS = 17
MAKO_ATTR_MISMATCH_MISSING_ATTR_MIN_BF = 18
MAKO_ATTR_MISMATCH_MIN_BASE_FEE = 19

MAKO_CONSOL_ACT_TRANSIENT = 0
MAKO_CONSOL_ACT_SEND_FCU = 1
MAKO_CONSOL_ACT_BUILD = 2

MAKO_ENG_MAX_TXS = 4096
MAKO_ENG_MAX_DATA_LEN = 1048576

RCFG_SIZE = 320
RCFG_EIP1559_ELASTIC = 304
RCFG_EIP1559_DENOM_CANYON = 312
ENGATTR_SIZE = 144
HDR_SIZE = 720
ENG_SIZE = 560
L2BINFO_SIZE = 128

EMPTY_W0 = 0xA655CC1B171FE856
EMPTY_W1 = 0x6EF8C092E64583FF
EMPTY_W2 = 0xC0AD6C991BE0485B
EMPTY_W3 = 0x21B463E3B52F6201

_BV_FORK = z3.BitVec("ec_fork", 64)
_BV_U256_EQ = z3.BitVec("ec_u256", 64)
_BV_ADDR_EQ = z3.BitVec("ec_addr", 64)
_BV_BEQ = z3.BitVec("ec_beq", 64)
_BV_EMP = z3.BitVec("ec_emp", 64)
_BV_HOLO_RC = z3.BitVec("ec_holo_rc", 64)
_BV_HOLO_D = z3.BitVec("ec_holo_d", 64)
_BV_HOLO_E = z3.BitVec("ec_holo_e", 64)
_BV_JOV_RC = z3.BitVec("ec_jov_rc", 64)
_BV_JOV_D = z3.BitVec("ec_jov_d", 64)
_BV_JOV_E = z3.BitVec("ec_jov_e", 64)
_BV_JOV_M = z3.BitVec("ec_jov_m", 64)
_BV_DEIP_RC = z3.BitVec("ec_deip_rc", 64)
_BV_DEIP_D = z3.BitVec("ec_deip_d", 64)
_BV_DEIP_E = z3.BitVec("ec_deip_e", 64)
_BV_CTX_RC = z3.BitVec("ec_ctx_rc", 64)
_BV_CW_RC = z3.BitVec("ec_cw_rc", 64)
_BV_CE_RC = z3.BitVec("ec_ce_rc", 64)
_BV_PS_RC = z3.BitVec("ec_ps_rc", 64)


def _pin_stack(st: SymState) -> None:
    lo = st.stack_top - bv64(st.stack_limit)
    st.path_conds.append(z3.UGE(lo, bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def register_spec(spec: ProofSpec) -> None:
    orig_setup = spec.setup

    def _wrapped(st: SymState) -> None:
        _pin_stack(st)
        if orig_setup is not None:
            orig_setup(st)

    _raw_register_spec(ProofSpec(
        name=spec.name,
        stack_limit=spec.stack_limit,
        max_steps=spec.max_steps,
        setup=_wrapped,
        precond=spec.precond,
        postcond=spec.postcond,
        loops=spec.loops,
        call_handler=spec.call_handler,
    ))


def _check_slice(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    end = ptr + length
    no_wrap = z3.UGE(end, ptr)
    cases = [z3.BoolVal(False)]
    for r in st.regions:
        cases.append(z3.And(no_wrap, z3.UGE(ptr, r.base), z3.ULE(end, r.base + r.length)))
    obligations.append((tag, z3.Implies(pcond, z3.Or(*cases))))


def _call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_rollup_fork_active":
        check_mem_access(st, st.regs[0], RCFG_SIZE, False, obligations, "fa_cfg")
        res = z3.BitVec(f"fa_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"fa_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "u256_a")
        check_mem_access(st, st.regs[1], 32, False, obligations, "u256_b")
        res = z3.BitVec(f"u256_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"u256_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_attrb_addr20_eq":
        check_mem_access(st, st.regs[0], 20, False, obligations, "addr_a")
        check_mem_access(st, st.regs[1], 20, False, obligations, "addr_b")
        res = _BV_ADDR_EQ
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"addr_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_json_bytes_eq":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            "beq_len",
            z3.Implies(pcond, z3.ULE(st.regs[2], bv64(MAKO_ENG_MAX_DATA_LEN))),
        ))
        res = _BV_BEQ
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"beq_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_eng_is_empty_root":
        check_mem_access(st, st.regs[0], 32, False, obligations, "emp_h")
        res = _BV_EMP
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"emp_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_eng_decode_attr_eip1559":
        check_mem_access(st, st.regs[0], RCFG_SIZE, False, obligations, "deip_cfg")
        st.path_conds.append(z3.Or(
            _BV_DEIP_RC == bv64(MAKO_ATTR_MATCH_OK),
            _BV_DEIP_RC == bv64(MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO),
        ))
        clobber_caller_saved(st, f"deip_{st.steps}")
        st.regs[0] = _BV_DEIP_RC
        st.regs[1] = _BV_DEIP_D
        st.regs[2] = _BV_DEIP_E
        return
    if target == "mako_holocene_extra_decode":
        d_p, e_p = st.regs[0], st.regs[1]
        check_mem_access(st, d_p, 4, True, obligations, "holo_d")
        check_mem_access(st, e_p, 4, True, obligations, "holo_e")
        st.mem = store_le(st.mem, d_p, _BV_HOLO_D, 4)
        st.mem = store_le(st.mem, e_p, _BV_HOLO_E, 4)
        st.path_conds.append(z3.Or(
            _BV_HOLO_RC == bv64(MAKO_OK),
            _BV_HOLO_RC == bv64(MAKO_ERR_BOUNDS),
            _BV_HOLO_RC == bv64(MAKO_ERR_INVALID),
        ))
        clobber_caller_saved(st, f"holo_{st.steps}")
        st.regs[0] = _BV_HOLO_RC
        return
    if target == "mako_jovian_extra_decode":
        d_p, e_p, m_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d_p, 4, True, obligations, "jov_d")
        check_mem_access(st, e_p, 4, True, obligations, "jov_e")
        check_mem_access(st, m_p, 8, True, obligations, "jov_m")
        st.mem = store_le(st.mem, d_p, _BV_JOV_D, 4)
        st.mem = store_le(st.mem, e_p, _BV_JOV_E, 4)
        st.mem = store_le(st.mem, m_p, _BV_JOV_M, 8)
        st.path_conds.append(z3.Or(
            _BV_JOV_RC == bv64(MAKO_OK),
            _BV_JOV_RC == bv64(MAKO_ERR_BOUNDS),
            _BV_JOV_RC == bv64(MAKO_ERR_INVALID),
        ))
        clobber_caller_saved(st, f"jov_{st.steps}")
        st.regs[0] = _BV_JOV_RC
        return
    if target == "mako_eng_check_txs":
        st.path_conds.append(z3.Or(
            _BV_CTX_RC == bv64(MAKO_ATTR_MATCH_OK),
            _BV_CTX_RC == bv64(MAKO_ATTR_MISMATCH_TX_LEN),
            _BV_CTX_RC == bv64(MAKO_ATTR_MISMATCH_TX_CONTENT),
        ))
        clobber_caller_saved(st, f"ctx_{st.steps}")
        st.regs[0] = _BV_CTX_RC
        return
    if target == "mako_eng_check_withdrawals":
        check_mem_access(st, st.regs[0], RCFG_SIZE, False, obligations, "cw_cfg")
        check_mem_access(st, st.regs[1], ENGATTR_SIZE, False, obligations, "cw_a")
        check_mem_access(st, st.regs[2], HDR_SIZE, False, obligations, "cw_h")
        st.path_conds.append(z3.Or(
            _BV_CW_RC == bv64(MAKO_ATTR_MATCH_OK),
            _BV_CW_RC == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_BEDROCK),
            _BV_CW_RC == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_CANYON),
            _BV_CW_RC == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_EMPTY_HASH),
            _BV_CW_RC == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_ISTHMUS),
        ))
        clobber_caller_saved(st, f"cw_{st.steps}")
        st.regs[0] = _BV_CW_RC
        return
    if target == "mako_eng_check_eip1559":
        check_mem_access(st, st.regs[0], RCFG_SIZE, False, obligations, "ce_cfg")
        check_mem_access(st, st.regs[1], ENGATTR_SIZE, False, obligations, "ce_a")
        check_mem_access(st, st.regs[2], HDR_SIZE, False, obligations, "ce_h")
        st.path_conds.append(z3.ULE(_BV_CE_RC, bv64(MAKO_ATTR_MISMATCH_MIN_BASE_FEE)))
        clobber_caller_saved(st, f"ce_{st.steps}")
        st.regs[0] = _BV_CE_RC
        return
    if target == "mako_engine_promote_safe":
        check_mem_access(st, st.regs[0], ENG_SIZE, True, obligations, "ps_eng")
        check_mem_access(st, st.regs[1], L2BINFO_SIZE, False, obligations, "ps_cand")
        st.path_conds.append(z3.Or(_BV_PS_RC == bv64(0), _BV_PS_RC == bv64(MAKO_ERR_INVALID)))
        clobber_caller_saved(st, f"ps_{st.steps}")
        st.regs[0] = _BV_PS_RC
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_eng_is_empty_root
def _setup_empty_root(st: SymState) -> None:
    base = bv64(0x10000000)
    st.regions.append(MemRegion("h32", base, bv64(32), writable=False))
    st.regs[0] = base


def _post_empty_root(entry: SymState, ret: SymState) -> z3.BoolRef:
    base = entry.regs[0]
    w = [load_le(entry.mem, base + bv64(i * 8), 8) for i in range(4)]
    is_emp = z3.And(
        w[0] == bv64(EMPTY_W0),
        w[1] == bv64(EMPTY_W1),
        w[2] == bv64(EMPTY_W2),
        w[3] == bv64(EMPTY_W3),
    )
    return ret.regs[0] == z3.If(is_emp, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_eng_is_empty_root",
    setup=_setup_empty_root,
    postcond=_post_empty_root,
))


# 2. mako_eng_check_txs
def _setup_check_txs(st: SymState) -> None:
    atxs = bv64(0x10000000)
    btxs = bv64(0x12000000)
    abuf = bv64(0x20000000)
    bbuf = bv64(0x22000000)
    st.regions.extend([
        MemRegion("atxs", atxs, bv64(MAKO_ENG_MAX_TXS * 16), writable=False),
        MemRegion("btxs", btxs, bv64(MAKO_ENG_MAX_TXS * 16), writable=False),
        MemRegion("abuf", abuf, bv64(MAKO_ENG_MAX_DATA_LEN), writable=False),
        MemRegion("bbuf", bbuf, bv64(MAKO_ENG_MAX_DATA_LEN), writable=False),
    ])
    st.regs[0] = atxs
    st.regs[2] = btxs


def _inv_check_txs(entry: SymState, st: SymState) -> z3.BoolRef:
    i = st.regs[22]
    cnt = st.regs[20]
    return z3.And(
        st.regs[19] == entry.regs[0],
        st.regs[21] == entry.regs[2],
        cnt == entry.regs[1],
        cnt == entry.regs[3],
        z3.UGE(cnt, bv64(1)),
        z3.ULE(cnt, bv64(MAKO_ENG_MAX_TXS)),
        z3.ULE(i, cnt),
        st.sp == st.stack_top - bv64(64),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == entry.regs[23],
    )


def _post_check_txs(entry: SymState, ret: SymState) -> z3.BoolRef:
    acnt = entry.regs[1]
    bcnt = entry.regs[3]
    r = ret.regs[0]
    bad_len = z3.Or(acnt != bcnt, z3.UGT(acnt, bv64(MAKO_ENG_MAX_TXS)))
    return z3.And(
        z3.Implies(bad_len, r == bv64(MAKO_ATTR_MISMATCH_TX_LEN)),
        z3.Implies(z3.And(z3.Not(bad_len), acnt == bv64(0)), r == bv64(MAKO_ATTR_MATCH_OK)),
        z3.Implies(
            z3.And(z3.Not(bad_len), acnt != bv64(0)),
            z3.Or(r == bv64(MAKO_ATTR_MATCH_OK), r == bv64(MAKO_ATTR_MISMATCH_TX_CONTENT)),
        ),
    )


register_spec(ProofSpec(
    name="mako_eng_check_txs",
    setup=_setup_check_txs,
    postcond=_post_check_txs,
    loops=(LoopInvariant(
        label=".Lect_loop",
        invariant=_inv_check_txs,
        variant=lambda entry, st: st.regs[20] - st.regs[22],
        havoc_regs=tuple(list(range(19)) + [22, 23]),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    call_handler=_call_handler,
))


# 3. mako_eng_check_withdrawals
def _setup_check_w(st: SymState) -> None:
    cfg = bv64(0x10000000)
    attrs = bv64(0x11000000)
    hdr = bv64(0x12000000)
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(RCFG_SIZE), writable=False),
        MemRegion("attrs", attrs, bv64(ENGATTR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
    ])
    st.regs[0] = cfg
    st.regs[1] = attrs
    st.regs[2] = hdr


def _post_check_w(entry: SymState, ret: SymState) -> z3.BoolRef:
    r = ret.regs[0]
    return z3.Or(
        r == bv64(MAKO_ATTR_MATCH_OK),
        r == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_BEDROCK),
        r == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_CANYON),
        r == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_EMPTY_HASH),
        r == bv64(MAKO_ATTR_MISMATCH_WITHDRAWALS_ISTHMUS),
    )


register_spec(ProofSpec(
    name="mako_eng_check_withdrawals",
    setup=_setup_check_w,
    postcond=_post_check_w,
    call_handler=_call_handler,
))


# 4. mako_eng_decode_attr_eip1559
def _setup_dec_eip(st: SymState) -> None:
    cfg = bv64(0x10000000)
    st.regions.append(MemRegion("cfg", cfg, bv64(RCFG_SIZE), writable=False))
    st.regs[0] = cfg


def _post_dec_eip(entry: SymState, ret: SymState) -> z3.BoolRef:
    cfg = entry.regs[0]
    p = entry.regs[1]
    ad = z3.LShR(p, bv64(32))
    ae = p & bv64(0xFFFFFFFF)
    def_d = z3.ZeroExt(32, load_le(entry.mem, cfg + bv64(RCFG_EIP1559_DENOM_CANYON), 4))
    def_e = z3.ZeroExt(32, load_le(entry.mem, cfg + bv64(RCFG_EIP1559_ELASTIC), 4))
    both_zero = z3.And(ad == bv64(0), ae == bv64(0))
    both_nz = z3.And(ad != bv64(0), ae != bv64(0))
    one_zero = z3.Not(z3.Or(both_zero, both_nz))
    return z3.And(
        z3.Implies(both_zero, z3.And(
            ret.regs[0] == bv64(MAKO_ATTR_MATCH_OK),
            ret.regs[1] == def_d,
            ret.regs[2] == def_e,
        )),
        z3.Implies(both_nz, z3.And(
            ret.regs[0] == bv64(MAKO_ATTR_MATCH_OK),
            ret.regs[1] == ad,
            ret.regs[2] == ae,
        )),
        z3.Implies(one_zero, z3.And(
            ret.regs[0] == bv64(MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO),
            ret.regs[1] == bv64(0),
            ret.regs[2] == bv64(0),
        )),
    )


register_spec(ProofSpec(
    name="mako_eng_decode_attr_eip1559",
    setup=_setup_dec_eip,
    postcond=_post_dec_eip,
))


# 5. mako_eng_check_eip1559
def _setup_check_eip(st: SymState) -> None:
    cfg = bv64(0x10000000)
    attrs = bv64(0x11000000)
    hdr = bv64(0x12000000)
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(RCFG_SIZE), writable=False),
        MemRegion("attrs", attrs, bv64(ENGATTR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
    ])
    st.regs[0] = cfg
    st.regs[1] = attrs
    st.regs[2] = hdr


def _post_check_eip(entry: SymState, ret: SymState) -> z3.BoolRef:
    r = ret.regs[0]
    return z3.Or(
        r == bv64(MAKO_ATTR_MATCH_OK),
        r == bv64(MAKO_ATTR_MISMATCH_MISSING_ATTR_EIP1559),
        r == bv64(MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO),
        r == bv64(MAKO_ATTR_MISMATCH_MISSING_BLK_EIP1559),
        r == bv64(MAKO_ATTR_MISMATCH_EXTRA_DATA_VER),
        r == bv64(MAKO_ATTR_MISMATCH_EIP1559_PARAMS),
        r == bv64(MAKO_ATTR_MISMATCH_MISSING_ATTR_MIN_BF),
        r == bv64(MAKO_ATTR_MISMATCH_MIN_BASE_FEE),
    )


register_spec(ProofSpec(
    name="mako_eng_check_eip1559",
    setup=_setup_check_eip,
    postcond=_post_check_eip,
    call_handler=_call_handler,
))


# 6. mako_engine_consolidate_attrs
def _setup_consolidate(st: SymState) -> None:
    cfg = bv64(0x10000000)
    parent = bv64(0x11000000)
    attrs = bv64(0x12000000)
    hdr = bv64(0x13000000)
    btxs = bv64(0x14000000)
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(RCFG_SIZE), writable=False),
        MemRegion("parent", parent, bv64(32), writable=False),
        MemRegion("attrs", attrs, bv64(ENGATTR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("btxs", btxs, bv64(MAKO_ENG_MAX_TXS * 16), writable=False),
    ])
    st.regs[0] = cfg
    st.regs[1] = parent
    st.regs[2] = attrs
    st.regs[3] = hdr
    st.regs[4] = btxs


register_spec(ProofSpec(
    name="mako_engine_consolidate_attrs",
    setup=_setup_consolidate,
    postcond=lambda entry, ret: z3.ULE(ret.regs[0], bv64(MAKO_ATTR_MISMATCH_MIN_BASE_FEE)),
    call_handler=_call_handler,
))


# 7. mako_engine_consolidate_step
def _setup_cstep(st: SymState) -> None:
    eng = bv64(0x10000000)
    cand = bv64(0x11000000)
    st.regions.extend([
        MemRegion("eng", eng, bv64(ENG_SIZE), writable=True),
        MemRegion("cand", cand, bv64(L2BINFO_SIZE), writable=False),
    ])
    st.regs[0] = eng
    st.regs[1] = cand


def _post_cstep(entry: SymState, ret: SymState) -> z3.BoolRef:
    r = ret.regs[0]
    m = entry.regs[2]
    last = entry.regs[3]
    return z3.And(
        z3.Implies(m != bv64(0), r == bv64(MAKO_CONSOL_ACT_BUILD)),
        z3.Implies(m == bv64(0), z3.Or(
            r == bv64(MAKO_ERR_INVALID),
            r == z3.If(last != bv64(0),
                       bv64(MAKO_CONSOL_ACT_SEND_FCU),
                       bv64(MAKO_CONSOL_ACT_TRANSIENT)),
        )),
    )


register_spec(ProofSpec(
    name="mako_engine_consolidate_step",
    setup=_setup_cstep,
    postcond=_post_cstep,
    call_handler=_call_handler,
))
