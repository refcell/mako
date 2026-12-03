"""100% formal machine-code proofs for src/common/genesis/sysconfig.S."""

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = bv64(-1)
_LOG_SIZE = 176
_LOG_NUM_TOPICS = 24
_LOG_TOPICS = 32
_LOG_DATA = 160

_SYSUPD_SIZE = 96
_SYSUPD_KIND = 0
_SYSUPD_FLAGS = 8
_SYSUPD_VAL0 = 16
_SYSUPD_VAL1 = 24
_SYSUPD_ADDR = 32
_SYSUPD_OVERHEAD = 32
_SYSUPD_SCALAR = 64

_KIND_BATCHER = 0
_KIND_GAS_CFG = 1
_KIND_GAS_LIMIT = 2
_KIND_SIGNER = 3
_KIND_EIP1559 = 4
_KIND_OP_FEE = 5
_KIND_MIN_BASE = 6
_KIND_DA_FP = 7
_FLAG_IGNORED = 1
_DA_DEFAULT = 400


def _disjoint(a: z3.BitVecRef, alen: z3.BitVecRef,
              b: z3.BitVecRef, blen: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _bswap32(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.ZeroExt(32, z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(4)]))


def _all_zero_bytes(mem, base: z3.BitVecRef, n: int) -> z3.BoolRef:
    return z3.And(*[load_le(mem, base + bv64(i), 1) == z3.BitVecVal(0, 8) for i in range(n)])


def _all_zero_u64s(mem, base: z3.BitVecRef, n_words: int) -> z3.BoolRef:
    return z3.And(*[load_le(mem, base + bv64(8 * i), 8) == bv64(0) for i in range(n_words)])


def _be64(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return _bswap64(load_le(mem, base, 8))


# ==============================================================================
# 1. mako_gen_sysupd_topic_check(const MakoLog *log) -> i64
# ==============================================================================
def _tc_setup(st: SymState) -> None:
    st.regions.append(MemRegion("log", st.regs[0], bv64(_LOG_SIZE), writable=False))


def _tc_post(e: SymState, r: SymState) -> z3.BoolRef:
    log = e.regs[0]
    t0_sym = e.sym_addrs["mako_sysupd_topic0"]
    num_topics = load_le(e.mem, log + bv64(_LOG_NUM_TOPICS), 8)
    t0_eq = z3.And(*[
        load_le(e.mem, log + bv64(_LOG_TOPICS + 8 * i), 8)
        == load_le(e.mem, t0_sym + bv64(8 * i), 8)
        for i in range(4)
    ])
    t1_zero = _all_zero_u64s(e.mem, log + bv64(_LOG_TOPICS + 32), 4)
    kind = _be64(e.mem, log + bv64(_LOG_TOPICS + 88))
    valid = z3.And(z3.UGE(num_topics, bv64(3)), t0_eq, t1_zero, z3.ULE(kind, bv64(7)))
    return z3.And(
        r.regs[0] == z3.If(valid, kind, _ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_gen_sysupd_topic_check",
    setup=_tc_setup,
    postcond=_tc_post,
))


# ==============================================================================
# 2. mako_gen_sysupd_abi_hdr(const u8 *data, u64 data_len, u64 exp_pay_len) -> i64
# ==============================================================================
def _ah_setup(st: SymState) -> None:
    data, dlen = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("data", data, dlen, writable=False))


def _ah_post(e: SymState, r: SymState) -> z3.BoolRef:
    data, dlen, exp_pay = e.regs[0], e.regs[1], e.regs[2]
    len_ok = z3.And(z3.UGE(dlen, bv64(64)), dlen - bv64(64) == exp_pay)
    ptr_ok = z3.And(
        _all_zero_u64s(e.mem, data, 3),
        _be64(e.mem, data + bv64(24)) == bv64(32),
    )
    plen_ok = z3.And(
        _all_zero_u64s(e.mem, data + bv64(32), 3),
        _be64(e.mem, data + bv64(56)) == exp_pay,
    )
    valid = z3.And(len_ok, ptr_ok, plen_ok)
    return z3.And(
        r.regs[0] == z3.If(valid, bv64(0), _ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_gen_sysupd_abi_hdr",
    setup=_ah_setup,
    postcond=_ah_post,
))


# ==============================================================================
# 3. mako_gen_sysupd_ecotone_scalar_ok(const u8 *scalar_be32) -> i64
# ==============================================================================
def _es_setup(st: SymState) -> None:
    st.regions.append(MemRegion("scalar", st.regs[0], bv64(32), writable=False))


def _es_post(e: SymState, r: SymState) -> z3.BoolRef:
    s = e.regs[0]
    v = load_le(e.mem, s, 1)
    v0_ok = z3.And(
        v == z3.BitVecVal(0, 8),
        _all_zero_u64s(e.mem, s, 3),
        load_le(e.mem, s + bv64(24), 4) == z3.BitVecVal(0, 32),
    )
    v1_ok = z3.And(
        v == z3.BitVecVal(1, 8),
        z3.Extract(63, 8, load_le(e.mem, s, 8)) == z3.BitVecVal(0, 56),
        load_le(e.mem, s + bv64(8), 8) == bv64(0),
        load_le(e.mem, s + bv64(16), 8) == bv64(0),
    )
    valid = z3.Or(v0_ok, v1_ok)
    return z3.And(
        r.regs[0] == z3.If(valid, bv64(0), _ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_gen_sysupd_ecotone_scalar_ok",
    setup=_es_setup,
    postcond=_es_post,
))


# ==============================================================================
# 4. mako_gen_sysupd_da_scalar_or_default(u64 scalar) -> u64
# ==============================================================================
register_spec(ProofSpec(
    name="mako_gen_sysupd_da_scalar_or_default",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(e.regs[0] == bv64(0), bv64(_DA_DEFAULT), e.regs[0]),
        r.mem.eq_mem(e.mem),
    ),
))


# ==============================================================================
# 5. mako_gen_sysupd_decode_addr(MakoSysCfgUpdate *out, const u8 *pay32, u64 kind)
# ==============================================================================
def _da_setup(st: SymState) -> None:
    out, pay = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(_SYSUPD_SIZE), writable=True))
    st.regions.append(MemRegion("pay", pay, bv64(32), writable=False))
    st.path_conds.append(_disjoint(out, bv64(_SYSUPD_SIZE), pay, bv64(32)))


def _da_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, pay, kind = e.regs[0], e.regs[1], e.regs[2]
    pad_ok = z3.And(
        load_le(e.mem, pay, 8) == bv64(0),
        load_le(e.mem, pay + bv64(8), 4) == z3.BitVecVal(0, 32),
    )
    ok_fields = z3.And(
        load_le(r.mem, out + bv64(_SYSUPD_KIND), 8) == kind,
        load_le(r.mem, out + bv64(_SYSUPD_FLAGS), 8) == bv64(0),
        load_le(r.mem, out + bv64(_SYSUPD_ADDR), 8) == load_le(e.mem, pay + bv64(12), 8),
        load_le(r.mem, out + bv64(_SYSUPD_ADDR + 8), 8) == load_le(e.mem, pay + bv64(20), 8),
        load_le(r.mem, out + bv64(_SYSUPD_ADDR + 16), 4) == load_le(e.mem, pay + bv64(28), 4),
    )
    return z3.If(
        pad_ok,
        z3.And(r.regs[0] == bv64(0), ok_fields),
        z3.And(r.regs[0] == _ERR_INVALID, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_gen_sysupd_decode_addr",
    setup=_da_setup,
    postcond=_da_post,
))


# ==============================================================================
# 6. mako_gen_sysupd_decode_gas_cfg(MakoSysCfgUpdate *out, const u8 *pay64, u64 eco)
# ==============================================================================
def _dgc_setup(st: SymState) -> None:
    out, pay = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(_SYSUPD_SIZE), writable=True))
    st.regions.append(MemRegion("pay", pay, bv64(64), writable=False))
    st.path_conds.append(_disjoint(out, bv64(_SYSUPD_SIZE), pay, bv64(64)))


def _dgc_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_gen_sysupd_ecotone_scalar_ok":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"esok_{st.pc:x}")
        rv = z3.BitVec(f"esok_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == _ERR_INVALID))
        clobber_caller_saved(st, f"esok_{st.steps}")
        st.regs[0] = rv
        return
    raise AssertionError(f"unexpected call target {target}")


def _dgc_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, pay, eco = e.regs[0], e.regs[1], e.regs[2]
    kind_ok = load_le(r.mem, out + bv64(_SYSUPD_KIND), 8) == bv64(_KIND_GAS_CFG)
    flags = load_le(r.mem, out + bv64(_SYSUPD_FLAGS), 8)
    oh_copied = z3.And(*[
        load_le(r.mem, out + bv64(_SYSUPD_OVERHEAD + 8 * i), 8)
        == load_le(e.mem, pay + bv64(8 * i), 8)
        for i in range(4)
    ])
    oh_zero = _all_zero_u64s(r.mem, out + bv64(_SYSUPD_OVERHEAD), 4)
    sc_copied = z3.And(*[
        load_le(r.mem, out + bv64(_SYSUPD_SCALAR + 8 * i), 8)
        == load_le(e.mem, pay + bv64(32 + 8 * i), 8)
        for i in range(4)
    ])
    sc_zero = _all_zero_u64s(r.mem, out + bv64(_SYSUPD_SCALAR), 4)
    return z3.And(
        r.regs[0] == bv64(0),
        kind_ok,
        z3.If(
            eco == bv64(0),
            z3.And(flags == bv64(0), oh_copied, sc_copied),
            z3.Or(
                z3.And(flags == bv64(_FLAG_IGNORED), oh_zero, sc_zero),
                z3.And(flags == bv64(0), oh_zero, sc_copied),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_gen_sysupd_decode_gas_cfg",
    setup=_dgc_setup,
    call_handler=_dgc_call,
    postcond=_dgc_post,
))


# ==============================================================================
# 7. mako_gen_sysupd_decode_scalar_kind(MakoSysCfgUpdate *out, const u8 *pay32, u64 kind)
# ==============================================================================
def _dsk_setup(st: SymState) -> None:
    out, pay = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(_SYSUPD_SIZE), writable=True))
    st.regions.append(MemRegion("pay", pay, bv64(32), writable=False))
    st.path_conds.append(_disjoint(out, bv64(_SYSUPD_SIZE), pay, bv64(32)))


def _dsk_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, pay, kind = e.regs[0], e.regs[1], e.regs[2]
    p24_zero = _all_zero_u64s(e.mem, pay, 3)
    be64_lo = _be64(e.mem, pay + bv64(24))
    be32_20 = _bswap32(load_le(e.mem, pay + bv64(20), 4))
    da_zero = z3.And(
        p24_zero,
        load_le(e.mem, pay + bv64(24), 4) == z3.BitVecVal(0, 32),
        load_le(e.mem, pay + bv64(28), 2) == z3.BitVecVal(0, 16),
    )
    da_val = z3.ZeroExt(48, z3.Concat(
        load_le(e.mem, pay + bv64(30), 1),
        load_le(e.mem, pay + bv64(31), 1),
    ))
    ok_common = z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, out + bv64(_SYSUPD_KIND), 8) == kind,
        load_le(r.mem, out + bv64(_SYSUPD_FLAGS), 8) == bv64(0),
    )
    v0 = load_le(r.mem, out + bv64(_SYSUPD_VAL0), 8)
    v1 = load_le(r.mem, out + bv64(_SYSUPD_VAL1), 8)
    err_case = z3.And(r.regs[0] == _ERR_INVALID, r.mem.eq_mem(e.mem))
    return z3.And(
        z3.Implies(
            z3.Or(kind == bv64(_KIND_GAS_LIMIT), kind == bv64(_KIND_MIN_BASE)),
            z3.If(p24_zero, z3.And(ok_common, v0 == be64_lo, v1 == bv64(0)), err_case),
        ),
        z3.Implies(
            kind == bv64(_KIND_EIP1559),
            z3.If(
                p24_zero,
                z3.And(
                    ok_common,
                    v0 == z3.LShR(be64_lo, 32),
                    v1 == (be64_lo & bv64(0xFFFFFFFF)),
                ),
                err_case,
            ),
        ),
        z3.Implies(
            kind == bv64(_KIND_OP_FEE),
            z3.And(ok_common, v0 == be32_20, v1 == be64_lo),
        ),
        z3.Implies(
            kind == bv64(_KIND_DA_FP),
            z3.If(da_zero, z3.And(ok_common, v0 == da_val, v1 == bv64(0)), err_case),
        ),
        z3.Implies(
            z3.And(
                kind != bv64(_KIND_GAS_LIMIT),
                kind != bv64(_KIND_MIN_BASE),
                kind != bv64(_KIND_EIP1559),
                kind != bv64(_KIND_OP_FEE),
                kind != bv64(_KIND_DA_FP),
            ),
            err_case,
        ),
    )


register_spec(ProofSpec(
    name="mako_gen_sysupd_decode_scalar_kind",
    setup=_dsk_setup,
    postcond=_dsk_post,
))


# ==============================================================================
# 8. mako_gen_sysupd_decode_log(MakoSysCfgUpdate *out, const MakoLog *log, u64 eco)
# ==============================================================================
def _dl_setup(st: SymState) -> None:
    out, log = st.regs[0], st.regs[1]
    dptr = load_le(st.mem, log + bv64(_LOG_DATA), 8)
    dlen = load_le(st.mem, log + bv64(_LOG_DATA + 8), 8)
    st.regions.append(MemRegion("out", out, bv64(_SYSUPD_SIZE), writable=True))
    st.regions.append(MemRegion("log", log, bv64(_LOG_SIZE), writable=False))
    st.regions.append(MemRegion("data", dptr, dlen, writable=False))
    st.path_conds.append(z3.ULE(dlen, bv64(0x10000)))
    st.path_conds.append(_disjoint(out, bv64(_SYSUPD_SIZE), log, bv64(_LOG_SIZE)))
    st.path_conds.append(_disjoint(out, bv64(_SYSUPD_SIZE), dptr, dlen))


def _dl_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_gen_sysupd_topic_check":
        check_mem_access(st, st.regs[0], _LOG_SIZE, False, obligations, f"dl_tc_{st.pc:x}")
        rv = z3.BitVec(f"dl_tc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_INVALID, z3.ULE(rv, bv64(7))))
        clobber_caller_saved(st, f"dl_tc_{st.steps}")
        st.regs[0] = rv
        return
    if target == "mako_gen_sysupd_abi_hdr":
        dptr, dlen, exp_pay = st.regs[0], st.regs[1], st.regs[2]
        rv = z3.BitVec(f"dl_ah_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rv == _ERR_INVALID,
            z3.And(rv == bv64(0), dlen == bv64(64) + exp_pay),
        ))
        clobber_caller_saved(st, f"dl_ah_{st.steps}")
        st.regs[0] = rv
        return
    if target in ("mako_gen_sysupd_decode_addr", "mako_gen_sysupd_decode_scalar_kind"):
        out, pay, kind = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out, _SYSUPD_SIZE, True, obligations, f"dl_o_{st.pc:x}")
        check_mem_access(st, pay, 32, False, obligations, f"dl_p32_{st.pc:x}")
        rv = z3.BitVec(f"dl_d_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == _ERR_INVALID))
        st.mem = store_le(st.mem, out + bv64(_SYSUPD_KIND), kind, 8)
        clobber_caller_saved(st, f"dl_d_{st.steps}")
        st.regs[0] = rv
        return
    if target == "mako_gen_sysupd_decode_gas_cfg":
        out, pay = st.regs[0], st.regs[1]
        check_mem_access(st, out, _SYSUPD_SIZE, True, obligations, f"dl_go_{st.pc:x}")
        check_mem_access(st, pay, 64, False, obligations, f"dl_p64_{st.pc:x}")
        st.mem = store_le(st.mem, out + bv64(_SYSUPD_KIND), bv64(_KIND_GAS_CFG), 8)
        clobber_caller_saved(st, f"dl_gc_{st.steps}")
        st.regs[0] = bv64(0)
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_gen_sysupd_decode_log",
    setup=_dl_setup,
    call_handler=_dl_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == _ERR_INVALID),
        z3.Implies(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[0] + bv64(_SYSUPD_KIND), 8), bv64(7)),
        ),
    ),
))
