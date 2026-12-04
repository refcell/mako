"""Formal Z3 specifications for src/common/consensus/bundles.S (13 functions)."""

import z3

from aarch64_sem import check_mem_access as _raw_check_mem_access
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved as _raw_clobber,
    load_le,
    register_spec,
    store_le,
)

# Error codes (include/mako/errno.inc).
MAKO_OK = 0
MAKO_ERR_OVERFLOW = (1 << 64) - 2

# Layout constants (include/mako/layout.inc).
SLICE_PTR = 0
SLICE_LEN = 8
SLICE_SIZE = 16
B256_SIZE = 32
U256_SIZE = 32
KECCAK_CTX_SIZE = 208
FLZ_HTAB_SIZE = 8192 * 4

BSPEC_SIZE = 96
BSPEC_TXS = 0
BSPEC_REVERTING = 16
BSPEC_DROPPING = 32
BSPEC_BLOCK_NUM = 48
BSPEC_MIN_TS = 56
BSPEC_MAX_TS = 64

MAKO_BUNDLE_ELIG_OK = 0
MAKO_BUNDLE_ELIG_EMPTY = 1
MAKO_BUNDLE_ELIG_BAD_WINDOW = 2
MAKO_BUNDLE_ELIG_WRONG_BLOCK = 3
MAKO_BUNDLE_ELIG_TOO_EARLY = 4
MAKO_BUNDLE_ELIG_EXPIRED = 5

MAKO_BUNDLE_ONFAIL_REJECT = 0
MAKO_BUNDLE_ONFAIL_REVERT_OK = 1
MAKO_BUNDLE_ONFAIL_DROP_OK = 2

BTXM_SIZE = 160
BTXM_TX_HASH = 0
BTXM_GAS_FEES = 32
BTXM_COINBASE_DIFF = 64
BTXM_ETH_TO_COINBASE = 96
BTXM_GAS_USED = 128
BTXM_EXEC_US_LO = 136
BTXM_EXEC_US_HI = 144
BTXM_DA_SIZE = 152

BMTR_SIZE = 192
BMTR_BUNDLE_HASH = 0
BMTR_BUNDLE_GAS_PRICE = 32
BMTR_TOTAL_GAS_FEES = 64
BMTR_COINBASE_DIFF = 96
BMTR_ETH_TO_COINBASE = 128
BMTR_TOTAL_GAS_USED = 160
BMTR_TOTAL_EXEC_LO = 168
BMTR_TOTAL_EXEC_HI = 176
BMTR_TOTAL_DA_SIZE = 184

_LO = bv64(0x10000)
_HI = bv64(0x0000_7FFF_0000_0000)


def _add_region(st, name, base, size, writable=False):
    sz = bv64(size) if isinstance(size, int) else size
    st.regions.append(MemRegion(name, base, sz, writable=writable))


def _bound(ptr, size):
    sz = bv64(size) if isinstance(size, int) else size
    return z3.And(z3.UGE(ptr, _LO), z3.ULE(ptr + sz, _HI), z3.UGE(ptr + sz, ptr))


def _disjoint(a, asz, b, bsz):
    asb = bv64(asz) if isinstance(asz, int) else asz
    bsb = bv64(bsz) if isinstance(bsz, int) else bsz
    return z3.Or(z3.ULE(a + asb, b), z3.ULE(b + bsb, a))


def check_mem_access(st, addr, size, writable, obls, tag="call"):
    if isinstance(size, int):
        _raw_check_mem_access(st, addr, size, writable, obls, tag)
        return
    sbase = st.stack_top - bv64(st.stack_limit)
    slim = bv64(st.stack_limit)
    allowed = [
        size == bv64(0),
        z3.And(z3.UGE(addr, sbase), z3.ULE(size, slim), z3.ULE(addr - sbase, slim - size)),
    ]
    for reg in st.regions:
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(addr, reg.base),
                    z3.ULE(size, reg.length),
                    z3.ULE(addr - reg.base, reg.length - size),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    kind = "write" if writable else "read"
    obls.append((f"mem_{kind}_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def clobber_caller_saved(st, tag=None):
    _raw_clobber(st, tag if tag is not None else f"c_{st.pc}")


def _load_u256(mem, ptr):
    w0 = load_le(mem, ptr, 8)
    w1 = load_le(mem, ptr + bv64(8), 8)
    w2 = load_le(mem, ptr + bv64(16), 8)
    w3 = load_le(mem, ptr + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


def _bswap64(v):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


# ---------------------------------------------------------------------------
# 1. mako_bundle_flz_est_scaled(u64 fastlz_size) -> u64
# ---------------------------------------------------------------------------
def _flz_scaled_post(e, x):
    n = e.regs[0]
    p128 = z3.ZeroExt(64, n) * z3.BitVecVal(836_500, 128)
    sat_mul = z3.If(
        z3.Extract(127, 64, p128) == bv64(0),
        z3.Extract(63, 0, p128),
        bv64((1 << 64) - 1),
    )
    intercept = bv64(42_585_600)
    sat_sub = z3.If(z3.UGE(sat_mul, intercept), sat_mul - intercept, bv64(0))
    floor = bv64(100_000_000)
    expected = z3.If(z3.UGE(sat_sub, floor), sat_sub, floor)
    return x.regs[0] == expected


# ---------------------------------------------------------------------------
# 2. mako_bundle_tx_da_size(const u8 *raw_tx, u64 len, u32 htab[8192]) -> u64
# ---------------------------------------------------------------------------
_TDA_FLZ = z3.BitVec("b_tda_flz", 64)
_TDA_SCALED = z3.BitVec("b_tda_scaled", 64)


def _tda_setup(st):
    raw, ln, htab = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "raw", raw, ln, writable=False)
    _add_region(st, "htab", htab, FLZ_HTAB_SIZE, writable=True)
    st.path_conds.extend([
        _bound(raw, ln),
        _bound(htab, FLZ_HTAB_SIZE),
        z3.ULE(ln, bv64(1 << 20)),
        _disjoint(raw, ln, htab, FLZ_HTAB_SIZE),
        z3.UGE(_TDA_SCALED, bv64(100_000_000)),
    ])


def _tda_call(st, target, obls):
    if target == "mako_flz_compress_len":
        check_mem_access(st, st.regs[0], st.regs[1], False, obls)
        check_mem_access(st, st.regs[2], FLZ_HTAB_SIZE, True, obls)
        clobber_caller_saved(st)
        st.regs[0] = _TDA_FLZ
        return True
    if target == "mako_bundle_flz_est_scaled":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append(("tda_scaled_arg", z3.Implies(pcond, st.regs[0] == _TDA_FLZ)))
        clobber_caller_saved(st)
        st.regs[0] = _TDA_SCALED
        return True
    return False


def _tda_post(_e, x):
    return z3.And(
        x.regs[0] == z3.UDiv(_TDA_SCALED, bv64(1_000_000)),
        z3.UGE(x.regs[0], bv64(100)),
    )


# ---------------------------------------------------------------------------
# 3. mako_bundle_da_size_sum(const MakoSlice *txs, u64 count, u32 htab[8192]) -> u64
# ---------------------------------------------------------------------------
_BDAS_ONE = z3.BitVec("b_das_one", 64)


def _bdas_setup(st):
    txs, cnt, htab = st.regs[0], st.regs[1], st.regs[2]
    arr_sz = cnt * bv64(SLICE_SIZE)
    _add_region(st, "txs", txs, arr_sz, writable=False)
    _add_region(st, "htab", htab, FLZ_HTAB_SIZE, writable=True)
    st.path_conds.extend([
        z3.ULE(cnt, bv64(1 << 20)),
        _bound(txs, arr_sz),
        _bound(htab, FLZ_HTAB_SIZE),
        _disjoint(txs, arr_sz, htab, FLZ_HTAB_SIZE),
        z3.UGE(_BDAS_ONE, bv64(100)),
    ])


def _bdas_call(st, target, obls):
    if target == "mako_bundle_tx_da_size":
        check_mem_access(st, st.regs[2], FLZ_HTAB_SIZE, True, obls)
        clobber_caller_saved(st)
        st.regs[0] = _BDAS_ONE
        return True
    return False


def _bdas_inv(e, st):
    txs, cnt, htab = e.regs[0], e.regs[1], e.regs[2]
    sp = st.sp
    cur, rem, acc = st.regs[19], st.regs[20], st.regs[22]
    return z3.And(
        sp == e.sp - bv64(48),
        z3.ULE(rem, cnt),
        cur == txs + (cnt - rem) * bv64(SLICE_SIZE),
        st.regs[21] == htab,
        z3.If(rem == cnt, acc == bv64(0), z3.UGE(acc, bv64(100))),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
    )


def _bdas_var(_e, st):
    return st.regs[20]


def _bdas_post(e, x):
    cnt = e.regs[1]
    return z3.If(cnt == bv64(0), x.regs[0] == bv64(0), z3.UGE(x.regs[0], bv64(100)))


# ---------------------------------------------------------------------------
# 4. mako_bundle_hash_from_hashes(u8 out32[32], const u8 *hashes32, u64 count) -> i64
# ---------------------------------------------------------------------------
_BHH_D0 = z3.BitVec("b_bhh_d0", 64)
_BHH_D1 = z3.BitVec("b_bhh_d1", 64)
_BHH_D2 = z3.BitVec("b_bhh_d2", 64)
_BHH_D3 = z3.BitVec("b_bhh_d3", 64)


def _bhh_setup(st):
    out32, hashes, cnt = st.regs[0], st.regs[1], st.regs[2]
    no_ovf = z3.LShR(cnt, 58) == bv64(0)
    hsz = z3.If(no_ovf, cnt << bv64(5), bv64(0))
    _add_region(st, "out32", out32, B256_SIZE, writable=True)
    _add_region(st, "hashes", hashes, hsz, writable=False)
    st.path_conds.extend([
        _bound(out32, B256_SIZE),
        z3.Implies(
            no_ovf,
            z3.And(
                z3.ULE(cnt, bv64(1 << 20)),
                _bound(hashes, hsz),
                _disjoint(out32, B256_SIZE, hashes, hsz),
            ),
        ),
    ])


def _bhh_call(st, target, obls):
    if target == "mako_keccak256":
        out32, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out32, B256_SIZE, True, obls)
        check_mem_access(st, src, ln, False, obls)
        st.mem = store_le(st.mem, out32, _BHH_D0, 8)
        st.mem = store_le(st.mem, out32 + bv64(8), _BHH_D1, 8)
        st.mem = store_le(st.mem, out32 + bv64(16), _BHH_D2, 8)
        st.mem = store_le(st.mem, out32 + bv64(24), _BHH_D3, 8)
        clobber_caller_saved(st)
        return True
    return False


def _bhh_post(e, x):
    out32, cnt = e.regs[0], e.regs[2]
    no_ovf = z3.LShR(cnt, 58) == bv64(0)
    wrote = z3.And(
        load_le(x.mem, out32, 8) == _BHH_D0,
        load_le(x.mem, out32 + bv64(8), 8) == _BHH_D1,
        load_le(x.mem, out32 + bv64(16), 8) == _BHH_D2,
        load_le(x.mem, out32 + bv64(24), 8) == _BHH_D3,
    )
    return z3.If(
        no_ovf,
        z3.And(x.regs[0] == bv64(MAKO_OK), wrote),
        x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
    )


# ---------------------------------------------------------------------------
# 5. mako_bundle_hash_from_raw(u8 out32[32], const MakoSlice *txs, u64 count)
# ---------------------------------------------------------------------------
_BHR_D0 = z3.BitVec("b_bhr_d0", 64)
_BHR_D1 = z3.BitVec("b_bhr_d1", 64)
_BHR_D2 = z3.BitVec("b_bhr_d2", 64)
_BHR_D3 = z3.BitVec("b_bhr_d3", 64)


def _bhr_setup(st):
    out32, txs, cnt = st.regs[0], st.regs[1], st.regs[2]
    arr_sz = cnt * bv64(SLICE_SIZE)
    _add_region(st, "out32", out32, B256_SIZE, writable=True)
    _add_region(st, "txs", txs, arr_sz, writable=False)
    st.path_conds.extend([
        z3.ULE(cnt, bv64(1 << 20)),
        _bound(out32, B256_SIZE),
        _bound(txs, arr_sz),
        _disjoint(out32, B256_SIZE, txs, arr_sz),
    ])


def _bhr_call(st, target, obls):
    if target == "mako_keccak_init":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], B256_SIZE, True, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_update":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append(("bhr_upd_32", z3.Implies(pcond, st.regs[2] == bv64(B256_SIZE))))
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_final":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        out32 = st.regs[1]
        check_mem_access(st, out32, B256_SIZE, True, obls)
        st.mem = store_le(st.mem, out32, _BHR_D0, 8)
        st.mem = store_le(st.mem, out32 + bv64(8), _BHR_D1, 8)
        st.mem = store_le(st.mem, out32 + bv64(16), _BHR_D2, 8)
        st.mem = store_le(st.mem, out32 + bv64(24), _BHR_D3, 8)
        clobber_caller_saved(st)
        return True
    return False


def _bhr_inv(e, st):
    out32, txs, cnt = e.regs[0], e.regs[1], e.regs[2]
    sp = st.sp
    cur, rem = st.regs[20], st.regs[21]
    return z3.And(
        sp == e.sp - bv64(288),
        st.regs[19] == out32,
        z3.ULE(rem, cnt),
        cur == txs + (cnt - rem) * bv64(SLICE_SIZE),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
    )


def _bhr_var(_e, st):
    return st.regs[21]


def _bhr_post(e, x):
    out32 = e.regs[0]
    return z3.And(
        load_le(x.mem, out32, 8) == _BHR_D0,
        load_le(x.mem, out32 + bv64(8), 8) == _BHR_D1,
        load_le(x.mem, out32 + bv64(16), 8) == _BHR_D2,
        load_le(x.mem, out32 + bv64(24), 8) == _BHR_D3,
    )


# ---------------------------------------------------------------------------
# 6. mako_bundle_id_derive(out16, bundle_hash, blk, min_ts, max_ts)
# ---------------------------------------------------------------------------
_BID_D0 = z3.BitVec("b_bid_d0", 64)
_BID_D1 = z3.BitVec("b_bid_d1", 64)


def _bid_setup(st):
    out16, bhash = st.regs[0], st.regs[1]
    _add_region(st, "out16", out16, 16, writable=True)
    _add_region(st, "bhash", bhash, B256_SIZE, writable=False)
    st.path_conds.extend([
        _bound(out16, 16),
        _bound(bhash, B256_SIZE),
        _disjoint(out16, 16, bhash, B256_SIZE),
    ])


def _bid_call(st, target, obls):
    if target == "mako_keccak_init":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_update":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_final":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        dig = st.regs[1]
        check_mem_access(st, dig, B256_SIZE, True, obls)
        st.mem = store_le(st.mem, dig, _BID_D0, 8)
        st.mem = store_le(st.mem, dig + bv64(8), _BID_D1, 8)
        clobber_caller_saved(st)
        return True
    return False


def _bid_post(e, x):
    out16 = e.regs[0]
    w0 = load_le(x.mem, out16, 8)
    w1 = load_le(x.mem, out16 + bv64(8), 8)
    # RFC-4122 v8 version nibble on byte 6 and variant bits on byte 8.
    mask_v6 = bv64(0xFF00_FFFF_FFFF_FFFF)
    set_v6 = bv64(0x0080_0000_0000_0000)
    keep_v6_lo = bv64(0x000F_0000_0000_0000)
    exp_w0 = (_BID_D0 & (mask_v6 | keep_v6_lo)) | set_v6
    mask_v8 = bv64(0xFFFF_FFFF_FFFF_FF3F)
    set_v8 = bv64(0x0000_0000_0000_0080)
    exp_w1 = (_BID_D1 & mask_v8) | set_v8
    # Also verify be64(blk, min_ts, max_ts) were serialized onto stack at sp-32..sp-9.
    be_blk = load_le(x.mem, e.sp - bv64(32), 8)
    be_min = load_le(x.mem, e.sp - bv64(24), 8)
    be_max = load_le(x.mem, e.sp - bv64(16), 8)
    return z3.And(
        w0 == exp_w0,
        w1 == exp_w1,
        (w0 | w1) != bv64(0),
        be_blk == _bswap64(e.regs[2]),
        be_min == _bswap64(e.regs[3]),
        be_max == _bswap64(e.regs[4]),
    )


# ---------------------------------------------------------------------------
# 7. mako_bundle_check_eligibility(spec, cur_block, cur_ts) -> 0..5
# ---------------------------------------------------------------------------
_BEL_NTXS = z3.BitVec("b_bel_ntxs", 64)
_BEL_BNUM = z3.BitVec("b_bel_bnum", 64)
_BEL_MINT = z3.BitVec("b_bel_mint", 64)
_BEL_MAXT = z3.BitVec("b_bel_maxt", 64)


def _bel_setup(st):
    spec = st.regs[0]
    _add_region(st, "spec", spec, BSPEC_SIZE, writable=False)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_TXS + SLICE_LEN), _BEL_NTXS, 8)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_BLOCK_NUM), _BEL_BNUM, 8)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_MIN_TS), _BEL_MINT, 8)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_MAX_TS), _BEL_MAXT, 8)
    st.path_conds.append(_bound(spec, BSPEC_SIZE))


def _bel_post(e, x):
    cblk, cts = e.regs[1], e.regs[2]
    ntxs, bnum, mints, maxts = _BEL_NTXS, _BEL_BNUM, _BEL_MINT, _BEL_MAXT
    bad_win = z3.And(mints != bv64(0), maxts != bv64(0), z3.UGT(mints, maxts))
    wrong_blk = z3.And(bnum != bv64(0), bnum != cblk)
    early = z3.And(mints != bv64(0), z3.ULT(cts, mints))
    expired = z3.And(maxts != bv64(0), z3.UGT(cts, maxts))
    expected = z3.If(
        ntxs == bv64(0),
        bv64(MAKO_BUNDLE_ELIG_EMPTY),
        z3.If(
            bad_win,
            bv64(MAKO_BUNDLE_ELIG_BAD_WINDOW),
            z3.If(
                wrong_blk,
                bv64(MAKO_BUNDLE_ELIG_WRONG_BLOCK),
                z3.If(
                    early,
                    bv64(MAKO_BUNDLE_ELIG_TOO_EARLY),
                    z3.If(expired, bv64(MAKO_BUNDLE_ELIG_EXPIRED), bv64(MAKO_BUNDLE_ELIG_OK)),
                ),
            ),
        ),
    )
    return x.regs[0] == expected


# ---------------------------------------------------------------------------
# 8. mako_bundle_hash_in_list(target, list32, count) -> 1 | 0
# ---------------------------------------------------------------------------
def _bhil_setup(st):
    tgt, lst, cnt = st.regs[0], st.regs[1], st.regs[2]
    lsz = cnt * bv64(B256_SIZE)
    _add_region(st, "tgt", tgt, B256_SIZE, writable=False)
    _add_region(st, "lst", lst, lsz, writable=False)
    st.path_conds.extend([
        z3.ULE(cnt, bv64(1 << 20)),
        _bound(tgt, B256_SIZE),
        _bound(lst, lsz),
    ])


def _bhil_call(st, target, obls):
    if target == "mako_b256_eq":
        a, b = st.regs[0], st.regs[1]
        check_mem_access(st, a, B256_SIZE, False, obls)
        check_mem_access(st, b, B256_SIZE, False, obls)
        eq = _load_u256(st.mem, a) == _load_u256(st.mem, b)
        clobber_caller_saved(st)
        st.regs[0] = z3.If(eq, bv64(1), bv64(0))
        return True
    return False


def _bhil_inv(e, st):
    tgt, lst, cnt = e.regs[0], e.regs[1], e.regs[2]
    sp = st.sp
    cur, rem = st.regs[20], st.regs[21]
    return z3.And(
        sp == e.sp - bv64(48),
        st.regs[19] == tgt,
        z3.ULE(rem, cnt),
        cur == lst + (cnt - rem) * bv64(B256_SIZE),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
    )


def _bhil_var(_e, st):
    return st.regs[21]


def _bhil_post(e, x):
    cnt = e.regs[2]
    return z3.If(
        cnt == bv64(0),
        x.regs[0] == bv64(0),
        z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


# ---------------------------------------------------------------------------
# 9. mako_bundle_tx_failure_action(spec, tx_hash) -> 0..2
# ---------------------------------------------------------------------------
_BFA_DP = z3.BitVec("b_bfa_dp", 64)
_BFA_DN = z3.BitVec("b_bfa_dn", 64)
_BFA_RP = z3.BitVec("b_bfa_rp", 64)
_BFA_RN = z3.BitVec("b_bfa_rn", 64)
_BFA_DHIT = z3.BitVec("b_bfa_dhit", 64)
_BFA_RHIT = z3.BitVec("b_bfa_rhit", 64)


def _bfa_setup(st):
    spec, txh = st.regs[0], st.regs[1]
    dsz = _BFA_DN * bv64(B256_SIZE)
    rsz = _BFA_RN * bv64(B256_SIZE)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_DROPPING + SLICE_PTR), _BFA_DP, 8)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_DROPPING + SLICE_LEN), _BFA_DN, 8)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_REVERTING + SLICE_PTR), _BFA_RP, 8)
    st.mem = store_le(st.mem, spec + bv64(BSPEC_REVERTING + SLICE_LEN), _BFA_RN, 8)
    _add_region(st, "spec", spec, BSPEC_SIZE, writable=False)
    _add_region(st, "txh", txh, B256_SIZE, writable=False)
    _add_region(st, "drop", _BFA_DP, dsz, writable=False)
    _add_region(st, "rev", _BFA_RP, rsz, writable=False)
    st.path_conds.extend([
        _bound(spec, BSPEC_SIZE),
        _bound(txh, B256_SIZE),
        z3.ULE(_BFA_DN, bv64(1 << 20)),
        z3.ULE(_BFA_RN, bv64(1 << 20)),
        _bound(_BFA_DP, dsz),
        _bound(_BFA_RP, rsz),
        _BFA_DP != _BFA_RP,
        z3.Or(_BFA_DHIT == bv64(0), _BFA_DHIT == bv64(1)),
        z3.Or(_BFA_RHIT == bv64(0), _BFA_RHIT == bv64(1)),
    ])


def _bfa_call(st, target, obls):
    if target == "mako_bundle_hash_in_list":
        tgt, lst, cnt = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, tgt, B256_SIZE, False, obls)
        check_mem_access(st, lst, cnt * bv64(B256_SIZE), False, obls)
        is_drop = lst == _BFA_DP
        clobber_caller_saved(st)
        st.regs[0] = z3.If(is_drop, _BFA_DHIT, _BFA_RHIT)
        return True
    return False


def _bfa_post(_e, x):
    expected = z3.If(
        _BFA_DHIT != bv64(0),
        bv64(MAKO_BUNDLE_ONFAIL_DROP_OK),
        z3.If(
            _BFA_RHIT != bv64(0),
            bv64(MAKO_BUNDLE_ONFAIL_REVERT_OK),
            bv64(MAKO_BUNDLE_ONFAIL_REJECT),
        ),
    )
    return x.regs[0] == expected


# ---------------------------------------------------------------------------
# 10. mako_bundle_tx_gas_fee(U256 *out_fee, u64 gas_used, u64 gas_price)
# ---------------------------------------------------------------------------
def _tgf_setup(st):
    out = st.regs[0]
    _add_region(st, "out", out, U256_SIZE, writable=True)
    st.path_conds.append(_bound(out, U256_SIZE))


def _tgf_post(e, x):
    out, g, p = e.regs[0], e.regs[1], e.regs[2]
    prod = z3.ZeroExt(64, g) * z3.ZeroExt(64, p)
    return z3.And(
        load_le(x.mem, out, 8) == z3.Extract(63, 0, prod),
        load_le(x.mem, out + bv64(8), 8) == z3.Extract(127, 64, prod),
        load_le(x.mem, out + bv64(16), 8) == bv64(0),
        load_le(x.mem, out + bv64(24), 8) == bv64(0),
    )


# ---------------------------------------------------------------------------
# 11. mako_bundle_effective_gas_price(U256 *out_price, const U256 *fees, u64 gas)
# ---------------------------------------------------------------------------
_EGP_Q0 = z3.BitVec("b_egp_q0", 64)
_EGP_Q1 = z3.BitVec("b_egp_q1", 64)
_EGP_Q2 = z3.BitVec("b_egp_q2", 64)
_EGP_Q3 = z3.BitVec("b_egp_q3", 64)


def _egp_setup(st):
    out, fees = st.regs[0], st.regs[1]
    _add_region(st, "out", out, U256_SIZE, writable=True)
    _add_region(st, "fees", fees, U256_SIZE, writable=False)
    st.path_conds.extend([
        _bound(out, U256_SIZE),
        _bound(fees, U256_SIZE),
    ])


def _egp_call(st, target, obls):
    if target == "mako_u256_udivmod":
        q_dst, r_dst, a, b = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, q_dst, U256_SIZE, True, obls)
        check_mem_access(st, r_dst, U256_SIZE, True, obls)
        check_mem_access(st, a, U256_SIZE, False, obls)
        check_mem_access(st, b, U256_SIZE, False, obls)
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        b_hi = (
            load_le(st.mem, b + bv64(8), 8)
            | load_le(st.mem, b + bv64(16), 8)
            | load_le(st.mem, b + bv64(24), 8)
        )
        obls.append(("egp_div_hi_zero", z3.Implies(pcond, b_hi == bv64(0))))
        obls.append(("egp_div_nonzero", z3.Implies(pcond, load_le(st.mem, b, 8) != bv64(0))))
        st.mem = store_le(st.mem, q_dst, _EGP_Q0, 8)
        st.mem = store_le(st.mem, q_dst + bv64(8), _EGP_Q1, 8)
        st.mem = store_le(st.mem, q_dst + bv64(16), _EGP_Q2, 8)
        st.mem = store_le(st.mem, q_dst + bv64(24), _EGP_Q3, 8)
        clobber_caller_saved(st)
        return True
    return False


def _egp_post(e, x):
    out, gas = e.regs[0], e.regs[2]
    q_val = _load_u256(x.mem, out)
    expected = z3.If(
        gas == bv64(0),
        z3.BitVecVal(0, 256),
        z3.Concat(_EGP_Q3, _EGP_Q2, _EGP_Q1, _EGP_Q0),
    )
    return q_val == expected


# ---------------------------------------------------------------------------
# 12. mako_bundle_u256_sat_add(U256 *acc, const U256 *rhs)  [alias-safe]
# ---------------------------------------------------------------------------
def _usa_setup(st):
    acc, rhs = st.regs[0], st.regs[1]
    _add_region(st, "acc", acc, U256_SIZE, writable=True)
    _add_region(st, "rhs", rhs, U256_SIZE, writable=False)
    st.path_conds.extend([_bound(acc, U256_SIZE), _bound(rhs, U256_SIZE)])


def _usa_post(e, x):
    acc, rhs = e.regs[0], e.regs[1]
    a = z3.ZeroExt(1, _load_u256(e.mem, acc))
    b = z3.ZeroExt(1, _load_u256(e.mem, rhs))
    s = a + b
    expected = z3.If(
        z3.Extract(256, 256, s) == z3.BitVecVal(1, 1),
        z3.BitVecVal((1 << 256) - 1, 256),
        z3.Extract(255, 0, s),
    )
    return _load_u256(x.mem, acc) == expected


# ---------------------------------------------------------------------------
# 13. mako_bundle_meter_aggregate(MakoBundleMeter *out, const MakoBundleTxMeter *items, u64 count)
# ---------------------------------------------------------------------------
_BMA_H0 = z3.BitVec("b_bma_h0", 64)
_BMA_H1 = z3.BitVec("b_bma_h1", 64)
_BMA_H2 = z3.BitVec("b_bma_h2", 64)
_BMA_H3 = z3.BitVec("b_bma_h3", 64)
_BMA_P0 = z3.BitVec("b_bma_p0", 64)
_BMA_P1 = z3.BitVec("b_bma_p1", 64)
_BMA_P2 = z3.BitVec("b_bma_p2", 64)
_BMA_P3 = z3.BitVec("b_bma_p3", 64)


def _bma_setup(st):
    out, items, cnt = st.regs[0], st.regs[1], st.regs[2]
    isz = (cnt << 7) + (cnt << 5)
    _add_region(st, "out", out, BMTR_SIZE, writable=True)
    _add_region(st, "items", items, isz, writable=False)
    st.path_conds.extend([
        z3.ULE(cnt, bv64(1 << 20)),
        _bound(out, BMTR_SIZE),
        _bound(items, isz),
        _disjoint(out, BMTR_SIZE, items, isz),
    ])


def _bma_call(st, target, obls):
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], st.regs[1], True, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_init":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_update":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append(("bma_upd_32", z3.Implies(pcond, st.regs[2] == bv64(B256_SIZE))))
        clobber_caller_saved(st)
        return True
    if target == "mako_bundle_u256_sat_add":
        check_mem_access(st, st.regs[0], U256_SIZE, True, obls)
        check_mem_access(st, st.regs[1], U256_SIZE, False, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_keccak_final":
        check_mem_access(st, st.regs[0], KECCAK_CTX_SIZE, True, obls)
        dst = st.regs[1]
        check_mem_access(st, dst, B256_SIZE, True, obls)
        st.mem = store_le(st.mem, dst, _BMA_H0, 8)
        st.mem = store_le(st.mem, dst + bv64(8), _BMA_H1, 8)
        st.mem = store_le(st.mem, dst + bv64(16), _BMA_H2, 8)
        st.mem = store_le(st.mem, dst + bv64(24), _BMA_H3, 8)
        clobber_caller_saved(st)
        return True
    if target == "mako_bundle_effective_gas_price":
        dst, fees = st.regs[0], st.regs[1]
        check_mem_access(st, dst, U256_SIZE, True, obls)
        check_mem_access(st, fees, U256_SIZE, False, obls)
        st.mem = store_le(st.mem, dst, _BMA_P0, 8)
        st.mem = store_le(st.mem, dst + bv64(8), _BMA_P1, 8)
        st.mem = store_le(st.mem, dst + bv64(16), _BMA_P2, 8)
        st.mem = store_le(st.mem, dst + bv64(24), _BMA_P3, 8)
        clobber_caller_saved(st)
        return True
    return False


def _bma_inv(e, st):
    out, items, cnt = e.regs[0], e.regs[1], e.regs[2]
    sp = st.sp
    cur, rem = st.regs[20], st.regs[21]
    return z3.And(
        sp == e.sp - bv64(352),
        st.regs[19] == out,
        z3.ULE(rem, cnt),
        cur == items + (((cnt - rem) << 7) + ((cnt - rem) << 5)),
        z3.Implies(
            rem == cnt,
            z3.And(
                st.regs[22] == bv64(0),
                st.regs[23] == bv64(0),
                st.regs[24] == bv64(0),
                st.regs[25] == bv64(0),
            ),
        ),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp + bv64(72), 8) == e.regs[26],
    )


def _bma_var(_e, st):
    return st.regs[21]


def _bma_post(e, x):
    out, cnt = e.regs[0], e.regs[2]
    wrote_hash = _load_u256(x.mem, out + bv64(BMTR_BUNDLE_HASH)) == z3.Concat(
        _BMA_H3, _BMA_H2, _BMA_H1, _BMA_H0
    )
    wrote_price = _load_u256(x.mem, out + bv64(BMTR_BUNDLE_GAS_PRICE)) == z3.Concat(
        _BMA_P3, _BMA_P2, _BMA_P1, _BMA_P0
    )
    empty_zero = z3.Implies(
        cnt == bv64(0),
        z3.And(
            load_le(x.mem, out + bv64(BMTR_TOTAL_GAS_USED), 8) == bv64(0),
            load_le(x.mem, out + bv64(BMTR_TOTAL_EXEC_LO), 8) == bv64(0),
            load_le(x.mem, out + bv64(BMTR_TOTAL_EXEC_HI), 8) == bv64(0),
            load_le(x.mem, out + bv64(BMTR_TOTAL_DA_SIZE), 8) == bv64(0),
        ),
    )
    return z3.And(wrote_hash, wrote_price, empty_zero)


SPECS = [
    ProofSpec(
        name="mako_bundle_flz_est_scaled",
        postcond=_flz_scaled_post,
    ),
    ProofSpec(
        name="mako_bundle_tx_da_size",
        setup=_tda_setup,
        call_handler=_tda_call,
        postcond=_tda_post,
    ),
    ProofSpec(
        name="mako_bundle_da_size_sum",
        setup=_bdas_setup,
        call_handler=_bdas_call,
        loops=[
            LoopInvariant(
                label=".Lbda_loop",
                invariant=_bdas_inv,
                variant=_bdas_var,
                havoc_regs=tuple(range(23)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ],
        postcond=_bdas_post,
    ),
    ProofSpec(
        name="mako_bundle_hash_from_hashes",
        setup=_bhh_setup,
        call_handler=_bhh_call,
        postcond=_bhh_post,
    ),
    ProofSpec(
        name="mako_bundle_hash_from_raw",
        setup=_bhr_setup,
        call_handler=_bhr_call,
        stack_limit=512,
        loops=[
            LoopInvariant(
                label=".Lbhr_loop",
                invariant=_bhr_inv,
                variant=_bhr_var,
                havoc_regs=tuple(range(22)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ],
        postcond=_bhr_post,
    ),
    ProofSpec(
        name="mako_bundle_id_derive",
        setup=_bid_setup,
        call_handler=_bid_call,
        stack_limit=512,
        postcond=_bid_post,
    ),
    ProofSpec(
        name="mako_bundle_check_eligibility",
        setup=_bel_setup,
        postcond=_bel_post,
    ),
    ProofSpec(
        name="mako_bundle_hash_in_list",
        setup=_bhil_setup,
        call_handler=_bhil_call,
        loops=[
            LoopInvariant(
                label=".Lbhil_loop",
                invariant=_bhil_inv,
                variant=_bhil_var,
                havoc_regs=tuple(range(22)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ],
        postcond=_bhil_post,
    ),
    ProofSpec(
        name="mako_bundle_tx_failure_action",
        setup=_bfa_setup,
        call_handler=_bfa_call,
        postcond=_bfa_post,
    ),
    ProofSpec(
        name="mako_bundle_tx_gas_fee",
        setup=_tgf_setup,
        postcond=_tgf_post,
    ),
    ProofSpec(
        name="mako_bundle_effective_gas_price",
        setup=_egp_setup,
        call_handler=_egp_call,
        postcond=_egp_post,
    ),
    ProofSpec(
        name="mako_bundle_u256_sat_add",
        setup=_usa_setup,
        postcond=_usa_post,
    ),
    ProofSpec(
        name="mako_bundle_meter_aggregate",
        setup=_bma_setup,
        call_handler=_bma_call,
        stack_limit=512,
        loops=[
            LoopInvariant(
                label=".Lbma_loop",
                invariant=_bma_inv,
                variant=_bma_var,
                havoc_regs=tuple(range(27)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ],
        postcond=_bma_post,
    ),
]

for _s in SPECS:
    register_spec(_s)
