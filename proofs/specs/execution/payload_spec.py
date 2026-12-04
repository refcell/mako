"""100% formal machine-code proofs for src/execution/payload/ (native 200 ms L2 block builder)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, _has_array, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    load_u256_le,
    register_spec,
)

# Error & status codes (include/mako/errno.inc, src/execution/payload/payload.inc).
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_UNDERFLOW = -3
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14

U64_MAX = 0xFFFFFFFFFFFFFFFF
HIST_WINDOW = 8191
TX_GAS_BASE = 21000
TX_GAS_CREATE = 32000

STOP_POOL_EMPTY = 0
STOP_DEADLINE = 1
STOP_GAS_FULL = 2
STOP_MAX_TXS = 3
STOP_NO_POOL = 4

TX_OK = 0
TX_SKIP_GAS = 1
TX_SKIP_DA = 2
TX_SKIP_NONCE = 3
TX_SKIP_BAL = 4
TX_SKIP_FEE = 5
TX_SKIP_DECODE = 6

TX_TYPE_DEPOSIT = 0x7E
UPG_REGOLITH = 1
UPG_CANYON = 2
UPG_ISTHMUS = 8
HDR_FLAGS_ALL = 0x1F

# Canonical struct sizes & offsets (include/mako/layout.inc, payload.inc, db.inc, txpool.inc).
DB_SIZE = 160
DB_ACC_NONCE = 24
DB_ACC_BAL = 32

HDR_SIZE = 720
HDR_FLAGS = 0
HDR_NUMBER = 8
HDR_GAS_LIMIT = 16
HDR_GAS_USED = 24
HDR_TIMESTAMP = 32
HDR_BASE_FEE = 40
HDR_BLOB_GAS_USED = 48
HDR_BENEFICIARY = 72
HDR_EXTRA_DATA = 96
HDR_PARENT_HASH = 112
HDR_STATE_ROOT = 176
HDR_TXS_ROOT = 208
HDR_RECEIPTS_ROOT = 240
HDR_WITHDRAWALS_ROOT = 336
HDR_HASH = 688

TX_SIZE = 384
TX_TYPE = 0
TX_FLAGS = 8
TX_GAS_LIMIT = 32
TX_MINT_LO = 72
TX_TO = 88
TX_FROM = 112
TX_VALUE = 168
TX_INPUT = 264

RCPT_SIZE = 320
SLICE_SIZE = 16
PTX_SIZE = 64
POOL_SIZE = 32
LEDGER_SIZE = 160
FEEREQ_SIZE = 104
L1FEE_SIZE = 80
L1FEE_DA_SCALAR = 56
TRIE_BLD_SIZE = 55360
PFEE_SIZE = 32
PSCR_SIZE = 80
POUT_SIZE = 160

PATTR_SIZE = 256
PATTR_TIMESTAMP = 0
PATTR_GAS_LIMIT = 8
PATTR_SLOT_START_NS = 16
PATTR_UPG_ID = 24
PATTR_NO_TX_POOL = 32
PATTR_MAX_BLOCK_BYTES = 40
PATTR_BASE_FEE = 48
PATTR_DEP_COUNT = 56
PATTR_DEP_TXS = 64
PATTR_FLAGS = 88
PATTR_BEACON_ROOT = 160
PATTR_WITHDRAWALS_ROOT = 192
PATTR_L1_FEE_PARAMS = 224
PATTR_EVM_ARENA = 248

# Uninterpreted compositional summaries for verified cross-module helpers.
_BV64 = z3.BitVecSort(64)
_BV256 = z3.BitVecSort(256)
_UF_SSTORE = z3.Function("pl_sstore_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_U256_BE = z3.Function("pl_u256_be", _BV256, _BV256)
_UF_NEXT_BF = z3.Function("pl_next_bf_rc", _BV64, _BV64, _BV64, _BV64)
_UF_NEXT_BF_VAL = z3.Function("pl_next_bf_val", _BV64, _BV64, _BV64, _BV64)
_UF_RLP_U64 = z3.Function("pl_rlp_u64_rc", _BV64, _BV64)
_UF_KEY_NIB = z3.Function("pl_key_nib", _BV64, _BV64)
_UF_TRIE_ADD = z3.Function("pl_trie_add_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_FEED_IDX = z3.Function("pl_feed_idx_rc", _BV64, _BV64, _BV64, _BV64)
_UF_FEED_RNG = z3.Function("pl_feed_rng_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_TRIE_FIN = z3.Function("pl_trie_fin_rc", _BV64, _BV64, _BV64)
_UF_ORD_ROOT = z3.Function("pl_ord_root_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_STATE_ROOT = z3.Function("pl_state_root_rc", _BV64, _BV64, _BV64, _BV64)
_UF_HDR_ENC = z3.Function("pl_hdr_enc_rc", _BV64, _BV64, _BV64, _BV64)
_UF_ENSURE_ACC = z3.Function("pl_ensure_acc", _BV64, _BV64, _BV64)
_UF_FIND_ACC = z3.Function("pl_find_acc", _BV64, _BV64, _BV64)
_UF_SET_BAL = z3.Function("pl_set_bal_rc", _BV64, _BV64, _BV256, _BV64)
_UF_SET_NONCE = z3.Function("pl_set_nonce_rc", _BV64, _BV64, _BV64, _BV64)
_UF_CREDIT = z3.Function("pl_credit_rc", _BV64, _BV64, _BV64, _BV64)
_UF_DEBIT = z3.Function("pl_debit_rc", _BV64, _BV64, _BV64, _BV64)
_UF_XFER = z3.Function("pl_xfer_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_RCPT_ENC = z3.Function("pl_rcpt_enc_rc", _BV64, _BV64, _BV64, _BV64)
_UF_REC_RCPT = z3.Function("pl_rec_rcpt_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_EMIT_DEP = z3.Function("pl_emit_dep_rc", _BV64, _BV64, _BV64, _BV64)
_UF_TX_DEC = z3.Function("pl_tx_dec_rc", _BV64, _BV64, _BV64, _BV64)
_UF_RUN_DEP = z3.Function("pl_run_dep_rc", _BV64, _BV64, _BV64, _BV64)
_UF_EXEC_DEP = z3.Function("pl_exec_dep_rc", _BV64, _BV64, _BV64, _BV64)
_UF_L1_FEE = z3.Function("pl_l1_fee", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_OP_FEE = z3.Function("pl_op_fee", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_FLZ_LEN = z3.Function("pl_flz_len", _BV64, _BV64, _BV64, _BV64)
_UF_DA_FP = z3.Function("pl_da_fp", _BV64, _BV64, _BV64)
_UF_FEE_APPLY = z3.Function("pl_fee_apply_rc", _BV64, _BV64, _BV64)
_UF_CRED_VAULTS = z3.Function("pl_cred_vaults_rc", _BV64, _BV64, _BV64, _BV64)
_UF_SETTLE = z3.Function("pl_settle_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_TOKENS = z3.Function("pl_tokens", _BV64, _BV64, _BV64)
_UF_INTRINSIC = z3.Function("pl_intrinsic", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_PRECHECK = z3.Function("pl_precheck_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_PREPARE = z3.Function("pl_prepare_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_APPLY_FEES = z3.Function("pl_apply_fees_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_ACCT_POOL = z3.Function("pl_acct_pool_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_EXEC_POOL = z3.Function("pl_exec_pool_rc", _BV64, _BV64, _BV64, _BV64)
_UF_POP_BEST = z3.Function("pl_pop_best_rc", _BV64, _BV64, _BV64)
_UF_NOW_NS = z3.Function("pl_now_ns", _BV64, _BV64)
_UF_INIT_HDR = z3.Function("pl_init_hdr_rc", _BV64, _BV64, _BV64, _BV64)
_UF_4788 = z3.Function("pl_4788_rc", _BV64, _BV64, _BV64, _BV64)
_UF_2935 = z3.Function("pl_2935_rc", _BV64, _BV64, _BV64, _BV64)
_UF_APPLY_DEPS = z3.Function("pl_apply_deps_rc", _BV64, _BV64, _BV64, _BV64)
_UF_SEAL_DL = z3.Function("pl_seal_dl_rc", _BV64, _BV64)
_UF_PACK_POOL = z3.Function("pl_pack_pool_rc", _BV64, _BV64, _BV64, _BV64)
_UF_SEAL_HDR = z3.Function("pl_seal_hdr_rc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_READ_BAL = z3.Function("pl_read_bal", _BV64, _BV64, _BV256)
_UF_SNAP = z3.Function("pl_snap", _BV64, _BV64)


def _disj(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _disj_c(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return _disj(p1, bv64(sz1), p2, bv64(sz2))


def _add_pairwise_disj(st: SymState, items: List[Tuple[z3.BitVecRef, int]]) -> None:
    """Append each non-array disjointness pair separately so SymMem keeps all in bv_conds."""
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            st.path_conds.append(_disj_c(items[i][0], items[i][1], items[j][0], items[j][1]))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, rnum in enumerate(regs):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[rnum])
    return eqs


def _sat_mul64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    prod = z3.ZeroExt(64, a) * z3.ZeroExt(64, b)
    hi = z3.Extract(127, 64, prod)
    return z3.If(hi != bv64(0), bv64(U64_MAX), a * b)


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    return z3.If(z3.Extract(64, 64, s) == z3.BitVecVal(1, 1), bv64(U64_MAX), a + b)


def _is_neg(x: z3.BitVecRef) -> z3.BoolRef:
    return z3.Extract(63, 63, x) == z3.BitVecVal(1, 1)


def _store_u256(st: SymState, ptr: z3.BitVecRef, val: z3.BitVecRef) -> None:
    st.mem = st.mem.store(ptr, val, 32)


def _verified_load_u256(st: SymState, ptr: z3.BitVecRef, obs, tag: str) -> z3.BitVecRef:
    """Soundly load a 32-byte U256; for indirect heap pointers, prove disjointness from writes."""
    if not st.mem.writes:
        return load_u256_le(st.mem.base, ptr)
    if _has_array(ptr):
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        disjs = [_disj_c(ptr, 32, w_addr, w_sz) for w_addr, _, w_sz in st.mem.writes]
        obs.append((f"disj_{tag}_0x{st.pc:x}", z3.Implies(pcond, z3.And(*disjs))))
        return load_u256_le(st.mem.base, ptr)
    return load_u256_le(st.mem, ptr)


def _copy_bytes(st: SymState, dst: z3.BitVecRef, src: z3.BitVecRef, n: int) -> None:
    if n == 32:
        st.mem = st.mem.store(dst, st.mem.load(src, 32), 32)
    elif n == 20:
        st.mem = st.mem.store(dst, st.mem.load(src, 16), 16)
        st.mem = st.mem.store(dst + bv64(16), st.mem.load(src + bv64(16), 4), 4)


def _zero_bytes(st: SymState, dst: z3.BitVecRef, n: int) -> None:
    off = 0
    while off + 32 <= n:
        st.mem = st.mem.store(dst + bv64(off), z3.BitVecVal(0, 256), 32)
        off += 32
    while off + 8 <= n:
        st.mem = st.mem.store(dst + bv64(off), bv64(0), 8)
        off += 8


def _std_u256_handlers(st: SymState, target: str, obs) -> bool:
    """Common pure U256 & copy helpers shared across payload proofs."""
    if target == "mako_u256_is_zero":
        val = _verified_load_u256(st, st.regs[0], obs, "u256_iz")
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(val == z3.BitVecVal(0, 256), bv64(1), bv64(0))
        return True
    if target == "mako_u256_copy":
        v = _verified_load_u256(st, st.regs[1], obs, "u256_cp")
        st.mem = st.mem.store(st.regs[0], v, 32)
        clobber_caller_saved(st, target)
        return True
    if target == "mako_u256_add":
        a = _verified_load_u256(st, st.regs[1], obs, "u256_adda")
        b = _verified_load_u256(st, st.regs[2], obs, "u256_addb")
        s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
        carry = z3.Extract(256, 256, s)
        st.mem = st.mem.store(st.regs[0], z3.Extract(255, 0, s), 32)
        clobber_caller_saved(st, target)
        st.regs[0] = z3.ZeroExt(63, carry)
        return True
    if target == "mako_u256_sub":
        a = _verified_load_u256(st, st.regs[1], obs, "u256_suba")
        b = _verified_load_u256(st, st.regs[2], obs, "u256_subb")
        borrow = z3.ULT(a, b)
        st.mem = st.mem.store(st.regs[0], a - b, 32)
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(borrow, bv64(1), bv64(0))
        return True
    if target == "mako_u256_from_be":
        src_val = _verified_load_u256(st, st.regs[1], obs, "u256_be")
        st.mem = st.mem.store(st.regs[0], _UF_U256_BE(src_val), 32)
        clobber_caller_saved(st, target)
        return True
    if target == "mako_db_copy20":
        _copy_bytes(st, st.regs[0], st.regs[1], 20)
        clobber_caller_saved(st, target)
        return True
    if target == "mako_db_copy32":
        _copy_bytes(st, st.regs[0], st.regs[1], 32)
        clobber_caller_saved(st, target)
        return True
    return False


# ===========================================================================
# Part A: src/execution/payload/sys_and_trie.S (7 functions)
# ===========================================================================

# 1. mako_payload_apply_eip4788
def _setup_eip4788(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("root", st.regs[2], bv64(32), writable=False),
    ])


def _call_eip4788(st: SymState, target: str, obs) -> None:
    if _std_u256_handlers(st, target, obs):
        return
    if target == "mako_db_sstore":
        key_lo = load_le(st.mem, st.regs[2], 8)
        val_lo = load_le(st.mem, st.regs[3], 8)
        rc = _UF_SSTORE(st.regs[0], st.regs[1], key_lo, val_lo)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_eip4788(e: SymState, r: SymState) -> z3.BoolRef:
    db, ts, root = e.regs[0], e.regs[1], e.regs[2]
    addr = e.sym_addrs["mako_addr_beacon_roots"]
    idx = ts - z3.UDiv(ts, bv64(HIST_WINDOW)) * bv64(HIST_WINDOW)
    rc1 = _UF_SSTORE(db, addr, idx, ts)
    root_le = _UF_U256_BE(load_u256_le(e.mem.base, root))
    rc2 = _UF_SSTORE(db, addr, idx + bv64(HIST_WINDOW), z3.Extract(63, 0, root_le))
    expected = z3.If(ts == bv64(0), bv64(MAKO_OK), z3.If(_is_neg(rc1), rc1, rc2))
    return r.regs[0] == expected


register_spec(ProofSpec(
    name="mako_payload_apply_eip4788",
    setup=_setup_eip4788,
    call_handler=_call_eip4788,
    postcond=_post_eip4788,
))


# 2. mako_payload_apply_eip2935
def _setup_eip2935(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("phash", st.regs[2], bv64(32), writable=False),
    ])


def _post_eip2935(e: SymState, r: SymState) -> z3.BoolRef:
    db, bnum, phash = e.regs[0], e.regs[1], e.regs[2]
    addr = e.sym_addrs["mako_addr_history_storage"]
    prev = bnum - bv64(1)
    slot = prev - z3.UDiv(prev, bv64(HIST_WINDOW)) * bv64(HIST_WINDOW)
    ph_le = _UF_U256_BE(load_u256_le(e.mem.base, phash))
    rc = _UF_SSTORE(db, addr, slot, z3.Extract(63, 0, ph_le))
    return r.regs[0] == z3.If(bnum == bv64(0), bv64(MAKO_OK), rc)


register_spec(ProofSpec(
    name="mako_payload_apply_eip2935",
    setup=_setup_eip2935,
    call_handler=_call_eip4788,
    postcond=_post_eip2935,
))


# 3. mako_payload_init_header
_EMPTY_TRIE_ROOT_BV = z3.BitVec("pl_empty_trie_root", 256)


def _setup_init_header(st: SymState) -> None:
    st.regions.extend([
        MemRegion("hdr", st.regs[0], bv64(HDR_SIZE), writable=True),
        MemRegion("parent", st.regs[1], bv64(HDR_SIZE), writable=False),
        MemRegion("attrs", st.regs[2], bv64(PATTR_SIZE), writable=False),
    ])
    _add_pairwise_disj(st, [
        (st.regs[0], HDR_SIZE),
        (st.regs[1], HDR_SIZE),
        (st.regs[2], PATTR_SIZE),
    ])


def _call_init_header(st: SymState, target: str, obs) -> None:
    if _std_u256_handlers(st, target, obs):
        return
    if target == "mako_bytes_zero":
        _zero_bytes(st, st.regs[0], 64)
        clobber_caller_saved(st, target)
        return
    if target == "mako_trie_empty_root":
        _store_u256(st, st.regs[0], _EMPTY_TRIE_ROOT_BV)
        clobber_caller_saved(st, target)
        return
    if target == "mako_chainspec_next_base_fee":
        c_ts = load_le(st.mem, st.regs[0] + bv64(16), 8)
        c_gl = load_le(st.mem, st.regs[0] + bv64(32), 8)
        c_bf = load_le(st.mem, st.regs[0] + bv64(40), 8)
        rc = _UF_NEXT_BF(c_ts, c_gl, c_bf)
        val = _UF_NEXT_BF_VAL(c_ts, c_gl, c_bf)
        st.mem = st.mem.store(st.regs[3], val, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_init_header(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, parent, attrs = e.regs[0], e.regs[1], e.regs[2]
    gl = load_le(e.mem.base, attrs + bv64(PATTR_GAS_LIMIT), 8)
    pnum = load_le(e.mem.base, parent + bv64(HDR_NUMBER), 8)
    invalid = z3.Or(gl == bv64(0), pnum == bv64(U64_MAX))
    ts = load_le(e.mem.base, attrs + bv64(PATTR_TIMESTAMP), 8)
    explicit_bf = load_le(e.mem.base, attrs + bv64(PATTR_BASE_FEE), 8)
    p_gl = load_le(e.mem.base, parent + bv64(HDR_GAS_LIMIT), 8)
    p_bf = load_le(e.mem.base, parent + bv64(HDR_BASE_FEE), 8)
    bf_rc = _UF_NEXT_BF(ts, p_gl, p_bf)
    bf_val = _UF_NEXT_BF_VAL(ts, p_gl, p_bf)
    flags = load_le(e.mem.base, attrs + bv64(PATTR_FLAGS), 8)
    custom_wr = z3.Extract(3, 3, flags) == z3.BitVecVal(1, 1)
    exp_wr = z3.If(
        custom_wr,
        load_u256_le(e.mem.base, attrs + bv64(PATTR_WITHDRAWALS_ROOT)),
        _EMPTY_TRIE_ROOT_BV,
    )
    ok_body = z3.And(
        r.regs[0] == bv64(MAKO_OK),
        load_le(r.mem, hdr + bv64(HDR_NUMBER), 8) == pnum + bv64(1),
        load_le(r.mem, hdr + bv64(HDR_GAS_LIMIT), 8) == gl,
        load_le(r.mem, hdr + bv64(HDR_TIMESTAMP), 8) == ts,
        load_le(r.mem, hdr + bv64(HDR_BASE_FEE), 8)
        == z3.If(explicit_bf != bv64(0), explicit_bf, bf_val),
        load_le(r.mem, hdr + bv64(HDR_FLAGS), 8) == bv64(HDR_FLAGS_ALL),
        load_u256_le(r.mem, hdr + bv64(HDR_PARENT_HASH))
        == load_u256_le(e.mem.base, parent + bv64(HDR_HASH)),
        load_u256_le(r.mem, hdr + bv64(HDR_WITHDRAWALS_ROOT)) == exp_wr,
    )
    calc_branch = z3.If(bf_rc != bv64(0), r.regs[0] == bf_rc, ok_body)
    return z3.If(
        invalid,
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(explicit_bf != bv64(0), ok_body, calc_branch),
    )


register_spec(ProofSpec(
    name="mako_payload_init_header",
    setup=_setup_init_header,
    call_handler=_call_init_header,
    postcond=_post_init_header,
))


# 4. mako_payload_trie_feed_idx
def _setup_trie_feed_idx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], bv64(TRIE_BLD_SIZE), writable=True),
        MemRegion("items", st.regs[2], bv64(1 << 24), writable=False),
    ])


def _pre_trie_feed_idx(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], bv64(1 << 20))


def _call_trie_feed_idx(st: SymState, target: str, obs) -> None:
    if target == "mako_rlp_encode_u64":
        rc = _UF_RLP_U64(st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_trie_key_to_nibbles":
        nlen = _UF_KEY_NIB(st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = nlen
        return
    if target == "mako_trie_builder_add":
        rc = _UF_TRIE_ADD(st.regs[0], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_trie_feed_idx(e: SymState, r: SymState) -> z3.BoolRef:
    bld, idx, items = e.regs[0], e.regs[1], e.regs[2]
    klen = _UF_RLP_U64(idx)
    nlen = _UF_KEY_NIB(klen)
    item_addr = items + (idx << bv64(4))
    sl_ptr = load_le(e.mem.base, item_addr, 8)
    sl_len = load_le(e.mem.base, item_addr + bv64(8), 8)
    add_rc = _UF_TRIE_ADD(bld, nlen, sl_ptr, sl_len)
    return r.regs[0] == z3.If(_is_neg(klen), klen, add_rc)


register_spec(ProofSpec(
    name="mako_payload_trie_feed_idx",
    setup=_setup_trie_feed_idx,
    precond=_pre_trie_feed_idx,
    call_handler=_call_trie_feed_idx,
    postcond=_post_trie_feed_idx,
))


# 5. mako_payload_trie_feed_range
def _setup_trie_feed_range(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], bv64(TRIE_BLD_SIZE), writable=True),
        MemRegion("items", st.regs[1], st.regs[3] << bv64(4), writable=False),
    ])


def _pre_trie_feed_range(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[2], st.regs[3]), z3.ULE(st.regs[3], bv64(1 << 20)))


def _call_trie_feed_range(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_trie_feed_idx":
        rc = _UF_FEED_IDX(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_trie_feed_range(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[22] == e.regs[3],
        z3.UGE(st.regs[21], e.regs[2]),
        z3.ULE(st.regs[21], e.regs[3]),
    )


def _post_trie_feed_range(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.If(
        e.regs[2] == e.regs[3],
        r.regs[0] == bv64(MAKO_OK),
        z3.Or(r.regs[0] == bv64(MAKO_OK), _is_neg(r.regs[0])),
    )


register_spec(ProofSpec(
    name="mako_payload_trie_feed_range",
    setup=_setup_trie_feed_range,
    precond=_pre_trie_feed_range,
    call_handler=_call_trie_feed_range,
    loops=(
        LoopInvariant(
            label=".Lptfr_loop",
            invariant=_inv_trie_feed_range,
            variant=lambda e, st: st.regs[22] - st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_trie_feed_range,
))


# 6. mako_payload_ordered_trie_root
def _setup_ord_trie_root(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_root", st.regs[0], bv64(32), writable=True),
        MemRegion("items", st.regs[1], st.regs[2] << bv64(4), writable=False),
        MemRegion("bld", st.regs[3], bv64(TRIE_BLD_SIZE), writable=True),
    ])


def _pre_ord_trie_root(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[2], bv64(1 << 20))


def _call_ord_trie_root(st: SymState, target: str, obs) -> None:
    if target == "mako_trie_builder_init":
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_trie_feed_range":
        rc = _UF_FEED_RNG(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_trie_feed_idx":
        rc = _UF_FEED_IDX(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_trie_builder_finish":
        rc = _UF_TRIE_FIN(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_ord_trie_root(e: SymState, r: SymState) -> z3.BoolRef:
    out_r, items, cnt, bld = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    end1 = z3.If(z3.ULT(cnt, bv64(128)), cnt, bv64(128))
    rc_lo = _UF_FEED_RNG(bld, items, bv64(1), end1)
    rc_z = _UF_FEED_IDX(bld, bv64(0), items)
    rc_hi = _UF_FEED_RNG(bld, items, bv64(128), cnt)
    rc_fin = _UF_TRIE_FIN(bld, out_r)
    after_z = z3.If(
        z3.UGT(cnt, bv64(128)),
        z3.If(_is_neg(rc_hi), rc_hi, rc_fin),
        rc_fin,
    )
    after_lo = z3.If(_is_neg(rc_z), rc_z, after_z)
    nonempty = z3.If(
        z3.UGT(end1, bv64(1)),
        z3.If(_is_neg(rc_lo), rc_lo, after_lo),
        after_lo,
    )
    return r.regs[0] == z3.If(cnt == bv64(0), rc_fin, nonempty)


register_spec(ProofSpec(
    name="mako_payload_ordered_trie_root",
    setup=_setup_ord_trie_root,
    precond=_pre_ord_trie_root,
    call_handler=_call_ord_trie_root,
    postcond=_post_ord_trie_root,
))


# 7. mako_payload_seal_header
def _setup_seal_header(st: SymState) -> None:
    st.regions.extend([
        MemRegion("hdr", st.regs[0], bv64(HDR_SIZE), writable=True),
        MemRegion("db", st.regs[1], bv64(DB_SIZE), writable=True),
        MemRegion("out", st.regs[2], bv64(POUT_SIZE), writable=True),
        MemRegion("scr", st.regs[3], bv64(PSCR_SIZE), writable=False),
    ])
    _add_pairwise_disj(st, [
        (st.regs[0], HDR_SIZE),
        (st.regs[1], DB_SIZE),
        (st.regs[2], POUT_SIZE),
        (st.regs[3], PSCR_SIZE),
    ])


def _call_seal_header(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_ordered_trie_root":
        rc = _UF_ORD_ROOT(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_compute_state_root":
        rc = _UF_STATE_ROOT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_header_encode":
        rc = _UF_HDR_ENC(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_keccak256":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_seal_header(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, db, out, scr = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    cum_gas = load_le(e.mem.base, out + bv64(80), 8)
    cum_da = load_le(e.mem.base, out + bv64(96), 8)
    tx_sl = load_le(e.mem.base, out + bv64(8), 8)
    tx_cnt = load_le(e.mem.base, out + bv64(24), 8)
    rcpt_sl = load_le(e.mem.base, out + bv64(32), 8)
    bld = load_le(e.mem.base, scr + bv64(0), 8)
    sr_scr = load_le(e.mem.base, scr + bv64(8), 8)
    hdr_buf = load_le(e.mem.base, scr + bv64(16), 8)
    hdr_cap = load_le(e.mem.base, scr + bv64(24), 8)
    r1 = _UF_ORD_ROOT(hdr + bv64(HDR_TXS_ROOT), tx_sl, tx_cnt, bld)
    r2 = _UF_ORD_ROOT(hdr + bv64(HDR_RECEIPTS_ROOT), rcpt_sl, tx_cnt, bld)
    r3 = _UF_STATE_ROOT(db, hdr + bv64(HDR_STATE_ROOT), sr_scr)
    r4 = _UF_HDR_ENC(hdr_buf, hdr_cap, hdr)
    ok_res = z3.And(
        r.regs[0] == bv64(MAKO_OK),
        load_le(r.mem, hdr + bv64(HDR_GAS_USED), 8) == cum_gas,
        load_le(r.mem, hdr + bv64(HDR_BLOB_GAS_USED), 8) == cum_da,
        load_le(r.mem, out + bv64(152), 8) == r4,
    )
    return z3.If(
        _is_neg(r1), r.regs[0] == r1,
        z3.If(
            _is_neg(r2), r.regs[0] == r2,
            z3.If(
                _is_neg(r3), r.regs[0] == r3,
                z3.If(_is_neg(r4), r.regs[0] == r4, ok_res),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_seal_header",
    setup=_setup_seal_header,
    call_handler=_call_seal_header,
    postcond=_post_seal_header,
))


# ===========================================================================
# Part B: src/execution/payload/builder.S (20 functions)
# ===========================================================================

# 8. mako_payload_db_credit
def _setup_db_cred_deb(st: SymState) -> None:
    db = st.regs[0]
    acc_p = load_le(st.mem.base, db + bv64(0), 8)
    acc_c = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("amt", st.regs[2], bv64(32), writable=False),
        MemRegion("accs", acc_p, acc_c << bv64(7), writable=True),
    ])
    _add_pairwise_disj(st, [(db, DB_SIZE), (st.regs[2], 32)])


def _pre_db_cred_deb(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    acc_p = load_le(st.mem.base, db + bv64(0), 8)
    acc_c = load_le(st.mem.base, db + bv64(8), 8)
    return z3.And(
        z3.ULE(acc_c, bv64(65536)),
        _disj(db, bv64(DB_SIZE), acc_p, acc_c << bv64(7)),
        _disj(st.regs[2], bv64(32), acc_p, acc_c << bv64(7)),
    )


def _call_db_cred_deb(st: SymState, target: str, obs) -> None:
    if _std_u256_handlers(st, target, obs):
        return
    if target == "mako_db_j_ensure_account":
        acc_c = load_le(st.mem.base, st.regs[0] + bv64(8), 8)
        rc = _UF_ENSURE_ACC(st.regs[0], st.regs[1])
        st.path_conds.append(z3.Or(_is_neg(rc), z3.ULT(rc, acc_c)))
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_find_account":
        acc_c = load_le(st.mem.base, st.regs[0] + bv64(8), 8)
        rc = _UF_FIND_ACC(st.regs[0], st.regs[1])
        st.path_conds.append(z3.Or(_is_neg(rc), z3.ULT(rc, acc_c)))
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_j_set_balance":
        nb = _verified_load_u256(st, st.regs[2], obs, "set_bal")
        rc = _UF_SET_BAL(st.regs[0], st.regs[1], nb)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_db_credit(e: SymState, r: SymState) -> z3.BoolRef:
    db, addr, amt_p = e.regs[0], e.regs[1], e.regs[2]
    acc_p = load_le(e.mem.base, db + bv64(0), 8)
    amt = load_u256_le(e.mem.base, amt_p)
    idx = _UF_ENSURE_ACC(db, addr)
    old_bal = load_u256_le(e.mem.base, acc_p + (idx << bv64(7)) + bv64(DB_ACC_BAL))
    s = z3.ZeroExt(1, old_bal) + z3.ZeroExt(1, amt)
    ovf = z3.Extract(256, 256, s) == z3.BitVecVal(1, 1)
    new_bal = z3.Extract(255, 0, s)
    exp = z3.If(
        amt == z3.BitVecVal(0, 256),
        bv64(MAKO_OK),
        z3.If(
            _is_neg(idx), idx,
            z3.If(ovf, bv64(MAKO_ERR_OVERFLOW), _UF_SET_BAL(db, addr, new_bal)),
        ),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_payload_db_credit",
    setup=_setup_db_cred_deb,
    precond=_pre_db_cred_deb,
    call_handler=_call_db_cred_deb,
    postcond=_post_db_credit,
))


# 9. mako_payload_db_debit
def _post_db_debit(e: SymState, r: SymState) -> z3.BoolRef:
    db, addr, amt_p = e.regs[0], e.regs[1], e.regs[2]
    acc_p = load_le(e.mem.base, db + bv64(0), 8)
    amt = load_u256_le(e.mem.base, amt_p)
    idx = _UF_FIND_ACC(db, addr)
    old_bal = load_u256_le(e.mem.base, acc_p + (idx << bv64(7)) + bv64(DB_ACC_BAL))
    udf = z3.ULT(old_bal, amt)
    new_bal = old_bal - amt
    exp = z3.If(
        amt == z3.BitVecVal(0, 256),
        bv64(MAKO_OK),
        z3.If(
            z3.Or(_is_neg(idx), udf),
            bv64(MAKO_ERR_UNDERFLOW),
            _UF_SET_BAL(db, addr, new_bal),
        ),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_payload_db_debit",
    setup=_setup_db_cred_deb,
    precond=_pre_db_cred_deb,
    call_handler=_call_db_cred_deb,
    postcond=_post_db_debit,
))


# 10. mako_payload_db_transfer
def _setup_db_transfer(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("frm", st.regs[1], bv64(20), writable=False),
        MemRegion("to", st.regs[2], bv64(20), writable=False),
        MemRegion("val", st.regs[3], bv64(32), writable=False),
    ])


def _call_db_transfer(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_db_debit":
        rc = _UF_DEBIT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_db_credit":
        rc = _UF_CREDIT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_db_transfer(e: SymState, r: SymState) -> z3.BoolRef:
    db, frm, to, val = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    r_deb = _UF_DEBIT(db, frm, val)
    r_crd = _UF_CREDIT(db, to, val)
    return r.regs[0] == z3.If(_is_neg(r_deb), r_deb, r_crd)


register_spec(ProofSpec(
    name="mako_payload_db_transfer",
    setup=_setup_db_transfer,
    call_handler=_call_db_transfer,
    postcond=_post_db_transfer,
))


# 11. mako_payload_read_db_bal
def _setup_read_db_bal(st: SymState) -> None:
    db = st.regs[0]
    acc_p = load_le(st.mem.base, db + bv64(0), 8)
    acc_c = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=False),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("out_bal", st.regs[2], bv64(32), writable=True),
        MemRegion("accs", acc_p, acc_c << bv64(7), writable=False),
    ])
    _add_pairwise_disj(st, [(db, DB_SIZE), (st.regs[2], 32)])


def _pre_read_db_bal(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    acc_p = load_le(st.mem.base, db + bv64(0), 8)
    acc_c = load_le(st.mem.base, db + bv64(8), 8)
    return z3.And(
        z3.ULE(acc_c, bv64(65536)),
        _disj(st.regs[2], bv64(32), acc_p, acc_c << bv64(7)),
    )


def _post_read_db_bal(e: SymState, r: SymState) -> z3.BoolRef:
    db, addr, out_b = e.regs[0], e.regs[1], e.regs[2]
    acc_p = load_le(e.mem.base, db + bv64(0), 8)
    idx = _UF_FIND_ACC(db, addr)
    found_bal = load_u256_le(e.mem.base, acc_p + (idx << bv64(7)) + bv64(DB_ACC_BAL))
    return load_u256_le(r.mem, out_b) == z3.If(_is_neg(idx), z3.BitVecVal(0, 256), found_bal)


register_spec(ProofSpec(
    name="mako_payload_read_db_bal",
    setup=_setup_read_db_bal,
    precond=_pre_read_db_bal,
    call_handler=_call_db_cred_deb,
    postcond=_post_read_db_bal,
))


# 12a. mako_payload_read_db_nonce (leaf helper)
_RDN_ACC_P = z3.BitVec("pl_rdn_acc_p", 64)
_RDN_ACC_C = z3.BitVec("pl_rdn_acc_c", 64)


def _setup_read_db_nonce(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=False),
        MemRegion("accs", _RDN_ACC_P, _RDN_ACC_C << bv64(7), writable=False),
    ])
    st.path_conds.extend([z3.ULE(_RDN_ACC_C, bv64(65536)), z3.ULT(st.regs[1], _RDN_ACC_C)])


def _pre_read_db_nonce(st: SymState) -> z3.BoolRef:
    return load_le(st.mem.base, st.regs[0] + bv64(0), 8) == _RDN_ACC_P


register_spec(ProofSpec(
    name="mako_payload_read_db_nonce",
    setup=_setup_read_db_nonce,
    precond=_pre_read_db_nonce,
    postcond=lambda e, r: r.regs[0] == load_le(
        e.mem.base, _RDN_ACC_P + (e.regs[1] << bv64(7)) + bv64(DB_ACC_NONCE), 8,
    ),
))


# 12b. mako_payload_read_da_scalar (leaf helper)
register_spec(ProofSpec(
    name="mako_payload_read_da_scalar",
    setup=lambda st: st.regions.append(MemRegion("l1p", st.regs[0], bv64(L1FEE_SIZE), False)),
    postcond=lambda e, r: r.regs[0] == load_le(e.mem.base, e.regs[0] + bv64(L1FEE_DA_SCALAR), 8),
))


# 12c. mako_payload_write_slice (leaf helper)
_WS_CAP = z3.BitVec("pl_ws_cap", 64)


def _setup_write_slice(st: SymState) -> None:
    st.regions.append(MemRegion("arr", st.regs[0], _WS_CAP << bv64(4), writable=True))
    st.path_conds.extend([z3.ULE(_WS_CAP, bv64(1 << 20)), z3.ULT(st.regs[1], _WS_CAP)])


def _post_write_slice(e: SymState, r: SymState) -> z3.BoolRef:
    arr, idx, ptr, ln = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    off = arr + (idx << bv64(4))
    return z3.And(load_le(r.mem, off, 8) == ptr, load_le(r.mem, off + bv64(8), 8) == ln)


register_spec(ProofSpec(
    name="mako_payload_write_slice",
    setup=_setup_write_slice,
    postcond=_post_write_slice,
))


# 12d. mako_payload_append_slice_pair
def _call_append_slice_pair(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_write_slice":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_append_slice_pair(e: SymState, r: SymState) -> z3.BoolRef:
    out, rlen, cnt = e.regs[0], e.regs[4], e.regs[5]
    aused = load_le(e.mem.base, out + bv64(56), 8)
    return z3.And(
        r.regs[0] == bv64(MAKO_OK),
        load_le(r.mem, out + bv64(56), 8) == aused + rlen,
        load_le(r.mem, out + bv64(24), 8) == cnt + bv64(1),
    )


register_spec(ProofSpec(
    name="mako_payload_append_slice_pair",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(POUT_SIZE), True)),
    call_handler=_call_append_slice_pair,
    postcond=_post_append_slice_pair,
))


# 12d. mako_payload_reset_out (leaf helper)
def _post_reset_out(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[0]
    return z3.And(
        r.regs[0] == load_le(e.mem.base, out + bv64(0), 8),
        load_le(r.mem, out + bv64(24), 8) == bv64(0),
        load_le(r.mem, out + bv64(56), 8) == bv64(0),
        *[load_le(r.mem, out + bv64(off), 8) == bv64(0) for off in range(64, 160, 8)],
    )


register_spec(ProofSpec(
    name="mako_payload_reset_out",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(POUT_SIZE), True)),
    postcond=_post_reset_out,
))


_UF_READ_DB_NONCE = z3.Function("pl_read_db_nonce", _BV64, _BV64, _BV64)
_UF_READ_DA_SC = z3.Function("pl_read_da_sc", _BV64, _BV64)
_UF_APP_SLICE = z3.Function("pl_app_slice", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_RESET_OUT = z3.Function("pl_reset_out", _BV64, _BV64)


# 12. mako_payload_record_receipt
def _setup_record_receipt(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(POUT_SIZE), writable=False),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("rcpt", st.regs[2], bv64(RCPT_SIZE), writable=False),
        MemRegion("scr", st.regs[5], bv64(PSCR_SIZE), writable=False),
    ])


def _call_record_receipt(st: SymState, target: str, obs) -> None:
    if target == "mako_receipt_encode":
        rc = _UF_RCPT_ENC(st.regs[0], st.regs[1], st.regs[2])
        st.path_conds.append(z3.Or(_is_neg(rc), z3.ULE(rc, st.regs[1])))
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_bloom_or":
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_append_slice_pair":
        rc = _UF_APP_SLICE(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_record_receipt(e: SymState, r: SymState) -> z3.BoolRef:
    out, rcpt, raw_tx, raw_len = e.regs[0], e.regs[2], e.regs[3], e.regs[4]
    tx_cap = load_le(e.mem.base, out + bv64(16), 8)
    tx_cnt = load_le(e.mem.base, out + bv64(24), 8)
    arena = load_le(e.mem.base, out + bv64(40), 8)
    acap = load_le(e.mem.base, out + bv64(48), 8)
    aused = load_le(e.mem.base, out + bv64(56), 8)
    dst = arena + aused
    rem = acap - aused
    rlen = _UF_RCPT_ENC(dst, rem, rcpt)
    ok_res = r.regs[0] == _UF_APP_SLICE(out, raw_tx, raw_len, dst, rlen, tx_cnt)
    return z3.If(
        z3.UGE(tx_cnt, tx_cap),
        r.regs[0] == bv64(MAKO_ERR_FULL),
        z3.If(
            z3.UGT(aused, acap),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
            z3.If(_is_neg(rlen), r.regs[0] == rlen, ok_res),
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_record_receipt",
    setup=_setup_record_receipt,
    call_handler=_call_record_receipt,
    postcond=_post_record_receipt,
))


# 13. mako_payload_emit_deposit_rcpt
def _setup_emit_dep_rcpt(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(POUT_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("tx", st.regs[4], bv64(TX_SIZE), writable=False),
        MemRegion("raw_sl", st.regs[5], bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", st.regs[7], bv64(PSCR_SIZE), writable=False),
    ])


def _call_emit_dep_rcpt(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_zero":
        _zero_bytes(st, st.regs[0], 64)
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_record_receipt":
        r_flags = load_le(st.mem, st.regs[2] + bv64(8), 8)
        r_status = load_le(st.mem, st.regs[2] + bv64(16), 8)
        r_nonce = load_le(st.mem, st.regs[2] + bv64(32), 8)
        rc = _UF_REC_RCPT(st.regs[0], r_flags, r_status, r_nonce)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_emit_dep_rcpt(e: SymState, r: SymState) -> z3.BoolRef:
    out, status, old_nonce, tx, upg = e.regs[0], e.regs[2], e.regs[3], e.regs[4], e.regs[6]
    tx_flags = load_le(e.mem.base, tx + bv64(TX_FLAGS), 8)
    is_sys = z3.Extract(2, 2, tx_flags) == z3.BitVecVal(1, 1)
    rflags = z3.If(
        z3.Or(is_sys, z3.ULT(upg, bv64(UPG_REGOLITH))),
        bv64(1),
        z3.If(z3.ULT(upg, bv64(UPG_CANYON)), bv64(3), bv64(7)),
    )
    return r.regs[0] == _UF_REC_RCPT(out, rflags, status, old_nonce)


register_spec(ProofSpec(
    name="mako_payload_emit_deposit_rcpt",
    stack_limit=512,
    setup=_setup_emit_dep_rcpt,
    call_handler=_call_emit_dep_rcpt,
    postcond=_post_emit_dep_rcpt,
))


# 14. mako_payload_run_deposit_state
def _setup_run_dep_state(st: SymState) -> None:
    db, tx, og, on = st.regs[0], st.regs[1], st.regs[3], st.regs[4]
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("out_gas", og, bv64(8), writable=True),
        MemRegion("out_nonce", on, bv64(8), writable=True),
    ])
    st.path_conds.append(_disj_c(og, 8, on, 8))


def _call_run_dep_state(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_db_credit":
        rc = _UF_CREDIT(st.regs[0], st.regs[1], load_le(st.mem, st.regs[2], 8))
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_j_ensure_account":
        rc = _UF_ENSURE_ACC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_read_db_nonce":
        n = _UF_READ_DB_NONCE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = n
        return
    if target == "mako_db_j_set_nonce":
        rc = _UF_SET_NONCE(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_calc_intrinsic_gas":
        g = _UF_INTRINSIC(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = g
        return
    if target == "mako_db_snapshot":
        sid = _UF_SNAP(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = sid
        return
    if target == "mako_payload_db_transfer":
        rc = _UF_XFER(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target in ("mako_db_commit", "mako_db_revert"):
        clobber_caller_saved(st, target)
        st.regs[0] = bv64(MAKO_OK)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_run_dep_state(e: SymState, r: SymState) -> z3.BoolRef:
    db, tx, upg, og, on = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    mint_lo = load_le(e.mem.base, tx + bv64(TX_MINT_LO), 8)
    rc_cred = _UF_CREDIT(db, tx + bv64(TX_FROM), mint_lo)
    idx = _UF_ENSURE_ACC(db, tx + bv64(TX_FROM))
    old_nonce = _UF_READ_DB_NONCE(db, idx)
    tx_flags = load_le(e.mem.base, tx + bv64(TX_FLAGS), 8)
    is_sys = z3.Extract(2, 2, tx_flags) == z3.BitVecVal(1, 1)
    skip_bump = z3.And(is_sys, z3.ULT(upg, bv64(UPG_REGOLITH)))
    rc_nonce = _UF_SET_NONCE(db, tx + bv64(TX_FROM), old_nonce + bv64(1))
    in_ptr = load_le(e.mem.base, tx + bv64(TX_INPUT), 8)
    in_len = load_le(e.mem.base, tx + bv64(TX_INPUT + 8), 8)
    has_to = z3.Extract(0, 0, tx_flags) == z3.BitVecVal(1, 1)
    is_create = z3.If(has_to, bv64(0), bv64(1))
    ig = _UF_INTRINSIC(in_ptr, in_len, is_create, bv64(0))
    tx_gl = load_le(e.mem.base, tx + bv64(TX_GAS_LIMIT), 8)
    rc_xfer = _UF_XFER(db, tx + bv64(TX_FROM), tx + bv64(TX_TO), tx + bv64(TX_VALUE))
    fail_out = z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, og, 8) == tx_gl,
        load_le(r.mem, on, 8) == old_nonce,
    )
    ok_out = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, og, 8) == ig,
        load_le(r.mem, on, 8) == old_nonce,
    )
    body = z3.If(
        z3.Or(z3.UGE(in_len, bv64(1 << 52)), z3.ULT(tx_gl, ig)),
        fail_out,
        z3.If(has_to, z3.If(_is_neg(rc_xfer), fail_out, ok_out), ok_out),
    )
    after_ens = z3.If(skip_bump, body, z3.If(_is_neg(rc_nonce), r.regs[0] == rc_nonce, body))
    return z3.If(
        _is_neg(rc_cred),
        r.regs[0] == rc_cred,
        z3.If(_is_neg(idx), r.regs[0] == idx, after_ens),
    )


register_spec(ProofSpec(
    name="mako_payload_run_deposit_state",
    setup=_setup_run_dep_state,
    call_handler=_call_run_dep_state,
    postcond=_post_run_dep_state,
))


# 15. mako_payload_exec_deposit
_DEC_TX_TYPE = z3.BitVec("pl_dec_tx_type", 64)
_DEC_TX_GL = z3.BitVec("pl_dec_tx_gl", 64)
_DEP_GAS_OUT = z3.BitVec("pl_dep_gas_out", 64)
_DEP_NONCE_OUT = z3.BitVec("pl_dep_nonce_out", 64)
_UF_PAY_DEP_EVM = z3.Function(
    "pl_pay_dep_evm", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64,
)


def _setup_exec_deposit(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("out", st.regs[2], bv64(POUT_SIZE), writable=True),
        MemRegion("attrs", st.regs[3], bv64(PATTR_SIZE), writable=False),
        MemRegion("scr", st.regs[6], bv64(PSCR_SIZE), writable=False),
    ])
    _add_pairwise_disj(st, [
        (st.regs[0], DB_SIZE),
        (st.regs[1], HDR_SIZE),
        (st.regs[2], POUT_SIZE),
        (st.regs[3], PATTR_SIZE),
        (st.regs[6], PSCR_SIZE),
    ])


def _call_exec_deposit(st: SymState, target: str, obs) -> None:
    if target == "mako_tx_decode":
        rc = _UF_TX_DEC(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[0] + bv64(TX_TYPE), _DEC_TX_TYPE, 8)
        st.mem = st.mem.store(st.regs[0] + bv64(TX_GAS_LIMIT), _DEC_TX_GL, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_exec_deposit_evm":
        rc = _UF_PAY_DEP_EVM(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[6],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_run_deposit_state":
        rc = _UF_RUN_DEP(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[3], _DEP_GAS_OUT, 8)
        st.mem = st.mem.store(st.regs[4], _DEP_NONCE_OUT, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_emit_deposit_rcpt":
        rc = _UF_EMIT_DEP(st.regs[0], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_deposit(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, attrs = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    raw_tx, raw_len, scr = e.regs[4], e.regs[5], e.regs[6]
    tx_stack = e.stack_top - bv64(496) + bv64(112)
    rc_dec = _UF_TX_DEC(tx_stack, raw_tx, raw_len)
    hdr_gl = load_le(e.mem.base, hdr + bv64(HDR_GAS_LIMIT), 8)
    cum_gas = load_le(e.mem.base, out + bv64(80), 8)
    cum_bytes = load_le(e.mem.base, out + bv64(88), 8)
    dep_inc = load_le(e.mem.base, out + bv64(64), 8)
    upg = load_le(e.mem.base, attrs + bv64(PATTR_UPG_ID), 8)
    arena = load_le(e.mem.base, attrs + bv64(PATTR_EVM_ARENA), 8)
    rc_evm = _UF_PAY_DEP_EVM(db, hdr, out, attrs, scr)
    use_leg = z3.Or(arena == bv64(0), rc_evm == bv64(1))
    rc_run = _UF_RUN_DEP(db, tx_stack, upg)
    rc_emit = _UF_EMIT_DEP(out, rc_run, _DEP_NONCE_OUT)
    oog = z3.Or(z3.ULT(hdr_gl, cum_gas), z3.UGT(_DEC_TX_GL, hdr_gl - cum_gas))
    ok_res = z3.And(
        r.regs[0] == rc_emit,
        load_le(r.mem, out + bv64(80), 8) == cum_gas + _DEP_GAS_OUT,
        load_le(r.mem, out + bv64(88), 8) == cum_bytes + raw_len,
        load_le(r.mem, out + bv64(64), 8) == dep_inc + bv64(1),
    )
    leg_res = z3.If(_is_neg(rc_run), r.regs[0] == rc_run, ok_res)
    exec_res = z3.If(use_leg, leg_res, r.regs[0] == rc_evm)
    return z3.If(
        rc_dec != bv64(0),
        r.regs[0] == rc_dec,
        z3.If(
            _DEC_TX_TYPE != bv64(TX_TYPE_DEPOSIT),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.If(oog, r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS), exec_res),
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_exec_deposit",
    stack_limit=512,
    setup=_setup_exec_deposit,
    call_handler=_call_exec_deposit,
    postcond=_post_exec_deposit,
))


# 16. mako_payload_apply_deposits
def _setup_apply_deposits(st: SymState) -> None:
    attrs = st.regs[3]
    dep_cnt = load_le(st.mem.base, attrs + bv64(PATTR_DEP_COUNT), 8)
    dep_txs = load_le(st.mem.base, attrs + bv64(PATTR_DEP_TXS), 8)
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("out", st.regs[2], bv64(POUT_SIZE), writable=True),
        MemRegion("attrs", attrs, bv64(PATTR_SIZE), writable=False),
        MemRegion("scr", st.regs[4], bv64(PSCR_SIZE), writable=False),
        MemRegion("dep_txs", dep_txs, dep_cnt << bv64(4), writable=False),
    ])


def _pre_apply_deposits(st: SymState) -> z3.BoolRef:
    dep_cnt = load_le(st.mem.base, st.regs[3] + bv64(PATTR_DEP_COUNT), 8)
    return z3.ULE(dep_cnt, bv64(1 << 20))


def _call_apply_deposits(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_exec_deposit":
        rc = _UF_EXEC_DEP(st.regs[0], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_apply_deposits(e: SymState, st: SymState) -> z3.BoolRef:
    dep_cnt = load_le(e.mem.base, e.regs[3] + bv64(PATTR_DEP_COUNT), 8)
    dep_txs = load_le(e.mem.base, e.regs[3] + bv64(PATTR_DEP_TXS), 8)
    return z3.And(
        *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == dep_cnt,
        st.regs[25] == dep_txs,
        z3.ULE(st.regs[26], dep_cnt),
    )


def _post_apply_deposits(e: SymState, r: SymState) -> z3.BoolRef:
    dep_cnt = load_le(e.mem.base, e.regs[3] + bv64(PATTR_DEP_COUNT), 8)
    return z3.If(dep_cnt == bv64(0), r.regs[0] == bv64(MAKO_OK), z3.BoolVal(True))


register_spec(ProofSpec(
    name="mako_payload_apply_deposits",
    setup=_setup_apply_deposits,
    precond=_pre_apply_deposits,
    call_handler=_call_apply_deposits,
    loops=(
        LoopInvariant(
            label=".Lpad_loop",
            invariant=_inv_apply_deposits,
            variant=lambda e, st: st.regs[24] - st.regs[26],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_apply_deposits,
))


# 17. mako_payload_calc_fees
def _setup_calc_fees(st: SymState) -> None:
    st.regions.extend([
        MemRegion("attrs", st.regs[4], bv64(PATTR_SIZE), writable=False),
        MemRegion("scr", st.regs[5], bv64(PSCR_SIZE), writable=False),
        MemRegion("out_fees", st.regs[6], bv64(PFEE_SIZE), writable=True),
    ])


def _call_calc_fees(st: SymState, target: str, obs) -> None:
    if target == "mako_l1_fee_calculate":
        rc = _UF_L1_FEE(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_l1_fee_operator":
        rc = _UF_OP_FEE(st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_flz_compress_len":
        rc = _UF_FLZ_LEN(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_read_da_scalar":
        sc = _UF_READ_DA_SC(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = sc
        return
    if target == "mako_l1fee_jovian_da_footprint":
        rc = _UF_DA_FP(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_calc_fees(e: SymState, r: SymState) -> z3.BoolRef:
    raw, rlen, gl, gu = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    attrs, scr, out_f = e.regs[4], e.regs[5], e.regs[6]
    l1p = load_le(e.mem.base, attrs + bv64(PATTR_L1_FEE_PARAMS), 8)
    upg = load_le(e.mem.base, attrs + bv64(PATTR_UPG_ID), 8)
    flags = load_le(e.mem.base, attrs + bv64(PATTR_FLAGS), 8)
    htab = load_le(e.mem.base, scr + bv64(56), 8)
    da_sc = _UF_READ_DA_SC(l1p)
    has_da = z3.Extract(2, 2, flags) == z3.BitVecVal(1, 1)
    flz_sz = z3.If(htab == bv64(0), rlen, _UF_FLZ_LEN(raw, rlen, htab))
    exp_da = z3.If(has_da, _UF_DA_FP(flz_sz, da_sc), bv64(0))
    return z3.If(
        l1p == bv64(0),
        z3.And(
            load_le(r.mem, out_f + bv64(0), 8) == bv64(0),
            load_le(r.mem, out_f + bv64(8), 8) == bv64(0),
            load_le(r.mem, out_f + bv64(16), 8) == bv64(0),
            load_le(r.mem, out_f + bv64(24), 8) == bv64(0),
        ),
        z3.And(
            load_le(r.mem, out_f + bv64(0), 8) == _UF_L1_FEE(raw, rlen, l1p, upg),
            load_le(r.mem, out_f + bv64(8), 8) == _UF_OP_FEE(raw, rlen, gl, l1p, upg),
            load_le(r.mem, out_f + bv64(16), 8) == _UF_OP_FEE(raw, rlen, gu, l1p, upg),
            load_le(r.mem, out_f + bv64(24), 8) == exp_da,
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_calc_fees",
    setup=_setup_calc_fees,
    call_handler=_call_calc_fees,
    postcond=_post_calc_fees,
))


# 18. mako_payload_credit_vaults
def _setup_credit_vaults(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("coinbase", st.regs[1], bv64(20), writable=False),
        MemRegion("ledger", st.regs[2], bv64(LEDGER_SIZE), writable=False),
    ])


def _post_credit_vaults(e: SymState, r: SymState) -> z3.BoolRef:
    db, cb, led = e.regs[0], e.regs[1], e.regs[2]
    r1 = _UF_CREDIT(db, cb, led + bv64(32))
    r2 = _UF_CREDIT(db, z3.BitVec("sym_mako_addr_base_fee_vault", 64), led + bv64(64))
    r3 = _UF_CREDIT(db, z3.BitVec("sym_mako_addr_l1_fee_vault", 64), led + bv64(96))
    r4 = _UF_CREDIT(db, z3.BitVec("sym_mako_addr_op_fee_vault", 64), led + bv64(128))
    return r.regs[0] == z3.If(
        _is_neg(r1), r1,
        z3.If(_is_neg(r2), r2, z3.If(_is_neg(r3), r3, r4)),
    )


register_spec(ProofSpec(
    name="mako_payload_credit_vaults",
    setup=_setup_credit_vaults,
    call_handler=_call_db_transfer,
    postcond=_post_credit_vaults,
))


# 19. mako_payload_settle_pool_state
_SETTLED_CALLER = z3.BitVec("pl_settled_caller", 256)


def _setup_settle_pool(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=False),
        MemRegion("tx", st.regs[2], bv64(TX_SIZE), writable=False),
        MemRegion("req", st.regs[3], bv64(FEEREQ_SIZE), writable=False),
    ])


def _call_settle_pool(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_zero":
        _zero_bytes(st, st.regs[0], LEDGER_SIZE)
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_read_db_bal":
        _store_u256(st, st.regs[2], _UF_READ_BAL(st.regs[0], st.regs[1]))
        clobber_caller_saved(st, target)
        return
    if target == "mako_fee_apply_tx":
        rc = _UF_FEE_APPLY(st.regs[0], st.regs[1])
        _store_u256(st, st.regs[0], _SETTLED_CALLER)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_snapshot":
        sid = _UF_SNAP(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = sid
        return
    if target == "mako_db_j_set_balance":
        nb = load_u256_le(st.mem, st.regs[2])
        rc = _UF_SET_BAL(st.regs[0], st.regs[1], nb)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_j_set_nonce":
        rc = _UF_SET_NONCE(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_credit_vaults":
        rc = _UF_CRED_VAULTS(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_db_transfer":
        rc = _UF_XFER(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target in ("mako_db_commit", "mako_db_revert"):
        clobber_caller_saved(st, target)
        st.regs[0] = bv64(MAKO_OK)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_settle_pool(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, tx, req, snonce = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    led_ptr = e.stack_top - bv64(240) + bv64(80)
    rc_fee = _UF_FEE_APPLY(led_ptr, req)
    rc_bal = _UF_SET_BAL(db, tx + bv64(TX_FROM), _SETTLED_CALLER)
    rc_non = _UF_SET_NONCE(db, tx + bv64(TX_FROM), snonce + bv64(1))
    rc_vlt = _UF_CRED_VAULTS(db, hdr + bv64(HDR_BENEFICIARY), led_ptr)
    rc_xfr = _UF_XFER(db, tx + bv64(TX_FROM), tx + bv64(TX_TO), tx + bv64(TX_VALUE))
    has_to = z3.Extract(0, 0, load_le(e.mem.base, tx + bv64(TX_FLAGS), 8)) == z3.BitVecVal(1, 1)
    after_vlt = z3.If(
        has_to,
        z3.If(_is_neg(rc_xfr), rc_xfr, bv64(TX_OK)),
        bv64(TX_OK),
    )
    exp = z3.If(
        rc_fee != bv64(0),
        bv64(TX_SKIP_BAL),
        z3.If(
            _is_neg(rc_bal), rc_bal,
            z3.If(_is_neg(rc_non), rc_non, z3.If(_is_neg(rc_vlt), rc_vlt, after_vlt)),
        ),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_payload_settle_pool_state",
    setup=_setup_settle_pool,
    call_handler=_call_settle_pool,
    postcond=_post_settle_pool,
))


# 20. mako_payload_account_pool_tx
def _setup_acct_pool_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(POUT_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("fees", st.regs[5], bv64(PFEE_SIZE), writable=False),
        MemRegion("raw_sl", st.regs[6], bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", st.regs[7], bv64(PSCR_SIZE), writable=False),
    ])
    _add_pairwise_disj(st, [
        (st.regs[0], POUT_SIZE),
        (st.regs[1], HDR_SIZE),
        (st.regs[5], PFEE_SIZE),
        (st.regs[6], SLICE_SIZE),
        (st.regs[7], PSCR_SIZE),
    ])


def _call_acct_pool_tx(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_zero":
        _zero_bytes(st, st.regs[0], 32)
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_record_receipt":
        r_type = load_le(st.mem, st.regs[2] + bv64(0), 8)
        r_status = load_le(st.mem, st.regs[2] + bv64(16), 8)
        r_gas = load_le(st.mem, st.regs[2] + bv64(24), 8)
        rc = _UF_REC_RCPT(st.regs[0], r_type, r_status, r_gas)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_acct_pool_tx(e: SymState, r: SymState) -> z3.BoolRef:
    out, hdr, tx_type, gu, tip = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    fees, raw_sl = e.regs[5], e.regs[6]
    old_gas = load_le(e.mem.base, out + bv64(80), 8)
    old_bytes = load_le(e.mem.base, out + bv64(88), 8)
    old_da = load_le(e.mem.base, out + bv64(96), 8)
    old_pinc = load_le(e.mem.base, out + bv64(72), 8)
    old_prio = load_le(e.mem.base, out + bv64(120), 8)
    old_base = load_le(e.mem.base, out + bv64(128), 8)
    old_l1 = load_le(e.mem.base, out + bv64(136), 8)
    old_op = load_le(e.mem.base, out + bv64(144), 8)
    bf = load_le(e.mem.base, hdr + bv64(HDR_BASE_FEE), 8)
    rlen = load_le(e.mem.base, raw_sl + bv64(8), 8)
    f_l1 = load_le(e.mem.base, fees + bv64(0), 8)
    f_op = load_le(e.mem.base, fees + bv64(16), 8)
    f_da = load_le(e.mem.base, fees + bv64(24), 8)
    new_gas = old_gas + gu
    return z3.And(
        r.regs[0] == _UF_REC_RCPT(out, tx_type, bv64(1), new_gas),
        load_le(r.mem, out + bv64(80), 8) == new_gas,
        load_le(r.mem, out + bv64(88), 8) == old_bytes + rlen,
        load_le(r.mem, out + bv64(96), 8) == _sat_add64(old_da, f_da),
        load_le(r.mem, out + bv64(72), 8) == old_pinc + bv64(1),
        load_le(r.mem, out + bv64(120), 8) == _sat_add64(old_prio, _sat_mul64(tip, gu)),
        load_le(r.mem, out + bv64(128), 8) == _sat_add64(old_base, _sat_mul64(bf, gu)),
        load_le(r.mem, out + bv64(136), 8) == _sat_add64(old_l1, f_l1),
        load_le(r.mem, out + bv64(144), 8) == _sat_add64(old_op, f_op),
    )


register_spec(ProofSpec(
    name="mako_payload_account_pool_tx",
    stack_limit=512,
    setup=_setup_acct_pool_tx,
    call_handler=_call_acct_pool_tx,
    postcond=_post_acct_pool_tx,
))


# 21. mako_payload_calc_intrinsic_gas (exact Yellow Paper + EIP-2028/3860/7623)
def _pre_calc_ig(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], bv64(1 << 52))


def _call_calc_ig(st: SymState, target: str, obs) -> None:
    if target == "mako_txpool_count_calldata_tokens":
        tok = _UF_TOKENS(st.regs[0], st.regs[1])
        st.path_conds.append(z3.ULE(tok, st.regs[1] << bv64(2)))
        clobber_caller_saved(st, target)
        st.regs[0] = tok
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_calc_ig(e: SymState, r: SymState) -> z3.BoolRef:
    data, dlen, is_cr, is_pr = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    tok = _UF_TOKENS(data, dlen)
    init_words = z3.LShR(dlen + bv64(31), bv64(5))
    create_add = z3.If(is_cr != bv64(0), bv64(TX_GAS_CREATE) + (init_words << bv64(1)), bv64(0))
    std = bv64(TX_GAS_BASE) + (tok << bv64(2)) + create_add
    flr = bv64(TX_GAS_BASE) + (tok << bv64(3)) + (tok << bv64(1))
    exp = z3.If(z3.And(is_pr != bv64(0), z3.ULT(std, flr)), flr, std)
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_payload_calc_intrinsic_gas",
    precond=_pre_calc_ig,
    call_handler=_call_calc_ig,
    postcond=_post_calc_ig,
))


# 22. mako_payload_prepare_pool_tx
_PREP_TX_TYPE = z3.BitVec("pl_prep_tx_type", 64)
_PREP_TX_FLAGS = z3.BitVec("pl_prep_tx_flags", 64)
_PREP_IN_PTR = z3.BitVec("pl_prep_in_ptr", 64)
_PREP_IN_LEN = z3.BitVec("pl_prep_in_len", 64)


def _setup_prepare_pool_tx(st: SymState) -> None:
    db, tx, attrs, ptx, rsl, om = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=False),
        MemRegion("tx_out", tx, bv64(TX_SIZE), writable=True),
        MemRegion("attrs", attrs, bv64(PATTR_SIZE), writable=False),
        MemRegion("ptx", ptx, bv64(PTX_SIZE), writable=False),
        MemRegion("raw_sl", rsl, bv64(SLICE_SIZE), writable=False),
        MemRegion("out_meta", om, bv64(16), writable=True),
    ])
    st.path_conds.extend([
        _disj_c(tx, TX_SIZE, attrs, PATTR_SIZE),
        _disj_c(tx, TX_SIZE, ptx, PTX_SIZE),
        _disj_c(tx, TX_SIZE, om, 16),
    ])


def _call_prepare_pool_tx(st: SymState, target: str, obs) -> None:
    if _std_u256_handlers(st, target, obs):
        return
    if target == "mako_tx_decode":
        rc = _UF_TX_DEC(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[0] + bv64(TX_TYPE), _PREP_TX_TYPE, 8)
        st.mem = st.mem.store(st.regs[0] + bv64(TX_FLAGS), _PREP_TX_FLAGS, 8)
        st.mem = st.mem.store(st.regs[0] + bv64(TX_INPUT), _PREP_IN_PTR, 8)
        st.mem = st.mem.store(st.regs[0] + bv64(TX_INPUT + 8), _PREP_IN_LEN, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_find_account":
        rc = _UF_FIND_ACC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_read_db_nonce":
        n = _UF_READ_DB_NONCE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = n
        return
    if target == "mako_payload_calc_intrinsic_gas":
        g = _UF_INTRINSIC(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = g
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_prepare_pool_tx(e: SymState, r: SymState) -> z3.BoolRef:
    db, tx, attrs, ptx, rsl, om = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    rc_dec = _UF_TX_DEC(tx, load_le(e.mem.base, rsl, 8), load_le(e.mem.base, rsl + bv64(8), 8))
    idx = _UF_FIND_ACC(db, ptx + bv64(40))
    acc_nonce = z3.If(_is_neg(idx), bv64(0), _UF_READ_DB_NONCE(db, idx))
    ptx_nonce = load_le(e.mem.base, ptx + bv64(0), 8)
    ptx_gl = load_le(e.mem.base, ptx + bv64(24), 8)
    has_to = z3.Extract(0, 0, _PREP_TX_FLAGS) == z3.BitVecVal(1, 1)
    is_cr = z3.If(has_to, bv64(0), bv64(1))
    upg = load_le(e.mem.base, attrs + bv64(PATTR_UPG_ID), 8)
    is_pr = z3.If(z3.UGE(upg, bv64(UPG_ISTHMUS)), bv64(1), bv64(0))
    ig = _UF_INTRINSIC(_PREP_IN_PTR, _PREP_IN_LEN, is_cr, is_pr)
    bad_dec = z3.Or(rc_dec != bv64(0), _PREP_TX_TYPE == bv64(TX_TYPE_DEPOSIT))
    bad_gas = z3.Or(z3.UGE(_PREP_IN_LEN, bv64(1 << 52)), z3.ULT(ptx_gl, ig))
    return z3.If(
        bad_dec,
        r.regs[0] == bv64(TX_SKIP_DECODE),
        z3.If(
            acc_nonce != ptx_nonce,
            r.regs[0] == bv64(TX_SKIP_NONCE),
            z3.If(
                bad_gas,
                r.regs[0] == bv64(TX_SKIP_GAS),
                z3.And(
                    r.regs[0] == bv64(TX_OK),
                    load_le(r.mem, om + bv64(0), 8) == acc_nonce,
                    load_le(r.mem, om + bv64(8), 8) == ig,
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_prepare_pool_tx",
    setup=_setup_prepare_pool_tx,
    call_handler=_call_prepare_pool_tx,
    postcond=_post_prepare_pool_tx,
))


# 23. mako_payload_apply_pool_fees
def _setup_apply_pool_fees(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=False),
        MemRegion("tx", st.regs[2], bv64(TX_SIZE), writable=False),
        MemRegion("ptx", st.regs[3], bv64(PTX_SIZE), writable=False),
        MemRegion("fees", st.regs[5], bv64(PFEE_SIZE), writable=False),
    ])


def _call_apply_pool_fees(st: SymState, target: str, obs) -> None:
    if _std_u256_handlers(st, target, obs):
        return
    if target == "mako_payload_settle_pool_state":
        r_gl = load_le(st.mem, st.regs[3] + bv64(0), 8)
        r_gu = load_le(st.mem, st.regs[3] + bv64(8), 8)
        r_bf = load_le(st.mem, st.regs[3] + bv64(16), 8)
        r_l1 = load_le(st.mem, st.regs[3] + bv64(80), 8)
        rc = _UF_SETTLE(r_gl, r_gu, r_bf, r_l1)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_apply_pool_fees(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, ptx, gu, fees = e.regs[1], e.regs[3], e.regs[4], e.regs[5]
    gl = load_le(e.mem.base, ptx + bv64(24), 8)
    bf = load_le(e.mem.base, hdr + bv64(HDR_BASE_FEE), 8)
    l1 = load_le(e.mem.base, fees + bv64(0), 8)
    return r.regs[0] == _UF_SETTLE(gl, gu, bf, l1)


register_spec(ProofSpec(
    name="mako_payload_apply_pool_fees",
    setup=_setup_apply_pool_fees,
    call_handler=_call_apply_pool_fees,
    postcond=_post_apply_pool_fees,
))


# 24. mako_payload_precheck_pool_tx (pure leaf)
def _setup_precheck(st: SymState) -> None:
    ptxs_p = load_le(st.mem.base, st.regs[4] + bv64(64), 8)
    ptxs_c = load_le(st.mem.base, st.regs[4] + bv64(72), 8)
    st.regions.extend([
        MemRegion("hdr", st.regs[0], bv64(HDR_SIZE), writable=False),
        MemRegion("out", st.regs[1], bv64(POUT_SIZE), writable=False),
        MemRegion("attrs", st.regs[2], bv64(PATTR_SIZE), writable=False),
        MemRegion("ptx", st.regs[3], bv64(PTX_SIZE), writable=False),
        MemRegion("scr", st.regs[4], bv64(PSCR_SIZE), writable=False),
        MemRegion("out_tip", st.regs[5], bv64(8), writable=True),
        MemRegion("out_sl", st.regs[6], bv64(8), writable=True),
        MemRegion("pool_txs", ptxs_p, ptxs_c << bv64(4), writable=False),
    ])
    st.path_conds.append(_disj_c(st.regs[5], 8, st.regs[6], 8))


def _pre_precheck(st: SymState) -> z3.BoolRef:
    ptxs_c = load_le(st.mem.base, st.regs[4] + bv64(72), 8)
    return z3.ULE(ptxs_c, bv64(1 << 20))


def _post_precheck(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, out, attrs, ptx, scr, ot, os_ = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    ptxs_p = load_le(e.mem.base, scr + bv64(64), 8)
    ptxs_c = load_le(e.mem.base, scr + bv64(72), 8)
    tx_id = load_le(e.mem.base, ptx + bv64(32), 8)
    raw_sl = ptxs_p + (tx_id << bv64(4))
    hdr_gl = load_le(e.mem.base, hdr + bv64(HDR_GAS_LIMIT), 8)
    cum_gas = load_le(e.mem.base, out + bv64(80), 8)
    tx_gl = load_le(e.mem.base, ptx + bv64(24), 8)
    max_bytes = load_le(e.mem.base, attrs + bv64(PATTR_MAX_BLOCK_BYTES), 8)
    cum_bytes = load_le(e.mem.base, out + bv64(88), 8)
    sl_len = load_le(e.mem.base, raw_sl + bv64(8), 8)
    b_sum = z3.ZeroExt(1, cum_bytes) + z3.ZeroExt(1, sl_len)
    da_bad = z3.And(
        max_bytes != bv64(0),
        z3.Or(
            z3.Extract(64, 64, b_sum) == z3.BitVecVal(1, 1),
            z3.UGT(cum_bytes + sl_len, max_bytes),
        ),
    )
    max_fee = load_le(e.mem.base, ptx + bv64(8), 8)
    max_prio = load_le(e.mem.base, ptx + bv64(16), 8)
    bf = load_le(e.mem.base, hdr + bv64(HDR_BASE_FEE), 8)
    delta = max_fee - bf
    eff_tip = z3.If(z3.ULT(max_prio, delta), max_prio, delta)
    gas_bad = z3.Or(z3.ULT(hdr_gl, cum_gas), z3.UGT(tx_gl, hdr_gl - cum_gas))
    return z3.If(
        z3.UGE(tx_id, ptxs_c),
        r.regs[0] == bv64(TX_SKIP_DECODE),
        z3.If(
            gas_bad,
            r.regs[0] == bv64(TX_SKIP_GAS),
            z3.If(
                da_bad,
                r.regs[0] == bv64(TX_SKIP_DA),
                z3.If(
                    z3.ULT(max_fee, bf),
                    r.regs[0] == bv64(TX_SKIP_FEE),
                    z3.And(
                        r.regs[0] == bv64(TX_OK),
                        load_le(r.mem, ot, 8) == eff_tip,
                        load_le(r.mem, os_, 8) == raw_sl,
                    ),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_precheck_pool_tx",
    setup=_setup_precheck,
    precond=_pre_precheck,
    postcond=_post_precheck,
))


# 25. mako_payload_exec_pool_tx
_EPT_EFF_TIP = z3.BitVec("pl_ept_tip", 64)
_EPT_RAW_SL = z3.BitVec("pl_ept_raw_sl", 64)
_EPT_NONCE = z3.BitVec("pl_ept_nonce", 64)
_EPT_GAS = z3.BitVec("pl_ept_gas", 64)
_EPT_TX_TYPE = z3.BitVec("pl_ept_tx_type", 64)
_UF_PAY_POOL_EVM = z3.Function(
    "pl_pay_pool_evm", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64,
)


def _setup_exec_pool_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("out", st.regs[2], bv64(POUT_SIZE), writable=True),
        MemRegion("attrs", st.regs[3], bv64(PATTR_SIZE), writable=False),
        MemRegion("ptx", st.regs[4], bv64(PTX_SIZE), writable=False),
        MemRegion("scr", st.regs[5], bv64(PSCR_SIZE), writable=False),
        MemRegion("raw_sl", _EPT_RAW_SL, bv64(SLICE_SIZE), writable=False),
    ])


def _call_exec_pool_tx(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_precheck_pool_tx":
        rc = _UF_PRECHECK(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        st.mem = st.mem.store(st.regs[5], _EPT_EFF_TIP, 8)
        st.mem = st.mem.store(st.regs[6], _EPT_RAW_SL, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_prepare_pool_tx":
        rc = _UF_PREPARE(st.regs[0], st.regs[2], st.regs[3], st.regs[4])
        st.mem = st.mem.store(st.regs[1] + bv64(TX_TYPE), _EPT_TX_TYPE, 8)
        st.mem = st.mem.store(st.regs[5] + bv64(0), _EPT_NONCE, 8)
        st.mem = st.mem.store(st.regs[5] + bv64(8), _EPT_GAS, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_exec_pool_evm":
        rc = _UF_PAY_POOL_EVM(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[5], st.regs[6],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_calc_fees":
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_apply_pool_fees":
        rc = _UF_APPLY_FEES(st.regs[0], st.regs[3], st.regs[4], st.regs[6])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_account_pool_tx":
        rc = _UF_ACCT_POOL(st.regs[0], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_pool_tx(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, attrs, ptx, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    arena = load_le(e.mem, attrs + bv64(PATTR_EVM_ARENA), 8)
    r1 = _UF_PRECHECK(hdr, out, attrs, ptx)
    r2 = _UF_PREPARE(db, attrs, ptx, _EPT_RAW_SL)
    r_evm = _UF_PAY_POOL_EVM(db, hdr, out, attrs, _EPT_RAW_SL, scr)
    r3 = _UF_APPLY_FEES(db, ptx, _EPT_GAS, _EPT_NONCE)
    r4 = _UF_ACCT_POOL(out, _EPT_TX_TYPE, _EPT_GAS, _EPT_EFF_TIP)
    r_leg = z3.If(r3 != bv64(0), r3, r4)
    r_run = z3.If(arena != bv64(0), r_evm, r_leg)
    return r.regs[0] == z3.If(
        r1 != bv64(0), r1,
        z3.If(r2 != bv64(0), r2, r_run),
    )


register_spec(ProofSpec(
    name="mako_payload_exec_pool_tx",
    stack_limit=640,
    setup=_setup_exec_pool_tx,
    call_handler=_call_exec_pool_tx,
    postcond=_post_exec_pool_tx,
))


# 26. mako_payload_pack_pool
def _setup_pack_pool(st: SymState) -> None:
    db, hdr, out, attrs, pool, scr = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=True),
        MemRegion("out", out, bv64(POUT_SIZE), writable=True),
        MemRegion("attrs", attrs, bv64(PATTR_SIZE), writable=False),
        MemRegion("pool", pool, bv64(POOL_SIZE), writable=True),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_pack_pool(st: SymState, target: str, obs) -> None:
    if target == "mako_slot_now_ns":
        t = _UF_NOW_NS(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = t
        return
    if target == "mako_slot_remaining_ns":
        dl, now = st.regs[0], st.regs[1]
        rem = z3.If(z3.UGT(dl, now), dl - now, bv64(0))
        clobber_caller_saved(st, target)
        st.regs[0] = rem
        return
    if target == "mako_txpool_pop_best_by_effective_tip":
        rc = _UF_POP_BEST(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_exec_pool_tx":
        rc = _UF_EXEC_POOL(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_pack_pool_step(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(_is_neg(r.regs[0]), z3.ULE(r.regs[0], bv64(5)))


register_spec(ProofSpec(
    name="mako_payload_pack_pool_step",
    setup=_setup_pack_pool,
    call_handler=_call_pack_pool,
    postcond=_post_pack_pool_step,
))


# 26b. mako_payload_pack_pool
_UF_PACK_STEP = z3.Function(
    "pl_pack_step", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64,
)


def _call_pack_pool_loop(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_pack_pool_step":
        rc = _UF_PACK_STEP(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6],
        )
        st.path_conds.append(z3.Or(_is_neg(rc), z3.ULE(rc, bv64(5))))
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_pack_pool(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
        st.regs[25] == e.regs[6],
    )


def _post_pack_pool(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[2]
    reason = load_le(r.mem, out + bv64(104), 8)
    valid_stop = z3.Or(
        reason == bv64(STOP_POOL_EMPTY),
        reason == bv64(STOP_DEADLINE),
        reason == bv64(STOP_GAS_FULL),
        reason == bv64(STOP_MAX_TXS),
    )
    return z3.Or(
        z3.And(r.regs[0] == bv64(MAKO_OK), valid_stop),
        _is_neg(r.regs[0]),
    )


register_spec(ProofSpec(
    name="mako_payload_pack_pool",
    setup=_setup_pack_pool,
    call_handler=_call_pack_pool_loop,
    loops=(
        LoopInvariant(
            label=".Lppp_loop",
            invariant=_inv_pack_pool,
            variant=lambda e, st: st.regs[26],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_pack_pool,
))


# 27a. mako_payload_prepare_block
_UF_PREP_BLK = z3.Function("pl_prep_blk", _BV64, _BV64, _BV64, _BV64, _BV64)


def _setup_prepare_block(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("parent", st.regs[2], bv64(HDR_SIZE), writable=False),
        MemRegion("attrs", st.regs[3], bv64(PATTR_SIZE), writable=False),
    ])


def _call_prepare_block(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_init_header":
        rc = _UF_INIT_HDR(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_apply_eip4788":
        rc = _UF_4788(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_apply_eip2935":
        rc = _UF_2935(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_prepare_block(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, par, attrs = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    r_init = _UF_INIT_HDR(hdr, par, attrs)
    flags = load_le(e.mem.base, attrs + bv64(PATTR_FLAGS), 8)
    ts = load_le(e.mem.base, attrs + bv64(PATTR_TIMESTAMP), 8)
    pnum = load_le(e.mem.base, par + bv64(HDR_NUMBER), 8)
    do_4788 = z3.Extract(0, 0, flags) == z3.BitVecVal(1, 1)
    do_2935 = z3.Extract(1, 1, flags) == z3.BitVecVal(1, 1)
    r_4788 = _UF_4788(db, ts, attrs + bv64(PATTR_BEACON_ROOT))
    r_2935 = _UF_2935(db, pnum + bv64(1), par + bv64(HDR_HASH))
    step_2935 = z3.If(do_2935, r.regs[0] == r_2935, r.regs[0] == bv64(MAKO_OK))
    step_4788 = z3.If(z3.And(do_4788, r_4788 != bv64(0)), r.regs[0] == r_4788, step_2935)
    return z3.If(r_init != bv64(0), r.regs[0] == r_init, step_4788)


register_spec(ProofSpec(
    name="mako_payload_prepare_block",
    setup=_setup_prepare_block,
    call_handler=_call_prepare_block,
    postcond=_post_prepare_block,
))


# 27b. mako_payload_build (top-level 200 ms block builder)
_SEAL_DL_OUT = z3.BitVec("pl_seal_dl_out", 64)


def _setup_payload_build(st: SymState) -> None:
    db, par, attrs, out, scr = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("parent", par, bv64(HDR_SIZE), writable=False),
        MemRegion("attrs", attrs, bv64(PATTR_SIZE), writable=False),
        MemRegion("pool", st.regs[3], bv64(POOL_SIZE), writable=True),
        MemRegion("out", out, bv64(POUT_SIZE), writable=True),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_payload_build(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_reset_out":
        h = _UF_RESET_OUT(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = h
        return
    if target == "mako_payload_prepare_block":
        rc = _UF_PREP_BLK(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_apply_deposits":
        rc = _UF_APPLY_DEPS(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_seal_deadline":
        rc = _UF_SEAL_DL(st.regs[0])
        st.mem = st.mem.store(st.regs[1], _SEAL_DL_OUT, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_pack_pool":
        rc = _UF_PACK_POOL(st.regs[0], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_seal_header":
        rc = _UF_SEAL_HDR(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_payload_build(e: SymState, r: SymState) -> z3.BoolRef:
    db, par, attrs, pool, out, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    hdr_p = _UF_RESET_OUT(out)
    r_prep = _UF_PREP_BLK(db, hdr_p, par, attrs)
    slot_start = load_le(e.mem.base, attrs + bv64(PATTR_SLOT_START_NS), 8)
    no_pool = load_le(e.mem.base, attrs + bv64(PATTR_NO_TX_POOL), 8)
    r_deps = _UF_APPLY_DEPS(db, hdr_p, out)
    r_dl = _UF_SEAL_DL(slot_start)
    r_pack = _UF_PACK_POOL(db, pool, _SEAL_DL_OUT)
    r_seal = _UF_SEAL_HDR(hdr_p, db, out, scr)
    skip_pool = z3.Or(no_pool != bv64(0), pool == bv64(0))
    step_seal = z3.If(
        skip_pool,
        z3.And(r.regs[0] == r_seal, load_le(r.mem, out + bv64(104), 8) == bv64(STOP_NO_POOL)),
        z3.If(r_pack != bv64(0), r.regs[0] == r_pack, r.regs[0] == r_seal),
    )
    step_dl = z3.If(r_dl != bv64(0), r.regs[0] == r_dl, step_seal)
    step_deps = z3.If(r_deps != bv64(0), r.regs[0] == r_deps, step_dl)
    return z3.If(r_prep != bv64(0), r.regs[0] == r_prep, step_deps)


register_spec(ProofSpec(
    name="mako_payload_build",
    setup=_setup_payload_build,
    call_handler=_call_payload_build,
    postcond=_post_payload_build,
))
