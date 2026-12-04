"""100% formal machine-code proofs for src/execution/node/executor.S (Base L2 block executor)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

# Error & block validation codes (include/mako/errno.inc, src/execution/node/node.inc).
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_UNDERFLOW = -3
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_CRYPTO = -15
MAKO_ERR_FULL = -14

BLK_VALID = 0
BLK_ERR_PARENT_HASH = 1
BLK_ERR_NUMBER = 2
BLK_ERR_TIMESTAMP = 3
BLK_ERR_OMMERS = 4
BLK_ERR_DIFFICULTY = 5
BLK_ERR_NONCE = 6
BLK_ERR_GAS_LIMIT = 7
BLK_ERR_GAS_USED = 8
BLK_ERR_EXTRA_LEN = 9
BLK_ERR_BASE_FEE = 10
BLK_ERR_DEPOSIT_ORDER = 11
BLK_ERR_TX_EXEC = 12
BLK_ERR_GAS_MISMATCH = 13
BLK_ERR_BLOOM_MISMATCH = 14
BLK_ERR_TXS_ROOT = 15
BLK_ERR_RCPTS_ROOT = 16
BLK_ERR_STATE_ROOT = 17
BLK_ERR_BLOCK_HASH = 18
BLK_ERR_DA_FOOTPRINT = 19

BLK_MAX_EXTRA_DATA = 32
U64_MAX = 0xFFFFFFFFFFFFFFFF
TX_TYPE_LEGACY = 0
TX_TYPE_EIP2930 = 1
TX_TYPE_DEPOSIT = 0x7E
UPG_REGOLITH = 1
UPG_CANYON = 2
UPG_ISTHMUS = 8
TXPOOL_STATE_PENDING = 1

# Canonical struct sizes & offsets.
DB_SIZE = 160
HDR_SIZE = 720
HDR_FLAGS = 0
HDR_NUMBER = 8
HDR_GAS_LIMIT = 16
HDR_GAS_USED = 24
HDR_TIMESTAMP = 32
HDR_BASE_FEE = 40
HDR_BLOB_GAS_USED = 48
HDR_NONCE = 64
HDR_EXTRA_DATA = 96
HDR_PARENT_HASH = 112
HDR_OMMERS_HASH = 144
HDR_STATE_ROOT = 176
HDR_TXS_ROOT = 208
HDR_RECEIPTS_ROOT = 240
HDR_DIFFICULTY = 304
HDR_BEACON_ROOT = 368
HDR_BLOOM = 432
HDR_HASH = 688

TX_SIZE = 384
TX_TYPE = 0
TX_FLAGS = 8
TX_NONCE = 24
TX_GAS_LIMIT = 32
TX_MAX_FEE = 40
TX_MAX_PRIO_FEE = 48
TX_FROM = 112
TX_V = 64
TX_SIG_R = 200
TX_SIG_S = 232
TX_INPUT = 264

RCPT_SIZE = 320
RCPT_BLOOM = 64
SLICE_SIZE = 16
PTX_SIZE = 64
PTX_NONCE = 0
PTX_MAX_FEE = 8
PTX_MAX_PRIO = 16
PTX_GAS_LIMIT = 24
PTX_TX_ID = 32
PTX_STATE = 60
PFEE_SIZE = 32
PFEE_L1 = 0
PFEE_OP_LIMIT = 8
PFEE_OP_USED = 16
PFEE_DA_FOOTPRINT = 24
PSCR_SIZE = 80
PSCR_TRIE_BLD = 0
PSCR_SR_SCR = 8
PSCR_HDR_RLP_BUF = 16
PSCR_HDR_RLP_CAP = 24
PSCR_RLP_TMP_BUF = 32
PSCR_RLP_TMP_CAP = 40
PSCR_FLZ_HTAB = 56

BCFG_SIZE = 64
BCFG_UPG_ID = 0
BCFG_CHAIN_ID = 8
BCFG_BF_MODE = 16
BCFG_FLAGS = 24
BCFG_L1_FEE_PARAMS = 32
BCFG_SENDERS = 40
BCFG_MAX_BLOCK_BYTES = 48
BCFG_EVM_ARENA = 56

BOUT_SIZE = 528
BOUT_ERR_CODE = 0
BOUT_ERR_TX_IDX = 8
BOUT_TX_COUNT = 16
BOUT_DEP_COUNT = 24
BOUT_USER_TX_COUNT = 32
BOUT_CUM_GAS = 40
BOUT_CUM_BYTES = 48
BOUT_CUM_DA_FOOTPRINT = 56
BOUT_HDR_RLP_LEN = 64
BOUT_RCPT_ARENA_USED = 72
BOUT_RCPT_SLICES = 80
BOUT_RCPT_ARENA = 88
BOUT_RCPT_ARENA_CAP = 96
BOUT_TX_CAP = 104
BOUT_TXS_ROOT = 112
BOUT_RCPTS_ROOT = 144
BOUT_STATE_ROOT = 176
BOUT_BLOCK_HASH = 208
BOUT_TOTAL_PRIO_FEES = 240
BOUT_TOTAL_BASE_FEES = 248
BOUT_TOTAL_L1_FEES = 256
BOUT_TOTAL_OP_FEES = 264
BOUT_BLOOM = 272

# Uninterpreted compositional summaries for verified cross-module & intra-module helpers.
_BV64 = z3.BitVecSort(64)
_UF_RCPT_ENC = z3.Function("nd_rcpt_enc", _BV64, _BV64, _BV64, _BV64)
_UF_B256_EQ = z3.Function("nd_b256_eq", _BV64, _BV64, _BV64)
_UF_BYTES_EQ = z3.Function("nd_bytes_eq", _BV64, _BV64, _BV64, _BV64)
_UF_EMPTY_OMMERS = z3.Function("nd_empty_ommers", _BV64, _BV64)
_UF_B256_ZERO = z3.Function("nd_b256_zero", _BV64, _BV64)
_UF_NEXT_BF_RC = z3.Function("nd_next_bf_rc", _BV64, _BV64, _BV64, _BV64)
_UF_NEXT_BF_VAL = z3.Function("nd_next_bf_val", _BV64, _BV64, _BV64, _BV64)
_UF_VH_CORE = z3.Function("nd_vh_core", _BV64, _BV64, _BV64)
_UF_VH_GAS = z3.Function("nd_vh_gas", _BV64, _BV64, _BV64, _BV64)
_UF_VH_ALL = z3.Function("nd_vh_all", _BV64, _BV64, _BV64, _BV64)
_UF_EIP4788 = z3.Function("nd_eip4788", _BV64, _BV64, _BV64, _BV64)
_UF_EIP2935 = z3.Function("nd_eip2935", _BV64, _BV64, _BV64, _BV64)
_UF_SYSCALLS = z3.Function("nd_syscalls", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_RECID = z3.Function("nd_recid", _BV64, _BV64, _BV64, _BV64)
_UF_SIGHASH = z3.Function("nd_sighash", _BV64, _BV64, _BV64, _BV64)
_UF_ECREC = z3.Function("nd_ecrec", _BV64, _BV64, _BV64, _BV64)
_UF_RECOVER = z3.Function("nd_recover", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_RESOLVE = z3.Function("nd_resolve", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_L1_FEE = z3.Function("nd_l1_fee", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_OP_FEE = z3.Function("nd_op_fee", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_FLZ_LEN = z3.Function("nd_flz_len", _BV64, _BV64, _BV64, _BV64)
_UF_DA_SCALAR = z3.Function("nd_da_scalar", _BV64, _BV64)
_UF_JOVIAN_DA = z3.Function("nd_jovian_da", _BV64, _BV64, _BV64)
_UF_REC_RCPT = z3.Function("nd_rec_rcpt", _BV64, _BV64, _BV64, _BV64)
_UF_EMIT_DEP = z3.Function("nd_emit_dep", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_TX_DEC = z3.Function("nd_tx_dec", _BV64, _BV64, _BV64, _BV64)
_UF_RUN_DEP = z3.Function("nd_run_dep", _BV64, _BV64, _BV64, _BV64)
_UF_FIND_ACC = z3.Function("nd_find_acc", _BV64, _BV64, _BV64)
_UF_READ_NONCE = z3.Function("nd_read_nonce", _BV64, _BV64, _BV64)
_UF_INTRINSIC = z3.Function("nd_intrinsic", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_CHECK_PRE = z3.Function("nd_check_pre", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_CHECK_NG = z3.Function("nd_check_ng", _BV64, _BV64, _BV64, _BV64)
_UF_APPLY_FEES = z3.Function("nd_apply_fees", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_ACCT_NORM = z3.Function("nd_acct_norm", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_DETECT = z3.Function("nd_detect", _BV64, _BV64, _BV64)
_UF_EXEC_DEP = z3.Function("nd_exec_dep", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_EXEC_NORM = z3.Function("nd_exec_norm", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_EXEC_ONE = z3.Function("nd_exec_one", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_EXEC_ALL = z3.Function("nd_exec_all", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_ORD_ROOT = z3.Function("nd_ord_root", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_STATE_ROOT = z3.Function("nd_state_root", _BV64, _BV64, _BV64, _BV64)
_UF_HDR_ENC = z3.Function("nd_hdr_enc", _BV64, _BV64, _BV64, _BV64)
_UF_COMP_COMM = z3.Function("nd_comp_comm", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_VER_COMM = z3.Function("nd_ver_comm", _BV64, _BV64, _BV64, _BV64)


def _is_neg(x: z3.BitVecRef) -> z3.BoolRef:
    return z3.Extract(63, 63, x) == z3.BitVecVal(1, 1)


def _disj_c(a: z3.BitVecRef, sa: int, b: z3.BitVecRef, sb: int) -> z3.BoolRef:
    va, vb = bv64(sa), bv64(sb)
    return z3.And(
        z3.UGE(a + va, a),
        z3.UGE(b + vb, b),
        z3.Or(z3.ULE(a + va, b), z3.ULE(b + vb, a)),
    )


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(U64_MAX), s)


def _sat_mul(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    p = z3.ZeroExt(64, a) * z3.ZeroExt(64, b)
    hi = z3.Extract(127, 64, p)
    lo = z3.Extract(63, 0, p)
    return z3.If(hi != bv64(0), bv64(U64_MAX), lo)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...],
) -> List[z3.BoolRef]:
    out: List[z3.BoolRef] = [
        st.sp == e.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        out.append(load_le(st.mem, st.sp + bv64(16 + i * 8), 8) == e.regs[r])
    return out


# ===========================================================================
# 1. mako_block_set_err
# ===========================================================================

def _setup_set_err(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[0], bv64(BOUT_SIZE), writable=True))


def _post_set_err(e: SymState, r: SymState) -> z3.BoolRef:
    out, code, idx = e.regs[0], e.regs[1], e.regs[2]
    exp_rc = z3.If(code == bv64(BLK_VALID), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
    return z3.And(
        r.regs[0] == exp_rc,
        load_le(r.mem, out + bv64(BOUT_ERR_CODE), 8) == code,
        load_le(r.mem, out + bv64(BOUT_ERR_TX_IDX), 8) == idx,
    )


register_spec(ProofSpec(
    name="mako_block_set_err",
    setup=_setup_set_err,
    postcond=_post_set_err,
))


# ===========================================================================
# 2. mako_block_reset_out
# ===========================================================================

def _setup_reset_out(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[0], bv64(BOUT_SIZE), writable=True))


def _call_reset_out(st: SymState, target: str, obs) -> None:
    if target == "mako_bloom_zero":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_reset_out(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[0]
    offs = (
        BOUT_ERR_CODE, BOUT_ERR_TX_IDX, BOUT_TX_COUNT, BOUT_DEP_COUNT,
        BOUT_USER_TX_COUNT, BOUT_CUM_GAS, BOUT_CUM_BYTES, BOUT_CUM_DA_FOOTPRINT,
        BOUT_HDR_RLP_LEN, BOUT_RCPT_ARENA_USED, BOUT_TOTAL_PRIO_FEES,
        BOUT_TOTAL_BASE_FEES, BOUT_TOTAL_L1_FEES, BOUT_TOTAL_OP_FEES,
    )
    return z3.And(
        *[load_le(r.mem, out + bv64(o), 8) == bv64(0) for o in offs],
        load_le(r.mem, out + bv64(BOUT_RCPT_SLICES), 8)
        == load_le(e.mem, out + bv64(BOUT_RCPT_SLICES), 8),
        load_le(r.mem, out + bv64(BOUT_TX_CAP), 8)
        == load_le(e.mem, out + bv64(BOUT_TX_CAP), 8),
    )


register_spec(ProofSpec(
    name="mako_block_reset_out",
    setup=_setup_reset_out,
    call_handler=_call_reset_out,
    postcond=_post_reset_out,
))


# ===========================================================================
# 3. mako_block_record_receipt
# ===========================================================================

def _setup_record_rcpt(st: SymState) -> None:
    out, rcpt, scr = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("rcpt", rcpt, bv64(RCPT_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj_c(out, BOUT_SIZE, rcpt, RCPT_SIZE),
        _disj_c(out, BOUT_SIZE, scr, PSCR_SIZE),
    ])


def _call_record_rcpt(st: SymState, target: str, obs) -> None:
    if target == "mako_receipt_encode":
        rc = _UF_RCPT_ENC(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target in ("mako_bloom_or", "mako_payload_write_slice"):
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_record_rcpt(e: SymState, r: SymState) -> z3.BoolRef:
    out, rcpt = e.regs[0], e.regs[1]
    acap = load_le(e.mem, out + bv64(BOUT_RCPT_ARENA_CAP), 8)
    tcap = load_le(e.mem, out + bv64(BOUT_TX_CAP), 8)
    cnt = load_le(e.mem, out + bv64(BOUT_TX_COUNT), 8)
    used = load_le(e.mem, out + bv64(BOUT_RCPT_ARENA_USED), 8)
    arena = load_le(e.mem, out + bv64(BOUT_RCPT_ARENA), 8)
    rlen = _UF_RCPT_ENC(arena + used, acap - used, rcpt)
    ok = z3.And(z3.ULT(cnt, tcap), z3.ULE(used, acap), z3.Not(_is_neg(rlen)))
    exp_rc = z3.If(
        z3.UGE(cnt, tcap), bv64(MAKO_ERR_FULL),
        z3.If(z3.UGT(used, acap), bv64(MAKO_ERR_BOUNDS),
              z3.If(_is_neg(rlen), rlen, bv64(MAKO_OK))),
    )
    return z3.And(
        r.regs[0] == exp_rc,
        z3.Implies(ok, z3.And(
            load_le(r.mem, out + bv64(BOUT_TX_COUNT), 8) == cnt + bv64(1),
            load_le(r.mem, out + bv64(BOUT_RCPT_ARENA_USED), 8) == used + rlen,
        )),
        z3.Implies(z3.Not(ok), z3.And(
            load_le(r.mem, out + bv64(BOUT_TX_COUNT), 8) == cnt,
            load_le(r.mem, out + bv64(BOUT_RCPT_ARENA_USED), 8) == used,
        )),
    )


register_spec(ProofSpec(
    name="mako_block_record_receipt",
    setup=_setup_record_rcpt,
    call_handler=_call_record_rcpt,
    postcond=_post_record_rcpt,
))


# ===========================================================================
# 4. mako_block_validate_header_core
# ===========================================================================

def _setup_vh_core(st: SymState) -> None:
    parent, hdr = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("parent", parent, bv64(HDR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
    ])


def _call_vh_core(st: SymState, target: str, obs) -> None:
    if target == "mako_b256_eq":
        v = _UF_B256_EQ(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(v != bv64(0), bv64(1), bv64(0))
        return
    if target == "mako_is_empty_ommers_hash":
        v = _UF_EMPTY_OMMERS(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(v != bv64(0), bv64(1), bv64(0))
        return
    if target == "mako_b256_is_zero":
        v = _UF_B256_ZERO(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(v != bv64(0), bv64(1), bv64(0))
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_vh_core(e: SymState, r: SymState) -> z3.BoolRef:
    parent, hdr = e.regs[0], e.regs[1]
    ph_ok = _UF_B256_EQ(hdr + bv64(HDR_PARENT_HASH), parent + bv64(HDR_HASH)) != bv64(0)
    pnum = load_le(e.mem, parent + bv64(HDR_NUMBER), 8)
    hnum = load_le(e.mem, hdr + bv64(HDR_NUMBER), 8)
    num_ok = z3.And(z3.ULT(pnum, bv64(U64_MAX)), hnum == pnum + bv64(1))
    pts = load_le(e.mem, parent + bv64(HDR_TIMESTAMP), 8)
    hts = load_le(e.mem, hdr + bv64(HDR_TIMESTAMP), 8)
    ts_ok = z3.UGE(hts, pts)
    omm_ok = _UF_EMPTY_OMMERS(hdr + bv64(HDR_OMMERS_HASH)) != bv64(0)
    diff_ok = _UF_B256_ZERO(hdr + bv64(HDR_DIFFICULTY)) != bv64(0)
    nonce_ok = load_le(e.mem, hdr + bv64(HDR_NONCE), 8) == bv64(0)
    exp = z3.If(
        z3.Not(ph_ok), bv64(BLK_ERR_PARENT_HASH),
        z3.If(z3.Not(num_ok), bv64(BLK_ERR_NUMBER),
              z3.If(z3.Not(ts_ok), bv64(BLK_ERR_TIMESTAMP),
                    z3.If(z3.Not(omm_ok), bv64(BLK_ERR_OMMERS),
                          z3.If(z3.Not(diff_ok), bv64(BLK_ERR_DIFFICULTY),
                                z3.If(z3.Not(nonce_ok), bv64(BLK_ERR_NONCE),
                                      bv64(BLK_VALID)))))),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_block_validate_header_core",
    setup=_setup_vh_core,
    call_handler=_call_vh_core,
    postcond=_post_vh_core,
))


# ===========================================================================
# 5. mako_block_validate_header_gas
# ===========================================================================

def _setup_vh_gas(st: SymState) -> None:
    parent, hdr, cfg = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("parent", parent, bv64(HDR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
    ])


def _call_vh_gas(st: SymState, target: str, obs) -> None:
    if target == "mako_chainspec_next_base_fee":
        ctx_ptr, extra_ptr, extra_len, out_bf = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3],
        )
        rc = _UF_NEXT_BF_RC(ctx_ptr, extra_ptr, extra_len)
        val = _UF_NEXT_BF_VAL(ctx_ptr, extra_ptr, extra_len)
        st.mem = st.mem.store(out_bf, val, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_vh_gas(e: SymState, r: SymState) -> z3.BoolRef:
    parent, hdr, cfg = e.regs[0], e.regs[1], e.regs[2]
    gl = load_le(e.mem, hdr + bv64(HDR_GAS_LIMIT), 8)
    gu = load_le(e.mem, hdr + bv64(HDR_GAS_USED), 8)
    ex_len = load_le(e.mem, hdr + bv64(HDR_EXTRA_DATA + 8), 8)
    hflags = load_le(e.mem, hdr + bv64(HDR_FLAGS), 8)
    cflags = load_le(e.mem, cfg + bv64(BCFG_FLAGS), 8)
    has_bf = z3.Extract(0, 0, hflags) == z3.BitVecVal(1, 1)
    skip_bf = z3.Extract(5, 5, cflags) == z3.BitVecVal(1, 1)
    ctx_ptr = e.sp - bv64(112) + bv64(32)
    ex_ptr = load_le(e.mem, parent + bv64(HDR_EXTRA_DATA), 8)
    pex_len = load_le(e.mem, parent + bv64(HDR_EXTRA_DATA + 8), 8)
    bf_rc = _UF_NEXT_BF_RC(ctx_ptr, ex_ptr, pex_len)
    bf_val = _UF_NEXT_BF_VAL(ctx_ptr, ex_ptr, pex_len)
    hbf = load_le(e.mem, hdr + bv64(HDR_BASE_FEE), 8)
    bf_ok = z3.And(bf_rc == bv64(0), bf_val == hbf)
    exp = z3.If(
        gl == bv64(0), bv64(BLK_ERR_GAS_LIMIT),
        z3.If(z3.UGT(gu, gl), bv64(BLK_ERR_GAS_USED),
              z3.If(z3.UGT(ex_len, bv64(BLK_MAX_EXTRA_DATA)), bv64(BLK_ERR_EXTRA_LEN),
                    z3.If(z3.Not(has_bf), bv64(BLK_ERR_BASE_FEE),
                          z3.If(skip_bf, bv64(BLK_VALID),
                                z3.If(bf_ok, bv64(BLK_VALID), bv64(BLK_ERR_BASE_FEE)))))),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_block_validate_header_gas",
    setup=_setup_vh_gas,
    call_handler=_call_vh_gas,
    postcond=_post_vh_gas,
))


# ===========================================================================
# 6. mako_block_validate_header
# ===========================================================================

def _call_vh(st: SymState, target: str, obs) -> None:
    if target == "mako_block_validate_header_core":
        rc = _UF_VH_CORE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_validate_header_gas":
        rc = _UF_VH_GAS(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_vh(e: SymState, r: SymState) -> z3.BoolRef:
    c = _UF_VH_CORE(e.regs[0], e.regs[1])
    g = _UF_VH_GAS(e.regs[0], e.regs[1], e.regs[2])
    return r.regs[0] == z3.If(c != bv64(0), c, g)


register_spec(ProofSpec(
    name="mako_block_validate_header",
    setup=_setup_vh_gas,
    call_handler=_call_vh,
    postcond=_post_vh,
))


# ===========================================================================
# 7. mako_block_apply_sys_calls
# ===========================================================================

def _setup_sys_calls(st: SymState) -> None:
    db, parent, hdr, cfg = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("parent", parent, bv64(HDR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
    ])


def _call_sys_calls(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_apply_eip4788":
        rc = _UF_EIP4788(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_apply_eip2935":
        rc = _UF_EIP2935(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_sys_calls(e: SymState, r: SymState) -> z3.BoolRef:
    db, parent, hdr, cfg = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    flags = load_le(e.mem, cfg + bv64(BCFG_FLAGS), 8)
    f4788 = z3.Extract(0, 0, flags) == z3.BitVecVal(1, 1)
    f2935 = z3.Extract(1, 1, flags) == z3.BitVecVal(1, 1)
    r4788 = _UF_EIP4788(
        db, load_le(e.mem, hdr + bv64(HDR_TIMESTAMP), 8), hdr + bv64(HDR_BEACON_ROOT),
    )
    r2935 = _UF_EIP2935(db, load_le(e.mem, hdr + bv64(HDR_NUMBER), 8), parent + bv64(HDR_HASH))
    after4788 = z3.If(f2935, r2935, bv64(MAKO_OK))
    exp = z3.If(f4788, z3.If(r4788 != bv64(0), r4788, after4788), after4788)
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_block_apply_sys_calls",
    setup=_setup_sys_calls,
    call_handler=_call_sys_calls,
    postcond=_post_sys_calls,
))


# ===========================================================================
# 8. mako_block_extract_recid
# ===========================================================================

def _post_extract_recid(e: SymState, r: SymState) -> z3.BoolRef:
    tx_type, v, cid = e.regs[0], e.regs[1], e.regs[2]
    typed_res = z3.If(z3.ULE(v, bv64(1)), v, bv64(MAKO_ERR_CRYPTO))
    pre155 = z3.Or(v == bv64(27), v == bv64(28))
    v35 = v - bv64(35)
    v_cid = z3.LShR(v35, 1)
    cid_ok = z3.Or(cid == bv64(0), v_cid == cid)
    eip155_res = z3.If(
        z3.ULT(v, bv64(35)), bv64(MAKO_ERR_CRYPTO),
        z3.If(cid_ok, v35 & bv64(1), bv64(MAKO_ERR_CRYPTO)),
    )
    legacy_res = z3.If(pre155, v - bv64(27), eip155_res)
    exp = z3.If(tx_type == bv64(TX_TYPE_LEGACY), legacy_res, typed_res)
    return z3.And(
        r.regs[0] == exp,
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
    )


register_spec(ProofSpec(
    name="mako_block_extract_recid",
    postcond=_post_extract_recid,
))


# ===========================================================================
# 9. mako_block_recover_sender
# ===========================================================================

def _setup_recover_sender(st: SymState) -> None:
    out20, tx, scr = st.regs[0], st.regs[1], st.regs[3]
    st.regions.extend([
        MemRegion("out20", out20, bv64(20), writable=True),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_recover_sender(st: SymState, target: str, obs) -> None:
    if target == "mako_block_extract_recid":
        rc = _UF_RECID(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_tx_signing_hash":
        rc = _UF_SIGHASH(st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_u256_to_be":
        clobber_caller_saved(st, target)
        return
    if target == "mako_secp_ecrecover_raw":
        ok = _UF_ECREC(st.regs[0], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(ok != bv64(0), bv64(1), bv64(0))
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_recover_sender(e: SymState, r: SymState) -> z3.BoolRef:
    out20, tx, cid, scr = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    recid = _UF_RECID(
        load_le(e.mem, tx + bv64(TX_TYPE), 8), load_le(e.mem, tx + bv64(TX_V), 8), cid,
    )
    tbuf = load_le(e.mem, scr + bv64(PSCR_RLP_TMP_BUF), 8)
    tcap = load_le(e.mem, scr + bv64(PSCR_RLP_TMP_CAP), 8)
    sh = _UF_SIGHASH(tx, tbuf, z3.LShR(tcap, 1))
    ec_ok = _UF_ECREC(out20, recid, bv64(1)) != bv64(0)
    exp = z3.If(
        _is_neg(recid), recid,
        z3.If(z3.ULT(tcap, bv64(256)), bv64(MAKO_ERR_BOUNDS),
              z3.If(sh != bv64(0), sh,
                    z3.If(ec_ok, bv64(MAKO_OK), bv64(MAKO_ERR_CRYPTO)))),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_block_recover_sender",
    stack_limit=384,
    setup=_setup_recover_sender,
    call_handler=_call_recover_sender,
    postcond=_post_recover_sender,
))


# ===========================================================================
# 10. mako_block_resolve_sender
# ===========================================================================

def _setup_resolve_sender(st: SymState) -> None:
    out20, tx, cfg, scr = st.regs[0], st.regs[1], st.regs[3], st.regs[4]
    st.regions.extend([
        MemRegion("out20", out20, bv64(20), writable=True),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_resolve_sender(st: SymState, target: str, obs) -> None:
    if target == "mako_db_copy20":
        clobber_caller_saved(st, target)
        return
    if target == "mako_block_recover_sender":
        rc = _UF_RECOVER(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_resolve_sender(e: SymState, r: SymState) -> z3.BoolRef:
    out20, tx, cfg, scr = e.regs[0], e.regs[1], e.regs[3], e.regs[4]
    flags = load_le(e.mem, cfg + bv64(BCFG_FLAGS), 8)
    senders = load_le(e.mem, cfg + bv64(BCFG_SENDERS), 8)
    cid = load_le(e.mem, cfg + bv64(BCFG_CHAIN_ID), 8)
    force_rec = z3.Extract(4, 4, flags) == z3.BitVecVal(1, 1)
    use_pre = z3.And(z3.Not(force_rec), senders != bv64(0))
    return r.regs[0] == z3.If(use_pre, bv64(MAKO_OK), _UF_RECOVER(out20, tx, cid, scr))


register_spec(ProofSpec(
    name="mako_block_resolve_sender",
    setup=_setup_resolve_sender,
    call_handler=_call_resolve_sender,
    postcond=_post_resolve_sender,
))


# ===========================================================================
# 11. mako_block_build_ptx
# ===========================================================================

def _setup_build_ptx(st: SymState) -> None:
    ptx, tx, sender = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("ptx", ptx, bv64(PTX_SIZE), writable=True),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("sender", sender, bv64(20), writable=False),
    ])
    st.path_conds.extend([
        _disj_c(ptx, PTX_SIZE, tx, TX_SIZE),
        _disj_c(ptx, PTX_SIZE, sender, 20),
    ])


def _call_build_ptx(st: SymState, target: str, obs) -> None:
    if target == "mako_db_copy20":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_build_ptx(e: SymState, r: SymState) -> z3.BoolRef:
    ptx, tx, tx_idx = e.regs[0], e.regs[1], e.regs[3]
    nonce = load_le(e.mem, tx + bv64(TX_NONCE), 8)
    mfee = load_le(e.mem, tx + bv64(TX_MAX_FEE), 8)
    mprio = load_le(e.mem, tx + bv64(TX_MAX_PRIO_FEE), 8)
    ttype = load_le(e.mem, tx + bv64(TX_TYPE), 8)
    glim = load_le(e.mem, tx + bv64(TX_GAS_LIMIT), 8)
    exp_prio = z3.If(z3.ULE(ttype, bv64(TX_TYPE_EIP2930)), mfee, mprio)
    return z3.And(
        load_le(r.mem, ptx + bv64(PTX_NONCE), 8) == nonce,
        load_le(r.mem, ptx + bv64(PTX_MAX_FEE), 8) == mfee,
        load_le(r.mem, ptx + bv64(PTX_MAX_PRIO), 8) == exp_prio,
        load_le(r.mem, ptx + bv64(PTX_GAS_LIMIT), 8) == glim,
        load_le(r.mem, ptx + bv64(PTX_TX_ID), 8) == tx_idx,
        load_le(r.mem, ptx + bv64(PTX_STATE), 4) == z3.BitVecVal(TXPOOL_STATE_PENDING, 32),
    )


register_spec(ProofSpec(
    name="mako_block_build_ptx",
    setup=_setup_build_ptx,
    call_handler=_call_build_ptx,
    postcond=_post_build_ptx,
))


# ===========================================================================
# 12. mako_block_calc_fees
# ===========================================================================

def _setup_calc_fees(st: SymState) -> None:
    cfg, scr, out_fees = st.regs[4], st.regs[5], st.regs[6]
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
        MemRegion("out_fees", out_fees, bv64(PFEE_SIZE), writable=True),
    ])
    st.path_conds.extend([
        _disj_c(out_fees, PFEE_SIZE, cfg, BCFG_SIZE),
        _disj_c(out_fees, PFEE_SIZE, scr, PSCR_SIZE),
    ])


def _call_calc_fees(st: SymState, target: str, obs) -> None:
    if target == "mako_l1_fee_calculate":
        v = _UF_L1_FEE(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    if target == "mako_l1_fee_operator":
        v = _UF_OP_FEE(st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    if target == "mako_flz_compress_len":
        v = _UF_FLZ_LEN(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    if target == "mako_payload_read_da_scalar":
        v = _UF_DA_SCALAR(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    if target == "mako_l1fee_jovian_da_footprint":
        v = _UF_JOVIAN_DA(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_calc_fees(e: SymState, r: SymState) -> z3.BoolRef:
    raw, rlen, glim, gused, cfg, scr, out = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    l1p = load_le(e.mem, cfg + bv64(BCFG_L1_FEE_PARAMS), 8)
    upg = load_le(e.mem, cfg + bv64(BCFG_UPG_ID), 8)
    flags = load_le(e.mem, cfg + bv64(BCFG_FLAGS), 8)
    htab = load_le(e.mem, scr + bv64(PSCR_FLZ_HTAB), 8)
    has_da = z3.Extract(2, 2, flags) == z3.BitVecVal(1, 1)
    flz = z3.If(htab == bv64(0), rlen, _UF_FLZ_LEN(raw, rlen, htab))
    da_val = z3.If(has_da, _UF_JOVIAN_DA(flz, _UF_DA_SCALAR(l1p)), bv64(0))
    l1_val = _UF_L1_FEE(raw, rlen, l1p, upg)
    opl_val = _UF_OP_FEE(raw, rlen, glim, l1p, upg)
    opu_val = _UF_OP_FEE(raw, rlen, gused, l1p, upg)
    return z3.And(
        load_le(r.mem, out + bv64(PFEE_L1), 8) == z3.If(l1p == bv64(0), bv64(0), l1_val),
        load_le(r.mem, out + bv64(PFEE_OP_LIMIT), 8) == z3.If(l1p == bv64(0), bv64(0), opl_val),
        load_le(r.mem, out + bv64(PFEE_OP_USED), 8) == z3.If(l1p == bv64(0), bv64(0), opu_val),
        load_le(r.mem, out + bv64(PFEE_DA_FOOTPRINT), 8) == z3.If(l1p == bv64(0), bv64(0), da_val),
    )


register_spec(ProofSpec(
    name="mako_block_calc_fees",
    setup=_setup_calc_fees,
    call_handler=_call_calc_fees,
    postcond=_post_calc_fees,
))


# ===========================================================================
# 13. mako_block_emit_deposit_rcpt
# ===========================================================================

def _setup_emit_dep_rcpt(st: SymState) -> None:
    out, scr = st.regs[0], st.regs[5]
    st.regions.extend([
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_emit_dep_rcpt(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_zero":
        clobber_caller_saved(st, target)
        return
    if target == "mako_block_record_receipt":
        rc = _UF_REC_RCPT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_emit_dep_rcpt(e: SymState, r: SymState) -> z3.BoolRef:
    out, scr = e.regs[0], e.regs[5]
    rcpt_ptr = e.sp - bv64(400) + bv64(80)
    return r.regs[0] == _UF_REC_RCPT(out, rcpt_ptr, scr)


register_spec(ProofSpec(
    name="mako_block_emit_deposit_rcpt",
    stack_limit=640,
    setup=_setup_emit_dep_rcpt,
    call_handler=_call_emit_dep_rcpt,
    postcond=_post_emit_dep_rcpt,
))


# ===========================================================================
# 14. mako_block_exec_deposit
# ===========================================================================

_BED_TX_TYPE = z3.BitVec("bed_tx_type", 64)
_BED_TX_FLAGS = z3.BitVec("bed_tx_flags", 64)
_BED_TX_GLIM = z3.BitVec("bed_tx_glim", 64)
_BED_GAS_USED = z3.BitVec("bed_gas_used", 64)
_BED_OLD_NONCE = z3.BitVec("bed_old_nonce", 64)
_UF_BLK_DEP_EVM = z3.Function(
    "nd_blk_dep_evm", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64,
)


def _setup_exec_deposit(st: SymState) -> None:
    db, hdr, out, cfg, raw_sl, scr = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("raw_sl", raw_sl, bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj_c(out, BOUT_SIZE, hdr, HDR_SIZE),
        _disj_c(out, BOUT_SIZE, cfg, BCFG_SIZE),
        _disj_c(out, BOUT_SIZE, raw_sl, SLICE_SIZE),
        _disj_c(out, BOUT_SIZE, scr, PSCR_SIZE),
    ])


def _call_exec_deposit(st: SymState, target: str, obs) -> None:
    if target == "mako_tx_decode":
        tx_ptr, rptr, rlen = st.regs[0], st.regs[1], st.regs[2]
        rc = _UF_TX_DEC(tx_ptr, rptr, rlen)
        st.mem = st.mem.store(tx_ptr + bv64(TX_TYPE), _BED_TX_TYPE, 8)
        st.mem = st.mem.store(tx_ptr + bv64(TX_FLAGS), _BED_TX_FLAGS, 8)
        st.mem = st.mem.store(tx_ptr + bv64(TX_GAS_LIMIT), _BED_TX_GLIM, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_exec_deposit_evm":
        rc = _UF_BLK_DEP_EVM(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[5], st.regs[6],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_run_deposit_state":
        rc = _UF_RUN_DEP(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[3], _BED_GAS_USED, 8)
        st.mem = st.mem.store(st.regs[4], _BED_OLD_NONCE, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_emit_deposit_rcpt":
        rc = _UF_EMIT_DEP(st.regs[0], st.regs[1], st.regs[2], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_deposit(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, cfg, raw_sl, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    tx_ptr = e.sp - bv64(480) + bv64(96)
    rptr = load_le(e.mem, raw_sl, 8)
    rlen = load_le(e.mem, raw_sl + bv64(8), 8)
    dec_rc = _UF_TX_DEC(tx_ptr, rptr, rlen)
    glim = load_le(e.mem, hdr + bv64(HDR_GAS_LIMIT), 8)
    cgas = load_le(e.mem, out + bv64(BOUT_CUM_GAS), 8)
    cbytes = load_le(e.mem, out + bv64(BOUT_CUM_BYTES), 8)
    dcnt = load_le(e.mem, out + bv64(BOUT_DEP_COUNT), 8)
    upg = load_le(e.mem, cfg + bv64(BCFG_UPG_ID), 8)
    arena = load_le(e.mem, cfg + bv64(BCFG_EVM_ARENA), 8)
    gas_ok = z3.And(z3.UGE(glim, cgas), z3.ULE(_BED_TX_GLIM, glim - cgas))
    evm_rc = _UF_BLK_DEP_EVM(db, hdr, out, cfg, rlen, scr)
    use_legacy = z3.Or(arena == bv64(0), evm_rc == bv64(1))
    run_rc = _UF_RUN_DEP(db, tx_ptr, upg)
    emit_rc = _UF_EMIT_DEP(out, run_rc, _BED_OLD_NONCE, upg)
    ran_leg = z3.And(
        dec_rc == bv64(0),
        _BED_TX_TYPE == bv64(TX_TYPE_DEPOSIT),
        gas_ok,
        use_legacy,
        z3.Not(_is_neg(run_rc)),
    )
    leg_rc = z3.If(_is_neg(run_rc), run_rc, emit_rc)
    exec_rc = z3.If(use_legacy, leg_rc, evm_rc)
    exp = z3.If(
        dec_rc != bv64(0), dec_rc,
        z3.If(_BED_TX_TYPE != bv64(TX_TYPE_DEPOSIT), bv64(MAKO_ERR_INVALID),
              z3.If(z3.Not(gas_ok), bv64(MAKO_ERR_OUT_OF_GAS), exec_rc)),
    )
    return z3.And(
        r.regs[0] == exp,
        z3.Implies(ran_leg, z3.And(
            load_le(r.mem, out + bv64(BOUT_CUM_GAS), 8) == cgas + _BED_GAS_USED,
            load_le(r.mem, out + bv64(BOUT_CUM_BYTES), 8) == cbytes + rlen,
            load_le(r.mem, out + bv64(BOUT_DEP_COUNT), 8) == dcnt + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_block_exec_deposit",
    stack_limit=768,
    setup=_setup_exec_deposit,
    call_handler=_call_exec_deposit,
    postcond=_post_exec_deposit,
))


# ===========================================================================
# 15. mako_block_check_normal_pre
# ===========================================================================

def _setup_check_normal_pre(st: SymState) -> None:
    hdr, out, tx, cfg, out_tip = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[5]
    st.regions.extend([
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=False),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("out_tip", out_tip, bv64(8), writable=True),
    ])


def _post_check_normal_pre(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, out, tx, cfg, rlen, out_tip = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    ttype = load_le(e.mem, tx + bv64(TX_TYPE), 8)
    hgl = load_le(e.mem, hdr + bv64(HDR_GAS_LIMIT), 8)
    cgas = load_le(e.mem, out + bv64(BOUT_CUM_GAS), 8)
    tgl = load_le(e.mem, tx + bv64(TX_GAS_LIMIT), 8)
    gas_ok = z3.And(z3.UGE(hgl, cgas), z3.ULE(tgl, hgl - cgas))
    max_b = load_le(e.mem, cfg + bv64(BCFG_MAX_BLOCK_BYTES), 8)
    cbytes = load_le(e.mem, out + bv64(BOUT_CUM_BYTES), 8)
    nb = cbytes + rlen
    bytes_ok = z3.Or(max_b == bv64(0), z3.And(z3.UGE(nb, cbytes), z3.ULE(nb, max_b)))
    mfee = load_le(e.mem, tx + bv64(TX_MAX_FEE), 8)
    bf = load_le(e.mem, hdr + bv64(HDR_BASE_FEE), 8)
    fee_ok = z3.UGE(mfee, bf)
    mprio = load_le(e.mem, tx + bv64(TX_MAX_PRIO_FEE), 8)
    prio = z3.If(z3.ULE(ttype, bv64(TX_TYPE_EIP2930)), mfee, mprio)
    diff = mfee - bf
    eff_tip = z3.If(z3.ULT(prio, diff), prio, diff)
    all_ok = z3.And(ttype != bv64(TX_TYPE_DEPOSIT), gas_ok, bytes_ok, fee_ok)
    exp = z3.If(
        ttype == bv64(TX_TYPE_DEPOSIT), bv64(MAKO_ERR_INVALID),
        z3.If(z3.Not(gas_ok), bv64(MAKO_ERR_OUT_OF_GAS),
              z3.If(z3.Not(bytes_ok), bv64(MAKO_ERR_BOUNDS),
                    z3.If(z3.Not(fee_ok), bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)))),
    )
    return z3.And(
        r.regs[0] == exp,
        z3.Implies(all_ok, load_le(r.mem, out_tip, 8) == eff_tip),
    )


register_spec(ProofSpec(
    name="mako_block_check_normal_pre",
    setup=_setup_check_normal_pre,
    postcond=_post_check_normal_pre,
))


# ===========================================================================
# 16. mako_block_check_nonce_gas
# ===========================================================================

def _setup_check_nonce_gas(st: SymState) -> None:
    db, tx, out_meta = st.regs[0], st.regs[1], st.regs[3]
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=False),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("out_meta", out_meta, bv64(16), writable=True),
    ])
    st.path_conds.append(_disj_c(out_meta, 16, tx, TX_SIZE))


def _call_check_nonce_gas(st: SymState, target: str, obs) -> None:
    if target == "mako_db_find_account":
        v = _UF_FIND_ACC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    if target == "mako_payload_read_db_nonce":
        v = _UF_READ_NONCE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    if target == "mako_payload_calc_intrinsic_gas":
        v = _UF_INTRINSIC(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = v
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_check_nonce_gas(e: SymState, r: SymState) -> z3.BoolRef:
    db, tx, upg, out_meta = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    idx = _UF_FIND_ACC(db, tx + bv64(TX_FROM))
    acc_nonce = z3.If(_is_neg(idx), bv64(0), _UF_READ_NONCE(db, idx))
    tx_nonce = load_le(e.mem, tx + bv64(TX_NONCE), 8)
    in_ptr = load_le(e.mem, tx + bv64(TX_INPUT), 8)
    in_len = load_le(e.mem, tx + bv64(TX_INPUT + 8), 8)
    tflags = load_le(e.mem, tx + bv64(TX_FLAGS), 8)
    is_create = z3.If((tflags & bv64(1)) == bv64(0), bv64(1), bv64(0))
    is_isthmus = z3.If(z3.UGE(upg, bv64(UPG_ISTHMUS)), bv64(1), bv64(0))
    ig = _UF_INTRINSIC(in_ptr, in_len, is_create, is_isthmus)
    glim = load_le(e.mem, tx + bv64(TX_GAS_LIMIT), 8)
    len_ok = z3.ULT(in_len, bv64(1 << 52))
    all_ok = z3.And(acc_nonce == tx_nonce, len_ok, z3.UGE(glim, ig))
    exp = z3.If(
        acc_nonce != tx_nonce, bv64(MAKO_ERR_INVALID),
        z3.If(z3.Not(len_ok), bv64(MAKO_ERR_OUT_OF_GAS),
              z3.If(z3.ULT(glim, ig), bv64(MAKO_ERR_OUT_OF_GAS), bv64(MAKO_OK))),
    )
    return z3.And(
        r.regs[0] == exp,
        z3.Implies(all_ok, z3.And(
            load_le(r.mem, out_meta, 8) == acc_nonce,
            load_le(r.mem, out_meta + bv64(8), 8) == ig,
        )),
    )


register_spec(ProofSpec(
    name="mako_block_check_nonce_gas",
    setup=_setup_check_nonce_gas,
    call_handler=_call_check_nonce_gas,
    postcond=_post_check_nonce_gas,
))


# ===========================================================================
# 17. mako_block_account_normal_tx
# ===========================================================================

def _setup_account_normal(st: SymState) -> None:
    out, hdr, fees, scr = st.regs[0], st.regs[1], st.regs[5], st.regs[7]
    st.regions.extend([
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("fees", fees, bv64(PFEE_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj_c(out, BOUT_SIZE, hdr, HDR_SIZE),
        _disj_c(out, BOUT_SIZE, fees, PFEE_SIZE),
        _disj_c(out, BOUT_SIZE, scr, PSCR_SIZE),
    ])


def _post_account_normal(e: SymState, r: SymState) -> z3.BoolRef:
    out, hdr, gused, tip, fees, rlen, scr = (
        e.regs[0], e.regs[1], e.regs[3], e.regs[4], e.regs[5], e.regs[6], e.regs[7],
    )
    rcpt_ptr = e.sp - bv64(384) + bv64(64)
    bf = load_le(e.mem, hdr + bv64(HDR_BASE_FEE), 8)
    return z3.And(
        r.regs[0] == _UF_REC_RCPT(out, rcpt_ptr, scr),
        load_le(r.mem, out + bv64(BOUT_CUM_GAS), 8)
        == load_le(e.mem, out + bv64(BOUT_CUM_GAS), 8) + gused,
        load_le(r.mem, out + bv64(BOUT_CUM_BYTES), 8)
        == load_le(e.mem, out + bv64(BOUT_CUM_BYTES), 8) + rlen,
        load_le(r.mem, out + bv64(BOUT_CUM_DA_FOOTPRINT), 8)
        == _sat_add(
            load_le(e.mem, out + bv64(BOUT_CUM_DA_FOOTPRINT), 8),
            load_le(e.mem, fees + bv64(PFEE_DA_FOOTPRINT), 8),
        ),
        load_le(r.mem, out + bv64(BOUT_USER_TX_COUNT), 8)
        == load_le(e.mem, out + bv64(BOUT_USER_TX_COUNT), 8) + bv64(1),
        load_le(r.mem, out + bv64(BOUT_TOTAL_PRIO_FEES), 8)
        == _sat_add(
            load_le(e.mem, out + bv64(BOUT_TOTAL_PRIO_FEES), 8),
            _sat_mul(tip, gused),
        ),
        load_le(r.mem, out + bv64(BOUT_TOTAL_BASE_FEES), 8)
        == _sat_add(
            load_le(e.mem, out + bv64(BOUT_TOTAL_BASE_FEES), 8),
            _sat_mul(bf, gused),
        ),
        load_le(r.mem, out + bv64(BOUT_TOTAL_L1_FEES), 8)
        == _sat_add(
            load_le(e.mem, out + bv64(BOUT_TOTAL_L1_FEES), 8),
            load_le(e.mem, fees + bv64(PFEE_L1), 8),
        ),
        load_le(r.mem, out + bv64(BOUT_TOTAL_OP_FEES), 8)
        == _sat_add(
            load_le(e.mem, out + bv64(BOUT_TOTAL_OP_FEES), 8),
            load_le(e.mem, fees + bv64(PFEE_OP_USED), 8),
        ),
    )


register_spec(ProofSpec(
    name="mako_block_account_normal_tx",
    stack_limit=640,
    setup=_setup_account_normal,
    call_handler=_call_emit_dep_rcpt,
    postcond=_post_account_normal,
))


# ===========================================================================
# 17b. mako_block_exec_normal_legacy
# ===========================================================================

_BNL_ACC_NONCE = z3.BitVec("bnl_acc_nonce", 64)
_BNL_GAS_USED = z3.BitVec("bnl_gas_used", 64)
_UF_BLK_NORM_EVM = z3.Function(
    "nd_blk_norm_evm", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64,
)
_UF_BLK_NORM_LEG = z3.Function(
    "nd_blk_norm_leg", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64,
)


def _setup_exec_normal_legacy(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=False),
        MemRegion("out", st.regs[2], bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", st.regs[3], bv64(BCFG_SIZE), writable=False),
        MemRegion("raw_sl", st.regs[4], bv64(SLICE_SIZE), writable=False),
        MemRegion("tx", st.regs[5], bv64(TX_SIZE), writable=False),
        MemRegion("meta", st.regs[6], bv64(16), writable=False),
        MemRegion("scr", st.regs[7], bv64(PSCR_SIZE), writable=False),
    ])


def _call_exec_normal_legacy(st: SymState, target: str, obs) -> None:
    if target in ("mako_block_build_ptx", "mako_block_calc_fees"):
        clobber_caller_saved(st, target)
        return
    if target == "mako_block_check_nonce_gas":
        rc = _UF_CHECK_NG(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[3], _BNL_ACC_NONCE, 8)
        st.mem = st.mem.store(st.regs[3] + bv64(8), _BNL_GAS_USED, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_apply_pool_fees":
        rc = _UF_APPLY_FEES(st.regs[0], st.regs[1], st.regs[4], st.regs[6])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_account_normal_tx":
        rc = _UF_ACCT_NORM(st.regs[0], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_normal_legacy(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, cfg = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    tx, meta = e.regs[5], e.regs[6]
    upg = load_le(e.mem, cfg + bv64(BCFG_UPG_ID), 8)
    tx_type = load_le(e.mem, tx + bv64(TX_TYPE), 8)
    eff_tip = load_le(e.mem, meta, 8)
    r4 = _UF_CHECK_NG(db, tx, upg)
    r5 = _UF_APPLY_FEES(db, hdr, _BNL_GAS_USED, _BNL_ACC_NONCE)
    r6 = _UF_ACCT_NORM(out, tx_type, _BNL_GAS_USED, eff_tip)
    after5 = z3.If(
        _is_neg(r5), r5,
        z3.If(r5 != bv64(0), bv64(MAKO_ERR_UNDERFLOW), r6),
    )
    return r.regs[0] == z3.If(r4 != bv64(0), r4, after5)


register_spec(ProofSpec(
    name="mako_block_exec_normal_legacy",
    stack_limit=256,
    setup=_setup_exec_normal_legacy,
    call_handler=_call_exec_normal_legacy,
    postcond=_post_exec_normal_legacy,
))


# ===========================================================================
# 18. mako_block_exec_normal_tx
# ===========================================================================

_BN_EFF_TIP = z3.BitVec("bn_eff_tip", 64)


def _setup_exec_normal(st: SymState) -> None:
    db, hdr, out, cfg, raw_sl, scr = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("raw_sl", raw_sl, bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_exec_normal(st: SymState, target: str, obs) -> None:
    if target == "mako_tx_decode":
        tx_ptr, rptr, rlen = st.regs[0], st.regs[1], st.regs[2]
        rc = _UF_TX_DEC(tx_ptr, rptr, rlen)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_check_normal_pre":
        rc = _UF_CHECK_PRE(st.regs[0], st.regs[1], st.regs[2], st.regs[4])
        st.mem = st.mem.store(st.regs[5], _BN_EFF_TIP, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_resolve_sender":
        rc = _UF_RESOLVE(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_exec_normal_evm":
        rc = _UF_BLK_NORM_EVM(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_exec_normal_legacy":
        rc = _UF_BLK_NORM_LEG(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[7],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_normal(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, cfg, raw_sl, tx_idx, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    tx_ptr = e.sp - bv64(608) + bv64(224)
    rptr = load_le(e.mem, raw_sl, 8)
    rlen = load_le(e.mem, raw_sl + bv64(8), 8)
    arena = load_le(e.mem, cfg + bv64(BCFG_EVM_ARENA), 8)
    r1 = _UF_TX_DEC(tx_ptr, rptr, rlen)
    r2 = _UF_CHECK_PRE(hdr, out, tx_ptr, rlen)
    r3 = _UF_RESOLVE(tx_ptr + bv64(TX_FROM), tx_ptr, tx_idx, cfg)
    r_evm = _UF_BLK_NORM_EVM(db, hdr, out, cfg, raw_sl, scr)
    r_leg = _UF_BLK_NORM_LEG(db, hdr, out, cfg, raw_sl, scr)
    r_run = z3.If(arena != bv64(0), r_evm, r_leg)
    exp = z3.If(
        r1 != bv64(0), r1,
        z3.If(r2 != bv64(0), r2, z3.If(r3 != bv64(0), r3, r_run)),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_block_exec_normal_tx",
    stack_limit=1024,
    setup=_setup_exec_normal,
    call_handler=_call_exec_normal,
    postcond=_post_exec_normal,
))


# ===========================================================================
# 19. mako_block_exec_one_tx
# ===========================================================================

def _setup_exec_one(st: SymState) -> None:
    db, hdr, out, cfg, raw_sl, scr, seen = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6], st.regs[7],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("raw_sl", raw_sl, bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
        MemRegion("seen", seen, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        _disj_c(seen, 8, raw_sl, SLICE_SIZE),
        _disj_c(out, BOUT_SIZE, seen, 8),
        _disj_c(out, BOUT_SIZE, raw_sl, SLICE_SIZE),
    ])


def _call_exec_one(st: SymState, target: str, obs) -> None:
    if target == "mako_tx_detect_type":
        rc = _UF_DETECT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_exec_deposit":
        rc = _UF_EXEC_DEP(st.regs[0], st.regs[1], st.regs[2], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_exec_normal_tx":
        rc = _UF_EXEC_NORM(st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_set_err":
        out, code, idx = st.regs[0], st.regs[1], st.regs[2]
        st.mem = st.mem.store(out + bv64(BOUT_ERR_CODE), code, 8)
        st.mem = st.mem.store(out + bv64(BOUT_ERR_TX_IDX), idx, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(code == bv64(BLK_VALID), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_one(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, raw_sl, tx_idx, seen = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[4], e.regs[5], e.regs[7],
    )
    rptr = load_le(e.mem, raw_sl, 8)
    rlen = load_le(e.mem, raw_sl + bv64(8), 8)
    tt = _UF_DETECT(rptr, rlen)
    was_seen = load_le(e.mem, seen, 8)
    dep_rc = _UF_EXEC_DEP(db, hdr, out, raw_sl)
    norm_rc = _UF_EXEC_NORM(db, hdr, out, raw_sl, tx_idx)
    is_dep = tt == bv64(TX_TYPE_DEPOSIT)
    bad_order = z3.And(z3.Not(_is_neg(tt)), is_dep, was_seen != bv64(0))
    ok_dep = z3.And(z3.Not(_is_neg(tt)), is_dep, was_seen == bv64(0), dep_rc == bv64(0))
    ok_norm = z3.And(z3.Not(_is_neg(tt)), z3.Not(is_dep), norm_rc == bv64(0))
    return z3.And(
        r.regs[0] == z3.If(z3.Or(ok_dep, ok_norm), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)),
        z3.Implies(bad_order, z3.And(
            load_le(r.mem, out + bv64(BOUT_ERR_CODE), 8) == bv64(BLK_ERR_DEPOSIT_ORDER),
            load_le(r.mem, out + bv64(BOUT_ERR_TX_IDX), 8) == tx_idx,
        )),
        z3.Implies(z3.And(z3.Not(_is_neg(tt)), z3.Not(is_dep)),
                   load_le(r.mem, seen, 8) == bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_block_exec_one_tx",
    setup=_setup_exec_one,
    call_handler=_call_exec_one,
    postcond=_post_exec_one,
))


# ===========================================================================
# 20. mako_block_exec_all_txs (inductive loop invariant + ranking variant)
# ===========================================================================

def _setup_exec_all(st: SymState) -> None:
    db, hdr, out, cfg, tx_slices, tx_count, scr = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("tx_slices", tx_slices, bv64(SLICE_SIZE * 4096), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.append(z3.ULE(tx_count, bv64(4096)))


def _call_exec_all(st: SymState, target: str, obs) -> None:
    if target == "mako_block_exec_one_tx":
        rc = _UF_EXEC_ONE(st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5])
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), _is_neg(rc)))
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_exec_all(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
        st.regs[25] == e.regs[6],
        z3.ULE(st.regs[26], st.regs[24]),
    )


def _post_exec_all(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(MAKO_OK), _is_neg(r.regs[0]))


register_spec(ProofSpec(
    name="mako_block_exec_all_txs",
    setup=_setup_exec_all,
    call_handler=_call_exec_all,
    loops=(
        LoopInvariant(
            label=".Lbeat_loop",
            invariant=_inv_exec_all,
            variant=lambda e, st: st.regs[24] - st.regs[26],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_exec_all,
))


# ===========================================================================
# 21. mako_block_compute_commitments
# ===========================================================================

def _setup_comp_comm(st: SymState) -> None:
    db, hdr, tx_slices, out, scr = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("tx_slices", tx_slices, bv64(SLICE_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.append(_disj_c(out, BOUT_SIZE, scr, PSCR_SIZE))


def _call_comp_comm(st: SymState, target: str, obs) -> None:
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


def _post_comp_comm(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, tx_sl, tx_cnt, out, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    tbld = load_le(e.mem, scr + bv64(PSCR_TRIE_BLD), 8)
    srscr = load_le(e.mem, scr + bv64(PSCR_SR_SCR), 8)
    hbuf = load_le(e.mem, scr + bv64(PSCR_HDR_RLP_BUF), 8)
    hcap = load_le(e.mem, scr + bv64(PSCR_HDR_RLP_CAP), 8)
    rcpt_sl = load_le(e.mem, out + bv64(BOUT_RCPT_SLICES), 8)
    r1 = _UF_ORD_ROOT(out + bv64(BOUT_TXS_ROOT), tx_sl, tx_cnt, tbld)
    r2 = _UF_ORD_ROOT(out + bv64(BOUT_RCPTS_ROOT), rcpt_sl, tx_cnt, tbld)
    r3 = _UF_STATE_ROOT(db, out + bv64(BOUT_STATE_ROOT), srscr)
    r4 = _UF_HDR_ENC(hbuf, hcap, hdr)
    ok = z3.And(r1 == bv64(0), r2 == bv64(0), r3 == bv64(0), z3.Not(_is_neg(r4)))
    exp = z3.If(
        r1 != bv64(0), r1,
        z3.If(r2 != bv64(0), r2,
              z3.If(r3 != bv64(0), r3,
                    z3.If(_is_neg(r4), r4, bv64(MAKO_OK)))),
    )
    return z3.And(
        r.regs[0] == exp,
        z3.Implies(ok, load_le(r.mem, out + bv64(BOUT_HDR_RLP_LEN), 8) == r4),
    )


register_spec(ProofSpec(
    name="mako_block_compute_commitments",
    setup=_setup_comp_comm,
    call_handler=_call_comp_comm,
    postcond=_post_comp_comm,
))


# ===========================================================================
# 22. mako_block_verify_commitments
# ===========================================================================

def _setup_ver_comm(st: SymState) -> None:
    hdr, cfg, out = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=False),
    ])


def _call_ver_comm(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_eq":
        v = _UF_BYTES_EQ(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(v != bv64(0), bv64(1), bv64(0))
        return
    if target == "mako_b256_eq":
        v = _UF_B256_EQ(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(v != bv64(0), bv64(1), bv64(0))
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_ver_comm(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, cfg, out = e.regs[0], e.regs[1], e.regs[2]
    flags = load_le(e.mem, cfg + bv64(BCFG_FLAGS), 8)
    chk_da = z3.Extract(2, 2, flags) == z3.BitVecVal(1, 1)
    chk_hash = z3.Extract(3, 3, flags) == z3.BitVecVal(1, 1)
    gas_ok = (
        load_le(e.mem, out + bv64(BOUT_CUM_GAS), 8)
        == load_le(e.mem, hdr + bv64(HDR_GAS_USED), 8)
    )
    da_ok = z3.Or(
        z3.Not(chk_da),
        load_le(e.mem, out + bv64(BOUT_CUM_DA_FOOTPRINT), 8)
        == load_le(e.mem, hdr + bv64(HDR_BLOB_GAS_USED), 8),
    )
    bl_ok = _UF_BYTES_EQ(out + bv64(BOUT_BLOOM), hdr + bv64(HDR_BLOOM), bv64(256)) != bv64(0)
    tx_ok = _UF_B256_EQ(out + bv64(BOUT_TXS_ROOT), hdr + bv64(HDR_TXS_ROOT)) != bv64(0)
    rc_ok = _UF_B256_EQ(out + bv64(BOUT_RCPTS_ROOT), hdr + bv64(HDR_RECEIPTS_ROOT)) != bv64(0)
    st_ok = _UF_B256_EQ(out + bv64(BOUT_STATE_ROOT), hdr + bv64(HDR_STATE_ROOT)) != bv64(0)
    ha_ok = z3.Or(
        z3.Not(chk_hash),
        _UF_B256_EQ(out + bv64(BOUT_BLOCK_HASH), hdr + bv64(HDR_HASH)) != bv64(0),
    )
    exp = z3.If(
        z3.Not(gas_ok), bv64(BLK_ERR_GAS_MISMATCH),
        z3.If(z3.Not(da_ok), bv64(BLK_ERR_DA_FOOTPRINT),
              z3.If(z3.Not(bl_ok), bv64(BLK_ERR_BLOOM_MISMATCH),
                    z3.If(z3.Not(tx_ok), bv64(BLK_ERR_TXS_ROOT),
                          z3.If(z3.Not(rc_ok), bv64(BLK_ERR_RCPTS_ROOT),
                                z3.If(z3.Not(st_ok), bv64(BLK_ERR_STATE_ROOT),
                                      z3.If(z3.Not(ha_ok), bv64(BLK_ERR_BLOCK_HASH),
                                            bv64(BLK_VALID))))))),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_block_verify_commitments",
    setup=_setup_ver_comm,
    call_handler=_call_ver_comm,
    postcond=_post_ver_comm,
))


# ===========================================================================
# 23. mako_block_execute
# ===========================================================================

def _setup_block_execute(st: SymState) -> None:
    db, parent, hdr, tx_sl, cfg, out, scr = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[5], st.regs[6], st.regs[7],
    )
    st.regions.extend([
        MemRegion("db", db, bv64(DB_SIZE), writable=True),
        MemRegion("parent", parent, bv64(HDR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("tx_slices", tx_sl, bv64(SLICE_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])


def _call_block_execute(st: SymState, target: str, obs) -> None:
    if target == "mako_block_reset_out":
        clobber_caller_saved(st, target)
        return
    if target == "mako_block_validate_header":
        rc = _UF_VH_ALL(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_apply_sys_calls":
        rc = _UF_SYSCALLS(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_exec_all_txs":
        rc = _UF_EXEC_ALL(st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_compute_commitments":
        rc = _UF_COMP_COMM(st.regs[0], st.regs[1], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_verify_commitments":
        rc = _UF_VER_COMM(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_set_err":
        out, code, idx = st.regs[0], st.regs[1], st.regs[2]
        st.mem = st.mem.store(out + bv64(BOUT_ERR_CODE), code, 8)
        st.mem = st.mem.store(out + bv64(BOUT_ERR_TX_IDX), idx, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = z3.If(code == bv64(BLK_VALID), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_block_execute(e: SymState, r: SymState) -> z3.BoolRef:
    db, parent, hdr, tx_sl, tx_cnt, cfg, out = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    tcap = load_le(e.mem, out + bv64(BOUT_TX_CAP), 8)
    vh = _UF_VH_ALL(parent, hdr, cfg)
    sc = _UF_SYSCALLS(db, parent, hdr, cfg)
    et = _UF_EXEC_ALL(db, hdr, out, tx_sl, tx_cnt)
    cc = _UF_COMP_COMM(db, hdr, tx_cnt, out)
    vc = _UF_VER_COMM(hdr, cfg, out)
    exp = z3.If(
        z3.UGT(tx_cnt, tcap), bv64(MAKO_ERR_BOUNDS),
        z3.If(vh != bv64(0), bv64(MAKO_ERR_INVALID),
              z3.If(sc != bv64(0), sc,
                    z3.If(et != bv64(0), et,
                          z3.If(cc != bv64(0), cc,
                                z3.If(vc != bv64(0), bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)))))),
    )
    return z3.And(
        r.regs[0] == exp,
        z3.Implies(
            z3.And(z3.ULE(tx_cnt, tcap), vh != bv64(0)),
            load_le(r.mem, out + bv64(BOUT_ERR_CODE), 8) == vh,
        ),
        z3.Implies(
            z3.And(
                z3.ULE(tx_cnt, tcap), vh == bv64(0), sc == bv64(0),
                et == bv64(0), cc == bv64(0), vc != bv64(0),
            ),
            load_le(r.mem, out + bv64(BOUT_ERR_CODE), 8) == vc,
        ),
    )


register_spec(ProofSpec(
    name="mako_block_execute",
    setup=_setup_block_execute,
    call_handler=_call_block_execute,
    postcond=_post_block_execute,
))
