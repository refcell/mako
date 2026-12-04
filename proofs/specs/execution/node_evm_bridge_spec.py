"""100% formal machine-code proofs for src/execution/node/evm_bridge.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

# Error & status codes (include/mako/errno.inc, payload.inc).
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_UNDERFLOW = -3
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14

PAYLOAD_TX_OK = 0
PAYLOAD_TX_SKIP_GAS = 1
PAYLOAD_TX_SKIP_BAL = 4
PAYLOAD_TX_SKIP_FEE = 5

U64_MAX = 0xFFFFFFFFFFFFFFFF
TX_TYPE_EIP2930 = 1
TX_TYPE_DEPOSIT = 0x7E
TX_FLAGS_HAS_TO = 1
UPG_REGOLITH = 1
UPG_CANYON = 2
UPG_DELTA = 3
EVM_SPEC_FJORD = 4
EVM_AF_EXISTS = 1
RECEIPT_FLAG_STATUS = 1
RECEIPT_FLAG_DEP_NONCE = 2
RECEIPT_FLAG_DEP_VER = 4
L1FEE_FLAG_EMPTY_ECOTONE = 1

# Struct sizes & offsets.
DB_SIZE = 160
DB_ACC_PTR = 0
DB_ACC_LEN = 16
DB_SLOT_PTR = 24
DB_SLOT_LEN = 40
DB_ACC_SIZE = 128
DB_ACC_FLAGS = 20
DB_ACC_NONCE = 24
DB_ACC_BALANCE = 32
DB_ACC_CHASH = 96
DB_SLOT_SIZE = 128
DB_SLOT_FLAGS = 20
DB_SLOT_KEY = 32
DB_SLOT_VAL = 64

HDR_SIZE = 720
HDR_NUMBER = 8
HDR_GAS_LIMIT = 16
HDR_TIMESTAMP = 32
HDR_BASE_FEE = 40
HDR_BENEFICIARY = 72
HDR_MIX_HASH = 272

TX_SIZE = 384
TX_TYPE = 0
TX_FLAGS = 8
TX_NONCE = 24
TX_GAS_LIMIT = 32
TX_MAX_FEE = 40
TX_MAX_PRIO_FEE = 48
TX_MINT_LO = 72
TX_TO = 88
TX_FROM = 112
TX_VALUE = 168
TX_INPUT = 264
TX_ACCESS_LIST = 280
TX_AUTH_LIST = 312

L1FEE_SIZE = 80
L1FEE_FLAGS = 64
EVM_L1F_SIZE = 88
EVM_L1F_EMPTY_ECOTONE = 64

RCPT_SIZE = 320
RCPT_TX_TYPE = 0
RCPT_FLAGS = 8
RCPT_STATUS = 16
RCPT_CUM_GAS = 24
RCPT_DEP_NONCE = 32
RCPT_DEP_VER = 40
RCPT_LOGS = 48
RCPT_BLOOM = 64
BLOOM_SIZE = 256
SLICE_SIZE = 16

EVM_STATE_SIZE = 128
EVM_ST_ACCTS_PTR = 0
EVM_ST_ACCTS_LEN = 8
EVM_ST_SLOTS_PTR = 24
EVM_ST_SLOTS_LEN = 32
EVM_ST_LOGS_PTR = 96
EVM_ST_LOGS_LEN = 104

EVM_AE_SIZE = 128
EVM_AE_BALANCE = 24
EVM_AE_NONCE = 56
EVM_AE_CODE_PTR = 64
EVM_AE_CODE_LEN = 72
EVM_AE_CODE_HASH = 80
EVM_AE_FLAGS = 112

EVM_SE_SIZE = 128
EVM_SE_FLAGS = 24
EVM_SE_KEY = 32
EVM_SE_ORIGINAL = 64
EVM_SE_CURRENT = 96

EVM_HVT_SIZE = 128
EVM_HVT_LOG = 72
EVM_ENV_SIZE = 224
EVM_ENV_COINBASE = 24
EVM_ENV_BASEFEE = 80
EVM_ENV_PREVRANDAO = 144
EVM_ENV_TIMESTAMP = 176
EVM_ENV_NUMBER = 184
EVM_ENV_GASLIMIT = 192
EVM_ENV_CHAINID = 200

EVM_TXR_SIZE = 256
EVM_TXR_TX_TYPE = 0
EVM_TXR_SPEC_ID = 8
EVM_TXR_IS_CREATE = 16
EVM_TXR_IS_SYSTEM = 24
EVM_TXR_CALLER = 32
EVM_TXR_TO = 56
EVM_TXR_VALUE = 80
EVM_TXR_MINT = 112
EVM_TXR_NONCE = 144
EVM_TXR_GAS_LIMIT = 152
EVM_TXR_MAX_FEE = 160
EVM_TXR_MAX_PRIO = 168
EVM_TXR_DATA_PTR = 176
EVM_TXR_DATA_LEN = 184
EVM_TXR_L1_PARAMS = 192
EVM_TXR_L1_DATA = 200
EVM_TXR_AL_PTR = 208
EVM_TXR_AL_LEN = 216
EVM_TXR_AUTH_PTR = 224
EVM_TXR_AUTH_LEN = 232

EVM_TXO_SIZE = 384
EVM_TXO_SUCCESS = 8
EVM_TXO_GAS_USED = 16
EVM_TXO_EFF_GAS_PRICE = 32
EVM_TXO_LOG_START = 48
EVM_TXO_LOG_COUNT = 56
EVM_TXO_L1_FEE_WEI = 88
EVM_TXO_OP_FEE_WEI = 120
EVM_TXO_BLOOM = 128

BEVH_SIZE = 160
BEVH_LOG_BUF = 128
BEVH_LOG_CAP = 136
BEVH_LOG_OFF = 144
BEVH_RESERVED = 152

BEVM_SIZE = 192
BEVM_STATE = 0
BEVM_HOST = 8
BEVM_VT = 16
BEVM_ENV = 24
BEVM_LOG_RLP = 144
BEVM_LOG_RLP_CAP = 152

EBC_SIZE = 80
EBC_HDR = 0
EBC_RAW_PTR = 8
EBC_RAW_LEN = 16
EBC_L1_PARAMS = 24
EBC_FLZ_HTAB = 32
EBC_CHAIN_ID = 40
EBC_UPG_ID = 48
EBC_FLAGS = 56
EBC_ARENA = 64
EBC_RESERVED = 72

EBO_SIZE = 320
EBO_STATUS = 0
EBO_GAS_USED = 8
EBO_EFF_TIP = 16
EBO_L1_FEE = 24
EBO_OP_FEE = 32
EBO_DA_FOOTPRINT = 40
EBO_LOGS_PTR = 48
EBO_LOGS_LEN = 56
EBO_BLOOM = 64

BCFG_SIZE = 64
BCFG_UPG_ID = 0
BCFG_CHAIN_ID = 8
BCFG_FLAGS = 24
BCFG_L1_FEE_PARAMS = 32
BCFG_EVM_ARENA = 56

BOUT_SIZE = 528
BOUT_DEP_COUNT = 24
BOUT_USER_TX_COUNT = 32
BOUT_CUM_GAS = 40
BOUT_CUM_BYTES = 48
BOUT_CUM_DA_FOOTPRINT = 56
BOUT_TOTAL_PRIO_FEES = 240
BOUT_TOTAL_BASE_FEES = 248
BOUT_TOTAL_L1_FEES = 256
BOUT_TOTAL_OP_FEES = 264

PATTR_SIZE = 256
PATTR_UPG_ID = 24
PATTR_FLAGS = 88
PATTR_L1_FEE_PARAMS = 224
PATTR_CHAIN_ID = 232
PATTR_EVM_ARENA = 248

POUT_SIZE = 160
POUT_DEP_INCLUDED = 64
POUT_POOL_INCLUDED = 72
POUT_CUM_GAS = 80
POUT_CUM_BYTES = 88
POUT_CUM_DA_FOOTPRINT = 96
POUT_TOTAL_PRIO_FEES = 120
POUT_TOTAL_BASE_FEES = 128
POUT_TOTAL_L1_FEES = 136
POUT_TOTAL_OP_FEES = 144

PSCR_SIZE = 80
PSCR_FLZ_HTAB = 56

_BV64 = z3.BitVecSort(64)

# Uninterpreted compositional summaries for verified callees.
_UF_FLZ = z3.Function("eb_flz", _BV64, _BV64, _BV64, _BV64)
_UF_CD_GAS = z3.Function("eb_cd_gas", _BV64, _BV64, _BV64)
_UF_HOST_LOG = z3.Function("eb_host_log", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_GET_ACCT = z3.Function("eb_get_acct", _BV64, _BV64, _BV64)
_UF_GET_CODE = z3.Function("eb_get_code", _BV64, _BV64, _BV64)
_UF_IMP_ONE_ACCT = z3.Function("eb_imp_one_acct", _BV64, _BV64, _BV64, _BV64)
_UF_GET_SLOT = z3.Function("eb_get_slot", _BV64, _BV64, _BV64, _BV64)
_UF_IMP_ONE_SLOT = z3.Function("eb_imp_one_slot", _BV64, _BV64, _BV64)
_UF_FIND_ACC = z3.Function("eb_find_acc", _BV64, _BV64, _BV64)
_UF_SET_BAL = z3.Function("eb_set_bal", _BV64, _BV64, _BV64)
_UF_SET_NONCE = z3.Function("eb_set_nonce", _BV64, _BV64, _BV64, _BV64)
_UF_SET_CODE = z3.Function("eb_set_code", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_U256_ZERO = z3.Function("eb_u256_zero", _BV64, _BV64)
_UF_PRUNE = z3.Function("eb_prune", _BV64, _BV64, _BV64)
_UF_EXP_ONE_ACCT = z3.Function("eb_exp_one_acct", _BV64, _BV64, _BV64)
_UF_FIND_SLOT = z3.Function("eb_find_slot", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_SSTORE = z3.Function("eb_sstore", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_EXP_ONE_SLOT = z3.Function("eb_exp_one_slot", _BV64, _BV64, _BV64)
_UF_LOG_ENC = z3.Function("eb_log_enc", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_ENC_LOGS_LOOP = z3.Function("eb_enc_logs_loop", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_DA_SCALAR = z3.Function("eb_da_scalar", _BV64, _BV64)
_UF_DA_FP = z3.Function("eb_da_fp", _BV64, _BV64, _BV64)
_UF_IMP_ACCTS = z3.Function("eb_imp_accts", _BV64, _BV64, _BV64)
_UF_IMP_SLOTS = z3.Function("eb_imp_slots", _BV64, _BV64, _BV64)
_UF_EXP_ACCTS = z3.Function("eb_exp_accts", _BV64, _BV64, _BV64)
_UF_EXP_SLOTS = z3.Function("eb_exp_slots", _BV64, _BV64, _BV64)
_UF_L1_ARG = z3.Function("eb_l1_arg", _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_SPEC_ID = z3.Function("eb_spec_id", _BV64, _BV64)
_UF_SYNC_IN = z3.Function("eb_sync_in", _BV64, _BV64, _BV64)
_UF_PREP_L1 = z3.Function("eb_prep_l1", _BV64, _BV64, _BV64, _BV64)
_UF_EVM_EXEC = z3.Function("eb_evm_exec", _BV64, _BV64)
_UF_ENC_LOGS = z3.Function("eb_enc_logs", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_SYNC_OUT = z3.Function("eb_sync_out", _BV64, _BV64, _BV64)
_UF_CALC_DA = z3.Function("eb_calc_da", _BV64, _BV64, _BV64, _BV64)
_UF_BRIDGE_EXEC = z3.Function("eb_bridge_exec", _BV64, _BV64, _BV64)
_UF_BLK_REC = z3.Function("eb_blk_rec", _BV64, _BV64, _BV64)
_UF_PAY_REC = z3.Function("eb_pay_rec", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)
_UF_READ_NONCE = z3.Function("eb_read_nonce", _BV64, _BV64, _BV64)
_UF_MAP_ERR = z3.Function("eb_map_err", _BV64, _BV64)
_UF_ACCT_NONCE_AT = z3.Function("eb_acct_nonce_at", _BV64, _BV64, _BV64)
_UF_HDR_BF = z3.Function("eb_hdr_bf", _BV64, _BV64)
_UF_EXEC_CORE = z3.Function("eb_exec_core", _BV64, _BV64, _BV64, _BV64, _BV64, _BV64)


def _is_neg(x: z3.BitVecRef) -> z3.BoolRef:
    return z3.Extract(63, 63, x) == z3.BitVecVal(1, 1)


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(U64_MAX), s)


def _disj(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.And(
        z3.ULE(a, a + bv64(alen)),
        z3.ULE(b, b + bv64(blen)),
        z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a)),
    )


def _saved_frame(
    e: SymState, s: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    conds: List[z3.BoolRef] = [
        s.sp == e.sp - bv64(frame),
        load_le(s.mem, s.sp, 8) == e.regs[29],
        load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(s.mem, s.sp + bv64(16 + 8 * i), 8) == e.regs[r])
    return z3.And(*conds)


# ===========================================================================
# 1. mako_evm_bridge_spec_id
# ===========================================================================
register_spec(ProofSpec(
    name="mako_evm_bridge_spec_id",
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.UGE(e.regs[0], bv64(UPG_DELTA)),
        e.regs[0] - bv64(1),
        e.regs[0],
    ),
))


# ===========================================================================
# 2. mako_evm_bridge_convert_l1_params
# ===========================================================================
def _setup_convert_l1(st: SymState) -> None:
    dst, src = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("dst", dst, bv64(EVM_L1F_SIZE), writable=True),
        MemRegion("src", src, bv64(L1FEE_SIZE), writable=False),
    ])
    st.path_conds.append(_disj(dst, EVM_L1F_SIZE, src, L1FEE_SIZE))


def _post_convert_l1(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src = e.regs[0], e.regs[1]
    conds = [
        load_le(r.mem, dst + bv64(off), 8) == load_le(e.mem, src + bv64(off), 8)
        for off in range(0, 64, 8)
    ]
    conds.extend([
        load_le(r.mem, dst + bv64(EVM_L1F_EMPTY_ECOTONE), 8)
        == (load_le(e.mem, src + bv64(L1FEE_FLAGS), 8) & bv64(L1FEE_FLAG_EMPTY_ECOTONE)),
        load_le(r.mem, dst + bv64(72), 8) == bv64(0),
        load_le(r.mem, dst + bv64(80), 8) == bv64(0),
    ])
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_evm_bridge_convert_l1_params",
    setup=_setup_convert_l1,
    postcond=_post_convert_l1,
))


# ===========================================================================
# 3. mako_evm_bridge_l1_data_arg
# ===========================================================================
def _call_l1_data_arg(st: SymState, target: str, obs) -> None:
    if target == "mako_flz_compress_len":
        rc = _UF_FLZ(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_l1fee_calldata_gas":
        rc = _UF_CD_GAS(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_l1_data_arg(e: SymState, r: SymState) -> z3.BoolRef:
    raw, rlen, spec_id, htab = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    want = z3.If(
        z3.ULT(spec_id, bv64(EVM_SPEC_FJORD)),
        _UF_CD_GAS(raw, rlen),
        z3.If(htab == bv64(0), rlen, _UF_FLZ(raw, rlen, htab)),
    )
    return r.regs[0] == want


register_spec(ProofSpec(
    name="mako_evm_bridge_l1_data_arg",
    call_handler=_call_l1_data_arg,
    postcond=_post_l1_data_arg,
))


# ===========================================================================
# 4. mako_evm_bridge_host_log
# ===========================================================================
def _setup_host_log(st: SymState) -> None:
    st.regions.append(MemRegion("host", st.regs[0], bv64(BEVH_SIZE), writable=True))


def _call_host_log(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_copy":
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_host_log":
        rc = _UF_HOST_LOG(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
        )
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_host_log(e: SymState, r: SymState) -> z3.BoolRef:
    host, addr, topics, ntopics, data, dlen = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    lbuf = load_le(e.mem, host + bv64(BEVH_LOG_BUF), 8)
    lcap = load_le(e.mem, host + bv64(BEVH_LOG_CAP), 8)
    loff = load_le(e.mem, host + bv64(BEVH_LOG_OFF), 8)
    direct = z3.Or(dlen == bv64(0), lbuf == bv64(0))
    full = z3.Or(z3.ULT(lcap, loff), z3.UGT(dlen, lcap - loff))
    rc_dir = _UF_HOST_LOG(host, addr, topics, ntopics, data, dlen)
    rc_copy = _UF_HOST_LOG(host, addr, topics, ntopics, lbuf + loff, dlen)
    copied = z3.And(z3.Not(direct), z3.Not(full))
    return z3.And(
        r.regs[0] == z3.If(direct, rc_dir, z3.If(full, bv64(MAKO_ERR_FULL), rc_copy)),
        z3.Implies(copied, load_le(r.mem, host + bv64(BEVH_LOG_OFF), 8) == loff + dlen),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_host_log",
    setup=_setup_host_log,
    call_handler=_call_host_log,
    postcond=_post_host_log,
))


# ===========================================================================
# 5. mako_evm_bridge_init_env
# ===========================================================================
def _setup_init_env(st: SymState) -> None:
    env, hdr = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("env", env, bv64(EVM_ENV_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
    ])
    st.path_conds.append(_disj(env, EVM_ENV_SIZE, hdr, HDR_SIZE))


def _call_init_env(st: SymState, target: str, obs) -> None:
    if target in ("mako_bytes_zero", "mako_bytes_copy", "mako_u256_from_be"):
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_init_env(e: SymState, r: SymState) -> z3.BoolRef:
    env, hdr, cid = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        load_le(r.mem, env + bv64(EVM_ENV_BASEFEE), 8)
        == load_le(e.mem, hdr + bv64(HDR_BASE_FEE), 8),
        load_le(r.mem, env + bv64(EVM_ENV_TIMESTAMP), 8)
        == load_le(e.mem, hdr + bv64(HDR_TIMESTAMP), 8),
        load_le(r.mem, env + bv64(EVM_ENV_NUMBER), 8)
        == load_le(e.mem, hdr + bv64(HDR_NUMBER), 8),
        load_le(r.mem, env + bv64(EVM_ENV_GASLIMIT), 8)
        == load_le(e.mem, hdr + bv64(HDR_GAS_LIMIT), 8),
        load_le(r.mem, env + bv64(EVM_ENV_CHAINID), 8) == cid,
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_init_env",
    setup=_setup_init_env,
    call_handler=_call_init_env,
    postcond=_post_init_env,
))


# ===========================================================================
# 6. mako_evm_bridge_bind_log_hook
# ===========================================================================
def _setup_bind_log_hook(st: SymState) -> None:
    host, vt = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("host", host, bv64(BEVH_SIZE), writable=True),
        MemRegion("vt", vt, bv64(EVM_HVT_SIZE), writable=True),
    ])
    st.path_conds.append(_disj(host, BEVH_SIZE, vt, EVM_HVT_SIZE))


def _post_bind_log_hook(e: SymState, r: SymState) -> z3.BoolRef:
    host = e.regs[0]
    return z3.And(
        load_le(r.mem, host + bv64(BEVH_LOG_BUF), 8) == e.regs[2],
        load_le(r.mem, host + bv64(BEVH_LOG_CAP), 8) == e.regs[3],
        load_le(r.mem, host + bv64(BEVH_LOG_OFF), 8) == bv64(0),
        load_le(r.mem, host + bv64(BEVH_RESERVED), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_bind_log_hook",
    setup=_setup_bind_log_hook,
    postcond=_post_bind_log_hook,
))


# ===========================================================================
# 7. mako_evm_bridge_init_host
# ===========================================================================
def _setup_init_host(st: SymState) -> None:
    st.regions.append(MemRegion("ar", st.regs[0], bv64(BEVM_SIZE), writable=False))


def _call_init_host(st: SymState, target: str, obs) -> None:
    if target in (
        "mako_evm_state_init",
        "mako_evm_state_bind_journal",
        "mako_evm_bridge_init_env",
        "mako_evm_host_init",
        "mako_evm_host_bind_code_arena",
        "mako_evm_bridge_bind_log_hook",
    ):
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_evm_bridge_init_host",
    setup=_setup_init_host,
    call_handler=_call_init_host,
))


# ===========================================================================
# 8. mako_evm_bridge_copy_acct_in
# ===========================================================================
def _setup_copy_acct_in(st: SymState) -> None:
    ae, acc = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("ae", ae, bv64(EVM_AE_SIZE), writable=True),
        MemRegion("acc", acc, bv64(DB_ACC_SIZE), writable=False),
    ])
    st.path_conds.append(_disj(ae, EVM_AE_SIZE, acc, DB_ACC_SIZE))


def _post_copy_acct_in(e: SymState, r: SymState) -> z3.BoolRef:
    ae, acc, cptr, clen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    conds = [
        load_le(r.mem, ae + bv64(EVM_AE_BALANCE + i), 8)
        == load_le(e.mem, acc + bv64(DB_ACC_BALANCE + i), 8)
        for i in range(0, 32, 8)
    ] + [
        load_le(r.mem, ae + bv64(EVM_AE_CODE_HASH + i), 8)
        == load_le(e.mem, acc + bv64(DB_ACC_CHASH + i), 8)
        for i in range(0, 32, 8)
    ] + [
        load_le(r.mem, ae + bv64(EVM_AE_NONCE), 8)
        == load_le(e.mem, acc + bv64(DB_ACC_NONCE), 8),
        load_le(r.mem, ae + bv64(EVM_AE_CODE_PTR), 8) == cptr,
        load_le(r.mem, ae + bv64(EVM_AE_CODE_LEN), 8) == clen,
        load_le(r.mem, ae + bv64(EVM_AE_FLAGS), 8) == bv64(EVM_AF_EXISTS),
    ]
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_evm_bridge_copy_acct_in",
    setup=_setup_copy_acct_in,
    postcond=_post_copy_acct_in,
))


# ===========================================================================
# 9. mako_evm_bridge_import_one_acct
# ===========================================================================
_IOA_IDX = z3.BitVec("eb_ioa_idx", 64)
_IOA_CPTR = z3.BitVec("eb_ioa_cptr", 64)


def _setup_import_one_acct(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("db", st.regs[1], bv64(DB_SIZE), writable=False),
        MemRegion("acc", st.regs[2], bv64(DB_ACC_SIZE), writable=False),
    ])


def _call_import_one_acct(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_state_get_acct":
        rc = _UF_GET_ACCT(st.regs[0], st.regs[1])
        st.mem = st.mem.store(st.regs[2], _IOA_IDX, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_get_code":
        rc = _UF_GET_CODE(st.regs[0], st.regs[1])
        st.mem = st.mem.store(st.regs[2], _IOA_CPTR, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_copy_acct_in":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_import_one_acct(e: SymState, r: SymState) -> z3.BoolRef:
    st_ptr, acc = e.regs[0], e.regs[2]
    fl = load_le(e.mem, acc + bv64(DB_ACC_FLAGS), 4)
    skip = z3.Or(
        z3.Extract(0, 0, fl) == z3.BitVecVal(0, 1),
        z3.Extract(3, 3, fl) == z3.BitVecVal(1, 1),
    )
    ga = _UF_GET_ACCT(st_ptr, acc)
    return r.regs[0] == z3.If(skip, bv64(MAKO_OK), z3.If(ga != bv64(0), ga, bv64(MAKO_OK)))


register_spec(ProofSpec(
    name="mako_evm_bridge_import_one_acct",
    setup=_setup_import_one_acct,
    call_handler=_call_import_one_acct,
    postcond=_post_import_one_acct,
))


# ===========================================================================
# 10. mako_evm_bridge_import_accts
# ===========================================================================
def _setup_import_accts(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("db", st.regs[1], bv64(DB_SIZE), writable=False),
    ])


def _call_import_accts(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_import_one_acct":
        rc = _UF_IMP_ONE_ACCT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_import_accts(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, s, 64, (19, 20, 21, 22, 23, 24)),
        s.regs[19] == e.regs[0],
        s.regs[20] == e.regs[1],
        z3.ULE(s.regs[23], s.regs[22]),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_import_accts",
    setup=_setup_import_accts,
    call_handler=_call_import_accts,
    loops=(LoopInvariant(
        label=".Lia_loop",
        invariant=_inv_import_accts,
        variant=lambda e, s: s.regs[22] - s.regs[23],
        havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ===========================================================================
# 11. mako_evm_bridge_copy_slot_in
# ===========================================================================
def _setup_copy_slot_in(st: SymState) -> None:
    se, slot = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("se", se, bv64(EVM_SE_SIZE), writable=True),
        MemRegion("slot", slot, bv64(DB_SLOT_SIZE), writable=False),
    ])
    st.path_conds.append(_disj(se, EVM_SE_SIZE, slot, DB_SLOT_SIZE))


def _post_copy_slot_in(e: SymState, r: SymState) -> z3.BoolRef:
    se, slot = e.regs[0], e.regs[1]
    conds = [
        load_le(r.mem, se + bv64(EVM_SE_ORIGINAL + i), 8)
        == load_le(e.mem, slot + bv64(DB_SLOT_VAL + i), 8)
        for i in range(0, 32, 8)
    ] + [
        load_le(r.mem, se + bv64(EVM_SE_CURRENT + i), 8)
        == load_le(e.mem, slot + bv64(DB_SLOT_VAL + i), 8)
        for i in range(0, 32, 8)
    ] + [
        load_le(r.mem, se + bv64(EVM_SE_FLAGS), 8) == bv64(0),
    ]
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_evm_bridge_copy_slot_in",
    setup=_setup_copy_slot_in,
    postcond=_post_copy_slot_in,
))


# ===========================================================================
# 12. mako_evm_bridge_import_one_slot
# ===========================================================================
_IOS_IDX = z3.BitVec("eb_ios_idx", 64)


def _setup_import_one_slot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("slot", st.regs[1], bv64(DB_SLOT_SIZE), writable=False),
    ])


def _call_import_one_slot(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_state_get_slot":
        rc = _UF_GET_SLOT(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[3], _IOS_IDX, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_copy_slot_in":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_import_one_slot(e: SymState, r: SymState) -> z3.BoolRef:
    st_ptr, slot = e.regs[0], e.regs[1]
    fl = load_le(e.mem, slot + bv64(DB_SLOT_FLAGS), 4)
    skip = z3.Extract(0, 0, fl) == z3.BitVecVal(0, 1)
    gs = _UF_GET_SLOT(st_ptr, slot, slot + bv64(DB_SLOT_KEY))
    return r.regs[0] == z3.If(skip, bv64(MAKO_OK), z3.If(gs != bv64(0), gs, bv64(MAKO_OK)))


register_spec(ProofSpec(
    name="mako_evm_bridge_import_one_slot",
    setup=_setup_import_one_slot,
    call_handler=_call_import_one_slot,
    postcond=_post_import_one_slot,
))


# ===========================================================================
# 13. mako_evm_bridge_import_slots
# ===========================================================================
def _setup_import_slots(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("db", st.regs[1], bv64(DB_SIZE), writable=False),
    ])


def _call_import_slots(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_import_one_slot":
        rc = _UF_IMP_ONE_SLOT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_import_slots(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, s, 48, (19, 20, 21, 22)),
        s.regs[19] == e.regs[0],
        z3.ULE(s.regs[22], s.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_import_slots",
    setup=_setup_import_slots,
    call_handler=_call_import_slots,
    loops=(LoopInvariant(
        label=".Lis_loop",
        invariant=_inv_import_slots,
        variant=lambda e, s: s.regs[21] - s.regs[22],
        havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ===========================================================================
# 14. mako_evm_bridge_prune_acct
# ===========================================================================
def _call_prune_acct(st: SymState, target: str, obs) -> None:
    if target == "mako_db_find_account":
        rc = _UF_FIND_ACC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_set_balance":
        rc = _UF_SET_BAL(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_set_nonce":
        rc = _UF_SET_NONCE(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_set_account_code":
        rc = _UF_SET_CODE(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_prune_acct(e: SymState, r: SymState) -> z3.BoolRef:
    db, addr = e.regs[0], e.regs[1]
    fa = _UF_FIND_ACC(db, addr)
    sb = _UF_SET_BAL(db, addr)
    sn = _UF_SET_NONCE(db, addr, bv64(0))
    sc = _UF_SET_CODE(db, addr, bv64(0), bv64(0))
    return r.regs[0] == z3.If(
        _is_neg(fa), bv64(MAKO_OK),
        z3.If(sb != bv64(0), sb, z3.If(sn != bv64(0), sn, sc)),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_prune_acct",
    call_handler=_call_prune_acct,
    postcond=_post_prune_acct,
))


# ===========================================================================
# 15. mako_evm_bridge_export_one_acct
# ===========================================================================
def _setup_export_one_acct(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("ae", st.regs[1], bv64(EVM_AE_SIZE), writable=False),
    ])


def _call_export_one_acct(st: SymState, target: str, obs) -> None:
    if target == "mako_db_set_balance":
        rc = _UF_SET_BAL(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_set_nonce":
        rc = _UF_SET_NONCE(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_set_account_code":
        rc = _UF_SET_CODE(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_u256_is_zero":
        rc = _UF_U256_ZERO(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_prune_acct":
        rc = _UF_PRUNE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_export_one_acct(e: SymState, r: SymState) -> z3.BoolRef:
    db, ae = e.regs[0], e.regs[1]
    fl = load_le(e.mem, ae + bv64(EVM_AE_FLAGS), 8)
    nonce = load_le(e.mem, ae + bv64(EVM_AE_NONCE), 8)
    cptr = load_le(e.mem, ae + bv64(EVM_AE_CODE_PTR), 8)
    clen = load_le(e.mem, ae + bv64(EVM_AE_CODE_LEN), 8)
    sb = _UF_SET_BAL(db, ae)
    sn = _UF_SET_NONCE(db, ae, nonce)
    sc_set = _UF_SET_CODE(db, ae, cptr, clen)
    sc_clr = _UF_SET_CODE(db, ae, bv64(0), bv64(0))
    ch_zero = _UF_U256_ZERO(ae + bv64(EVM_AE_CODE_HASH))
    code_rc = z3.If(
        clen != bv64(0), sc_set,
        z3.If(ch_zero != bv64(0), sc_clr, bv64(MAKO_OK)),
    )
    exists_rc = z3.If(sb != bv64(0), sb, z3.If(sn != bv64(0), sn, code_rc))
    return r.regs[0] == z3.If(
        (fl & bv64(EVM_AF_EXISTS)) == bv64(0),
        _UF_PRUNE(db, ae),
        exists_rc,
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_export_one_acct",
    setup=_setup_export_one_acct,
    call_handler=_call_export_one_acct,
    postcond=_post_export_one_acct,
))


# ===========================================================================
# 16. mako_evm_bridge_export_accts
# ===========================================================================
def _setup_export_accts(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("st", st.regs[1], bv64(EVM_STATE_SIZE), writable=False),
    ])


def _call_export_accts(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_export_one_acct":
        rc = _UF_EXP_ONE_ACCT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_export_accts(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, s, 48, (19, 20, 21, 22)),
        s.regs[19] == e.regs[0],
        z3.ULE(s.regs[22], s.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_export_accts",
    setup=_setup_export_accts,
    call_handler=_call_export_accts,
    loops=(LoopInvariant(
        label=".Lea_loop",
        invariant=_inv_export_accts,
        variant=lambda e, s: s.regs[21] - s.regs[22],
        havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ===========================================================================
# 17. mako_evm_bridge_export_one_slot
# ===========================================================================
def _setup_export_one_slot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("se", st.regs[1], bv64(EVM_SE_SIZE), writable=False),
    ])


def _call_export_one_slot(st: SymState, target: str, obs) -> None:
    if target == "mako_u256_is_zero":
        rc = _UF_U256_ZERO(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_find_slot_entry":
        rc = _UF_FIND_SLOT(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_db_sstore":
        rc = _UF_SSTORE(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_export_one_slot(e: SymState, r: SymState) -> z3.BoolRef:
    db, se = e.regs[0], e.regs[1]
    sptr = load_le(e.mem, db + bv64(DB_SLOT_PTR), 8)
    slen = load_le(e.mem, db + bv64(DB_SLOT_LEN), 8)
    is_z = _UF_U256_ZERO(se + bv64(EVM_SE_CURRENT))
    fs = _UF_FIND_SLOT(sptr, slen, se, se + bv64(EVM_SE_KEY))
    ss = _UF_SSTORE(db, se, se + bv64(EVM_SE_KEY), se + bv64(EVM_SE_CURRENT))
    return r.regs[0] == z3.If(
        z3.And(is_z != bv64(0), _is_neg(fs)),
        bv64(MAKO_OK),
        ss,
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_export_one_slot",
    setup=_setup_export_one_slot,
    call_handler=_call_export_one_slot,
    postcond=_post_export_one_slot,
))


# ===========================================================================
# 18. mako_evm_bridge_export_slots
# ===========================================================================
def _setup_export_slots(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("st", st.regs[1], bv64(EVM_STATE_SIZE), writable=False),
    ])


def _call_export_slots(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_export_one_slot":
        rc = _UF_EXP_ONE_SLOT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_export_slots(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, s, 48, (19, 20, 21, 22)),
        s.regs[19] == e.regs[0],
        z3.ULE(s.regs[22], s.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_export_slots",
    setup=_setup_export_slots,
    call_handler=_call_export_slots,
    loops=(LoopInvariant(
        label=".Les_loop",
        invariant=_inv_export_slots,
        variant=lambda e, s: s.regs[21] - s.regs[22],
        havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ===========================================================================
# 19. mako_evm_bridge_encode_logs_loop
# ===========================================================================
def _call_enc_logs_loop(st: SymState, target: str, obs) -> None:
    if target == "mako_log_encode":
        rc = _UF_LOG_ENC(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _inv_enc_logs_loop(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, s, 64, (19, 20, 21, 22, 23, 24)),
        s.regs[20] == e.regs[1],
        z3.ULE(s.regs[24], s.regs[20]),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_encode_logs_loop",
    call_handler=_call_enc_logs_loop,
    loops=(LoopInvariant(
        label=".Lell_loop",
        invariant=_inv_enc_logs_loop,
        variant=lambda e, s: s.regs[20] - s.regs[24],
        havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ===========================================================================
# 20. mako_evm_bridge_encode_logs
# ===========================================================================
_EL_W_REM = z3.BitVec("eb_el_w_rem", 64)


def _setup_encode_logs(st: SymState) -> None:
    st_ptr, out_sl = st.regs[0], st.regs[5]
    st.regions.extend([
        MemRegion("st", st_ptr, bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("out_sl", out_sl, bv64(SLICE_SIZE), writable=True),
    ])
    st.path_conds.append(_disj(st_ptr, EVM_STATE_SIZE, out_sl, SLICE_SIZE))


def _call_encode_logs(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_encode_logs_loop":
        rc = _UF_ENC_LOGS_LOOP(st.regs[0], st.regs[1], st.regs[3], st.regs[4])
        st.mem = st.mem.store(st.regs[2] + bv64(8), _EL_W_REM, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_encode_logs(e: SymState, r: SymState) -> z3.BoolRef:
    st_ptr, lstart, lcnt, buf, cap, out_sl = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    llen = load_le(e.mem, st_ptr + bv64(EVM_ST_LOGS_LEN), 8)
    lptr = load_le(e.mem, st_ptr + bv64(EVM_ST_LOGS_PTR), 8)
    half = z3.LShR(cap, 1)
    oob = z3.Or(z3.UGT(lstart, llen), z3.UGT(lcnt, llen - lstart), half == bv64(0))
    loop_rc = _UF_ENC_LOGS_LOOP(lptr + (lstart << 8), lcnt, buf + half, cap - half)
    ok_nonempty = z3.And(lcnt != bv64(0), z3.Not(oob), loop_rc == bv64(0))
    return z3.And(
        r.regs[0] == z3.If(
            lcnt == bv64(0), bv64(MAKO_OK),
            z3.If(oob, bv64(MAKO_ERR_BOUNDS), loop_rc),
        ),
        z3.Implies(lcnt == bv64(0), z3.And(
            load_le(r.mem, out_sl, 8) == buf,
            load_le(r.mem, out_sl + bv64(8), 8) == bv64(0),
        )),
        z3.Implies(ok_nonempty, z3.And(
            load_le(r.mem, out_sl, 8) == buf,
            load_le(r.mem, out_sl + bv64(8), 8) == half - _EL_W_REM,
        )),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_encode_logs",
    setup=_setup_encode_logs,
    call_handler=_call_encode_logs,
    postcond=_post_encode_logs,
))


# ===========================================================================
# 21. mako_evm_bridge_fill_req
# ===========================================================================
def _setup_fill_req(st: SymState) -> None:
    req, tx = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("req", req, bv64(EVM_TXR_SIZE), writable=True),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
    ])
    st.path_conds.append(_disj(req, EVM_TXR_SIZE, tx, TX_SIZE))


def _call_fill_req(st: SymState, target: str, obs) -> None:
    if target in ("mako_bytes_zero", "mako_bytes_copy"):
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_fill_req(e: SymState, r: SymState) -> z3.BoolRef:
    req, tx, spec_id, l1p, darg = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4],
    )
    tx_type = load_le(e.mem, tx + bv64(TX_TYPE), 8)
    tx_flags = load_le(e.mem, tx + bv64(TX_FLAGS), 8)
    max_fee = load_le(e.mem, tx + bv64(TX_MAX_FEE), 8)
    max_prio = load_le(e.mem, tx + bv64(TX_MAX_PRIO_FEE), 8)
    eff_prio = z3.If(z3.ULE(tx_type, bv64(TX_TYPE_EIP2930)), max_fee, max_prio)
    is_create = z3.If((tx_flags & bv64(TX_FLAGS_HAS_TO)) == bv64(0), bv64(1), bv64(0))
    is_sys = z3.ZeroExt(63, z3.Extract(2, 2, tx_flags))
    return z3.And(
        load_le(r.mem, req + bv64(EVM_TXR_TX_TYPE), 8) == tx_type,
        load_le(r.mem, req + bv64(EVM_TXR_SPEC_ID), 8) == spec_id,
        load_le(r.mem, req + bv64(EVM_TXR_IS_CREATE), 8) == is_create,
        load_le(r.mem, req + bv64(EVM_TXR_IS_SYSTEM), 8) == is_sys,
        load_le(r.mem, req + bv64(EVM_TXR_NONCE), 8)
        == load_le(e.mem, tx + bv64(TX_NONCE), 8),
        load_le(r.mem, req + bv64(EVM_TXR_GAS_LIMIT), 8)
        == load_le(e.mem, tx + bv64(TX_GAS_LIMIT), 8),
        load_le(r.mem, req + bv64(EVM_TXR_MAX_FEE), 8) == max_fee,
        load_le(r.mem, req + bv64(EVM_TXR_MAX_PRIO), 8) == eff_prio,
        load_le(r.mem, req + bv64(EVM_TXR_L1_PARAMS), 8) == l1p,
        load_le(r.mem, req + bv64(EVM_TXR_L1_DATA), 8) == darg,
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_fill_req",
    setup=_setup_fill_req,
    call_handler=_call_fill_req,
    postcond=_post_fill_req,
))


# ===========================================================================
# 22. mako_evm_bridge_fill_out
# ===========================================================================
def _setup_fill_out(st: SymState) -> None:
    out, txo, lsl = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out", out, bv64(EBO_SIZE), writable=True),
        MemRegion("txo", txo, bv64(EVM_TXO_SIZE), writable=False),
        MemRegion("lsl", lsl, bv64(SLICE_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(out, EBO_SIZE, txo, EVM_TXO_SIZE),
        _disj(out, EBO_SIZE, lsl, SLICE_SIZE),
    ])


def _call_fill_out(st: SymState, target: str, obs) -> None:
    if target == "mako_bytes_copy":
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_fill_out(e: SymState, r: SymState) -> z3.BoolRef:
    out, txo, lsl, bf, is_dep, da_fp = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    egp = load_le(e.mem, txo + bv64(EVM_TXO_EFF_GAS_PRICE), 8)
    raw_tip = z3.If(z3.UGE(egp, bf), egp - bf, bv64(0))
    eff_tip = z3.If(is_dep != bv64(0), bv64(0), raw_tip)
    return z3.And(
        load_le(r.mem, out + bv64(EBO_STATUS), 8)
        == load_le(e.mem, txo + bv64(EVM_TXO_SUCCESS), 8),
        load_le(r.mem, out + bv64(EBO_GAS_USED), 8)
        == load_le(e.mem, txo + bv64(EVM_TXO_GAS_USED), 8),
        load_le(r.mem, out + bv64(EBO_EFF_TIP), 8) == eff_tip,
        load_le(r.mem, out + bv64(EBO_L1_FEE), 8)
        == load_le(e.mem, txo + bv64(EVM_TXO_L1_FEE_WEI), 8),
        load_le(r.mem, out + bv64(EBO_OP_FEE), 8)
        == load_le(e.mem, txo + bv64(EVM_TXO_OP_FEE_WEI), 8),
        load_le(r.mem, out + bv64(EBO_DA_FOOTPRINT), 8) == da_fp,
        load_le(r.mem, out + bv64(EBO_LOGS_PTR), 8) == load_le(e.mem, lsl, 8),
        load_le(r.mem, out + bv64(EBO_LOGS_LEN), 8) == load_le(e.mem, lsl + bv64(8), 8),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_fill_out",
    setup=_setup_fill_out,
    call_handler=_call_fill_out,
    postcond=_post_fill_out,
))


# ===========================================================================
# 23. mako_evm_bridge_calc_da
# ===========================================================================
def _setup_calc_da(st: SymState) -> None:
    st.regions.append(MemRegion("ctx", st.regs[0], bv64(EBC_SIZE), writable=False))


def _call_calc_da(st: SymState, target: str, obs) -> None:
    if target == "mako_payload_read_da_scalar":
        rc = _UF_DA_SCALAR(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_l1fee_jovian_da_footprint":
        rc = _UF_DA_FP(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_calc_da(e: SymState, r: SymState) -> z3.BoolRef:
    ctx, flz, is_dep = e.regs[0], e.regs[1], e.regs[2]
    flags = load_le(e.mem, ctx + bv64(EBC_FLAGS), 8)
    l1p = load_le(e.mem, ctx + bv64(EBC_L1_PARAMS), 8)
    en = z3.And(
        is_dep == bv64(0),
        z3.Extract(0, 0, flags) == z3.BitVecVal(1, 1),
        l1p != bv64(0),
    )
    return r.regs[0] == z3.If(en, _UF_DA_FP(flz, _UF_DA_SCALAR(l1p)), bv64(0))


register_spec(ProofSpec(
    name="mako_evm_bridge_calc_da",
    setup=_setup_calc_da,
    call_handler=_call_calc_da,
    postcond=_post_calc_da,
))


# ===========================================================================
# 24a. mako_evm_bridge_acct_nonce_at
# ===========================================================================
def _setup_acct_nonce_at(st: SymState) -> None:
    st.regions.append(
        MemRegion("acc", st.regs[0] + (st.regs[1] << 7), bv64(DB_ACC_SIZE), writable=False)
    )


def _post_acct_nonce_at(e: SymState, r: SymState) -> z3.BoolRef:
    acc = e.regs[0] + (e.regs[1] << 7)
    fl = load_le(e.mem, acc + bv64(DB_ACC_FLAGS), 4)
    live = z3.And(
        z3.Extract(0, 0, fl) == z3.BitVecVal(1, 1),
        z3.Extract(3, 3, fl) == z3.BitVecVal(0, 1),
    )
    return r.regs[0] == z3.If(live, load_le(e.mem, acc + bv64(DB_ACC_NONCE), 8), bv64(0))


register_spec(ProofSpec(
    name="mako_evm_bridge_acct_nonce_at",
    setup=_setup_acct_nonce_at,
    postcond=_post_acct_nonce_at,
))


# ===========================================================================
# 24b. mako_evm_bridge_read_nonce
# ===========================================================================
def _setup_read_nonce(st: SymState) -> None:
    st.regions.append(MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=False))


def _call_read_nonce(st: SymState, target: str, obs) -> None:
    if target == "mako_db_find_account":
        rc = _UF_FIND_ACC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_acct_nonce_at":
        rc = _UF_ACCT_NONCE_AT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_read_nonce(e: SymState, r: SymState) -> z3.BoolRef:
    db, addr = e.regs[0], e.regs[1]
    idx = _UF_FIND_ACC(db, addr)
    aptr = load_le(e.mem, db + bv64(DB_ACC_PTR), 8)
    return r.regs[0] == z3.If(_is_neg(idx), bv64(0), _UF_ACCT_NONCE_AT(aptr, idx))


register_spec(ProofSpec(
    name="mako_evm_bridge_read_nonce",
    setup=_setup_read_nonce,
    call_handler=_call_read_nonce,
    postcond=_post_read_nonce,
))


# ===========================================================================
# 25. mako_evm_bridge_sync_in
# ===========================================================================
def _setup_sync_in(st: SymState) -> None:
    st.regions.append(MemRegion("ar", st.regs[0], bv64(BEVM_SIZE), writable=False))


def _call_sync_in(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_import_accts":
        rc = _UF_IMP_ACCTS(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_import_slots":
        rc = _UF_IMP_SLOTS(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_sync_in(e: SymState, r: SymState) -> z3.BoolRef:
    st_ptr = load_le(e.mem, e.regs[0] + bv64(BEVM_STATE), 8)
    db = e.regs[1]
    r1 = _UF_IMP_ACCTS(st_ptr, db)
    r2 = _UF_IMP_SLOTS(st_ptr, db)
    return r.regs[0] == z3.If(r1 != bv64(0), r1, r2)


register_spec(ProofSpec(
    name="mako_evm_bridge_sync_in",
    setup=_setup_sync_in,
    call_handler=_call_sync_in,
    postcond=_post_sync_in,
))


# ===========================================================================
# 26. mako_evm_bridge_sync_out
# ===========================================================================
def _setup_sync_out(st: SymState) -> None:
    st.regions.append(MemRegion("ar", st.regs[1], bv64(BEVM_SIZE), writable=False))


def _call_sync_out(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_export_accts":
        rc = _UF_EXP_ACCTS(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_export_slots":
        rc = _UF_EXP_SLOTS(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_sync_out(e: SymState, r: SymState) -> z3.BoolRef:
    db = e.regs[0]
    st_ptr = load_le(e.mem, e.regs[1] + bv64(BEVM_STATE), 8)
    r1 = _UF_EXP_ACCTS(db, st_ptr)
    r2 = _UF_EXP_SLOTS(db, st_ptr)
    return r.regs[0] == z3.If(r1 != bv64(0), r1, r2)


register_spec(ProofSpec(
    name="mako_evm_bridge_sync_out",
    setup=_setup_sync_out,
    call_handler=_call_sync_out,
    postcond=_post_sync_out,
))


# ===========================================================================
# 27. mako_evm_bridge_prep_l1
# ===========================================================================
def _setup_prep_l1(st: SymState) -> None:
    ctx, out_arg = st.regs[0], st.regs[4]
    st.regions.extend([
        MemRegion("ctx", ctx, bv64(EBC_SIZE), writable=False),
        MemRegion("out_arg", out_arg, bv64(8), writable=True),
    ])
    st.path_conds.append(_disj(ctx, EBC_SIZE, out_arg, 8))


def _call_prep_l1(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_convert_l1_params":
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_bridge_l1_data_arg":
        rc = _UF_L1_ARG(st.regs[0], st.regs[1], st.regs[2], st.regs[3])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_prep_l1(e: SymState, r: SymState) -> z3.BoolRef:
    ctx, spec_id, is_dep, out_arg = e.regs[0], e.regs[1], e.regs[2], e.regs[4]
    l1p = load_le(e.mem, ctx + bv64(EBC_L1_PARAMS), 8)
    rptr = load_le(e.mem, ctx + bv64(EBC_RAW_PTR), 8)
    rlen = load_le(e.mem, ctx + bv64(EBC_RAW_LEN), 8)
    htab = load_le(e.mem, ctx + bv64(EBC_FLZ_HTAB), 8)
    active = z3.And(is_dep == bv64(0), l1p != bv64(0))
    darg = _UF_L1_ARG(rptr, rlen, spec_id, htab)
    return z3.And(
        r.regs[0] == z3.If(active, bv64(1), bv64(0)),
        load_le(r.mem, out_arg, 8) == z3.If(active, darg, bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_prep_l1",
    setup=_setup_prep_l1,
    call_handler=_call_prep_l1,
    postcond=_post_prep_l1,
))


# ===========================================================================
# 28a. mako_evm_bridge_hdr_base_fee
# ===========================================================================
register_spec(ProofSpec(
    name="mako_evm_bridge_hdr_base_fee",
    setup=lambda st: st.regions.append(
        MemRegion("hdr", st.regs[0], bv64(HDR_SIZE), writable=False)
    ),
    postcond=lambda e, r: r.regs[0] == load_le(e.mem, e.regs[0] + bv64(HDR_BASE_FEE), 8),
))


# ===========================================================================
# 28b. mako_evm_bridge_exec_tx_core
# ===========================================================================
_ET_DARG = z3.BitVec("eb_et_darg", 64)
_ET_LSTART = z3.BitVec("eb_et_lstart", 64)
_ET_LCNT = z3.BitVec("eb_et_lcnt", 64)


def _setup_exec_tx_core(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("tx", st.regs[1], bv64(TX_SIZE), writable=False),
        MemRegion("ctx", st.regs[2], bv64(EBC_SIZE), writable=False),
        MemRegion("out", st.regs[3], bv64(EBO_SIZE), writable=True),
        MemRegion("ar", st.regs[4], bv64(BEVM_SIZE), writable=False),
    ])


def _call_exec_tx_core(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_spec_id":
        rc = _UF_SPEC_ID(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target in ("mako_evm_bridge_init_host", "mako_evm_bridge_fill_req",
                  "mako_evm_bridge_fill_out"):
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_bridge_sync_in":
        rc = _UF_SYNC_IN(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_prep_l1":
        rc = _UF_PREP_L1(st.regs[0], st.regs[1], st.regs[2])
        st.mem = st.mem.store(st.regs[4], _ET_DARG, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_exec_tx":
        rc = _UF_EVM_EXEC(st.regs[0])
        st.mem = st.mem.store(st.regs[2] + bv64(EVM_TXO_LOG_START), _ET_LSTART, 8)
        st.mem = st.mem.store(st.regs[2] + bv64(EVM_TXO_LOG_COUNT), _ET_LCNT, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_encode_logs":
        rc = _UF_ENC_LOGS(st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_sync_out":
        rc = _UF_SYNC_OUT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_calc_da":
        rc = _UF_CALC_DA(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_hdr_base_fee":
        rc = _UF_HDR_BF(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_exec_tx_core(e: SymState, r: SymState) -> z3.BoolRef:
    db, ar = e.regs[0], e.regs[4]
    host = load_le(e.mem, ar + bv64(BEVM_HOST), 8)
    st_ptr = load_le(e.mem, ar + bv64(BEVM_STATE), 8)
    rlp_buf = load_le(e.mem, ar + bv64(BEVM_LOG_RLP), 8)
    rlp_cap = load_le(e.mem, ar + bv64(BEVM_LOG_RLP_CAP), 8)
    r1 = _UF_SYNC_IN(ar, db)
    r2 = _UF_EVM_EXEC(host)
    r3 = _UF_ENC_LOGS(st_ptr, _ET_LSTART, _ET_LCNT, rlp_buf, rlp_cap)
    r4 = _UF_SYNC_OUT(db, ar)
    return r.regs[0] == z3.If(
        r1 != bv64(0), r1,
        z3.If(r2 != bv64(0), r2,
              z3.If(r3 != bv64(0), r3, z3.If(r4 != bv64(0), r4, bv64(MAKO_OK)))),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_exec_tx_core",
    stack_limit=1024,
    setup=_setup_exec_tx_core,
    call_handler=_call_exec_tx_core,
    postcond=_post_exec_tx_core,
))


# ===========================================================================
# 28c. mako_evm_bridge_exec_tx
# ===========================================================================
def _call_exec_tx_wrap(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_exec_tx_core":
        rc = _UF_EXEC_CORE(st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_evm_bridge_exec_tx",
    setup=lambda st: st.regions.append(
        MemRegion("ctx", st.regs[2], bv64(EBC_SIZE), writable=False)
    ),
    call_handler=_call_exec_tx_wrap,
    postcond=lambda e, r: r.regs[0] == _UF_EXEC_CORE(
        e.regs[0], e.regs[1], e.regs[2], e.regs[3],
        load_le(e.mem, e.regs[2] + bv64(EBC_ARENA), 8),
    ),
))


# ===========================================================================
# 29. mako_evm_bridge_build_receipt
# ===========================================================================
def _setup_build_receipt(st: SymState) -> None:
    rcpt, ebo = st.regs[0], st.regs[3]
    st.regions.extend([
        MemRegion("rcpt", rcpt, bv64(RCPT_SIZE), writable=True),
        MemRegion("ebo", ebo, bv64(EBO_SIZE), writable=False),
    ])
    st.path_conds.append(_disj(rcpt, RCPT_SIZE, ebo, EBO_SIZE))


def _call_build_receipt(st: SymState, target: str, obs) -> None:
    if target in ("mako_bytes_zero", "mako_bytes_copy"):
        clobber_caller_saved(st, target)
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_build_receipt(e: SymState, r: SymState) -> z3.BoolRef:
    rcpt, tx_type, cum_gas, ebo, dep_fl, dep_n, dep_v = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    return z3.And(
        load_le(r.mem, rcpt + bv64(RCPT_TX_TYPE), 8) == tx_type,
        load_le(r.mem, rcpt + bv64(RCPT_FLAGS), 8) == dep_fl,
        load_le(r.mem, rcpt + bv64(RCPT_STATUS), 8)
        == load_le(e.mem, ebo + bv64(EBO_STATUS), 8),
        load_le(r.mem, rcpt + bv64(RCPT_CUM_GAS), 8) == cum_gas,
        load_le(r.mem, rcpt + bv64(RCPT_DEP_NONCE), 8) == dep_n,
        load_le(r.mem, rcpt + bv64(RCPT_DEP_VER), 8) == dep_v,
        load_le(r.mem, rcpt + bv64(RCPT_LOGS), 8)
        == load_le(e.mem, ebo + bv64(EBO_LOGS_PTR), 8),
        load_le(r.mem, rcpt + bv64(RCPT_LOGS + 8), 8)
        == load_le(e.mem, ebo + bv64(EBO_LOGS_LEN), 8),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_build_receipt",
    setup=_setup_build_receipt,
    call_handler=_call_build_receipt,
    postcond=_post_build_receipt,
))


# ===========================================================================
# 30. mako_evm_bridge_dep_rcpt_meta
# ===========================================================================
def _setup_dep_rcpt_meta(st: SymState) -> None:
    of, ov = st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("of", of, bv64(8), writable=True),
        MemRegion("ov", ov, bv64(8), writable=True),
    ])
    st.path_conds.append(_disj(of, 8, ov, 8))


def _post_dep_rcpt_meta(e: SymState, r: SymState) -> z3.BoolRef:
    tfl, upg, of, ov = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    is_sys = z3.Extract(2, 2, tfl) == z3.BitVecVal(1, 1)
    is_reg = z3.And(z3.Not(is_sys), z3.UGE(upg, bv64(UPG_REGOLITH)))
    is_can = z3.And(is_reg, z3.UGE(upg, bv64(UPG_CANYON)))
    want_fl = z3.If(
        is_can, bv64(RECEIPT_FLAG_STATUS | RECEIPT_FLAG_DEP_NONCE | RECEIPT_FLAG_DEP_VER),
        z3.If(is_reg, bv64(RECEIPT_FLAG_STATUS | RECEIPT_FLAG_DEP_NONCE),
              bv64(RECEIPT_FLAG_STATUS)),
    )
    want_ver = z3.If(is_can, bv64(1), bv64(0))
    return z3.And(
        load_le(r.mem, of, 8) == want_fl,
        load_le(r.mem, ov, 8) == want_ver,
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_dep_rcpt_meta",
    setup=_setup_dep_rcpt_meta,
    postcond=_post_dep_rcpt_meta,
))


# ===========================================================================
# 31. mako_evm_bridge_accrue_blk_normal
# ===========================================================================
def _setup_accrue_blk(st: SymState) -> None:
    out, hdr, ebo = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("ebo", ebo, bv64(EBO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(out, BOUT_SIZE, hdr, HDR_SIZE),
        _disj(out, BOUT_SIZE, ebo, EBO_SIZE),
    ])


def _post_accrue_blk(e: SymState, r: SymState) -> z3.BoolRef:
    out, hdr, ebo, rlen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    gu = load_le(e.mem, ebo + bv64(EBO_GAS_USED), 8)
    tip = load_le(e.mem, ebo + bv64(EBO_EFF_TIP), 8)
    bf = load_le(e.mem, hdr + bv64(HDR_BASE_FEE), 8)
    l1 = load_le(e.mem, ebo + bv64(EBO_L1_FEE), 8)
    op = load_le(e.mem, ebo + bv64(EBO_OP_FEE), 8)
    da = load_le(e.mem, ebo + bv64(EBO_DA_FOOTPRINT), 8)
    return z3.And(
        load_le(r.mem, out + bv64(BOUT_CUM_GAS), 8)
        == load_le(e.mem, out + bv64(BOUT_CUM_GAS), 8) + gu,
        load_le(r.mem, out + bv64(BOUT_CUM_BYTES), 8)
        == load_le(e.mem, out + bv64(BOUT_CUM_BYTES), 8) + rlen,
        load_le(r.mem, out + bv64(BOUT_CUM_DA_FOOTPRINT), 8)
        == _sat_add(load_le(e.mem, out + bv64(BOUT_CUM_DA_FOOTPRINT), 8), da),
        load_le(r.mem, out + bv64(BOUT_USER_TX_COUNT), 8)
        == load_le(e.mem, out + bv64(BOUT_USER_TX_COUNT), 8) + bv64(1),
        load_le(r.mem, out + bv64(BOUT_TOTAL_PRIO_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(BOUT_TOTAL_PRIO_FEES), 8), gu * tip),
        load_le(r.mem, out + bv64(BOUT_TOTAL_BASE_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(BOUT_TOTAL_BASE_FEES), 8), gu * bf),
        load_le(r.mem, out + bv64(BOUT_TOTAL_L1_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(BOUT_TOTAL_L1_FEES), 8), l1),
        load_le(r.mem, out + bv64(BOUT_TOTAL_OP_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(BOUT_TOTAL_OP_FEES), 8), op),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_accrue_blk_normal",
    setup=_setup_accrue_blk,
    postcond=_post_accrue_blk,
))


# ===========================================================================
# 32. mako_evm_bridge_fill_ctx_blk
# ===========================================================================
def _setup_fill_ctx_blk(st: SymState) -> None:
    ctx, cfg, scr = st.regs[0], st.regs[2], st.regs[5]
    st.regions.extend([
        MemRegion("ctx", ctx, bv64(EBC_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(ctx, EBC_SIZE, cfg, BCFG_SIZE),
        _disj(ctx, EBC_SIZE, scr, PSCR_SIZE),
    ])


def _post_fill_ctx_blk(e: SymState, r: SymState) -> z3.BoolRef:
    ctx, hdr, cfg, rptr, rlen, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    fl = load_le(e.mem, cfg + bv64(BCFG_FLAGS), 8)
    return z3.And(
        load_le(r.mem, ctx + bv64(EBC_HDR), 8) == hdr,
        load_le(r.mem, ctx + bv64(EBC_RAW_PTR), 8) == rptr,
        load_le(r.mem, ctx + bv64(EBC_RAW_LEN), 8) == rlen,
        load_le(r.mem, ctx + bv64(EBC_L1_PARAMS), 8)
        == load_le(e.mem, cfg + bv64(BCFG_L1_FEE_PARAMS), 8),
        load_le(r.mem, ctx + bv64(EBC_FLZ_HTAB), 8)
        == load_le(e.mem, scr + bv64(PSCR_FLZ_HTAB), 8),
        load_le(r.mem, ctx + bv64(EBC_CHAIN_ID), 8)
        == load_le(e.mem, cfg + bv64(BCFG_CHAIN_ID), 8),
        load_le(r.mem, ctx + bv64(EBC_UPG_ID), 8)
        == load_le(e.mem, cfg + bv64(BCFG_UPG_ID), 8),
        load_le(r.mem, ctx + bv64(EBC_FLAGS), 8) == z3.ZeroExt(63, z3.Extract(2, 2, fl)),
        load_le(r.mem, ctx + bv64(EBC_ARENA), 8)
        == load_le(e.mem, cfg + bv64(BCFG_EVM_ARENA), 8),
        load_le(r.mem, ctx + bv64(EBC_RESERVED), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_fill_ctx_blk",
    setup=_setup_fill_ctx_blk,
    postcond=_post_fill_ctx_blk,
))


# ===========================================================================
# 33. mako_block_exec_normal_evm
# ===========================================================================
def _setup_blk_normal_evm(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=False),
        MemRegion("out", st.regs[2], bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", st.regs[3], bv64(BCFG_SIZE), writable=False),
        MemRegion("raw_sl", st.regs[4], bv64(SLICE_SIZE), writable=False),
        MemRegion("tx", st.regs[5], bv64(TX_SIZE), writable=False),
        MemRegion("scr", st.regs[6], bv64(PSCR_SIZE), writable=False),
    ])


def _call_blk_normal_evm(st: SymState, target: str, obs) -> None:
    if target in ("mako_evm_bridge_fill_ctx_blk", "mako_evm_bridge_accrue_blk_normal",
                  "mako_evm_bridge_build_receipt"):
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_bridge_exec_tx":
        rc = _UF_BRIDGE_EXEC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_block_record_receipt":
        rc = _UF_BLK_REC(st.regs[0], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_blk_normal_evm(e: SymState, r: SymState) -> z3.BoolRef:
    r1 = _UF_BRIDGE_EXEC(e.regs[0], e.regs[5])
    r2 = _UF_BLK_REC(e.regs[2], e.regs[6])
    return r.regs[0] == z3.If(r1 != bv64(0), r1, r2)


register_spec(ProofSpec(
    name="mako_block_exec_normal_evm",
    stack_limit=1024,
    setup=_setup_blk_normal_evm,
    call_handler=_call_blk_normal_evm,
    postcond=_post_blk_normal_evm,
))


# ===========================================================================
# 34. mako_block_exec_deposit_evm
# ===========================================================================
_BDE_GAS = z3.BitVec("eb_bde_gas", 64)
_BDE_FL = z3.BitVec("eb_bde_fl", 64)
_BDE_VER = z3.BitVec("eb_bde_ver", 64)


def _setup_blk_dep_evm(st: SymState) -> None:
    out, cfg, tx = st.regs[2], st.regs[3], st.regs[4]
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=False),
        MemRegion("out", out, bv64(BOUT_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(BCFG_SIZE), writable=False),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("scr", st.regs[6], bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(out, BOUT_SIZE, cfg, BCFG_SIZE),
        _disj(out, BOUT_SIZE, tx, TX_SIZE),
    ])


def _call_blk_dep_evm(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_read_nonce":
        rc = _UF_READ_NONCE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target in ("mako_evm_bridge_fill_ctx_blk", "mako_evm_bridge_build_receipt"):
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_bridge_exec_tx":
        rc = _UF_BRIDGE_EXEC(st.regs[0], st.regs[1])
        st.mem = st.mem.store(st.regs[3] + bv64(EBO_GAS_USED), _BDE_GAS, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_dep_rcpt_meta":
        st.mem = st.mem.store(st.regs[2], _BDE_FL, 8)
        st.mem = st.mem.store(st.regs[3], _BDE_VER, 8)
        clobber_caller_saved(st, target)
        return
    if target == "mako_block_record_receipt":
        rc = _UF_BLK_REC(st.regs[0], st.regs[2])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_blk_dep_evm(e: SymState, r: SymState) -> z3.BoolRef:
    db, out, cfg, tx, rlen, scr = (
        e.regs[0], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    tfl = load_le(e.mem, tx + bv64(TX_FLAGS), 8)
    upg = load_le(e.mem, cfg + bv64(BCFG_UPG_ID), 8)
    fb = z3.And(z3.Extract(2, 2, tfl) == z3.BitVecVal(1, 1), z3.ULT(upg, bv64(UPG_REGOLITH)))
    r1 = _UF_BRIDGE_EXEC(db, tx)
    r2 = _UF_BLK_REC(out, scr)
    ran = z3.And(z3.Not(fb), r1 == bv64(0))
    return z3.And(
        r.regs[0] == z3.If(fb, bv64(1), z3.If(r1 != bv64(0), r1, r2)),
        z3.Implies(ran, z3.And(
            load_le(r.mem, out + bv64(BOUT_CUM_GAS), 8)
            == load_le(e.mem, out + bv64(BOUT_CUM_GAS), 8) + _BDE_GAS,
            load_le(r.mem, out + bv64(BOUT_CUM_BYTES), 8)
            == load_le(e.mem, out + bv64(BOUT_CUM_BYTES), 8) + rlen,
            load_le(r.mem, out + bv64(BOUT_DEP_COUNT), 8)
            == load_le(e.mem, out + bv64(BOUT_DEP_COUNT), 8) + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_block_exec_deposit_evm",
    stack_limit=1024,
    setup=_setup_blk_dep_evm,
    call_handler=_call_blk_dep_evm,
    postcond=_post_blk_dep_evm,
))


# ===========================================================================
# 35. mako_evm_bridge_accrue_pay_pool
# ===========================================================================
def _setup_accrue_pay(st: SymState) -> None:
    out, hdr, ebo = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out", out, bv64(POUT_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False),
        MemRegion("ebo", ebo, bv64(EBO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(out, POUT_SIZE, hdr, HDR_SIZE),
        _disj(out, POUT_SIZE, ebo, EBO_SIZE),
    ])


def _post_accrue_pay(e: SymState, r: SymState) -> z3.BoolRef:
    out, hdr, ebo, rlen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    gu = load_le(e.mem, ebo + bv64(EBO_GAS_USED), 8)
    tip = load_le(e.mem, ebo + bv64(EBO_EFF_TIP), 8)
    bf = load_le(e.mem, hdr + bv64(HDR_BASE_FEE), 8)
    l1 = load_le(e.mem, ebo + bv64(EBO_L1_FEE), 8)
    op = load_le(e.mem, ebo + bv64(EBO_OP_FEE), 8)
    da = load_le(e.mem, ebo + bv64(EBO_DA_FOOTPRINT), 8)
    return z3.And(
        load_le(r.mem, out + bv64(POUT_CUM_GAS), 8)
        == load_le(e.mem, out + bv64(POUT_CUM_GAS), 8) + gu,
        load_le(r.mem, out + bv64(POUT_CUM_BYTES), 8)
        == load_le(e.mem, out + bv64(POUT_CUM_BYTES), 8) + rlen,
        load_le(r.mem, out + bv64(POUT_CUM_DA_FOOTPRINT), 8)
        == _sat_add(load_le(e.mem, out + bv64(POUT_CUM_DA_FOOTPRINT), 8), da),
        load_le(r.mem, out + bv64(POUT_POOL_INCLUDED), 8)
        == load_le(e.mem, out + bv64(POUT_POOL_INCLUDED), 8) + bv64(1),
        load_le(r.mem, out + bv64(POUT_TOTAL_PRIO_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(POUT_TOTAL_PRIO_FEES), 8), gu * tip),
        load_le(r.mem, out + bv64(POUT_TOTAL_BASE_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(POUT_TOTAL_BASE_FEES), 8), gu * bf),
        load_le(r.mem, out + bv64(POUT_TOTAL_L1_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(POUT_TOTAL_L1_FEES), 8), l1),
        load_le(r.mem, out + bv64(POUT_TOTAL_OP_FEES), 8)
        == _sat_add(load_le(e.mem, out + bv64(POUT_TOTAL_OP_FEES), 8), op),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_accrue_pay_pool",
    setup=_setup_accrue_pay,
    postcond=_post_accrue_pay,
))


# ===========================================================================
# 36. mako_evm_bridge_fill_ctx_pay
# ===========================================================================
def _setup_fill_ctx_pay(st: SymState) -> None:
    ctx, attrs, scr = st.regs[0], st.regs[2], st.regs[5]
    st.regions.extend([
        MemRegion("ctx", ctx, bv64(EBC_SIZE), writable=True),
        MemRegion("attrs", attrs, bv64(PATTR_SIZE), writable=False),
        MemRegion("scr", scr, bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(ctx, EBC_SIZE, attrs, PATTR_SIZE),
        _disj(ctx, EBC_SIZE, scr, PSCR_SIZE),
    ])


def _post_fill_ctx_pay(e: SymState, r: SymState) -> z3.BoolRef:
    ctx, hdr, attrs, rptr, rlen, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    fl = load_le(e.mem, attrs + bv64(PATTR_FLAGS), 8)
    return z3.And(
        load_le(r.mem, ctx + bv64(EBC_HDR), 8) == hdr,
        load_le(r.mem, ctx + bv64(EBC_RAW_PTR), 8) == rptr,
        load_le(r.mem, ctx + bv64(EBC_RAW_LEN), 8) == rlen,
        load_le(r.mem, ctx + bv64(EBC_L1_PARAMS), 8)
        == load_le(e.mem, attrs + bv64(PATTR_L1_FEE_PARAMS), 8),
        load_le(r.mem, ctx + bv64(EBC_FLZ_HTAB), 8)
        == load_le(e.mem, scr + bv64(PSCR_FLZ_HTAB), 8),
        load_le(r.mem, ctx + bv64(EBC_CHAIN_ID), 8)
        == load_le(e.mem, attrs + bv64(PATTR_CHAIN_ID), 8),
        load_le(r.mem, ctx + bv64(EBC_UPG_ID), 8)
        == load_le(e.mem, attrs + bv64(PATTR_UPG_ID), 8),
        load_le(r.mem, ctx + bv64(EBC_FLAGS), 8) == z3.ZeroExt(63, z3.Extract(2, 2, fl)),
        load_le(r.mem, ctx + bv64(EBC_ARENA), 8)
        == load_le(e.mem, attrs + bv64(PATTR_EVM_ARENA), 8),
        load_le(r.mem, ctx + bv64(EBC_RESERVED), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_evm_bridge_fill_ctx_pay",
    setup=_setup_fill_ctx_pay,
    postcond=_post_fill_ctx_pay,
))


# ===========================================================================
# 37. mako_evm_bridge_map_pool_err
# ===========================================================================
register_spec(ProofSpec(
    name="mako_evm_bridge_map_pool_err",
    postcond=lambda e, r: r.regs[0] == z3.If(
        e.regs[0] == bv64(MAKO_ERR_UNDERFLOW), bv64(PAYLOAD_TX_SKIP_BAL),
        z3.If(e.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS), bv64(PAYLOAD_TX_SKIP_GAS),
              z3.If(e.regs[0] == bv64(MAKO_ERR_INVALID), bv64(PAYLOAD_TX_SKIP_FEE),
                    e.regs[0])),
    ),
))


# ===========================================================================
# 38. mako_payload_exec_pool_evm
# ===========================================================================
def _setup_pay_pool_evm(st: SymState) -> None:
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("out", st.regs[2], bv64(POUT_SIZE), writable=True),
        MemRegion("attrs", st.regs[3], bv64(PATTR_SIZE), writable=False),
        MemRegion("tx", st.regs[4], bv64(TX_SIZE), writable=False),
        MemRegion("raw_sl", st.regs[5], bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", st.regs[6], bv64(PSCR_SIZE), writable=False),
    ])


def _call_pay_pool_evm(st: SymState, target: str, obs) -> None:
    if target in ("mako_evm_bridge_fill_ctx_pay", "mako_evm_bridge_accrue_pay_pool",
                  "mako_evm_bridge_build_receipt"):
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_bridge_exec_tx":
        rc = _UF_BRIDGE_EXEC(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_map_pool_err":
        rc = _UF_MAP_ERR(st.regs[0])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_payload_record_receipt":
        rc = _UF_PAY_REC(st.regs[0], st.regs[1], st.regs[3], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_pay_pool_evm(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, tx, raw_sl, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[4], e.regs[5], e.regs[6],
    )
    rptr = load_le(e.mem, raw_sl, 8)
    rlen = load_le(e.mem, raw_sl + bv64(8), 8)
    r1 = _UF_BRIDGE_EXEC(db, tx)
    r2 = _UF_PAY_REC(out, hdr, rptr, rlen, scr)
    return r.regs[0] == z3.If(r1 != bv64(0), _UF_MAP_ERR(r1), r2)


register_spec(ProofSpec(
    name="mako_payload_exec_pool_evm",
    stack_limit=1024,
    setup=_setup_pay_pool_evm,
    call_handler=_call_pay_pool_evm,
    postcond=_post_pay_pool_evm,
))


# ===========================================================================
# 39. mako_payload_exec_deposit_evm
# ===========================================================================
_PDE_GAS = z3.BitVec("eb_pde_gas", 64)
_PDE_FL = z3.BitVec("eb_pde_fl", 64)
_PDE_VER = z3.BitVec("eb_pde_ver", 64)


def _setup_pay_dep_evm(st: SymState) -> None:
    out, attrs, tx, raw_sl = st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    st.regions.extend([
        MemRegion("db", st.regs[0], bv64(DB_SIZE), writable=True),
        MemRegion("hdr", st.regs[1], bv64(HDR_SIZE), writable=True),
        MemRegion("out", out, bv64(POUT_SIZE), writable=True),
        MemRegion("attrs", attrs, bv64(PATTR_SIZE), writable=False),
        MemRegion("tx", tx, bv64(TX_SIZE), writable=False),
        MemRegion("raw_sl", raw_sl, bv64(SLICE_SIZE), writable=False),
        MemRegion("scr", st.regs[6], bv64(PSCR_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disj(out, POUT_SIZE, attrs, PATTR_SIZE),
        _disj(out, POUT_SIZE, tx, TX_SIZE),
        _disj(out, POUT_SIZE, raw_sl, SLICE_SIZE),
    ])


def _call_pay_dep_evm(st: SymState, target: str, obs) -> None:
    if target == "mako_evm_bridge_read_nonce":
        rc = _UF_READ_NONCE(st.regs[0], st.regs[1])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target in ("mako_evm_bridge_fill_ctx_pay", "mako_evm_bridge_build_receipt"):
        clobber_caller_saved(st, target)
        return
    if target == "mako_evm_bridge_exec_tx":
        rc = _UF_BRIDGE_EXEC(st.regs[0], st.regs[1])
        st.mem = st.mem.store(st.regs[3] + bv64(EBO_GAS_USED), _PDE_GAS, 8)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    if target == "mako_evm_bridge_dep_rcpt_meta":
        st.mem = st.mem.store(st.regs[2], _PDE_FL, 8)
        st.mem = st.mem.store(st.regs[3], _PDE_VER, 8)
        clobber_caller_saved(st, target)
        return
    if target == "mako_payload_record_receipt":
        rc = _UF_PAY_REC(st.regs[0], st.regs[1], st.regs[3], st.regs[4], st.regs[5])
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise RuntimeError(f"unexpected call {target}")


def _post_pay_dep_evm(e: SymState, r: SymState) -> z3.BoolRef:
    db, hdr, out, attrs, tx, raw_sl, scr = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6],
    )
    tfl = load_le(e.mem, tx + bv64(TX_FLAGS), 8)
    upg = load_le(e.mem, attrs + bv64(PATTR_UPG_ID), 8)
    rptr = load_le(e.mem, raw_sl, 8)
    rlen = load_le(e.mem, raw_sl + bv64(8), 8)
    fb = z3.And(z3.Extract(2, 2, tfl) == z3.BitVecVal(1, 1), z3.ULT(upg, bv64(UPG_REGOLITH)))
    r1 = _UF_BRIDGE_EXEC(db, tx)
    r2 = _UF_PAY_REC(out, hdr, rptr, rlen, scr)
    ran = z3.And(z3.Not(fb), r1 == bv64(0))
    return z3.And(
        r.regs[0] == z3.If(fb, bv64(1), z3.If(r1 != bv64(0), r1, r2)),
        z3.Implies(ran, z3.And(
            load_le(r.mem, out + bv64(POUT_CUM_GAS), 8)
            == load_le(e.mem, out + bv64(POUT_CUM_GAS), 8) + _PDE_GAS,
            load_le(r.mem, out + bv64(POUT_CUM_BYTES), 8)
            == load_le(e.mem, out + bv64(POUT_CUM_BYTES), 8) + rlen,
            load_le(r.mem, out + bv64(POUT_DEP_INCLUDED), 8)
            == load_le(e.mem, out + bv64(POUT_DEP_INCLUDED), 8) + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_payload_exec_deposit_evm",
    stack_limit=1024,
    setup=_setup_pay_dep_evm,
    call_handler=_call_pay_dep_evm,
    postcond=_post_pay_dep_evm,
))
