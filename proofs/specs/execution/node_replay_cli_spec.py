"""Z3 machine-checked formal specifications for src/execution/node/replay_cli.S (17 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

# Error codes (include/mako/errno.inc)
MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_NOT_FOUND = (1 << 64) - 13
MAKO_ERR_UNSUPPORTED = (1 << 64) - 16

# Layout constants (include/mako/layout.inc, node.inc, replay.inc, replay_cli.inc, cli_defs.inc)
HDR_SIZE = 720
HDR_EXTRA_DATA = 96
BCFG_SIZE = 64
BCFG_UPG_ID = 0
BCFG_CHAIN_ID = 8
BCFG_BF_MODE = 16
BCFG_FLAGS = 24
BCFG_L1_FEE_PARAMS = 32
BCFG_MAX_BLOCK_BYTES = 48

RACC_CODE_PTR = 64
RACC_CODE_LEN = 72
RACC_FLAGS = 80
RACC_RESERVED = 88
RACC_SIZE = 96
RSLOT_SIZE = 96

RBND_PARENT = 0
RBND_HEADER = 8
RBND_TX_SLICES = 16
RBND_TX_COUNT = 24
RBND_PRE_ACCS = 32
RBND_PRE_ACC_COUNT = 40
RBND_PRE_SLOTS = 48
RBND_PRE_SLOT_COUNT = 56
RBND_WITNESS_NODES = 64
RBND_WITNESS_COUNT = 72
RBND_CFG = 80
RBND_FLAGS = 88
RBND_PRE_ROOT = 96
RBND_CHAIN_ID = 128
RBND_SIZE = 144

RCTX_BOUT = 0
RCTX_SCR = 8
RCTX_MPT = 16
RCTX_RLP_TMP = 24
RCTX_RLP_CAP = 32
RCTX_IO_VT = 40
RCTX_SIZE = 48

RRES_SIZE = 192
DB_SR_ACCT_MPT = 0
DB_SR_ACCT_NODES = 8
DB_SR_ACCT_MAX = 16
DB_SR_STOR_MPT = 24
DB_SR_STOR_NODES = 32
DB_SR_STOR_MAX = 40
PSCR_TRIE_BLD = 0
PSCR_SR_SCR = 8
PSCR_HDR_RLP_BUF = 16
PSCR_HDR_RLP_CAP = 24
PSCR_RLP_TMP_BUF = 32
PSCR_RLP_TMP_CAP = 40
PSCR_IO_VT = 48
PSCR_FLZ_HTAB = 56
BOUT_RCPT_SLICES = 80
BOUT_RCPT_ARENA = 88
BOUT_RCPT_ARENA_CAP = 96
BOUT_TX_CAP = 104

MRP_MAGIC = 0x50524B4D
MRP_VERSION = 1
MRP_MAX_EXTRA_LEN = 32
MRP_ACC_FIXED_BYTES = 64
MRP_MAGIC_OFF = 0
MRP_VER_OFF = 4
MRP_CHAIN_ID = 8
MRP_UPG_ID = 16
MRP_BF_MODE = 24
MRP_BLK_FLAGS = 32
MRP_REPLAY_FLAGS = 40
MRP_ACC_COUNT = 48
MRP_SLOT_COUNT = 56
MRP_TX_COUNT = 64
MRP_WITNESS_COUNT = 72
MRP_MAX_BLK_BYTES = 80
MRP_HAS_L1_PARAMS = 88
MRP_PRE_ROOT = 96
MRP_L1_PARAMS = 128
MRP_PARENT_EXTRA_LEN = 208
MRP_BLOCK_EXTRA_LEN = 216
MRP_PARENT_EXTRA = 224
MRP_BLOCK_EXTRA = 256
MRP_PARENT_HDR = 288
MRP_BLOCK_HDR = 1008
MRP_HDR_SIZE = 1728

RCAR_MAX_ACC = 64
RCAR_MAX_SLOT = 128
RCAR_MAX_TX = 64
RCAR_MAX_WIT = 128
RCAR_MPT_NODE_CAP = 128
RCAR_RCPT_ARENA_CAP = 8192
RCAR_HDR_RLP_CAP = 2048
RCAR_RLP_TMP_CAP = 4096
RCAR_WIT_RLP_CAP = 512
RCAR_SR_SCR = 160
RCAR_PSCR = 208
RCAR_BOUT = 288
RCAR_BND = 816
RCAR_RCTX = 1024
RCAR_RRES = 1072
RCAR_RCPT_SL = 59536
RCAR_RCPT_ARENA = 60560
RCAR_HDR_RLP = 68752
RCAR_RLP_TMP = 70800
RCAR_WIT_RLP = 74896
RCAR_FLZ_HTAB = 75408
RCAR_TRIE = 108176
RCAR_ACCT_MPT = 163536
RCAR_ACCT_NODES = 169088
RCAR_STOR_MPT = 234624
RCAR_STOR_NODES = 240176
RCAR_WIT_MPT = 305712
RCAR_WIT_NODES = 311264
RCAR_EVM_MAX_ACCTS = 64
RCAR_EVM_MAX_SLOTS = 128
RCAR_EVM_MAX_TRANS = 32
RCAR_EVM_MAX_JRN = 256
RCAR_EVM_MAX_LOGS = 64
RCAR_EVM_FRAME_CAP = 198656
RCAR_EVM_CODE_CAP = 16384
RCAR_EVM_LOG_RLP_CAP = 8192
RCAR_EVM_LOG_DATA_CAP = 8192
RCAR_EVM_ARENA = 442336
RCAR_EVM_STATE = 442528
RCAR_EVM_HOST = 442656
RCAR_EVM_VT = 442816
RCAR_EVM_ENV = 442944
RCAR_EVM_ACCTS = 443168
RCAR_EVM_SLOTS = 451360
RCAR_EVM_TRANS = 467744
RCAR_EVM_JRN = 471840
RCAR_EVM_LOGS = 488224
RCAR_EVM_FRAME_ARENA = 504608
RCAR_EVM_CODE_ARENA = 703264
RCAR_EVM_LOG_RLP = 719648
RCAR_EVM_LOG_DATA = 727840
RCAR_SIZE = 736032

BEVM_STATE = 0
BEVM_HOST = 8
BEVM_VT = 16
BEVM_ENV = 24
BEVM_ACCTS = 32
BEVM_ACCTS_CAP = 40
BEVM_SLOTS = 48
BEVM_SLOTS_CAP = 56
BEVM_TRANS = 64
BEVM_TRANS_CAP = 72
BEVM_JRN = 80
BEVM_JRN_CAP = 88
BEVM_LOGS = 96
BEVM_LOGS_CAP = 104
BEVM_FRAME_ARENA = 112
BEVM_FRAME_CAP = 120
BEVM_CODE_ARENA = 128
BEVM_CODE_CAP = 136
BEVM_LOG_RLP = 144
BEVM_LOG_RLP_CAP = 152
BEVM_LOG_DATA_BUF = 160
BEVM_LOG_DATA_CAP = 168
BEVM_RESERVED0 = 176
BEVM_RESERVED1 = 184

IO_VT_SIZE = 64
CLI_CFG_SIZE = 96
LOG_LEVEL_ERROR = 0
LOG_LEVEL_INFO = 2

# Fixed symbolic bases so _fast_interval_disjoint resolves disjointness in O(1).
_BASE_BUF = bv64(0x10000000)
_BASE_OUT = bv64(0x20000000)
_BASE_AUX1 = bv64(0x30000000)
_BASE_AUX2 = bv64(0x40000000)
_BASE_AUX3 = bv64(0x50000000)
_BASE_ARENA = bv64(0x60000000)
_BASE_IO = bv64(0x70000000)
_BASE_CFG = bv64(0x71000000)
_BASE_RES = bv64(0x72000000)
_BASE_SYM = bv64(0x78000000)


def _fresh_rc(st: SymState, tag: str) -> z3.BitVecRef:
    v = z3.BitVec(f"{tag}_{st.steps}", 64)
    st.path_conds.append(z3.Or(v == bv64(MAKO_OK), v == bv64(MAKO_ERR_INVALID)))
    return v


def _fresh_rc_bnd(st: SymState, tag: str) -> z3.BitVecRef:
    v = z3.BitVec(f"{tag}_{st.steps}", 64)
    st.path_conds.append(z3.Or(v == bv64(MAKO_OK), v == bv64(MAKO_ERR_BOUNDS)))
    return v


def _obl(st: SymState, obls: List[Tuple[str, z3.BoolRef]], name: str, cond: z3.BoolRef) -> None:
    pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obls.append((name, z3.Implies(pc, cond)))


def _setup_sym_rodata(st: SymState, symbols: List[Tuple[str, int, bool]]) -> None:
    off = 0
    for name, size, writable in symbols:
        addr = bv64(0x78000000 + off)
        st.sym_addrs[name] = addr
        st.regions.append(MemRegion(name, addr, bv64(size), writable=writable))
        off += ((size + 0xFFFFF) // 0x100000) * 0x100000


# ----------------------------------------------------------------------------
# 1. mako_mrp_read_u64(buf, total, off, out_val) -> MAKO_OK or MAKO_ERR_BOUNDS
# ----------------------------------------------------------------------------
def _setup_read_u64(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.regs[3] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("out", _BASE_OUT, bv64(8), writable=True),
    ])


def _post_read_u64(e: SymState, r: SymState) -> z3.BoolRef:
    in_bounds = z3.And(z3.ULE(e.regs[2], e.regs[1]), z3.UGE(e.regs[1] - e.regs[2], bv64(8)))
    return z3.If(
        in_bounds,
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, _BASE_OUT, 8) == load_le(e.mem, _BASE_BUF + e.regs[2], 8),
        ),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_mrp_read_u64",
    setup=_setup_read_u64,
    postcond=_post_read_u64,
))


# ----------------------------------------------------------------------------
# 2. mako_mrp_copy_hdr(dst, src_hdr, extra_ptr, extra_len)
# ----------------------------------------------------------------------------
def _setup_copy_hdr(st: SymState) -> None:
    st.regs[0] = _BASE_OUT
    st.regs[1] = _BASE_BUF
    st.regions.extend([
        MemRegion("dst", _BASE_OUT, bv64(HDR_SIZE), writable=True),
        MemRegion("src", _BASE_BUF, bv64(HDR_SIZE), writable=False),
    ])


def _ch_copy_hdr(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_copy":
        obligations.append(("copy_hdr_dst", st.regs[0] == _BASE_OUT))
        obligations.append(("copy_hdr_src", st.regs[1] == _BASE_BUF))
        obligations.append(("copy_hdr_len", st.regs[2] == bv64(HDR_SIZE)))
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_mrp_copy_hdr")


def _post_copy_hdr(e: SymState, r: SymState) -> z3.BoolRef:
    exp_ptr = z3.If(e.regs[3] == bv64(0), bv64(0), e.regs[2])
    return z3.And(
        load_le(r.mem, _BASE_OUT + bv64(HDR_EXTRA_DATA), 8) == exp_ptr,
        load_le(r.mem, _BASE_OUT + bv64(HDR_EXTRA_DATA + 8), 8) == e.regs[3],
    )


register_spec(ProofSpec(
    name="mako_mrp_copy_hdr",
    setup=_setup_copy_hdr,
    call_handler=_ch_copy_hdr,
    postcond=_post_copy_hdr,
))


# ----------------------------------------------------------------------------
# 3. mako_mrp_check_hdr_bounds(buf, len) -> MAKO_OK or MAKO_ERR_INVALID
# ----------------------------------------------------------------------------
def _setup_check_hdr_bounds(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.append(MemRegion("buf", _BASE_BUF, total, writable=False))


def _post_check_hdr_bounds(e: SymState, r: SymState) -> z3.BoolRef:
    ok_cond = z3.And(
        z3.UGE(e.regs[1], bv64(MRP_HDR_SIZE)),
        load_le(e.mem, _BASE_BUF + bv64(MRP_MAGIC_OFF), 4) == z3.BitVecVal(MRP_MAGIC, 32),
        load_le(e.mem, _BASE_BUF + bv64(MRP_VER_OFF), 4) == z3.BitVecVal(MRP_VERSION, 32),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_HAS_L1_PARAMS), 8), bv64(1)),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_PARENT_EXTRA_LEN), 8), bv64(MRP_MAX_EXTRA_LEN)),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_BLOCK_EXTRA_LEN), 8), bv64(MRP_MAX_EXTRA_LEN)),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_ACC_COUNT), 8), bv64(RCAR_MAX_ACC)),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_SLOT_COUNT), 8), bv64(RCAR_MAX_SLOT)),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_TX_COUNT), 8), bv64(RCAR_MAX_TX)),
        z3.ULE(load_le(e.mem, _BASE_BUF + bv64(MRP_WITNESS_COUNT), 8), bv64(RCAR_MAX_WIT)),
    )
    return z3.If(ok_cond, r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_mrp_check_hdr_bounds",
    setup=_setup_check_hdr_bounds,
    postcond=_post_check_hdr_bounds,
))


# ----------------------------------------------------------------------------
# 4. mako_mrp_bind_hdr(buf, bnd, bcfg, parent_out, block_out)
# ----------------------------------------------------------------------------
def _setup_bind_hdr(st: SymState) -> None:
    st.regs[0] = _BASE_BUF
    st.regs[1] = _BASE_OUT
    st.regs[2] = _BASE_AUX1
    st.regs[3] = _BASE_AUX2
    st.regs[4] = _BASE_AUX3
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, bv64(MRP_HDR_SIZE), writable=False),
        MemRegion("bnd", _BASE_OUT, bv64(RBND_SIZE), writable=True),
        MemRegion("bcfg", _BASE_AUX1, bv64(BCFG_SIZE), writable=True),
        MemRegion("parent", _BASE_AUX2, bv64(HDR_SIZE), writable=True),
        MemRegion("block", _BASE_AUX3, bv64(HDR_SIZE), writable=True),
    ])


def _ch_bind_hdr(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_bytes_copy":
        obligations.append(("bind_pre_root_dst", st.regs[0] == _BASE_OUT + bv64(RBND_PRE_ROOT)))
        obligations.append(("bind_pre_root_src", st.regs[1] == _BASE_BUF + bv64(MRP_PRE_ROOT)))
        obligations.append(("bind_pre_root_len", st.regs[2] == bv64(32)))
        clobber_caller_saved(st, f"bc_{st.steps}")
        return
    if target == "mako_mrp_copy_hdr":
        clobber_caller_saved(st, f"ch_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_mrp_bind_hdr")


def _post_bind_hdr(e: SymState, r: SymState) -> z3.BoolRef:
    has_l1 = load_le(e.mem, _BASE_BUF + bv64(MRP_HAS_L1_PARAMS), 8)
    l1_ok = z3.Implies(
        has_l1 != bv64(0),
        load_le(r.mem, _BASE_AUX1 + bv64(BCFG_L1_FEE_PARAMS), 8) == _BASE_BUF + bv64(MRP_L1_PARAMS),
    )
    return z3.And(
        load_le(r.mem, _BASE_AUX1 + bv64(BCFG_UPG_ID), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_UPG_ID), 8),
        load_le(r.mem, _BASE_AUX1 + bv64(BCFG_CHAIN_ID), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_CHAIN_ID), 8),
        load_le(r.mem, _BASE_AUX1 + bv64(BCFG_BF_MODE), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_BF_MODE), 8),
        load_le(r.mem, _BASE_AUX1 + bv64(BCFG_FLAGS), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_BLK_FLAGS), 8),
        load_le(r.mem, _BASE_AUX1 + bv64(BCFG_MAX_BLOCK_BYTES), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_MAX_BLK_BYTES), 8),
        load_le(r.mem, _BASE_OUT + bv64(RBND_CFG), 8) == _BASE_AUX1,
        load_le(r.mem, _BASE_OUT + bv64(RBND_FLAGS), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_REPLAY_FLAGS), 8),
        load_le(r.mem, _BASE_OUT + bv64(RBND_CHAIN_ID), 8)
        == load_le(e.mem, _BASE_BUF + bv64(MRP_CHAIN_ID), 8),
        load_le(r.mem, _BASE_OUT + bv64(RBND_PARENT), 8) == _BASE_AUX2,
        load_le(r.mem, _BASE_OUT + bv64(RBND_HEADER), 8) == _BASE_AUX3,
        l1_ok,
    )


register_spec(ProofSpec(
    name="mako_mrp_bind_hdr",
    setup=_setup_bind_hdr,
    call_handler=_ch_bind_hdr,
    postcond=_post_bind_hdr,
))


# ----------------------------------------------------------------------------
# 5. mako_mrp_parse_one_acc(buf, total, off_io, out_acc) -> MAKO_OK or BOUNDS
# ----------------------------------------------------------------------------
def _setup_parse_one_acc(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.regs[2] = _BASE_AUX1
    st.regs[3] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("off_io", _BASE_AUX1, bv64(8), writable=True),
        MemRegion("out_acc", _BASE_OUT, bv64(RACC_SIZE), writable=True),
    ])


def _ch_parse_one_acc(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_copy":
        obligations.append(("poa_copy_dst", st.regs[0] == _BASE_OUT))
        obligations.append(("poa_copy_len", st.regs[2] == bv64(MRP_ACC_FIXED_BYTES)))
        clobber_caller_saved(st, f"poa_cp_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_mrp_parse_one_acc")


def _post_parse_one_acc(e: SymState, r: SymState) -> z3.BoolRef:
    off0 = load_le(e.mem, _BASE_AUX1, 8)
    total = e.regs[1]
    hdr_ok = z3.And(z3.ULE(off0, total), z3.UGE(total - off0, bv64(MRP_ACC_FIXED_BYTES + 8)))
    clen = load_le(e.mem, _BASE_BUF + off0 + bv64(MRP_ACC_FIXED_BYTES), 8)
    code_ok = z3.ULE(clen, total - (off0 + bv64(MRP_ACC_FIXED_BYTES + 8)))
    all_ok = z3.And(hdr_ok, code_ok)
    exp_cptr = z3.If(clen == bv64(0), bv64(0), _BASE_BUF + off0 + bv64(MRP_ACC_FIXED_BYTES + 8))
    return z3.If(
        all_ok,
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, _BASE_OUT + bv64(RACC_CODE_PTR), 8) == exp_cptr,
            load_le(r.mem, _BASE_OUT + bv64(RACC_CODE_LEN), 8) == clen,
            load_le(r.mem, _BASE_OUT + bv64(RACC_FLAGS), 8) == bv64(0),
            load_le(r.mem, _BASE_OUT + bv64(RACC_RESERVED), 8) == bv64(0),
            load_le(r.mem, _BASE_AUX1, 8) == off0 + bv64(MRP_ACC_FIXED_BYTES + 8) + clen,
        ),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_mrp_parse_one_acc",
    setup=_setup_parse_one_acc,
    call_handler=_ch_parse_one_acc,
    postcond=_post_parse_one_acc,
))


# ----------------------------------------------------------------------------
# 6. mako_mrp_parse_accs(buf, total, off_io, out_accs, count)
# ----------------------------------------------------------------------------
def _setup_parse_accs(st: SymState) -> None:
    total = st.regs[1]
    count = st.regs[4]
    st.regs[0] = _BASE_BUF
    st.regs[2] = _BASE_AUX1
    st.regs[3] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.path_conds.append(z3.ULE(count, bv64(RCAR_MAX_ACC)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("off_io", _BASE_AUX1, bv64(8), writable=True),
        MemRegion("out_accs", _BASE_OUT, bv64(RCAR_MAX_ACC * RACC_SIZE), writable=True),
    ])


def _ch_parse_accs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mrp_parse_one_acc":
        _obl(st, obligations, "pa_buf", st.regs[0] == _BASE_BUF)
        _obl(st, obligations, "pa_off", st.regs[2] == _BASE_AUX1)
        clobber_caller_saved(st, f"poa_{st.steps}")
        st.regs[0] = _fresh_rc_bnd(st, "poa_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_mrp_parse_accs")


def _inv_parse_accs(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        s.sp == e.sp - bv64(64),
        s.regs[19] == _BASE_BUF,
        s.regs[20] == e.regs[1],
        s.regs[21] == _BASE_AUX1,
        s.regs[22] == _BASE_OUT,
        s.regs[23] == e.regs[4],
        z3.ULE(s.regs[24], e.regs[4]),
        load_le(s.mem, s.sp + bv64(0), 8) == e.regs[29],
        load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
        load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
        load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
        load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
        load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
        load_le(s.mem, s.sp + bv64(48), 8) == e.regs[23],
        load_le(s.mem, s.sp + bv64(56), 8) == e.regs[24],
    )


register_spec(ProofSpec(
    name="mako_mrp_parse_accs",
    setup=_setup_parse_accs,
    call_handler=_ch_parse_accs,
    loops=[LoopInvariant(
        label=".Lmpa_loop",
        invariant=_inv_parse_accs,
        variant=lambda e, s: e.regs[4] - s.regs[24],
        havoc_regs=list(range(25)),
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_BOUNDS)),
))


# ----------------------------------------------------------------------------
# 7. mako_mrp_parse_slots(buf, total, off_io, count, ptr_out)
# ----------------------------------------------------------------------------
def _setup_parse_slots(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.regs[2] = _BASE_AUX1
    st.regs[4] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("off_io", _BASE_AUX1, bv64(8), writable=True),
        MemRegion("ptr_out", _BASE_OUT, bv64(8), writable=True),
    ])


def _post_parse_slots(e: SymState, r: SymState) -> z3.BoolRef:
    off0 = load_le(e.mem, _BASE_AUX1, 8)
    total = e.regs[1]
    cnt = e.regs[3]
    blen = (cnt + (cnt << 1)) << 5
    ok_cond = z3.And(
        z3.ULE(off0, total),
        z3.ULE(cnt, bv64(RCAR_MAX_SLOT)),
        z3.ULE(blen, total - off0),
    )
    return z3.If(
        ok_cond,
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, _BASE_OUT, 8) == z3.If(cnt == bv64(0), bv64(0), _BASE_BUF + off0),
            load_le(r.mem, _BASE_AUX1, 8) == off0 + blen,
        ),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_mrp_parse_slots",
    setup=_setup_parse_slots,
    postcond=_post_parse_slots,
))


# ----------------------------------------------------------------------------
# 8. mako_mrp_parse_one_slice(buf, total, off_io, out_sl)
# ----------------------------------------------------------------------------
def _setup_parse_one_slice(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.regs[2] = _BASE_AUX1
    st.regs[3] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("off_io", _BASE_AUX1, bv64(8), writable=True),
        MemRegion("out_sl", _BASE_OUT, bv64(16), writable=True),
    ])


def _post_parse_one_slice(e: SymState, r: SymState) -> z3.BoolRef:
    off0 = load_le(e.mem, _BASE_AUX1, 8)
    total = e.regs[1]
    len_ok = z3.And(z3.ULE(off0, total), z3.UGE(total - off0, bv64(8)))
    sl_len = load_le(e.mem, _BASE_BUF + off0, 8)
    pay_ok = z3.ULE(sl_len, total - (off0 + bv64(8)))
    all_ok = z3.And(len_ok, pay_ok)
    exp_ptr = z3.If(sl_len == bv64(0), bv64(0), _BASE_BUF + off0 + bv64(8))
    return z3.If(
        all_ok,
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, _BASE_OUT, 8) == exp_ptr,
            load_le(r.mem, _BASE_OUT + bv64(8), 8) == sl_len,
            load_le(r.mem, _BASE_AUX1, 8) == off0 + bv64(8) + sl_len,
        ),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_mrp_parse_one_slice",
    setup=_setup_parse_one_slice,
    postcond=_post_parse_one_slice,
))


# ----------------------------------------------------------------------------
# 9. mako_mrp_parse_slices(buf, total, off_io, out_arr, count)
# ----------------------------------------------------------------------------
def _setup_parse_slices(st: SymState) -> None:
    total = st.regs[1]
    count = st.regs[4]
    st.regs[0] = _BASE_BUF
    st.regs[2] = _BASE_AUX1
    st.regs[3] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.path_conds.append(z3.ULE(count, bv64(RCAR_MAX_WIT)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("off_io", _BASE_AUX1, bv64(8), writable=True),
        MemRegion("out_arr", _BASE_OUT, bv64(RCAR_MAX_WIT * 16), writable=True),
    ])


def _ch_parse_slices(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mrp_parse_one_slice":
        _obl(st, obligations, "psl_buf", st.regs[0] == _BASE_BUF)
        _obl(st, obligations, "psl_off", st.regs[2] == _BASE_AUX1)
        clobber_caller_saved(st, f"pos_{st.steps}")
        st.regs[0] = _fresh_rc_bnd(st, "pos_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_mrp_parse_slices")


def _inv_parse_slices(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        s.sp == e.sp - bv64(64),
        s.regs[19] == _BASE_BUF,
        s.regs[20] == e.regs[1],
        s.regs[21] == _BASE_AUX1,
        s.regs[22] == _BASE_OUT,
        s.regs[23] == e.regs[4],
        z3.ULE(s.regs[24], e.regs[4]),
        load_le(s.mem, s.sp + bv64(0), 8) == e.regs[29],
        load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
        load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
        load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
        load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
        load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
        load_le(s.mem, s.sp + bv64(48), 8) == e.regs[23],
        load_le(s.mem, s.sp + bv64(56), 8) == e.regs[24],
    )


register_spec(ProofSpec(
    name="mako_mrp_parse_slices",
    setup=_setup_parse_slices,
    call_handler=_ch_parse_slices,
    loops=[LoopInvariant(
        label=".Lmpsl_loop",
        invariant=_inv_parse_slices,
        variant=lambda e, s: e.regs[4] - s.regs[24],
        havoc_regs=list(range(25)),
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_BOUNDS)),
))


# ----------------------------------------------------------------------------
# 10. mako_mrp_decode(buf, len, r_arena, bnd)
# ----------------------------------------------------------------------------
def _setup_mrp_decode(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.regs[2] = _BASE_ARENA
    st.regs[3] = _BASE_OUT
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.extend([
        MemRegion("buf", _BASE_BUF, total, writable=False),
        MemRegion("r_arena", _BASE_ARENA, bv64(RCAR_SIZE), writable=True),
        MemRegion("bnd", _BASE_OUT, bv64(RBND_SIZE), writable=True),
    ])


def _ch_mrp_decode(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mrp_check_hdr_bounds":
        clobber_caller_saved(st, f"chb_{st.steps}")
        rc = _fresh_rc(st, "chb_rc")
        st.regs[0] = rc
        # On success, buf has at least MRP_HDR_SIZE readable bytes.
        st.path_conds.append(
            z3.Implies(rc == bv64(MAKO_OK), z3.UGE(st.regs[20], bv64(MRP_HDR_SIZE)))
        )
        return
    if target == "mako_mrp_bind_hdr":
        clobber_caller_saved(st, f"bh_{st.steps}")
        return
    if target in ("mako_mrp_parse_accs", "mako_mrp_parse_slots", "mako_mrp_parse_slices"):
        off_ptr = st.regs[2]
        clobber_caller_saved(st, f"p_{st.steps}")
        rc = _fresh_rc_bnd(st, "p_rc")
        st.regs[0] = rc
        new_off = z3.BitVec(f"off_{st.steps}", 64)
        st.mem = st.mem.store(off_ptr, new_off, 8)
        return
    raise AssertionError(f"unexpected call {target} in mako_mrp_decode")


register_spec(ProofSpec(
    name="mako_mrp_decode",
    setup=_setup_mrp_decode,
    call_handler=_ch_mrp_decode,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    ),
))


# ----------------------------------------------------------------------------
# 11. mako_replay_arena_init_db(r_arena)
# ----------------------------------------------------------------------------
def _setup_arena_init_db(st: SymState) -> None:
    st.regs[0] = _BASE_ARENA
    st.regions.append(MemRegion("r_arena", _BASE_ARENA, bv64(RCAR_SIZE), writable=True))


def _ch_arena_init_db(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_db_init":
        obligations.append(("db_init_ptr", st.regs[0] == _BASE_ARENA))
        clobber_caller_saved(st, f"dbi_{st.steps}")
        return
    if target == "mako_db_bind_tables":
        obligations.append(("dbt_db", st.regs[0] == _BASE_ARENA))
        obligations.append(("dbt_ac", st.regs[2] == bv64(RCAR_MAX_ACC)))
        obligations.append(("dbt_sc", st.regs[4] == bv64(RCAR_MAX_SLOT)))
        clobber_caller_saved(st, f"dbt_{st.steps}")
        return
    if target == "mako_db_bind_code_journal":
        obligations.append(("dbc_db", st.regs[0] == _BASE_ARENA))
        clobber_caller_saved(st, f"dbc_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_arena_init_db")


register_spec(ProofSpec(
    name="mako_replay_arena_init_db",
    setup=_setup_arena_init_db,
    call_handler=_ch_arena_init_db,
    postcond=lambda e, r: z3.BoolVal(True),
))


# ----------------------------------------------------------------------------
# 12. mako_replay_arena_init_ctx(r_arena, io)
# ----------------------------------------------------------------------------
def _setup_arena_init_ctx(st: SymState) -> None:
    st.regs[0] = _BASE_ARENA
    st.regs[1] = _BASE_IO
    st.regions.extend([
        MemRegion("r_arena", _BASE_ARENA, bv64(RCAR_SIZE), writable=True),
        MemRegion("io", _BASE_IO, bv64(IO_VT_SIZE), writable=False),
    ])


def _ch_arena_init_ctx(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        clobber_caller_saved(st, f"cz_{st.steps}")
        return
    if target == "mako_mpt_init":
        obligations.append(("wit_mpt_ptr", st.regs[0] == _BASE_ARENA + bv64(RCAR_WIT_MPT)))
        obligations.append(("wit_nodes_ptr", st.regs[1] == _BASE_ARENA + bv64(RCAR_WIT_NODES)))
        obligations.append(("wit_nodes_cap", st.regs[2] == bv64(RCAR_MPT_NODE_CAP)))
        clobber_caller_saved(st, f"mpt_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_arena_init_ctx")


def _post_arena_init_ctx(e: SymState, r: SymState) -> z3.BoolRef:
    sr = _BASE_ARENA + bv64(RCAR_SR_SCR)
    ps = _BASE_ARENA + bv64(RCAR_PSCR)
    bo = _BASE_ARENA + bv64(RCAR_BOUT)
    rc = _BASE_ARENA + bv64(RCAR_RCTX)
    return z3.And(
        load_le(r.mem, sr + bv64(DB_SR_ACCT_MPT), 8) == _BASE_ARENA + bv64(RCAR_ACCT_MPT),
        load_le(r.mem, sr + bv64(DB_SR_ACCT_NODES), 8) == _BASE_ARENA + bv64(RCAR_ACCT_NODES),
        load_le(r.mem, sr + bv64(DB_SR_ACCT_MAX), 8) == bv64(RCAR_MPT_NODE_CAP),
        load_le(r.mem, sr + bv64(DB_SR_STOR_MPT), 8) == _BASE_ARENA + bv64(RCAR_STOR_MPT),
        load_le(r.mem, sr + bv64(DB_SR_STOR_NODES), 8) == _BASE_ARENA + bv64(RCAR_STOR_NODES),
        load_le(r.mem, sr + bv64(DB_SR_STOR_MAX), 8) == bv64(RCAR_MPT_NODE_CAP),
        load_le(r.mem, ps + bv64(PSCR_TRIE_BLD), 8) == _BASE_ARENA + bv64(RCAR_TRIE),
        load_le(r.mem, ps + bv64(PSCR_SR_SCR), 8) == sr,
        load_le(r.mem, ps + bv64(PSCR_HDR_RLP_BUF), 8) == _BASE_ARENA + bv64(RCAR_HDR_RLP),
        load_le(r.mem, ps + bv64(PSCR_HDR_RLP_CAP), 8) == bv64(RCAR_HDR_RLP_CAP),
        load_le(r.mem, ps + bv64(PSCR_RLP_TMP_BUF), 8) == _BASE_ARENA + bv64(RCAR_RLP_TMP),
        load_le(r.mem, ps + bv64(PSCR_RLP_TMP_CAP), 8) == bv64(RCAR_RLP_TMP_CAP),
        load_le(r.mem, ps + bv64(PSCR_IO_VT), 8) == _BASE_IO,
        load_le(r.mem, ps + bv64(PSCR_FLZ_HTAB), 8) == _BASE_ARENA + bv64(RCAR_FLZ_HTAB),
        load_le(r.mem, bo + bv64(BOUT_RCPT_SLICES), 8) == _BASE_ARENA + bv64(RCAR_RCPT_SL),
        load_le(r.mem, bo + bv64(BOUT_RCPT_ARENA), 8) == _BASE_ARENA + bv64(RCAR_RCPT_ARENA),
        load_le(r.mem, bo + bv64(BOUT_RCPT_ARENA_CAP), 8) == bv64(RCAR_RCPT_ARENA_CAP),
        load_le(r.mem, bo + bv64(BOUT_TX_CAP), 8) == bv64(RCAR_MAX_TX),
        load_le(r.mem, rc + bv64(RCTX_BOUT), 8) == bo,
        load_le(r.mem, rc + bv64(RCTX_SCR), 8) == ps,
        load_le(r.mem, rc + bv64(RCTX_MPT), 8) == _BASE_ARENA + bv64(RCAR_WIT_MPT),
        load_le(r.mem, rc + bv64(RCTX_RLP_TMP), 8) == _BASE_ARENA + bv64(RCAR_WIT_RLP),
        load_le(r.mem, rc + bv64(RCTX_RLP_CAP), 8) == bv64(RCAR_WIT_RLP_CAP),
        load_le(r.mem, rc + bv64(RCTX_IO_VT), 8) == _BASE_IO,
    )


register_spec(ProofSpec(
    name="mako_replay_arena_init_ctx",
    setup=_setup_arena_init_ctx,
    call_handler=_ch_arena_init_ctx,
    postcond=_post_arena_init_ctx,
))


# ----------------------------------------------------------------------------
# 13. mako_replay_emit_result_log(io, chain_id, res, fd, lvl)
# ----------------------------------------------------------------------------
_LOG_SYMS = [
    ("mako_replay_s_msg_done", 16, False),
    ("mako_cli_s_k_chain", 8, False),
    ("mako_replay_s_k_block", 8, False),
    ("mako_replay_s_k_txs", 8, False),
    ("mako_replay_s_k_gas", 8, False),
    ("mako_replay_s_k_ns", 8, False),
    ("mako_replay_s_k_state", 8, False),
    ("mako_replay_s_k_hash", 8, False),
    ("mako_replay_s_k_err", 8, False),
]


def _setup_emit_log(st: SymState) -> None:
    st.regs[0] = _BASE_IO
    st.regs[2] = _BASE_RES
    st.regions.extend([
        MemRegion("io", _BASE_IO, bv64(IO_VT_SIZE), writable=False),
        MemRegion("res", _BASE_RES, bv64(RRES_SIZE), writable=False),
    ])
    _setup_sym_rodata(st, _LOG_SYMS)


def _ch_emit_log(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_log_begin":
        _obl(st, obligations, "log_begin_lvl", st.regs[2] == st.regs[23])
        _obl(st, obligations, "log_begin_ts", st.regs[1] == st.regs[24])
        clobber_caller_saved(st, f"lg_{st.steps}")
        return
    if target in (
        "mako_io_clock_ns", "mako_json_w_init",
        "mako_log_kv_u64", "mako_log_kv_hex64", "mako_log_flush",
    ):
        clobber_caller_saved(st, f"lg_{st.steps}")
        if target == "mako_log_flush":
            st.regs[0] = _fresh_rc(st, "fl_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_emit_result_log")


register_spec(ProofSpec(
    name="mako_replay_emit_result_log",
    setup=_setup_emit_log,
    call_handler=_ch_emit_log,
    stack_limit=384,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# ----------------------------------------------------------------------------
# 14. mako_replay_run_mrp(mrp_buf, mrp_len, expected_chain_id, io, r_arena, res_out)
# ----------------------------------------------------------------------------
def _setup_run_mrp(st: SymState) -> None:
    total = st.regs[1]
    st.regs[0] = _BASE_BUF
    st.regs[3] = _BASE_IO
    st.regs[4] = _BASE_ARENA
    st.regs[5] = _BASE_RES
    st.path_conds.append(z3.ULE(total, bv64(0x100000)))
    st.regions.extend([
        MemRegion("mrp_buf", _BASE_BUF, total, writable=False),
        MemRegion("io", _BASE_IO, bv64(IO_VT_SIZE), writable=False),
        MemRegion("r_arena", _BASE_ARENA, bv64(RCAR_SIZE), writable=True),
        MemRegion("res_out", _BASE_RES, bv64(RRES_SIZE), writable=True),
    ])


def _ch_run_mrp(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in (
        "mako_replay_reset_result", "mako_replay_arena_init_db",
        "mako_replay_arena_init_ctx", "mako_replay_arena_init_evm",
    ):
        clobber_caller_saved(st, f"rm_{st.steps}")
        return
    if target in ("mako_mrp_decode", "mako_replay_block"):
        clobber_caller_saved(st, f"rm_{st.steps}")
        v = z3.BitVec(f"rm_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            v == bv64(MAKO_OK),
            v == bv64(MAKO_ERR_INVALID),
            v == bv64(MAKO_ERR_BOUNDS),
        ))
        st.regs[0] = v
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_run_mrp")


register_spec(ProofSpec(
    name="mako_replay_run_mrp",
    setup=_setup_run_mrp,
    call_handler=_ch_run_mrp,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    ),
))


# ----------------------------------------------------------------------------
# 15. mako_replay_load_source(io, cfg, dst_buf, dst_cap, ptr_out, len_out)
# ----------------------------------------------------------------------------
_FIX_SYMS = [
    ("mako_replay_fixture_base_b1", 4096, False),
    ("mako_replay_fixture_base_b1_len", 8, False),
]


def _setup_load_source(st: SymState) -> None:
    cap = st.regs[3]
    st.regs[0] = _BASE_IO
    st.regs[1] = _BASE_CFG
    st.regs[2] = _BASE_BUF
    st.regs[4] = _BASE_OUT
    st.regs[5] = _BASE_AUX1
    st.path_conds.append(z3.ULE(cap, bv64(0x100000)))
    st.regions.extend([
        MemRegion("io", _BASE_IO, bv64(IO_VT_SIZE), writable=False),
        MemRegion("cfg", _BASE_CFG, bv64(CLI_CFG_SIZE), writable=False),
        MemRegion("dst_buf", _BASE_BUF, cap, writable=True),
        MemRegion("ptr_out", _BASE_OUT, bv64(8), writable=True),
        MemRegion("len_out", _BASE_AUX1, bv64(8), writable=True),
    ])
    _setup_sym_rodata(st, _FIX_SYMS)


def _ch_load_source(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_io_disk_read":
        clobber_caller_saved(st, f"dr_{st.steps}")
        v = z3.BitVec(f"dr_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(v > bv64(0), z3.ULE(v, bv64(0x10000))),
            v == bv64(MAKO_ERR_UNSUPPORTED),
            v == bv64(MAKO_ERR_NOT_FOUND),
            v == bv64(MAKO_ERR_INVALID),
        ))
        st.regs[0] = v
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_load_source")


register_spec(ProofSpec(
    name="mako_replay_load_source",
    setup=_setup_load_source,
    call_handler=_ch_load_source,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# ----------------------------------------------------------------------------
# 16. mako_replay_cli_run(io, cfg, r_arena, res_out)
# ----------------------------------------------------------------------------
def _setup_cli_run(st: SymState) -> None:
    st.regs[0] = _BASE_IO
    st.regs[1] = _BASE_CFG
    st.regs[2] = _BASE_ARENA
    st.regs[3] = _BASE_RES
    st.regions.extend([
        MemRegion("io", _BASE_IO, bv64(IO_VT_SIZE), writable=False),
        MemRegion("cfg", _BASE_CFG, bv64(CLI_CFG_SIZE), writable=False),
        MemRegion("r_arena", _BASE_ARENA, bv64(RCAR_SIZE), writable=True),
        MemRegion("res_out", _BASE_RES, bv64(RRES_SIZE), writable=True),
    ])


def _ch_cli_run(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_replay_load_source":
        ptr_out = st.regs[4]
        len_out = st.regs[5]
        clobber_caller_saved(st, f"ls_{st.steps}")
        rc = _fresh_rc(st, "ls_rc")
        st.regs[0] = rc
        st.mem = st.mem.store(ptr_out, z3.BitVec(f"p_{st.steps}", 64), 8)
        st.mem = st.mem.store(len_out, z3.BitVec(f"l_{st.steps}", 64), 8)
        return
    if target == "mako_replay_run_mrp":
        clobber_caller_saved(st, f"rr_{st.steps}")
        st.regs[0] = _fresh_rc(st, "rr_rc")
        return
    if target == "mako_replay_emit_result_log":
        obligations.append(("log_fd_stderr", st.regs[3] == bv64(2)))
        obligations.append(("log_lvl_valid", z3.Or(
            st.regs[4] == bv64(LOG_LEVEL_INFO),
            st.regs[4] == bv64(LOG_LEVEL_ERROR),
        )))
        clobber_caller_saved(st, f"el_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_cli_run")


register_spec(ProofSpec(
    name="mako_replay_cli_run",
    setup=_setup_cli_run,
    call_handler=_ch_cli_run,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# ----------------------------------------------------------------------------
# 17. mako_replay_cli_run_static(io, cfg)
# ----------------------------------------------------------------------------
def _setup_cli_run_static(st: SymState) -> None:
    st.regs[0] = _BASE_IO
    st.regs[1] = _BASE_CFG
    st.regions.extend([
        MemRegion("io", _BASE_IO, bv64(IO_VT_SIZE), writable=False),
        MemRegion("cfg", _BASE_CFG, bv64(CLI_CFG_SIZE), writable=False),
    ])
    _setup_sym_rodata(st, [("mako_replay_cli_arena", RCAR_SIZE, True)])


def _ch_cli_run_static(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_replay_cli_run":
        arena = st.sym_addrs["mako_replay_cli_arena"]
        obligations.append(("static_io", st.regs[0] == _BASE_IO))
        obligations.append(("static_cfg", st.regs[1] == _BASE_CFG))
        obligations.append(("static_arena", st.regs[2] == arena))
        obligations.append(("static_res", st.regs[3] == arena + bv64(RCAR_RRES)))
        clobber_caller_saved(st, f"crs_{st.steps}")
        st.regs[0] = _fresh_rc(st, "crs_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_replay_cli_run_static")


register_spec(ProofSpec(
    name="mako_replay_cli_run_static",
    setup=_setup_cli_run_static,
    call_handler=_ch_cli_run_static,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# ----------------------------------------------------------------------------
# 18. mako_replay_arena_init_evm(r_arena)
# ----------------------------------------------------------------------------
def _setup_arena_init_evm(st: SymState) -> None:
    st.regs[0] = _BASE_ARENA
    st.regions.append(MemRegion("r_arena", _BASE_ARENA, bv64(RCAR_SIZE), writable=True))


def _post_arena_init_evm(e: SymState, r: SymState) -> z3.BoolRef:
    ea = _BASE_ARENA + bv64(RCAR_EVM_ARENA)
    return z3.And(
        load_le(r.mem, ea + bv64(BEVM_STATE), 8) == _BASE_ARENA + bv64(RCAR_EVM_STATE),
        load_le(r.mem, ea + bv64(BEVM_HOST), 8) == _BASE_ARENA + bv64(RCAR_EVM_HOST),
        load_le(r.mem, ea + bv64(BEVM_VT), 8) == _BASE_ARENA + bv64(RCAR_EVM_VT),
        load_le(r.mem, ea + bv64(BEVM_ENV), 8) == _BASE_ARENA + bv64(RCAR_EVM_ENV),
        load_le(r.mem, ea + bv64(BEVM_ACCTS), 8) == _BASE_ARENA + bv64(RCAR_EVM_ACCTS),
        load_le(r.mem, ea + bv64(BEVM_ACCTS_CAP), 8) == bv64(RCAR_EVM_MAX_ACCTS),
        load_le(r.mem, ea + bv64(BEVM_SLOTS), 8) == _BASE_ARENA + bv64(RCAR_EVM_SLOTS),
        load_le(r.mem, ea + bv64(BEVM_SLOTS_CAP), 8) == bv64(RCAR_EVM_MAX_SLOTS),
        load_le(r.mem, ea + bv64(BEVM_TRANS), 8) == _BASE_ARENA + bv64(RCAR_EVM_TRANS),
        load_le(r.mem, ea + bv64(BEVM_TRANS_CAP), 8) == bv64(RCAR_EVM_MAX_TRANS),
        load_le(r.mem, ea + bv64(BEVM_JRN), 8) == _BASE_ARENA + bv64(RCAR_EVM_JRN),
        load_le(r.mem, ea + bv64(BEVM_JRN_CAP), 8) == bv64(RCAR_EVM_MAX_JRN),
        load_le(r.mem, ea + bv64(BEVM_LOGS), 8) == _BASE_ARENA + bv64(RCAR_EVM_LOGS),
        load_le(r.mem, ea + bv64(BEVM_LOGS_CAP), 8) == bv64(RCAR_EVM_MAX_LOGS),
        load_le(r.mem, ea + bv64(BEVM_FRAME_ARENA), 8) == _BASE_ARENA + bv64(RCAR_EVM_FRAME_ARENA),
        load_le(r.mem, ea + bv64(BEVM_FRAME_CAP), 8) == bv64(RCAR_EVM_FRAME_CAP),
        load_le(r.mem, ea + bv64(BEVM_CODE_ARENA), 8) == _BASE_ARENA + bv64(RCAR_EVM_CODE_ARENA),
        load_le(r.mem, ea + bv64(BEVM_CODE_CAP), 8) == bv64(RCAR_EVM_CODE_CAP),
        load_le(r.mem, ea + bv64(BEVM_LOG_RLP), 8) == _BASE_ARENA + bv64(RCAR_EVM_LOG_RLP),
        load_le(r.mem, ea + bv64(BEVM_LOG_RLP_CAP), 8) == bv64(RCAR_EVM_LOG_RLP_CAP),
        load_le(r.mem, ea + bv64(BEVM_LOG_DATA_BUF), 8) == _BASE_ARENA + bv64(RCAR_EVM_LOG_DATA),
        load_le(r.mem, ea + bv64(BEVM_LOG_DATA_CAP), 8) == bv64(RCAR_EVM_LOG_DATA_CAP),
        load_le(r.mem, ea + bv64(BEVM_RESERVED0), 8) == bv64(0),
        load_le(r.mem, ea + bv64(BEVM_RESERVED1), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_replay_arena_init_evm",
    setup=_setup_arena_init_evm,
    postcond=_post_arena_init_evm,
))
