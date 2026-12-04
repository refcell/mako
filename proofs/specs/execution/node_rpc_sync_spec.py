"""100% formal machine-code Z3 specs for src/execution/node/rpc_sync.S (12 functions).

Verifies:
- Live MakoEthRpcExt initialization + EIP-1186 proof scratch binding (`mako_node_bind_rpc_ext`),
- Bounds-safe Engine server tx/receipt slice accessors (`mako_node_eng_last_tx_cnt`,
  `mako_node_eng_work_tx_at`, `mako_node_eng_rcpt_at`, `mako_node_eng_recover_sender`),
- Bounded tx hashing (`mako_node_hash_eng_txs`), receipt/log decoding and mirroring
  (`mako_node_sync_rcpt_logs`, `mako_node_fill_rcpt_addrs`, `mako_node_fill_eth_rcpt_rec`,
  `mako_node_sync_one_tx_rcpt`, `mako_node_sync_block_with_txs`, `mako_node_sync_eng_block_ex`).
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access as _chk_mem, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Fixed non-overlapping canonical bases for fast QF_BV _fast_interval_disjoint proofs.
ARENA_BASE = 0x1000_0000
ENG_BASE = 0x1200_0000
RPC_BASE = 0x1300_0000
EBLK_BASE = 0x1400_0000
SL_ARR_BASE = 0x1500_0000
SL_OUT_BASE = 0x1600_0000
HASHES_BASE = 0x1700_0000
TX_BASE = 0x1800_0000
RCPT_BASE = 0x1900_0000
EREC_BASE = 0x1A00_0000
TXH_BASE = 0x1B00_0000
PSCR_BASE = 0x1C00_0000
IO_CUM_BASE = 0x1D00_0000
IO_LOG_BASE = 0x1E00_0000
PAYLOAD_BASE = 0x1F00_0000
FROM_BASE = 0x2000_0000

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_FULL = (1 << 64) - 14

ENG_MAX_TXS = 16
ENGS_SIZE = 400
ENGS_PSCR = 24
ENGS_CHAIN_ID = 200
ENGS_WORK_TX_SLICES = 168
ENGS_WORK_TX_CAP = 176
ENGS_RCPT_SLICES = 320
ENGS_LAST_TX_CNT = 392

ENGBLK_SIZE = 800
ENGBLK_HASH = 720
HDR_NUMBER = 8
HDR_BASE_FEE = 40

ETHS_SIZE = 320
ETH_RCPT_SIZE = 480
ETH_RCPT_BLK_NUM = 64
ETH_RCPT_TX_INDEX = 72
ETH_RCPT_GAS_USED = 80
ETH_RCPT_CUM_GAS = 88
ETH_RCPT_EFF_GAS_PRICE = 96
ETH_RCPT_STATUS = 104
ETH_RCPT_TX_TYPE = 112
ETH_RCPT_FLAGS = 120
ETH_RCPT_FROM = 128
ETH_RCPT_TO = 160
ETH_RCPT_CONTRACT = 192
ETH_RCPT_BLOOM = 224
ETH_RCPT_F_VALID = 1
ETH_RCPT_F_HAS_TO = 2
ETH_RCPT_F_HAS_CONTRACT = 4

ETH_LOG_SIZE = 272
TX_SIZE = 384
TX_TYPE = 0
TX_FLAGS = 8
TX_NONCE = 24
MAKO_TX_DEPOSIT = 0x7E
RECEIPT_SIZE = 320
RECEIPT_FLAGS = 8
RECEIPT_CUM_GAS = 24
RECEIPT_DEP_NONCE = 32
RECEIPT_LOGS = 48
PSCR_SIZE = 80

CAR_RPC_SRV = 1744
CAR_ENG_SR = 412288
CAR_RPC_EXT = 651168
CAR_RPC_LOGS = 651264
CAR_RPC_LOGS_CAP = 32
CAR_RPC_LOG_DATA = 659968
CAR_RPC_LOG_DATA_CAP = 4096
CAR_RPC_PROOF_NODES = 664064
CAR_RPC_PROOF_NODES_CAP = 64
CAR_RPC_PROOF_ARENA = 665088
CAR_RPC_PROOF_ARENA_CAP = 8192
CAR_SIZE = 673792


def _pcond(st: SymState) -> z3.BoolRef:
    return z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)




def _ret_err_or_ok(st: SymState, tag: str) -> z3.BitVecRef:
    r = z3.BitVec(f"{tag}_{st.steps}", 64)
    st.path_conds.append(z3.Or(
        r == bv64(MAKO_OK),
        r == bv64(MAKO_ERR_INVALID),
        r == bv64(MAKO_ERR_BOUNDS),
        r == bv64(MAKO_ERR_FULL),
    ))
    return r


# ----------------------------------------------------------------------------
# 1. mako_node_bind_rpc_ext
# ----------------------------------------------------------------------------

def _setup_bind_rpc_ext(st: SymState) -> None:
    st.regs[0] = bv64(ARENA_BASE)
    st.regions.extend([MemRegion("arena", bv64(ARENA_BASE), bv64(CAR_SIZE), writable=True)])


def _ch_bind_rpc_ext(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ethrpc_ext_init":
        obligations.append((
            f"bre_init_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ARENA_BASE + CAR_RPC_EXT),
                st.regs[1] == bv64(ARENA_BASE + CAR_RPC_LOGS),
                st.regs[2] == bv64(CAR_RPC_LOGS_CAP),
                st.regs[3] == bv64(ARENA_BASE + CAR_RPC_LOG_DATA),
                st.regs[4] == bv64(CAR_RPC_LOG_DATA_CAP),
            )),
        ))
        clobber_caller_saved(st, f"brei_{st.steps}")
        return
    if target == "mako_ethrpc_ext_bind_proof":
        obligations.append((
            f"bre_prf_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ARENA_BASE + CAR_RPC_EXT),
                st.regs[1] == bv64(ARENA_BASE + CAR_ENG_SR),
                st.regs[2] == bv64(ARENA_BASE + CAR_RPC_PROOF_NODES),
                st.regs[3] == bv64(CAR_RPC_PROOF_NODES_CAP),
                st.regs[4] == bv64(ARENA_BASE + CAR_RPC_PROOF_ARENA),
                st.regs[5] == bv64(CAR_RPC_PROOF_ARENA_CAP),
            )),
        ))
        clobber_caller_saved(st, f"brep_{st.steps}")
        return
    if target == "mako_ethrpc_bind_ext":
        obligations.append((
            f"bre_bind_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ARENA_BASE + CAR_RPC_SRV),
                st.regs[1] == bv64(ARENA_BASE + CAR_RPC_EXT),
            )),
        ))
        clobber_caller_saved(st, f"breb_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_bind_rpc_ext")


register_spec(ProofSpec(
    name="mako_node_bind_rpc_ext",
    setup=_setup_bind_rpc_ext,
    call_handler=_ch_bind_rpc_ext,
    postcond=lambda e, r: z3.BoolVal(True),
))


# ----------------------------------------------------------------------------
# 2. mako_node_eng_last_tx_cnt
# ----------------------------------------------------------------------------

def _setup_eng_last_tx_cnt(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regions.extend([MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False)])


def _post_eng_last_tx_cnt(e: SymState, r: SymState) -> z3.BoolRef:
    wtx = load_le(e.mem, bv64(ENG_BASE + ENGS_WORK_TX_SLICES), 8)
    wcap = load_le(e.mem, bv64(ENG_BASE + ENGS_WORK_TX_CAP), 8)
    rcpt = load_le(e.mem, bv64(ENG_BASE + ENGS_RCPT_SLICES), 8)
    cnt = load_le(e.mem, bv64(ENG_BASE + ENGS_LAST_TX_CNT), 8)
    ok = z3.And(
        wtx != bv64(0),
        rcpt != bv64(0),
        z3.ULE(cnt, wcap),
        z3.ULE(cnt, bv64(ENG_MAX_TXS)),
    )
    return z3.And(
        z3.ULE(r.regs[0], bv64(ENG_MAX_TXS)),
        r.regs[0] == z3.If(ok, cnt, bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_node_eng_last_tx_cnt",
    setup=_setup_eng_last_tx_cnt,
    postcond=_post_eng_last_tx_cnt,
))


# ----------------------------------------------------------------------------
# 3 & 4. mako_node_eng_work_tx_at & mako_node_eng_rcpt_at
# ----------------------------------------------------------------------------

def _setup_eng_slice_at(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regs[1] = z3.BitVec("idx", 64)
    st.regs[2] = bv64(SL_OUT_BASE)
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("sl_arr", bv64(SL_ARR_BASE), bv64(ENG_MAX_TXS * 16), writable=False),
        MemRegion("sl_out", bv64(SL_OUT_BASE), bv64(16), writable=True),
    ])


def _pre_work_tx_at(e: SymState) -> z3.BoolRef:
    p = load_le(e.mem, bv64(ENG_BASE + ENGS_WORK_TX_SLICES), 8)
    return z3.Or(p == bv64(0), p == bv64(SL_ARR_BASE))


def _post_slice_at(ptr_off: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        p = load_le(e.mem, bv64(ENG_BASE + ptr_off), 8)
        cap = load_le(e.mem, bv64(ENG_BASE + ENGS_WORK_TX_CAP), 8)
        idx = e.regs[1]
        in_b = z3.And(p != bv64(0), z3.ULT(idx, cap), z3.ULT(idx, bv64(ENG_MAX_TXS)))
        elem = bv64(SL_ARR_BASE) + (idx << 4)
        return z3.If(
            in_b,
            z3.And(
                r.regs[0] == bv64(MAKO_OK),
                load_le(r.mem, bv64(SL_OUT_BASE), 8) == load_le(e.mem, elem, 8),
                load_le(r.mem, bv64(SL_OUT_BASE + 8), 8) == load_le(e.mem, elem + bv64(8), 8),
            ),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        )
    return _post


register_spec(ProofSpec(
    name="mako_node_eng_work_tx_at",
    setup=_setup_eng_slice_at,
    precond=_pre_work_tx_at,
    postcond=_post_slice_at(ENGS_WORK_TX_SLICES),
))


def _pre_rcpt_at(e: SymState) -> z3.BoolRef:
    p = load_le(e.mem, bv64(ENG_BASE + ENGS_RCPT_SLICES), 8)
    return z3.Or(p == bv64(0), p == bv64(SL_ARR_BASE))


register_spec(ProofSpec(
    name="mako_node_eng_rcpt_at",
    setup=_setup_eng_slice_at,
    precond=_pre_rcpt_at,
    postcond=_post_slice_at(ENGS_RCPT_SLICES),
))


# ----------------------------------------------------------------------------
# 5. mako_node_hash_eng_txs
# ----------------------------------------------------------------------------

def _setup_hash_eng_txs(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regs[1] = z3.BitVec("tx_cnt", 64)
    st.regs[2] = bv64(HASHES_BASE)
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("hashes", bv64(HASHES_BASE), bv64(ENG_MAX_TXS * 32), writable=True),
        MemRegion("payload", bv64(PAYLOAD_BASE), bv64(4096), writable=False),
    ])


def _ch_hash_eng_txs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_node_eng_work_tx_at":
        obligations.append((
            f"het_at_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ENG_BASE),
                z3.ULT(st.regs[1], bv64(ENG_MAX_TXS)),
            )),
        ))
        _chk_mem(st, st.regs[2], 16, True, obligations, f"het_sl_0x{st.pc:x}")
        out_p = st.regs[2]
        clobber_caller_saved(st, f"heta_{st.steps}")
        rc = _ret_err_or_ok(st, "heta_rc")
        sp = z3.BitVec(f"het_sp_{st.steps}", 64)
        sl = z3.BitVec(f"het_sl_{st.steps}", 64)
        st.path_conds.append(z3.Or(sp == bv64(0), sp == bv64(PAYLOAD_BASE)))
        st.path_conds.append(z3.ULE(sl, bv64(4096)))
        st.mem = st.mem.store(out_p, sp, 8)
        st.mem = st.mem.store(out_p + bv64(8), sl, 8)
        st.regs[0] = rc
        return
    if target == "mako_keccak256":
        _chk_mem(st, st.regs[0], 32, True, obligations, f"het_k_out_0x{st.pc:x}")
        obligations.append((
            f"het_k_in_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.Or(st.regs[2] == bv64(0), st.regs[1] == bv64(PAYLOAD_BASE))),
        ))
        clobber_caller_saved(st, f"hetk_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_hash_eng_txs")


register_spec(ProofSpec(
    name="mako_node_hash_eng_txs",
    setup=_setup_hash_eng_txs,
    call_handler=_ch_hash_eng_txs,
    loops=[LoopInvariant(
        label=".Lnhet_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(80),
            s.regs[19] == bv64(ENG_BASE),
            s.regs[20] == bv64(HASHES_BASE),
            z3.ULE(s.regs[21], bv64(ENG_MAX_TXS)),
            z3.ULE(s.regs[22], s.regs[21]),
            z3.UGE(s.regs[23], bv64(512)),
            z3.ULE(s.regs[23], bv64(512) + s.regs[22] * bv64(4096)),
            load_le(s.mem, s.sp + bv64(0), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
            load_le(s.mem, s.sp + bv64(48), 8) == e.regs[23],
        ),
        variant=lambda e, s: z3.If(
            z3.ULT(s.regs[22], s.regs[21]), s.regs[21] - s.regs[22], bv64(0)
        ),
        havoc_regs=tuple(range(24)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.UGE(r.regs[0], bv64(512)),
))


# ----------------------------------------------------------------------------
# 6. mako_node_eng_recover_sender
# ----------------------------------------------------------------------------

def _setup_eng_recover_sender(st: SymState) -> None:
    st.regs[0] = bv64(FROM_BASE)
    st.regs[1] = bv64(TX_BASE)
    st.regs[2] = bv64(ENG_BASE)
    st.regions.extend([
        MemRegion("from", bv64(FROM_BASE), bv64(20), writable=True),
        MemRegion("tx", bv64(TX_BASE), bv64(TX_SIZE), writable=False),
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("pscr", bv64(PSCR_BASE), bv64(PSCR_SIZE), writable=False),
    ])


def _pre_eng_recover_sender(e: SymState) -> z3.BoolRef:
    p = load_le(e.mem, bv64(ENG_BASE + ENGS_PSCR), 8)
    return z3.Or(p == bv64(0), p == bv64(PSCR_BASE))


def _ch_eng_recover_sender(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_block_recover_sender":
        obligations.append((
            f"ers_args_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(FROM_BASE),
                st.regs[1] == bv64(TX_BASE),
                st.regs[3] == bv64(PSCR_BASE),
            )),
        ))
        clobber_caller_saved(st, f"ers_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "ers_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_eng_recover_sender")


register_spec(ProofSpec(
    name="mako_node_eng_recover_sender",
    setup=_setup_eng_recover_sender,
    precond=_pre_eng_recover_sender,
    call_handler=_ch_eng_recover_sender,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))


# ----------------------------------------------------------------------------
# 7. mako_node_sync_rcpt_logs
# ----------------------------------------------------------------------------

def _setup_sync_rcpt_logs(st: SymState) -> None:
    st.regs[0] = bv64(RPC_BASE)
    st.regs[1] = bv64(RCPT_BASE)
    st.regs[2] = bv64(EBLK_BASE)
    st.regs[3] = bv64(TXH_BASE)
    st.regs[4] = z3.BitVec("tx_idx", 64)
    st.regs[5] = bv64(IO_LOG_BASE)
    st.regions.extend([
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
        MemRegion("rcpt", bv64(RCPT_BASE), bv64(RECEIPT_SIZE), writable=False),
        MemRegion("eblk", bv64(EBLK_BASE), bv64(ENGBLK_SIZE), writable=False),
        MemRegion("txh", bv64(TXH_BASE), bv64(32), writable=False),
        MemRegion("iolog", bv64(IO_LOG_BASE), bv64(8), writable=True),
    ])


def _ch_sync_rcpt_logs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        _chk_mem(st, st.regs[0], ETH_LOG_SIZE, True, obligations, f"srl_z_0x{st.pc:x}")
        obligations.append((
            f"srl_zl_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[1] == bv64(ETH_LOG_SIZE)),
        ))
        clobber_caller_saved(st, f"srlz_{st.steps}")
        return
    if target == "mako_log_decode":
        _chk_mem(st, st.regs[0], 176, True, obligations, f"srl_ld0_0x{st.pc:x}")
        _chk_mem(st, st.regs[1], 16, True, obligations, f"srl_ld1_0x{st.pc:x}")
        cur_p = st.regs[1]
        clobber_caller_saved(st, f"srlld_{st.steps}")
        st.mem = st.mem.store(cur_p + bv64(8), z3.BitVec(f"srl_cl_{st.steps}", 64), 8)
        st.regs[0] = _ret_err_or_ok(st, "srlld_rc")
        return
    if target == "mako_db_copy32":
        _chk_mem(st, st.regs[0], 32, True, obligations, f"srl_c0_0x{st.pc:x}")
        _chk_mem(st, st.regs[1], 32, False, obligations, f"srl_c1_0x{st.pc:x}")
        clobber_caller_saved(st, f"srlc_{st.steps}")
        return
    if target == "mako_ethrpc_store_log":
        obligations.append((
            f"srl_sl0_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(RPC_BASE)),
        ))
        _chk_mem(st, st.regs[1], ETH_LOG_SIZE, False, obligations, f"srl_sl1_0x{st.pc:x}")
        clobber_caller_saved(st, f"srlsl_{st.steps}")
        r = z3.BitVec(f"srlsl_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(r, bv64(CAR_RPC_LOGS_CAP)), r == bv64(MAKO_ERR_FULL)))
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_rcpt_logs")


register_spec(ProofSpec(
    name="mako_node_sync_rcpt_logs",
    setup=_setup_sync_rcpt_logs,
    call_handler=_ch_sync_rcpt_logs,
    stack_limit=512,
    loops=[LoopInvariant(
        label=".Lnsrl_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(368),
            s.regs[19] == bv64(RPC_BASE),
            s.regs[20] == bv64(EBLK_BASE),
            s.regs[21] == bv64(TXH_BASE),
            z3.ULE(s.regs[22], bv64(CAR_RPC_LOGS_CAP)),
            s.regs[24] == bv64(IO_LOG_BASE),
            load_le(s.mem, s.sp + bv64(304), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(312), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(320), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(328), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(336), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(344), 8) == e.regs[22],
            load_le(s.mem, s.sp + bv64(352), 8) == e.regs[23],
            load_le(s.mem, s.sp + bv64(360), 8) == e.regs[24],
        ),
        variant=lambda e, s: z3.If(
            z3.ULT(s.regs[22], bv64(CAR_RPC_LOGS_CAP)),
            bv64(CAR_RPC_LOGS_CAP) - s.regs[22],
            bv64(0),
        ),
        havoc_regs=tuple(range(25)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(CAR_RPC_LOGS_CAP)),
))


# ----------------------------------------------------------------------------
# 8. mako_node_fill_rcpt_addrs
# ----------------------------------------------------------------------------

def _setup_fill_rcpt_addrs(st: SymState) -> None:
    st.regs[0] = bv64(EREC_BASE)
    st.regs[1] = bv64(RCPT_BASE)
    st.regs[2] = bv64(TX_BASE)
    st.regs[3] = bv64(ENG_BASE)
    st.regions.extend([
        MemRegion("erec", bv64(EREC_BASE), bv64(ETH_RCPT_SIZE), writable=True),
        MemRegion("rcpt", bv64(RCPT_BASE), bv64(RECEIPT_SIZE), writable=False),
        MemRegion("tx", bv64(TX_BASE), bv64(TX_SIZE), writable=False),
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
    ])


def _ch_fill_rcpt_addrs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_copy":
        _chk_mem(st, st.regs[0], 20, True, obligations, f"fra_cp0_0x{st.pc:x}")
        _chk_mem(st, st.regs[1], 20, False, obligations, f"fra_cp1_0x{st.pc:x}")
        obligations.append((f"fra_cpl_0x{st.pc:x}", z3.Implies(_pcond(st), st.regs[2] == bv64(20))))
        clobber_caller_saved(st, f"fracp_{st.steps}")
        return
    if target == "mako_node_eng_recover_sender":
        obligations.append((
            f"fra_rs_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(EREC_BASE + ETH_RCPT_FROM),
                st.regs[1] == bv64(TX_BASE),
                st.regs[2] == bv64(ENG_BASE),
            )),
        ))
        clobber_caller_saved(st, f"frars_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "frars_rc")
        return
    if target == "mako_evm_create_addr":
        obligations.append((
            f"fra_ca_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(EREC_BASE + ETH_RCPT_FROM),
                st.regs[2] == bv64(EREC_BASE + ETH_RCPT_CONTRACT),
            )),
        ))
        clobber_caller_saved(st, f"fraca_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_fill_rcpt_addrs")


register_spec(ProofSpec(
    name="mako_node_fill_rcpt_addrs",
    setup=_setup_fill_rcpt_addrs,
    call_handler=_ch_fill_rcpt_addrs,
    postcond=lambda e, r: z3.Or(
        load_le(r.mem, bv64(EREC_BASE + ETH_RCPT_FLAGS), 8)
        == bv64(ETH_RCPT_F_VALID | ETH_RCPT_F_HAS_TO),
        load_le(r.mem, bv64(EREC_BASE + ETH_RCPT_FLAGS), 8)
        == bv64(ETH_RCPT_F_VALID | ETH_RCPT_F_HAS_CONTRACT),
    ),
))


# ----------------------------------------------------------------------------
# 9. mako_node_fill_eth_rcpt_rec
# ----------------------------------------------------------------------------

def _setup_fill_eth_rcpt_rec(st: SymState) -> None:
    st.regs[0] = bv64(EREC_BASE)
    st.regs[1] = bv64(RCPT_BASE)
    st.regs[2] = bv64(TX_BASE)
    st.regs[3] = bv64(EBLK_BASE)
    st.regs[4] = bv64(TXH_BASE)
    st.regs[5] = z3.BitVec("tx_idx", 64)
    st.regs[6] = z3.BitVec("prev_cg", 64)
    st.regs[7] = bv64(ENG_BASE)
    st.regions.extend([
        MemRegion("erec", bv64(EREC_BASE), bv64(ETH_RCPT_SIZE), writable=True),
        MemRegion("rcpt", bv64(RCPT_BASE), bv64(RECEIPT_SIZE), writable=False),
        MemRegion("tx", bv64(TX_BASE), bv64(TX_SIZE), writable=False),
        MemRegion("eblk", bv64(EBLK_BASE), bv64(ENGBLK_SIZE), writable=False),
        MemRegion("txh", bv64(TXH_BASE), bv64(32), writable=False),
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
    ])


def _ch_fill_eth_rcpt_rec(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        obligations.append((
            f"fer_z_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(EREC_BASE),
                st.regs[1] == bv64(ETH_RCPT_SIZE),
            )),
        ))
        clobber_caller_saved(st, f"ferz_{st.steps}")
        return
    if target == "mako_db_copy32":
        _chk_mem(st, st.regs[0], 32, True, obligations, f"fer_c0_0x{st.pc:x}")
        _chk_mem(st, st.regs[1], 32, False, obligations, f"fer_c1_0x{st.pc:x}")
        clobber_caller_saved(st, f"ferc_{st.steps}")
        return
    if target == "mako_renv_effective_gas_price":
        _chk_mem(st, st.regs[0], 8, True, obligations, f"fer_gp_0x{st.pc:x}")
        out_p = st.regs[0]
        clobber_caller_saved(st, f"fergp_{st.steps}")
        st.mem = st.mem.store(out_p, z3.BitVec(f"fer_eff_{st.steps}", 64), 8)
        st.regs[0] = _ret_err_or_ok(st, "fergp_rc")
        return
    if target == "mako_bytes_copy":
        obligations.append((
            f"fer_bl_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(EREC_BASE + ETH_RCPT_BLOOM),
                st.regs[1] == bv64(RCPT_BASE + 64),
                st.regs[2] == bv64(256),
            )),
        ))
        clobber_caller_saved(st, f"ferbl_{st.steps}")
        return
    if target == "mako_node_fill_rcpt_addrs":
        obligations.append((
            f"fer_ad_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(EREC_BASE),
                st.regs[1] == bv64(RCPT_BASE),
                st.regs[2] == bv64(TX_BASE),
                st.regs[3] == bv64(ENG_BASE),
            )),
        ))
        clobber_caller_saved(st, f"ferad_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_fill_eth_rcpt_rec")


register_spec(ProofSpec(
    name="mako_node_fill_eth_rcpt_rec",
    setup=_setup_fill_eth_rcpt_rec,
    call_handler=_ch_fill_eth_rcpt_rec,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(EREC_BASE + ETH_RCPT_BLK_NUM), 8)
        == load_le(e.mem, bv64(EBLK_BASE + HDR_NUMBER), 8),
        load_le(r.mem, bv64(EREC_BASE + ETH_RCPT_TX_INDEX), 8) == e.regs[5],
        load_le(r.mem, bv64(EREC_BASE + ETH_RCPT_CUM_GAS), 8)
        == load_le(e.mem, bv64(RCPT_BASE + RECEIPT_CUM_GAS), 8),
    ),
))


# ----------------------------------------------------------------------------
# 10. mako_node_sync_one_tx_rcpt
# ----------------------------------------------------------------------------

def _setup_sync_one_tx_rcpt(st: SymState) -> None:
    st.regs[0] = bv64(RPC_BASE)
    st.regs[1] = bv64(ENG_BASE)
    st.regs[2] = bv64(EBLK_BASE)
    st.regs[3] = bv64(TXH_BASE)
    st.regs[4] = z3.BitVec("tx_idx", 64)
    st.regs[5] = bv64(IO_CUM_BASE)
    st.regs[6] = bv64(IO_LOG_BASE)
    st.regions.extend([
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("eblk", bv64(EBLK_BASE), bv64(ENGBLK_SIZE), writable=False),
        MemRegion("txh", bv64(TXH_BASE), bv64(32), writable=False),
        MemRegion("iocum", bv64(IO_CUM_BASE), bv64(8), writable=True),
        MemRegion("iolog", bv64(IO_LOG_BASE), bv64(8), writable=True),
        MemRegion("payload", bv64(PAYLOAD_BASE), bv64(4096), writable=False),
    ])


def _ch_sync_one_tx_rcpt(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_node_eng_work_tx_at", "mako_node_eng_rcpt_at"):
        obligations.append((
            f"sotr_at_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(ENG_BASE)),
        ))
        _chk_mem(st, st.regs[2], 16, True, obligations, f"sotr_sl_0x{st.pc:x}")
        out_p = st.regs[2]
        clobber_caller_saved(st, f"sotra_{st.steps}")
        sp = z3.BitVec(f"sotr_sp_{st.steps}", 64)
        sl = z3.BitVec(f"sotr_sl_{st.steps}", 64)
        st.path_conds.append(z3.Or(sp == bv64(0), sp == bv64(PAYLOAD_BASE)))
        st.path_conds.append(z3.ULE(sl, bv64(4096)))
        st.mem = st.mem.store(out_p, sp, 8)
        st.mem = st.mem.store(out_p + bv64(8), sl, 8)
        st.regs[0] = _ret_err_or_ok(st, "sotra_rc")
        return
    if target == "mako_receipt_decode":
        _chk_mem(st, st.regs[0], RECEIPT_SIZE, True, obligations, f"sotr_rd0_0x{st.pc:x}")
        obligations.append((
            f"sotr_rd1_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[1] == bv64(PAYLOAD_BASE)),
        ))
        clobber_caller_saved(st, f"sotrrd_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sotrrd_rc")
        return
    if target == "mako_tx_decode":
        _chk_mem(st, st.regs[0], TX_SIZE, True, obligations, f"sotr_td0_0x{st.pc:x}")
        obligations.append((
            f"sotr_td1_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[1] == bv64(PAYLOAD_BASE)),
        ))
        clobber_caller_saved(st, f"sotrtd_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sotrtd_rc")
        return
    if target == "mako_node_fill_eth_rcpt_rec":
        _chk_mem(st, st.regs[0], ETH_RCPT_SIZE, True, obligations, f"sotr_fe0_0x{st.pc:x}")
        _chk_mem(st, st.regs[1], RECEIPT_SIZE, False, obligations, f"sotr_fe1_0x{st.pc:x}")
        _chk_mem(st, st.regs[2], TX_SIZE, False, obligations, f"sotr_fe2_0x{st.pc:x}")
        obligations.append((
            f"sotr_fe3_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[3] == bv64(EBLK_BASE),
                st.regs[4] == bv64(TXH_BASE),
                st.regs[7] == bv64(ENG_BASE),
            )),
        ))
        clobber_caller_saved(st, f"sotrfe_{st.steps}")
        return
    if target == "mako_ethrpc_store_receipt":
        obligations.append((
            f"sotr_sr0_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(RPC_BASE)),
        ))
        _chk_mem(st, st.regs[1], ETH_RCPT_SIZE, False, obligations, f"sotr_sr1_0x{st.pc:x}")
        clobber_caller_saved(st, f"sotrsr_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sotrsr_rc")
        return
    if target == "mako_node_sync_rcpt_logs":
        obligations.append((
            f"sotr_sl0_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[2] == bv64(EBLK_BASE),
                st.regs[3] == bv64(TXH_BASE),
                st.regs[5] == bv64(IO_LOG_BASE),
            )),
        ))
        _chk_mem(st, st.regs[1], RECEIPT_SIZE, False, obligations, f"sotr_sl1_0x{st.pc:x}")
        clobber_caller_saved(st, f"sotrsl_{st.steps}")
        st.regs[0] = z3.BitVec(f"sotrsl_n_{st.steps}", 64)
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_one_tx_rcpt")


register_spec(ProofSpec(
    name="mako_node_sync_one_tx_rcpt",
    setup=_setup_sync_one_tx_rcpt,
    call_handler=_ch_sync_one_tx_rcpt,
    stack_limit=1408,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))


# ----------------------------------------------------------------------------
# 11. mako_node_sync_block_with_txs
# ----------------------------------------------------------------------------

def _setup_sync_block_with_txs(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regs[1] = bv64(RPC_BASE)
    st.regs[2] = bv64(EBLK_BASE)
    st.regs[3] = z3.BitVec("tx_cnt", 64)
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
        MemRegion("eblk", bv64(EBLK_BASE), bv64(ENGBLK_SIZE), writable=False),
    ])


def _ch_sync_block_with_txs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_node_hash_eng_txs":
        obligations.append((
            f"sbwt_h_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ENG_BASE),
                z3.ULE(st.regs[1], bv64(ENG_MAX_TXS)),
            )),
        ))
        _chk_mem(st, st.regs[2], ENG_MAX_TXS * 32, True, obligations, f"sbwt_hb_0x{st.pc:x}")
        clobber_caller_saved(st, f"sbwth_{st.steps}")
        sz = z3.BitVec(f"sbwt_sz_{st.steps}", 64)
        st.path_conds.append(z3.UGE(sz, bv64(512)))
        st.regs[0] = sz
        return
    if target == "mako_ethrpc_store_block":
        obligations.append((
            f"sbwt_sb_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[1] == bv64(EBLK_BASE),
                st.regs[2] == bv64(EBLK_BASE + ENGBLK_HASH),
                z3.ULE(st.regs[4], bv64(ENG_MAX_TXS)),
            )),
        ))
        _chk_mem(st, st.regs[3], ENG_MAX_TXS * 32, False, obligations, f"sbwt_sb3_0x{st.pc:x}")
        clobber_caller_saved(st, f"sbwtsb_{st.steps}")
        r = z3.BitVec(f"sbwtsb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(r, bv64(4)), r == bv64(MAKO_ERR_FULL)))
        st.regs[0] = r
        return
    if target == "mako_node_sync_one_tx_rcpt":
        obligations.append((
            f"sbwt_tx_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[1] == bv64(ENG_BASE),
                st.regs[2] == bv64(EBLK_BASE),
                z3.ULT(st.regs[4], bv64(ENG_MAX_TXS)),
            )),
        ))
        _chk_mem(st, st.regs[3], 32, False, obligations, f"sbwt_txh_0x{st.pc:x}")
        _chk_mem(st, st.regs[5], 8, True, obligations, f"sbwt_cg_0x{st.pc:x}")
        _chk_mem(st, st.regs[6], 8, True, obligations, f"sbwt_li_0x{st.pc:x}")
        clobber_caller_saved(st, f"sbwttx_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sbwttx_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_block_with_txs")


register_spec(ProofSpec(
    name="mako_node_sync_block_with_txs",
    setup=_setup_sync_block_with_txs,
    call_handler=_ch_sync_block_with_txs,
    stack_limit=640,
    loops=[LoopInvariant(
        label=".Lnsbwt_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(592),
            s.regs[19] == bv64(ENG_BASE),
            s.regs[20] == bv64(RPC_BASE),
            s.regs[21] == bv64(EBLK_BASE),
            z3.ULE(s.regs[22], bv64(ENG_MAX_TXS)),
            z3.ULE(s.regs[23], s.regs[22]),
            load_le(s.mem, s.sp + bv64(528), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(536), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(544), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(552), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(560), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(568), 8) == e.regs[22],
            load_le(s.mem, s.sp + bv64(576), 8) == e.regs[23],
            load_le(s.mem, s.sp + bv64(584), 8) == e.regs[24],
        ),
        variant=lambda e, s: z3.If(
            z3.ULT(s.regs[23], s.regs[22]), s.regs[22] - s.regs[23], bv64(0)
        ),
        havoc_regs=tuple(range(25)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))


# ----------------------------------------------------------------------------
# 12. mako_node_sync_eng_block_ex
# ----------------------------------------------------------------------------

def _setup_sync_eng_block_ex(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regs[1] = bv64(RPC_BASE)
    st.regs[2] = bv64(EBLK_BASE)
    st.regs[3] = z3.BitVec("is_latest", 64)
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
        MemRegion("eblk", bv64(EBLK_BASE), bv64(ENGBLK_SIZE), writable=False),
    ])


def _ch_sync_eng_block_ex(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ethrpc_find_block_by_hash":
        obligations.append((
            f"sebe_f_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[1] == bv64(EBLK_BASE + ENGBLK_HASH),
            )),
        ))
        clobber_caller_saved(st, f"sebef_{st.steps}")
        r = z3.BitVec(f"sebef_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(r, bv64(4)), r == bv64((1 << 64) - 13)))
        st.regs[0] = r
        return
    if target == "mako_node_eng_last_tx_cnt":
        obligations.append((
            f"sebe_c_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(ENG_BASE)),
        ))
        clobber_caller_saved(st, f"sebec_{st.steps}")
        n = z3.BitVec(f"sebec_n_{st.steps}", 64)
        st.path_conds.append(z3.ULE(n, bv64(ENG_MAX_TXS)))
        st.regs[0] = n
        return
    if target == "mako_node_sync_block_with_txs":
        obligations.append((
            f"sebe_w_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ENG_BASE),
                st.regs[1] == bv64(RPC_BASE),
                st.regs[2] == bv64(EBLK_BASE),
                z3.UGT(st.regs[3], bv64(0)),
                z3.ULE(st.regs[3], bv64(ENG_MAX_TXS)),
            )),
        ))
        clobber_caller_saved(st, f"sebew_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sebew_rc")
        return
    if target == "mako_node_sync_one_eng_block":
        obligations.append((
            f"sebe_o_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[1] == bv64(EBLK_BASE),
            )),
        ))
        clobber_caller_saved(st, f"sebeo_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sebeo_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_eng_block_ex")


register_spec(ProofSpec(
    name="mako_node_sync_eng_block_ex",
    setup=_setup_sync_eng_block_ex,
    call_handler=_ch_sync_eng_block_ex,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))
