"""100% formal machine-code Z3 specs for src/execution/node/cli_dispatch.S (36 functions).

Verifies:
  - Extended CLI parsing (`--dev-l1` + standard subcommands + bounded flags loop),
  - Strict node config validation (chain IDs, port collision, log levels),
  - Structured logfmt startup/ready telemetry & genesis header/rollup builders,
  - Live non-blocking TCP/kqueue HTTP & Engine API server primitives & bounded reactor loop,
  - Execution-layer bootstrap (`mako_node_boot_el`) and all 7 CLI subcommands.
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Fixed non-overlapping canonical bases for fast QF_BV _fast_interval_disjoint proofs.
CFG_BASE = 0x1000_0000
EXT_BASE = 0x1100_0000
ARGV_BASE = 0x1200_0000
IO_BASE = 0x1300_0000
BUF_BASE = 0x1400_0000
SUB_BASE = 0x1500_0000
HDR_BASE = 0x1600_0000
GEN_BASE = 0x1700_0000
RCFG_BASE = 0x1800_0000
BINFO_BASE = 0x1900_0000
SPEC_BASE = 0x1A00_0000
NRUN_BASE = 0x1B00_0000
ARENA_BASE = 0x1C00_0000
HASH_BASE = 0x1D00_0000
ENG_BASE = 0x1E00_0000
RPC_BASE = 0x1F00_0000
EBLK_BASE = 0x2000_0000
RAW_BASE = 0x2100_0000
SEC_BASE = 0x2200_0000
EBLKS_BASE = 0x2300_0000

CLI_MAX_ARGC = 64
CLI_CFG_SIZE = 96
HDR_SIZE = 720
GEN_SIZE = 128
RCFG_SIZE = 320
BINFO_SIZE = 80
CSPEC_SIZE = 256
NRUN_SIZE = 128
IO_VT_SIZE = 64
CAR_RPC_SRV = 1744
CAR_WORK_TX = 18704
CAR_WORK_FRAME = 19088
CAR_WORK_ENV = 19392
CAR_WORK_HVT = 19616
CAR_WORK_HCTX = 19744
CAR_SCRATCH = 19936
CAR_WORK_CALL = 19808
CAR_TX_ARENA = 65536
CAR_TX_ARENA_CAP = 4096
CAR_EVM_ARENA = 69632
CAR_EVM_STATE = 69824
CAR_EVM_HOST = 69952
CAR_EVM_VT = 70112
CAR_EVM_ENV = 70240
CAR_EVM_ACCTS = 70464
CAR_EVM_ACCTS_CAP = 64
CAR_EVM_SLOTS = 78656
CAR_EVM_SLOTS_CAP = 64
CAR_EVM_TRANS = 86848
CAR_EVM_TRANS_CAP = 16
CAR_EVM_JRN = 88896
CAR_EVM_JRN_CAP = 128
CAR_EVM_LOGS = 97088
CAR_EVM_LOGS_CAP = 32
CAR_EVM_FRAME_ARENA = 105280
CAR_EVM_FRAME_CAP = 198656
CAR_EVM_CODE_ARENA = 303936
CAR_EVM_CODE_CAP = 16384
CAR_EVM_LOG_RLP = 320320
CAR_EVM_LOG_RLP_CAP = 8192
CAR_EVM_LOG_DATA = 328512
CAR_EVM_LOG_DATA_CAP = 8192
CAR_DB = 2064
CAR_POOL = 2224
CAR_GEN_HDR = 1024
CAR_DB_ACCTS_CAP = 32
CAR_DB_SLOTS_CAP = 64
CAR_DB_TSLOTS_CAP = 16
CAR_DB_CODES_CAP = 16
CAR_DB_CODE_DATA_CAP = 4096
CAR_DB_JRN_CAP = 128
CAR_CDB_ACCTS = 339968
CAR_CDB_SLOTS = 344064
CAR_CDB_TSLOTS = 352256
CAR_CDB_CODES = 354304
CAR_CDB_CODE_DATA = 355328
CAR_CDB_JRN = 359424
CAR_ENG_SRV = 375808
CAR_ENG_WORK_DB = 376208
CAR_WDB_ACCTS = 376368
CAR_WDB_SLOTS = 380464
CAR_WDB_TSLOTS = 388656
CAR_WDB_CODES = 390704
CAR_WDB_CODE_DATA = 391728
CAR_WDB_JRN = 395824
CAR_ENG_PSCR = 412208
CAR_ENG_SR = 412288
CAR_ENG_BLOCKS = 412336
CAR_ENG_BLOCKS_CAP = 4
CAR_ENG_JOBS = 415536
CAR_ENG_JOBS_CAP = 2
CAR_ENG_WORK_TXS = 417200
CAR_ENG_WORK_TX_CAP = 16
CAR_ENG_WORK_ARENA = 417456
CAR_ENG_WORK_ARENA_CAP = 4096
CAR_ENG_JOB_TXS = 421552
CAR_ENG_JOB_TX_CAP = 32
CAR_ENG_JOB_ARENA = 422064
CAR_ENG_JOB_ARENA_CAP = 8192
CAR_ENG_RCPT_SLICES = 430256
CAR_ENG_RCPT_ARENA = 430512
CAR_ENG_RCPT_ARENA_CAP = 4096
CAR_ENG_POOL_TXS = 434608
CAR_ENG_POOL_TX_CAP = 4
CAR_ENG_HDR_RLP = 434672
CAR_ENG_HDR_RLP_CAP = 2048
CAR_ENG_RLP_TMP = 436720
CAR_ENG_RLP_TMP_CAP = 4096
CAR_ENG_TRIE = 440816
CAR_ENG_ACCT_MPT = 496176
CAR_ENG_STOR_MPT = 501728
CAR_ENG_ACCT_NODES = 507280
CAR_ENG_STOR_NODES = 572816
CAR_ENG_MPT_NODES_CAP = 128
CAR_JWT_SECRET = 638976
CAR_JWT_RAW = 639008
CAR_JWT_RAW_CAP = 128
CAR_RPC_BLOCKS = 639136
CAR_RPC_BLOCKS_CAP = 4
CAR_SIZE = 673792
ENGS_SIZE = 400
ENGBLK_SIZE = 800
ENGBLK_HASH = 720
ENGBLK_VALID = 752
ENG_MAX_BLOCKS = 64
ENG_F_REQUIRE_JWT = 1
ETHS_SIZE = 320
ENG_FLAGS_DEFAULT = 30
MAKO_UPG_JOVIAN = 9

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_IO = (1 << 64) - 12
MAKO_ERR_NOT_FOUND = (1 << 64) - 13
MAKO_ERR_FULL = (1 << 64) - 14

CLI_CMD_NONE = 0
CLI_CMD_NODE = 1
CLI_CMD_CONSENSUS = 2
CLI_CMD_BATCHER = 3
CLI_CMD_PROOF = 4
CLI_CMD_REPLAY = 5
CLI_CMD_VERSION = 6
CLI_CMD_HELP = 7
LOG_LEVEL_TRACE = 4

NODE_EXT_DEV_L1 = 1
NODE_DEV_L1_CHAIN_ID = 900
NODE_DEV_L1_HTTP_PORT = 18545
NODE_DEV_L2_CHAIN_ID = 901
NODE_MAINNET_CHAIN_ID = 8453
NODE_SEPOLIA_CHAIN_ID = 84532
NODE_DEVNET_ALT_CHAIN_ID = 84538453


def _pcond(st: SymState) -> z3.BoolRef:
    return z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)


def _ret_err_or_ok(st: SymState, tag: str) -> z3.BitVecRef:
    r = z3.BitVec(f"{tag}_{st.steps}", 64)
    st.path_conds.append(z3.Or(r == bv64(0), r == bv64(MAKO_ERR_INVALID)))
    return r


def _ret_signed_nonneg_or_err(st: SymState, tag: str, hi: int) -> z3.BitVecRef:
    r = z3.BitVec(f"{tag}_{st.steps}", 64)
    st.path_conds.append(z3.Or(z3.ULE(r, bv64(hi)), r == bv64(MAKO_ERR_IO)))
    return r


# ----------------------------------------------------------------------------
# 1. mako_node_get_arena
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_node_get_arena",
    postcond=lambda e, r: z3.BoolVal(True),
))


# ----------------------------------------------------------------------------
# 2. mako_node_cli_parse_flags
# ----------------------------------------------------------------------------
def _setup_parse_flags(st: SymState) -> None:
    st.regs[1] = bv64(ARGV_BASE)
    st.regs[2] = bv64(CFG_BASE)
    st.regions.extend([
        MemRegion("argv", bv64(ARGV_BASE), bv64(CLI_MAX_ARGC * 8), writable=False),
        MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=True),
    ])


def _ch_parse_flags(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_cstr_len_bounded":
        obligations.append((
            f"cstr_bound_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[1] == bv64(256)),
        ))
        clobber_caller_saved(st, f"csl_{st.steps}")
        ln = z3.BitVec(f"alen_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ln, bv64(256)))
        st.regs[0] = ln
        return
    if target == "mako_cli_parse_flag":
        obligations.append((
            f"pf_cfg_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[2] == bv64(CFG_BASE)),
        ))
        clobber_caller_saved(st, f"pf_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "pf_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_cli_parse_flags")


register_spec(ProofSpec(
    name="mako_node_cli_parse_flags",
    setup=_setup_parse_flags,
    call_handler=_ch_parse_flags,
    loops=[LoopInvariant(
        label=".Lnpf_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(64),
            s.regs[19] == e.regs[0],
            s.regs[20] == bv64(ARGV_BASE),
            s.regs[21] == bv64(CFG_BASE),
            z3.ULE(s.regs[19], bv64(CLI_MAX_ARGC)),
            z3.UGE(s.regs[22], bv64(2)),
            z3.ULE(s.regs[22], z3.If(z3.ULT(e.regs[0], bv64(2)), bv64(2), e.regs[0])),
            load_le(s.mem, s.sp + bv64(0), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
            load_le(s.mem, s.sp + bv64(48), 8) == e.regs[23],
        ),
        variant=lambda e, s: z3.If(
            z3.ULT(s.regs[22], s.regs[19]), s.regs[19] - s.regs[22], bv64(0)
        ),
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22, 23, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[0], bv64(CLI_MAX_ARGC)),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
    ),
))


# ----------------------------------------------------------------------------
# 3. mako_node_cli_parse
# ----------------------------------------------------------------------------
def _setup_cli_parse(st: SymState) -> None:
    st.regs[1] = bv64(ARGV_BASE)
    st.regs[2] = bv64(CFG_BASE)
    st.regs[3] = bv64(EXT_BASE)
    st.regions.extend([
        MemRegion("argv", bv64(ARGV_BASE), bv64(CLI_MAX_ARGC * 8), writable=False),
        MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=True),
        MemRegion("ext", bv64(EXT_BASE), bv64(8), writable=True),
    ])


def _ch_cli_parse(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_cstr_len_bounded":
        clobber_caller_saved(st, f"csl_{st.steps}")
        ln = z3.BitVec(f"clen_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ln, bv64(256)))
        st.regs[0] = ln
        return
    if target == "mako_cli_match_word":
        obligations.append((
            f"match_devl1_len_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[3] == bv64(8)),
        ))
        clobber_caller_saved(st, f"mw_{st.steps}")
        m = z3.BitVec(f"mw_res_{st.steps}", 64)
        st.path_conds.append(z3.Or(m == bv64(0), m == bv64(1)))
        st.regs[0] = m
        return
    if target == "mako_cli_config_default":
        obligations.append((
            f"def_cfg_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(CFG_BASE)),
        ))
        clobber_caller_saved(st, f"def_{st.steps}")
        return
    if target in ("mako_node_cli_parse_flags", "mako_cli_parse_argv"):
        obligations.append((
            f"subparse_cfg_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[2] == bv64(CFG_BASE)),
        ))
        clobber_caller_saved(st, f"sp_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sp_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_cli_parse")


register_spec(ProofSpec(
    name="mako_node_cli_parse",
    setup=_setup_cli_parse,
    call_handler=_ch_cli_parse,
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[0], bv64(CLI_MAX_ARGC)),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
    ),
))


# ----------------------------------------------------------------------------
# 4. mako_node_validate_cfg
# ----------------------------------------------------------------------------
def _setup_validate_cfg(st: SymState) -> None:
    st.regs[0] = bv64(CFG_BASE)
    st.regions.append(MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=False))


def _post_validate_cfg(e: SymState, r: SymState) -> z3.BoolRef:
    cmd = load_le(e.mem, bv64(CFG_BASE + 0), 8)
    cid = load_le(e.mem, bv64(CFG_BASE + 8), 8)
    hp = load_le(e.mem, bv64(CFG_BASE + 16), 8)
    ap = load_le(e.mem, bv64(CFG_BASE + 24), 8)
    lvl = load_le(e.mem, bv64(CFG_BASE + 40), 8)
    fl = load_le(e.mem, bv64(CFG_BASE + 80), 8)
    ext = e.regs[1]

    known_cid = z3.Or(
        cid == bv64(NODE_MAINNET_CHAIN_ID),
        cid == bv64(NODE_SEPOLIA_CHAIN_ID),
        cid == bv64(NODE_DEV_L2_CHAIN_ID),
        cid == bv64(NODE_DEVNET_ALT_CHAIN_ID),
    )
    is_dev = ((fl | ext) & bv64(3)) != bv64(0)
    port_clash = z3.And(hp != bv64(0), ap != bv64(0), hp == ap)
    valid_meta = z3.Or(cmd == bv64(CLI_CMD_VERSION), cmd == bv64(CLI_CMD_HELP))
    valid_run = z3.And(
        z3.UGE(cmd, bv64(CLI_CMD_NODE)),
        z3.ULE(cmd, bv64(CLI_CMD_REPLAY)),
        z3.ULE(lvl, bv64(LOG_LEVEL_TRACE)),
        z3.Not(port_clash),
        z3.Or(is_dev, known_cid),
    )
    return r.regs[0] == z3.If(z3.Or(valid_meta, valid_run), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_node_validate_cfg",
    setup=_setup_validate_cfg,
    postcond=_post_validate_cfg,
))


# ----------------------------------------------------------------------------
# 5. mako_node_resolve_chain_id
# ----------------------------------------------------------------------------
def _post_resolve_chain_id(e: SymState, r: SymState) -> z3.BoolRef:
    cid = load_le(e.mem, bv64(CFG_BASE + 8), 8)
    is_devl1 = (e.regs[1] & bv64(NODE_EXT_DEV_L1)) != bv64(0)
    known = z3.Or(
        cid == bv64(NODE_MAINNET_CHAIN_ID),
        cid == bv64(NODE_SEPOLIA_CHAIN_ID),
        cid == bv64(NODE_DEV_L2_CHAIN_ID),
        cid == bv64(NODE_DEVNET_ALT_CHAIN_ID),
    )
    return r.regs[0] == z3.If(
        z3.And(z3.Not(is_devl1), known), cid, bv64(NODE_DEV_L2_CHAIN_ID)
    )


register_spec(ProofSpec(
    name="mako_node_resolve_chain_id",
    setup=_setup_validate_cfg,
    postcond=_post_resolve_chain_id,
))


# ----------------------------------------------------------------------------
# 6. mako_node_write_banner
# ----------------------------------------------------------------------------
def _ch_write_banner(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_io_write":
        clobber_caller_saved(st, f"iow_{st.steps}")
        r = z3.BitVec(f"iow_rc_{st.steps}", 64)
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call {target} in mako_node_write_banner")


register_spec(ProofSpec(
    name="mako_node_write_banner",
    call_handler=_ch_write_banner,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_IO)),
))


# ----------------------------------------------------------------------------
# 7. mako_node_emit_start_log
# ----------------------------------------------------------------------------
def _setup_emit_start(st: SymState) -> None:
    st.regs[0] = bv64(CFG_BASE)
    st.regs[1] = bv64(SUB_BASE)
    st.regs[3] = bv64(IO_BASE)
    st.regs[4] = bv64(BUF_BASE)
    st.regs[5] = bv64(1024)
    st.regions.extend([
        MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=False),
        MemRegion("sub", bv64(SUB_BASE), bv64(32), writable=False),
        MemRegion("io", bv64(IO_BASE), bv64(IO_VT_SIZE), writable=False),
        MemRegion("buf", bv64(BUF_BASE), bv64(1024), writable=True),
    ])


def _ch_log_helpers(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_w_init":
        clobber_caller_saved(st, f"jwi_{st.steps}")
        return
    if target == "mako_io_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target in ("mako_log_begin", "mako_log_kv_str", "mako_log_kv_u64", "mako_log_kv_hex64"):
        clobber_caller_saved(st, f"lg_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "lg_rc")
        return
    if target == "mako_log_flush":
        clobber_caller_saved(st, f"lf_{st.steps}")
        st.regs[0] = _ret_signed_nonneg_or_err(st, "lf_rc", 1024)
        return
    raise AssertionError(f"unexpected call {target} in log emitter")


register_spec(ProofSpec(
    name="mako_node_emit_start_log",
    setup=_setup_emit_start,
    call_handler=_ch_log_helpers,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(1024)),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_IO),
    ),
))


# ----------------------------------------------------------------------------
# 8. mako_node_emit_ready_log
# ----------------------------------------------------------------------------
def _setup_emit_ready(st: SymState) -> None:
    st.regs[2] = bv64(SUB_BASE)
    st.regs[4] = bv64(HASH_BASE)
    st.regs[5] = bv64(IO_BASE)
    st.regs[6] = bv64(BUF_BASE)
    st.regs[7] = bv64(1024)
    st.regions.extend([
        MemRegion("key", bv64(SUB_BASE), bv64(32), writable=False),
        MemRegion("hash", bv64(HASH_BASE), bv64(32), writable=False),
        MemRegion("io", bv64(IO_BASE), bv64(IO_VT_SIZE), writable=False),
        MemRegion("buf", bv64(BUF_BASE), bv64(1024), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_node_emit_ready_log",
    setup=_setup_emit_ready,
    call_handler=_ch_log_helpers,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(1024)),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_IO),
    ),
))


# ----------------------------------------------------------------------------
# 9. mako_node_build_genesis_hdr
# ----------------------------------------------------------------------------
def _setup_genesis_hdr(st: SymState) -> None:
    st.regs[0] = bv64(HDR_BASE)
    st.regs[1] = bv64(GEN_BASE)
    st.regions.extend([
        MemRegion("hdr", bv64(HDR_BASE), bv64(HDR_SIZE), writable=True),
        MemRegion("gen", bv64(GEN_BASE), bv64(GEN_SIZE), writable=False),
    ])


def _ch_copy_zero(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        obligations.append((
            f"bz_len_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.ULE(st.regs[1], bv64(1024))),
        ))
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_db_copy32":
        clobber_caller_saved(st, f"cp32_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_node_build_genesis_hdr",
    setup=_setup_genesis_hdr,
    call_handler=_ch_copy_zero,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(HDR_BASE + 16), 8) == load_le(e.mem, bv64(GEN_BASE + 80), 8),
        load_le(r.mem, bv64(HDR_BASE + 32), 8) == load_le(e.mem, bv64(GEN_BASE + 72), 8),
        load_le(r.mem, bv64(HDR_BASE + 40), 8) == bv64(1_000_000_000),
    ),
))


# ----------------------------------------------------------------------------
# 10. mako_node_build_rollup_cfg
# ----------------------------------------------------------------------------
def _setup_rollup_cfg(st: SymState) -> None:
    st.regs[0] = bv64(RCFG_BASE)
    st.regs[1] = bv64(BINFO_BASE)
    st.regs[2] = bv64(SPEC_BASE)
    st.regs[3] = bv64(GEN_BASE)
    st.regions.extend([
        MemRegion("rcfg", bv64(RCFG_BASE), bv64(RCFG_SIZE), writable=True),
        MemRegion("binfo", bv64(BINFO_BASE), bv64(BINFO_SIZE), writable=True),
        MemRegion("spec", bv64(SPEC_BASE), bv64(CSPEC_SIZE), writable=False),
        MemRegion("gen", bv64(GEN_BASE), bv64(GEN_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_node_build_rollup_cfg",
    setup=_setup_rollup_cfg,
    call_handler=_ch_copy_zero,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(RCFG_BASE + 88), 8) == bv64(2),
        load_le(r.mem, bv64(RCFG_BASE + 128), 8) == load_le(e.mem, bv64(SPEC_BASE + 8), 8),
        load_le(r.mem, bv64(RCFG_BASE + 136), 8) == load_le(e.mem, bv64(SPEC_BASE + 0), 8),
        load_le(r.mem, bv64(BINFO_BASE + 64), 8) == load_le(e.mem, bv64(GEN_BASE + 64), 8),
    ),
))


# ----------------------------------------------------------------------------
# 11. mako_node_serve_client_fd
# ----------------------------------------------------------------------------
def _setup_nrun(st: SymState) -> None:
    st.regs[0] = bv64(NRUN_BASE)
    st.regions.append(MemRegion("nrun", bv64(NRUN_BASE), bv64(NRUN_SIZE), writable=True))


def _ch_serve_client(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_read":
        clobber_caller_saved(st, f"rd_{st.steps}")
        n = z3.BitVec(f"nrd_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(n, bv64(4096)), n == bv64(MAKO_ERR_IO)))
        st.regs[0] = n
        return
    if target in ("mako_ethrpc_handle_http", "mako_exec_eng_handle_http"):
        clobber_caller_saved(st, f"hh_{st.steps}")
        n = z3.BitVec(f"nhh_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(n, bv64(4096)), n == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = n
        return
    if target == "mako_node_sync_eng_to_rpc":
        obligations.append((
            f"sync_args_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(st.regs[0] != bv64(0), st.regs[1] != bv64(0))),
        ))
        clobber_caller_saved(st, f"sync_{st.steps}")
        st.regs[0] = z3.BitVec(f"sync_n_{st.steps}", 64)
        return
    if target == "mako_io_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target == "mako_os_write":
        clobber_caller_saved(st, f"wr_{st.steps}")
        return
    if target == "mako_os_close":
        clobber_caller_saved(st, f"cl_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_serve_client_fd")


register_spec(ProofSpec(
    name="mako_node_serve_client_fd",
    setup=_setup_nrun,
    call_handler=_ch_serve_client,
    postcond=lambda e, r: z3.If(
        e.regs[1] < bv64(0),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.Or(z3.ULE(r.regs[0], bv64(4096)), r.regs[0] == bv64(MAKO_ERR_INVALID)),
    ),
))


# ----------------------------------------------------------------------------
# 12. mako_node_accept_and_serve
# ----------------------------------------------------------------------------
def _ch_accept_serve(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_accept":
        clobber_caller_saved(st, f"acc_{st.steps}")
        return
    if target == "mako_node_serve_client_fd":
        obligations.append((
            f"serve_ctx_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(st.regs[0] == bv64(NRUN_BASE), st.regs[1] >= bv64(0))),
        ))
        clobber_caller_saved(st, f"srv_{st.steps}")
        n = z3.BitVec(f"nsrv_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(n, bv64(4096)), n == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = n
        return
    raise AssertionError(f"unexpected call {target} in mako_node_accept_and_serve")


register_spec(ProofSpec(
    name="mako_node_accept_and_serve",
    setup=_setup_nrun,
    call_handler=_ch_accept_serve,
    postcond=lambda e, r: z3.If(
        e.regs[1] < bv64(0),
        r.regs[0] == bv64(0),
        z3.Or(z3.ULE(r.regs[0], bv64(4096)), r.regs[0] == bv64(MAKO_ERR_INVALID)),
    ),
))


# ----------------------------------------------------------------------------
# 13. mako_node_poll_once
# ----------------------------------------------------------------------------
def _ch_poll_once(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_kqueue_poll":
        obligations.append((
            f"kqp_args_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(st.regs[0] >= bv64(0), st.regs[2] == bv64(16))),
        ))
        clobber_caller_saved(st, f"kqp_{st.steps}")
        n = z3.BitVec(f"nready_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(n, bv64(16)), n == bv64(MAKO_ERR_IO)))
        st.regs[0] = n
        return
    if target == "mako_node_accept_and_serve":
        obligations.append((
            f"pol_ctx_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(NRUN_BASE)),
        ))
        clobber_caller_saved(st, f"aas_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_poll_once")


register_spec(ProofSpec(
    name="mako_node_poll_once",
    stack_limit=512,
    setup=_setup_nrun,
    call_handler=_ch_poll_once,
    loops=[LoopInvariant(
        label=".Lnpo_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(432),
            s.regs[19] == bv64(NRUN_BASE),
            z3.UGE(s.regs[20], bv64(1)),
            z3.ULE(s.regs[20], bv64(16)),
            z3.ULE(s.regs[21], s.regs[20]),
            load_le(s.mem, s.sp + bv64(384), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(392), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(400), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(408), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(416), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(424), 8) == e.regs[22],
        ),
        variant=lambda e, s: s.regs[20] - s.regs[21],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 21, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(16)),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_IO),
    ),
))


# ----------------------------------------------------------------------------
# 14. mako_node_server_close
# ----------------------------------------------------------------------------
def _ch_server_close(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_close":
        obligations.append((
            f"close_fd_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] >= bv64(0)),
        ))
        clobber_caller_saved(st, f"cls_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_server_close")


register_spec(ProofSpec(
    name="mako_node_server_close",
    setup=_setup_nrun,
    call_handler=_ch_server_close,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(NRUN_BASE + 24), 8) < bv64(0),
        load_le(r.mem, bv64(NRUN_BASE + 32), 8) < bv64(0),
        load_le(r.mem, bv64(NRUN_BASE + 40), 8) < bv64(0),
    ),
))


# ----------------------------------------------------------------------------
# 15. mako_node_server_bind
# ----------------------------------------------------------------------------
def _ch_server_bind(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_kqueue_open":
        clobber_caller_saved(st, f"kqo_{st.steps}")
        fd = z3.BitVec(f"kqfd_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(fd, bv64(65535)), fd == bv64(MAKO_ERR_IO)))
        st.regs[0] = fd
        return
    if target == "mako_net_tcp_listen_os":
        obligations.append((
            f"listen_loopback_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(st.regs[0] == bv64(0x0100007F), st.regs[2] == bv64(16))),
        ))
        clobber_caller_saved(st, f"lst_{st.steps}")
        fd = z3.BitVec(f"lfd_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(fd, bv64(65535)), fd == bv64(MAKO_ERR_IO)))
        st.regs[0] = fd
        return
    if target == "mako_kqueue_arm_read":
        clobber_caller_saved(st, f"arm_{st.steps}")
        r = z3.BitVec(f"arm_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_IO)))
        st.regs[0] = r
        return
    if target == "mako_node_server_close":
        obligations.append((
            f"bind_fail_close_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(NRUN_BASE)),
        ))
        clobber_caller_saved(st, f"bcl_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_server_bind")


register_spec(ProofSpec(
    name="mako_node_server_bind",
    setup=_setup_nrun,
    call_handler=_ch_server_bind,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_IO)),
))


# ----------------------------------------------------------------------------
# 16. mako_node_run_loop
# ----------------------------------------------------------------------------
def _ch_run_loop(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_node_poll_once":
        obligations.append((
            f"loop_ctx_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(NRUN_BASE)),
        ))
        clobber_caller_saved(st, f"po_{st.steps}")
        n = z3.BitVec(f"po_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(n, bv64(16)), n == bv64(MAKO_ERR_IO)))
        st.regs[0] = n
        return
    raise AssertionError(f"unexpected call {target} in mako_node_run_loop")


register_spec(ProofSpec(
    name="mako_node_run_loop",
    setup=_setup_nrun,
    call_handler=_ch_run_loop,
    loops=[LoopInvariant(
        label=".Lnrl_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(48),
            s.regs[19] == bv64(NRUN_BASE),
            s.regs[20] == e.regs[1],
            s.regs[21] == e.regs[2],
            z3.ULE(s.regs[22], s.regs[20]),
            load_le(s.mem, s.sp + bv64(0), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
        ),
        variant=lambda e, s: s.regs[20] - s.regs[22],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_IO)),
))


# ----------------------------------------------------------------------------
# 17a. mako_node_arena_init_evm
# ----------------------------------------------------------------------------
def _setup_arena_only(st: SymState) -> None:
    st.regs[0] = bv64(ARENA_BASE)
    st.regions.extend([MemRegion("arena", bv64(ARENA_BASE), bv64(CAR_SIZE), writable=True)])

def _post_arena_init_evm(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0] + bv64(CAR_EVM_ARENA)
    a = e.regs[0]
    return z3.And(
        load_le(r.mem, base + bv64(0), 8) == a + bv64(CAR_EVM_STATE),
        load_le(r.mem, base + bv64(8), 8) == a + bv64(CAR_EVM_HOST),
        load_le(r.mem, base + bv64(16), 8) == a + bv64(CAR_EVM_VT),
        load_le(r.mem, base + bv64(24), 8) == a + bv64(CAR_EVM_ENV),
        load_le(r.mem, base + bv64(32), 8) == a + bv64(CAR_EVM_ACCTS),
        load_le(r.mem, base + bv64(40), 8) == bv64(CAR_EVM_ACCTS_CAP),
        load_le(r.mem, base + bv64(48), 8) == a + bv64(CAR_EVM_SLOTS),
        load_le(r.mem, base + bv64(56), 8) == bv64(CAR_EVM_SLOTS_CAP),
        load_le(r.mem, base + bv64(64), 8) == a + bv64(CAR_EVM_TRANS),
        load_le(r.mem, base + bv64(72), 8) == bv64(CAR_EVM_TRANS_CAP),
        load_le(r.mem, base + bv64(80), 8) == a + bv64(CAR_EVM_JRN),
        load_le(r.mem, base + bv64(88), 8) == bv64(CAR_EVM_JRN_CAP),
        load_le(r.mem, base + bv64(96), 8) == a + bv64(CAR_EVM_LOGS),
        load_le(r.mem, base + bv64(104), 8) == bv64(CAR_EVM_LOGS_CAP),
        load_le(r.mem, base + bv64(112), 8) == a + bv64(CAR_EVM_FRAME_ARENA),
        load_le(r.mem, base + bv64(120), 8) == bv64(CAR_EVM_FRAME_CAP),
        load_le(r.mem, base + bv64(128), 8) == a + bv64(CAR_EVM_CODE_ARENA),
        load_le(r.mem, base + bv64(136), 8) == bv64(CAR_EVM_CODE_CAP),
        load_le(r.mem, base + bv64(144), 8) == a + bv64(CAR_EVM_LOG_RLP),
        load_le(r.mem, base + bv64(152), 8) == bv64(CAR_EVM_LOG_RLP_CAP),
        load_le(r.mem, base + bv64(160), 8) == a + bv64(CAR_EVM_LOG_DATA),
        load_le(r.mem, base + bv64(168), 8) == bv64(CAR_EVM_LOG_DATA_CAP),
        load_le(r.mem, base + bv64(176), 8) == bv64(0),
        load_le(r.mem, base + bv64(184), 8) == bv64(0),
    )

register_spec(ProofSpec(
    name="mako_node_arena_init_evm",
    setup=_setup_arena_only,
    postcond=_post_arena_init_evm,
))

# ----------------------------------------------------------------------------
# 17b. mako_node_bind_rpc_evm
# ----------------------------------------------------------------------------
def _ch_bind_rpc_evm(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    a = bv64(ARENA_BASE)
    if target == "mako_node_arena_init_evm":
        obligations.append((f"bre_aie_0x{st.pc:x}", z3.Implies(_pcond(st), st.regs[0] == a)))
        clobber_caller_saved(st, f"aie_{st.steps}")
        return
    if target == "mako_ethrpc_bind_work":
        obligations.append((
            f"bre_bw_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == a + bv64(CAR_RPC_SRV),
                st.regs[1] == a + bv64(CAR_SCRATCH),
                st.regs[2] == bv64(4096),
                st.regs[3] == a + bv64(CAR_WORK_TX),
                st.regs[4] == a + bv64(CAR_WORK_FRAME),
                st.regs[5] == a + bv64(CAR_WORK_ENV),
                st.regs[6] == a + bv64(CAR_WORK_HVT),
                st.regs[7] == a + bv64(CAR_WORK_HCTX),
            )),
        ))
        clobber_caller_saved(st, f"bw_{st.steps}")
        return
    if target == "mako_ethrpc_bind_extra":
        obligations.append((
            f"bre_be_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == a + bv64(CAR_RPC_SRV),
                st.regs[1] == a + bv64(CAR_WORK_CALL),
                st.regs[2] == a + bv64(CAR_TX_ARENA),
                st.regs[3] == bv64(CAR_TX_ARENA_CAP),
                st.regs[4] == bv64(0),
            )),
        ))
        clobber_caller_saved(st, f"be_{st.steps}")
        return
    if target == "mako_ethrpc_bind_block_evm":
        obligations.append((
            f"bre_bbe_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == a + bv64(CAR_RPC_SRV),
                st.regs[1] == a + bv64(CAR_EVM_ARENA),
            )),
        ))
        clobber_caller_saved(st, f"bbe_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_bind_rpc_evm")

register_spec(ProofSpec(
    name="mako_node_bind_rpc_evm",
    setup=_setup_arena_only,
    call_handler=_ch_bind_rpc_evm,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 17c. mako_node_arena_init_dbs
# ----------------------------------------------------------------------------
def _ch_arena_init_dbs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    a = bv64(ARENA_BASE)
    if target == "mako_db_init":
        obligations.append((
            f"aid_init_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.Or(
                st.regs[0] == a + bv64(CAR_DB),
                st.regs[0] == a + bv64(CAR_ENG_WORK_DB),
            )),
        ))
        clobber_caller_saved(st, f"aidi_{st.steps}")
        return
    if target == "mako_db_bind_tables":
        obligations.append((
            f"aid_bt_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[2] == bv64(CAR_DB_ACCTS_CAP),
                st.regs[4] == bv64(CAR_DB_SLOTS_CAP),
                st.regs[6] == bv64(CAR_DB_TSLOTS_CAP),
            )),
        ))
        clobber_caller_saved(st, f"aidt_{st.steps}")
        return
    if target == "mako_db_bind_code_journal":
        obligations.append((
            f"aid_bcj_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[2] == bv64(CAR_DB_CODES_CAP),
                st.regs[4] == bv64(CAR_DB_CODE_DATA_CAP),
                st.regs[6] == bv64(CAR_DB_JRN_CAP),
            )),
        ))
        clobber_caller_saved(st, f"aidc_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_arena_init_dbs")

register_spec(ProofSpec(
    name="mako_node_arena_init_dbs",
    setup=_setup_arena_only,
    call_handler=_ch_arena_init_dbs,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 17d. mako_node_arena_init_eng_scr
# ----------------------------------------------------------------------------
def _post_arena_init_eng_scr(e: SymState, r: SymState) -> z3.BoolRef:
    a = e.regs[0]
    sr = a + bv64(CAR_ENG_SR)
    ps = a + bv64(CAR_ENG_PSCR)
    return z3.And(
        load_le(r.mem, sr + bv64(0), 8) == a + bv64(CAR_ENG_ACCT_MPT),
        load_le(r.mem, sr + bv64(8), 8) == a + bv64(CAR_ENG_ACCT_NODES),
        load_le(r.mem, sr + bv64(16), 8) == bv64(CAR_ENG_MPT_NODES_CAP),
        load_le(r.mem, sr + bv64(24), 8) == a + bv64(CAR_ENG_STOR_MPT),
        load_le(r.mem, sr + bv64(32), 8) == a + bv64(CAR_ENG_STOR_NODES),
        load_le(r.mem, sr + bv64(40), 8) == bv64(CAR_ENG_MPT_NODES_CAP),
        load_le(r.mem, ps + bv64(0), 8) == a + bv64(CAR_ENG_TRIE),
        load_le(r.mem, ps + bv64(8), 8) == sr,
        load_le(r.mem, ps + bv64(16), 8) == a + bv64(CAR_ENG_HDR_RLP),
        load_le(r.mem, ps + bv64(24), 8) == bv64(CAR_ENG_HDR_RLP_CAP),
        load_le(r.mem, ps + bv64(32), 8) == a + bv64(CAR_ENG_RLP_TMP),
        load_le(r.mem, ps + bv64(40), 8) == bv64(CAR_ENG_RLP_TMP_CAP),
        load_le(r.mem, ps + bv64(48), 8) == bv64(0),
        load_le(r.mem, ps + bv64(56), 8) == bv64(0),
        load_le(r.mem, ps + bv64(64), 8) == a + bv64(CAR_ENG_POOL_TXS),
        load_le(r.mem, ps + bv64(72), 8) == bv64(CAR_ENG_POOL_TX_CAP),
    )

register_spec(ProofSpec(
    name="mako_node_arena_init_eng_scr",
    setup=_setup_arena_only,
    postcond=_post_arena_init_eng_scr,
))

def _setup_boot_el(st: SymState) -> None:
    st.regs[0] = bv64(ARENA_BASE)
    st.regs[2] = bv64(GEN_BASE)
    st.regions.extend([
        MemRegion("arena", bv64(ARENA_BASE), bv64(CAR_SIZE), writable=True),
        MemRegion("gen", bv64(GEN_BASE), bv64(GEN_SIZE), writable=False),
    ])

# ----------------------------------------------------------------------------
# 17e. mako_node_boot_engine
# ----------------------------------------------------------------------------
def _ch_boot_engine(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    a = bv64(ARENA_BASE)
    srv = a + bv64(CAR_ENG_SRV)
    if target == "mako_node_arena_init_eng_scr":
        obligations.append((f"be_scr_0x{st.pc:x}", z3.Implies(_pcond(st), st.regs[0] == a)))
        clobber_caller_saved(st, f"bescr_{st.steps}")
        return
    if target == "mako_bytes_zero":
        obligations.append((
            f"be_zero_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(st.regs[0] == srv, st.regs[1] == bv64(ENGS_SIZE))),
        ))
        clobber_caller_saved(st, f"bez_{st.steps}")
        return
    if target == "mako_exec_eng_bind_evm_arena":
        obligations.append((
            f"be_evm_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == srv,
                st.regs[1] == a + bv64(CAR_EVM_ARENA),
            )),
        ))
        clobber_caller_saved(st, f"beevm_{st.steps}")
        return
    if target == "mako_exec_eng_init":
        obligations.append((
            f"be_init_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == srv,
                st.regs[1] == a + bv64(CAR_GEN_HDR),
                st.regs[2] == bv64(GEN_BASE + 32),
            )),
        ))
        clobber_caller_saved(st, f"beini_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "beini_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_boot_engine")

def _post_boot_engine(e: SymState, r: SymState) -> z3.BoolRef:
    a = e.regs[0]
    srv = a + bv64(CAR_ENG_SRV)
    return z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
        load_le(r.mem, srv + bv64(0), 8) == a + bv64(CAR_DB),
        load_le(r.mem, srv + bv64(8), 8) == a + bv64(CAR_ENG_WORK_DB),
        load_le(r.mem, srv + bv64(16), 8) == a + bv64(CAR_POOL),
        load_le(r.mem, srv + bv64(24), 8) == a + bv64(CAR_ENG_PSCR),
        load_le(r.mem, srv + bv64(32), 8) == a + bv64(CAR_ENG_SR),
        load_le(r.mem, srv + bv64(40), 8) == bv64(0),
        load_le(r.mem, srv + bv64(64), 8) == a + bv64(CAR_ENG_BLOCKS),
        load_le(r.mem, srv + bv64(72), 8) == bv64(CAR_ENG_BLOCKS_CAP),
        load_le(r.mem, srv + bv64(96), 8) == a + bv64(CAR_ENG_JOBS),
        load_le(r.mem, srv + bv64(104), 8) == bv64(CAR_ENG_JOBS_CAP),
        load_le(r.mem, srv + bv64(120), 8) == a + bv64(CAR_ENG_JOB_TXS),
        load_le(r.mem, srv + bv64(128), 8) == bv64(CAR_ENG_JOB_TX_CAP),
        load_le(r.mem, srv + bv64(144), 8) == a + bv64(CAR_ENG_JOB_ARENA),
        load_le(r.mem, srv + bv64(152), 8) == bv64(CAR_ENG_JOB_ARENA_CAP),
        load_le(r.mem, srv + bv64(168), 8) == a + bv64(CAR_ENG_WORK_TXS),
        load_le(r.mem, srv + bv64(176), 8) == bv64(CAR_ENG_WORK_TX_CAP),
        load_le(r.mem, srv + bv64(184), 8) == a + bv64(CAR_ENG_WORK_ARENA),
        load_le(r.mem, srv + bv64(192), 8) == bv64(CAR_ENG_WORK_ARENA_CAP),
        load_le(r.mem, srv + bv64(200), 8) == e.regs[1],
        load_le(r.mem, srv + bv64(208), 8) == bv64(ENG_FLAGS_DEFAULT),
        load_le(r.mem, srv + bv64(320), 8) == a + bv64(CAR_ENG_RCPT_SLICES),
        load_le(r.mem, srv + bv64(328), 8) == a + bv64(CAR_ENG_RCPT_ARENA),
        load_le(r.mem, srv + bv64(336), 8) == bv64(CAR_ENG_RCPT_ARENA_CAP),
        load_le(r.mem, srv + bv64(344), 8) == bv64(MAKO_UPG_JOVIAN),
    )

register_spec(ProofSpec(
    name="mako_node_boot_engine",
    setup=_setup_boot_el,
    call_handler=_ch_boot_engine,
    postcond=_post_boot_engine,
))

# ----------------------------------------------------------------------------
# 17f. mako_node_load_jwt_secret
# ----------------------------------------------------------------------------
def _setup_load_jwt(st: SymState) -> None:
    st.regs[0] = bv64(IO_BASE)
    st.regs[1] = bv64(CFG_BASE)
    st.regs[2] = bv64(RAW_BASE)
    st.regs[3] = bv64(CAR_JWT_RAW_CAP)
    st.regs[4] = bv64(SEC_BASE)
    st.regions.extend([
        MemRegion("io", bv64(IO_BASE), bv64(IO_VT_SIZE), writable=False),
        MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=False),
        MemRegion("raw", bv64(RAW_BASE), bv64(CAR_JWT_RAW_CAP), writable=True),
        MemRegion("sec", bv64(SEC_BASE), bv64(32), writable=True),
    ])

def _ch_load_jwt(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_jwt_parse_secret_hex":
        obligations.append((
            f"jwt_out_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[2] == bv64(SEC_BASE)),
        ))
        clobber_caller_saved(st, f"jps_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "jps_rc")
        return
    if target == "mako_io_disk_read":
        obligations.append((
            f"jwt_dr_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(IO_BASE),
                st.regs[2] == bv64(RAW_BASE),
                st.regs[3] == bv64(CAR_JWT_RAW_CAP),
            )),
        ))
        clobber_caller_saved(st, f"jdr_{st.steps}")
        st.regs[0] = _ret_signed_nonneg_or_err(st, "jdr_n", CAR_JWT_RAW_CAP)
        return
    raise AssertionError(f"unexpected call {target} in mako_node_load_jwt_secret")

register_spec(ProofSpec(
    name="mako_node_load_jwt_secret",
    setup=_setup_load_jwt,
    call_handler=_ch_load_jwt,
    postcond=lambda e, r: z3.If(
        z3.Or(
            load_le(e.mem, bv64(CFG_BASE + 64), 8) == bv64(0),
            load_le(e.mem, bv64(CFG_BASE + 72), 8) == bv64(0),
        ),
        r.regs[0] == bv64(0),
        z3.Or(r.regs[0] == bv64(1), r.regs[0] == bv64(MAKO_ERR_INVALID)),
    ),
))

# ----------------------------------------------------------------------------
# 17g. mako_node_apply_jwt
# ----------------------------------------------------------------------------
def _setup_apply_jwt(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regs[1] = bv64(SEC_BASE)
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=True),
        MemRegion("sec", bv64(SEC_BASE), bv64(32), writable=False),
    ])

register_spec(ProofSpec(
    name="mako_node_apply_jwt",
    setup=_setup_apply_jwt,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(ENG_BASE + 56), 8) == bv64(SEC_BASE),
        load_le(r.mem, bv64(ENG_BASE + 208), 8)
        == (load_le(e.mem, bv64(ENG_BASE + 208), 8) | bv64(ENG_F_REQUIRE_JWT)),
    ),
))

# ----------------------------------------------------------------------------
# 17h. mako_node_eng_block_count
# ----------------------------------------------------------------------------
def _setup_eng_ro(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regions.append(MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False))

def _post_eng_block_count(e: SymState, r: SymState) -> z3.BoolRef:
    ptr = load_le(e.mem, bv64(ENG_BASE + 64), 8)
    cap = load_le(e.mem, bv64(ENG_BASE + 72), 8)
    blen = load_le(e.mem, bv64(ENG_BASE + 80), 8)
    ok = z3.And(ptr != bv64(0), z3.ULE(blen, cap), z3.ULE(blen, bv64(ENG_MAX_BLOCKS)))
    return z3.And(
        z3.ULE(r.regs[0], bv64(ENG_MAX_BLOCKS)),
        r.regs[0] == z3.If(ok, blen, bv64(0)),
    )

register_spec(ProofSpec(
    name="mako_node_eng_block_count",
    setup=_setup_eng_ro,
    postcond=_post_eng_block_count,
))

# ----------------------------------------------------------------------------
# 17i. mako_node_eng_block_at
# ----------------------------------------------------------------------------
def _setup_eng_block_at(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    cap = z3.BitVec("eng_bcap", 64)
    blen = z3.BitVec("eng_blen", 64)
    st.path_conds.append(z3.ULE(cap, bv64(ENG_MAX_BLOCKS)))
    st.path_conds.append(z3.ULE(blen, cap))
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("blks", bv64(EBLKS_BASE), bv64(ENG_MAX_BLOCKS * ENGBLK_SIZE), writable=False),
    ])
    st.sym_addrs["__eng_bcap"] = cap
    st.sym_addrs["__eng_blen"] = blen

def _pre_eng_block_at(st: SymState) -> z3.BoolRef:
    ptr = load_le(st.mem.base, bv64(ENG_BASE + 64), 8)
    return z3.And(
        z3.Or(ptr == bv64(0), ptr == bv64(EBLKS_BASE)),
        load_le(st.mem.base, bv64(ENG_BASE + 72), 8) == st.sym_addrs["__eng_bcap"],
        load_le(st.mem.base, bv64(ENG_BASE + 80), 8) == st.sym_addrs["__eng_blen"],
    )

def _post_eng_block_at(e: SymState, r: SymState) -> z3.BoolRef:
    ptr = load_le(e.mem, bv64(ENG_BASE + 64), 8)
    blen = load_le(e.mem, bv64(ENG_BASE + 80), 8)
    idx = e.regs[1]
    slot = bv64(EBLKS_BASE) + idx * bv64(ENGBLK_SIZE)
    in_rng = z3.And(ptr == bv64(EBLKS_BASE), z3.ULT(idx, blen))
    valid = load_le(e.mem, slot + bv64(ENGBLK_VALID), 8) != bv64(0)
    return r.regs[0] == z3.If(z3.And(in_rng, valid), slot, bv64(0))

register_spec(ProofSpec(
    name="mako_node_eng_block_at",
    setup=_setup_eng_block_at,
    precond=_pre_eng_block_at,
    postcond=_post_eng_block_at,
))

# ----------------------------------------------------------------------------
# 17j. mako_node_sync_one_eng_block
# ----------------------------------------------------------------------------
def _setup_sync_one(st: SymState) -> None:
    st.regs[0] = bv64(RPC_BASE)
    st.regs[1] = bv64(EBLK_BASE)
    st.regions.extend([
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
        MemRegion("eblk", bv64(EBLK_BASE), bv64(ENGBLK_SIZE), writable=False),
    ])

def _ch_sync_one(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ethrpc_find_block_by_hash":
        obligations.append((
            f"sob_find_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[1] == bv64(EBLK_BASE + ENGBLK_HASH),
            )),
        ))
        clobber_caller_saved(st, f"sf_{st.steps}")
        r = z3.BitVec(f"sf_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(r, bv64(ENG_MAX_BLOCKS)), r == bv64(MAKO_ERR_NOT_FOUND)))
        st.regs[0] = r
        return
    if target == "mako_ethrpc_store_block":
        obligations.append((
            f"sob_store_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                st.regs[1] == bv64(EBLK_BASE),
                st.regs[2] == bv64(EBLK_BASE + ENGBLK_HASH),
                st.regs[3] == bv64(0),
                st.regs[4] == bv64(0),
                st.regs[5] == bv64(512),
            )),
        ))
        clobber_caller_saved(st, f"ss_{st.steps}")
        r = z3.BitVec(f"ss_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(r, bv64(ENG_MAX_BLOCKS)), r == bv64(MAKO_ERR_FULL)))
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_one_eng_block")

register_spec(ProofSpec(
    name="mako_node_sync_one_eng_block",
    setup=_setup_sync_one,
    call_handler=_ch_sync_one,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# ----------------------------------------------------------------------------
# 17k. mako_node_sync_eng_tags
# ----------------------------------------------------------------------------
def _setup_sync_eng_rpc(st: SymState) -> None:
    st.regs[0] = bv64(ENG_BASE)
    st.regs[1] = bv64(RPC_BASE)
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
    ])

def _ch_sync_tags(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ethrpc_find_block_by_hash":
        obligations.append((
            f"st_find_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                z3.Or(
                    st.regs[1] == bv64(ENG_BASE + 216),
                    st.regs[1] == bv64(ENG_BASE + 248),
                    st.regs[1] == bv64(ENG_BASE + 280),
                ),
            )),
        ))
        clobber_caller_saved(st, f"stf_{st.steps}")
        r = z3.BitVec(f"stf_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(r, bv64(ENG_MAX_BLOCKS)), r == bv64(MAKO_ERR_NOT_FOUND)))
        st.regs[0] = r
        return
    if target == "mako_ethrpc_set_tags":
        obligations.append((
            f"st_set_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(RPC_BASE),
                z3.ULE(st.regs[1], bv64(ENG_MAX_BLOCKS)),
                z3.ULE(st.regs[2], bv64(ENG_MAX_BLOCKS)),
                z3.ULE(st.regs[3], bv64(ENG_MAX_BLOCKS)),
            )),
        ))
        clobber_caller_saved(st, f"sts_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_eng_tags")

register_spec(ProofSpec(
    name="mako_node_sync_eng_tags",
    setup=_setup_sync_eng_rpc,
    call_handler=_ch_sync_tags,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 17l. mako_node_sync_eng_to_rpc
# ----------------------------------------------------------------------------
def _setup_sync_eng_to_rpc(st: SymState) -> None:
    eng = z3.BitVec("ser_eng", 64)
    rpc = z3.BitVec("ser_rpc", 64)
    st.path_conds.append(z3.Or(eng == bv64(0), eng == bv64(ENG_BASE)))
    st.path_conds.append(z3.Or(rpc == bv64(0), rpc == bv64(RPC_BASE)))
    st.regs[0] = eng
    st.regs[1] = rpc
    st.regions.extend([
        MemRegion("eng", bv64(ENG_BASE), bv64(ENGS_SIZE), writable=False),
        MemRegion("rpc", bv64(RPC_BASE), bv64(ETHS_SIZE), writable=True),
    ])

def _ch_sync_eng_to_rpc(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_node_eng_block_count":
        obligations.append((
            f"ser_cnt_0x{st.pc:x}",
            z3.Implies(_pcond(st), st.regs[0] == bv64(ENG_BASE)),
        ))
        clobber_caller_saved(st, f"serc_{st.steps}")
        n = z3.BitVec(f"ser_n_{st.steps}", 64)
        st.path_conds.append(z3.ULE(n, bv64(ENG_MAX_BLOCKS)))
        st.regs[0] = n
        return
    if target == "mako_node_eng_block_at":
        obligations.append((
            f"ser_at_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ENG_BASE),
                z3.ULT(st.regs[1], bv64(ENG_MAX_BLOCKS)),
            )),
        ))
        clobber_caller_saved(st, f"sera_{st.steps}")
        p = z3.BitVec(f"ser_p_{st.steps}", 64)
        st.path_conds.append(z3.Or(p == bv64(0), p == bv64(EBLK_BASE)))
        st.regs[0] = p
        return
    if target == "mako_node_sync_eng_block_ex":
        obligations.append((
            f"ser_ex_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ENG_BASE),
                st.regs[1] == bv64(RPC_BASE),
                st.regs[2] == bv64(EBLK_BASE),
                z3.ULE(st.regs[3], bv64(1)),
            )),
        ))
        clobber_caller_saved(st, f"sero_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "sero_rc")
        return
    if target == "mako_node_sync_eng_tags":
        obligations.append((
            f"ser_tags_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ENG_BASE),
                st.regs[1] == bv64(RPC_BASE),
            )),
        ))
        clobber_caller_saved(st, f"sert_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_node_sync_eng_to_rpc")

register_spec(ProofSpec(
    name="mako_node_sync_eng_to_rpc",
    setup=_setup_sync_eng_to_rpc,
    call_handler=_ch_sync_eng_to_rpc,
    loops=[LoopInvariant(
        label=".Lnser_loop",
        invariant=lambda e, s: z3.And(
            s.sp == e.sp - bv64(48),
            e.regs[0] == bv64(ENG_BASE),
            e.regs[1] == bv64(RPC_BASE),
            s.regs[19] == bv64(ENG_BASE),
            s.regs[20] == bv64(RPC_BASE),
            z3.ULE(s.regs[21], bv64(ENG_MAX_BLOCKS)),
            z3.ULE(s.regs[22], s.regs[21]),
            load_le(s.mem, s.sp + bv64(0), 8) == e.regs[29],
            load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
            load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
            load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
            load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
            load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
        ),
        variant=lambda e, s: z3.If(
            z3.ULT(s.regs[22], s.regs[21]), s.regs[21] - s.regs[22], bv64(0)
        ),
        havoc_regs=tuple(range(23)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.If(
        z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0)),
        r.regs[0] == bv64(0),
        z3.ULE(r.regs[0], bv64(ENG_MAX_BLOCKS)),
    ),
))

# ----------------------------------------------------------------------------
# 17. mako_node_boot_el
# ----------------------------------------------------------------------------

def _ch_boot_el(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in (
        "mako_node_build_genesis_hdr", "mako_node_arena_init_dbs",
        "mako_ethrpc_server_init", "mako_ethrpc_bind_store",
        "mako_node_bind_rpc_evm", "mako_node_bind_rpc_ext",
    ):
        clobber_caller_saved(st, f"bel_{st.steps}")
        return
    if target == "mako_node_boot_engine":
        obligations.append((
            f"bel_eng_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ARENA_BASE),
                st.regs[2] == bv64(GEN_BASE),
            )),
        ))
        clobber_caller_saved(st, f"beng_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "beng_rc")
        return
    if target == "mako_txpool_init":
        clobber_caller_saved(st, f"tpi_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "tpi_rc")
        return
    if target == "mako_ethrpc_store_block":
        clobber_caller_saved(st, f"sb_{st.steps}")
        r = z3.BitVec(f"sb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = r
        return
    if target == "mako_ethrpc_handle_http":
        obligations.append((
            f"probe_len_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(st.regs[2] == bv64(103), st.regs[4] == bv64(4096))),
        ))
        clobber_caller_saved(st, f"prb_{st.steps}")
        r = z3.BitVec(f"prb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(r, bv64(4096)), r == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call {target} in mako_node_boot_el")


register_spec(ProofSpec(
    name="mako_node_boot_el",
    setup=_setup_boot_el,
    call_handler=_ch_boot_el,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# ----------------------------------------------------------------------------
# 18..22. mako_cmd_{node, consensus, batcher, proof, replay}
# ----------------------------------------------------------------------------
def _setup_cmd_node(st: SymState) -> None:
    st.regs[0] = bv64(CFG_BASE)
    st.regs[2] = bv64(IO_BASE)
    st.regs[3] = bv64(ARENA_BASE)
    st.regions.extend([
        MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=False),
        MemRegion("io", bv64(IO_BASE), bv64(IO_VT_SIZE), writable=False),
        MemRegion("arena", bv64(ARENA_BASE), bv64(CAR_SIZE), writable=True),
        MemRegion("gen", bv64(GEN_BASE), bv64(GEN_SIZE), writable=False),
        MemRegion("spec", bv64(SPEC_BASE), bv64(CSPEC_SIZE), writable=False),
    ])


def _setup_cmd_3arg(st: SymState) -> None:
    st.regs[0] = bv64(CFG_BASE)
    st.regs[1] = bv64(IO_BASE)
    st.regs[2] = bv64(ARENA_BASE)
    st.regions.extend([
        MemRegion("cfg", bv64(CFG_BASE), bv64(CLI_CFG_SIZE), writable=False),
        MemRegion("io", bv64(IO_BASE), bv64(IO_VT_SIZE), writable=False),
        MemRegion("arena", bv64(ARENA_BASE), bv64(CAR_SIZE), writable=True),
        MemRegion("gen", bv64(GEN_BASE), bv64(GEN_SIZE), writable=False),
        MemRegion("spec", bv64(SPEC_BASE), bv64(CSPEC_SIZE), writable=False),
    ])


def _ch_cmd_sub(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_node_emit_start_log", "mako_node_emit_ready_log"):
        clobber_caller_saved(st, f"em_{st.steps}")
        return
    if target == "mako_node_resolve_chain_id":
        clobber_caller_saved(st, f"rc_{st.steps}")
        return
    if target == "mako_genesis_by_chain_id":
        clobber_caller_saved(st, f"gb_{st.steps}")
        p = z3.BitVec(f"genp_{st.steps}", 64)
        st.path_conds.append(z3.Or(p == bv64(0), p == bv64(GEN_BASE)))
        st.regs[0] = p
        return
    if target == "mako_chain_by_id":
        clobber_caller_saved(st, f"cb_{st.steps}")
        p = z3.BitVec(f"specp_{st.steps}", 64)
        st.path_conds.append(z3.Or(p == bv64(0), p == bv64(SPEC_BASE)))
        st.regs[0] = p
        return
    if target in ("mako_node_build_rollup_cfg", "mako_io_clock_ns", "mako_proof_output_root_v0"):
        clobber_caller_saved(st, f"hlp_{st.steps}")
        return
    if target in (
        "mako_node_boot_el", "mako_cnode_init", "mako_throttle_validate",
        "mako_replay_cli_run_static",
    ):
        clobber_caller_saved(st, f"init_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "init_rc")
        return
    if target == "mako_node_load_jwt_secret":
        obligations.append((
            f"cmd_jwt_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(IO_BASE),
                st.regs[1] == bv64(CFG_BASE),
                st.regs[2] == bv64(ARENA_BASE + CAR_JWT_RAW),
                st.regs[3] == bv64(CAR_JWT_RAW_CAP),
                st.regs[4] == bv64(ARENA_BASE + CAR_JWT_SECRET),
            )),
        ))
        clobber_caller_saved(st, f"cjwt_{st.steps}")
        r = z3.BitVec(f"cjwt_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = r
        return
    if target == "mako_node_apply_jwt":
        obligations.append((
            f"cmd_ajwt_0x{st.pc:x}",
            z3.Implies(_pcond(st), z3.And(
                st.regs[0] == bv64(ARENA_BASE + CAR_ENG_SRV),
                st.regs[1] == bv64(ARENA_BASE + CAR_JWT_SECRET),
            )),
        ))
        clobber_caller_saved(st, f"caj_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in subcommand handler")


register_spec(ProofSpec(
    name="mako_cmd_node",
    setup=_setup_cmd_node,
    call_handler=_ch_cmd_sub,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))

for _cmd_name in ("mako_cmd_consensus", "mako_cmd_batcher", "mako_cmd_proof", "mako_cmd_replay"):
    register_spec(ProofSpec(
        name=_cmd_name,
        setup=_setup_cmd_3arg,
        call_handler=_ch_cmd_sub,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    ))


# ----------------------------------------------------------------------------
# 23. mako_cli_dispatch
# ----------------------------------------------------------------------------
def _ch_cli_dispatch(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in (
        "mako_node_write_banner", "mako_cmd_node", "mako_cmd_consensus",
        "mako_cmd_batcher", "mako_cmd_proof", "mako_cmd_replay",
    ):
        clobber_caller_saved(st, f"disp_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "disp_rc")
        return
    raise AssertionError(f"unexpected call {target} in mako_cli_dispatch")


register_spec(ProofSpec(
    name="mako_cli_dispatch",
    setup=_setup_cmd_node,
    call_handler=_ch_cli_dispatch,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# ----------------------------------------------------------------------------
# 24. mako_cli_run
# ----------------------------------------------------------------------------
def _ch_cli_run(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_node_cli_parse", "mako_node_validate_cfg", "mako_cli_dispatch"):
        clobber_caller_saved(st, f"run_{st.steps}")
        st.regs[0] = _ret_err_or_ok(st, "run_rc")
        return
    if target == "mako_node_get_arena":
        clobber_caller_saved(st, f"ga_{st.steps}")
        st.regs[0] = bv64(ARENA_BASE)
        return
    if target == "mako_node_write_banner":
        clobber_caller_saved(st, f"wb_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_cli_run")


register_spec(ProofSpec(
    name="mako_cli_run",
    call_handler=_ch_cli_run,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
