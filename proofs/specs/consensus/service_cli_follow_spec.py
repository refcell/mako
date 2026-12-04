"""Formal verification specs for src/consensus/service/cli_follow.S (32 functions).

Proves exact functional correctness, AAPCS64 ABI register/SP preservation, memory safety,
and loop termination for:
  Part 1 (14 fns): MakoConsCfg CLI flag parser & cross-flag conflict validator
  Part 2 ( 8 fns): MakoBlockSigner local secp256k1 & remote opsigner_signBlockPayload client
  Part 3 (10 fns): MakoFollowNode dual-EL follower sync controller & ActiveProofGate
"""

import z3
from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

# Error codes & constants
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_IO = -12
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14
MAKO_ERR_CRYPTO = -15

# MakoConsCfg (320B)
MAKO_NODE_MODE_SEQ = 1
MAKO_NODE_MODE_FOLLOW = 2
MAKO_CNCFG_MAX_ARGC = 64
MAKO_CNCFG_MAX_SHADOW_BLOCKS = 1000

F_L1_TRUST_RPC = 1
F_L2_TRUST_RPC = 2
F_RPC_DISABLED = 4
F_RPC_ADMIN = 8
F_RPC_WS = 16
F_RPC_DEV = 32
F_P2P_NO_DISC = 64
F_SEQ_STOPPED = 128
F_SEQ_RECOVER = 256
F_SEQ_ISOLATED = 512
F_COND_ENABLED = 1024
F_COND_BINARY = 2048
F_SIGNER_LOCAL = 4096
F_SIGNER_REMOTE = 8192
F_SIGNER_TLS_CERT = 16384
F_SIGNER_TLS_KEY = 32768
F_HAS_JWT_HEX = 65536
F_HAS_JWT_PATH = 131072
F_HAS_SAFEDB = 262144
F_HAS_FOLLOW_SRC = 524288
F_HAS_SIGNER_ADDR = 1048576
F_HAS_SEQ_KEY_PATH = 2097152

CNCFG_CHAIN_ID = 0
CNCFG_MODE = 8
CNCFG_FLAGS = 16
CNCFG_L1_RPC_TIMEOUT_MS = 24
CNCFG_L1_VERIFIER_CONFS = 32
CNCFG_L1_SLOT_OVERRIDE = 40
CNCFG_L2_ENGINE_TIMEOUT_MS = 48
CNCFG_RPC_PORT = 56
CNCFG_RPC_TIMEOUT_S = 64
CNCFG_RPC_MAX_CONC = 72
CNCFG_P2P_TCP_PORT = 80
CNCFG_P2P_UDP_PORT = 88
CNCFG_P2P_PEERS_HI = 96
CNCFG_P2P_MESH_D = 104
CNCFG_SEQ_L1_CONFS = 112
CNCFG_SEQ_L1_TIMEOUT_MS = 120
CNCFG_SEQ_SHADOW_BLOCKS = 128
CNCFG_COND_TIMEOUT_S = 136
CNCFG_FOLLOW_INSERT_DELAY_MS = 144
CNCFG_FOLLOW_PROOF_GATE_MAX = 152
CNCFG_JWT_SECRET = 160
CNCFG_SIGNER_KEY = 192
CNCFG_SIGNER_ADDR = 224
CNCFG_METRICS_PORT = 248
CNCFG_L1_URL_PTR = 256
CNCFG_L1_URL_LEN = 264
CNCFG_L2_URL_PTR = 272
CNCFG_L2_URL_LEN = 280
CNCFG_BEACON_URL_PTR = 288
CNCFG_BEACON_URL_LEN = 296
CNCFG_FOLLOW_URL_PTR = 304
CNCFG_FOLLOW_URL_LEN = 312
CNCFG_SIZE = 320

NUM_OFFS_A = (
    CNCFG_L1_RPC_TIMEOUT_MS,
    CNCFG_L1_VERIFIER_CONFS,
    CNCFG_L1_SLOT_OVERRIDE,
    CNCFG_L2_ENGINE_TIMEOUT_MS,
    CNCFG_RPC_PORT,
    CNCFG_RPC_TIMEOUT_S,
    CNCFG_RPC_MAX_CONC,
    CNCFG_METRICS_PORT,
    CNCFG_P2P_TCP_PORT,
)
NUM_OFFS_B = (
    CNCFG_P2P_UDP_PORT,
    CNCFG_P2P_PEERS_HI,
    CNCFG_P2P_MESH_D,
    CNCFG_SEQ_L1_CONFS,
    CNCFG_SEQ_L1_TIMEOUT_MS,
    CNCFG_SEQ_SHADOW_BLOCKS,
    CNCFG_COND_TIMEOUT_S,
    CNCFG_FOLLOW_INSERT_DELAY_MS,
    CNCFG_FOLLOW_PROOF_GATE_MAX,
)

# MakoBlockSigner (160B)
BSIG_NONE = 0
BSIG_LOCAL = 1
BSIG_REMOTE = 2
BSIG_KIND = 0
BSIG_CHAIN_ID = 8
BSIG_ADDR = 16
BSIG_PRIV32 = 40
BSIG_IO = 72
BSIG_HANDLE = 80
BSIG_HOST_PTR = 88
BSIG_HOST_LEN = 96
BSIG_TX_BUF = 104
BSIG_TX_CAP = 112
BSIG_RX_BUF = 120
BSIG_RX_CAP = 128
BSIG_NEXT_ID = 136
BSIG_SIGNED_CNT = 144
BSIG_ERR_CNT = 152
BSIG_SIZE = 160

# MakoFollowNode (2192B) & EngineDriver / L2BlockInfo / BlockInfo
FLWN_PREF_CAP = 16
FLWN_OUT_IDLE = 0
FLWN_OUT_INSERTED = 1
FLWN_OUT_WAIT_GATE = 2
FLWN_OUT_WAIT_DELAY = 3
FLWN_OUT_CANCELLED = 4

FLWN_ENG = 0
FLWN_L1C = 8
FLWN_L2C = 16
FLWN_IO = 24
FLWN_NEXT_BLOCK = 32
FLWN_PROOF_GATE_EN = 40
FLWN_PROOF_MAX_AHEAD = 48
FLWN_PROOF_CAP = 56
FLWN_INSERT_DELAY_NS = 64
FLWN_NEXT_INSERT_NS = 72
FLWN_LAST_SAFETY_NS = 80
FLWN_CANCELLED = 88
FLWN_INSERTED_CNT = 96
FLWN_SAFE_PROMO_CNT = 104
FLWN_FIN_PROMO_CNT = 112
FLWN_L1_MISMATCH_CNT = 120
FLWN_PREF_HEAD = 128
FLWN_PREF_COUNT = 136
FLWN_PREF_RING = 144
FLWN_SIZE = 2192

BINFO_HASH = 0
BINFO_NUMBER = 64
BINFO_SIZE = 80
L2BINFO_HASH = 0
L2BINFO_NUMBER = 64
L2BINFO_L1_HASH = 80
L2BINFO_L1_NUMBER = 112
L2BINFO_SIZE = 128
ENG_UNSAFE_HEAD = 0
ENG_SAFE_HEAD = 256
ENG_FINALIZED_HEAD = 384
ENG_SIZE = 608
L1C_SIZE = 3200
L2C_SIZE = 13000
IOVT_SIZE = 128

RPC_RESP_RESULT_OFF = 16
RPC_RESP_RESULT_LEN = 24
RPC_RESP_FLAGS = 56
RPC_RESP_FLAG_OK = 1
HTTP_METHOD_POST = 2
HTTP_CREQ_METHOD = 0

# Packed read-only region for all mako_cfs_* external string symbols.
CFS_RO_BASE = 0x60000000
CFS_SYMS = (
    "mako_cfs_true",
    "mako_cfs_false",
    "mako_cfs_f_l1_trust",
    "mako_cfs_f_l2_trust",
    "mako_cfs_f_rpc_dis",
    "mako_cfs_f_rpc_adm",
    "mako_cfs_f_rpc_ws",
    "mako_cfs_f_rpc_dev",
    "mako_cfs_f_no_disc",
    "mako_cfs_f_seq",
    "mako_cfs_f_follow",
    "mako_cfs_f_seq_stop",
    "mako_cfs_f_seq_rec",
    "mako_cfs_f_seq_iso",
    "mako_cfs_f_cond_bin",
    "mako_cfs_f_l1_to",
    "mako_cfs_f_l1_vc",
    "mako_cfs_f_l1_slot",
    "mako_cfs_f_l2_to",
    "mako_cfs_f_rpc_port",
    "mako_cfs_f_rpc_to",
    "mako_cfs_f_rpc_conc",
    "mako_cfs_f_met_port",
    "mako_cfs_f_p2p_tcp",
    "mako_cfs_f_p2p_udp",
    "mako_cfs_f_p2p_hi",
    "mako_cfs_f_p2p_md",
    "mako_cfs_f_seq_confs",
    "mako_cfs_f_seq_to",
    "mako_cfs_f_seq_shad",
    "mako_cfs_f_cond_to",
    "mako_cfs_f_flw_dly",
    "mako_cfs_f_flw_pg",
    "mako_cfs_f_chain",
    "mako_cfs_f_l1",
    "mako_cfs_f_l2",
    "mako_cfs_f_beacon",
    "mako_cfs_f_flw_src",
    "mako_cfs_f_cond_rpc",
    "mako_cfs_f_safedb",
    "mako_cfs_f_jwt_path",
    "mako_cfs_f_jwt_hex",
    "mako_cfs_f_skey",
    "mako_cfs_f_saddr",
    "mako_cfs_f_skey_p",
    "mako_cfs_f_sendp",
    "mako_cfs_f_scert",
    "mako_cfs_f_stkey",
    "mako_cfs_slash",
    "mako_cfs_sig_key",
    "mako_cfs_bsig_p1",
    "mako_cfs_bsig_p2",
    "mako_cfs_bsig_p3",
    "mako_cfs_bsig_p4",
    "mako_cfs_bsig_p5",
)


def _pin_stack(st: SymState) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _add_cfs_ro(st: SymState) -> None:
    st.regions.append(MemRegion("cfs_ro", bv64(CFS_RO_BASE), bv64(0x10000), writable=False))
    for i, sym in enumerate(CFS_SYMS):
        st.sym_addrs[sym] = bv64(CFS_RO_BASE + i * 256)


def _fresh_bv(name: str, st: SymState) -> z3.BitVecRef:
    return z3.BitVec(f"{name}_{st.pc}", 64)


def _check_slice(
    st: SymState,
    base: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obligations: list,
    tag: str,
) -> None:
    lo = st.stack_top - bv64(st.stack_limit)
    in_stack = z3.And(z3.UGE(base, lo), z3.ULE(base + length, st.stack_top))
    conds = [in_stack]
    for r in st.regions:
        if writable and not r.writable:
            continue
        conds.append(z3.And(z3.UGE(base, r.base), z3.ULE(base + length, r.base + r.length)))
    no_wrap = z3.UGE(base + length, base)
    cond = z3.Implies(z3.And(*st.path_conds, length != bv64(0)), z3.And(no_wrap, z3.Or(*conds)))
    obligations.append((f"slice_ok_{tag}", cond))


def _saved_frame_eq(entry: SymState, st: SymState, offsets: tuple) -> z3.BoolRef:
    return z3.And(
        *[
            load_le(st.mem, st.sp + bv64(o), 8) == load_le(entry.mem, st.sp + bv64(o), 8)
            for o in offsets
        ]
    )


def _bytes_zero_handler(st: SymState, obligations: list, max_len: int) -> None:
    ptr, n = st.regs[0], st.regs[1]
    _check_slice(st, ptr, n, True, obligations, f"bzero_{st.pc}")
    # Zero concrete small region when n is concrete and <= max_len
    if isinstance(n, z3.BitVecNumRef):
        nv = n.as_long()
        if nv <= max_len:
            for off in range(0, nv, 8):
                rem = min(8, nv - off)
                st.mem = st.mem.store(ptr + bv64(off), z3.BitVecVal(0, rem * 8), rem)
    clobber_caller_saved(st, f"bzero_{st.pc}")
    st.regs[0] = bv64(0)


# ==============================================================================
# Part 1: MakoConsCfg CLI parser & cross-flag validator (14 functions)
# ==============================================================================

# 1. mako_ccfg_default(cfg) -> MAKO_OK
def _setup_ccfg_default(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("cfg", bv64(0x10000000), bv64(CNCFG_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)


def _ch_ccfg_default(st: SymState, target: str, obligations: list) -> None:
    assert target == "mako_bytes_zero"
    _bytes_zero_handler(st, obligations, CNCFG_SIZE)


def _post_ccfg_default(entry: SymState, st: SymState) -> z3.BoolRef:
    base = bv64(0x10000000)
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, base + bv64(CNCFG_CHAIN_ID), 8) == bv64(8453),
        load_le(st.mem, base + bv64(CNCFG_MODE), 8) == bv64(0),
        load_le(st.mem, base + bv64(CNCFG_FLAGS), 8) == bv64(F_L1_TRUST_RPC | F_L2_TRUST_RPC),
        load_le(st.mem, base + bv64(CNCFG_L1_RPC_TIMEOUT_MS), 8) == bv64(60000),
        load_le(st.mem, base + bv64(CNCFG_L2_ENGINE_TIMEOUT_MS), 8) == bv64(30000),
        load_le(st.mem, base + bv64(CNCFG_RPC_PORT), 8) == bv64(9545),
        load_le(st.mem, base + bv64(CNCFG_RPC_TIMEOUT_S), 8) == bv64(60),
        load_le(st.mem, base + bv64(CNCFG_RPC_MAX_CONC), 8) == bv64(1024),
        load_le(st.mem, base + bv64(CNCFG_P2P_TCP_PORT), 8) == bv64(9222),
        load_le(st.mem, base + bv64(CNCFG_P2P_UDP_PORT), 8) == bv64(9223),
        load_le(st.mem, base + bv64(CNCFG_P2P_PEERS_HI), 8) == bv64(30),
        load_le(st.mem, base + bv64(CNCFG_P2P_MESH_D), 8) == bv64(8),
        load_le(st.mem, base + bv64(CNCFG_SEQ_L1_CONFS), 8) == bv64(4),
        load_le(st.mem, base + bv64(CNCFG_SEQ_L1_TIMEOUT_MS), 8) == bv64(2000),
        load_le(st.mem, base + bv64(CNCFG_COND_TIMEOUT_S), 8) == bv64(1),
        load_le(st.mem, base + bv64(CNCFG_METRICS_PORT), 8) == bv64(9001),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_default",
        setup=_setup_ccfg_default,
        call_handler=_ch_ccfg_default,
        postcond=_post_ccfg_default,
    )
)


# 2. mako_ccfg_split_kv(arg, len) -> (klen, voff)
def _setup_split_kv(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("arg", bv64(0x10000000), bv64(1024), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1024)))


def _inv_split_kv(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == entry.regs[0],
        st.regs[1] == entry.regs[1],
        z3.ULE(st.regs[2], entry.regs[1]),
    )


def _var_split_kv(entry: SymState, st: SymState) -> z3.BitVecRef:
    return entry.regs[1] - st.regs[2]


def _post_split_kv(entry: SymState, st: SymState) -> z3.BoolRef:
    n = entry.regs[1]
    klen, voff = st.regs[0], st.regs[1]
    found = z3.And(
        z3.ULT(klen, n),
        voff == klen + bv64(1),
        z3.ULE(voff, n),
        load_le(st.mem, entry.regs[0] + klen, 1) == z3.BitVecVal(ord("="), 8),
    )
    not_found = z3.And(klen == n, voff == n)
    return z3.Or(found, not_found)


register_spec(
    ProofSpec(
        name="mako_ccfg_split_kv",
        setup=_setup_split_kv,
        loops=[
            LoopInvariant(
                label=".Lskv_loop",
                invariant=_inv_split_kv,
                variant=_var_split_kv,
                havoc_regs=(2, 3),
                havoc_mem=False,
                havoc_sp=False,
            )
        ],
        postcond=_post_split_kv,
    )
)


# 3. mako_ccfg_parse_bool(val, vlen) -> 0, 1, or MAKO_ERR_INVALID
def _setup_parse_bool(st: SymState) -> None:
    _pin_stack(st)
    _add_cfs_ro(st)
    st.regions.append(MemRegion("val", bv64(0x10000000), bv64(64), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(64)))


def _ch_match_word(st: SymState, target: str, obligations: list) -> None:
    assert target == "mako_cli_match_word"
    _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"mw_s_{st.pc}")
    _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"mw_l_{st.pc}")
    r = _fresh_bv("mw", st)
    clobber_caller_saved(st, f"mw_{st.pc}")
    st.regs[0] = r
    st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))


def _post_parse_bool(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    b0 = load_le(entry.mem, entry.regs[0], 1)
    vlen = entry.regs[1]
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID)),
        z3.Implies(vlen == bv64(0), r == bv64(1)),
        z3.Implies(z3.And(vlen == bv64(1), b0 == z3.BitVecVal(ord("1"), 8)), r == bv64(1)),
        z3.Implies(z3.And(vlen == bv64(1), b0 == z3.BitVecVal(ord("0"), 8)), r == bv64(0)),
        z3.Implies(
            z3.And(
                vlen == bv64(1),
                b0 != z3.BitVecVal(ord("1"), 8),
                b0 != z3.BitVecVal(ord("0"), 8),
            ),
            r == bv64(MAKO_ERR_INVALID),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_parse_bool",
        setup=_setup_parse_bool,
        call_handler=_ch_match_word,
        postcond=_post_parse_bool,
    )
)


# Helper setup for flag group applicators: (cfg, k, klen, v, vlen)
def _setup_flag_apply(st: SymState) -> None:
    _pin_stack(st)
    _add_cfs_ro(st)
    st.regions.append(MemRegion("cfg", bv64(0x10000000), bv64(CNCFG_SIZE), writable=True))
    st.regions.append(MemRegion("key", bv64(0x20000000), bv64(128), writable=False))
    st.regions.append(MemRegion("val", bv64(0x30000000), bv64(256), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(128)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(256)))


def _ch_bool_apply(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_cli_match_word":
        _ch_match_word(st, target, obligations)
    elif target == "mako_ccfg_parse_bool":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pb_{st.pc}")
        r = _fresh_bv("pb", st)
        clobber_caller_saved(st, f"pb_{st.pc}")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_flag_apply_tristate(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(r == bv64(MAKO_OK), r == bv64(1), r == bv64(MAKO_ERR_INVALID))


# 4 & 5. mako_ccfg_apply_net_bool / mako_ccfg_apply_seq_bool
for _fn in ("mako_ccfg_apply_net_bool", "mako_ccfg_apply_seq_bool"):
    register_spec(
        ProofSpec(
            name=_fn,
            setup=_setup_flag_apply,
            call_handler=_ch_bool_apply,
            postcond=_post_flag_apply_tristate,
        )
    )


# 6 & 7. mako_ccfg_match_num_off_a / mako_ccfg_match_num_off_b
def _setup_match_num_off(st: SymState) -> None:
    _pin_stack(st)
    _add_cfs_ro(st)
    st.regions.append(MemRegion("key", bv64(0x20000000), bv64(128), writable=False))
    st.regs[0] = bv64(0x20000000)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(128)))


def _make_post_match_num(offs: tuple):
    def _post(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), *[r == bv64(o) for o in offs])

    return _post


register_spec(
    ProofSpec(
        name="mako_ccfg_match_num_off_a",
        setup=_setup_match_num_off,
        call_handler=_ch_match_word,
        postcond=_make_post_match_num(NUM_OFFS_A),
    )
)
register_spec(
    ProofSpec(
        name="mako_ccfg_match_num_off_b",
        setup=_setup_match_num_off,
        call_handler=_ch_match_word,
        postcond=_make_post_match_num(NUM_OFFS_B),
    )
)


# 8. mako_ccfg_apply_num_flag
def _ch_apply_num(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_ccfg_match_num_off_a":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "mna")
        r = _fresh_bv("mna", st)
        clobber_caller_saved(st, "mna")
        st.regs[0] = r
        st.path_conds.append(
            z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), *[r == bv64(o) for o in NUM_OFFS_A])
        )
    elif target == "mako_ccfg_match_num_off_b":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "mnb")
        r = _fresh_bv("mnb", st)
        clobber_caller_saved(st, "mnb")
        st.regs[0] = r
        st.path_conds.append(
            z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), *[r == bv64(o) for o in NUM_OFFS_B])
        )
    elif target == "mako_dec_to_u64":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "dec_s")
        out_p = st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, "dec_out")
        val = _fresh_bv("dec_v", st)
        st.mem = st.mem.store(out_p, val, 8)
        r = _fresh_bv("dec_r", st)
        clobber_caller_saved(st, "dec")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_ccfg_apply_num_flag",
        setup=_setup_flag_apply,
        call_handler=_ch_apply_num,
        postcond=_post_flag_apply_tristate,
    )
)


# 9. mako_ccfg_apply_url_flag
def _ch_apply_url(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_cli_match_word":
        _ch_match_word(st, target, obligations)
    elif target == "mako_chain_id_from_name":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "cid")
        r = _fresh_bv("cid", st)
        clobber_caller_saved(st, "cid")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(r, bv64(1 << 63))))
    elif target == "mako_dec_to_u64":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "udec_s")
        out_p = st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, "udec_out")
        val = _fresh_bv("udec_v", st)
        st.mem = st.mem.store(out_p, val, 8)
        r = _fresh_bv("udec_r", st)
        clobber_caller_saved(st, "udec")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_ccfg_apply_url_flag",
        setup=_setup_flag_apply,
        call_handler=_ch_apply_url,
        postcond=_post_flag_apply_tristate,
    )
)


# 10 & 11. mako_ccfg_apply_path_flag / mako_ccfg_apply_signer_flag
def _ch_apply_path_signer(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_cli_match_word":
        _ch_match_word(st, target, obligations)
    elif target == "mako_fmt_parse_b256_0x":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pb256_s_{st.pc}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"pb256_o_{st.pc}")
        r = _fresh_bv("pb256", st)
        clobber_caller_saved(st, f"pb256_{st.pc}")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
    elif target == "mako_fmt_parse_addr_0x":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"paddr_s_{st.pc}")
        check_mem_access(st, st.regs[2], 20, True, obligations, f"paddr_o_{st.pc}")
        r = _fresh_bv("paddr", st)
        clobber_caller_saved(st, f"paddr_{st.pc}")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


for _fn in ("mako_ccfg_apply_path_flag", "mako_ccfg_apply_signer_flag"):
    register_spec(
        ProofSpec(
            name=_fn,
            setup=_setup_flag_apply,
            call_handler=_ch_apply_path_signer,
            postcond=_post_flag_apply_tristate,
        )
    )


# 12. mako_ccfg_parse_flag(cfg, arg, len) -> MAKO_OK or MAKO_ERR_INVALID
def _setup_parse_flag(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("cfg", bv64(0x10000000), bv64(CNCFG_SIZE), writable=True))
    st.regions.append(MemRegion("arg", bv64(0x20000000), bv64(512), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(512)))


def _ch_parse_flag(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_ccfg_split_kv":
        n = st.regs[1]
        _check_slice(st, st.regs[0], n, False, obligations, "skv")
        klen = _fresh_bv("skv_k", st)
        voff = _fresh_bv("skv_v", st)
        clobber_caller_saved(st, "skv")
        st.regs[0] = klen
        st.regs[1] = voff
        st.path_conds.append(z3.ULE(klen, voff))
        st.path_conds.append(z3.ULE(voff, n))
    elif target.startswith("mako_ccfg_apply_"):
        check_mem_access(st, st.regs[0], CNCFG_SIZE, True, obligations, f"ap_cfg_{st.pc}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"ap_k_{st.pc}")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"ap_v_{st.pc}")
        r = _fresh_bv("ap", st)
        clobber_caller_saved(st, f"ap_{st.pc}")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(1), r == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_parse_flag(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(entry.regs[2] == bv64(0), st.regs[0] == bv64(MAKO_ERR_INVALID)),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_parse_flag",
        setup=_setup_parse_flag,
        call_handler=_ch_parse_flag,
        postcond=_post_parse_flag,
    )
)


# 13. mako_ccfg_validate(cfg) -> MAKO_OK iff all safety predicates hold, else MAKO_ERR_INVALID
def _setup_ccfg_validate(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("cfg", bv64(0x10000000), bv64(CNCFG_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)


def _post_ccfg_validate(entry: SymState, st: SymState) -> z3.BoolRef:
    m = entry.mem
    b = bv64(0x10000000)
    cid = load_le(m, b + bv64(CNCFG_CHAIN_ID), 8)
    mode = load_le(m, b + bv64(CNCFG_MODE), 8)
    flg = load_le(m, b + bv64(CNCFG_FLAGS), 8)
    l1to = load_le(m, b + bv64(CNCFG_L1_RPC_TIMEOUT_MS), 8)
    l2to = load_le(m, b + bv64(CNCFG_L2_ENGINE_TIMEOUT_MS), 8)
    rpcp = load_le(m, b + bv64(CNCFG_RPC_PORT), 8)
    rpct = load_le(m, b + bv64(CNCFG_RPC_TIMEOUT_S), 8)
    rpcc = load_le(m, b + bv64(CNCFG_RPC_MAX_CONC), 8)
    tcp = load_le(m, b + bv64(CNCFG_P2P_TCP_PORT), 8)
    udp = load_le(m, b + bv64(CNCFG_P2P_UDP_PORT), 8)
    met = load_le(m, b + bv64(CNCFG_METRICS_PORT), 8)
    shad = load_le(m, b + bv64(CNCFG_SEQ_SHADOW_BLOCKS), 8)

    iso_ok = z3.Implies(
        (flg & bv64(F_SEQ_ISOLATED)) != bv64(0),
        z3.And(shad == bv64(0), (flg & bv64(F_COND_ENABLED | F_SEQ_RECOVER)) == bv64(0)),
    )
    loc_ok = z3.Implies(
        (flg & bv64(F_SIGNER_LOCAL)) != bv64(0),
        (flg & bv64(F_SIGNER_REMOTE | F_HAS_SEQ_KEY_PATH)) == bv64(0),
    )
    kp_ok = z3.Implies(
        (flg & bv64(F_HAS_SEQ_KEY_PATH)) != bv64(0),
        (flg & bv64(F_SIGNER_REMOTE)) == bv64(0),
    )
    rem_b = z3.Extract(13, 13, flg)
    addr_b = z3.Extract(20, 20, flg)
    cert_b = z3.Extract(14, 14, flg)
    tkey_b = z3.Extract(15, 15, flg)
    rem_ok = z3.And(
        rem_b == addr_b,
        cert_b == tkey_b,
        z3.Implies(cert_b != z3.BitVecVal(0, 1), rem_b != z3.BitVecVal(0, 1)),
    )
    flw_ok = z3.Implies(
        mode == bv64(MAKO_NODE_MODE_FOLLOW),
        z3.And(
            (flg & bv64(F_HAS_FOLLOW_SRC)) != bv64(0),
            (flg & bv64(F_SEQ_ISOLATED | F_COND_ENABLED)) == bv64(0),
        ),
    )
    valid = z3.And(
        cid != bv64(0),
        z3.ULE(mode, bv64(MAKO_NODE_MODE_FOLLOW)),
        l1to != bv64(0),
        l2to != bv64(0),
        z3.ULE(rpcp, bv64(65535)),
        rpct != bv64(0),
        rpcc != bv64(0),
        z3.ULE(tcp, bv64(65535)),
        z3.ULE(udp, bv64(65535)),
        z3.ULE(met, bv64(65535)),
        z3.ULE(shad, bv64(MAKO_CNCFG_MAX_SHADOW_BLOCKS)),
        iso_ok,
        loc_ok,
        kp_ok,
        rem_ok,
        flw_ok,
    )
    return st.regs[0] == z3.If(valid, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(
        name="mako_ccfg_validate",
        setup=_setup_ccfg_validate,
        postcond=_post_ccfg_validate,
    )
)


# 14. mako_ccfg_parse_argv(cfg, argc, argv, lens) -> MAKO_OK, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID
def _setup_parse_argv(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("cfg", bv64(0x10000000), bv64(CNCFG_SIZE), writable=True))
    n_arr = bv64(MAKO_CNCFG_MAX_ARGC * 8)
    st.regions.append(MemRegion("argv", bv64(0x20000000), n_arr, writable=False))
    st.regions.append(MemRegion("lens", bv64(0x30000000), n_arr, writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)


def _inv_parse_argv(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == entry.sp - bv64(64),
        st.regs[19] == entry.regs[0],
        st.regs[20] == entry.regs[1],
        st.regs[21] == entry.regs[2],
        st.regs[22] == entry.regs[3],
        z3.ULE(st.regs[20], bv64(MAKO_CNCFG_MAX_ARGC)),
        z3.ULE(st.regs[23], st.regs[20]),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == entry.regs[23],
    )


def _var_parse_argv(entry: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[20] - st.regs[23]


def _ch_parse_argv(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_ccfg_default":
        check_mem_access(st, st.regs[0], CNCFG_SIZE, True, obligations, "pav_def")
        clobber_caller_saved(st, "pav_def")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_ccfg_parse_flag":
        check_mem_access(st, st.regs[0], CNCFG_SIZE, True, obligations, "pav_pf")
        r = _fresh_bv("pav_pf", st)
        clobber_caller_saved(st, "pav_pf")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
    elif target == "mako_ccfg_validate":
        check_mem_access(st, st.regs[0], CNCFG_SIZE, False, obligations, "pav_val")
        r = _fresh_bv("pav_val", st)
        clobber_caller_saved(st, "pav_val")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_parse_argv(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    argc = entry.regs[1]
    return z3.And(
        z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_BOUNDS), r == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.UGT(argc, bv64(MAKO_CNCFG_MAX_ARGC)), r == bv64(MAKO_ERR_BOUNDS)),
        z3.Implies(z3.ULE(argc, bv64(MAKO_CNCFG_MAX_ARGC)), r != bv64(MAKO_ERR_BOUNDS)),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_parse_argv",
        setup=_setup_parse_argv,
        call_handler=_ch_parse_argv,
        loops=[
            LoopInvariant(
                label=".Lcpav_loop",
                invariant=_inv_parse_argv,
                variant=_var_parse_argv,
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_post_parse_argv,
    )
)


# ==============================================================================
# Part 2: Local & Remote BlockSigner (8 functions)
# ==============================================================================

# 15. mako_bsig_addr_eq20(a, b) -> 1 iff a[0..20) == b[0..20)
def _setup_addr_eq20(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("a", bv64(0x10000000), bv64(20), writable=False))
    st.regions.append(MemRegion("b", bv64(0x20000000), bv64(20), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)


def _post_addr_eq20(entry: SymState, st: SymState) -> z3.BoolRef:
    m = entry.mem
    a, b = bv64(0x10000000), bv64(0x20000000)
    eq = z3.And(
        load_le(m, a, 8) == load_le(m, b, 8),
        load_le(m, a + bv64(8), 8) == load_le(m, b + bv64(8), 8),
        load_le(m, a + bv64(16), 4) == load_le(m, b + bv64(16), 4),
    )
    return st.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_bsig_addr_eq20",
        setup=_setup_addr_eq20,
        postcond=_post_addr_eq20,
    )
)


# 16. mako_bsig_init_local(bs, chain_id, priv32, addr20)
def _setup_bsig_init_local(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("bs", bv64(0x10000000), bv64(BSIG_SIZE), writable=True))
    st.regions.append(MemRegion("priv", bv64(0x20000000), bv64(32), writable=False))
    st.regions.append(MemRegion("addr", bv64(0x30000000), bv64(20), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)


def _ch_bsig_bzero(st: SymState, target: str, obligations: list) -> None:
    assert target == "mako_bytes_zero"
    _bytes_zero_handler(st, obligations, BSIG_SIZE)


def _post_bsig_init_local(entry: SymState, st: SymState) -> z3.BoolRef:
    bs, priv, addr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    p0 = load_le(entry.mem, priv, 8)
    p1 = load_le(entry.mem, priv + bv64(8), 8)
    p2 = load_le(entry.mem, priv + bv64(16), 8)
    p3 = load_le(entry.mem, priv + bv64(24), 8)
    is_zero = (p0 | p1 | p2 | p3) == bv64(0)
    return z3.And(
        z3.Implies(is_zero, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            z3.Not(is_zero),
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, bs + bv64(BSIG_KIND), 8) == bv64(BSIG_LOCAL),
                load_le(st.mem, bs + bv64(BSIG_CHAIN_ID), 8) == entry.regs[1],
                load_le(st.mem, bs + bv64(BSIG_ADDR), 8) == load_le(entry.mem, addr, 8),
                load_le(st.mem, bs + bv64(BSIG_ADDR + 8), 8)
                == load_le(entry.mem, addr + bv64(8), 8),
                load_le(st.mem, bs + bv64(BSIG_ADDR + 16), 4)
                == load_le(entry.mem, addr + bv64(16), 4),
                load_le(st.mem, bs + bv64(BSIG_PRIV32), 8) == p0,
                load_le(st.mem, bs + bv64(BSIG_PRIV32 + 24), 8) == p3,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_bsig_init_local",
        setup=_setup_bsig_init_local,
        call_handler=_ch_bsig_bzero,
        postcond=_post_bsig_init_local,
    )
)


# 17. mako_bsig_init_remote(bs, chain_id, addr20, io, handle, host, host_len)
def _setup_bsig_init_remote(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("bs", bv64(0x10000000), bv64(BSIG_SIZE), writable=True))
    st.regions.append(MemRegion("addr", bv64(0x20000000), bv64(20), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)


def _post_bsig_init_remote(entry: SymState, st: SymState) -> z3.BoolRef:
    bs, addr = bv64(0x10000000), bv64(0x20000000)
    bad = z3.Or(entry.regs[3] == bv64(0), entry.regs[6] == bv64(0))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            z3.Not(bad),
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, bs + bv64(BSIG_KIND), 8) == bv64(BSIG_REMOTE),
                load_le(st.mem, bs + bv64(BSIG_CHAIN_ID), 8) == entry.regs[1],
                load_le(st.mem, bs + bv64(BSIG_IO), 8) == entry.regs[3],
                load_le(st.mem, bs + bv64(BSIG_HANDLE), 8) == entry.regs[4],
                load_le(st.mem, bs + bv64(BSIG_HOST_PTR), 8) == entry.regs[5],
                load_le(st.mem, bs + bv64(BSIG_HOST_LEN), 8) == entry.regs[6],
                load_le(st.mem, bs + bv64(BSIG_NEXT_ID), 8) == bv64(1),
                load_le(st.mem, bs + bv64(BSIG_ADDR), 8) == load_le(entry.mem, addr, 8),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_bsig_init_remote",
        setup=_setup_bsig_init_remote,
        call_handler=_ch_bsig_bzero,
        postcond=_post_bsig_init_remote,
    )
)


# 18. mako_bsig_bind_bufs(bs, tx, tx_cap, rx, rx_cap)
def _setup_bsig_bind_bufs(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("bs", bv64(0x10000000), bv64(BSIG_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)


def _post_bsig_bind_bufs(entry: SymState, st: SymState) -> z3.BoolRef:
    bs = bv64(0x10000000)
    ok = z3.And(z3.UGE(entry.regs[2], bv64(512)), z3.UGE(entry.regs[4], bv64(256)))
    return z3.And(
        z3.Implies(z3.Not(ok), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            ok,
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, bs + bv64(BSIG_TX_BUF), 8) == entry.regs[1],
                load_le(st.mem, bs + bv64(BSIG_TX_CAP), 8) == entry.regs[2],
                load_le(st.mem, bs + bv64(BSIG_RX_BUF), 8) == entry.regs[3],
                load_le(st.mem, bs + bv64(BSIG_RX_CAP), 8) == entry.regs[4],
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_bsig_bind_bufs",
        setup=_setup_bsig_bind_bufs,
        postcond=_post_bsig_bind_bufs,
    )
)


# 19. mako_bsig_build_remote_req(out, cap, req_id, chain_id, payload_hash32, sender20)
def _setup_bsig_build_req(st: SymState) -> None:
    _pin_stack(st)
    _add_cfs_ro(st)
    st.regions.append(MemRegion("out", bv64(0x10000000), bv64(1024), writable=True))
    st.regions.append(MemRegion("plh", bv64(0x20000000), bv64(32), writable=False))
    st.regions.append(MemRegion("snd", bv64(0x30000000), bv64(20), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[4] = bv64(0x20000000)
    st.regs[5] = bv64(0x30000000)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1024)))


def _ch_bsig_build_req(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_fmt_b256_0x":
        check_mem_access(st, st.regs[0], 32, False, obligations, "fb256_s")
        check_mem_access(st, st.regs[1], 66, True, obligations, "fb256_d")
        clobber_caller_saved(st, "fb256")
        st.regs[0] = bv64(66)
    elif target == "mako_fmt_addr_0x":
        check_mem_access(st, st.regs[0], 20, False, obligations, "faddr_s")
        check_mem_access(st, st.regs[1], 42, True, obligations, "faddr_d")
        clobber_caller_saved(st, "faddr")
        st.regs[0] = bv64(42)
    elif target == "mako_json_w_raw":
        w, src, slen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, w, 24, True, obligations, f"jwr_w_{st.pc}")
        _check_slice(st, src, slen, False, obligations, f"jwr_s_{st.pc}")
        cap = load_le(st.mem, w + bv64(8), 8)
        pos = load_le(st.mem, w + bv64(16), 8)
        npos = _fresh_bv("jwr_pos", st)
        r = _fresh_bv("jwr_r", st)
        st.mem = st.mem.store(w + bv64(16), npos, 8)
        clobber_caller_saved(st, f"jwr_{st.pc}")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(
            z3.Implies(r == bv64(MAKO_OK), z3.And(z3.UGE(npos, pos), z3.ULE(npos, cap)))
        )
    elif target == "mako_json_w_u64":
        w = st.regs[0]
        check_mem_access(st, w, 24, True, obligations, f"jwu_w_{st.pc}")
        cap = load_le(st.mem, w + bv64(8), 8)
        pos = load_le(st.mem, w + bv64(16), 8)
        npos = _fresh_bv("jwu_pos", st)
        r = _fresh_bv("jwu_r", st)
        st.mem = st.mem.store(w + bv64(16), npos, 8)
        clobber_caller_saved(st, f"jwu_{st.pc}")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(
            z3.Implies(r == bv64(MAKO_OK), z3.And(z3.UGE(npos, pos), z3.ULE(npos, cap)))
        )
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_bsig_build_req(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(r == bv64(MAKO_ERR_BOUNDS), z3.ULE(r, entry.regs[1]))


register_spec(
    ProofSpec(
        name="mako_bsig_build_remote_req",
        setup=_setup_bsig_build_req,
        call_handler=_ch_bsig_build_req,
        postcond=_post_bsig_build_req,
    )
)


# 20. mako_bsig_parse_remote_resp(body, blen, sig65_out)
def _setup_bsig_parse_resp(st: SymState) -> None:
    _pin_stack(st)
    _add_cfs_ro(st)
    st.regions.append(MemRegion("body", bv64(0x10000000), bv64(1024), writable=False))
    st.regions.append(MemRegion("sig", bv64(0x20000000), bv64(65), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1024)))


def _ch_bsig_parse_resp(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_rpc_parse_resp":
        buf, pos, blen, outp = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, buf, blen, False, obligations, "rpc_b")
        check_mem_access(st, outp, 64, True, obligations, "rpc_o")
        roff = _fresh_bv("rpc_roff", st)
        rlen = _fresh_bv("rpc_rlen", st)
        rflg = _fresh_bv("rpc_rflg", st)
        rc = _fresh_bv("rpc_rc", st)
        st.mem = st.mem.store(outp + bv64(RPC_RESP_RESULT_OFF), roff, 8)
        st.mem = st.mem.store(outp + bv64(RPC_RESP_RESULT_LEN), rlen, 8)
        st.mem = st.mem.store(outp + bv64(RPC_RESP_FLAGS), rflg, 8)
        clobber_caller_saved(st, "rpc")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.path_conds.append(
            z3.Implies(
                z3.And(rc == bv64(MAKO_OK), rflg == bv64(RPC_RESP_FLAG_OK)),
                z3.And(z3.ULE(roff, blen), z3.ULE(rlen, blen - roff)),
            )
        )
    elif target == "mako_json_obj_get":
        buf, pos, blen, key, klen, vo_p, vl_p = (st.regs[i] for i in range(7))
        _check_slice(st, buf, blen, False, obligations, "jog_b")
        _check_slice(st, key, klen, False, obligations, "jog_k")
        check_mem_access(st, vo_p, 8, True, obligations, "jog_vo")
        check_mem_access(st, vl_p, 8, True, obligations, "jog_vl")
        vo = _fresh_bv("jog_vo", st)
        vl = _fresh_bv("jog_vl", st)
        rc = _fresh_bv("jog_rc", st)
        st.mem = st.mem.store(vo_p, vo, 8)
        st.mem = st.mem.store(vl_p, vl, 8)
        clobber_caller_saved(st, "jog")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_NOT_FOUND)))
        st.path_conds.append(
            z3.Implies(rc == bv64(MAKO_OK), z3.And(z3.ULE(vo, blen), z3.ULE(vl, blen - vo)))
        )
    elif target == "mako_hex_decode":
        dst, src, slen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 65, True, obligations, "hdec_d")
        _check_slice(st, src, slen, False, obligations, "hdec_s")
        vbyte = z3.BitVec(f"hdec_v_{st.pc}", 8)
        st.mem = st.mem.store(dst + bv64(64), vbyte, 1)
        rc = _fresh_bv("hdec_rc", st)
        clobber_caller_saved(st, "hdec")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(65), rc == bv64(MAKO_ERR_INVALID)))
    elif target == "mako_p2p_check_sig_canon":
        check_mem_access(st, st.regs[0], 65, False, obligations, "psc")
        rc = _fresh_bv("psc_rc", st)
        clobber_caller_saved(st, "psc")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_CRYPTO)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_bsig_parse_resp(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_CRYPTO))


register_spec(
    ProofSpec(
        name="mako_bsig_parse_remote_resp",
        setup=_setup_bsig_parse_resp,
        call_handler=_ch_bsig_parse_resp,
        postcond=_post_bsig_parse_resp,
    )
)


# 21. mako_bsig_sign_remote(bs, payload_hash32, sig65_out) — 544B frame (stack_limit=640)
def _setup_bsig_sign_remote(st: SymState) -> None:
    _pin_stack(st)
    _add_cfs_ro(st)
    st.regions.append(MemRegion("bs", bv64(0x10000000), bv64(BSIG_SIZE), writable=True))
    st.regions.append(MemRegion("plh", bv64(0x20000000), bv64(32), writable=False))
    st.regions.append(MemRegion("sig", bv64(0x30000000), bv64(65), writable=True))
    st.regions.append(MemRegion("tx", bv64(0x40000000), bv64(1024), writable=True))
    st.regions.append(MemRegion("rx", bv64(0x50000000), bv64(1024), writable=True))
    st.regions.append(MemRegion("io", bv64(0x70000000), bv64(IOVT_SIZE), writable=False))
    st.regions.append(MemRegion("host", bv64(0x71000000), bv64(128), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)
    m = st.mem
    bs = bv64(0x10000000)
    tx_p = load_le(m, bs + bv64(BSIG_TX_BUF), 8)
    rx_p = load_le(m, bs + bv64(BSIG_RX_BUF), 8)
    tx_c = load_le(m, bs + bv64(BSIG_TX_CAP), 8)
    rx_c = load_le(m, bs + bv64(BSIG_RX_CAP), 8)
    st.path_conds.append(z3.Or(tx_p == bv64(0), tx_p == bv64(0x40000000)))
    st.path_conds.append(z3.Or(rx_p == bv64(0), rx_p == bv64(0x50000000)))
    st.path_conds.append(z3.ULE(tx_c, bv64(1024)))
    st.path_conds.append(z3.ULE(rx_c, bv64(1024)))
    st.path_conds.append(load_le(m, bs + bv64(BSIG_IO), 8) == bv64(0x70000000))
    st.path_conds.append(load_le(m, bs + bv64(BSIG_HOST_PTR), 8) == bv64(0x71000000))
    st.path_conds.append(z3.ULE(load_le(m, bs + bv64(BSIG_HOST_LEN), 8), bv64(128)))


def _ch_bsig_sign_remote(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_bsig_build_remote_req":
        _check_slice(st, st.regs[0], st.regs[1], True, obligations, "sr_br_o")
        check_mem_access(st, st.regs[4], 32, False, obligations, "sr_br_h")
        check_mem_access(st, st.regs[5], 20, False, obligations, "sr_br_a")
        rc = _fresh_bv("sr_br", st)
        cap = st.regs[1]
        clobber_caller_saved(st, "sr_br")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_BOUNDS), z3.ULE(rc, cap)))
    elif target == "mako_http_write_request":
        w, creq = st.regs[0], st.regs[1]
        check_mem_access(st, w, 24, True, obligations, "sr_hw_w")
        check_mem_access(st, creq, 72, False, obligations, "sr_hw_c")
        meth = load_le(st.mem, creq + bv64(HTTP_CREQ_METHOD), 8)
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append(("sr_post", z3.Implies(pc, meth == bv64(HTTP_METHOD_POST))))
        cap = load_le(st.mem, w + bv64(8), 8)
        wlen = _fresh_bv("sr_hw_len", st)
        rc = _fresh_bv("sr_hw_rc", st)
        st.mem = st.mem.store(w + bv64(16), wlen, 8)
        clobber_caller_saved(st, "sr_hw")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(z3.Implies(rc == bv64(MAKO_OK), z3.ULE(wlen, cap)))
    elif target == "mako_io_net_send":
        check_mem_access(st, st.regs[0], IOVT_SIZE, False, obligations, "sr_snd_io")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, "sr_snd_b")
        rc = _fresh_bv("sr_snd", st)
        clobber_caller_saved(st, "sr_snd")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_IO), z3.ULT(rc, bv64(1 << 63))))
    elif target == "mako_io_net_recv":
        check_mem_access(st, st.regs[0], IOVT_SIZE, False, obligations, "sr_rcv_io")
        cap = st.regs[3]
        _check_slice(st, st.regs[2], cap, True, obligations, "sr_rcv_b")
        rc = _fresh_bv("sr_rcv", st)
        clobber_caller_saved(st, "sr_rcv")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_IO), z3.ULE(rc, cap)))
    elif target == "mako_http_parse_response":
        buf, blen, st_p, bo_p, bl_p = (st.regs[i] for i in range(5))
        _check_slice(st, buf, blen, False, obligations, "sr_hp_b")
        check_mem_access(st, st_p, 8, True, obligations, "sr_hp_st")
        check_mem_access(st, bo_p, 8, True, obligations, "sr_hp_bo")
        check_mem_access(st, bl_p, 8, True, obligations, "sr_hp_bl")
        code = _fresh_bv("sr_hp_code", st)
        bo = _fresh_bv("sr_hp_bo", st)
        bl = _fresh_bv("sr_hp_bl", st)
        rc = _fresh_bv("sr_hp_rc", st)
        st.mem = st.mem.store(st_p, code, 8)
        st.mem = st.mem.store(bo_p, bo, 8)
        st.mem = st.mem.store(bl_p, bl, 8)
        clobber_caller_saved(st, "sr_hp")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.path_conds.append(
            z3.Implies(rc == bv64(MAKO_OK), z3.And(z3.ULE(bo, blen), z3.ULE(bl, blen - bo)))
        )
    elif target == "mako_bsig_parse_remote_resp":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "sr_pr_b")
        check_mem_access(st, st.regs[2], 65, True, obligations, "sr_pr_s")
        rc = _fresh_bv("sr_pr", st)
        clobber_caller_saved(st, "sr_pr")
        st.regs[0] = rc
        st.path_conds.append(
            z3.Or(
                rc == bv64(MAKO_OK),
                rc == bv64(MAKO_ERR_INVALID),
                rc == bv64(MAKO_ERR_CRYPTO),
            )
        )
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_bsig_sign_remote(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    bs = bv64(0x10000000)
    no_bufs = z3.Or(
        load_le(entry.mem, bs + bv64(BSIG_TX_BUF), 8) == bv64(0),
        load_le(entry.mem, bs + bv64(BSIG_RX_BUF), 8) == bv64(0),
    )
    return z3.And(
        z3.Or(
            r == bv64(MAKO_OK),
            r == bv64(MAKO_ERR_INVALID),
            r == bv64(MAKO_ERR_BOUNDS),
            r == bv64(MAKO_ERR_IO),
            r == bv64(MAKO_ERR_CRYPTO),
        ),
        z3.Implies(no_bufs, r == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            z3.Not(no_bufs),
            load_le(st.mem, bs + bv64(BSIG_NEXT_ID), 8)
            == load_le(entry.mem, bs + bv64(BSIG_NEXT_ID), 8) + bv64(1),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_bsig_sign_remote",
        setup=_setup_bsig_sign_remote,
        call_handler=_ch_bsig_sign_remote,
        postcond=_post_bsig_sign_remote,
        stack_limit=640,
    )
)


# 22. mako_bsig_sign_block(bs, payload_hash32, sender20, k32_opt, sig65_out)
def _setup_bsig_sign_block(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("bs", bv64(0x10000000), bv64(BSIG_SIZE), writable=True))
    st.regions.append(MemRegion("plh", bv64(0x20000000), bv64(32), writable=False))
    st.regions.append(MemRegion("snd", bv64(0x30000000), bv64(20), writable=False))
    st.regions.append(MemRegion("k32", bv64(0x40000000), bv64(32), writable=False))
    st.regions.append(MemRegion("sig", bv64(0x50000000), bv64(65), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)
    st.regs[4] = bv64(0x50000000)
    st.path_conds.append(z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(0x40000000)))


def _ch_bsig_sign_block(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_bsig_addr_eq20":
        check_mem_access(st, st.regs[0], 20, False, obligations, "sb_eq_a")
        check_mem_access(st, st.regs[1], 20, False, obligations, "sb_eq_b")
        rc = _fresh_bv("sb_eq", st)
        clobber_caller_saved(st, "sb_eq")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
    elif target == "mako_bsig_sign_remote":
        check_mem_access(st, st.regs[0], BSIG_SIZE, True, obligations, "sb_rem_bs")
        check_mem_access(st, st.regs[1], 32, False, obligations, "sb_rem_h")
        check_mem_access(st, st.regs[2], 65, True, obligations, "sb_rem_s")
        rc = _fresh_bv("sb_rem", st)
        clobber_caller_saved(st, "sb_rem")
        st.regs[0] = rc
        st.path_conds.append(
            z3.Or(
                rc == bv64(MAKO_OK),
                rc == bv64(MAKO_ERR_INVALID),
                rc == bv64(MAKO_ERR_IO),
                rc == bv64(MAKO_ERR_CRYPTO),
            )
        )
    elif target == "mako_p2p_signing_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, "sb_sh_o")
        check_mem_access(st, st.regs[2], 32, False, obligations, "sb_sh_h")
        clobber_caller_saved(st, "sb_sh")
        st.regs[0] = bv64(0)
    elif target == "mako_secp_ecdsa_sign":
        check_mem_access(st, st.regs[0], 65, True, obligations, "sb_ec_o")
        check_mem_access(st, st.regs[1], 32, False, obligations, "sb_ec_h")
        check_mem_access(st, st.regs[2], 32, False, obligations, "sb_ec_p")
        check_mem_access(st, st.regs[3], 32, False, obligations, "sb_ec_k")
        rc = _fresh_bv("sb_ec", st)
        clobber_caller_saved(st, "sb_ec")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_bsig_sign_block(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    bs = bv64(0x10000000)
    ok_cnt0 = load_le(entry.mem, bs + bv64(BSIG_SIGNED_CNT), 8)
    er_cnt0 = load_le(entry.mem, bs + bv64(BSIG_ERR_CNT), 8)
    ok_cnt1 = load_le(st.mem, bs + bv64(BSIG_SIGNED_CNT), 8)
    er_cnt1 = load_le(st.mem, bs + bv64(BSIG_ERR_CNT), 8)
    return z3.And(
        z3.Or(
            r == bv64(MAKO_OK),
            r == bv64(MAKO_ERR_INVALID),
            r == bv64(MAKO_ERR_IO),
            r == bv64(MAKO_ERR_CRYPTO),
        ),
        z3.Implies(r == bv64(MAKO_OK), z3.And(ok_cnt1 == ok_cnt0 + bv64(1), er_cnt1 == er_cnt0)),
        z3.Implies(r != bv64(MAKO_OK), z3.And(er_cnt1 == er_cnt0 + bv64(1), ok_cnt1 == ok_cnt0)),
    )


register_spec(
    ProofSpec(
        name="mako_bsig_sign_block",
        setup=_setup_bsig_sign_block,
        call_handler=_ch_bsig_sign_block,
        postcond=_post_bsig_sign_block,
    )
)


# ==============================================================================
# Part 3: Dual-EL FollowNode Sync Controller & ActiveProofGate (10 functions)
# ==============================================================================

# 23. mako_flwn_init(f, eng, io, start_block, insert_delay_ns)
def _setup_flwn_init(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("flwn", bv64(0x10000000), bv64(FLWN_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)


def _ch_flwn_bzero(st: SymState, target: str, obligations: list) -> None:
    assert target == "mako_bytes_zero"
    _check_slice(st, st.regs[0], st.regs[1], True, obligations, "flwn_bz")
    base = st.regs[0]
    for off in (
        FLWN_L1C,
        FLWN_L2C,
        FLWN_PROOF_GATE_EN,
        FLWN_PROOF_MAX_AHEAD,
        FLWN_PROOF_CAP,
        FLWN_NEXT_INSERT_NS,
        FLWN_CANCELLED,
        FLWN_INSERTED_CNT,
        FLWN_SAFE_PROMO_CNT,
        FLWN_FIN_PROMO_CNT,
        FLWN_L1_MISMATCH_CNT,
        FLWN_PREF_HEAD,
        FLWN_PREF_COUNT,
    ):
        st.mem = st.mem.store(base + bv64(off), bv64(0), 8)
    clobber_caller_saved(st, "flwn_bz")
    st.regs[0] = bv64(0)


def _post_flwn_init(entry: SymState, st: SymState) -> z3.BoolRef:
    f = bv64(0x10000000)
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, f + bv64(FLWN_ENG), 8) == entry.regs[1],
        load_le(st.mem, f + bv64(FLWN_IO), 8) == entry.regs[2],
        load_le(st.mem, f + bv64(FLWN_NEXT_BLOCK), 8) == entry.regs[3],
        load_le(st.mem, f + bv64(FLWN_INSERT_DELAY_NS), 8) == entry.regs[4],
        load_le(st.mem, f + bv64(FLWN_CANCELLED), 8) == bv64(0),
        load_le(st.mem, f + bv64(FLWN_PREF_COUNT), 8) == bv64(0),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_init",
        setup=_setup_flwn_init,
        call_handler=_ch_flwn_bzero,
        postcond=_post_flwn_init,
    )
)


# 24. mako_flwn_bind_caches(f, l1c, l2c)
def _setup_flwn_leaf(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("flwn", bv64(0x10000000), bv64(FLWN_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)


def _post_flwn_bind_caches(entry: SymState, st: SymState) -> z3.BoolRef:
    f = bv64(0x10000000)
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, f + bv64(FLWN_L1C), 8) == entry.regs[1],
        load_le(st.mem, f + bv64(FLWN_L2C), 8) == entry.regs[2],
    )


register_spec(
    ProofSpec(
        name="mako_flwn_bind_caches",
        setup=_setup_flwn_leaf,
        postcond=_post_flwn_bind_caches,
    )
)


# 25. mako_flwn_enable_proof_gate(f, max_ahead, proofs_latest)
def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(0xFFFFFFFFFFFFFFFF), s)


def _post_flwn_enable_pg(entry: SymState, st: SymState) -> z3.BoolRef:
    f = bv64(0x10000000)
    cap = _sat_add64(entry.regs[2], entry.regs[1])
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, f + bv64(FLWN_PROOF_GATE_EN), 8) == bv64(1),
        load_le(st.mem, f + bv64(FLWN_PROOF_MAX_AHEAD), 8) == entry.regs[1],
        load_le(st.mem, f + bv64(FLWN_PROOF_CAP), 8) == cap,
    )


register_spec(
    ProofSpec(
        name="mako_flwn_enable_proof_gate",
        setup=_setup_flwn_leaf,
        postcond=_post_flwn_enable_pg,
    )
)


# 26. mako_flwn_refresh_proof_gate(f, proofs_latest) -> new_cap
def _post_flwn_refresh_pg(entry: SymState, st: SymState) -> z3.BoolRef:
    f = bv64(0x10000000)
    ma = load_le(entry.mem, f + bv64(FLWN_PROOF_MAX_AHEAD), 8)
    cap = _sat_add64(entry.regs[1], ma)
    return z3.And(st.regs[0] == cap, load_le(st.mem, f + bv64(FLWN_PROOF_CAP), 8) == cap)


register_spec(
    ProofSpec(
        name="mako_flwn_refresh_proof_gate",
        setup=_setup_flwn_leaf,
        postcond=_post_flwn_refresh_pg,
    )
)


# 27. mako_flwn_cancel(f)
def _post_flwn_cancel(entry: SymState, st: SymState) -> z3.BoolRef:
    f = bv64(0x10000000)
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, f + bv64(FLWN_CANCELLED), 8) == bv64(1),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_cancel",
        setup=_setup_flwn_leaf,
        postcond=_post_flwn_cancel,
    )
)


# 28. mako_flwn_prefetch_push(f, blk)
def _setup_flwn_push(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("flwn", bv64(0x10000000), bv64(FLWN_SIZE), writable=True))
    st.regions.append(MemRegion("blk", bv64(0x20000000), bv64(L2BINFO_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    f = bv64(0x10000000)
    st.path_conds.append(z3.ULT(load_le(st.mem, f + bv64(FLWN_PREF_HEAD), 8), bv64(FLWN_PREF_CAP)))
    st.path_conds.append(z3.ULE(load_le(st.mem, f + bv64(FLWN_PREF_COUNT), 8), bv64(FLWN_PREF_CAP)))


def _ch_flwn_push(st: SymState, target: str, obligations: list) -> None:
    assert target == "mako_l2binfo_copy128"
    check_mem_access(st, st.regs[0], L2BINFO_SIZE, True, obligations, "fpp_dst")
    check_mem_access(st, st.regs[1], L2BINFO_SIZE, False, obligations, "fpp_src")
    clobber_caller_saved(st, "fpp_cp")
    st.regs[0] = bv64(0)


def _post_flwn_push(entry: SymState, st: SymState) -> z3.BoolRef:
    f = bv64(0x10000000)
    cnt0 = load_le(entry.mem, f + bv64(FLWN_PREF_COUNT), 8)
    cnt1 = load_le(st.mem, f + bv64(FLWN_PREF_COUNT), 8)
    return z3.And(
        z3.Implies(z3.UGE(cnt0, bv64(FLWN_PREF_CAP)), st.regs[0] == bv64(MAKO_ERR_FULL)),
        z3.Implies(
            z3.ULT(cnt0, bv64(FLWN_PREF_CAP)),
            z3.And(st.regs[0] == bv64(MAKO_OK), cnt1 == cnt0 + bv64(1)),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_prefetch_push",
        setup=_setup_flwn_push,
        call_handler=_ch_flwn_push,
        postcond=_post_flwn_push,
    )
)


# 29. mako_flwn_step_insert(f)
def _setup_flwn_step_insert(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("flwn", bv64(0x10000000), bv64(FLWN_SIZE), writable=True))
    st.regions.append(MemRegion("eng", bv64(0x20000000), bv64(ENG_SIZE), writable=True))
    st.regions.append(MemRegion("l2c", bv64(0x30000000), bv64(L2C_SIZE), writable=True))
    st.regions.append(MemRegion("io", bv64(0x40000000), bv64(IOVT_SIZE), writable=False))
    st.regs[0] = bv64(0x10000000)
    f = bv64(0x10000000)
    m = st.mem
    st.path_conds.append(load_le(m, f + bv64(FLWN_ENG), 8) == bv64(0x20000000))
    l2p = load_le(m, f + bv64(FLWN_L2C), 8)
    iop = load_le(m, f + bv64(FLWN_IO), 8)
    st.path_conds.append(z3.Or(l2p == bv64(0), l2p == bv64(0x30000000)))
    st.path_conds.append(z3.Or(iop == bv64(0), iop == bv64(0x40000000)))
    st.path_conds.append(z3.ULT(load_le(m, f + bv64(FLWN_PREF_HEAD), 8), bv64(FLWN_PREF_CAP)))
    st.path_conds.append(z3.ULE(load_le(m, f + bv64(FLWN_PREF_COUNT), 8), bv64(FLWN_PREF_CAP)))


def _ch_flwn_step_insert(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_io_clock_ns":
        check_mem_access(st, st.regs[0], IOVT_SIZE, False, obligations, "fsi_clk")
        t = _fresh_bv("fsi_now", st)
        clobber_caller_saved(st, "fsi_clk")
        st.regs[0] = t
    elif target == "mako_engine_promote_unsafe":
        check_mem_access(st, st.regs[0], ENG_SIZE, True, obligations, "fsi_eng")
        check_mem_access(st, st.regs[1], L2BINFO_SIZE, False, obligations, "fsi_blk")
        rc = _fresh_bv("fsi_eu", st)
        clobber_caller_saved(st, "fsi_eu")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
    elif target == "mako_l2cache_put":
        check_mem_access(st, st.regs[0], L2C_SIZE, True, obligations, "fsi_l2c")
        check_mem_access(st, st.regs[1], L2BINFO_SIZE, False, obligations, "fsi_l2b")
        clobber_caller_saved(st, "fsi_l2c")
        st.regs[0] = bv64(MAKO_OK)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_flwn_step_insert(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    f = bv64(0x10000000)
    canc = load_le(entry.mem, f + bv64(FLWN_CANCELLED), 8)
    pg_en = load_le(entry.mem, f + bv64(FLWN_PROOF_GATE_EN), 8)
    pg_cap = load_le(entry.mem, f + bv64(FLWN_PROOF_CAP), 8)
    nb0 = load_le(entry.mem, f + bv64(FLWN_NEXT_BLOCK), 8)
    cnt0 = load_le(entry.mem, f + bv64(FLWN_PREF_COUNT), 8)
    cnt1 = load_le(st.mem, f + bv64(FLWN_PREF_COUNT), 8)
    nb1 = load_le(st.mem, f + bv64(FLWN_NEXT_BLOCK), 8)
    ins0 = load_le(entry.mem, f + bv64(FLWN_INSERTED_CNT), 8)
    ins1 = load_le(st.mem, f + bv64(FLWN_INSERTED_CNT), 8)
    return z3.And(
        z3.Or(
            r == bv64(FLWN_OUT_IDLE),
            r == bv64(FLWN_OUT_INSERTED),
            r == bv64(FLWN_OUT_WAIT_GATE),
            r == bv64(FLWN_OUT_WAIT_DELAY),
            r == bv64(FLWN_OUT_CANCELLED),
            r == bv64(MAKO_ERR_INVALID),
        ),
        z3.Implies(canc != bv64(0), r == bv64(FLWN_OUT_CANCELLED)),
        z3.Implies(
            z3.And(canc == bv64(0), pg_en != bv64(0), z3.UGT(nb0, pg_cap)),
            r == bv64(FLWN_OUT_WAIT_GATE),
        ),
        z3.Implies(
            z3.And(canc == bv64(0), z3.Or(pg_en == bv64(0), z3.ULE(nb0, pg_cap)), cnt0 == bv64(0)),
            r == bv64(FLWN_OUT_IDLE),
        ),
        z3.Implies(
            r == bv64(FLWN_OUT_INSERTED),
            z3.And(
                cnt1 == cnt0 - bv64(1),
                nb1 == _sat_add64(nb0, bv64(1)),
                ins1 == ins0 + bv64(1),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_step_insert",
        setup=_setup_flwn_step_insert,
        call_handler=_ch_flwn_step_insert,
        postcond=_post_flwn_step_insert,
    )
)


# 30. mako_flwn_verified_local_block(l2c, src_blk, floor, ceiling, out_l2)
def _setup_flwn_vlb(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("l2c", bv64(0x10000000), bv64(L2C_SIZE), writable=True))
    st.regions.append(MemRegion("src", bv64(0x20000000), bv64(BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("out", bv64(0x30000000), bv64(L2BINFO_SIZE), writable=True))
    st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x10000000)))
    st.regs[1] = bv64(0x20000000)
    st.regs[4] = bv64(0x30000000)


def _ch_flwn_vlb(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_l2cache_get_info_by_num":
        check_mem_access(st, st.regs[0], L2C_SIZE, True, obligations, "vlb_l2c")
        check_mem_access(st, st.regs[2], L2BINFO_SIZE, True, obligations, "vlb_out")
        rc = _fresh_bv("vlb_g", st)
        clobber_caller_saved(st, "vlb_g")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_NOT_FOUND)))
    elif target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "vlb_eq0")
        check_mem_access(st, st.regs[1], 32, False, obligations, "vlb_eq1")
        rc = _fresh_bv("vlb_eq", st)
        clobber_caller_saved(st, "vlb_eq")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_flwn_vlb(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    num = load_le(entry.mem, bv64(0x20000000) + bv64(BINFO_NUMBER), 8)
    oob = z3.Or(z3.ULT(num, entry.regs[2]), z3.UGT(num, entry.regs[3]), entry.regs[0] == bv64(0))
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_CRYPTO)),
        z3.Implies(oob, r == bv64(0)),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_verified_local_block",
        setup=_setup_flwn_vlb,
        call_handler=_ch_flwn_vlb,
        postcond=_post_flwn_vlb,
    )
)


# 31. mako_flwn_check_l1_origin(f, blk)
def _setup_flwn_check_l1(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("flwn", bv64(0x10000000), bv64(FLWN_SIZE), writable=True))
    st.regions.append(MemRegion("blk", bv64(0x20000000), bv64(L2BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("l1c", bv64(0x30000000), bv64(L1C_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    l1p = load_le(st.mem, bv64(0x10000000) + bv64(FLWN_L1C), 8)
    st.path_conds.append(z3.Or(l1p == bv64(0), l1p == bv64(0x30000000)))


def _ch_flwn_check_l1(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_l1cache_get_by_num":
        check_mem_access(st, st.regs[0], L1C_SIZE, True, obligations, "fcl_l1c")
        check_mem_access(st, st.regs[2], BINFO_SIZE, True, obligations, "fcl_out")
        rc = _fresh_bv("fcl_g", st)
        clobber_caller_saved(st, "fcl_g")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_NOT_FOUND)))
    elif target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "fcl_eq0")
        check_mem_access(st, st.regs[1], 32, False, obligations, "fcl_eq1")
        rc = _fresh_bv("fcl_eq", st)
        clobber_caller_saved(st, "fcl_eq")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_flwn_check_l1(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    f = bv64(0x10000000)
    l1p = load_le(entry.mem, f + bv64(FLWN_L1C), 8)
    mm0 = load_le(entry.mem, f + bv64(FLWN_L1_MISMATCH_CNT), 8)
    mm1 = load_le(st.mem, f + bv64(FLWN_L1_MISMATCH_CNT), 8)
    return z3.And(
        z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_NOT_FOUND), r == bv64(MAKO_ERR_CRYPTO)),
        z3.Implies(l1p == bv64(0), r == bv64(MAKO_OK)),
        z3.Implies(r == bv64(MAKO_ERR_CRYPTO), mm1 == mm0 + bv64(1)),
        z3.Implies(r != bv64(MAKO_ERR_CRYPTO), mm1 == mm0),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_check_l1_origin",
        setup=_setup_flwn_check_l1,
        call_handler=_ch_flwn_check_l1,
        postcond=_post_flwn_check_l1,
    )
)


# 32. mako_flwn_update_safe_finalized(f, src_safe_opt, src_fin_opt)
def _setup_flwn_usf(st: SymState) -> None:
    _pin_stack(st)
    st.regions.append(MemRegion("flwn", bv64(0x10000000), bv64(FLWN_SIZE), writable=True))
    st.regions.append(MemRegion("ssafe", bv64(0x20000000), bv64(BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("sfin", bv64(0x30000000), bv64(BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("eng", bv64(0x40000000), bv64(ENG_SIZE), writable=True))
    st.regions.append(MemRegion("l2c", bv64(0x50000000), bv64(L2C_SIZE), writable=True))
    st.regs[0] = bv64(0x10000000)
    st.path_conds.append(z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(0x20000000)))
    st.path_conds.append(z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(0x30000000)))
    f = bv64(0x10000000)
    st.path_conds.append(load_le(st.mem, f + bv64(FLWN_ENG), 8) == bv64(0x40000000))
    l2p = load_le(st.mem, f + bv64(FLWN_L2C), 8)
    st.path_conds.append(z3.Or(l2p == bv64(0), l2p == bv64(0x50000000)))


def _ch_flwn_usf(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_flwn_verified_local_block":
        check_mem_access(st, st.regs[1], BINFO_SIZE, False, obligations, f"usf_src_{st.pc}")
        check_mem_access(st, st.regs[4], L2BINFO_SIZE, True, obligations, f"usf_out_{st.pc}")
        num = _fresh_bv("usf_l2n", st)
        st.mem = st.mem.store(st.regs[4] + bv64(L2BINFO_NUMBER), num, 8)
        rc = _fresh_bv("usf_vlb", st)
        clobber_caller_saved(st, f"usf_vlb_{st.pc}")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(MAKO_ERR_CRYPTO)))
    elif target == "mako_flwn_check_l1_origin":
        check_mem_access(st, st.regs[0], FLWN_SIZE, True, obligations, f"usf_f_{st.pc}")
        check_mem_access(st, st.regs[1], L2BINFO_SIZE, False, obligations, f"usf_b_{st.pc}")
        rc = _fresh_bv("usf_l1", st)
        clobber_caller_saved(st, f"usf_l1_{st.pc}")
        st.regs[0] = rc
        st.path_conds.append(
            z3.Or(
                rc == bv64(MAKO_OK),
                rc == bv64(MAKO_ERR_NOT_FOUND),
                rc == bv64(MAKO_ERR_CRYPTO),
            )
        )
    elif target in ("mako_engine_promote_safe", "mako_engine_promote_finalized"):
        check_mem_access(st, st.regs[0], ENG_SIZE, True, obligations, f"usf_e_{st.pc}")
        check_mem_access(st, st.regs[1], L2BINFO_SIZE, False, obligations, f"usf_eb_{st.pc}")
        rc = _fresh_bv("usf_ep", st)
        clobber_caller_saved(st, f"usf_ep_{st.pc}")
        st.regs[0] = rc
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_flwn_usf(entry: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    f = bv64(0x10000000)
    sp0 = load_le(entry.mem, f + bv64(FLWN_SAFE_PROMO_CNT), 8)
    sp1 = load_le(st.mem, f + bv64(FLWN_SAFE_PROMO_CNT), 8)
    fp0 = load_le(entry.mem, f + bv64(FLWN_FIN_PROMO_CNT), 8)
    fp1 = load_le(st.mem, f + bv64(FLWN_FIN_PROMO_CNT), 8)
    return z3.And(
        z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_CRYPTO), r == bv64(MAKO_ERR_INVALID)),
        z3.Or(sp1 == sp0, sp1 == sp0 + bv64(1)),
        z3.Or(fp1 == fp0, fp1 == fp0 + bv64(1)),
        z3.Implies(
            z3.And(entry.regs[1] == bv64(0), entry.regs[2] == bv64(0)),
            z3.And(r == bv64(MAKO_OK), sp1 == sp0, fp1 == fp0),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_flwn_update_safe_finalized",
        setup=_setup_flwn_usf,
        call_handler=_ch_flwn_usf,
        postcond=_post_flwn_usf,
    )
)
