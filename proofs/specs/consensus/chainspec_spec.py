"""Formal Z3 specifications for src/consensus/protocol/chainspec.S (22 functions)."""
import itertools
import z3
from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Canonical constants mirrored from src/consensus/consensus.inc
MAKO_OK = 0
MAKO_ERR_NOT_FOUND = (1 << 64) - 13
MAKO_FBE_OK = 0
MAKO_FBE_INVALID_GENESIS_HASH = (1 << 64) - 101
MAKO_FBE_MISSING_L1_DEPOSIT = (1 << 64) - 102
MAKO_FBE_FIRST_TX_NON_DEPOSIT = (1 << 64) - 103
MAKO_FBE_DEPOSIT_RLP_INVALID = (1 << 64) - 104
MAKO_FBE_L1INFO_DECODE_ERR = (1 << 64) - 105
MAKO_FBE_EXTRA_DATA_INVALID = (1 << 64) - 106

CHAIN_MAINNET = 8453
CHAIN_SEPOLIA = 84532
CHAIN_DEVNET = 84538453

BINFO_SIZE = 80
BINFO_NUMBER = 64
EPOCH_SIZE = 40
L2BINFO_SIZE = 128
L2BINFO_NUMBER = 64
L2BINFO_L1_NUMBER = 112
L2BINFO_SEQ_NUM = 120

SYSCFG_SIZE = 160
SYSCFG_BATCHER_ADDR = 64
SYSCFG_FLAGS = 84
SYSCFG_GAS_LIMIT = 88

SYSCFG_FLAG_BASE_FEE_SCALAR = 1
SYSCFG_FLAG_BLOB_BASE_FEE_SCALAR = 2
SYSCFG_FLAG_EIP1559 = 4
SYSCFG_FLAG_OP_FEE = 8
SYSCFG_FLAG_MIN_BASE_FEE = 16
SYSCFG_FLAG_DA_FOOTPRINT = 32

RCFG_SIZE = 320
RCFG_GENESIS_L2_NUM = 72
RCFG_BLOCK_TIME = 88
RCFG_SEQ_WINDOW_SIZE = 104

L1INFO_SIZE = 192
L1INFO_NUMBER = 96
L1INFO_SEQ_NUM = 120
L1INFO_BATCHER_ADDR = 152
L1INFO_VARIANT = 186

MAKO_FORK_HOLOCENE = 7
MAKO_FORK_ISTHMUS = 8
MAKO_FORK_JOVIAN = 9
MAKO_FORK_DENIM = 10

SYNC_CURRENT_L1_FIN = 80
SYNC_HEAD_L1 = 160
SYNC_SAFE_L1 = 240
SYNC_FINALIZED_L1 = 320
SYNC_UNSAFE_L2 = 400
SYNC_SAFE_L2 = 528
SYNC_FINALIZED_L2 = 656
SYNC_LOCAL_SAFE_L2 = 784
SYNC_SIZE = 912

ENG_SIZE = 576

BASE_A = 0x10000000
BASE_B = 0x20000000
BASE_C = 0x30000000
BASE_D = 0x40000000
BASE_E = 0x50000000
BASE_F = 0x60000000


def _pin_stack(st: SymState, limit: int = 256) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _check_slice(st: SymState, addr, length, writable: bool, obligations, desc: str) -> None:
    lo = st.stack_top - bv64(st.stack_limit)
    in_stack = z3.And(
        z3.UGE(addr, lo),
        z3.ULE(addr + length, st.stack_top),
        z3.ULE(addr, addr + length),
    )
    ok_list = [in_stack]
    for r in st.regions:
        if writable and not r.writable:
            continue
        rlen = bv64(r.length) if isinstance(r.length, int) else r.length
        ok_list.append(
            z3.And(
                z3.UGE(addr, r.base),
                z3.ULE(addr + length, r.base + rlen),
                z3.ULE(addr, addr + length),
            )
        )
    ok = z3.Or(ok_list)
    guard = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((desc, z3.Implies(guard, ok)))


def _bswap32_bv(v):
    b0 = z3.Extract(7, 0, v)
    b1 = z3.Extract(15, 8, v)
    b2 = z3.Extract(23, 16, v)
    b3 = z3.Extract(31, 24, v)
    return z3.Concat(b0, b1, b2, b3)


def _callee_frame_eq(entry: SymState, st: SymState, frame: int, pairs: list) -> list:
    conds = [st.sp == entry.sp - bv64(frame)]
    conds.append(load_le(st.mem, st.sp, 8) == entry.regs[29])
    conds.append(load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30])
    for off, r1, r2 in pairs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == entry.regs[r1])
        if r2 is not None:
            conds.append(load_le(st.mem, st.sp + bv64(off + 8), 8) == entry.regs[r2])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_copy_qwords
# ---------------------------------------------------------------------------
def _setup_copy_qwords(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(256)))
    st.regions = [
        MemRegion("dst", bv64(BASE_A), 2048, writable=True),
        MemRegion("src", bv64(BASE_B), 2048, writable=False),
    ]


register_spec(ProofSpec(
    name="mako_copy_qwords",
    setup=_setup_copy_qwords,
    loops=[
        LoopInvariant(
            label=".Lcq_loop",
            invariant=lambda e, s: z3.And(
                s.regs[0] == bv64(BASE_A),
                s.regs[1] == bv64(BASE_B),
                s.regs[2] == e.regs[2],
                z3.ULE(s.regs[2], bv64(256)),
                z3.ULE(s.regs[3], s.regs[2]),
            ),
            variant=lambda e, s: s.regs[2] - s.regs[3],
            havoc_regs=[3, 4],
            havoc_mem=True,
        ),
    ],
    postcond=lambda e, s: s.regs[0] == bv64(MAKO_OK),
))


# ---------------------------------------------------------------------------
# 2. mako_zero_qwords
# ---------------------------------------------------------------------------
def _setup_zero_qwords(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(256)))
    st.regions = [MemRegion("dst", bv64(BASE_A), 2048, writable=True)]


register_spec(ProofSpec(
    name="mako_zero_qwords",
    setup=_setup_zero_qwords,
    loops=[
        LoopInvariant(
            label=".Lzq_loop",
            invariant=lambda e, s: z3.And(
                s.regs[0] == bv64(BASE_A),
                s.regs[1] == e.regs[1],
                z3.ULE(s.regs[1], bv64(256)),
                z3.ULE(s.regs[2], s.regs[1]),
            ),
            variant=lambda e, s: s.regs[1] - s.regs[2],
            havoc_regs=[2],
            havoc_mem=True,
        ),
    ],
    postcond=lambda e, s: s.regs[0] == bv64(MAKO_OK),
))


# ---------------------------------------------------------------------------
# 3. mako_hash32_eq
# ---------------------------------------------------------------------------
def _setup_hash32_eq(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions = [
        MemRegion("a", bv64(BASE_A), 32, writable=False),
        MemRegion("b", bv64(BASE_B), 32, writable=False),
    ]


def _post_hash32_eq(e: SymState, s: SymState):
    eq = z3.And(
        load_le(e.mem, bv64(BASE_A), 8) == load_le(e.mem, bv64(BASE_B), 8),
        load_le(e.mem, bv64(BASE_A + 8), 8) == load_le(e.mem, bv64(BASE_B + 8), 8),
        load_le(e.mem, bv64(BASE_A + 16), 8) == load_le(e.mem, bv64(BASE_B + 16), 8),
        load_le(e.mem, bv64(BASE_A + 24), 8) == load_le(e.mem, bv64(BASE_B + 24), 8),
    )
    return s.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_hash32_eq",
    setup=_setup_hash32_eq,
    postcond=_post_hash32_eq,
))


# ---------------------------------------------------------------------------
# 4. mako_rollup_preset_ptr
# ---------------------------------------------------------------------------
def _setup_rollup_preset_ptr(st: SymState) -> None:
    _pin_stack(st)
    st.sym_addrs["mako_base_mainnet_rollup_cfg"] = bv64(BASE_A)
    st.sym_addrs["mako_base_sepolia_rollup_cfg"] = bv64(BASE_B)
    st.sym_addrs["mako_base_devnet_rollup_cfg"] = bv64(BASE_C)


def _post_rollup_preset_ptr(e: SymState, s: SymState):
    cid = e.regs[0]
    expected = z3.If(
        cid == bv64(CHAIN_MAINNET),
        bv64(BASE_A),
        z3.If(
            cid == bv64(CHAIN_SEPOLIA),
            bv64(BASE_B),
            z3.If(cid == bv64(CHAIN_DEVNET), bv64(BASE_C), bv64(0)),
        ),
    )
    return s.regs[0] == expected


register_spec(ProofSpec(
    name="mako_rollup_preset_ptr",
    setup=_setup_rollup_preset_ptr,
    postcond=_post_rollup_preset_ptr,
))


# ---------------------------------------------------------------------------
# 5. mako_rollup_config_load
# ---------------------------------------------------------------------------
_RCL_PTR = z3.BitVec("rcl_preset_ptr", 64)


def _setup_rollup_config_load(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [
        MemRegion("dst", bv64(BASE_A), RCFG_SIZE, writable=True),
        MemRegion("preset", bv64(BASE_B), RCFG_SIZE, writable=False),
    ]


def _ch_rollup_config_load(st: SymState, target: str, obligations) -> None:
    if target == "mako_rollup_preset_ptr":
        clobber_caller_saved(st, "rpp")
        st.path_conds.append(z3.Or(_RCL_PTR == bv64(0), _RCL_PTR == bv64(BASE_B)))
        st.regs[0] = _RCL_PTR
    elif target == "mako_copy_qwords":
        obligations.append(("rcfg_qwords", st.regs[2] == bv64(RCFG_SIZE // 8)))
        _check_slice(st, st.regs[0], bv64(RCFG_SIZE), True, obligations, "rcfg_dst")
        _check_slice(st, st.regs[1], bv64(RCFG_SIZE), False, obligations, "rcfg_src")
        clobber_caller_saved(st, "cq")
        st.regs[0] = bv64(0)
    else:
        raise ValueError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rollup_config_load",
    setup=_setup_rollup_config_load,
    call_handler=_ch_rollup_config_load,
    postcond=lambda e, s: s.regs[0] == z3.If(
        _RCL_PTR == bv64(0), bv64(MAKO_ERR_NOT_FOUND), bv64(0)
    ),
))


# ---------------------------------------------------------------------------
# 6. mako_genesis_syscfg_ptr
# ---------------------------------------------------------------------------
def _setup_genesis_syscfg_ptr(st: SymState) -> None:
    _pin_stack(st)
    st.sym_addrs["mako_base_mainnet_syscfg"] = bv64(BASE_A)
    st.sym_addrs["mako_base_sepolia_syscfg"] = bv64(BASE_B)
    st.sym_addrs["mako_base_devnet_syscfg"] = bv64(BASE_C)


def _post_genesis_syscfg_ptr(e: SymState, s: SymState):
    cid = e.regs[0]
    expected = z3.If(
        cid == bv64(CHAIN_MAINNET),
        bv64(BASE_A),
        z3.If(
            cid == bv64(CHAIN_SEPOLIA),
            bv64(BASE_B),
            z3.If(cid == bv64(CHAIN_DEVNET), bv64(BASE_C), bv64(0)),
        ),
    )
    return s.regs[0] == expected


register_spec(ProofSpec(
    name="mako_genesis_syscfg_ptr",
    setup=_setup_genesis_syscfg_ptr,
    postcond=_post_genesis_syscfg_ptr,
))


# ---------------------------------------------------------------------------
# 7. mako_genesis_syscfg_load
# ---------------------------------------------------------------------------
_GSL_PTR = z3.BitVec("gsl_syscfg_ptr", 64)


def _setup_genesis_syscfg_load(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [
        MemRegion("dst", bv64(BASE_A), SYSCFG_SIZE, writable=True),
        MemRegion("preset", bv64(BASE_B), SYSCFG_SIZE, writable=False),
    ]


def _ch_genesis_syscfg_load(st: SymState, target: str, obligations) -> None:
    if target == "mako_genesis_syscfg_ptr":
        clobber_caller_saved(st, "gsp")
        st.path_conds.append(z3.Or(_GSL_PTR == bv64(0), _GSL_PTR == bv64(BASE_B)))
        st.regs[0] = _GSL_PTR
    elif target == "mako_copy_qwords":
        obligations.append(("syscfg_qwords", st.regs[2] == bv64(SYSCFG_SIZE // 8)))
        _check_slice(st, st.regs[0], bv64(SYSCFG_SIZE), True, obligations, "syscfg_dst")
        _check_slice(st, st.regs[1], bv64(SYSCFG_SIZE), False, obligations, "syscfg_src")
        clobber_caller_saved(st, "cq")
        st.regs[0] = bv64(0)
    else:
        raise ValueError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_genesis_syscfg_load",
    setup=_setup_genesis_syscfg_load,
    call_handler=_ch_genesis_syscfg_load,
    postcond=lambda e, s: s.regs[0] == z3.If(
        _GSL_PTR == bv64(0), bv64(MAKO_ERR_NOT_FOUND), bv64(0)
    ),
))


# ---------------------------------------------------------------------------
# 8. mako_unsafe_block_signer_load
# ---------------------------------------------------------------------------
def _setup_unsafe_signer_load(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.sym_addrs["mako_base_mainnet_unsafe_signer"] = bv64(BASE_B)
    st.sym_addrs["mako_base_sepolia_unsafe_signer"] = bv64(BASE_B + 32)
    st.regions = [
        MemRegion("out20", bv64(BASE_A), 20, writable=True),
        MemRegion("signers", bv64(BASE_B), 64, writable=False),
    ]


def _post_unsafe_signer_load(e: SymState, s: SymState):
    cid = e.regs[1]
    is_main = cid == bv64(CHAIN_MAINNET)
    is_sep = cid == bv64(CHAIN_SEPOLIA)
    src = z3.If(is_main, bv64(BASE_B), bv64(BASE_B + 32))
    copied = z3.And(
        load_le(s.mem, bv64(BASE_A), 8) == load_le(e.mem, src, 8),
        load_le(s.mem, bv64(BASE_A + 8), 8) == load_le(e.mem, src + bv64(8), 8),
        load_le(s.mem, bv64(BASE_A + 16), 4) == load_le(e.mem, src + bv64(16), 4),
    )
    return z3.And(
        z3.Implies(z3.Or(is_main, is_sep), z3.And(s.regs[0] == bv64(MAKO_OK), copied)),
        z3.Implies(z3.Not(z3.Or(is_main, is_sep)), s.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
    )


register_spec(ProofSpec(
    name="mako_unsafe_block_signer_load",
    setup=_setup_unsafe_signer_load,
    postcond=_post_unsafe_signer_load,
))


# ---------------------------------------------------------------------------
# 9. mako_chain_id_from_name
# ---------------------------------------------------------------------------
def _setup_chain_id_from_name(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("name", bv64(BASE_A), 16, writable=False)]


def _ascii_eq(mem, base: int, text: bytes):
    return z3.And(
        [load_le(mem, bv64(base + i), 1) == z3.BitVecVal(b, 8) for i, b in enumerate(text)]
    )


def _post_chain_id_from_name(e: SymState, s: SymState):
    n = e.regs[1]
    m = e.mem
    is_dev = z3.And(n == bv64(3), _ascii_eq(m, BASE_A, b"dev"))
    is_base = z3.And(n == bv64(4), _ascii_eq(m, BASE_A, b"base"))
    is_main = z3.And(n == bv64(7), _ascii_eq(m, BASE_A, b"mainnet"))
    is_sep = z3.And(n == bv64(7), _ascii_eq(m, BASE_A, b"sepolia"))
    is_bsep_d = z3.And(n == bv64(12), _ascii_eq(m, BASE_A, b"base-sepolia"))
    is_bsep_u = z3.And(n == bv64(12), _ascii_eq(m, BASE_A, b"base_sepolia"))
    expected = z3.If(
        is_dev,
        bv64(CHAIN_DEVNET),
        z3.If(
            z3.Or(is_base, is_main),
            bv64(CHAIN_MAINNET),
            z3.If(z3.Or(is_sep, is_bsep_d, is_bsep_u), bv64(CHAIN_SEPOLIA), bv64(0)),
        ),
    )
    return s.regs[0] == expected


register_spec(ProofSpec(
    name="mako_chain_id_from_name",
    setup=_setup_chain_id_from_name,
    postcond=_post_chain_id_from_name,
))


# ---------------------------------------------------------------------------
# 10. mako_deposit_tx_extract_input
# ---------------------------------------------------------------------------
_RLP_CTR = itertools.count(1)


def _setup_deposit_tx_extract_input(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    st.regs[2] = bv64(BASE_B)
    st.regs[3] = bv64(BASE_C)
    st.regions = [
        MemRegion("tx", bv64(BASE_A), 4096, writable=False),
        MemRegion("out_ptr", bv64(BASE_B), 8, writable=True),
        MemRegion("out_len", bv64(BASE_C), 8, writable=True),
    ]


def _ch_deposit_tx_extract_input(st: SymState, target: str, obligations) -> None:
    if target != "mako_batch_rlp_hdr":
        raise ValueError(f"unexpected call {target}")
    hdr_ptr = st.regs[0]
    buf_ptr = st.regs[1]
    buf_len = st.regs[2]
    _check_slice(st, hdr_ptr, bv64(32), True, obligations, "rlph_out")
    _check_slice(st, buf_ptr, buf_len, False, obligations, "rlph_buf")
    k = next(_RLP_CTR)
    rc = z3.BitVec(f"dtei_rc_{k}", 64)
    hlen = z3.BitVec(f"dtei_hlen_{k}", 64)
    plen = z3.BitVec(f"dtei_plen_{k}", 64)
    is_list = z3.BitVec(f"dtei_list_{k}", 64)
    ok = z3.Extract(63, 63, rc) == z3.BitVecVal(0, 1)
    st.path_conds.append(
        z3.Implies(
            ok,
            z3.And(
                z3.ULE(rc, buf_len),
                z3.ULE(hlen, rc),
                plen == rc - hlen,
                z3.Or(is_list == bv64(0), is_list == bv64(1)),
            ),
        )
    )
    st.mem = st.mem.store(hdr_ptr, buf_ptr + hlen, 8)
    st.mem = st.mem.store(hdr_ptr + bv64(8), plen, 8)
    st.mem = st.mem.store(hdr_ptr + bv64(16), hlen, 8)
    st.mem = st.mem.store(hdr_ptr + bv64(24), is_list, 8)
    clobber_caller_saved(st, f"rlp_{k}")
    st.regs[0] = rc


def _inv_deposit_tx_extract_input(e: SymState, s: SymState):
    frame = _callee_frame_eq(e, s, 96, [(16, 19, 20), (32, 21, 22), (48, 23, 24)])
    return z3.And(
        *frame,
        e.regs[1] != bv64(0),
        load_le(e.mem, bv64(BASE_A), 1) == z3.BitVecVal(0x7E, 8),
        s.regs[19] == bv64(BASE_B),
        s.regs[20] == bv64(BASE_C),
        z3.ULE(s.regs[23], bv64(7)),
        z3.UGE(s.regs[21], bv64(BASE_A)),
        z3.ULE(s.regs[22], bv64(4096)),
        z3.ULE(s.regs[21], s.regs[21] + s.regs[22]),
        z3.ULE(s.regs[21] + s.regs[22], bv64(BASE_A + 4096)),
    )


def _post_deposit_tx_extract_input(e: SymState, s: SymState):
    tx_len = e.regs[1]
    first_byte = load_le(e.mem, bv64(BASE_A), 1)
    non_dep = z3.Or(tx_len == bv64(0), first_byte != z3.BitVecVal(0x7E, 8))
    out_p = load_le(s.mem, bv64(BASE_B), 8)
    out_l = load_le(s.mem, bv64(BASE_C), 8)
    in_bounds = z3.And(
        z3.UGE(out_p, bv64(BASE_A)),
        z3.ULE(out_p, out_p + out_l),
        z3.ULE(out_p + out_l, bv64(BASE_A + 4096)),
    )
    return z3.And(
        z3.Implies(non_dep, s.regs[0] == bv64(MAKO_FBE_FIRST_TX_NON_DEPOSIT)),
        z3.Implies(
            z3.Not(non_dep),
            z3.Or(
                z3.And(s.regs[0] == bv64(MAKO_FBE_OK), in_bounds),
                s.regs[0] == bv64(MAKO_FBE_DEPOSIT_RLP_INVALID),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_deposit_tx_extract_input",
    setup=_setup_deposit_tx_extract_input,
    call_handler=_ch_deposit_tx_extract_input,
    loops=[
        LoopInvariant(
            label=".Ldtei_skip_loop",
            invariant=_inv_deposit_tx_extract_input,
            variant=lambda e, s: bv64(7) - s.regs[23],
            havoc_regs=list(range(19)) + [21, 22, 23],
            havoc_mem=True,
            havoc_sp=True,
        ),
    ],
    postcond=_post_deposit_tx_extract_input,
))


# ---------------------------------------------------------------------------
# 11. mako_l2binfo_from_header_and_tx
# ---------------------------------------------------------------------------
_L2FT_HEQ = z3.BitVec("l2ft_heq", 64)
_L2FT_EXT_RC = z3.BitVec("l2ft_ext_rc", 64)
_L2FT_IN_LEN = z3.BitVec("l2ft_in_len", 64)
_L2FT_L1_RC = z3.BitVec("l2ft_l1_rc", 64)
_L2FT_L1_NUM = z3.BitVec("l2ft_l1_num", 64)
_L2FT_L1_SEQ = z3.BitVec("l2ft_l1_seq", 64)


def _setup_l2binfo_from_header_and_tx(st: SymState) -> None:
    _pin_stack(st, limit=384)
    st.regs[0] = bv64(BASE_A)  # out (128B)
    st.regs[1] = bv64(BASE_B)  # hdr (80B)
    st.regs[2] = bv64(BASE_C)  # first_tx (4096B)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(4096)))
    st.regs[4] = bv64(BASE_D)  # cfg (320B)
    st.regions = [
        MemRegion("out", bv64(BASE_A), L2BINFO_SIZE, writable=True),
        MemRegion("hdr", bv64(BASE_B), BINFO_SIZE, writable=False),
        MemRegion("tx", bv64(BASE_C), 4096, writable=False),
        MemRegion("cfg", bv64(BASE_D), RCFG_SIZE, writable=False),
    ]


def _ch_l2binfo_from_header_and_tx(st: SymState, target: str, obligations) -> None:
    if target == "mako_hash32_eq":
        _check_slice(st, st.regs[0], bv64(32), False, obligations, "heq_a")
        _check_slice(st, st.regs[1], bv64(32), False, obligations, "heq_b")
        clobber_caller_saved(st, "heq")
        st.path_conds.append(z3.Or(_L2FT_HEQ == bv64(0), _L2FT_HEQ == bv64(1)))
        st.regs[0] = _L2FT_HEQ
    elif target == "mako_deposit_tx_extract_input":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "ext_tx")
        _check_slice(st, st.regs[2], bv64(8), True, obligations, "ext_op")
        _check_slice(st, st.regs[3], bv64(8), True, obligations, "ext_ol")
        st.path_conds.append(z3.ULE(_L2FT_IN_LEN, bv64(2048)))
        st.mem = st.mem.store(st.regs[2], bv64(BASE_C), 8)
        st.mem = st.mem.store(st.regs[3], _L2FT_IN_LEN, 8)
        clobber_caller_saved(st, "ext")
        st.regs[0] = _L2FT_EXT_RC
    elif target == "mako_l1info_decode_calldata":
        _check_slice(st, st.regs[0], bv64(L1INFO_SIZE), True, obligations, "l1_out")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, "l1_in")
        st.mem = st.mem.store(st.regs[0] + bv64(L1INFO_NUMBER), _L2FT_L1_NUM, 8)
        st.mem = st.mem.store(st.regs[0] + bv64(L1INFO_SEQ_NUM), _L2FT_L1_SEQ, 8)
        clobber_caller_saved(st, "l1d")
        st.regs[0] = _L2FT_L1_RC
    elif target == "mako_copy_qwords":
        nbytes = st.regs[2] << bv64(3)
        _check_slice(st, st.regs[0], nbytes, True, obligations, "cq_dst")
        _check_slice(st, st.regs[1], nbytes, False, obligations, "cq_src")
        clobber_caller_saved(st, "cq")
        st.regs[0] = bv64(0)
    else:
        raise ValueError(f"unexpected call {target}")


def _post_l2binfo_from_header_and_tx(e: SymState, s: SymState):
    hdr_num = load_le(e.mem, bv64(BASE_B + BINFO_NUMBER), 8)
    gen_num = load_le(e.mem, bv64(BASE_D + RCFG_GENESIS_L2_NUM), 8)
    is_gen = hdr_num == gen_num
    tx_len = e.regs[3]
    ext_err = z3.Extract(63, 63, _L2FT_EXT_RC) == z3.BitVecVal(1, 1)
    l1_err = z3.Extract(63, 63, _L2FT_L1_RC) == z3.BitVecVal(1, 1)
    return z3.And(
        z3.Implies(
            z3.And(is_gen, _L2FT_HEQ == bv64(0)),
            s.regs[0] == bv64(MAKO_FBE_INVALID_GENESIS_HASH),
        ),
        z3.Implies(
            z3.And(is_gen, _L2FT_HEQ == bv64(1)),
            z3.And(
                s.regs[0] == bv64(MAKO_FBE_OK),
                load_le(s.mem, bv64(BASE_A + L2BINFO_SEQ_NUM), 8) == bv64(0),
            ),
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len == bv64(0)),
            s.regs[0] == bv64(MAKO_FBE_MISSING_L1_DEPOSIT),
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len != bv64(0), ext_err),
            s.regs[0] == _L2FT_EXT_RC,
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len != bv64(0), z3.Not(ext_err), l1_err),
            s.regs[0] == bv64(MAKO_FBE_L1INFO_DECODE_ERR),
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len != bv64(0), z3.Not(ext_err), z3.Not(l1_err)),
            z3.And(
                s.regs[0] == bv64(MAKO_FBE_OK),
                load_le(s.mem, bv64(BASE_A + L2BINFO_L1_NUMBER), 8) == _L2FT_L1_NUM,
                load_le(s.mem, bv64(BASE_A + L2BINFO_SEQ_NUM), 8) == _L2FT_L1_SEQ,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_l2binfo_from_header_and_tx",
    stack_limit=384,
    setup=_setup_l2binfo_from_header_and_tx,
    call_handler=_ch_l2binfo_from_header_and_tx,
    postcond=_post_l2binfo_from_header_and_tx,
))


# ---------------------------------------------------------------------------
# 12. mako_encode_ecotone_scalar
# ---------------------------------------------------------------------------
def _setup_encode_ecotone_scalar(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("out32", bv64(BASE_A), 32, writable=True)]


def _post_encode_ecotone_scalar(e: SymState, s: SymState):
    return z3.And(
        s.regs[0] == bv64(MAKO_OK),
        load_le(s.mem, bv64(BASE_A), 8) == bv64(1),
        load_le(s.mem, bv64(BASE_A + 8), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + 16), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + 24), 4) == _bswap32_bv(z3.Extract(31, 0, e.regs[1])),
        load_le(s.mem, bv64(BASE_A + 28), 4) == _bswap32_bv(z3.Extract(31, 0, e.regs[2])),
    )


register_spec(ProofSpec(
    name="mako_encode_ecotone_scalar",
    setup=_setup_encode_ecotone_scalar,
    postcond=_post_encode_ecotone_scalar,
))


# ---------------------------------------------------------------------------
# 13. mako_syscfg_copy_base_fields
# ---------------------------------------------------------------------------
def _setup_syscfg_copy_base_fields(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions = [
        MemRegion("out", bv64(BASE_A), SYSCFG_SIZE, writable=True),
        MemRegion("info", bv64(BASE_B), L1INFO_SIZE, writable=False),
    ]


def _ch_syscfg_copy_base_fields(st: SymState, target: str, obligations) -> None:
    if target == "mako_zero_qwords":
        obligations.append(("zq_cnt", st.regs[1] == bv64(SYSCFG_SIZE // 8)))
        _check_slice(st, st.regs[0], bv64(SYSCFG_SIZE), True, obligations, "zq_dst")
        clobber_caller_saved(st, "zq")
        st.regs[0] = bv64(0)
    elif target == "mako_copy_qwords":
        obligations.append(("cq_cnt", st.regs[2] == bv64(8)))
        _check_slice(st, st.regs[0], bv64(64), True, obligations, "cq_dst")
        _check_slice(st, st.regs[1], bv64(64), False, obligations, "cq_src")
        clobber_caller_saved(st, "cq")
        st.regs[0] = bv64(0)
    elif target == "mako_encode_ecotone_scalar":
        _check_slice(st, st.regs[0], bv64(32), True, obligations, "ees_dst")
        clobber_caller_saved(st, "ees")
        st.regs[0] = bv64(0)
    else:
        raise ValueError(f"unexpected call {target}")


def _post_syscfg_copy_base_fields(e: SymState, s: SymState):
    var = load_le(e.mem, bv64(BASE_B + L1INFO_VARIANT), 1)
    is_bed = var == z3.BitVecVal(0, 8)
    expected_flags = z3.If(
        is_bed,
        bv64(0),
        bv64(SYSCFG_FLAG_BASE_FEE_SCALAR | SYSCFG_FLAG_BLOB_BASE_FEE_SCALAR),
    )
    return z3.And(
        s.regs[0] == expected_flags,
        load_le(s.mem, bv64(BASE_A + SYSCFG_GAS_LIMIT), 8) == e.regs[2],
        load_le(s.mem, bv64(BASE_A + SYSCFG_BATCHER_ADDR), 8)
        == load_le(e.mem, bv64(BASE_B + L1INFO_BATCHER_ADDR), 8),
        load_le(s.mem, bv64(BASE_A + SYSCFG_BATCHER_ADDR + 8), 8)
        == load_le(e.mem, bv64(BASE_B + L1INFO_BATCHER_ADDR + 8), 8),
        load_le(s.mem, bv64(BASE_A + SYSCFG_BATCHER_ADDR + 16), 4)
        == load_le(e.mem, bv64(BASE_B + L1INFO_BATCHER_ADDR + 16), 4),
    )


register_spec(ProofSpec(
    name="mako_syscfg_copy_base_fields",
    setup=_setup_syscfg_copy_base_fields,
    call_handler=_ch_syscfg_copy_base_fields,
    postcond=_post_syscfg_copy_base_fields,
))


# ---------------------------------------------------------------------------
# 14. mako_syscfg_apply_fork_fields
# ---------------------------------------------------------------------------
_SAF_JOV = z3.BitVec("saf_jov", 64)
_SAF_HOLO = z3.BitVec("saf_holo", 64)
_SAF_IST = z3.BitVec("saf_ist", 64)
_SAF_JED = z3.BitVec("saf_jed", 64)
_SAF_HED = z3.BitVec("saf_hed", 64)


def _setup_syscfg_apply_fork_fields(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)  # out
    st.regs[1] = bv64(BASE_B)  # info
    st.regs[2] = bv64(BASE_C)  # extra
    st.path_conds.append(z3.ULE(st.regs[3], bv64(64)))
    st.regs[4] = bv64(BASE_D)  # cfg
    st.regions = [
        MemRegion("out", bv64(BASE_A), SYSCFG_SIZE, writable=True),
        MemRegion("info", bv64(BASE_B), L1INFO_SIZE, writable=False),
        MemRegion("extra", bv64(BASE_C), 64, writable=False),
        MemRegion("cfg", bv64(BASE_D), RCFG_SIZE, writable=False),
    ]


def _ch_syscfg_apply_fork_fields(st: SymState, target: str, obligations) -> None:
    if target == "mako_rollup_fork_active":
        _check_slice(st, st.regs[0], bv64(RCFG_SIZE), False, obligations, "rfa_cfg")
        fid = st.regs[1]
        clobber_caller_saved(st, "rfa")
        st.path_conds.append(z3.Or(_SAF_JOV == bv64(0), _SAF_JOV == bv64(1)))
        st.path_conds.append(z3.Or(_SAF_HOLO == bv64(0), _SAF_HOLO == bv64(1)))
        st.path_conds.append(z3.Or(_SAF_IST == bv64(0), _SAF_IST == bv64(1)))
        st.regs[0] = z3.If(
            fid == bv64(MAKO_FORK_JOVIAN),
            _SAF_JOV,
            z3.If(fid == bv64(MAKO_FORK_HOLOCENE), _SAF_HOLO, _SAF_IST),
        )
    elif target == "mako_jovian_extra_decode":
        _check_slice(st, st.regs[0], bv64(4), True, obligations, "jed_d")
        _check_slice(st, st.regs[1], bv64(4), True, obligations, "jed_e")
        _check_slice(st, st.regs[2], bv64(8), True, obligations, "jed_m")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, "jed_buf")
        clobber_caller_saved(st, "jed")
        st.regs[0] = _SAF_JED
    elif target == "mako_holocene_extra_decode":
        _check_slice(st, st.regs[0], bv64(4), True, obligations, "hed_d")
        _check_slice(st, st.regs[1], bv64(4), True, obligations, "hed_e")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, "hed_buf")
        clobber_caller_saved(st, "hed")
        st.regs[0] = _SAF_HED
    else:
        raise ValueError(f"unexpected call {target}")


def _post_syscfg_apply_fork_fields(e: SymState, s: SymState):
    jov = _SAF_JOV != bv64(0)
    holo = z3.And(_SAF_JOV == bv64(0), _SAF_HOLO != bv64(0))
    ist = _SAF_IST != bv64(0)
    jed_err = z3.Extract(63, 63, _SAF_JED) == z3.BitVecVal(1, 1)
    hed_err = z3.Extract(63, 63, _SAF_HED) == z3.BitVecVal(1, 1)
    extra_err = z3.Or(z3.And(jov, jed_err), z3.And(holo, hed_err))
    var = load_le(e.mem, bv64(BASE_B + L1INFO_VARIANT), 1)
    is_jov_var = var == z3.BitVecVal(3, 8)
    f = e.regs[6]
    f = z3.If(
        jov,
        f | bv64(SYSCFG_FLAG_EIP1559 | SYSCFG_FLAG_MIN_BASE_FEE),
        z3.If(holo, f | bv64(SYSCFG_FLAG_EIP1559), f),
    )
    f = z3.If(ist, f | bv64(SYSCFG_FLAG_OP_FEE), f)
    f = z3.If(is_jov_var, f | bv64(SYSCFG_FLAG_DA_FOOTPRINT), f)
    return z3.And(
        z3.Implies(extra_err, s.regs[0] == bv64(MAKO_FBE_EXTRA_DATA_INVALID)),
        z3.Implies(
            z3.Not(extra_err),
            z3.And(
                s.regs[0] == bv64(MAKO_FBE_OK),
                load_le(s.mem, bv64(BASE_A + SYSCFG_FLAGS), 4) == z3.Extract(31, 0, f),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_syscfg_apply_fork_fields",
    setup=_setup_syscfg_apply_fork_fields,
    call_handler=_ch_syscfg_apply_fork_fields,
    postcond=_post_syscfg_apply_fork_fields,
))


# ---------------------------------------------------------------------------
# 15. mako_syscfg_from_l2_block
# ---------------------------------------------------------------------------
_SCFB_HEQ = z3.BitVec("scfb_heq", 64)
_SCFB_GEN_RC = z3.BitVec("scfb_gen_rc", 64)
_SCFB_EXT_RC = z3.BitVec("scfb_ext_rc", 64)
_SCFB_IN_LEN = z3.BitVec("scfb_in_len", 64)
_SCFB_L1_RC = z3.BitVec("scfb_l1_rc", 64)
_SCFB_BASE_F = z3.BitVec("scfb_base_f", 64)
_SCFB_APP_RC = z3.BitVec("scfb_app_rc", 64)


def _setup_syscfg_from_l2_block(st: SymState) -> None:
    _pin_stack(st, limit=416)
    st.regs[0] = bv64(BASE_A)  # out
    st.regs[1] = bv64(BASE_B)  # hdr
    st.regs[3] = bv64(BASE_C)  # extra
    st.path_conds.append(z3.ULE(st.regs[4], bv64(64)))
    st.regs[5] = bv64(BASE_D)  # first_tx
    st.path_conds.append(z3.ULE(st.regs[6], bv64(4096)))
    st.regs[7] = bv64(BASE_E)  # cfg
    st.regions = [
        MemRegion("out", bv64(BASE_A), SYSCFG_SIZE, writable=True),
        MemRegion("hdr", bv64(BASE_B), BINFO_SIZE, writable=False),
        MemRegion("extra", bv64(BASE_C), 64, writable=False),
        MemRegion("tx", bv64(BASE_D), 4096, writable=False),
        MemRegion("cfg", bv64(BASE_E), RCFG_SIZE, writable=False),
    ]


def _ch_syscfg_from_l2_block(st: SymState, target: str, obligations) -> None:
    if target == "mako_hash32_eq":
        _check_slice(st, st.regs[0], bv64(32), False, obligations, "heq_a")
        _check_slice(st, st.regs[1], bv64(32), False, obligations, "heq_b")
        clobber_caller_saved(st, "heq")
        st.path_conds.append(z3.Or(_SCFB_HEQ == bv64(0), _SCFB_HEQ == bv64(1)))
        st.regs[0] = _SCFB_HEQ
    elif target == "mako_genesis_syscfg_load":
        _check_slice(st, st.regs[0], bv64(SYSCFG_SIZE), True, obligations, "gsl_out")
        clobber_caller_saved(st, "gsl")
        st.regs[0] = _SCFB_GEN_RC
    elif target == "mako_deposit_tx_extract_input":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, "ext_tx")
        _check_slice(st, st.regs[2], bv64(8), True, obligations, "ext_op")
        _check_slice(st, st.regs[3], bv64(8), True, obligations, "ext_ol")
        st.path_conds.append(z3.ULE(_SCFB_IN_LEN, bv64(2048)))
        st.mem = st.mem.store(st.regs[2], bv64(BASE_D), 8)
        st.mem = st.mem.store(st.regs[3], _SCFB_IN_LEN, 8)
        clobber_caller_saved(st, "ext")
        st.regs[0] = _SCFB_EXT_RC
    elif target == "mako_l1info_decode_calldata":
        _check_slice(st, st.regs[0], bv64(L1INFO_SIZE), True, obligations, "l1_out")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, "l1_in")
        clobber_caller_saved(st, "l1d")
        st.regs[0] = _SCFB_L1_RC
    elif target == "mako_syscfg_copy_base_fields":
        _check_slice(st, st.regs[0], bv64(SYSCFG_SIZE), True, obligations, "cbf_out")
        _check_slice(st, st.regs[1], bv64(L1INFO_SIZE), False, obligations, "cbf_in")
        clobber_caller_saved(st, "cbf")
        st.regs[0] = _SCFB_BASE_F
    elif target == "mako_syscfg_apply_fork_fields":
        _check_slice(st, st.regs[0], bv64(SYSCFG_SIZE), True, obligations, "aff_out")
        _check_slice(st, st.regs[1], bv64(L1INFO_SIZE), False, obligations, "aff_in")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, "aff_ex")
        _check_slice(st, st.regs[4], bv64(RCFG_SIZE), False, obligations, "aff_cfg")
        clobber_caller_saved(st, "aff")
        st.regs[0] = _SCFB_APP_RC
    else:
        raise ValueError(f"unexpected call {target}")


def _post_syscfg_from_l2_block(e: SymState, s: SymState):
    hdr_num = load_le(e.mem, bv64(BASE_B + BINFO_NUMBER), 8)
    gen_num = load_le(e.mem, bv64(BASE_E + RCFG_GENESIS_L2_NUM), 8)
    is_gen = hdr_num == gen_num
    tx_len = e.regs[6]
    ext_err = z3.Extract(63, 63, _SCFB_EXT_RC) == z3.BitVecVal(1, 1)
    l1_err = z3.Extract(63, 63, _SCFB_L1_RC) == z3.BitVecVal(1, 1)
    return z3.And(
        z3.Implies(
            z3.And(is_gen, _SCFB_HEQ == bv64(0)),
            s.regs[0] == bv64(MAKO_FBE_INVALID_GENESIS_HASH),
        ),
        z3.Implies(
            z3.And(is_gen, _SCFB_HEQ == bv64(1)),
            s.regs[0] == _SCFB_GEN_RC,
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len == bv64(0)),
            s.regs[0] == bv64(MAKO_FBE_MISSING_L1_DEPOSIT),
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len != bv64(0), ext_err),
            s.regs[0] == _SCFB_EXT_RC,
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len != bv64(0), z3.Not(ext_err), l1_err),
            s.regs[0] == bv64(MAKO_FBE_L1INFO_DECODE_ERR),
        ),
        z3.Implies(
            z3.And(z3.Not(is_gen), tx_len != bv64(0), z3.Not(ext_err), z3.Not(l1_err)),
            s.regs[0] == _SCFB_APP_RC,
        ),
    )


register_spec(ProofSpec(
    name="mako_syscfg_from_l2_block",
    stack_limit=416,
    setup=_setup_syscfg_from_l2_block,
    call_handler=_ch_syscfg_from_l2_block,
    postcond=_post_syscfg_from_l2_block,
))


# ---------------------------------------------------------------------------
# 16. mako_sync_status_init
# ---------------------------------------------------------------------------
def _setup_sync_status_init(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions = [
        MemRegion("ss", bv64(BASE_A), SYNC_SIZE, writable=True),
        MemRegion("cfg", bv64(BASE_B), RCFG_SIZE, writable=False),
    ]


def _ch_sync_status_init(st: SymState, target: str, obligations) -> None:
    if target == "mako_zero_qwords":
        obligations.append(("ss_zq", st.regs[1] == bv64(SYNC_SIZE // 8)))
        _check_slice(st, st.regs[0], bv64(SYNC_SIZE), True, obligations, "ss_dst")
        clobber_caller_saved(st, "zq")
        st.regs[0] = bv64(0)
    elif target == "mako_copy_qwords":
        nbytes = st.regs[2] << bv64(3)
        _check_slice(st, st.regs[0], nbytes, True, obligations, "cq_dst")
        _check_slice(st, st.regs[1], nbytes, False, obligations, "cq_src")
        clobber_caller_saved(st, "cq")
        st.regs[0] = bv64(0)
    elif target == "mako_l2binfo_from_genesis":
        _check_slice(st, st.regs[0], bv64(L2BINFO_SIZE), True, obligations, "l2g_dst")
        _check_slice(st, st.regs[1], bv64(RCFG_SIZE), False, obligations, "l2g_cfg")
        clobber_caller_saved(st, "l2g")
        st.regs[0] = bv64(0)
    else:
        raise ValueError(f"unexpected call {target}")


def _inv_sync_status_init(e: SymState, s: SymState):
    frame = _callee_frame_eq(e, s, 48, [(16, 19, 20), (32, 21, 22)])
    return z3.And(
        *frame,
        s.regs[19] == bv64(BASE_A),
        s.regs[20] == bv64(BASE_B),
        z3.ULE(s.regs[21], bv64(5)),
        s.regs[22] == bv64(BASE_A) + s.regs[21] * bv64(BINFO_SIZE),
    )


register_spec(ProofSpec(
    name="mako_sync_status_init",
    setup=_setup_sync_status_init,
    call_handler=_ch_sync_status_init,
    loops=[
        LoopInvariant(
            label=".Lssi_l1_loop",
            invariant=_inv_sync_status_init,
            variant=lambda e, s: bv64(5) - s.regs[21],
            havoc_regs=list(range(19)) + [21, 22],
            havoc_mem=True,
            havoc_sp=True,
        ),
    ],
    postcond=lambda e, s: s.regs[0] == bv64(MAKO_OK),
))


# ---------------------------------------------------------------------------
# 17. mako_sync_status_from_engine
# ---------------------------------------------------------------------------
def _setup_sync_status_from_engine(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)  # ss (912B)
    st.regs[1] = bv64(BASE_B)  # eng (576B)
    st.regs[2] = bv64(BASE_C)  # cur_l1 (80B)
    st.regs[3] = bv64(BASE_D)  # head_l1 (80B)
    st.regs[4] = bv64(BASE_E)  # safe_l1 (80B)
    st.regs[5] = bv64(BASE_F)  # fin_l1 (80B)
    st.regions = [
        MemRegion("ss", bv64(BASE_A), SYNC_SIZE, writable=True),
        MemRegion("eng", bv64(BASE_B), ENG_SIZE, writable=False),
        MemRegion("cur", bv64(BASE_C), BINFO_SIZE, writable=False),
        MemRegion("head", bv64(BASE_D), BINFO_SIZE, writable=False),
        MemRegion("safe", bv64(BASE_E), BINFO_SIZE, writable=False),
        MemRegion("fin", bv64(BASE_F), BINFO_SIZE, writable=False),
    ]


def _ch_sync_status_from_engine(st: SymState, target: str, obligations) -> None:
    if target != "mako_copy_qwords":
        raise ValueError(f"unexpected call {target}")
    nbytes = st.regs[2] << bv64(3)
    _check_slice(st, st.regs[0], nbytes, True, obligations, "ss_dst")
    _check_slice(st, st.regs[1], nbytes, False, obligations, "ss_src")
    clobber_caller_saved(st, "cq")
    st.regs[0] = bv64(0)


register_spec(ProofSpec(
    name="mako_sync_status_from_engine",
    setup=_setup_sync_status_from_engine,
    call_handler=_ch_sync_status_from_engine,
    postcond=lambda e, s: s.regs[0] == bv64(MAKO_OK),
))


# ---------------------------------------------------------------------------
# 18. mako_sync_status_check_invariants
# ---------------------------------------------------------------------------
def _setup_sync_status_check_invariants(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("ss", bv64(BASE_A), SYNC_SIZE, writable=False)]


def _post_sync_status_check_invariants(e: SymState, s: SymState):
    m = e.mem
    fin_l2 = load_le(m, bv64(BASE_A + SYNC_FINALIZED_L2 + L2BINFO_NUMBER), 8)
    safe_l2 = load_le(m, bv64(BASE_A + SYNC_SAFE_L2 + L2BINFO_NUMBER), 8)
    lsafe_l2 = load_le(m, bv64(BASE_A + SYNC_LOCAL_SAFE_L2 + L2BINFO_NUMBER), 8)
    uns_l2 = load_le(m, bv64(BASE_A + SYNC_UNSAFE_L2 + L2BINFO_NUMBER), 8)
    fin_l1 = load_le(m, bv64(BASE_A + SYNC_FINALIZED_L1 + BINFO_NUMBER), 8)
    safe_l1 = load_le(m, bv64(BASE_A + SYNC_SAFE_L1 + BINFO_NUMBER), 8)
    head_l1 = load_le(m, bv64(BASE_A + SYNC_HEAD_L1 + BINFO_NUMBER), 8)
    cfin_l1 = load_le(m, bv64(BASE_A + SYNC_CURRENT_L1_FIN + BINFO_NUMBER), 8)
    ok = z3.And(
        z3.ULE(fin_l2, safe_l2),
        z3.ULE(safe_l2, lsafe_l2),
        z3.ULE(lsafe_l2, uns_l2),
        z3.ULE(fin_l1, safe_l1),
        z3.ULE(safe_l1, head_l1),
        cfin_l1 == fin_l1,
    )
    return s.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_sync_status_check_invariants",
    setup=_setup_sync_status_check_invariants,
    postcond=_post_sync_status_check_invariants,
))


# ---------------------------------------------------------------------------
# 19. mako_timing_block_interval_ms
# ---------------------------------------------------------------------------
_TBIM_DENIM = z3.BitVec("tbim_denim", 64)


def _setup_timing_block_interval_ms(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("cfg", bv64(BASE_A), RCFG_SIZE, writable=False)]


def _ch_timing_block_interval_ms(st: SymState, target: str, obligations) -> None:
    if target != "mako_rollup_fork_active":
        raise ValueError(f"unexpected call {target}")
    obligations.append(("denim_id", st.regs[1] == bv64(MAKO_FORK_DENIM)))
    _check_slice(st, st.regs[0], bv64(RCFG_SIZE), False, obligations, "rfa_cfg")
    clobber_caller_saved(st, "rfa")
    st.path_conds.append(z3.Or(_TBIM_DENIM == bv64(0), _TBIM_DENIM == bv64(1)))
    st.regs[0] = _TBIM_DENIM


def _post_timing_block_interval_ms(e: SymState, s: SymState):
    bt = load_le(e.mem, bv64(BASE_A + RCFG_BLOCK_TIME), 8)
    return z3.And(
        z3.Implies(_TBIM_DENIM != bv64(0), s.regs[0] == bv64(200)),
        z3.Implies(_TBIM_DENIM == bv64(0), s.regs[0] == bt * bv64(1000)),
    )


register_spec(ProofSpec(
    name="mako_timing_block_interval_ms",
    setup=_setup_timing_block_interval_ms,
    call_handler=_ch_timing_block_interval_ms,
    postcond=_post_timing_block_interval_ms,
))


# ---------------------------------------------------------------------------
# 20. mako_timing_seal_deadline_ns
# ---------------------------------------------------------------------------
_TSDN_IV_MS = z3.BitVec("tsdn_iv_ms", 64)


def _setup_timing_seal_deadline_ns(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("cfg", bv64(BASE_A), RCFG_SIZE, writable=False)]


def _ch_timing_seal_deadline_ns(st: SymState, target: str, obligations) -> None:
    if target != "mako_timing_block_interval_ms":
        raise ValueError(f"unexpected call {target}")
    _check_slice(st, st.regs[0], bv64(RCFG_SIZE), False, obligations, "tbim_cfg")
    clobber_caller_saved(st, "tbim")
    st.regs[0] = _TSDN_IV_MS


def _post_timing_seal_deadline_ns(e: SymState, s: SymState):
    start = e.regs[1]
    u64_max = bv64((1 << 64) - 1)
    capped = z3.UGT(_TSDN_IV_MS, bv64(150))
    off_cap = bv64(150_000_000)
    off_mul = _TSDN_IV_MS * bv64(1_000_000)
    sum_cap = start + off_cap
    sum_mul = start + off_mul
    return z3.And(
        z3.Implies(
            z3.And(capped, z3.UGE(sum_cap, start)),
            s.regs[0] == sum_cap,
        ),
        z3.Implies(
            z3.And(capped, z3.ULT(sum_cap, start)),
            s.regs[0] == u64_max,
        ),
        z3.Implies(
            z3.And(z3.Not(capped), z3.UGE(sum_mul, start)),
            s.regs[0] == sum_mul,
        ),
        z3.Implies(
            z3.And(z3.Not(capped), z3.ULT(sum_mul, start)),
            s.regs[0] == u64_max,
        ),
    )


register_spec(ProofSpec(
    name="mako_timing_seal_deadline_ns",
    setup=_setup_timing_seal_deadline_ns,
    call_handler=_ch_timing_seal_deadline_ns,
    postcond=_post_timing_seal_deadline_ns,
))


# ---------------------------------------------------------------------------
# 21. mako_epoch_in_seq_window
# ---------------------------------------------------------------------------
def _setup_epoch_in_seq_window(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("cfg", bv64(BASE_A), RCFG_SIZE, writable=False)]


def _post_epoch_in_seq_window(e: SymState, s: SymState):
    win = load_le(e.mem, bv64(BASE_A + RCFG_SEQ_WINDOW_SIZE), 8)
    l1_num = e.regs[1]
    ep_num = e.regs[2]
    ok = z3.And(z3.UGE(l1_num, ep_num), z3.ULT(l1_num - ep_num, win))
    return s.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_epoch_in_seq_window",
    setup=_setup_epoch_in_seq_window,
    postcond=_post_epoch_in_seq_window,
))


# ---------------------------------------------------------------------------
# 22. mako_epoch_drift_ok
# ---------------------------------------------------------------------------
_EDO_DRIFT = z3.BitVec("edo_max_drift", 64)


def _setup_epoch_drift_ok(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions = [MemRegion("cfg", bv64(BASE_A), RCFG_SIZE, writable=False)]


def _ch_epoch_drift_ok(st: SymState, target: str, obligations) -> None:
    if target != "mako_rollup_max_seq_drift":
        raise ValueError(f"unexpected call {target}")
    _check_slice(st, st.regs[0], bv64(RCFG_SIZE), False, obligations, "msd_cfg")
    clobber_caller_saved(st, "msd")
    st.regs[0] = _EDO_DRIFT


def _post_epoch_drift_ok(e: SymState, s: SymState):
    l2_ts = e.regs[1]
    l1_ts = e.regs[2]
    ok = z3.And(z3.UGE(l2_ts, l1_ts), z3.ULE(l2_ts - l1_ts, _EDO_DRIFT))
    return s.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_epoch_drift_ok",
    setup=_setup_epoch_drift_ok,
    call_handler=_ch_epoch_drift_ok,
    postcond=_post_epoch_drift_ok,
))
