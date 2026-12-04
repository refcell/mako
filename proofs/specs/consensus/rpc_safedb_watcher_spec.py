"""Machine-checked Z3 specs for src/consensus/rpc/safedb_watcher.S (29 functions)."""

import z3
from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Constants matching src/consensus/consensus.inc and include/mako/errno.inc.
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14
RPC_ERR_METHOD_NOT_FOUND = -32601
RPC_ERR_INVALID_PARAMS = -32602
MAKO_OPRPC_ERR_SERVER = -32000
MAKO_OPRPC_ERR_ISOLATED_NET = -32005

SDB_COUNT = 0
SDB_ENTRIES = 16
SDBE_SIZE = 80
SDBE_L1_EPOCH = 0
SDBE_SAFE_EPOCH = 40
EPOCH_NUMBER = 32
EPOCH_SIZE = 40
MAKO_SAFEDB_CAP = 64
SDB_SIZE = 5136

MAKO_SDB_MAGIC_LE = 0x314244534F4B414D  # ASCII "MAKOSDB1"
MAKO_SDB_FORMAT_VER = 1
MAKO_SDB_HDR_SIZE = 24
MAKO_SDB_VAL72_SIZE = 72
MAKO_SDB_KV80_SIZE = 80
MAKO_SDB_MAX_BIN_SIZE = 5144

BINFO_HASH = 0
BINFO_NUMBER = 64
BINFO_SIZE = 80
L2BINFO_HASH = 0
L2BINFO_PARENT_HASH = 32
L2BINFO_NUMBER = 64
L2BINFO_L1_HASH = 80
L2BINFO_L1_NUMBER = 112
L2BINFO_SIZE = 128

MAKO_L1W_HIST_CAP = 32
MAKO_L1W_HAS_HEAD = 1
MAKO_L1W_HAS_SAFE = 2
MAKO_L1W_HAS_FIN = 4
MAKO_L1W_HAS_CUR = 8
MAKO_L1W_DUP = 0
MAKO_L1W_ADVANCED = 1
MAKO_L1W_REORG = 2
MAKO_L1W_INIT_BACKOFF_NS = 50000000

L1W_FLAGS = 0
L1W_VERIFIER_CONFS = 8
L1W_HEAD_NUM = 16
L1W_REORG_COUNT = 24
L1W_HEAD_UPDATES = 32
L1W_HIST_COUNT = 40
L1W_BACKOFF_NS = 48
L1W_RETRY_ATTEMPTS = 56
L1W_HEAD_L1 = 64
L1W_SAFE_L1 = 144
L1W_FINALIZED_L1 = 224
L1W_CURRENT_L1 = 304
L1W_HIST = 384
L1W_SIZE = 2944

SYNC_CURRENT_L1 = 0
SYNC_HEAD_L1 = 80
SYNC_SAFE_L1 = 160
SYNC_FINALIZED_L1 = 240
SYNC_CURRENT_L1_FIN = 320
SYNC_SIZE = 912

RPC_REQ_METHOD_OFF = 0
RPC_REQ_METHOD_LEN = 8
RPC_REQ_PARAMS_OFF = 16
RPC_REQ_PARAMS_LEN = 24
RPC_REQ_ID_OFF = 32
RPC_REQ_ID_LEN = 40
RPC_REQ_FLAGS = 48
RPC_REQ_SIZE = 64

OPRPC_CTX_ADMIN_EN = 72
OPRPC_CTX_SIZE = 80
OPRPC_EXT_BASE = 0
OPRPC_EXT_P2P_EN = 48
OPRPC_EXT_NODE = 56
OPRPC_EXT_SIZE = 64

CNODE_P2P_ACCEPTED = 56
CNODE_ENG = 784
CNODE_SEEN = 3168
CNODE_SIZE = 38576

AUP_BLK_HASH = 0
AUP_PARENT_HASH = 32
AUP_BEACON_ROOT = 64
AUP_BLK_NUMBER = 96
AUP_TIMESTAMP = 104
AUP_HAS_BEACON = 112
AUP_PAYLOAD_OFF = 120
AUP_PAYLOAD_LEN = 128
AUP_SIZE = 168

JSON_W_LEN = 16
JSON_W_SIZE = 24

# Concrete region bases disjoint from stack [0x80000000..0x7FFFFFFFFFF0].
BASE_A = 0x10000000
BASE_B = 0x20000000
BASE_C = 0x30000000
BASE_D = 0x40000000
BASE_E = 0x50000000
BASE_RO = 0x60000000

SDB_RO_SYMS = {
    "mako_sdb_m_post_unsafe": BASE_RO + 0x000,
    "mako_sdb_k_exec_payload": BASE_RO + 0x040,
    "mako_sdb_k_beacon_root": BASE_RO + 0x080,
    "mako_sdb_k_block_hash": BASE_RO + 0x0C0,
    "mako_sdb_k_parent_hash": BASE_RO + 0x100,
    "mako_sdb_k_block_num": BASE_RO + 0x140,
    "mako_sdb_k_timestamp": BASE_RO + 0x180,
    "mako_sdb_k_gas_limit": BASE_RO + 0x1C0,
    "mako_sdb_k_gas_used": BASE_RO + 0x200,
    "mako_sdb_j_null": BASE_RO + 0x240,
}


def _pin_stack(st: SymState) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _add_ro_syms(st: SymState) -> None:
    st.regions.append(MemRegion("sdb_ro", bv64(BASE_RO), 0x1000, writable=False))
    for sym, addr in SDB_RO_SYMS.items():
        st.sym_addrs[sym] = bv64(addr)


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


def _saved_slots(entry: SymState, st: SymState, frame: int, regs: tuple[int, ...]) -> z3.BoolRef:
    sp_frame = entry.stack_top - bv64(frame)
    conds = [
        st.sp == sp_frame,
        st.regs[29] == sp_frame,
        load_le(st.mem, sp_frame, 8) == entry.regs[29],
        load_le(st.mem, sp_frame + bv64(8), 8) == entry.regs[30],
    ]
    for idx, r in enumerate(regs):
        conds.append(load_le(st.mem, sp_frame + bv64(16 + idx * 8), 8) == entry.regs[r])
    return z3.And(*conds)


def _guard_obl(st: SymState, obligations: list, cond: z3.BoolRef) -> None:
    tag = f"call_0x{st.pc:x}_{len(obligations)}"
    if st.path_conds:
        obligations.append((tag, z3.Implies(z3.And(*st.path_conds), cond)))
    else:
        obligations.append((tag, cond))


def _slice_ok(st: SymState, ptr: z3.BitVecRef, n: z3.BitVecRef, writable: bool) -> z3.BoolRef:
    lo = st.stack_top - bv64(st.stack_limit)
    opts = [z3.And(z3.UGE(ptr, lo), z3.ULE(ptr, ptr + n), z3.ULE(ptr + n, st.stack_top))]
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        rlen = bv64(reg.length) if isinstance(reg.length, int) else reg.length
        opts.append(z3.And(z3.UGE(ptr, reg.base), z3.ULE(ptr, ptr + n),
                           z3.ULE(ptr + n, reg.base + rlen)))
    return z3.Or(n == bv64(0), *opts)


def _mem_ok(st: SymState, ptr: z3.BitVecRef, sz: int, writable: bool) -> z3.BoolRef:
    return _slice_ok(st, ptr, bv64(sz), writable)


def _check_slice(st: SymState, ptr: z3.BitVecRef, length: z3.BitVecRef, writable: bool,
                 obligations: list) -> None:
    _guard_obl(st, obligations, _slice_ok(st, ptr, length, writable))


def _mul80(x: z3.BitVecRef) -> z3.BitVecRef:
    return (x << 6) + (x << 4)


# =============================================================================================
# 1-4: Leaf binary KV value/record codecs (val72 & kv80)
# =============================================================================================


def _setup_encode_val72(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regs[2] = bv64(BASE_C)
    st.regions.extend([
        MemRegion("out72", bv64(BASE_A), MAKO_SDB_VAL72_SIZE, writable=True),
        MemRegion("l1h", bv64(BASE_B), 32, writable=False),
        MemRegion("l2h", bv64(BASE_C), 32, writable=False),
    ])


def _post_encode_val72(entry: SymState, st: SymState) -> z3.BoolRef:
    out, l1h, l2h = bv64(BASE_A), bv64(BASE_B), bv64(BASE_C)
    checks = [st.regs[0] == bv64(MAKO_OK)]
    for i in range(4):
        checks.append(load_le(st.mem, out + bv64(i * 8), 8) ==
                      load_le(entry.mem, l1h + bv64(i * 8), 8))
        checks.append(load_le(st.mem, out + bv64(32 + i * 8), 8) ==
                      load_le(entry.mem, l2h + bv64(i * 8), 8))
    checks.append(load_le(st.mem, out + bv64(64), 8) == _bswap64(entry.regs[3]))
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_safedb_encode_val72",
    setup=_setup_encode_val72,
    postcond=_post_encode_val72,
))


def _setup_decode_val72(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regs[2] = bv64(BASE_C)
    st.regs[3] = bv64(BASE_D)
    st.regions.extend([
        MemRegion("in72", bv64(BASE_A), MAKO_SDB_VAL72_SIZE, writable=False),
        MemRegion("l1h", bv64(BASE_B), 32, writable=True),
        MemRegion("l2h", bv64(BASE_C), 32, writable=True),
        MemRegion("l2n", bv64(BASE_D), 8, writable=True),
    ])


def _post_decode_val72(entry: SymState, st: SymState) -> z3.BoolRef:
    inp, l1h, l2h, l2n = bv64(BASE_A), bv64(BASE_B), bv64(BASE_C), bv64(BASE_D)
    checks = [st.regs[0] == bv64(MAKO_OK)]
    for i in range(4):
        checks.append(load_le(st.mem, l1h + bv64(i * 8), 8) ==
                      load_le(entry.mem, inp + bv64(i * 8), 8))
        checks.append(load_le(st.mem, l2h + bv64(i * 8), 8) ==
                      load_le(entry.mem, inp + bv64(32 + i * 8), 8))
    checks.append(load_le(st.mem, l2n, 8) == _bswap64(load_le(entry.mem, inp + bv64(64), 8)))
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_safedb_decode_val72",
    setup=_setup_decode_val72,
    postcond=_post_decode_val72,
))


def _setup_encode_kv80(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("out80", bv64(BASE_A), MAKO_SDB_KV80_SIZE, writable=True),
        MemRegion("ent", bv64(BASE_B), SDBE_SIZE, writable=False),
    ])


def _post_encode_kv80(entry: SymState, st: SymState) -> z3.BoolRef:
    out, ent = bv64(BASE_A), bv64(BASE_B)
    checks = [
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, out, 8) == _bswap64(load_le(entry.mem, ent + bv64(32), 8)),
        load_le(st.mem, out + bv64(72), 8) == _bswap64(load_le(entry.mem, ent + bv64(72), 8)),
    ]
    for i in range(4):
        checks.append(load_le(st.mem, out + bv64(8 + i * 8), 8) ==
                      load_le(entry.mem, ent + bv64(i * 8), 8))
        checks.append(load_le(st.mem, out + bv64(40 + i * 8), 8) ==
                      load_le(entry.mem, ent + bv64(40 + i * 8), 8))
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_safedb_encode_kv80",
    setup=_setup_encode_kv80,
    postcond=_post_encode_kv80,
))


def _setup_decode_kv80(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("in80", bv64(BASE_A), MAKO_SDB_KV80_SIZE, writable=False),
        MemRegion("ent", bv64(BASE_B), SDBE_SIZE, writable=True),
    ])


def _post_decode_kv80(entry: SymState, st: SymState) -> z3.BoolRef:
    inp, ent = bv64(BASE_A), bv64(BASE_B)
    checks = [
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, ent + bv64(32), 8) == _bswap64(load_le(entry.mem, inp, 8)),
        load_le(st.mem, ent + bv64(72), 8) == _bswap64(load_le(entry.mem, inp + bv64(72), 8)),
    ]
    for i in range(4):
        checks.append(load_le(st.mem, ent + bv64(i * 8), 8) ==
                      load_le(entry.mem, inp + bv64(8 + i * 8), 8))
        checks.append(load_le(st.mem, ent + bv64(40 + i * 8), 8) ==
                      load_le(entry.mem, inp + bv64(40 + i * 8), 8))
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_safedb_decode_kv80",
    setup=_setup_decode_kv80,
    postcond=_post_decode_kv80,
))


# =============================================================================================
# 5: mako_safedb_serialize
# =============================================================================================


def _setup_serialize(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(MAKO_SDB_MAX_BIN_SIZE)))
    st.regions.extend([
        MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=False),
        MemRegion("out", bv64(BASE_B), MAKO_SDB_MAX_BIN_SIZE, writable=True),
    ])


def _call_serialize(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_safedb_encode_kv80":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 80, True))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 80, False))
        clobber_caller_saved(st, "enc80")
        st.regs[0] = bv64(MAKO_OK)


def _inv_serialize(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    total = bv64(MAKO_SDB_HDR_SIZE) + _mul80(cnt)
    i = st.regs[23]
    return z3.And(
        _saved_slots(entry, st, 64, (19, 20, 21, 22, 23, 24)),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        z3.UGE(entry.regs[2], total),
        st.regs[21] == cnt,
        st.regs[22] == total,
        z3.ULE(i, cnt),
        st.regs[19] == bv64(BASE_A + SDB_ENTRIES) + _mul80(i),
        st.regs[20] == bv64(BASE_B + MAKO_SDB_HDR_SIZE) + _mul80(i),
        load_le(st.mem, bv64(BASE_B), 8) == bv64(MAKO_SDB_MAGIC_LE),
        load_le(st.mem, bv64(BASE_B + 8), 8) == _bswap64(bv64(MAKO_SDB_FORMAT_VER)),
        load_le(st.mem, bv64(BASE_B + 16), 8) == _bswap64(cnt),
    )


def _post_serialize(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    total = bv64(MAKO_SDB_HDR_SIZE) + _mul80(cnt)
    cap = entry.regs[2]
    bad_cnt = z3.UGT(cnt, bv64(MAKO_SAFEDB_CAP))
    short_cap = z3.And(z3.Not(bad_cnt), z3.ULT(cap, total))
    ok = z3.And(z3.Not(bad_cnt), z3.UGE(cap, total))
    return z3.And(
        z3.Implies(bad_cnt, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(short_cap, st.regs[0] == bv64(MAKO_ERR_BOUNDS)),
        z3.Implies(ok, z3.And(
            st.regs[0] == total,
            load_le(st.mem, bv64(BASE_B), 8) == bv64(MAKO_SDB_MAGIC_LE),
            load_le(st.mem, bv64(BASE_B + 8), 8) == _bswap64(bv64(MAKO_SDB_FORMAT_VER)),
            load_le(st.mem, bv64(BASE_B + 16), 8) == _bswap64(cnt),
        )),
    )


register_spec(ProofSpec(
    name="mako_safedb_serialize",
    setup=_setup_serialize,
    postcond=_post_serialize,
    call_handler=_call_serialize,
    loops=(LoopInvariant(
        label=".Lsdser_loop",
        invariant=_inv_serialize,
        variant=lambda _e, s: s.regs[21] - s.regs[23],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 23),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))


# =============================================================================================
# 6: mako_safedb_deserialize
# =============================================================================================


def _setup_deserialize(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(MAKO_SDB_MAX_BIN_SIZE)))
    st.regions.extend([
        MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=True),
        MemRegion("inp", bv64(BASE_B), MAKO_SDB_MAX_BIN_SIZE, writable=False),
    ])


def _call_deserialize(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_safedb_decode_kv80":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 80, False))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 80, True))
        clobber_caller_saved(st, "dec80")
        st.regs[0] = bv64(MAKO_OK)


def _inv_deserialize(entry: SymState, st: SymState) -> z3.BoolRef:
    in_len = entry.regs[2]
    magic = load_le(entry.mem, bv64(BASE_B), 8)
    ver = _bswap64(load_le(entry.mem, bv64(BASE_B + 8), 8))
    cnt = _bswap64(load_le(entry.mem, bv64(BASE_B + 16), 8))
    i = st.regs[23]
    return z3.And(
        _saved_slots(entry, st, 80, (19, 20, 21, 22, 23, 24, 25)),
        z3.UGE(in_len, bv64(MAKO_SDB_HDR_SIZE)),
        magic == bv64(MAKO_SDB_MAGIC_LE),
        ver == bv64(MAKO_SDB_FORMAT_VER),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        in_len == bv64(MAKO_SDB_HDR_SIZE) + _mul80(cnt),
        st.regs[19] == bv64(BASE_A),
        st.regs[22] == cnt,
        z3.ULE(i, cnt),
        st.regs[20] == bv64(BASE_A + SDB_ENTRIES) + _mul80(i),
        st.regs[21] == bv64(BASE_B + MAKO_SDB_HDR_SIZE) + _mul80(i),
    )


def _post_deserialize(entry: SymState, st: SymState) -> z3.BoolRef:
    in_len = entry.regs[2]
    magic = load_le(entry.mem, bv64(BASE_B), 8)
    ver = _bswap64(load_le(entry.mem, bv64(BASE_B + 8), 8))
    cnt = _bswap64(load_le(entry.mem, bv64(BASE_B + 16), 8))
    short = z3.ULT(in_len, bv64(MAKO_SDB_HDR_SIZE))
    bad_hdr = z3.And(
        z3.Not(short),
        z3.Or(
            magic != bv64(MAKO_SDB_MAGIC_LE),
            ver != bv64(MAKO_SDB_FORMAT_VER),
            z3.UGT(cnt, bv64(MAKO_SAFEDB_CAP)),
            in_len != bv64(MAKO_SDB_HDR_SIZE) + _mul80(cnt),
        ),
    )
    out_cnt = load_le(st.mem, bv64(BASE_A + SDB_COUNT), 8)
    return z3.And(
        z3.Implies(short, z3.And(st.regs[0] == bv64(MAKO_ERR_BOUNDS), out_cnt == bv64(0))),
        z3.Implies(bad_hdr, z3.And(st.regs[0] == bv64(MAKO_ERR_INVALID), out_cnt == bv64(0))),
        z3.Or(
            z3.And(st.regs[0] == bv64(MAKO_OK), out_cnt == cnt, z3.ULE(out_cnt, bv64(64))),
            z3.And(st.regs[0] == bv64(MAKO_ERR_INVALID), out_cnt == bv64(0)),
            z3.And(st.regs[0] == bv64(MAKO_ERR_BOUNDS), out_cnt == bv64(0)),
        ),
    )


register_spec(ProofSpec(
    name="mako_safedb_deserialize",
    setup=_setup_deserialize,
    postcond=_post_deserialize,
    call_handler=_call_deserialize,
    loops=(LoopInvariant(
        label=".Lsddes_loop",
        invariant=_inv_deserialize,
        variant=lambda _e, s: s.regs[22] - s.regs[23],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                    20, 21, 23, 24, 25),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))


# =============================================================================================
# 7: mako_safedb_bsearch
# =============================================================================================


def _setup_bsearch(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[2] = bv64(BASE_B)
    st.regs[3] = bv64(BASE_C)
    st.regions.extend([
        MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=False),
        MemRegion("out_l1", bv64(BASE_B), EPOCH_SIZE, writable=True),
        MemRegion("out_safe", bv64(BASE_C), EPOCH_SIZE, writable=True),
    ])


def _call_bsearch(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_batch_copy40":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 40, True))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 40, False))
        clobber_caller_saved(st, "cp40")
        st.regs[0] = bv64(MAKO_OK)


def _inv_bsearch(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    lo, hi = st.regs[6], st.regs[7]
    return z3.And(
        st.regs[0] == bv64(BASE_A),
        st.regs[1] == entry.regs[1],
        st.regs[2] == bv64(BASE_B),
        st.regs[3] == bv64(BASE_C),
        st.regs[4] == cnt,
        st.regs[5] == bv64(BASE_A + SDB_ENTRIES),
        z3.UGT(cnt, bv64(0)),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        z3.ULE(lo, hi),
        z3.ULE(hi, cnt),
    )


def _post_bsearch(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    empty_or_bad = z3.Or(cnt == bv64(0), z3.UGT(cnt, bv64(MAKO_SAFEDB_CAP)))
    return z3.And(
        z3.Implies(empty_or_bad, st.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
    )


register_spec(ProofSpec(
    name="mako_safedb_bsearch",
    setup=_setup_bsearch,
    postcond=_post_bsearch,
    call_handler=_call_bsearch,
    loops=(LoopInvariant(
        label=".Lsdb_loop",
        invariant=_inv_bsearch,
        variant=lambda _e, s: s.regs[7] - s.regs[6],
        havoc_regs=(6, 7, 8, 9, 10),
        havoc_sp=False,
        havoc_mem=False,
    ),),
))


# =============================================================================================
# 8: mako_safedb_shift_right
# =============================================================================================


def _setup_shift_right(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions.append(MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=True))


def _call_copy80(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_binfo_copy80":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 80, True))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 80, False))
        clobber_caller_saved(st, "cp80")
        st.regs[0] = bv64(MAKO_OK)


def _inv_shift_right(entry: SymState, st: SymState) -> z3.BoolRef:
    pos, cnt = entry.regs[1], entry.regs[2]
    j = st.regs[21]
    return z3.And(
        _saved_slots(entry, st, 48, (19, 20, 21)),
        z3.ULT(cnt, bv64(MAKO_SAFEDB_CAP)),
        z3.ULE(pos, cnt),
        st.regs[19] == bv64(BASE_A + SDB_ENTRIES),
        st.regs[20] == pos,
        z3.UGE(j, pos),
        z3.ULE(j, cnt),
    )


def _post_shift_right(entry: SymState, st: SymState) -> z3.BoolRef:
    bad = z3.Or(z3.UGE(entry.regs[2], bv64(MAKO_SAFEDB_CAP)), z3.UGT(entry.regs[1], entry.regs[2]))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Not(bad), st.regs[0] == bv64(MAKO_OK)),
    )


register_spec(ProofSpec(
    name="mako_safedb_shift_right",
    setup=_setup_shift_right,
    postcond=_post_shift_right,
    call_handler=_call_copy80,
    loops=(LoopInvariant(
        label=".Lsdsr_loop",
        invariant=_inv_shift_right,
        variant=lambda _e, s: s.regs[21] - s.regs[20],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 21),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))


# =============================================================================================
# 9: mako_safedb_upsert_sorted
# =============================================================================================


def _setup_upsert_sorted(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regs[2] = bv64(BASE_C)
    st.regions.extend([
        MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=True),
        MemRegion("l1", bv64(BASE_B), EPOCH_SIZE, writable=False),
        MemRegion("safe", bv64(BASE_C), EPOCH_SIZE, writable=False),
    ])


def _call_upsert_sorted(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_safedb_shift_right":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            z3.ULT(st.regs[2], bv64(MAKO_SAFEDB_CAP)),
            z3.ULE(st.regs[1], st.regs[2]),
        ))
        clobber_caller_saved(st, "shiftr")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_batch_copy40":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 40, True))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 40, False))
        clobber_caller_saved(st, "cp40")
        st.regs[0] = bv64(MAKO_OK)


def _inv_upsert_scan(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    l1n = load_le(entry.mem, bv64(BASE_B + EPOCH_NUMBER), 8)
    return z3.And(
        st.regs[0] == bv64(BASE_A),
        st.regs[1] == bv64(BASE_B),
        st.regs[2] == bv64(BASE_C),
        st.regs[3] == cnt,
        st.regs[4] == l1n,
        st.regs[5] == bv64(BASE_A + SDB_ENTRIES),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        z3.ULE(st.regs[6], cnt),
    )


def _post_upsert_sorted(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    out_cnt = load_le(st.mem, bv64(BASE_A + SDB_COUNT), 8)
    bad = z3.UGT(cnt, bv64(MAKO_SAFEDB_CAP))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Not(bad), z3.Or(
            z3.And(st.regs[0] == bv64(MAKO_OK),
                   z3.Or(out_cnt == cnt, out_cnt == cnt + bv64(1)),
                   z3.ULE(out_cnt, bv64(MAKO_SAFEDB_CAP))),
            z3.And(st.regs[0] == bv64(MAKO_ERR_FULL), cnt == bv64(MAKO_SAFEDB_CAP)),
        )),
    )


register_spec(ProofSpec(
    name="mako_safedb_upsert_sorted",
    setup=_setup_upsert_sorted,
    postcond=_post_upsert_sorted,
    call_handler=_call_upsert_sorted,
    loops=(LoopInvariant(
        label=".Lsdus_scan",
        invariant=_inv_upsert_scan,
        variant=lambda _e, s: s.regs[3] - s.regs[6],
        havoc_regs=(6, 7, 8),
        havoc_sp=False,
        havoc_mem=False,
    ),),
))


# =============================================================================================
# 10: mako_safedb_reset
# =============================================================================================


def _setup_reset(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=True),
        MemRegion("l2blk", bv64(BASE_B), L2BINFO_SIZE, writable=False),
    ])


def _call_reset(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_binfo_to_epoch":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 40, True))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 80, False))
        clobber_caller_saved(st, "b2e")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_safedb_upsert_sorted":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            st.regs[1] == bv64(BASE_B + L2BINFO_L1_HASH),
            _mem_ok(st, st.regs[2], 40, False),
            z3.ULT(load_le(st.mem, bv64(BASE_A + SDB_COUNT), 8), bv64(MAKO_SAFEDB_CAP)),
        ))
        clobber_caller_saved(st, "upsert")
        st.regs[0] = bv64(MAKO_OK)


def _inv_reset_scan(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    return z3.And(
        st.regs[0] == bv64(BASE_A),
        st.regs[1] == bv64(BASE_B),
        st.regs[2] == cnt,
        st.regs[3] == load_le(entry.mem, bv64(BASE_B + L2BINFO_L1_NUMBER), 8),
        st.regs[4] == load_le(entry.mem, bv64(BASE_B + L2BINFO_NUMBER), 8),
        st.regs[5] == bv64(BASE_A + SDB_ENTRIES),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        z3.ULE(st.regs[6], cnt),
    )


def _post_reset(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    bad = z3.UGT(cnt, bv64(MAKO_SAFEDB_CAP))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Not(bad), z3.ULE(st.regs[0], cnt)),
    )


register_spec(ProofSpec(
    name="mako_safedb_reset",
    setup=_setup_reset,
    postcond=_post_reset,
    call_handler=_call_reset,
    loops=(LoopInvariant(
        label=".Lsdrst_scan",
        invariant=_inv_reset_scan,
        variant=lambda _e, s: s.regs[2] - s.regs[6],
        havoc_regs=(6, 7, 8, 9),
        havoc_sp=False,
        havoc_mem=False,
    ),),
))


# =============================================================================================
# 11: mako_safedb_prune_before
# =============================================================================================


def _setup_prune(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions.append(MemRegion("db", bv64(BASE_A), SDB_SIZE, writable=True))


def _inv_prune_scan(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    return z3.And(
        st.regs[0] == bv64(BASE_A),
        st.regs[1] == entry.regs[1],
        st.regs[2] == cnt,
        st.regs[3] == bv64(BASE_A + SDB_ENTRIES),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        z3.ULE(st.regs[4], cnt),
    )


def _inv_prune_shift(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    rem, drop, i = st.regs[22], st.regs[23], st.regs[24]
    return z3.And(
        _saved_slots(entry, st, 64, (19, 20, 21, 22, 23, 24)),
        z3.ULE(cnt, bv64(MAKO_SAFEDB_CAP)),
        st.regs[19] == bv64(BASE_A),
        z3.UGE(drop, bv64(1)),
        z3.ULE(drop, cnt),
        z3.UGE(rem, bv64(1)),
        z3.ULE(rem, cnt),
        rem + drop == cnt,
        z3.ULE(i, rem),
        st.regs[20] == bv64(BASE_A + SDB_ENTRIES) + _mul80(i),
        st.regs[21] == bv64(BASE_A + SDB_ENTRIES) + _mul80(drop + i),
    )


def _post_prune(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + SDB_COUNT), 8)
    out_cnt = load_le(st.mem, bv64(BASE_A + SDB_COUNT), 8)
    bad = z3.UGT(cnt, bv64(MAKO_SAFEDB_CAP))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Not(bad), z3.And(
            z3.ULE(st.regs[0], cnt),
            out_cnt + st.regs[0] == cnt,
            z3.ULE(out_cnt, bv64(MAKO_SAFEDB_CAP)),
        )),
    )


register_spec(ProofSpec(
    name="mako_safedb_prune_before",
    setup=_setup_prune,
    postcond=_post_prune,
    call_handler=_call_copy80,
    loops=(
        LoopInvariant(
            label=".Lsdpr_scan",
            invariant=_inv_prune_scan,
            variant=lambda _e, s: s.regs[2] - s.regs[4],
            havoc_regs=(4, 5, 6),
            havoc_sp=False,
            havoc_mem=False,
        ),
        LoopInvariant(
            label=".Lsdpr_shift",
            invariant=_inv_prune_shift,
            variant=lambda _e, s: s.regs[22] - s.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20, 21, 24),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))


# =============================================================================================
# 12-23: L1Watcher tracker specs
# =============================================================================================


def _setup_l1w_only(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regions.append(MemRegion("w", bv64(BASE_A), L1W_SIZE, writable=True))


def _setup_l1w_blk(st: SymState, w_writable: bool = True, blk_writable: bool = False) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("w", bv64(BASE_A), L1W_SIZE, writable=w_writable),
        MemRegion("blk", bv64(BASE_B), BINFO_SIZE, writable=blk_writable),
    ])


register_spec(ProofSpec(
    name="mako_l1w_init",
    setup=_setup_l1w_only,
    postcond=lambda e, s: z3.And(
        s.regs[0] == bv64(MAKO_OK),
        load_le(s.mem, bv64(BASE_A + L1W_FLAGS), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + L1W_VERIFIER_CONFS), 8) == e.regs[1],
        load_le(s.mem, bv64(BASE_A + L1W_HEAD_NUM), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + L1W_REORG_COUNT), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + L1W_HEAD_UPDATES), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + L1W_HIST_COUNT), 8) == bv64(0),
        load_le(s.mem, bv64(BASE_A + L1W_BACKOFF_NS), 8) == bv64(MAKO_L1W_INIT_BACKOFF_NS),
        load_le(s.mem, bv64(BASE_A + L1W_RETRY_ATTEMPTS), 8) == bv64(0),
    ),
))


def _setup_hash_eq(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("a", bv64(BASE_A), BINFO_SIZE, writable=False),
        MemRegion("b", bv64(BASE_B), BINFO_SIZE, writable=False),
    ])


def _post_hash_eq(entry: SymState, st: SymState) -> z3.BoolRef:
    eq = z3.And(*[
        load_le(entry.mem, bv64(BASE_A + i * 8), 8) == load_le(entry.mem, bv64(BASE_B + i * 8), 8)
        for i in range(4)
    ])
    return st.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_l1w_hash_eq",
    setup=_setup_hash_eq,
    postcond=_post_hash_eq,
))


def _inv_hist_push(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + L1W_HIST_COUNT), 8)
    i = st.regs[23]
    return z3.And(
        _saved_slots(entry, st, 64, (19, 20, 21, 22, 23)),
        cnt == bv64(MAKO_L1W_HIST_CAP),
        st.regs[19] == bv64(BASE_A),
        st.regs[20] == bv64(BASE_B),
        st.regs[21] == bv64(MAKO_L1W_HIST_CAP),
        z3.ULE(i, bv64(MAKO_L1W_HIST_CAP - 1)),
        st.regs[22] == bv64(BASE_A + L1W_HIST) + _mul80(i),
    )


def _post_hist_push(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + L1W_HIST_COUNT), 8)
    out_cnt = load_le(st.mem, bv64(BASE_A + L1W_HIST_COUNT), 8)
    bad = z3.UGT(cnt, bv64(MAKO_L1W_HIST_CAP))
    full = cnt == bv64(MAKO_L1W_HIST_CAP)
    lt = z3.ULT(cnt, bv64(MAKO_L1W_HIST_CAP))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(full, z3.And(st.regs[0] == bv64(MAKO_OK), out_cnt == bv64(MAKO_L1W_HIST_CAP))),
        z3.Implies(lt, z3.And(st.regs[0] == bv64(MAKO_OK), out_cnt == cnt + bv64(1))),
    )


register_spec(ProofSpec(
    name="mako_l1w_hist_push",
    setup=lambda s: _setup_l1w_blk(s),
    postcond=_post_hist_push,
    call_handler=_call_copy80,
    loops=(LoopInvariant(
        label=".Ll1hp_shift",
        invariant=_inv_hist_push,
        variant=lambda _e, s: bv64(MAKO_L1W_HIST_CAP - 1) - s.regs[23],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22, 23),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))


_R_IS_PARENT = z3.BitVec("l1w_is_parent", 64)


def _call_hist_rewind(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_binfo_is_parent_of":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], 80, False))
        _guard_obl(st, obligations, _mem_ok(st, st.regs[1], 80, False))
        clobber_caller_saved(st, "ispar")
        st.regs[0] = z3.If(_R_IS_PARENT != bv64(0), bv64(1), bv64(0))
    elif target == "mako_l1w_hist_push":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            st.regs[1] == bv64(BASE_B),
            z3.ULE(load_le(st.mem, bv64(BASE_A + L1W_HIST_COUNT), 8), bv64(MAKO_L1W_HIST_CAP)),
        ))
        clobber_caller_saved(st, "hpush")
        st.regs[0] = bv64(MAKO_OK)


def _inv_hist_rewind(entry: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(entry.mem, bv64(BASE_A + L1W_HIST_COUNT), 8)
    return z3.And(
        _saved_slots(entry, st, 48, (19, 20, 21, 22)),
        z3.ULE(cnt, bv64(MAKO_L1W_HIST_CAP)),
        st.regs[19] == bv64(BASE_A),
        st.regs[20] == bv64(BASE_B),
        z3.ULE(st.regs[21], cnt),
        st.regs[22] == bv64(BASE_A + L1W_HIST),
    )


register_spec(ProofSpec(
    name="mako_l1w_hist_rewind",
    setup=lambda s: _setup_l1w_blk(s),
    postcond=lambda e, s: z3.And(
        z3.Implies(
            z3.UGT(load_le(e.mem, bv64(BASE_A + L1W_HIST_COUNT), 8), bv64(MAKO_L1W_HIST_CAP)),
            s.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
        z3.Implies(
            z3.ULE(load_le(e.mem, bv64(BASE_A + L1W_HIST_COUNT), 8), bv64(MAKO_L1W_HIST_CAP)),
            s.regs[0] == bv64(MAKO_OK),
        ),
    ),
    call_handler=_call_hist_rewind,
    loops=(LoopInvariant(
        label=".Ll1hr_loop",
        invariant=_inv_hist_rewind,
        variant=lambda _e, s: s.regs[21],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 21),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))


_R_HEAD_PAR = z3.BitVec("l1w_head_par", 64)
_R_HEAD_EQ = z3.BitVec("l1w_head_eq", 64)


def _call_on_head(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_binfo_is_parent_of":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_HEAD_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "hpar")
        st.regs[0] = z3.If(_R_HEAD_PAR != bv64(0), bv64(1), bv64(0))
    elif target == "mako_l1w_hash_eq":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_HEAD_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "heq")
        st.regs[0] = z3.If(_R_HEAD_EQ != bv64(0), bv64(1), bv64(0))
    elif target == "mako_binfo_copy80":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_HEAD_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "hcp")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_l1w_hist_rewind":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "hrew")
        st.regs[0] = bv64(MAKO_OK)


def _post_on_head(entry: SymState, st: SymState) -> z3.BoolRef:
    hcnt = load_le(entry.mem, bv64(BASE_A + L1W_HIST_COUNT), 8)
    flags = load_le(entry.mem, bv64(BASE_A + L1W_FLAGS), 8)
    hnum = load_le(entry.mem, bv64(BASE_A + L1W_HEAD_L1 + BINFO_NUMBER), 8)
    bnum = load_le(entry.mem, bv64(BASE_B + BINFO_NUMBER), 8)
    reorgs = load_le(entry.mem, bv64(BASE_A + L1W_REORG_COUNT), 8)
    out_reorgs = load_le(st.mem, bv64(BASE_A + L1W_REORG_COUNT), 8)
    bad = z3.UGT(hcnt, bv64(MAKO_L1W_HIST_CAP))
    has_head = (flags & bv64(MAKO_L1W_HAS_HEAD)) != bv64(0)
    is_dup = z3.And(z3.Not(bad), has_head, bnum == hnum, _R_HEAD_EQ != bv64(0))
    is_reorg = z3.And(
        z3.Not(bad), has_head,
        z3.Or(
            z3.ULT(bnum, hnum),
            z3.And(bnum == hnum, _R_HEAD_EQ == bv64(0)),
            z3.And(hnum != bv64(-1), bnum == hnum + bv64(1), _R_HEAD_PAR == bv64(0)),
        ),
    )
    is_adv = z3.And(z3.Not(bad), z3.Not(is_dup), z3.Not(is_reorg))
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(is_dup, z3.And(st.regs[0] == bv64(MAKO_L1W_DUP), out_reorgs == reorgs)),
        z3.Implies(is_reorg, z3.And(st.regs[0] == bv64(MAKO_L1W_REORG),
                                    out_reorgs == reorgs + bv64(1))),
        z3.Implies(is_adv, z3.And(st.regs[0] == bv64(MAKO_L1W_ADVANCED), out_reorgs == reorgs)),
    )


register_spec(ProofSpec(
    name="mako_l1w_on_head",
    setup=lambda s: _setup_l1w_blk(s),
    postcond=_post_on_head,
    call_handler=_call_on_head,
))


_R_SAFE_EQ = z3.BitVec("l1w_safe_eq", 64)


def _call_on_safe(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_l1w_hash_eq":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_SAFE_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "seq")
        st.regs[0] = z3.If(_R_SAFE_EQ != bv64(0), bv64(1), bv64(0))
    elif target == "mako_binfo_copy80":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_SAFE_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "scp")
        st.regs[0] = bv64(MAKO_OK)


def _post_on_safe(entry: SymState, st: SymState) -> z3.BoolRef:
    flags = load_le(entry.mem, bv64(BASE_A + L1W_FLAGS), 8)
    snum = load_le(entry.mem, bv64(BASE_A + L1W_SAFE_L1 + BINFO_NUMBER), 8)
    bnum = load_le(entry.mem, bv64(BASE_B + BINFO_NUMBER), 8)
    has_safe = (flags & bv64(MAKO_L1W_HAS_SAFE)) != bv64(0)
    is_dup = z3.And(has_safe, bnum == snum, _R_SAFE_EQ != bv64(0))
    is_reorg = z3.And(has_safe, z3.Or(z3.ULT(bnum, snum),
                                      z3.And(bnum == snum, _R_SAFE_EQ == bv64(0))))
    is_adv = z3.And(z3.Not(is_dup), z3.Not(is_reorg))
    return z3.And(
        z3.Implies(is_dup, st.regs[0] == bv64(MAKO_L1W_DUP)),
        z3.Implies(is_reorg, st.regs[0] == bv64(MAKO_L1W_REORG)),
        z3.Implies(is_adv, st.regs[0] == bv64(MAKO_L1W_ADVANCED)),
    )


register_spec(ProofSpec(
    name="mako_l1w_on_safe",
    setup=lambda s: _setup_l1w_blk(s),
    postcond=_post_on_safe,
    call_handler=_call_on_safe,
))


_R_FIN_EQ = z3.BitVec("l1w_fin_eq", 64)


def _call_on_fin(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_l1w_hash_eq":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_FINALIZED_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "feq")
        st.regs[0] = z3.If(_R_FIN_EQ != bv64(0), bv64(1), bv64(0))
    elif target == "mako_binfo_copy80":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + L1W_FINALIZED_L1),
            st.regs[1] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "fcp")
        st.regs[0] = bv64(MAKO_OK)


def _post_on_fin(entry: SymState, st: SymState) -> z3.BoolRef:
    flags = load_le(entry.mem, bv64(BASE_A + L1W_FLAGS), 8)
    fnum = load_le(entry.mem, bv64(BASE_A + L1W_FINALIZED_L1 + BINFO_NUMBER), 8)
    bnum = load_le(entry.mem, bv64(BASE_B + BINFO_NUMBER), 8)
    has_fin = (flags & bv64(MAKO_L1W_HAS_FIN)) != bv64(0)
    is_bad = z3.And(has_fin, z3.Or(z3.ULT(bnum, fnum),
                                   z3.And(bnum == fnum, _R_FIN_EQ == bv64(0))))
    is_dup = z3.And(has_fin, bnum == fnum, _R_FIN_EQ != bv64(0))
    is_adv = z3.And(z3.Not(is_bad), z3.Not(is_dup))
    out_flags = load_le(st.mem, bv64(BASE_A + L1W_FLAGS), 8)
    return z3.And(
        z3.Implies(is_bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(is_dup, st.regs[0] == bv64(MAKO_L1W_DUP)),
        z3.Implies(is_adv, z3.And(
            st.regs[0] == bv64(MAKO_L1W_ADVANCED),
            out_flags == (flags | bv64(MAKO_L1W_HAS_FIN)),
        )),
    )


register_spec(ProofSpec(
    name="mako_l1w_on_finalized",
    setup=lambda s: _setup_l1w_blk(s),
    postcond=_post_on_fin,
    call_handler=_call_on_fin,
))


register_spec(ProofSpec(
    name="mako_l1w_set_current",
    setup=lambda s: _setup_l1w_blk(s),
    postcond=lambda e, s: z3.And(
        s.regs[0] == bv64(MAKO_OK),
        load_le(s.mem, bv64(BASE_A + L1W_FLAGS), 8) ==
        (load_le(e.mem, bv64(BASE_A + L1W_FLAGS), 8) | bv64(MAKO_L1W_HAS_CUR)),
    ),
    call_handler=_call_copy80,
))


def _post_deriv_head(entry: SymState, st: SymState) -> z3.BoolRef:
    flags = load_le(entry.mem, bv64(BASE_A + L1W_FLAGS), 8)
    confs = load_le(entry.mem, bv64(BASE_A + L1W_VERIFIER_CONFS), 8)
    hnum = load_le(entry.mem, bv64(BASE_A + L1W_HEAD_L1 + BINFO_NUMBER), 8)
    hcnt = load_le(entry.mem, bv64(BASE_A + L1W_HIST_COUNT), 8)
    no_head = (flags & bv64(MAKO_L1W_HAS_HEAD)) == bv64(0)
    use_head = z3.And(z3.Not(no_head), z3.Or(confs == bv64(0), z3.ULT(hnum, confs)))
    bad_cnt = z3.And(z3.Not(no_head), z3.Not(use_head), z3.UGT(hcnt, bv64(MAKO_L1W_HIST_CAP)))
    return z3.And(
        z3.Implies(no_head, st.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Implies(use_head, st.regs[0] == bv64(MAKO_OK)),
        z3.Implies(bad_cnt, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Or(st.regs[0] == bv64(MAKO_OK),
              st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
              st.regs[0] == bv64(MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_l1w_derivation_head",
    setup=lambda s: _setup_l1w_blk(s, w_writable=False, blk_writable=True),
    postcond=_post_deriv_head,
    call_handler=_call_copy80,
))


def _setup_sync_status(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("w", bv64(BASE_A), L1W_SIZE, writable=False),
        MemRegion("sync", bv64(BASE_B), SYNC_SIZE, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_l1w_sync_to_status",
    setup=_setup_sync_status,
    postcond=lambda _e, s: s.regs[0] == bv64(MAKO_OK),
    call_handler=_call_copy80,
))


def _post_backoff_next(entry: SymState, st: SymState) -> z3.BoolRef:
    cur = load_le(entry.mem, bv64(BASE_A + L1W_BACKOFF_NS), 8)
    att = load_le(entry.mem, bv64(BASE_A + L1W_RETRY_ATTEMPTS), 8)
    mx = entry.regs[1]
    dbl65 = z3.ZeroExt(1, cur) + z3.ZeroExt(1, cur)
    sat = z3.If(z3.UGT(dbl65, z3.ZeroExt(1, mx)), mx, cur + cur)
    return z3.And(
        st.regs[0] == cur,
        load_le(st.mem, bv64(BASE_A + L1W_BACKOFF_NS), 8) == sat,
        load_le(st.mem, bv64(BASE_A + L1W_RETRY_ATTEMPTS), 8) == att + bv64(1),
    )


register_spec(ProofSpec(
    name="mako_l1w_backoff_next",
    setup=_setup_l1w_only,
    postcond=_post_backoff_next,
))


register_spec(ProofSpec(
    name="mako_l1w_backoff_reset",
    setup=_setup_l1w_only,
    postcond=lambda e, s: z3.And(
        s.regs[0] == bv64(MAKO_OK),
        load_le(s.mem, bv64(BASE_A + L1W_BACKOFF_NS), 8) == e.regs[1],
        load_le(s.mem, bv64(BASE_A + L1W_RETRY_ATTEMPTS), 8) == bv64(0),
    ),
))


# =============================================================================================
# 24-29: admin_postUnsafePayload wire parser & ConsensusNode handler specs
# =============================================================================================

_R_QUOTED = z3.BitVec("phu_quoted", 64)
_R_HEX64 = z3.BitVec("phu_hex64", 64)


def _setup_parse_hex_quoted(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[2] = bv64(BASE_B)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(64)))
    st.regions.extend([
        MemRegion("tok", bv64(BASE_A), 64, writable=False),
        MemRegion("out", bv64(BASE_B), 8, writable=True),
    ])


def _call_parse_hex_quoted(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_eng_check_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations)
        clobber_caller_saved(st, "chkq")
        st.regs[0] = z3.If(_R_QUOTED == bv64(0), bv64(0), bv64(MAKO_ERR_INVALID))
        st.path_conds.append(z3.Implies(st.regs[0] == bv64(0), z3.UGE(_QUOTED_LEN, bv64(2))))
    elif target == "mako_oprpc_parse_hex_u64":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations)
        _guard_obl(st, obligations, _mem_ok(st, st.regs[2], 8, True))
        clobber_caller_saved(st, "ph64")
        st.regs[0] = _R_HEX64


_QUOTED_LEN = z3.BitVec("phu_qlen", 64)


def _setup_parse_hex_quoted_v2(st: SymState) -> None:
    _setup_parse_hex_quoted(st)
    st.path_conds.append(st.regs[1] == _QUOTED_LEN)


register_spec(ProofSpec(
    name="mako_oprpc_parse_hex_u64_quoted",
    setup=_setup_parse_hex_quoted_v2,
    postcond=lambda _e, s: z3.And(
        z3.Implies(_R_QUOTED != bv64(0), s.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(_R_QUOTED == bv64(0), s.regs[0] == _R_HEX64),
    ),
    call_handler=_call_parse_hex_quoted,
))


# 25: mako_oprpc_parse_exec_payload_core
_R_CORE_G1 = z3.BitVec("pepc_g1", 64)
_R_CORE_P1 = z3.BitVec("pepc_p1", 64)
_R_CORE_G2 = z3.BitVec("pepc_g2", 64)
_R_CORE_P2 = z3.BitVec("pepc_p2", 64)
_R_CORE_G3 = z3.BitVec("pepc_g3", 64)
_R_CORE_P3 = z3.BitVec("pepc_p3", 64)
_R_CORE_G4 = z3.BitVec("pepc_g4", 64)
_R_CORE_P4 = z3.BitVec("pepc_p4", 64)
_CORE_BUF_LEN = z3.BitVec("pepc_blen", 64)


def _setup_parse_core(st: SymState) -> None:
    _pin_stack(st)
    _add_ro_syms(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[3] = bv64(BASE_B)
    st.path_conds.append(st.regs[2] == _CORE_BUF_LEN)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.regions.extend([
        MemRegion("buf", bv64(BASE_A), 4096, writable=False),
        MemRegion("aup", bv64(BASE_B), AUP_SIZE, writable=True),
    ])


def _call_parse_core(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_json_obj_get":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            z3.ULE(st.regs[1], st.regs[2]),
            _mem_ok(st, st.regs[3], 1, False),
            _mem_ok(st, st.regs[5], 8, True),
            _mem_ok(st, st.regs[6], 8, True),
        ))
        key_addr = st.regs[3]
        vo_ptr, vl_ptr = st.regs[5], st.regs[6]
        vo = z3.BitVec(f"pepc_vo_{len(obligations)}", 64)
        vl = z3.BitVec(f"pepc_vl_{len(obligations)}", 64)
        st.path_conds.append(z3.ULE(vo, _CORE_BUF_LEN))
        st.path_conds.append(z3.ULE(vl, _CORE_BUF_LEN - vo))
        st.mem = st.mem.store(vo_ptr, vo, 8)
        st.mem = st.mem.store(vl_ptr, vl, 8)
        clobber_caller_saved(st, "jget")
        st.regs[0] = z3.If(
            key_addr == bv64(SDB_RO_SYMS["mako_sdb_k_block_hash"]), _R_CORE_G1,
            z3.If(key_addr == bv64(SDB_RO_SYMS["mako_sdb_k_parent_hash"]), _R_CORE_G2,
                  z3.If(key_addr == bv64(SDB_RO_SYMS["mako_sdb_k_block_num"]), _R_CORE_G3,
                        _R_CORE_G4)),
        )
    elif target == "mako_eng_parse_b256_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations)
        _guard_obl(st, obligations, _mem_ok(st, st.regs[2], 32, True))
        dst = st.regs[2]
        clobber_caller_saved(st, "pb256")
        st.regs[0] = z3.If(dst == bv64(BASE_B + AUP_BLK_HASH), _R_CORE_P1, _R_CORE_P2)
    elif target == "mako_oprpc_parse_hex_u64_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations)
        _guard_obl(st, obligations, _mem_ok(st, st.regs[2], 8, True))
        dst = st.regs[2]
        clobber_caller_saved(st, "phq")
        st.regs[0] = z3.If(dst == bv64(BASE_B + AUP_BLK_NUMBER), _R_CORE_P3, _R_CORE_P4)


def _post_parse_core(entry: SymState, st: SymState) -> z3.BoolRef:
    all_ok = z3.And(
        z3.ULE(entry.regs[1], entry.regs[2]),
        _R_CORE_G1 == bv64(0), _R_CORE_P1 == bv64(0),
        _R_CORE_G2 == bv64(0), _R_CORE_P2 == bv64(0),
        _R_CORE_G3 == bv64(0), _R_CORE_P3 == bv64(0),
        _R_CORE_G4 == bv64(0), _R_CORE_P4 == bv64(0),
    )
    return st.regs[0] == z3.If(all_ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_oprpc_parse_exec_payload_core",
    setup=_setup_parse_core,
    postcond=_post_parse_core,
    call_handler=_call_parse_core,
))


# 26: mako_oprpc_parse_unsafe_envelope
_R_ENV_GEP = z3.BitVec("pue_gep", 64)
_R_ENV_CORE = z3.BitVec("pue_core", 64)
_R_ENV_GBC = z3.BitVec("pue_gbc", 64)
_R_ENV_NULL = z3.BitVec("pue_null", 64)
_R_ENV_PBC = z3.BitVec("pue_pbc", 64)
_ENV_BUF_LEN = z3.BitVec("pue_blen", 64)


def _setup_parse_env(st: SymState) -> None:
    _pin_stack(st)
    _add_ro_syms(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[3] = bv64(BASE_B)
    st.path_conds.append(st.regs[2] == _ENV_BUF_LEN)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.regions.extend([
        MemRegion("buf", bv64(BASE_A), 4096, writable=False),
        MemRegion("aup", bv64(BASE_B), AUP_SIZE, writable=True),
    ])


def _call_parse_env(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_json_obj_get":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            z3.ULE(st.regs[1], st.regs[2]),
            _mem_ok(st, st.regs[3], 1, False),
            _mem_ok(st, st.regs[5], 8, True),
            _mem_ok(st, st.regs[6], 8, True),
        ))
        key_addr = st.regs[3]
        vo_ptr, vl_ptr = st.regs[5], st.regs[6]
        vo = z3.BitVec(f"pue_vo_{len(obligations)}", 64)
        vl = z3.BitVec(f"pue_vl_{len(obligations)}", 64)
        st.path_conds.append(z3.ULE(vo, _ENV_BUF_LEN))
        st.path_conds.append(z3.ULE(vl, _ENV_BUF_LEN - vo))
        st.mem = st.mem.store(vo_ptr, vo, 8)
        st.mem = st.mem.store(vl_ptr, vl, 8)
        clobber_caller_saved(st, "eget")
        st.regs[0] = z3.If(key_addr == bv64(SDB_RO_SYMS["mako_sdb_k_exec_payload"]),
                           _R_ENV_GEP, _R_ENV_GBC)
    elif target == "mako_oprpc_parse_exec_payload_core":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            z3.ULE(st.regs[1], st.regs[2]),
            st.regs[3] == bv64(BASE_B),
        ))
        clobber_caller_saved(st, "ecore")
        st.regs[0] = _R_ENV_CORE
    elif target == "mako_eng_is_null":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations)
        clobber_caller_saved(st, "enull")
        st.regs[0] = z3.If(_R_ENV_NULL != bv64(0), bv64(1), bv64(0))
    elif target == "mako_eng_parse_b256_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations)
        _guard_obl(st, obligations, st.regs[2] == bv64(BASE_B + AUP_BEACON_ROOT))
        clobber_caller_saved(st, "epbc")
        st.regs[0] = _R_ENV_PBC


def _post_parse_env(entry: SymState, st: SymState) -> z3.BoolRef:
    in_bnd = z3.ULE(entry.regs[1], entry.regs[2])
    core_ok = z3.And(in_bnd, _R_ENV_GEP == bv64(0), _R_ENV_CORE == bv64(0))
    bc_absent = z3.And(core_ok, _R_ENV_GBC == bv64(MAKO_ERR_NOT_FOUND))
    bc_null = z3.And(core_ok, _R_ENV_GBC == bv64(0), _R_ENV_NULL != bv64(0))
    bc_set = z3.And(core_ok, _R_ENV_GBC == bv64(0), _R_ENV_NULL == bv64(0), _R_ENV_PBC == bv64(0))
    ok = z3.Or(bc_absent, bc_null, bc_set)
    has_bc = load_le(st.mem, bv64(BASE_B + AUP_HAS_BEACON), 8)
    return z3.And(
        st.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Or(bc_absent, bc_null), has_bc == bv64(0)),
        z3.Implies(bc_set, has_bc == bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_oprpc_parse_unsafe_envelope",
    setup=_setup_parse_env,
    postcond=_post_parse_env,
    call_handler=_call_parse_env,
))


# 27: mako_oprpc_apply_unsafe_payload
_R_SEEN = z3.BitVec("aup_seen", 64)
_R_PROM = z3.BitVec("aup_prom", 64)


def _setup_apply_unsafe(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(BASE_A)
    st.regs[1] = bv64(BASE_B)
    st.regions.extend([
        MemRegion("node", bv64(BASE_A), CNODE_SIZE, writable=True),
        MemRegion("aup", bv64(BASE_B), AUP_SIZE, writable=False),
    ])


def _call_apply_unsafe(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_p2p_seen_check_and_insert":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + CNODE_SEEN),
            st.regs[2] == bv64(BASE_B + AUP_BLK_HASH),
        ))
        clobber_caller_saved(st, "seen")
        st.regs[0] = _R_SEEN
    elif target == "mako_engine_promote_unsafe":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A + CNODE_ENG),
            _mem_ok(st, st.regs[1], L2BINFO_SIZE, False),
        ))
        clobber_caller_saved(st, "prom")
        st.regs[0] = _R_PROM


def _post_apply_unsafe(entry: SymState, st: SymState) -> z3.BoolRef:
    acc = load_le(entry.mem, bv64(BASE_A + CNODE_P2P_ACCEPTED), 8)
    out_acc = load_le(st.mem, bv64(BASE_A + CNODE_P2P_ACCEPTED), 8)
    dup = _R_SEEN == bv64(MAKO_ERR_INVALID)
    seen_err = z3.And(z3.Not(dup), _R_SEEN < bv64(0))
    prom_err = z3.And(z3.Not(dup), z3.Not(seen_err), _R_PROM < bv64(0))
    promoted = z3.And(z3.Not(dup), z3.Not(seen_err), z3.Not(prom_err))
    return z3.And(
        z3.Implies(dup, z3.And(st.regs[0] == bv64(MAKO_OK), out_acc == acc)),
        z3.Implies(z3.Or(seen_err, prom_err),
                   z3.And(st.regs[0] == bv64(MAKO_OPRPC_ERR_SERVER), out_acc == acc)),
        z3.Implies(promoted, z3.And(st.regs[0] == bv64(MAKO_OK), out_acc == acc + bv64(1))),
    )


register_spec(ProofSpec(
    name="mako_oprpc_apply_unsafe_payload",
    setup=_setup_apply_unsafe,
    postcond=_post_apply_unsafe,
    call_handler=_call_apply_unsafe,
))


# 28: mako_oprpc_exec_post_unsafe
_R_EPU_FP = z3.BitVec("epu_fp", 64)
_R_EPU_ENV = z3.BitVec("epu_env", 64)
_R_EPU_APP = z3.BitVec("epu_app", 64)
_R_EPU_WR = z3.BitVec("epu_wr", 64)
_EPU_LEN = z3.BitVec("epu_len", 64)


def _setup_exec_post_unsafe(st: SymState) -> None:
    _pin_stack(st)
    _add_ro_syms(st)
    st.regs[0] = bv64(BASE_A)  # buf
    st.regs[2] = bv64(BASE_B)  # req
    st.regs[3] = bv64(BASE_C)  # ext
    st.regs[4] = bv64(BASE_D)  # res_w
    st.path_conds.append(st.regs[1] == _EPU_LEN)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    # Wire ext->base = BASE_E and ext->node in {0, BASE_E + 0x1000} (disjoint).
    st.mem = st.mem.store(bv64(BASE_C + OPRPC_EXT_BASE), bv64(BASE_E), 8)
    node_ptr = load_le(st.mem, bv64(BASE_C + OPRPC_EXT_NODE), 8)
    st.path_conds.append(z3.Or(node_ptr == bv64(0), node_ptr == bv64(BASE_E + 0x1000)))
    st.regions.extend([
        MemRegion("buf", bv64(BASE_A), 4096, writable=False),
        MemRegion("req", bv64(BASE_B), RPC_REQ_SIZE, writable=False),
        MemRegion("ext", bv64(BASE_C), OPRPC_EXT_SIZE, writable=False),
        MemRegion("resw", bv64(BASE_D), JSON_W_SIZE, writable=True),
        MemRegion("base", bv64(BASE_E), OPRPC_CTX_SIZE, writable=False),
        MemRegion("node", bv64(BASE_E + 0x1000), CNODE_SIZE, writable=True),
    ])


def _call_exec_post_unsafe(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_oprpc_extract_first_param":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            _mem_ok(st, st.regs[4], 8, True),
            _mem_ok(st, st.regs[5], 8, True),
        ))
        eo_ptr, el_ptr = st.regs[4], st.regs[5]
        eo = z3.BitVec("epu_eo", 64)
        el = z3.BitVec("epu_el", 64)
        st.path_conds.append(z3.ULE(eo, _EPU_LEN))
        st.path_conds.append(z3.ULE(el, _EPU_LEN - eo))
        st.mem = st.mem.store(eo_ptr, eo, 8)
        st.mem = st.mem.store(el_ptr, el, 8)
        clobber_caller_saved(st, "fp")
        st.regs[0] = _R_EPU_FP
    elif target == "mako_oprpc_parse_unsafe_envelope":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            z3.ULE(st.regs[1], st.regs[2]),
            _mem_ok(st, st.regs[3], AUP_SIZE, True),
        ))
        clobber_caller_saved(st, "penv")
        st.regs[0] = _R_EPU_ENV
    elif target == "mako_oprpc_apply_unsafe_payload":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_E + 0x1000),
            _mem_ok(st, st.regs[1], AUP_SIZE, False),
        ))
        clobber_caller_saved(st, "app")
        st.regs[0] = _R_EPU_APP
    elif target == "mako_json_w_raw":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_D),
            st.regs[1] == bv64(SDB_RO_SYMS["mako_sdb_j_null"]),
            st.regs[2] == bv64(4),
        ))
        clobber_caller_saved(st, "wraw")
        st.regs[0] = _R_EPU_WR


def _post_exec_post_unsafe(entry: SymState, st: SymState) -> z3.BoolRef:
    p2p_en = load_le(entry.mem, bv64(BASE_C + OPRPC_EXT_P2P_EN), 8)
    adm_en = load_le(entry.mem, bv64(BASE_E + OPRPC_CTX_ADMIN_EN), 8)
    rflags = load_le(entry.mem, bv64(BASE_B + RPC_REQ_FLAGS), 8)
    node_p = load_le(entry.mem, bv64(BASE_C + OPRPC_EXT_NODE), 8)
    iso = p2p_en == bv64(0)
    noadm = z3.And(z3.Not(iso), adm_en == bv64(0))
    nopar = z3.And(z3.Not(iso), z3.Not(noadm), (rflags & bv64(2)) == bv64(0))
    badp = z3.And(z3.Not(iso), z3.Not(noadm), z3.Not(nopar),
                  z3.Or(_R_EPU_FP != bv64(0), _R_EPU_ENV != bv64(0)))
    app_err = z3.And(z3.Not(iso), z3.Not(noadm), z3.Not(nopar), z3.Not(badp),
                     node_p != bv64(0), _R_EPU_APP != bv64(0))
    w_ok = z3.And(z3.Not(iso), z3.Not(noadm), z3.Not(nopar), z3.Not(badp), z3.Not(app_err))
    return z3.And(
        z3.Implies(iso, st.regs[0] == bv64(MAKO_OPRPC_ERR_ISOLATED_NET)),
        z3.Implies(noadm, st.regs[0] == bv64(RPC_ERR_METHOD_NOT_FOUND)),
        z3.Implies(z3.Or(nopar, badp), st.regs[0] == bv64(RPC_ERR_INVALID_PARAMS)),
        z3.Implies(app_err, st.regs[0] == _R_EPU_APP),
        z3.Implies(w_ok, st.regs[0] == _R_EPU_WR),
    )


register_spec(ProofSpec(
    name="mako_oprpc_exec_post_unsafe",
    setup=_setup_exec_post_unsafe,
    postcond=_post_exec_post_unsafe,
    call_handler=_call_exec_post_unsafe,
))


# 29: mako_oprpc_handle_request_v2
_R_V2_PARSE = z3.BitVec("hrv2_parse", 64)
_R_V2_MLEN = z3.BitVec("hrv2_mlen", 64)
_R_V2_BEQ = z3.BitVec("hrv2_beq", 64)
_R_V2_EXEC = z3.BitVec("hrv2_exec", 64)
_R_V2_WRES = z3.BitVec("hrv2_wres", 64)
_R_V2_WERR = z3.BitVec("hrv2_werr", 64)
_R_V2_FB = z3.BitVec("hrv2_fb", 64)
_V2_RLEN = z3.BitVec("hrv2_rlen", 64)


def _setup_handle_v2(st: SymState) -> None:
    _pin_stack(st)
    _add_ro_syms(st)
    st.regs[0] = bv64(BASE_A)  # ext
    st.regs[1] = bv64(BASE_B)  # req_buf
    st.regs[3] = bv64(BASE_C)  # resp_buf
    st.regs[5] = bv64(BASE_D)  # scratch
    st.path_conds.append(st.regs[2] == _V2_RLEN)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(4096)))
    st.path_conds.append(z3.ULE(st.regs[6], bv64(2048)))
    st.regions.extend([
        MemRegion("ext", bv64(BASE_A), OPRPC_EXT_SIZE, writable=True),
        MemRegion("req", bv64(BASE_B), 4096, writable=False),
        MemRegion("resp", bv64(BASE_C), 4096, writable=True),
        MemRegion("scr", bv64(BASE_D), 2048, writable=True),
    ])


def _call_handle_v2(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_rpc_parse_req":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_B),
            _mem_ok(st, st.regs[3], RPC_REQ_SIZE, True),
        ))
        req_p = st.regs[3]
        moff = z3.BitVec("hrv2_moff", 64)
        ioff = z3.BitVec("hrv2_ioff", 64)
        ilen = z3.BitVec("hrv2_ilen", 64)
        st.path_conds.append(z3.ULE(moff, _V2_RLEN))
        st.path_conds.append(z3.ULE(_R_V2_MLEN, _V2_RLEN - moff))
        st.path_conds.append(z3.ULE(ioff, _V2_RLEN))
        st.path_conds.append(z3.ULE(ilen, _V2_RLEN - ioff))
        st.mem = st.mem.store(req_p + bv64(RPC_REQ_METHOD_OFF), moff, 8)
        st.mem = st.mem.store(req_p + bv64(RPC_REQ_METHOD_LEN), _R_V2_MLEN, 8)
        st.mem = st.mem.store(req_p + bv64(RPC_REQ_ID_OFF), ioff, 8)
        st.mem = st.mem.store(req_p + bv64(RPC_REQ_ID_LEN), ilen, 8)
        clobber_caller_saved(st, "preq")
        st.regs[0] = _R_V2_PARSE
    elif target == "mako_oprpc_bytes_eq":
        _guard_obl(st, obligations, z3.And(
            _mem_ok(st, st.regs[0], 23, False),
            st.regs[1] == bv64(SDB_RO_SYMS["mako_sdb_m_post_unsafe"]),
            st.regs[2] == bv64(23),
        ))
        clobber_caller_saved(st, "beq")
        st.regs[0] = z3.If(_R_V2_BEQ != bv64(0), bv64(1), bv64(0))
    elif target == "mako_json_w_init":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], JSON_W_SIZE, True))
        wp = st.regs[0]
        st.mem = st.mem.store(wp + bv64(JSON_W_LEN), bv64(0), 8)
        clobber_caller_saved(st, "winit")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_oprpc_exec_post_unsafe":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_B),
            st.regs[3] == bv64(BASE_A),
            _mem_ok(st, st.regs[2], RPC_REQ_SIZE, False),
            _mem_ok(st, st.regs[4], JSON_W_SIZE, True),
        ))
        clobber_caller_saved(st, "epu")
        st.regs[0] = _R_V2_EXEC
    elif target == "mako_rpc_write_result":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], JSON_W_SIZE, True))
        clobber_caller_saved(st, "wres")
        st.regs[0] = _R_V2_WRES
    elif target == "mako_rpc_write_error":
        _guard_obl(st, obligations, _mem_ok(st, st.regs[0], JSON_W_SIZE, True))
        clobber_caller_saved(st, "werr")
        st.regs[0] = _R_V2_WERR
    elif target == "mako_oprpc_handle_request_ext":
        _guard_obl(st, obligations, z3.And(
            st.regs[0] == bv64(BASE_A),
            st.regs[1] == bv64(BASE_B),
            st.regs[3] == bv64(BASE_C),
            st.regs[5] == bv64(BASE_D),
        ))
        clobber_caller_saved(st, "fb")
        st.regs[0] = _R_V2_FB


def _post_handle_v2(_entry: SymState, st: SymState) -> z3.BoolRef:
    matched = z3.And(_R_V2_PARSE == bv64(0), _R_V2_MLEN == bv64(23), _R_V2_BEQ != bv64(0))
    bnd = z3.And(matched, _R_V2_EXEC == bv64(MAKO_ERR_BOUNDS))
    ok_path = z3.And(matched, _R_V2_EXEC == bv64(0))
    err_path = z3.And(matched, _R_V2_EXEC != bv64(0), _R_V2_EXEC != bv64(MAKO_ERR_BOUNDS))
    return z3.And(
        z3.Implies(z3.Not(matched), st.regs[0] == _R_V2_FB),
        z3.Implies(bnd, st.regs[0] == bv64(MAKO_ERR_BOUNDS)),
        z3.Implies(z3.And(ok_path, _R_V2_WRES != bv64(0)), st.regs[0] == _R_V2_WRES),
        z3.Implies(z3.And(err_path, _R_V2_WERR != bv64(0)), st.regs[0] == _R_V2_WERR),
    )


register_spec(ProofSpec(
    name="mako_oprpc_handle_request_v2",
    setup=_setup_handle_v2,
    postcond=_post_handle_v2,
    call_handler=_call_handle_v2,
))
