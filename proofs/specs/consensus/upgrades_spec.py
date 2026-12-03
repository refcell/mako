"""100% formal machine-code proofs for src/consensus/protocol/upgrades.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)

_RCFG_SIZE = 256
_UPG_DESC_SIZE = 144
_UPG_DESC_SOURCE_HASH = 0
_UPG_DESC_FROM = 32
_UPG_DESC_HAS_TO = 52
_UPG_DESC_TO = 56
_UPG_DESC_GAS_LIMIT = 80
_UPG_DESC_INPUT_PTR = 88
_UPG_DESC_INPUT_LEN = 96
_UPG_DESC_DATA_INLINE = 104
_MAX_INPUT_LEN = 1048576

_FORK_ECOTONE = 4
_FORK_FJORD = 5
_FORK_ISTHMUS = 8
_FORK_JOVIAN = 9

_BC_TABLE = [
    ("mako_upg_bc_ecotone_l1_block", 1374),
    ("mako_upg_bc_ecotone_gpo", 4053),
    ("mako_upg_bc_ecotone_eip4788", 106),
    ("mako_upg_bc_fjord_gpo", 6166),
    ("mako_upg_bc_isthmus_l1_block", 1742),
    ("mako_upg_bc_isthmus_gpo", 7260),
    ("mako_upg_bc_isthmus_ofv", 2198),
    ("mako_upg_bc_isthmus_eip2935", 92),
    ("mako_upg_bc_jovian_l1_block", 1845),
    ("mako_upg_bc_jovian_gpo", 7880),
]

_INTENT_LENS = [
    28, 36, 30, 38, 37, 47,
    34, 36, 33,
    28, 36, 38, 30, 38, 40, 37, 37,
    27, 29, 35, 37, 35,
]

_EXTRA_ADDRS = [
    bytes.fromhex("07dbe8500fc591d1852b76fee44d5a05e13097ff"),
    bytes.fromhex("b528d11cc114e026f138fe568744c6d45ce6da7a"),
    bytes.fromhex("a919894851548179a0750865e7974da599c0fac7"),
    bytes.fromhex("ff256497d61dcd71a9e9ff43967c13fde1f72d12"),
    bytes.fromhex("93e57a196454cb919193fa9946f14943cf733845"),
    bytes.fromhex("4fa2be8cd41504037f1838bce3bcc93bc68ff537"),
    bytes.fromhex("3ba4007f5c922fbb33c454b41ea7a1f11e83df2c"),
    bytes.fromhex("4f1db3c6abd250ba86e0928471a8f7db3afd88f1"),
    bytes.fromhex("0b799c86a49deeb90402691f1041aa3af2d3c875"),
    bytes.fromhex("3462413af4609098e1e27a490f554f260213d685"),
]


def _pack_meta(fk: int, fa: int, tk: int, ta: int, ik: int, ia: int) -> int:
    return fk | (fa << 8) | (tk << 16) | (ta << 24) | (ik << 32) | (ia << 40)


# Predeploy IDs from include/mako/layout.inc: L1_BLOCK_INFO=11, GPO=9, OFV=21.
_META_TABLE = [
    (375000,  _pack_meta(2, 0, 0, 0,  0, 0)),
    (1000000, _pack_meta(2, 1, 0, 0,  0, 1)),
    (50000,   _pack_meta(0, 0, 1, 11, 1, 0)),
    (50000,   _pack_meta(0, 0, 1, 9,  1, 1)),
    (80000,   _pack_meta(1, 0, 1, 9,  2, 0)),
    (250000,  _pack_meta(3, 8, 0, 0,  0, 2)),
    (1450000, _pack_meta(2, 2, 0, 0,  0, 3)),
    (50000,   _pack_meta(0, 0, 1, 9,  1, 2)),
    (90000,   _pack_meta(1, 0, 1, 9,  2, 1)),
    (425000,  _pack_meta(2, 3, 0, 0,  0, 4)),
    (1625000, _pack_meta(2, 4, 0, 0,  0, 5)),
    (500000,  _pack_meta(2, 5, 0, 0,  0, 6)),
    (50000,   _pack_meta(0, 0, 1, 11, 1, 3)),
    (50000,   _pack_meta(0, 0, 1, 9,  1, 4)),
    (50000,   _pack_meta(0, 0, 1, 21, 1, 5)),
    (90000,   _pack_meta(1, 0, 1, 9,  2, 2)),
    (250000,  _pack_meta(3, 9, 0, 0,  0, 7)),
    (447315,  _pack_meta(2, 6, 0, 0,  0, 8)),
    (50000,   _pack_meta(0, 0, 1, 11, 1, 6)),
    (1750714, _pack_meta(2, 7, 0, 0,  0, 9)),
    (50000,   _pack_meta(0, 0, 1, 9,  1, 7)),
    (90000,   _pack_meta(1, 0, 1, 9,  2, 3)),
]

_BV64 = z3.BitVecSort(64)
_FORK_ACTIVE_UF = z3.Function("upg_fork_active", _BV64, _BV64, _BV64, _BV64)
_FIRST_FORK_UF = z3.Function("upg_first_fork", _BV64, _BV64, _BV64, _BV64, _BV64)
_RLP_U64_LEN_UF = z3.Function("upg_rlp_u64_len", _BV64, _BV64)
_RLP_BYTES_LEN_UF = z3.Function("upg_rlp_bytes_len", _BV64, _BV64, _BV64)
_RLP_HDR_LEN_UF = z3.Function("upg_rlp_hdr_len", _BV64, _BV64)
_INTENT_LO_PTR_UF = z3.Function("upg_ilo_ptr", _BV64, _BV64)
_INTENT_LO_LEN_UF = z3.Function("upg_ilo_len", _BV64, _BV64)
_INTENT_HI_PTR_UF = z3.Function("upg_ihi_ptr", _BV64, _BV64)
_INTENT_HI_LEN_UF = z3.Function("upg_ihi_len", _BV64, _BV64)
_DPL_ADDR_UF = z3.Function("upg_dpl_addr", _BV64, _BV64, _BV64)
_EXT_ADDR_UF = z3.Function("upg_ext_addr", _BV64, _BV64, _BV64)
_PRED_ADDR_UF = z3.Function("upg_pred_addr", _BV64, _BV64, _BV64)
_BC_PTR_UF = z3.Function("upg_bc_ptr", _BV64, _BV64)
_BC_LEN_UF = z3.Function("upg_bc_len", _BV64, _BV64)


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    base_s = z3.simplify(base)
    len_s = z3.simplify(length)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [
        z3.And(
            z3.UGE(base_s, stack_lo),
            z3.ULE(len_s, bv64(st.stack_limit)),
            z3.ULE(z3.simplify(base_s - stack_lo), z3.simplify(bv64(st.stack_limit) - len_s)),
        )
    ]
    for rg in st.regions:
        if (not need_w) or rg.writable:
            opts.append(
                z3.And(
                    z3.UGE(base_s, rg.base),
                    z3.ULE(len_s, rg.length),
                    z3.ULE(z3.simplify(base_s - rg.base), z3.simplify(rg.length - len_s)),
                )
            )
    return z3.Or(*opts)


def _addr_eq(mem, base: z3.BitVecRef, raw: bytes) -> z3.BoolRef:
    w0 = int.from_bytes(raw[0:8], "little")
    w1 = int.from_bytes(raw[8:16], "little")
    w2 = int.from_bytes(raw[16:20], "little")
    return z3.And(
        load_le(mem, base, 8) == bv64(w0),
        load_le(mem, base + bv64(8), 8) == bv64(w1),
        load_le(mem, base + bv64(16), 4) == z3.BitVecVal(w2, 32),
    )


def _zero20(mem, base: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(mem, base, 8) == bv64(0),
        load_le(mem, base + bv64(8), 8) == bv64(0),
        load_le(mem, base + bv64(16), 4) == z3.BitVecVal(0, 32),
    )


def _unchanged20(m1, m2, base: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(m1, base, 8) == load_le(m2, base, 8),
        load_le(m1, base + bv64(8), 8) == load_le(m2, base + bv64(8), 8),
        load_le(m1, base + bv64(16), 4) == load_le(m2, base + bv64(16), 4),
    )


# --- 1. mako_rollup_is_first_fork_block ---
def _iffb_setup(st: SymState) -> None:
    cfg = st.regs[0]
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.path_conds.append(z3.ULE(cfg, cfg + bv64(_RCFG_SIZE)))


def _iffb_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    assert target == "mako_rollup_fork_active", f"unexpected call {target}"
    cfg, fid, ts = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, cfg, _RCFG_SIZE, False, obs, f"fa_cfg_{st.pc:x}")
    res = _FORK_ACTIVE_UF(cfg, fid, ts)
    st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
    clobber_caller_saved(st, f"fa_{st.steps}")
    st.regs[0] = res


def _iffb_post(e: SymState, r: SymState) -> z3.BoolRef:
    cfg, fid, ts, par = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    act_now = _FORK_ACTIVE_UF(cfg, fid, ts)
    act_par = _FORK_ACTIVE_UF(cfg, fid, par)
    return r.regs[0] == z3.If(z3.And(act_now == bv64(1), act_par == bv64(0)), bv64(1), bv64(0))


# --- 2. mako_upgrade_activation_mask ---
def _mask_setup(st: SymState) -> None:
    cfg = st.regs[0]
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.path_conds.append(z3.ULE(cfg, cfg + bv64(_RCFG_SIZE)))


def _mask_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    assert target == "mako_rollup_is_first_fork_block", f"unexpected call {target}"
    cfg, fid, ts, par = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    check_mem_access(st, cfg, _RCFG_SIZE, False, obs, f"ff_cfg_{st.pc:x}")
    res = _FIRST_FORK_UF(cfg, fid, ts, par)
    st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
    clobber_caller_saved(st, f"ff_{st.steps}")
    st.regs[0] = res


def _mask_post(e: SymState, r: SymState) -> z3.BoolRef:
    cfg, ts, par = e.regs[0], e.regs[1], e.regs[2]
    b0 = _FIRST_FORK_UF(cfg, bv64(_FORK_ECOTONE), ts, par)
    b1 = _FIRST_FORK_UF(cfg, bv64(_FORK_FJORD), ts, par)
    b2 = _FIRST_FORK_UF(cfg, bv64(_FORK_ISTHMUS), ts, par)
    b3 = _FIRST_FORK_UF(cfg, bv64(_FORK_JOVIAN), ts, par)
    exp = b0 | (b1 << 1) | (b2 << 2) | (b3 << 3)
    return z3.And(r.regs[0] == exp, z3.ULE(r.regs[0], bv64(15)))


# --- 3. mako_upgrade_activation_tx_count ---
def _act_cnt_post(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[0]
    b0 = z3.ZeroExt(63, z3.Extract(0, 0, m))
    b1 = z3.ZeroExt(63, z3.Extract(1, 1, m))
    b2 = z3.ZeroExt(63, z3.Extract(2, 2, m))
    b3 = z3.ZeroExt(63, z3.Extract(3, 3, m))
    exp = b0 * bv64(6) + b1 * bv64(3) + b2 * bv64(8) + b3 * bv64(5)
    return z3.And(r.regs[0] == exp, z3.ULE(r.regs[0], bv64(22)))


# --- 4. mako_upgrade_fork_tx_count ---
def _ftc_post(e: SymState, r: SymState) -> z3.BoolRef:
    uid = e.regs[0]
    exp = z3.If(
        uid == bv64(0), bv64(6),
        z3.If(uid == bv64(1), bv64(3),
              z3.If(uid == bv64(2), bv64(8),
                    z3.If(uid == bv64(3), bv64(5), bv64(0)))),
    )
    return r.regs[0] == exp


# --- 5. mako_upgrade_fork_tx_base ---
def _ftb_post(e: SymState, r: SymState) -> z3.BoolRef:
    uid = e.regs[0]
    exp = z3.If(
        uid == bv64(0), bv64(0),
        z3.If(uid == bv64(1), bv64(6),
              z3.If(uid == bv64(2), bv64(9),
                    z3.If(uid == bv64(3), bv64(17), _ERR_INVALID))),
    )
    return r.regs[0] == exp


# --- 6. mako_upgrade_source_hash ---
def _sh_setup(st: SymState) -> None:
    out, intent, ilen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out", out, bv64(32), writable=True),
        MemRegion("intent", intent, ilen, writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(out, out + bv64(32)),
        z3.ULE(intent, intent + ilen),
        z3.ULE(ilen, bv64(1024)),
        _disjoint(out, bv64(32), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)),
    ])


def _sh_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    assert target == "mako_keccak256", f"unexpected call {target}"
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst, src, slen = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obs, f"k_dst_{st.pc:x}")
    obs.append((f"k_src_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, src, slen, False))))
    call_idx = st.sym_addrs.get("_kcall_cnt", bv64(0))
    if call_idx.eq(bv64(0)):
        st.sym_addrs["_kcall_cnt"] = bv64(1)
        st.sym_addrs["_ih_dst"] = dst
    else:
        st.sym_addrs["_kcall_cnt"] = bv64(2)
        # Verify domain-2 prefix 0u8[24] || u64_be(2) immediately before hashing 64 bytes.
        obs.append((
            f"k_dom_{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    slen == bv64(64),
                    load_le(st.mem, src, 8) == bv64(0),
                    load_le(st.mem, src + bv64(8), 8) == bv64(0),
                    load_le(st.mem, src + bv64(16), 8) == bv64(0),
                    load_le(st.mem, src + bv64(24), 8) == bv64(0x0200000000000000),
                    src + bv64(32) == st.sym_addrs["_ih_dst"],
                ),
            ),
        ))
    clobber_caller_saved(st, f"keccak_{st.steps}")


def _sh_post(e: SymState, r: SymState) -> z3.BoolRef:
    return r.regs[0] == _OK


# --- 7. mako_upgrade_calldata_upgrade_to ---
def _uto_setup(st: SymState) -> None:
    out, addr = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("out", out, bv64(36), writable=True),
        MemRegion("addr", addr, bv64(20), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(out, out + bv64(36)),
        z3.ULE(addr, addr + bv64(20)),
    ])


def _uto_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, addr = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(36),
        load_le(r.mem, out, 4) == z3.BitVecVal(0xE6CF5936, 32),
        load_le(r.mem, out + bv64(4), 4) == z3.BitVecVal(0, 32),
        load_le(r.mem, out + bv64(8), 8) == bv64(0),
        load_le(r.mem, out + bv64(16), 8) == load_le(e.mem, addr, 8),
        load_le(r.mem, out + bv64(24), 8) == load_le(e.mem, addr + bv64(8), 8),
        load_le(r.mem, out + bv64(32), 4) == load_le(e.mem, addr + bv64(16), 4),
    )


# --- 8. mako_upgrade_bytecode_span ---
def _bc_post(e: SymState, r: SymState) -> z3.BoolRef:
    bid = e.regs[0]
    checks = []
    for i, (sym, blen) in enumerate(_BC_TABLE):
        if sym in r.sym_addrs:
            checks.append(
                z3.Implies(
                    bid == bv64(i),
                    z3.And(r.regs[0] == r.sym_addrs[sym], r.regs[1] == bv64(blen)),
                )
            )
    checks.append(
        z3.Implies(
            z3.UGE(bid, bv64(len(_BC_TABLE))),
            z3.And(r.regs[0] == bv64(0), r.regs[1] == bv64(0)),
        )
    )
    return z3.And(*checks)


# --- 9 & 10. mako_upgrade_intent_span_lo / hi ---
def _make_intent_post(lo: int, hi: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        tid = e.regs[0]
        checks = []
        for i in range(lo, hi):
            sym = f"mako_upg_intent_{i}"
            if sym in r.sym_addrs:
                checks.append(
                    z3.Implies(
                        tid == bv64(i),
                        z3.And(r.regs[0] == r.sym_addrs[sym], r.regs[1] == bv64(_INTENT_LENS[i])),
                    )
                )
        oob = z3.Or(z3.ULT(tid, bv64(lo)), z3.UGE(tid, bv64(hi)))
        checks.append(z3.Implies(oob, z3.And(r.regs[0] == bv64(0), r.regs[1] == bv64(0))))
        return z3.And(*checks)

    return _post


# --- 11. mako_upgrade_intent_span ---
def _ispan_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    tid = st.regs[0]
    if target == "mako_upgrade_intent_span_lo":
        clobber_caller_saved(st, f"ilo_{st.steps}")
        st.regs[0] = _INTENT_LO_PTR_UF(tid)
        st.regs[1] = _INTENT_LO_LEN_UF(tid)
    elif target == "mako_upgrade_intent_span_hi":
        clobber_caller_saved(st, f"ihi_{st.steps}")
        st.regs[0] = _INTENT_HI_PTR_UF(tid)
        st.regs[1] = _INTENT_HI_LEN_UF(tid)
    else:
        raise AssertionError(f"unexpected call {target}")


def _ispan_post(e: SymState, r: SymState) -> z3.BoolRef:
    tid = e.regs[0]
    return z3.If(
        z3.ULT(tid, bv64(11)),
        z3.And(r.regs[0] == _INTENT_LO_PTR_UF(tid), r.regs[1] == _INTENT_LO_LEN_UF(tid)),
        z3.And(r.regs[0] == _INTENT_HI_PTR_UF(tid), r.regs[1] == _INTENT_HI_LEN_UF(tid)),
    )


# --- 12. mako_upgrade_extra_addr_lo / hi / dispatcher ---
_EA_LO_UF = z3.Function("upg_ea_lo", _BV64, _BV64, _BV64)
_EA_HI_UF = z3.Function("upg_ea_hi", _BV64, _BV64, _BV64)
_TM0_GAS_UF = z3.Function("upg_tm0_gas", _BV64, _BV64)
_TM0_PM_UF = z3.Function("upg_tm0_pm", _BV64, _BV64)
_TM1_GAS_UF = z3.Function("upg_tm1_gas", _BV64, _BV64)
_TM1_PM_UF = z3.Function("upg_tm1_pm", _BV64, _BV64)
_TM2_GAS_UF = z3.Function("upg_tm2_gas", _BV64, _BV64)
_TM2_PM_UF = z3.Function("upg_tm2_pm", _BV64, _BV64)


def _ea_setup(st: SymState) -> None:
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(20)))
    st.path_conds.append(
        _disjoint(out, bv64(20), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit))
    )


def _make_ea_part_post(lo: int, hi: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        out, aid = e.regs[0], e.regs[1]
        checks = [
            z3.Implies(aid == bv64(i), _addr_eq(r.mem, out, _EXTRA_ADDRS[i]))
            for i in range(lo, hi)
        ]
        in_rng = z3.And(z3.UGE(aid, bv64(lo)), z3.ULT(aid, bv64(hi)))
        return z3.If(
            in_rng,
            z3.And(r.regs[0] == _OK, *checks),
            z3.And(r.regs[0] == _ERR_BOUNDS, _unchanged20(e.mem, r.mem, out)),
        )

    return _post


def _ea_disp_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    out, aid = st.regs[0], st.regs[1]
    check_mem_access(st, out, 20, True, obs, f"ead_{target}_{st.pc:x}")
    if target == "mako_upgrade_extra_addr_lo":
        clobber_caller_saved(st, f"ealo_{st.steps}")
        st.regs[0] = _EA_LO_UF(out, aid)
    elif target == "mako_upgrade_extra_addr_hi":
        clobber_caller_saved(st, f"eahi_{st.steps}")
        st.regs[0] = _EA_HI_UF(out, aid)
    else:
        raise AssertionError(f"unexpected call {target}")


def _ea_disp_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, aid = e.regs[0], e.regs[1]
    return z3.If(
        z3.ULT(aid, bv64(5)),
        r.regs[0] == _EA_LO_UF(out, aid),
        r.regs[0] == _EA_HI_UF(out, aid),
    )


# --- 13. mako_upgrade_tx_meta_0 / 1 / 2 / dispatcher ---
def _make_meta_part_post(lo: int, hi: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        tid = e.regs[0]
        checks = [
            z3.Implies(
                tid == bv64(i),
                z3.And(r.regs[0] == bv64(_META_TABLE[i][0]), r.regs[1] == bv64(_META_TABLE[i][1])),
            )
            for i in range(lo, hi)
        ]
        oob = z3.Or(z3.ULT(tid, bv64(lo)), z3.UGE(tid, bv64(hi)))
        checks.append(z3.Implies(oob, z3.And(r.regs[0] == bv64(0), r.regs[1] == bv64(0))))
        return z3.And(*checks)

    return _post


def _meta_disp_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    tid = st.regs[0]
    if target == "mako_upgrade_tx_meta_0":
        clobber_caller_saved(st, f"tm0_{st.steps}")
        st.regs[0] = _TM0_GAS_UF(tid)
        st.regs[1] = _TM0_PM_UF(tid)
    elif target == "mako_upgrade_tx_meta_1":
        clobber_caller_saved(st, f"tm1_{st.steps}")
        st.regs[0] = _TM1_GAS_UF(tid)
        st.regs[1] = _TM1_PM_UF(tid)
    elif target == "mako_upgrade_tx_meta_2":
        clobber_caller_saved(st, f"tm2_{st.steps}")
        st.regs[0] = _TM2_GAS_UF(tid)
        st.regs[1] = _TM2_PM_UF(tid)
    else:
        raise AssertionError(f"unexpected call {target}")


def _meta_disp_post(e: SymState, r: SymState) -> z3.BoolRef:
    tid = e.regs[0]
    return z3.If(
        z3.ULT(tid, bv64(8)),
        z3.And(r.regs[0] == _TM0_GAS_UF(tid), r.regs[1] == _TM0_PM_UF(tid)),
        z3.If(
            z3.ULT(tid, bv64(15)),
            z3.And(r.regs[0] == _TM1_GAS_UF(tid), r.regs[1] == _TM1_PM_UF(tid)),
            z3.And(r.regs[0] == _TM2_GAS_UF(tid), r.regs[1] == _TM2_PM_UF(tid)),
        ),
    )


# --- 14. mako_upgrade_fill_from ---
def _ffrom_setup(st: SymState) -> None:
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(20)))
    st.path_conds.append(
        _disjoint(out, bv64(20), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit))
    )


def _ffrom_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    out, arg = st.regs[0], st.regs[1]
    check_mem_access(st, out, 20, True, obs, f"ff_{target}_{st.pc:x}")
    if target == "mako_predeploy_depositor_addr":
        clobber_caller_saved(st, f"dep_{st.steps}")
    elif target == "mako_deployer_addr":
        res = _DPL_ADDR_UF(out, arg)
        clobber_caller_saved(st, f"dpl_{st.steps}")
        st.regs[0] = res
    elif target == "mako_upgrade_extra_addr":
        res = _EXT_ADDR_UF(out, arg)
        clobber_caller_saved(st, f"ext_{st.steps}")
        st.regs[0] = res
    else:
        raise AssertionError(f"unexpected call {target}")


def _ffrom_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, fk, fa = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        z3.Implies(fk == bv64(0), z3.And(r.regs[0] == _OK, _zero20(r.mem, out))),
        z3.Implies(fk == bv64(1), r.regs[0] == _OK),
        z3.Implies(fk == bv64(2), r.regs[0] == _DPL_ADDR_UF(out, fa)),
        z3.Implies(fk == bv64(3), r.regs[0] == _EXT_ADDR_UF(out, fa)),
        z3.Implies(z3.UGE(fk, bv64(4)), r.regs[0] == _ERR_INVALID),
    )


# --- 15. mako_upgrade_fill_to ---
def _fto_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    assert target == "mako_predeploy_addr", f"unexpected call {target}"
    out, arg = st.regs[0], st.regs[1]
    check_mem_access(st, out, 20, True, obs, f"ft_p_{st.pc:x}")
    res = _PRED_ADDR_UF(out, arg)
    st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
    clobber_caller_saved(st, f"pred_{st.steps}")
    st.regs[0] = res


def _fto_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, tk, ta = e.regs[0], e.regs[1], e.regs[2]
    pres = _PRED_ADDR_UF(out, ta)
    return z3.And(
        z3.Implies(tk == bv64(0), z3.And(r.regs[0] == bv64(0), _zero20(r.mem, out))),
        z3.Implies(tk == bv64(1), r.regs[0] == z3.If(pres == _OK, bv64(1), pres)),
        z3.Implies(z3.UGE(tk, bv64(2)), r.regs[0] == _ERR_INVALID),
    )


# --- 16. mako_upgrade_fill_input ---
def _fin_setup(st: SymState) -> None:
    desc = st.regs[0]
    st.regions.append(MemRegion("desc", desc, bv64(_UPG_DESC_SIZE), writable=True))
    st.path_conds.extend([
        z3.ULE(desc, desc + bv64(_UPG_DESC_SIZE)),
        _disjoint(
            desc, bv64(_UPG_DESC_SIZE), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)
        ),
    ])


def _fin_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_upgrade_bytecode_span":
        arg = st.regs[0]
        clobber_caller_saved(st, f"bcs_{st.steps}")
        st.regs[0] = _BC_PTR_UF(arg)
        st.regs[1] = _BC_LEN_UF(arg)
    elif target == "mako_upgrade_extra_addr":
        out, arg = st.regs[0], st.regs[1]
        check_mem_access(st, out, 20, True, obs, f"fi_ea_{st.pc:x}")
        res = _EXT_ADDR_UF(out, arg)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, f"ea_{st.steps}")
        st.regs[0] = res
    elif target == "mako_upgrade_calldata_upgrade_to":
        out, addr = st.regs[0], st.regs[1]
        check_mem_access(st, out, 36, True, obs, f"fi_uto_o_{st.pc:x}")
        check_mem_access(st, addr, 20, False, obs, f"fi_uto_a_{st.pc:x}")
        clobber_caller_saved(st, f"uto_{st.steps}")
        st.regs[0] = bv64(36)
    else:
        raise AssertionError(f"unexpected call {target}")


def _fin_post(e: SymState, r: SymState) -> z3.BoolRef:
    desc, ik, ia = e.regs[0], e.regs[1], e.regs[2]
    inl = desc + bv64(_UPG_DESC_DATA_INLINE)
    sel_ok = z3.And(
        r.regs[0] == _OK,
        load_le(r.mem, desc + bv64(_UPG_DESC_INPUT_PTR), 8) == inl,
        load_le(r.mem, desc + bv64(_UPG_DESC_INPUT_LEN), 8) == bv64(4),
        z3.Implies(ia == bv64(0), load_le(r.mem, inl, 4) == z3.BitVecVal(0xB30AB922, 32)),
        z3.Implies(ia == bv64(1), load_le(r.mem, inl, 4) == z3.BitVecVal(0x06B1988E, 32)),
        z3.Implies(ia == bv64(2), load_le(r.mem, inl, 4) == z3.BitVecVal(0x83031B29, 32)),
        z3.Implies(ia == bv64(3), load_le(r.mem, inl, 4) == z3.BitVecVal(0x7920D7B3, 32)),
    )
    return z3.And(
        z3.Implies(
            ik == bv64(0),
            z3.If(
                _BC_PTR_UF(ia) == bv64(0),
                r.regs[0] == _ERR_BOUNDS,
                z3.And(
                    r.regs[0] == _OK,
                    load_le(r.mem, desc + bv64(_UPG_DESC_INPUT_PTR), 8) == _BC_PTR_UF(ia),
                    load_le(r.mem, desc + bv64(_UPG_DESC_INPUT_LEN), 8) == _BC_LEN_UF(ia),
                ),
            ),
        ),
        z3.Implies(
            ik == bv64(1),
            z3.Or(
                r.regs[0] == _ERR_BOUNDS,
                z3.And(
                    r.regs[0] == _OK,
                    load_le(r.mem, desc + bv64(_UPG_DESC_INPUT_PTR), 8) == inl,
                    load_le(r.mem, desc + bv64(_UPG_DESC_INPUT_LEN), 8) == bv64(36),
                ),
            ),
        ),
        z3.Implies(
            ik == bv64(2),
            z3.If(z3.ULT(ia, bv64(4)), sel_ok, r.regs[0] == _ERR_BOUNDS),
        ),
        z3.Implies(z3.UGE(ik, bv64(3)), r.regs[0] == _ERR_INVALID),
    )


# --- 17. mako_upgrade_build_tx_desc ---
def _bdesc_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_upgrade_tx_meta":
        gas = z3.BitVec(f"meta_gas_{st.steps}", 64)
        pm = z3.BitVec(f"meta_pm_{st.steps}", 64)
        clobber_caller_saved(st, f"tm_{st.steps}")
        st.regs[0] = gas
        st.regs[1] = pm
        st.sym_addrs["_gas"] = gas
    elif target == "mako_upgrade_intent_span":
        ptr = z3.BitVec(f"ip_{st.steps}", 64)
        ln = z3.BitVec(f"il_{st.steps}", 64)
        clobber_caller_saved(st, f"is_{st.steps}")
        st.regs[0] = ptr
        st.regs[1] = ln
    elif target == "mako_upgrade_source_hash":
        check_mem_access(st, st.regs[0], 32, True, obs, f"bd_sh_{st.pc:x}")
        clobber_caller_saved(st, f"sh_{st.steps}")
        st.regs[0] = _OK
    elif target == "mako_upgrade_fill_from":
        check_mem_access(st, st.regs[0], 20, True, obs, f"bd_ff_{st.pc:x}")
        res = z3.BitVec(f"ff_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
        clobber_caller_saved(st, f"ff_{st.steps}")
        st.regs[0] = res
    elif target == "mako_upgrade_fill_to":
        check_mem_access(st, st.regs[0], 20, True, obs, f"bd_ft_{st.pc:x}")
        res = z3.BitVec(f"ft_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == bv64(0), res == bv64(1), res == _ERR_INVALID, res == _ERR_BOUNDS)
        )
        clobber_caller_saved(st, f"ft_{st.steps}")
        st.regs[0] = res
    elif target == "mako_upgrade_fill_input":
        check_mem_access(st, st.regs[0], _UPG_DESC_SIZE, True, obs, f"bd_fi_{st.pc:x}")
        res = z3.BitVec(f"fi_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
        clobber_caller_saved(st, f"fi_{st.steps}")
        st.regs[0] = res
    else:
        raise AssertionError(f"unexpected call {target}")


def _bdesc_post(e: SymState, r: SymState) -> z3.BoolRef:
    desc, tid = e.regs[0], e.regs[1]
    gas = r.sym_addrs.get("_gas")
    if gas is None:
        return z3.And(z3.UGE(tid, bv64(22)), r.regs[0] == _ERR_BOUNDS)
    return z3.If(
        z3.UGE(tid, bv64(22)),
        r.regs[0] == _ERR_BOUNDS,
        z3.And(
            z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_INVALID, r.regs[0] == _ERR_BOUNDS),
            load_le(r.mem, desc + bv64(_UPG_DESC_GAS_LIMIT), 8) == gas,
        ),
    )


# --- 18. mako_upgrade_deposit_lengths ---
def _dlen_setup(st: SymState) -> None:
    desc = st.regs[0]
    st.regions.append(MemRegion("desc", desc, bv64(_UPG_DESC_SIZE), writable=False))
    st.path_conds.append(z3.ULE(desc, desc + bv64(_UPG_DESC_SIZE)))


def _dlen_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_rlp_u64_len":
        v = st.regs[0]
        res = _RLP_U64_LEN_UF(v)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(9))))
        clobber_caller_saved(st, f"ru64_{st.steps}")
        st.regs[0] = res
    elif target == "mako_rlp_bytes_len":
        p, ln = st.regs[0], st.regs[1]
        res = _RLP_BYTES_LEN_UF(p, ln)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, ln + bv64(9))))
        clobber_caller_saved(st, f"rbl_{st.steps}")
        st.regs[0] = res
    elif target == "mako_rlp_header_len":
        pl = st.regs[0]
        res = _RLP_HDR_LEN_UF(pl)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(9))))
        clobber_caller_saved(st, f"rhl_{st.steps}")
        st.regs[0] = res
    else:
        raise AssertionError(f"unexpected call {target}")


def _dlen_post(e: SymState, r: SymState) -> z3.BoolRef:
    desc = e.regs[0]
    has_to = load_le(e.mem, desc + bv64(_UPG_DESC_HAS_TO), 4)
    gas = load_le(e.mem, desc + bv64(_UPG_DESC_GAS_LIMIT), 8)
    iptr = load_le(e.mem, desc + bv64(_UPG_DESC_INPUT_PTR), 8)
    ilen = load_le(e.mem, desc + bv64(_UPG_DESC_INPUT_LEN), 8)
    base = z3.If(has_to == z3.BitVecVal(0, 32), bv64(58), bv64(78))
    pl = base + _RLP_U64_LEN_UF(gas) + _RLP_BYTES_LEN_UF(iptr, ilen)
    tot = bv64(1) + _RLP_HDR_LEN_UF(pl) + pl
    return z3.If(
        z3.UGT(ilen, bv64(_MAX_INPUT_LEN)),
        z3.And(r.regs[0] == _ERR_BOUNDS, r.regs[1] == bv64(0)),
        z3.And(
            r.regs[0] == tot,
            r.regs[1] == pl,
            z3.Extract(63, 63, r.regs[0]) == z3.BitVecVal(0, 1),
        ),
    )


# --- 19. mako_upgrade_encode_body_tail ---
def _tail_setup(st: SymState) -> None:
    w, desc = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("w", w, bv64(16), writable=True),
        MemRegion("desc", desc, bv64(_UPG_DESC_SIZE), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(w, w + bv64(16)),
        z3.ULE(desc, desc + bv64(_UPG_DESC_SIZE)),
        _disjoint(w, bv64(16), desc, bv64(_UPG_DESC_SIZE)),
        _disjoint(w, bv64(16), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)),
        _disjoint(
            desc, bv64(_UPG_DESC_SIZE), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)
        ),
    ])


def _w_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_upgrade_deposit_lengths":
        check_mem_access(st, st.regs[0], _UPG_DESC_SIZE, False, obs, f"dl_{st.pc:x}")
        tot = z3.BitVec(f"dl_tot_{st.steps}", 64)
        pl = z3.BitVec(f"dl_pl_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(tot == _ERR_BOUNDS, pl == bv64(0)),
                z3.And(z3.UGE(tot, bv64(1)), z3.ULE(tot, bv64(1 << 22)), z3.ULE(pl, tot)),
            )
        )
        clobber_caller_saved(st, f"dl_{st.steps}")
        st.regs[0] = tot
        st.regs[1] = pl
        return

    if target == "mako_rlp_encode_list_header":
        dst, rem = st.regs[0], st.regs[1]
        obs.append((f"ec_lh_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, dst, rem, True))))
        res = z3.BitVec(f"lh_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.Extract(63, 63, res) == z3.BitVecVal(0, 1), z3.ULE(res, rem)),
                res == _ERR_BOUNDS,
            )
        )
        clobber_caller_saved(st, f"lh_{st.steps}")
        st.regs[0] = res
        return

    if target in (
        "mako_rlp_w_b256",
        "mako_rlp_w_addr",
        "mako_rlp_w_opt_addr",
        "mako_rlp_w_u64",
        "mako_rlp_w_bytes",
        "mako_upgrade_encode_body_tail",
    ):
        check_mem_access(st, st.regs[0], 16, True, obs, f"rw_w_{target}_{st.pc:x}")
        if target == "mako_rlp_w_b256":
            check_mem_access(st, st.regs[1], 32, False, obs, f"rw_b256_{st.pc:x}")
        elif target in ("mako_rlp_w_addr", "mako_rlp_w_opt_addr"):
            check_mem_access(st, st.regs[1], 20, False, obs, f"rw_addr_{st.pc:x}")
        elif target == "mako_upgrade_encode_body_tail":
            check_mem_access(st, st.regs[1], _UPG_DESC_SIZE, False, obs, f"rw_bt_{st.pc:x}")
        res = z3.BitVec(f"rw_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, f"rw_{st.steps}")
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target}")


def _tail_post(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS)


# --- 20. mako_upgrade_encode_deposit_tx ---
def _enc_setup(st: SymState) -> None:
    out, cap, desc = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out", out, cap, writable=True),
        MemRegion("desc", desc, bv64(_UPG_DESC_SIZE), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(out, out + cap),
        z3.ULE(cap, bv64(1 << 24)),
        z3.ULE(desc, desc + bv64(_UPG_DESC_SIZE)),
        _disjoint(out, cap, desc, bv64(_UPG_DESC_SIZE)),
        _disjoint(out, cap, st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)),
        _disjoint(
            desc, bv64(_UPG_DESC_SIZE), st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)
        ),
    ])


def _enc_post(e: SymState, r: SymState) -> z3.BoolRef:
    out, cap = e.regs[0], e.regs[1]
    res = r.regs[0]
    return z3.Or(
        res == _ERR_BOUNDS,
        z3.And(
            z3.Extract(63, 63, res) == z3.BitVecVal(0, 1),
            z3.UGE(res, bv64(1)),
            z3.ULE(res, cap),
            load_le(r.mem, out, 1) == z3.BitVecVal(0x7E, 8),
        ),
    )


# --- 21. mako_upgrade_build_fork_tx ---
def _bfork_setup(st: SymState) -> None:
    out, cap = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, cap, writable=True))
    st.path_conds.extend([
        z3.ULE(out, out + cap),
        z3.ULE(cap, bv64(1 << 24)),
        _disjoint(out, cap, st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit)),
    ])


def _bfork_call(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_upgrade_fork_tx_count":
        uid = st.regs[0]
        cnt = z3.If(
            uid == bv64(0), bv64(6),
            z3.If(uid == bv64(1), bv64(3),
                  z3.If(uid == bv64(2), bv64(8),
                        z3.If(uid == bv64(3), bv64(5), bv64(0)))),
        )
        clobber_caller_saved(st, f"ftc_{st.steps}")
        st.regs[0] = cnt
    elif target == "mako_upgrade_fork_tx_base":
        uid = st.regs[0]
        base = z3.If(
            uid == bv64(0), bv64(0),
            z3.If(uid == bv64(1), bv64(6),
                  z3.If(uid == bv64(2), bv64(9),
                        z3.If(uid == bv64(3), bv64(17), _ERR_INVALID))),
        )
        clobber_caller_saved(st, f"ftb_{st.steps}")
        st.regs[0] = base
    elif target == "mako_upgrade_build_tx_desc":
        desc, tid = st.regs[0], st.regs[1]
        check_mem_access(st, desc, _UPG_DESC_SIZE, True, obs, f"bf_bd_{st.pc:x}")
        obs.append((f"bf_tid_{st.pc:x}", z3.Implies(pcond, z3.ULT(tid, bv64(22)))))
        res = z3.BitVec(f"bd_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
        clobber_caller_saved(st, f"bd_{st.steps}")
        st.regs[0] = res
    elif target == "mako_upgrade_encode_deposit_tx":
        out, cap, desc = st.regs[0], st.regs[1], st.regs[2]
        obs.append((f"bf_out_{st.pc:x}", z3.Implies(pcond, _reg_covers(st, out, cap, True))))
        check_mem_access(st, desc, _UPG_DESC_SIZE, False, obs, f"bf_ed_{st.pc:x}")
        res = z3.BitVec(f"ed_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                res == _ERR_BOUNDS,
                z3.And(z3.Extract(63, 63, res) == z3.BitVecVal(0, 1), z3.ULE(res, cap)),
            )
        )
        clobber_caller_saved(st, f"ed_{st.steps}")
        st.regs[0] = res
    else:
        raise AssertionError(f"unexpected call {target}")


def _bfork_post(e: SymState, r: SymState) -> z3.BoolRef:
    cap, uid, lidx = e.regs[1], e.regs[2], e.regs[3]
    cnt = z3.If(
        uid == bv64(0), bv64(6),
        z3.If(uid == bv64(1), bv64(3),
              z3.If(uid == bv64(2), bv64(8),
                    z3.If(uid == bv64(3), bv64(5), bv64(0)))),
    )
    res = r.regs[0]
    return z3.If(
        z3.UGE(lidx, cnt),
        res == _ERR_BOUNDS,
        z3.Or(
            res == _ERR_INVALID,
            res == _ERR_BOUNDS,
            z3.And(z3.Extract(63, 63, res) == z3.BitVecVal(0, 1), z3.ULE(res, cap)),
        ),
    )


for _spec in (
    ProofSpec(
        name="mako_rollup_is_first_fork_block",
        setup=_iffb_setup,
        postcond=_iffb_post,
        call_handler=_iffb_call,
    ),
    ProofSpec(
        name="mako_upgrade_activation_mask",
        setup=_mask_setup,
        postcond=_mask_post,
        call_handler=_mask_call,
    ),
    ProofSpec(name="mako_upgrade_activation_tx_count", postcond=_act_cnt_post),
    ProofSpec(name="mako_upgrade_fork_tx_count", postcond=_ftc_post),
    ProofSpec(name="mako_upgrade_fork_tx_base", postcond=_ftb_post),
    ProofSpec(
        name="mako_upgrade_source_hash",
        setup=_sh_setup,
        postcond=_sh_post,
        call_handler=_sh_call,
    ),
    ProofSpec(
        name="mako_upgrade_calldata_upgrade_to",
        setup=_uto_setup,
        postcond=_uto_post,
    ),
    ProofSpec(name="mako_upgrade_bytecode_span", postcond=_bc_post),
    ProofSpec(name="mako_upgrade_intent_span_lo", postcond=_make_intent_post(0, 11)),
    ProofSpec(name="mako_upgrade_intent_span_hi", postcond=_make_intent_post(11, 22)),
    ProofSpec(
        name="mako_upgrade_intent_span",
        postcond=_ispan_post,
        call_handler=_ispan_call,
    ),
    ProofSpec(
        name="mako_upgrade_extra_addr_lo",
        setup=_ea_setup,
        postcond=_make_ea_part_post(0, 5),
    ),
    ProofSpec(
        name="mako_upgrade_extra_addr_hi",
        setup=_ea_setup,
        postcond=_make_ea_part_post(5, 10),
    ),
    ProofSpec(
        name="mako_upgrade_extra_addr",
        setup=_ea_setup,
        postcond=_ea_disp_post,
        call_handler=_ea_disp_call,
    ),
    ProofSpec(name="mako_upgrade_tx_meta_0", postcond=_make_meta_part_post(0, 8)),
    ProofSpec(name="mako_upgrade_tx_meta_1", postcond=_make_meta_part_post(8, 15)),
    ProofSpec(name="mako_upgrade_tx_meta_2", postcond=_make_meta_part_post(15, 22)),
    ProofSpec(
        name="mako_upgrade_tx_meta",
        postcond=_meta_disp_post,
        call_handler=_meta_disp_call,
    ),
    ProofSpec(
        name="mako_upgrade_fill_from",
        setup=_ffrom_setup,
        postcond=_ffrom_post,
        call_handler=_ffrom_call,
    ),
    ProofSpec(
        name="mako_upgrade_fill_to",
        setup=_ffrom_setup,
        postcond=_fto_post,
        call_handler=_fto_call,
    ),
    ProofSpec(
        name="mako_upgrade_fill_input",
        setup=_fin_setup,
        postcond=_fin_post,
        call_handler=_fin_call,
    ),
    ProofSpec(
        name="mako_upgrade_build_tx_desc",
        setup=_fin_setup,
        postcond=_bdesc_post,
        call_handler=_bdesc_call,
    ),
    ProofSpec(
        name="mako_upgrade_deposit_lengths",
        setup=_dlen_setup,
        postcond=_dlen_post,
        call_handler=_dlen_call,
    ),
    ProofSpec(
        name="mako_upgrade_encode_body_tail",
        setup=_tail_setup,
        postcond=_tail_post,
        call_handler=_w_call,
    ),
    ProofSpec(
        name="mako_upgrade_encode_deposit_tx",
        setup=_enc_setup,
        postcond=_enc_post,
        call_handler=_w_call,
    ),
    ProofSpec(
        name="mako_upgrade_build_fork_tx",
        setup=_bfork_setup,
        postcond=_bfork_post,
        call_handler=_bfork_call,
    ),
):
    register_spec(_spec)
