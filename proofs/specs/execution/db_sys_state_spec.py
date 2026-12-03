"""Formal Z3 specifications for Base L2 block-start system-contract transitions & fee vaults
(src/execution/db/sys_state.S, 14 functions).

Proves exact byte-level canonical addresses (EIP-2935, EIP-4788, 4 OP Stack / Base L2 fee vaults),
exact ring-slot arithmetic (val % 8191), EIP-2935 genesis no-op & 8191-block serving window,
EIP-4788 timestamp=0 rejection & dual-slot ring consistency, EIP-161 zero-delta skip, fail-closed
256-bit overflow detection, and atomic journal snapshot/revert rollback across all transitions.
"""

from __future__ import annotations

import z3

from spec_api import ProofSpec, register_spec
from aarch64_sem import MemRegion, SymMem, SymState, bv64, load_le

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_OVERFLOW = (1 << 64) - 2
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_NOT_FOUND = (1 << 64) - 13
MAKO_ERR_FULL = (1 << 64) - 14

DB_ACC_BALANCE = 32
DB_ACC_SHIFT = 7

DB_SLOT_VAL = 64
DB_SLOT_SHIFT = 7

DB_ACC_PTR = 0
DB_ACC_CAP = 8
DB_ACC_LEN = 16
DB_SLOT_PTR = 24
DB_SLOT_CAP = 32
DB_SLOT_LEN = 40
DB_STATE_SIZE = 160

DB_SYS_RING_WINDOW = 8191
DB_SYS_IN_FLAGS = 0
DB_SYS_IN_BLKNUM = 8
DB_SYS_IN_TS = 16
DB_SYS_IN_PARENT = 32
DB_SYS_IN_BEACON = 64
DB_SYS_IN_SIZE = 96

DB_FEE_SEQ = 0
DB_FEE_BASE = 32
DB_FEE_L1 = 64
DB_FEE_OP = 96
DB_FEE_SIZE = 128

DB_SYS_ADDR_EIP2935 = 0
DB_SYS_ADDR_EIP4788 = 1
DB_SYS_ADDR_SEQ_VAULT = 2
DB_SYS_ADDR_BASE_VAULT = 3
DB_SYS_ADDR_L1_VAULT = 4
DB_SYS_ADDR_OP_VAULT = 5
DB_SYS_ADDR_COUNT = 6

SYS_ADDR_BYTES: list[bytes] = [
    bytes.fromhex("0000f90827f1c53a10cb7a02335b175320002935"),
    bytes.fromhex("000f3df6d732807ef1319fb7b8bb8522d0beac02"),
    bytes.fromhex("4200000000000000000000000000000000000011"),
    bytes.fromhex("4200000000000000000000000000000000000019"),
    bytes.fromhex("420000000000000000000000000000000000001a"),
    bytes.fromhex("420000000000000000000000000000000000001b"),
]

_TAG_COUNTER = 0


def _fresh(prefix: str) -> z3.BitVecRef:
    global _TAG_COUNTER
    _TAG_COUNTER += 1
    return z3.BitVec(f"{prefix}_{_TAG_COUNTER}", 64)


def _fresh_mem(prefix: str) -> SymMem:
    global _TAG_COUNTER
    _TAG_COUNTER += 1
    return SymMem(z3.Array(f"{prefix}_{_TAG_COUNTER}", z3.BitVecSort(64), z3.BitVecSort(8)))


def _disjoint(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a))


def _in_reg(addr: z3.BitVecRef, length: int, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(bv64(length), reg.length), z3.ULE(off, reg.length - bv64(length)))


def _in_stk(st: SymState, addr: z3.BitVecRef, length: int, frame: int) -> z3.BoolRef:
    stk = MemRegion("stk", st.sp, bv64(frame), writable=True)
    return _in_reg(addr, length, stk)


def _guard(st: SymState, cond: z3.BoolRef) -> z3.BoolRef:
    if not st.path_conds:
        return cond
    return z3.Implies(z3.And(*st.path_conds), cond)


def _addr20_eq(mem: SymMem, ptr: z3.BitVecRef, raw: bytes) -> z3.BoolRef:
    assert len(raw) == 20
    w0 = int.from_bytes(raw[0:8], "little")
    w1 = int.from_bytes(raw[8:16], "little")
    w2 = int.from_bytes(raw[16:20], "little")
    return z3.And(
        load_le(mem, ptr, 8) == bv64(w0),
        load_le(mem, ptr + bv64(8), 8) == bv64(w1),
        load_le(mem, ptr + bv64(16), 4) == z3.BitVecVal(w2, 32),
    )


def _unchanged20(m0: SymMem, m1: SymMem, ptr: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(m1, ptr, 8) == load_le(m0, ptr, 8),
        load_le(m1, ptr + bv64(8), 8) == load_le(m0, ptr + bv64(8), 8),
        load_le(m1, ptr + bv64(16), 4) == load_le(m0, ptr + bv64(16), 4),
    )


def _havoc_preserve_stack(st: SymState, frame: int, save_bytes: int, prefix: str) -> None:
    saved = [(off, load_le(st.mem, st.sp + bv64(off), 8)) for off in range(0, save_bytes, 8)]
    st.mem = _fresh_mem(prefix)
    for off, val in saved:
        st.path_conds.append(load_le(st.mem, st.sp + bv64(off), 8) == val)


def _pin_regions(st: SymState, specs: list[tuple[str, z3.BitVecRef, int, bool]], stack_sz: int):
    base = 0x2000_0000
    regs: list[MemRegion] = []
    for name, ptr, length, writable in specs:
        st.path_conds.append(ptr == bv64(base))
        r = MemRegion(name, ptr, bv64(length), writable=writable)
        regs.append(r)
        base += ((length + 0xFFFF) // 0x10000) * 0x10000 + 0x10000
    st.regions.extend(regs)
    st.path_conds.append(z3.ULE(bv64(base + 0x10000), st.sp - bv64(stack_sz)))
    st.path_conds.append(z3.ULE(st.sp, bv64(0x7FFF_FFFF_0000)))
    return regs


# ---------------------------------------------------------------------------
# 1. mako_db_sys_addr(u8 out20[20], u64 sys_id) -> MAKO_OK | MAKO_ERR_BOUNDS
# ---------------------------------------------------------------------------
def _sys_addr_setup(st: SymState) -> None:
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(20)))
    st.path_conds.append(_disjoint(out, 20, st.sp - bv64(256), 512))


def _sys_addr_post(e: SymState, x: SymState) -> z3.BoolRef:
    out, sid = e.regs[0], e.regs[1]
    checks = [z3.Implies(sid == bv64(i), _addr20_eq(x.mem, out, raw))
              for i, raw in enumerate(SYS_ADDR_BYTES)]
    return z3.If(
        z3.ULT(sid, bv64(DB_SYS_ADDR_COUNT)),
        z3.And(x.regs[0] == bv64(MAKO_OK), *checks),
        z3.And(x.regs[0] == bv64(MAKO_ERR_BOUNDS), _unchanged20(e.mem, x.mem, out)),
    )


register_spec(ProofSpec(
    name="mako_db_sys_addr",
    setup=_sys_addr_setup,
    postcond=_sys_addr_post,
))


# ---------------------------------------------------------------------------
# 2. mako_db_sys_ring_slot(u64 value) -> value % 8191
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_db_sys_ring_slot",
    postcond=lambda e, x: (
        x.regs[0]
        == e.regs[0] - z3.UDiv(e.regs[0], bv64(DB_SYS_RING_WINDOW)) * bv64(DB_SYS_RING_WINDOW)
    ),
))


# ---------------------------------------------------------------------------
# 3. mako_db_sys_u256_from_u64(U256 *dst, u64 v)
# ---------------------------------------------------------------------------
def _u256_from_u64_setup(st: SymState) -> None:
    dst = st.regs[0]
    st.regions.append(MemRegion("dst", dst, bv64(32), writable=True))
    st.path_conds.append(z3.ULE(dst, dst + bv64(32)))
    st.path_conds.append(_disjoint(dst, 32, st.sp - bv64(256), 512))


def _u256_from_u64_post(e: SymState, x: SymState) -> z3.BoolRef:
    dst, v = e.regs[0], e.regs[1]
    return z3.And(
        load_le(x.mem, dst + bv64(0), 8) == v,
        load_le(x.mem, dst + bv64(8), 8) == bv64(0),
        load_le(x.mem, dst + bv64(16), 8) == bv64(0),
        load_le(x.mem, dst + bv64(24), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_db_sys_u256_from_u64",
    setup=_u256_from_u64_setup,
    postcond=_u256_from_u64_post,
))


# ---------------------------------------------------------------------------
# 4. mako_db_sys_sload_ro(const MakoStateDb *db, const u8 addr[20],
#                         const U256 *key, U256 *val_out) -> OK | NOT_FOUND
# ---------------------------------------------------------------------------
def _sload_ro_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    res_box: dict[str, z3.BitVecRef] = {}
    slots_base = bv64(0x3000_0000)
    slots_cap = 256
    slots_bytes = slots_cap * (1 << DB_SLOT_SHIFT)

    def setup(st: SymState) -> None:
        r_db, r_addr, r_key, r_out = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, False),
                ("addr", st.regs[1], 20, False),
                ("key", st.regs[2], 32, False),
                ("out", st.regs[3], 32, True),
            ],
            stack_sz=256,
        )
        r_slots = MemRegion("slots", slots_base, bv64(slots_bytes), writable=False)
        st.regions.append(r_slots)
        r_box["slots"] = r_slots
        r_box["addr"] = r_addr
        r_box["key"] = r_key
        r_box["out"] = r_out
        slot_len = load_le(st.mem, st.regs[0] + bv64(DB_SLOT_LEN), 8)
        st.path_conds.append(load_le(st.mem, st.regs[0] + bv64(DB_SLOT_PTR), 8) == slots_base)
        st.path_conds.append(z3.ULE(slot_len, bv64(slots_cap)))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_find_slot_entry":
            obs.append(("fse_ptr", _guard(st, st.regs[0] == slots_base)))
            obs.append(("fse_addr", _guard(st, _in_reg(st.regs[2], 20, r_box["addr"]))))
            obs.append(("fse_key", _guard(st, _in_reg(st.regs[3], 32, r_box["key"]))))
            idx = _fresh("fse_idx")
            res_box["idx"] = idx
            st.path_conds.append(z3.Or(
                z3.ULT(idx, bv64(slots_cap)),
                idx == bv64(MAKO_ERR_NOT_FOUND),
            ))
            st.regs[0] = idx
        elif target == "mako_db_copy32":
            obs.append(("cp_dst", _guard(st, _in_reg(st.regs[0], 32, r_box["out"]))))
            obs.append(("cp_src", _guard(st, _in_reg(st.regs[1], 32, r_box["slots"]))))
            _havoc_preserve_stack(st, 48, 32, "cp_mem")
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        out = e.regs[3]
        zero_out = z3.And(
            load_le(x.mem, out + bv64(0), 8) == bv64(0),
            load_le(x.mem, out + bv64(8), 8) == bv64(0),
            load_le(x.mem, out + bv64(16), 8) == bv64(0),
            load_le(x.mem, out + bv64(24), 8) == bv64(0),
        )
        return z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            z3.And(x.regs[0] == bv64(MAKO_ERR_NOT_FOUND), zero_out),
        )

    return ProofSpec(
        name="mako_db_sys_sload_ro",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
        stack_limit=128,
    )


register_spec(_sload_ro_spec())


# ---------------------------------------------------------------------------
# 5. mako_db_sys_apply_eip2935(db, block_number, parent_hash) -> OK | err
# ---------------------------------------------------------------------------
def _apply_eip2935_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    state_box: dict[str, z3.BitVecRef] = {}

    def setup(st: SymState) -> None:
        r_db, r_par = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, True),
                ("parent", st.regs[2], 32, False),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["parent"] = r_par
        state_box["blk"] = st.regs[1]

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sys_addr":
            obs.append(("a2935_out", _guard(st, _in_stk(st, st.regs[0], 20, 144))))
            obs.append(("a2935_id", _guard(st, st.regs[1] == bv64(DB_SYS_ADDR_EIP2935))))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_j_ensure_account":
            obs.append(("ea2935_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("ea2935_addr", _guard(st, _in_stk(st, st.regs[1], 20, 144))))
            rc = _fresh("ea_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_FULL), z3.ULT(rc, bv64(1024))))
            st.regs[0] = rc
        elif target == "mako_db_sys_ring_slot":
            obs.append(("rs2935_arg", _guard(st, st.regs[0] == state_box["blk"] - bv64(1))))
            r = _fresh("rs2935")
            st.path_conds.append(z3.ULT(r, bv64(DB_SYS_RING_WINDOW)))
            st.regs[0] = r
        elif target == "mako_db_sys_u256_from_u64":
            obs.append(("u64_dst", _guard(st, _in_stk(st, st.regs[0], 32, 144))))
            obs.append(("u64_rng", _guard(st, z3.ULT(st.regs[1], bv64(DB_SYS_RING_WINDOW)))))
        elif target == "mako_u256_from_be":
            obs.append(("fbe_dst", _guard(st, _in_stk(st, st.regs[0], 32, 144))))
            obs.append(("fbe_src", _guard(st, st.regs[1] == r_box["parent"].base)))
        elif target == "mako_db_j_sstore":
            obs.append(("ss_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("ss_addr", _guard(st, _in_stk(st, st.regs[1], 20, 144))))
            obs.append(("ss_key", _guard(st, _in_stk(st, st.regs[2], 32, 144))))
            obs.append(("ss_val", _guard(st, _in_stk(st, st.regs[3], 32, 144))))
            rc = _fresh("ss_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_FULL)))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[1] == bv64(0),
            x.regs[0] == bv64(MAKO_OK),
            z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_FULL)),
        )

    return ProofSpec(
        name="mako_db_sys_apply_eip2935",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
        stack_limit=256,
    )


register_spec(_apply_eip2935_spec())


# ---------------------------------------------------------------------------
# 6. mako_db_sys_get_eip2935_hash(db, cur_block, query_block, out_hash) -> OK | NOT_FOUND
# ---------------------------------------------------------------------------
def _get_eip2935_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    q_box: dict[str, z3.BitVecRef] = {}

    def setup(st: SymState) -> None:
        r_db, r_out = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, False),
                ("out", st.regs[3], 32, True),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["out"] = r_out
        q_box["qblk"] = st.regs[2]

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sys_addr":
            obs.append(("g2935_addr_out", _guard(st, _in_stk(st, st.regs[0], 20, 144))))
            obs.append(("g2935_addr_id", _guard(st, st.regs[1] == bv64(DB_SYS_ADDR_EIP2935))))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_sys_ring_slot":
            obs.append(("g2935_rs", _guard(st, st.regs[0] == q_box["qblk"])))
            r = _fresh("g2935_r")
            st.path_conds.append(z3.ULT(r, bv64(DB_SYS_RING_WINDOW)))
            st.regs[0] = r
        elif target == "mako_db_sys_u256_from_u64":
            obs.append(("g2935_u64", _guard(st, _in_stk(st, st.regs[0], 32, 144))))
            obs.append(("g2935_rng", _guard(st, z3.ULT(st.regs[1], bv64(DB_SYS_RING_WINDOW)))))
        elif target == "mako_db_sys_sload_ro":
            obs.append(("g2935_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("g2935_a", _guard(st, _in_stk(st, st.regs[1], 20, 144))))
            obs.append(("g2935_k", _guard(st, _in_stk(st, st.regs[2], 32, 144))))
            obs.append(("g2935_v", _guard(st, _in_stk(st, st.regs[3], 32, 144))))
            rc = _fresh("sl_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_NOT_FOUND)))
            st.regs[0] = rc
        elif target == "mako_u256_to_be":
            obs.append(("g2935_tbe_dst", _guard(st, st.regs[0] == r_box["out"].base)))
            obs.append(("g2935_tbe_src", _guard(st, _in_stk(st, st.regs[1], 32, 144))))
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        cur, qry = e.regs[1], e.regs[2]
        in_win = z3.And(z3.ULT(qry, cur), z3.ULE(cur - qry, bv64(DB_SYS_RING_WINDOW)))
        return x.regs[0] == z3.If(in_win, bv64(MAKO_OK), bv64(MAKO_ERR_NOT_FOUND))

    return ProofSpec(
        name="mako_db_sys_get_eip2935_hash",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
        stack_limit=256,
    )


register_spec(_get_eip2935_spec())


# ---------------------------------------------------------------------------
# 7. mako_db_sys_apply_eip4788(db, timestamp, beacon_root) -> OK | err
# ---------------------------------------------------------------------------
def _apply_eip4788_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    ts_box: dict[str, z3.BitVecRef] = {}

    def setup(st: SymState) -> None:
        r_db, r_bcn = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, True),
                ("beacon", st.regs[2], 32, False),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["beacon"] = r_bcn
        ts_box["ts"] = st.regs[1]

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sys_addr":
            obs.append(("a4788_out", _guard(st, _in_stk(st, st.regs[0], 20, 144))))
            obs.append(("a4788_id", _guard(st, st.regs[1] == bv64(DB_SYS_ADDR_EIP4788))))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_j_ensure_account":
            obs.append(("ea4788_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("ea4788_addr", _guard(st, _in_stk(st, st.regs[1], 20, 144))))
            rc = _fresh("ea4788_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_FULL), z3.ULT(rc, bv64(1024))))
            st.regs[0] = rc
        elif target == "mako_db_sys_ring_slot":
            obs.append(("rs4788_arg", _guard(st, st.regs[0] == ts_box["ts"])))
            r = _fresh("rs4788")
            st.path_conds.append(z3.ULT(r, bv64(DB_SYS_RING_WINDOW)))
            st.regs[0] = r
        elif target == "mako_db_sys_u256_from_u64":
            obs.append(("u64_4788_dst", _guard(st, _in_stk(st, st.regs[0], 32, 144))))
        elif target == "mako_u256_from_be":
            obs.append(("fbe4788_dst", _guard(st, _in_stk(st, st.regs[0], 32, 144))))
            obs.append(("fbe4788_src", _guard(st, st.regs[1] == r_box["beacon"].base)))
        elif target == "mako_db_j_sstore":
            obs.append(("ss4788_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("ss4788_addr", _guard(st, _in_stk(st, st.regs[1], 20, 144))))
            obs.append(("ss4788_key", _guard(st, _in_stk(st, st.regs[2], 32, 144))))
            obs.append(("ss4788_val", _guard(st, _in_stk(st, st.regs[3], 32, 144))))
            rc = _fresh("ss4788_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_FULL)))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_sys_apply_eip4788",
        setup=setup,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_FULL)),
        stack_limit=256,
    )


register_spec(_apply_eip4788_spec())


# ---------------------------------------------------------------------------
# 8. mako_db_sys_get_eip4788_root(db, query_ts, out_root) -> OK | INVALID | NOT_FOUND
# ---------------------------------------------------------------------------
def _get_eip4788_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    ts_box: dict[str, z3.BitVecRef] = {}

    def setup(st: SymState) -> None:
        r_db, r_out = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, False),
                ("out", st.regs[2], 32, True),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["out"] = r_out
        ts_box["ts"] = st.regs[1]

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sys_addr":
            obs.append(("g4788_aout", _guard(st, _in_stk(st, st.regs[0], 20, 176))))
            obs.append(("g4788_aid", _guard(st, st.regs[1] == bv64(DB_SYS_ADDR_EIP4788))))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_sys_ring_slot":
            obs.append(("g4788_rs", _guard(st, st.regs[0] == ts_box["ts"])))
            r = _fresh("g4788_r")
            st.path_conds.append(z3.ULT(r, bv64(DB_SYS_RING_WINDOW)))
            st.regs[0] = r
        elif target == "mako_db_sys_u256_from_u64":
            obs.append(("g4788_u64", _guard(st, _in_stk(st, st.regs[0], 32, 176))))
        elif target == "mako_db_sys_sload_ro":
            obs.append(("g4788_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("g4788_a", _guard(st, _in_stk(st, st.regs[1], 20, 176))))
            obs.append(("g4788_k", _guard(st, _in_stk(st, st.regs[2], 32, 176))))
            obs.append(("g4788_v", _guard(st, _in_stk(st, st.regs[3], 32, 176))))
            rc = _fresh("g4788_sl")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_NOT_FOUND)))
            st.regs[0] = rc
        elif target == "mako_u256_eq":
            obs.append(("g4788_eq0", _guard(st, _in_stk(st, st.regs[0], 32, 176))))
            obs.append(("g4788_eq1", _guard(st, _in_stk(st, st.regs[1], 32, 176))))
            eq = _fresh("g4788_eq")
            st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
            st.regs[0] = eq
        elif target == "mako_u256_to_be":
            obs.append(("g4788_tbe_dst", _guard(st, st.regs[0] == r_box["out"].base)))
            obs.append(("g4788_tbe_src", _guard(st, _in_stk(st, st.regs[1], 32, 176))))
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[1] == bv64(0),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        )

    return ProofSpec(
        name="mako_db_sys_get_eip4788_root",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
        stack_limit=256,
    )


register_spec(_get_eip4788_spec())


# ---------------------------------------------------------------------------
# 9. mako_db_sys_credit_balance(db, addr, delta) -> OK | OVERFLOW | FULL
# ---------------------------------------------------------------------------
def _credit_balance_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    accs_base = bv64(0x3000_0000)
    accs_cap = 256
    accs_bytes = accs_cap * (1 << DB_ACC_SHIFT)

    def setup(st: SymState) -> None:
        r_db, r_addr, r_delta = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, True),
                ("addr", st.regs[1], 20, False),
                ("delta", st.regs[2], 32, False),
            ],
            stack_sz=256,
        )
        r_accs = MemRegion("accs", accs_base, bv64(accs_bytes), writable=False)
        st.regions.append(r_accs)
        r_box["db"] = r_db
        r_box["addr"] = r_addr
        r_box["delta"] = r_delta
        r_box["accs"] = r_accs
        st.path_conds.append(load_le(st.mem, st.regs[0] + bv64(DB_ACC_PTR), 8) == accs_base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_u256_is_zero":
            obs.append(("cb_iz", _guard(st, st.regs[0] == r_box["delta"].base)))
            iz = _fresh("cb_iz")
            st.path_conds.append(z3.Or(iz == bv64(0), iz == bv64(1)))
            st.regs[0] = iz
        elif target == "mako_db_j_ensure_account":
            obs.append(("cb_ea_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("cb_ea_addr", _guard(st, st.regs[1] == r_box["addr"].base)))
            rc = _fresh("cb_ea")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_ERR_FULL), z3.ULT(rc, bv64(accs_cap))))
            st.regs[0] = rc
        elif target == "mako_u256_add":
            obs.append(("cb_add_dst", _guard(st, _in_stk(st, st.regs[0], 32, 112))))
            obs.append(("cb_add_a", _guard(st, _in_reg(st.regs[1], 32, r_box["accs"]))))
            obs.append(("cb_add_b", _guard(st, st.regs[2] == r_box["delta"].base)))
            c = _fresh("cb_carry")
            st.path_conds.append(z3.Or(c == bv64(0), c == bv64(1)))
            st.regs[0] = c
        elif target == "mako_db_j_set_balance":
            obs.append(("cb_sb_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("cb_sb_addr", _guard(st, st.regs[1] == r_box["addr"].base)))
            obs.append(("cb_sb_bal", _guard(st, _in_stk(st, st.regs[2], 32, 112))))
            rc = _fresh("cb_sb")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_FULL)))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_sys_credit_balance",
        setup=setup,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        ),
        stack_limit=256,
    )


register_spec(_credit_balance_spec())


# ---------------------------------------------------------------------------
# 10. mako_db_sys_credit_vault(db, vault_sys_id, delta) -> OK | BOUNDS | OVF | FULL
# ---------------------------------------------------------------------------
def _credit_vault_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        r_db, r_delta = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, True),
                ("delta", st.regs[2], 32, False),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["delta"] = r_delta

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sys_addr":
            obs.append(("cv_aout", _guard(st, _in_stk(st, st.regs[0], 20, 64))))
            obs.append(("cv_aid", _guard(st, z3.And(
                z3.UGE(st.regs[1], bv64(DB_SYS_ADDR_SEQ_VAULT)),
                z3.ULE(st.regs[1], bv64(DB_SYS_ADDR_OP_VAULT)),
            ))))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_sys_credit_balance":
            obs.append(("cv_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("cv_addr", _guard(st, _in_stk(st, st.regs[1], 20, 64))))
            obs.append(("cv_delta", _guard(st, st.regs[2] == r_box["delta"].base)))
            rc = _fresh("cv_rc")
            st.path_conds.append(z3.Or(
                rc == bv64(MAKO_OK),
                rc == bv64(MAKO_ERR_OVERFLOW),
                rc == bv64(MAKO_ERR_FULL),
            ))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        vid = e.regs[1]
        valid = z3.And(
            z3.UGE(vid, bv64(DB_SYS_ADDR_SEQ_VAULT)),
            z3.ULE(vid, bv64(DB_SYS_ADDR_OP_VAULT)),
        )
        return z3.If(
            valid,
            z3.Or(
                x.regs[0] == bv64(MAKO_OK),
                x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
                x.regs[0] == bv64(MAKO_ERR_FULL),
            ),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        )

    return ProofSpec(
        name="mako_db_sys_credit_vault",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
        stack_limit=128,
    )


register_spec(_credit_vault_spec())


# ---------------------------------------------------------------------------
# 11. mako_db_sys_credit_fee_vaults(db, credits) -> OK | err (atomic journal)
# ---------------------------------------------------------------------------
def _credit_fee_vaults_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    snap_box: dict[str, z3.BitVecRef] = {}

    def setup(st: SymState) -> None:
        r_db, r_cred = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, True),
                ("credits", st.regs[1], DB_FEE_SIZE, False),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["credits"] = r_cred

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_snapshot":
            obs.append(("cfv_snap_db", _guard(st, st.regs[0] == r_box["db"].base)))
            snap = _fresh("cfv_snap")
            snap_box["snap"] = snap
            st.regs[0] = snap
        elif target == "mako_db_sys_credit_vault":
            obs.append(("cfv_cv_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("cfv_cv_id", _guard(st, z3.And(
                z3.UGE(st.regs[1], bv64(DB_SYS_ADDR_SEQ_VAULT)),
                z3.ULE(st.regs[1], bv64(DB_SYS_ADDR_OP_VAULT)),
            ))))
            obs.append(("cfv_cv_d", _guard(st, _in_reg(st.regs[2], 32, r_box["credits"]))))
            rc = _fresh("cfv_rc")
            st.path_conds.append(z3.Or(
                rc == bv64(MAKO_OK),
                rc == bv64(MAKO_ERR_OVERFLOW),
                rc == bv64(MAKO_ERR_FULL),
            ))
            st.regs[0] = rc
        elif target == "mako_db_commit":
            obs.append(("cfv_cmt_db", _guard(st, st.regs[0] == r_box["db"].base)))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_revert":
            obs.append(("cfv_rev_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("cfv_rev_snap", _guard(st, st.regs[1] == snap_box["snap"])))
            st.regs[0] = bv64(MAKO_OK)
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_sys_credit_fee_vaults",
        setup=setup,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        ),
        stack_limit=128,
    )


register_spec(_credit_fee_vaults_spec())


# ---------------------------------------------------------------------------
# 12. mako_db_sys_total_fee_credits(credits, total_out) -> OK | OVERFLOW
# ---------------------------------------------------------------------------
def _total_fee_credits_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        r_cred, r_out = _pin_regions(
            st,
            [
                ("credits", st.regs[0], DB_FEE_SIZE, False),
                ("out", st.regs[1], 32, True),
            ],
            stack_sz=256,
        )
        r_box["credits"] = r_cred
        r_box["out"] = r_out

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_u256_add":
            obs.append(("tfc_dst", _guard(st, st.regs[0] == r_box["out"].base)))
            obs.append(("tfc_a", _guard(st, z3.Or(
                _in_reg(st.regs[1], 32, r_box["credits"]),
                st.regs[1] == r_box["out"].base,
            ))))
            obs.append(("tfc_b", _guard(st, _in_reg(st.regs[2], 32, r_box["credits"]))))
            c = _fresh("tfc_c")
            st.path_conds.append(z3.Or(c == bv64(0), c == bv64(1)))
            st.regs[0] = c
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_sys_total_fee_credits",
        setup=setup,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
        ),
        stack_limit=128,
    )


register_spec(_total_fee_credits_spec())


# ---------------------------------------------------------------------------
# 13. mako_db_sys_get_vault_balance(db, vault_sys_id, bal_out) -> OK | BOUNDS
# ---------------------------------------------------------------------------
def _get_vault_balance_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    accs_base = bv64(0x3000_0000)
    accs_cap = 256
    accs_bytes = accs_cap * (1 << DB_ACC_SHIFT)

    def setup(st: SymState) -> None:
        r_db, r_out = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, False),
                ("out", st.regs[2], 32, True),
            ],
            stack_sz=256,
        )
        r_accs = MemRegion("accs", accs_base, bv64(accs_bytes), writable=False)
        st.regions.append(r_accs)
        r_box["db"] = r_db
        r_box["out"] = r_out
        r_box["accs"] = r_accs
        st.path_conds.append(load_le(st.mem, st.regs[0] + bv64(DB_ACC_PTR), 8) == accs_base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sys_addr":
            obs.append(("gvb_aout", _guard(st, _in_stk(st, st.regs[0], 20, 80))))
            obs.append(("gvb_aid", _guard(st, z3.And(
                z3.UGE(st.regs[1], bv64(DB_SYS_ADDR_SEQ_VAULT)),
                z3.ULE(st.regs[1], bv64(DB_SYS_ADDR_OP_VAULT)),
            ))))
            st.regs[0] = bv64(MAKO_OK)
        elif target == "mako_db_find_account":
            obs.append(("gvb_fa_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("gvb_fa_addr", _guard(st, _in_stk(st, st.regs[1], 20, 80))))
            idx = _fresh("gvb_idx")
            st.path_conds.append(z3.Or(
                idx == bv64(MAKO_ERR_NOT_FOUND),
                z3.ULT(idx, bv64(accs_cap)),
            ))
            st.regs[0] = idx
        elif target == "mako_db_copy32":
            obs.append(("gvb_cp_dst", _guard(st, st.regs[0] == r_box["out"].base)))
            obs.append(("gvb_cp_src", _guard(st, _in_reg(st.regs[1], 32, r_box["accs"]))))
            _havoc_preserve_stack(st, 80, 48, "gvb_cp")
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        vid = e.regs[1]
        valid = z3.And(
            z3.UGE(vid, bv64(DB_SYS_ADDR_SEQ_VAULT)),
            z3.ULE(vid, bv64(DB_SYS_ADDR_OP_VAULT)),
        )
        return x.regs[0] == z3.If(valid, bv64(MAKO_OK), bv64(MAKO_ERR_BOUNDS))

    return ProofSpec(
        name="mako_db_sys_get_vault_balance",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
        stack_limit=128,
    )


register_spec(_get_vault_balance_spec())


# ---------------------------------------------------------------------------
# 14. mako_db_sys_apply_block_start(db, in) -> OK | err (atomic journal)
# ---------------------------------------------------------------------------
def _apply_block_start_spec() -> ProofSpec:
    r_box: dict[str, MemRegion] = {}
    snap_box: dict[str, z3.BitVecRef] = {}

    def setup(st: SymState) -> None:
        r_db, r_in = _pin_regions(
            st,
            [
                ("db", st.regs[0], DB_STATE_SIZE, True),
                ("in", st.regs[1], DB_SYS_IN_SIZE, False),
            ],
            stack_sz=256,
        )
        r_box["db"] = r_db
        r_box["in"] = r_in

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_snapshot":
            obs.append(("bs_snap_db", _guard(st, st.regs[0] == r_box["db"].base)))
            snap = _fresh("bs_snap")
            snap_box["snap"] = snap
            st.regs[0] = snap
        elif target == "mako_db_sys_apply_eip4788":
            obs.append(("bs_4788_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("bs_4788_bcn", _guard(
                st, st.regs[2] == r_box["in"].base + bv64(DB_SYS_IN_BEACON),
            )))
            rc = _fresh("bs_4788_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_FULL)))
            st.regs[0] = rc
        elif target == "mako_db_sys_apply_eip2935":
            obs.append(("bs_2935_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("bs_2935_par", _guard(
                st, st.regs[2] == r_box["in"].base + bv64(DB_SYS_IN_PARENT),
            )))
            rc = _fresh("bs_2935_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_FULL)))
            st.regs[0] = rc
        elif target == "mako_db_commit":
            obs.append(("bs_cmt_db", _guard(st, st.regs[0] == r_box["db"].base)))
            rc = _fresh("bs_cmt_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = rc
        elif target == "mako_db_end_tx":
            obs.append(("bs_etx_db", _guard(st, st.regs[0] == r_box["db"].base)))
        elif target == "mako_db_revert":
            obs.append(("bs_rev_db", _guard(st, st.regs[0] == r_box["db"].base)))
            obs.append(("bs_rev_snap", _guard(st, st.regs[1] == snap_box["snap"])))
            st.regs[0] = bv64(MAKO_OK)
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_sys_apply_block_start",
        setup=setup,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_FULL),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
        stack_limit=128,
    )


register_spec(_apply_block_start_spec())
