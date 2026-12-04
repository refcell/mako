"""Formal verification specs for src/common/consensus/evm2_rules.S (24 functions)."""

import z3
from aarch64_sem import bv64, load_le, check_mem_access
from spec_api import ProofSpec, MemRegion, clobber_caller_saved, store_le, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_UNDERFLOW = -3
MAKO_ERR_NOT_FOUND = -13

UPG_BEDROCK = 0
UPG_REGOLITH = 1
UPG_CANYON = 2
UPG_ECOTONE = 4
UPG_FJORD = 5
UPG_GRANITE = 6
UPG_ISTHMUS = 9
UPG_JOVIAN = 10
UPG_AZUL = 11
UPG_DENIM = 14
UPG_EVEREST = 15
UPG_COUNT = 17

SCHED_CANYON = 8
SCHED_DENIM = 104
SCHED_EVEREST = 112
SCHED_SIZE = 128

ETH_MERGE = 0
ETH_SHANGHAI = 1
ETH_CANCUN = 2
ETH_PRAGUE = 3
ETH_OSAKA = 4

SYS_EIP2935 = 1
SYS_EIP4788 = 2
PREERR_OK = 0
PREERR_NO_BEACON = 1
PREERR_GEN_BEACON_NZ = 2

BT_NOOP = 0
BT_INSTALL = 1
BT_MISSING_PROXY = 2
BT_CODELESS_PROXY = 3
BT_BAD_ADMIN = 4

PC_P256_FJORD = 1
PC_P256_OSAKA = 2
PC_BN254_GRANITE = 4
PC_BN254_JOVIAN = 8
PC_BLS_ISTHMUS = 16
PC_BLS_JOVIAN = 32

STOP_SUCCESS = 0
STOP_REVERT = 1
STOP_HALT = 2
STOP_OOF = 3

ADMIT_OK = 0
ADMIT_BLK_GAS = 1
ADMIT_DA_FOOTPRINT = 2
ADMIT_BASE_TX_UNSUP = 3
ADMIT_TX_UNSUP = 4

TX_EIP7702 = 4
TX_BASE_AA = 0x79
TX_DEPOSIT = 0x7E

ACC_UPGRADE = 0
ACC_GAS_LIMIT = 8
ACC_GAS_USED = 16
ACC_DA_USED = 24
ACC_TX_COUNT = 32
ACC_SIZE = 40

FEE_L1 = 0
FEE_OP_CHARGED = 32
FEE_OP_USED = 64
FEE_OP_REFUND = 96
FEE_BASE_VAULT = 128
FEE_SIZE = 160

MAX_U64 = (1 << 64) - 1
MAX_U256 = (1 << 256) - 1

CANYON_ADDR = bytes.fromhex("13b0d85ccb8bf860b6b79af3029fca081ae9bef2")
CANYON_HASH = bytes.fromhex(
    "b0550b5b431e30d38000efb7107aaa0ade03d48a7198a140edda9d27134468b2"
)
BT_IMPL_ADDR = bytes.fromhex("c0d3c0d3c0d3c0d3c0d3c0d3c0d3c0d3c0d30030")
BT_IMPL_HASH = bytes.fromhex(
    "9c4c8a497a69d0b8f2ba67be0bee7a1373186055978c3be6ec3068e0ec27f32a"
)
EIP1967_IMPL = bytes.fromhex(
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
)
EIP1967_ADMIN = bytes.fromhex(
    "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
)
KECCAK_EMPTY = bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
)
EVEREST_STUB_HASH = bytes.fromhex(
    "309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3"
)
PROXY_ADMIN_SLOT = bytes(12) + bytes.fromhex(
    "4200000000000000000000000000000000000018"
)
NM_ADDR = bytes.fromhex("813000000000000000000000000000000000aa01")


def _bv_le(bs: bytes) -> z3.BitVecRef:
    return z3.BitVecVal(int.from_bytes(bs, "little"), 8 * len(bs))


def _load256_le(mem, base) -> z3.BitVecRef:
    w0 = load_le(mem, base, 8)
    w1 = load_le(mem, base + bv64(8), 8)
    w2 = load_le(mem, base + bv64(16), 8)
    w3 = load_le(mem, base + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


def _eq_bytes(mem, base, expected: bytes) -> z3.BoolRef:
    cs = []
    off = 0
    while off + 8 <= len(expected):
        cs.append(load_le(mem, base + bv64(off), 8) == _bv_le(expected[off : off + 8]))
        off += 8
    while off + 4 <= len(expected):
        cs.append(load_le(mem, base + bv64(off), 4) == _bv_le(expected[off : off + 4]))
        off += 4
    while off < len(expected):
        cs.append(load_le(mem, base + bv64(off), 1) == z3.BitVecVal(expected[off], 8))
        off += 1
    return z3.And(*cs)


def _is_zero32(mem, base) -> z3.BoolRef:
    return z3.And(
        load_le(mem, base, 8) == bv64(0),
        load_le(mem, base + bv64(8), 8) == bv64(0),
        load_le(mem, base + bv64(16), 8) == bv64(0),
        load_le(mem, base + bv64(24), 8) == bv64(0),
    )


def _sat_add64(a, b):
    s = a + b
    return z3.If(z3.Not(z3.ULT(s, a)), s, bv64(MAX_U64))


def _sat_sub64(a, b):
    return z3.If(z3.UGE(a, b), a - b, bv64(0))


def _sat_to_u64(mem, base):
    w0 = load_le(mem, base, 8)
    hi = load_le(mem, base + bv64(8), 8) | load_le(mem, base + bv64(16), 8) | load_le(
        mem, base + bv64(24), 8
    )
    return z3.If(hi == bv64(0), w0, bv64(MAX_U64))


def _spec_to_eth_expr(u):
    return z3.If(
        z3.UGE(u, bv64(UPG_COUNT)),
        bv64(MAKO_ERR_INVALID),
        z3.If(
            z3.ULT(u, bv64(UPG_CANYON)),
            bv64(ETH_MERGE),
            z3.If(
                z3.ULT(u, bv64(UPG_ECOTONE)),
                bv64(ETH_SHANGHAI),
                z3.If(
                    z3.ULT(u, bv64(UPG_ISTHMUS)),
                    bv64(ETH_CANCUN),
                    z3.If(
                        z3.ULT(u, bv64(UPG_AZUL)),
                        bv64(ETH_PRAGUE),
                        bv64(ETH_OSAKA),
                    ),
                ),
            ),
        ),
    )


def _reg(st, name, base, sz, writable):
    st.regions.append(MemRegion(name, base, bv64(sz), writable=writable))
    st.path_conds.append(
        z3.And(z3.UGE(base, bv64(0x100000)), z3.ULE(base, bv64(0x70000000 - sz)))
    )


def _disjoint(a, sa, b, sb):
    return z3.Or(z3.ULE(a + bv64(sa), b), z3.ULE(b + bv64(sb), a))


def _sat_add256(a, b):
    s = a + b
    return z3.If(z3.ULT(s, a), z3.BitVecVal(MAX_U256, 256), s)


def _sat_sub256(a, b):
    return z3.If(z3.UGE(a, b), a - b, z3.BitVecVal(0, 256))


def _sat_mul256_u64(a, b):
    p = z3.ZeroExt(64, a) * z3.ZeroExt(256, b)
    hi = z3.Extract(319, 256, p)
    lo = z3.Extract(255, 0, p)
    return z3.If(hi != bv64(0), z3.BitVecVal(MAX_U256, 256), lo)


def _store256_le(mem, base, val):
    for i in range(4):
        mem = store_le(mem, base + bv64(i * 8), z3.Extract(64 * i + 63, 64 * i, val), 8)
    return mem


# ---------------------------------------------------------------------------
# 1. mako_evm2_spec_to_eth
# ---------------------------------------------------------------------------
def _spec_spec_to_eth():
    return ProofSpec(
        name="mako_evm2_spec_to_eth",
        postcond=lambda e, x: x.regs[0] == _spec_to_eth_expr(e.regs[0]),
    )


# ---------------------------------------------------------------------------
# 2. mako_evm2_fork_active_explicit
# ---------------------------------------------------------------------------
def _spec_fork_active_explicit():
    def setup(st):
        _reg(st, "sched", st.regs[0], SCHED_SIZE, False)

    def post(e, x):
        sc, upg, ts = e.regs[0], e.regs[1], e.regs[2]
        valid = z3.And(upg != bv64(0), z3.ULT(upg, bv64(UPG_COUNT)))
        act = load_le(e.mem, sc + ((upg - bv64(1)) << 3), 8)
        exp = z3.If(
            z3.And(valid, act != bv64(MAX_U64), z3.UGE(ts, act)),
            bv64(1),
            bv64(0),
        )
        return x.regs[0] == exp

    return ProofSpec(name="mako_evm2_fork_active_explicit", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 3. mako_evm2_canyon_should_deploy
# ---------------------------------------------------------------------------
def _spec_canyon_should_deploy():
    def setup(st):
        _reg(st, "sched", st.regs[0], SCHED_SIZE, False)

    def post(e, x):
        act = load_le(e.mem, e.regs[0] + bv64(SCHED_CANYON), 8)
        ts = e.regs[1]
        ts_prev = _sat_sub64(ts, bv64(2))
        now_on = z3.And(act != bv64(MAX_U64), z3.UGE(ts, act))
        prev_on = z3.And(act != bv64(MAX_U64), z3.UGE(ts_prev, act))
        return x.regs[0] == z3.If(z3.And(now_on, z3.Not(prev_on)), bv64(1), bv64(0))

    return ProofSpec(name="mako_evm2_canyon_should_deploy", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 4. mako_evm2_canyon_deployer_info
# ---------------------------------------------------------------------------
def _spec_canyon_deployer_info():
    def setup(st):
        _reg(st, "addr", st.regs[0], 20, True)
        _reg(st, "hash", st.regs[1], 32, True)
        st.path_conds.append(_disjoint(st.regs[0], 20, st.regs[1], 32))

    def post(e, x):
        return z3.And(
            x.regs[0] == bv64(MAKO_OK),
            _eq_bytes(x.mem, e.regs[0], CANYON_ADDR),
            _eq_bytes(x.mem, e.regs[1], CANYON_HASH),
        )

    return ProofSpec(name="mako_evm2_canyon_deployer_info", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 5. mako_evm2_basetime_constants
# ---------------------------------------------------------------------------
def _spec_basetime_constants():
    def setup(st):
        r0, r1, r2, r3 = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _reg(st, "impl", r0, 20, True)
        _reg(st, "hash", r1, 32, True)
        _reg(st, "islot", r2, 32, True)
        _reg(st, "aslot", r3, 32, True)
        regs_sz = [(r0, 20), (r1, 32), (r2, 32), (r3, 32)]
        for i in range(4):
            for j in range(i + 1, 4):
                st.path_conds.append(
                    _disjoint(regs_sz[i][0], regs_sz[i][1], regs_sz[j][0], regs_sz[j][1])
                )

    def post(e, x):
        return z3.And(
            x.regs[0] == bv64(MAKO_OK),
            _eq_bytes(x.mem, e.regs[0], BT_IMPL_ADDR),
            _eq_bytes(x.mem, e.regs[1], BT_IMPL_HASH),
            _eq_bytes(x.mem, e.regs[2], EIP1967_IMPL),
            _eq_bytes(x.mem, e.regs[3], EIP1967_ADMIN),
        )

    return ProofSpec(name="mako_evm2_basetime_constants", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 6. mako_evm2_basetime_check_transition
# ---------------------------------------------------------------------------
def _spec_basetime_check_transition():
    def setup(st):
        _reg(st, "sched", st.regs[0], SCHED_SIZE, False)
        _reg(st, "impl", st.regs[2], 32, False)
        _reg(st, "phash", st.regs[4], 32, False)
        _reg(st, "admin", st.regs[5], 32, False)

    def post(e, x):
        act = load_le(e.mem, e.regs[0] + bv64(SCHED_DENIM), 8)
        denim_on = z3.And(act != bv64(MAX_U64), z3.UGE(e.regs[1], act))
        impl_z = _is_zero32(e.mem, e.regs[2])
        p_exists = e.regs[3] != bv64(0)
        p_empty = _eq_bytes(e.mem, e.regs[4], KECCAK_EMPTY)
        a_ok = _eq_bytes(e.mem, e.regs[5], PROXY_ADMIN_SLOT)
        exp = z3.If(
            z3.Or(z3.Not(denim_on), z3.Not(impl_z)),
            bv64(BT_NOOP),
            z3.If(
                z3.Not(p_exists),
                bv64(BT_MISSING_PROXY),
                z3.If(
                    p_empty,
                    bv64(BT_CODELESS_PROXY),
                    z3.If(z3.Not(a_ok), bv64(BT_BAD_ADMIN), bv64(BT_INSTALL)),
                ),
            ),
        )
        return x.regs[0] == exp

    return ProofSpec(
        name="mako_evm2_basetime_check_transition", setup=setup, postcond=post
    )


# ---------------------------------------------------------------------------
# 7. mako_evm2_everest_stub_info
# ---------------------------------------------------------------------------
def _spec_everest_stub_info():
    def setup(st):
        _reg(st, "addr", st.regs[0], 20, True)
        _reg(st, "hash", st.regs[1], 32, True)
        st.path_conds.append(_disjoint(st.regs[0], 20, st.regs[1], 32))

    def call_handler(st, target, obligations):
        if target == "mako_btx_nonce_manager_addr":
            dst = st.regs[0]
            check_mem_access(st, dst, 20, True, obligations, 'chk_1')
            st.mem = store_le(st.mem, dst, _bv_le(NM_ADDR[:8]), 8)
            st.mem = store_le(st.mem, dst + bv64(8), _bv_le(NM_ADDR[8:16]), 8)
            st.mem = store_le(st.mem, dst + bv64(16), _bv_le(NM_ADDR[16:20]), 4)
            clobber_caller_saved(st, "nm_addr")
            return True
        return False

    def post(e, x):
        return z3.And(
            x.regs[0] == bv64(MAKO_OK),
            _eq_bytes(x.mem, e.regs[0], NM_ADDR),
            _eq_bytes(x.mem, e.regs[1], EVEREST_STUB_HASH),
        )

    return ProofSpec(
        name="mako_evm2_everest_stub_info",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 8. mako_evm2_everest_should_plant_stub
# ---------------------------------------------------------------------------
def _spec_everest_should_plant_stub():
    def setup(st):
        _reg(st, "sched", st.regs[0], SCHED_SIZE, False)
        _reg(st, "hash", st.regs[3], 32, False)

    def post(e, x):
        act = load_le(e.mem, e.regs[0] + bv64(SCHED_EVEREST), 8)
        ev_on = z3.And(act != bv64(MAX_U64), z3.UGE(e.regs[1], act))
        no_code = z3.Or(e.regs[2] == bv64(0), _eq_bytes(e.mem, e.regs[3], KECCAK_EMPTY))
        return x.regs[0] == z3.If(z3.And(ev_on, no_code), bv64(1), bv64(0))

    return ProofSpec(
        name="mako_evm2_everest_should_plant_stub", setup=setup, postcond=post
    )


# ---------------------------------------------------------------------------
# 9. mako_evm2_pre_exec_plan
# ---------------------------------------------------------------------------
def _spec_pre_exec_plan():
    def setup(st):
        _reg(st, "beacon", st.regs[3], 32, False)
        _reg(st, "out", st.regs[4], 8, True)
        st.path_conds.append(_disjoint(st.regs[3], 32, st.regs[4], 8))

    def call_handler(st, target, obligations):
        if target == "mako_evm2_spec_to_eth":
            u = st.regs[0]
            clobber_caller_saved(st, "ste")
            st.regs[0] = _spec_to_eth_expr(u)
            return True
        return False

    def post(e, x):
        upg, bnum, has_b, bptr, out = (
            e.regs[0],
            e.regs[1],
            e.regs[2],
            e.regs[3],
            e.regs[4],
        )
        eth = _spec_to_eth_expr(upg)
        is_gen = bnum == bv64(0)
        b_zero = _is_zero32(e.mem, bptr)
        m2935 = z3.If(
            z3.And(z3.UGE(eth, bv64(ETH_PRAGUE)), z3.Not(is_gen)),
            bv64(SYS_EIP2935),
            bv64(0),
        )
        m4788 = z3.If(
            z3.And(z3.UGE(eth, bv64(ETH_CANCUN)), z3.Not(is_gen)),
            bv64(SYS_EIP4788),
            bv64(0),
        )
        inv = z3.UGE(upg, bv64(UPG_COUNT))
        no_b = z3.And(z3.Not(inv), z3.UGE(eth, bv64(ETH_CANCUN)), has_b == bv64(0))
        gen_nz = z3.And(
            z3.Not(inv),
            z3.UGE(eth, bv64(ETH_CANCUN)),
            has_b != bv64(0),
            is_gen,
            z3.Not(b_zero),
        )
        exp_ret = z3.If(
            inv,
            bv64(MAKO_ERR_INVALID),
            z3.If(
                no_b,
                bv64(PREERR_NO_BEACON),
                z3.If(gen_nz, bv64(PREERR_GEN_BEACON_NZ), bv64(PREERR_OK)),
            ),
        )
        exp_mask = z3.If(
            z3.Or(inv, no_b, gen_nz), bv64(0), m2935 | m4788
        )
        return z3.And(x.regs[0] == exp_ret, load_le(x.mem, out, 8) == exp_mask)

    return ProofSpec(
        name="mako_evm2_pre_exec_plan",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 10. mako_evm2_nonce_mgr_is_seen
# ---------------------------------------------------------------------------
def _spec_nonce_mgr_is_seen():
    def setup(st):
        _reg(st, "exp", st.regs[0], 32, False)

    def post(e, x):
        val = _sat_to_u64(e.mem, e.regs[0])
        seen = z3.And(val != bv64(0), z3.UGT(val, e.regs[1]))
        return x.regs[0] == z3.If(seen, bv64(1), bv64(0))

    return ProofSpec(name="mako_evm2_nonce_mgr_is_seen", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 11. mako_evm2_nonce_mgr_next
# ---------------------------------------------------------------------------
def _spec_nonce_mgr_next():
    def setup(st):
        _reg(st, "cur", st.regs[0], 32, False)
        _reg(st, "out", st.regs[2], 8, True)
        st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[2], 8))

    def post(e, x):
        is_p = e.regs[1] != bv64(0)
        cur = _sat_to_u64(e.mem, e.regs[0])
        ovf = cur == bv64(MAX_U64)
        exp_ret = z3.If(
            is_p,
            bv64(MAKO_ERR_NOT_FOUND),
            z3.If(ovf, bv64(MAKO_ERR_OVERFLOW), bv64(MAKO_OK)),
        )
        ok_cond = z3.Implies(
            z3.And(z3.Not(is_p), z3.Not(ovf)),
            load_le(x.mem, e.regs[2], 8) == cur + bv64(1),
        )
        return z3.And(x.regs[0] == exp_ret, ok_cond)

    return ProofSpec(name="mako_evm2_nonce_mgr_next", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 12. mako_evm2_tx_type_supported
# ---------------------------------------------------------------------------
def _tx_sup_expr(upg, ty):
    ok_u = z3.ULT(upg, bv64(UPG_COUNT))
    ok_t = z3.Or(
        z3.ULE(ty, bv64(2)),
        ty == bv64(TX_DEPOSIT),
        z3.And(ty == bv64(TX_EIP7702), z3.UGE(upg, bv64(UPG_ISTHMUS))),
    )
    return z3.If(z3.And(ok_u, ok_t), bv64(1), bv64(0))


def _spec_tx_type_supported():
    return ProofSpec(
        name="mako_evm2_tx_type_supported",
        postcond=lambda e, x: x.regs[0] == _tx_sup_expr(e.regs[0], e.regs[1]),
    )


# ---------------------------------------------------------------------------
# 13. mako_evm2_precompile_flags
# ---------------------------------------------------------------------------
def _spec_precompile_flags():
    def post(e, x):
        u = e.regs[0]
        p256 = z3.If(
            z3.UGE(u, bv64(UPG_AZUL)),
            bv64(PC_P256_OSAKA),
            z3.If(z3.UGE(u, bv64(UPG_FJORD)), bv64(PC_P256_FJORD), bv64(0)),
        )
        bn = z3.If(
            z3.UGE(u, bv64(UPG_JOVIAN)),
            bv64(PC_BN254_JOVIAN),
            z3.If(z3.UGE(u, bv64(UPG_GRANITE)), bv64(PC_BN254_GRANITE), bv64(0)),
        )
        bls = z3.If(
            z3.UGE(u, bv64(UPG_JOVIAN)),
            bv64(PC_BLS_JOVIAN),
            z3.If(z3.UGE(u, bv64(UPG_ISTHMUS)), bv64(PC_BLS_ISTHMUS), bv64(0)),
        )
        exp = z3.If(z3.UGE(u, bv64(UPG_COUNT)), bv64(MAKO_ERR_INVALID), p256 | bn | bls)
        return x.regs[0] == exp

    return ProofSpec(name="mako_evm2_precompile_flags", postcond=post)


# ---------------------------------------------------------------------------
# 14. mako_evm2_deposit_settle
# ---------------------------------------------------------------------------
def _spec_deposit_settle():
    def setup(st):
        _reg(st, "st", st.regs[5], 8, True)
        _reg(st, "gu", st.regs[6], 8, True)
        st.path_conds.append(_disjoint(st.regs[5], 8, st.regs[6], 8))

    def post(e, x):
        gl, is_sys, intr, sk, eg, ost, ogu = (
            e.regs[0],
            e.regs[1],
            e.regs[2],
            e.regs[3],
            e.regs[4],
            e.regs[5],
            e.regs[6],
        )
        inv = z3.UGT(sk, bv64(STOP_OOF))
        failed = z3.Or(is_sys != bv64(0), z3.ULT(gl, intr), z3.UGE(sk, bv64(STOP_HALT)))
        clamped = z3.If(z3.ULT(eg, gl), eg, gl)
        exp_st = z3.If(z3.And(z3.Not(failed), sk == bv64(STOP_SUCCESS)), bv64(1), bv64(0))
        exp_gu = z3.If(failed, gl, clamped)
        return z3.And(
            x.regs[0] == z3.If(inv, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)),
            z3.Implies(
                z3.Not(inv),
                z3.And(
                    load_le(x.mem, ost, 8) == exp_st,
                    load_le(x.mem, ogu, 8) == exp_gu,
                ),
            ),
        )

    return ProofSpec(name="mako_evm2_deposit_settle", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 15 & 16. mako_evm2_deposit_warms_coinbase & mako_evm2_deposit_receipt_ver
# ---------------------------------------------------------------------------
def _canyon_ge_post(e, x):
    u = e.regs[0]
    ok = z3.And(z3.UGE(u, bv64(UPG_CANYON)), z3.ULT(u, bv64(UPG_COUNT)))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


def _spec_deposit_warms_coinbase():
    return ProofSpec(name="mako_evm2_deposit_warms_coinbase", postcond=_canyon_ge_post)


def _spec_deposit_receipt_ver():
    return ProofSpec(name="mako_evm2_deposit_receipt_ver", postcond=_canyon_ge_post)


# ---------------------------------------------------------------------------
# 17. mako_evm2_reserved_block_gas
# ---------------------------------------------------------------------------
def _spec_reserved_block_gas():
    def post(e, x):
        exp = z3.If(e.regs[1] == bv64(0), e.regs[0], _sat_add64(e.regs[0], e.regs[2]))
        return x.regs[0] == exp

    return ProofSpec(name="mako_evm2_reserved_block_gas", postcond=post)


# ---------------------------------------------------------------------------
# 18. mako_evm2_acc_init
# ---------------------------------------------------------------------------
def _spec_acc_init():
    def setup(st):
        _reg(st, "acc", st.regs[0], ACC_SIZE, True)

    def post(e, x):
        acc, u, gl = e.regs[0], e.regs[1], e.regs[2]
        inv = z3.UGE(u, bv64(UPG_COUNT))
        return z3.And(
            x.regs[0] == z3.If(inv, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)),
            z3.Implies(
                z3.Not(inv),
                z3.And(
                    load_le(x.mem, acc + bv64(ACC_UPGRADE), 8) == u,
                    load_le(x.mem, acc + bv64(ACC_GAS_LIMIT), 8) == gl,
                    load_le(x.mem, acc + bv64(ACC_GAS_USED), 8) == bv64(0),
                    load_le(x.mem, acc + bv64(ACC_DA_USED), 8) == bv64(0),
                    load_le(x.mem, acc + bv64(ACC_TX_COUNT), 8) == bv64(0),
                ),
            ),
        )

    return ProofSpec(name="mako_evm2_acc_init", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 19. mako_evm2_acc_check_admit
# ---------------------------------------------------------------------------
def _spec_acc_check_admit():
    def setup(st):
        _reg(st, "acc", st.regs[0], ACC_SIZE, False)

    def post(e, x):
        acc, ty, tgl, payer, da = (
            e.regs[0],
            e.regs[1],
            e.regs[2],
            e.regs[3],
            e.regs[4],
        )
        u = load_le(e.mem, acc + bv64(ACC_UPGRADE), 8)
        bgl = load_le(e.mem, acc + bv64(ACC_GAS_LIMIT), 8)
        gu = load_le(e.mem, acc + bv64(ACC_GAS_USED), 8)
        du = load_le(e.mem, acc + bv64(ACC_DA_USED), 8)

        bad_u = z3.UGE(u, bv64(UPG_COUNT))
        res = z3.If(ty == bv64(TX_BASE_AA), _sat_add64(tgl, payer), tgl)
        avail_g = _sat_sub64(bgl, gu)
        blk_gas = z3.And(
            z3.UGT(res, avail_g),
            z3.Or(z3.UGE(u, bv64(UPG_REGOLITH)), ty != bv64(TX_DEPOSIT)),
        )
        avail_da = _sat_sub64(bgl, du)
        da_ovf = z3.And(
            z3.UGE(u, bv64(UPG_JOVIAN)),
            ty != bv64(TX_DEPOSIT),
            z3.UGT(da, avail_da),
        )
        btx = ty == bv64(TX_BASE_AA)
        unsup = _tx_sup_expr(u, ty) == bv64(0)
        exp = z3.If(
            bad_u,
            bv64(ADMIT_TX_UNSUP),
            z3.If(
                blk_gas,
                bv64(ADMIT_BLK_GAS),
                z3.If(
                    da_ovf,
                    bv64(ADMIT_DA_FOOTPRINT),
                    z3.If(
                        btx,
                        bv64(ADMIT_BASE_TX_UNSUP),
                        z3.If(unsup, bv64(ADMIT_TX_UNSUP), bv64(ADMIT_OK)),
                    ),
                ),
            ),
        )
        return x.regs[0] == exp

    return ProofSpec(name="mako_evm2_acc_check_admit", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 20. mako_evm2_acc_record_tx
# ---------------------------------------------------------------------------
def _spec_acc_record_tx():
    def setup(st):
        _reg(st, "acc", st.regs[0], ACC_SIZE, True)
        _reg(st, "out", st.regs[4], 8, True)
        st.path_conds.append(_disjoint(st.regs[0], ACC_SIZE, st.regs[4], 8))

    def post(e, x):
        acc, tgu, da, is_dep, out = (
            e.regs[0],
            e.regs[1],
            e.regs[2],
            e.regs[3],
            e.regs[4],
        )
        u = load_le(e.mem, acc + bv64(ACC_UPGRADE), 8)
        old_gu = load_le(e.mem, acc + bv64(ACC_GAS_USED), 8)
        old_da = load_le(e.mem, acc + bv64(ACC_DA_USED), 8)
        old_cnt = load_le(e.mem, acc + bv64(ACC_TX_COUNT), 8)
        new_gu = old_gu + tgu
        ovf = z3.ULT(new_gu, old_gu)
        add_da = z3.And(is_dep == bv64(0), z3.UGE(u, bv64(UPG_JOVIAN)))
        exp_da = z3.If(add_da, _sat_add64(old_da, da), old_da)
        return z3.And(
            x.regs[0] == z3.If(ovf, bv64(MAKO_ERR_OVERFLOW), bv64(MAKO_OK)),
            z3.Implies(
                z3.Not(ovf),
                z3.And(
                    load_le(x.mem, acc + bv64(ACC_GAS_USED), 8) == new_gu,
                    load_le(x.mem, out, 8) == new_gu,
                    load_le(x.mem, acc + bv64(ACC_TX_COUNT), 8)
                    == _sat_add64(old_cnt, bv64(1)),
                    load_le(x.mem, acc + bv64(ACC_DA_USED), 8) == exp_da,
                ),
            ),
            z3.Implies(ovf, load_le(x.mem, acc + bv64(ACC_GAS_USED), 8) == old_gu),
        )

    return ProofSpec(name="mako_evm2_acc_record_tx", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 21. mako_evm2_u256_sat_sub
# ---------------------------------------------------------------------------
def _spec_u256_sat_sub():
    def setup(st):
        _reg(st, "out", st.regs[0], 32, True)
        _reg(st, "a", st.regs[1], 32, False)
        _reg(st, "b", st.regs[2], 32, False)

    def post(e, x):
        a = _load256_le(e.mem, e.regs[1])
        b = _load256_le(e.mem, e.regs[2])
        return z3.And(
            x.regs[0] == bv64(MAKO_OK),
            _load256_le(x.mem, e.regs[0]) == _sat_sub256(a, b),
        )

    return ProofSpec(name="mako_evm2_u256_sat_sub", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 22. mako_evm2_u256_sat_mul_u64
# ---------------------------------------------------------------------------
def _spec_u256_sat_mul_u64():
    _ctx = {}

    def setup(st):
        _ctx.clear()
        _reg(st, "out", st.regs[0], 32, True)
        _reg(st, "a", st.regs[1], 32, False)

    def call_handler(st, target, obligations):
        if target == "mako_u256_mul_u64":
            dst, a_ptr, b = st.regs[0], st.regs[1], st.regs[2]
            check_mem_access(st, dst, 40, True, obligations, 'chk_2')
            check_mem_access(st, a_ptr, 32, False, obligations, 'chk_3')
            prod = z3.BitVec("mul320_prod", 320)
            _ctx["a"] = _load256_le(st.mem, a_ptr)
            _ctx["b"] = b
            _ctx["prod"] = prod
            for i in range(5):
                st.mem = store_le(
                    st.mem, dst + bv64(i * 8), z3.Extract(64 * i + 63, 64 * i, prod), 8
                )
            clobber_caller_saved(st, "mul320")
            return True
        return False

    def post(e, x):
        prod = _ctx["prod"]
        hi = z3.Extract(319, 256, prod)
        lo = z3.Extract(255, 0, prod)
        exp = z3.If(hi != bv64(0), z3.BitVecVal(MAX_U256, 256), lo)
        return z3.And(
            x.regs[0] == bv64(MAKO_OK),
            _ctx["a"] == _load256_le(e.mem, e.regs[1]),
            _ctx["b"] == e.regs[2],
            _load256_le(x.mem, e.regs[0]) == exp,
        )

    return ProofSpec(
        name="mako_evm2_u256_sat_mul_u64",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 23. mako_evm2_fee_can_pay_upfront
# ---------------------------------------------------------------------------
def _spec_fee_can_pay_upfront():
    _ctx = {}

    def setup(st):
        _ctx.clear()
        _reg(st, "bal", st.regs[0], 32, False)
        _reg(st, "maxf", st.regs[2], 32, False)
        _reg(st, "val", st.regs[3], 32, False)
        _reg(st, "l1", st.regs[4], 32, False)
        _reg(st, "op", st.regs[5], 32, False)

    def call_handler(st, target, obligations):
        if target == "mako_evm2_u256_sat_mul_u64":
            dst, a_ptr, b = st.regs[0], st.regs[1], st.regs[2]
            check_mem_access(st, dst, 32, True, obligations, 'chk_4')
            check_mem_access(st, a_ptr, 32, False, obligations, 'chk_5')
            res = z3.BitVec("gas_cost_256", 256)
            _ctx["mul_a"] = _load256_le(st.mem, a_ptr)
            _ctx["mul_b"] = b
            _ctx["gas_cost"] = res
            st.mem = _store256_le(st.mem, dst, res)
            clobber_caller_saved(st, "sat_mul")
            st.regs[0] = bv64(MAKO_OK)
            return True
        if target == "mako_bundle_u256_sat_add":
            acc, rhs = st.regs[0], st.regs[1]
            check_mem_access(st, acc, 32, True, obligations, 'chk_6')
            check_mem_access(st, rhs, 32, False, obligations, 'chk_7')
            av = _load256_le(st.mem, acc)
            bv = _load256_le(st.mem, rhs)
            st.mem = _store256_le(st.mem, acc, _sat_add256(av, bv))
            clobber_caller_saved(st, "sat_add")
            return True
        if target == "mako_u256_cmp":
            ap, bp = st.regs[0], st.regs[1]
            check_mem_access(st, ap, 32, False, obligations, 'chk_8')
            check_mem_access(st, bp, 32, False, obligations, 'chk_9')
            av = _load256_le(st.mem, ap)
            bv = _load256_le(st.mem, bp)
            clobber_caller_saved(st, "u256_cmp")
            st.regs[0] = z3.If(
                z3.ULT(av, bv),
                bv64(-1),
                z3.If(av == bv, bv64(0), bv64(1)),
            )
            return True
        return False

    def post(e, x):
        flags = e.regs[6]
        skip = z3.Or((flags & bv64(1)) != bv64(0), (flags & bv64(6)) != bv64(6))
        if "gas_cost" not in _ctx:
            return z3.Implies(skip, x.regs[0] == bv64(MAKO_OK))
        bal = _load256_le(e.mem, e.regs[0])
        val = _load256_le(e.mem, e.regs[3])
        l1 = _load256_le(e.mem, e.regs[4])
        op = _load256_le(e.mem, e.regs[5])
        req = _sat_add256(_sat_add256(_sat_add256(_ctx["gas_cost"], val), l1), op)
        exp = z3.If(
            skip,
            bv64(MAKO_OK),
            z3.If(z3.ULT(bal, req), bv64(MAKO_ERR_UNDERFLOW), bv64(MAKO_OK)),
        )
        return z3.And(
            x.regs[0] == exp,
            z3.Implies(
                z3.Not(skip),
                z3.And(
                    _ctx["mul_a"] == _load256_le(e.mem, e.regs[2]),
                    _ctx["mul_b"] == e.regs[1],
                ),
            ),
        )

    return ProofSpec(
        name="mako_evm2_fee_can_pay_upfront",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 24. mako_evm2_fee_settle_vaults
# ---------------------------------------------------------------------------
def _spec_fee_settle_vaults():
    _ctx = {}

    def setup(st):
        _ctx.clear()
        _reg(st, "ctx", st.regs[0], FEE_SIZE, True)
        _reg(st, "bf", st.regs[1], 32, False)
        _reg(st, "opu", st.regs[3], 32, False)
        st.path_conds.append(_disjoint(st.regs[0], FEE_SIZE, st.regs[1], 32))
        st.path_conds.append(_disjoint(st.regs[0], FEE_SIZE, st.regs[3], 32))

    def call_handler(st, target, obligations):
        if target == "mako_evm2_u256_sat_sub":
            out, ap, bp = st.regs[0], st.regs[1], st.regs[2]
            check_mem_access(st, out, 32, True, obligations, 'chk_10')
            check_mem_access(st, ap, 32, False, obligations, 'chk_11')
            check_mem_access(st, bp, 32, False, obligations, 'chk_12')
            av = _load256_le(st.mem, ap)
            bv = _load256_le(st.mem, bp)
            st.mem = _store256_le(st.mem, out, _sat_sub256(av, bv))
            clobber_caller_saved(st, "sat_sub")
            st.regs[0] = bv64(MAKO_OK)
            return True
        if target == "mako_evm2_u256_sat_mul_u64":
            out, ap, b = st.regs[0], st.regs[1], st.regs[2]
            check_mem_access(st, out, 32, True, obligations, 'chk_13')
            check_mem_access(st, ap, 32, False, obligations, 'chk_14')
            res = z3.BitVec("base_vault_256", 256)
            _ctx["bf_in"] = _load256_le(st.mem, ap)
            _ctx["gu_in"] = b
            _ctx["bv_res"] = res
            st.mem = _store256_le(st.mem, out, res)
            clobber_caller_saved(st, "sat_mul")
            st.regs[0] = bv64(MAKO_OK)
            return True
        return False

    def post(e, x):
        ctx, bf, gu, opu = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
        op_chg = _load256_le(e.mem, ctx + bv64(FEE_OP_CHARGED))
        op_use = _load256_le(e.mem, opu)
        return z3.And(
            x.regs[0] == bv64(MAKO_OK),
            _load256_le(x.mem, ctx + bv64(FEE_OP_USED)) == op_use,
            _load256_le(x.mem, ctx + bv64(FEE_OP_REFUND))
            == _sat_sub256(op_chg, op_use),
            _load256_le(x.mem, ctx + bv64(FEE_BASE_VAULT)) == _ctx["bv_res"],
            _ctx["bf_in"] == _load256_le(e.mem, bf),
            _ctx["gu_in"] == gu,
        )

    return ProofSpec(
        name="mako_evm2_fee_settle_vaults",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


SPECS = [
    _spec_spec_to_eth(),
    _spec_fork_active_explicit(),
    _spec_canyon_should_deploy(),
    _spec_canyon_deployer_info(),
    _spec_basetime_constants(),
    _spec_basetime_check_transition(),
    _spec_everest_stub_info(),
    _spec_everest_should_plant_stub(),
    _spec_pre_exec_plan(),
    _spec_nonce_mgr_is_seen(),
    _spec_nonce_mgr_next(),
    _spec_tx_type_supported(),
    _spec_precompile_flags(),
    _spec_deposit_settle(),
    _spec_deposit_warms_coinbase(),
    _spec_deposit_receipt_ver(),
    _spec_reserved_block_gas(),
    _spec_acc_init(),
    _spec_acc_check_admit(),
    _spec_acc_record_tx(),
    _spec_u256_sat_sub(),
    _spec_u256_sat_mul_u64(),
    _spec_fee_can_pay_upfront(),
    _spec_fee_settle_vaults(),
]

for _spec in SPECS:
    register_spec(_spec)
