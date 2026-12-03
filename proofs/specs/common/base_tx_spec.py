"""Formal verification specs for src/common/consensus/base_tx.S.

Proves all 11 Base AA transaction intrinsic gas (EIP-2028/3860/7623/8430) &
ERC-7201 2D nonce manager storage-slot functions with 100% SMT coverage.
"""

from __future__ import annotations

import z3

from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_UNDERFLOW = (1 << 64) - 3
MAKO_ERR_BOUNDS = (1 << 64) - 4

MAKO_BTX_NONCE_FREE_COST = 13000
MAKO_BTX_NONCE_FIRST_USE_COST = 22100
MAKO_BTX_NONCE_EXISTING_COST = 5000
MAKO_EIP3860_MAX_INITCODE = 49152

BTX_GAS_SIZE = 80
BTX_GAS_BASE = 0
BTX_GAS_PAYLOAD = 8
BTX_GAS_PAYLOAD_FLOOR = 16
BTX_GAS_FIRST_CALL = 24
BTX_GAS_SENDER_ACCOUNT = 32
BTX_GAS_NONCE_KEY = 40
BTX_GAS_VALUE_TRANSFER = 48
BTX_GAS_ACCOUNT_CHANGES = 56
BTX_GAS_SENDER_AUTH = 64

U64_MAX = (1 << 64) - 1

NONCES_BASE_WORDS = (
    0xA47457D22AA33E9D,
    0xDAE819E0BAEB8264,
    0x4A324D169D104242,
    0x00FEB9157578AA59,
)
EXPIRING_BASE_WORDS = (
    0xA47457D22AA33E9D,
    0xDAE819E0BAEB8264,
    0x4A324D169D104242,
    0x01FEB9157578AA59,
)

UF_SAT_MUL = z3.Function(
    "btx_sat_mul_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_SENDER_INTR = z3.Function(
    "btx_sender_intr_uf",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
# Keccak256 over 64 bytes (8 x u64 LE words) -> 4 x u64 LE words.
_S8 = [z3.BitVecSort(64)] * 8
UF_K64 = [z3.Function(f"btx_k64_w{i}", *_S8, z3.BitVecSort(64)) for i in range(4)]
UF_MAP = [z3.Function(f"btx_map_w{i}", *_S8, z3.BitVecSort(64)) for i in range(4)]


def _disjoint(a, alen, b, blen):
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _sat_add(a, b):
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(U64_MAX), s)


def _load4(mem, ptr):
    return tuple(load_le(mem, ptr + bv64(i * 8), 8) for i in range(4))


# --- 1. mako_btx_count_zero_bytes ---
def _cz_setup(st):
    buf, n = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("buf", buf, n, writable=False))
    st.path_conds.append(z3.ULE(buf, buf + n))


def _cz_inv(e, st):
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.ULE(st.regs[2], e.regs[1]),
        z3.ULE(st.regs[3], st.regs[2]),
    )


def _cz_var(e, st):
    return e.regs[1] - st.regs[2]


def _cz_post(e, x):
    return z3.ULE(x.regs[0], e.regs[1])


# --- 2. mako_btx_data_costs ---
def _dc_setup(st):
    o1, o2 = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out_std", o1, bv64(8), writable=True))
    st.regions.append(MemRegion("out_floor", o2, bv64(8), writable=True))
    st.path_conds.append(z3.ULE(o1, o1 + bv64(8)))
    st.path_conds.append(z3.ULE(o2, o2 + bv64(8)))
    st.path_conds.append(_disjoint(o1, bv64(8), o2, bv64(8)))
    st.path_conds.append(_disjoint(o1, bv64(8), st.sp - bv64(256), bv64(512)))
    st.path_conds.append(_disjoint(o2, bv64(8), st.sp - bv64(256), bv64(512)))


def _dc_call(st, target, obligations):
    if target == "mako_sat_mul_u64":
        st.regs[0] = UF_SAT_MUL(st.regs[0], st.regs[1])
        return True
    return False


def _dc_post(e, x):
    o1, o2, zc, nz = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    std = _sat_add(UF_SAT_MUL(zc, bv64(4)), UF_SAT_MUL(nz, bv64(16)))
    toks = _sat_add(zc, UF_SAT_MUL(nz, bv64(4)))
    flr = UF_SAT_MUL(toks, bv64(10))
    return z3.And(load_le(x.mem, o1, 8) == std, load_le(x.mem, o2, 8) == flr)


# --- 3. mako_btx_nonce_key_cost ---
def _nkc_setup(st):
    k = st.regs[0]
    st.regions.append(MemRegion("key", k, bv64(32), writable=False))
    st.path_conds.append(z3.ULE(k, k + bv64(32)))


def _nkc_post(e, x):
    w0, w1, w2, w3 = _load4(e.mem, e.regs[0])
    seq = e.regs[1]
    is_zero = z3.And(w0 == bv64(0), w1 == bv64(0), w2 == bv64(0), w3 == bv64(0))
    is_max = z3.And(
        w0 == bv64(U64_MAX),
        w1 == bv64(U64_MAX),
        w2 == bv64(U64_MAX),
        w3 == bv64(U64_MAX),
    )
    exp = z3.If(
        is_zero,
        bv64(0),
        z3.If(
            is_max,
            bv64(MAKO_BTX_NONCE_FREE_COST),
            z3.If(
                seq == bv64(0),
                bv64(MAKO_BTX_NONCE_FIRST_USE_COST),
                bv64(MAKO_BTX_NONCE_EXISTING_COST),
            ),
        ),
    )
    return x.regs[0] == exp


# --- 4 & 5. mako_btx_sender_intrinsic / mako_btx_sender_floor ---
def _gas_setup(st):
    g = st.regs[0]
    st.regions.append(MemRegion("gas", g, bv64(BTX_GAS_SIZE), writable=False))
    st.path_conds.append(z3.ULE(g, g + bv64(BTX_GAS_SIZE)))


def _si_post(e, x):
    g = e.regs[0]
    offs = (
        BTX_GAS_BASE,
        BTX_GAS_PAYLOAD,
        BTX_GAS_NONCE_KEY,
        BTX_GAS_VALUE_TRANSFER,
        BTX_GAS_ACCOUNT_CHANGES,
        BTX_GAS_SENDER_AUTH,
        BTX_GAS_FIRST_CALL,
        BTX_GAS_SENDER_ACCOUNT,
    )
    acc = load_le(e.mem, g + bv64(offs[0]), 8)
    for o in offs[1:]:
        acc = _sat_add(acc, load_le(e.mem, g + bv64(o), 8))
    return x.regs[0] == acc


def _sf_post(e, x):
    g = e.regs[0]
    offs = (
        BTX_GAS_BASE,
        BTX_GAS_SENDER_AUTH,
        BTX_GAS_FIRST_CALL,
        BTX_GAS_SENDER_ACCOUNT,
        BTX_GAS_VALUE_TRANSFER,
        BTX_GAS_PAYLOAD_FLOOR,
    )
    acc = load_le(e.mem, g + bv64(offs[0]), 8)
    for o in offs[1:]:
        acc = _sat_add(acc, load_le(e.mem, g + bv64(o), 8))
    return x.regs[0] == acc


# --- 6. mako_btx_exec_gas_available ---
def _ega_setup(st):
    out, g = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))
    st.regions.append(MemRegion("gas", g, bv64(BTX_GAS_SIZE), writable=False))
    st.path_conds.append(z3.ULE(out, out + bv64(8)))
    st.path_conds.append(z3.ULE(g, g + bv64(BTX_GAS_SIZE)))
    st.path_conds.append(_disjoint(out, bv64(8), g, bv64(BTX_GAS_SIZE)))
    st.path_conds.append(_disjoint(out, bv64(8), st.sp - bv64(256), bv64(512)))
    st.path_conds.append(_disjoint(g, bv64(BTX_GAS_SIZE), st.sp - bv64(256), bv64(512)))


def _gas_args(mem, g):
    return tuple(
        load_le(mem, g + bv64(o), 8)
        for o in (
            BTX_GAS_BASE,
            BTX_GAS_PAYLOAD,
            BTX_GAS_NONCE_KEY,
            BTX_GAS_VALUE_TRANSFER,
            BTX_GAS_ACCOUNT_CHANGES,
            BTX_GAS_SENDER_AUTH,
            BTX_GAS_FIRST_CALL,
            BTX_GAS_SENDER_ACCOUNT,
        )
    )


def _ega_call(st, target, obligations):
    if target == "mako_btx_sender_intrinsic":
        st.regs[0] = UF_SENDER_INTR(*_gas_args(st.mem, st.regs[0]))
        return True
    return False


def _ega_post(e, x):
    out, g, gl = e.regs[0], e.regs[1], e.regs[2]
    si = UF_SENDER_INTR(*_gas_args(e.mem, g))
    return z3.If(
        z3.UGE(gl, si),
        z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out, 8) == gl - si),
        z3.And(
            x.regs[0] == bv64(MAKO_ERR_UNDERFLOW),
            load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
        ),
    )


# --- 7. mako_btx_initcode_gas ---
def _ic_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(8)))


def _ic_post(e, x):
    out, n = e.regs[0], e.regs[1]
    ok = z3.ULE(n, bv64(MAKO_EIP3860_MAX_INITCODE))
    words = z3.LShR(n + bv64(31), bv64(5))
    return z3.If(
        ok,
        z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out, 8) == (words << bv64(1))),
        z3.And(
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
        ),
    )


# --- 8. mako_btx_nonce_manager_addr ---
def _nma_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(20)))


def _nma_post(e, x):
    out = e.regs[0]
    return z3.And(
        load_le(x.mem, out, 8) == bv64(0x3081),
        load_le(x.mem, out + bv64(8), 8) == bv64(0),
        load_le(x.mem, out + bv64(16), 4) == z3.BitVecVal(0x01AA0000, 32),
    )


# --- 9. mako_btx_slot_mapping ---
def _sm_setup(st):
    out, key, base = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("key", key, bv64(32), writable=False))
    st.regions.append(MemRegion("base", base, bv64(32), writable=False))
    for p in (out, key, base):
        st.path_conds.append(z3.ULE(p, p + bv64(32)))
        st.path_conds.append(_disjoint(p, bv64(32), st.sp - bv64(256), bv64(512)))


def _sm_call(st, target, obligations):
    if target == "mako_keccak256":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append(("keccak_len64", z3.Implies(pcond, n == bv64(64))))
        ws = tuple(load_le(st.mem, src + bv64(i * 8), 8) for i in range(8))
        for i in range(4):
            st.mem = store_le(st.mem, dst + bv64(i * 8), UF_K64[i](*ws), 8)
        return True
    return False


def _sm_post(e, x):
    out, key, base = e.regs[0], e.regs[1], e.regs[2]
    ws = _load4(e.mem, key) + _load4(e.mem, base)
    return z3.And(*[load_le(x.mem, out + bv64(i * 8), 8) == UF_K64[i](*ws) for i in range(4)])


# --- 10. mako_btx_nonce_slot ---
def _ns_setup(st):
    out, acc, key = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("acc", acc, bv64(20), writable=False))
    st.regions.append(MemRegion("key", key, bv64(32), writable=False))
    st.path_conds.append(z3.ULE(out, out + bv64(32)))
    st.path_conds.append(z3.ULE(acc, acc + bv64(20)))
    st.path_conds.append(z3.ULE(key, key + bv64(32)))
    st.path_conds.append(_disjoint(out, bv64(32), key, bv64(32)))
    st.path_conds.append(_disjoint(out, bv64(32), acc, bv64(20)))
    for p, sz in ((out, 32), (acc, 20), (key, 32)):
        st.path_conds.append(_disjoint(p, bv64(sz), st.sp - bv64(256), bv64(512)))


def _map_call(st, target, obligations):
    if target == "mako_btx_slot_mapping":
        dst, k, b = st.regs[0], st.regs[1], st.regs[2]
        ws = _load4(st.mem, k) + _load4(st.mem, b)
        for i in range(4):
            st.mem = store_le(st.mem, dst + bv64(i * 8), UF_MAP[i](*ws), 8)
        return True
    return False


def _ns_post(e, x):
    out, acc, key = e.regs[0], e.regs[1], e.regs[2]
    kw = _load4(e.mem, key)
    is_zero = z3.And(*[w == bv64(0) for w in kw])
    # pad32(account20): [0..11]=0, [12..31]=acc[0..19]
    a0 = load_le(e.mem, acc, 8)
    a1 = load_le(e.mem, acc + bv64(8), 8)
    a2 = load_le(e.mem, acc + bv64(16), 4)
    p0 = bv64(0)
    p1 = z3.Concat(z3.Extract(31, 0, a0), z3.BitVecVal(0, 32))
    p2 = z3.Concat(z3.Extract(31, 0, a1), z3.Extract(63, 32, a0))
    p3 = z3.Concat(a2, z3.Extract(63, 32, a1))
    base0 = tuple(bv64(w) for w in NONCES_BASE_WORDS)
    inner = tuple(UF_MAP[i](p0, p1, p2, p3, *base0) for i in range(4))
    final = tuple(UF_MAP[i](*kw, *inner) for i in range(4))
    return z3.If(
        is_zero,
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            *[load_le(x.mem, out + bv64(i * 8), 8) == final[i] for i in range(4)],
        ),
    )


# --- 11. mako_btx_expiring_nonce_slot ---
def _ens_setup(st):
    out, rid = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("rid", rid, bv64(32), writable=False))
    st.path_conds.append(z3.ULE(out, out + bv64(32)))
    st.path_conds.append(z3.ULE(rid, rid + bv64(32)))
    st.path_conds.append(_disjoint(out, bv64(32), rid, bv64(32)))
    st.path_conds.append(_disjoint(out, bv64(32), st.sp - bv64(256), bv64(512)))
    st.path_conds.append(_disjoint(rid, bv64(32), st.sp - bv64(256), bv64(512)))


def _ens_post(e, x):
    out, rid = e.regs[0], e.regs[1]
    rw = _load4(e.mem, rid)
    base1 = tuple(bv64(w) for w in EXPIRING_BASE_WORDS)
    return z3.And(*[
        load_le(x.mem, out + bv64(i * 8), 8) == UF_MAP[i](*rw, *base1) for i in range(4)
    ])


for _spec in (
    ProofSpec(
        name="mako_btx_count_zero_bytes",
        setup=_cz_setup,
        loops=[
            LoopInvariant(
                label=".Lbtx_cz_loop",
                invariant=_cz_inv,
                variant=_cz_var,
                havoc_regs=[2, 3, 4],
                havoc_mem=False,
                havoc_sp=False,
            )
        ],
        postcond=_cz_post,
    ),
    ProofSpec(
        name="mako_btx_data_costs",
        setup=_dc_setup,
        call_handler=_dc_call,
        postcond=_dc_post,
    ),
    ProofSpec(
        name="mako_btx_nonce_key_cost",
        setup=_nkc_setup,
        postcond=_nkc_post,
    ),
    ProofSpec(
        name="mako_btx_sender_intrinsic",
        setup=_gas_setup,
        postcond=_si_post,
    ),
    ProofSpec(
        name="mako_btx_sender_floor",
        setup=_gas_setup,
        postcond=_sf_post,
    ),
    ProofSpec(
        name="mako_btx_exec_gas_available",
        setup=_ega_setup,
        call_handler=_ega_call,
        postcond=_ega_post,
    ),
    ProofSpec(
        name="mako_btx_initcode_gas",
        setup=_ic_setup,
        postcond=_ic_post,
    ),
    ProofSpec(
        name="mako_btx_nonce_manager_addr",
        setup=_nma_setup,
        postcond=_nma_post,
    ),
    ProofSpec(
        name="mako_btx_slot_mapping",
        setup=_sm_setup,
        call_handler=_sm_call,
        postcond=_sm_post,
    ),
    ProofSpec(
        name="mako_btx_nonce_slot",
        setup=_ns_setup,
        call_handler=_map_call,
        postcond=_ns_post,
    ),
    ProofSpec(
        name="mako_btx_expiring_nonce_slot",
        setup=_ens_setup,
        call_handler=_map_call,
        postcond=_ens_post,
    ),
):
    register_spec(_spec)
