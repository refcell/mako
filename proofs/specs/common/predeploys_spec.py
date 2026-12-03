"""Formal verification specs for src/common/consensus/predeploys.S.

Proves bit-exact functional equivalence against all 25 OP Stack / Base L2
predeploy addresses (Predeploys::ALL), SystemAddresses::DEPOSITOR_ACCOUNT,
all 8 protocol upgrade Deployers (0x4210...0000..0007), the 2048-address
0x4200...0000..07ff proxy namespace, EIP-1967 0xc0d3... code-namespace
derivation, and the 4 fee-vault predicates over all 2^160 symbolic addresses.
"""

from __future__ import annotations

import z3

from spec_api import (
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4

PREDEPLOY_HEX = [
    "4200000000000000000000000000000000000000",  # 0: LEGACY_MESSAGE_PASSER
    "4200000000000000000000000000000000000002",  # 1: DEPLOYER_WHITELIST
    "deaddeaddeaddeaddeaddeaddeaddeaddead0000",  # 2: LEGACY_ERC20_ETH
    "4200000000000000000000000000000000000006",  # 3: WETH9
    "4200000000000000000000000000000000000007",  # 4: L2_CROSS_DOMAIN_MESSENGER
    "4200000000000000000000000000000000000010",  # 5: L2_STANDARD_BRIDGE
    "4200000000000000000000000000000000000011",  # 6: SEQUENCER_FEE_VAULT
    "4200000000000000000000000000000000000012",  # 7: BASE_MINTABLE_ERC20_FACTORY
    "4200000000000000000000000000000000000013",  # 8: L1_BLOCK_NUMBER
    "420000000000000000000000000000000000000f",  # 9: GAS_PRICE_ORACLE
    "4200000000000000000000000000000000000042",  # 10: GOVERNANCE_TOKEN
    "4200000000000000000000000000000000000015",  # 11: L1_BLOCK_INFO
    "4200000000000000000000000000000000000016",  # 12: L2_TO_L1_MESSAGE_PASSER
    "4200000000000000000000000000000000000014",  # 13: L2_ERC721_BRIDGE
    "4200000000000000000000000000000000000017",  # 14: BASE_MINTABLE_ERC721_FACTORY
    "4200000000000000000000000000000000000018",  # 15: PROXY_ADMIN
    "4200000000000000000000000000000000000019",  # 16: BASE_FEE_VAULT
    "420000000000000000000000000000000000001a",  # 17: L1_FEE_VAULT
    "4200000000000000000000000000000000000020",  # 18: SCHEMA_REGISTRY
    "4200000000000000000000000000000000000021",  # 19: EAS
    "000f3df6d732807ef1319fb7b8bb8522d0beac02",  # 20: BEACON_BLOCK_ROOT
    "420000000000000000000000000000000000001b",  # 21: OPERATOR_FEE_VAULT
    "4200000000000000000000000000000000000022",  # 22: CROSS_L2_INBOX
    "4200000000000000000000000000000000000023",  # 23: L2_TO_L2_XDM
    "4200000000000000000000000000000000000030",  # 24: BASE_TIME
]
PREDEPLOY_BYTES = [bytes.fromhex(h) for h in PREDEPLOY_HEX]
DEPOSITOR_BYTES = bytes.fromhex("deaddeaddeaddeaddeaddeaddeaddeaddead0001")
FEE_VAULT_IDS = (6, 16, 17, 21)


def _addr_eq(mem, ptr, expected: bytes):
    w0 = int.from_bytes(expected[0:8], "little")
    w1 = int.from_bytes(expected[8:16], "little")
    w2 = int.from_bytes(expected[16:20], "little")
    return z3.And(
        load_le(mem, ptr, 8) == bv64(w0),
        load_le(mem, ptr + bv64(8), 8) == bv64(w1),
        load_le(mem, ptr + bv64(16), 4) == z3.BitVecVal(w2, 32),
    )


def _unchanged20(e_mem, x_mem, ptr):
    return z3.And(
        load_le(x_mem, ptr, 8) == load_le(e_mem, ptr, 8),
        load_le(x_mem, ptr + bv64(8), 8) == load_le(e_mem, ptr + bv64(8), 8),
        load_le(x_mem, ptr + bv64(16), 4) == load_le(e_mem, ptr + bv64(16), 4),
    )


def _in_namespace(mem, ptr):
    w0 = load_le(mem, ptr, 8)
    w1 = load_le(mem, ptr + bv64(8), 8)
    w2 = load_le(mem, ptr + bv64(16), 4)
    return z3.And(
        w0 == bv64(0x42),
        w1 == bv64(0),
        z3.Extract(15, 0, w2) == z3.BitVecVal(0, 16),
        z3.ULT(z3.Extract(23, 16, w2), z3.BitVecVal(8, 8)),
    )


def _disjoint(a, alen, b, blen):
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


# --- 1. mako_predeploy_addr ---
def _pa_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(20)))
    st.path_conds.append(_disjoint(out, bv64(20), st.sp - bv64(256), bv64(512)))


def _pa_post(e, x):
    out, idx = e.regs[0], e.regs[1]
    checks = []
    for i, raw in enumerate(PREDEPLOY_BYTES):
        checks.append(z3.Implies(idx == bv64(i), _addr_eq(x.mem, out, raw)))
    return z3.If(
        z3.ULT(idx, bv64(25)),
        z3.And(x.regs[0] == bv64(MAKO_OK), *checks),
        z3.And(x.regs[0] == bv64(MAKO_ERR_BOUNDS), _unchanged20(e.mem, x.mem, out)),
    )


# --- 2. mako_predeploy_classify ---
def _pc_setup(st):
    addr = st.regs[0]
    st.regions.append(MemRegion("addr", addr, bv64(20), writable=False))
    st.path_conds.append(z3.ULE(addr, addr + bv64(20)))


def _pc_post(e, x):
    addr = e.regs[0]
    expected = bv64(MAKO_ERR_INVALID)
    for i in range(len(PREDEPLOY_BYTES) - 1, -1, -1):
        expected = z3.If(_addr_eq(e.mem, addr, PREDEPLOY_BYTES[i]), bv64(i), expected)
    return x.regs[0] == expected


# --- 3. mako_predeploy_is_in_namespace ---
def _ns_post(e, x):
    addr = e.regs[0]
    return x.regs[0] == z3.If(_in_namespace(e.mem, addr), bv64(1), bv64(0))


# --- 4. mako_predeploy_code_addr ---
def _ca_setup(st):
    out, proxy = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.regions.append(MemRegion("proxy", proxy, bv64(20), writable=False))
    st.path_conds.append(z3.ULE(out, out + bv64(20)))
    st.path_conds.append(z3.ULE(proxy, proxy + bv64(20)))
    st.path_conds.append(_disjoint(out, bv64(20), st.sp - bv64(256), bv64(512)))


def _ca_post(e, x):
    out, proxy = e.regs[0], e.regs[1]
    in_ns = _in_namespace(e.mem, proxy)
    prx_w2 = load_le(e.mem, proxy + bv64(16), 4)
    exp_w2 = z3.Concat(z3.Extract(31, 16, prx_w2), z3.BitVecVal(0xD3C0, 16))
    return z3.If(
        in_ns,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out, 8) == bv64(0xD3C0D3C0D3C0D3C0),
            load_le(x.mem, out + bv64(8), 8) == bv64(0xD3C0D3C0D3C0D3C0),
            load_le(x.mem, out + bv64(16), 4) == exp_w2,
        ),
        z3.And(x.regs[0] == bv64(MAKO_ERR_INVALID), _unchanged20(e.mem, x.mem, out)),
    )


# --- 5. mako_predeploy_is_fee_vault ---
def _fv_post(e, x):
    addr = e.regs[0]
    is_fv = z3.Or(*[_addr_eq(e.mem, addr, PREDEPLOY_BYTES[i]) for i in FEE_VAULT_IDS])
    return x.regs[0] == z3.If(is_fv, bv64(1), bv64(0))


# --- 6. mako_predeploy_is_depositor ---
def _id_post(e, x):
    addr = e.regs[0]
    return x.regs[0] == z3.If(_addr_eq(e.mem, addr, DEPOSITOR_BYTES), bv64(1), bv64(0))


# --- 7. mako_predeploy_depositor_addr ---
def _dep_addr_post(e, x):
    return _addr_eq(x.mem, e.regs[0], DEPOSITOR_BYTES)


# --- 8. mako_deployer_addr ---
def _da_post(e, x):
    out, idx = e.regs[0], e.regs[1]
    checks = []
    for i in range(8):
        raw = bytes([0x42, 0x10]) + bytes(17) + bytes([i])
        checks.append(z3.Implies(idx == bv64(i), _addr_eq(x.mem, out, raw)))
    return z3.If(
        z3.ULT(idx, bv64(8)),
        z3.And(x.regs[0] == bv64(MAKO_OK), *checks),
        z3.And(x.regs[0] == bv64(MAKO_ERR_BOUNDS), _unchanged20(e.mem, x.mem, out)),
    )


# --- 9. mako_deployer_classify ---
def _dc_post(e, x):
    addr = e.regs[0]
    expected = bv64(MAKO_ERR_INVALID)
    for i in range(7, -1, -1):
        raw = bytes([0x42, 0x10]) + bytes(17) + bytes([i])
        expected = z3.If(_addr_eq(e.mem, addr, raw), bv64(i), expected)
    return x.regs[0] == expected


for _spec in (
    ProofSpec(name="mako_predeploy_addr", setup=_pa_setup, postcond=_pa_post),
    ProofSpec(name="mako_predeploy_classify", setup=_pc_setup, postcond=_pc_post),
    ProofSpec(name="mako_predeploy_is_in_namespace", setup=_pc_setup, postcond=_ns_post),
    ProofSpec(name="mako_predeploy_code_addr", setup=_ca_setup, postcond=_ca_post),
    ProofSpec(name="mako_predeploy_is_fee_vault", setup=_pc_setup, postcond=_fv_post),
    ProofSpec(name="mako_predeploy_is_depositor", setup=_pc_setup, postcond=_id_post),
    ProofSpec(name="mako_predeploy_depositor_addr", setup=_pa_setup, postcond=_dep_addr_post),
    ProofSpec(name="mako_deployer_addr", setup=_pa_setup, postcond=_da_post),
    ProofSpec(name="mako_deployer_classify", setup=_pc_setup, postcond=_dc_post),
):
    register_spec(_spec)
