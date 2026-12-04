"""Formal verification specs for src/common/genesis/chain_config.S (24 functions).

Verifies:
  - 4-network Base ChainConfig identity, dual name resolvers, selector formatter
  - Full 160B ChainConfig loader, 4-network UpgradeConfig loader (Zenith always None)
  - Zeronet 128B genesis anchor, unsafe block signers, Beryl/Cobalt activation admins
  - BaseChainSpec::validate_beryl_activation_admin
  - Superchain FeeParams validation & FeeInfo default resolution
  - RollupConfig::check_ecotone_l1_system_config_scalar & MakoChainCfg structural validator
  - Cascading genesis header HDR_FLAGS derivation, spec validation, canonical builder,
    keccak256 sealer, and full genesis header validator.
"""

from typing import Any, Dict, List, Tuple
import z3

from aarch64_sem import SymState, bv64, check_mem_access, load_le
from spec_api import (
    MemRegion,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
    store_le,
)

# Error codes
_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)
_NONE_TS = bv64(0xFFFFFFFFFFFFFFFF)

# Chain IDs & kinds
_MAINNET_ID = 8453
_SEPOLIA_ID = 84532
_DEVNET_ID = 84538453
_ZERONET_ID = 763360

_KIND_MAINNET = 0
_KIND_SEPOLIA = 1
_KIND_DEVNET = 2
_KIND_ZERONET = 3

# Upgrade IDs
_UPG_CANYON = 2
_UPG_ECOTONE = 4
_UPG_ISTHMUS = 9
_UPG_BERYL = 12
_UPG_COBALT = 13

# Struct sizes & offsets
_CCFG_SIZE = 160
_SCHED_SIZE = 128
_GEN_SIZE = 128
_FP_SIZE = 32
_GHDR_SIZE = 144
_HDR_SIZE = 720

_HDR_FLAGS = 0
_HDR_NUMBER = 8
_HDR_GAS_LIMIT = 16
_HDR_GAS_USED = 24
_HDR_TIMESTAMP = 32
_HDR_BASE_FEE = 40
_HDR_BLOB_GAS_USED = 48
_HDR_EXCESS_BLOB_GAS = 56
_HDR_NONCE = 64
_HDR_BENEFICIARY = 72
_HDR_EXTRA_DATA = 96
_HDR_PARENT_HASH = 112
_HDR_OMMERS_HASH = 144
_HDR_STATE_ROOT = 176
_HDR_TXS_ROOT = 208
_HDR_RECEIPTS_ROOT = 240
_HDR_MIX_HASH = 272
_HDR_DIFFICULTY = 304
_HDR_WITHDRAWALS_ROOT = 336
_HDR_BEACON_ROOT = 368
_HDR_REQUESTS_HASH = 400
_HDR_BLOOM = 432
_HDR_HASH = 688

_GHDR_TIMESTAMP = 0
_GHDR_GAS_LIMIT = 8
_GHDR_BASE_FEE = 16
_GHDR_FLAGS = 24
_GHDR_EXTRA_PTR = 32
_GHDR_EXTRA_LEN = 40
_GHDR_COINBASE = 48
_GHDR_STATE_ROOT = 72
_GHDR_PASSER_ROOT = 104

# Canonical ChainConfig 20-qword records
_CCFG_RECS = {
    _MAINNET_ID: [
        8453, 1, 0, 2, 3600, 600, 300, 6, 50, 250,
        17481768, 0, 1686789347, 30000000, 20000, 3, 188, 684000, 0, 1000000000,
    ],
    _SEPOLIA_ID: [
        84532, 11155111, 1, 2, 3600, 600, 300, 10, 50, 250,
        4370868, 0, 1695768288, 25000000, 20000, 3, 2100, 1000000, 0, 1000000000,
    ],
    _DEVNET_ID: [
        84538453, 1337, 2, 2, 3600, 600, 300, 6, 50, 250,
        0, 0, 0, 30000000, 10000, 2, 0, 0, 0, 0,
    ],
    _ZERONET_ID: [
        763360, 560048, 3, 2, 3600, 600, 300, 6, 50, 250,
        3083762, 0, 1782348588, 25000000, 20000, 31, 0, 0x000C3C9D00000558, 1, 1000000000,
    ],
}

# Canonical 20-byte addresses
_SIGNERS = {
    _MAINNET_ID: bytes.fromhex("af6e19be0f9ce7f8afd49a1824851023a8249e8a"),
    _SEPOLIA_ID: bytes.fromhex("b830b99c95ea32300039624cb567d324d4b1d83c"),
    _ZERONET_ID: bytes.fromhex("cf17274338d3128f6c96d9af54511a17e8b38a08"),
}

_ADMINS = {
    _MAINNET_ID: bytes.fromhex("ce3a3bee7e72e2a24079f3c0cb3b97740ed425a9"),
    _SEPOLIA_ID: bytes.fromhex("5f43072722f59964d886cbb507f6a85ca0759d42"),
    _DEVNET_ID: bytes.fromhex("9965507d1a55bcc2695c58ba16fb37d819b0a4dc"),
    _ZERONET_ID: bytes.fromhex("f5969a85a555671eed766c4ff0c61426aa626b11"),
}

_ZERONET_ANCHOR_BYTES = (
    bytes.fromhex("acb2c60e3887888b5111b05c8d8f32e2761c7d4a0f10562d199253ab072c3a71")
    + bytes.fromhex("572a15dd7e69df35913f7f2217376609fc20d59276169977de92c01684637162")
    + (3083762).to_bytes(8, "little")
    + (1782348588).to_bytes(8, "little")
    + (25000000).to_bytes(8, "little")
    + (0).to_bytes(8, "little")
    + (0x000C3C9D00000558).to_bytes(8, "little")
    + bytes.fromhex("4c810fec547f6c143db51953af51a1de79bead2100000000")
)

_EMPTY_ROOT = bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
_EMPTY_OMMERS = bytes.fromhex("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347")
_EMPTY_REQS = bytes.fromhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

_CTX: Dict[str, Any] = {}


def _disjoint(a: z3.BitVecRef, sa: int, b: z3.BitVecRef, sb: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(sa), b), z3.ULE(b + bv64(sb), a))


def _kind_expr(cid: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(
        cid == bv64(_MAINNET_ID),
        bv64(_KIND_MAINNET),
        z3.If(
            cid == bv64(_SEPOLIA_ID),
            bv64(_KIND_SEPOLIA),
            z3.If(
                cid == bv64(_DEVNET_ID),
                bv64(_KIND_DEVNET),
                z3.If(cid == bv64(_ZERONET_ID), bv64(_KIND_ZERONET), _ERR_NOT_FOUND),
            ),
        ),
    )


def _bytes_eq_const(mem: Any, ptr: z3.BitVecRef, data: bytes) -> z3.BoolRef:
    checks = []
    n = len(data)
    off = 0
    while off + 8 <= n:
        w = int.from_bytes(data[off : off + 8], "little")
        checks.append(load_le(mem, ptr + bv64(off), 8) == bv64(w))
        off += 8
    while off + 4 <= n:
        w = int.from_bytes(data[off : off + 4], "little")
        checks.append(z3.ZeroExt(32, load_le(mem, ptr + bv64(off), 4)) == bv64(w))
        off += 4
    while off < n:
        checks.append(z3.ZeroExt(56, load_le(mem, ptr + bv64(off), 1)) == bv64(data[off]))
        off += 1
    return z3.And(*checks)


def _store_bytes_const(mem: Any, ptr: z3.BitVecRef, data: bytes) -> Any:
    off = 0
    n = len(data)
    while off + 8 <= n:
        w = int.from_bytes(data[off : off + 8], "little")
        mem = store_le(mem, ptr + bv64(off), bv64(w), 8)
        off += 8
    return mem


def _mem_eq_bytes(m1: Any, p1: z3.BitVecRef, m2: Any, p2: z3.BitVecRef, nbytes: int) -> z3.BoolRef:
    checks = []
    off = 0
    while off + 8 <= nbytes:
        checks.append(load_le(m1, p1 + bv64(off), 8) == load_le(m2, p2 + bv64(off), 8))
        off += 8
    while off + 4 <= nbytes:
        checks.append(load_le(m1, p1 + bv64(off), 4) == load_le(m2, p2 + bv64(off), 4))
        off += 4
    return z3.And(*checks)


def _is_zero_mem(mem: Any, ptr: z3.BitVecRef, nbytes: int) -> z3.BoolRef:
    return z3.And(*[load_le(mem, ptr + bv64(off), 8) == bv64(0) for off in range(0, nbytes, 8)])


def _expected_hdr_flags_expr(
    gas_limit: z3.BitVecRef, flags: z3.BitVecRef, extra_len: z3.BitVecRef
) -> z3.BitVecRef:
    valid = z3.And(
        gas_limit != bv64(0),
        (flags & ~bv64(0x3F)) == bv64(0),
        z3.ULE(extra_len, bv64(32)),
        z3.Implies((flags & bv64(16)) != bv64(0), (flags & bv64(8)) != bv64(0)),
        z3.Implies((flags & bv64(16)) != bv64(0), extra_len == bv64(17)),
        z3.Implies((flags & bv64(32)) != bv64(0), (flags & bv64(8)) != bv64(0)),
        z3.Implies((flags & bv64(8)) != bv64(0), (flags & bv64(4)) != bv64(0)),
        z3.Implies((flags & bv64(4)) != bv64(0), (flags & bv64(2)) != bv64(0)),
    )
    mapped = (
        (flags & bv64(3))
        | z3.If((flags & bv64(4)) != bv64(0), bv64(28), bv64(0))
        | z3.If((flags & bv64(8)) != bv64(0), bv64(32), bv64(0))
    )
    return z3.If(valid, mapped, _ERR_INVALID)


# ---------------------------------------------------------------------------
# 1. mako_ccfg_kind_by_chain_id
# ---------------------------------------------------------------------------
def _post_kind_by_cid(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == _kind_expr(e.regs[0])


register_spec(ProofSpec(name="mako_ccfg_kind_by_chain_id", postcond=_post_kind_by_cid))


# ---------------------------------------------------------------------------
# 2. mako_ccfg_chain_id_by_kind
# ---------------------------------------------------------------------------
def _post_cid_by_kind(e: SymState, x: SymState) -> z3.BoolRef:
    k = e.regs[0]
    exp = z3.If(
        k == bv64(0),
        bv64(_MAINNET_ID),
        z3.If(
            k == bv64(1),
            bv64(_SEPOLIA_ID),
            z3.If(
                k == bv64(2),
                bv64(_DEVNET_ID),
                z3.If(k == bv64(3), bv64(_ZERONET_ID), _ERR_INVALID),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_ccfg_chain_id_by_kind", postcond=_post_cid_by_kind))


# ---------------------------------------------------------------------------
# 3. mako_ccfg_by_name
# ---------------------------------------------------------------------------
def _setup_name(st: SymState) -> None:
    p = z3.BitVec("name_ptr", 64)
    st.regs[0] = p
    st.regions.append(MemRegion("name", p, bv64(16), writable=False))


def _by_name_expr(mem: Any, p: z3.BitVecRef, n: z3.BitVecRef) -> z3.BitVecRef:
    is_dev = z3.And(n == bv64(3), _bytes_eq_const(mem, p, b"dev"))
    is_base = z3.And(n == bv64(4), _bytes_eq_const(mem, p, b"base"))
    is_bsep = z3.And(
        n == bv64(12),
        z3.Or(
            _bytes_eq_const(mem, p, b"base-sepolia"),
            _bytes_eq_const(mem, p, b"base_sepolia"),
        ),
    )
    is_bzero = z3.And(n == bv64(12), _bytes_eq_const(mem, p, b"base-zeronet"))
    return z3.If(
        is_dev,
        bv64(_KIND_DEVNET),
        z3.If(
            is_base,
            bv64(_KIND_MAINNET),
            z3.If(
                is_bsep,
                bv64(_KIND_SEPOLIA),
                z3.If(is_bzero, bv64(_KIND_ZERONET), _ERR_NOT_FOUND),
            ),
        ),
    )


def _post_by_name(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == _by_name_expr(e.mem, e.regs[0], e.regs[1])


register_spec(ProofSpec(name="mako_ccfg_by_name", setup=_setup_name, postcond=_post_by_name))


# ---------------------------------------------------------------------------
# 4. mako_ccfg_from_base_chain
# ---------------------------------------------------------------------------
def _from_base_expr(mem: Any, p: z3.BitVecRef, n: z3.BitVecRef) -> z3.BitVecRef:
    is_dev = z3.And(n == bv64(3), _bytes_eq_const(mem, p, b"dev"))
    is_main = z3.And(n == bv64(7), _bytes_eq_const(mem, p, b"mainnet"))
    is_sep = z3.And(n == bv64(7), _bytes_eq_const(mem, p, b"sepolia"))
    is_zero = z3.And(n == bv64(7), _bytes_eq_const(mem, p, b"zeronet"))
    return z3.If(
        is_dev,
        bv64(_KIND_DEVNET),
        z3.If(
            is_main,
            bv64(_KIND_MAINNET),
            z3.If(
                is_sep,
                bv64(_KIND_SEPOLIA),
                z3.If(is_zero, bv64(_KIND_ZERONET), _ERR_NOT_FOUND),
            ),
        ),
    )


def _post_from_base(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == _from_base_expr(e.mem, e.regs[0], e.regs[1])


register_spec(
    ProofSpec(name="mako_ccfg_from_base_chain", setup=_setup_name, postcond=_post_from_base)
)


# ---------------------------------------------------------------------------
# 5. mako_ccfg_by_any_name
# ---------------------------------------------------------------------------
def _call_by_any(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    p, n = st.regs[0], st.regs[1]
    obls.append((f"any_p_{st.pc:x}", z3.Implies(pcond, p == _CTX["p"])))
    obls.append((f"any_n_{st.pc:x}", z3.Implies(pcond, n == _CTX["n"])))
    if target == "mako_ccfg_from_base_chain":
        res = _from_base_expr(st.mem, p, n)
    elif target == "mako_ccfg_by_name":
        res = _by_name_expr(st.mem, p, n)
    else:
        raise ValueError(f"unexpected call {target}")
    clobber_caller_saved(st, f"{target}_{st.steps}")
    st.regs[0] = res


def _setup_by_any(st: SymState) -> None:
    _CTX.clear()
    _setup_name(st)
    _CTX["p"] = st.regs[0]
    _CTX["n"] = st.regs[1]


def _post_by_any(e: SymState, x: SymState) -> z3.BoolRef:
    r1 = _from_base_expr(e.mem, e.regs[0], e.regs[1])
    r2 = _by_name_expr(e.mem, e.regs[0], e.regs[1])
    return x.regs[0] == z3.If(r1 != _ERR_NOT_FOUND, r1, r2)


register_spec(
    ProofSpec(
        name="mako_ccfg_by_any_name",
        setup=_setup_by_any,
        call_handler=_call_by_any,
        postcond=_post_by_any,
    )
)


# ---------------------------------------------------------------------------
# 6. mako_ccfg_selector
# ---------------------------------------------------------------------------
def _setup_selector(st: SymState) -> None:
    dst = z3.BitVec("dst", 64)
    st.regs[0] = dst
    st.regions.append(MemRegion("dst", dst, bv64(64), writable=True))


def _call_kind(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_ccfg_kind_by_chain_id":
        res = _kind_expr(st.regs[0])
        clobber_caller_saved(st, f"kind_{st.steps}")
        st.regs[0] = res
        return
    raise ValueError(f"unexpected call {target}")


def _post_selector(e: SymState, x: SymState) -> z3.BoolRef:
    dst, cap, cid = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        z3.Implies(
            cid == bv64(_MAINNET_ID),
            z3.If(
                z3.ULT(cap, bv64(7)),
                x.regs[0] == _ERR_BOUNDS,
                z3.And(x.regs[0] == bv64(7), _bytes_eq_const(x.mem, dst, b"mainnet")),
            ),
        ),
        z3.Implies(
            cid == bv64(_SEPOLIA_ID),
            z3.If(
                z3.ULT(cap, bv64(7)),
                x.regs[0] == _ERR_BOUNDS,
                z3.And(x.regs[0] == bv64(7), _bytes_eq_const(x.mem, dst, b"sepolia")),
            ),
        ),
        z3.Implies(
            cid == bv64(_DEVNET_ID),
            z3.If(
                z3.ULT(cap, bv64(3)),
                x.regs[0] == _ERR_BOUNDS,
                z3.And(x.regs[0] == bv64(3), _bytes_eq_const(x.mem, dst, b"dev")),
            ),
        ),
        z3.Implies(
            cid == bv64(_ZERONET_ID),
            z3.If(
                z3.ULT(cap, bv64(7)),
                x.regs[0] == _ERR_BOUNDS,
                z3.And(x.regs[0] == bv64(7), _bytes_eq_const(x.mem, dst, b"zeronet")),
            ),
        ),
        z3.Implies(
            z3.And(
                cid != bv64(_MAINNET_ID),
                cid != bv64(_SEPOLIA_ID),
                cid != bv64(_DEVNET_ID),
                cid != bv64(_ZERONET_ID),
            ),
            x.regs[0] == _ERR_NOT_FOUND,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_selector",
        setup=_setup_selector,
        call_handler=_call_kind,
        postcond=_post_selector,
    )
)


# ---------------------------------------------------------------------------
# 7. mako_ccfg_load
# ---------------------------------------------------------------------------
def _setup_load(st: SymState) -> None:
    out = z3.BitVec("out", 64)
    st.regs[0] = out
    st.regions.append(MemRegion("out", out, bv64(_CCFG_SIZE), writable=True))


def _post_load(e: SymState, x: SymState) -> z3.BoolRef:
    out, cid = e.regs[0], e.regs[1]
    conds = []
    for k_id, vals in _CCFG_RECS.items():
        fields = z3.And(
            *[load_le(x.mem, out + bv64(i * 8), 8) == bv64(v) for i, v in enumerate(vals)]
        )
        conds.append(z3.Implies(cid == bv64(k_id), z3.And(x.regs[0] == _OK, fields)))
    conds.append(
        z3.Implies(
            z3.And(*[cid != bv64(k_id) for k_id in _CCFG_RECS]),
            x.regs[0] == _ERR_NOT_FOUND,
        )
    )
    return z3.And(*conds)


register_spec(
    ProofSpec(
        name="mako_ccfg_load",
        setup=_setup_load,
        call_handler=_call_kind,
        postcond=_post_load,
    )
)


# ---------------------------------------------------------------------------
# 8. mako_ccfg_load_upgrades
# ---------------------------------------------------------------------------
def _setup_load_upg(st: SymState) -> None:
    _CTX.clear()
    out = z3.BitVec("out", 64)
    st.regs[0] = out
    st.regions.append(MemRegion("out", out, bv64(_SCHED_SIZE), writable=True))
    _CTX["out"] = out
    _CTX["cid"] = st.regs[1]


def _call_load_upg(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_ccfg_kind_by_chain_id":
        res = _kind_expr(st.regs[0])
        clobber_caller_saved(st, f"kind_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_sched_init_chain":
        obls.append((f"si_out_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["out"])))
        obls.append((f"si_cid_{st.pc:x}", z3.Implies(pcond, st.regs[1] == _CTX["cid"])))
        obls.append(
            (
                f"si_known_{st.pc:x}",
                z3.Implies(
                    pcond,
                    z3.Or(st.regs[1] == bv64(_MAINNET_ID), st.regs[1] == bv64(_SEPOLIA_ID)),
                ),
            )
        )
        st.mem = store_le(st.mem, st.regs[0] + bv64(120), _NONE_TS, 8)
        clobber_caller_saved(st, f"si_{st.steps}")
        st.regs[0] = _OK
        return
    raise ValueError(f"unexpected call {target}")


def _post_load_upg(e: SymState, x: SymState) -> z3.BoolRef:
    out, cid = e.regs[0], e.regs[1]
    dev_exp = [0, 0, 0, 0, 0, 0, 0, 0xFFFFFFFFFFFFFFFF, 0, 0, 0] + [0xFFFFFFFFFFFFFFFF] * 5
    z_ts = 1782348588
    zero_exp = (
        [z_ts] * 7
        + [0xFFFFFFFFFFFFFFFF, z_ts, z_ts, z_ts + 300, z_ts + 600]
        + [0xFFFFFFFFFFFFFFFF] * 4
    )
    dev_ok = z3.And(
        *[load_le(x.mem, out + bv64(i * 8), 8) == bv64(v) for i, v in enumerate(dev_exp)]
    )
    zero_ok = z3.And(
        *[load_le(x.mem, out + bv64(i * 8), 8) == bv64(v) for i, v in enumerate(zero_exp)]
    )
    return z3.And(
        z3.Implies(
            z3.Or(cid == bv64(_MAINNET_ID), cid == bv64(_SEPOLIA_ID)),
            z3.And(x.regs[0] == _OK, load_le(x.mem, out + bv64(120), 8) == _NONE_TS),
        ),
        z3.Implies(cid == bv64(_DEVNET_ID), z3.And(x.regs[0] == _OK, dev_ok)),
        z3.Implies(cid == bv64(_ZERONET_ID), z3.And(x.regs[0] == _OK, zero_ok)),
        z3.Implies(
            z3.And(
                cid != bv64(_MAINNET_ID),
                cid != bv64(_SEPOLIA_ID),
                cid != bv64(_DEVNET_ID),
                cid != bv64(_ZERONET_ID),
            ),
            x.regs[0] == _ERR_NOT_FOUND,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_load_upgrades",
        setup=_setup_load_upg,
        call_handler=_call_load_upg,
        postcond=_post_load_upg,
    )
)


# ---------------------------------------------------------------------------
# 9. mako_ccfg_zeronet_anchor
# ---------------------------------------------------------------------------
def _setup_anchor(st: SymState) -> None:
    out = z3.BitVec("out", 64)
    st.regs[0] = out
    st.regions.append(MemRegion("out", out, bv64(_GEN_SIZE), writable=True))


def _post_anchor(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.And(x.regs[0] == _OK, _bytes_eq_const(x.mem, e.regs[0], _ZERONET_ANCHOR_BYTES))


register_spec(
    ProofSpec(name="mako_ccfg_zeronet_anchor", setup=_setup_anchor, postcond=_post_anchor)
)


# ---------------------------------------------------------------------------
# 10. mako_ccfg_unsafe_signer
# ---------------------------------------------------------------------------
def _setup_addr20(st: SymState) -> None:
    out = z3.BitVec("out20", 64)
    st.regs[0] = out
    st.regions.append(MemRegion("out20", out, bv64(20), writable=True))


def _post_signer(e: SymState, x: SymState) -> z3.BoolRef:
    out, cid = e.regs[0], e.regs[1]
    conds = [
        z3.Implies(cid == bv64(k), z3.And(x.regs[0] == _OK, _bytes_eq_const(x.mem, out, addr)))
        for k, addr in _SIGNERS.items()
    ]
    conds.append(
        z3.Implies(z3.And(*[cid != bv64(k) for k in _SIGNERS]), x.regs[0] == _ERR_NOT_FOUND)
    )
    return z3.And(*conds)


register_spec(
    ProofSpec(
        name="mako_ccfg_unsafe_signer",
        setup=_setup_addr20,
        call_handler=_call_kind,
        postcond=_post_signer,
    )
)


# ---------------------------------------------------------------------------
# 11. mako_ccfg_activation_admin
# ---------------------------------------------------------------------------
def _post_admin(e: SymState, x: SymState) -> z3.BoolRef:
    out, cid, upg = e.regs[0], e.regs[1], e.regs[2]
    upg_ok = z3.Or(upg == bv64(_UPG_BERYL), upg == bv64(_UPG_COBALT))
    conds = [
        z3.Implies(
            z3.And(upg_ok, cid == bv64(k)),
            z3.And(x.regs[0] == _OK, _bytes_eq_const(x.mem, out, addr)),
        )
        for k, addr in _ADMINS.items()
    ]
    conds.append(
        z3.Implies(
            z3.Or(z3.Not(upg_ok), z3.And(*[cid != bv64(k) for k in _ADMINS])),
            x.regs[0] == _ERR_NOT_FOUND,
        )
    )
    return z3.And(*conds)


register_spec(
    ProofSpec(
        name="mako_ccfg_activation_admin",
        setup=_setup_addr20,
        call_handler=_call_kind,
        postcond=_post_admin,
    )
)


# ---------------------------------------------------------------------------
# 12. mako_ccfg_validate_beryl_admin
# ---------------------------------------------------------------------------
def _setup_vba(st: SymState) -> None:
    admin = z3.BitVec("admin20", 64)
    st.regs[2] = admin
    st.regions.append(MemRegion("admin20", admin, bv64(20), writable=False))


def _post_vba(e: SymState, x: SymState) -> z3.BoolRef:
    ts, has_admin, admin = e.regs[0], e.regs[1], e.regs[2]
    non_zero = z3.Or(
        load_le(e.mem, admin, 8) != bv64(0),
        load_le(e.mem, admin + bv64(8), 8) != bv64(0),
        load_le(e.mem, admin + bv64(16), 4) != z3.BitVecVal(0, 32),
    )
    ok = z3.Or(ts == _NONE_TS, z3.And(has_admin != bv64(0), non_zero))
    return x.regs[0] == z3.If(ok, _OK, _ERR_INVALID)


register_spec(
    ProofSpec(name="mako_ccfg_validate_beryl_admin", setup=_setup_vba, postcond=_post_vba)
)


# ---------------------------------------------------------------------------
# 13. mako_ccfg_fee_params_validate
# ---------------------------------------------------------------------------
def _setup_fpv(st: SymState) -> None:
    fp = z3.BitVec("fp", 64)
    st.regs[0] = fp
    st.regions.append(MemRegion("fp", fp, bv64(_FP_SIZE), writable=False))


def _fp_valid(d: z3.BitVecRef, el: z3.BitVecRef, dc: z3.BitVecRef) -> z3.BoolRef:
    u32_max = bv64(0xFFFFFFFF)
    return z3.And(
        d != bv64(0),
        el != bv64(0),
        dc != bv64(0),
        z3.ULE(d, u32_max),
        z3.ULE(el, u32_max),
        z3.ULE(dc, u32_max),
    )


def _post_fpv(e: SymState, x: SymState) -> z3.BoolRef:
    fp = e.regs[0]
    d = load_le(e.mem, fp, 8)
    el = load_le(e.mem, fp + bv64(8), 8)
    dc = load_le(e.mem, fp + bv64(16), 8)
    return x.regs[0] == z3.If(_fp_valid(d, el, dc), _OK, _ERR_INVALID)


register_spec(
    ProofSpec(name="mako_ccfg_fee_params_validate", setup=_setup_fpv, postcond=_post_fpv)
)


# ---------------------------------------------------------------------------
# 14. mako_ccfg_fee_params_resolve
# ---------------------------------------------------------------------------
def _setup_fpr(st: SymState) -> None:
    out = z3.BitVec("fp_out", 64)
    info = z3.BitVec("fp_in", 64)
    st.regs[0] = out
    st.regs[1] = info
    st.regions.append(MemRegion("fp_out", out, bv64(_FP_SIZE), writable=True))
    st.regions.append(MemRegion("fp_in", info, bv64(_FP_SIZE), writable=False))
    st.path_conds.append(_disjoint(out, _FP_SIZE, info, _FP_SIZE))


def _call_fpr(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_ccfg_fee_params_validate":
        p = st.regs[0]
        check_mem_access(st, p, _FP_SIZE, False, obls, f"fpv_{st.pc:x}")
        d = load_le(st.mem, p, 8)
        el = load_le(st.mem, p + bv64(8), 8)
        dc = load_le(st.mem, p + bv64(16), 8)
        res = z3.If(_fp_valid(d, el, dc), _OK, _ERR_INVALID)
        clobber_caller_saved(st, f"fpv_{st.steps}")
        st.regs[0] = res
        return
    raise ValueError(f"unexpected call {target}")


def _post_fpr(e: SymState, x: SymState) -> z3.BoolRef:
    out, info, cid = e.regs[0], e.regs[1], e.regs[2]
    fl = load_le(e.mem, info + bv64(24), 8)
    d = z3.If((fl & bv64(2)) != bv64(0), load_le(e.mem, info, 8), bv64(50))
    el_def = z3.If(cid == bv64(_SEPOLIA_ID), bv64(10), bv64(6))
    el = z3.If((fl & bv64(1)) != bv64(0), load_le(e.mem, info + bv64(8), 8), el_def)
    dc = z3.If((fl & bv64(4)) != bv64(0), load_le(e.mem, info + bv64(16), 8), bv64(250))
    return z3.And(
        load_le(x.mem, out, 8) == d,
        load_le(x.mem, out + bv64(8), 8) == el,
        load_le(x.mem, out + bv64(16), 8) == dc,
        load_le(x.mem, out + bv64(24), 8) == bv64(7),
        x.regs[0] == z3.If(_fp_valid(d, el, dc), _OK, _ERR_INVALID),
    )


register_spec(
    ProofSpec(
        name="mako_ccfg_fee_params_resolve",
        setup=_setup_fpr,
        call_handler=_call_fpr,
        postcond=_post_fpr,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_ccfg_check_ecotone_scalar
# ---------------------------------------------------------------------------
def _setup_scalar32(st: SymState) -> None:
    p = z3.BitVec("scalar32", 64)
    st.regs[0] = p
    st.regions.append(MemRegion("scalar32", p, bv64(32), writable=False))


def _post_ecotone_scalar(e: SymState, x: SymState) -> z3.BoolRef:
    p = e.regs[0]
    ver = z3.ZeroExt(56, load_le(e.mem, p, 1))
    b1_7 = z3.LShR(load_le(e.mem, p, 8), bv64(8))
    b8_15 = load_le(e.mem, p + bv64(8), 8)
    b16_23 = load_le(e.mem, p + bv64(16), 8)
    b24_27 = z3.ZeroExt(32, load_le(e.mem, p + bv64(24), 4))
    z_1_23 = z3.And(b1_7 == bv64(0), b8_15 == bv64(0), b16_23 == bv64(0))
    ok = z3.Or(
        z3.And(ver == bv64(0), z_1_23, b24_27 == bv64(0)),
        z3.And(ver == bv64(1), z_1_23),
    )
    return x.regs[0] == z3.If(ok, _OK, _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_ccfg_check_ecotone_scalar",
        setup=_setup_scalar32,
        postcond=_post_ecotone_scalar,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_ccfg_validate_config
# ---------------------------------------------------------------------------
def _setup_vcfg(st: SymState) -> None:
    p = z3.BitVec("cfg", 64)
    st.regs[0] = p
    st.regions.append(MemRegion("cfg", p, bv64(_CCFG_SIZE), writable=False))


def _post_vcfg(e: SymState, x: SymState) -> z3.BoolRef:
    p = e.regs[0]
    q = [load_le(e.mem, p + bv64(i * 8), 8) for i in range(20)]
    ok = z3.And(
        q[0] != bv64(0),
        q[1] != bv64(0),
        z3.ULT(q[2], bv64(4)),
        q[3] != bv64(0),
        q[4] != bv64(0),
        q[5] != bv64(0),
        q[6] != bv64(0),
        _fp_valid(q[8], q[7], q[9]),
        q[13] != bv64(0),
        z3.ULE(q[18], bv64(1)),
    )
    return x.regs[0] == z3.If(ok, _OK, _ERR_INVALID)


register_spec(
    ProofSpec(name="mako_ccfg_validate_config", setup=_setup_vcfg, postcond=_post_vcfg)
)


# ---------------------------------------------------------------------------
# 17. mako_ccfg_genesis_hdr_flags
# ---------------------------------------------------------------------------
def _setup_ghf(st: SymState) -> None:
    _CTX.clear()
    sched = z3.BitVec("sched", 64)
    st.regs[0] = sched
    st.regions.append(MemRegion("sched", sched, bv64(_SCHED_SIZE), writable=False))
    _CTX["sched"] = sched
    _CTX["ts"] = st.regs[1]
    _CTX["can"] = z3.BitVec("act_can", 64)
    _CTX["eco"] = z3.BitVec("act_eco", 64)
    _CTX["ist"] = z3.BitVec("act_ist", 64)
    st.path_conds.append(z3.Or(_CTX["can"] == bv64(0), _CTX["can"] == bv64(1)))
    st.path_conds.append(z3.Or(_CTX["eco"] == bv64(0), _CTX["eco"] == bv64(1)))
    st.path_conds.append(z3.Or(_CTX["ist"] == bv64(0), _CTX["ist"] == bv64(1)))


def _call_ghf(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_sched_is_active_cascading":
        obls.append((f"ghf_s_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["sched"])))
        obls.append((f"ghf_t_{st.pc:x}", z3.Implies(pcond, st.regs[2] == _CTX["ts"])))
        upg = st.regs[1]
        res = z3.If(
            upg == bv64(_UPG_CANYON),
            _CTX["can"],
            z3.If(upg == bv64(_UPG_ECOTONE), _CTX["eco"], _CTX["ist"]),
        )
        obls.append(
            (
                f"ghf_u_{st.pc:x}",
                z3.Implies(
                    pcond,
                    z3.Or(
                        upg == bv64(_UPG_CANYON),
                        upg == bv64(_UPG_ECOTONE),
                        upg == bv64(_UPG_ISTHMUS),
                    ),
                ),
            )
        )
        clobber_caller_saved(st, f"ghf_{st.steps}")
        st.regs[0] = res
        return
    raise ValueError(f"unexpected call {target}")


def _post_ghf(e: SymState, x: SymState) -> z3.BoolRef:
    exp = (
        z3.If(e.regs[2] != bv64(0), bv64(1), bv64(0))
        | z3.If(_CTX["can"] != bv64(0), bv64(2), bv64(0))
        | z3.If(_CTX["eco"] != bv64(0), bv64(28), bv64(0))
        | z3.If(_CTX["ist"] != bv64(0), bv64(32), bv64(0))
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_ccfg_genesis_hdr_flags",
        setup=_setup_ghf,
        call_handler=_call_ghf,
        postcond=_post_ghf,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_ccfg_is_zero32
# ---------------------------------------------------------------------------
def _post_z32(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(_is_zero_mem(e.mem, e.regs[0], 32), bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_ccfg_is_zero32", setup=_setup_scalar32, postcond=_post_z32))


# ---------------------------------------------------------------------------
# 19. mako_ccfg_is_zero256
# ---------------------------------------------------------------------------
def _setup_z256(st: SymState) -> None:
    p = z3.BitVec("bloom", 64)
    st.regs[0] = p
    st.regions.append(MemRegion("bloom", p, bv64(256), writable=False))


def _post_z256(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(_is_zero_mem(e.mem, e.regs[0], 256), bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_ccfg_is_zero256", setup=_setup_z256, postcond=_post_z256))


# ---------------------------------------------------------------------------
# 20. mako_ccfg_expected_hdr_flags
# ---------------------------------------------------------------------------
def _setup_spec_only(st: SymState) -> None:
    sp = z3.BitVec("spec", 64)
    st.regs[0] = sp
    st.regions.append(MemRegion("spec", sp, bv64(_GHDR_SIZE), writable=False))


def _post_ehf(e: SymState, x: SymState) -> z3.BoolRef:
    sp = e.regs[0]
    gl = load_le(e.mem, sp + bv64(_GHDR_GAS_LIMIT), 8)
    fl = load_le(e.mem, sp + bv64(_GHDR_FLAGS), 8)
    el = load_le(e.mem, sp + bv64(_GHDR_EXTRA_LEN), 8)
    return x.regs[0] == _expected_hdr_flags_expr(gl, fl, el)


register_spec(
    ProofSpec(name="mako_ccfg_expected_hdr_flags", setup=_setup_spec_only, postcond=_post_ehf)
)


# ---------------------------------------------------------------------------
# 21. mako_ccfg_build_genesis_header
# ---------------------------------------------------------------------------
def _setup_bgh(st: SymState) -> None:
    _CTX.clear()
    out = z3.BitVec("hdr_out", 64)
    sp = z3.BitVec("spec", 64)
    st.regs[0] = out
    st.regs[1] = sp
    st.regions.append(MemRegion("hdr_out", out, bv64(_HDR_SIZE), writable=True))
    st.regions.append(MemRegion("spec", sp, bv64(_GHDR_SIZE), writable=False))
    st.path_conds.append(_disjoint(out, _HDR_SIZE, sp, _GHDR_SIZE))
    _CTX["out"] = out
    _CTX["spec"] = sp


def _call_bgh(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_ccfg_expected_hdr_flags":
        obls.append((f"bgh_sp_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["spec"])))
        sp = st.regs[0]
        res = _expected_hdr_flags_expr(
            load_le(st.mem, sp + bv64(_GHDR_GAS_LIMIT), 8),
            load_le(st.mem, sp + bv64(_GHDR_FLAGS), 8),
            load_le(st.mem, sp + bv64(_GHDR_EXTRA_LEN), 8),
        )
        clobber_caller_saved(st, f"ehf_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_bytes_zero":
        obls.append((f"bgh_bz_p_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["out"])))
        obls.append((f"bgh_bz_n_{st.pc:x}", z3.Implies(pcond, st.regs[1] == bv64(_HDR_SIZE))))
        for off in (
            _HDR_NUMBER, _HDR_GAS_USED, _HDR_BASE_FEE,
            _HDR_BLOB_GAS_USED, _HDR_EXCESS_BLOB_GAS, _HDR_NONCE,
        ):
            st.mem = store_le(st.mem, _CTX["out"] + bv64(off), bv64(0), 8)
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_empty_ommers_hash":
        check_mem_access(st, st.regs[0], 32, True, obls, f"bgh_eo_{st.pc:x}")
        st.mem = _store_bytes_const(st.mem, st.regs[0], _EMPTY_OMMERS)
        clobber_caller_saved(st, f"eo_{st.steps}")
        return
    if target == "mako_empty_root_hash":
        check_mem_access(st, st.regs[0], 32, True, obls, f"bgh_er_{st.pc:x}")
        st.mem = _store_bytes_const(st.mem, st.regs[0], _EMPTY_ROOT)
        clobber_caller_saved(st, f"er_{st.steps}")
        return
    if target == "mako_empty_requests_hash":
        check_mem_access(st, st.regs[0], 32, True, obls, f"bgh_eq_{st.pc:x}")
        st.mem = _store_bytes_const(st.mem, st.regs[0], _EMPTY_REQS)
        clobber_caller_saved(st, f"eq_{st.steps}")
        return
    raise ValueError(f"unexpected call {target}")


def _post_bgh(e: SymState, x: SymState) -> z3.BoolRef:
    out, sp = e.regs[0], e.regs[1]
    gl = load_le(e.mem, sp + bv64(_GHDR_GAS_LIMIT), 8)
    fl = load_le(e.mem, sp + bv64(_GHDR_FLAGS), 8)
    el = load_le(e.mem, sp + bv64(_GHDR_EXTRA_LEN), 8)
    ehf = _expected_hdr_flags_expr(gl, fl, el)
    ok_checks = z3.And(
        x.regs[0] == _OK,
        load_le(x.mem, out + bv64(_HDR_FLAGS), 8) == ehf,
        load_le(x.mem, out + bv64(_HDR_NUMBER), 8) == bv64(0),
        load_le(x.mem, out + bv64(_HDR_GAS_USED), 8) == bv64(0),
        load_le(x.mem, out + bv64(_HDR_NONCE), 8) == bv64(0),
        load_le(x.mem, out + bv64(_HDR_GAS_LIMIT), 8) == gl,
        load_le(x.mem, out + bv64(_HDR_TIMESTAMP), 8)
        == load_le(e.mem, sp + bv64(_GHDR_TIMESTAMP), 8),
        load_le(x.mem, out + bv64(_HDR_EXTRA_DATA), 8)
        == load_le(e.mem, sp + bv64(_GHDR_EXTRA_PTR), 8),
        load_le(x.mem, out + bv64(_HDR_EXTRA_DATA + 8), 8) == el,
        _mem_eq_bytes(x.mem, out + bv64(_HDR_BENEFICIARY), e.mem, sp + bv64(_GHDR_COINBASE), 20),
        _mem_eq_bytes(x.mem, out + bv64(_HDR_STATE_ROOT), e.mem, sp + bv64(_GHDR_STATE_ROOT), 32),
        _bytes_eq_const(x.mem, out + bv64(_HDR_OMMERS_HASH), _EMPTY_OMMERS),
        _bytes_eq_const(x.mem, out + bv64(_HDR_TXS_ROOT), _EMPTY_ROOT),
        _bytes_eq_const(x.mem, out + bv64(_HDR_RECEIPTS_ROOT), _EMPTY_ROOT),
        z3.Implies(
            (fl & bv64(1)) != bv64(0),
            load_le(x.mem, out + bv64(_HDR_BASE_FEE), 8)
            == load_le(e.mem, sp + bv64(_GHDR_BASE_FEE), 8),
        ),
        z3.Implies(
            z3.And((fl & bv64(2)) != bv64(0), (fl & bv64(32)) == bv64(0)),
            _bytes_eq_const(x.mem, out + bv64(_HDR_WITHDRAWALS_ROOT), _EMPTY_ROOT),
        ),
        z3.Implies(
            z3.And((fl & bv64(2)) != bv64(0), (fl & bv64(32)) != bv64(0)),
            _mem_eq_bytes(
                x.mem, out + bv64(_HDR_WITHDRAWALS_ROOT), e.mem, sp + bv64(_GHDR_PASSER_ROOT), 32
            ),
        ),
        z3.Implies(
            (fl & bv64(8)) != bv64(0),
            _bytes_eq_const(x.mem, out + bv64(_HDR_REQUESTS_HASH), _EMPTY_REQS),
        ),
    )
    return z3.If(ehf == _ERR_INVALID, x.regs[0] == _ERR_INVALID, ok_checks)


register_spec(
    ProofSpec(
        name="mako_ccfg_build_genesis_header",
        setup=_setup_bgh,
        call_handler=_call_bgh,
        postcond=_post_bgh,
    )
)


# ---------------------------------------------------------------------------
# 22. mako_ccfg_seal_genesis_header
# ---------------------------------------------------------------------------
def _setup_sgh(st: SymState) -> None:
    _CTX.clear()
    out_h = z3.BitVec("out_hash", 64)
    hdr = z3.BitVec("hdr", 64)
    rlp = z3.BitVec("rlp_buf", 64)
    scr = z3.BitVec("scratch", 64)
    st.regs[0] = out_h
    st.regs[1] = hdr
    st.regs[2] = rlp
    st.regs[4] = scr
    st.regions.append(MemRegion("out_hash", out_h, bv64(32), writable=True))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True))
    st.regions.append(MemRegion("rlp_buf", rlp, bv64(1024), writable=True))
    st.regions.append(MemRegion("scratch", scr, bv64(1024), writable=True))
    st.path_conds.append(_disjoint(out_h, 32, hdr, _HDR_SIZE))
    st.path_conds.append(_disjoint(out_h, 32, rlp, 1024))
    st.path_conds.append(_disjoint(out_h, 32, scr, 1024))
    st.path_conds.append(_disjoint(hdr, _HDR_SIZE, rlp, 1024))
    st.path_conds.append(_disjoint(hdr, _HDR_SIZE, scr, 1024))
    st.path_conds.append(_disjoint(rlp, 1024, scr, 1024))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(1024)))
    st.path_conds.append(z3.ULE(st.regs[5], bv64(1024)))
    _CTX["out_h"] = out_h
    _CTX["hdr"] = hdr
    _CTX["rlp"] = rlp
    _CTX["rlp_cap"] = st.regs[3]
    _CTX["scr"] = scr
    _CTX["scr_cap"] = st.regs[5]
    _CTX["enc_res"] = z3.BitVec("enc_res", 64)
    _CTX["h"] = [z3.BitVec(f"kh_{i}", 64) for i in range(4)]


def _call_sgh(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_header_encode":
        obls.append((f"sgh_he0_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["rlp"])))
        obls.append((f"sgh_he1_{st.pc:x}", z3.Implies(pcond, st.regs[1] == _CTX["rlp_cap"])))
        obls.append((f"sgh_he2_{st.pc:x}", z3.Implies(pcond, st.regs[2] == _CTX["hdr"])))
        obls.append((f"sgh_he3_{st.pc:x}", z3.Implies(pcond, st.regs[3] == _CTX["scr"])))
        obls.append((f"sgh_he4_{st.pc:x}", z3.Implies(pcond, st.regs[4] == _CTX["scr_cap"])))
        clobber_caller_saved(st, f"he_{st.steps}")
        st.regs[0] = _CTX["enc_res"]
        st.path_conds.append(
            z3.Implies(
                z3.ULT(_CTX["enc_res"], bv64(0x8000000000000000)),
                z3.ULE(_CTX["enc_res"], _CTX["rlp_cap"]),
            )
        )
        return
    if target == "mako_keccak256":
        obls.append((f"sgh_k0_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["out_h"])))
        obls.append((f"sgh_k1_{st.pc:x}", z3.Implies(pcond, st.regs[1] == _CTX["rlp"])))
        obls.append((f"sgh_k2_{st.pc:x}", z3.Implies(pcond, st.regs[2] == _CTX["enc_res"])))
        for i in range(4):
            st.mem = store_le(st.mem, _CTX["out_h"] + bv64(i * 8), _CTX["h"][i], 8)
        clobber_caller_saved(st, f"kec_{st.steps}")
        return
    raise ValueError(f"unexpected call {target}")


def _post_sgh(e: SymState, x: SymState) -> z3.BoolRef:
    out_h, hdr = e.regs[0], e.regs[1]
    enc = _CTX["enc_res"]
    is_err = z3.UGE(enc, bv64(0x8000000000000000))
    ok = z3.And(
        x.regs[0] == _OK,
        *[load_le(x.mem, out_h + bv64(i * 8), 8) == _CTX["h"][i] for i in range(4)],
        *[load_le(x.mem, hdr + bv64(_HDR_HASH + i * 8), 8) == _CTX["h"][i] for i in range(4)],
    )
    return z3.If(is_err, x.regs[0] == enc, ok)


register_spec(
    ProofSpec(
        name="mako_ccfg_seal_genesis_header",
        setup=_setup_sgh,
        call_handler=_call_sgh,
        postcond=_post_sgh,
    )
)


# ---------------------------------------------------------------------------
# 23. mako_ccfg_validate_genesis_core
# ---------------------------------------------------------------------------
def _setup_vgh_pair(st: SymState) -> None:
    _CTX.clear()
    hdr = z3.BitVec("hdr", 64)
    sp = z3.BitVec("spec", 64)
    st.regs[0] = hdr
    st.regs[1] = sp
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("spec", sp, bv64(_GHDR_SIZE), writable=False))
    _CTX["hdr"] = hdr
    _CTX["spec"] = sp


def _core_ok_expr(mem: Any, hdr: z3.BitVecRef, sp: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(mem, hdr + bv64(_HDR_NUMBER), 8) == bv64(0),
        load_le(mem, hdr + bv64(_HDR_GAS_USED), 8) == bv64(0),
        load_le(mem, hdr + bv64(_HDR_NONCE), 8) == bv64(0),
        load_le(mem, hdr + bv64(_HDR_GAS_LIMIT), 8) == load_le(mem, sp + bv64(_GHDR_GAS_LIMIT), 8),
        load_le(mem, hdr + bv64(_HDR_TIMESTAMP), 8) == load_le(mem, sp + bv64(_GHDR_TIMESTAMP), 8),
        _is_zero_mem(mem, hdr + bv64(_HDR_PARENT_HASH), 32),
        _is_zero_mem(mem, hdr + bv64(_HDR_MIX_HASH), 32),
        _is_zero_mem(mem, hdr + bv64(_HDR_DIFFICULTY), 32),
        _bytes_eq_const(mem, hdr + bv64(_HDR_OMMERS_HASH), _EMPTY_OMMERS),
        _bytes_eq_const(mem, hdr + bv64(_HDR_TXS_ROOT), _EMPTY_ROOT),
        _bytes_eq_const(mem, hdr + bv64(_HDR_RECEIPTS_ROOT), _EMPTY_ROOT),
        _mem_eq_bytes(mem, hdr + bv64(_HDR_BENEFICIARY), mem, sp + bv64(_GHDR_COINBASE), 20),
        _mem_eq_bytes(mem, hdr + bv64(_HDR_STATE_ROOT), mem, sp + bv64(_GHDR_STATE_ROOT), 32),
        _is_zero_mem(mem, hdr + bv64(_HDR_BLOOM), 256),
    )


def _call_vgc(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_ccfg_is_zero32":
        check_mem_access(st, st.regs[0], 32, False, obls, f"vgc_z32_{st.pc:x}")
        res = z3.If(_is_zero_mem(st.mem, st.regs[0], 32), bv64(1), bv64(0))
        clobber_caller_saved(st, f"z32_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_ccfg_is_zero256":
        check_mem_access(st, st.regs[0], 256, False, obls, f"vgc_z256_{st.pc:x}")
        res = z3.If(_is_zero_mem(st.mem, st.regs[0], 256), bv64(1), bv64(0))
        clobber_caller_saved(st, f"z256_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_is_empty_ommers_hash":
        check_mem_access(st, st.regs[0], 32, False, obls, f"vgc_eo_{st.pc:x}")
        res = z3.If(_bytes_eq_const(st.mem, st.regs[0], _EMPTY_OMMERS), bv64(1), bv64(0))
        clobber_caller_saved(st, f"eo_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_is_empty_root_hash":
        check_mem_access(st, st.regs[0], 32, False, obls, f"vgc_er_{st.pc:x}")
        res = z3.If(_bytes_eq_const(st.mem, st.regs[0], _EMPTY_ROOT), bv64(1), bv64(0))
        clobber_caller_saved(st, f"er_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_addr_eq":
        check_mem_access(st, st.regs[0], 20, False, obls, f"vgc_a0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obls, f"vgc_a1_{st.pc:x}")
        res = z3.If(_mem_eq_bytes(st.mem, st.regs[0], st.mem, st.regs[1], 20), bv64(1), bv64(0))
        clobber_caller_saved(st, f"aeq_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obls, f"vgc_b0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obls, f"vgc_b1_{st.pc:x}")
        res = z3.If(_mem_eq_bytes(st.mem, st.regs[0], st.mem, st.regs[1], 32), bv64(1), bv64(0))
        clobber_caller_saved(st, f"beq_{st.steps}")
        st.regs[0] = res
        return
    raise ValueError(f"unexpected call {target}")


def _post_vgc(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(_core_ok_expr(e.mem, e.regs[0], e.regs[1]), _OK, _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_ccfg_validate_genesis_core",
        setup=_setup_vgh_pair,
        call_handler=_call_vgc,
        postcond=_post_vgc,
    )
)


# ---------------------------------------------------------------------------
# 24. mako_ccfg_validate_genesis_header
# ---------------------------------------------------------------------------
def _setup_vgh(st: SymState) -> None:
    _setup_vgh_pair(st)
    _CTX["core_ok"] = z3.Bool("core_ok")


def _call_vgh(st: SymState, target: str, obls: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_ccfg_expected_hdr_flags":
        obls.append((f"vgh_sp_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["spec"])))
        sp = st.regs[0]
        res = _expected_hdr_flags_expr(
            load_le(st.mem, sp + bv64(_GHDR_GAS_LIMIT), 8),
            load_le(st.mem, sp + bv64(_GHDR_FLAGS), 8),
            load_le(st.mem, sp + bv64(_GHDR_EXTRA_LEN), 8),
        )
        clobber_caller_saved(st, f"ehf_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_ccfg_validate_genesis_core":
        obls.append((f"vgh_c0_{st.pc:x}", z3.Implies(pcond, st.regs[0] == _CTX["hdr"])))
        obls.append((f"vgh_c1_{st.pc:x}", z3.Implies(pcond, st.regs[1] == _CTX["spec"])))
        clobber_caller_saved(st, f"vgc_{st.steps}")
        st.regs[0] = z3.If(_CTX["core_ok"], _OK, _ERR_INVALID)
        return
    if target == "mako_is_empty_requests_hash":
        check_mem_access(st, st.regs[0], 32, False, obls, f"vgh_eq_{st.pc:x}")
        res = z3.If(_bytes_eq_const(st.mem, st.regs[0], _EMPTY_REQS), bv64(1), bv64(0))
        clobber_caller_saved(st, f"eq_{st.steps}")
        st.regs[0] = res
        return
    _call_vgc(st, target, obls)


def _post_vgh(e: SymState, x: SymState) -> z3.BoolRef:
    hdr, sp = e.regs[0], e.regs[1]
    gl = load_le(e.mem, sp + bv64(_GHDR_GAS_LIMIT), 8)
    fl = load_le(e.mem, sp + bv64(_GHDR_FLAGS), 8)
    el = load_le(e.mem, sp + bv64(_GHDR_EXTRA_LEN), 8)
    ehf = _expected_hdr_flags_expr(gl, fl, el)
    ok = z3.And(
        ehf != _ERR_INVALID,
        load_le(e.mem, hdr + bv64(_HDR_FLAGS), 8) == ehf,
        load_le(e.mem, hdr + bv64(_HDR_EXTRA_DATA + 8), 8) == el,
        _CTX["core_ok"],
        z3.Implies(
            (fl & bv64(1)) != bv64(0),
            load_le(e.mem, hdr + bv64(_HDR_BASE_FEE), 8)
            == load_le(e.mem, sp + bv64(_GHDR_BASE_FEE), 8),
        ),
        z3.Implies(
            z3.And((fl & bv64(2)) != bv64(0), (fl & bv64(32)) == bv64(0)),
            _bytes_eq_const(e.mem, hdr + bv64(_HDR_WITHDRAWALS_ROOT), _EMPTY_ROOT),
        ),
        z3.Implies(
            z3.And((fl & bv64(2)) != bv64(0), (fl & bv64(32)) != bv64(0)),
            _mem_eq_bytes(
                e.mem, hdr + bv64(_HDR_WITHDRAWALS_ROOT), e.mem, sp + bv64(_GHDR_PASSER_ROOT), 32
            ),
        ),
        z3.Implies(
            (fl & bv64(4)) != bv64(0),
            z3.And(
                load_le(e.mem, hdr + bv64(_HDR_BLOB_GAS_USED), 8) == bv64(0),
                load_le(e.mem, hdr + bv64(_HDR_EXCESS_BLOB_GAS), 8) == bv64(0),
                _is_zero_mem(e.mem, hdr + bv64(_HDR_BEACON_ROOT), 32),
            ),
        ),
        z3.Implies(
            (fl & bv64(8)) != bv64(0),
            _bytes_eq_const(e.mem, hdr + bv64(_HDR_REQUESTS_HASH), _EMPTY_REQS),
        ),
    )
    return x.regs[0] == z3.If(ok, _OK, _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_ccfg_validate_genesis_header",
        setup=_setup_vgh,
        call_handler=_call_vgh,
        postcond=_post_vgh,
    )
)
