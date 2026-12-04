"""Formal Z3 specifications for src/common/primitives/b20_token.S (20 functions)."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, check_mem_access
from spec_api import (
    LoopInvariant,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_OVERFLOW = (1 << 64) - 2

WAD = 1_000_000_000_000_000_000

ROLES_HEX = [
    "00" * 32,
    "154c00819833dac601ee5ddded6fda79d9d8b506b911b3dbd54cdb95fe6c3686",
    "e97b137254058bd94f28d2f3eb79e2d34074ffb488d042e3bc958e0a57d2fa22",
    "7408fdc0d31c7bcb349eab611f5d1168acd4303574993f8cdc98b1cd18c41cae",
    "3469b8b0d89e9604f8510ed143f74a8336d22955d4f83e23bf53d9414e27f432",
    "139c2898040ef16910dc9f44dc697df79363da767d8bc92f2e310312b816e46d",
    "265b220c5a8891efdd9e1b1b7fa72f257bd5169f8d87e319cf3dad6ff52b94ae",
    "6bd6b5318a46e5fff572d5e4258a20774aab40cc35ac7680654b9081fcc82f80",
    "97667070c54ef182b0f5858b034beac1b6f3089aa2d3188bb1e8929f4fa9b929",
]

NS_ROOTS_HEX = [
    "c78b71fee795ddd74aff64ea9b2474194c938c3196430e10bb5f01ed48434000",
    "fdc6d4552d1286ade4d9facdbf0fb50d2ec9b89a90e104f26fd277585e374b00",
    "35827975a06ca0e9367ea3129b19441d45d0ca58e30b7693f09e73d0943d6200",
    "00503aeb06982fa1fe3151dc68f90b3946c55c449dfd447e49dcaece71ba4a00",
    "43ee1bbe25e988521cccd8b2c8fbd38c8287ebff8e074e825a70dfd3885cce00",
    "9d3ea32ad25774a46482ebbae019e8da4242109d164d324a59aa787515b9fe00",
]

DOMAIN_TYPEHASH_HEX = "8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f"
VERSION1_HASH_HEX = "c89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6"
PERMIT_TYPEHASH_HEX = "6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9"


def _hex_to_bv256_le_bytes(h: str) -> z3.BitVecRef:
    """Pack 32 bytes as little-endian 256-bit integer matching _load32_le(mem, base)."""
    return z3.BitVecVal(int.from_bytes(bytes.fromhex(h), "little"), 256)


def _hex_to_bv256_be(h: str) -> z3.BitVecRef:
    """Pack 32 bytes as big-endian 256-bit integer."""
    return z3.BitVecVal(int.from_bytes(bytes.fromhex(h), "big"), 256)


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _load32_le(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        load_le(mem, base + bv64(24), 8),
        load_le(mem, base + bv64(16), 8),
        load_le(mem, base + bv64(8), 8),
        load_le(mem, base, 8),
    )


def _load32_be(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        _bswap64(load_le(mem, base, 8)),
        _bswap64(load_le(mem, base + bv64(8), 8)),
        _bswap64(load_le(mem, base + bv64(16), 8)),
        _bswap64(load_le(mem, base + bv64(24), 8)),
    )


def _u256_limbs_to_be32_le_mem(w0, w1, w2, w3):
    """Expected 32B memory (concat of 4 LE u64s) for big-endian encoding of U256(w0..w3)."""
    return z3.Concat(_bswap64(w0), _bswap64(w1), _bswap64(w2), _bswap64(w3))


def _load20_le(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        load_le(mem, base + bv64(16), 4),
        load_le(mem, base + bv64(8), 8),
        load_le(mem, base, 8),
    )


# ---------------------------------------------------------------------------
# 1. mako_b20_role_id
# ---------------------------------------------------------------------------
def _setup_role_id(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("role", 64)


def _eq32_const_hex(mem, ptr, h: str):
    raw = bytes.fromhex(h)
    ws = [int.from_bytes(raw[i : i + 8], "little") for i in range(0, 32, 8)]
    return z3.And(
        load_le(mem, ptr, 8) == bv64(ws[0]),
        load_le(mem, ptr + bv64(8), 8) == bv64(ws[1]),
        load_le(mem, ptr + bv64(16), 8) == bv64(ws[2]),
        load_le(mem, ptr + bv64(24), 8) == bv64(ws[3]),
    )


def _post_role_id(e, x):
    out = e.regs[0]
    role = e.regs[1]
    checks = [
        z3.Implies(
            role == bv64(idx),
            z3.And(x.regs[0] == bv64(MAKO_OK), _eq32_const_hex(x.mem, out, h)),
        )
        for idx, h in enumerate(ROLES_HEX)
    ]
    checks.append(
        z3.Implies(
            z3.UGE(role, bv64(9)),
            z3.And(
                x.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
                load_le(x.mem, out + bv64(8), 8) == load_le(e.mem, out + bv64(8), 8),
                load_le(x.mem, out + bv64(16), 8) == load_le(e.mem, out + bv64(16), 8),
                load_le(x.mem, out + bv64(24), 8) == load_le(e.mem, out + bv64(24), 8),
            ),
        )
    )
    return z3.And(*checks)


register_spec(ProofSpec(name="mako_b20_role_id", setup=_setup_role_id, postcond=_post_role_id))


# ---------------------------------------------------------------------------
# 2. mako_b20_ns_root
# ---------------------------------------------------------------------------
def _setup_ns_root(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("ns", 64)


def _post_ns_root(e, x):
    out = e.regs[0]
    ns = e.regs[1]
    checks = [
        z3.Implies(
            ns == bv64(idx),
            z3.And(x.regs[0] == bv64(MAKO_OK), _eq32_const_hex(x.mem, out, h)),
        )
        for idx, h in enumerate(NS_ROOTS_HEX)
    ]
    checks.append(
        z3.Implies(
            z3.UGE(ns, bv64(6)),
            z3.And(
                x.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
                load_le(x.mem, out + bv64(8), 8) == load_le(e.mem, out + bv64(8), 8),
                load_le(x.mem, out + bv64(16), 8) == load_le(e.mem, out + bv64(16), 8),
                load_le(x.mem, out + bv64(24), 8) == load_le(e.mem, out + bv64(24), 8),
            ),
        )
    )
    return z3.And(*checks)


register_spec(ProofSpec(name="mako_b20_ns_root", setup=_setup_ns_root, postcond=_post_ns_root))


# ---------------------------------------------------------------------------
# 3. mako_b20_ns_slot
# ---------------------------------------------------------------------------
def _setup_ns_slot(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("ns", 64)
    st.regs[2] = z3.BitVec("offset", 64)


def _post_ns_slot(e, x):
    out = e.regs[0]
    ns = e.regs[1]
    off = e.regs[2]
    checks = [
        z3.Implies(
            ns == bv64(idx),
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                _load32_be(x.mem, out) == _hex_to_bv256_be(h) + z3.ZeroExt(192, off),
            ),
        )
        for idx, h in enumerate(NS_ROOTS_HEX)
    ]
    checks.append(
        z3.Implies(
            z3.UGE(ns, bv64(6)),
            z3.And(
                x.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
                load_le(x.mem, out + bv64(8), 8) == load_le(e.mem, out + bv64(8), 8),
                load_le(x.mem, out + bv64(16), 8) == load_le(e.mem, out + bv64(16), 8),
                load_le(x.mem, out + bv64(24), 8) == load_le(e.mem, out + bv64(24), 8),
            ),
        )
    )
    return z3.And(*checks)


register_spec(ProofSpec(name="mako_b20_ns_slot", setup=_setup_ns_slot, postcond=_post_ns_slot))


# ---------------------------------------------------------------------------
# 4-5. mako_b20_transfer_policies_{pack,unpack}
# ---------------------------------------------------------------------------
def _setup_tp_pack(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("sender", 64)
    st.regs[2] = z3.BitVec("receiver", 64)
    st.regs[3] = z3.BitVec("executor", 64)
    st.regs[4] = z3.BitVec("reserved", 64)


def _post_tp_pack(e, x):
    out = e.regs[0]
    return z3.And(
        load_le(x.mem, out, 8) == e.regs[1],
        load_le(x.mem, out + bv64(8), 8) == e.regs[2],
        load_le(x.mem, out + bv64(16), 8) == e.regs[3],
        load_le(x.mem, out + bv64(24), 8) == e.regs[4],
    )


register_spec(
    ProofSpec(name="mako_b20_transfer_policies_pack", setup=_setup_tp_pack, postcond=_post_tp_pack)
)


def _setup_tp_unpack(st):
    out = bv64(0x2000_0000)
    word = bv64(0x2100_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("word", word, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = word


def _post_tp_unpack(e, x):
    return _load32_le(x.mem, e.regs[0]) == _load32_le(e.mem, e.regs[1])


register_spec(
    ProofSpec(
        name="mako_b20_transfer_policies_unpack", setup=_setup_tp_unpack, postcond=_post_tp_unpack
    )
)


# ---------------------------------------------------------------------------
# 6-7. mako_b20_pending_mult_{pack,unpack}
# ---------------------------------------------------------------------------
def _setup_pm_pack(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("slot", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = out  # alias-safe proof
    st.regs[2] = z3.BitVec("mult_lo", 64)
    st.regs[3] = z3.BitVec("mult_hi", 64)
    st.regs[4] = z3.BitVec("eff_at", 64)


def _post_pm_pack(e, x):
    out = e.regs[0]
    cur = e.regs[1]
    return z3.And(
        load_le(x.mem, out, 8) == e.regs[2],
        load_le(x.mem, out + bv64(8), 8) == e.regs[3],
        load_le(x.mem, out + bv64(16), 8) == e.regs[4],
        load_le(x.mem, out + bv64(24), 8) == load_le(e.mem, cur + bv64(24), 8),
    )


register_spec(
    ProofSpec(name="mako_b20_pending_mult_pack", setup=_setup_pm_pack, postcond=_post_pm_pack)
)


def _setup_pm_unpack(st):
    out = bv64(0x2000_0000)
    word = bv64(0x2100_0000)
    st.regions.append(MemRegion("out", out, bv64(24), writable=True))
    st.regions.append(MemRegion("word", word, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = word


def _post_pm_unpack(e, x):
    out = e.regs[0]
    word = e.regs[1]
    return z3.And(
        load_le(x.mem, out, 8) == load_le(e.mem, word, 8),
        load_le(x.mem, out + bv64(8), 8) == load_le(e.mem, word + bv64(8), 8),
        load_le(x.mem, out + bv64(16), 8) == load_le(e.mem, word + bv64(16), 8),
    )


register_spec(
    ProofSpec(name="mako_b20_pending_mult_unpack", setup=_setup_pm_unpack, postcond=_post_pm_unpack)
)


# ---------------------------------------------------------------------------
# 8-9. mako_b20_is_valid_decimals, mako_b20_effective_decimals
# ---------------------------------------------------------------------------
def _setup_dec_valid(st):
    st.regs[0] = z3.BitVec("variant", 64)
    st.regs[1] = z3.BitVec("decimals", 64)


def _post_dec_valid(e, x):
    v = e.regs[0]
    d = e.regs[1]
    ok = z3.Or(
        z3.And(v == bv64(0), z3.UGE(d, bv64(6)), z3.ULE(d, bv64(18))),
        z3.And(v == bv64(1), d == bv64(6)),
    )
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(name="mako_b20_is_valid_decimals", setup=_setup_dec_valid, postcond=_post_dec_valid)
)


def _setup_eff_dec(st):
    st.regs[0] = z3.BitVec("stored", 64)


def _post_eff_dec(e, x):
    s = e.regs[0]
    return x.regs[0] == z3.If(s == bv64(0), bv64(6), s)


register_spec(
    ProofSpec(name="mako_b20_effective_decimals", setup=_setup_eff_dec, postcond=_post_eff_dec)
)


# ---------------------------------------------------------------------------
# 10. mako_b20_validate_currency (bounded loop with inductive invariant)
# ---------------------------------------------------------------------------
def _setup_val_cur(st):
    ptr = bv64(0x2000_0000)
    length = z3.BitVec("len", 64)
    st.path_conds.append(z3.ULE(length, bv64(1024)))
    st.regions.append(MemRegion("cur", ptr, bv64(1024), writable=False))
    st.regs[0] = ptr
    st.regs[1] = length


def _inv_val_cur(e, st):
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        e.regs[1] != bv64(0),
        z3.ULE(st.regs[2], e.regs[1]),
    )


def _var_val_cur(e, st):
    return e.regs[1] - st.regs[2]


def _post_val_cur(e, x):
    length = e.regs[1]
    return z3.If(
        length == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_INVALID)),
    )


register_spec(
    ProofSpec(
        name="mako_b20_validate_currency",
        setup=_setup_val_cur,
        loops=(
            LoopInvariant(
                label=".Lb20_cur_loop",
                invariant=_inv_val_cur,
                variant=_var_val_cur,
                havoc_regs=(2, 3),
                havoc_mem=False,
                havoc_sp=False,
            ),
        ),
        postcond=_post_val_cur,
    )
)


# ---------------------------------------------------------------------------
# 11-13. credit_recipient, supply_cap, ui_multiplier predicates
# ---------------------------------------------------------------------------
def _setup_credit_rec(st):
    addr = bv64(0x2000_0000)
    tok = bv64(0x2100_0000)
    st.regions.append(MemRegion("addr", addr, bv64(20), writable=False))
    st.regions.append(MemRegion("tok", tok, bv64(20), writable=False))
    st.regs[0] = addr
    st.regs[1] = tok


def _post_credit_rec(e, x):
    a = _load20_le(e.mem, e.regs[0])
    t = _load20_le(e.mem, e.regs[1])
    ok = z3.And(a != z3.BitVecVal(0, 160), a != t)
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_b20_is_valid_credit_recipient",
        setup=_setup_credit_rec,
        postcond=_post_credit_rec,
    )
)


def _setup_u256_pred(st):
    p = bv64(0x2000_0000)
    st.regions.append(MemRegion("val", p, bv64(32), writable=False))
    st.regs[0] = p


def _post_supply_cap(e, x):
    p = e.regs[0]
    ok = z3.And(
        load_le(e.mem, p + bv64(16), 8) == bv64(0),
        load_le(e.mem, p + bv64(24), 8) == bv64(0),
    )
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_b20_is_valid_supply_cap", setup=_setup_u256_pred, postcond=_post_supply_cap
    )
)


def _post_ui_mult(e, x):
    p = e.regs[0]
    lo = z3.Or(load_le(e.mem, p, 8) != bv64(0), load_le(e.mem, p + bv64(8), 8) != bv64(0))
    hi0 = z3.And(
        load_le(e.mem, p + bv64(16), 8) == bv64(0),
        load_le(e.mem, p + bv64(24), 8) == bv64(0),
    )
    return x.regs[0] == z3.If(z3.And(lo, hi0), bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_b20_is_valid_ui_multiplier", setup=_setup_u256_pred, postcond=_post_ui_mult
    )
)


# ---------------------------------------------------------------------------
# 14. mako_b20_effective_multiplier
# ---------------------------------------------------------------------------
def _setup_eff_mult(st):
    out = bv64(0x2000_0000)
    cur = bv64(0x2100_0000)
    pend = bv64(0x2200_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("cur", cur, bv64(32), writable=False))
    st.regions.append(MemRegion("pend", pend, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = cur
    st.regs[2] = pend
    st.regs[3] = z3.BitVec("now_ts", 64)


def _post_eff_mult(e, x):
    out = e.regs[0]
    cur = e.regs[1]
    pend = e.regs[2]
    now = e.regs[3]
    p0 = load_le(e.mem, pend, 8)
    p1 = load_le(e.mem, pend + bv64(8), 8)
    eff_at = load_le(e.mem, pend + bv64(16), 8)
    matured = z3.And(eff_at != bv64(0), z3.UGE(now, eff_at))
    cur256 = _load32_le(e.mem, cur)
    wad256 = z3.BitVecVal(WAD, 256)
    pend256 = z3.Concat(bv64(0), bv64(0), p1, p0)
    exp = z3.If(matured, pend256, z3.If(cur256 == z3.BitVecVal(0, 256), wad256, cur256))
    return _load32_le(x.mem, out) == exp


register_spec(
    ProofSpec(name="mako_b20_effective_multiplier", setup=_setup_eff_mult, postcond=_post_eff_mult)
)


# ---------------------------------------------------------------------------
# 15-16. mako_b20_to_ui_amount & mako_b20_from_ui_amount
# ---------------------------------------------------------------------------
_UI_CTX: dict[str, z3.BitVecRef] = {}


def _setup_ui_conv(st):
    _UI_CTX.clear()
    out = bv64(0x2000_0000)
    bal = bv64(0x2100_0000)
    mult = bv64(0x2200_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("bal", bal, bv64(32), writable=False))
    st.regions.append(MemRegion("mult", mult, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = bal
    st.regs[2] = mult
    for i in range(8):
        _UI_CTX[f"p{i}"] = z3.BitVec(f"prod_{i}", 64)
    for i in range(4):
        _UI_CTX[f"q{i}"] = z3.BitVec(f"quot_{i}", 64)
        _UI_CTX[f"r{i}"] = z3.BitVec(f"rem_{i}", 64)
    _UI_CTX["bal256"] = _load32_le(st.mem, bal)
    _UI_CTX["mult256"] = _load32_le(st.mem, mult)


def _call_to_ui(st, target, obls):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_u256_mul_wide":
        dst, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 64, True, obls, "mul_dst")
        check_mem_access(st, a, 32, False, obls, "mul_a")
        check_mem_access(st, b, 32, False, obls, "mul_b")
        obls.append(("mul_a_eq", z3.Implies(pcond, _load32_le(st.mem, a) == _UI_CTX["bal256"])))
        obls.append(("mul_b_eq", z3.Implies(pcond, _load32_le(st.mem, b) == _UI_CTX["mult256"])))
        for i in range(8):
            st.mem = store_le(st.mem, dst + bv64(8 * i), _UI_CTX[f"p{i}"], 8)
        clobber_caller_saved(st, "mul_wide")
        return True
    if target == "mako_u256_udivmod":
        q, r, a, b = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, q, 32, True, obls, "div_q")
        check_mem_access(st, r, 32, True, obls, "div_r")
        check_mem_access(st, a, 32, False, obls, "div_a")
        check_mem_access(st, b, 32, False, obls, "div_b")
        prod_lo = z3.Concat(_UI_CTX["p3"], _UI_CTX["p2"], _UI_CTX["p1"], _UI_CTX["p0"])
        wad_bv = z3.BitVecVal(WAD, 256)
        obls.append(("div_a_eq", z3.Implies(pcond, _load32_le(st.mem, a) == prod_lo)))
        obls.append(("div_b_wad", z3.Implies(pcond, _load32_le(st.mem, b) == wad_bv)))
        for i in range(4):
            st.mem = store_le(st.mem, q + bv64(8 * i), _UI_CTX[f"q{i}"], 8)
            st.mem = store_le(st.mem, r + bv64(8 * i), _UI_CTX[f"r{i}"], 8)
        clobber_caller_saved(st, "udivmod")
        return True
    return False


def _post_to_ui(e, x):
    out = e.regs[0]
    ovf = (_UI_CTX["p4"] | _UI_CTX["p5"] | _UI_CTX["p6"] | _UI_CTX["p7"]) != bv64(0)
    q256 = z3.Concat(_UI_CTX["q3"], _UI_CTX["q2"], _UI_CTX["q1"], _UI_CTX["q0"])
    return z3.If(
        ovf,
        z3.And(
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
            _load32_le(x.mem, out) == _load32_le(e.mem, out),
        ),
        z3.And(x.regs[0] == bv64(MAKO_OK), _load32_le(x.mem, out) == q256),
    )


register_spec(
    ProofSpec(
        name="mako_b20_to_ui_amount",
        stack_limit=512,
        setup=_setup_ui_conv,
        call_handler=_call_to_ui,
        postcond=_post_to_ui,
    )
)


def _call_from_ui(st, target, obls):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_u256_mul_wide":
        dst, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 64, True, obls, "mul_dst")
        check_mem_access(st, a, 32, False, obls, "mul_a")
        check_mem_access(st, b, 32, False, obls, "mul_b")
        wad_bv = z3.BitVecVal(WAD, 256)
        obls.append(("mul_a_eq", z3.Implies(pcond, _load32_le(st.mem, a) == _UI_CTX["bal256"])))
        obls.append(("mul_b_wad", z3.Implies(pcond, _load32_le(st.mem, b) == wad_bv)))
        for i in range(8):
            st.mem = store_le(st.mem, dst + bv64(8 * i), _UI_CTX[f"p{i}"], 8)
        clobber_caller_saved(st, "mul_wide")
        return True
    if target == "mako_u256_udivmod":
        q, r, a, b = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, q, 32, True, obls, "div_q")
        check_mem_access(st, r, 32, True, obls, "div_r")
        check_mem_access(st, a, 32, False, obls, "div_a")
        check_mem_access(st, b, 32, False, obls, "div_b")
        prod_lo = z3.Concat(_UI_CTX["p3"], _UI_CTX["p2"], _UI_CTX["p1"], _UI_CTX["p0"])
        obls.append(("div_a_eq", z3.Implies(pcond, _load32_le(st.mem, a) == prod_lo)))
        obls.append(("div_b_mult", z3.Implies(pcond, _load32_le(st.mem, b) == _UI_CTX["mult256"])))
        for i in range(4):
            st.mem = store_le(st.mem, q + bv64(8 * i), _UI_CTX[f"q{i}"], 8)
            st.mem = store_le(st.mem, r + bv64(8 * i), _UI_CTX[f"r{i}"], 8)
        clobber_caller_saved(st, "udivmod")
        return True
    return False


def _post_from_ui(e, x):
    out = e.regs[0]
    mzero = _UI_CTX["mult256"] == z3.BitVecVal(0, 256)
    ovf = (_UI_CTX["p4"] | _UI_CTX["p5"] | _UI_CTX["p6"] | _UI_CTX["p7"]) != bv64(0)
    q256 = z3.Concat(_UI_CTX["q3"], _UI_CTX["q2"], _UI_CTX["q1"], _UI_CTX["q0"])
    return z3.If(
        mzero,
        z3.And(
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            _load32_le(x.mem, out) == _load32_le(e.mem, out),
        ),
        z3.If(
            ovf,
            z3.And(
                x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
                _load32_le(x.mem, out) == _load32_le(e.mem, out),
            ),
            z3.And(x.regs[0] == bv64(MAKO_OK), _load32_le(x.mem, out) == q256),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_b20_from_ui_amount",
        stack_limit=512,
        setup=_setup_ui_conv,
        call_handler=_call_from_ui,
        postcond=_post_from_ui,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_b20_domain_separator
# ---------------------------------------------------------------------------
_DOM_CTX: dict[str, z3.BitVecRef] = {}


def _setup_dom_sep(st):
    _DOM_CTX.clear()
    out = bv64(0x2000_0000)
    nh = bv64(0x2100_0000)
    cid = z3.BitVec("chain_id", 64)
    tok = bv64(0x2200_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("name_hash", nh, bv64(32), writable=False))
    st.regions.append(MemRegion("token", tok, bv64(20), writable=False))
    st.regs[0] = out
    st.regs[1] = nh
    st.regs[2] = cid
    st.regs[3] = tok
    _DOM_CTX["nh"] = _load32_le(st.mem, nh)
    _DOM_CTX["cid"] = cid
    _DOM_CTX["tok"] = _load20_le(st.mem, tok)
    for i in range(4):
        _DOM_CTX[f"d{i}"] = z3.BitVec(f"dom_d{i}", 64)


def _call_dom_sep(st, target, obls):
    if target != "mako_keccak256":
        return False
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "k_dst")
    check_mem_access(st, src, 160, False, obls, "k_src")
    obls.append(("k_len_160", z3.Implies(pcond, n == bv64(160))))
    dom_th = _hex_to_bv256_le_bytes(DOMAIN_TYPEHASH_HEX)
    ver1 = _hex_to_bv256_le_bytes(VERSION1_HASH_HEX)
    obls.append(("k_w0_typehash", z3.Implies(pcond, _load32_le(st.mem, src) == dom_th)))
    w1_eq = _load32_le(st.mem, src + bv64(32)) == _DOM_CTX["nh"]
    obls.append(("k_w1_namehash", z3.Implies(pcond, w1_eq)))
    obls.append(("k_w2_ver1", z3.Implies(pcond, _load32_le(st.mem, src + bv64(64)) == ver1)))
    cid_word = z3.Concat(_bswap64(_DOM_CTX["cid"]), bv64(0), bv64(0), bv64(0))
    obls.append(("k_w3_cid", z3.Implies(pcond, _load32_le(st.mem, src + bv64(96)) == cid_word)))
    tok_word = z3.Concat(_DOM_CTX["tok"], z3.BitVecVal(0, 96))
    obls.append(("k_w4_tok", z3.Implies(pcond, _load32_le(st.mem, src + bv64(128)) == tok_word)))
    for i in range(4):
        st.mem = store_le(st.mem, dst + bv64(8 * i), _DOM_CTX[f"d{i}"], 8)
    clobber_caller_saved(st, "keccak256")
    return True


def _post_dom_sep(e, x):
    exp = z3.Concat(_DOM_CTX["d3"], _DOM_CTX["d2"], _DOM_CTX["d1"], _DOM_CTX["d0"])
    return _load32_le(x.mem, e.regs[0]) == exp


register_spec(
    ProofSpec(
        name="mako_b20_domain_separator",
        stack_limit=512,
        setup=_setup_dom_sep,
        call_handler=_call_dom_sep,
        postcond=_post_dom_sep,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_b20_permit_struct_hash
# ---------------------------------------------------------------------------
_PERM_CTX: dict[str, z3.BitVecRef] = {}


def _setup_perm_sh(st):
    _PERM_CTX.clear()
    out = bv64(0x2000_0000)
    p = bv64(0x2100_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("permit", p, bv64(136), writable=False))
    st.regs[0] = out
    st.regs[1] = p
    _PERM_CTX["own0"] = load_le(st.mem, p, 8)
    _PERM_CTX["own1"] = load_le(st.mem, p + bv64(8), 8)
    _PERM_CTX["own2"] = load_le(st.mem, p + bv64(16), 4)
    _PERM_CTX["sp0"] = load_le(st.mem, p + bv64(20), 8)
    _PERM_CTX["sp1"] = load_le(st.mem, p + bv64(28), 8)
    _PERM_CTX["sp2"] = load_le(st.mem, p + bv64(36), 4)
    for name, off in [("val", 40), ("nonce", 72), ("dl", 104)]:
        for j in range(4):
            _PERM_CTX[f"{name}_{j}"] = _bswap64(load_le(st.mem, p + bv64(off + 8 * (3 - j)), 8))
    for i in range(4):
        _PERM_CTX[f"d{i}"] = z3.BitVec(f"psh_d{i}", 64)


def _call_perm_sh(st, target, obls):
    if target != "mako_keccak256":
        return False
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "k_dst")
    check_mem_access(st, src, 192, False, obls, "k_src")
    obls.append(("k_len_192", z3.Implies(pcond, n == bv64(192))))
    obls.append(("k_w0_th", z3.Implies(pcond, _eq32_const_hex(st.mem, src, PERMIT_TYPEHASH_HEX))))
    own_ok = z3.And(
        load_le(st.mem, src + bv64(32), 8) == bv64(0),
        load_le(st.mem, src + bv64(40), 4) == z3.BitVecVal(0, 32),
        load_le(st.mem, src + bv64(44), 8) == _PERM_CTX["own0"],
        load_le(st.mem, src + bv64(52), 8) == _PERM_CTX["own1"],
        load_le(st.mem, src + bv64(60), 4) == _PERM_CTX["own2"],
    )
    sp_ok = z3.And(
        load_le(st.mem, src + bv64(64), 8) == bv64(0),
        load_le(st.mem, src + bv64(72), 4) == z3.BitVecVal(0, 32),
        load_le(st.mem, src + bv64(76), 8) == _PERM_CTX["sp0"],
        load_le(st.mem, src + bv64(84), 8) == _PERM_CTX["sp1"],
        load_le(st.mem, src + bv64(92), 4) == _PERM_CTX["sp2"],
    )
    obls.append(("k_w1_owner", z3.Implies(pcond, own_ok)))
    obls.append(("k_w2_spender", z3.Implies(pcond, sp_ok)))
    for name, base_off in [("val", 96), ("nonce", 128), ("dl", 160)]:
        eqs = z3.And(
            *[
                load_le(st.mem, src + bv64(base_off + 8 * j), 8) == _PERM_CTX[f"{name}_{j}"]
                for j in range(4)
            ]
        )
        obls.append((f"k_{name}", z3.Implies(pcond, eqs)))
    for i in range(4):
        st.mem = store_le(st.mem, dst + bv64(8 * i), _PERM_CTX[f"d{i}"], 8)
    clobber_caller_saved(st, "keccak256")
    return True


def _post_perm_sh(e, x):
    exp = z3.Concat(_PERM_CTX["d3"], _PERM_CTX["d2"], _PERM_CTX["d1"], _PERM_CTX["d0"])
    return _load32_le(x.mem, e.regs[0]) == exp


register_spec(
    ProofSpec(
        name="mako_b20_permit_struct_hash",
        stack_limit=512,
        setup=_setup_perm_sh,
        call_handler=_call_perm_sh,
        postcond=_post_perm_sh,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_b20_permit_signing_hash
# ---------------------------------------------------------------------------
_PSIG_CTX: dict[str, z3.BitVecRef] = {}


def _setup_perm_sig(st):
    _PSIG_CTX.clear()
    out = bv64(0x2000_0000)
    dom = bv64(0x2100_0000)
    p = bv64(0x2200_0000)
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("dom", dom, bv64(32), writable=False))
    st.regions.append(MemRegion("permit", p, bv64(136), writable=False))
    st.regs[0] = out
    st.regs[1] = dom
    st.regs[2] = p
    _PSIG_CTX["dom"] = dom
    _PSIG_CTX["p"] = p
    for i in range(4):
        _PSIG_CTX[f"s{i}"] = z3.BitVec(f"sh_{i}", 64)
        _PSIG_CTX[f"f{i}"] = z3.BitVec(f"fh_{i}", 64)


def _call_perm_sig(st, target, obls):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_b20_permit_struct_hash":
        dst, p = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 32, True, obls, "sh_dst")
        obls.append(("sh_p", z3.Implies(pcond, p == _PSIG_CTX["p"])))
        for i in range(4):
            st.mem = store_le(st.mem, dst + bv64(8 * i), _PSIG_CTX[f"s{i}"], 8)
        clobber_caller_saved(st, "perm_sh")
        return True
    if target == "mako_eip712_signing_hash":
        dst, dom, sh = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "sig_dst")
        check_mem_access(st, sh, 32, False, obls, "sig_sh")
        obls.append(("sig_dom", z3.Implies(pcond, dom == _PSIG_CTX["dom"])))
        sh256 = z3.Concat(_PSIG_CTX["s3"], _PSIG_CTX["s2"], _PSIG_CTX["s1"], _PSIG_CTX["s0"])
        obls.append(("sig_sh_eq", z3.Implies(pcond, _load32_le(st.mem, sh) == sh256)))
        for i in range(4):
            st.mem = store_le(st.mem, dst + bv64(8 * i), _PSIG_CTX[f"f{i}"], 8)
        clobber_caller_saved(st, "eip712")
        return True
    return False


def _post_perm_sig(e, x):
    exp = z3.Concat(_PSIG_CTX["f3"], _PSIG_CTX["f2"], _PSIG_CTX["f1"], _PSIG_CTX["f0"])
    return _load32_le(x.mem, e.regs[0]) == exp


register_spec(
    ProofSpec(
        name="mako_b20_permit_signing_hash",
        stack_limit=512,
        setup=_setup_perm_sig,
        call_handler=_call_perm_sig,
        postcond=_post_perm_sig,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_b20_permit_validate_meta
# ---------------------------------------------------------------------------
def _setup_pvm(st):
    rec = bv64(0x2000_0000)
    own = bv64(0x2100_0000)
    dl = bv64(0x2200_0000)
    st.regions.append(MemRegion("rec", rec, bv64(20), writable=False))
    st.regions.append(MemRegion("own", own, bv64(20), writable=False))
    st.regions.append(MemRegion("dl", dl, bv64(32), writable=False))
    st.regs[0] = z3.BitVec("v", 64)
    st.regs[1] = rec
    st.regs[2] = own
    st.regs[3] = dl
    st.regs[4] = z3.BitVec("now_ts", 64)


def _post_pvm(e, x):
    v = e.regs[0]
    rec = _load20_le(e.mem, e.regs[1])
    own = _load20_le(e.mem, e.regs[2])
    dl = _load32_le(e.mem, e.regs[3])
    now = e.regs[4]
    ok = z3.And(
        z3.Or(v == bv64(27), v == bv64(28)),
        rec != z3.BitVecVal(0, 160),
        rec == own,
        z3.UGE(dl, z3.ZeroExt(192, now)),
    )
    return x.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(name="mako_b20_permit_validate_meta", setup=_setup_pvm, postcond=_post_pvm)
)
