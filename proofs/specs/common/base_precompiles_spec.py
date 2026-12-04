"""Formal Z3 specifications for src/common/primitives/base_precompiles.S (20 functions)."""

import z3

from aarch64_sem import MemRegion, check_mem_access
from spec_api import (
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

# Canonical Base system precompile addresses (5 x 20B).
_BPREC_ADDRS = [
    bytes.fromhex("8453000000000000000000000000000000000001"),  # ActivationRegistry
    bytes.fromhex("8453000000000000000000000000000000000002"),  # PolicyRegistry
    bytes.fromhex("b20f000000000000000000000000000000000000"),  # B20Factory
    bytes.fromhex("813000000000000000000000000000000000aa01"),  # NonceManager
    bytes.fromhex("813000000000000000000000000000000000aa02"),  # TxContext
]

# Canonical ActivationFeature keccak256 IDs (3 x 32B).
_ACT_IDS = [
    bytes.fromhex("b582ebae03f16fee49a6763f78df482fb11ae73f103ed0d330bbe556aa90a43f"),
    bytes.fromhex("ecfa0def2c10020caaf65e6155aa69c84b24892aaef76eeac52e0e2b3a0b8601"),
    bytes.fromhex("cdcc772fe4cbdb1029f822861176d09e646db96723d4c1e82ddfdeb8163ef54c"),
]

# Canonical built-in B20PolicyType scope IDs (6 x 32B).
_SCOPE_IDS = [
    bytes.fromhex("b81736c875ab819dd97f59f2a6542cfb731ad52b4ae15a6f24df2fb02b0327f5"),
    bytes.fromhex("8a4b3fa2d8b921852bc0089c6ef0958aa6961897be36fd731330fe2cd23f8363"),
    bytes.fromhex("10be5173aff2a44e748bd9acd8b19fe34689581398a9db7ba2fb671e786ff7d8"),
    bytes.fromhex("a0d5ae037e66a09119acf080a1d807abb9b6d03b6b9130eb19f7c1e6bdb8ffc8"),
    bytes.fromhex("edb5da348cfb67af08746d3afd1be81034b50d5c8576f31aff688f39dfd540ed"),
    bytes.fromhex("bf15b19caf5c77422c038bc25f26b8b815c3a14f6d04c6616076b81bcfe07b3d"),
]

_KECCAK_EMPTY = bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
)
_FACTORY_MARKER = bytes.fromhex(
    "309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3"
)

_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_OVERFLOW = bv64((1 << 64) - 2)


def _le_words(raw: bytes) -> list[int]:
    return [int.from_bytes(raw[i : i + 8], "little") for i in range(0, len(raw), 8)]


def _le_addr_parts(raw20: bytes) -> tuple[int, int, int]:
    return (
        int.from_bytes(raw20[0:8], "little"),
        int.from_bytes(raw20[8:16], "little"),
        int.from_bytes(raw20[16:20], "little"),
    )


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


def _bswap32(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(4)])


def _eq32_const(mem, ptr, raw32: bytes):
    ws = _le_words(raw32)
    return z3.And(
        load_le(mem, ptr, 8) == bv64(ws[0]),
        load_le(mem, ptr + bv64(8), 8) == bv64(ws[1]),
        load_le(mem, ptr + bv64(16), 8) == bv64(ws[2]),
        load_le(mem, ptr + bv64(24), 8) == bv64(ws[3]),
    )


# ---------------------------------------------------------------------------
# 1. mako_bprec_address(out20, kind)
# ---------------------------------------------------------------------------
def _setup_address(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out20", out, bv64(20), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("kind", 64)


def _post_address(e, x):
    out = e.regs[0]
    kind = e.regs[1]
    checks = []
    for idx, raw20 in enumerate(_BPREC_ADDRS):
        w0, w1, w2 = _le_addr_parts(raw20)
        checks.append(
            z3.Implies(
                kind == bv64(idx),
                z3.And(
                    x.regs[0] == bv64(0),
                    load_le(x.mem, out, 8) == bv64(w0),
                    load_le(x.mem, out + bv64(8), 8) == bv64(w1),
                    load_le(x.mem, out + bv64(16), 4) == z3.BitVecVal(w2, 32),
                ),
            )
        )
    checks.append(z3.Implies(z3.UGE(kind, bv64(5)), x.regs[0] == _ERR_INVALID))
    return z3.And(*checks)


register_spec(
    ProofSpec(
        name="mako_bprec_address",
        setup=_setup_address,
        postcond=_post_address,
    )
)


# ---------------------------------------------------------------------------
# 2. mako_bprec_activation_feature_id(out32, feat)
# ---------------------------------------------------------------------------
def _setup_act_id(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out32", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("feat", 64)


def _post_act_id(e, x):
    out = e.regs[0]
    feat = e.regs[1]
    checks = [
        z3.Implies(
            feat == bv64(idx),
            z3.And(x.regs[0] == bv64(0), _eq32_const(x.mem, out, raw32)),
        )
        for idx, raw32 in enumerate(_ACT_IDS)
    ]
    checks.append(z3.Implies(z3.UGE(feat, bv64(3)), x.regs[0] == _ERR_INVALID))
    return z3.And(*checks)


register_spec(
    ProofSpec(
        name="mako_bprec_activation_feature_id",
        setup=_setup_act_id,
        postcond=_post_act_id,
    )
)


# ---------------------------------------------------------------------------
# 3. mako_bprec_b20_has_prefix(addr20)
# ---------------------------------------------------------------------------
def _setup_addr_in(st):
    addr = bv64(0x2000_0000)
    st.regions.append(MemRegion("addr20", addr, bv64(20), writable=False))
    st.regs[0] = addr


def _has_b20_prefix_expr(mem, addr):
    return z3.And(
        load_le(mem, addr, 1) == z3.BitVecVal(0xB2, 8),
        load_le(mem, addr + bv64(1), 8) == bv64(0),
        load_le(mem, addr + bv64(9), 1) == z3.BitVecVal(0, 8),
    )


def _post_b20_has_prefix(e, x):
    has_p = _has_b20_prefix_expr(e.mem, e.regs[0])
    return x.regs[0] == z3.If(has_p, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_bprec_b20_has_prefix",
        setup=_setup_addr_in,
        postcond=_post_b20_has_prefix,
    )
)


# ---------------------------------------------------------------------------
# 4. mako_bprec_b20_variant_from_addr(addr20)
# ---------------------------------------------------------------------------
def _post_b20_variant_from_addr(e, x):
    addr = e.regs[0]
    has_p = _has_b20_prefix_expr(e.mem, addr)
    disc = z3.ZeroExt(56, load_le(e.mem, addr + bv64(10), 1))
    valid = z3.And(has_p, z3.ULE(disc, bv64(1)))
    return x.regs[0] == z3.If(valid, disc, _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_bprec_b20_variant_from_addr",
        setup=_setup_addr_in,
        postcond=_post_b20_variant_from_addr,
    )
)


# ---------------------------------------------------------------------------
# 5. mako_bprec_b20_variant_feature(variant)
# ---------------------------------------------------------------------------
def _setup_one_u64(st):
    st.regs[0] = z3.BitVec("arg0", 64)


def _post_variant_feature(e, x):
    v = e.regs[0]
    exp = z3.If(v == bv64(0), bv64(2), z3.If(v == bv64(1), bv64(1), _ERR_INVALID))
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_bprec_b20_variant_feature",
        setup=_setup_one_u64,
        postcond=_post_variant_feature,
    )
)


# ---------------------------------------------------------------------------
# 6. mako_bprec_b20_addr_from_hash(out20, disc, hash32)
# ---------------------------------------------------------------------------
def _setup_addr_from_hash(st):
    out = bv64(0x2000_0000)
    h = bv64(0x2100_0000)
    st.regions.append(MemRegion("out20", out, bv64(20), writable=True))
    st.regions.append(MemRegion("hash32", h, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("disc", 64)
    st.regs[2] = h


def _post_addr_from_hash(e, x):
    out, disc, h = e.regs[0], e.regs[1], e.regs[2]
    ok_cond = z3.ULE(disc, bv64(0xFF))
    ok_post = z3.And(
        x.regs[0] == bv64(0),
        load_le(x.mem, out, 1) == z3.BitVecVal(0xB2, 8),
        load_le(x.mem, out + bv64(1), 8) == bv64(0),
        load_le(x.mem, out + bv64(9), 1) == z3.BitVecVal(0, 8),
        load_le(x.mem, out + bv64(10), 1) == z3.Extract(7, 0, disc),
        load_le(x.mem, out + bv64(11), 8) == load_le(e.mem, h, 8),
        load_le(x.mem, out + bv64(19), 1) == load_le(e.mem, h + bv64(8), 1),
    )
    return z3.If(ok_cond, ok_post, x.regs[0] == _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_bprec_b20_addr_from_hash",
        setup=_setup_addr_from_hash,
        postcond=_post_addr_from_hash,
    )
)


# ---------------------------------------------------------------------------
# 7. mako_bprec_b20_compute_addr(out20, creator20, disc, salt32)
# ---------------------------------------------------------------------------
_COMPUTE_CTX: dict = {}


def _setup_compute_addr(st):
    _COMPUTE_CTX.clear()
    out = bv64(0x2000_0000)
    creator = bv64(0x2100_0000)
    salt = bv64(0x2200_0000)
    st.regions.append(MemRegion("out20", out, bv64(20), writable=True))
    st.regions.append(MemRegion("creator20", creator, bv64(20), writable=False))
    st.regions.append(MemRegion("salt32", salt, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = creator
    st.regs[2] = z3.BitVec("disc", 64)
    st.regs[3] = salt
    _COMPUTE_CTX["creator_w0"] = load_le(st.mem, creator, 8)
    _COMPUTE_CTX["creator_w1"] = load_le(st.mem, creator + bv64(8), 8)
    _COMPUTE_CTX["creator_w2"] = load_le(st.mem, creator + bv64(16), 4)
    _COMPUTE_CTX["salt_w0"] = load_le(st.mem, salt, 8)
    _COMPUTE_CTX["salt_w1"] = load_le(st.mem, salt + bv64(8), 8)
    _COMPUTE_CTX["salt_w2"] = load_le(st.mem, salt + bv64(16), 8)
    _COMPUTE_CTX["salt_w3"] = load_le(st.mem, salt + bv64(24), 8)
    _COMPUTE_CTX["k_lo"] = z3.BitVec("keccak_tail_lo", 64)
    _COMPUTE_CTX["k_b8"] = z3.BitVec("keccak_tail_b8", 8)


def _call_compute_addr(st, target, obls):
    assert target == "mako_keccak256", f"unexpected call: {target}"
    dst, src, nlen = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "keccak_dst")
    check_mem_access(st, src, 64, False, obls, "keccak_src")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    # Prove the 64-byte input is exact Solidity abi.encode(creator, salt).
    abi_ok = z3.And(
        nlen == bv64(64),
        load_le(st.mem, src, 8) == bv64(0),
        load_le(st.mem, src + bv64(8), 4) == z3.BitVecVal(0, 32),
        load_le(st.mem, src + bv64(12), 8) == _COMPUTE_CTX["creator_w0"],
        load_le(st.mem, src + bv64(20), 8) == _COMPUTE_CTX["creator_w1"],
        load_le(st.mem, src + bv64(28), 4) == _COMPUTE_CTX["creator_w2"],
        load_le(st.mem, src + bv64(32), 8) == _COMPUTE_CTX["salt_w0"],
        load_le(st.mem, src + bv64(40), 8) == _COMPUTE_CTX["salt_w1"],
        load_le(st.mem, src + bv64(48), 8) == _COMPUTE_CTX["salt_w2"],
        load_le(st.mem, src + bv64(56), 8) == _COMPUTE_CTX["salt_w3"],
    )
    obls.append(("b20_compute_addr_abi_encode", z3.Implies(pcond, abi_ok)))
    st.mem = store_le(st.mem, dst, _COMPUTE_CTX["k_lo"], 8)
    st.mem = store_le(st.mem, dst + bv64(8), _COMPUTE_CTX["k_b8"], 1)
    clobber_caller_saved(st, "keccak256")


def _post_compute_addr(e, x):
    out, disc = e.regs[0], e.regs[2]
    ok_cond = z3.ULE(disc, bv64(0xFF))
    ok_post = z3.And(
        x.regs[0] == bv64(0),
        load_le(x.mem, out, 1) == z3.BitVecVal(0xB2, 8),
        load_le(x.mem, out + bv64(1), 8) == bv64(0),
        load_le(x.mem, out + bv64(9), 1) == z3.BitVecVal(0, 8),
        load_le(x.mem, out + bv64(10), 1) == z3.Extract(7, 0, disc),
        load_le(x.mem, out + bv64(11), 8) == _COMPUTE_CTX["k_lo"],
        load_le(x.mem, out + bv64(19), 1) == _COMPUTE_CTX["k_b8"],
    )
    return z3.If(ok_cond, ok_post, x.regs[0] == _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_bprec_b20_compute_addr",
        setup=_setup_compute_addr,
        call_handler=_call_compute_addr,
        postcond=_post_compute_addr,
    )
)


# ---------------------------------------------------------------------------
# 8. mako_bprec_pausable_mask(feature)
# ---------------------------------------------------------------------------
def _post_pausable_mask(e, x):
    f = e.regs[0]
    return x.regs[0] == z3.If(z3.ULT(f, bv64(64)), bv64(1) << f, bv64(0))


register_spec(
    ProofSpec(
        name="mako_bprec_pausable_mask",
        setup=_setup_one_u64,
        postcond=_post_pausable_mask,
    )
)


# ---------------------------------------------------------------------------
# 9. mako_bprec_pausable_allowed(feature, version)
# ---------------------------------------------------------------------------
def _setup_two_u64(st):
    st.regs[0] = z3.BitVec("arg0", 64)
    st.regs[1] = z3.BitVec("arg1", 64)


def _post_pausable_allowed(e, x):
    feat, ver = e.regs[0], e.regs[1]
    ok = z3.Or(
        z3.And(ver == bv64(1), z3.ULE(feat, bv64(2))),
        z3.And(z3.Or(ver == bv64(2), ver == bv64(3)), z3.ULE(feat, bv64(3))),
    )
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_bprec_pausable_allowed",
        setup=_setup_two_u64,
        postcond=_post_pausable_allowed,
    )
)


# ---------------------------------------------------------------------------
# 10. mako_bprec_policy_scope_id(out32, scope)
# ---------------------------------------------------------------------------
def _setup_scope_id(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out32", out, bv64(32), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("scope", 64)


def _post_scope_id(e, x):
    out, scope = e.regs[0], e.regs[1]
    checks = [
        z3.Implies(
            scope == bv64(idx),
            z3.And(x.regs[0] == bv64(0), _eq32_const(x.mem, out, raw32)),
        )
        for idx, raw32 in enumerate(_SCOPE_IDS)
    ]
    checks.append(z3.Implies(z3.UGE(scope, bv64(6)), x.regs[0] == _ERR_INVALID))
    return z3.And(*checks)


register_spec(
    ProofSpec(
        name="mako_bprec_policy_scope_id",
        setup=_setup_scope_id,
        postcond=_post_scope_id,
    )
)


# ---------------------------------------------------------------------------
# 11. mako_bprec_policy_scope_from_id(id32)
# ---------------------------------------------------------------------------
def _setup_id32_in(st):
    p = bv64(0x2000_0000)
    st.regions.append(MemRegion("id32", p, bv64(32), writable=False))
    st.regs[0] = p


def _post_scope_from_id(e, x):
    p = e.regs[0]
    exp = _ERR_INVALID
    for idx in range(len(_SCOPE_IDS) - 1, -1, -1):
        exp = z3.If(_eq32_const(e.mem, p, _SCOPE_IDS[idx]), bv64(idx), exp)
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_bprec_policy_scope_from_id",
        setup=_setup_id32_in,
        postcond=_post_scope_from_id,
    )
)


# ---------------------------------------------------------------------------
# 12. mako_bprec_packed_policy_encode(out_u256, admin20)
# ---------------------------------------------------------------------------
def _setup_pp_encode(st):
    out = bv64(0x2000_0000)
    admin = bv64(0x2100_0000)
    st.regions.append(MemRegion("out_u256", out, bv64(32), writable=True))
    st.regions.append(MemRegion("admin20", admin, bv64(20), writable=False))
    st.regs[0] = out
    st.regs[1] = admin


def _post_pp_encode(e, x):
    out, admin = e.regs[0], e.regs[1]
    a0 = load_le(e.mem, admin, 4)
    a1 = load_le(e.mem, admin + bv64(4), 8)
    a2 = load_le(e.mem, admin + bv64(12), 8)
    return z3.And(
        load_le(x.mem, out, 8) == _bswap64(a2),
        load_le(x.mem, out + bv64(8), 8) == _bswap64(a1),
        load_le(x.mem, out + bv64(16), 8) == z3.ZeroExt(32, _bswap32(a0)),
        load_le(x.mem, out + bv64(24), 8) == bv64(1 << 63),
    )


register_spec(
    ProofSpec(
        name="mako_bprec_packed_policy_encode",
        setup=_setup_pp_encode,
        postcond=_post_pp_encode,
    )
)


# ---------------------------------------------------------------------------
# 13. mako_bprec_packed_policy_decode(out_admin20, word_u256)
# ---------------------------------------------------------------------------
def _setup_pp_decode(st):
    out = bv64(0x2000_0000)
    word = bv64(0x2100_0000)
    st.regions.append(MemRegion("out_admin20", out, bv64(20), writable=True))
    st.regions.append(MemRegion("word_u256", word, bv64(32), writable=False))
    st.regs[0] = out
    st.regs[1] = word


def _post_pp_decode(e, x):
    out, word = e.regs[0], e.regs[1]
    l0 = load_le(e.mem, word, 8)
    l1 = load_le(e.mem, word + bv64(8), 8)
    l2 = load_le(e.mem, word + bv64(16), 8)
    l3 = load_le(e.mem, word + bv64(24), 8)
    return z3.And(
        load_le(x.mem, out, 4) == _bswap32(z3.Extract(31, 0, l2)),
        load_le(x.mem, out + bv64(4), 8) == _bswap64(l1),
        load_le(x.mem, out + bv64(12), 8) == _bswap64(l0),
        x.regs[0] == z3.LShR(l3, bv64(63)),
    )


register_spec(
    ProofSpec(
        name="mako_bprec_packed_policy_decode",
        setup=_setup_pp_decode,
        postcond=_post_pp_decode,
    )
)


# ---------------------------------------------------------------------------
# 14. mako_bprec_policy_id_make(out_id, policy_type, counter)
# ---------------------------------------------------------------------------
def _setup_pid_make(st):
    out = bv64(0x2000_0000)
    st.regions.append(MemRegion("out_id", out, bv64(8), writable=True))
    st.regs[0] = out
    st.regs[1] = z3.BitVec("policy_type", 64)
    st.regs[2] = z3.BitVec("counter", 64)


def _post_pid_make(e, x):
    out, ptype, ctr = e.regs[0], e.regs[1], e.regs[2]
    type_ok = z3.ULE(ptype, bv64(3))
    ctr_ok = z3.LShR(ctr, bv64(56)) == bv64(0)
    return z3.If(
        z3.Not(type_ok),
        x.regs[0] == _ERR_INVALID,
        z3.If(
            z3.Not(ctr_ok),
            x.regs[0] == _ERR_OVERFLOW,
            z3.And(
                x.regs[0] == bv64(0),
                load_le(x.mem, out, 8) == ((ptype << bv64(56)) | ctr),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_bprec_policy_id_make",
        setup=_setup_pid_make,
        postcond=_post_pid_make,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_bprec_policy_id_info(policy_id)
# ---------------------------------------------------------------------------
def _post_pid_info(e, x):
    pid = e.regs[0]
    inv = z3.LShR(pid, bv64(63))
    base = pid & bv64((1 << 63) - 1)
    btype = z3.LShR(base, bv64(56))
    wf = z3.If(z3.ULE(btype, bv64(3)), bv64(1), bv64(0))
    comp = z3.If(z3.Or(btype == bv64(2), btype == bv64(3)), bv64(1), bv64(0))
    bi = z3.If(
        z3.Or(base == bv64(0), base == bv64((1 << 56) | 1)),
        bv64(1),
        bv64(0),
    )
    vc = z3.If(
        z3.And(wf == bv64(1), comp == bv64(0), bi == bv64(0)),
        bv64(1),
        bv64(0),
    )
    exp = (
        btype
        | (inv << bv64(8))
        | (wf << bv64(9))
        | (comp << bv64(10))
        | (bi << bv64(11))
        | (vc << bv64(12))
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_bprec_policy_id_info",
        setup=_setup_one_u64,
        postcond=_post_pid_info,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_bprec_input_max_size(kind, base_upgrade)
# ---------------------------------------------------------------------------
def _post_input_max_size(e, x):
    k, u = e.regs[0], e.regs[1]
    bn = z3.If(
        z3.UGE(u, bv64(9)),
        bv64(81984),
        z3.If(z3.UGE(u, bv64(6)), bv64(112687), bv64(0)),
    )
    g1 = z3.If(
        z3.UGE(u, bv64(9)),
        bv64(288960),
        z3.If(z3.UGE(u, bv64(8)), bv64(513760), bv64(0)),
    )
    g2 = z3.If(
        z3.UGE(u, bv64(9)),
        bv64(278784),
        z3.If(z3.UGE(u, bv64(8)), bv64(488448), bv64(0)),
    )
    pr = z3.If(
        z3.UGE(u, bv64(9)),
        bv64(156672),
        z3.If(z3.UGE(u, bv64(8)), bv64(235008), bv64(0)),
    )
    exp = z3.If(
        k == bv64(0),
        bn,
        z3.If(
            k == bv64(1),
            g1,
            z3.If(k == bv64(2), g2, z3.If(k == bv64(3), pr, bv64(0))),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_bprec_input_max_size",
        setup=_setup_two_u64,
        postcond=_post_input_max_size,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_bprec_validate_code_presence(expected_hash32, code_len)
# ---------------------------------------------------------------------------
def _setup_code_presence(st):
    h = bv64(0x2000_0000)
    st.regions.append(MemRegion("expected_hash", h, bv64(32), writable=False))
    st.regs[0] = h
    st.regs[1] = z3.BitVec("code_len", 64)


def _post_code_presence(e, x):
    h, clen = e.regs[0], e.regs[1]
    is_zero = z3.And(
        load_le(e.mem, h, 8) == bv64(0),
        load_le(e.mem, h + bv64(8), 8) == bv64(0),
        load_le(e.mem, h + bv64(16), 8) == bv64(0),
        load_le(e.mem, h + bv64(24), 8) == bv64(0),
    )
    exp_empty = z3.Or(is_zero, _eq32_const(e.mem, h, _KECCAK_EMPTY))
    code_empty = clen == bv64(0)
    return x.regs[0] == z3.If(exp_empty == code_empty, bv64(0), _ERR_INVALID)


register_spec(
    ProofSpec(
        name="mako_bprec_validate_code_presence",
        setup=_setup_code_presence,
        postcond=_post_code_presence,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_bprec_is_factory_marker_hash(code_hash32)
# ---------------------------------------------------------------------------
def _post_factory_marker(e, x):
    return x.regs[0] == z3.If(
        _eq32_const(e.mem, e.regs[0], _FACTORY_MARKER), bv64(1), bv64(0)
    )


register_spec(
    ProofSpec(
        name="mako_bprec_is_factory_marker_hash",
        setup=_setup_id32_in,
        postcond=_post_factory_marker,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_bprec_storage_features(base_upgrade)
# ---------------------------------------------------------------------------
def _post_storage_features(e, x):
    return x.regs[0] == z3.If(z3.UGE(e.regs[0], bv64(12)), bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_bprec_storage_features",
        setup=_setup_one_u64,
        postcond=_post_storage_features,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_bprec_asset_supports_interface(iface_id, version)
# ---------------------------------------------------------------------------
def _post_asset_supports_interface(e, x):
    iid, ver = e.regs[0], e.regs[1]
    matched = z3.Or(
        iid == bv64(0x01FFC9A7),
        iid == bv64(0xA60BF13D),
        iid == bv64(0x4BD27648),
        iid == bv64(0xD890FD71),
        iid == bv64(0x57854FC3),
    )
    ok = z3.And(z3.UGE(ver, bv64(2)), matched)
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_bprec_asset_supports_interface",
        setup=_setup_two_u64,
        postcond=_post_asset_supports_interface,
    )
)
