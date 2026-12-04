"""Formal Z3 specifications for src/common/primitives/policy_tree.S (20/20 functions).

Proves exact functional correctness, ABI preservation, memory safety, and alignment for:
  - PolicyRegistry V1/V2/V3 IDs, versioned well-formedness, counter/ID allocator
  - V1 vs V2/V3 simple & composite creation revert precedence
  - Solidity packed Vec<u64> children word codecs (0..4 children)
  - Two-pass composite child validation (existence before validity, V2 vs V3 inversion)
  - Exact leaf & composite authorization evaluation (builtins, inversion, De Morgan)
  - ERC-7201 PolicyRegistry mapping, nested member, and dynamic-array data slot derivation
  - Unified PrecompileVersion router (Policy/Asset/Stablecoin/Factory)
  - NonceManager expiring-nonce validator & 340k circular ring pointer wrap
  - TxContext transient address resolver & ActivationRegistry effective admin fallback
"""

from __future__ import annotations

import z3

from aarch64_sem import check_mem_access
from spec_api import (
    MemRegion,
    ProofSpec,
    SymState,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_OVERFLOW = bv64(-2)

ALWAYS_BLOCK_ID = (1 << 56) | 1
INVERT_BIT = 1 << 63
COUNTER_MASK = (1 << 56) - 1

MAKO_B20_NS_POLICY_REGISTRY = 3
MAKO_POL_SLOT_MEMBERS = 1
MAKO_POL_SLOT_CHILDREN = 4
MAKO_NM_REPLAY_RING_CAP = 340000
MAKO_NM_EXPIRY_WINDOW_MS = 30000

_CTX: dict[str, object] = {}


def _fresh32(prefix: str) -> tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    return (
        z3.BitVec(f"{prefix}_w0", 64),
        z3.BitVec(f"{prefix}_w1", 64),
        z3.BitVec(f"{prefix}_w2", 64),
        z3.BitVec(f"{prefix}_w3", 64),
    )


def _store_words32(mem, addr: z3.BitVecRef, words):
    for i, w in enumerate(words):
        mem = store_le(mem, addr + bv64(8 * i), w, 8)
    return mem


def _eq_words32(mem, addr: z3.BitVecRef, words) -> z3.BoolRef:
    return z3.And(*[load_le(mem, addr + bv64(8 * i), 8) == words[i] for i in range(4)])


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _addr20_is_zero(mem, addr: z3.BitVecRef) -> z3.BoolRef:
    w0 = load_le(mem, addr, 8)
    w1 = load_le(mem, addr + bv64(8), 8)
    w2 = z3.ZeroExt(32, load_le(mem, addr + bv64(16), 4))
    return (w0 | w1 | w2) == bv64(0)


def _addr20_eq(mem_a, addr_a: z3.BitVecRef, mem_b, addr_b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(mem_a, addr_a, 8) == load_le(mem_b, addr_b, 8),
        load_le(mem_a, addr_a + bv64(8), 8) == load_le(mem_b, addr_b + bv64(8), 8),
        load_le(mem_a, addr_a + bv64(16), 4) == load_le(mem_b, addr_b + bv64(16), 4),
    )


def _add_out(st: SymState, reg: int, addr_int: int, size: int, name: str) -> z3.BitVecRef:
    p = bv64(addr_int)
    st.regs[reg] = p
    st.regions.append(MemRegion(name, p, bv64(size), writable=True))
    return p


def _add_in(st: SymState, reg: int, addr_int: int, size: int, name: str) -> z3.BitVecRef:
    p = bv64(addr_int)
    st.regs[reg] = p
    st.regions.append(MemRegion(name, p, bv64(size), writable=False))
    return p


# ---------------------------------------------------------------------------
# 1. mako_pol_always_block_id
# ---------------------------------------------------------------------------
def _post_always_block(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == bv64(ALWAYS_BLOCK_ID)


register_spec(ProofSpec(name="mako_pol_always_block_id", postcond=_post_always_block))


# ---------------------------------------------------------------------------
# 2. mako_pol_base_id
# ---------------------------------------------------------------------------
def _post_base_id(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == (e.regs[0] & bv64(~INVERT_BIT & ((1 << 64) - 1)))


register_spec(ProofSpec(name="mako_pol_base_id", postcond=_post_base_id))


# ---------------------------------------------------------------------------
# 3. mako_pol_invert_id
# ---------------------------------------------------------------------------
def _post_invert_id(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == (e.regs[0] ^ bv64(INVERT_BIT))


register_spec(ProofSpec(name="mako_pol_invert_id", postcond=_post_invert_id))


# ---------------------------------------------------------------------------
# 4. mako_pol_is_well_formed_v
# ---------------------------------------------------------------------------
def _post_well_formed(e: SymState, x: SymState) -> z3.BoolRef:
    pid = e.regs[0]
    ver = e.regs[1]
    raw_ty = z3.LShR(pid, bv64(56))
    base_ty = z3.LShR(pid & bv64(~INVERT_BIT & ((1 << 64) - 1)), bv64(56))
    exp = z3.If(
        ver == bv64(1),
        z3.If(z3.ULE(raw_ty, bv64(1)), bv64(1), bv64(0)),
        z3.If(
            ver == bv64(2),
            z3.If(z3.ULE(raw_ty, bv64(3)), bv64(1), bv64(0)),
            z3.If(
                ver == bv64(3),
                z3.If(z3.ULE(base_ty, bv64(3)), bv64(1), bv64(0)),
                bv64(0),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_pol_is_well_formed_v", postcond=_post_well_formed))


# ---------------------------------------------------------------------------
# 5. mako_pol_next_id
# ---------------------------------------------------------------------------
def _setup_next_id(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "out_id")
    _add_out(st, 1, 0x2100_0000, 8, "out_next")


def _post_next_id(e: SymState, x: SymState) -> z3.BoolRef:
    out_id, out_next = e.regs[0], e.regs[1]
    pty, cnt = e.regs[2], e.regs[3]
    eff = z3.If(z3.ULT(cnt, bv64(2)), bv64(2), cnt)
    bad_ty = z3.UGT(pty, bv64(3))
    ovf = z3.UGE(eff, bv64(COUNTER_MASK))
    return z3.If(
        bad_ty,
        x.regs[0] == MAKO_ERR_INVALID,
        z3.If(
            ovf,
            x.regs[0] == MAKO_ERR_OVERFLOW,
            z3.And(
                x.regs[0] == MAKO_OK,
                load_le(x.mem, out_id, 8) == ((pty << bv64(56)) | eff),
                load_le(x.mem, out_next, 8) == (eff + bv64(1)),
            ),
        ),
    )


register_spec(
    ProofSpec(name="mako_pol_next_id", setup=_setup_next_id, postcond=_post_next_id)
)


# ---------------------------------------------------------------------------
# 6. mako_pol_validate_simple_create
# ---------------------------------------------------------------------------
def _setup_simple_create(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 20, "admin")


def _post_simple_create(e: SymState, x: SymState) -> z3.BoolRef:
    zero_adm = _addr20_is_zero(e.mem, e.regs[0])
    bad_ty = z3.UGT(e.regs[1], bv64(1))
    ver = e.regs[2]
    v1_res = z3.If(bad_ty, bv64(2), z3.If(zero_adm, bv64(1), bv64(0)))
    v23_res = z3.If(zero_adm, bv64(1), z3.If(bad_ty, bv64(2), bv64(0)))
    exp = z3.If(
        ver == bv64(1),
        v1_res,
        z3.If(z3.Or(ver == bv64(2), ver == bv64(3)), v23_res, bv64(3)),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pol_validate_simple_create",
        setup=_setup_simple_create,
        postcond=_post_simple_create,
    )
)


# ---------------------------------------------------------------------------
# 7. mako_pol_validate_composite_create
# ---------------------------------------------------------------------------
def _setup_comp_create(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 20, "admin")


def _post_comp_create(e: SymState, x: SymState) -> z3.BoolRef:
    zero_adm = _addr20_is_zero(e.mem, e.regs[0])
    pty, cnt = e.regs[1], e.regs[2]
    bad_ty = z3.Or(z3.ULT(pty, bv64(2)), z3.UGT(pty, bv64(3)))
    bad_rng = z3.Or(z3.ULT(cnt, bv64(2)), z3.UGT(cnt, bv64(4)))
    exp = z3.If(
        zero_adm, bv64(1), z3.If(bad_ty, bv64(2), z3.If(bad_rng, bv64(3), bv64(0)))
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pol_validate_composite_create",
        setup=_setup_comp_create,
        postcond=_post_comp_create,
    )
)


# ---------------------------------------------------------------------------
# 8. mako_pol_pack_children
# ---------------------------------------------------------------------------
def _setup_pack_children(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 32, "out_word")
    _add_in(st, 1, 0x2100_0000, 32, "child_ids")


def _post_pack_children(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, in_p, cnt = e.regs[0], e.regs[1], e.regs[2]
    ok_checks = [x.regs[0] == MAKO_OK]
    for i in range(4):
        exp_i = z3.If(z3.UGT(cnt, bv64(i)), load_le(e.mem, in_p + bv64(8 * i), 8), bv64(0))
        ok_checks.append(load_le(x.mem, out_p + bv64(8 * i), 8) == exp_i)
    return z3.If(
        z3.UGT(cnt, bv64(4)),
        x.regs[0] == MAKO_ERR_INVALID,
        z3.And(*ok_checks),
    )


register_spec(
    ProofSpec(
        name="mako_pol_pack_children",
        setup=_setup_pack_children,
        postcond=_post_pack_children,
    )
)


# ---------------------------------------------------------------------------
# 9. mako_pol_unpack_children
# ---------------------------------------------------------------------------
def _setup_unpack_children(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 32, "out_ids")
    _add_in(st, 1, 0x2100_0000, 32, "word")


def _post_unpack_children(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, word_p, cnt = e.regs[0], e.regs[1], e.regs[2]
    ok_checks = [x.regs[0] == MAKO_OK]
    for i in range(4):
        exp_i = z3.If(
            z3.UGT(cnt, bv64(i)), load_le(e.mem, word_p + bv64(8 * i), 8), bv64(0)
        )
        ok_checks.append(load_le(x.mem, out_p + bv64(8 * i), 8) == exp_i)
    return z3.If(
        z3.UGT(cnt, bv64(4)),
        x.regs[0] == MAKO_ERR_INVALID,
        z3.And(*ok_checks),
    )


register_spec(
    ProofSpec(
        name="mako_pol_unpack_children",
        setup=_setup_unpack_children,
        postcond=_post_unpack_children,
    )
)


# ---------------------------------------------------------------------------
# 10. mako_pol_validate_children_v
# ---------------------------------------------------------------------------
def _setup_validate_children(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 32, "child_ids")
    _add_in(st, 1, 0x2100_0000, 4, "exists_flags")


def _child_invalid_v(cid: z3.BitVecRef, ver: z3.BitVecRef) -> z3.BoolRef:
    eff = z3.If(
        ver == bv64(3),
        cid & bv64(~INVERT_BIT & ((1 << 64) - 1)),
        cid,
    )
    is_builtin = z3.Or(eff == bv64(0), eff == bv64(ALWAYS_BLOCK_ID))
    bad_ty = z3.UGT(z3.LShR(eff, bv64(56)), bv64(1))
    return z3.Or(is_builtin, bad_ty)


def _post_validate_children(e: SymState, x: SymState) -> z3.BoolRef:
    cids, ex, cnt, ver = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    bad_rng = z3.Or(z3.ULT(cnt, bv64(2)), z3.UGT(cnt, bv64(4)))
    bad_ver = z3.And(ver != bv64(2), ver != bv64(3))

    missing = z3.Or(
        *[
            z3.And(z3.UGT(cnt, bv64(i)), load_le(e.mem, ex + bv64(i), 1) == z3.BitVecVal(0, 8))
            for i in range(4)
        ]
    )
    invalid = z3.Or(
        *[
            z3.And(
                z3.UGT(cnt, bv64(i)),
                _child_invalid_v(load_le(e.mem, cids + bv64(8 * i), 8), ver),
            )
            for i in range(4)
        ]
    )
    exp = z3.If(
        bad_rng,
        bv64(1),
        z3.If(
            bad_ver,
            bv64(3),
            z3.If(missing, bv64(2), z3.If(invalid, bv64(3), bv64(0))),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pol_validate_children_v",
        setup=_setup_validate_children,
        postcond=_post_validate_children,
    )
)


# ---------------------------------------------------------------------------
# 11. mako_pol_eval_leaf
# ---------------------------------------------------------------------------
def _post_eval_leaf(e: SymState, x: SymState) -> z3.BoolRef:
    pid, is_mem, ex, ver = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    bad_ver = z3.Or(z3.ULT(ver, bv64(1)), z3.UGT(ver, bv64(3)))
    inv = z3.LShR(pid, bv64(63)) != bv64(0)
    base = pid & bv64(~INVERT_BIT & ((1 << 64) - 1))
    bty = z3.LShR(base, bv64(56))
    mem_nz = is_mem != bv64(0)

    inv_branch = z3.If(
        ver != bv64(3),
        bv64(0),
        z3.If(
            base == bv64(0),
            bv64(0),
            z3.If(
                base == bv64(ALWAYS_BLOCK_ID),
                bv64(1),
                z3.If(
                    ex == bv64(0),
                    bv64(0),
                    z3.If(
                        bty == bv64(0),
                        z3.If(mem_nz, bv64(1), bv64(0)),
                        z3.If(
                            bty == bv64(1),
                            z3.If(mem_nz, bv64(0), bv64(1)),
                            bv64(0),
                        ),
                    ),
                ),
            ),
        ),
    )
    plain_branch = z3.If(
        bty == bv64(0),
        z3.If(mem_nz, bv64(0), bv64(1)),
        z3.If(bty == bv64(1), z3.If(mem_nz, bv64(1), bv64(0)), bv64(0)),
    )
    exp = z3.If(
        bad_ver,
        bv64(0),
        z3.If(
            pid == bv64(0),
            bv64(1),
            z3.If(
                pid == bv64(ALWAYS_BLOCK_ID),
                bv64(0),
                z3.If(inv, inv_branch, plain_branch),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_pol_eval_leaf", postcond=_post_eval_leaf))


# ---------------------------------------------------------------------------
# 12. mako_pol_eval_composite
# ---------------------------------------------------------------------------
def _setup_eval_composite(st: SymState) -> None:
    _add_in(st, 2, 0x2000_0000, 4, "child_auth")


def _post_eval_composite(e: SymState, x: SymState) -> z3.BoolRef:
    pid, ex, ch_p, cnt, ver = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    bad_ver = z3.And(ver != bv64(2), ver != bv64(3))
    inv_bit = z3.LShR(pid, bv64(63))
    inv = inv_bit != bv64(0)
    base = pid & bv64(~INVERT_BIT & ((1 << 64) - 1))
    bty = z3.LShR(base, bv64(56))

    c_nz = [load_le(e.mem, ch_p + bv64(i), 1) != z3.BitVecVal(0, 8) for i in range(4)]
    union_res = z3.Or(*[z3.And(z3.UGT(cnt, bv64(i)), c_nz[i]) for i in range(4)])
    inter_res = z3.And(*[z3.Implies(z3.UGT(cnt, bv64(i)), c_nz[i]) for i in range(4)])

    raw = z3.If(
        bty == bv64(2),
        z3.If(union_res, bv64(1), bv64(0)),
        z3.If(inter_res, bv64(1), bv64(0)),
    )
    valid_ty = z3.Or(bty == bv64(2), bty == bv64(3))
    exp = z3.If(
        z3.Or(
            bad_ver,
            z3.UGT(cnt, bv64(4)),
            z3.And(inv, ver != bv64(3)),
            z3.And(inv, ex == bv64(0)),
            z3.Not(valid_ty),
        ),
        bv64(0),
        raw ^ inv_bit,
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pol_eval_composite",
        setup=_setup_eval_composite,
        postcond=_post_eval_composite,
    )
)


# ---------------------------------------------------------------------------
# 13. mako_pol_slot_key_u64
# ---------------------------------------------------------------------------
def _setup_slot_key(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _CTX["out_p"] = st.regs[0]
    _CTX["slot_off"] = st.regs[1]
    _CTX["pid"] = st.regs[2]
    _CTX["base_slot"] = _fresh32("pol_sk_base")
    _CTX["digest"] = _fresh32("pol_sk_dig")


def _call_slot_key(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_b20_ns_slot":
        dst, ns, off = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "sk_ns_dst")
        obls.append(("sk_ns_id", z3.Implies(pcond, ns == bv64(MAKO_B20_NS_POLICY_REGISTRY))))
        obls.append(("sk_ns_off", z3.Implies(pcond, off == _CTX["slot_off"])))
        st.mem = _store_words32(st.mem, dst, _CTX["base_slot"])
        clobber_caller_saved(st, "sk_ns")
        st.regs[0] = MAKO_OK
        return True
    if target == "mako_keccak256":
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "sk_k_dst")
        check_mem_access(st, src, 64, False, obls, "sk_k_src")
        obls.append(("sk_k_len", z3.Implies(pcond, ln == bv64(64))))
        obls.append(("sk_k_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
        obls.append(("sk_k_z0", z3.Implies(pcond, load_le(st.mem, src, 8) == bv64(0))))
        obls.append(("sk_k_z1", z3.Implies(pcond, load_le(st.mem, src + bv64(8), 8) == bv64(0))))
        obls.append(("sk_k_z2", z3.Implies(pcond, load_le(st.mem, src + bv64(16), 8) == bv64(0))))
        obls.append((
            "sk_k_pid",
            z3.Implies(pcond, load_le(st.mem, src + bv64(24), 8) == _bswap64(_CTX["pid"])),
        ))
        obls.append((
            "sk_k_base",
            z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["base_slot"])),
        ))
        st.mem = _store_words32(st.mem, dst, _CTX["digest"])
        clobber_caller_saved(st, "sk_k")
        return True
    return False


def _post_slot_key(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.If(
        z3.UGT(e.regs[1], bv64(MAKO_POL_SLOT_CHILDREN)),
        x.regs[0] == MAKO_ERR_INVALID,
        z3.And(
            x.regs[0] == MAKO_OK,
            _eq_words32(x.mem, e.regs[0], _CTX["digest"]),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_pol_slot_key_u64",
        setup=_setup_slot_key,
        call_handler=_call_slot_key,
        postcond=_post_slot_key,
    )
)


# ---------------------------------------------------------------------------
# 14. mako_pol_member_slot
# ---------------------------------------------------------------------------
def _setup_member_slot(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _add_in(st, 2, 0x2100_0000, 20, "account")
    _CTX["out_p"] = st.regs[0]
    _CTX["pid"] = st.regs[1]
    _CTX["acc0"] = load_le(st.mem, st.regs[2], 8)
    _CTX["acc1"] = load_le(st.mem, st.regs[2] + bv64(8), 8)
    _CTX["acc2"] = load_le(st.mem, st.regs[2] + bv64(16), 4)
    _CTX["outer"] = _fresh32("pol_ms_outer")
    _CTX["digest"] = _fresh32("pol_ms_dig")


def _call_member_slot(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_pol_slot_key_u64":
        dst, off, pid = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "ms_sk_dst")
        obls.append(("ms_sk_off", z3.Implies(pcond, off == bv64(MAKO_POL_SLOT_MEMBERS))))
        obls.append(("ms_sk_pid", z3.Implies(pcond, pid == _CTX["pid"])))
        st.mem = _store_words32(st.mem, dst, _CTX["outer"])
        clobber_caller_saved(st, "ms_sk")
        st.regs[0] = MAKO_OK
        return True
    if target == "mako_keccak256":
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "ms_k_dst")
        check_mem_access(st, src, 64, False, obls, "ms_k_src")
        obls.append(("ms_k_len", z3.Implies(pcond, ln == bv64(64))))
        obls.append(("ms_k_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
        # Store-aligned checks: zero12 (8+4) || account20 (8+8+4) || outer32
        obls.append(("ms_k_z0", z3.Implies(pcond, load_le(st.mem, src, 8) == bv64(0))))
        obls.append((
            "ms_k_z1",
            z3.Implies(pcond, load_le(st.mem, src + bv64(8), 4) == z3.BitVecVal(0, 32)),
        ))
        obls.append((
            "ms_k_a0",
            z3.Implies(pcond, load_le(st.mem, src + bv64(12), 8) == _CTX["acc0"]),
        ))
        obls.append((
            "ms_k_a1",
            z3.Implies(pcond, load_le(st.mem, src + bv64(20), 8) == _CTX["acc1"]),
        ))
        obls.append((
            "ms_k_a2",
            z3.Implies(pcond, load_le(st.mem, src + bv64(28), 4) == _CTX["acc2"]),
        ))
        obls.append((
            "ms_k_outer",
            z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["outer"])),
        ))
        st.mem = _store_words32(st.mem, dst, _CTX["digest"])
        clobber_caller_saved(st, "ms_k")
        return True
    return False


def _post_member_slot(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.And(
        x.regs[0] == MAKO_OK,
        _eq_words32(x.mem, e.regs[0], _CTX["digest"]),
    )


register_spec(
    ProofSpec(
        name="mako_pol_member_slot",
        setup=_setup_member_slot,
        call_handler=_call_member_slot,
        postcond=_post_member_slot,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_pol_children_data_slot
# ---------------------------------------------------------------------------
def _setup_children_data_slot(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _CTX["out_p"] = st.regs[0]
    _CTX["pid"] = st.regs[1]
    _CTX["len_slot"] = _fresh32("pol_cd_len")
    _CTX["digest"] = _fresh32("pol_cd_dig")


def _call_children_data_slot(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_pol_slot_key_u64":
        dst, off, pid = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "cd_sk_dst")
        obls.append(("cd_sk_off", z3.Implies(pcond, off == bv64(MAKO_POL_SLOT_CHILDREN))))
        obls.append(("cd_sk_pid", z3.Implies(pcond, pid == _CTX["pid"])))
        st.mem = _store_words32(st.mem, dst, _CTX["len_slot"])
        clobber_caller_saved(st, "cd_sk")
        st.regs[0] = MAKO_OK
        return True
    if target == "mako_keccak256":
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "cd_k_dst")
        check_mem_access(st, src, 32, False, obls, "cd_k_src")
        obls.append(("cd_k_len", z3.Implies(pcond, ln == bv64(32))))
        obls.append(("cd_k_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
        obls.append(("cd_k_src_eq", z3.Implies(pcond, _eq_words32(st.mem, src, _CTX["len_slot"]))))
        st.mem = _store_words32(st.mem, dst, _CTX["digest"])
        clobber_caller_saved(st, "cd_k")
        return True
    return False


def _post_children_data_slot(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.And(
        x.regs[0] == MAKO_OK,
        _eq_words32(x.mem, e.regs[0], _CTX["digest"]),
    )


register_spec(
    ProofSpec(
        name="mako_pol_children_data_slot",
        setup=_setup_children_data_slot,
        call_handler=_call_children_data_slot,
        postcond=_post_children_data_slot,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_pol_precompile_version
# ---------------------------------------------------------------------------
def _post_precompile_version(e: SymState, x: SymState) -> z3.BoolRef:
    tgt, upg = e.regs[0], e.regs[1]
    v3_ladder = z3.If(
        z3.UGE(upg, bv64(13)),
        bv64(3),
        z3.If(z3.UGE(upg, bv64(12)), bv64(2), z3.If(z3.UGE(upg, bv64(11)), bv64(1), bv64(0))),
    )
    fac_ladder = z3.If(z3.UGE(upg, bv64(11)), bv64(1), bv64(0))
    exp = z3.If(
        z3.ULT(tgt, bv64(3)),
        v3_ladder,
        z3.If(tgt == bv64(3), fac_ladder, bv64(0)),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_pol_precompile_version", postcond=_post_precompile_version))


# ---------------------------------------------------------------------------
# 17. mako_pol_nm_validate_expiring
# ---------------------------------------------------------------------------
def _setup_nm_validate(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 32, "replay_id")


def _post_nm_validate(e: SymState, x: SymState) -> z3.BoolRef:
    rid_p = e.regs[0]
    vb, now_ms = e.regs[1], e.regs[2]
    seen_exp, old_nz, old_exp = e.regs[3], e.regs[4], e.regs[5]
    rid_zero = (
        load_le(e.mem, rid_p, 8)
        | load_le(e.mem, rid_p + bv64(8), 8)
        | load_le(e.mem, rid_p + bv64(16), 8)
        | load_le(e.mem, rid_p + bv64(24), 8)
    ) == bv64(0)
    win = bv64(MAKO_NM_EXPIRY_WINDOW_MS)
    sum65 = z3.ZeroExt(1, now_ms) + z3.ZeroExt(1, win)
    max_vb = z3.If(z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1), bv64(-1), now_ms + win)
    bad_win = z3.Or(z3.ULE(vb, now_ms), z3.UGT(vb, max_vb))
    replay = z3.And(seen_exp != bv64(0), z3.UGT(seen_exp, now_ms))
    ring_full = z3.And(old_nz != bv64(0), old_exp != bv64(0), z3.UGT(old_exp, now_ms))
    exp = z3.If(
        rid_zero,
        bv64(1),
        z3.If(bad_win, bv64(2), z3.If(replay, bv64(3), z3.If(ring_full, bv64(4), bv64(0)))),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pol_nm_validate_expiring",
        setup=_setup_nm_validate,
        postcond=_post_nm_validate,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_pol_nm_ring_next_ptr
# ---------------------------------------------------------------------------
def _post_nm_ring_next(e: SymState, x: SymState) -> z3.BoolRef:
    cap = bv64(MAKO_NM_REPLAY_RING_CAP)
    eff = z3.If(z3.ULT(e.regs[0], cap), e.regs[0], bv64(0))
    nxt = eff + bv64(1)
    exp = z3.If(z3.UGE(nxt, cap), bv64(0), nxt)
    return z3.And(x.regs[0] == exp, z3.ULT(x.regs[0], cap))


register_spec(ProofSpec(name="mako_pol_nm_ring_next_ptr", postcond=_post_nm_ring_next))


# ---------------------------------------------------------------------------
# 19. mako_pol_txctx_resolve_addr
# ---------------------------------------------------------------------------
def _setup_txctx_resolve(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 20, "out20")
    _add_in(st, 1, 0x2100_0000, 32, "raw_word")
    _add_in(st, 2, 0x2200_0000, 20, "origin20")


def _post_txctx_resolve(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, raw_p, orig_p = e.regs[0], e.regs[1], e.regs[2]
    raw_zero = (
        load_le(e.mem, raw_p, 8)
        | load_le(e.mem, raw_p + bv64(8), 8)
        | load_le(e.mem, raw_p + bv64(16), 8)
        | load_le(e.mem, raw_p + bv64(24), 8)
    ) == bv64(0)
    return z3.If(
        raw_zero,
        _addr20_eq(x.mem, out_p, e.mem, orig_p),
        _addr20_eq(x.mem, out_p, e.mem, raw_p + bv64(12)),
    )


register_spec(
    ProofSpec(
        name="mako_pol_txctx_resolve_addr",
        setup=_setup_txctx_resolve,
        postcond=_post_txctx_resolve,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_pol_act_effective_admin
# ---------------------------------------------------------------------------
def _setup_act_admin(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 20, "out20")
    _add_in(st, 1, 0x2100_0000, 20, "stored_admin")
    _add_in(st, 2, 0x2200_0000, 20, "fallback_admin")


def _post_act_admin(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, st_p, fb_p, en = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    use_stored = z3.And(en != bv64(0), z3.Not(_addr20_is_zero(e.mem, st_p)))
    return z3.If(
        use_stored,
        _addr20_eq(x.mem, out_p, e.mem, st_p),
        _addr20_eq(x.mem, out_p, e.mem, fb_p),
    )


register_spec(
    ProofSpec(
        name="mako_pol_act_effective_admin",
        setup=_setup_act_admin,
        postcond=_post_act_admin,
    )
)
