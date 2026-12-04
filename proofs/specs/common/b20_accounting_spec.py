"""Formal Z3 specifications for src/common/primitives/b20_accounting.S (20/20 functions).

Proves exact functional correctness, ABI preservation, memory safety, and alignment for:
  - EVM precompile gas formulas (keccak, log, set_code, account access, sload, stipend,
    EIP-2200/2929/3529 SSTORE cost & signed refund, deduct_gas)
  - ERC-8056 scheduled multiplier validator, fold/cancel predicates, new_ui_multiplier
  - B20CoreStorage ERC-7201 balance, nonce, nested allowance, nested role, role_admin slots,
    policy slot location table & seize-policy word packer
  - Streaming AbiFingerprint::compute over pre-sorted selectors/events/errors/enum ordinals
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
MAKO_ERR_UNDERFLOW = bv64(-3)
MAKO_ERR_BOUNDS = bv64(-4)

MAKO_B20_NS_CORE = 0
MAKO_B20_SLOT_BALANCES = 4
MAKO_B20_SLOT_ALLOWANCES = 5
MAKO_B20_SLOT_ROLES = 6
MAKO_B20_SLOT_ROLE_ADMINS = 7
MAKO_B20_SLOT_NONCES = 13

MAX_CODE_LEN_200 = 0x0147AE147AE147AE

_CTX: dict[str, object] = {}


def _fresh32(prefix: str):
    return tuple(z3.BitVec(f"{prefix}_w{i}", 64) for i in range(4))


def _store_words32(mem, addr: z3.BitVecRef, words):
    for i, w in enumerate(words):
        mem = store_le(mem, addr + bv64(8 * i), w, 8)
    return mem


def _eq_words32(mem, addr: z3.BitVecRef, words) -> z3.BoolRef:
    return z3.And(*[load_le(mem, addr + bv64(8 * i), 8) == words[i] for i in range(4)])


def _u256_zero(mem, addr: z3.BitVecRef) -> z3.BoolRef:
    return (
        load_le(mem, addr, 8)
        | load_le(mem, addr + bv64(8), 8)
        | load_le(mem, addr + bv64(16), 8)
        | load_le(mem, addr + bv64(24), 8)
    ) == bv64(0)


def _u256_eq(mem, a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        *[load_le(mem, a + bv64(8 * i), 8) == load_le(mem, b + bv64(8 * i), 8) for i in range(4)]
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
# 1. mako_b20a_keccak_gas
# ---------------------------------------------------------------------------
def _post_keccak_gas(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    words = z3.LShR(n, bv64(5)) + z3.If((n & bv64(31)) != bv64(0), bv64(1), bv64(0))
    return x.regs[0] == (bv64(30) + bv64(6) * words)


register_spec(ProofSpec(name="mako_b20a_keccak_gas", postcond=_post_keccak_gas))


# ---------------------------------------------------------------------------
# 2. mako_b20a_log_gas
# ---------------------------------------------------------------------------
def _setup_log_gas(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "out_gas")


def _post_log_gas(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, tc, dlen = e.regs[0], e.regs[1], e.regs[2]
    exact = (
        z3.BitVecVal(375, 128) * (z3.ZeroExt(64, tc) + z3.BitVecVal(1, 128))
        + z3.BitVecVal(8, 128) * z3.ZeroExt(64, dlen)
    )
    ovf = z3.UGT(exact, z3.BitVecVal((1 << 64) - 1, 128))
    return z3.If(
        z3.UGT(tc, bv64(4)),
        x.regs[0] == MAKO_ERR_INVALID,
        z3.If(
            ovf,
            x.regs[0] == MAKO_ERR_OVERFLOW,
            z3.And(
                x.regs[0] == MAKO_OK,
                load_le(x.mem, out_p, 8) == z3.Extract(63, 0, exact),
            ),
        ),
    )


register_spec(
    ProofSpec(name="mako_b20a_log_gas", setup=_setup_log_gas, postcond=_post_log_gas)
)


# ---------------------------------------------------------------------------
# 3. mako_b20a_set_code_gas
# ---------------------------------------------------------------------------
def _setup_set_code_gas(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "out_gas")


def _post_set_code_gas(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, clen, is_new = e.regs[0], e.regs[1], e.regs[2]
    words = z3.LShR(clen, bv64(5)) + z3.If((clen & bv64(31)) != bv64(0), bv64(1), bv64(0))
    dep_ovf = z3.UGT(clen, bv64(MAX_CODE_LEN_200))
    dep = (clen << bv64(7)) + (clen << bv64(6)) + (clen << bv64(3))
    extra = z3.If(is_new != bv64(0), bv64(32030) + bv64(6) * words, bv64(0))
    tot65 = z3.ZeroExt(1, dep) + z3.ZeroExt(1, extra)
    add_ovf = z3.Extract(64, 64, tot65) == z3.BitVecVal(1, 1)
    return z3.If(
        z3.Or(dep_ovf, add_ovf),
        x.regs[0] == MAKO_ERR_OVERFLOW,
        z3.And(
            x.regs[0] == MAKO_OK,
            load_le(x.mem, out_p, 8) == (dep + extra),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_b20a_set_code_gas",
        setup=_setup_set_code_gas,
        postcond=_post_set_code_gas,
    )
)


# ---------------------------------------------------------------------------
# 4-6. account_access_gas, sload_gas, sstore_stipend_ok
# ---------------------------------------------------------------------------
def _post_acct_gas(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(e.regs[0] != bv64(0), bv64(2600), bv64(100))


def _post_sload_gas(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(e.regs[0] != bv64(0), bv64(2100), bv64(100))


def _post_stipend_ok(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(z3.UGT(e.regs[0], bv64(2300)), bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_b20a_account_access_gas", postcond=_post_acct_gas))
register_spec(ProofSpec(name="mako_b20a_sload_gas", postcond=_post_sload_gas))
register_spec(ProofSpec(name="mako_b20a_sstore_stipend_ok", postcond=_post_stipend_ok))


# ---------------------------------------------------------------------------
# 7. mako_b20a_sstore_gas
# ---------------------------------------------------------------------------
def _setup_sstore_gas(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "out_cost")
    _add_out(st, 1, 0x2100_0000, 8, "out_refund")
    _add_in(st, 2, 0x2200_0000, 32, "orig")
    _add_in(st, 3, 0x2300_0000, 32, "curr")
    _add_in(st, 4, 0x2400_0000, 32, "new_val")


def _post_sstore_gas(e: SymState, x: SymState) -> z3.BoolRef:
    cost_p, ref_p = e.regs[0], e.regs[1]
    orig_p, curr_p, new_p, is_cold = e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    orig_z = _u256_zero(e.mem, orig_p)
    curr_z = _u256_zero(e.mem, curr_p)
    new_z = _u256_zero(e.mem, new_p)
    orig_eq_curr = _u256_eq(e.mem, orig_p, curr_p)
    curr_eq_new = _u256_eq(e.mem, curr_p, new_p)
    orig_eq_new = _u256_eq(e.mem, orig_p, new_p)
    cold = z3.If(is_cold != bv64(0), bv64(2100), bv64(0))

    clean_cost = z3.If(orig_z, bv64(20000), bv64(2900)) + cold
    clean_ref = z3.If(z3.And(z3.Not(orig_z), new_z), bv64(4800), bv64(0))

    dirty_r1 = z3.If(
        z3.Not(orig_z),
        z3.If(curr_z, bv64(-4800), z3.If(new_z, bv64(4800), bv64(0))),
        bv64(0),
    )
    dirty_r2 = z3.If(
        orig_eq_new,
        z3.If(orig_z, bv64(19900), bv64(2800)),
        bv64(0),
    )
    dirty_ref = dirty_r1 + dirty_r2

    exp_cost = z3.If(
        curr_eq_new,
        bv64(100) + cold,
        z3.If(orig_eq_curr, clean_cost, bv64(100) + cold),
    )
    exp_ref = z3.If(
        curr_eq_new,
        bv64(0),
        z3.If(orig_eq_curr, clean_ref, dirty_ref),
    )
    return z3.And(
        load_le(x.mem, cost_p, 8) == exp_cost,
        load_le(x.mem, ref_p, 8) == exp_ref,
    )


register_spec(
    ProofSpec(
        name="mako_b20a_sstore_gas",
        setup=_setup_sstore_gas,
        postcond=_post_sstore_gas,
    )
)


# ---------------------------------------------------------------------------
# 8. mako_b20a_deduct_gas
# ---------------------------------------------------------------------------
def _setup_deduct_gas(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "gas_rem")


def _post_deduct_gas(e: SymState, x: SymState) -> z3.BoolRef:
    gp, cost = e.regs[0], e.regs[1]
    rem = load_le(e.mem, gp, 8)
    return z3.If(
        z3.ULT(rem, cost),
        z3.And(x.regs[0] == MAKO_ERR_UNDERFLOW, load_le(x.mem, gp, 8) == rem),
        z3.And(x.regs[0] == MAKO_OK, load_le(x.mem, gp, 8) == (rem - cost)),
    )


register_spec(
    ProofSpec(
        name="mako_b20a_deduct_gas",
        setup=_setup_deduct_gas,
        postcond=_post_deduct_gas,
    )
)


# ---------------------------------------------------------------------------
# 9. mako_b20a_validate_schedule_mul
# ---------------------------------------------------------------------------
def _setup_val_sched(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 32, "new_mul")
    _add_in(st, 1, 0x2100_0000, 32, "effective_at")


def _post_val_sched(e: SymState, x: SymState) -> z3.BoolRef:
    nm_p, ef_p, now_ts, pend_ef = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    nm_hi = load_le(e.mem, nm_p + bv64(16), 8) | load_le(e.mem, nm_p + bv64(24), 8)
    nm_lo = load_le(e.mem, nm_p, 8) | load_le(e.mem, nm_p + bv64(8), 8)
    bad_mul = z3.Or(nm_hi != bv64(0), nm_lo == bv64(0))
    ef_lo = load_le(e.mem, ef_p, 8)
    ef_hi = (
        load_le(e.mem, ef_p + bv64(8), 8)
        | load_le(e.mem, ef_p + bv64(16), 8)
        | load_le(e.mem, ef_p + bv64(24), 8)
    )
    too_far = ef_hi != bv64(0)
    in_past = z3.And(ef_hi == bv64(0), z3.ULE(ef_lo, now_ts))
    exists = z3.UGT(pend_ef, now_ts)
    exp = z3.If(
        bad_mul,
        bv64(1),
        z3.If(
            in_past,
            bv64(2),
            z3.If(too_far, bv64(3), z3.If(exists, bv64(4), bv64(0))),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_b20a_validate_schedule_mul",
        setup=_setup_val_sched,
        postcond=_post_val_sched,
    )
)


# ---------------------------------------------------------------------------
# 10-11. should_fold_matured, can_cancel_mul
# ---------------------------------------------------------------------------
def _post_should_fold(e: SymState, x: SymState) -> z3.BoolRef:
    cond = z3.And(e.regs[0] != bv64(0), z3.ULE(e.regs[0], e.regs[1]))
    return x.regs[0] == z3.If(cond, bv64(1), bv64(0))


def _post_can_cancel(e: SymState, x: SymState) -> z3.BoolRef:
    return x.regs[0] == z3.If(z3.UGT(e.regs[0], e.regs[1]), bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_b20a_should_fold_matured", postcond=_post_should_fold))
register_spec(ProofSpec(name="mako_b20a_can_cancel_mul", postcond=_post_can_cancel))


# ---------------------------------------------------------------------------
# 12. mako_b20a_new_ui_multiplier
# ---------------------------------------------------------------------------
def _setup_new_ui_mul(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 32, "out")
    _add_in(st, 1, 0x2100_0000, 32, "cur_mul")
    _add_in(st, 2, 0x2200_0000, 32, "pending_word")


def _post_new_ui_mul(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, cur_p, pend_p = e.regs[0], e.regs[1], e.regs[2]
    eff_at = load_le(e.mem, pend_p + bv64(16), 8)
    pend_words = (
        load_le(e.mem, pend_p, 8),
        load_le(e.mem, pend_p + bv64(8), 8),
        bv64(0),
        bv64(0),
    )
    cur_words = tuple(load_le(e.mem, cur_p + bv64(8 * i), 8) for i in range(4))
    return z3.If(
        eff_at != bv64(0),
        _eq_words32(x.mem, out_p, pend_words),
        _eq_words32(x.mem, out_p, cur_words),
    )


register_spec(
    ProofSpec(
        name="mako_b20a_new_ui_multiplier",
        setup=_setup_new_ui_mul,
        postcond=_post_new_ui_mul,
    )
)


# ---------------------------------------------------------------------------
# 13 & 14. mako_b20a_balance_slot & mako_b20a_nonce_slot
# ---------------------------------------------------------------------------
def _make_addr_slot_spec(fn_name: str, slot_off: int) -> None:
    def setup(st: SymState) -> None:
        _CTX.clear()
        _add_out(st, 0, 0x2000_0000, 32, "out32")
        _add_in(st, 1, 0x2100_0000, 20, "addr20")
        _CTX["out_p"] = st.regs[0]
        _CTX["a0"] = load_le(st.mem, st.regs[1], 8)
        _CTX["a1"] = load_le(st.mem, st.regs[1] + bv64(8), 8)
        _CTX["a2"] = load_le(st.mem, st.regs[1] + bv64(16), 4)
        _CTX["base"] = _fresh32(f"{fn_name}_base")
        _CTX["dig"] = _fresh32(f"{fn_name}_dig")

    def call_handler(st: SymState, target: str, obls: list) -> bool:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        if target == "mako_b20_ns_slot":
            dst, ns, off = st.regs[0], st.regs[1], st.regs[2]
            check_mem_access(st, dst, 32, True, obls, f"{fn_name}_ns_dst")
            obls.append((f"{fn_name}_ns", z3.Implies(pcond, ns == bv64(MAKO_B20_NS_CORE))))
            obls.append((f"{fn_name}_off", z3.Implies(pcond, off == bv64(slot_off))))
            st.mem = _store_words32(st.mem, dst, _CTX["base"])
            clobber_caller_saved(st, f"{fn_name}_ns")
            st.regs[0] = MAKO_OK
            return True
        if target == "mako_keccak256":
            dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
            check_mem_access(st, dst, 32, True, obls, f"{fn_name}_k_dst")
            check_mem_access(st, src, 64, False, obls, f"{fn_name}_k_src")
            obls.append((f"{fn_name}_k_len", z3.Implies(pcond, ln == bv64(64))))
            obls.append((f"{fn_name}_k_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
            obls.append((f"{fn_name}_z0", z3.Implies(pcond, load_le(st.mem, src, 8) == bv64(0))))
            obls.append((
                f"{fn_name}_z1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(8), 4) == z3.BitVecVal(0, 32)),
            ))
            obls.append((
                f"{fn_name}_a0",
                z3.Implies(pcond, load_le(st.mem, src + bv64(12), 8) == _CTX["a0"]),
            ))
            obls.append((
                f"{fn_name}_a1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(20), 8) == _CTX["a1"]),
            ))
            obls.append((
                f"{fn_name}_a2",
                z3.Implies(pcond, load_le(st.mem, src + bv64(28), 4) == _CTX["a2"]),
            ))
            obls.append((
                f"{fn_name}_base",
                z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["base"])),
            ))
            st.mem = _store_words32(st.mem, dst, _CTX["dig"])
            clobber_caller_saved(st, f"{fn_name}_k")
            return True
        return False

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        return z3.And(x.regs[0] == MAKO_OK, _eq_words32(x.mem, e.regs[0], _CTX["dig"]))

    register_spec(
        ProofSpec(name=fn_name, setup=setup, call_handler=call_handler, postcond=post)
    )


_make_addr_slot_spec("mako_b20a_balance_slot", MAKO_B20_SLOT_BALANCES)
_make_addr_slot_spec("mako_b20a_nonce_slot", MAKO_B20_SLOT_NONCES)


# ---------------------------------------------------------------------------
# 15. mako_b20a_allowance_slot
# ---------------------------------------------------------------------------
def _setup_allowance_slot(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _add_in(st, 1, 0x2100_0000, 20, "owner")
    _add_in(st, 2, 0x2200_0000, 20, "spender")
    _CTX["out_p"] = st.regs[0]
    _CTX["o0"] = load_le(st.mem, st.regs[1], 8)
    _CTX["o1"] = load_le(st.mem, st.regs[1] + bv64(8), 8)
    _CTX["o2"] = load_le(st.mem, st.regs[1] + bv64(16), 4)
    _CTX["s0"] = load_le(st.mem, st.regs[2], 8)
    _CTX["s1"] = load_le(st.mem, st.regs[2] + bv64(8), 8)
    _CTX["s2"] = load_le(st.mem, st.regs[2] + bv64(16), 4)
    _CTX["base"] = _fresh32("alw_base")
    _CTX["outer"] = _fresh32("alw_outer")
    _CTX["dig"] = _fresh32("alw_dig")
    _CTX["k_step"] = 0


def _call_allowance_slot(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_b20_ns_slot":
        dst, ns, off = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "alw_ns_dst")
        obls.append(("alw_ns", z3.Implies(pcond, ns == bv64(MAKO_B20_NS_CORE))))
        obls.append(("alw_off", z3.Implies(pcond, off == bv64(MAKO_B20_SLOT_ALLOWANCES))))
        st.mem = _store_words32(st.mem, dst, _CTX["base"])
        clobber_caller_saved(st, "alw_ns")
        st.regs[0] = MAKO_OK
        return True
    if target == "mako_keccak256":
        step = _CTX["k_step"]
        _CTX["k_step"] = step + 1
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, f"alw_k{step}_dst")
        check_mem_access(st, src, 64, False, obls, f"alw_k{step}_src")
        obls.append((f"alw_k{step}_len", z3.Implies(pcond, ln == bv64(64))))
        if step == 0:
            obls.append(("alw_k0_z0", z3.Implies(pcond, load_le(st.mem, src, 8) == bv64(0))))
            obls.append((
                "alw_k0_z1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(8), 4) == z3.BitVecVal(0, 32)),
            ))
            obls.append((
                "alw_k0_o0",
                z3.Implies(pcond, load_le(st.mem, src + bv64(12), 8) == _CTX["o0"]),
            ))
            obls.append((
                "alw_k0_o1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(20), 8) == _CTX["o1"]),
            ))
            obls.append((
                "alw_k0_o2",
                z3.Implies(pcond, load_le(st.mem, src + bv64(28), 4) == _CTX["o2"]),
            ))
            obls.append((
                "alw_k0_base",
                z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["base"])),
            ))
            st.mem = _store_words32(st.mem, dst, _CTX["outer"])
        else:
            obls.append(("alw_k1_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
            # Copied via 4 aligned 8B words from [sp+96..128], so compare byte-slices via 8B+4B
            obls.append(("alw_k1_z0", z3.Implies(pcond, load_le(st.mem, src, 8) == bv64(0))))
            obls.append((
                "alw_k1_z1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(8), 4) == z3.BitVecVal(0, 32)),
            ))
            obls.append((
                "alw_k1_s0",
                z3.Implies(pcond, load_le(st.mem, src + bv64(12), 8) == _CTX["s0"]),
            ))
            obls.append((
                "alw_k1_s1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(20), 8) == _CTX["s1"]),
            ))
            obls.append((
                "alw_k1_s2",
                z3.Implies(pcond, load_le(st.mem, src + bv64(28), 4) == _CTX["s2"]),
            ))
            obls.append((
                "alw_k1_outer",
                z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["outer"])),
            ))
            st.mem = _store_words32(st.mem, dst, _CTX["dig"])
        clobber_caller_saved(st, f"alw_k{step}")
        return True
    return False


def _post_allowance_slot(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.And(x.regs[0] == MAKO_OK, _eq_words32(x.mem, e.regs[0], _CTX["dig"]))


register_spec(
    ProofSpec(
        name="mako_b20a_allowance_slot",
        setup=_setup_allowance_slot,
        call_handler=_call_allowance_slot,
        postcond=_post_allowance_slot,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_b20a_role_slot
# ---------------------------------------------------------------------------
def _setup_role_slot(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _add_in(st, 1, 0x2100_0000, 32, "role")
    _add_in(st, 2, 0x2200_0000, 20, "account")
    _CTX["out_p"] = st.regs[0]
    _CTX["role"] = tuple(load_le(st.mem, st.regs[1] + bv64(8 * i), 8) for i in range(4))
    _CTX["a0"] = load_le(st.mem, st.regs[2], 8)
    _CTX["a1"] = load_le(st.mem, st.regs[2] + bv64(8), 8)
    _CTX["a2"] = load_le(st.mem, st.regs[2] + bv64(16), 4)
    _CTX["base"] = _fresh32("rsl_base")
    _CTX["outer"] = _fresh32("rsl_outer")
    _CTX["dig"] = _fresh32("rsl_dig")
    _CTX["k_step"] = 0


def _call_role_slot(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_b20_ns_slot":
        dst, ns, off = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "rsl_ns_dst")
        obls.append(("rsl_ns", z3.Implies(pcond, ns == bv64(MAKO_B20_NS_CORE))))
        obls.append(("rsl_off", z3.Implies(pcond, off == bv64(MAKO_B20_SLOT_ROLES))))
        st.mem = _store_words32(st.mem, dst, _CTX["base"])
        clobber_caller_saved(st, "rsl_ns")
        st.regs[0] = MAKO_OK
        return True
    if target == "mako_keccak256":
        step = _CTX["k_step"]
        _CTX["k_step"] = step + 1
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, f"rsl_k{step}_dst")
        check_mem_access(st, src, 64, False, obls, f"rsl_k{step}_src")
        obls.append((f"rsl_k{step}_len", z3.Implies(pcond, ln == bv64(64))))
        if step == 0:
            obls.append(("rsl_k0_role", z3.Implies(pcond, _eq_words32(st.mem, src, _CTX["role"]))))
            obls.append((
                "rsl_k0_base",
                z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["base"])),
            ))
            st.mem = _store_words32(st.mem, dst, _CTX["outer"])
        else:
            obls.append(("rsl_k1_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
            obls.append(("rsl_k1_z0", z3.Implies(pcond, load_le(st.mem, src, 8) == bv64(0))))
            obls.append((
                "rsl_k1_z1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(8), 4) == z3.BitVecVal(0, 32)),
            ))
            obls.append((
                "rsl_k1_a0",
                z3.Implies(pcond, load_le(st.mem, src + bv64(12), 8) == _CTX["a0"]),
            ))
            obls.append((
                "rsl_k1_a1",
                z3.Implies(pcond, load_le(st.mem, src + bv64(20), 8) == _CTX["a1"]),
            ))
            obls.append((
                "rsl_k1_a2",
                z3.Implies(pcond, load_le(st.mem, src + bv64(28), 4) == _CTX["a2"]),
            ))
            obls.append((
                "rsl_k1_outer",
                z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["outer"])),
            ))
            st.mem = _store_words32(st.mem, dst, _CTX["dig"])
        clobber_caller_saved(st, f"rsl_k{step}")
        return True
    return False


def _post_role_slot(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.And(x.regs[0] == MAKO_OK, _eq_words32(x.mem, e.regs[0], _CTX["dig"]))


register_spec(
    ProofSpec(
        name="mako_b20a_role_slot",
        setup=_setup_role_slot,
        call_handler=_call_role_slot,
        postcond=_post_role_slot,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_b20a_role_admin_slot
# ---------------------------------------------------------------------------
def _setup_role_admin_slot(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _add_in(st, 1, 0x2100_0000, 32, "role")
    _CTX["out_p"] = st.regs[0]
    _CTX["role"] = tuple(load_le(st.mem, st.regs[1] + bv64(8 * i), 8) for i in range(4))
    _CTX["base"] = _fresh32("ras_base")
    _CTX["dig"] = _fresh32("ras_dig")


def _call_role_admin_slot(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_b20_ns_slot":
        dst, ns, off = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "ras_ns_dst")
        obls.append(("ras_ns", z3.Implies(pcond, ns == bv64(MAKO_B20_NS_CORE))))
        obls.append(("ras_off", z3.Implies(pcond, off == bv64(MAKO_B20_SLOT_ROLE_ADMINS))))
        st.mem = _store_words32(st.mem, dst, _CTX["base"])
        clobber_caller_saved(st, "ras_ns")
        st.regs[0] = MAKO_OK
        return True
    if target == "mako_keccak256":
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obls, "ras_k_dst")
        check_mem_access(st, src, 64, False, obls, "ras_k_src")
        obls.append(("ras_k_len", z3.Implies(pcond, ln == bv64(64))))
        obls.append(("ras_k_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
        obls.append(("ras_k_role", z3.Implies(pcond, _eq_words32(st.mem, src, _CTX["role"]))))
        obls.append((
            "ras_k_base",
            z3.Implies(pcond, _eq_words32(st.mem, src + bv64(32), _CTX["base"])),
        ))
        st.mem = _store_words32(st.mem, dst, _CTX["dig"])
        clobber_caller_saved(st, "ras_k")
        return True
    return False


def _post_role_admin_slot(e: SymState, x: SymState) -> z3.BoolRef:
    return z3.And(x.regs[0] == MAKO_OK, _eq_words32(x.mem, e.regs[0], _CTX["dig"]))


register_spec(
    ProofSpec(
        name="mako_b20a_role_admin_slot",
        setup=_setup_role_admin_slot,
        call_handler=_call_role_admin_slot,
        postcond=_post_role_admin_slot,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_b20a_policy_slot_loc
# ---------------------------------------------------------------------------
def _setup_pol_loc(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "out_slot")
    _add_out(st, 1, 0x2100_0000, 8, "out_byte")


def _post_pol_loc(e: SymState, x: SymState) -> z3.BoolRef:
    sp, bp, kind = e.regs[0], e.regs[1], e.regs[2]
    table = [(9, 0), (9, 8), (9, 16), (10, 0), (14, 0), (14, 8)]
    checks = [
        z3.Implies(
            kind == bv64(k),
            z3.And(
                x.regs[0] == MAKO_OK,
                load_le(x.mem, sp, 8) == bv64(sl),
                load_le(x.mem, bp, 8) == bv64(bo),
            ),
        )
        for k, (sl, bo) in enumerate(table)
    ]
    return z3.If(z3.UGT(kind, bv64(5)), x.regs[0] == MAKO_ERR_INVALID, z3.And(*checks))


register_spec(
    ProofSpec(
        name="mako_b20a_policy_slot_loc",
        setup=_setup_pol_loc,
        postcond=_post_pol_loc,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_b20a_pack_seize_policies
# ---------------------------------------------------------------------------
def _setup_pack_seize(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 32, "out_word")


def _post_pack_seize(e: SymState, x: SymState) -> z3.BoolRef:
    return _eq_words32(x.mem, e.regs[0], (e.regs[1], e.regs[2], bv64(0), bv64(0)))


register_spec(
    ProofSpec(
        name="mako_b20a_pack_seize_policies",
        setup=_setup_pack_seize,
        postcond=_post_pack_seize,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_b20a_abi_fingerprint
# ---------------------------------------------------------------------------
def _setup_abi_fp(st: SymState) -> None:
    _CTX.clear()
    _add_out(st, 0, 0x2000_0000, 32, "out32")
    _add_in(st, 1, 0x2100_0000, 72, "spec")
    sels_p = bv64(0x2200_0000)
    ev_p = bv64(0x2300_0000)
    err_p = bv64(0x2400_0000)
    ords_p = bv64(0x2500_0000)
    st.regions.append(MemRegion("sels", sels_p, bv64(4096), writable=False))
    st.regions.append(MemRegion("ev", ev_p, bv64(32768), writable=False))
    st.regions.append(MemRegion("err", err_p, bv64(4096), writable=False))
    st.regions.append(MemRegion("ords", ords_p, bv64(256), writable=False))
    sp = st.regs[1]
    st.path_conds.extend([
        load_le(st.mem, sp + bv64(0), 8) == sels_p,
        load_le(st.mem, sp + bv64(16), 8) == ev_p,
        load_le(st.mem, sp + bv64(32), 8) == err_p,
        load_le(st.mem, sp + bv64(56), 8) == ords_p,
    ])
    _CTX["out_p"] = st.regs[0]
    _CTX["sels_p"] = sels_p
    _CTX["ev_p"] = ev_p
    _CTX["err_p"] = err_p
    _CTX["ords_p"] = ords_p
    _CTX["n_sels"] = load_le(st.mem, sp + bv64(8), 8)
    _CTX["n_ev"] = load_le(st.mem, sp + bv64(24), 8)
    _CTX["n_err"] = load_le(st.mem, sp + bv64(40), 8)
    _CTX["enum_cnt"] = load_le(st.mem, sp + bv64(48), 8)
    _CTX["n_ords"] = load_le(st.mem, sp + bv64(64), 8)
    _CTX["dig"] = _fresh32("abifp_dig")


def _call_abi_fp(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_keccak_init":
        ctx = st.regs[0]
        check_mem_access(st, ctx, 208, True, obls, "fp_kinit")
        clobber_caller_saved(st, "fp_kinit")
        return True
    if target == "mako_keccak_update":
        ctx, ptr, ln = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ctx, 208, True, obls, "fp_kupd_ctx")
        # Each update must be one of the 5 exact stream segments with matching length.
        is_sels = z3.And(ptr == _CTX["sels_p"], ln == (_CTX["n_sels"] << bv64(2)))
        is_ev = z3.And(ptr == _CTX["ev_p"], ln == (_CTX["n_ev"] << bv64(5)))
        is_err = z3.And(ptr == _CTX["err_p"], ln == (_CTX["n_err"] << bv64(2)))
        is_cnt = z3.And(
            ln == bv64(1),
            load_le(st.mem, ptr, 1) == z3.Extract(7, 0, _CTX["enum_cnt"]),
        )
        is_ords = z3.And(ptr == _CTX["ords_p"], ln == _CTX["n_ords"])
        obls.append((
            "fp_kupd_seg",
            z3.Implies(pcond, z3.Or(is_sels, is_ev, is_err, is_cnt, is_ords)),
        ))
        clobber_caller_saved(st, "fp_kupd")
        return True
    if target == "mako_keccak_final":
        ctx, dst = st.regs[0], st.regs[1]
        check_mem_access(st, ctx, 208, True, obls, "fp_kfin_ctx")
        check_mem_access(st, dst, 32, True, obls, "fp_kfin_dst")
        obls.append(("fp_kfin_dst_eq", z3.Implies(pcond, dst == _CTX["out_p"])))
        st.mem = _store_words32(st.mem, dst, _CTX["dig"])
        clobber_caller_saved(st, "fp_kfin")
        return True
    return False


def _post_abi_fp(e: SymState, x: SymState) -> z3.BoolRef:
    oob = z3.Or(
        z3.UGT(_CTX["n_sels"], bv64(1024)),
        z3.UGT(_CTX["n_ev"], bv64(1024)),
        z3.UGT(_CTX["n_err"], bv64(1024)),
        z3.UGT(_CTX["n_ords"], bv64(256)),
    )
    return z3.If(
        oob,
        x.regs[0] == MAKO_ERR_BOUNDS,
        z3.And(x.regs[0] == MAKO_OK, _eq_words32(x.mem, e.regs[0], _CTX["dig"])),
    )


register_spec(
    ProofSpec(
        stack_limit=320,
        name="mako_b20a_abi_fingerprint",
        setup=_setup_abi_fp,
        call_handler=_call_abi_fp,
        postcond=_post_abi_fp,
    )
)
