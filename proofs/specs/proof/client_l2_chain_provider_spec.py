"""100% formal machine-code proofs for src/proof/client/l2_chain_provider.S (11 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_BOUNDS = bv64(-4)
MAKO_ERR_NOT_FOUND = bv64(-13)
MAKO_ERR_CRYPTO = bv64(-15)

_A = bv64(0x4000_0000)
_B = bv64(0x4001_0000)
_C = bv64(0x4002_0000)
_D = bv64(0x4003_0000)
_E = bv64(0x4004_0000)
_F = bv64(0x4005_0000)
_G = bv64(0x4006_0000)
_H = bv64(0x4007_0000)
_VAL = bv64(0x5000_0000)


def _l2p_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"l2p_pke0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l2p_pke1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = MAKO_OK
        return
    if target == "mako_mpt_store_get":
        out_p, out_l = st.regs[2], st.regs[3]
        check_mem_access(st, st.regs[0], 48, False, obligations, f"l2p_sg0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l2p_sg1_0x{st.pc:x}")
        check_mem_access(st, out_p, 8, True, obligations, f"l2p_sg2_0x{st.pc:x}")
        check_mem_access(st, out_l, 8, True, obligations, f"l2p_sg3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        ok = z3.BitVec(f"sg_ok_{st.steps}", 1) == z3.BitVecVal(1, 1)
        vlen = z3.BitVec(f"sg_len_{st.steps}", 64)
        st.path_conds.append(z3.ULE(vlen, bv64(4096)))
        st.mem = store_le(st.mem, out_p, _VAL, 8)
        st.mem = store_le(st.mem, out_l, vlen, 8)
        st.regs[0] = z3.If(ok, MAKO_OK, MAKO_ERR_NOT_FOUND)
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"l2p_k0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"l2p_k1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"l2p_eq0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l2p_eq1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"eq_{st.steps}", 1) == z3.BitVecVal(1, 1),
            bv64(1), bv64(0),
        )
        return
    if target == "mako_proof_decode_output_v0":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"l2p_ov0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l2p_ov1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"l2p_ov2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"l2p_ov3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, True, obligations, f"l2p_ov4_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"ov_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_CRYPTO,
        )
        return
    if target == "mako_header_decode":
        hdr = st.regs[0]
        check_mem_access(st, hdr, 720, True, obligations, f"l2p_hd0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"l2p_hd1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        ok = z3.BitVec(f"hd_ok_{st.steps}", 1) == z3.BitVecVal(1, 1)
        st.regs[0] = z3.If(ok, MAKO_OK, MAKO_ERR_INVALID)
        return
    if target == "mako_eip2935_lookup":
        out_h = st.regs[4]
        check_mem_access(st, st.regs[0], 32, False, obligations, f"l2p_e0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 48, False, obligations, f"l2p_e3_0x{st.pc:x}")
        check_mem_access(st, out_h, 32, True, obligations, f"l2p_e4_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"e29_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_NOT_FOUND,
        )
        return
    if target == "mako_l2p_header_by_hash":
        hdr = st.regs[2]
        check_mem_access(st, st.regs[0], 48, False, obligations, f"l2p_hh0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l2p_hh1_0x{st.pc:x}")
        check_mem_access(st, hdr, 720, True, obligations, f"l2p_hh2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        ok = z3.BitVec(f"hh_ok_{st.steps}", 1) == z3.BitVecVal(1, 1)
        new_num = z3.BitVec(f"hh_num_{st.steps}", 64)
        st.mem = store_le(st.mem, hdr + bv64(8), new_num, 8)
        st.regs[0] = z3.If(ok, MAKO_OK, MAKO_ERR_NOT_FOUND)
        return
    if target == "mako_l2p_header_step_back":
        hdr = st.regs[1]
        old_num = load_le(st.mem, hdr + bv64(8), 8)
        check_mem_access(st, st.regs[0], 64, False, obligations, f"l2p_sb0_0x{st.pc:x}")
        check_mem_access(st, hdr, 720, True, obligations, f"l2p_sb1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"l2p_sb3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        ok = z3.BitVec(f"sb_ok_{st.steps}", 1) == z3.BitVecVal(1, 1)
        nxt = z3.BitVec(f"sb_num_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULT(nxt, old_num)))
        st.mem = store_le(st.mem, hdr + bv64(8), z3.If(ok, nxt, old_num), 8)
        st.regs[0] = z3.If(ok, MAKO_OK, MAKO_ERR_CRYPTO)
        return
    if target == "mako_l2p_hex32_lower":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"l2p_hx0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l2p_hx1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(64)
        return
    if target == "mako_mpt_list_get":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"l2p_lg0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"l2p_lg2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"l2p_lg4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"l2p_lg5_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"lg_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_NOT_FOUND,
        )
        return
    if target == "mako_l1_origin_sync_start":
        l1n, to, gen = st.regs[0], st.regs[1], st.regs[2]
        sub = z3.If(z3.UGE(l1n, to), l1n - to, bv64(0))
        res = z3.If(z3.ULT(sub, gen), gen, sub)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_pcur_init":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"l2p_pi0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"l2p_pi1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"pi_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target == "mako_pcur_advance":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"l2p_pa0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"l2p_pa1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"pa_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    raise AssertionError(f"unexpected target {target}")


# 1. mako_l2p_init
def _setup_init(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regs[2] = _C
    st.regions.extend([
        MemRegion("p", _A, bv64(64), True),
        MemRegion("h", _B, bv64(32), False),
    ])


def _post_init(e: SymState, st: SymState) -> z3.BoolRef:
    mw = e.regs[4]
    ok = z3.And(mw != bv64(0), z3.ULE(mw, bv64(64)))
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, _A + bv64(32), 8) == _C,
            load_le(st.mem, _A + bv64(40), 8) == bv64(0),
            load_le(st.mem, _A + bv64(56), 8) == mw,
        ),
        st.regs[0] == MAKO_ERR_INVALID,
    )


register_spec(ProofSpec(name="mako_l2p_init", setup=_setup_init, postcond=_post_init))


# 2. mako_l2p_set_cursor
def _setup_sc(st: SymState) -> None:
    st.regs[0] = _A
    st.regions.append(MemRegion("p", _A, bv64(64), True))


def _post_sc(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(st.regs[0] == MAKO_OK, load_le(st.mem, _A + bv64(40), 8) == e.regs[1])


register_spec(ProofSpec(name="mako_l2p_set_cursor", setup=_setup_sc, postcond=_post_sc))


# 3. mako_l2p_hex32_lower
def _setup_hx(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regions.extend([
        MemRegion("out", _A, bv64(64), True),
        MemRegion("src", _B, bv64(32), False),
    ])


def _inv_hx(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _A,
        st.regs[1] == _B,
        z3.ULE(st.regs[2], bv64(32)),
    )


def _var_hx(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(32) - st.regs[2]


register_spec(ProofSpec(
    name="mako_l2p_hex32_lower",
    setup=_setup_hx,
    loops=[LoopInvariant(
        label=".Lhx_loop",
        invariant=_inv_hx,
        variant=_var_hx,
        havoc_regs=[2, 3, 4, 5, 6],
        havoc_mem=True,
    )],
    postcond=lambda e, st: st.regs[0] == bv64(64),
))


# 4. mako_l2p_format_hint_hash
def _setup_fhh(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[3] = _B
    cap = st.regs[1]
    st.path_conds.append(z3.ULE(cap, bv64(256)))
    st.regions.extend([
        MemRegion("out", _A, cap, True),
        MemRegion("hash", _B, bv64(32), False),
    ])


def _post_fhh(e: SymState, st: SymState) -> z3.BoolRef:
    cap, ht = e.regs[1], e.regs[2]
    is_hdr = ht == bv64(6)
    is_txs = ht == bv64(7)
    is_cod = ht == bv64(8)
    is_stn = ht == bv64(10)
    known = z3.Or(is_hdr, is_txs, is_cod, is_stn)
    need = z3.If(z3.Or(is_hdr, is_txs), bv64(80), z3.If(is_cod, bv64(72), bv64(78)))
    return z3.And(
        z3.Implies(z3.Not(known), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.And(known, z3.ULT(cap, need)), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(z3.And(known, z3.UGE(cap, need)), st.regs[0] == need),
    )


register_spec(ProofSpec(
    name="mako_l2p_format_hint_hash",
    setup=_setup_fhh,
    call_handler=_l2p_call,
    postcond=_post_fhh,
))


# 5. mako_l2p_safe_head_fetch
def _setup_shf(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regs[2] = _C
    st.regions.extend([
        MemRegion("store", _A, bv64(48), False),
        MemRegion("agreed", _B, bv64(32), False),
        MemRegion("out_h", _C, bv64(32), True),
        MemRegion("val", _VAL, bv64(4096), False),
    ])


def _post_shf(e: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(
        r == MAKO_OK, r == MAKO_ERR_NOT_FOUND, r == MAKO_ERR_BOUNDS,
        r == MAKO_ERR_CRYPTO, r == MAKO_ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_l2p_safe_head_fetch",
    setup=_setup_shf,
    call_handler=_l2p_call,
    postcond=_post_shf,
))


# 6. mako_l2p_header_by_hash
def _setup_hbh(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regs[2] = _C
    st.regions.extend([
        MemRegion("store", _A, bv64(48), False),
        MemRegion("hash", _B, bv64(32), False),
        MemRegion("hdr", _C, bv64(720), True),
        MemRegion("val", _VAL, bv64(4096), False),
    ])


def _post_hbh(e: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(
        r == MAKO_OK, r == MAKO_ERR_NOT_FOUND, r == MAKO_ERR_BOUNDS,
        r == MAKO_ERR_CRYPTO, r == MAKO_ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_l2p_header_by_hash",
    setup=_setup_hbh,
    call_handler=_l2p_call,
    postcond=_post_hbh,
))


# 7. mako_l2p_header_step_back
def _setup_sb(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regs[3] = _C
    st.mem = store_le(st.mem, _A + bv64(32), _D, 8)
    st.regions.extend([
        MemRegion("p", _A, bv64(64), False),
        MemRegion("hdr", _B, bv64(720), True),
        MemRegion("fb", _C, bv64(8), True),
        MemRegion("store", _D, bv64(48), False),
    ])


def _post_sb(e: SymState, st: SymState) -> z3.BoolRef:
    old_n = load_le(e.mem, _B + bv64(8), 8)
    tgt = e.regs[2]
    new_n = load_le(st.mem, _B + bv64(8), 8)
    return z3.And(
        z3.Implies(z3.ULE(old_n, tgt), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(st.regs[0] == MAKO_OK, z3.ULT(new_n, old_n)),
    )


register_spec(ProofSpec(
    name="mako_l2p_header_step_back",
    setup=_setup_sb,
    call_handler=_l2p_call,
    postcond=_post_sb,
))


# 8. mako_l2p_header_by_number
def _setup_hbn(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[2] = _B
    st.mem = store_le(st.mem, _A + bv64(32), _C, 8)
    mw = load_le(st.mem, _A + bv64(56), 8)
    st.path_conds.append(z3.And(mw != bv64(0), z3.ULE(mw, bv64(64))))
    st.regions.extend([
        MemRegion("p", _A, bv64(64), False),
        MemRegion("hdr", _B, bv64(720), True),
        MemRegion("store", _C, bv64(48), False),
    ])


def _inv_hbn(e: SymState, st: SymState) -> z3.BoolRef:
    sp0 = e.sp - bv64(64)
    return z3.And(
        st.sp == sp0,
        st.regs[19] == _A,
        st.regs[20] == e.regs[1],
        st.regs[21] == _B,
        z3.ULE(st.regs[22], bv64(64)),
        load_le(st.mem, sp0 + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp0 + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp0 + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp0 + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp0 + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp0 + bv64(40), 8) == e.regs[22],
    )


def _var_hbn(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[22]


def _post_hbn(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Implies(
        st.regs[0] == MAKO_OK,
        load_le(st.mem, _B + bv64(8), 8) == e.regs[1],
    )


register_spec(ProofSpec(
    name="mako_l2p_header_by_number",
    setup=_setup_hbn,
    call_handler=_l2p_call,
    loops=[LoopInvariant(
        label=".Lhbn_loop",
        invariant=_inv_hbn,
        variant=_var_hbn,
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 22],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=_post_hbn,
))


# 9. mako_l2p_fetch_tx_at
def _setup_fta(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regs[3] = _C
    st.regs[4] = _D
    st.regions.extend([
        MemRegion("store", _A, bv64(48), False),
        MemRegion("root", _B, bv64(32), False),
        MemRegion("out_p", _C, bv64(8), True),
        MemRegion("out_l", _D, bv64(8), True),
    ])


register_spec(ProofSpec(
    name="mako_l2p_fetch_tx_at",
    setup=_setup_fta,
    call_handler=_l2p_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_NOT_FOUND),
))


# 10. mako_l2p_decode_l1info_syscfg
def _setup_dls(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[3] = _B
    ln = st.regs[1]
    st.path_conds.append(z3.ULE(ln, bv64(512)))
    st.regions.extend([
        MemRegion("cd", _A, ln, False),
        MemRegion("out", _B, bv64(64), True),
    ])


def _post_dls(e: SymState, st: SymState) -> z3.BoolRef:
    ln, gl = e.regs[1], e.regs[2]
    r = st.regs[0]
    return z3.And(
        z3.Implies(z3.ULT(ln, bv64(4)), r == MAKO_ERR_BOUNDS),
        z3.Implies(
            r == MAKO_OK,
            z3.And(
                load_le(st.mem, _B + bv64(40), 8) == gl,
                z3.Or(
                    ln == bv64(260), ln == bv64(164),
                    ln == bv64(176), ln == bv64(178),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_l2p_decode_l1info_syscfg",
    setup=_setup_dls,
    postcond=_post_dls,
))


# 11. mako_l2p_init_sync_cursor
def _setup_isc(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    st.regs[3] = _C
    st.regs[6] = _D
    st.regs[7] = _E
    st.regions.extend([
        MemRegion("cur", _A, bv64(48), True),
        MemRegion("slots", _B, bv64(64 * 16), True),
        MemRegion("sc", _C, bv64(64), False),
        MemRegion("hdr", _D, bv64(720), False),
        MemRegion("agreed", _E, bv64(32), False),
    ])


def _post_isc(e: SymState, st: SymState) -> z3.BoolRef:
    l1n = load_le(e.mem, _C + bv64(24), 8)
    to, gen = e.regs[4], e.regs[5]
    sub = z3.If(z3.UGE(l1n, to), l1n - to, bv64(0))
    exp = z3.If(z3.ULT(sub, gen), gen, sub)
    return z3.Or(
        st.regs[0] == exp,
        st.regs[0] == MAKO_ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_l2p_init_sync_cursor",
    setup=_setup_isc,
    call_handler=_l2p_call,
    postcond=_post_isc,
))
