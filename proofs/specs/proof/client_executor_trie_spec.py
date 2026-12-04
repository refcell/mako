"""100% formal machine-code proofs for src/proof/client/executor_trie.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)
_E_BASE = bv64(0x4004_0000)
_F_BASE = bv64(0x4005_0000)
_G_BASE = bv64(0x4006_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_FULL = bv64((1 << 64) - 14)
_ERR_CRYPTO = bv64((1 << 64) - 15)


def _be32_at(mem, addr) -> z3.BitVecRef:
    b0 = z3.ZeroExt(56, load_le(mem, addr, 1))
    b1 = z3.ZeroExt(56, load_le(mem, addr + bv64(1), 1))
    b2 = z3.ZeroExt(56, load_le(mem, addr + bv64(2), 1))
    b3 = z3.ZeroExt(56, load_le(mem, addr + bv64(3), 1))
    return (b0 << bv64(24)) | (b1 << bv64(16)) | (b2 << bv64(8)) | b3


def _be64_at(mem, addr) -> z3.BitVecRef:
    return (_be32_at(mem, addr) << bv64(32)) | _be32_at(mem, addr + bv64(4))


def _setup_dec_holo(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regions.append(MemRegion("extra", _A_BASE, bv64(32), False))
    st.regions.append(MemRegion("out_d", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_e", _C_BASE, bv64(8), True))


def _post_dec_holo(e: SymState, st: SymState) -> z3.BoolRef:
    ver = load_le(e.mem, _A_BASE, 1)
    denom = _be32_at(e.mem, _A_BASE + bv64(1))
    elast = _be32_at(e.mem, _A_BASE + bv64(5))
    valid = z3.And(e.regs[1] == bv64(9), ver == z3.BitVecVal(0, 8), denom != bv64(0))
    return z3.If(
        valid,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _B_BASE, 8) == denom,
            load_le(st.mem, _C_BASE, 8) == elast,
        ),
        st.regs[0] == _ERR_INVALID,
    )


def _setup_dec_jov(st: SymState) -> None:
    _setup_dec_holo(st)
    st.regs[4] = _D_BASE
    st.regions.append(MemRegion("out_bf", _D_BASE, bv64(8), True))


def _post_dec_jov(e: SymState, st: SymState) -> z3.BoolRef:
    ver = load_le(e.mem, _A_BASE, 1)
    denom = _be32_at(e.mem, _A_BASE + bv64(1))
    elast = _be32_at(e.mem, _A_BASE + bv64(5))
    min_bf = _be64_at(e.mem, _A_BASE + bv64(9))
    valid = z3.And(e.regs[1] == bv64(17), ver == z3.BitVecVal(1, 8), denom != bv64(0))
    return z3.If(
        valid,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _B_BASE, 8) == denom,
            load_le(st.mem, _C_BASE, 8) == elast,
            load_le(st.mem, _D_BASE, 8) == min_bf,
        ),
        st.regs[0] == _ERR_INVALID,
    )


def _setup_enc_holo(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(17), True))
    st.regions.append(MemRegion("params8", _B_BASE, bv64(8), False))


def _post_enc_holo(e: SymState, st: SymState) -> z3.BoolRef:
    p8 = load_le(e.mem, _B_BASE, 8)
    def_ok = z3.And(
        e.regs[2] != bv64(0),
        z3.LShR(e.regs[2], bv64(32)) == bv64(0),
        z3.LShR(e.regs[3], bv64(32)) == bv64(0),
    )
    cust_ok = (p8 & bv64(0xFFFF_FFFF)) != bv64(0)
    ok = z3.If(p8 == bv64(0), def_ok, cust_ok)
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _A_BASE, 1) == z3.BitVecVal(0, 8),
        ),
        st.regs[0] == _ERR_INVALID,
    )


def _et_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_exec_encode_holocene_extra":
        check_mem_access(st, st.regs[0], 9, True, obligations, f"et_eh0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, False, obligations, f"et_eh1_0x{st.pc:x}")
        clobber_caller_saved(st, f"eh_{st.steps}")
        return
    if target == "mako_triedb_find_sroot":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"et_fs0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"et_fs1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"et_fs2_0x{st.pc:x}")
        clobber_caller_saved(st, f"fs_{st.steps}")
        return
    if target == "mako_mpt_verify_l2_withdrawals_root":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"et_vw0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"et_vw2_0x{st.pc:x}")
        clobber_caller_saved(st, f"vw_{st.steps}")
        return
    if target == "mako_triedb_cache_sroot":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"et_cs0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"et_cs1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"et_cs2_0x{st.pc:x}")
        clobber_caller_saved(st, f"cs_{st.steps}")
        return
    if target == "mako_triedb_message_passer_root":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"et_mp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"et_mp1_0x{st.pc:x}")
        clobber_caller_saved(st, f"mp_{st.steps}")
        return
    if target == "mako_proof_output_root_v0":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"et_ov0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"et_ov1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"et_ov2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"et_ov3_0x{st.pc:x}")
        clobber_caller_saved(st, f"ov_{st.steps}")
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"et_k0_0x{st.pc:x}")
        clobber_caller_saved(st, f"k_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _setup_tdb_init(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[5] = _D_BASE
    st.regs[6] = _E_BASE
    st.regions.append(MemRegion("db", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("sroot", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("phash", _C_BASE, bv64(32), False))


def _post_tdb_init(e: SymState, st: SymState) -> z3.BoolRef:
    ok = z3.And(e.regs[7] != bv64(0), z3.ULE(e.regs[7], bv64(64)))
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _A_BASE + bv64(64), 8) == e.regs[3],
            load_le(st.mem, _A_BASE + bv64(72), 8) == e.regs[4],
            load_le(st.mem, _A_BASE + bv64(96), 8) == e.regs[7],
            load_le(st.mem, _A_BASE + bv64(104), 8) == bv64(0),
        ),
        st.regs[0] == _ERR_INVALID,
    )


def _setup_tdb_sroot_op(st: SymState, writable_sroots: bool) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regions.append(MemRegion("db", _A_BASE, bv64(128), writable_sroots))
    st.regions.append(MemRegion("addr", _B_BASE, bv64(20), False))
    st.regions.append(MemRegion("sroot", _C_BASE, bv64(32), not writable_sroots))
    st.regions.append(MemRegion("sroots", _D_BASE, bv64(64 * 64), writable_sroots))
    cap = load_le(st.mem, _A_BASE + bv64(96), 8)
    slen = load_le(st.mem, _A_BASE + bv64(104), 8)
    st.path_conds.append(load_le(st.mem, _A_BASE + bv64(88), 8) == _D_BASE)
    st.path_conds.append(z3.ULE(cap, bv64(64)))
    st.path_conds.append(z3.ULE(slen, cap))


def _setup_tdb_mp(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("db", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("out", _B_BASE, bv64(32), True))


def _setup_tdb_adv(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[5] = _D_BASE
    st.regions.append(MemRegion("db", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("nsr", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("nbh", _C_BASE, bv64(32), False))
    st.regions.append(MemRegion("nwr", _D_BASE, bv64(32), False))


def _post_tdb_adv(e: SymState, st: SymState) -> z3.BoolRef:
    pnum = load_le(e.mem, _A_BASE + bv64(64), 8)
    pts = load_le(e.mem, _A_BASE + bv64(72), 8)
    valid = z3.And(
        pnum != bv64((1 << 64) - 1),
        e.regs[3] == pnum + bv64(1),
        z3.UGE(e.regs[4], pts),
    )
    return z3.Implies(z3.Not(valid), st.regs[0] == _ERR_INVALID)


def _setup_tdb_vhdr(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("hdr", _A_BASE, bv64(4096), False))
    st.regions.append(MemRegion("exp", _B_BASE, bv64(32), False))


def _post_tdb_vhdr(e: SymState, st: SymState) -> z3.BoolRef:
    len_ok = z3.And(z3.UGE(e.regs[1], bv64(64)), z3.ULE(e.regs[1], bv64(4096)))
    return z3.If(
        len_ok,
        z3.Or(st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_CRYPTO),
        st.regs[0] == _ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_exec_decode_holocene_extra",
    setup=_setup_dec_holo,
    postcond=_post_dec_holo,
))
register_spec(ProofSpec(
    name="mako_exec_decode_jovian_extra",
    setup=_setup_dec_jov,
    postcond=_post_dec_jov,
))
register_spec(ProofSpec(
    name="mako_exec_encode_holocene_extra",
    setup=_setup_enc_holo,
    postcond=_post_enc_holo,
))
register_spec(ProofSpec(
    name="mako_exec_encode_jovian_extra",
    setup=_setup_enc_holo,
    call_handler=_et_call,
    postcond=lambda e, st: z3.Implies(
        st.regs[0] == _MAKO_OK,
        z3.And(
            load_le(st.mem, _A_BASE, 1) == z3.BitVecVal(1, 8),
            _be64_at(st.mem, _A_BASE + bv64(9)) == e.regs[4],
        ),
    ),
))
register_spec(ProofSpec(
    name="mako_triedb_init",
    setup=_setup_tdb_init,
    postcond=_post_tdb_init,
))
register_spec(ProofSpec(
    name="mako_triedb_find_sroot",
    setup=lambda st: _setup_tdb_sroot_op(st, False),
    loops=(
        LoopInvariant(
            label=".Ltdf_loop",
            invariant=lambda e, st: z3.And(
                st.regs[2] == _C_BASE,
                st.regs[3] == _D_BASE,
                z3.ULE(st.regs[4], bv64(64)),
                z3.ULE(st.regs[9], st.regs[4]),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[9],
            havoc_regs=(9, 10, 11, 12, 13, 14, 15),
        ),
    ),
    postcond=lambda e, st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
))
register_spec(ProofSpec(
    name="mako_triedb_cache_sroot",
    setup=lambda st: _setup_tdb_sroot_op(st, True),
    loops=(
        LoopInvariant(
            label=".Ltdc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[2] == _C_BASE,
                st.regs[3] == _D_BASE,
                z3.ULE(st.regs[5], bv64(64)),
                z3.ULE(st.regs[4], st.regs[5]),
                z3.ULE(st.regs[9], st.regs[4]),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[9],
            havoc_regs=(9, 10, 11, 12, 13, 14, 15),
        ),
    ),
    postcond=lambda e, st: z3.Or(st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_FULL),
))
register_spec(ProofSpec(
    name="mako_triedb_message_passer_root",
    setup=_setup_tdb_mp,
    call_handler=_et_call,
))
register_spec(ProofSpec(
    name="mako_triedb_compute_output_root",
    setup=_setup_tdb_mp,
    call_handler=_et_call,
))
register_spec(ProofSpec(
    name="mako_triedb_advance_block",
    setup=_setup_tdb_adv,
    call_handler=_et_call,
    postcond=_post_tdb_adv,
))
register_spec(ProofSpec(
    name="mako_triedb_verify_header_commitment",
    setup=_setup_tdb_vhdr,
    call_handler=_et_call,
    postcond=_post_tdb_vhdr,
))
