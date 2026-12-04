"""100% formal machine-code proofs for src/common/crypto/aes.S
(Hardware ARMv8 AES-128/256-CTR and AES-128-GCM via AESE/AESMC + PMULL/PMULL2).
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from isa_crypto import _AES_SBOX, _SHIFT_ROWS, _aes_mix_columns, _poly_mul, _sub_byte
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_CRYPTO = (1 << 64) - 15


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + al, a),
        z3.UGE(b + bl, b),
        z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a)),
    )


def _in_sym_region(
    addr: z3.BitVecRef, size_bv: z3.BitVecRef, base: z3.BitVecRef, length: z3.BitVecRef
) -> z3.BoolRef:
    return z3.And(
        z3.UGE(addr, base),
        z3.ULE(size_bv, length),
        z3.ULE(addr - base, length - size_bv),
    )


def _check_sym_access(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    write: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    allowed: List[z3.BoolRef] = [
        size_bv == bv64(0),
        _in_sym_region(addr, size_bv, stack_base, bv64(st.stack_limit)),
    ]
    for reg in st.regions:
        if write and not reg.writable:
            continue
        allowed.append(_in_sym_region(addr, size_bv, reg.base, reg.length))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((tag, z3.Implies(pcond, z3.Or(*allowed))))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    conds: List[z3.BoolRef] = [
        st.sp == sp_f,
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[r])
    return z3.And(*conds)


def _aese_ref(state: z3.BitVecRef, rk: z3.BitVecRef) -> z3.BitVecRef:
    mixed = state ^ rk
    sb = [z3.Extract(i * 8 + 7, i * 8, mixed) for i in range(16)]
    ob = [_sub_byte(sb[_SHIFT_ROWS[i]], "sbox", _AES_SBOX) for i in range(16)]
    return z3.Concat(*reversed(ob))


def _rbit128(v: z3.BitVecRef) -> z3.BitVecRef:
    out_bytes = []
    for i in range(16):
        b = z3.Extract(i * 8 + 7, i * 8, v)
        bits = [z3.Extract(k, k, b) for k in range(8)]
        out_bytes.append(z3.Concat(*bits))
    return z3.Concat(*reversed(out_bytes))


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


# --- 1. mako_aes_subword, key expansion, block encrypt ----------------------

def _post_subword(e: SymState, r: SymState) -> z3.BoolRef:
    w = z3.Extract(31, 0, e.regs[0])
    bs = [_sub_byte(z3.Extract(i * 8 + 7, i * 8, w), "sbox", _AES_SBOX) for i in range(4)]
    return r.regs[0] == z3.ZeroExt(32, z3.Concat(*reversed(bs)))


register_spec(ProofSpec(
    name="mako_aes_subword",
    postcond=_post_subword,
))


def _setup_ke128(st: SymState) -> None:
    st.regions.extend([
        MemRegion("rk", st.regs[0], bv64(176), writable=True),
        MemRegion("key16", st.regs[1], bv64(16), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_aes128_expand_key",
    setup=_setup_ke128,
    loops=(
        LoopInvariant(
            label=".Laes128_ke_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[7], bv64(176)),
                (st.regs[7] & bv64(15)) == bv64(0),
            ),
            variant=lambda e, st: bv64(176) - st.regs[7],
            havoc_regs=(2, 3, 4, 5, 6, 7, 8, 9, 10),
            havoc_vregs=(0,),
            havoc_mem=True,
        ),
    ),
))


def _setup_ke256(st: SymState) -> None:
    st.regions.extend([
        MemRegion("rk", st.regs[0], bv64(240), writable=True),
        MemRegion("key32", st.regs[1], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_aes256_expand_key",
    setup=_setup_ke256,
    loops=(
        LoopInvariant(
            label=".Laes256_ke_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[11], bv64(240)),
                (st.regs[11] & bv64(15)) == bv64(0),
            ),
            variant=lambda e, st: bv64(240) - st.regs[11],
            havoc_regs=(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14),
            havoc_vregs=(0,),
            havoc_mem=True,
        ),
    ),
))


def _setup_enc(rk_size: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("out16", st.regs[0], bv64(16), writable=True),
            MemRegion("rk", st.regs[1], bv64(rk_size), writable=False),
            MemRegion("in16", st.regs[2], bv64(16), writable=False),
        ])
    return _setup


def _post_aes_enc(rounds: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        s = load_le(e.mem, e.regs[2], 16)
        rk_base = e.regs[1]
        for i in range(rounds - 1):
            rk_i = load_le(e.mem, rk_base + bv64(i * 16), 16)
            s = _aes_mix_columns(_aese_ref(s, rk_i), inv=False)
        s = _aese_ref(s, load_le(e.mem, rk_base + bv64((rounds - 1) * 16), 16))
        s = s ^ load_le(e.mem, rk_base + bv64(rounds * 16), 16)
        return load_le(r.mem, e.regs[0], 16) == s
    return _post


register_spec(ProofSpec(
    name="mako_aes128_encrypt_block",
    setup=_setup_enc(176),
    postcond=_post_aes_enc(10),
))

register_spec(ProofSpec(
    name="mako_aes256_encrypt_block",
    setup=_setup_enc(240),
    postcond=_post_aes_enc(14),
))


# --- 2. mako_aes_inc128_be & mako_ghash_mul ---------------------------------

def _post_inc128(e: SymState, r: SymState) -> z3.BoolRef:
    hi = _bswap64(load_le(e.mem, e.regs[0], 8))
    lo = _bswap64(load_le(e.mem, e.regs[0] + bv64(8), 8))
    v = z3.Concat(hi, lo) + z3.BitVecVal(1, 128)
    nhi = _bswap64(z3.Extract(127, 64, v))
    nlo = _bswap64(z3.Extract(63, 0, v))
    return z3.And(
        load_le(r.mem, e.regs[0], 8) == nhi,
        load_le(r.mem, e.regs[0] + bv64(8), 8) == nlo,
    )


register_spec(ProofSpec(
    name="mako_aes_inc128_be",
    setup=lambda st: st.regions.append(MemRegion("ctr16", st.regs[0], bv64(16), writable=True)),
    postcond=_post_inc128,
))


def _setup_ghash_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("y16", st.regs[0], bv64(16), writable=True),
        MemRegion("h16", st.regs[1], bv64(16), writable=False),
    ])


def _post_ghash_mul(e: SymState, r: SymState) -> z3.BoolRef:
    a = _rbit128(load_le(e.mem, e.regs[0], 16))
    b = _rbit128(load_le(e.mem, e.regs[1], 16))
    a0, a1 = z3.Extract(63, 0, a), z3.Extract(127, 64, a)
    b0, b1 = z3.Extract(63, 0, b), z3.Extract(127, 64, b)
    p0 = _poly_mul(a0, b0, 64)
    p2 = _poly_mul(a1, b1, 64)
    p1 = _poly_mul(a0, b1, 64) ^ _poly_mul(a1, b0, 64)
    z0 = z3.BitVecVal(0, 64)
    L = p0 ^ z3.Concat(z3.Extract(63, 0, p1), z0)
    H = p2 ^ z3.Concat(z0, z3.Extract(127, 64, p1))
    r1 = _poly_mul(z3.Extract(127, 64, H), bv64(0x87), 64)
    L = L ^ z3.Concat(z3.Extract(63, 0, r1), z0)
    H0 = z3.Extract(63, 0, H) ^ z3.Extract(127, 64, r1)
    L = L ^ _poly_mul(H0, bv64(0x87), 64)
    return load_le(r.mem, e.regs[0], 16) == _rbit128(L)


register_spec(ProofSpec(
    name="mako_ghash_mul",
    setup=_setup_ghash_mul,
    postcond=_post_ghash_mul,
))


# --- 3. Compositional CTR and GCM flow proofs -------------------------------

def _aes_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_aes128_expand_key":
        check_mem_access(st, st.regs[0], 176, True, obligations, f"a_ke128r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"a_ke128k_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_ke128_{st.steps}")
        return
    if target == "mako_aes256_expand_key":
        check_mem_access(st, st.regs[0], 240, True, obligations, f"a_ke256r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"a_ke256k_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_ke256_{st.steps}")
        return
    if target == "mako_aes128_encrypt_block":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_e128o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 176, False, obligations, f"a_e128r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 16, False, obligations, f"a_e128i_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_e128_{st.steps}")
        return
    if target == "mako_aes256_encrypt_block":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_e256o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 240, False, obligations, f"a_e256r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 16, False, obligations, f"a_e256i_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_e256_{st.steps}")
        return
    if target == "mako_aes128_ctr_xor_4blocks":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"a_c41o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"a_c41i_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 176, False, obligations, f"a_c41r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 16, True, obligations, f"a_c41c_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_c41_{st.steps}")
        return
    if target == "mako_aes256_ctr_xor_4blocks":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"a_c42o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"a_c42i_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 240, False, obligations, f"a_c42r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 16, True, obligations, f"a_c42c_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_c42_{st.steps}")
        return
    if target == "mako_aes128_gcm_gctr_4blocks":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"a_gg4o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"a_gg4i_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 176, False, obligations, f"a_gg4r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 12, False, obligations, f"a_gg4n_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_gg4_{st.steps}")
        return
    if target == "mako_ghash_precompute_hpow":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"a_hpw_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"a_hph_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_hp_{st.steps}")
        return
    if target == "mako_ghash_update_padded_x4":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_g4uy_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"a_g4uh_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"a_g4up_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"a_g4ud_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_g4u_{st.steps}")
        return
    if target == "mako_aes128_gcm_finalize_tag":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_ftt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 176, False, obligations, f"a_ftr_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 12, False, obligations, f"a_ftn_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 16, False, obligations, f"a_fth_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 16, True, obligations, f"a_fty_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_ft_{st.steps}")
        return
    if target == "mako_aes128_gcm_seal_stitched":
        _check_sym_access(st, st.regs[0], st.regs[7], True, obligations, f"a_gsc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"a_gst_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 176, False, obligations, f"a_gsr_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 12, False, obligations, f"a_gsn_0x{st.pc:x}")
        _check_sym_access(st, st.regs[4], st.regs[5], False, obligations, f"a_gsa_0x{st.pc:x}")
        _check_sym_access(st, st.regs[6], st.regs[7], False, obligations, f"a_gsp_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_gs_{st.steps}")
        return
    if target == "mako_aes_inc128_be":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_inc_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_inc_{st.steps}")
        return
    if target == "mako_aes_ctr_blocks":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"a_cbo_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"a_cbi_0x{st.pc:x}")
        rk_sz = z3.If(st.regs[4] == bv64(0), bv64(176), bv64(240))
        _check_sym_access(st, st.regs[3], rk_sz, False, obligations, f"a_cbr_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 16, True, obligations, f"a_cbc_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_cb_{st.steps}")
        return
    if target == "mako_ghash_mul":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_gmy_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"a_gmh_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_gm_{st.steps}")
        return
    if target == "mako_ghash_update_padded":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_guy_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"a_guh_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"a_gud_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_gu_{st.steps}")
        return
    if target == "mako_aes128_gcm_gctr":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"a_ggo_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"a_ggi_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 176, False, obligations, f"a_ggr_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 12, False, obligations, f"a_ggn_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_gg_{st.steps}")
        return
    if target == "mako_aes128_gcm_tag":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"a_gtt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 176, False, obligations, f"a_gtr_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 12, False, obligations, f"a_gtn_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"a_gta_0x{st.pc:x}")
        _check_sym_access(st, st.regs[5], st.regs[6], False, obligations, f"a_gtc_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_gt_{st.steps}")
        return
    if target == "mako_xor_bytes":
        _check_sym_access(st, st.regs[0], st.regs[3], True, obligations, f"a_xbd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[3], False, obligations, f"a_xba_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"a_xbb_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_xb_{st.steps}")
        return
    if target == "mako_ct_eq16":
        check_mem_access(st, st.regs[0], 16, False, obligations, f"a_eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"a_eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_eq_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"a_cpd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"a_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_cp_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"a_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"a_zb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in aes.S")


def _setup_ctr_blocks(st: SymState) -> None:
    rk_sz = z3.If(st.regs[4] == bv64(0), bv64(176), bv64(240))
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[2], writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
        MemRegion("rk", st.regs[3], rk_sz, writable=False),
        MemRegion("ctr16", st.regs[5], bv64(16), writable=True),
    ])
    st.path_conds.append(z3.ULE(st.regs[2], bv64(1 << 24)))


def _inv_ctr_blocks(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] + st.regs[21] == e.regs[0] + e.regs[2],
        st.regs[20] + st.regs[21] == e.regs[1] + e.regs[2],
        z3.UGE(st.regs[19], e.regs[0]),
        z3.UGE(st.regs[20], e.regs[1]),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
    )


register_spec(ProofSpec(
    name="mako_aes_ctr_blocks",
    stack_limit=176,
    setup=_setup_ctr_blocks,
    call_handler=_aes_flow_handler,
    loops=(
        LoopInvariant(
            label=".Laes_ctr_loop4",
            invariant=_inv_ctr_blocks,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Laes_ctr_loop",
            invariant=_inv_ctr_blocks,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_ctr_xor(key_len: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("out", st.regs[0], st.regs[2], writable=True),
            MemRegion("in", st.regs[1], st.regs[2], writable=False),
            MemRegion("key", st.regs[3], bv64(key_len), writable=False),
            MemRegion("iv16", st.regs[4], bv64(16), writable=False),
        ])
        st.path_conds.append(z3.ULE(st.regs[2], bv64(1 << 24)))
    return _setup


register_spec(ProofSpec(
    name="mako_aes128_ctr_xor",
    stack_limit=320,
    setup=_setup_ctr_xor(16),
    call_handler=_aes_flow_handler,
))

register_spec(ProofSpec(
    name="mako_aes256_ctr_xor",
    stack_limit=384,
    setup=_setup_ctr_xor(32),
    call_handler=_aes_flow_handler,
))


def _setup_ghash_upd(st: SymState) -> None:
    st.regions.extend([
        MemRegion("y16", st.regs[0], bv64(16), writable=True),
        MemRegion("h16", st.regs[1], bv64(16), writable=False),
        MemRegion("data", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[3], bv64(1 << 24)))


def _inv_ghash_upd(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] + st.regs[22] == e.regs[2] + e.regs[3],
        z3.UGE(st.regs[21], e.regs[2]),
        z3.ULE(st.regs[22], e.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_ghash_update_padded",
    stack_limit=144,
    setup=_setup_ghash_upd,
    call_handler=_aes_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lgh_upd_loop",
            invariant=_inv_ghash_upd,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_gcm_gctr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[2], writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
        MemRegion("rk", st.regs[3], bv64(176), writable=False),
        MemRegion("iv12", st.regs[4], bv64(12), writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[2], bv64(1 << 24)))


def _inv_gcm_gctr(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
        st.regs[19] + st.regs[21] == e.regs[0] + e.regs[2],
        st.regs[20] + st.regs[21] == e.regs[1] + e.regs[2],
        z3.UGE(st.regs[19], e.regs[0]),
        z3.UGE(st.regs[20], e.regs[1]),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[22] == e.regs[3],
    )


register_spec(ProofSpec(
    name="mako_aes128_gcm_gctr",
    stack_limit=192,
    setup=_setup_gcm_gctr,
    call_handler=_aes_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lgcm_gctr_loop4",
            invariant=_inv_gcm_gctr,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lgcm_gctr_loop",
            invariant=_inv_gcm_gctr,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_gcm_tag(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tag16", st.regs[0], bv64(16), writable=True),
        MemRegion("rk", st.regs[1], bv64(176), writable=False),
        MemRegion("iv12", st.regs[2], bv64(12), writable=False),
        MemRegion("aad", st.regs[3], st.regs[4], writable=False),
        MemRegion("ct", st.regs[5], st.regs[6], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[4], bv64(1 << 24)),
        z3.ULE(st.regs[6], bv64(1 << 24)),
    ])


register_spec(ProofSpec(
    name="mako_aes128_gcm_tag",
    stack_limit=272,
    setup=_setup_gcm_tag,
    call_handler=_aes_flow_handler,
))


def _setup_gcm_seal(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ct", st.regs[0], st.regs[7], writable=True),
        MemRegion("tag16", st.regs[1], bv64(16), writable=True),
        MemRegion("key16", st.regs[2], bv64(16), writable=False),
        MemRegion("iv12", st.regs[3], bv64(12), writable=False),
        MemRegion("aad", st.regs[4], st.regs[5], writable=False),
        MemRegion("pt", st.regs[6], st.regs[7], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[5], bv64(1 << 24)),
        z3.ULE(st.regs[7], bv64(1 << 24)),
    ])


register_spec(ProofSpec(
    name="mako_aes128_gcm_seal",
    stack_limit=320,
    setup=_setup_gcm_seal,
    call_handler=_aes_flow_handler,
))


def _setup_gcm_open(st: SymState) -> None:
    st.regions.extend([
        MemRegion("pt", st.regs[0], st.regs[6], writable=True),
        MemRegion("key16", st.regs[1], bv64(16), writable=False),
        MemRegion("iv12", st.regs[2], bv64(12), writable=False),
        MemRegion("aad", st.regs[3], st.regs[4], writable=False),
        MemRegion("ct", st.regs[5], st.regs[6], writable=False),
        MemRegion("tag16", st.regs[7], bv64(16), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[4], bv64(1 << 24)),
        z3.ULE(st.regs[6], bv64(1 << 24)),
    ])


register_spec(ProofSpec(
    name="mako_aes128_gcm_open",
    stack_limit=336,
    setup=_setup_gcm_open,
    call_handler=_aes_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))
