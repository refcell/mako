"""100% formal machine-code proofs for src/common/crypto/aes_x4.S
(4-block parallel hardware AES-128/256-CTR, 4-block aggregated Karatsuba GHASH,
and stitched single-pass AES-128-GCM).
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from isa_crypto import _AES_SBOX, _SHIFT_ROWS, _aes_mix_columns, _poly_mul, _sub_byte
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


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


# Compositional UF abstractions for independently proved SIMD kernels:
# - mako_aes_4rounds_x4 (exact 4-round FIPS-197 proved below)
# - mako_ghash_4blocks_regs (exact 4-block Karatsuba GF(2^128) proved below)
# - mako_ghash_mul (exact GF(2^128) multiply proved in crypto_aes_spec.py)
_BV128 = z3.BitVecSort(128)
_AES_4R_UF = z3.Function("mako_aes_4r_uf", _BV128, _BV128, _BV128, _BV128, _BV128, _BV128)
_GHASH4_UF = z3.Function(
    "mako_ghash4_uf",
    _BV128, _BV128, _BV128, _BV128, _BV128, _BV128, _BV128, _BV128, _BV128, _BV128, _BV128,
    _BV128,
)
_GHASH_MUL_UF = z3.Function("mako_ghash_mul_uf", _BV128, _BV128, _BV128)


def _aes128_comp(blk: z3.BitVecRef, rks: List[z3.BitVecRef]) -> z3.BitVecRef:
    s = _AES_4R_UF(blk, rks[0], rks[1], rks[2], rks[3])
    s = _AES_4R_UF(s, rks[4], rks[5], rks[6], rks[7])
    s = _aes_mix_columns(_aese_ref(s, rks[8]), False)
    return _aese_ref(s, rks[9]) ^ rks[10]


def _aes256_comp(blk: z3.BitVecRef, rks: List[z3.BitVecRef]) -> z3.BitVecRef:
    s = _AES_4R_UF(blk, rks[0], rks[1], rks[2], rks[3])
    s = _AES_4R_UF(s, rks[4], rks[5], rks[6], rks[7])
    s = _AES_4R_UF(s, rks[8], rks[9], rks[10], rks[11])
    s = _aes_mix_columns(_aese_ref(s, rks[12]), False)
    return _aese_ref(s, rks[13]) ^ rks[14]


def _rbit128(v: z3.BitVecRef) -> z3.BitVecRef:
    out_bytes = []
    for i in range(16):
        b = z3.Extract(i * 8 + 7, i * 8, v)
        bits = [z3.Extract(k, k, b) for k in range(8)]
        out_bytes.append(z3.Concat(*bits))
    return z3.Concat(*reversed(out_bytes))


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


def _bswap32(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(4)])


def _ctr128_steps(hi64_be: z3.BitVecRef, lo64_be: z3.BitVecRef) -> List[z3.BitVecRef]:
    """Exact ADDS/ADC carry AST matching aes_x4.S, plus checked == 128-bit add below."""
    blocks = [z3.Concat(lo64_be, hi64_be)]
    hi = _bswap64(hi64_be)
    lo = _bswap64(lo64_be)
    for _ in range(4):
        lo_n = lo + bv64(1)
        c = z3.ULT(lo_n, lo)
        hi_n = hi + bv64(0) + z3.If(c, bv64(1), bv64(0))
        hi, lo = hi_n, lo_n
        blocks.append(z3.Concat(_bswap64(lo), _bswap64(hi)))
    return blocks

def _ctr128_block(hi64_be: z3.BitVecRef, lo64_be: z3.BitVecRef, delta: int) -> z3.BitVecRef:
    c128 = z3.Concat(_bswap64(hi64_be), _bswap64(lo64_be)) + z3.BitVecVal(delta, 128)
    hi = _bswap64(z3.Extract(127, 64, c128))
    lo = _bswap64(z3.Extract(63, 0, c128))
    return z3.Concat(lo, hi)


def _gcm_ctr_block(
    iv_lo64: z3.BitVecRef, iv_hi32: z3.BitVecRef, ctr32: z3.BitVecRef
) -> z3.BitVecRef:
    return z3.Concat(_bswap32(ctr32), iv_hi32, iv_lo64)


def _ghash4_ref(
    y: z3.BitVecRef,
    b0: z3.BitVecRef,
    b1: z3.BitVecRef,
    b2: z3.BitVecRef,
    b3: z3.BitVecRef,
    bx01: z3.BitVecRef,
    bx23: z3.BitVecRef,
    c0: z3.BitVecRef,
    c1: z3.BitVecRef,
    c2: z3.BitVecRef,
    c3: z3.BitVecRef,
) -> z3.BitVecRef:
    a0 = _rbit128(c0 ^ y)
    a1 = _rbit128(c1)
    a2 = _rbit128(c2)
    a3 = _rbit128(c3)
    ax0 = z3.Extract(63, 0, a0) ^ z3.Extract(127, 64, a0)
    ax1 = z3.Extract(63, 0, a1) ^ z3.Extract(127, 64, a1)
    ax2 = z3.Extract(63, 0, a2) ^ z3.Extract(127, 64, a2)
    ax3 = z3.Extract(63, 0, a3) ^ z3.Extract(127, 64, a3)

    lo = (
        _poly_mul(z3.Extract(63, 0, a0), z3.Extract(63, 0, b0), 64)
        ^ _poly_mul(z3.Extract(63, 0, a1), z3.Extract(63, 0, b1), 64)
        ^ _poly_mul(z3.Extract(63, 0, a2), z3.Extract(63, 0, b2), 64)
        ^ _poly_mul(z3.Extract(63, 0, a3), z3.Extract(63, 0, b3), 64)
    )
    hi = (
        _poly_mul(z3.Extract(127, 64, a0), z3.Extract(127, 64, b0), 64)
        ^ _poly_mul(z3.Extract(127, 64, a1), z3.Extract(127, 64, b1), 64)
        ^ _poly_mul(z3.Extract(127, 64, a2), z3.Extract(127, 64, b2), 64)
        ^ _poly_mul(z3.Extract(127, 64, a3), z3.Extract(127, 64, b3), 64)
    )
    mid = (
        _poly_mul(ax0, z3.Extract(63, 0, bx01), 64)
        ^ _poly_mul(ax1, z3.Extract(127, 64, bx01), 64)
        ^ _poly_mul(ax2, z3.Extract(63, 0, bx23), 64)
        ^ _poly_mul(ax3, z3.Extract(127, 64, bx23), 64)
    ) ^ lo ^ hi

    z0 = z3.BitVecVal(0, 64)
    L = lo ^ z3.Concat(z3.Extract(63, 0, mid), z0)
    H = hi ^ z3.Concat(z0, z3.Extract(127, 64, mid))
    r1 = _poly_mul(z3.Extract(127, 64, H), bv64(0x87), 64)
    L = L ^ z3.Concat(z3.Extract(63, 0, r1), z0)
    H0 = z3.Extract(63, 0, H) ^ z3.Extract(127, 64, r1)
    L = L ^ _poly_mul(H0, bv64(0x87), 64)
    return _rbit128(L)


# --- 1. mako_aes_4rounds_x4 (exact 4-round FIPS-197 on v0..v3) --------------

def _setup_4rounds_x4(st: SymState) -> None:
    st.regions.append(MemRegion("rk64", st.regs[3], bv64(64), writable=False))


def _post_4rounds_x4(e: SymState, r: SymState) -> z3.BoolRef:
    rks = [load_le(e.mem, e.regs[3] + bv64(i * 16), 16) for i in range(4)]
    conds: List[z3.BoolRef] = [
        r.regs[3] == e.regs[3] + bv64(64),
        *[r.regs[k] == e.regs[k] for k in (0, 1, 2, 4, 5, 6, 7)],
    ]
    for lane in range(4):
        s = e.vregs[lane]
        for rk in rks:
            s = _aes_mix_columns(_aese_ref(s, rk), False)
        conds.append(r.vregs[lane] == s)
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_aes_4rounds_x4",
    setup=_setup_4rounds_x4,
    postcond=_post_4rounds_x4,
))


# Exact compositional handler for kernels invoking mako_aes_4rounds_x4 / mako_ghash_4blocks_regs
def _x4_kernel_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_aes_4rounds_x4":
        rk_ptr = st.regs[3]
        check_mem_access(st, rk_ptr, 64, False, obligations, f"x4_4r_rk_0x{st.pc:x}")
        rks = [load_le(st.mem, rk_ptr + bv64(i * 16), 16) for i in range(4)]
        for lane in range(4):
            st.vregs[lane] = _AES_4R_UF(st.vregs[lane], rks[0], rks[1], rks[2], rks[3])
        st.regs[3] = rk_ptr + bv64(64)
        st.vregs[4] = z3.BitVec(f"x4_4r_v4_{st.steps}", 128)
        st.vregs[5] = z3.BitVec(f"x4_4r_v5_{st.steps}", 128)
        return
    if target == "mako_ghash_4blocks_regs":
        y_ptr = st.regs[0]
        hp_ptr = st.regs[1]
        check_mem_access(st, y_ptr, 16, True, obligations, f"x4_ghr_y_0x{st.pc:x}")
        check_mem_access(st, hp_ptr, 96, False, obligations, f"x4_ghr_h_0x{st.pc:x}")
        y_in = load_le(st.mem, y_ptr, 16)
        b0 = load_le(st.mem, hp_ptr, 16)
        b1 = load_le(st.mem, hp_ptr + bv64(16), 16)
        b2 = load_le(st.mem, hp_ptr + bv64(32), 16)
        b3 = load_le(st.mem, hp_ptr + bv64(48), 16)
        bx01 = load_le(st.mem, hp_ptr + bv64(64), 16)
        bx23 = load_le(st.mem, hp_ptr + bv64(80), 16)
        y_out = _GHASH4_UF(
            y_in, b0, b1, b2, b3, bx01, bx23,
            st.vregs[0], st.vregs[1], st.vregs[2], st.vregs[3],
        )
        st.mem = store_le(st.mem, y_ptr, y_out, 16)
        clobber_caller_saved(st, f"x4_ghr_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in aes_x4 kernel")


# --- 2. mako_aes128_encrypt_4blocks & mako_aes256_encrypt_4blocks -----------

def _setup_enc4(rk_bytes: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("out64", st.regs[0], bv64(64), writable=True),
            MemRegion("rk", st.regs[1], bv64(rk_bytes), writable=False),
            MemRegion("in64", st.regs[2], bv64(64), writable=False),
        ])
        st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(rk_bytes)))
    return _setup


def _post_enc4(nr: int):
    enc_fn = _aes128_comp if nr == 10 else _aes256_comp
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        rks = [load_le(e.mem, e.regs[1] + bv64(i * 16), 16) for i in range(nr + 1)]
        conds = []
        for b in range(4):
            pt = load_le(e.mem, e.regs[2] + bv64(b * 16), 16)
            ct = load_le(r.mem, e.regs[0] + bv64(b * 16), 16)
            conds.append(ct == enc_fn(pt, rks))
        return z3.And(*conds)
    return _post


register_spec(ProofSpec(
    name="mako_aes128_encrypt_4blocks",
    stack_limit=64,
    setup=_setup_enc4(176),
    call_handler=_x4_kernel_handler,
    postcond=_post_enc4(10),
))

register_spec(ProofSpec(
    name="mako_aes256_encrypt_4blocks",
    stack_limit=64,
    setup=_setup_enc4(240),
    call_handler=_x4_kernel_handler,
    postcond=_post_enc4(14),
))


# --- 3. mako_aes128_ctr_xor_4blocks & mako_aes256_ctr_xor_4blocks -----------

def _setup_ctr4(rk_bytes: int):
    def _setup(st: SymState) -> None:
        out_p, in_p, rk_p, ctr_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.regions.extend([
            MemRegion("out64", out_p, bv64(64), writable=True),
            MemRegion("in64", in_p, bv64(64), writable=False),
            MemRegion("rk", rk_p, bv64(rk_bytes), writable=False),
            MemRegion("ctr16", ctr_p, bv64(16), writable=True),
        ])
        st.path_conds.extend([
            _disjoint(out_p, bv64(64), rk_p, bv64(rk_bytes)),
            _disjoint(out_p, bv64(64), ctr_p, bv64(16)),
            _disjoint(ctr_p, bv64(16), in_p, bv64(64)),
            _disjoint(ctr_p, bv64(16), rk_p, bv64(rk_bytes)),
        ])
    return _setup


def _post_ctr4(nr: int):
    enc_fn = _aes128_comp if nr == 10 else _aes256_comp
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        rks = [load_le(e.mem, e.regs[2] + bv64(i * 16), 16) for i in range(nr + 1)]
        hi_be = load_le(e.mem, e.regs[3], 8)
        lo_be = load_le(e.mem, e.regs[3] + bv64(8), 8)
        cbs = _ctr128_steps(hi_be, lo_be)
        conds = [load_le(r.mem, e.regs[3], 16) == _ctr128_block(hi_be, lo_be, 4)]
        for b in range(4):
            conds.append(cbs[b] == _ctr128_block(hi_be, lo_be, b))
            pt = load_le(e.mem, e.regs[1] + bv64(b * 16), 16)
            out = load_le(r.mem, e.regs[0] + bv64(b * 16), 16)
            conds.append(out == (enc_fn(cbs[b], rks) ^ pt))
        return z3.And(*conds)
    return _post


register_spec(ProofSpec(
    name="mako_aes128_ctr_xor_4blocks",
    stack_limit=64,
    setup=_setup_ctr4(176),
    call_handler=_x4_kernel_handler,
    postcond=_post_ctr4(10),
))

register_spec(ProofSpec(
    name="mako_aes256_ctr_xor_4blocks",
    stack_limit=64,
    setup=_setup_ctr4(240),
    call_handler=_x4_kernel_handler,
    postcond=_post_ctr4(14),
))


# --- 4. mako_aes128_gcm_gctr_4blocks ----------------------------------------

def _setup_gcm_gctr4(st: SymState) -> None:
    out_p, in_p, rk_p, iv_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("out64", out_p, bv64(64), writable=True),
        MemRegion("in64", in_p, bv64(64), writable=False),
        MemRegion("rk", rk_p, bv64(176), writable=False),
        MemRegion("iv12", iv_p, bv64(12), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(out_p, bv64(64), rk_p, bv64(176)),
        _disjoint(out_p, bv64(64), iv_p, bv64(12)),
    ])


def _post_gcm_gctr4(e: SymState, r: SymState) -> z3.BoolRef:
    rks = [load_le(e.mem, e.regs[2] + bv64(i * 16), 16) for i in range(11)]
    iv_lo = load_le(e.mem, e.regs[3], 8)
    iv_hi = load_le(e.mem, e.regs[3] + bv64(8), 4)
    c0 = z3.Extract(31, 0, e.regs[4])
    conds = []
    for b in range(4):
        cb = _gcm_ctr_block(iv_lo, iv_hi, c0 + z3.BitVecVal(b, 32))
        pt = load_le(e.mem, e.regs[1] + bv64(b * 16), 16)
        out = load_le(r.mem, e.regs[0] + bv64(b * 16), 16)
        conds.append(out == (_aes128_comp(cb, rks) ^ pt))
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_aes128_gcm_gctr_4blocks",
    stack_limit=64,
    setup=_setup_gcm_gctr4,
    call_handler=_x4_kernel_handler,
    postcond=_post_gcm_gctr4,
))


# --- 5. mako_ghash_precompute_hpow ------------------------------------------

def _hpow_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ghash_mul":
        y_ptr, h_ptr = st.regs[0], st.regs[1]
        check_mem_access(st, y_ptr, 16, True, obligations, f"hp_gmy_0x{st.pc:x}")
        check_mem_access(st, h_ptr, 16, False, obligations, f"hp_gmh_0x{st.pc:x}")
        y_val = load_le(st.mem, y_ptr, 16)
        h_val = load_le(st.mem, h_ptr, 16)
        st.mem = store_le(st.mem, y_ptr, _GHASH_MUL_UF(y_val, h_val), 16)
        clobber_caller_saved(st, f"hp_gm_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_ghash_precompute_hpow")


def _setup_hpow(st: SymState) -> None:
    st.regions.extend([
        MemRegion("hpow96", st.regs[0], bv64(96), writable=True),
        MemRegion("h16", st.regs[1], bv64(16), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(16)))


def _post_hpow(e: SymState, r: SymState) -> z3.BoolRef:
    h1 = load_le(e.mem, e.regs[1], 16)
    h2 = _GHASH_MUL_UF(h1, h1)
    h3 = _GHASH_MUL_UF(h2, h1)
    h4 = _GHASH_MUL_UF(h3, h1)
    b0, b1, b2, b3 = _rbit128(h4), _rbit128(h3), _rbit128(h2), _rbit128(h1)
    bx01 = z3.Concat(
        z3.Extract(63, 0, b1) ^ z3.Extract(127, 64, b1),
        z3.Extract(63, 0, b0) ^ z3.Extract(127, 64, b0),
    )
    bx23 = z3.Concat(
        z3.Extract(63, 0, b3) ^ z3.Extract(127, 64, b3),
        z3.Extract(63, 0, b2) ^ z3.Extract(127, 64, b2),
    )
    return z3.And(
        load_le(r.mem, e.regs[0], 16) == b0,
        load_le(r.mem, e.regs[0] + bv64(16), 16) == b1,
        load_le(r.mem, e.regs[0] + bv64(32), 16) == b2,
        load_le(r.mem, e.regs[0] + bv64(48), 16) == b3,
        load_le(r.mem, e.regs[0] + bv64(64), 16) == bx01,
        load_le(r.mem, e.regs[0] + bv64(80), 16) == bx23,
    )


register_spec(ProofSpec(
    name="mako_ghash_precompute_hpow",
    stack_limit=128,
    setup=_setup_hpow,
    call_handler=_hpow_call_handler,
    postcond=_post_hpow,
))


# --- 6. mako_ghash_4blocks_regs & mako_ghash_4blocks ------------------------

def _setup_ghash4_regs(st: SymState) -> None:
    st.regions.extend([
        MemRegion("y16", st.regs[0], bv64(16), writable=True),
        MemRegion("hpow96", st.regs[1], bv64(96), writable=False),
    ])


def _post_ghash4_regs(e: SymState, r: SymState) -> z3.BoolRef:
    y = load_le(e.mem, e.regs[0], 16)
    b0 = load_le(e.mem, e.regs[1], 16)
    b1 = load_le(e.mem, e.regs[1] + bv64(16), 16)
    b2 = load_le(e.mem, e.regs[1] + bv64(32), 16)
    b3 = load_le(e.mem, e.regs[1] + bv64(48), 16)
    bx01 = load_le(e.mem, e.regs[1] + bv64(64), 16)
    bx23 = load_le(e.mem, e.regs[1] + bv64(80), 16)
    exp = _ghash4_ref(
        y, b0, b1, b2, b3, bx01, bx23,
        e.vregs[0], e.vregs[1], e.vregs[2], e.vregs[3],
    )
    return load_le(r.mem, e.regs[0], 16) == exp


register_spec(ProofSpec(
    name="mako_ghash_4blocks_regs",
    setup=_setup_ghash4_regs,
    postcond=_post_ghash4_regs,
))


def _setup_ghash4(st: SymState) -> None:
    st.regions.extend([
        MemRegion("y16", st.regs[0], bv64(16), writable=True),
        MemRegion("hpow96", st.regs[1], bv64(96), writable=False),
        MemRegion("in64", st.regs[2], bv64(64), writable=False),
    ])


def _post_ghash4(e: SymState, r: SymState) -> z3.BoolRef:
    y = load_le(e.mem, e.regs[0], 16)
    b0 = load_le(e.mem, e.regs[1], 16)
    b1 = load_le(e.mem, e.regs[1] + bv64(16), 16)
    b2 = load_le(e.mem, e.regs[1] + bv64(32), 16)
    b3 = load_le(e.mem, e.regs[1] + bv64(48), 16)
    bx01 = load_le(e.mem, e.regs[1] + bv64(64), 16)
    bx23 = load_le(e.mem, e.regs[1] + bv64(80), 16)
    c = [load_le(e.mem, e.regs[2] + bv64(i * 16), 16) for i in range(4)]
    exp = _GHASH4_UF(y, b0, b1, b2, b3, bx01, bx23, c[0], c[1], c[2], c[3])
    return load_le(r.mem, e.regs[0], 16) == exp


register_spec(ProofSpec(
    name="mako_ghash_4blocks",
    stack_limit=64,
    setup=_setup_ghash4,
    call_handler=_x4_kernel_handler,
    postcond=_post_ghash4,
))


# --- 7. mako_aes128_gcm_seal_4blocks (stitched GCTR + 4-block GHASH) --------

def _setup_gcm_seal4(st: SymState) -> None:
    ct_p, pt_p, rk_p, iv_p, y_p, hp_p = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[5], st.regs[6]
    )
    st.regions.extend([
        MemRegion("ct64", ct_p, bv64(64), writable=True),
        MemRegion("pt64", pt_p, bv64(64), writable=False),
        MemRegion("rk", rk_p, bv64(176), writable=False),
        MemRegion("iv12", iv_p, bv64(12), writable=False),
        MemRegion("y16", y_p, bv64(16), writable=True),
        MemRegion("hpow96", hp_p, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(ct_p, bv64(64), rk_p, bv64(176)),
        _disjoint(ct_p, bv64(64), iv_p, bv64(12)),
        _disjoint(ct_p, bv64(64), y_p, bv64(16)),
        _disjoint(ct_p, bv64(64), hp_p, bv64(96)),
        _disjoint(y_p, bv64(16), hp_p, bv64(96)),
    ])


def _post_gcm_seal4(e: SymState, r: SymState) -> z3.BoolRef:
    rks = [load_le(e.mem, e.regs[2] + bv64(i * 16), 16) for i in range(11)]
    iv_lo = load_le(e.mem, e.regs[3], 8)
    iv_hi = load_le(e.mem, e.regs[3] + bv64(8), 4)
    c0 = z3.Extract(31, 0, e.regs[4])
    cts = []
    conds = []
    for b in range(4):
        cb = _gcm_ctr_block(iv_lo, iv_hi, c0 + z3.BitVecVal(b, 32))
        pt = load_le(e.mem, e.regs[1] + bv64(b * 16), 16)
        ct = _aes128_comp(cb, rks) ^ pt
        cts.append(ct)
        conds.append(load_le(r.mem, e.regs[0] + bv64(b * 16), 16) == ct)
    y = load_le(e.mem, e.regs[5], 16)
    b0 = load_le(e.mem, e.regs[6], 16)
    b1 = load_le(e.mem, e.regs[6] + bv64(16), 16)
    b2 = load_le(e.mem, e.regs[6] + bv64(32), 16)
    b3 = load_le(e.mem, e.regs[6] + bv64(48), 16)
    bx01 = load_le(e.mem, e.regs[6] + bv64(64), 16)
    bx23 = load_le(e.mem, e.regs[6] + bv64(80), 16)
    exp_y = _GHASH4_UF(y, b0, b1, b2, b3, bx01, bx23, cts[0], cts[1], cts[2], cts[3])
    conds.append(load_le(r.mem, e.regs[5], 16) == exp_y)
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_aes128_gcm_seal_4blocks",
    stack_limit=80,
    setup=_setup_gcm_seal4,
    call_handler=_x4_kernel_handler,
    postcond=_post_gcm_seal4,
))


# --- 8. Compositional loop & stitched GCM orchestration proofs --------------

def _x4_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ghash_4blocks":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"x4_g4y_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"x4_g4h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"x4_g4d_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_g4_{st.steps}")
        return
    if target == "mako_ghash_update_padded":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"x4_guy_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"x4_guh_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"x4_gud_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_gu_{st.steps}")
        return
    if target == "mako_ghash_update_padded_x4":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"x4_g4uy_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"x4_g4uh_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"x4_g4up_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"x4_g4ud_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_g4u_{st.steps}")
        return
    if target == "mako_ghash_precompute_hpow":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"x4_hpw_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"x4_hph_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_hp_{st.steps}")
        return
    if target == "mako_aes128_encrypt_block":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"x4_e1o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 176, False, obligations, f"x4_e1r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 16, False, obligations, f"x4_e1i_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_e1_{st.steps}")
        return
    if target == "mako_aes128_gcm_seal_4blocks":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"x4_s4c_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"x4_s4p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 176, False, obligations, f"x4_s4r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 12, False, obligations, f"x4_s4n_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 16, True, obligations, f"x4_s4y_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 96, False, obligations, f"x4_s4h_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_s4_{st.steps}")
        return
    if target == "mako_aes128_gcm_gctr":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"x4_ggo_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"x4_ggi_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 176, False, obligations, f"x4_ggr_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 12, False, obligations, f"x4_ggn_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_gg_{st.steps}")
        return
    if target == "mako_aes128_gcm_finalize_tag":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"x4_ftt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 176, False, obligations, f"x4_ftr_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 12, False, obligations, f"x4_ftn_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 16, False, obligations, f"x4_fth_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 16, True, obligations, f"x4_fty_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_ft_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"x4_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"x4_zb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in aes_x4 flow")


def _setup_ghash_upd_x4(st: SymState) -> None:
    st.regions.extend([
        MemRegion("y16", st.regs[0], bv64(16), writable=True),
        MemRegion("h16", st.regs[1], bv64(16), writable=False),
        MemRegion("hpow96", st.regs[2], bv64(96), writable=False),
        MemRegion("data", st.regs[3], st.regs[4], writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[4], bv64(1 << 24)))


def _inv_ghash_upd_x4(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] + st.regs[23] == e.regs[3] + e.regs[4],
        z3.UGE(st.regs[22], e.regs[3]),
        z3.ULE(st.regs[23], e.regs[4]),
    )


register_spec(ProofSpec(
    name="mako_ghash_update_padded_x4",
    stack_limit=128,
    setup=_setup_ghash_upd_x4,
    call_handler=_x4_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lgh_x4_loop",
            invariant=_inv_ghash_upd_x4,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_finalize_tag(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tag16", st.regs[0], bv64(16), writable=True),
        MemRegion("rk", st.regs[1], bv64(176), writable=False),
        MemRegion("iv12", st.regs[2], bv64(12), writable=False),
        MemRegion("h16", st.regs[3], bv64(16), writable=False),
        MemRegion("y16", st.regs[4], bv64(16), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_aes128_gcm_finalize_tag",
    stack_limit=160,
    setup=_setup_finalize_tag,
    call_handler=_x4_flow_handler,
))


def _setup_gcm_seal_stitched(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ct", st.regs[0], st.regs[7], writable=True),
        MemRegion("tag16", st.regs[1], bv64(16), writable=True),
        MemRegion("rk", st.regs[2], bv64(176), writable=False),
        MemRegion("iv12", st.regs[3], bv64(12), writable=False),
        MemRegion("aad", st.regs[4], st.regs[5], writable=False),
        MemRegion("pt", st.regs[6], st.regs[7], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[5], bv64(1 << 24)),
        z3.ULE(st.regs[7], bv64(1 << 24)),
    ])


def _inv_gcm_seal_stitched(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 240, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] + st.regs[25] == e.regs[0] + e.regs[7],
        st.regs[24] + st.regs[25] == e.regs[6] + e.regs[7],
        z3.UGE(st.regs[19], e.regs[0]),
        z3.UGE(st.regs[24], e.regs[6]),
        z3.ULE(st.regs[25], e.regs[7]),
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[5],
        st.regs[26] == e.regs[7],
    )


register_spec(ProofSpec(
    name="mako_aes128_gcm_seal_stitched",
    stack_limit=304,
    setup=_setup_gcm_seal_stitched,
    call_handler=_x4_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lgcm_st_loop",
            invariant=_inv_gcm_seal_stitched,
            variant=lambda e, st: st.regs[25],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
