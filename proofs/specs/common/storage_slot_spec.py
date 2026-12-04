"""Formal Z3 specifications for src/common/primitives/storage_slot.S (17 functions)."""
from __future__ import annotations

import z3

from aarch64_sem import MemRegion, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, load_le, register_spec, store_le

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4


def _disjoint(a_base, a_len, b_base, b_len):
    return z3.Or(z3.ULE(a_base + a_len, b_base), z3.ULE(b_base + b_len, a_base))


def _load_u256(mem, base):
    w0 = load_le(mem, base, 8)
    w1 = load_le(mem, base + 8, 8)
    w2 = load_le(mem, base + 16, 8)
    w3 = load_le(mem, base + 24, 8)
    return z3.Concat(w3, w2, w1, w0)


def _store_u256(mem, base, val):
    for i in range(4):
        mem = store_le(mem, base + i * 8, z3.Extract(i * 64 + 63, i * 64, val), 8)
    return mem


def _bswap64(v):
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


def _load_be_u256(mem, base):
    q0 = _bswap64(load_le(mem, base, 8))
    q1 = _bswap64(load_le(mem, base + 8, 8))
    q2 = _bswap64(load_le(mem, base + 16, 8))
    q3 = _bswap64(load_le(mem, base + 24, 8))
    return z3.Concat(q0, q1, q2, q3)


def _elem_mask_256(bc):
    ones = z3.BitVecVal((1 << 256) - 1, 256)
    one = z3.BitVecVal(1, 256)
    sh = z3.ZeroExt(192, bc) * z3.BitVecVal(8, 256)
    return z3.If(z3.UGE(bc, 32), ones, (one << sh) - one)


def _u256_shl_256(val, shift):
    return z3.If(z3.UGE(shift, 256), z3.BitVecVal(0, 256), val << z3.ZeroExt(192, shift))


def _u256_shr_256(val, shift):
    return z3.If(z3.UGE(shift, 256), z3.BitVecVal(0, 256), z3.LShR(val, z3.ZeroExt(192, shift)))


# ---------------------------------------------------------------------------
# 1. mako_sslot_elem_mask
# ---------------------------------------------------------------------------
def _setup_elem_mask(st):
    dst = z3.BitVec("dst", 64)
    bc = z3.BitVec("bc", 64)
    st.regs[0] = dst
    st.regs[1] = bc
    st.regions.append(MemRegion("dst", dst, 32, writable=True))
    st.path_conds.append(z3.ULE(dst, 0x7FFF_FFFF_FFFF_0000))


def _post_elem_mask(e, x):
    return _load_u256(x.mem, e.regs[0]) == _elem_mask_256(e.regs[1])


register_spec(ProofSpec(
    name="mako_sslot_elem_mask",
    setup=_setup_elem_mask,
    postcond=_post_elem_mask,
))


# ---------------------------------------------------------------------------
# 2. mako_sslot_extract_word
# ---------------------------------------------------------------------------
def _setup_extract_word(st):
    out = z3.BitVec("out", 64)
    src = z3.BitVec("src", 64)
    off = z3.BitVec("off", 64)
    nb = z3.BitVec("nb", 64)
    st.regs[0] = out
    st.regs[1] = src
    st.regs[2] = off
    st.regs[3] = nb
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("src", src, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(src, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, src, 32))


def _call_word_ops(st, target, obls):
    if target == "mako_u256_shr":
        dst, src, sh = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, src, 32, False, obls, "shr_src")
        check_mem_access(st, dst, 32, True, obls, "shr_dst")
        res = _u256_shr_256(_load_u256(st.mem, src), sh)
        st.mem = _store_u256(st.mem, dst, res)
        clobber_caller_saved(st, "shr")
        return True
    if target == "mako_u256_shl":
        dst, src, sh = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, src, 32, False, obls, "shl_src")
        check_mem_access(st, dst, 32, True, obls, "shl_dst")
        res = _u256_shl_256(_load_u256(st.mem, src), sh)
        st.mem = _store_u256(st.mem, dst, res)
        clobber_caller_saved(st, "shl")
        return True
    if target == "mako_sslot_elem_mask":
        dst, bc = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 32, True, obls, "mask_dst")
        st.mem = _store_u256(st.mem, dst, _elem_mask_256(bc))
        clobber_caller_saved(st, "mask")
        return True
    return False


def _post_extract_word(e, x):
    off, nb = e.regs[2], e.regs[3]
    in_bounds = z3.And(z3.ULE(off, 32), z3.ULE(nb, z3.BitVecVal(32, 64) - off))
    val = _load_u256(e.mem, e.regs[1])
    exp = _u256_shr_256(val, off * 8) & _elem_mask_256(nb)
    return z3.If(
        in_bounds,
        z3.And(x.regs[0] == MAKO_OK, _load_u256(x.mem, e.regs[0]) == exp),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_BOUNDS, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_extract_word",
    setup=_setup_extract_word,
    call_handler=_call_word_ops,
    postcond=_post_extract_word,
))


# ---------------------------------------------------------------------------
# 3. mako_sslot_delete_word
# ---------------------------------------------------------------------------
def _post_delete_word(e, x):
    off, nb = e.regs[2], e.regs[3]
    in_bounds = z3.And(z3.ULE(off, 32), z3.ULE(nb, z3.BitVecVal(32, 64) - off))
    cur = _load_u256(e.mem, e.regs[1])
    smask = _u256_shl_256(_elem_mask_256(nb), off * 8)
    exp = cur & (~smask)
    return z3.If(
        in_bounds,
        z3.And(x.regs[0] == MAKO_OK, _load_u256(x.mem, e.regs[0]) == exp),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_BOUNDS, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_delete_word",
    setup=_setup_extract_word,
    call_handler=_call_word_ops,
    postcond=_post_delete_word,
))


# ---------------------------------------------------------------------------
# 4. mako_sslot_insert_word
# ---------------------------------------------------------------------------
def _setup_insert_word(st):
    out = z3.BitVec("out", 64)
    cur = z3.BitVec("cur", 64)
    val = z3.BitVec("val", 64)
    off = z3.BitVec("off", 64)
    nb = z3.BitVec("nb", 64)
    st.regs[0] = out
    st.regs[1] = cur
    st.regs[2] = val
    st.regs[3] = off
    st.regs[4] = nb
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("cur", cur, 32, writable=False))
    st.regions.append(MemRegion("val", val, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(cur, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(val, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, cur, 32))
    st.path_conds.append(_disjoint(out, 32, val, 32))


def _post_insert_word(e, x):
    off, nb = e.regs[3], e.regs[4]
    in_bounds = z3.And(z3.ULE(off, 32), z3.ULE(nb, z3.BitVecVal(32, 64) - off))
    cur = _load_u256(e.mem, e.regs[1])
    val = _load_u256(e.mem, e.regs[2])
    mask = _elem_mask_256(nb)
    smask = _u256_shl_256(mask, off * 8)
    pos = _u256_shl_256(val & mask, off * 8)
    exp = (cur & (~smask)) | pos
    return z3.If(
        in_bounds,
        z3.And(x.regs[0] == MAKO_OK, _load_u256(x.mem, e.regs[0]) == exp),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_BOUNDS, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_insert_word",
    setup=_setup_insert_word,
    call_handler=_call_word_ops,
    postcond=_post_insert_word,
))


# ---------------------------------------------------------------------------
# 5. mako_sslot_calc_elem_loc
# ---------------------------------------------------------------------------
def _setup_calc_elem_loc(st):
    oslot = z3.BitVec("oslot", 64)
    obyte = z3.BitVec("obyte", 64)
    idx = z3.BitVec("idx", 64)
    eb = z3.BitVec("eb", 64)
    st.regs[0] = oslot
    st.regs[1] = obyte
    st.regs[2] = idx
    st.regs[3] = eb
    st.regions.append(MemRegion("oslot", oslot, 8, writable=True))
    st.regions.append(MemRegion("obyte", obyte, 8, writable=True))
    st.path_conds.append(z3.ULE(oslot, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(obyte, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(oslot, 8, obyte, 8))


def _post_calc_elem_loc(e, x):
    idx, eb = e.regs[2], e.regs[3]
    ok = z3.And(z3.UGT(eb, 0), z3.ULE(eb, 32))
    z0 = z3.BitVecVal(0, 64)
    eps_raw = z3.UDiv(z3.BitVecVal(32, 64), eb)
    eps = z3.If(eb == z0, z0, eps_raw)
    soff = z3.If(eps == z0, z0, z3.UDiv(idx, eps))
    rem = idx - soff * eps
    boff = rem * eb
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == MAKO_OK,
            eps == eps_raw,
            eps != z0,
            load_le(x.mem, e.regs[0], 8) == soff,
            load_le(x.mem, e.regs[1], 8) == boff,
        ),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_INVALID, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_calc_elem_loc",
    setup=_setup_calc_elem_loc,
    postcond=_post_calc_elem_loc,
))


# ---------------------------------------------------------------------------
# 6. mako_sslot_calc_packed_count
# ---------------------------------------------------------------------------
def _setup_calc_packed_count(st):
    out = z3.BitVec("out", 64)
    cnt = z3.BitVec("cnt", 64)
    eb = z3.BitVec("eb", 64)
    st.regs[0] = out
    st.regs[1] = cnt
    st.regs[2] = eb
    st.regions.append(MemRegion("out", out, 8, writable=True))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))


def _post_calc_packed_count(e, x):
    cnt, eb = e.regs[1], e.regs[2]
    ok = z3.And(z3.UGT(eb, 0), z3.ULE(eb, 32))
    eps = z3.UDiv(z3.BitVecVal(32, 64), eb)
    exp = z3.If(cnt == 0, z3.BitVecVal(0, 64), z3.UDiv(cnt - 1, eps) + 1)
    return z3.If(
        ok,
        z3.And(x.regs[0] == MAKO_OK, load_le(x.mem, e.regs[0], 8) == exp),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_INVALID, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_calc_packed_count",
    setup=_setup_calc_packed_count,
    postcond=_post_calc_packed_count,
))


# ---------------------------------------------------------------------------
# 7. mako_sslot_is_long_bytes
# ---------------------------------------------------------------------------
def _setup_is_long(st):
    slot = z3.BitVec("slot", 64)
    st.regs[0] = slot
    st.regions.append(MemRegion("slot", slot, 32, writable=False))
    st.path_conds.append(z3.ULE(slot, 0x7FFF_FFFF_FFFF_0000))


def _post_is_long(e, x):
    w0 = load_le(e.mem, e.regs[0], 8)
    return x.regs[0] == (w0 & 1)


register_spec(ProofSpec(
    name="mako_sslot_is_long_bytes",
    setup=_setup_is_long,
    postcond=_post_is_long,
))


# ---------------------------------------------------------------------------
# 8. mako_sslot_bytes_len
# ---------------------------------------------------------------------------
def _setup_bytes_len(st):
    out = z3.BitVec("out", 64)
    slot = z3.BitVec("slot", 64)
    st.regs[0] = out
    st.regs[1] = slot
    st.regions.append(MemRegion("out", out, 8, writable=True))
    st.regions.append(MemRegion("slot", slot, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(slot, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 8, slot, 32))


def _post_bytes_len(e, x):
    w0 = load_le(e.mem, e.regs[1], 8)
    w1 = load_le(e.mem, e.regs[1] + 8, 8)
    w2 = load_le(e.mem, e.regs[1] + 16, 8)
    w3 = load_le(e.mem, e.regs[1] + 24, 8)
    is_long = (w0 & 1) != 0
    short_len = z3.LShR(w0 & 0xFF, 1)
    long_len = z3.LShR(w0, 1)
    long_ok = z3.And((w1 | w2 | w3) == 0, z3.ULE(long_len, 0xFFFF_FFFF))
    short_case = z3.If(
        z3.ULE(short_len, 31),
        z3.And(x.regs[0] == MAKO_OK, load_le(x.mem, e.regs[0], 8) == short_len),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_INVALID, 64),
    )
    long_case = z3.If(
        long_ok,
        z3.And(x.regs[0] == MAKO_OK, load_le(x.mem, e.regs[0], 8) == long_len),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_OVERFLOW, 64),
    )
    return z3.If(is_long, long_case, short_case)


register_spec(ProofSpec(
    name="mako_sslot_bytes_len",
    setup=_setup_bytes_len,
    postcond=_post_bytes_len,
))


# ---------------------------------------------------------------------------
# 9. mako_sslot_bytes_chunks
# ---------------------------------------------------------------------------
def _setup_bytes_chunks(st):
    st.regs[0] = z3.BitVec("byte_len", 64)


def _post_bytes_chunks(e, x):
    n = e.regs[0]
    exp = z3.If(n == 0, z3.BitVecVal(0, 64), z3.LShR(n - 1, 5) + 1)
    return x.regs[0] == exp


register_spec(ProofSpec(
    name="mako_sslot_bytes_chunks",
    setup=_setup_bytes_chunks,
    postcond=_post_bytes_chunks,
))


# ---------------------------------------------------------------------------
# 10. mako_sslot_encode_short_bytes
# ---------------------------------------------------------------------------
def _setup_enc_short(st):
    out = z3.BitVec("out", 64)
    data = z3.BitVec("data", 64)
    length = z3.BitVec("len", 64)
    st.regs[0] = out
    st.regs[1] = data
    st.regs[2] = length
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("data", data, 31, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(data, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, data, 31))


def _call_enc_short(st, target, obls):
    if target != "mako_bytes_copy":
        return False
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "short_copy_dst")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obls.append(("short_copy_len_le_31", z3.Implies(pcond, z3.ULE(n, 31))))
    for i in range(31):
        b = z3.If(z3.ULT(z3.BitVecVal(i, 64), n),
                  load_le(st.mem, src + i, 1),
                  load_le(st.mem, dst + i, 1))
        st.mem = store_le(st.mem, dst + i, b, 1)
    clobber_caller_saved(st, "bcp")
    return True


def _post_enc_short(e, x):
    data, length = e.regs[1], e.regs[2]
    out_val = _load_u256(x.mem, e.regs[0])
    # Expected BE bytes: [0..30] = data[i] if i < len else 0; byte [31] = len * 2
    bytes_be = [
        z3.If(z3.ULT(z3.BitVecVal(i, 64), length),
              load_le(e.mem, data + i, 1),
              z3.BitVecVal(0, 8))
        for i in range(31)
    ]
    bytes_be.append(z3.Extract(7, 0, length << 1))
    exp = z3.Concat(*bytes_be)
    return z3.If(
        z3.ULE(length, 31),
        z3.And(x.regs[0] == MAKO_OK, out_val == exp),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_BOUNDS, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_encode_short_bytes",
    setup=_setup_enc_short,
    call_handler=_call_enc_short,
    postcond=_post_enc_short,
))


# ---------------------------------------------------------------------------
# 11. mako_sslot_encode_long_len
# ---------------------------------------------------------------------------
def _setup_enc_long(st):
    out = z3.BitVec("out", 64)
    blen = z3.BitVec("blen", 64)
    st.regs[0] = out
    st.regs[1] = blen
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))


def _post_enc_long(e, x):
    blen = e.regs[1]
    exp = z3.ZeroExt(192, (blen << 1) | 1)
    return z3.If(
        z3.ULE(blen, 0xFFFF_FFFF),
        z3.And(x.regs[0] == MAKO_OK, _load_u256(x.mem, e.regs[0]) == exp),
        x.regs[0] == z3.BitVecVal(MAKO_ERR_OVERFLOW, 64),
    )


register_spec(ProofSpec(
    name="mako_sslot_encode_long_len",
    setup=_setup_enc_long,
    postcond=_post_enc_long,
))


# ---------------------------------------------------------------------------
# 12. mako_sslot_checked_add_u64
# ---------------------------------------------------------------------------
def _setup_checked_add(st):
    out = z3.BitVec("out", 64)
    base = z3.BitVec("base", 64)
    off = z3.BitVec("off", 64)
    st.regs[0] = out
    st.regs[1] = base
    st.regs[2] = off
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("base", base, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(base, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, base, 32))


def _post_checked_add(e, x):
    base_val = _load_u256(e.mem, e.regs[1])
    off = e.regs[2]
    wide = z3.ZeroExt(1, base_val) + z3.ZeroExt(193, off)
    overflow = z3.Extract(256, 256, wide) == 1
    return z3.If(
        overflow,
        x.regs[0] == z3.BitVecVal(MAKO_ERR_OVERFLOW, 64),
        z3.And(x.regs[0] == MAKO_OK, _load_u256(x.mem, e.regs[0]) == z3.Extract(255, 0, wide)),
    )


register_spec(ProofSpec(
    name="mako_sslot_checked_add_u64",
    setup=_setup_checked_add,
    postcond=_post_checked_add,
))


# ---------------------------------------------------------------------------
# 13. mako_sslot_data_base
# ---------------------------------------------------------------------------
_KCTX: dict = {}


def _setup_data_base(st):
    out = z3.BitVec("out", 64)
    base = z3.BitVec("base", 64)
    st.regs[0] = out
    st.regs[1] = base
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("base", base, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(base, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, base, 32))
    _KCTX.clear()
    _KCTX["digest"] = z3.BitVec("k_digest", 256)
    _KCTX["base_val"] = _load_u256(st.mem, base)


def _call_data_base(st, target, obls):
    if target != "mako_keccak256":
        return False
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "db_k_dst")
    check_mem_access(st, src, 32, False, obls, "db_k_src")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obls.append(("db_k_len32", z3.Implies(pcond, n == 32)))
    obls.append(("db_k_preimage", z3.Implies(
        pcond, _load_be_u256(st.mem, src) == _KCTX["base_val"]
    )))
    for i in range(4):
        q = z3.Extract(255 - i * 64, 192 - i * 64, _KCTX["digest"])
        st.mem = store_le(st.mem, dst + i * 8, _bswap64(q), 8)
    clobber_caller_saved(st, "k256")
    return True


def _post_data_base(e, x):
    return _load_u256(x.mem, e.regs[0]) == _KCTX["digest"]


register_spec(ProofSpec(
    name="mako_sslot_data_base",
    setup=_setup_data_base,
    call_handler=_call_data_base,
    postcond=_post_data_base,
))


# ---------------------------------------------------------------------------
# 14. mako_sslot_mapping_word
# ---------------------------------------------------------------------------
def _setup_mapping_word(st):
    out = z3.BitVec("out", 64)
    key = z3.BitVec("key", 64)
    base = z3.BitVec("base", 64)
    st.regs[0] = out
    st.regs[1] = key
    st.regs[2] = base
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("key", key, 32, writable=False))
    st.regions.append(MemRegion("base", base, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(key, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(base, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, key, 32))
    st.path_conds.append(_disjoint(out, 32, base, 32))
    _KCTX.clear()
    _KCTX["digest"] = z3.BitVec("mw_digest", 256)
    _KCTX["key_val"] = _load_u256(st.mem, key)
    _KCTX["base_val"] = _load_u256(st.mem, base)


def _call_mapping_word(st, target, obls):
    if target != "mako_keccak256":
        return False
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "mw_k_dst")
    check_mem_access(st, src, 64, False, obls, "mw_k_src")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obls.append(("mw_k_len64", z3.Implies(pcond, n == 64)))
    obls.append(("mw_k_key", z3.Implies(
        pcond, _load_be_u256(st.mem, src) == _KCTX["key_val"]
    )))
    obls.append(("mw_k_slot", z3.Implies(
        pcond, _load_be_u256(st.mem, src + 32) == _KCTX["base_val"]
    )))
    for i in range(4):
        q = z3.Extract(255 - i * 64, 192 - i * 64, _KCTX["digest"])
        st.mem = store_le(st.mem, dst + i * 8, _bswap64(q), 8)
    clobber_caller_saved(st, "k256")
    return True


register_spec(ProofSpec(
    name="mako_sslot_mapping_word",
    setup=_setup_mapping_word,
    call_handler=_call_mapping_word,
    postcond=_post_data_base,
))


# ---------------------------------------------------------------------------
# 15. mako_sslot_mapping_addr
# ---------------------------------------------------------------------------
def _setup_mapping_addr(st):
    out = z3.BitVec("out", 64)
    addr = z3.BitVec("addr", 64)
    base = z3.BitVec("base", 64)
    st.regs[0] = out
    st.regs[1] = addr
    st.regs[2] = base
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("addr", addr, 20, writable=False))
    st.regions.append(MemRegion("base", base, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(addr, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(base, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, addr, 20))
    st.path_conds.append(_disjoint(out, 32, base, 32))
    _KCTX.clear()
    _KCTX["digest"] = z3.BitVec("ma_digest", 256)
    _KCTX["addr_words"] = [load_le(st.mem, addr + i * 4, 4) for i in range(5)]
    _KCTX["base_val"] = _load_u256(st.mem, base)


def _call_mapping_addr(st, target, obls):
    if target != "mako_keccak256":
        return False
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obls, "ma_k_dst")
    check_mem_access(st, src, 64, False, obls, "ma_k_src")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obls.append(("ma_k_len64", z3.Implies(pcond, n == 64)))
    pad_zero = z3.And(load_le(st.mem, src, 8) == 0, load_le(st.mem, src + 8, 4) == 0)
    addr_match = z3.And(*[
        load_le(st.mem, src + 12 + i * 4, 4) == _KCTX["addr_words"][i] for i in range(5)
    ])
    obls.append(("ma_k_pad_addr", z3.Implies(pcond, z3.And(pad_zero, addr_match))))
    obls.append(("ma_k_slot", z3.Implies(
        pcond, _load_be_u256(st.mem, src + 32) == _KCTX["base_val"]
    )))
    for i in range(4):
        q = z3.Extract(255 - i * 64, 192 - i * 64, _KCTX["digest"])
        st.mem = store_le(st.mem, dst + i * 8, _bswap64(q), 8)
    clobber_caller_saved(st, "k256")
    return True


register_spec(ProofSpec(
    name="mako_sslot_mapping_addr",
    setup=_setup_mapping_addr,
    call_handler=_call_mapping_addr,
    postcond=_post_data_base,
))


# ---------------------------------------------------------------------------
# 16. mako_sslot_mapping_bytes
# ---------------------------------------------------------------------------
def _setup_mapping_bytes(st):
    out = z3.BitVec("out", 64)
    key = z3.BitVec("key", 64)
    klen = z3.BitVec("klen", 64)
    base = z3.BitVec("base", 64)
    st.regs[0] = out
    st.regs[1] = key
    st.regs[2] = klen
    st.regs[3] = base
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.regions.append(MemRegion("base", base, 32, writable=False))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(key, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(base, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(_disjoint(out, 32, base, 32))
    _KCTX.clear()
    _KCTX["digest"] = z3.BitVec("mb_digest", 256)
    _KCTX["base_val"] = _load_u256(st.mem, base)
    _KCTX["key_ptr"] = key
    _KCTX["key_len"] = klen
    _KCTX["upd_idx"] = 0


def _call_mapping_bytes(st, target, obls):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_keccak_init":
        check_mem_access(st, st.regs[0], 208, True, obls, "mb_kinit")
        _KCTX["ctx_ptr"] = st.regs[0]
        clobber_caller_saved(st, "kinit")
        return True
    if target == "mako_keccak_update":
        ctx, ptr, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ctx, 208, True, obls, "mb_kupd_ctx")
        obls.append(("mb_kupd_same_ctx", z3.Implies(pcond, ctx == _KCTX["ctx_ptr"])))
        if _KCTX["upd_idx"] == 0:
            obls.append(("mb_kupd_key", z3.Implies(
                pcond, z3.And(ptr == _KCTX["key_ptr"], n == _KCTX["key_len"])
            )))
        else:
            check_mem_access(st, ptr, 32, False, obls, "mb_kupd_slot_ptr")
            obls.append(("mb_kupd_slot", z3.Implies(
                pcond, z3.And(n == 32, _load_be_u256(st.mem, ptr) == _KCTX["base_val"])
            )))
        _KCTX["upd_idx"] += 1
        clobber_caller_saved(st, "kupd")
        return True
    if target == "mako_keccak_final":
        ctx, dst = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 32, True, obls, "mb_kfin_dst")
        check_mem_access(st, ctx, 208, True, obls, "mb_kfin_ctx")
        obls.append(("mb_kfin_ctx_match", z3.Implies(pcond, ctx == _KCTX["ctx_ptr"])))
        obls.append(("mb_kfin_two_updates", z3.Implies(
            pcond, z3.BoolVal(_KCTX["upd_idx"] == 2)
        )))
        for i in range(4):
            q = z3.Extract(255 - i * 64, 192 - i * 64, _KCTX["digest"])
            st.mem = store_le(st.mem, dst + i * 8, _bswap64(q), 8)
        clobber_caller_saved(st, "kfin")
        return True
    return False


register_spec(ProofSpec(
    name="mako_sslot_mapping_bytes",
    setup=_setup_mapping_bytes,
    call_handler=_call_mapping_bytes,
    postcond=_post_data_base,
    stack_limit=384,
))


# ---------------------------------------------------------------------------
# 17. mako_sslot_erc7201
# ---------------------------------------------------------------------------
def _setup_erc7201(st):
    out = z3.BitVec("out", 64)
    ns = z3.BitVec("ns", 64)
    nlen = z3.BitVec("nlen", 64)
    st.regs[0] = out
    st.regs[1] = ns
    st.regs[2] = nlen
    st.regions.append(MemRegion("out", out, 32, writable=True))
    st.path_conds.append(z3.ULE(out, 0x7FFF_FFFF_FFFF_0000))
    st.path_conds.append(z3.ULE(ns, 0x7FFF_FFFF_FFFF_0000))
    _KCTX.clear()
    _KCTX["ns_ptr"] = ns
    _KCTX["ns_len"] = nlen
    _KCTX["h1"] = z3.BitVec("erc7201_h1", 256)
    _KCTX["h2"] = z3.BitVec("erc7201_h2", 256)
    _KCTX["k_idx"] = 0


def _call_erc7201(st, target, obls):
    if target != "mako_keccak256":
        return False
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    idx = _KCTX["k_idx"]
    check_mem_access(st, dst, 32, True, obls, f"e7201_dst_{idx}")
    if idx == 0:
        obls.append(("e7201_k1_args", z3.Implies(
            pcond, z3.And(src == _KCTX["ns_ptr"], n == _KCTX["ns_len"])
        )))
        digest = _KCTX["h1"]
    else:
        check_mem_access(st, src, 32, False, obls, "e7201_k2_src")
        obls.append(("e7201_k2_len32", z3.Implies(pcond, n == 32)))
        obls.append(("e7201_k2_preimage", z3.Implies(
            pcond, _load_be_u256(st.mem, src) == (_KCTX["h1"] - 1)
        )))
        digest = _KCTX["h2"]
    for i in range(4):
        q = z3.Extract(255 - i * 64, 192 - i * 64, digest)
        st.mem = store_le(st.mem, dst + i * 8, _bswap64(q), 8)
    _KCTX["k_idx"] = idx + 1
    clobber_caller_saved(st, f"e7201_k{idx}")
    return True


def _post_erc7201(e, x):
    mask = z3.BitVecVal(((1 << 256) - 1) ^ 0xFF, 256)
    return _load_u256(x.mem, e.regs[0]) == (_KCTX["h2"] & mask)


register_spec(ProofSpec(
    name="mako_sslot_erc7201",
    setup=_setup_erc7201,
    call_handler=_call_erc7201,
    postcond=_post_erc7201,
))
