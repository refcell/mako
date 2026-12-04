"""Formal Z3 specifications for src/utilities/net/rlpx.S (RLPx v5 transport)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

# Error codes (include/mako/errno.inc)
_OK = 0
_ERR_INVALID = -1 & ((1 << 64) - 1)
_ERR_OVERFLOW = -2 & ((1 << 64) - 1)
_ERR_UNDERFLOW = -3 & ((1 << 64) - 1)
_ERR_BOUNDS = -4 & ((1 << 64) - 1)
_ERR_RLP_SYNTAX = -5 & ((1 << 64) - 1)
_ERR_RLP_CANON = -6 & ((1 << 64) - 1)
_ERR_CRYPTO = -15 & ((1 << 64) - 1)

# Constants (src/utilities/net/net_defs.inc)
_HDR_LEN = 16
_MAC_LEN = 16
_HDR_WIRE_LEN = 32
_OVERHEAD = 48
_BLOCK_LEN = 16
_MIN_WIRE_LEN = 64
_MAX_FRAME = 0x00FFFFFF
_FRAME_LIMIT = 0x01000000
_HDR_D0 = 0xC2
_HDR_D1 = 0x80
_HDR_D2 = 0x80
_FLAG_INIT = 1
_FLAG_SNAPPY = 2

_AES_RK_OFF = 0
_MAC_RK_OFF = 240
_EG_CTR_OFF = 480
_IN_CTR_OFF = 496
_EG_MAC_OFF = 512
_IN_MAC_OFF = 720
_FLAGS_OFF = 928
_RESERVED_OFF = 936
_STATE_SIZE = 944
_KECCAK_CTX_SIZE = 208
_SEC_SIZE = 64
_PKT_SIZE = 24

# Disjoint constant memory region bases
_B_ST = 0x10000000
_B_SEC = 0x11000000
_B_IN1 = 0x12000000
_B_IN2 = 0x13000000
_B_IN3 = 0x14000000
_B_OUT = 0x15000000
_B_AUX = 0x18000000
_B_RAW1 = 0x19000000
_B_RAW2 = 0x1A000000


def _padded_expr(n):
    return z3.If(
        z3.Or(n == bv64(0), z3.UGE(n, bv64(_FRAME_LIMIT))),
        bv64(0),
        z3.LShR(n + bv64(15), 4) << 4,
    )


def _wire_expr(n):
    p = _padded_expr(n)
    return z3.If(p == bv64(0), bv64(0), p + bv64(_OVERHEAD))


def _guard(st, prop):
    return z3.Implies(z3.And(*st.path_conds), prop) if st.path_conds else prop


def _check_in_region(st, obs, name, ptr, length, need_write=False):
    parts = []
    for r in st.regions:
        if need_write and not r.writable:
            continue
        off = ptr - r.base
        ok = z3.And(
            z3.UGE(ptr, r.base),
            z3.ULE(off, r.length),
            z3.ULE(length, r.length),
            z3.ULE(off + length, r.length),
        )
        parts.append(ok)
    sp_off = ptr - st.sp
    sp_ok = z3.And(
        z3.UGE(ptr, st.sp),
        z3.ULE(sp_off, bv64(2048)),
        z3.ULE(length, bv64(2048)),
        z3.ULE(sp_off + length, bv64(2048)),
    )
    parts.append(sp_ok)
    obs.append((name, _guard(st, z3.Or(*parts))))


def _write_fresh_qwords(st, ptr, n_qwords, prefix):
    for i in range(n_qwords):
        v = z3.BitVec(f"{prefix}_{i}_{len(st.path_conds)}", 64)
        st.mem = store_le(st.mem, ptr + bv64(i * 8), v, 8)


# ----------------------------------------------------------------------------
# 1. mako_rlpx_padded_len
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_rlpx_padded_len",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _padded_expr(e.regs[0]),
        z3.Implies(
            z3.And(z3.UGE(e.regs[0], bv64(1)), z3.ULE(e.regs[0], bv64(_MAX_FRAME))),
            z3.And(
                (r.regs[0] & bv64(15)) == bv64(0),
                z3.UGE(r.regs[0], e.regs[0]),
                z3.ULT(r.regs[0], e.regs[0] + bv64(16)),
            ),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 2. mako_rlpx_wire_len
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_rlpx_wire_len",
    postcond=lambda e, r: r.regs[0] == _wire_expr(e.regs[0]),
))

# ----------------------------------------------------------------------------
# 3. mako_rlpx_encode_header
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_rlpx_encode_header",
    setup=lambda st: st.regions.append(MemRegion("out16", bv64(_B_OUT), bv64(16), writable=True)),
    precond=lambda st: st.regs[0] == bv64(_B_OUT),
    postcond=lambda e, r: z3.If(
        z3.Or(e.regs[1] == bv64(0), z3.UGE(e.regs[1], bv64(_FRAME_LIMIT))),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.And(
            r.regs[0] == bv64(_OK),
            load_le(r.mem, e.regs[0] + bv64(0), 1) == z3.Extract(23, 16, e.regs[1]),
            load_le(r.mem, e.regs[0] + bv64(1), 1) == z3.Extract(15, 8, e.regs[1]),
            load_le(r.mem, e.regs[0] + bv64(2), 1) == z3.Extract(7, 0, e.regs[1]),
            load_le(r.mem, e.regs[0] + bv64(3), 1) == z3.BitVecVal(_HDR_D0, 8),
            load_le(r.mem, e.regs[0] + bv64(4), 1) == z3.BitVecVal(_HDR_D1, 8),
            load_le(r.mem, e.regs[0] + bv64(5), 1) == z3.BitVecVal(_HDR_D2, 8),
            load_le(r.mem, e.regs[0] + bv64(6), 2) == z3.BitVecVal(0, 16),
            load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 4. mako_rlpx_decode_header
# ----------------------------------------------------------------------------
def _dh_post(e, r):
    b0 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(0), 1))
    b1 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(1), 1))
    b2 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(2), 1))
    b3 = load_le(e.mem, e.regs[0] + bv64(3), 1)
    b4 = load_le(e.mem, e.regs[0] + bv64(4), 1)
    b5 = load_le(e.mem, e.regs[0] + bv64(5), 1)
    hdr_ok = z3.And(
        b3 == z3.BitVecVal(_HDR_D0, 8),
        b4 == z3.BitVecVal(_HDR_D1, 8),
        b5 == z3.BitVecVal(_HDR_D2, 8),
    )
    sz = (b0 << 16) | (b1 << 8) | b2
    return z3.If(
        z3.Not(hdr_ok),
        r.regs[0] == bv64(_ERR_RLP_SYNTAX),
        z3.If(
            sz == bv64(0),
            r.regs[0] == bv64(_ERR_INVALID),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[1], 8) == sz,
                z3.UGE(sz, bv64(1)),
                z3.ULE(sz, bv64(_MAX_FRAME)),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_rlpx_decode_header",
    setup=lambda st: st.regions.extend([
        MemRegion("hdr16", bv64(_B_IN1), bv64(16), writable=False),
        MemRegion("out_sz", bv64(_B_OUT), bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(st.regs[0] == bv64(_B_IN1), st.regs[1] == bv64(_B_OUT)),
    postcond=_dh_post,
))

# ----------------------------------------------------------------------------
# 5. mako_rlpx_clone_keccak
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_rlpx_clone_keccak",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", bv64(_B_OUT), bv64(_KECCAK_CTX_SIZE), writable=True),
        MemRegion("src", bv64(_B_IN1), bv64(_KECCAK_CTX_SIZE), writable=False),
    ]),
    precond=lambda st: z3.And(st.regs[0] == bv64(_B_OUT), st.regs[1] == bv64(_B_IN1)),
    loops=(LoopInvariant(
        label=".Lrlpx_ck_loop",
        invariant=lambda e, st: z3.And(
            st.regs[0] == e.regs[0],
            st.regs[1] == e.regs[1],
            z3.ULE(st.regs[2], bv64(_KECCAK_CTX_SIZE)),
            (st.regs[2] & bv64(7)) == bv64(0),
            st.sp == e.sp,
        ),
        variant=lambda e, st: bv64(_KECCAK_CTX_SIZE) - st.regs[2],
    ),),
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 6. mako_rlpx_copy_bytes
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_rlpx_copy_bytes",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("src", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_OUT),
        st.regs[1] == bv64(_B_IN1),
        z3.ULE(st.regs[2], bv64(0x1000000)),
    ),
    loops=(LoopInvariant(
        label=".Lrlpx_cb_loop",
        invariant=lambda e, st: z3.And(
            st.regs[0] == e.regs[0],
            st.regs[1] == e.regs[1],
            st.regs[2] == e.regs[2],
            z3.ULE(st.regs[3], e.regs[2]),
            st.sp == e.sp,
        ),
        variant=lambda e, st: e.regs[2] - st.regs[3],
    ),),
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 7. mako_rlpx_zero_pad
# ----------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_rlpx_zero_pad",
    setup=lambda st: st.regions.append(
        MemRegion("dst", bv64(_B_OUT), bv64(0x2000000), writable=True)
    ),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_OUT),
        z3.ULE(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[2], bv64(0x1000000)),
    ),
    loops=(LoopInvariant(
        label=".Lrlpx_zp_loop",
        invariant=lambda e, st: z3.And(
            st.regs[0] == e.regs[0],
            st.regs[2] == e.regs[2],
            z3.ULE(e.regs[1], st.regs[1]),
            z3.ULE(st.regs[1], e.regs[2]),
            st.sp == e.sp,
        ),
        variant=lambda e, st: e.regs[2] - st.regs[1],
    ),),
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 8. mako_rlpx_set_snappy
# ----------------------------------------------------------------------------
def _snappy_post(e, r):
    old = load_le(e.mem, e.regs[0] + bv64(_FLAGS_OFF), 8)
    new = load_le(r.mem, e.regs[0] + bv64(_FLAGS_OFF), 8)
    expected = z3.If(
        e.regs[1] != bv64(0),
        old | bv64(_FLAG_SNAPPY),
        old & ~bv64(_FLAG_SNAPPY),
    )
    return new == expected


register_spec(ProofSpec(
    name="mako_rlpx_set_snappy",
    setup=lambda st: st.regions.append(
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True)
    ),
    precond=lambda st: st.regs[0] == bv64(_B_ST),
    postcond=_snappy_post,
))

# ----------------------------------------------------------------------------
# 9. mako_rlpx_wipe
# ----------------------------------------------------------------------------
def _wipe_call(st, target, obs):
    assert target == "mako_sha256_zero_bytes", f"unexpected call {target}"
    obs.append(("wipe_ptr", _guard(st, st.regs[0] == bv64(_B_ST))))
    obs.append(("wipe_len", _guard(st, st.regs[1] == bv64(_STATE_SIZE))))
    clobber_caller_saved(st, "wipe")


register_spec(ProofSpec(
    name="mako_rlpx_wipe",
    setup=lambda st: st.regions.append(
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True)
    ),
    precond=lambda st: st.regs[0] == bv64(_B_ST),
    call_handler=_wipe_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 10. mako_rlpx_derive_secrets
# ----------------------------------------------------------------------------
def _derive_call(st, target, obs):
    if target == "mako_keccak256":
        _check_in_region(st, obs, "k256_out", st.regs[0], bv64(32), need_write=True)
        _check_in_region(st, obs, "k256_in", st.regs[1], st.regs[2], need_write=False)
        obs.append(("k256_len64", _guard(st, st.regs[2] == bv64(64))))
        _write_fresh_qwords(st, st.regs[0], 4, "k256")
        clobber_caller_saved(st, "k256")
    elif target == "mako_sha256_zero_bytes":
        _check_in_region(st, obs, "zero_buf", st.regs[0], st.regs[1], need_write=True)
        obs.append(("zero_128", _guard(st, st.regs[1] == bv64(128))))
        clobber_caller_saved(st, "zero")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_derive_secrets",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("out", bv64(_B_OUT), bv64(_SEC_SIZE), writable=True),
        MemRegion("ecdhe", bv64(_B_IN1), bv64(32), writable=False),
        MemRegion("inonce", bv64(_B_IN2), bv64(32), writable=False),
        MemRegion("rnonce", bv64(_B_IN3), bv64(32), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_OUT),
        st.regs[1] == bv64(_B_IN1),
        st.regs[2] == bv64(_B_IN2),
        st.regs[3] == bv64(_B_IN3),
    ),
    call_handler=_derive_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 11. mako_rlpx_seed_mac
# ----------------------------------------------------------------------------
def _seed_mac_call(st, target, obs):
    if target == "mako_xor_bytes":
        _check_in_region(st, obs, "xor_dst", st.regs[0], bv64(32), need_write=True)
        _check_in_region(st, obs, "xor_a", st.regs[1], bv64(32), need_write=False)
        _check_in_region(st, obs, "xor_b", st.regs[2], bv64(32), need_write=False)
        obs.append(("xor_n32", _guard(st, st.regs[3] == bv64(32))))
        _write_fresh_qwords(st, st.regs[0], 4, "xor")
        clobber_caller_saved(st, "xor")
    elif target == "mako_keccak_init":
        obs.append(("kinit_ctx", _guard(st, st.regs[0] == bv64(_B_ST))))
        clobber_caller_saved(st, "kinit")
    elif target == "mako_keccak_update":
        obs.append(("kupd_ctx", _guard(st, st.regs[0] == bv64(_B_ST))))
        _check_in_region(st, obs, "kupd_in", st.regs[1], st.regs[2], need_write=False)
        clobber_caller_saved(st, "kupd")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_seed_mac",
    setup=lambda st: st.regions.extend([
        MemRegion("mac", bv64(_B_ST), bv64(_KECCAK_CTX_SIZE), writable=True),
        MemRegion("mkey", bv64(_B_SEC), bv64(32), writable=False),
        MemRegion("nonce", bv64(_B_IN1), bv64(32), writable=False),
        MemRegion("raw", bv64(_B_RAW1), bv64(65536), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_SEC),
        st.regs[2] == bv64(_B_IN1),
        st.regs[3] == bv64(_B_RAW1),
        z3.ULE(st.regs[4], bv64(65536)),
    ),
    call_handler=_seed_mac_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 12. mako_rlpx_init_keys
# ----------------------------------------------------------------------------
def _init_keys_call(st, target, obs):
    if target == "mako_aes256_expand_key":
        _check_in_region(st, obs, "rk_out", st.regs[0], bv64(240), need_write=True)
        _check_in_region(st, obs, "key_in", st.regs[1], bv64(32), need_write=False)
        clobber_caller_saved(st, "exp")
    elif target == "mako_keccak_init":
        _check_in_region(st, obs, "kinit", st.regs[0], bv64(_KECCAK_CTX_SIZE), need_write=True)
        clobber_caller_saved(st, "kinit")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_init_keys",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("sec", bv64(_B_SEC), bv64(_SEC_SIZE), writable=False),
    ]),
    precond=lambda st: z3.And(st.regs[0] == bv64(_B_ST), st.regs[1] == bv64(_B_SEC)),
    call_handler=_init_keys_call,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_EG_CTR_OFF), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_EG_CTR_OFF + 8), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_IN_CTR_OFF), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_IN_CTR_OFF + 8), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_FLAGS_OFF), 8)
        == z3.If(e.regs[2] != bv64(0), bv64(_FLAG_INIT), bv64(0)),
        load_le(r.mem, e.regs[0] + bv64(_RESERVED_OFF), 8) == bv64(0),
    ),
))

# ----------------------------------------------------------------------------
# 13. mako_rlpx_seed_macs
# ----------------------------------------------------------------------------
def _seed_macs_call(st, target, obs):
    assert target == "mako_rlpx_seed_mac", f"unexpected call {target}"
    _check_in_region(st, obs, "sm_ctx", st.regs[0], bv64(_KECCAK_CTX_SIZE), need_write=True)
    obs.append(("sm_sec", _guard(st, st.regs[1] == bv64(_B_SEC))))
    _check_in_region(st, obs, "sm_nonce", st.regs[2], bv64(32), need_write=False)
    _check_in_region(st, obs, "sm_raw", st.regs[3], st.regs[4], need_write=False)
    clobber_caller_saved(st, "sm")


register_spec(ProofSpec(
    name="mako_rlpx_seed_macs",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("msec", bv64(_B_SEC), bv64(32), writable=False),
        MemRegion("inonce", bv64(_B_IN1), bv64(32), writable=False),
        MemRegion("rnonce", bv64(_B_IN2), bv64(32), writable=False),
        MemRegion("auth", bv64(_B_RAW1), bv64(65536), writable=False),
        MemRegion("ack", bv64(_B_RAW2), bv64(65536), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_SEC),
        st.regs[2] == bv64(_B_IN1),
        st.regs[3] == bv64(_B_IN2),
        st.regs[4] == bv64(_B_RAW1),
        z3.ULE(st.regs[5], bv64(65536)),
        st.regs[6] == bv64(_B_RAW2),
        z3.ULE(st.regs[7], bv64(65536)),
    ),
    call_handler=_seed_macs_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 14. mako_rlpx_mac_digest
# ----------------------------------------------------------------------------
def _mac_digest_call(st, target, obs):
    if target == "mako_rlpx_clone_keccak":
        _check_in_region(st, obs, "ck_dst", st.regs[0], bv64(_KECCAK_CTX_SIZE), need_write=True)
        obs.append(("ck_src", _guard(st, st.regs[1] == bv64(_B_ST))))
        clobber_caller_saved(st, "ck")
    elif target == "mako_keccak_final":
        _check_in_region(st, obs, "kf_ctx", st.regs[0], bv64(_KECCAK_CTX_SIZE), need_write=True)
        _check_in_region(st, obs, "kf_out", st.regs[1], bv64(32), need_write=True)
        _write_fresh_qwords(st, st.regs[1], 4, "kf")
        clobber_caller_saved(st, "kf")
    elif target == "mako_sha256_zero_bytes":
        _check_in_region(st, obs, "zb_ptr", st.regs[0], st.regs[1], need_write=True)
        obs.append(("zb_240", _guard(st, st.regs[1] == bv64(240))))
        clobber_caller_saved(st, "zb")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_mac_digest",
    stack_limit=512,
    setup=lambda st: st.regions.extend([
        MemRegion("tag16", bv64(_B_OUT), bv64(16), writable=True),
        MemRegion("mac", bv64(_B_ST), bv64(_KECCAK_CTX_SIZE), writable=False),
    ]),
    precond=lambda st: z3.And(st.regs[0] == bv64(_B_OUT), st.regs[1] == bv64(_B_ST)),
    call_handler=_mac_digest_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 15. mako_rlpx_mac_update_header
# ----------------------------------------------------------------------------
def _mac_upd_hdr_call(st, target, obs):
    if target == "mako_rlpx_mac_digest":
        _check_in_region(st, obs, "md_tag", st.regs[0], bv64(16), need_write=True)
        obs.append(("md_ctx", _guard(st, st.regs[1] == bv64(_B_ST))))
        _write_fresh_qwords(st, st.regs[0], 2, "md")
        clobber_caller_saved(st, "md")
    elif target == "mako_aes256_encrypt_block":
        _check_in_region(st, obs, "aes_out", st.regs[0], bv64(16), need_write=True)
        obs.append(("aes_rk", _guard(st, st.regs[1] == bv64(_B_SEC))))
        _check_in_region(st, obs, "aes_in", st.regs[2], bv64(16), need_write=False)
        _write_fresh_qwords(st, st.regs[0], 2, "aes")
        clobber_caller_saved(st, "aes")
    elif target == "mako_keccak_update":
        obs.append(("ku_ctx", _guard(st, st.regs[0] == bv64(_B_ST))))
        _check_in_region(st, obs, "ku_in", st.regs[1], bv64(16), need_write=False)
        obs.append(("ku_16", _guard(st, st.regs[2] == bv64(16))))
        clobber_caller_saved(st, "ku")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_mac_update_header",
    setup=lambda st: st.regions.extend([
        MemRegion("tag16", bv64(_B_OUT), bv64(16), writable=True),
        MemRegion("mac", bv64(_B_ST), bv64(_KECCAK_CTX_SIZE), writable=True),
        MemRegion("mac_rk", bv64(_B_SEC), bv64(240), writable=False),
        MemRegion("hdr_ct", bv64(_B_IN1), bv64(16), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_OUT),
        st.regs[1] == bv64(_B_ST),
        st.regs[2] == bv64(_B_SEC),
        st.regs[3] == bv64(_B_IN1),
    ),
    call_handler=_mac_upd_hdr_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 16. mako_rlpx_mac_update_frame
# ----------------------------------------------------------------------------
def _mac_upd_frm_call(st, target, obs):
    if target == "mako_keccak_update":
        obs.append(("ku_ctx", _guard(st, st.regs[0] == bv64(_B_ST))))
        _check_in_region(st, obs, "ku_in", st.regs[1], st.regs[2], need_write=False)
        clobber_caller_saved(st, "ku")
    elif target == "mako_rlpx_mac_digest":
        _check_in_region(st, obs, "md_tag", st.regs[0], bv64(16), need_write=True)
        obs.append(("md_ctx", _guard(st, st.regs[1] == bv64(_B_ST))))
        _write_fresh_qwords(st, st.regs[0], 2, "md")
        clobber_caller_saved(st, "md")
    elif target == "mako_aes256_encrypt_block":
        _check_in_region(st, obs, "aes_out", st.regs[0], bv64(16), need_write=True)
        obs.append(("aes_rk", _guard(st, st.regs[1] == bv64(_B_SEC))))
        _check_in_region(st, obs, "aes_in", st.regs[2], bv64(16), need_write=False)
        _write_fresh_qwords(st, st.regs[0], 2, "aes")
        clobber_caller_saved(st, "aes")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_mac_update_frame",
    setup=lambda st: st.regions.extend([
        MemRegion("tag16", bv64(_B_OUT), bv64(16), writable=True),
        MemRegion("mac", bv64(_B_ST), bv64(_KECCAK_CTX_SIZE), writable=True),
        MemRegion("mac_rk", bv64(_B_SEC), bv64(240), writable=False),
        MemRegion("fct", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST) - bv64(_B_ST) + bv64(_B_OUT),
        st.regs[1] == bv64(_B_ST),
        st.regs[2] == bv64(_B_SEC),
        st.regs[3] == bv64(_B_IN1),
        z3.ULE(st.regs[4], bv64(0x1000000)),
    ),
    call_handler=_mac_upd_frm_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 17. mako_rlpx_seal_header
# ----------------------------------------------------------------------------
def _seal_hdr_call(st, target, obs):
    if target == "mako_rlpx_encode_header":
        _check_in_region(st, obs, "eh_out", st.regs[0], bv64(16), need_write=True)
        sz = st.regs[1]
        rc = z3.If(z3.Or(sz == bv64(0), z3.UGE(sz, bv64(_FRAME_LIMIT))),
                   bv64(_ERR_INVALID), bv64(_OK))
        _write_fresh_qwords(st, st.regs[0], 2, "eh")
        clobber_caller_saved(st, "eh")
        st.regs[0] = rc
    elif target == "mako_aes_ctr_blocks":
        obs.append(("ctr_out", _guard(st, st.regs[0] == bv64(_B_OUT))))
        _check_in_region(st, obs, "ctr_in", st.regs[1], bv64(16), need_write=False)
        obs.append(("ctr_len", _guard(st, st.regs[2] == bv64(16))))
        obs.append(("ctr_rk", _guard(st, st.regs[3] == bv64(_B_ST + _AES_RK_OFF))))
        obs.append(("ctr_256", _guard(st, st.regs[4] == bv64(1))))
        obs.append(("ctr_iv", _guard(st, st.regs[5] == bv64(_B_ST + _EG_CTR_OFF))))
        clobber_caller_saved(st, "ctr")
    elif target == "mako_rlpx_mac_update_header":
        obs.append(("mh_tag", _guard(st, st.regs[0] == bv64(_B_OUT + 16))))
        obs.append(("mh_ctx", _guard(st, st.regs[1] == bv64(_B_ST + _EG_MAC_OFF))))
        obs.append(("mh_rk", _guard(st, st.regs[2] == bv64(_B_ST + _MAC_RK_OFF))))
        obs.append(("mh_ct", _guard(st, st.regs[3] == bv64(_B_OUT))))
        clobber_caller_saved(st, "mh")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_seal_header",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("hdr_wire", bv64(_B_OUT), bv64(32), writable=True),
    ]),
    precond=lambda st: z3.And(st.regs[0] == bv64(_B_ST), st.regs[1] == bv64(_B_OUT)),
    call_handler=_seal_hdr_call,
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.Or(e.regs[2] == bv64(0), z3.UGE(e.regs[2], bv64(_FRAME_LIMIT))),
        bv64(_ERR_INVALID),
        bv64(_OK),
    ),
))

# ----------------------------------------------------------------------------
# 18. mako_rlpx_seal_body
# ----------------------------------------------------------------------------
def _seal_body_call(st, target, obs):
    if target == "mako_rlpx_copy_bytes":
        _check_in_region(st, obs, "cb_dst", st.regs[0], st.regs[2], need_write=True)
        _check_in_region(st, obs, "cb_src", st.regs[1], st.regs[2], need_write=False)
        clobber_caller_saved(st, "cb")
    elif target == "mako_rlpx_zero_pad":
        _check_in_region(st, obs, "zp_dst", st.regs[0], st.regs[2], need_write=True)
        obs.append(("zp_ord", _guard(st, z3.ULE(st.regs[1], st.regs[2]))))
        clobber_caller_saved(st, "zp")
    elif target == "mako_aes_ctr_blocks":
        _check_in_region(st, obs, "ctr_out", st.regs[0], st.regs[2], need_write=True)
        _check_in_region(st, obs, "ctr_in", st.regs[1], st.regs[2], need_write=False)
        obs.append(("ctr_rk", _guard(st, st.regs[3] == bv64(_B_ST + _AES_RK_OFF))))
        obs.append(("ctr_256", _guard(st, st.regs[4] == bv64(1))))
        obs.append(("ctr_iv", _guard(st, st.regs[5] == bv64(_B_ST + _EG_CTR_OFF))))
        clobber_caller_saved(st, "ctr")
    elif target == "mako_rlpx_mac_update_frame":
        _check_in_region(st, obs, "mf_tag", st.regs[0], bv64(16), need_write=True)
        obs.append(("mf_ctx", _guard(st, st.regs[1] == bv64(_B_ST + _EG_MAC_OFF))))
        obs.append(("mf_rk", _guard(st, st.regs[2] == bv64(_B_ST + _MAC_RK_OFF))))
        _check_in_region(st, obs, "mf_ct", st.regs[3], st.regs[4], need_write=False)
        clobber_caller_saved(st, "mf")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_seal_body",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("body_wire", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("payload", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_OUT),
        st.regs[2] == bv64(_B_IN1),
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], st.regs[4]),
        z3.ULE(st.regs[4], bv64(0x1000000)),
    ),
    call_handler=_seal_body_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 19. mako_rlpx_seal_frame
# ----------------------------------------------------------------------------
def _seal_frame_call(st, target, obs):
    if target == "mako_rlpx_padded_len":
        n = st.regs[0]
        clobber_caller_saved(st, "pl")
        st.regs[0] = _padded_expr(n)
    elif target == "mako_rlpx_seal_header":
        obs.append(("sh_st", _guard(st, st.regs[0] == bv64(_B_ST))))
        obs.append(("sh_out", _guard(st, st.regs[1] == bv64(_B_OUT))))
        sz = st.regs[2]
        obs.append(("sh_sz", _guard(st, z3.And(z3.UGE(sz, bv64(1)), z3.ULE(sz, bv64(_MAX_FRAME))))))
        clobber_caller_saved(st, "sh")
        st.regs[0] = bv64(_OK)
    elif target == "mako_rlpx_seal_body":
        obs.append(("sb_st", _guard(st, st.regs[0] == bv64(_B_ST))))
        obs.append(("sb_out", _guard(st, st.regs[1] == bv64(_B_OUT + _HDR_WIRE_LEN))))
        obs.append(("sb_pay", _guard(st, st.regs[2] == bv64(_B_IN1))))
        obs.append(("sb_ord", _guard(st, z3.And(
            z3.UGE(st.regs[3], bv64(1)),
            z3.ULE(st.regs[3], st.regs[4]),
            z3.ULE(st.regs[4], bv64(0x1000000)),
        ))))
        clobber_caller_saved(st, "sb")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_seal_frame",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("out", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("pay", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_OUT),
        z3.ULE(st.regs[2], bv64(0x2000000)),
        st.regs[3] == bv64(_B_IN1),
    ),
    call_handler=_seal_frame_call,
    postcond=lambda e, r: z3.If(
        z3.Or(e.regs[4] == bv64(0), z3.UGE(e.regs[4], bv64(_FRAME_LIMIT))),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.If(
            z3.ULT(e.regs[2], _wire_expr(e.regs[4])),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == _wire_expr(e.regs[4]),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 20. mako_rlpx_open_header
# ----------------------------------------------------------------------------
def _open_hdr_call(st, target, obs):
    if target == "mako_rlpx_mac_update_header":
        _check_in_region(st, obs, "mh_tag", st.regs[0], bv64(16), need_write=True)
        obs.append(("mh_ctx", _guard(st, st.regs[1] == bv64(_B_ST + _IN_MAC_OFF))))
        obs.append(("mh_rk", _guard(st, st.regs[2] == bv64(_B_ST + _MAC_RK_OFF))))
        obs.append(("mh_ct", _guard(st, st.regs[3] == bv64(_B_IN1))))
        _write_fresh_qwords(st, st.regs[0], 2, "mh")
        clobber_caller_saved(st, "mh")
    elif target == "mako_ct_eq16":
        _check_in_region(st, obs, "eq_a", st.regs[0], bv64(16), need_write=False)
        obs.append(("eq_b", _guard(st, st.regs[1] == bv64(_B_IN1 + 16))))
        eq = z3.BitVec(f"hdr_mac_ok_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        clobber_caller_saved(st, "eq")
        st.regs[0] = eq
    elif target == "mako_aes_ctr_blocks":
        _check_in_region(st, obs, "ctr_out", st.regs[0], bv64(16), need_write=True)
        obs.append(("ctr_in", _guard(st, st.regs[1] == bv64(_B_IN1))))
        obs.append(("ctr_16", _guard(st, st.regs[2] == bv64(16))))
        obs.append(("ctr_rk", _guard(st, st.regs[3] == bv64(_B_ST + _AES_RK_OFF))))
        obs.append(("ctr_256", _guard(st, st.regs[4] == bv64(1))))
        obs.append(("ctr_iv", _guard(st, st.regs[5] == bv64(_B_ST + _IN_CTR_OFF))))
        _write_fresh_qwords(st, st.regs[0], 2, "hpt")
        clobber_caller_saved(st, "ctr")
    elif target == "mako_rlpx_decode_header":
        _check_in_region(st, obs, "dh_in", st.regs[0], bv64(16), need_write=False)
        _check_in_region(st, obs, "dh_out", st.regs[1], bv64(8), need_write=True)
        rc = z3.BitVec(f"dh_rc_{len(st.path_conds)}", 64)
        sz = z3.BitVec(f"dh_sz_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(
            rc == bv64(_OK), rc == bv64(_ERR_RLP_SYNTAX), rc == bv64(_ERR_INVALID)
        ))
        st.path_conds.append(z3.Implies(
            rc == bv64(_OK),
            z3.And(z3.UGE(sz, bv64(1)), z3.ULE(sz, bv64(_MAX_FRAME))),
        ))
        st.mem = store_le(st.mem, st.regs[1], sz, 8)
        clobber_caller_saved(st, "dh")
        st.regs[0] = rc
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_open_header",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("hdr_wire", bv64(_B_IN1), bv64(32), writable=False),
        MemRegion("out_sz", bv64(_B_OUT), bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_IN1),
        st.regs[2] == bv64(_B_OUT),
    ),
    call_handler=_open_hdr_call,
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_CRYPTO),
            r.regs[0] == bv64(_ERR_RLP_SYNTAX),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(
                z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(1)),
                z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(_MAX_FRAME)),
            ),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 21. mako_rlpx_decrypt_body
# ----------------------------------------------------------------------------
def _dec_body_call(st, target, obs):
    if target == "mako_aes_ctr_blocks":
        _check_in_region(st, obs, "db_out", st.regs[0], st.regs[2], need_write=True)
        _check_in_region(st, obs, "db_in", st.regs[1], st.regs[2], need_write=False)
        obs.append(("db_rk", _guard(st, st.regs[3] == bv64(_B_ST + _AES_RK_OFF))))
        obs.append(("db_256", _guard(st, st.regs[4] == bv64(1))))
        obs.append(("db_iv", _guard(st, st.regs[5] == bv64(_B_ST + _IN_CTR_OFF))))
        clobber_caller_saved(st, "ctr")
    elif target == "mako_rlpx_copy_bytes":
        _check_in_region(st, obs, "db_cdst", st.regs[0], st.regs[2], need_write=True)
        _check_in_region(st, obs, "db_csrc", st.regs[1], st.regs[2], need_write=False)
        obs.append(("db_rem", _guard(st, z3.And(
            z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(15)),
        ))))
        clobber_caller_saved(st, "cb")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_decrypt_body",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("out", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("body_ct", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_OUT),
        st.regs[2] == bv64(_B_IN1),
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(_MAX_FRAME)),
    ),
    call_handler=_dec_body_call,
    postcond=lambda e, r: z3.BoolVal(True),
))

# ----------------------------------------------------------------------------
# 22. mako_rlpx_open_body
# ----------------------------------------------------------------------------
def _open_body_call(st, target, obs):
    if target == "mako_rlpx_padded_len":
        n = st.regs[0]
        clobber_caller_saved(st, "pl")
        st.regs[0] = _padded_expr(n)
    elif target == "mako_rlpx_mac_update_frame":
        _check_in_region(st, obs, "mf_tag", st.regs[0], bv64(16), need_write=True)
        obs.append(("mf_ctx", _guard(st, st.regs[1] == bv64(_B_ST + _IN_MAC_OFF))))
        obs.append(("mf_rk", _guard(st, st.regs[2] == bv64(_B_ST + _MAC_RK_OFF))))
        _check_in_region(st, obs, "mf_ct", st.regs[3], st.regs[4], need_write=False)
        _write_fresh_qwords(st, st.regs[0], 2, "mf")
        clobber_caller_saved(st, "mf")
    elif target == "mako_ct_eq16":
        _check_in_region(st, obs, "eq_a", st.regs[0], bv64(16), need_write=False)
        _check_in_region(st, obs, "eq_b", st.regs[1], bv64(16), need_write=False)
        eq = z3.BitVec(f"body_mac_ok_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        clobber_caller_saved(st, "eq")
        st.regs[0] = eq
    elif target == "mako_rlpx_decrypt_body":
        obs.append(("db_st", _guard(st, st.regs[0] == bv64(_B_ST))))
        obs.append(("db_out", _guard(st, st.regs[1] == bv64(_B_OUT))))
        obs.append(("db_in", _guard(st, st.regs[2] == bv64(_B_IN1))))
        obs.append(("db_sz", _guard(st, z3.And(
            z3.UGE(st.regs[3], bv64(1)), z3.ULE(st.regs[3], bv64(_MAX_FRAME))
        ))))
        clobber_caller_saved(st, "db")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_open_body",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("out", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("body_wire", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_OUT),
        z3.ULE(st.regs[2], bv64(0x2000000)),
        st.regs[3] == bv64(_B_IN1),
    ),
    call_handler=_open_body_call,
    postcond=lambda e, r: z3.If(
        z3.Or(e.regs[4] == bv64(0), z3.UGE(e.regs[4], bv64(_FRAME_LIMIT))),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.If(
            z3.ULT(e.regs[2], e.regs[4]),
            r.regs[0] == bv64(_ERR_BOUNDS),
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_CRYPTO)),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 23. mako_rlpx_open_frame
# ----------------------------------------------------------------------------
def _open_frame_call(st, target, obs):
    if target == "mako_rlpx_open_header":
        obs.append(("oh_st", _guard(st, st.regs[0] == bv64(_B_ST))))
        obs.append(("oh_wire", _guard(st, st.regs[1] == bv64(_B_IN1))))
        _check_in_region(st, obs, "oh_sz", st.regs[2], bv64(8), need_write=True)
        rc = z3.BitVec(f"oh_rc_{len(st.path_conds)}", 64)
        sz = z3.BitVec(f"oh_sz_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(
            rc == bv64(_OK), rc == bv64(_ERR_CRYPTO),
            rc == bv64(_ERR_RLP_SYNTAX), rc == bv64(_ERR_INVALID),
        ))
        st.path_conds.append(z3.Implies(
            rc == bv64(_OK),
            z3.And(z3.UGE(sz, bv64(1)), z3.ULE(sz, bv64(_MAX_FRAME))),
        ))
        st.mem = store_le(st.mem, st.regs[2], sz, 8)
        clobber_caller_saved(st, "oh")
        st.regs[0] = rc
    elif target == "mako_rlpx_wire_len":
        n = st.regs[0]
        clobber_caller_saved(st, "wl")
        st.regs[0] = _wire_expr(n)
    elif target == "mako_rlpx_open_body":
        obs.append(("ob_st", _guard(st, st.regs[0] == bv64(_B_ST))))
        obs.append(("ob_out", _guard(st, st.regs[1] == bv64(_B_OUT))))
        obs.append(("ob_wire", _guard(st, st.regs[3] == bv64(_B_IN1 + _HDR_WIRE_LEN))))
        obs.append(("ob_sz", _guard(st, z3.And(
            z3.UGE(st.regs[4], bv64(1)), z3.ULE(st.regs[4], bv64(_MAX_FRAME))
        ))))
        rc = z3.BitVec(f"ob_rc_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(
            rc == bv64(_OK), rc == bv64(_ERR_BOUNDS),
            rc == bv64(_ERR_CRYPTO), rc == bv64(_ERR_INVALID),
        ))
        clobber_caller_saved(st, "ob")
        st.regs[0] = rc
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_open_frame",
    setup=lambda st: st.regions.extend([
        MemRegion("st", bv64(_B_ST), bv64(_STATE_SIZE), writable=True),
        MemRegion("out", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("wire", bv64(_B_IN1), bv64(0x2000000), writable=False),
        MemRegion("out_c", bv64(_B_AUX), bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_ST),
        st.regs[1] == bv64(_B_OUT),
        z3.ULE(st.regs[2], bv64(0x2000000)),
        st.regs[3] == bv64(_B_IN1),
        z3.ULE(st.regs[4], bv64(0x2000000)),
        st.regs[5] == bv64(_B_AUX),
    ),
    call_handler=_open_frame_call,
    postcond=lambda e, r: z3.If(
        z3.ULT(e.regs[4], bv64(_MIN_WIRE_LEN)),
        r.regs[0] == bv64(_ERR_UNDERFLOW),
        z3.Or(
            z3.And(
                z3.UGE(r.regs[0], bv64(1)),
                z3.ULE(r.regs[0], bv64(_MAX_FRAME)),
                load_le(r.mem, e.regs[5], 8) == _wire_expr(r.regs[0]),
                z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[4]),
            ),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_CRYPTO),
            r.regs[0] == bv64(_ERR_RLP_SYNTAX),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 24. mako_rlpx_encode_pkt
# ----------------------------------------------------------------------------
def _enc_pkt_call(st, target, obs):
    if target == "mako_rlp_encode_u64":
        obs.append(("eu_dst", _guard(st, st.regs[0] == bv64(_B_OUT))))
        rc = z3.BitVec(f"eu_rc_{len(st.path_conds)}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(9)), z3.ULE(rc, st.regs[1])),
            rc == bv64(_ERR_BOUNDS),
        ))
        clobber_caller_saved(st, "eu")
        st.regs[0] = rc
    elif target == "mako_rlpx_copy_bytes":
        _check_in_region(st, obs, "ep_dst", st.regs[0], st.regs[2], need_write=True)
        _check_in_region(st, obs, "ep_src", st.regs[1], st.regs[2], need_write=False)
        clobber_caller_saved(st, "cb")
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rlpx_encode_pkt",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", bv64(_B_OUT), bv64(0x2000000), writable=True),
        MemRegion("body", bv64(_B_IN1), bv64(0x2000000), writable=False),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_OUT),
        z3.ULE(st.regs[1], bv64(0x2000000)),
        st.regs[3] == bv64(_B_IN1),
    ),
    call_handler=_enc_pkt_call,
    postcond=lambda e, r: z3.If(
        z3.UGE(e.regs[4], bv64(_FRAME_LIMIT)),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.Or(
            z3.And(
                z3.UGE(r.regs[0], e.regs[4] + bv64(1)),
                z3.ULE(r.regs[0], e.regs[4] + bv64(9)),
                z3.ULE(r.regs[0], bv64(_MAX_FRAME)),
                z3.ULE(r.regs[0], e.regs[1]),
            ),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
    ),
))

# ----------------------------------------------------------------------------
# 25. mako_rlpx_decode_pkt
# ----------------------------------------------------------------------------
def _dec_pkt_call(st, target, obs):
    assert target == "mako_rlp_decode_u64", f"unexpected call {target}"
    _check_in_region(st, obs, "du_val", st.regs[0], bv64(8), need_write=True)
    _check_in_region(st, obs, "du_cur", st.regs[1], bv64(16), need_write=True)
    cur_ptr = load_le(st.mem, st.regs[1] + bv64(0), 8)
    cur_len = load_le(st.mem, st.regs[1] + bv64(8), 8)
    rc = z3.BitVec(f"du_rc_{len(st.path_conds)}", 64)
    val = z3.BitVec(f"du_val_{len(st.path_conds)}", 64)
    used = z3.BitVec(f"du_used_{len(st.path_conds)}", 64)
    st.path_conds.append(z3.Or(
        rc == bv64(_OK), rc == bv64(_ERR_UNDERFLOW),
        rc == bv64(_ERR_RLP_SYNTAX), rc == bv64(_ERR_RLP_CANON),
        rc == bv64(_ERR_OVERFLOW),
    ))
    st.path_conds.append(z3.Implies(
        rc == bv64(_OK),
        z3.And(z3.UGE(used, bv64(1)), z3.ULE(used, cur_len)),
    ))
    st.mem = store_le(st.mem, st.regs[0], val, 8)
    st.mem = store_le(st.mem, st.regs[1] + bv64(0), cur_ptr + used, 8)
    st.mem = store_le(st.mem, st.regs[1] + bv64(8), cur_len - used, 8)
    clobber_caller_saved(st, "du")
    st.regs[0] = rc


register_spec(ProofSpec(
    name="mako_rlpx_decode_pkt",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", bv64(_B_IN1), bv64(0x2000000), writable=False),
        MemRegion("out", bv64(_B_OUT), bv64(_PKT_SIZE), writable=True),
    ]),
    precond=lambda st: z3.And(
        st.regs[0] == bv64(_B_IN1),
        z3.ULE(st.regs[1], bv64(0x2000000)),
        st.regs[2] == bv64(_B_OUT),
    ),
    call_handler=_dec_pkt_call,
    postcond=lambda e, r: z3.If(
        e.regs[1] == bv64(0),
        r.regs[0] == bv64(_ERR_UNDERFLOW),
        z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_UNDERFLOW),
                r.regs[0] == bv64(_ERR_RLP_SYNTAX),
                r.regs[0] == bv64(_ERR_RLP_CANON),
                r.regs[0] == bv64(_ERR_OVERFLOW),
            ),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.ULT(load_le(r.mem, e.regs[2] + bv64(16), 8), e.regs[1]),
                    load_le(r.mem, e.regs[2] + bv64(8), 8)
                    + load_le(r.mem, e.regs[2] + bv64(16), 8)
                    == e.regs[0] + e.regs[1],
                ),
            ),
        ),
    ),
))
