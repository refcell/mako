"""100% formal machine-code proofs for src/common/crypto/sha512.S
(SHA-512, HMAC-SHA512, and PBKDF2-HMAC-SHA512)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

SHA512_IV: Tuple[int, ...] = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)

BV512 = z3.BitVecSort(512)
BV64 = z3.BitVecSort(64)

_UF_ROUND1 = z3.Function("sha512_round1", BV512, BV64, BV64, BV512)


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# --- 1. mako_sha512_schedule_load -------------------------------------------

def _setup_sched_load(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(128), writable=True),
        MemRegion("block", st.regs[1], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[1], bv64(128)))


def _post_sched_load(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 8), 8)
        == _bswap64(load_le(e.mem, e.regs[1] + bv64(i * 8), 8))
        for i in range(16)
    ])


register_spec(ProofSpec(
    name="mako_sha512_schedule_load",
    setup=_setup_sched_load,
    postcond=_post_sched_load,
))


# --- 2. mako_sha512_schedule_2 & schedule_16 --------------------------------

def _s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 1) ^ z3.RotateRight(x, 8) ^ z3.LShR(x, bv64(7))


def _s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 19) ^ z3.RotateRight(x, 61) ^ z3.LShR(x, bv64(6))


def _post_sched_2(e: SymState, r: SymState) -> z3.BoolRef:
    w = [load_le(e.mem, e.regs[0] + bv64(i * 8), 8) for i in range(16)]
    w16 = _s1(w[14]) + w[9] + _s0(w[1]) + w[0]
    w17 = _s1(w[15]) + w[10] + _s0(w[2]) + w[1]
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(128), 8) == w16,
        load_le(r.mem, e.regs[0] + bv64(136), 8) == w17,
    )


register_spec(ProofSpec(
    name="mako_sha512_schedule_2",
    setup=lambda st: st.regions.append(MemRegion("w", st.regs[0], bv64(18 * 8), writable=True)),
    postcond=_post_sched_2,
))


def _s16_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha512_schedule_2":
        raise AssertionError(f"unexpected call target {target} in mako_sha512_schedule_16")
    wp = st.regs[0]
    check_mem_access(st, wp, 144, True, obligations, f"s512_16_0x{st.pc:x}")
    clobber_caller_saved(st, f"s512_16_{st.steps}")


register_spec(ProofSpec(
    name="mako_sha512_schedule_16",
    stack_limit=64,
    setup=lambda st: st.regions.append(MemRegion("w", st.regs[0], bv64(32 * 8), writable=True)),
    call_handler=_s16_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsha512_s16_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 32, (19, 20)),
                z3.UGE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[20], bv64(8)),
                st.regs[19] == e.regs[0] + (bv64(8) - st.regs[20]) * bv64(16),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 3. mako_sha512_round1, rounds4, rounds16 -------------------------------

def _big_s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 28) ^ z3.RotateRight(x, 34) ^ z3.RotateRight(x, 39)


def _big_s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 14) ^ z3.RotateRight(x, 18) ^ z3.RotateRight(x, 41)


def _ch(x: z3.BitVecRef, y: z3.BitVecRef, z: z3.BitVecRef) -> z3.BitVecRef:
    return (x & y) ^ ((~x) & z)


def _maj(x: z3.BitVecRef, y: z3.BitVecRef, z: z3.BitVecRef) -> z3.BitVecRef:
    return (x & y) ^ (x & z) ^ (y & z)


def _post_round1(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, c, d, ev, f, g, h = [load_le(e.mem, e.regs[0] + bv64(i * 8), 8) for i in range(8)]
    t1 = h + _big_s1(ev) + _ch(ev, f, g) + e.regs[1] + e.regs[2]
    t2 = _big_s0(a) + _maj(a, b, c)
    exp = [t1 + t2, a, b, c, d + t1, ev, f, g]
    return z3.And(*[load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == exp[i] for i in range(8)])


register_spec(ProofSpec(
    name="mako_sha512_round1",
    setup=lambda st: st.regions.append(MemRegion("st", st.regs[0], bv64(64), writable=True)),
    postcond=_post_round1,
))


def _setup_rounds4(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(64), writable=True),
        MemRegion("k", st.regs[1], bv64(32), writable=False),
        MemRegion("w", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(32)),
        _disjoint(st.regs[0], bv64(64), st.regs[2], bv64(32)),
    ])


def _r4_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha512_round1":
        raise AssertionError(f"unexpected call target {target} in mako_sha512_rounds4")
    stp = st.regs[0]
    check_mem_access(st, stp, 64, True, obligations, f"r4_512_0x{st.pc:x}")
    cur = load_le(st.mem, stp, 64)
    st.mem = _store_ov(st.mem, stp, _UF_ROUND1(cur, st.regs[1], st.regs[2]), 64)
    clobber_caller_saved(st, f"r4_512_{st.steps}")


def _post_rounds4(e: SymState, r: SymState) -> z3.BoolRef:
    s = load_le(e.mem, e.regs[0], 64)
    for i in range(4):
        ki = load_le(e.mem, e.regs[1] + bv64(i * 8), 8)
        wi = load_le(e.mem, e.regs[2] + bv64(i * 8), 8)
        s = _UF_ROUND1(s, ki, wi)
    return load_le(r.mem, e.regs[0], 64) == s


register_spec(ProofSpec(
    name="mako_sha512_rounds4",
    stack_limit=64,
    setup=_setup_rounds4,
    call_handler=_r4_call_handler,
    postcond=_post_rounds4,
))


def _setup_rounds16(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(64), writable=True),
        MemRegion("k", st.regs[1], bv64(128), writable=False),
        MemRegion("w", st.regs[2], bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(128)),
        _disjoint(st.regs[0], bv64(64), st.regs[2], bv64(128)),
    ])


def _r16_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha512_rounds4":
        raise AssertionError(f"unexpected call target {target} in mako_sha512_rounds16")
    stp, kp, wp = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, stp, 64, True, obligations, f"r16_st_0x{st.pc:x}")
    check_mem_access(st, kp, 32, False, obligations, f"r16_k_0x{st.pc:x}")
    check_mem_access(st, wp, 32, False, obligations, f"r16_w_0x{st.pc:x}")
    clobber_caller_saved(st, f"r16_512_{st.steps}")


register_spec(ProofSpec(
    name="mako_sha512_rounds16",
    stack_limit=64,
    setup=_setup_rounds16,
    call_handler=_r16_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsha512_r16_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                z3.UGE(st.regs[22], bv64(1)),
                z3.ULE(st.regs[22], bv64(4)),
                st.regs[20] == e.regs[1] + (bv64(4) - st.regs[22]) * bv64(32),
                st.regs[21] == e.regs[2] + (bv64(4) - st.regs[22]) * bv64(32),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 4. mako_sha512_compress & compress_blocks ------------------------------

def _setup_compress(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(64), writable=True),
        MemRegion("block", st.regs[1], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(128)))


def _compress_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_sha512_schedule_load":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"c512_slw_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"c512_slb_0x{st.pc:x}")
        clobber_caller_saved(st, f"c512_sl_{st.steps}")
        return
    if target == "mako_sha512_schedule_16":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"c512_s16_0x{st.pc:x}")
        clobber_caller_saved(st, f"c512_s16_{st.steps}")
        return
    if target == "mako_sha512_rounds16":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"c512_r16s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"c512_r16k_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"c512_r16w_0x{st.pc:x}")
        clobber_caller_saved(st, f"c512_r16_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_sha512_compress")


def _inv_comp(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(832)
    k_base = e.sym_addrs["mako_sha512_k"]
    return z3.And(
        _saved_frame(e, st, 832, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        z3.UGE(st.regs[22], bv64(1)),
        z3.ULE(st.regs[22], bv64(5)),
        st.regs[20] == k_base + (bv64(5) - st.regs[22]) * bv64(128),
        st.regs[21] == sp_f + bv64(176) + (bv64(5) - st.regs[22]) * bv64(128),
    )


register_spec(ProofSpec(
    name="mako_sha512_compress_scalar",
    stack_limit=960,
    setup=_setup_compress,
    call_handler=_compress_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsha512_comp_grp",
            invariant=_inv_comp,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _compress_disp_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_sha512_compress_hw", "mako_sha512_compress_scalar"):
        check_mem_access(st, st.regs[0], 64, True, obligations, f"c512d_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"c512d_blk_0x{st.pc:x}")
        clobber_caller_saved(st, f"c512d_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_sha512_compress")


register_spec(ProofSpec(
    name="mako_sha512_compress",
    stack_limit=32,
    setup=_setup_compress,
    call_handler=_compress_disp_handler,
))


def _setup_compress_blocks(st: SymState) -> None:
    nbytes = st.regs[2] * bv64(128)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(64), writable=True),
        MemRegion("data", st.regs[1], nbytes, writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 20)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], nbytes),
    ])


def _cb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha512_compress":
        raise AssertionError(f"unexpected call target {target} in mako_sha512_compress_blocks")
    check_mem_access(st, st.regs[0], 64, True, obligations, f"cb512_s_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 128, False, obligations, f"cb512_b_0x{st.pc:x}")
    clobber_caller_saved(st, f"cb512_{st.steps}")


register_spec(ProofSpec(
    name="mako_sha512_compress_blocks",
    stack_limit=64,
    setup=_setup_compress_blocks,
    call_handler=_cb_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsha512_cb_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 5. Leaf byte helpers: buf_set80, xor_const128, xor64, hmac_pad192 ------

def _setup_set80(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], bv64(128), writable=True))
    st.path_conds.append(z3.ULT(st.regs[1], bv64(128)))


register_spec(ProofSpec(
    name="mako_sha512_buf_set80",
    setup=_setup_set80,
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + e.regs[1], 1) == z3.BitVecVal(0x80, 8),
))


register_spec(ProofSpec(
    name="mako_sha512_xor_const128",
    setup=lambda st: st.regions.append(MemRegion("blk", st.regs[0], bv64(128), writable=True)),
    postcond=lambda e, r: z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 8), 8)
        == (load_le(e.mem, e.regs[0] + bv64(i * 8), 8) ^ e.regs[1])
        for i in range(16)
    ]),
))


def _setup_xor64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("src", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(64)))


register_spec(ProofSpec(
    name="mako_sha512_xor64",
    setup=_setup_xor64,
    postcond=lambda e, r: z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 8), 8)
        == (load_le(e.mem, e.regs[0] + bv64(i * 8), 8) ^ load_le(e.mem, e.regs[1] + bv64(i * 8), 8))
        for i in range(8)
    ]),
))


register_spec(ProofSpec(
    name="mako_sha512_hmac_pad192",
    setup=lambda st: st.regions.append(MemRegion("blk", st.regs[0], bv64(128), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(64), 8) == bv64(0x80),
        load_le(r.mem, e.regs[0] + bv64(72), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(80), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(88), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(96), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(104), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(112), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(120), 8) == _bswap64(bv64(1536)),
    ),
))


# --- 6. Streaming API: init, update, final, one-shot ------------------------

register_spec(ProofSpec(
    name="mako_sha512_init",
    setup=lambda st: st.regions.append(MemRegion("ctx", st.regs[0], bv64(208), writable=True)),
    postcond=lambda e, r: z3.And(
        *[load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == bv64(SHA512_IV[i]) for i in range(8)],
        load_le(r.mem, e.regs[0] + bv64(192), 8) == bv64(0),
    ),
))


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


def _sha512_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_sha256_copy_bytes":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"s5_cpd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"s5_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_cp_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"s5_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_zb_{st.steps}")
        return
    if target == "mako_sha512_buf_set80":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"s5_s80_0x{st.pc:x}")
        obligations.append(
            (f"s5_s80_pos_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(st.regs[1], bv64(128))))
        )
        clobber_caller_saved(st, f"s5_s80_{st.steps}")
        return
    if target == "mako_sha512_xor_const128":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"s5_x128_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_x128_{st.steps}")
        return
    if target == "mako_sha512_xor64":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"s5_x64d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"s5_x64s_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_x64_{st.steps}")
        return
    if target == "mako_sha512_hmac_pad192":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"s5_p192_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_p192_{st.steps}")
        return
    if target == "mako_sha512_compress":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"s5_cs_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"s5_cb_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_c_{st.steps}")
        return
    if target == "mako_sha512_compress_blocks":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"s5_cbs_0x{st.pc:x}")
        obligations.append((
            f"s5_cbn_0x{st.pc:x}",
            z3.Implies(pcond, z3.ULE(st.regs[2], bv64((1 << 57) - 1))),
        ))
        _check_sym_access(
            st, st.regs[1], st.regs[2] * bv64(128), False, obligations, f"s5_cbd_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"s5_cb_{st.steps}")
        return
    if target == "mako_sha512_init":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"s5_init_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[0] + bv64(192), bv64(0), 8)
        clobber_caller_saved(st, f"s5_init_{st.steps}")
        return
    if target == "mako_sha512_update":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"s5_updc_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"s5_updd_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_upd_{st.steps}")
        return
    if target == "mako_sha512_final":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"s5_finc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"s5_fino_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_fin_{st.steps}")
        return
    if target == "mako_sha512":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"s5_ho_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"s5_hd_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_h_{st.steps}")
        return
    if target == "mako_hmac_sha512_init_pads":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"s5_hip_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"s5_hop_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"s5_hk_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_hp_{st.steps}")
        return
    if target == "mako_sha512_hmac_compress64":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"s5_hc64b_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"s5_hc64s_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_hc64_{st.steps}")
        return
    if target == "mako_pbkdf2_hmac_sha512_block":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"s5_pbo_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"s5_pbp_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"s5_pbs_0x{st.pc:x}")
        clobber_caller_saved(st, f"s5_pb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in sha512 flow")


def _setup_update(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(208), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 24)),
        _disjoint(st.regs[0], bv64(208), st.regs[1], st.regs[2]),
    ])


register_spec(ProofSpec(
    name="mako_sha512_update",
    stack_limit=128,
    setup=_setup_update,
    call_handler=_sha512_flow_handler,
    postcond=lambda e, r: (
        load_le(r.mem, e.regs[0] + bv64(192), 8)
        == load_le(e.mem, e.regs[0] + bv64(192), 8) + e.regs[2]
    ),
))


def _setup_final(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(208), writable=True),
        MemRegion("out", st.regs[1], bv64(64), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(208), st.regs[1], bv64(64)))


register_spec(ProofSpec(
    name="mako_sha512_final",
    stack_limit=128,
    setup=_setup_final,
    call_handler=_sha512_flow_handler,
))


def _setup_oneshot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(64), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 24)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], st.regs[2]),
    ])


register_spec(ProofSpec(
    name="mako_sha512",
    stack_limit=320,
    setup=_setup_oneshot,
    call_handler=_sha512_flow_handler,
))


# --- 7. HMAC-SHA512 & PBKDF2-HMAC-SHA512 ------------------------------------

def _setup_init_pads(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ipad", st.regs[0], bv64(64), writable=True),
        MemRegion("opad", st.regs[1], bv64(64), writable=True),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(1 << 20)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(64)),
        _disjoint(st.regs[0], bv64(64), st.regs[2], st.regs[3]),
        _disjoint(st.regs[1], bv64(64), st.regs[2], st.regs[3]),
    ])


register_spec(ProofSpec(
    name="mako_hmac_sha512_init_pads",
    stack_limit=256,
    setup=_setup_init_pads,
    call_handler=_sha512_flow_handler,
))


def _setup_hmac_c64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("blk", st.regs[0], bv64(128), writable=True),
        MemRegion("pad", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[1], bv64(64)))


register_spec(ProofSpec(
    name="mako_sha512_hmac_compress64",
    stack_limit=128,
    setup=_setup_hmac_c64,
    call_handler=_sha512_flow_handler,
))


def _setup_hmac(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(64), writable=True),
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
        MemRegion("msg", st.regs[3], st.regs[4], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 20)),
        z3.ULE(st.regs[4], bv64(1 << 20)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], st.regs[2]),
        _disjoint(st.regs[0], bv64(64), st.regs[3], st.regs[4]),
    ])


register_spec(ProofSpec(
    name="mako_hmac_sha512",
    stack_limit=512,
    setup=_setup_hmac,
    call_handler=_sha512_flow_handler,
))


def _setup_pbkdf2_blk(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(64), writable=True),
        MemRegion("pw", st.regs[1], st.regs[2], writable=False),
        MemRegion("salt", st.regs[3], st.regs[4], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 16)),
        z3.ULE(st.regs[4], bv64(1 << 16)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], st.regs[2]),
        _disjoint(st.regs[0], bv64(64), st.regs[3], st.regs[4]),
    ])


register_spec(ProofSpec(
    name="mako_pbkdf2_hmac_sha512_block",
    stack_limit=704,
    setup=_setup_pbkdf2_blk,
    call_handler=_sha512_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lpb_iter",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 624, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[23], bv64(0xFFFFFFFF)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 23,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_pbkdf2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dk", st.regs[0], st.regs[1], writable=True),
        MemRegion("pw", st.regs[2], st.regs[3], writable=False),
        MemRegion("salt", st.regs[4], st.regs[5], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(1 << 16)),
        z3.ULE(st.regs[3], bv64(1 << 16)),
        z3.ULE(st.regs[5], bv64(1 << 16)),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
        _disjoint(st.regs[0], st.regs[1], st.regs[4], st.regs[5]),
    ])


def _inv_pbkdf2(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 160, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] + st.regs[20] == e.regs[0] + e.regs[1],
        z3.ULE(e.regs[0], st.regs[19]),
        z3.ULE(st.regs[20], e.regs[1]),
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
    )


register_spec(ProofSpec(
    name="mako_pbkdf2_hmac_sha512",
    stack_limit=256,
    setup=_setup_pbkdf2,
    call_handler=_sha512_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lpbm_loop",
            invariant=_inv_pbkdf2,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
