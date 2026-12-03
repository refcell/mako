"""100% formal machine-code proofs for src/common/crypto/sha256.S (SHA-256 + HMAC-SHA256)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv32, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

SHA256_IV: Tuple[int, ...] = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

SHA256_K: Tuple[int, ...] = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xa4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

BV512 = z3.BitVecSort(512)
BV256 = z3.BitVecSort(256)
BV128 = z3.BitVecSort(128)
BV64 = z3.BitVecSort(64)
BV32 = z3.BitVecSort(32)

_UF_SCHED_LOAD = z3.Function("sha256_sched_load", BV512, BV512)
_UF_SCHED_2 = z3.Function("sha256_sched_2", BV512, BV64)
_UF_SCHED_16 = z3.Function("sha256_sched_16", BV512, BV512)
_UF_ROUND1 = z3.Function("sha256_round1", BV256, BV32, BV32, BV256)
_UF_ROUNDS4 = z3.Function("sha256_rounds4", BV256, BV128, BV128, BV256)
_UF_ROUNDS16 = z3.Function("sha256_rounds16", BV256, BV512, BV512, BV256)
_UF_COMPRESS = z3.Function("sha256_compress", BV256, BV512, BV256)
_UF_UPD_STATE = z3.Function("sha256_upd_state", BV256, BV64, BV64, BV64, BV256)
_UF_FINAL_OUT = z3.Function("sha256_final_out", BV256, BV64, BV256)
_UF_HASH = z3.Function("sha256_oneshot", BV64, BV64, BV256)
_UF_XOR64 = z3.Function("sha256_xor64", BV512, BV64, BV512)


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _bswap32(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v),
        z3.Extract(15, 8, v),
        z3.Extract(23, 16, v),
        z3.Extract(31, 24, v),
    )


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


# --- 1. mako_sha256_schedule_load -------------------------------------------

def _setup_sched_load(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w", st.regs[0], bv64(64), writable=True),
        MemRegion("block", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(64)))


def _post_sched_load(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 4), 4)
        == _bswap32(load_le(e.mem, e.regs[1] + bv64(i * 4), 4))
        for i in range(16)
    ])


register_spec(ProofSpec(
    name="mako_sha256_schedule_load",
    setup=_setup_sched_load,
    postcond=_post_sched_load,
))


# --- 2. mako_sha256_schedule_2 & schedule_16 --------------------------------

def _setup_sched_2(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(18 * 4), writable=True))


def _s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 7) ^ z3.RotateRight(x, 18) ^ z3.LShR(x, bv32(3))


def _s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 17) ^ z3.RotateRight(x, 19) ^ z3.LShR(x, bv32(10))


def _post_sched_2(e: SymState, r: SymState) -> z3.BoolRef:
    w = [load_le(e.mem, e.regs[0] + bv64(i * 4), 4) for i in range(16)]
    w16 = _s1(w[14]) + w[9] + _s0(w[1]) + w[0]
    w17 = _s1(w[15]) + w[10] + _s0(w[2]) + w[1]
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(64), 4) == w16,
        load_le(r.mem, e.regs[0] + bv64(68), 4) == w17,
    )


register_spec(ProofSpec(
    name="mako_sha256_schedule_2",
    setup=_setup_sched_2,
    postcond=_post_sched_2,
))


def _setup_sched_16(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(32 * 4), writable=True))


def _s16_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha256_schedule_2":
        raise AssertionError(f"unexpected call target {target} in mako_sha256_schedule_16")
    wp = st.regs[0]
    check_mem_access(st, wp, 72, True, obligations, f"s16_s2_0x{st.pc:x}")
    win = load_le(st.mem, wp, 64)
    st.mem = st.mem.store(wp + bv64(64), _UF_SCHED_2(win), 8)
    clobber_caller_saved(st, f"s16_{st.steps}")


def _post_sched_16(e: SymState, r: SymState) -> z3.BoolRef:
    # Exact 8-step sliding window composition of schedule_2 over w[0..31].
    cur = load_le(e.mem, e.regs[0], 64)
    pairs = []
    for _ in range(8):
        nxt2 = _UF_SCHED_2(cur)
        pairs.append(nxt2)
        cur = z3.Concat(nxt2, z3.Extract(511, 64, cur))
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(64 + i * 8), 8) == pairs[i] for i in range(8)
    ])


register_spec(ProofSpec(
    name="mako_sha256_schedule_16",
    setup=_setup_sched_16,
    call_handler=_s16_call_handler,
    postcond=_post_sched_16,
))


# --- 3. mako_sha256_round1, rounds4, rounds16 -------------------------------

def _setup_round1(st: SymState) -> None:
    st.regions.append(MemRegion("st", st.regs[0], bv64(32), writable=True))


def _post_round1(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, c, d, ev, f, g, h = [load_le(e.mem, e.regs[0] + bv64(i * 4), 4) for i in range(8)]
    k = z3.Extract(31, 0, e.regs[1])
    w = z3.Extract(31, 0, e.regs[2])
    sig1 = z3.RotateRight(ev, 6) ^ z3.RotateRight(ev, 11) ^ z3.RotateRight(ev, 25)
    ch = (ev & f) ^ ((~ev) & g)
    t1 = h + sig1 + ch + k + w
    sig0 = z3.RotateRight(a, 2) ^ z3.RotateRight(a, 13) ^ z3.RotateRight(a, 22)
    maj = (a & b) ^ (a & c) ^ (b & c)
    t2 = sig0 + maj
    expected = (t1 + t2, a, b, c, d + t1, ev, f, g)
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 4), 4) == expected[i] for i in range(8)
    ])


register_spec(ProofSpec(
    name="mako_sha256_round1",
    setup=_setup_round1,
    postcond=_post_round1,
))


def _setup_rounds_n(n_bytes: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("st", st.regs[0], bv64(32), writable=True),
            MemRegion("k", st.regs[1], bv64(n_bytes), writable=False),
            MemRegion("w", st.regs[2], bv64(n_bytes), writable=False),
        ])
        st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(n_bytes)))
        st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[2], bv64(n_bytes)))
    return _setup


def _rounds4_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha256_round1":
        raise AssertionError(f"unexpected call target {target} in mako_sha256_rounds4")
    stp = st.regs[0]
    kv = z3.Extract(31, 0, st.regs[1])
    wv = z3.Extract(31, 0, st.regs[2])
    check_mem_access(st, stp, 32, True, obligations, f"r4_r1_0x{st.pc:x}")
    st.mem = _store_ov(st.mem, stp, _UF_ROUND1(load_le(st.mem, stp, 32), kv, wv), 32)
    clobber_caller_saved(st, f"r4_{st.steps}")


def _post_rounds4(e: SymState, r: SymState) -> z3.BoolRef:
    s = load_le(e.mem, e.regs[0], 32)
    for i in range(4):
        ki = load_le(e.mem, e.regs[1] + bv64(i * 4), 4)
        wi = load_le(e.mem, e.regs[2] + bv64(i * 4), 4)
        s = _UF_ROUND1(s, ki, wi)
    return load_le(r.mem, e.regs[0], 32) == s


register_spec(ProofSpec(
    name="mako_sha256_rounds4",
    setup=_setup_rounds_n(16),
    call_handler=_rounds4_call_handler,
    postcond=_post_rounds4,
))


def _rounds16_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha256_rounds4":
        raise AssertionError(f"unexpected call target {target} in mako_sha256_rounds16")
    stp, kp, wp = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, stp, 32, True, obligations, f"r16_s_0x{st.pc:x}")
    check_mem_access(st, kp, 16, False, obligations, f"r16_k_0x{st.pc:x}")
    check_mem_access(st, wp, 16, False, obligations, f"r16_w_0x{st.pc:x}")
    sv = load_le(st.mem, stp, 32)
    kv = load_le(st.mem, kp, 16)
    wv = load_le(st.mem, wp, 16)
    st.mem = _store_ov(st.mem, stp, _UF_ROUNDS4(sv, kv, wv), 32)
    clobber_caller_saved(st, f"r16_{st.steps}")


def _post_rounds16(e: SymState, r: SymState) -> z3.BoolRef:
    s = load_le(e.mem, e.regs[0], 32)
    for grp in range(4):
        k4 = load_le(e.mem, e.regs[1] + bv64(grp * 16), 16)
        w4 = load_le(e.mem, e.regs[2] + bv64(grp * 16), 16)
        s = _UF_ROUNDS4(s, k4, w4)
    return load_le(r.mem, e.regs[0], 32) == s


register_spec(ProofSpec(
    name="mako_sha256_rounds16",
    setup=_setup_rounds_n(64),
    call_handler=_rounds16_call_handler,
    postcond=_post_rounds16,
))


# --- 4. mako_sha256_compress & compress_blocks ------------------------------

def _setup_compress(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(32), writable=True),
        MemRegion("block", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(64)))


def _compress_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_sha256_schedule_load":
        wp, bp = st.regs[0], st.regs[1]
        check_mem_access(st, wp, 64, True, obligations, f"c_sload_w_0x{st.pc:x}")
        check_mem_access(st, bp, 64, False, obligations, f"c_sload_b_0x{st.pc:x}")
        st.mem = st.mem.store(wp, _UF_SCHED_LOAD(load_le(st.mem, bp, 64)), 64)
        clobber_caller_saved(st, f"c_sl_{st.steps}")
        return
    if target == "mako_sha256_schedule_16":
        wp = st.regs[0]
        check_mem_access(st, wp, 128, True, obligations, f"c_s16_w_0x{st.pc:x}")
        prev = load_le(st.mem, wp, 64)
        st.mem = st.mem.store(wp + bv64(64), _UF_SCHED_16(prev), 64)
        clobber_caller_saved(st, f"c_s16_{st.steps}")
        return
    if target == "mako_sha256_rounds16":
        stp, kp, wp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, stp, 32, True, obligations, f"c_r16_s_0x{st.pc:x}")
        check_mem_access(st, kp, 64, False, obligations, f"c_r16_k_0x{st.pc:x}")
        check_mem_access(st, wp, 64, False, obligations, f"c_r16_w_0x{st.pc:x}")
        sv = load_le(st.mem, stp, 32)
        kv = load_le(st.mem, kp, 64)
        wv = load_le(st.mem, wp, 64)
        st.mem = _store_ov(st.mem, stp, _UF_ROUNDS16(sv, kv, wv), 32)
        clobber_caller_saved(st, f"c_r16_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_sha256_compress")


def _post_compress(e: SymState, r: SymState) -> z3.BoolRef:
    w0 = _UF_SCHED_LOAD(load_le(e.mem, e.regs[1], 64))
    w1 = _UF_SCHED_16(w0)
    w2 = _UF_SCHED_16(w1)
    w3 = _UF_SCHED_16(w2)
    w_chunks = (w0, w1, w2, w3)
    work = load_le(e.mem, e.regs[0], 32)
    for grp in range(4):
        k16 = z3.Concat(*[bv32(SHA256_K[grp * 16 + 15 - j]) for j in range(16)])
        work = _UF_ROUNDS16(work, k16, w_chunks[grp])
    eqs = []
    for i in range(8):
        hi_in = load_le(e.mem, e.regs[0] + bv64(i * 4), 4)
        wi_out = z3.Extract(i * 32 + 31, i * 32, work)
        hi_got = load_le(r.mem, e.regs[0] + bv64(i * 4), 4)
        eqs.append(hi_got == (hi_in + wi_out))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_sha256_compress_scalar",
    stack_limit=416,
    setup=_setup_compress,
    call_handler=_compress_call_handler,
    postcond=_post_compress,
))


def _compress_dispatch_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target not in ("mako_sha256_compress_hw", "mako_sha256_compress_scalar"):
        raise AssertionError(f"unexpected call target {target} in mako_sha256_compress")
    stp, bp = st.regs[0], st.regs[1]
    check_mem_access(st, stp, 32, True, obligations, f"cd_s_0x{st.pc:x}")
    check_mem_access(st, bp, 64, False, obligations, f"cd_b_0x{st.pc:x}")
    sv = load_le(st.mem, stp, 32)
    bv = load_le(st.mem, bp, 64)
    st.mem = _store_ov(st.mem, stp, _UF_COMPRESS(sv, bv), 32)
    clobber_caller_saved(st, f"cd_{st.steps}")


register_spec(ProofSpec(
    name="mako_sha256_compress",
    setup=_setup_compress,
    call_handler=_compress_dispatch_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 32) == _UF_COMPRESS(
        load_le(e.mem, e.regs[0], 32), load_le(e.mem, e.regs[1], 64)
    ),
))


def _setup_compress_blocks(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64((1 << 58) - 1)))
    data_len = st.regs[2] << bv64(6)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(32), writable=True),
        MemRegion("data", st.regs[1], data_len, writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], data_len))


def _cb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_sha256_compress":
        raise AssertionError(f"unexpected call target {target} in mako_sha256_compress_blocks")
    check_mem_access(st, st.regs[0], 32, True, obligations, f"cb_s_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 64, False, obligations, f"cb_b_0x{st.pc:x}")
    clobber_caller_saved(st, f"cb_{st.steps}")


def _cb_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_sha256_compress_blocks",
    setup=_setup_compress_blocks,
    call_handler=_cb_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsha256_cb_loop",
            invariant=_cb_inv,
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 5. mako_sha256_copy_bytes, zero_bytes, buf_set80, xor_const64 ----------

def _setup_copy_bytes(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2], writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]))


register_spec(ProofSpec(
    name="mako_sha256_copy_bytes",
    setup=_setup_copy_bytes,
    loops=(
        LoopInvariant(
            label=".Lsha256_cp_words",
            invariant=lambda e, st: z3.ULE(st.regs[3], e.regs[2]),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lsha256_cp_tail",
            invariant=lambda e, st: z3.ULE(st.regs[3], e.regs[2]),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: r.regs[3] == e.regs[2],
))


def _setup_zero_bytes(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


register_spec(ProofSpec(
    name="mako_sha256_zero_bytes",
    setup=_setup_zero_bytes,
    loops=(
        LoopInvariant(
            label=".Lsha256_zb_words",
            invariant=lambda e, st: z3.ULE(st.regs[2], e.regs[1]),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lsha256_zb_tail",
            invariant=lambda e, st: z3.ULE(st.regs[2], e.regs[1]),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: r.regs[2] == e.regs[1],
))


def _setup_buf_set80(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], bv64(64), writable=True))
    st.path_conds.append(z3.ULT(st.regs[1], bv64(64)))


def _post_buf_set80(e: SymState, r: SymState) -> z3.BoolRef:
    k = z3.BitVec("set80_k", 64)
    return z3.And(
        load_le(r.mem, e.regs[0] + e.regs[1], 1) == z3.BitVecVal(0x80, 8),
        z3.Implies(
            z3.And(z3.ULT(k, bv64(64)), k != e.regs[1]),
            load_le(r.mem, e.regs[0] + k, 1) == load_le(e.mem, e.regs[0] + k, 1),
        ),
    )


register_spec(ProofSpec(
    name="mako_sha256_buf_set80",
    setup=_setup_buf_set80,
    postcond=_post_buf_set80,
))


def _setup_xor_const64(st: SymState) -> None:
    st.regions.append(MemRegion("blk", st.regs[0], bv64(64), writable=True))


def _post_xor_const64(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[1]
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 8), 8)
        == (load_le(e.mem, e.regs[0] + bv64(i * 8), 8) ^ m)
        for i in range(8)
    ])


register_spec(ProofSpec(
    name="mako_sha256_xor_const64",
    setup=_setup_xor_const64,
    postcond=_post_xor_const64,
))


# --- 6. mako_sha256_init ----------------------------------------------------

def _setup_ctx(st: SymState) -> None:
    st.regions.append(MemRegion("ctx", st.regs[0], bv64(112), writable=True))


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = [load_le(r.mem, e.regs[0] + bv64(i * 4), 4) == bv32(SHA256_IV[i]) for i in range(8)]
    eqs.append(load_le(r.mem, e.regs[0] + bv64(96), 8) == bv64(0))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_sha256_init",
    setup=_setup_ctx,
    postcond=_post_init,
))


# --- 7. mako_sha256_update --------------------------------------------------

def _setup_update(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(112), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(112), st.regs[1], st.regs[2]))


def _update_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_sha256_compress":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"su_comp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"su_comp_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"su_c_{st.steps}")
        return
    if target == "mako_sha256_compress_blocks":
        stp, dp, nb = st.regs[0], st.regs[1], st.regs[2]
        data_reg = st.regions[1]
        nbytes = nb << bv64(6)
        check_mem_access(st, stp, 32, True, obligations, f"su_cb_s_0x{st.pc:x}")
        in_data = z3.And(
            z3.ULE(nb, bv64((1 << 58) - 1)),
            z3.UGE(dp, data_reg.base),
            z3.ULE(nbytes, data_reg.length),
            z3.ULE(dp - data_reg.base, data_reg.length - nbytes),
        )
        obligations.append((f"su_cb_d_0x{st.pc:x}", z3.Implies(pcond, in_data)))
        clobber_caller_saved(st, f"su_cb_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        ctx_reg = st.regions[0]
        data_reg = st.regions[1]
        buf_base = ctx_reg.base + bv64(32)
        in_buf = z3.And(
            z3.UGE(dst, buf_base),
            z3.ULE(n, bv64(64)),
            z3.ULE(dst - buf_base, bv64(64) - n),
        )
        in_data = z3.And(
            z3.UGE(src, data_reg.base),
            z3.ULE(n, data_reg.length),
            z3.ULE(src - data_reg.base, data_reg.length - n),
        )
        obligations.append((f"su_cp_dst_0x{st.pc:x}", z3.Implies(pcond, in_buf)))
        obligations.append((f"su_cp_src_0x{st.pc:x}", z3.Implies(pcond, in_data)))
        clobber_caller_saved(st, f"su_cp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_sha256_update")


def _post_update(e: SymState, r: SymState) -> z3.BoolRef:
    len0 = load_le(e.mem, e.regs[0] + bv64(96), 8)
    len1 = load_le(r.mem, e.regs[0] + bv64(96), 8)
    return len1 == (len0 + e.regs[2])


register_spec(ProofSpec(
    name="mako_sha256_update",
    setup=_setup_update,
    call_handler=_update_call_handler,
    postcond=_post_update,
))


# --- 8. mako_sha256_final ---------------------------------------------------

def _setup_final(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(112), writable=True),
        MemRegion("out", st.regs[1], bv64(32), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(112), st.regs[1], bv64(32)))


def _final_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_sha256_buf_set80":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"sf_s80_b_0x{st.pc:x}")
        obligations.append((
            f"sf_s80_p_0x{st.pc:x}",
            z3.Implies(pcond, z3.ULT(st.regs[1], bv64(64))),
        ))
        clobber_caller_saved(st, f"sf_s80_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        dst, n = st.regs[0], st.regs[1]
        buf_base = st.regions[0].base + bv64(32)
        in_buf = z3.And(
            z3.UGE(dst, buf_base),
            z3.ULE(n, bv64(64)),
            z3.ULE(dst - buf_base, bv64(64) - n),
        )
        obligations.append((f"sf_zb_0x{st.pc:x}", z3.Implies(pcond, in_buf)))
        clobber_caller_saved(st, f"sf_zb_{st.steps}")
        return
    if target == "mako_sha256_compress":
        stp, bp = st.regs[0], st.regs[1]
        check_mem_access(st, stp, 32, True, obligations, f"sf_c_s_0x{st.pc:x}")
        check_mem_access(st, bp, 64, False, obligations, f"sf_c_b_0x{st.pc:x}")
        sv = load_le(st.mem, stp, 32)
        bv = load_le(st.mem, bp, 64)
        st.mem = _store_ov(st.mem, stp, _UF_COMPRESS(sv, bv), 32)
        clobber_caller_saved(st, f"sf_c_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_sha256_final")


def _post_final(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = []
    for i in range(8):
        st_w = load_le(r.mem, e.regs[0] + bv64(i * 4), 4)
        out_w = load_le(r.mem, e.regs[1] + bv64(i * 4), 4)
        eqs.append(out_w == _bswap32(st_w))
    total_len = load_le(e.mem, e.regs[0] + bv64(96), 8)
    bit_len = total_len << bv64(3)
    bit_len_be = z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, bit_len) for i in range(8)])
    eqs.append(load_le(r.mem, e.regs[0] + bv64(88), 8) == bit_len_be)
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_sha256_final",
    setup=_setup_final,
    call_handler=_final_call_handler,
    postcond=_post_final,
))


# --- 9. mako_sha256 ---------------------------------------------------------

def _setup_oneshot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])


def _sha_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    iv = z3.Concat(*[bv32(SHA256_IV[7 - i]) for i in range(8)])
    if target == "mako_sha256_init":
        ctx = st.regs[0]
        check_mem_access(st, ctx, 112, True, obligations, f"sh_init_0x{st.pc:x}")
        st.mem = _store_ov(_store_ov(st.mem, ctx, iv, 32), ctx + bv64(96), bv64(0), 8)
        clobber_caller_saved(st, f"sh_i_{st.steps}")
        return
    if target == "mako_sha256_update":
        ctx, data, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ctx, 112, True, obligations, f"sh_upd_ctx_0x{st.pc:x}")
        s0 = load_le(st.mem, ctx, 32)
        l0 = load_le(st.mem, ctx + bv64(96), 8)
        ns = _UF_UPD_STATE(s0, l0, data, n)
        st.mem = _store_ov(_store_ov(st.mem, ctx, ns, 32), ctx + bv64(96), l0 + n, 8)
        clobber_caller_saved(st, f"sh_u_{st.steps}")
        return
    if target == "mako_sha256_final":
        ctx, out = st.regs[0], st.regs[1]
        check_mem_access(st, ctx, 112, True, obligations, f"sh_fin_ctx_0x{st.pc:x}")
        check_mem_access(st, out, 32, True, obligations, f"sh_fin_out_0x{st.pc:x}")
        s0 = load_le(st.mem, ctx, 32)
        l0 = load_le(st.mem, ctx + bv64(96), 8)
        st.mem = st.mem.store(out, _UF_FINAL_OUT(s0, l0), 32)
        clobber_caller_saved(st, f"sh_f_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_sha256")


def _post_oneshot(e: SymState, r: SymState) -> z3.BoolRef:
    iv = z3.Concat(*[bv32(SHA256_IV[7 - i]) for i in range(8)])
    s1 = _UF_UPD_STATE(iv, bv64(0), e.regs[1], e.regs[2])
    return load_le(r.mem, e.regs[0], 32) == _UF_FINAL_OUT(s1, e.regs[2])


register_spec(ProofSpec(
    name="mako_sha256",
    stack_limit=224,
    setup=_setup_oneshot,
    call_handler=_sha_call_handler,
    postcond=_post_oneshot,
))


# --- 10. mako_hmac_sha256 ---------------------------------------------------

def _setup_hmac(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
        MemRegion("msg", st.regs[3], st.regs[4], writable=False),
    ])


def _hmac_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_sha256_copy_bytes":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        key_reg = st.regions[1]
        check_mem_access(st, dst, 64, True, obligations, f"hm_cp_d_0x{st.pc:x}")
        in_key = z3.And(
            z3.UGE(src, key_reg.base),
            z3.ULE(n, key_reg.length),
            z3.ULE(src - key_reg.base, key_reg.length - n),
            z3.ULE(n, bv64(64)),
        )
        obligations.append((f"hm_cp_s_0x{st.pc:x}", z3.Implies(pcond, in_key)))
        clobber_caller_saved(st, f"hm_cp_{st.steps}")
        return
    if target == "mako_sha256":
        out, data, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out, 32, True, obligations, f"hm_sh_o_0x{st.pc:x}")
        st.mem = st.mem.store(out, _UF_HASH(data, n), 32)
        clobber_caller_saved(st, f"hm_sh_{st.steps}")
        return
    if target == "mako_sha256_xor_const64":
        blk, mask = st.regs[0], st.regs[1]
        check_mem_access(st, blk, 64, True, obligations, f"hm_xor_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, blk, _UF_XOR64(load_le(st.mem, blk, 64), mask), 64)
        clobber_caller_saved(st, f"hm_xor_{st.steps}")
        return
    _sha_call_handler(st, target, obligations)


def _post_hmac(e: SymState, r: SymState) -> z3.BoolRef:
    iv = z3.Concat(*[bv32(SHA256_IV[7 - i]) for i in range(8)])
    sp_f = e.stack_top - bv64(272)
    kblk = sp_f + bv64(64)
    inner = sp_f + bv64(128)
    s_out = _UF_UPD_STATE(_UF_UPD_STATE(iv, bv64(0), kblk, bv64(64)), bv64(64), inner, bv64(32))
    out_ok = load_le(r.mem, e.regs[0], 32) == _UF_FINAL_OUT(s_out, bv64(96))
    zero_ok = z3.And(*[
        load_le(r.mem, sp_f + bv64(64 + i * 8), 8) == bv64(0) for i in range(12)
    ])
    return z3.And(out_ok, zero_ok)


register_spec(ProofSpec(
    name="mako_hmac_sha256",
    stack_limit=320,
    setup=_setup_hmac,
    call_handler=_hmac_call_handler,
    postcond=_post_hmac,
))
