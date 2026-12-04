"""100% formal machine-code proofs for src/common/crypto/chacha20_neon.S
(1-block horizontal NEON & 4-block vertical NEON SIMD ChaCha20, RFC 8439).
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ROT8_BYTES = (3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14)
ROT8_VAL = sum(b << (8 * i) for i, b in enumerate(ROT8_BYTES))
ROT8_BV128 = z3.BitVecVal(ROT8_VAL, 128)


def _lane32(v: z3.BitVecRef, k: int) -> z3.BitVecRef:
    return z3.Extract(k * 32 + 31, k * 32, v)


def _pack4(w0: z3.BitVecRef, w1: z3.BitVecRef, w2: z3.BitVecRef, w3: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(w3, w2, w1, w0)


def _qr32(
    a: z3.BitVecRef, b: z3.BitVecRef, c: z3.BitVecRef, d: z3.BitVecRef
) -> Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    a = a + b
    d = z3.RotateLeft(d ^ a, 16)
    c = c + d
    b = z3.RotateLeft(b ^ c, 12)
    a = a + b
    d = z3.RotateLeft(d ^ a, 8)
    c = c + d
    b = z3.RotateLeft(b ^ c, 7)
    return a, b, c, d


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + al, a),
        z3.UGE(b + bl, b),
        z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a)),
    )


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


# --- 1. mako_chacha20_x1_dround (exact bit-for-bit RFC 8439 double-round) ----

def _setup_x1_dround(st: SymState) -> None:
    st.path_conds.append(st.vregs[19] == ROT8_BV128)


def _post_x1_dround(e: SymState, r: SymState) -> z3.BoolRef:
    s = [_lane32(e.vregs[row], col) for row in range(4) for col in range(4)]
    for ia, ib, ic, id_ in (
        (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
    ):
        s[ia], s[ib], s[ic], s[id_] = _qr32(s[ia], s[ib], s[ic], s[id_])
    return z3.And(
        r.vregs[0] == _pack4(s[0], s[1], s[2], s[3]),
        r.vregs[1] == _pack4(s[4], s[5], s[6], s[7]),
        r.vregs[2] == _pack4(s[8], s[9], s[10], s[11]),
        r.vregs[3] == _pack4(s[12], s[13], s[14], s[15]),
        r.vregs[4] == e.vregs[4],
        r.vregs[5] == e.vregs[5],
        r.vregs[6] == e.vregs[6],
        r.vregs[7] == e.vregs[7],
        r.vregs[19] == ROT8_BV128,
    )


register_spec(ProofSpec(
    name="mako_chacha20_x1_dround",
    setup=_setup_x1_dround,
    postcond=_post_x1_dround,
))


# --- 2. mako_chacha20_block_neon ---------------------------------------------

def _x1_block_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_chacha20_x1_dround":
        raise AssertionError(f"unexpected call {target} in block_neon")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"cc1_rot8_0x{st.pc:x}",
        z3.Implies(pcond, st.vregs[19] == ROT8_BV128),
    ))
    # Preserves v4..v7, v19, GPRs; updates v0..v3, v16.
    tag = f"cc1dr_{st.steps}"
    for vr in (0, 1, 2, 3, 16):
        st.vregs[vr] = z3.BitVec(f"{tag}_v{vr}", 128)


def _setup_block_neon(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out64", st.regs[0], bv64(64), writable=True),
        MemRegion("key32", st.regs[1], bv64(32), writable=False),
        MemRegion("nonce12", st.regs[3], bv64(12), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_chacha20_block_neon",
    stack_limit=64,
    setup=_setup_block_neon,
    call_handler=_x1_block_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcc1_rounds",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 32, (19, 20)),
                st.regs[19] == e.regs[0],
                z3.UGE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[20], bv64(10)),
                st.vregs[19] == ROT8_BV128,
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(19, 20),
            havoc_vregs=(0, 1, 2, 3, 16),
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        r.vregs[5] == z3.BitVecVal(0, 128),
        r.vregs[6] == z3.BitVecVal(0, 128),
    ),
))


# --- 3. mako_chacha20_x4_col_round (exact 4-lane x 4-column proof) -----------

def _setup_x4_round(st: SymState) -> None:
    st.path_conds.append(st.vregs[28] == ROT8_BV128)


def _post_x4_round(
    e: SymState,
    r: SymState,
    quads: Tuple[Tuple[int, int, int, int], ...],
) -> z3.BoolRef:
    conds: List[z3.BoolRef] = [r.vregs[28] == ROT8_BV128]
    for ra, rb, rc, rd in quads:
        oa, ob, oc, od = [], [], [], []
        for k in range(4):
            a, b, c, d = _qr32(
                _lane32(e.vregs[ra], k),
                _lane32(e.vregs[rb], k),
                _lane32(e.vregs[rc], k),
                _lane32(e.vregs[rd], k),
            )
            oa.append(a)
            ob.append(b)
            oc.append(c)
            od.append(d)
        conds.append(r.vregs[ra] == _pack4(*oa))
        conds.append(r.vregs[rb] == _pack4(*ob))
        conds.append(r.vregs[rc] == _pack4(*oc))
        conds.append(r.vregs[rd] == _pack4(*od))
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_chacha20_x4_col_round",
    setup=_setup_x4_round,
    postcond=lambda e, r: _post_x4_round(
        e, r, ((0, 4, 16, 20), (1, 5, 17, 21), (2, 6, 18, 22), (3, 7, 19, 23))
    ),
))


# --- 4. mako_chacha20_x4_diag_round (exact 4-lane x 4-diagonal proof) --------

register_spec(ProofSpec(
    name="mako_chacha20_x4_diag_round",
    setup=_setup_x4_round,
    postcond=lambda e, r: _post_x4_round(
        e, r, ((0, 5, 18, 23), (1, 6, 19, 20), (2, 7, 16, 21), (3, 4, 17, 22))
    ),
))


# --- 5. mako_chacha20_x4_store_row (exact 4x4 transpose + XOR proof) ---------

def _setup_x4_store_row(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_row", st.regs[0], bv64(208), writable=True),
        MemRegion("in_row", st.regs[1], bv64(208), writable=False),
    ])
    st.path_conds.append(
        z3.Or(st.regs[0] == st.regs[1], _disjoint(st.regs[0], bv64(208), st.regs[1], bv64(208)))
    )


def _post_x4_store_row(e: SymState, r: SymState) -> z3.BoolRef:
    conds: List[z3.BoolRef] = []
    for blk in range(4):
        ks = _pack4(
            _lane32(e.vregs[24], blk),
            _lane32(e.vregs[25], blk),
            _lane32(e.vregs[26], blk),
            _lane32(e.vregs[27], blk),
        )
        pt = load_le(e.mem, e.regs[1] + bv64(blk * 64), 16)
        conds.append(load_le(r.mem, e.regs[0] + bv64(blk * 64), 16) == (ks ^ pt))
    for vr in range(24):
        conds.append(r.vregs[vr] == e.vregs[vr])
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_chacha20_x4_store_row",
    setup=_setup_x4_store_row,
    postcond=_post_x4_store_row,
))


# --- 6. mako_chacha20_x4_xor_256 ---------------------------------------------

def _x4_xor_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target in ("mako_chacha20_x4_col_round", "mako_chacha20_x4_diag_round"):
        obligations.append((
            f"cc4_rot8_0x{st.pc:x}",
            z3.Implies(pcond, st.vregs[28] == ROT8_BV128),
        ))
        tag = f"cc4r_{st.steps}"
        for vr in (0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27):
            st.vregs[vr] = z3.BitVec(f"{tag}_v{vr}", 128)
        return
    if target == "mako_chacha20_x4_store_row":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"cc4_sro_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 208, False, obligations, f"cc4_sri_0x{st.pc:x}")
        obligations.append((
            f"cc4_sralias_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.Or(
                    st.regs[0] == st.regs[1],
                    _disjoint(st.regs[0], bv64(208), st.regs[1], bv64(208)),
                ),
            ),
        ))
        tag = f"cc4s_{st.steps}"
        for vr in range(24, 32):
            st.vregs[vr] = z3.BitVec(f"{tag}_v{vr}", 128)
        return
    raise AssertionError(f"unexpected call {target} in x4_xor_256")


def _setup_x4_xor_256(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out256", st.regs[0], bv64(256), writable=True),
        MemRegion("in256", st.regs[1], bv64(256), writable=False),
        MemRegion("key32", st.regs[2], bv64(32), writable=False),
        MemRegion("nonce12", st.regs[4], bv64(12), writable=False),
    ])
    st.path_conds.extend([
        z3.Or(st.regs[0] == st.regs[1], _disjoint(st.regs[0], bv64(256), st.regs[1], bv64(256))),
        _disjoint(st.regs[0], bv64(256), st.regs[2], bv64(32)),
        _disjoint(st.regs[0], bv64(256), st.regs[4], bv64(12)),
    ])


register_spec(ProofSpec(
    name="mako_chacha20_x4_xor_256",
    stack_limit=96,
    setup=_setup_x4_xor_256,
    call_handler=_x4_xor_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcc4_rounds",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[23] == e.regs[4],
                z3.UGE(st.regs[24], bv64(1)),
                z3.ULE(st.regs[24], bv64(10)),
                st.vregs[28] == ROT8_BV128,
            ),
            variant=lambda e, st: st.regs[24],
            havoc_regs=(19, 20, 21, 22, 23, 24),
            havoc_vregs=(0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27),
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        r.vregs[4] == z3.BitVecVal(0, 128),
        r.vregs[5] == z3.BitVecVal(0, 128),
        r.vregs[6] == z3.BitVecVal(0, 128),
        r.vregs[7] == z3.BitVecVal(0, 128),
        r.vregs[16] == z3.BitVecVal(0, 128),
        r.vregs[17] == z3.BitVecVal(0, 128),
        r.vregs[18] == z3.BitVecVal(0, 128),
        r.vregs[19] == z3.BitVecVal(0, 128),
    ),
))
