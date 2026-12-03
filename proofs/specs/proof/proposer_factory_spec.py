"""100% formal machine-code proofs for src/proof/proposer/factory.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, register_spec


def _be64(mem: object, addr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, addr + bv64(i), 1) for i in range(8)])


def _be32(mem: object, addr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, addr + bv64(i), 1) for i in range(4)])


def _all_zero(mem: object, base: z3.BitVecRef, start: int, end: int) -> z3.BoolRef:
    return z3.And(
        *[load_le(mem, base + bv64(i), 1) == z3.BitVecVal(0, 8) for i in range(start, end)]
    )


def _setup_out(st: SymState, size: int) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regions.append(MemRegion("out", st.regs[0], bv64(size), True))


register_spec(ProofSpec(
    name="mako_dgf_encode_game_at_index",
    setup=lambda st: _setup_out(st, 36),
    postcond=lambda e, st: z3.And(
        st.regs[0] == bv64(36),
        _be32(st.mem, e.regs[0]) == z3.BitVecVal(0xBB8AA1FC, 32),
        _all_zero(st.mem, e.regs[0], 4, 28),
        _be64(st.mem, e.regs[0] + bv64(28)) == e.regs[1],
    ),
))


def _setup_dgf_dec(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[2] = bv64(0x2000_0000)
    st.regions.append(MemRegion("raw", st.regs[0], bv64(96), False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(64), True))


def _dgf_dec_post(e: SymState, st: SymState) -> z3.BoolRef:
    raw, raw_len, out = e.regs[0], e.regs[1], e.regs[2]
    pad_ok = z3.And(
        raw_len == bv64(96),
        _all_zero(e.mem, raw, 0, 28),
        _all_zero(e.mem, raw, 32, 56),
        _all_zero(e.mem, raw, 64, 76),
    )
    ok_fields = z3.And(
        st.regs[0] == bv64(0),
        load_le(st.mem, out + bv64(0), 8) == z3.ZeroExt(32, _be32(e.mem, raw + bv64(28))),
        load_le(st.mem, out + bv64(8), 8) == _be64(e.mem, raw + bv64(56)),
        load_le(st.mem, out + bv64(16), 8) == load_le(e.mem, raw + bv64(76), 8),
        load_le(st.mem, out + bv64(24), 8) == load_le(e.mem, raw + bv64(84), 8),
        load_le(st.mem, out + bv64(32), 4) == load_le(e.mem, raw + bv64(92), 4),
    )
    return z3.If(pad_ok, ok_fields, st.regs[0] == bv64(-1))


register_spec(ProofSpec(
    name="mako_dgf_decode_game_at_index",
    setup=_setup_dgf_dec,
    postcond=_dgf_dec_post,
))


def _setup_rev(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regions.append(MemRegion("rev", st.regs[0], bv64(64), False))


register_spec(ProofSpec(
    name="mako_dgf_is_already_exists_err",
    setup=_setup_rev,
    postcond=lambda e, st: st.regs[0] == z3.If(
        z3.And(
            z3.UGE(e.regs[1], bv64(36)),
            _be32(e.mem, e.regs[0]) == z3.BitVecVal(0x014F6FE5, 32),
        ),
        bv64(1),
        bv64(0),
    ),
))


def _setup_anchor_enc(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regions.append(MemRegion("out", st.regs[0], bv64(36), True))
    st.regions.append(MemRegion("addr", st.regs[1], bv64(20), False))


register_spec(ProofSpec(
    name="mako_anchor_encode_set_state",
    setup=_setup_anchor_enc,
    postcond=lambda e, st: z3.And(
        st.regs[0] == bv64(36),
        _be32(st.mem, e.regs[0]) == z3.BitVecVal(0x17CF21A9, 32),
        _all_zero(st.mem, e.regs[0], 4, 16),
        load_le(st.mem, e.regs[0] + bv64(16), 8) == load_le(e.mem, e.regs[1], 8),
        load_le(st.mem, e.regs[0] + bv64(24), 8) == load_le(e.mem, e.regs[1] + bv64(8), 8),
        load_le(st.mem, e.regs[0] + bv64(32), 4) == load_le(e.mem, e.regs[1] + bv64(16), 4),
    ),
))


def _setup_anchor_dec(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[2] = bv64(0x2000_0000)
    st.regions.append(MemRegion("raw", st.regs[0], bv64(64), False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(64), True))


def _anchor_dec_post(e: SymState, st: SymState) -> z3.BoolRef:
    raw, raw_len, out = e.regs[0], e.regs[1], e.regs[2]
    ok = z3.And(raw_len == bv64(64), _all_zero(e.mem, raw, 32, 56))
    fields = z3.And(
        st.regs[0] == bv64(0),
        load_le(st.mem, out + bv64(0), 8) == load_le(e.mem, raw + bv64(0), 8),
        load_le(st.mem, out + bv64(8), 8) == load_le(e.mem, raw + bv64(8), 8),
        load_le(st.mem, out + bv64(16), 8) == load_le(e.mem, raw + bv64(16), 8),
        load_le(st.mem, out + bv64(24), 8) == load_le(e.mem, raw + bv64(24), 8),
        load_le(st.mem, out + bv64(32), 8) == _be64(e.mem, raw + bv64(56)),
    )
    return z3.If(ok, fields, st.regs[0] == bv64(-1))


register_spec(ProofSpec(
    name="mako_anchor_decode_root",
    setup=_setup_anchor_dec,
    postcond=_anchor_dec_post,
))


def _preflight_post(e: SymState, st: SymState) -> z3.BoolRef:
    fl, anc, gam = e.regs[0], e.regs[1], e.regs[2]
    perm = (fl & bv64(3)) != bv64(0)
    paused = (fl & bv64(8)) != bv64(0)
    req = (fl & bv64(4 | 16 | 32)) == bv64(4 | 16 | 32)
    exp = z3.If(
        perm,
        bv64(1),
        z3.If(paused, bv64(2), z3.If(z3.And(req, z3.UGT(gam, anc)), bv64(0), bv64(3))),
    )
    return z3.And(
        st.regs[0] == exp,
        z3.Implies(
            st.regs[0] == bv64(0),
            z3.And(z3.Not(perm), z3.Not(paused), req, z3.UGT(gam, anc)),
        ),
    )


register_spec(ProofSpec(name="mako_anchor_eval_preflight", postcond=_preflight_post))


def _setup_dweth_enc(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[2] = bv64(0x3000_0000)
    st.regions.append(MemRegion("out", st.regs[0], bv64(68), True))
    st.regions.append(MemRegion("owner", st.regs[1], bv64(20), False))
    st.regions.append(MemRegion("guy", st.regs[2], bv64(20), False))


register_spec(ProofSpec(
    name="mako_dweth_encode_withdrawals",
    setup=_setup_dweth_enc,
    postcond=lambda e, st: z3.And(
        st.regs[0] == bv64(68),
        _be32(st.mem, e.regs[0]) == z3.BitVecVal(0xCD47BDE1, 32),
        _all_zero(st.mem, e.regs[0], 4, 16),
        load_le(st.mem, e.regs[0] + bv64(16), 8) == load_le(e.mem, e.regs[1], 8),
        load_le(st.mem, e.regs[0] + bv64(24), 8) == load_le(e.mem, e.regs[1] + bv64(8), 8),
        load_le(st.mem, e.regs[0] + bv64(32), 4) == load_le(e.mem, e.regs[1] + bv64(16), 4),
        _all_zero(st.mem, e.regs[0], 36, 48),
        load_le(st.mem, e.regs[0] + bv64(48), 8) == load_le(e.mem, e.regs[2], 8),
        load_le(st.mem, e.regs[0] + bv64(56), 8) == load_le(e.mem, e.regs[2] + bv64(8), 8),
        load_le(st.mem, e.regs[0] + bv64(64), 4) == load_le(e.mem, e.regs[2] + bv64(16), 4),
    ),
))


def _dweth_post(e: SymState, st: SymState) -> z3.BoolRef:
    amt, ulk, dly, now = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    ready_ts = ulk + dly
    no_ovf = z3.UGE(ready_ts, ulk)
    can = z3.And(amt != bv64(0), ulk != bv64(0), no_ovf, z3.UGE(now, ready_ts))
    return st.regs[0] == z3.If(can, bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_dweth_can_withdraw", postcond=_dweth_post))
