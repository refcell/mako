"""100% formal machine-code proofs for src/common/chains/chains.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec

_CSPEC_SIZE = 256
_UPG_OFF = 104
_UPG_COUNT = 14


# --- mako_chain_by_id ---

def _post_chain_by_id(e: SymState, r: SymState) -> z3.BoolRef:
    cid = e.regs[0]
    exp = z3.If(
        cid == bv64(8453),
        e.sym_addrs["mako_chainspec_mainnet"],
        z3.If(
            cid == bv64(84532),
            e.sym_addrs["mako_chainspec_sepolia"],
            z3.If(
                cid == bv64(901),
                e.sym_addrs["mako_chainspec_devnet901"],
                z3.If(
                    cid == bv64(84538453),
                    e.sym_addrs["mako_chainspec_devnet_base"],
                    bv64(0),
                ),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_by_id",
    postcond=_post_chain_by_id,
))


# --- mako_chain_upgrade_timestamp ---

def _setup_cspec(st: SymState) -> None:
    st.regions.append(MemRegion("spec", st.regs[0], bv64(_CSPEC_SIZE), writable=False))


def _post_upgrade_ts(e: SymState, r: SymState) -> z3.BoolRef:
    spec, uid = e.regs[0], e.regs[1]
    exp = z3.If(
        z3.UGE(uid, bv64(_UPG_COUNT)),
        bv64(-1),
        load_le(e.mem, spec + bv64(_UPG_OFF) + (uid << bv64(3)), 8),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_upgrade_timestamp",
    setup=_setup_cspec,
    postcond=_post_upgrade_ts,
))


# --- mako_chain_is_upgrade_active ---

def _post_is_active(e: SymState, r: SymState) -> z3.BoolRef:
    spec, uid, ts = e.regs[0], e.regs[1], e.regs[2]
    act = load_le(e.mem, spec + bv64(_UPG_OFF) + (uid << bv64(3)), 8)
    exp = z3.If(z3.And(z3.ULT(uid, bv64(_UPG_COUNT)), z3.UGE(ts, act)), bv64(1), bv64(0))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_is_upgrade_active",
    setup=_setup_cspec,
    postcond=_post_is_active,
))


# --- mako_chain_is_upgrade_activation ---

def _post_is_activation(e: SymState, r: SymState) -> z3.BoolRef:
    spec, uid, ts, pts = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    act = load_le(e.mem, spec + bv64(_UPG_OFF) + (uid << bv64(3)), 8)
    exp = z3.If(
        z3.And(z3.ULT(uid, bv64(_UPG_COUNT)), z3.UGE(ts, act), z3.ULT(pts, act)),
        bv64(1),
        bv64(0),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_is_upgrade_activation",
    setup=_setup_cspec,
    postcond=_post_is_activation,
))


# --- mako_chain_active_upgrade ---

register_spec(ProofSpec(
    name="mako_chain_active_upgrade",
    setup=_setup_cspec,
    loops=(
        LoopInvariant(
            label=".Lcau_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[0] + bv64(_UPG_OFF),
                z3.ULE(st.regs[3], bv64(_UPG_COUNT - 1)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[3],
            havoc_regs=(3, 4),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], bv64(_UPG_COUNT - 1)),
        z3.Implies(
            r.regs[0] != bv64(0),
            z3.UGE(
                e.regs[1],
                load_le(e.mem, e.regs[0] + bv64(_UPG_OFF) + (r.regs[0] << bv64(3)), 8),
            ),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- mako_chain_block_time_ms ---

def _post_block_time_ms(e: SymState, r: SymState) -> z3.BoolRef:
    spec, ts = e.regs[0], e.regs[1]
    denim_ts = load_le(e.mem, spec + bv64(_UPG_OFF + 13 * 8), 8)
    bt = load_le(e.mem, spec + bv64(16), 8)
    exp = z3.If(z3.UGE(ts, denim_ts), bt, bv64(2000))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_block_time_ms",
    setup=_setup_cspec,
    postcond=_post_block_time_ms,
))


# --- mako_chain_eip1559_denom ---

def _post_eip1559_denom(e: SymState, r: SymState) -> z3.BoolRef:
    spec, ts = e.regs[0], e.regs[1]
    canyon_ts = load_le(e.mem, spec + bv64(_UPG_OFF + 2 * 8), 8)
    d_canyon = load_le(e.mem, spec + bv64(72), 8)
    d_bed = load_le(e.mem, spec + bv64(64), 8)
    exp = z3.If(z3.UGE(ts, canyon_ts), d_canyon, d_bed)
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_eip1559_denom",
    setup=_setup_cspec,
    postcond=_post_eip1559_denom,
))


# --- mako_chain_eth_spec_id ---

def _post_eth_spec_id(e: SymState, r: SymState) -> z3.BoolRef:
    u = e.regs[0]
    exp = z3.If(
        z3.ULT(u, bv64(2)),
        bv64(0),
        z3.If(
            z3.ULT(u, bv64(4)),
            bv64(1),
            z3.If(
                z3.ULT(u, bv64(8)),
                bv64(2),
                z3.If(z3.ULT(u, bv64(10)), bv64(3), bv64(4)),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_chain_eth_spec_id",
    postcond=_post_eth_spec_id,
))
