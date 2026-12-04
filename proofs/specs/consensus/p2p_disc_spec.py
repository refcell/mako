"""100% formal machine-code proofs for src/consensus/p2p/disc.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_FULL = -14

_IP_SIZE = 24

_BOOTSTORE_CAP = 32
_DPEER_ENR_SEQ = 88
_DPEER_CHAIN_ID = 96
_DPEER_SIZE = 112

_BSTORE_CHAIN_ID = 0
_BSTORE_HEAD = 8
_BSTORE_COUNT = 16
_BSTORE_EVICTED = 24
_BSTORE_RECS = 32
_BSTORE_SIZE = 3616

_PEER_CAP = 32
_PEER_SCORE = 16
_PEER_ACTIVE = 40
_PEER_ENTRY_SIZE = 48
_PT_GRAYLISTED = 8
_PT_ENTRIES = 16
_PT_SIZE = 1552

_GATER_SIZE = 2848

_PMON_BAN_CAP = 32
_SCORE_Q16 = 65536
_PSCORE_OFF = 0
_PSCORE_LIGHT = 1
_PMON_DEFAULT_EPS = 10
_PMON_BAN_REFRESHED = 0
_PMON_BAN_NEW = 1
_PMON_BAN_PROTECTED = 2

_PBAN_PEER_ID = 0
_PBAN_UNTIL_NS = 16
_PBAN_ACTIVE = 24
_PBAN_SIZE = 32

_PMON_BAN_THRESH = 0
_PMON_BAN_DURATION_NS = 8
_PMON_DECAY_Q16 = 16
_PMON_DECAY_ZERO_EPS = 24
_PMON_DECAY_INTERVAL_NS = 32
_PMON_LAST_DECAY_NS = 40
_PMON_TOTAL_BANS = 48
_PMON_TOTAL_UNBANS = 56
_PMON_ACTIVE_BANS = 64
_PMON_BANS = 80
_PMON_SIZE = 1104


def _pin_stack(st: SymState) -> None:
    """Keep symbolic SP disjoint from concrete 0x10000000..0x70000000 regions."""
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v),
        z3.Extract(15, 8, v),
        z3.Extract(23, 16, v),
        z3.Extract(31, 24, v),
        z3.Extract(39, 32, v),
        z3.Extract(47, 40, v),
        z3.Extract(55, 48, v),
        z3.Extract(63, 56, v),
    )


def _clz64_spec(v: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(64)
    for i in range(64):
        bit = z3.Extract(i, i, v)
        res = z3.If(bit == z3.BitVecVal(1, 1), bv64(63 - i), res)
    return res


def _load256_be(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    w0 = _bswap64(load_le(mem, base + bv64(0), 8))
    w1 = _bswap64(load_le(mem, base + bv64(8), 8))
    w2 = _bswap64(load_le(mem, base + bv64(16), 8))
    w3 = _bswap64(load_le(mem, base + bv64(24), 8))
    return z3.Concat(w0, w1, w2, w3)


def _sp_saved(entry: SymState, st: SymState, frame: int, pairs: List[Tuple[int, int]]):
    conds = [
        st.sp == entry.sp - bv64(frame),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
    ]
    for off, reg in pairs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == entry.regs[reg])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_kademlia_xor_dist
# ---------------------------------------------------------------------------

def _setup_xor_dist(st: SymState) -> None:
    _pin_stack(st)
    out_p, a_p, b_p = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = out_p, a_p, b_p
    st.regions = [
        MemRegion("out", out_p, 32, writable=True),
        MemRegion("a", a_p, 32, writable=False),
        MemRegion("b", b_p, 32, writable=False),
    ]


def _post_xor_dist(entry: SymState, st: SymState) -> z3.BoolRef:
    out_p, a_p, b_p = entry.regs[0], entry.regs[1], entry.regs[2]
    eqs = [st.regs[0] == bv64(_MAKO_OK)]
    for off in (0, 8, 16, 24):
        wa = load_le(entry.mem, a_p + bv64(off), 8)
        wb = load_le(entry.mem, b_p + bv64(off), 8)
        eqs.append(load_le(st.mem, out_p + bv64(off), 8) == (wa ^ wb))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_kademlia_xor_dist",
    setup=_setup_xor_dist,
    postcond=_post_xor_dist,
))


# ---------------------------------------------------------------------------
# 2. mako_kademlia_log2_dist
# ---------------------------------------------------------------------------

def _setup_log2_dist(st: SymState) -> None:
    _pin_stack(st)
    a_p, b_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = a_p, b_p
    st.regions = [
        MemRegion("a", a_p, 32, writable=False),
        MemRegion("b", b_p, 32, writable=False),
    ]


def _post_log2_dist(entry: SymState, st: SymState) -> z3.BoolRef:
    a_p, b_p = entry.regs[0], entry.regs[1]
    d0 = load_le(entry.mem, a_p + bv64(0), 8) ^ load_le(entry.mem, b_p + bv64(0), 8)
    d1 = load_le(entry.mem, a_p + bv64(8), 8) ^ load_le(entry.mem, b_p + bv64(8), 8)
    d2 = load_le(entry.mem, a_p + bv64(16), 8) ^ load_le(entry.mem, b_p + bv64(16), 8)
    d3 = load_le(entry.mem, a_p + bv64(24), 8) ^ load_le(entry.mem, b_p + bv64(24), 8)
    expected = z3.If(
        d0 != 0,
        bv64(256) - _clz64_spec(_bswap64(d0)),
        z3.If(
            d1 != 0,
            bv64(192) - _clz64_spec(_bswap64(d1)),
            z3.If(
                d2 != 0,
                bv64(128) - _clz64_spec(_bswap64(d2)),
                z3.If(d3 != 0, bv64(64) - _clz64_spec(_bswap64(d3)), bv64(0)),
            ),
        ),
    )
    return z3.And(st.regs[0] == expected, z3.ULE(st.regs[0], bv64(256)))


register_spec(ProofSpec(
    name="mako_kademlia_log2_dist",
    setup=_setup_log2_dist,
    postcond=_post_log2_dist,
))


# ---------------------------------------------------------------------------
# 3. mako_kademlia_cmp_dist
# ---------------------------------------------------------------------------

def _setup_cmp_dist(st: SymState) -> None:
    _pin_stack(st)
    t_p, a_p, b_p = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = t_p, a_p, b_p
    st.regions = [
        MemRegion("target", t_p, 32, writable=False),
        MemRegion("a", a_p, 32, writable=False),
        MemRegion("b", b_p, 32, writable=False),
    ]


def _post_cmp_dist(entry: SymState, st: SymState) -> z3.BoolRef:
    t = _load256_be(entry.mem, entry.regs[0])
    a = _load256_be(entry.mem, entry.regs[1])
    b = _load256_be(entry.mem, entry.regs[2])
    da, db = t ^ a, t ^ b
    expected = z3.If(z3.ULT(da, db), bv64(-1), z3.If(z3.UGT(da, db), bv64(1), bv64(0)))
    return st.regs[0] == expected


register_spec(ProofSpec(
    name="mako_kademlia_cmp_dist",
    setup=_setup_cmp_dist,
    postcond=_post_cmp_dist,
))


# ---------------------------------------------------------------------------
# 4. mako_disc_node_id_from_pubkey
# ---------------------------------------------------------------------------

def _setup_node_id_from_pubkey(st: SymState) -> None:
    _pin_stack(st)
    out_p, pub_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = out_p, pub_p
    st.regions = [
        MemRegion("out", out_p, 32, writable=True),
        MemRegion("pub", pub_p, 64, writable=False),
    ]


def _call_keccak(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, "keccak_out")
        check_mem_access(st, st.regs[1], 64, False, obligations, "keccak_in")
        obligations.append(("keccak_len_64", st.regs[2] == bv64(64)))
        for off in (0, 8, 16, 24):
            h = z3.BitVec(f"nid_k_{off}_{st.pc}", 64)
            st.mem = st.mem.store(st.regs[0] + bv64(off), h, 8)
        clobber_caller_saved(st, "keccak")
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_disc_node_id_from_pubkey",
    setup=_setup_node_id_from_pubkey,
    postcond=lambda entry, st: st.regs[0] == bv64(_MAKO_OK),
    call_handler=_call_keccak,
))


# ---------------------------------------------------------------------------
# 5. mako_disc_verify_advertised_ip
# ---------------------------------------------------------------------------

_ADV_OK = z3.BitVec("adv_ip_ok", 64)
_ADV_FAM = z3.BitVec("adv_ip_fam", 64)
_ADV_HI = z3.BitVec("adv_ip_hi", 64)
_ADV_LO = z3.BitVec("adv_ip_lo", 64)
_OBS_OK = z3.BitVec("obs_ip_ok", 64)
_OBS_FAM = z3.BitVec("obs_ip_fam", 64)
_OBS_HI = z3.BitVec("obs_ip_hi", 64)
_OBS_LO = z3.BitVec("obs_ip_lo", 64)


def _setup_verify_adv_ip(st: SymState) -> None:
    _pin_stack(st)
    adv_p, obs_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = adv_p, obs_p
    st.regions = [
        MemRegion("adv", adv_p, _IP_SIZE, writable=False),
        MemRegion("obs", obs_p, _IP_SIZE, writable=False),
    ]
    st.path_conds.append(z3.Or(_ADV_OK == bv64(0), _ADV_OK == bv64(1)))
    st.path_conds.append(z3.Or(_OBS_OK == bv64(0), _OBS_OK == bv64(1)))


def _call_ip_norm(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_ip_load_norm":
        check_mem_access(st, st.regs[0], _IP_SIZE, False, obligations, "ip_norm")
        is_adv = z3.is_bv_value(st.regs[0]) and st.regs[0].as_long() == 0x10000000
        clobber_caller_saved(st, f"ipn_0x{st.pc:x}")
        if is_adv:
            st.regs[0], st.regs[1], st.regs[2], st.regs[3] = (
                _ADV_OK, _ADV_FAM, _ADV_HI, _ADV_LO,
            )
        else:
            st.regs[0], st.regs[1], st.regs[2], st.regs[3] = (
                _OBS_OK, _OBS_FAM, _OBS_HI, _OBS_LO,
            )
        return
    raise AssertionError(f"unexpected call {target}")


def _post_verify_adv_ip(entry: SymState, st: SymState) -> z3.BoolRef:
    same = z3.And(_ADV_FAM == _OBS_FAM, _ADV_HI == _OBS_HI, _ADV_LO == _OBS_LO)
    expected = z3.If(z3.And(_ADV_OK != 0, _OBS_OK != 0, same), bv64(1), bv64(0))
    return st.regs[0] == expected


register_spec(ProofSpec(
    name="mako_disc_verify_advertised_ip",
    setup=_setup_verify_adv_ip,
    postcond=_post_verify_adv_ip,
    call_handler=_call_ip_norm,
))


# ---------------------------------------------------------------------------
# 6. mako_bootstore_copy_rec
# ---------------------------------------------------------------------------

def _setup_bs_copy(st: SymState) -> None:
    _pin_stack(st)
    dst_p, src_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = dst_p, src_p
    st.regions = [
        MemRegion("dst", dst_p, _DPEER_SIZE, writable=True),
        MemRegion("src", src_p, _DPEER_SIZE, writable=False),
    ]


def _post_bs_copy(entry: SymState, st: SymState) -> z3.BoolRef:
    dst_p, src_p = entry.regs[0], entry.regs[1]
    eqs = [st.regs[0] == bv64(_MAKO_OK)]
    for off in range(0, _DPEER_SIZE, 8):
        eqs.append(
            load_le(st.mem, dst_p + bv64(off), 8) == load_le(entry.mem, src_p + bv64(off), 8)
        )
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_bootstore_copy_rec",
    setup=_setup_bs_copy,
    postcond=_post_bs_copy,
))


# ---------------------------------------------------------------------------
# 7. mako_bootstore_init
# ---------------------------------------------------------------------------

def _setup_bs_init(st: SymState) -> None:
    _pin_stack(st)
    bs_p = bv64(0x10000000)
    st.regs[0] = bs_p
    st.regions = [MemRegion("bs", bs_p, _BSTORE_SIZE, writable=True)]


def _post_bs_init(entry: SymState, st: SymState) -> z3.BoolRef:
    bs_p = entry.regs[0]
    return z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, bs_p + bv64(_BSTORE_CHAIN_ID), 8) == entry.regs[1],
        load_le(st.mem, bs_p + bv64(_BSTORE_HEAD), 8) == bv64(0),
        load_le(st.mem, bs_p + bv64(_BSTORE_COUNT), 8) == bv64(0),
        load_le(st.mem, bs_p + bv64(_BSTORE_EVICTED), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_bootstore_init",
    setup=_setup_bs_init,
    postcond=_post_bs_init,
))


# ---------------------------------------------------------------------------
# 8. mako_bootstore_find
# ---------------------------------------------------------------------------

def _setup_bs_find(st: SymState) -> None:
    _pin_stack(st)
    bs_p, nid_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = bs_p, nid_p
    st.regions = [
        MemRegion("bs", bs_p, _BSTORE_SIZE, writable=False),
        MemRegion("nid", nid_p, 32, writable=False),
    ]


def _inv_bs_find(entry: SymState, st: SymState) -> z3.BoolRef:
    bs_p = entry.regs[0]
    head = load_le(entry.mem, bs_p + bv64(_BSTORE_HEAD), 8)
    cnt = load_le(entry.mem, bs_p + bv64(_BSTORE_COUNT), 8)
    return z3.And(
        st.regs[2] == head,
        st.regs[3] == cnt,
        z3.ULT(st.regs[2], bv64(_BOOTSTORE_CAP)),
        z3.ULE(st.regs[3], bv64(_BOOTSTORE_CAP)),
        st.regs[8] == bs_p + bv64(_BSTORE_RECS),
        st.regs[9] == bv64(_DPEER_SIZE),
        z3.ULE(st.regs[10], st.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_bootstore_find",
    setup=_setup_bs_find,
    postcond=lambda entry, st: z3.Or(
        st.regs[0] == bv64(-1),
        z3.ULT(st.regs[0], bv64(_BOOTSTORE_CAP)),
    ),
    loops=[LoopInvariant(
        label=".Lbsf_loop",
        invariant=_inv_bs_find,
        variant=lambda entry, st: st.regs[3] - st.regs[10],
        havoc_regs=[10, 11, 12, 13, 14, 15, 16],
    )],
))


# ---------------------------------------------------------------------------
# 9. mako_bootstore_add
# ---------------------------------------------------------------------------

_BSA_ENR_RC = z3.BitVec("bsa_enr_rc", 64)


def _setup_bs_add(st: SymState) -> None:
    _pin_stack(st)
    bs_p, rec_p, op_p = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = bs_p, rec_p, op_p
    st.path_conds.append(z3.ULE(st.regs[3], bv64(64)))
    st.regions = [
        MemRegion("bs", bs_p, _BSTORE_SIZE, writable=True),
        MemRegion("rec", rec_p, _DPEER_SIZE, writable=False),
        MemRegion("op", op_p, 64, writable=False),
    ]


def _call_bs_add(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_enr_opstack_validate":
        clobber_caller_saved(st, "enr_val")
        st.regs[0] = _BSA_ENR_RC
        return
    if target == "mako_bootstore_find":
        check_mem_access(st, st.regs[0], _BSTORE_SIZE, False, obligations, "bsf_bs")
        check_mem_access(st, st.regs[1], 32, False, obligations, "bsf_nid")
        slot = z3.BitVec(f"bsf_slot_{st.pc}", 64)
        st.path_conds.append(z3.Or(slot == bv64(-1), z3.ULT(slot, bv64(_BOOTSTORE_CAP))))
        clobber_caller_saved(st, "bsf")
        st.regs[0] = slot
        return
    if target == "mako_bootstore_copy_rec":
        check_mem_access(st, st.regs[0], _DPEER_SIZE, True, obligations, "bscr_dst")
        check_mem_access(st, st.regs[1], _DPEER_SIZE, False, obligations, "bscr_src")
        for off in range(0, _DPEER_SIZE, 8):
            v = load_le(st.mem, st.regs[1] + bv64(off), 8)
            st.mem = st.mem.store(st.regs[0] + bv64(off), v, 8)
        clobber_caller_saved(st, "bscr")
        st.regs[0] = bv64(_MAKO_OK)
        return
    raise AssertionError(f"unexpected call {target}")


def _post_bs_add(entry: SymState, st: SymState) -> z3.BoolRef:
    bs_p = entry.regs[0]
    head0 = load_le(entry.mem, bs_p + bv64(_BSTORE_HEAD), 8)
    cnt0 = load_le(entry.mem, bs_p + bv64(_BSTORE_COUNT), 8)
    head1 = load_le(st.mem, bs_p + bv64(_BSTORE_HEAD), 8)
    cnt1 = load_le(st.mem, bs_p + bv64(_BSTORE_COUNT), 8)
    bad_hdr = z3.Or(z3.UGE(head0, bv64(_BOOTSTORE_CAP)), z3.UGT(cnt0, bv64(_BOOTSTORE_CAP)))
    return z3.And(
        z3.Implies(bad_hdr, st.regs[0] == bv64(_MAKO_ERR_INVALID)),
        z3.Implies(
            z3.And(z3.Not(bad_hdr), _BSA_ENR_RC != 0),
            st.regs[0] == bv64(_MAKO_ERR_INVALID),
        ),
        z3.Implies(
            z3.And(z3.Not(bad_hdr), _BSA_ENR_RC == 0),
            z3.And(
                st.regs[0] == bv64(_MAKO_OK),
                z3.ULT(head1, bv64(_BOOTSTORE_CAP)),
                z3.ULE(cnt1, bv64(_BOOTSTORE_CAP)),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_bootstore_add",
    setup=_setup_bs_add,
    postcond=_post_bs_add,
    call_handler=_call_bs_add,
))


# ---------------------------------------------------------------------------
# 10. mako_bootstore_filter_chain
# ---------------------------------------------------------------------------

def _setup_bs_filter(st: SymState) -> None:
    _pin_stack(st)
    bs_p, out_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[2] = bs_p, out_p
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_BOOTSTORE_CAP)))
    st.regions = [
        MemRegion("bs", bs_p, _BSTORE_SIZE, writable=False),
        MemRegion("out", out_p, _BOOTSTORE_CAP * 8, writable=True),
    ]


def _inv_bs_filter(entry: SymState, st: SymState) -> z3.BoolRef:
    bs_p = entry.regs[0]
    head = load_le(entry.mem, bs_p + bv64(_BSTORE_HEAD), 8)
    cnt = load_le(entry.mem, bs_p + bv64(_BSTORE_COUNT), 8)
    return z3.And(
        st.regs[1] == entry.regs[1],
        st.regs[2] == entry.regs[2],
        st.regs[3] == entry.regs[3],
        st.regs[4] == head,
        st.regs[5] == cnt,
        z3.ULT(st.regs[4], bv64(_BOOTSTORE_CAP)),
        z3.ULE(st.regs[5], bv64(_BOOTSTORE_CAP)),
        st.regs[6] == bs_p + bv64(_BSTORE_RECS),
        st.regs[7] == bv64(_DPEER_SIZE),
        z3.ULE(st.regs[8], st.regs[5]),
        z3.ULE(st.regs[9], st.regs[8]),
        z3.ULE(st.regs[9], st.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_bootstore_filter_chain",
    setup=_setup_bs_filter,
    postcond=lambda entry, st: z3.And(
        z3.ULE(st.regs[0], entry.regs[3]),
        z3.ULE(st.regs[0], bv64(_BOOTSTORE_CAP)),
    ),
    loops=[LoopInvariant(
        label=".Lbsfc_loop",
        invariant=_inv_bs_filter,
        variant=lambda entry, st: st.regs[5] - st.regs[8],
        havoc_regs=[8, 9, 10, 11, 12],
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 11. mako_bootstore_find_nearest_unvisited
# ---------------------------------------------------------------------------

def _setup_bs_nearest(st: SymState) -> None:
    _pin_stack(st)
    bs_p, tgt_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = bs_p, tgt_p
    st.regions = [
        MemRegion("bs", bs_p, _BSTORE_SIZE, writable=False),
        MemRegion("tgt", tgt_p, 32, writable=False),
    ]


def _call_cmp_dist(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_kademlia_cmp_dist":
        check_mem_access(st, st.regs[0], 32, False, obligations, "cmp_t")
        check_mem_access(st, st.regs[1], 32, False, obligations, "cmp_a")
        check_mem_access(st, st.regs[2], 32, False, obligations, "cmp_b")
        rc = z3.BitVec(f"cmp_rc_{st.pc}", 64)
        st.path_conds.append(z3.Or(rc == bv64(-1), rc == bv64(0), rc == bv64(1)))
        clobber_caller_saved(st, "cmp")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_bs_nearest(entry: SymState, st: SymState) -> z3.BoolRef:
    bs_p = entry.regs[0]
    recs = bs_p + bv64(_BSTORE_RECS)
    head = load_le(entry.mem, bs_p + bv64(_BSTORE_HEAD), 8)
    cnt = load_le(entry.mem, bs_p + bv64(_BSTORE_COUNT), 8)
    saved = _sp_saved(entry, st, 80, [
        (16, 19), (24, 20), (32, 21), (40, 22),
        (48, 23), (56, 24), (64, 25), (72, 26),
    ])
    best_ok = z3.Or(
        st.regs[25] == bv64(-1),
        z3.And(
            z3.ULT(st.regs[25], bv64(_BOOTSTORE_CAP)),
            st.regs[26] == recs + st.regs[25] * bv64(_DPEER_SIZE),
        ),
    )
    return z3.And(
        *saved,
        st.regs[19] == recs,
        st.regs[20] == entry.regs[1],
        st.regs[21] == entry.regs[2],
        st.regs[22] == head,
        st.regs[23] == cnt,
        z3.ULT(st.regs[22], bv64(_BOOTSTORE_CAP)),
        z3.ULE(st.regs[23], bv64(_BOOTSTORE_CAP)),
        z3.ULE(st.regs[24], st.regs[23]),
        best_ok,
    )


register_spec(ProofSpec(
    name="mako_bootstore_find_nearest_unvisited",
    setup=_setup_bs_nearest,
    postcond=lambda entry, st: z3.Or(
        st.regs[0] == bv64(-1),
        z3.ULT(st.regs[0], bv64(_BOOTSTORE_CAP)),
    ),
    call_handler=_call_cmp_dist,
    loops=[LoopInvariant(
        label=".Lbfn_loop",
        invariant=_inv_bs_nearest,
        variant=lambda entry, st: st.regs[23] - st.regs[24],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 24, 25, 26],
        havoc_sp=True,
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 12. mako_bootstore_closest
# ---------------------------------------------------------------------------

def _setup_bs_closest(st: SymState) -> None:
    _pin_stack(st)
    bs_p, tgt_p, out_p = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = bs_p, tgt_p, out_p
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_BOOTSTORE_CAP)))
    st.regions = [
        MemRegion("bs", bs_p, _BSTORE_SIZE, writable=False),
        MemRegion("tgt", tgt_p, 32, writable=False),
        MemRegion("out", out_p, _BOOTSTORE_CAP * 8, writable=True),
    ]


def _call_nearest(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_bootstore_find_nearest_unvisited":
        check_mem_access(st, st.regs[0], _BSTORE_SIZE, False, obligations, "nr_bs")
        check_mem_access(st, st.regs[1], 32, False, obligations, "nr_tgt")
        slot = z3.BitVec(f"nr_slot_{st.pc}", 64)
        st.path_conds.append(z3.Or(slot == bv64(-1), z3.ULT(slot, bv64(_BOOTSTORE_CAP))))
        clobber_caller_saved(st, "nr")
        st.regs[0] = slot
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_bs_closest(entry: SymState, st: SymState) -> z3.BoolRef:
    bs_p = entry.regs[0]
    cnt = load_le(entry.mem, bs_p + bv64(_BSTORE_COUNT), 8)
    k = entry.regs[3]
    limit = z3.If(z3.ULT(k, cnt), k, cnt)
    saved = _sp_saved(entry, st, 80, [
        (16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24), (64, 25),
    ])
    return z3.And(
        *saved,
        st.regs[19] == bs_p,
        st.regs[20] == entry.regs[1],
        st.regs[21] == entry.regs[2],
        st.regs[22] == limit,
        z3.ULE(st.regs[22], bv64(_BOOTSTORE_CAP)),
        z3.ULE(st.regs[22], k),
        z3.ULE(st.regs[24], st.regs[22]),
        st.regs[25] == bv64(1),
    )


register_spec(ProofSpec(
    name="mako_bootstore_closest",
    setup=_setup_bs_closest,
    postcond=lambda entry, st: z3.And(
        z3.ULE(st.regs[0], entry.regs[3]),
        z3.ULE(st.regs[0], bv64(_BOOTSTORE_CAP)),
    ),
    call_handler=_call_nearest,
    loops=[LoopInvariant(
        label=".Lbcl_loop",
        invariant=_inv_bs_closest,
        variant=lambda entry, st: st.regs[22] - st.regs[24],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 24],
        havoc_sp=True,
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 13. mako_pmon_init
# ---------------------------------------------------------------------------

def _setup_pmon_init(st: SymState) -> None:
    _pin_stack(st)
    pm_p = bv64(0x10000000)
    st.regs[0] = pm_p
    st.regions = [MemRegion("pmon", pm_p, _PMON_SIZE, writable=True)]


def _inv_pmon_init(entry: SymState, st: SymState) -> z3.BoolRef:
    pm_p = entry.regs[0]
    return z3.And(
        st.regs[0] == pm_p,
        st.regs[6] == pm_p + bv64(_PMON_BANS),
        z3.ULE(st.regs[7], bv64(_PMON_BAN_CAP)),
        load_le(st.mem, pm_p + bv64(_PMON_BAN_THRESH), 8) == entry.regs[1],
        load_le(st.mem, pm_p + bv64(_PMON_BAN_DURATION_NS), 8) == entry.regs[2],
        load_le(st.mem, pm_p + bv64(_PMON_DECAY_Q16), 8) == entry.regs[3],
        load_le(st.mem, pm_p + bv64(_PMON_DECAY_ZERO_EPS), 8) == bv64(_PMON_DEFAULT_EPS),
        load_le(st.mem, pm_p + bv64(_PMON_DECAY_INTERVAL_NS), 8) == entry.regs[4],
        load_le(st.mem, pm_p + bv64(_PMON_LAST_DECAY_NS), 8) == bv64(0),
        load_le(st.mem, pm_p + bv64(_PMON_TOTAL_BANS), 8) == bv64(0),
        load_le(st.mem, pm_p + bv64(_PMON_TOTAL_UNBANS), 8) == bv64(0),
        load_le(st.mem, pm_p + bv64(_PMON_ACTIVE_BANS), 8) == bv64(0),
    )


def _post_pmon_init(entry: SymState, st: SymState) -> z3.BoolRef:
    pm_p = entry.regs[0]
    return z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, pm_p + bv64(_PMON_BAN_THRESH), 8) == entry.regs[1],
        load_le(st.mem, pm_p + bv64(_PMON_BAN_DURATION_NS), 8) == entry.regs[2],
        load_le(st.mem, pm_p + bv64(_PMON_DECAY_Q16), 8) == entry.regs[3],
        load_le(st.mem, pm_p + bv64(_PMON_DECAY_ZERO_EPS), 8) == bv64(_PMON_DEFAULT_EPS),
        load_le(st.mem, pm_p + bv64(_PMON_DECAY_INTERVAL_NS), 8) == entry.regs[4],
        load_le(st.mem, pm_p + bv64(_PMON_LAST_DECAY_NS), 8) == bv64(0),
        load_le(st.mem, pm_p + bv64(_PMON_ACTIVE_BANS), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_pmon_init",
    setup=_setup_pmon_init,
    postcond=_post_pmon_init,
    loops=[LoopInvariant(
        label=".Lpmi_loop",
        invariant=_inv_pmon_init,
        variant=lambda entry, st: bv64(_PMON_BAN_CAP) - st.regs[7],
        havoc_regs=[7, 8],
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 14. mako_pmon_decay_score
# ---------------------------------------------------------------------------

def _scaled_q16(mag: z3.BitVecRef, q16: z3.BitVecRef, eps: z3.BitVecRef) -> z3.BitVecRef:
    lo = mag * q16
    hi = z3.Extract(127, 64, z3.ZeroExt(64, mag) * z3.ZeroExt(64, q16))
    dec_mag = z3.LShR(lo, bv64(16)) | (hi << bv64(48))
    return z3.If(z3.ULT(dec_mag, eps), bv64(0), dec_mag)


def _post_decay_score(entry: SymState, st: SymState) -> z3.BoolRef:
    score, q16, eps = entry.regs[0], entry.regs[1], entry.regs[2]
    pos_out = _scaled_q16(score, q16, eps)
    neg_out = -_scaled_q16(-score, q16, eps)
    return z3.And(
        z3.Implies(z3.UGE(q16, bv64(_SCORE_Q16)), st.regs[0] == score),
        z3.Implies(z3.And(z3.ULT(q16, bv64(_SCORE_Q16)), score >= bv64(0)), st.regs[0] == pos_out),
        z3.Implies(z3.And(z3.ULT(q16, bv64(_SCORE_Q16)), score < bv64(0)), st.regs[0] == neg_out),
    )


register_spec(ProofSpec(
    name="mako_pmon_decay_score",
    setup=lambda st: None,
    postcond=_post_decay_score,
))


# ---------------------------------------------------------------------------
# 15. mako_pmon_is_banned
# ---------------------------------------------------------------------------

def _setup_pmon_is_banned(st: SymState) -> None:
    _pin_stack(st)
    pm_p, pid_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = pm_p, pid_p
    st.regions = [
        MemRegion("pmon", pm_p, _PMON_SIZE, writable=False),
        MemRegion("pid", pid_p, 16, writable=False),
    ]


def _inv_pmon_is_banned(entry: SymState, st: SymState) -> z3.BoolRef:
    pm_p = entry.regs[0]
    return z3.And(
        st.regs[2] == entry.regs[2],
        st.regs[5] == pm_p + bv64(_PMON_BANS),
        z3.ULE(st.regs[6], bv64(_PMON_BAN_CAP)),
    )


register_spec(ProofSpec(
    name="mako_pmon_is_banned",
    setup=_setup_pmon_is_banned,
    postcond=lambda entry, st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
    loops=[LoopInvariant(
        label=".Lpmib_loop",
        invariant=_inv_pmon_is_banned,
        variant=lambda entry, st: bv64(_PMON_BAN_CAP) - st.regs[6],
        havoc_regs=[6, 7, 8, 9, 10, 11],
    )],
))


# ---------------------------------------------------------------------------
# 16. mako_pmon_ban_peer
# ---------------------------------------------------------------------------

_PMBP_PROT = z3.BitVec("pmbp_prot", 64)


def _setup_pmon_ban_peer(st: SymState) -> None:
    _pin_stack(st)
    pm_p, g_p, pid_p = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = pm_p, g_p, pid_p
    st.regions = [
        MemRegion("pmon", pm_p, _PMON_SIZE, writable=True),
        MemRegion("gater", g_p, _GATER_SIZE, writable=True),
        MemRegion("pid", pid_p, 16, writable=False),
    ]
    st.path_conds.append(z3.Or(_PMBP_PROT == bv64(0), _PMBP_PROT == bv64(1)))


def _call_pmon_ban_peer(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_gater_is_peer_protected":
        check_mem_access(st, st.regs[0], _GATER_SIZE, False, obligations, "gprot_g")
        check_mem_access(st, st.regs[1], 16, False, obligations, "gprot_pid")
        clobber_caller_saved(st, "gprot")
        st.regs[0] = _PMBP_PROT
        return
    if target == "mako_gater_block_peer":
        check_mem_access(st, st.regs[0], _GATER_SIZE, True, obligations, "gblk_g")
        check_mem_access(st, st.regs[1], 16, False, obligations, "gblk_pid")
        rc = z3.BitVec(f"gblk_rc_{st.pc}", 64)
        clobber_caller_saved(st, "gblk")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_pmon_ban_peer(entry: SymState, st: SymState) -> z3.BoolRef:
    pm_p = entry.regs[0]
    saved = _sp_saved(entry, st, 80, [
        (16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24), (64, 25),
    ])
    free_ok = z3.Or(st.regs[8] == bv64(-1), z3.ULT(st.regs[8], bv64(_PMON_BAN_CAP)))
    return z3.And(
        *saved,
        _PMBP_PROT == bv64(0),
        st.regs[19] == pm_p,
        st.regs[20] == entry.regs[1],
        st.regs[21] == entry.regs[2],
        st.regs[6] == pm_p + bv64(_PMON_BANS),
        z3.ULE(st.regs[7], bv64(_PMON_BAN_CAP)),
        free_ok,
    )


def _post_pmon_ban_peer(entry: SymState, st: SymState) -> z3.BoolRef:
    rc = st.regs[0]
    valid_rc = z3.Or(
        rc == bv64(_PMON_BAN_REFRESHED),
        rc == bv64(_PMON_BAN_NEW),
        rc == bv64(_PMON_BAN_PROTECTED),
        rc == bv64(_MAKO_ERR_FULL),
    )
    return z3.And(
        valid_rc,
        z3.Implies(_PMBP_PROT != 0, rc == bv64(_PMON_BAN_PROTECTED)),
    )


register_spec(ProofSpec(
    name="mako_pmon_ban_peer",
    setup=_setup_pmon_ban_peer,
    postcond=_post_pmon_ban_peer,
    call_handler=_call_pmon_ban_peer,
    loops=[LoopInvariant(
        label=".Lpmbp_loop",
        invariant=_inv_pmon_ban_peer,
        variant=lambda entry, st: bv64(_PMON_BAN_CAP) - st.regs[7],
        havoc_regs=[7, 8, 9, 10, 11, 12],
        havoc_sp=True,
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 17. mako_pmon_expire_bans
# ---------------------------------------------------------------------------

def _setup_pmon_expire(st: SymState) -> None:
    _pin_stack(st)
    pm_p, g_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = pm_p, g_p
    st.regions = [
        MemRegion("pmon", pm_p, _PMON_SIZE, writable=True),
        MemRegion("gater", g_p, _GATER_SIZE, writable=True),
    ]


def _call_unblock(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_gater_unblock_peer":
        check_mem_access(st, st.regs[0], _GATER_SIZE, True, obligations, "gunb_g")
        check_mem_access(st, st.regs[1], 16, False, obligations, "gunb_pid")
        rc = z3.BitVec(f"gunb_rc_{st.pc}", 64)
        clobber_caller_saved(st, "gunb")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_pmon_expire(entry: SymState, st: SymState) -> z3.BoolRef:
    pm_p = entry.regs[0]
    saved = _sp_saved(entry, st, 64, [
        (16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24),
    ])
    return z3.And(
        *saved,
        st.regs[19] == pm_p,
        st.regs[20] == entry.regs[1],
        st.regs[21] == entry.regs[2],
        st.regs[22] == pm_p + bv64(_PMON_BANS),
        z3.ULE(st.regs[23], bv64(_PMON_BAN_CAP)),
        z3.ULE(st.regs[24], st.regs[23]),
    )


register_spec(ProofSpec(
    name="mako_pmon_expire_bans",
    setup=_setup_pmon_expire,
    postcond=lambda entry, st: z3.ULE(st.regs[0], bv64(_PMON_BAN_CAP)),
    call_handler=_call_unblock,
    loops=[LoopInvariant(
        label=".Lpmeb_loop",
        invariant=_inv_pmon_expire,
        variant=lambda entry, st: bv64(_PMON_BAN_CAP) - st.regs[23],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 24],
        havoc_sp=True,
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 18. mako_pmon_decay_table
# ---------------------------------------------------------------------------

def _setup_pmon_decay_table(st: SymState) -> None:
    _pin_stack(st)
    pm_p, pt_p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = pm_p, pt_p
    st.regions = [
        MemRegion("pmon", pm_p, _PMON_SIZE, writable=True),
        MemRegion("pt", pt_p, _PT_SIZE, writable=True),
    ]


def _call_decay_score(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_pmon_decay_score":
        res = z3.BitVec(f"ds_{st.pc}", 64)
        clobber_caller_saved(st, "ds")
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_pmon_decay_table(entry: SymState, st: SymState) -> z3.BoolRef:
    pt_p = entry.regs[1]
    saved = _sp_saved(entry, st, 80, [
        (16, 19), (24, 20), (32, 21), (40, 22),
        (48, 23), (56, 24), (64, 25), (72, 26),
    ])
    return z3.And(
        *saved,
        st.regs[19] == pt_p,
        st.regs[20] == pt_p + bv64(_PT_ENTRIES),
        z3.ULE(st.regs[23], bv64(_PEER_CAP)),
        z3.ULE(st.regs[24], st.regs[23]),
        st.regs[25] == bv64(-40000),
    )


register_spec(ProofSpec(
    name="mako_pmon_decay_table",
    setup=_setup_pmon_decay_table,
    postcond=lambda entry, st: z3.ULE(st.regs[0], bv64(_PEER_CAP)),
    call_handler=_call_decay_score,
    loops=[LoopInvariant(
        label=".Lpmdt_loop",
        invariant=_inv_pmon_decay_table,
        variant=lambda entry, st: bv64(_PEER_CAP) - st.regs[23],
        havoc_regs=[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 24, 26,
        ],
        havoc_sp=True,
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 19. mako_pmon_sweep
# ---------------------------------------------------------------------------

def _setup_pmon_sweep(st: SymState) -> None:
    _pin_stack(st)
    pm_p, pt_p, g_p = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = pm_p, pt_p, g_p
    st.regions = [
        MemRegion("pmon", pm_p, _PMON_SIZE, writable=True),
        MemRegion("pt", pt_p, _PT_SIZE, writable=True),
        MemRegion("gater", g_p, _GATER_SIZE, writable=True),
    ]


def _call_pmon_sweep(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_pmon_expire_bans":
        check_mem_access(st, st.regs[0], _PMON_SIZE, True, obligations, "sw_eb_pm")
        check_mem_access(st, st.regs[1], _GATER_SIZE, True, obligations, "sw_eb_g")
        rc = z3.BitVec(f"sw_eb_{st.pc}", 64)
        clobber_caller_saved(st, "sw_eb")
        st.regs[0] = rc
        return
    if target == "mako_pmon_decay_table":
        check_mem_access(st, st.regs[0], _PMON_SIZE, True, obligations, "sw_dt_pm")
        check_mem_access(st, st.regs[1], _PT_SIZE, True, obligations, "sw_dt_pt")
        rc = z3.BitVec(f"sw_dt_{st.pc}", 64)
        clobber_caller_saved(st, "sw_dt")
        st.regs[0] = rc
        return
    if target == "mako_pmon_ban_peer":
        check_mem_access(st, st.regs[0], _PMON_SIZE, True, obligations, "sw_bp_pm")
        check_mem_access(st, st.regs[1], _GATER_SIZE, True, obligations, "sw_bp_g")
        check_mem_access(st, st.regs[2], 16, False, obligations, "sw_bp_pid")
        rc = z3.BitVec(f"sw_bp_{st.pc}", 64)
        clobber_caller_saved(st, "sw_bp")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_pmon_sweep(entry: SymState, st: SymState) -> z3.BoolRef:
    pm_p, pt_p, g_p = entry.regs[0], entry.regs[1], entry.regs[2]
    saved = _sp_saved(entry, st, 80, [
        (16, 19), (24, 20), (32, 21), (40, 22),
        (48, 23), (56, 24), (64, 25), (72, 26),
    ])
    return z3.And(
        *saved,
        st.regs[19] == pm_p,
        st.regs[20] == pt_p,
        st.regs[21] == g_p,
        st.regs[22] == entry.regs[3],
        st.regs[26] == pt_p + bv64(_PT_ENTRIES),
        z3.ULE(st.regs[23], bv64(_PEER_CAP)),
        z3.ULE(st.regs[24], st.regs[23]),
    )


register_spec(ProofSpec(
    name="mako_pmon_sweep",
    setup=_setup_pmon_sweep,
    postcond=lambda entry, st: z3.ULE(st.regs[0], bv64(_PEER_CAP)),
    call_handler=_call_pmon_sweep,
    loops=[LoopInvariant(
        label=".Lpms_loop",
        invariant=_inv_pmon_sweep,
        variant=lambda entry, st: bv64(_PEER_CAP) - st.regs[23],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 24],
        havoc_sp=True,
        havoc_mem=True,
    )],
))


# ---------------------------------------------------------------------------
# 20. mako_pmon_gossip_thresholds
# ---------------------------------------------------------------------------

def _setup_gossip_thresh(st: SymState) -> None:
    _pin_stack(st)
    out_p = bv64(0x10000000)
    st.regs[1] = out_p
    st.regions = [MemRegion("out", out_p, 40, writable=True)]


def _post_gossip_thresh(entry: SymState, st: SymState) -> z3.BoolRef:
    lvl, out_p = entry.regs[0], entry.regs[1]
    off_ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, out_p + bv64(0), 8) == bv64(0),
        load_le(st.mem, out_p + bv64(8), 8) == bv64(0),
        load_le(st.mem, out_p + bv64(16), 8) == bv64(0),
        load_le(st.mem, out_p + bv64(24), 8) == bv64(0),
        load_le(st.mem, out_p + bv64(32), 8) == bv64(0),
    )
    light_ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, out_p + bv64(0), 8) == bv64(-10000),
        load_le(st.mem, out_p + bv64(8), 8) == bv64(-40000),
        load_le(st.mem, out_p + bv64(16), 8) == bv64(-40000),
        load_le(st.mem, out_p + bv64(24), 8) == bv64(20000),
        load_le(st.mem, out_p + bv64(32), 8) == bv64(50),
    )
    return z3.And(
        z3.Implies(lvl == bv64(_PSCORE_OFF), off_ok),
        z3.Implies(lvl == bv64(_PSCORE_LIGHT), light_ok),
        z3.Implies(
            z3.And(lvl != bv64(_PSCORE_OFF), lvl != bv64(_PSCORE_LIGHT)),
            st.regs[0] == bv64(_MAKO_ERR_INVALID),
        ),
    )


register_spec(ProofSpec(
    name="mako_pmon_gossip_thresholds",
    setup=_setup_gossip_thresh,
    postcond=_post_gossip_thresh,
))
