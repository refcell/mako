"""100% formal machine-code proofs for BatchComposer (src/batcher/encoder/composer.S)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

SBATCH_SIZE = 96


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    rname: str,
) -> None:
    allowed = []
    for reg in st.regions:
        if reg.name != rname:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc_heap_keep_frame(st: SymState, frame_size: int) -> None:
    stack_writes = []
    covered = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            stack_writes.append((wa, wv, wl))
            if wl == 8:
                covered.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in covered:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"cpmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


def _frame_saved_eqs(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    base = e.sp - bv64(frame)
    eqs = [
        st.sp == base,
        load_le(st.mem, base + bv64(0), 8) == e.regs[29],
        load_le(st.mem, base + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(regs):
        eqs.append(load_le(st.mem, base + bv64(16 + idx * 8), 8) == e.regs[r])
    return eqs


# ---------------------------------------------------------------------------
# 1. mako_composer_filter_txs_rlp
# ---------------------------------------------------------------------------
def _setup_filter(st: SymState) -> None:
    st.regions.extend([
        MemRegion("txs", st.regs[0], st.regs[1] << bv64(4), writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


def _pre_filter(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[1], bv64(1 << 20)), z3.ULE(st.regs[3], bv64(1 << 28)))


def _ch_filter(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"cf_ld_0x{pc:x}", "txs")
        clobber_caller_saved(st, f"cfld_{st.steps}")
        st.regs[0] = z3.BitVec(f"cfld_v_{st.steps}", 64)
    elif target == "mako_batcher_load_u8":
        clobber_caller_saved(st, f"cfu8_{st.steps}")
        b = z3.BitVec(f"cfu8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_rlp_encode_bytes":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"cf_eb_0x{pc:x}", "dst")
        cap = st.regs[1]
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"cfeb_{st.steps}")
        ok = z3.Bool(f"cfeb_ok_{st.steps}")
        nb = z3.BitVec(f"cfeb_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULE(nb, cap)))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_filter(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.UGE(e.regs[1], bv64(1)),
        z3.UGE(st.regs[23], bv64(1)),
        z3.ULE(st.regs[23], e.regs[1]),
        z3.ULE(st.regs[24], e.regs[3]),
    )


def _var_filter(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[23]


def _post_filter(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3]))


# ---------------------------------------------------------------------------
# 2. mako_composer_single_batch_len & mako_composer_encode_single_batch
# ---------------------------------------------------------------------------
def _setup_sb_len(st: SymState) -> None:
    st.regions.extend([
        MemRegion("sb", st.regs[0], bv64(SBATCH_SIZE), writable=False),
        MemRegion("out", st.regs[1], bv64(8), writable=True),
    ])


def _ch_sb_len(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"sl_ld_0x{pc:x}", "sb")
        clobber_caller_saved(st, f"slld_{st.steps}")
        v = z3.BitVec(f"slld_v_{st.steps}", 64)
        st.path_conds.append(z3.ULE(v, bv64(1 << 28)))
        st.regs[0] = v
    elif target in ("mako_rlp_u64_len", "mako_rlp_header_len"):
        clobber_caller_saved(st, f"sll_{st.steps}")
        nb = z3.BitVec(f"sll_n_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(nb, bv64(1)), z3.ULE(nb, bv64(9))))
        st.regs[0] = nb
    elif target == "mako_batcher_store_u64_opt":
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"sls_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_sb_len(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.UGE(r.regs[0], bv64(70))


_SB_TXS_PTR = z3.BitVec("csb_txs_ptr", 64)
_SB_TXS_LEN = z3.BitVec("csb_txs_len", 64)


def _setup_sb_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("sb", st.regs[0], bv64(SBATCH_SIZE), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
        MemRegion("txs", _SB_TXS_PTR, _SB_TXS_LEN, writable=False),
    ])


def _pre_sb_enc(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[2], bv64(1 << 28)), z3.ULE(_SB_TXS_LEN, bv64(1 << 28)))


def _ch_sb_enc(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_composer_single_batch_len":
        _chk(st, st.regs[0], bv64(SBATCH_SIZE), False, obs, f"ce_l_0x{pc:x}", "sb")
        out_p = st.regs[1]
        _havoc_heap_keep_frame(st, 80)
        outer = z3.BitVec(f"ce_op_{st.steps}", 64)
        tot = z3.BitVec(f"ce_tot_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(outer, bv64(69) + _SB_TXS_LEN),
            z3.ULE(outer, bv64(1 << 28)),
            z3.UGE(tot, outer + bv64(2)),
            z3.ULE(tot, outer + bv64(10)),
        ))
        st.mem = st.mem.store(out_p, outer, 8)
        clobber_caller_saved(st, f"cel_{st.steps}")
        st.regs[0] = tot
    elif target == "mako_batcher_store_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), True, obs, f"ce_b0_0x{pc:x}", "dst")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"ceb0_{st.steps}")
    elif target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"ce_ld_0x{pc:x}", "sb")
        off = st.regs[1]
        clobber_caller_saved(st, f"celd_{st.steps}")
        v = z3.BitVec(f"celd_v_{st.steps}", 64)
        st.regs[0] = z3.If(
            off == bv64(80), _SB_TXS_PTR, z3.If(off == bv64(88), _SB_TXS_LEN, v)
        )
    elif target in ("mako_rlp_encode_list_header", "mako_rlp_encode_u64"):
        _chk(st, st.regs[0], st.regs[1], True, obs, f"ce_r_0x{pc:x}", "dst")
        cap = st.regs[1]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"cer_{st.steps}")
        ok = z3.Bool(f"cer_ok_{st.steps}")
        nb = z3.BitVec(f"cer_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(
            ok, z3.And(z3.UGE(nb, bv64(1)), z3.ULE(nb, bv64(9)), z3.ULE(nb, cap))
        ))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    elif target == "mako_rlp_encode_b256":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"ce_bd_0x{pc:x}", "dst")
        _chk(st, st.regs[2], bv64(32), False, obs, f"ce_bs_0x{pc:x}", "sb")
        cap = st.regs[1]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"ceb_{st.steps}")
        ok = z3.UGE(cap, bv64(33))
        st.regs[0] = z3.If(ok, bv64(33), bv64(-4))
    elif target == "mako_batcher_memcpy":
        _chk(st, st.regs[0], st.regs[2], True, obs, f"ce_md_0x{pc:x}", "dst")
        _chk(st, st.regs[1], st.regs[2], False, obs, f"ce_ms_0x{pc:x}", "txs")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"cem_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_sb_enc(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[2]))


register_spec(ProofSpec(
    name="mako_composer_filter_txs_rlp",
    setup=_setup_filter,
    precond=_pre_filter,
    call_handler=_ch_filter,
    loops=(LoopInvariant(
        ".Lcft_loop", _inv_filter, _var_filter,
        (0, 1, 2, 3, 23, 24, 25, 26), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_filter,
))
register_spec(ProofSpec(
    name="mako_composer_single_batch_len",
    setup=_setup_sb_len,
    call_handler=_ch_sb_len,
    postcond=_post_sb_len,
))
register_spec(ProofSpec(
    name="mako_composer_encode_single_batch",
    setup=_setup_sb_enc,
    precond=_pre_sb_enc,
    call_handler=_ch_sb_enc,
    postcond=_post_sb_enc,
))
