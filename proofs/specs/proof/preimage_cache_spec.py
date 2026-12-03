"""100% formal machine-code proofs for src/proof/preimage/cache.S (CachingOracle)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_IO = bv64(-12)
_MAKO_ERR_NOT_FOUND = bv64(-13)
_MAKO_ERR_FULL = bv64(-14)


# --- 1. mako_preimage_cache_init ---

register_spec(ProofSpec(
    name="mako_preimage_cache_init",
    setup=lambda st: st.regions.append(MemRegion("co", st.regs[0], bv64(64), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(48), 8) == bv64(0),
    ),
))


# --- 2. mako_preimage_cache_flush ---

def _setup_flush(st: SymState) -> None:
    st_p = z3.BitVec("cf_store", 64)
    st.sym_addrs["st_p"] = st_p
    st.mem = st.mem.store(st.regs[0] + bv64(16), st_p, 8)
    st.regions.append(MemRegion("co", st.regs[0], bv64(64), writable=True))
    st.regions.append(MemRegion("store", st_p, bv64(48), writable=True))


register_spec(ProofSpec(
    name="mako_preimage_cache_flush",
    setup=_setup_flush,
    precond=lambda st: z3.Or(
        z3.ULE(st.regs[0] + bv64(64), st.sym_addrs["st_p"]),
        z3.ULE(st.sym_addrs["st_p"] + bv64(48), st.regs[0]),
    ),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.sym_addrs["st_p"] + bv64(16), 8) == bv64(0),
        load_le(r.mem, e.sym_addrs["st_p"] + bv64(40), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(40), 8)
        == load_le(e.mem, e.regs[0] + bv64(40), 8) + bv64(1),
    ),
))


# --- Shared cache call handler ---

def _cache_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c_sp_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"csp_{st.steps}")
        res = z3.BitVec(f"csp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c_sg_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"c_sg_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"c_sg_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"csg_{st.steps}")
        res = z3.BitVec(f"csg_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_NOT_FOUND))
        st.regs[0] = res
        return
    if target == "mako_preimage_cache_flush":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"c_fl_0x{st.pc:x}")
        clobber_caller_saved(st, f"cfl_{st.steps}")
        return
    if target == "mako_preimage_cache_insert":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"c_in_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c_ik_0x{st.pc:x}")
        clobber_caller_saved(st, f"cin_{st.steps}")
        return
    if target == "mako_preimage_hint_write":
        clobber_caller_saved(st, f"chw_{st.steps}")
        res = z3.BitVec(f"chw_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_oracle_get":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c_og_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"c_og_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"cog_{st.steps}")
        res = z3.BitVec(f"cog_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_oracle_get_exact":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c_oe_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"coe_{st.steps}")
        res = z3.BitVec(f"coe_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS, res == _MAKO_ERR_IO,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_copy_ret":
        ret_v = st.regs[3]
        clobber_caller_saved(st, f"ccp_{st.steps}")
        st.regs[0] = ret_v
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_preimage_cache_insert",
    setup=lambda st: (
        st.regions.append(MemRegion("co", st.regs[0], bv64(64), writable=True)),
        st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("val", st.regs[2], st.regs[3], writable=False)),
    ),
    call_handler=_cache_call,
))

register_spec(ProofSpec(
    name="mako_preimage_cache_hint",
    setup=lambda st: (
        st.regions.append(MemRegion("co", st.regs[0], bv64(64), writable=True)),
        st.regions.append(MemRegion("hint", st.regs[1], st.regs[2], writable=False)),
    ),
    call_handler=_cache_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_BOUNDS, r.regs[0] == _MAKO_ERR_IO,
    ),
))

register_spec(ProofSpec(
    name="mako_preimage_cache_get",
    setup=lambda st: (
        st.regions.append(MemRegion("co", st.regs[0], bv64(64), writable=True)),
        st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("buf", st.regs[2], st.regs[3], writable=True)),
        st.regions.append(MemRegion("out_len", st.regs[4], bv64(8), writable=True)),
    ),
    call_handler=_cache_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))

register_spec(ProofSpec(
    name="mako_preimage_cache_get_exact",
    setup=lambda st: (
        st.regions.append(MemRegion("co", st.regs[0], bv64(64), writable=True)),
        st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False)),
        st.regions.append(MemRegion("buf", st.regs[2], st.regs[3], writable=True)),
    ),
    call_handler=_cache_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))
