"""100% formal machine-code proofs for src/proof/host/precompile_accel.S (7 functions)."""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_BOUNDS = bv64(-4)
ERR_NOT_FOUND = bv64(-13)
ERR_CRYPTO = bv64(-15)

ADDR_BASE = bv64(0x1000_0000)
IN_BASE = bv64(0x2000_0000)
OUT_BASE = bv64(0x3000_0000)
STORE_BASE = bv64(0x4000_0000)
SCRATCH_BASE = bv64(0x5000_0000)
META1_BASE = bv64(0x6000_0000)
META2_BASE = bv64(0x7000_0000)
META3_BASE = bv64(0x7100_0000)
VAL_ARENA = bv64(0x7200_0000)


def _in_buf(
    st: SymState,
    addr: z3.BitVecRef,
    nbytes: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    ok_cases = []
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        off = addr - reg.base
        ok_cases.append(z3.And(
            z3.ULE(off, reg.length),
            z3.ULE(nbytes, reg.length - off),
        ))
    body = z3.Or(*ok_cases) if ok_cases else z3.BoolVal(False)
    obligations.append((tag, z3.Implies(pcond, body)))


def _pcacc_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    step = st.steps
    if target == "mako_bytes_copy":
        _in_buf(st, st.regs[0], st.regs[2], True, obligations, f"copy_dst_0x{st.pc:x}")
        _in_buf(st, st.regs[1], st.regs[2], False, obligations, f"copy_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"copy_{step}")
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kec_out_0x{st.pc:x}")
        _in_buf(st, st.regs[1], st.regs[2], False, obligations, f"kec_in_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[0], z3.BitVec(f"kec_d_{step}", 256), 32)
        clobber_caller_saved(st, f"kec_{step}")
        return
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"key_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"key_h_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[0], z3.Extract(7, 0, st.regs[2]), 1)
        clobber_caller_saved(st, f"key_{step}")
        return
    if target == "mako_host_precompile_hint_decode":
        _in_buf(st, st.regs[0], st.regs[1], False, obligations, f"hdec_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, True, obligations, f"hdec_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"hdec_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"hdec_ip_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"hdec_il_0x{st.pc:x}")
        hlen = st.regs[1]
        hptr = st.regs[0]
        ok = z3.UGE(hlen, bv64(28))
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"hdec_gas_{step}", 64), 8)
        st.mem = st.mem.store(st.regs[4], hptr + bv64(28), 8)
        st.mem = st.mem.store(st.regs[5], hlen - bv64(28), 8)
        clobber_caller_saved(st, f"hdec_{step}")
        st.regs[0] = z3.If(ok, bv64(0), ERR_INVALID)
        return
    if target == "mako_host_precompile_is_accelerated":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"isacc_0x{st.pc:x}")
        clobber_caller_saved(st, f"isacc_{step}")
        st.regs[0] = z3.BitVec(f"isacc_id_{step}", 64)
        return
    if target == "mako_evm_precompile_exec":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"pcex_req_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, True, obligations, f"pcex_res_0x{st.pc:x}")
        out_cap = load_le(st.mem, st.regs[0] + bv64(48), 8)
        out_len = z3.BitVec(f"pcex_olen_{step}", 64)
        st.path_conds.append(z3.ULE(out_len, out_cap))
        st.mem = st.mem.store(st.regs[1] + bv64(0), z3.BitVec(f"pcex_gas_{step}", 64), 8)
        st.mem = st.mem.store(st.regs[1] + bv64(8), out_len, 8)
        clobber_caller_saved(st, f"pcex_{step}")
        st.regs[0] = z3.BitVec(f"pcex_rc_{step}", 64)
        return
    if target == "mako_host_precompile_keys":
        _in_buf(st, st.regs[0], st.regs[1], False, obligations, f"pck_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"pck_k1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"pck_k2_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[2], z3.BitVecVal(2, 8), 1)
        st.mem = st.mem.store(st.regs[3], z3.BitVecVal(6, 8), 1)
        clobber_caller_saved(st, f"pck_{step}")
        return
    if target == "mako_host_precompile_exec_and_frame":
        _in_buf(st, st.regs[0], st.regs[1], False, obligations, f"pcef_h_0x{st.pc:x}")
        _in_buf(st, st.regs[2], st.regs[3], True, obligations, f"pcef_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"pcef_ol_0x{st.pc:x}")
        flen = z3.BitVec(f"pcef_flen_{step}", 64)
        st.path_conds.append(z3.ULE(flen, st.regs[3]))
        st.mem = st.mem.store(st.regs[4], flen, 8)
        clobber_caller_saved(st, f"pcef_{step}")
        st.regs[0] = z3.BitVec(f"pcef_rc_{step}", 64)
        return
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"put_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"put_k_0x{st.pc:x}")
        _in_buf(st, st.regs[2], st.regs[3], False, obligations, f"put_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"put_{step}")
        st.regs[0] = z3.BitVec(f"put_rc_{step}", 64)
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[0], 48, False, obligations, f"get_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"get_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"get_vp_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"get_vl_0x{st.pc:x}")
        vlen = z3.BitVec(f"get_vlen_{step}", 64)
        st.path_conds.append(z3.ULE(vlen, bv64(1024)))
        st.mem = st.mem.store(st.regs[2], VAL_ARENA, 8)
        st.mem = st.mem.store(st.regs[3], vlen, 8)
        clobber_caller_saved(st, f"get_{step}")
        rc = z3.BitVec(f"get_rc_{step}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == ERR_NOT_FOUND))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_host_precompile_is_accelerated
def _setup_is_acc(st: SymState) -> None:
    st.regs[0] = ADDR_BASE
    st.regions.append(MemRegion("addr", ADDR_BASE, bv64(20), False))


def _post_is_acc(e: SymState, st: SymState) -> z3.BoolRef:
    w0 = load_le(e.mem, ADDR_BASE + bv64(0), 8)
    w1 = load_le(e.mem, ADDR_BASE + bv64(8), 8)
    h2 = load_le(e.mem, ADDR_BASE + bv64(16), 2)
    b18 = z3.ZeroExt(56, load_le(e.mem, ADDR_BASE + bv64(18), 1))
    b19 = z3.ZeroExt(56, load_le(e.mem, ADDR_BASE + bv64(19), 1))
    pc_id = (b18 << 8) | b19
    zero_pfx = z3.And(w0 == bv64(0), w1 == bv64(0), h2 == z3.BitVecVal(0, 16))
    allowed = z3.Or(
        pc_id == bv64(0x01),
        pc_id == bv64(0x08),
        z3.And(z3.UGE(pc_id, bv64(0x0A)), z3.ULE(pc_id, bv64(0x11))),
        pc_id == bv64(0x100),
    )
    return st.regs[0] == z3.If(z3.And(zero_pfx, allowed), pc_id, bv64(0))


register_spec(ProofSpec(
    name="mako_host_precompile_is_accelerated",
    setup=_setup_is_acc,
    postcond=_post_is_acc,
))


# 2. mako_host_precompile_hint_encode
def _setup_henc(st: SymState) -> None:
    st.regs[0] = ADDR_BASE
    st.regs[2] = IN_BASE
    st.regs[4] = OUT_BASE
    st.path_conds.append(z3.ULE(st.regs[3], bv64(1024)))
    st.path_conds.append(z3.ULE(st.regs[5], bv64(1088)))
    st.regions.append(MemRegion("addr", ADDR_BASE, bv64(20), False))
    st.regions.append(MemRegion("in", IN_BASE, bv64(1024), False))
    st.regions.append(MemRegion("out", OUT_BASE, bv64(1088), True))


def _post_henc(e: SymState, st: SymState) -> z3.BoolRef:
    tot = e.regs[3] + bv64(28)
    fit = z3.ULE(tot, e.regs[5])
    return z3.If(fit, st.regs[0] == tot, st.regs[0] == ERR_BOUNDS)


register_spec(ProofSpec(
    name="mako_host_precompile_hint_encode",
    setup=_setup_henc,
    call_handler=_pcacc_call,
    postcond=_post_henc,
))


# 3. mako_host_precompile_hint_decode
def _setup_hdec(st: SymState) -> None:
    st.regs[0] = IN_BASE
    st.regs[2] = ADDR_BASE
    st.regs[3] = META1_BASE
    st.regs[4] = META2_BASE
    st.regs[5] = META3_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1088)))
    st.regions.append(MemRegion("hint", IN_BASE, bv64(1088), False))
    st.regions.append(MemRegion("out_addr", ADDR_BASE, bv64(20), True))
    st.regions.append(MemRegion("out_gas", META1_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_in", META2_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_ilen", META3_BASE, bv64(8), True))


def _post_hdec(e: SymState, st: SymState) -> z3.BoolRef:
    short = z3.ULT(e.regs[1], bv64(28))
    gas_be = z3.Concat(*[load_le(e.mem, IN_BASE + bv64(20 + i), 1) for i in range(8)])
    return z3.If(
        short,
        st.regs[0] == ERR_INVALID,
        z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, META1_BASE, 8) == gas_be,
            load_le(st.mem, META2_BASE, 8) == IN_BASE + bv64(28),
            load_le(st.mem, META3_BASE, 8) == e.regs[1] - bv64(28),
        ),
    )


register_spec(ProofSpec(
    name="mako_host_precompile_hint_decode",
    setup=_setup_hdec,
    postcond=_post_hdec,
))


# 4. mako_host_precompile_keys
def _setup_keys(st: SymState) -> None:
    st.regs[0] = IN_BASE
    st.regs[2] = META1_BASE
    st.regs[3] = META2_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1088)))
    st.regions.append(MemRegion("hint", IN_BASE, bv64(1088), False))
    st.regions.append(MemRegion("k_kec", META1_BASE, bv64(32), True))
    st.regions.append(MemRegion("k_pc", META2_BASE, bv64(32), True))


register_spec(ProofSpec(
    name="mako_host_precompile_keys",
    setup=_setup_keys,
    call_handler=_pcacc_call,
    postcond=lambda e, st: z3.And(
        load_le(st.mem, META1_BASE, 1) == z3.BitVecVal(2, 8),
        load_le(st.mem, META2_BASE, 1) == z3.BitVecVal(6, 8),
    ),
))


# 5. mako_host_precompile_exec_and_frame
def _setup_exec_frame(st: SymState) -> None:
    st.regs[0] = IN_BASE
    st.regs[2] = OUT_BASE
    st.regs[4] = META1_BASE
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1088)))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(1088)))
    st.regions.append(MemRegion("hint", IN_BASE, bv64(1088), False))
    st.regions.append(MemRegion("framed", OUT_BASE, bv64(1088), True))
    st.regions.append(MemRegion("out_len", META1_BASE, bv64(8), True))


def _post_exec_frame(e: SymState, st: SymState) -> z3.BoolRef:
    status = load_le(st.mem, OUT_BASE, 1)
    flen = load_le(st.mem, META1_BASE, 8)
    return z3.If(
        e.regs[3] == bv64(0),
        st.regs[0] == ERR_BOUNDS,
        z3.If(
            z3.ULT(e.regs[1], bv64(28)),
            st.regs[0] == ERR_INVALID,
            z3.And(
                st.regs[0] == bv64(0),
                z3.Or(status == z3.BitVecVal(0, 8), status == z3.BitVecVal(1, 8)),
                z3.UGE(flen, bv64(1)),
                z3.ULE(flen, e.regs[3]),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_host_precompile_exec_and_frame",
    setup=_setup_exec_frame,
    call_handler=_pcacc_call,
    postcond=_post_exec_frame,
))


# 6. mako_host_precompile_handle_hint
def _setup_handle(st: SymState) -> None:
    st.regs[0] = STORE_BASE
    st.regs[1] = IN_BASE
    st.regs[3] = SCRATCH_BASE
    st.path_conds.append(z3.ULE(st.regs[2], bv64(1088)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(1088)))
    st.regions.append(MemRegion("store", STORE_BASE, bv64(48), True))
    st.regions.append(MemRegion("hint", IN_BASE, bv64(1088), False))
    st.regions.append(MemRegion("scratch", SCRATCH_BASE, bv64(1088), True))


register_spec(ProofSpec(
    name="mako_host_precompile_handle_hint",
    setup=_setup_handle,
    call_handler=_pcacc_call,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.ULT(e.regs[2], bv64(28)), st.regs[0] == ERR_INVALID),
        z3.Implies(
            z3.And(z3.UGE(e.regs[2], bv64(28)), e.regs[4] == bv64(0)),
            st.regs[0] == ERR_BOUNDS,
        ),
    ),
))


# 7. mako_host_precompile_replay
def _setup_replay(st: SymState) -> None:
    st.regs[0] = STORE_BASE
    st.regs[1] = IN_BASE
    st.regs[3] = OUT_BASE
    st.regs[5] = META1_BASE
    st.path_conds.append(z3.ULE(st.regs[2], bv64(1088)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(1088)))
    st.regions.append(MemRegion("store", STORE_BASE, bv64(48), False))
    st.regions.append(MemRegion("hint", IN_BASE, bv64(1088), False))
    st.regions.append(MemRegion("out", OUT_BASE, bv64(1088), True))
    st.regions.append(MemRegion("out_len", META1_BASE, bv64(8), True))
    st.regions.append(MemRegion("val_arena", VAL_ARENA, bv64(1024), False))


register_spec(ProofSpec(
    name="mako_host_precompile_replay",
    setup=_setup_replay,
    call_handler=_pcacc_call,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.ULT(e.regs[2], bv64(28)), st.regs[0] == ERR_INVALID),
        z3.Or(
            st.regs[0] == bv64(0),
            st.regs[0] == ERR_INVALID,
            st.regs[0] == ERR_BOUNDS,
            st.regs[0] == ERR_NOT_FOUND,
            st.regs[0] == ERR_CRYPTO,
        ),
    ),
))
