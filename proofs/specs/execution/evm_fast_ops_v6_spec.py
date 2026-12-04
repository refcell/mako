"""Formal specifications for EVM interpreter hot-path fast-ops v6 (fast_ops_v6.S).

Proves exact functional correctness, bounds safety, ABI preservation, and non-mutation on
fallback for all 4 v6 fast-path handlers:
  - mako_evm_fast_stop_op      (0x00 STOP & implicit pc >= code_len)
  - mako_evm_fast_halt_mem_op  (0xF3 RETURN, 0xFD REVERT when sz==0 or off+sz<=mem_len)
  - mako_evm_fast_keccak_run   (mako_keccak256 + BE->U256 commit helper)
  - mako_evm_fast_keccak_op    (0x20 KECCAK256: zero-call empty hash & in-bounds fast hash)
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_STACK_MAX = 1024
EVM_STACK_BYTES = EVM_STACK_MAX * 32

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_MEM_PTR = 16
EVM_F_MEM_LEN = 24
EVM_F_GAS_REM = 48
EVM_F_PC = 96
EVM_F_OUT_OFF = 136
EVM_F_OUT_LEN = 144
EVM_F_STATUS = 192

EVM_STATUS_STOP = 1
EVM_STATUS_RETURN = 2
EVM_STATUS_REVERT = 4

EVM_GAS_KECCAK_BASE = 30

# KECCAK256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470 (U256 LE)
KECCAK_EMPTY_W0 = 0x7BFAD8045D85A470
KECCAK_EMPTY_W1 = 0xE500B653CA82273B
KECCAK_EMPTY_W2 = 0x927E7DB2DCC703C0
KECCAK_EMPTY_W3 = 0xC5D2460186F7233C


def _disjoint(
    a: z3.BitVecRef, alen: z3.BitVecRef, b: z3.BitVecRef, blen: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _be64(w: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, w) for i in range(8)])


# --- 1. mako_evm_fast_stop_op ---


def _setup_fast_stop(st: SymState) -> None:
    f = st.regs[0]
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))


def _pre_fast_stop(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    return z3.ULE(f, f + bv64(EVM_FRAME_SIZE))


def _post_fast_stop(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    return z3.And(
        r.regs[0] == bv64(1),
        r.mem.load(f + bv64(EVM_F_OUT_OFF), 8) == bv64(0),
        r.mem.load(f + bv64(EVM_F_OUT_LEN), 8) == bv64(0),
        r.mem.load(f + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STOP),
    )


register_spec(ProofSpec(
    name="mako_evm_fast_stop_op",
    setup=_setup_fast_stop,
    precond=_pre_fast_stop,
    postcond=_post_fast_stop,
))


# --- 2. mako_evm_fast_halt_mem_op ---


def _setup_fast_halt_mem(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fhm_sp", 64)
    slen = z3.BitVec("fhm_slen", 64)
    mlen = z3.BitVec("fhm_mlen", 64)
    oo = z3.BitVec("fhm_oo", 64)
    ol = z3.BitVec("fhm_ol", 64)
    st0 = z3.BitVec("fhm_st", 64)
    s0, s1 = z3.BitVec("fhm_s0", 64), z3.BitVec("fhm_s1", 64)
    s2, s3 = z3.BitVec("fhm_s2", 64), z3.BitVec("fhm_s3", 64)
    o0, o1 = z3.BitVec("fhm_o0", 64), z3.BitVec("fhm_o1", 64)
    o2, o3 = z3.BitVec("fhm_o2", 64), z3.BitVec("fhm_o3", 64)
    sz_addr = sp + ((slen - bv64(2)) << 5)
    off_addr = sz_addr + bv64(32)
    st.sym_addrs.update({
        "sp": sp, "slen": slen, "mlen": mlen, "oo": oo, "ol": ol, "st": st0,
        "s0": s0, "s1": s1, "s2": s2, "s3": s3,
        "o0": o0, "o1": o1, "o2": o2, "o3": o3,
    })
    st.mem = (
        st.mem.store(sz_addr, s0, 8)
        .store(sz_addr + bv64(8), s1, 8)
        .store(sz_addr + bv64(16), s2, 8)
        .store(sz_addr + bv64(24), s3, 8)
        .store(off_addr, o0, 8)
        .store(off_addr + bv64(8), o1, 8)
        .store(off_addr + bv64(16), o2, 8)
        .store(off_addr + bv64(24), o3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
        .store(f + bv64(EVM_F_OUT_OFF), oo, 8)
        .store(f + bv64(EVM_F_OUT_LEN), ol, 8)
        .store(f + bv64(EVM_F_STATUS), st0, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))


def _pre_fast_halt_mem(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["sp"]
    return z3.And(
        z3.ULE(st.sym_addrs["slen"], bv64(EVM_STACK_MAX)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
    )


def _post_fast_halt_mem(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    slen = e.sym_addrs["slen"]
    mlen = e.sym_addrs["mlen"]
    oo, ol, st0 = e.sym_addrs["oo"], e.sym_addrs["ol"], e.sym_addrs["st"]
    s0, s1, s2, s3 = e.sym_addrs["s0"], e.sym_addrs["s1"], e.sym_addrs["s2"], e.sym_addrs["s3"]
    o0, o1, o2, o3 = e.sym_addrs["o0"], e.sym_addrs["o1"], e.sym_addrs["o2"], e.sym_addrs["o3"]

    r_sl = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8)
    r_oo = r.mem.load(f + bv64(EVM_F_OUT_OFF), 8)
    r_ol = r.mem.load(f + bv64(EVM_F_OUT_LEN), 8)
    r_st = r.mem.load(f + bv64(EVM_F_STATUS), 8)

    is_op = z3.Or(op == bv64(0xF3), op == bv64(0xFD))
    exp_st = z3.If(op == bv64(0xF3), bv64(EVM_STATUS_RETURN), bv64(EVM_STATUS_REVERT))
    base_ok = z3.And(
        is_op,
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        (s1 | s2 | s3) == bv64(0),
    )
    is_zero = z3.And(base_ok, s0 == bv64(0))
    is_nz = z3.And(
        base_ok,
        s0 != bv64(0),
        (o1 | o2 | o3) == bv64(0),
        z3.LShR(o0 | s0, 24) == bv64(0),
        z3.ULE(o0 + s0, mlen),
    )
    zero_post = z3.And(
        r.regs[0] == bv64(1),
        r_sl == slen - bv64(2),
        r_oo == bv64(0),
        r_ol == bv64(0),
        r_st == exp_st,
    )
    nz_post = z3.And(
        r.regs[0] == bv64(1),
        r_sl == slen - bv64(2),
        r_oo == o0,
        r_ol == s0,
        r_st == exp_st,
    )
    miss_post = z3.And(
        r.regs[0] == bv64(0),
        r_sl == slen,
        r_oo == oo,
        r_ol == ol,
        r_st == st0,
    )
    return z3.If(is_zero, zero_post, z3.If(is_nz, nz_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_halt_mem_op",
    setup=_setup_fast_halt_mem,
    precond=_pre_fast_halt_mem,
    postcond=_post_fast_halt_mem,
))


# --- 3. mako_evm_fast_keccak_run ---


def _ch_keccak_run(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kr_out_0x{st.pc:x}")
        src0, sz0 = st.sym_addrs["src0"], st.sym_addrs["sz0"]
        in_ok = z3.And(
            z3.ULE(st.regs[1], st.regs[1] + st.regs[2]),
            z3.UGE(st.regs[1], src0),
            z3.ULE(st.regs[1] + st.regs[2], src0 + sz0),
        )
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"kr_in_0x{st.pc:x}", z3.Implies(pcond, in_ok)))
        outp = st.regs[0]
        h0 = z3.BitVec(f"kr_h0_{st.steps}", 64)
        h1 = z3.BitVec(f"kr_h1_{st.steps}", 64)
        h2 = z3.BitVec(f"kr_h2_{st.steps}", 64)
        h3 = z3.BitVec(f"kr_h3_{st.steps}", 64)
        st.sym_addrs.update({"h0": h0, "h1": h1, "h2": h2, "h3": h3})
        st.mem = (
            st.mem.store(outp, h0, 8)
            .store(outp + bv64(8), h1, 8)
            .store(outp + bv64(16), h2, 8)
            .store(outp + bv64(24), h3, 8)
        )
        clobber_caller_saved(st, f"kr_{st.steps}")
        return
    raise ValueError(f"unexpected call target in fast_keccak_run: {target}")


def _setup_fast_keccak_run(st: SymState) -> None:
    f, dst, src, sz = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.sym_addrs.update({"src0": src, "sz0": sz})
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("dst", dst, bv64(32), writable=True))
    st.regions.append(MemRegion("src", src, sz, writable=False))


def _pre_fast_keccak_run(st: SymState) -> z3.BoolRef:
    f, dst, src, sz = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    return z3.And(
        z3.ULE(sz, bv64(1 << 24)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(dst, dst + bv64(32)),
        z3.ULE(src, src + sz),
        _disjoint(f, bv64(EVM_FRAME_SIZE), dst, bv64(32)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), src, sz),
        _disjoint(dst, bv64(32), src, sz),
    )


def _post_fast_keccak_run(e: SymState, r: SymState) -> z3.BoolRef:
    f, dst = e.regs[0], e.regs[1]
    ngas, nsl, npc = e.regs[4], e.regs[5], e.regs[6]
    h0, h1, h2, h3 = r.sym_addrs["h0"], r.sym_addrs["h1"], r.sym_addrs["h2"], r.sym_addrs["h3"]
    return z3.And(
        r.regs[0] == bv64(1),
        r.mem.load(dst, 8) == _be64(h3),
        r.mem.load(dst + bv64(8), 8) == _be64(h2),
        r.mem.load(dst + bv64(16), 8) == _be64(h1),
        r.mem.load(dst + bv64(24), 8) == _be64(h0),
        r.mem.load(f + bv64(EVM_F_GAS_REM), 8) == ngas,
        r.mem.load(f + bv64(EVM_F_STACK_LEN), 8) == nsl,
        r.mem.load(f + bv64(EVM_F_PC), 8) == npc,
    )


register_spec(ProofSpec(
    name="mako_evm_fast_keccak_run",
    setup=_setup_fast_keccak_run,
    precond=_pre_fast_keccak_run,
    postcond=_post_fast_keccak_run,
    call_handler=_ch_keccak_run,
))


# --- 4. mako_evm_fast_keccak_op ---


def _ch_keccak_op(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_evm_fast_keccak_run":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fk_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"fk_dst_0x{st.pc:x}")
        mptr = st.sym_addrs["mptr"]
        mlen = st.sym_addrs["mlen"]
        in_ok = z3.And(
            z3.ULE(st.regs[2], st.regs[2] + st.regs[3]),
            z3.UGE(st.regs[2], mptr),
            z3.ULE(st.regs[2] + st.regs[3], mptr + mlen),
        )
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"fk_src_0x{st.pc:x}", z3.Implies(pcond, in_ok)))
        st.sym_addrs["called_kr"] = True
        st.sym_addrs["kr_f"] = st.regs[0]
        st.sym_addrs["kr_dst"] = st.regs[1]
        st.sym_addrs["kr_src"] = st.regs[2]
        st.sym_addrs["kr_sz"] = st.regs[3]
        st.sym_addrs["kr_gas"] = st.regs[4]
        st.sym_addrs["kr_sl"] = st.regs[5]
        st.sym_addrs["kr_pc"] = st.regs[6]
        clobber_caller_saved(st, f"fkr_{st.steps}")
        st.regs[0] = bv64(1)
        return
    raise ValueError(f"unexpected call target in fast_keccak_op: {target}")


def _setup_fast_keccak_op(st: SymState) -> None:
    f = st.regs[0]
    sp = z3.BitVec("fk_sp", 64)
    slen = z3.BitVec("fk_slen", 64)
    mptr = z3.BitVec("fk_mptr", 64)
    mlen = z3.BitVec("fk_mlen", 64)
    gas = z3.BitVec("fk_gas", 64)
    pc = z3.BitVec("fk_pc", 64)
    s0, s1 = z3.BitVec("fk_s0", 64), z3.BitVec("fk_s1", 64)
    s2, s3 = z3.BitVec("fk_s2", 64), z3.BitVec("fk_s3", 64)
    o0, o1 = z3.BitVec("fk_o0", 64), z3.BitVec("fk_o1", 64)
    o2, o3 = z3.BitVec("fk_o2", 64), z3.BitVec("fk_o3", 64)
    top_addr = sp + ((slen - bv64(1)) << 5)
    dst_addr = top_addr - bv64(32)
    st.sym_addrs.update({
        "sp": sp, "slen": slen, "mptr": mptr, "mlen": mlen, "gas": gas, "pc": pc,
        "s0": s0, "s1": s1, "s2": s2, "s3": s3,
        "o0": o0, "o1": o1, "o2": o2, "o3": o3,
    })
    st.mem = (
        st.mem.store(dst_addr, s0, 8)
        .store(dst_addr + bv64(8), s1, 8)
        .store(dst_addr + bv64(16), s2, 8)
        .store(dst_addr + bv64(24), s3, 8)
        .store(top_addr, o0, 8)
        .store(top_addr + bv64(8), o1, 8)
        .store(top_addr + bv64(16), o2, 8)
        .store(top_addr + bv64(24), o3, 8)
        .store(f + bv64(EVM_F_STACK_PTR), sp, 8)
        .store(f + bv64(EVM_F_STACK_LEN), slen, 8)
        .store(f + bv64(EVM_F_MEM_PTR), mptr, 8)
        .store(f + bv64(EVM_F_MEM_LEN), mlen, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
        .store(f + bv64(EVM_F_PC), pc, 8)
    )
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp, bv64(EVM_STACK_BYTES), writable=True))
    st.regions.append(MemRegion("mem", mptr, mlen, writable=False))


def _pre_fast_keccak_op(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp = st.sym_addrs["sp"]
    mptr = st.sym_addrs["mptr"]
    mlen = st.sym_addrs["mlen"]
    return z3.And(
        z3.ULE(st.sym_addrs["slen"], bv64(EVM_STACK_MAX)),
        z3.ULE(mlen, bv64(1 << 40)),
        z3.ULE(f, f + bv64(EVM_FRAME_SIZE)),
        z3.ULE(sp, sp + bv64(EVM_STACK_BYTES)),
        z3.ULE(mptr, mptr + mlen),
        _disjoint(f, bv64(EVM_FRAME_SIZE), sp, bv64(EVM_STACK_BYTES)),
        _disjoint(f, bv64(EVM_FRAME_SIZE), mptr, mlen),
        _disjoint(sp, bv64(EVM_STACK_BYTES), mptr, mlen),
    )


def _post_fast_keccak_op(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    sp = e.sym_addrs["sp"]
    slen = e.sym_addrs["slen"]
    mptr = e.sym_addrs["mptr"]
    mlen = e.sym_addrs["mlen"]
    gas = e.sym_addrs["gas"]
    pc = e.sym_addrs["pc"]
    s0, s1, s2, s3 = e.sym_addrs["s0"], e.sym_addrs["s1"], e.sym_addrs["s2"], e.sym_addrs["s3"]
    o0, o1, o2, o3 = e.sym_addrs["o0"], e.sym_addrs["o1"], e.sym_addrs["o2"], e.sym_addrs["o3"]

    top_addr = sp + ((slen - bv64(1)) << 5)
    dst_addr = top_addr - bv64(32)
    base_ok = z3.And(
        z3.UGE(slen, bv64(2)),
        z3.ULE(slen, bv64(EVM_STACK_MAX)),
        (s1 | s2 | s3) == bv64(0),
    )
    is_zero = z3.And(base_ok, s0 == bv64(0), z3.UGE(gas, bv64(EVM_GAS_KECCAK_BASE)))
    words = z3.LShR(s0 + bv64(31), 5)
    cost = bv64(EVM_GAS_KECCAK_BASE) + ((words + (words << 1)) << 1)
    is_nz = z3.And(
        base_ok,
        s0 != bv64(0),
        (o1 | o2 | o3) == bv64(0),
        z3.LShR(o0 | s0, 24) == bv64(0),
        z3.ULE(o0 + s0, mlen),
        z3.UGE(gas, cost),
    )

    if r.sym_addrs.get("called_kr"):
        return z3.And(
            is_nz,
            r.regs[0] == bv64(1),
            r.sym_addrs["kr_f"] == f,
            r.sym_addrs["kr_dst"] == dst_addr,
            r.sym_addrs["kr_src"] == mptr + o0,
            r.sym_addrs["kr_sz"] == s0,
            r.sym_addrs["kr_gas"] == gas - cost,
            r.sym_addrs["kr_sl"] == slen - bv64(1),
            r.sym_addrs["kr_pc"] == pc + bv64(1),
        )

    r_gas = r.mem.load(f + bv64(EVM_F_GAS_REM), 8)
    r_sl = r.mem.load(f + bv64(EVM_F_STACK_LEN), 8)
    r_pc = r.mem.load(f + bv64(EVM_F_PC), 8)
    r_w0 = r.mem.load(dst_addr, 8, extra_conds=[is_zero])
    r_w1 = r.mem.load(dst_addr + bv64(8), 8, extra_conds=[is_zero])
    r_w2 = r.mem.load(dst_addr + bv64(16), 8, extra_conds=[is_zero])
    r_w3 = r.mem.load(dst_addr + bv64(24), 8, extra_conds=[is_zero])

    zero_post = z3.And(
        r.regs[0] == bv64(1),
        r_gas == gas - bv64(EVM_GAS_KECCAK_BASE),
        r_sl == slen - bv64(1),
        r_pc == pc + bv64(1),
        r_w0 == bv64(KECCAK_EMPTY_W0),
        r_w1 == bv64(KECCAK_EMPTY_W1),
        r_w2 == bv64(KECCAK_EMPTY_W2),
        r_w3 == bv64(KECCAK_EMPTY_W3),
    )
    miss_post = z3.And(
        r.regs[0] == bv64(0),
        r_gas == gas,
        r_sl == slen,
        r_pc == pc,
    )
    return z3.And(z3.Not(is_nz), z3.If(is_zero, zero_post, miss_post))


register_spec(ProofSpec(
    name="mako_evm_fast_keccak_op",
    setup=_setup_fast_keccak_op,
    precond=_pre_fast_keccak_op,
    postcond=_post_fast_keccak_op,
    call_handler=_ch_keccak_op,
))
